#include "xc_auth/LayoutEnvelope.h"

#include "monocypher.h"
#include <nlohmann/json.hpp>

#include <array>
#include <limits>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#endif

namespace xc::auth {
namespace {

LayoutDecodeResult Failure(LayoutDecodeFailure failure, const char* detail)
{
    LayoutDecodeResult result;
    result.failure = failure;
    result.detail = detail;
    return result;
}

bool DecodeBase64Url(const std::string& text, size_t maximum, std::vector<uint8_t>& output)
{
    if (text.empty() || text.size() > maximum || text.find('=') != std::string::npos) return false;
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::array<int8_t, 256> reverse{};
    reverse.fill(-1);
    for (int i = 0; i < 64; ++i) reverse[static_cast<uint8_t>(alphabet[i])] = static_cast<int8_t>(i);
    output.clear();
    output.reserve(text.size() * 3 / 4 + 2);
    uint32_t accumulator = 0;
    int bits = 0;
    for (const unsigned char character : text) {
        const int value = reverse[character];
        if (value < 0) return false;
        accumulator = (accumulator << 6) | static_cast<uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            output.push_back(static_cast<uint8_t>(accumulator >> bits));
            accumulator &= (1u << bits) - 1u;
        }
    }
    return bits < 6 && accumulator == 0;
}

#ifdef _WIN32
bool HmacSha256(const uint8_t* key, size_t keySize, const uint8_t* data, size_t dataSize,
    std::array<uint8_t, 32>& output)
{
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD objectSize = 0;
    DWORD received = 0;
    std::vector<uint8_t> object;
    bool ok = false;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr,
            BCRYPT_ALG_HANDLE_HMAC_FLAG))) goto cleanup;
    if (!BCRYPT_SUCCESS(BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&objectSize), sizeof(objectSize), &received, 0))) goto cleanup;
    object.resize(objectSize);
    if (!BCRYPT_SUCCESS(BCryptCreateHash(algorithm, &hash, object.data(), objectSize,
            const_cast<PUCHAR>(key), static_cast<ULONG>(keySize), 0))) goto cleanup;
    if (!BCRYPT_SUCCESS(BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(dataSize), 0))) goto cleanup;
    if (!BCRYPT_SUCCESS(BCryptFinishHash(hash, output.data(), static_cast<ULONG>(output.size()), 0))) goto cleanup;
    ok = true;
cleanup:
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!object.empty()) crypto_wipe(object.data(), object.size());
    return ok;
}

bool DeriveKey(const std::array<uint8_t, 32>& seed, const std::vector<uint8_t>& salt,
    const std::string& info, std::array<uint8_t, 32>& key)
{
    std::array<uint8_t, 32> pseudorandomKey{};
    if (!HmacSha256(salt.data(), salt.size(), seed.data(), seed.size(), pseudorandomKey)) return false;
    std::vector<uint8_t> expand(info.begin(), info.end());
    expand.push_back(1);
    const bool ok = HmacSha256(pseudorandomKey.data(), pseudorandomKey.size(),
        expand.data(), expand.size(), key);
    crypto_wipe(pseudorandomKey.data(), pseudorandomKey.size());
    crypto_wipe(expand.data(), expand.size());
    return ok;
}

bool DecryptAesGcm(const std::array<uint8_t, 32>& key, const std::vector<uint8_t>& nonce,
    const std::vector<uint8_t>& aad, const std::vector<uint8_t>& ciphertext,
    const std::vector<uint8_t>& tag, std::vector<uint8_t>& plaintext)
{
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_KEY_HANDLE keyHandle = nullptr;
    DWORD objectSize = 0;
    DWORD received = 0;
    ULONG written = 0;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo{};
    std::vector<uint8_t> keyObject;
    bool ok = false;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_AES_ALGORITHM, nullptr, 0))) goto cleanup;
    if (!BCRYPT_SUCCESS(BCryptSetProperty(algorithm, BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
            sizeof(BCRYPT_CHAIN_MODE_GCM), 0))) goto cleanup;
    if (!BCRYPT_SUCCESS(BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&objectSize), sizeof(objectSize), &received, 0))) goto cleanup;
    keyObject.resize(objectSize);
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(algorithm, &keyHandle, keyObject.data(), objectSize,
            const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0))) goto cleanup;

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = const_cast<PUCHAR>(nonce.data());
    authInfo.cbNonce = static_cast<ULONG>(nonce.size());
    authInfo.pbAuthData = const_cast<PUCHAR>(aad.data());
    authInfo.cbAuthData = static_cast<ULONG>(aad.size());
    authInfo.pbTag = const_cast<PUCHAR>(tag.data());
    authInfo.cbTag = static_cast<ULONG>(tag.size());
    plaintext.resize(ciphertext.size());
    if (!BCRYPT_SUCCESS(BCryptDecrypt(keyHandle, const_cast<PUCHAR>(ciphertext.data()),
            static_cast<ULONG>(ciphertext.size()), &authInfo, nullptr, 0,
            plaintext.data(), static_cast<ULONG>(plaintext.size()), &written, 0))) goto cleanup;
    plaintext.resize(written);
    ok = true;
cleanup:
    if (keyHandle) BCryptDestroyKey(keyHandle);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!keyObject.empty()) crypto_wipe(keyObject.data(), keyObject.size());
    if (!ok && !plaintext.empty()) crypto_wipe(plaintext.data(), plaintext.size());
    if (!ok) plaintext.clear();
    return ok;
}
#endif

} // namespace

LayoutDecodeResult DecodeLayoutEnvelope(const std::string& envelopeJson,
    const VerifiedTicket& verifiedTicket, const std::string& expectedProductId,
    const std::string& expectedGameFingerprint, uint32_t expectedSchemaVersion)
{
#ifndef _WIN32
    (void)envelopeJson; (void)verifiedTicket; (void)expectedProductId;
    (void)expectedGameFingerprint; (void)expectedSchemaVersion;
    return Failure(LayoutDecodeFailure::UnsupportedPlatform, "Layout decryption requires Windows");
#else
    try {
        const auto value = nlohmann::ordered_json::parse(envelopeJson);
        if (!value.is_object() || value.size() != 11 || value.value("v", 0) != 1 ||
            value.value("algorithm", "") != "A256GCM")
            return Failure(LayoutDecodeFailure::InvalidEnvelope, "Layout envelope header is invalid");
        const std::string product = value.value("product_id", "");
        const std::string arch = value.value("target_arch", "");
        const std::string fingerprint = value.value("game_fingerprint", "");
        const uint32_t schema = value.value("schema_version", 0u);
        const uint32_t revision = value.value("layout_revision", 0u);
        if (product != expectedProductId || product != verifiedTicket.productId || arch != "x86" ||
            fingerprint != expectedGameFingerprint || schema != expectedSchemaVersion || revision == 0)
            return Failure(LayoutDecodeFailure::MetadataMismatch, "Layout envelope target mismatch");

        std::vector<uint8_t> salt, nonce, ciphertext, tag;
        if (!DecodeBase64Url(value.value("salt", ""), 64, salt) || salt.size() != 16 ||
            !DecodeBase64Url(value.value("nonce", ""), 64, nonce) || nonce.size() != 12 ||
            !DecodeBase64Url(value.value("tag", ""), 64, tag) || tag.size() != 16 ||
            !DecodeBase64Url(value.value("ciphertext", ""), 4 * 1024 * 1024, ciphertext))
            return Failure(LayoutDecodeFailure::InvalidEncoding, "Layout envelope encoding is invalid");

        nlohmann::ordered_json header;
        header["v"] = 1;
        header["algorithm"] = "A256GCM";
        header["product_id"] = product;
        header["target_arch"] = arch;
        header["schema_version"] = schema;
        header["layout_revision"] = revision;
        header["game_fingerprint"] = fingerprint;
        const std::string aadText = header.dump();
        const std::vector<uint8_t> aad(aadText.begin(), aadText.end());
        const std::string info = "xc-layout-v1|" + product + "|" + arch + "|" + fingerprint;
        std::array<uint8_t, 32> key{};
        if (!DeriveKey(verifiedTicket.layoutKeySeed, salt, info, key))
            return Failure(LayoutDecodeFailure::AuthenticationFailed, "Layout key derivation failed");
        std::vector<uint8_t> plaintext;
        const bool decrypted = DecryptAesGcm(key, nonce, aad, ciphertext, tag, plaintext);
        crypto_wipe(key.data(), key.size());
        if (!decrypted) return Failure(LayoutDecodeFailure::AuthenticationFailed, "Layout authentication failed");

        const std::string plaintextText(plaintext.begin(), plaintext.end());
        crypto_wipe(plaintext.data(), plaintext.size());
        const auto document = nlohmann::ordered_json::parse(plaintextText);
        if (!document.is_object() || document.value("productId", "") != product ||
            document.value("targetArch", "") != arch ||
            document.value("schemaVersion", 0u) != schema ||
            document.value("layoutRevision", 0u) != revision ||
            document.value("gameFingerprint", "") != fingerprint || !document["entries"].is_object())
            return Failure(LayoutDecodeFailure::InvalidPlaintext, "Layout plaintext metadata mismatch");
        LayoutDecodeResult result;
        result.valid = true;
        result.layout.productId = product;
        result.layout.targetArch = arch;
        result.layout.gameFingerprint = fingerprint;
        result.layout.schemaVersion = schema;
        result.layout.layoutRevision = revision;
        result.layout.canonicalJson = plaintextText;
        return result;
    } catch (const nlohmann::json::exception&) {
        return Failure(LayoutDecodeFailure::InvalidEnvelope, "Layout JSON is invalid");
    }
#endif
}

const char* LayoutDecodeFailureText(LayoutDecodeFailure failure)
{
    switch (failure) {
    case LayoutDecodeFailure::None: return "none";
    case LayoutDecodeFailure::InvalidEnvelope: return "invalid envelope";
    case LayoutDecodeFailure::MetadataMismatch: return "metadata mismatch";
    case LayoutDecodeFailure::InvalidEncoding: return "invalid encoding";
    case LayoutDecodeFailure::AuthenticationFailed: return "authentication failed";
    case LayoutDecodeFailure::InvalidPlaintext: return "invalid plaintext";
    case LayoutDecodeFailure::UnsupportedPlatform: return "unsupported platform";
    }
    return "unknown";
}

} // namespace xc::auth
