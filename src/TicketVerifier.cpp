#include "xc_auth/TicketVerifier.h"

#include "monocypher-ed25519.h"
#include "monocypher.h"
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <vector>

namespace xc::auth {
namespace {

bool DecodeBase64Url(const std::string& text, std::vector<uint8_t>& output)
{
    if (text.empty() || text.size() > 16384 || text.find('=') != std::string::npos) return false;
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::array<int8_t, 256> reverse{};
    reverse.fill(-1);
    for (int i = 0; i < 64; ++i)
        reverse[static_cast<uint8_t>(alphabet[i])] = static_cast<int8_t>(i);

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

bool ReadInt64(const nlohmann::ordered_json& value, int64_t& result)
{
    if (value.is_number_integer()) {
        result = value.get<int64_t>();
        return true;
    }
    if (value.is_number_unsigned()) {
        const uint64_t number = value.get<uint64_t>();
        if (number > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) return false;
        result = static_cast<int64_t>(number);
        return true;
    }
    return false;
}

TicketVerifyResult Failure(TicketVerifyFailure failure, const char* detail)
{
    TicketVerifyResult result;
    result.failure = failure;
    result.detail = detail;
    return result;
}

bool IsProductId(const std::string& value)
{
    return value == "xc" || value == "ty";
}

} // namespace

TicketVerifier::TicketVerifier(const std::array<uint8_t, 32>& publicKey)
    : publicKey_(publicKey)
{
}

TicketVerifyResult TicketVerifier::Verify(
    const std::string& payloadBase64Url,
    const std::string& signatureBase64Url,
    const std::string& expectedProductId,
    uint32_t expectedPid,
    const std::string& expectedDeviceId,
    const std::string& expectedNonce,
    int64_t nowUnixSeconds) const
{
    if (!IsProductId(expectedProductId))
        return Failure(TicketVerifyFailure::InvalidProduct, "Expected product is invalid");

    std::vector<uint8_t> payloadBytes;
    std::vector<uint8_t> signature;
    if (!DecodeBase64Url(payloadBase64Url, payloadBytes) || payloadBytes.empty() ||
        payloadBytes.size() > 8192 || !DecodeBase64Url(signatureBase64Url, signature) ||
        signature.size() != 64) {
        return Failure(TicketVerifyFailure::InvalidEncoding, "Ticket encoding is invalid");
    }
    if (crypto_ed25519_check(signature.data(), publicKey_.data(),
            payloadBytes.data(), payloadBytes.size()) != 0) {
        return Failure(TicketVerifyFailure::InvalidSignature, "Ticket signature is invalid");
    }

    try {
        const std::string payload(payloadBytes.begin(), payloadBytes.end());
        const auto value = nlohmann::ordered_json::parse(payload);
        if (!value.is_object() || (value.size() != 9 && value.size() != 11))
            return Failure(TicketVerifyFailure::InvalidJson, "Ticket field count is invalid");
        if (!value.contains("v") || !value["v"].is_number_integer())
            return Failure(TicketVerifyFailure::InvalidVersion, "Ticket version is invalid");
        const int version = value["v"].get<int>();
        if ((version == 2 && value.size() != 9) || (version == 3 && value.size() != 11) ||
            (version != 2 && version != 3))
            return Failure(TicketVerifyFailure::InvalidVersion, "Ticket version is unsupported");

        static constexpr std::array<const char*, 11> expectedKeys{
            "v", "product_id", "session_id", "license_id", "device_id",
            "pid", "nonce", "iat", "exp", "diag_until", "diag_level"
        };
        size_t keyIndex = 0;
        for (auto it = value.begin(); it != value.end(); ++it, ++keyIndex) {
            if (it.key() != expectedKeys[keyIndex])
                return Failure(TicketVerifyFailure::InvalidJson, "Ticket field order is invalid");
        }
        for (const char* key : {"product_id", "session_id", "license_id", "device_id", "nonce"}) {
            if (!value[key].is_string() || value[key].get_ref<const std::string&>().empty())
                return Failure(TicketVerifyFailure::InvalidJson, "Ticket string field is invalid");
        }

        const std::string productId = value["product_id"].get<std::string>();
        if (!IsProductId(productId) || productId != expectedProductId)
            return Failure(TicketVerifyFailure::InvalidProduct, "Ticket product mismatch");

        int64_t pid = 0;
        int64_t issuedAt = 0;
        int64_t expiresAt = 0;
        if (!ReadInt64(value["pid"], pid) || pid <= 0 ||
            pid > std::numeric_limits<uint32_t>::max() ||
            static_cast<uint32_t>(pid) != expectedPid) {
            return Failure(TicketVerifyFailure::InvalidProcess, "Ticket PID mismatch");
        }
        if (value["device_id"].get<std::string>() != expectedDeviceId)
            return Failure(TicketVerifyFailure::InvalidDevice, "Ticket device mismatch");
        if (value["nonce"].get<std::string>() != expectedNonce)
            return Failure(TicketVerifyFailure::InvalidNonce, "Ticket nonce mismatch");
        if (!ReadInt64(value["iat"], issuedAt) || !ReadInt64(value["exp"], expiresAt) ||
            issuedAt <= 0 || expiresAt <= issuedAt || issuedAt > nowUnixSeconds + 60)
            return Failure(TicketVerifyFailure::InvalidTime, "Ticket time is invalid");
        if (expiresAt <= nowUnixSeconds)
            return Failure(TicketVerifyFailure::Expired, "Ticket expired");

        int64_t diagnosticUntil = 0;
        int64_t diagnosticLevel = 0;
        if (version == 3 &&
            (!ReadInt64(value["diag_until"], diagnosticUntil) || diagnosticUntil < 0 ||
             !ReadInt64(value["diag_level"], diagnosticLevel) || diagnosticLevel < 0 ||
             diagnosticLevel > 3)) {
            return Failure(TicketVerifyFailure::InvalidJson, "Ticket diagnostics are invalid");
        }

        TicketVerifyResult result;
        result.valid = true;
        result.ticket.version = static_cast<uint8_t>(version);
        result.ticket.productId = productId;
        result.ticket.sessionId = value["session_id"].get<std::string>();
        result.ticket.licenseId = value["license_id"].get<std::string>();
        result.ticket.deviceId = value["device_id"].get<std::string>();
        result.ticket.nonce = value["nonce"].get<std::string>();
        result.ticket.pid = static_cast<uint32_t>(pid);
        result.ticket.issuedAt = issuedAt;
        result.ticket.expiresAt = expiresAt;
        result.ticket.diagnosticUntil = diagnosticUntil;
        result.ticket.diagnosticLevel = static_cast<uint8_t>(diagnosticLevel);
        std::vector<uint8_t> layoutSeedInput;
        layoutSeedInput.reserve(payloadBytes.size() + signature.size());
        layoutSeedInput.insert(layoutSeedInput.end(), payloadBytes.begin(), payloadBytes.end());
        layoutSeedInput.insert(layoutSeedInput.end(), signature.begin(), signature.end());
        std::array<uint8_t, 64> fullLayoutSeed{};
        crypto_blake2b(fullLayoutSeed.data(), fullLayoutSeed.size(),
            layoutSeedInput.data(), layoutSeedInput.size());
        std::copy_n(fullLayoutSeed.begin(), result.ticket.layoutKeySeed.size(),
            result.ticket.layoutKeySeed.begin());
        crypto_wipe(fullLayoutSeed.data(), fullLayoutSeed.size());
        crypto_wipe(layoutSeedInput.data(), layoutSeedInput.size());
        return result;
    }
    catch (const nlohmann::json::exception&) {
        return Failure(TicketVerifyFailure::InvalidJson, "Ticket JSON is invalid");
    }
}

const char* TicketVerifyFailureText(TicketVerifyFailure failure)
{
    switch (failure) {
    case TicketVerifyFailure::None: return "none";
    case TicketVerifyFailure::InvalidEncoding: return "invalid encoding";
    case TicketVerifyFailure::InvalidSignature: return "invalid signature";
    case TicketVerifyFailure::InvalidJson: return "invalid JSON";
    case TicketVerifyFailure::InvalidVersion: return "invalid version";
    case TicketVerifyFailure::InvalidProduct: return "product mismatch";
    case TicketVerifyFailure::InvalidProcess: return "process mismatch";
    case TicketVerifyFailure::InvalidDevice: return "device mismatch";
    case TicketVerifyFailure::InvalidNonce: return "nonce mismatch";
    case TicketVerifyFailure::InvalidTime: return "invalid time";
    case TicketVerifyFailure::Expired: return "expired";
    }
    return "unknown";
}

} // namespace xc::auth
