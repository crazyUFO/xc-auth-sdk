#include "xc_auth/TicketVerifier.h"
#include "xc_auth/AuthorizationPolicy.h"
#include "xc_auth/LeaseTracker.h"
#include "xc_auth/LayoutEnvelope.h"
#include "xc_auth/Nonce.h"
#include "xc_auth/PipeClient.h"
#include "monocypher-ed25519.h"
#include <nlohmann/json.hpp>

#include <array>
#include <cassert>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>

namespace {

std::string Base64Url(const uint8_t* data, size_t size)
{
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string result;
    for (size_t i = 0; i < size; i += 3) {
        const uint32_t a = data[i];
        const uint32_t b = i + 1 < size ? data[i + 1] : 0;
        const uint32_t c = i + 2 < size ? data[i + 2] : 0;
        const uint32_t value = (a << 16) | (b << 8) | c;
        result.push_back(alphabet[(value >> 18) & 63]);
        result.push_back(alphabet[(value >> 12) & 63]);
        if (i + 1 < size) result.push_back(alphabet[(value >> 6) & 63]);
        if (i + 2 < size) result.push_back(alphabet[value & 63]);
    }
    return result;
}

std::string Sign(const std::string& payload, const uint8_t secretKey[64])
{
    uint8_t signature[64]{};
    crypto_ed25519_sign(signature, secretKey,
        reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
    return Base64Url(signature, sizeof(signature));
}

struct SignedFixture {
    std::string payload;
    std::string signature;
};

SignedFixture MakeFixture(const std::string& json, const uint8_t secretKey[64])
{
    return {
        Base64Url(reinterpret_cast<const uint8_t*>(json.data()), json.size()),
        Sign(json, secretKey),
    };
}

} // namespace

int main()
{
    static_assert(xc::auth::policy::IsTicketLifetimeAllowed(1000, 1600));
    static_assert(!xc::auth::policy::IsTicketLifetimeAllowed(1000, 1601));
    static_assert(xc::auth::policy::RefreshIntervalMs(600) == 360'000);
    const std::string nonceA = xc::auth::GenerateNonce();
    const std::string nonceB = xc::auth::GenerateNonce();
    assert(nonceA.size() == 43 && nonceB.size() == 43 && nonceA != nonceB);

    std::array<uint8_t, 32> seed{};
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i + 1);
    uint8_t secretKey[64]{};
    std::array<uint8_t, 32> publicKey{};
    crypto_ed25519_key_pair(secretKey, publicKey.data(), seed.data());
    xc::auth::TicketVerifier verifier(publicKey);

    const std::string v2 =
        R"({"v":2,"product_id":"xc","session_id":"session","license_id":"license","device_id":"device","pid":1234,"nonce":"nonce","iat":1000,"exp":1600})";
    const auto signedV2 = MakeFixture(v2, secretKey);
    const std::string vectorPayload =
        "eyJ2IjoyLCJwcm9kdWN0X2lkIjoieGMiLCJzZXNzaW9uX2lkIjoic2Vzc2lvbiIsImxpY2Vuc2VfaWQiOiJsaWNlbnNlIiwiZGV2aWNlX2lkIjoiZGV2aWNlIiwicGlkIjoxMjM0LCJub25jZSI6Im5vbmNlIiwiaWF0IjoxMDAwLCJleHAiOjE2MDB9";
    const std::string vectorSignature =
        "1NZnKJcKIeGGyPY0mHkDkXd4-m-YDZLSLbPMO6KownwQexoctm4LlW7sv2LugBw7oz2YrrRw4TqJDC1CISEpDA";
    assert(signedV2.payload == vectorPayload);
    assert(signedV2.signature == vectorSignature);
    auto result = verifier.Verify(signedV2.payload, signedV2.signature,
        "xc", 1234, "device", "nonce", 1200);
    assert(result.valid);
    bool hasLayoutSeed = false;
    for (const auto value : result.ticket.layoutKeySeed) hasLayoutSeed = hasLayoutSeed || value != 0;
    assert(hasLayoutSeed);
    assert(result.ticket.productId == "xc");
    assert(result.ticket.expiresAt == 1600);
    assert(result.ticket.version == 2);
    assert(result.ticket.diagnosticUntil == 0);
    assert(result.ticket.diagnosticLevel == 0);

    const std::string v3 =
        R"({"v":3,"product_id":"ty","session_id":"session","license_id":"license","device_id":"device","pid":1234,"nonce":"nonce","iat":1000,"exp":1600,"diag_until":1500,"diag_level":3})";
    const auto signedV3 = MakeFixture(v3, secretKey);
    auto v3Result = verifier.Verify(signedV3.payload, signedV3.signature,
        "ty", 1234, "device", "nonce", 1200);
    assert(v3Result.valid);
    assert(v3Result.ticket.version == 3);
    assert(v3Result.ticket.diagnosticUntil == 1500);
    assert(v3Result.ticket.diagnosticLevel == 3);

    xc::auth::LeaseTracker lease;
    assert(lease.Accept(result.ticket, 10'000));
    assert(lease.Valid(1200, 10'001, true));
    assert(!lease.Valid(1200, 10'001, false));
    assert(!lease.RefreshDue(369'999));
    assert(lease.RefreshDue(370'000));
    auto changedSession = result.ticket;
    changedSession.sessionId = "other-session";
    assert(!lease.Accept(changedSession, 20'000));
    lease.Invalidate();
    assert(!lease.Snapshot().authorized);

    xc::auth::PipeClient idlePipe;
    assert(idlePipe.Start(L"\\\\.\\pipe\\xc-auth-sdk-no-server", {}, {}, {}));
    idlePipe.Stop();
    assert(idlePipe.WorkerStopped());

    result = verifier.Verify(signedV2.payload, signedV2.signature,
        "ty", 1234, "device", "nonce", 1200);
    assert(!result.valid && result.failure == xc::auth::TicketVerifyFailure::InvalidProduct);
    result = verifier.Verify(signedV2.payload, signedV2.signature,
        "xc", 9999, "device", "nonce", 1200);
    assert(!result.valid && result.failure == xc::auth::TicketVerifyFailure::InvalidProcess);
    result = verifier.Verify(signedV2.payload, signedV2.signature,
        "xc", 1234, "other", "nonce", 1200);
    assert(!result.valid && result.failure == xc::auth::TicketVerifyFailure::InvalidDevice);
    result = verifier.Verify(signedV2.payload, signedV2.signature,
        "xc", 1234, "device", "other", 1200);
    assert(!result.valid && result.failure == xc::auth::TicketVerifyFailure::InvalidNonce);
    result = verifier.Verify(signedV2.payload, signedV2.signature,
        "xc", 1234, "device", "nonce", 1600);
    assert(!result.valid && result.failure == xc::auth::TicketVerifyFailure::Expired);

    const std::string v1 =
        R"({"v":1,"product_id":"xc","session_id":"session","license_id":"license","device_id":"device","pid":1234,"nonce":"nonce","iat":1000,"exp":1600})";
    const auto signedV1 = MakeFixture(v1, secretKey);
    result = verifier.Verify(signedV1.payload, signedV1.signature,
        "xc", 1234, "device", "nonce", 1200);
    assert(!result.valid && result.failure == xc::auth::TicketVerifyFailure::InvalidVersion);

    const std::string reordered =
        R"({"product_id":"xc","v":2,"session_id":"session","license_id":"license","device_id":"device","pid":1234,"nonce":"nonce","iat":1000,"exp":1600})";
    const auto signedReordered = MakeFixture(reordered, secretKey);
    result = verifier.Verify(signedReordered.payload, signedReordered.signature,
        "xc", 1234, "device", "nonce", 1200);
    assert(!result.valid && result.failure == xc::auth::TicketVerifyFailure::InvalidJson);

    std::string damagedSignature = signedV2.signature;
    damagedSignature[0] = damagedSignature[0] == 'A' ? 'B' : 'A';
    result = verifier.Verify(signedV2.payload, damagedSignature,
        "xc", 1234, "device", "nonce", 1200);
    assert(!result.valid && result.failure == xc::auth::TicketVerifyFailure::InvalidSignature);

    std::ifstream layoutVectorFile(XC_AUTH_TEST_VECTOR_DIR "/layout-envelope-v1.json");
    assert(layoutVectorFile.good());
    nlohmann::ordered_json layoutVector;
    layoutVectorFile >> layoutVector;
    const auto& vectorTicket = layoutVector.at("ticket");
    const auto layoutTicketResult = verifier.Verify(
        vectorTicket.at("payload").get<std::string>(),
        vectorTicket.at("signature").get<std::string>(),
        "ty", 1234, "device", "nonce", 1200);
    assert(layoutTicketResult.valid);
    const std::string layoutEnvelope = layoutVector.at("envelope").dump();
    const auto decodedLayout = xc::auth::DecodeLayoutEnvelope(
        layoutEnvelope, layoutTicketResult.ticket, "ty", "test-fingerprint", 1);
    assert(decodedLayout.valid);
    assert(decodedLayout.layout.layoutRevision == 3);
    assert(decodedLayout.layout.canonicalJson.find("\"10\":20") != std::string::npos);
    auto tamperedEnvelope = layoutEnvelope;
    const std::string vectorTag = layoutVector.at("envelope").at("tag").get<std::string>();
    const auto tagPosition = tamperedEnvelope.find(vectorTag);
    assert(tagPosition != std::string::npos);
    tamperedEnvelope[tagPosition] = tamperedEnvelope[tagPosition] == 'A' ? 'B' : 'A';
    const auto tamperedResult = xc::auth::DecodeLayoutEnvelope(
        tamperedEnvelope, layoutTicketResult.ticket, "ty", "test-fingerprint", 1);
    assert(!tamperedResult.valid &&
        tamperedResult.failure == xc::auth::LayoutDecodeFailure::AuthenticationFailed);

    std::cout << "TicketVerifierTests passed\n";
    return 0;
}
