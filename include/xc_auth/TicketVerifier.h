#pragma once

#include <array>
#include <cstdint>
#include <string>

namespace xc::auth {

enum class TicketVerifyFailure : uint8_t {
    None,
    InvalidEncoding,
    InvalidSignature,
    InvalidJson,
    InvalidVersion,
    InvalidProduct,
    InvalidProcess,
    InvalidDevice,
    InvalidNonce,
    InvalidTime,
    Expired,
};

struct VerifiedTicket {
    uint8_t version = 0;
    std::string productId;
    std::string sessionId;
    std::string licenseId;
    std::string deviceId;
    std::string nonce;
    uint32_t pid = 0;
    int64_t issuedAt = 0;
    int64_t expiresAt = 0;
    int64_t diagnosticUntil = 0;
    uint8_t diagnosticLevel = 0;
    // Session-bound material for the separately delivered runtime layout.
    // Populated only after the Ticket V2 signature and all bindings pass.
    std::array<uint8_t, 32> layoutKeySeed{};
};

struct TicketVerifyResult {
    bool valid = false;
    TicketVerifyFailure failure = TicketVerifyFailure::None;
    std::string detail;
    VerifiedTicket ticket;
};

class TicketVerifier final {
public:
    explicit TicketVerifier(const std::array<uint8_t, 32>& publicKey);

    TicketVerifyResult Verify(
        const std::string& payloadBase64Url,
        const std::string& signatureBase64Url,
        const std::string& expectedProductId,
        uint32_t expectedPid,
        const std::string& expectedDeviceId,
        const std::string& expectedNonce,
        int64_t nowUnixSeconds) const;

private:
    std::array<uint8_t, 32> publicKey_{};
};

const char* TicketVerifyFailureText(TicketVerifyFailure failure);

} // namespace xc::auth
