#pragma once

#include "xc_auth/TicketVerifier.h"

#include <cstdint>
#include <string>

namespace xc::auth {

enum class LayoutDecodeFailure : uint8_t {
    None,
    InvalidEnvelope,
    MetadataMismatch,
    InvalidEncoding,
    AuthenticationFailed,
    InvalidPlaintext,
    UnsupportedPlatform,
};

struct DecodedLayout {
    std::string productId;
    std::string targetArch;
    std::string gameFingerprint;
    uint32_t schemaVersion = 0;
    uint32_t layoutRevision = 0;
    std::string canonicalJson;
};

struct LayoutDecodeResult {
    bool valid = false;
    LayoutDecodeFailure failure = LayoutDecodeFailure::None;
    std::string detail;
    DecodedLayout layout;
};

LayoutDecodeResult DecodeLayoutEnvelope(
    const std::string& envelopeJson,
    const VerifiedTicket& verifiedTicket,
    const std::string& expectedProductId,
    const std::string& expectedGameFingerprint,
    uint32_t expectedSchemaVersion);

const char* LayoutDecodeFailureText(LayoutDecodeFailure failure);

} // namespace xc::auth
