#pragma once

#include <string>

namespace xc::auth {

// Returns a 32-byte CSPRNG nonce encoded as unpadded base64url.
std::string GenerateNonce();

} // namespace xc::auth
