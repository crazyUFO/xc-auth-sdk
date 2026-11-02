#include "xc_auth/Nonce.h"

#include <Windows.h>
#include <bcrypt.h>
#include <array>
#include <cstdint>

#pragma comment(lib, "bcrypt.lib")

namespace xc::auth {
namespace {

std::string Base64Url(const uint8_t* data, size_t size)
{
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string result;
    result.reserve((size * 4 + 2) / 3);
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

} // namespace

std::string GenerateNonce()
{
    std::array<uint8_t, 32> bytes{};
    if (BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        return {};
    }
    return Base64Url(bytes.data(), bytes.size());
}

} // namespace xc::auth
