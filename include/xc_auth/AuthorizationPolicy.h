#pragma once

#include <cstdint>

namespace xc::auth::policy {

inline constexpr int64_t MaximumTicketLifetimeSeconds = 600;
inline constexpr uint64_t PreferredRefreshIntervalMs = 360'000;
inline constexpr uint64_t RefreshPercent = 60;
inline constexpr uint64_t RefreshRetryIntervalMs = 30'000;
inline constexpr uint64_t RefreshResponseTimeoutMs = 10'000;
inline constexpr uint32_t InitialAuthorizationTimeoutMs = 5'000;
inline constexpr uint32_t MonitorIntervalMs = 100;

constexpr bool IsTicketLifetimeAllowed(int64_t issuedAt, int64_t expiresAt)
{
    return issuedAt > 0 && expiresAt > issuedAt &&
        expiresAt - issuedAt <= MaximumTicketLifetimeSeconds;
}

constexpr uint64_t RefreshIntervalMs(int64_t lifetimeSeconds)
{
    if (lifetimeSeconds <= 0) return 1'000;
    const uint64_t proportional = static_cast<uint64_t>(lifetimeSeconds) *
        1'000 * RefreshPercent / 100;
    return proportional < PreferredRefreshIntervalMs
        ? proportional : PreferredRefreshIntervalMs;
}

} // namespace xc::auth::policy
