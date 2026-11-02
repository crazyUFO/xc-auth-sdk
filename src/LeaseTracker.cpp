#include "xc_auth/LeaseTracker.h"
#include "xc_auth/AuthorizationPolicy.h"

#include <algorithm>

namespace xc::auth {

bool LeaseTracker::Accept(const VerifiedTicket& ticket, uint64_t nowTickMs)
{
    if (!policy::IsTicketLifetimeAllowed(ticket.issuedAt, ticket.expiresAt) ||
        ticket.productId.empty() || ticket.sessionId.empty()) {
        return false;
    }
    const int64_t lifetime = ticket.expiresAt - ticket.issuedAt;
    std::lock_guard<std::mutex> lock(mutex_);
    if (snapshot_.authorized && snapshot_.sessionId != ticket.sessionId) return false;
    snapshot_.authorized = true;
    snapshot_.productId = ticket.productId;
    snapshot_.sessionId = ticket.sessionId;
    snapshot_.expiresAt = ticket.expiresAt;
    snapshot_.hardDeadlineTickMs = nowTickMs +
        static_cast<uint64_t>(std::clamp<int64_t>(lifetime, 1,
            policy::MaximumTicketLifetimeSeconds)) * 1000;
    snapshot_.nextRefreshTickMs = nowTickMs + policy::RefreshIntervalMs(lifetime);
    return true;
}

void LeaseTracker::Invalidate()
{
    std::lock_guard<std::mutex> lock(mutex_);
    snapshot_ = {};
}

bool LeaseTracker::Valid(int64_t nowUnixSeconds, uint64_t nowTickMs, bool connected) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return connected && snapshot_.authorized && snapshot_.expiresAt > nowUnixSeconds &&
        snapshot_.hardDeadlineTickMs > nowTickMs;
}

bool LeaseTracker::RefreshDue(uint64_t nowTickMs) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return snapshot_.authorized && snapshot_.nextRefreshTickMs > 0 &&
        nowTickMs >= snapshot_.nextRefreshTickMs;
}

LeaseSnapshot LeaseTracker::Snapshot() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return snapshot_;
}

} // namespace xc::auth
