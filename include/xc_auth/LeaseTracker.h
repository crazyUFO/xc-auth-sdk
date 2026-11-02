#pragma once

#include "xc_auth/TicketVerifier.h"

#include <cstdint>
#include <mutex>
#include <string>

namespace xc::auth {

struct LeaseSnapshot {
    bool authorized = false;
    std::string productId;
    std::string sessionId;
    int64_t expiresAt = 0;
    uint64_t hardDeadlineTickMs = 0;
    uint64_t nextRefreshTickMs = 0;
};

class LeaseTracker final {
public:
    bool Accept(const VerifiedTicket& ticket, uint64_t nowTickMs);
    void Invalidate();
    bool Valid(int64_t nowUnixSeconds, uint64_t nowTickMs, bool connected) const;
    bool RefreshDue(uint64_t nowTickMs) const;
    LeaseSnapshot Snapshot() const;

private:
    mutable std::mutex mutex_;
    LeaseSnapshot snapshot_;
};

} // namespace xc::auth
