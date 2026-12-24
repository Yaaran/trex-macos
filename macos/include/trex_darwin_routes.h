#pragma once

#include <atomic>
#include <memory>
#include <rte_mbuf.h>
#include "trex_defs.h"

// One immutable forwarding table per TRex TX port. The control plane
// publishes complete snapshots; workers never call BIRD or the host stack.
class TrexTxRoutes {
    struct Table;
    std::shared_ptr<const Table> m_table;
    std::atomic<bool> m_active{false};
    bool apply(rte_mbuf *&packet) const;

public:
    void replace(const Json::Value &routes);
    void clear();
    Json::Value status() const;

    // On failure the caller still owns the packet.
    inline bool steer(rte_mbuf *&packet) const {
        return !m_active.load(std::memory_order_acquire) || apply(packet);
    }
};

extern TrexTxRoutes trex_tx_routes[TREX_MAX_PORTS];
