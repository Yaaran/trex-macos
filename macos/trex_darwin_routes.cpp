#include "trex_darwin_routes.h"

#include <arpa/inet.h>
#include <algorithm>
#include <stdexcept>
#include <rte_ether.h>

TrexTxRoutes trex_tx_routes[TREX_MAX_PORTS];

struct TrexTxRoutes::Table {
    // Separate IPv4 and IPv6 roots. A node can have both an exact match
    // and more specific children, including a default route at either root.
    struct Node {
        int child[2] = {-1, -1};
        int action = -1;
    };
    std::vector<Node> nodes{2};
    std::vector<rte_ether_addr> macs;
    Json::Value routes{Json::arrayValue};

    static int bit(const uint8_t *addr, unsigned i) {
        return (addr[i / 8] >> (7 - i % 8)) & 1;
    }

    void add(const Json::Value &row) {
        if (!row.isObject() || !row["network"].isString() || !row["length"].isUInt() ||
            !row["mac"].isString()) {
            throw std::invalid_argument("Expected network, length and mac for each route");
        }
        const auto network = row["network"].asString();
        const auto mac = row["mac"].asString();
        const unsigned length = row["length"].asUInt();
        uint8_t addr[16];
        const bool v6 = network.find(':') != std::string::npos;
        const unsigned bits = v6 ? 128 : 32;
        if (network.find('\0') != std::string::npos || length > bits ||
            inet_pton(v6 ? AF_INET6 : AF_INET, network.c_str(), addr) != 1) {
            throw std::invalid_argument("Invalid TX prefix: " + network);
        }
        for (unsigned i = length; i < bits; ++i) {
            if (bit(addr, i)) {
                throw std::invalid_argument("Host bits set in TX prefix: " + network);
            }
        }
        rte_ether_addr next;
        if (mac.size() != 17 || mac.find('\0') != std::string::npos ||
            rte_ether_unformat_addr(mac.c_str(), &next) || !rte_is_valid_assigned_ether_addr(&next)) {
            throw std::invalid_argument("Invalid unicast next-hop MAC: " + mac);
        }
        int node = v6 ? 1 : 0;
        for (unsigned i = 0; i < length; ++i) {
            int side = bit(addr, i);
            if (nodes[node].child[side] == -1) {
                nodes[node].child[side] = nodes.size();
                nodes.emplace_back();
            }
            node = nodes[node].child[side];
        }
        if (nodes[node].action != -1) {
            throw std::invalid_argument("Duplicate TX prefix: " + network);
        }
        nodes[node].action = macs.size();
        macs.push_back(next);
        routes.append(row);
    }

    const rte_ether_addr *lookup(const uint8_t *addr, bool v6) const {
        int node = v6 ? 1 : 0;
        int action = nodes[node].action;
        for (unsigned i = 0; i < (v6 ? 128u : 32u); ++i) {
            node = nodes[node].child[bit(addr, i)];
            if (node == -1) break;
            if (nodes[node].action != -1) action = nodes[node].action;
        }
        return action == -1 ? nullptr : &macs[action];
    }
};

void TrexTxRoutes::clear() {
    m_active.store(false, std::memory_order_release);
    std::atomic_store(&m_table, std::shared_ptr<const Table>());
}

void TrexTxRoutes::replace(const Json::Value &routes) {
    if (routes.empty()) {
        clear();
        return;
    }
    auto table = std::make_shared<Table>();
    for (const auto &route : routes) table->add(route);
    std::atomic_store(&m_table, std::shared_ptr<const Table>(std::move(table)));
    m_active.store(true, std::memory_order_release);
}

Json::Value TrexTxRoutes::status() const {
    auto table = std::atomic_load(&m_table);
    return table ? table->routes : Json::Value(Json::arrayValue);
}

bool TrexTxRoutes::apply(rte_mbuf *&packet) const {
    auto table = std::atomic_load(&m_table);
    if (!table) return true;
    // Ethernet, optional VLAN/QinQ and an IPv6 header, possibly segmented.
    uint8_t scratch[14 + 8 + 40];
    const unsigned len = std::min<unsigned>(sizeof(scratch), rte_pktmbuf_pkt_len(packet));
    const auto *p = static_cast<const uint8_t *>(rte_pktmbuf_read(packet, 0, len, scratch));
    if (!p || len < 14 || (p[0] & 1)) return true;
    unsigned l3 = 14;
    unsigned type = p[12] * 256 + p[13];
    while (type == 0x8100 || type == 0x88a8 || type == 0x9100) {
        if (l3 + 4 > len) return true;
        type = p[l3 + 2] * 256 + p[l3 + 3];
        l3 += 4;
    }
    const bool v6 = type == RTE_ETHER_TYPE_IPV6;
    if ((!v6 && type != RTE_ETHER_TYPE_IPV4) || len < l3 + (v6 ? 40 : 20) ||
        (p[l3] >> 4) != (v6 ? 6 : 4)) return true;
    const auto *next = table->lookup(p + l3 + (v6 ? 24 : 16), v6);
    if (!next || !memcmp(p, next->addr_bytes, RTE_ETHER_ADDR_LEN)) return true;
    // STL recycles cached packets. Never edit the template or an indirect
    // segment, even if an update occurs halfway through the same burst.
    if (!RTE_MBUF_DIRECT(packet) || rte_mbuf_refcnt_read(packet) != 1 ||
        rte_pktmbuf_data_len(packet) < RTE_ETHER_ADDR_LEN) {
        auto *copy = rte_pktmbuf_copy(packet, packet->pool, 0, UINT32_MAX);
        if (!copy) return false;
        rte_pktmbuf_free(packet);
        packet = copy;
    }
    memcpy(rte_pktmbuf_mtod(packet, void *), next->addr_bytes, RTE_ETHER_ADDR_LEN);
    return true;
}
