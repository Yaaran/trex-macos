#pragma once

#include <algorithm>
#include <cstring>
#include <vector>
#include <rte_ethdev.h>
#include <rte_flow.h>
#include "trex_rss.h"

// Darwin keeps one RX queue per worker. Queue zero is a worker too; the
// upstream hardware filter mode reserves an extra queue for the RX core.
struct DarwinAstfRss {
    static constexpr uint64_t types = RTE_ETH_RSS_NONFRAG_IPV4_TCP |
                                      RTE_ETH_RSS_NONFRAG_IPV4_UDP |
                                      RTE_ETH_RSS_NONFRAG_IPV6_TCP |
                                      RTE_ETH_RSS_NONFRAG_IPV6_UDP;
    const uint8_t *key = nullptr;
    rte_eth_hash_function algorithm = RTE_ETH_HASH_FUNCTION_DEFAULT;
    uint8_t key_size = 0;
    uint16_t size = 0;
    uint16_t workers = 0;

    bool select(const rte_eth_dev_info &info, uint16_t port, uint16_t queues, bool software) {
        *this = {};
        if (software || queues < 2 || queues > info.max_rx_queues ||
            queues > info.reta_size || (info.reta_size & (info.reta_size - 1)) ||
            info.hash_key_size < 40 || info.hash_key_size > sizeof(client_rss_key) ||
            (info.flow_type_rss_offloads & types) != types)
            return false;
        // mlx5 reports only DEFAULT for port-wide RSS. If a PMD exposes
        // algorithm selection, request Toeplitz and check it on readback.
        if (info.rss_algo_capa & RTE_ETH_HASH_ALGO_CAPA_MASK(TOEPLITZ))
            algorithm = RTE_ETH_HASH_FUNCTION_TOEPLITZ;
        else if (info.rss_algo_capa != RTE_ETH_HASH_ALGO_CAPA_MASK(DEFAULT))
            return false;
        key = port % 2 ? server_rss_key : client_rss_key;
        key_size = info.hash_key_size;
        size = info.reta_size;
        workers = queues;
        return true;
    }

    // ASTF aligns eight bits of the client port. Repeat those buckets on
    // larger tables: i % workers alone is wrong for e.g. 3 queues and 512 entries.
    uint8_t mask() const { return size ? std::min<unsigned>(size, 256) - 1 : 0; }
    uint16_t queue(unsigned i) const { return (i & mask()) % workers; }

    using Table = std::vector<rte_eth_rss_reta_entry64>;
    Table table(bool populate) const {
        Table entries((size + RTE_ETH_RETA_GROUP_SIZE - 1) / RTE_ETH_RETA_GROUP_SIZE);
        for (unsigned i = 0; i < size; ++i) {
            auto &group = entries[i / RTE_ETH_RETA_GROUP_SIZE];
            unsigned bit = i % RTE_ETH_RETA_GROUP_SIZE;
            group.mask |= UINT64_C(1) << bit;
            group.reta[bit] = populate ? queue(i) : UINT16_MAX;
        }
        return entries;
    }

    bool matches(const rte_eth_rss_conf &rss, const Table &entries) const {
        if (!key || !rss.rss_key || rss.rss_key_len != key_size ||
            (rss.algorithm != algorithm && rss.algorithm != RTE_ETH_HASH_FUNCTION_TOEPLITZ) ||
            rss.rss_hf != types || std::memcmp(key, rss.rss_key, key_size) ||
            entries.size() * RTE_ETH_RETA_GROUP_SIZE < size)
            return false;
        for (unsigned i = 0; i < size; ++i)
            if (entries[i / RTE_ETH_RETA_GROUP_SIZE].reta[i % RTE_ETH_RETA_GROUP_SIZE] != queue(i))
                return false;
        return true;
    }

    // Install before starting RX, so a rejected update cannot tear down
    // live PMD rules. Verify the actual configuration after device start.
    int install(uint16_t dev) const {
        auto entries = table(true);
        return rte_eth_dev_rss_reta_update(dev, entries.data(), size);
    }

    bool verify(uint16_t dev) const {
        rte_eth_dev_info info = {};
        if (!key || rte_eth_dev_info_get(dev, &info) ||
            info.reta_size != size || info.hash_key_size != key_size)
            return false;
        uint8_t actual[sizeof(client_rss_key)];
        // Some PMDs leave the input length unchanged. Supply the advertised
        // size and ensure an unwritten byte cannot match the expected key.
        for (unsigned i = 0; i < key_size; ++i)
            actual[i] = ~key[i];
        rte_eth_rss_conf rss = {};
        rss.rss_key = actual;
        rss.rss_key_len = key_size;
        auto entries = table(false);
        return !rte_eth_dev_rss_hash_conf_get(dev, &rss) &&
               !rte_eth_dev_rss_reta_query(dev, entries.data(), size) && matches(rss, entries);
    }
};

// In isolated mode mlx5 does not install its default RSS rules. Put the
// key and queue mapping directly on the exact-destination ingress rule.
// The same match is used for every fallback, including single-queue RX.
struct DarwinMacFlow {
    rte_flow_attr attr = {};
    rte_flow_item_eth eth, mask;
    rte_flow_item pattern[2] = {};
    rte_flow_action actions[2] = {};
    rte_flow_action_queue first = {};
    rte_flow_action_rss rss = {};
    std::vector<uint16_t> queues;

    explicit DarwinMacFlow(const uint8_t *mac) {
        attr.ingress = 1;
        // mlx5 compares the entire item, including padding around the VLAN
        // bitfields that C++ aggregate initialization can leave untouched.
        std::memset(&eth, 0, sizeof(eth));
        std::memset(&mask, 0, sizeof(mask));
        std::memcpy(eth.hdr.dst_addr.addr_bytes, mac, RTE_ETHER_ADDR_LEN);
        std::memset(mask.hdr.dst_addr.addr_bytes, 0xff, RTE_ETHER_ADDR_LEN);
        pattern[0].type = RTE_FLOW_ITEM_TYPE_ETH;
        pattern[0].spec = &eth;
        pattern[0].mask = &mask;
        pattern[1].type = RTE_FLOW_ITEM_TYPE_END;
        actions[0] = {RTE_FLOW_ACTION_TYPE_QUEUE, &first};
        actions[1].type = RTE_FLOW_ACTION_TYPE_END;
    }

    DarwinMacFlow(const DarwinMacFlow &) = delete;
    DarwinMacFlow &operator=(const DarwinMacFlow &) = delete;

    void distribute(uint16_t workers, const DarwinAstfRss &plan) {
        if (workers == 1) {
            actions[0] = {RTE_FLOW_ACTION_TYPE_QUEUE, &first};
            return;
        }
        rss = {};
        // With only an Ethernet match, mlx5 needs explicit protocols to
        // expand the rule. An unspecified type can send all traffic to
        // queue zero even when the PMD accepts a multi-queue RSS action.
        rss.types = DarwinAstfRss::types;
        if (plan.key) {
            rss.func = RTE_ETH_HASH_FUNCTION_TOEPLITZ;
            rss.key = plan.key;
            rss.key_len = plan.key_size;
            queues.resize(plan.mask() + 1);
            for (unsigned i = 0; i < queues.size(); ++i)
                queues[i] = plan.queue(i);
        } else {
            queues.resize(workers);
            for (unsigned i = 0; i < workers; ++i)
                queues[i] = i;
        }
        rss.queue = queues.data();
        rss.queue_num = queues.size();
        actions[0] = {RTE_FLOW_ACTION_TYPE_RSS, &rss};
    }

    rte_flow *install(uint16_t dev) const {
        rte_flow_error error = {};
        rte_flow *flow = nullptr;
        if (!rte_flow_validate(dev, &attr, pattern, actions, &error))
            flow = rte_flow_create(dev, &attr, pattern, actions, &error);
        if (!flow)
            fprintf(stderr, "Device %u: isolated %s rule refused (%d): %s\n", dev,
                    actions[0].type == RTE_FLOW_ACTION_TYPE_RSS ? "RSS" : "queue",
                    rte_errno, error.message ? error.message : "unknown flow error");
        return flow;
    }
};
