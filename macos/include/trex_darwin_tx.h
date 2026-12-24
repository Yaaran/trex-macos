#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>
#include <rte_common.h>

// The PMD counts accepted frames. Record short calls before the caller retries
// or frees the remaining packets. The control thread can sample during traffic.
class DarwinTxStats {
    struct Queue {
        std::atomic<uint64_t> short_bursts{0};
        std::atomic<uint64_t> zero_bursts{0};
        std::atomic<uint64_t> unsent_attempts{0};
        std::atomic<uint64_t> retry_bursts{0};
        std::atomic<uint64_t> worker_drops{0};
        // Keep different workers' writes off the same cache line even
        // when the C++14 allocator only provides natural alignment.
        char separation[RTE_CACHE_LINE_SIZE];
    };
    std::vector<Queue> queues;

public:
    void configure(uint16_t count) {
        queues = std::vector<Queue>(count);
    }

    void record(uint16_t queue, uint16_t requested, uint16_t accepted) {
        if (accepted >= requested || queue >= queues.size())
            return;
        auto &q = queues[queue];
        q.short_bursts.fetch_add(1, std::memory_order_relaxed);
        if (accepted == 0)
            q.zero_bursts.fetch_add(1, std::memory_order_relaxed);
        q.unsent_attempts.fetch_add(requested - accepted, std::memory_order_relaxed);
    }

    void retry(uint16_t queue) {
        if (queue < queues.size())
            queues[queue].retry_bursts.fetch_add(1, std::memory_order_relaxed);
    }

    void drop(uint16_t queue, uint16_t packets) {
        if (queue < queues.size())
            queues[queue].worker_drops.fetch_add(packets, std::memory_order_relaxed);
    }

    void append(std::vector<std::string> &names) const {
        for (size_t i = 0; i < queues.size(); ++i) {
            const auto prefix = "trex_tx_q" + std::to_string(i) + "_";
            names.push_back(prefix + "short_bursts");
            names.push_back(prefix + "zero_bursts");
            names.push_back(prefix + "unsent_attempts");
            names.push_back(prefix + "retry_bursts");
            names.push_back(prefix + "worker_drops");
        }
    }

    void append(std::vector<uint64_t> &values) const {
        for (const auto &q : queues) {
            values.push_back(q.short_bursts.load(std::memory_order_relaxed));
            values.push_back(q.zero_bursts.load(std::memory_order_relaxed));
            values.push_back(q.unsent_attempts.load(std::memory_order_relaxed));
            values.push_back(q.retry_bursts.load(std::memory_order_relaxed));
            values.push_back(q.worker_drops.load(std::memory_order_relaxed));
        }
    }
};
