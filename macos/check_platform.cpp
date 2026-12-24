// Check the Darwin platform without enumerating PCI devices or opening physical ports.
#include <rte_os.h>
#include <rte_bus_vdev.h>
#include "trex_darwin_device.h"
#include "trex_darwin_ports.h"
#include "trex_darwin_rss.h"
#include "trex_darwin_tx.h"
#include <rte_thash.h>
#include "CRing.h"
#include "mbuf.h"
#include <cassert>
#include <cstdio>
#include <new>
#include <sstream>
#include <sys/wait.h>
#include "stl/trex_stl_stream.h"
#include "stl/trex_stl_streams_compiler.h"
#include "tuple_gen.h"

using Strings = std::vector<std::string>;

template <class F>
static void expect_rejected(F check) {
    try {
        check();
    } catch (const std::invalid_argument &) {
        return;
    }
    throw std::runtime_error("Accepted an invalid configuration");
}

static void expect_invalid(const Strings &interfaces, const Strings &args = {}) {
    expect_rejected([&] { DarwinPorts ports(interfaces, args); });
}

static void check_mac_scan() {
    using Scan = DarwinPorts::MacScan;
    for (unsigned complete = 1; complete <= 3; ++complete) {
        unsigned calls = 0;
        DarwinPorts::require_unused_mac([&] { return Scan{false, ++calls == complete}; });
        assert(calls == complete);
        for (bool valid : {true, false}) {
            calls = 0;
            expect_rejected([&] {
                DarwinPorts::require_unused_mac([&] {
                    ++calls;
                    return Scan{calls == complete, valid && calls == complete};
                });
            });
            assert(calls == complete);
        }
    }
    unsigned calls = 0;
    expect_rejected([&] {
        DarwinPorts::require_unused_mac([&] { ++calls; return Scan{false, false}; });
    });
    assert(calls == 3);
    puts("PASS: shared MAC checks retry incomplete scans and reject every conflict");
}

static void check_tx_stats() {
    DarwinTxStats stats;
    stats.configure(2);
    stats.record(0, 0, 0);   // flush
    stats.record(0, 32, 32);
    stats.record(0, 5, 3);
    stats.drop(0, 2);        // --queue-drop
    stats.record(1, 32, 24);
    stats.retry(1);
    stats.record(1, 8, 0);   // retry the same eight
    stats.retry(1);
    stats.record(1, 8, 6);
    stats.retry(1);
    stats.record(1, 2, 2);
    Strings names{"tx_good_packets"};
    std::vector<uint64_t> values{67};
    stats.append(names);
    stats.append(values);
    assert(names == Strings({"tx_good_packets", "trex_tx_q0_short_bursts",
        "trex_tx_q0_zero_bursts", "trex_tx_q0_unsent_attempts", "trex_tx_q0_retry_bursts",
        "trex_tx_q0_worker_drops", "trex_tx_q1_short_bursts", "trex_tx_q1_zero_bursts",
        "trex_tx_q1_unsent_attempts", "trex_tx_q1_retry_bursts", "trex_tx_q1_worker_drops"}));
    assert(values == std::vector<uint64_t>({67, 1, 0, 2, 0, 2, 3, 1, 18, 3, 0}));
    stats.configure(1);
    values.clear();
    stats.append(values);
    assert(values == std::vector<uint64_t>({0, 0, 0, 0, 0}));
    std::puts("PASS: per-queue short, zero and repeated TX attempts");
}

static void check_limits() {
    rte_eth_dev_info loop = {};
    loop.max_rx_queues = loop.max_tx_queues = 1;
    loop.min_mtu = RTE_ETHER_MIN_MTU;
    loop.max_mtu = 16000;
    loop.rx_desc_lim.nb_min = 16;
    loop.rx_desc_lim.nb_max = 512;
    loop.rx_desc_lim.nb_align = 1;
    loop.tx_desc_lim = loop.rx_desc_lim;
    DarwinPortLimits limits;
    limits.include(loop);
    assert(limits.mtu(0) == 1500);
    assert(limits.mtu(RTE_ETHER_MIN_MTU) == RTE_ETHER_MIN_MTU);
    assert(limits.mtu(9000) == 9000);
    expect_rejected([&] { limits.mtu(9001); });
    expect_rejected([&] { limits.mtu(65536 + 1500); });

    rte_eth_dev_info peer = loop;
    peer.min_mtu = 128;
    peer.max_mtu = 8000;
    peer.rx_desc_lim.nb_min = 64;
    peer.rx_desc_lim.nb_max = 4096;
    peer.tx_desc_lim.nb_max = 256;
    limits.include(peer);
    DarwinPortLimits reverse;
    reverse.include(peer);
    reverse.include(loop);
    for (auto &pair : {limits, reverse}) {
        assert(pair.rx.fit(8) == 64 && pair.rx.fit(1024) == 512);
        assert(pair.tx.fit(8) == 16 && pair.tx.fit(1024) == 256);
        assert(pair.rx.fit(128) == 128 && pair.tx.fit(128) == 128);
        assert(pair.mtu(128) == 128 && pair.mtu(8000) == 8000);
        expect_rejected([&] { pair.mtu(127); });
        expect_rejected([&] { pair.mtu(8001); });
    }
    auto incompatible = [limits](const rte_eth_dev_info &info) {
        auto copy = limits;
        expect_rejected([&] { copy.include(info); });
    };
    peer.rx_desc_lim.nb_min = 1024;
    incompatible(peer);
    peer = loop;
    peer.tx_desc_lim.nb_align = 8;
    DarwinPortLimits aligned = limits;
    aligned.include(peer);
    assert(aligned.tx.fit(127) == 128 && aligned.tx.fit(256) == 256);
    assert(aligned.rx.fit(127) == 127);
    peer.tx_desc_lim.nb_align = 6;
    peer.tx_desc_lim.nb_min = 25;
    aligned.include(peer);
    assert(aligned.tx.fit(1) == 48 && aligned.tx.fit(49) == 72);
    assert(aligned.tx.fit(UINT16_MAX) == 240);
    peer.tx_desc_lim.nb_min = 241;
    expect_rejected([&] { aligned.include(peer); });
    DarwinPortLimits::Ring large;
    rte_eth_desc_lim lim = {};
    lim.nb_max = lim.nb_align = UINT16_MAX;
    large.include(lim);
    assert(large.fit(1) == UINT16_MAX);
    --lim.nb_align;
    expect_rejected([&] { large.include(lim); });
    auto igc = loop;
    igc.max_rx_queues = igc.max_tx_queues = 4;
    igc.rx_desc_lim.nb_align = igc.rx_desc_lim.nb_min = 8;
    igc.rx_desc_lim.nb_max = 32768;
    igc.tx_desc_lim = igc.rx_desc_lim;
    DarwinPortLimits intel;
    intel.include(igc, 4);
    assert(intel.rx.fit(7) == 8 && intel.tx.fit(511) == 512);
    assert(intel.rx.fit(UINT16_MAX) == 32768);
    expect_rejected([&] { intel.include(igc, 5); });
    peer = loop;
    peer.min_mtu = 8100;
    incompatible(peer);
    peer = loop;
    peer.max_tx_queues = 0;
    incompatible(peer);
    peer = loop;
    peer.max_rx_queues = 0;
    incompatible(peer);

    DarwinPortLimits multi;
    loop.max_rx_queues = loop.max_tx_queues = 3;
    multi.include(loop, 3);
    peer = loop;
    peer.max_tx_queues = 2;
    expect_rejected([&] { multi.include(peer, 3); });
    peer = loop;
    peer.max_rx_queues = 2;
    expect_rejected([&] { multi.include(peer, 3); });
    peer.max_rx_queues = peer.max_tx_queues = 8;
    DarwinPortLimits pci;
    pci.include(peer, 8);
}

static void check_core_masks() {
    // A mask with a high bit must not also enable a lower numbered queue.
    const uint64_t bit = UINT64_C(1) << 32;
    assert(!TrexDPCoreMask::is_valid_mask(32, bit));
    TrexDPCoreMask mask(33, bit);
    assert(mask.get_active_count() == 1 && mask.is_core_active(32));
    assert(TrexDPCoreMask(64).get_active_count() == 64);
}

static void check_rss() {
    rte_eth_dev_info nic = {};
    nic.max_rx_queues = 16;
    nic.reta_size = 512;
    nic.hash_key_size = 40;
    nic.rss_algo_capa = RTE_ETH_HASH_ALGO_CAPA_MASK(DEFAULT);
    nic.flow_type_rss_offloads = DarwinAstfRss::types;
    DarwinAstfRss client, server, loop;
    assert(!client.select(nic, 0, 3, true));
    assert(!client.select(nic, 0, 1, false));
    assert(!client.select(nic, 0, 17, false));
    for (unsigned size : {0, 2, 127}) {
        auto bad = nic;
        bad.reta_size = size;
        assert(!client.select(bad, 0, 3, false));
    }
    for (unsigned length : {0, 39, 81}) {
        auto bad = nic;
        bad.hash_key_size = length;
        assert(!client.select(bad, 0, 3, false));
    }
    assert(server.select(nic, 3, 3, false));
    assert(!memcmp(server.key, server_rss_key, 40));
    assert(server.algorithm == RTE_ETH_HASH_FUNCTION_DEFAULT);
    auto other = nic;
    other.rss_algo_capa |= RTE_ETH_HASH_ALGO_CAPA_MASK(SIMPLE_XOR);
    assert(!client.select(other, 0, 3, false));
    nic.rss_algo_capa |= RTE_ETH_HASH_ALGO_CAPA_MASK(TOEPLITZ);
    auto partial = nic;
    partial.flow_type_rss_offloads &= ~RTE_ETH_RSS_NONFRAG_IPV6_UDP;
    assert(!loop.select(partial, 2, 3, false));
    assert(!loop.key && server.key);
    for (unsigned size : {32, 128, 256, 512}) {
        nic.reta_size = size;
        for (unsigned n : {2, 3, 5, 8}) {
            assert(client.select(nic, 0, n, false));
            auto table = client.table(true);
            rte_eth_rss_conf rss = {};
            uint8_t key[40];
            memcpy(key, client_rss_key, sizeof(key));
            rss.rss_key = key;
            rss.rss_key_len = sizeof(key);
            rss.rss_hf = DarwinAstfRss::types;
            rss.algorithm = RTE_ETH_HASH_FUNCTION_SIMPLE_XOR;
            assert(!client.matches(rss, table));
            rss.algorithm = RTE_ETH_HASH_FUNCTION_TOEPLITZ;
            assert(client.algorithm == rss.algorithm);
            assert(client.matches(rss, table));
            rss.rss_key_len = sizeof(key) - 1;
            assert(!client.matches(rss, table));
            rss.rss_key_len = sizeof(key);
            key[14] ^= 1;
            assert(!client.matches(rss, table));
            key[14] ^= 1;
            table.back().reta[(size - 1) % 64] ^= 1;
            assert(!client.matches(rss, table));
            assert(!client.matches(rss, client.table(false)));
            for (unsigned i = 0; i < size; ++i)
                assert(client.queue(i) == (i & 255) % n);
            for (unsigned worker = 0; worker < n; ++worker) {
                for (unsigned i = 0; i < 256; ++i) {
                    uint16_t port = rss_reverse_bits_port(rss_align_lsb(4096 + i, worker, n, client.mask()));
                    assert(rss_get_thread_id_aligned(true, port, n, client.mask()) == worker);
                    uint32_t v4[] = {0x30000002, 0x10000001, (80u << 16) | port};
                    uint32_t v6[] = {0, 0, 0, v4[0], 0, 0, 0, v4[1], v4[2]};
                    assert(client.queue(rte_softrss(v4, 3, key)) == worker);
                    assert(client.queue(rte_softrss(v6, 9, key)) == worker);
                }
            }
        }
    }
    const uint8_t mac[] = {2, 0x74, 0x72, 0x78, 1, 1};
    // mlx5 validates sizeof(rte_flow_item_eth) bytes, including the gap
    // between the Ethernet header and the reserved bits. Reuse dirty storage.
    alignas(DarwinMacFlow) unsigned char storage[sizeof(DarwinMacFlow)];
    memset(storage, 0xa5, sizeof(storage));
    auto &rule = *new (storage) DarwinMacFlow(mac);
    uint8_t spec[sizeof(rte_flow_item_eth)] = {}, mask[sizeof(rte_flow_item_eth)] = {};
    memcpy(spec, mac, sizeof(mac));
    memset(mask, 0xff, sizeof(mac));
    assert(rule.attr.ingress && rule.pattern[0].type == RTE_FLOW_ITEM_TYPE_ETH);
    assert(!memcmp(rule.pattern[0].mask, mask, sizeof(mask)));
    assert(!memcmp(rule.pattern[0].spec, spec, sizeof(spec)));
    assert(rule.actions[0].type == RTE_FLOW_ACTION_TYPE_QUEUE && rule.first.index == 0);
    rule.distribute(3, server);
    assert(rule.rss.types == DarwinAstfRss::types);
    assert(rule.rss.queue_num == 256 && rule.rss.key_len == 40);
    for (unsigned i = 0; i < 256; ++i)
        assert(rule.rss.queue[i] == i % 3);
    for (unsigned n : {3, 2, 8}) {
        rule.distribute(n, {});
        assert(rule.actions[0].type == RTE_FLOW_ACTION_TYPE_RSS && rule.actions[0].conf == &rule.rss);
        assert(rule.rss.types == (RTE_ETH_RSS_NONFRAG_IPV4_TCP | RTE_ETH_RSS_NONFRAG_IPV4_UDP |
                                  RTE_ETH_RSS_NONFRAG_IPV6_TCP | RTE_ETH_RSS_NONFRAG_IPV6_UDP));
        assert(rule.rss.func == RTE_ETH_HASH_FUNCTION_DEFAULT && !rule.rss.key && !rule.rss.key_len);
        assert(rule.rss.queue_num == n);
        for (unsigned i = 0; i < n; ++i)
            assert(rule.rss.queue[i] == i);
        assert(!memcmp(rule.pattern[0].mask, mask, sizeof(mask)));
        assert(!memcmp(rule.pattern[0].spec, spec, sizeof(spec)));
    }
    rule.distribute(1, {});
    assert(rule.actions[0].type == RTE_FLOW_ACTION_TYPE_QUEUE && !memcmp(&rule.eth.hdr.dst_addr, mac, 6));
    rule.~DarwinMacFlow();
    puts("PASS: ASTF Toeplitz steering, RETA readback, isolated MAC and software fallback");
}

static void check_queue_start() {
    // Simulate a driver that starts one queue with the port, honors one
    // deferred request and cannot report the third queue's state.
    bool running[] = {false, true, false};
    std::vector<int> calls;
    auto query = [&](uint16_t port, uint16_t q, auto *info) {
        assert(port == 7 && q < 3);
        if (q == 0)
            return -ENOTSUP;
        info->queue_state = running[q] ? RTE_ETH_QUEUE_STATE_STARTED : RTE_ETH_QUEUE_STATE_STOPPED;
        return 0;
    };
    auto start = [&](uint16_t port, uint16_t q) {
        assert(port == 7 && !running[q]);
        calls.push_back(q);
        running[q] = true;
        return 0;
    };
    DarwinQueueStarts rx;
    assert(rx.run<rte_eth_rxq_info>(7, 3, query, start) == 0);
    assert(rx.deferred == 1 && rx.automatic == 1 && rx.unchecked == 1);
    assert(calls == std::vector<int>({2, 0}));

    running[2] = false;
    DarwinQueueStarts tx;
    auto ignored = [](uint16_t, uint16_t) { return 0; };
    auto failed = [](uint16_t, uint16_t) { return -ENODEV; };
    assert(tx.run<rte_eth_txq_info>(7, 3, query, ignored) == -EIO);
    assert(tx.queue == 2 && tx.deferred == 0);
    assert(tx.run<rte_eth_txq_info>(7, 3, query, failed) == -ENODEV);
    assert(tx.queue == 2 && tx.deferred == 0);
    auto unreadable = [](uint16_t, uint16_t, auto *) { return -ENODEV; };
    assert(tx.run<rte_eth_txq_info>(7, 3, unreadable, start) == -ENODEV);
    assert(tx.queue == 2 && !running[2]);
    running[0] = false;
    assert(tx.run<rte_eth_txq_info>(7, 3, query, start) == 0);
    assert(tx.deferred == 1 && tx.automatic == 1 && tx.unchecked == 1);
    assert(tx.run<rte_eth_txq_info>(7, 0, query, start) == 0);
    assert(tx.deferred == 0 && tx.automatic == 0 && tx.unchecked == 0);
    puts("PASS: deferred queue activation, automatic startup, unavailable state and driver errors");
}

static void check_rss_device() {
    // Exercise the real ethdev configuration and readback APIs without
    // taking a physical port away from macOS. net_null stores RSS settings
    // but does not distribute packets, so check queue ownership separately.
    const char *name = "net_null0";
    assert(rte_vdev_init(name, "no-rx=1") == 0);
    uint16_t port;
    assert(rte_eth_dev_get_port_by_name(name, &port) == 0);
    rte_eth_dev_info info = {};
    assert(rte_eth_dev_info_get(port, &info) == 0);
    DarwinAstfRss client, server;
    assert(client.select(info, 0, 3, false));
    assert(server.select(info, 1, 3, false));
    rte_eth_conf conf = {};
    conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
    auto &rss = conf.rx_adv_conf.rss_conf;
    rss.rss_hf = DarwinAstfRss::types;
    rss.rss_key = const_cast<uint8_t *>(client.key);
    rss.rss_key_len = client.key_size;
    rss.algorithm = client.algorithm;
    assert(rte_eth_dev_configure(port, client.workers, 0, &conf) == 0);
    auto *pool = rte_pktmbuf_pool_create("rss-packets", 255, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, 0);
    assert(pool);
    for (uint16_t q = 0; q < client.workers; ++q)
        assert(rte_eth_rx_queue_setup(port, q, 64, 0, nullptr, pool) == 0);
    // net_null copies the key on hash update, not during dev_configure.
    assert(rte_eth_dev_rss_hash_update(port, &rss) == 0);
    assert(client.install(port) == 0);
    assert(rte_eth_dev_start(port) == 0);
    assert(client.verify(port));
    assert(!server.verify(port));
    auto changed = client.table(true);
    changed.front().reta[0] = 1;
    assert(rte_eth_dev_rss_reta_update(port, changed.data(), client.size) == 0);
    assert(!client.verify(port));
    assert(rte_eth_dev_stop(port) == 0);
    assert(rte_eth_dev_close(port) == 0);
    assert(rte_vdev_uninit(name) == 0);
    rte_mempool_free(pool);
    puts("PASS: port-wide RSS programming, key and RETA verification on a virtual DPDK port");
}

// Simulate a PCIPass notification before any EAL threads or devices exist.
static void check_removal() {
    const char *name = "0000:fd:00.1";
    int ready[2];
    assert(pipe(ready) == 0);
    const pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        close(ready[0]);
        if (rte_dev_event_callback_register(name, trex_device_event, nullptr) < 0)
            _exit(1);
        rte_dev_event_callback_process(name, RTE_DEV_EVENT_ADD);
        rte_dev_event_callback_process("0000:fd:00.0", RTE_DEV_EVENT_REMOVE);
        if (write(ready[1], "+", 1) != 1)
            _exit(1);
        rte_dev_event_callback_process(name, RTE_DEV_EVENT_REMOVE);
        _exit(2);
    }
    close(ready[1]);
    int status;
    assert(waitpid(child, &status, 0) == child);
    char result;
    assert(read(ready[0], &result, 1) == 1 && result == '+');
    close(ready[0]);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 3);
    puts("PASS: device removal exits only for the watched PCI function");
}

static bool check_eal() {
    // Exercise the same non-hugepage allocation path as a physical engine.
    // The Thunderbolt loop also accepts non-DMA memory, so traffic alone
    // cannot catch an RX pool that mlx5 will skip during MR registration.
    char name[] = "check_platform", cores[] = "-l", core[] = "0";
    char no_pci[] = "--no-pci", memory[] = "--in-memory", quiet[] = "--no-telemetry";
    char *args[] = {name, cores, core, no_pci, memory, quiet, nullptr};
    if (rte_eal_init(6, args) < 0)
        return false;
    bool ok = rte_eal_iova_mode() == RTE_IOVA_VA && rte_eth_dev_count_avail() == 0;
    for (unsigned size : {64u, 9u * 1024 + 64}) {
        auto *pool = utl_rte_mempool_create("test-packets", 127,
            sizeof(rte_mbuf) + RTE_PKTMBUF_HEADROOM + size, 32, 0, false);
        auto *packet = rte_pktmbuf_alloc(pool);
        if (!packet || (pool->flags & RTE_MEMPOOL_F_NON_IO) ||
            rte_mbuf_iova_get(packet) != reinterpret_cast<uintptr_t>(packet->buf_addr) ||
            rte_pktmbuf_tailroom(packet) < size) {
            std::fprintf(stderr, "Invalid packet pool for DMA: size %u, flags %#x\n", size, pool->flags);
            ok = false;
        }
        rte_pktmbuf_free(packet);
        rte_mempool_free(pool);
    }
    check_rss_device();
    return rte_eal_cleanup() == 0 && ok;
}

int main() {
    check_removal();
    check_mac_scan();
    cpu_set_t set = {}, check = {};
    CPU_SET(0, &set);
    assert(pthread_setaffinity_np(pthread_self(), sizeof(set), &set) == 0);
    assert(pthread_getaffinity_np(pthread_self(), sizeof(check), &check) == 0);
    assert(CPU_EQUAL(&set, &check));

    const std::string a = "--vdev=net_thunderbolt0,dev=loop_trex,zero_copy=0";
    const std::string b = "--vdev=net_thunderbolt1,dev=loop_trex,zero_copy=0";
    DarwinPorts loop({a, b}, {});
    assert(loop.loop_devices.at(0) == "loop_trex" && loop.loop_devices.at(1) == "loop_trex");
    assert(loop.names == Strings({"net_thunderbolt0", "net_thunderbolt1"}));
    assert(loop.eal == Strings({a, b, "--no-pci"}));
    const std::string tbt = "--vdev=net_thunderbolt2,dev=rdma_en9999,peer_timeout_ms=100,pack=0,bye=1";
    DarwinPorts physical({tbt, "dummy"}, {});
    assert(physical.loop_devices.empty());
    assert(physical.eal == Strings({tbt, "--no-pci"}));
    const std::string alias = "--vdev=net_thunderbolt3,dev=en9999";
    assert(DarwinPorts({alias, "dummy"}, {}).eal == Strings({alias, "--no-pci"}));

    DarwinPorts mixed({tbt, "01:00.1"}, {"rxq_cqe_comp_en=0"});
    assert(mixed.names == Strings({"net_thunderbolt2", "0000:01:00.1"}));
    assert(mixed.eal == Strings({tbt, "-a", "0000:01:00.1,rxq_cqe_comp_en=0"}));
    DarwinPorts reverse({"0001:01:00.0", tbt}, {});
    assert(reverse.names == Strings({"0001:01:00.0", "net_thunderbolt2"}));
    assert(reverse.eal == Strings({"-a", "0001:01:00.0", tbt}));
    DarwinPorts pci({"01:00.0", "01:00.1"}, {});
    assert(pci.eal == Strings({"-a", "0000:01:00.0", "-a", "0000:01:00.1"}));
    DarwinPorts single({"dummy", a, b, "dummy"}, {});
    assert(single.loop_devices.size() == 2 && single.loop_devices.at(1) == "loop_trex" &&
           single.loop_devices.at(2) == "loop_trex");
    assert(single.names == Strings({"dummy", "net_thunderbolt0", "net_thunderbolt1", "dummy"}));
    assert(single.eal == Strings({a, b, "--no-pci"}));

    expect_invalid({});
    expect_invalid({a});
    expect_invalid({"dummy", "dummy"});
    expect_invalid({a, a});
    expect_invalid({a, "dummy"});
    expect_invalid({a, "--vdev=net_thunderbolt1,dev=loop_other"});
    expect_invalid({tbt, alias});
    expect_invalid({a, b, "--vdev=net_thunderbolt2,dev=loop_trex", "dummy"});
    expect_invalid({a, b}, {"rxq_cqe_comp_en=0"});
    expect_invalid({"01:00.1", "0000:01:00.1"});
    for (const char *bad : {"01:00.8", "01:20.0", "01:00", "1:0.0", "0:01:00.1",
                            "00000:01:00.1", "xy:00.0", "01:00.0 "})
        expect_invalid({bad, "dummy"});
    expect_invalid({"--vdev=net_thunderbolt0", "dummy"});
    expect_invalid({"--vdev=net_thunderbolt0,dev=", "dummy"});
    expect_invalid({"--vdev=net_thunderbolt0,dev=loop_", "--vdev=net_thunderbolt1,dev=loop_"});
    const std::string too_long = ",dev=loop_" + std::string(27, 'a');
    expect_invalid({"--vdev=net_thunderbolt0" + too_long, "--vdev=net_thunderbolt1" + too_long});
    expect_invalid({"--vdev=net_thunderbolt0,dev=rdma_en", "dummy"});
    expect_invalid({"--vdev=net_thunderbolt0,pack=0,dev=loop_trex", b});
    for (const char *bad : {",dev=rdma_en9999", ",dev=loop_other", ",zero_copy=1", ",",
                            ",pack=2", ",peer_timeout_ms=4294967296", ",peer_timeout_ms=08"})
        expect_invalid({a + bad, b});
    expect_invalid({"--vdev=net_null0", "dummy"});
    DarwinPorts shared({"01:00.1", tbt}, {"share_port=1"});
    assert(shared.shared == std::vector<size_t>{0});
    assert(shared.eal == Strings({"-a", "0000:01:00.1,share_port=1,mprq_en=0", tbt}));
    DarwinPorts scoped({"01:00.0", "01:00.1,share_port=1", "dummy",
                        "000A:02:00.0,share_port=1,mprq_en=0"}, {});
    assert(scoped.names == Strings({"0000:01:00.0", "0000:01:00.1", "dummy", "000a:02:00.0"}));
    assert(scoped.shared == std::vector<size_t>({1, 3}));
    assert(scoped.eal == Strings({"-a", "0000:01:00.0", "-a", "0000:01:00.1,share_port=1,mprq_en=0",
                                  "-a", "000a:02:00.0,share_port=1,mprq_en=0"}));
    expect_invalid({"01:00.1,share_port=1", "0000:01:00.1"});
    expect_invalid({"01:00.1,share_port=1", tbt}, {"share_port=1"});
    expect_invalid({"01:00.1,share_port=1", tbt}, {"rxq_cqe_comp_en=0"});
    for (const char *bad : {",", ",share_port=0", ",share_port=1,", ",share_port=1,share_port=1",
                            ",share_port=1,mprq_en=1", ",share_port=1,other=1", ",mprq_en=0"})
        expect_invalid({std::string("01:00.1") + bad, "dummy"});
    expect_invalid({"01:00.1", tbt}, {"share_port=1", "share_port=1"});
    expect_invalid({"01:00.1", tbt}, {"share_port=1", "mprq_en=1"});
    expect_invalid({"01:00.1", tbt}, {"share_port=1,share_port=0"});
    check_rss();
    check_queue_start();
    check_tx_stats();
    check_limits();
    check_core_masks();
    assert(trex_ring_flags(512, true, true) == (RING_F_SP_ENQ | RING_F_SC_DEQ));
    assert(trex_ring_flags(500, false, true) == (RING_F_SC_DEQ | RING_F_EXACT_SZ));
    std::puts("PASS: Darwin C++ affinity, core masks, offline port maps, queues, ring flags, MTUs");
    if (!check_eal())
        return 1;
    std::puts("PASS: DMA-capable small and jumbo TRex packet pools without hugepages");
}
