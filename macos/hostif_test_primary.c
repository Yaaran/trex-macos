/* SPDX-License-Identifier: Apache-2.0
 * Private test peer. Emulate the worker's queue using only net_ring.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_mbuf.h>
#include <rte_ring.h>

static volatile sig_atomic_t stop;

static void
on_signal(int sig __rte_unused)
{
    stop = 1;
}

int
main(int argc, char **argv)
{
    char core[] = "-l", zero[] = "0", primary[] = "--proc-type=primary";
    char prefix[] = "--file-prefix=hostif-net_ring0", telemetry[] = "--no-telemetry";
    char no_pci[] = "--no-pci", vdev[] = "--vdev=net_ring0", mem[] = "-m", mb[] = "32";
    char *args[] = {argv[0], core, zero, primary, prefix, telemetry, no_pci, vdev, mem, mb, NULL};
    struct rte_eth_conf conf = {0};
    struct rte_ring *rings[4] = {0};
    struct rte_mempool *pool;
    uint16_t port;
    unsigned int count = 0;

    if (argc != 2 || rte_eal_init(10, args) < 0)
        return 1;
    if (strcmp(argv[1], "cleanup") == 0)
        return rte_eal_cleanup() != 0;
    if (rte_eal_process_type() != RTE_PROC_PRIMARY ||
            rte_eth_dev_get_port_by_name("net_ring0", &port) != 0)
        return 1;
    const uint16_t queues = strcmp(argv[1], "multi") == 0 ? RTE_DIM(rings) : 2;
    pool = rte_pktmbuf_pool_create("hostif", 4095, 256, 0, RTE_MBUF_DEFAULT_BUF_SIZE, 0);
    if (pool == NULL || rte_eth_dev_configure(port, queues, queues, &conf) != 0)
        return 1;
    for (uint16_t q = 0; q < queues; q++)
        if (rte_eth_rx_queue_setup(port, q, 256, 0, NULL, pool) != 0 ||
                rte_eth_tx_queue_setup(port, q, 256, 0, NULL) != 0)
            return 1;
    if (rte_eth_dev_start(port) != 0)
        return 1;
    for (uint16_t q = 1; q < queues && strcmp(argv[1], "missing") != 0; q++) {
        char name[RTE_RING_NAMESIZE];
        snprintf(name, sizeof(name), "hostif_rx_%u", q);
        rings[q] = rte_ring_create(name, 1024, 0, RING_F_SP_ENQ | RING_F_SC_DEQ);
        if (rings[q] == NULL)
            return 1;
    }
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    puts("Ready");
    fflush(stdout);
    while (!stop) {
        struct rte_mbuf *m;
        if (rte_eth_rx_burst(port, 0, &m, 1) != 0)
            return 2;
        if (strcmp(argv[1], "blocked") == 0) {
            usleep(500);
            continue;
        }
        uint16_t q;
        for (q = 1; q < queues; q++)
            if (rte_eth_rx_burst(port, q, &m, 1) != 0)
                break;
        if (q == queues) {
            usleep(500);
            continue;
        }
        if (rings[q] == NULL || rte_pktmbuf_data_len(m) < RTE_ETHER_HDR_LEN)
            return 2;
        struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
        struct rte_ether_addr orig = eth->src_addr;
        if (queues > 2 && orig.addr_bytes[5] != 0x50 + q)
            return 2;
        eth->src_addr = eth->dst_addr;
        eth->dst_addr = orig;
        if (strcmp(argv[1], "foreign") == 0 && count < 2) {
            struct rte_ether_addr *addr = count == 0 ? &eth->src_addr : &eth->dst_addr;
            addr->addr_bytes[5] ^= 0x80;
        }
        if (strcmp(argv[1], "segmented") == 0) {
            uint16_t len = rte_pktmbuf_data_len(m);
            struct rte_mbuf *tail = rte_pktmbuf_alloc(pool);
            if (tail == NULL)
                return 2;
            /* Split inside the Ethernet header. */
            char *data = rte_pktmbuf_append(tail, len - 7);
            if (data == NULL)
                return 2;
            memcpy(data, rte_pktmbuf_mtod_offset(m, const char *, 7), len - 7);
            if (rte_pktmbuf_trim(m, len - 7) != 0 || rte_pktmbuf_chain(m, tail) != 0)
                return 2;
        }
        if (rte_ring_enqueue(rings[q], m) != 0)
            return 2;
        count++;
    }
    if (strcmp(argv[1], "blocked") == 0) {
        struct rte_mbuf *m;
        while (rte_eth_rx_burst(port, 1, &m, 1) != 0) {
            rte_pktmbuf_free(m);
            count++;
        }
    }
    printf("Received %u, outstanding %u\n", count, rte_mempool_in_use_count(pool));
    if (rte_mempool_in_use_count(pool) != 0 || rte_eth_dev_stop(port) != 0 ||
            rte_eth_dev_close(port) != 0)
        return 2;
    for (uint16_t q = 1; q < queues; q++)
        if (rings[q] != NULL)
            rte_ring_free(rings[q]);
    rte_mempool_free(pool);
    return rte_eal_cleanup() != 0;
}
