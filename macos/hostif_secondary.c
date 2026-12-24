/* SPDX-License-Identifier: Apache-2.0
 *
 * Secondary of dpdk-hostif. Packet data crosses a connected local datagram
 * socket on stdin. Only this process sees the primary's rings and mbufs.
 */
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_cycles.h>
#include <rte_ether.h>
#include <rte_mbuf.h>
#include <rte_ring.h>
#include "include/trex_darwin_device.h"

enum { CHANNEL = STDIN_FILENO, BURST = 32, FRAME = RTE_ETHER_MTU + RTE_ETHER_HDR_LEN };

struct endpoint {
    struct rte_ether_addr local, peer;
    struct rte_ring *rx;
    struct rte_mempool *pool;
    uint16_t port, queue;
    pid_t owner;
    uint64_t tx, rx_count, tx_bytes, rx_bytes, rejected, unsent, rx_filtered, rx_dropped;
};

static volatile sig_atomic_t stopping;

static void
on_signal(int sig __rte_unused)
{
    stopping = 1;
}

static int
connected(void)
{
    struct sockaddr_un addr;
    int type;
    socklen_t n = sizeof(type), len = sizeof(addr);

    return getsockopt(CHANNEL, SOL_SOCKET, SO_TYPE, &type, &n) == 0 &&
        type == SOCK_DGRAM && getpeername(CHANNEL, (struct sockaddr *)&addr, &len) == 0 &&
        addr.sun_family == AF_UNIX;
}

static int
matches(const unsigned char *data, size_t len, const struct rte_ether_addr *src,
        const struct rte_ether_addr *dst)
{
    return len >= RTE_ETHER_HDR_LEN && len <= FRAME &&
        memcmp(data, dst->addr_bytes, RTE_ETHER_ADDR_LEN) == 0 &&
        memcmp(data + RTE_ETHER_ADDR_LEN, src->addr_bytes, RTE_ETHER_ADDR_LEN) == 0;
}

static void
transmit(struct endpoint *ep, const unsigned char *data, size_t len)
{
    if (!matches(data, len, &ep->local, &ep->peer)) {
        ep->rejected++;
        return;
    }
    struct rte_mbuf *m = rte_pktmbuf_alloc(ep->pool);
    if (m != NULL) {
        char *dest = rte_pktmbuf_append(m, (uint16_t)len);
        if (dest != NULL) {
            memcpy(dest, data, len);
            if (rte_eth_tx_burst(ep->port, ep->queue, &m, 1) == 1) {
                ep->tx++;
                ep->tx_bytes += len;
                return;
            }
        }
        rte_pktmbuf_free(m);
    }
    ep->unsent++;
}

static unsigned int
receive(struct endpoint *ep)
{
    struct rte_mbuf *bufs[BURST];
    unsigned char scratch[FRAME];
    unsigned int n = rte_ring_dequeue_burst(ep->rx, (void **)bufs, BURST, NULL);

    for (unsigned int i = 0; i < n; i++) {
        uint32_t len = rte_pktmbuf_pkt_len(bufs[i]);
        const unsigned char *data = len <= sizeof(scratch) ?
            rte_pktmbuf_read(bufs[i], 0, len, scratch) : NULL;

        if (data == NULL || !matches(data, len, &ep->peer, &ep->local)) {
            ep->rx_filtered++;
        } else if (send(CHANNEL, data, len, MSG_DONTWAIT) != (ssize_t)len) {
            ep->rx_dropped++;
        } else {
            ep->rx_count++;
            ep->rx_bytes += len;
        }
        rte_pktmbuf_free(bufs[i]);
    }
    return n;
}

static int
bridge(struct endpoint *ep)
{
    struct pollfd pfd = { .fd = CHANNEL, .events = POLLIN };
    uint64_t hz = rte_get_timer_hz(), last = rte_get_timer_cycles(), next = last;

    if (send(CHANNEL, "+", 1, MSG_DONTWAIT) != 1)
        return -1;
    while (!stopping) {
        uint64_t now = rte_get_timer_cycles();
        if (now >= next) {
            if (kill(ep->owner, 0) != 0 || !rte_eal_primary_proc_alive(NULL) ||
                    now - last > 3 * hz) {
                fprintf(stderr, "HostIf worker or controller lost\n");
                return -1;
            }
            next = now + hz;
        }
        unsigned int i;
        for (i = 0; i < BURST; i++) {
            /* A truncated datagram must never become a valid maximum frame. */
            unsigned char packet[FRAME + 1];
            ssize_t len = recv(CHANNEL, packet, sizeof(packet), MSG_DONTWAIT);
            if (len < 0) {
                if (errno == EAGAIN || errno == EINTR)
                    break;
                return -1;
            }
            if (len == 1 && packet[0] == '.')
                return 0;
            if (len == 1 && packet[0] == '?') {
                last = rte_get_timer_cycles();
            } else {
                if (kill(ep->owner, 0) != 0)
                    return -1;
                transmit(ep, packet, (size_t)len);
                if (ep->unsent != 0)
                    return -1;
            }
        }
        unsigned int received = receive(ep);
        if (ep->rx_dropped != 0)
            return -1;
        if (received == 0 && i == 0) {
            int ret = poll(&pfd, 1, 1);
            if ((ret < 0 && errno != EINTR) ||
                    (ret > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0))
                return -1;
        }
    }
    return 0;
}

static int
reserve(const char *name)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/trex-%s.lock", rte_eal_get_runtime_dir(), name);

    if (n < 0 || (size_t)n >= sizeof(path))
        return -1;
    int fd = open(path, O_CREAT | O_RDWR | O_NOFOLLOW, 0600);
    if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int
run(struct endpoint *ep, const char *port_name)
{
    char name[RTE_RING_NAMESIZE], core[32];
    struct rte_eth_dev_info info;
    uint16_t mtu;

    if (rte_eal_process_type() != RTE_PROC_SECONDARY ||
            !rte_eal_primary_proc_alive(NULL) || kill(ep->owner, 0) != 0 ||
            rte_eth_dev_get_port_by_name(port_name, &ep->port) != 0 ||
            rte_eth_dev_info_get(ep->port, &info) != 0 ||
            info.nb_tx_queues <= ep->queue ||
            rte_eth_dev_get_mtu(ep->port, &mtu) != 0 || mtu != RTE_ETHER_MTU) {
        fprintf(stderr, "Expected a running HostIf primary, assigned TX queue and MTU 1500\n");
        return -1;
    }
    snprintf(name, sizeof(name), "hostif_rx_%u", ep->queue);
    ep->rx = rte_ring_lookup(name);
    ep->pool = rte_mempool_lookup("hostif");
    if (ep->pool == NULL || ep->rx == NULL || !rte_ring_is_prod_single(ep->rx) ||
            !rte_ring_is_cons_single(ep->rx)) {
        fprintf(stderr, "Missing HostIf pool or single-consumer %s; no hardware RX fallback\n", name);
        return -1;
    }
    /* Per-lcore mempool caches are shared by processes using this prefix. */
    snprintf(core, sizeof(core), "lcore-%u", rte_lcore_id());
    int fd = reserve(name);
    int cache = fd >= 0 ? reserve(core) : -1;
    if (cache < 0) {
        if (fd >= 0)
            close(fd);
        fprintf(stderr, "Cannot reserve %s and %s for this TRex secondary\n", name, core);
        return -1;
    }
    int result = bridge(ep);
    if (kill(ep->owner, 0) == 0 && rte_eal_primary_proc_alive(NULL))
        rte_mempool_cache_flush(NULL, ep->pool);
    close(cache);
    close(fd);
    return result;
}

static int
number(const char *s, int min, int max)
{
    char *end;
    long value = strtol(s, &end, 10);

    if (s == end || *end != '\0' || value < min || value > max)
        return -1;
    return (int)value;
}

int
main(int argc, char **argv)
{
    struct endpoint ep = {0};
    char prefix[80], core[16], device[32];
    char cores[] = "-l", secondary[] = "--proc-type=secondary", telemetry[] = "--no-telemetry";
    char allow[] = "-a", no_pci[] = "--no-pci";
    char *args[] = {argv[0], cores, core, secondary, prefix, telemetry, allow, device, NULL};
    int nargs = 8;

    if (argc != 7 || !connected()) {
        fprintf(stderr, "Expected local packet socket and PORT QUEUE MAC PEER LCORE PRIMARY_PID\n");
        return 2;
    }
    int queue = number(argv[2], 1, UINT16_MAX);
    int cpu = number(argv[5], 0, RTE_MAX_LCORE - 1);
    ep.owner = number(argv[6], 2, INT_MAX);
    if (queue < 1 || cpu < 0 || ep.owner < 2 || kill(ep.owner, 0) != 0 ||
            rte_ether_unformat_addr(argv[3], &ep.local) != 0 ||
            rte_ether_unformat_addr(argv[4], &ep.peer) != 0 ||
            !rte_is_valid_assigned_ether_addr(&ep.local) ||
            !rte_is_valid_assigned_ether_addr(&ep.peer) ||
            rte_is_same_ether_addr(&ep.local, &ep.peer))
        return 2;
    ep.queue = (uint16_t)queue;
    if (strcmp(argv[1], "net_ring0") == 0) {
        args[6] = no_pci;
        args[7] = NULL;
        nargs = 7;
    } else {
        unsigned int domain, bus, slot, function;
        if (sscanf(argv[1], "%4x:%2x:%2x.%1x", &domain, &bus, &slot, &function) != 4 ||
                slot > 31 || function > 7)
            return 2;
        snprintf(device, sizeof(device), "%04x:%02x:%02x.%x", domain, bus, slot, function);
        if (strcmp(device, argv[1]) != 0 || getuid() != 0 ||
                setenv("RUNTIME_DIRECTORY", "/var/run", 1) != 0)
            return 2;
    }
    snprintf(prefix, sizeof(prefix), "--file-prefix=hostif-%s", argv[1]);
    snprintf(core, sizeof(core), "%d", cpu);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);
    /* Watch the assigned name before EAL maps the primary's device. */
    if (rte_dev_event_callback_register(argv[1], trex_device_event, NULL) < 0) {
        fprintf(stderr, "Cannot monitor removal of %s\n", argv[1]);
        return 1;
    }
    if (rte_eal_init(nargs, args) < 0)
        return 1;
    int result = run(&ep, argv[1]);
    fprintf(stderr, "TRex HostIf: tx=%" PRIu64 " tx_bytes=%" PRIu64 " rx=%" PRIu64
        " rx_bytes=%" PRIu64 " rejected=%" PRIu64 " unsent=%" PRIu64
        " rx_filtered=%" PRIu64 " rx_dropped=%" PRIu64 "\n",
        ep.tx, ep.tx_bytes, ep.rx_count, ep.rx_bytes, ep.rejected, ep.unsent,
        ep.rx_filtered, ep.rx_dropped);
    return rte_eal_cleanup() == 0 && result == 0 ? 0 : 1;
}
