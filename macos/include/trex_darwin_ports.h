#pragma once

#include <algorithm>
#include <cerrno>
#include <map>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include <IOKit/IOKitLib.h>
#include <IOKit/network/IONetworkController.h>
#include <ifaddrs.h>
#include <net/if_dl.h>
#include <rte_ethdev.h>
#include <rte_pci.h>
#include "trex_darwin_pcap.h"

// Preserve YAML order independently of the order in which EAL probes buses.
// Only specified PCI functions are allowed; a vdev-only run never scans PCI.
struct DarwinPorts {
    std::vector<std::string> names;
    std::vector<std::string> eal;
    std::vector<size_t> shared;
    std::map<size_t, std::string> loop_devices;
    DarwinPcapPorts pcap;

    DarwinPorts(const std::vector<std::string> &interfaces,
                const std::vector<std::string> &pci_options,
                unsigned workers = 1, unsigned mtu = RTE_ETHER_MTU) {
        if (interfaces.empty() || interfaces.size() % 2)
            throw std::invalid_argument("Specify port pairs; use 'dummy' for an unused peer");
        bool share = false;
        for (const auto &opt : pci_options) {
            if (opt.find("share_port") == std::string::npos)
                continue;
            if (opt != "share_port=1" || share)
                throw std::invalid_argument("Use share_port=1 once as a separate dpdk_devargs entry");
            share = true;
        }
        if (share)
            for (const auto &opt : pci_options)
                if (opt != "share_port=1" && opt != "mprq_en=0")
                    throw std::invalid_argument("Only mprq_en=0 can accompany share_port=1");
        std::set<std::string> used;
        std::map<std::string, unsigned> loops;
        bool pci = false;
        // Require exactly one dev= argument. Otherwise a later physical dev=
        // could override a loopback selection when the PMD parses the options.
        static const std::regex vdev(
            R"(--vdev=(net_thunderbolt[0-9]+),dev=(loop_[a-zA-Z0-9_-]+|(?:rdma_)?en[0-9]+))");
        static const std::regex option(R"((?:peer_timeout_ms=(?:0|[1-9][0-9]{0,9})|(?:pack|zero_copy|bye)=[01]))");
        static const std::regex pcap_name(R"(--vdev=(net_pcap[0-9]+))");
        static const std::regex pci_spec(
            R"(((?:[[:xdigit:]]{4}:)?[[:xdigit:]]{2}:[[:xdigit:]]{2}\.[0-7])(,share_port=1(?:,mprq_en=0)?)?)");
        for (const auto &iface : interfaces) {
            std::string name;
            if (iface == "dummy") {
                if (names.size() % 2 == 1 && names.back() == "dummy")
                    throw std::invalid_argument("Both ports in a pair cannot be dummy");
                names.push_back(iface);
                continue;
            }
            std::smatch match;
            auto comma = iface.find(',');
            const auto vdev_name = iface.substr(0, comma);
            if (comma != std::string::npos)
                comma = iface.find(',', comma + 1);
            const std::string spec = iface.substr(0, comma);
            if (std::regex_match(vdev_name, match, pcap_name)) {
                name = match[1].str();
                if (name.size() >= RTE_ETH_NAME_MAX_LEN || iface.size() == vdev_name.size())
                    throw std::invalid_argument("Invalid PCAP port: " + iface);
                pcap.add(names.size(), iface.substr(vdev_name.size() + 1), workers, mtu);
                eal.push_back(iface);
            } else if (std::regex_match(spec, match, vdev)) {
                name = match[1].str();
                const std::string device = match[2].str();
                // The PMD stores the RDMA or loop name in a 32-byte buffer.
                if (name.size() >= RTE_ETH_NAME_MAX_LEN ||
                    device.size() + (device.find("en") == 0 ? 5 : 0) >= 32)
                    throw std::invalid_argument("Thunderbolt name too long: " + spec);
                std::set<std::string> keys;
                while (comma != std::string::npos) {
                    const auto start = comma + 1;
                    comma = iface.find(',', start);
                    const std::string arg = iface.substr(start, comma - start);
                    const std::string key = arg.substr(0, arg.find('='));
                    if (!std::regex_match(arg, option) || !keys.insert(key).second ||
                        (key == "peer_timeout_ms" && std::stoul(arg.substr(key.size() + 1)) > UINT32_MAX))
                        throw std::invalid_argument("Invalid or duplicate Thunderbolt option: " + arg);
                }
                if (device.find("loop_") == 0) {
                    if (++loops[device] > 2)
                        throw std::invalid_argument("Thunderbolt loop already has two endpoints: " + device);
                    loop_devices.emplace(names.size(), device);
                } else {
                    // enN and rdma_enN name the same physical port.
                    const std::string port = device.substr(device.find("en"));
                    if (!used.insert(port).second)
                        throw std::invalid_argument("Duplicate Thunderbolt port: " + port);
                }
                eal.push_back(iface);
            } else {
                rte_pci_addr addr = {};
                if (!std::regex_match(iface, match, pci_spec) ||
                    rte_pci_addr_parse(match[1].str().c_str(), &addr) || addr.devid > 31)
                    throw std::invalid_argument("Expected a PCI address, net_thunderbolt or net_pcap vdev: " + iface);
                // A per-function request must never change how a different
                // PCI driver is probed. Keep the port map keyed by bare BDF.
                const bool local_share = match[2].matched;
                if (local_share && !pci_options.empty())
                    throw std::invalid_argument("Cannot combine per-interface share_port with global dpdk_devargs");
                char bdf[PCI_PRI_STR_SIZE + 1];
                rte_pci_device_name(&addr, bdf, sizeof(bdf));
                name = bdf;
                std::string args = name;
                if (share || local_share) {
                    shared.push_back(names.size());
                    args += ",share_port=1,mprq_en=0";
                } else {
                    for (const auto &opt : pci_options)
                        args += "," + opt;
                }
                eal.push_back("-a");
                eal.push_back(args);
                pci = true;
            }
            if (!used.insert(name).second)
                throw std::invalid_argument("Duplicate port: " + name);
            names.push_back(name);
        }
        // A loop connects two endpoints in this process. The PMD cannot
        // start an endpoint if its peer was omitted (e.g. by --limit-ports).
        for (const auto &loop : loops) {
            if (loop.second != 2)
                throw std::invalid_argument("Missing Thunderbolt loop peer: " + loop.first);
        }
        if (!pci && !pci_options.empty())
            throw std::invalid_argument("dpdk_devargs requires a PCI interface");
        if (!pci)
            eal.push_back("--no-pci");
    }

    struct MacScan {
        bool conflict;
        bool complete;
    };

    static MacScan scan_host_mac(const uint8_t *src) {
        // A configured address can differ from the controller address,
        // and virtual interfaces may have no controller.
        ifaddrs *list = nullptr;
        if (getifaddrs(&list))
            throw std::invalid_argument("Cannot check shared MAC against host interfaces");
        bool conflict = false;
        for (auto *p = list; p; p = p->ifa_next) {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_LINK)
                continue;
            auto *addr = reinterpret_cast<sockaddr_dl *>(p->ifa_addr);
            if (addr->sdl_alen == 6 && !memcmp(src, LLADDR(addr), 6))
                conflict = true;
        }
        freeifaddrs(list);
        if (conflict)
            return {true, false};

        // getifaddrs() can return 02:00:00:00:00:00 for every interface.
        // IOServiceGetMatchingServices omits unpublished controllers even
        // when their Ethernet interfaces are present (e.g. Skywalk and USB).
        io_iterator_t controllers = IO_OBJECT_NULL;
        if (IORegistryCreateIterator(kIOMainPortDefault, kIOServicePlane,
                                     kIORegistryIterateRecursively, &controllers) != KERN_SUCCESS)
            throw std::invalid_argument("Cannot check shared MAC against network controllers");
        while (auto controller = IOIteratorNext(controllers)) {
            if (!IOObjectConformsTo(controller, kIONetworkControllerClass)) {
                IOObjectRelease(controller);
                continue;
            }
            auto value = IORegistryEntryCreateCFProperty(controller, CFSTR(kIOMACAddress), nullptr, 0);
            IOObjectRelease(controller);
            if (!value)
                continue;
            if (CFGetTypeID(value) == CFDataGetTypeID()) {
                auto mac = static_cast<CFDataRef>(value);
                conflict = CFDataGetLength(mac) == 6 && !memcmp(src, CFDataGetBytePtr(mac), 6);
            }
            CFRelease(value);
            if (conflict)
                break;
        }
        bool valid = IOIteratorIsValid(controllers);
        IOObjectRelease(controllers);
        return {conflict, valid};
    }

    // Any change in the registry can invalidate the recursive iterator.
    // Retry an incomplete negative result with a fresh interface list and
    // iterator. A positive match is conclusive even if the iterator changed.
    template<typename Scan>
    static void require_unused_mac(Scan scan) {
        for (unsigned attempt = 0; attempt < 3; ++attempt) {
            const MacScan result = scan();
            if (result.conflict)
                throw std::invalid_argument("Shared src_mac belongs to a macOS interface");
            if (result.complete)
                return;
        }
        throw std::invalid_argument("Network controllers changed during shared MAC check");
    }

    static void check_shared_mac(const uint8_t *src, const uint8_t *dst) {
        if ((src[0] & 3) != 2 || (dst[0] & 1) ||
            std::all_of(dst, dst + 6, [](uint8_t b) { return b == 0; }) ||
            !memcmp(src, dst, 6))
            throw std::invalid_argument("share_port requires a dedicated locally administered unicast "
                                        "src_mac and distinct static unicast dest_mac per PCI port");
        require_unused_mac([src] { return scan_host_mac(src); });
    }
};

// ethdev returns success for a start request on an already running queue.
// Check the state on both sides of the call when the PMD exposes it.
struct DarwinQueueStarts {
    unsigned deferred = 0;
    unsigned automatic = 0;
    unsigned unchecked = 0;
    uint16_t queue = 0;

    template<typename Info, typename Query, typename Start>
    int run(uint16_t port, uint16_t count, Query query, Start start) {
        *this = {};
        while (count) {
            queue = --count;
            Info info = {};
            const int state_rc = query(port, queue, &info);
            if (state_rc && state_rc != -ENOTSUP)
                return state_rc;
            if (!state_rc && info.queue_state == RTE_ETH_QUEUE_STATE_STARTED) {
                ++automatic;
                continue;
            }
            if (!state_rc && info.queue_state != RTE_ETH_QUEUE_STATE_STOPPED)
                return -EINVAL;
            int rc = start(port, queue);
            if (rc)
                return rc;
            if (state_rc == -ENOTSUP) {
                ++unchecked;
                continue;
            }
            rc = query(port, queue, &info);
            if (rc || info.queue_state != RTE_ETH_QUEUE_STATE_STARTED)
                return rc ? rc : -EIO;
            ++deferred;
        }
        return 0;
    }
};

// TRex allocates queues from one set of parameters for all ports.
struct DarwinPortLimits {
    struct Ring {
        uint16_t minimum = 1;
        uint16_t maximum = UINT16_MAX;
        uint16_t alignment = 1;

        void include(const rte_eth_desc_lim &lim) {
            // The depth must be a multiple of every port's alignment.
            // Compute the LCM in 32 bits before narrowing to a queue size.
            const uint32_t step = lim.nb_align ? lim.nb_align : 1;
            uint32_t gcd = alignment;
            for (uint32_t n = step; n; ) {
                const uint32_t remainder = gcd % n;
                gcd = n;
                n = remainder;
            }
            const uint32_t multiple = alignment / gcd * step;
            const uint32_t lower = std::max(minimum, lim.nb_min);
            const uint32_t upper = std::min(maximum, lim.nb_max);
            const uint32_t first = RTE_ALIGN_MUL_CEIL(lower, multiple);
            const uint32_t last = RTE_ALIGN_MUL_FLOOR(upper, multiple);
            if (first > last)
                throw std::invalid_argument("Incompatible descriptor limits");
            alignment = multiple;
            minimum = first;
            maximum = last;
        }

        uint16_t fit(uint16_t requested) const {
            const uint32_t depth = std::max(minimum, std::min(maximum, requested));
            return RTE_ALIGN_MUL_CEIL(depth, alignment);
        }
    } rx, tx;

    uint16_t min_mtu = RTE_ETHER_MIN_MTU;
    uint16_t max_mtu = 9000; // One TRex 9K receive buffer, with room for L2 headers.

    void include(const rte_eth_dev_info &info, uint16_t workers = 1) {
        if (info.max_rx_queues < workers || info.max_tx_queues < workers)
            throw std::invalid_argument("Requested " + std::to_string(workers) +
                " workers; device supports " + std::to_string(info.max_rx_queues) +
                " RX and " + std::to_string(info.max_tx_queues) + " TX queues");
        min_mtu = std::max(min_mtu, info.min_mtu);
        max_mtu = std::min(max_mtu, info.max_mtu);
        if (min_mtu > max_mtu)
            throw std::invalid_argument("Ports have no common MTU");
        rx.include(info.rx_desc_lim);
        tx.include(info.tx_desc_lim);
    }

    uint16_t mtu(uint32_t requested) const {
        const uint32_t value = requested ? requested : RTE_ETHER_MTU;
        if (value < min_mtu || value > max_mtu)
            throw std::invalid_argument("Unsupported MTU " + std::to_string(value) +
                                        " (common range " + std::to_string(min_mtu) + "-" +
                                        std::to_string(max_mtu) + ")");
        return value;
    }
};
