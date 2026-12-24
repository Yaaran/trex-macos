#include "trex_darwin_pcap.h"

#include <CoreFoundation/CFString.h>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <memory>
#include <regex>
#include <stdexcept>
#include <net/if.h>
#include <pcap.h>
#include <sys/stat.h>
#include <unistd.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_kvargs.h>

// Two new output paths can designate the same file on APFS even before
// either has an inode. Compare parent identities and normalized leaf names.
static std::string output_name(const std::string &base, bool case_sensitive) {
    auto name = CFStringCreateWithFileSystemRepresentation(nullptr, base.c_str());
    if (!name)
        throw std::invalid_argument("Invalid PCAP filename: " + base);
    auto key = CFStringCreateMutableCopy(nullptr, 0, name);
    CFRelease(name);
    if (!key)
        throw std::invalid_argument("Cannot check PCAP filename: " + base);
    if (!case_sensitive)
        CFStringFold(key, kCFCompareCaseInsensitive, nullptr);
    CFStringNormalize(key, kCFStringNormalizationFormD);
    char normalized[PATH_MAX];
    bool ok = CFStringGetFileSystemRepresentation(key, normalized, sizeof(normalized));
    CFRelease(key);
    if (!ok)
        throw std::invalid_argument("Invalid PCAP filename: " + base);
    return normalized;
}

bool DarwinPcapPorts::overwrites(const std::string &path) const {
    struct stat st;
    return !outputs.empty() && stat(path.c_str(), &st) == 0 && outputs.count({st.st_dev, st.st_ino});
}

// Check only file-backed directions. A mixed port can have a live peer on
// the other side. A consumed TX burst need not have made it to the file.
bool DarwinPcapPorts::check_stats(unsigned port, uint16_t device) const {
    const bool rx = reads_file(port), tx = writers.count(port) != 0;
    if (!rx && !tx)
        return true;
    rte_eth_stats stats = {};
    int rc = rte_eth_stats_get(device, &stats);
    if (rc) {
        fprintf(stderr, "Port %u: cannot verify PCAP counters (%d)\n", port, rc);
        return false;
    }
    const uint64_t in = rx ? stats.ierrors + stats.rx_nombuf : 0;
    const uint64_t out = tx ? stats.oerrors : 0;
    if (in || out) {
        fprintf(stderr, "Port %u: PCAP file errors: RX=%" PRIu64 " TX=%" PRIu64 "\n", port, in, out);
        return false;
    }
    return true;
}

void DarwinPcapPorts::check_file(const std::string &path, bool output, bool replay) {
    if (path == "-" || path.size() >= PATH_MAX || path.back() == '/')
        throw std::invalid_argument("Expected a PCAP file path: " + path);

    struct stat st;
    if (output) {
        const auto slash = path.rfind('/');
        const auto parent = slash == std::string::npos ? "." : path.substr(0, slash + 1);
        const auto base = slash == std::string::npos ? path : path.substr(slash + 1);
        if (stat(parent.c_str(), &st) || !S_ISDIR(st.st_mode) || access(parent.c_str(), X_OK | W_OK))
            throw std::invalid_argument("Cannot write PCAP directory: " + parent);
        const auto name = output_name(base, pathconf(parent.c_str(), _PC_CASE_SENSITIVE) > 0);
        if (!destinations.emplace(File{st.st_dev, st.st_ino}, name).second)
            throw std::invalid_argument("Duplicate PCAP output: " + path);
        if (lstat(path.c_str(), &st)) {
            if (errno == ENOENT)
                return;
            throw std::invalid_argument("Cannot inspect PCAP output: " + path);
        }
        if (!S_ISREG(st.st_mode) || access(path.c_str(), W_OK))
            throw std::invalid_argument("Expected a writable regular PCAP output: " + path);
    } else if (stat(path.c_str(), &st) || !S_ISREG(st.st_mode)) {
        throw std::invalid_argument("Expected a regular PCAP input: " + path);
    }

    // Compare existing files by inode as well as spelling, including hard links.
    const File file{st.st_dev, st.st_ino};
    if (outputs.count(file) || (output && inputs.count(file)))
        throw std::invalid_argument("PCAP output aliases another stream: " + path);
    (output ? outputs : inputs).insert(file);
    if (output && !st.st_size)
        return;

    char error[PCAP_ERRBUF_SIZE];
    std::unique_ptr<pcap_t, decltype(&pcap_close)> handle(
        pcap_open_offline_with_tstamp_precision(path.c_str(), PCAP_TSTAMP_PRECISION_NANO, error), pcap_close);
    if (!handle)
        throw std::invalid_argument("Invalid PCAP file " + path + ": " + error);
    if (pcap_datalink(handle.get()) != DLT_EN10MB)
        throw std::invalid_argument("PCAP file must contain Ethernet frames: " + path);
    if (!output) {
        struct pcap_pkthdr *header;
        const u_char *packet;
        const int rc = pcap_next_ex(handle.get(), &header, &packet);
        if (rc == PCAP_ERROR_BREAK && replay)
            throw std::invalid_argument("Cannot replay an empty PCAP file: " + path);
        if (rc != 1 && rc != PCAP_ERROR_BREAK)
            throw std::invalid_argument("Invalid first PCAP record in " + path + ": " + pcap_geterr(handle.get()));
    }
}

void DarwinPcapPorts::add(size_t port, const std::string &args, unsigned workers, unsigned mtu) {
    static const char *const keys[] = {
        "iface", "rx_iface", "rx_iface_in", "tx_iface", "phy_mac", "rx_pcap", "tx_pcap",
        "infinite_rx", "eof", "snaplen", nullptr
    };
    std::unique_ptr<rte_kvargs, decltype(&rte_kvargs_free)> kv(
        rte_kvargs_parse(args.c_str(), keys), rte_kvargs_free);
    if (!kv)
        throw std::invalid_argument("Invalid PCAP arguments: " + args);
    unsigned rx_files = 0, tx_files = 0, rx_live = 0, tx_live = 0;
    std::set<std::string> options;
    bool infinite = false, eof = false;
    std::string parsed;
    for (unsigned i = 0; i < kv->count; ++i) {
        const auto &pair = kv->pairs[i];
        const std::string key = pair.key;
        if (!pair.value || !*pair.value)
            throw std::invalid_argument("Missing PCAP value for " + key);
        const std::string value = pair.value;
        parsed += (i ? "," : "") + key + "=" + value;
        if (key == "rx_pcap" || key == "tx_pcap") {
            ++(key == "rx_pcap" ? rx_files : tx_files);
        } else if (key == "iface" || key == "rx_iface" || key == "rx_iface_in" || key == "tx_iface") {
            static const std::regex bsd_name("[a-zA-Z][a-zA-Z0-9_.-]*[0-9]");
            if (value.size() >= IFNAMSIZ || !std::regex_match(value, bsd_name))
                throw std::invalid_argument("Expected a BSD interface name: " + value);
            if (key == "iface") {
                if (!options.insert(key).second)
                    throw std::invalid_argument("Duplicate PCAP iface");
            } else {
                ++(key == "tx_iface" ? tx_live : rx_live);
            }
        } else if (!options.insert(key).second) {
            throw std::invalid_argument("Duplicate PCAP option: " + key);
        } else if (key == "snaplen") {
            if (value.size() > 6 || value.find_first_not_of("0123456789") != std::string::npos ||
                std::stoul(value) < mtu + RTE_ETHER_HDR_LEN || std::stoul(value) > 262144)
                throw std::invalid_argument("PCAP snaplen must cover the port MTU plus Ethernet header "
                                            "and be at most 262144 bytes");
        } else if (value != "0" && value != "1") {
            throw std::invalid_argument("Expected 0 or 1 for PCAP " + key);
        } else if (key == "infinite_rx") {
            infinite = value == "1";
        } else if (key == "eof") {
            eof = value == "1";
        }
    }
    // Reject ignored fields or rewritten values, such as a second '=' in a path.
    if (args != parsed || args.find_first_of("\r\n") != std::string::npos)
        throw std::invalid_argument("Ambiguous PCAP arguments: " + args);
    if (options.count("iface")) {
        if (rx_files || tx_files || rx_live || tx_live)
            throw std::invalid_argument("PCAP iface cannot be combined with other streams");
        rx_live = tx_live = 1;
    } else if (options.count("phy_mac")) {
        throw std::invalid_argument("PCAP phy_mac requires iface");
    }
    if ((rx_live && rx_files) || (tx_live && tx_files))
        throw std::invalid_argument("PCAP cannot mix files and interfaces in the same direction");
    if (!rx_files && (options.count("infinite_rx") || options.count("eof")))
        throw std::invalid_argument("PCAP infinite_rx and eof require rx_pcap");
    if (infinite && eof)
        throw std::invalid_argument("PCAP infinite_rx and eof are mutually exclusive");
    const unsigned rx = rx_live + rx_files, tx = tx_live + tx_files;
    // An omitted direction gets a null or drop queue for each opposite stream.
    if ((!rx && !tx) || (rx && rx < workers) || (tx && tx < workers) || rx > 16 || tx > 16)
        throw std::invalid_argument("PCAP needs one stream per worker in each supplied direction "
                                    "(PMD limit 16 per direction)");
    for (unsigned i = 0; i < kv->count; ++i) {
        const auto &pair = kv->pairs[i];
        const bool output = !std::strcmp(pair.key, "tx_pcap");
        if (output || !std::strcmp(pair.key, "rx_pcap"))
            check_file(pair.value, output, infinite);
    }
    if (rx_files)
        readers.insert(port);
    if (tx_files)
        writers.insert(port);
}
