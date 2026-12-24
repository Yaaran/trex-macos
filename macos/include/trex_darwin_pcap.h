#pragma once

#include <set>
#include <string>
#include <utility>
#include <sys/types.h>

// Validate the PCAP PMD's streams before EAL opens any of them. In particular,
// a TX dumper truncates its destination during probe, even on an idle queue.
class DarwinPcapPorts {
public:
    void add(size_t port, const std::string &args, unsigned workers, unsigned mtu);
    bool reads_file(size_t port) const { return readers.count(port) != 0; }
    bool writes_files() const { return !writers.empty(); }
    bool overwrites(const std::string &path) const;
    bool check_stats(unsigned port, uint16_t device) const;

private:
    void check_file(const std::string &path, bool output, bool replay);
    using File = std::pair<dev_t, ino_t>;
    std::set<File> inputs, outputs;
    std::set<std::pair<File, std::string>> destinations;
    std::set<size_t> readers, writers;
};
