# TRex on Apple Silicon

The native Python console can control an existing TRex server. To generate
traffic on the Mac, build the C++ engine as well. It supports interactive
[stateless traffic (STL)](#send-one-packet-locally), interactive
[Advanced Stateful TCP and UDP (ASTF)](#run-tcp-and-udp-locally),
[ASTF batch runs](#run-astf-in-batch-mode) and
[classic Stateful (STF) capture profiles](#run-classic-stateful-traffic)
with the legacy stack.
All modes default to one worker per port pair. Use `-c` or YAML `c` to run
[multiple queues](#workers-and-queues).

Other starting points: [CLI coverage](#cli-coverage), [offline simulators](#offline-simulators),
[NIC discovery and YAML](#discover-ports-and-create-yaml), [PCAP ports](#use-pcap-file-ports),
[shared Intel Ethernet](#share-intel-ethernet-with-macos),
[latency and warm-up](#latency-only-and-warm-up),
[EMU](#run-emu), [BIRD](#bird-and-tx-routing),
[management daemon](#manage-trex-over-json-rpc) and
[JavaFX GUI](#stateless-gui-and-packet-editor).

The tested setup uses TRex v3.08 (`db856e1`), Darwin DPDK 26.11.0
([`e6edc4e` on `fixes`](#dpdk-changes)), and arm64 macOS 27.3.1.
The default tests use PCAP files and the Thunderbolt driver's in-process
loop with two or four ports. See [hardware validation](#hardware-validation)
for the separate tests with physical interfaces.

## Console only

From the repository root, use [uv](https://docs.astral.sh/uv/) to create a
native Python 3.11 environment:

```sh
uv venv --python 3.11 .venv
uv pip install --python .venv/bin/python -r macos/requirements.txt
./scripts/trex-console --help
```

The console uses native PyZMQ and PyYAML with TRex's bundled Scapy. Python
3.13 removed `cgi`, which this Scapy version imports. To use an existing
environment, set `TREX_PYTHON` to its interpreter's absolute path.

To inspect an existing server, replace `SERVER` with its hostname or address:

```sh
cd scripts
./trex-console -r -s SERVER
```

`-r` connects read-only. Use `portattr -a` and `stats -a` at the read-only
prompt to inspect all ports. Without `-r` the console tries to acquire all
available ports. In STL, `-a 0 1` at launch requests specific ports.
ASTF acquires all ports together.
Interactive history lives in
`~/Library/Application Support/TRex/console/`. Piped commands skip history.

## Build a local engine

Use Apple Clang, a macOS SDK with libpcap, Thunderbolt RDMA headers and `librdma`
(26.2 or later), Git, Python 3, Meson, Ninja, and arm64 ZeroMQ with its C
headers. The tested toolchain used Apple Clang 21, SDK 27.3, Meson 1.13.1,
Ninja 1.13.2 and libzmq 4.3.5. With Homebrew, run
`brew install meson ninja zeromq uv` to install the extra tools and ZeroMQ.

By default the build uses `../dpdk-macos` beside `trex-macos/`. Select
the `fixes` revision above. The engine links the realmlx5
DevX and Direct Rules static libraries even for loopback. With the
realmlx5 SDK installed, run this from `trex-macos/` after setting up the
console:

```sh
python3 macos/build.py --build-dpdk -j8 check
```

If another project switches branches in `../dpdk-macos`, use a detached
worktree. The optional `macos/build/dpdk-source` symlink keeps subsequent
builds on that checkout. Both the symlink and the builds stay local.

```sh
git -C ../dpdk-macos worktree add --detach ../dpdk-trex-e6edc4e e6edc4e
mkdir -p macos/build
ln -s ../../../dpdk-trex-e6edc4e macos/build/dpdk-source
python3 macos/build.py --build-dpdk -j8 check
```

An explicit `DPDK_SOURCE` takes precedence over the symlink. If you set
only `DPDK_BUILD` to an existing build, its Meson metadata selects the
source. Otherwise the script checks the cached source path before
running Meson or Ninja. Use a fresh build directory for another checkout.

The build looks for matching `realmlx5-devx` and `realmlx5-dr`
`pkg-config` entries, then checks `/usr/local`. The tested SDK version
is `1.0fc1` (libraries built from `realmlx5` at `2954fbd`). It provides
`include/realmlx5_devx_shim.h`,
`lib/librealmlx5devx.a` and `lib/librealmlx5dr.a` under one prefix.
The offline checks use software loops and a mock DevX backend for driver
tests. The physical results below identify their own driver builds.

You can also use a source build without installing a kernel driver.
The next location checked is `../realmlx5` (header in `lib/devx/include`,
both archives in `build`). The previous directory name `../MCDMA` and
the two older sibling checkouts remain supported. To select
the latter explicitly, using `realmlx5-devx` at `d81fd63` and
`realmlx5-dr` at `37162aa`:

```sh
make -C ../realmlx5-devx build/librealmlx5devx.a
make -C ../realmlx5-dr build/librealmlx5dr.a
MLX5_ROOT=.. python3 macos/build.py --build-dpdk -j8 check
```

An explicit `MLX5_ROOT` selects just that SDK. Loopback needs no RDMA
enablement, cable or `sudo`. On an SDK change, `--build-dpdk` updates
the standard include and library flags in the default build. It preserves
custom flags and leaves existing `DPDK_BUILD` configurations alone.
The engine checks Ninja's dependency log for the actual DevX header used
to build the mlx5 driver. If it is stale, missing or from another SDK,
use a fresh `DPDK_BUILD` with `--build-dpdk`.

`--build-dpdk` configures a dedicated static build on first use and updates
it on subsequent runs. It adds `net/intel/e1000` and `net/pcap` to older
`build-trex` driver lists. Include both in a custom `DPDK_BUILD`. The engine
and simulators use TRex's BPF API with the system libpcap compiler and
interpreter. This keeps the PCAP driver and packet filters on the same
libpcap implementation. No separate Homebrew libpcap is required.
`macos/build.py` reads the upstream source lists from `linux_dpdk/ws_main.py`
and links against the external DPDK archives. The executable is
`macos/build/t-rex-64`. For incremental TRex builds, use
`python3 macos/build.py -j8`; append `check` to rerun the tests.

| Environment variable | Default or purpose |
| --- | --- |
| `DPDK_SOURCE` | DPDK checkout. Defaults to the local `macos/build/dpdk-source` symlink when present, then `../dpdk-macos`. |
| `DPDK_BUILD` | Defaults to `build-trex` under the selected checkout. |
| `MLX5_ROOT` | SDK install prefix, `realmlx5` source root, or parent of both `realmlx5-*` checkouts |
| `ZMQ_PREFIX` | Prefix containing `include/zmq.h` and `lib/libzmq.dylib`; probes `/opt/homebrew/opt/zeromq`, `/opt/homebrew/anaconda3`, then `/usr/local` |
| `TREX_PYTHON` | `.venv/bin/python` under the repository root, for the console, launchers, tools and tests |

## Offline simulators

Set up the Python environment above, then use Apple Clang and Ninja to
build both simulator variants. This target uses TRex's simulator source
list, packet buffers and scheduler. It runs without Darwin DPDK, the
mlx5 libraries or a network interface.

```sh
python3 macos/build.py --sim -j8
cd scripts
./stl-sim -f stl/udp_1pkt.py -l 64 -c 3 -o '../macos/build/stl packets.pcap'
./astf-sim -f astf/http_simple.py --pcap -o ../macos/build/http
./astf-sim -f astf/http_simple.py -r --pcap --full -d 1 -o ../macos/build/full.pcap
./bp-sim -f cap2/dns.yaml --pcap -d 0.5 -o ../macos/build/dns.pcap
```

`stl-sim` merges the three workers' captures in timestamp order. The
first ASTF example writes `http_c.pcap` and `http_s.pcap`; `--full`
simulates the entire profile into one capture. Both wrappers use
`bp-sim-64-debug` by default and accept `-r` for release. `bp-sim` uses
the release binary unless its first argument is `--debug`. Bound packet
counts or duration to keep captures small.

## Discover ports and create YAML

From `scripts/`, use `trex-cfg` to read IOKit and `ifconfig`. Discovery
and YAML creation leave interfaces and drivers untouched. Creation and
`--cfg` use the built engine's offline validation.

```sh
./trex-cfg -s
./trex-cfg -s --json
./t-rex-64 --dump-interfaces
./trex-cfg --loopback --workers 3 -o ../macos/build/three.yaml
./trex-cfg --cfg ../macos/build/three.yaml
```

Use `-c PORT ...` to **create** a configuration; `--workers N` sets the
engine's `c` value. Use a BSD name, `rdma_enN`, a PCI address from the
listing, a [PCAP port](#use-pcap-file-ports) or `dummy`. The PMD column
identifies the driver chosen for a discovered port. A dash means the
port has no matching PMD in its current configuration. For example,
`- / com.apple.DriverKit-AppleEthernetMLX5` means the Apple driver owns
the port. Direct ConnectX access requires `mlx5 / RealMLX5CX5Native`;
supported Intel I225/I226 ports require `igc / PCIPass`. Discovery and
`-c` never change driver bindings.

An `active` link can persist while realmlx5 has quarantined a port.
In that state the listing shows `- / RealMLX5CX5Native (quarantined)`,
and `-c` rejects the port by BSD name or PCI address until the driver
recovers. JSON includes `Quarantined` when the driver publishes the flag.
`--cfg` checks existing YAML offline and does not query driver health.

Substitute names and peer MACs from your setup:

```sh
./trex-cfg -c rdma_en6 --dest-macs 02:00:00:00:00:02 --mtu 4070
./trex-cfg -c en15 en14 --workers 3 --rx-desc 512 --tx-desc 512
```

Output goes to stdout or a **new** file with `-o`. An odd port count gets
a final `dummy`. By default each port targets the paired local port's MAC.
With a dummy peer, an unknown peer MAC or a different topology, supply
`--dest-macs` for all real ports in order. For mlx5, the tool defaults to
`share_port=1` and generates local unicast source MACs. In a configuration
with an Intel PCIPass port, it adds `,share_port=1` only to the mlx5 PCI
addresses. Specify `--src-macs` for assigned test addresses. Verify every
address with other port users before opening hardware. `--exclusive`
generates a configuration for dedicated PCI ports.
See [hardware precautions](#port-selection-and-hardware-precautions).

## Send one packet locally

From the repository root in terminal 1:

```sh
cd scripts
./t-rex-64 -i --software -c 1 --cfg cfg/loopback.yaml --check-config
./t-rex-64 -i --software -c 1 --cfg cfg/loopback.yaml --iom 0
```

`--check-config` prints the port mapping and DPDK arguments before EAL
initialization, then exits. For [loopback.yaml](../scripts/cfg/loopback.yaml)
expect two `net_thunderbolt` devices with `dev=loop_trex` and `--no-pci`.
The reported 80 Gbit/s link speed is simulated.

From the repository root in terminal 2:

```sh
cd scripts
./trex-console -s 127.0.0.1
```

At the `trex>` prompt, run these commands one at a time. Let the burst
finish before checking `stats`; an immediate query can precede RX completion.

```text
portattr
start -p 0 -f stl/udp_1pkt_simple_burst.py
stats
quit
```

On a fresh loop, expect one packet sent on port 0 and received on port 1.
`quit` exits the console. Press Ctrl+C in terminal 1 to stop the engine.
Use `--no-key` when running without keyboard controls. The engine binds
RPC and statistics to `127.0.0.1` only. If the default ports are busy, set
distinct `zmq_rpc_port` and `zmq_pub_port` values in a copy of the YAML and
pass the same values to the console with `-p` and `--async_port` (defaults
4501 and 4500, respectively).

## CLI coverage

The v3.08 comparison uses `db856e1` as the baseline. The engine parser
retains all 85 upstream spellings and adds `--check-config`. The console
retains all 18 argument definitions. The clients register 41 STL and 52
ASTF commands, before console built-ins and plugins. Use `help` on the
connected server for its command list. These counts measure registration.
The loopback checks exercise the following workflows:

| Workflow | Coverage |
| --- | --- |
| Inspection | `--dump-interfaces`, `--cfg`, `--check-config`, `--limit-ports`, `-c`, `--software`, queue counts, memory sizing and invalid arguments. Use separate arguments (`-c 2`) and full option names. |
| Interactive | `-i` with `--stl` (default) or `--astf`, console mode detection, acquisition, read-only statistics, capture, history, TUI and profile startup. |
| Batch | `-f` selects STF; `--astf -f` selects ASTF. Tested rate, duration, IPv6, tunables, client groups, masks, server-only mode, `--nc`, queue drops, latency, warm-up, RX checks and NAT learning. |
| Services and shutdown | `--emu`, `--emu-zmq`, `--emu-zmq-tcp`, `--scapy-server`, `--bird-server`, `--no-key`, `--no-termio`, `--iom`, `-pubd`, RPC shutdown, Ctrl+C and SIGTERM. |

For automation, put one client, `capture` or plugin command per line in a text
file. Blank lines and lines starting with `#` are skipped. `plugins load`
and `plugins unload` change the commands available to subsequent lines.
Use the interactive prompt for built-ins such as `history` and `tui`.

```sh
# From scripts/, against the local interactive server
printf 'portattr -a\nstats -a\n' > inspect.txt
./trex-console -s 127.0.0.1 --batch inspect.txt </dev/null
```

The first failed command reports the filename and line, unloads plugins
and exits with status 1. A failed connection or acquisition also returns 1.
Command help (`-h`) succeeds. After a successful script the console
keeps its loaded plugins and reads stdin, so redirect it for unattended
runs. `-r` starts without acquiring ports. `--tui` opens a read-only
dashboard in a terminal at least 111 columns by 45 rows; press `q` to exit.
`--xtui` displays the same panels in a separate Tk window. `--top`
opens it above other windows. From the prompt, `tui -x` launches a
separate read-only process. These modes require Tk for the selected Python.

### Diagnostics and queue startup

```sh
# From scripts/, no physical NICs
./t-rex-64 -i --cfg cfg/loopback.yaml -c 3 --send-debug-pkt 5
./t-rex-64 --astf -f astf/udp1.py --cfg cfg/loopback.yaml -s -d 1 -m 10 --astf-emul-debug
```

`--send-debug-pkt` sends on the first pair and dumps received packets
across all queues, then closes the ports. Use `-i` without services.
Types 1, 2, 3 and 4 send ICMP, UDP, TCP and ARP; 61, 62 and 63 use
ICMPv6, UDPv6 and TCPv6. Each sends two frames from port 0 and one
from port 1, skipping dummy ports. Type 5 sends 50 different IPv4 UDP
tuples from the first real port to inspect RSS. A down link or failed
send fails the command. The receive count includes any other traffic
on those queues. The legacy hardware filter tests (100–102) require
queue rules absent from the Darwin software path.

In STF and ASTF batch mode, `-s` overrides YAML `c` with one worker
per active pair. `--astf-emul-debug` prints application events, including
transmit and receive commands. Use low rates with tracing. `--rt` requests
the maximum POSIX `SCHED_FIFO` priority on each data and RX thread.
It does not guarantee hard real-time execution. `--defer-start-queues`
requests separate queue startup per port and direction. If the driver
rejects it, TRex reports this and starts those queues with the device.
The Thunderbolt loop and the I225 exercise this fallback in both directions.
The shared ConnectX-5 accepted the request but started all three RX and
three TX queues per port with the device.
With `net_pcap`, the tests verify deferred activation of three RX and
three TX queues on each port. Files are opened at device probe time.
If setup succeeds, the startup log distinguishes queues already running
from queues verified to move from stopped to started. Drivers without
queue information report `state unavailable` after a successful call.

`--checksum-offload` requires explicit IPv4, TCP and UDP TX support
on every real port. Offline checks report the requirement. Live setup
checks device capabilities. The Thunderbolt PMD rejects the request.
For `net_pcap`, TRex rejects it during preflight before creating TX files.
The [I225](#intel-i225-lmvp-over-pcie) and
[ConnectX-5](#three-queue-connectx-5-astf) passed physical checksum tests.
RX-check packets keep software checksums for their extra IP headers.

`--mlx5-so` uses the linked Darwin mlx5 PMD. For `--mlx4-so`, `--mana-so`,
`--ntacc-so` or `--bnxt-so`, set `TREX_MLX4_PMD`, `TREX_MANA_PMD`,
`TREX_NTACC_PMD` or `TREX_BNXT_PMD` respectively to an absolute path
to a trusted native library built for the same DPDK. The launcher passes
it to EAL with `-d`; `--check-config` only checks the path. These four
drivers are not bundled. Native library loading was exercised with a
test build of DPDK's null driver; their vendor hardware remains untested.

**Limits and defaults**

- `--flip`, `-p`, `-e`, `--active-flows`, `--rx-check` and `--learn*`
  require classic STF. `--hops` requires `--rx-check`; only the older Intel
  hardware filters consume it. The Darwin software path does not filter
  by hop count. `--x710-reset-threshold` is also driver-specific.
- `--arp-refresh-period 0` disables gratuitous ARP. `--limit-arp-request 0`
  allows unlimited attempts to resolve a gateway. `-w 0` skips the link
  wait and a port can still be down at startup.
- Software checksums, software flow counters, device close on shutdown and
  Scapy off are defaults. `--checksum-offload-disable`, `--tso-disable`,
  `--lro-disable`, `--no-hw-flow-stat`, `--close-at-end` and
  `--no-scapy-server` are normally redundant. `--no-ofed-check` and
  `--ignore-528-issue` are compatibility switches. Use the YAML VLAN
  settings for tagged traffic; `--vlan` is an older filter hint. `--pcap`
  selects a simulator output format and does not start a live capture.
- `--unbind-unused-ports` reports that Linux i40e unbinding does not apply
  and leaves unused ports alone. `--ut` is simulator-only. Linux network
  namespaces and hard CPU pinning remain unavailable. Core dumps depend
  on the OS settings.
- `--prefix` selects the instance name in startup and EAL diagnostics.
  Darwin uses private memory by default and has no hugetlbfs files.
  Give concurrent instances distinct ports, devices and service endpoints.

## Capture packets from the console

With the STL loopback engine running, enter these commands at `trex>`:

```text
capture record start --rx 1 --limit 10 -f "udp and dst port 12"
start -p 0 -f stl/udp_1pkt_simple_burst.py
capture show
```

Once `Matched` reaches 1, use the ID printed by `capture record start`.
For ID 1, run `capture record stop --id 1 -o "one packet.pcap"`. A buffered
recorder stays on the server across console disconnects, so a second
`--batch` script can fetch it. Omit `-o` to discard it. For a BPF counter
that stores no packets, use `--limit 0` without an endpoint. To store
only a packet prefix, add `--snaplen 45` at capture start. The buffer
holds at most 45 bytes per packet; the saved PCAP retains the original
wire length. A smaller snapshot on fetch can shorten that prefix further.

To record directly to disk on the engine, use
`capture record start --rx 1 -e "file:///one burst.pcapng?pcapng"`.
Stop the returned ID without `-o`. The engine keeps the named file in
its working directory and refuses to overwrite an existing file. TRex
appends the path to `file:///`, so absolute paths have four slashes,
as in `file:////tmp/one.pcap?pcap`. A directory ending in `/` creates a
temporary recording. Use `capture record stop --id ID -o "local copy.pcap"`
to save it before removal. Local saves need no SSH server. If copying
fails, retry the same ID with a valid destination. The stopped capture
remains available until saved, cleared or the engine exits. On orderly
shutdown, the engine flushes named files and removes temporary recordings.
For a remote engine the client uses `rsync` and the console username.
The filename travels in a NUL-delimited file list, so spaces and quotes
are preserved even with macOS `openrsync`. Use an absolute path or a path
relative to the remote login directory, without `..` components. With an
SSH tunnel to localhost the client assumes the file is local.

For a live PCAPNG file, run:

```text
capture monitor start --rx 1 -f "udp and dst port 12" --snaplen 45 -o "live capture.pcapng"
start -p 0 -f stl/udp_1pkt_simple_burst.py
capture show
capture monitor stop
```

Wait for the match before stopping. This saves 45 bytes of the 60-byte
frame and preserves its original length. Use `.pcap` for classic PCAP or
omit `--snaplen` for full frames. The monitor binds to loopback for a
local server, drains pending blocks on stop or console exit, and checks
the serialized byte count reported by the native engine. Without `-o` it
prints packets; `-v` shows decoded fields and `-p` opens a private FIFO
for Wireshark:

```text
capture monitor start --rx 1 --pipe --snaplen 45
start -p 0 -f stl/udp_1pkt_simple_burst.py
capture monitor stop
```

The console looks for `wireshark` on `PATH`, then in `/Applications`
and `~/Applications`. Set `TREX_WIRESHARK` to a specific `Wireshark.app`
or executable beside `dumpcap` to override discovery. If no app is
found, run the printed command within 30 seconds. An early exit, connection
timeout or stalled write stops the monitor and removes the FIFO. A normal
stop drains pending frames and leaves the viewer open. The live preview
uses a 100-packet cyclic buffer; select `-o` for sustained recording.
On Wireshark 5.0.1, `tshark` verified all 20 frames of a three-worker
loopback burst, each with 45 bytes captured and 77 bytes on the wire.

STL receive and transmit capture work with one or multiple workers in
normal mode. Use `--tx 0` to record packets sent on port 0. Each worker
records the packets it consumes locally. Packets forwarded to the RX
core for service processing are captured there once. Filters can inspect
the entire packet, including shared payloads in separate buffers, before
snapshot truncation. `capture clear` removes **all** captures on the server.

## Use PCAP file ports

`net_pcap` uses files as DPDK receive queues and transmit destinations.
Use it to inspect generated traffic without a cable or access to `/dev/bpf*`.
For example, from `scripts/`, write the two sides of an STF DNS run to
separate files in a fresh directory:

```sh
run=$(mktemp -d)
./trex-cfg -c "net_pcap0,tx_pcap=$run/client.pcap" "net_pcap1,tx_pcap=$run/server.pcap" -o "$run/dns.yaml"
./t-rex-64 --cfg "$run/dns.yaml" -f cap2/dns.yaml --check-config
./t-rex-64 --cfg "$run/dns.yaml" -f cap2/dns.yaml -d 1 -m 20 --defer-start-queues -pubd --iom 0
tcpdump -nr "$run/client.pcap"
tcpdump -nr "$run/server.pcap"
```

This example produced 20 requests and 20 responses. TX-only ports have
no incoming traffic. Their `Total-rx-pkt` is zero, and the TX/RX difference
does not measure file loss. ASTF needs a responding peer for a complete
exchange. For connected local endpoints use the [loopback example](#send-one-packet-locally).

To read the files back once, create a second configuration and run a UDP
diagnostic. The two receive queues read the files and discard outgoing
diagnostic packets:

```sh
./trex-cfg -c "net_pcap0,rx_pcap=$run/client.pcap" "net_pcap1,rx_pcap=$run/server.pcap" -o "$run/read.yaml"
./t-rex-64 --cfg "$run/read.yaml" -i --send-debug-pkt 2 -pubd --iom 0
```

In hand-written YAML, use a quoted `interfaces` entry such as
`"--vdev=net_pcap0,rx_pcap=in.pcap,tx_pcap=out.pcap"`. `trex-cfg -c`
adds `--vdev=` and generates local unicast source MACs. Paths are relative
to the engine's working directory. Spaces are supported; avoid commas,
equal signs and line breaks in filenames.

- **Outputs:** Startup creates or **truncates every `tx_pcap` file**,
  including files for unused queues. Use a private directory and fresh
  names. New files have mode `0600`. Existing outputs must be writable
  regular files, empty or recognizable as Ethernet captures. TRex rejects
  symlink outputs, duplicate destinations, aliases of RX files and aliases
  of STF capture inputs. `--check-config` checks paths, headers and the
  first input record without creating or truncating files.
- **Errors:** If the capture header cannot be written, startup fails.
  A packet read or write error on a file queue produces a per-port
  diagnostic and a nonzero exit status at shutdown. Check `ierrors`,
  `rx_nombuf` and `oerrors` while running. A failed write can leave an
  incomplete record. DPDK counts the affected burst and subsequent packets
  on that queue as errors. Restart with a fresh output path to keep the
  partial file.
- **Inputs:** Each `rx_pcap` opens an independent Ethernet capture. The
  driver reads on demand without pacing by capture timestamps. TRex skips
  the startup drain on these ports. Polling starts with the engine, so an
  interactive client can connect after a short file has already ended.
  `infinite_rx=1` preloads a nonempty file per queue and repeats it. Leave
  room in the packet pool for copies. A failed bulk allocation increments
  `rx_nombuf` by the requested burst size. Alternatively, `eof=1` reports
  link down once all configured RX queues have reached the end of their
  files. This includes queues started separately and excludes extra streams
  beyond the worker count. TRex continues running after the link event.
- **Workers:** Repeat each supplied direction at least once per worker,
  in queue order. For two workers, use e.g.
  `"--vdev=net_pcap0,tx_pcap=q0.pcap,tx_pcap=q1.pcap"` and `c: 2`.
  The PMD supports up to 16 queues per direction, subject to the DPDK
  limit of 32 arguments per device. `snaplen` defaults to 65535; set it
  between `port_mtu + 14` and 262144. At MTU 1500, use at least 1518
  bytes for a full VLAN frame. For QinQ, the inner tag uses four bytes
  of the MTU. The Ethernet FCS is outside the capture length.

Live Ethernet uses `iface=enN` for a single bidirectional queue, with
optional `phy_mac=1`, or separate `rx_iface`, `rx_iface_in` and `tx_iface`
arguments. `rx_iface` captures both directions. With `rx_iface_in`, probe
or restart fails if libpcap cannot restrict capture to inbound packets.
Choose either files or live interfaces per direction. Live
handles require BPF device access, request promiscuous mode and can
transmit on the host network. Use only an authorized Ethernet interface.
The automated tests check the syntax offline; live BPF access was unavailable
on the test Mac.

## Run TCP and UDP locally

Stop the STL engine first if it is using the same ports. In terminal 1,
start ASTF on the in-process loop:

```sh
cd scripts
./t-rex-64 -i --astf --software -c 3 --cfg cfg/loopback.yaml --iom 0
```

In terminal 2, run `cd scripts` and `./trex-console -s 127.0.0.1`. The
console detects `Advanced Stateful`. At `trex>`, start the bundled
[HTTP profile](../scripts/astf/http_simple.py):

```text
start -f astf/http_simple.py -m 5 -d 2
```

`-m` multiplies the profile's connection rate. `-d 2` starts new connections
for two seconds, then lets existing connections finish. Use `profiles` to
check progress. Once the profile returns to `STATE_ASTF_LOADED`, run
`stats -a`. The client and server `tcps_closed` counts should match. Each
HTTP request sends 249 bytes and receives 32,094 bytes from the server.

Try a [UDP request and reply](../scripts/astf/udp1.py) over IPv6:

```text
start -f astf/udp1.py --ipv6 -m 30 -d 2
```

After completion, compare `udps_sndpkt` on each side with `udps_rcvpkt`
on the other using `stats -a`. Use `stop` to end a running profile,
`quit` to leave the console and Ctrl+C in terminal 1 to stop the engine.

The upstream ASTF engine runs both endpoints. Even ports originate
connections and odd ports respond. The Mac completes TX checksums in
software by default and limits TCP MSS to the configured MTU less the IP and TCP
headers. Smaller profile MSS values are preserved. Size UDP datagrams to
fit the MTU. Keep full service mode off during traffic so the ASTF workers
receive TCP and UDP packets.

## Run ASTF in batch mode

From `scripts/`, run a profile directly. The engine starts traffic, prints
final counters and exits. These examples use the in-process loop:

```sh
./t-rex-64 --astf -f astf/http_simple.py -d 30 -m 100 -c 3 --cfg cfg/loopback.yaml
./t-rex-64 --astf -f astf/udp1.py --ipv6 -d 2 -m 30 -c 3 --cfg cfg/loopback.yaml --iom 0
./t-rex-64 --astf -f astf/http_manual_cli_tunable.py -t size=4096 -d 2 -m 10 --cfg cfg/loopback.yaml
```

Use `-d` to bound the run (default 3,600 seconds). Allow for the upstream
scheduler's 100 ms delay before the first connection. Existing connections
can take longer to close; `--nc` skips that wait. `-m` multiplies the
profile's connection rate and defaults to 1. `--iom 0` hides the live
display. The final `ASTF pair … queue …` lines show packets received on
each queue before software redirection. Check `redirect_drop`, the
`Total-` counters and the client/server TCP or UDP table.

`-f` accepts an ASTF Python profile or JSON exported with
`ASTFProfile.to_json_str()`. Python profiles run as your user; load only
trusted files. The launcher uses `ASTFProfile.load()` and passes JSON to
the engine through an anonymous file descriptor. `-t name=value,...`
applies only to Python profiles. `--check-config` skips Python execution
and checks supplied JSON, including schema, program and buffer references,
template groups and IP pools. Normal runs check the exported JSON before
initializing DPDK. `--client-cfg FILE` (also `--client_cfg`) loads client
groups from YAML before opening ports. Group `count` must be in 1..4294967295.
For STF and parsed ASTF profiles the first client address on each port
pair must map to a group, even without latency probes. This check does
not verify every address or resolve gateway MACs offline.
The control thread builds all worker profiles after port setup.
If a build fails, TRex closes the ports before any worker starts.
Normal completion and SIGTERM both print final counters before releasing
the profiles.

For separate hosts, start the server first with `--astf-server-only`.
On the client, use `--astf-client-mask 0x1` for port 0 or `0x5` for
ports 0 and 2. The mask selects even, non-dummy ports by bit number.
By default all eligible clients run. The two role options are mutually
exclusive. Use the same profile and IP version on both hosts.

## Run classic Stateful traffic

Use `-f` with a TRex YAML profile. The native STF engine schedules both
directions of each captured flow, replacing client and server addresses
and ports from the profile's generator pools. Use ASTF when you need
live TCP endpoints that respond to the peer.

Run these commands from `scripts/`. The bundled profiles resolve their
capture paths relative to the working directory. The first command checks
the profile, reads its captures and prints the port map without opening
devices. The other commands run on the private loop and exit automatically.

```sh
./t-rex-64 -f cap2/http_simple.yaml -c 3 --cfg cfg/loopback.yaml --check-config
./t-rex-64 -f cap2/http_simple.yaml -d 2 -m 100 -c 3 --cfg cfg/loopback.yaml --iom 0
./t-rex-64 -f cap2/dns.yaml -d 2 -m 72 -c 3 --cfg cfg/loopback.yaml --learn-verify --rx-check 1 -l 50
```

`-d` sets the time in seconds for starting new flows, including fractional
seconds. Omitting it uses the YAML `duration`. `-m` multiplies each
template's `cps`. Flows normally finish after the last scheduled start.
Use `--nc` to stop without waiting for long captures to finish. For example:

```sh
./t-rex-64 -f cap2/sip_short1.yaml -d 0.5 -m 72 -c 3 --cfg cfg/loopback.yaml --nc --iom 0
```

Check that `Total-tx-pkt`, `Total-sw-tx-pkt` and `Total-rx-pkt` agree on
the loop. The `STF pair … queue …` lines break down reception by port and
queue. `-v 7` dumps the first received frame on each active queue. These
dumps contain payload bytes. `--iom 0` hides the live display and keeps
the final counters.

- **Captures:** Use complete, unfragmented Ethernet/IP/TCP or UDP packets
  with nondecreasing timestamps. The engine reads the templates once
  before EAL initialization. It checks generator pools, timing, packet
  lengths, plugin edits and the resulting MTU. The native STF launcher
  runs without a Python interpreter.
- **IPv6 and MTU:** `--ipv6` accepts native IPv6 and converts IPv4
  templates. Size `port_mtu` for the largest resulting IP packet, including
  any options. For [HTTP](../scripts/cap2/http_simple.yaml), IPv6 conversion
  needs MTU 1520; adding `--rx-check` needs 1544. Set `port_mtu: 4070` in
  a copy of the loop configuration to try both. The DNS example fits 1500.
  Dynamic payload and DHCP plugins require IPv4.
- **Verification:** `--rx-check N` samples roughly one flow in `N` and
  inserts 24 bytes of metadata per sampled packet. `--rx-check 1` samples
  every eligible flow. Compare `rx_check Tx` with `rx_check Rx` and look
  for `rx_check verification : OK`. `-l 50` schedules 50 latency probes
  per second per port. `--l-pkt-mode 1` selects ICMP probes.
- **NAT:** `--learn-verify` exercises IPv4 learning on the loop with no
  translation. Check `Total NAT opened`, `NAT time out` and `NAT learn
  errors`. Learning requires a compatible capture without IP options
  or payload plugins. `--learn-mode 1` uses the TCP handshake; mode 2
  uses an IPv4 option; mode 3 assumes unchanged server sequence numbers.

For a single physical port with a `dummy` partner, see the
[Thunderbolt reflector example](#stf-and-latency-with-a-reflector).

## Latency-only and warm-up

Both STF and ASTF batch modes take `-l PPS` per selected port. Add `--lo`
to suppress the profile traffic, or `-k SECONDS` to run a probe-only
warm-up before measurement. Both options require `-f` and `-l`. `-k`
takes a positive integer; `-d` sets the measured duration separately.
Use a hexadecimal `--lm` mask to select transmitting ports by bit number.
These examples run from `scripts/`:

```sh
./t-rex-64 -f cap2/dns.yaml --cfg cfg/loopback.yaml -l 50 --lo --lm 1 -k 1 -d 2
./t-rex-64 --astf -f astf/udp1.py --cfg cfg/loopback.yaml -c 3 -m 50 -l 50 -k 1 -d 2
```

The first example sends 50 warm-up probes and measures 100 probes from
port 0. The second starts UDP flows and latency probes after warm-up.
The probe phase uses TX queue zero and polls every RX queue while the
profile workers are idle. TRex drains the queues and resets its measurement
baseline before the timed run. Check `Warm-up complete`, `Total-tx-pkt`,
`Total-rx-pkt` and `latency-any-error`. On a request/reply path, the
server can start one interval later while it learns the return address.
`--rx-check` requires template traffic and cannot be combined with `--lo`.

For `--lo` or after an explicit `-k` warm-up, maximum latency includes
the first measured probe. Even a run shorter than one display interval
reports the final histogram. With a `dummy` partner, TRex continues the
sequence observed during warm-up on the receiving port. Compare the
packet counts at both ends as well: a dummy partner has no TX count
against which TRex can check for missing replies.

## Run EMU

Use the `macos` checkout of [TRex EMU](https://github.com/cisco-system-traffic-generator/trex-emu)
in `../trex-emu-macos` (local `567f747`, based on `e1bef8e`). The Go build uses cgo,
`pkg-config` and native libzmq. Set `GO` to the Go executable and
`TREX_EMU_SOURCE` to the checkout if needed. The tested build used Go
1.27.5 and EMU 2.92.

```sh
python3 macos/build.py --emu
cd scripts
./trex-emu -V
./t-rex-64 -i --cfg cfg/loopback.yaml -c 3 --emu --iom 0
```

In another terminal, run `./trex-console --emu` from `scripts/`, then:

```text
service --emu
emu_load_profile -f emu/simple_emu.py -t --clients 2
emu_show_all
emu_remove_profile
quit
```

`service --emu` enables the filtered service mask for non-TCP/UDP, DHCP,
transport and mDNS traffic. Use this filter with multiple workers. In
interactive STL and ASTF, the launcher waits for the engine's local sockets,
starts EMU and stops both processes when either exits. Stop the engine
with Ctrl+C.

For batch use, save the commands above through `emu_remove_profile` as
`emu.txt` and run `./trex-console --emu --batch emu.txt </dev/null`.
`--emu` loads the plugin before line 1. With standalone `trex-emu -d`,
omit `service --emu` from the file and use `--emu-only-server 127.0.0.1`
in place of `--emu`.

For separate processes, start the same engine with `--emu-zmq` in place
of `--emu`, then run `./trex-emu` independently. `./trex-emu -d` uses a
dummy packet channel for standalone RPC and profile tests. EMU RPC listens
on `127.0.0.1:4510` (`TREX_EMU_PORT` for the supervisor, `-p` for standalone,
`--emu-server-port` for the console). The engine binds TCP ports 4511 and
4512 for packet exchange. To change the pair, set the YAML field
`ezqm_ch_port` to the first port and use the matching `-l` on standalone
EMU. Keep these ports separate from TRex RPC and statistics.

### Use EMU clients for ASTF traffic

From `scripts/`, start a private ASTF loop with EMU:

```sh
./t-rex-64 -i --astf --emu -c 3 --cfg cfg/loopback.yaml --iom 0
```

In another terminal, run `./trex-console --emu` from `scripts/`. Use
the following commands at the prompt or in a `--batch` file:

```text
service --emu
emu_load_profile -f emu/astf_loopback.py
plugins load emu_astf
plugins emu_astf sync_topo --timeout 6
topo
start -f astf/udp_topo_traffic.py -m 30 -d 1
```

The [EMU profile](../scripts/emu/astf_loopback.py) resolves gateway MACs
over ARP for the four clients of the [UDP profile](../scripts/astf/udp_topo_traffic.py).
The first two clients send untagged frames and the other two use VLAN 17.
Both gateways run on loopback port 1. Keep this example on the private loop.

`sync_topo` takes a snapshot of clients on even ports. `--family auto`
prefers IPv4 on dual-stack clients and uses IPv6 for IPv6-only clients.
Choose `--family ipv4` or `--family ipv6` to require that address family
for every client. Each needs a gateway MAC for the selected family.
The plugin uses an explicitly configured MAC first, then the resolved
gateway, then the learned router for IPv6. `--timeout` is in seconds and
defaults to a single check. Run `sync_topo` again when the EMU clients
change. Start traffic in the same console session: ASTF parses the uploaded
topology when it builds the traffic profile.

For an IPv6-only example with two tags, use the same private loop:

```text
service --emu
emu_load_profile -f emu/astf_loopback.py -t --ipv6 --qinq
plugins load emu_astf
plugins emu_astf sync_topo --family ipv6 --timeout 6
topo
start -f astf/http_simple_cc.py -m 10 -d 1
```

EMU resolves both gateways using IPv6 neighbor discovery. The first pair
of clients uses stacked 802.1Q tags 101/17; the other pair uses an 802.1ad
outer tag 103 and 802.1Q inner tag 17. ASTF accepts `vlan=[outer, inner]`
and `outer_tpid=0x88a8` on `TopoVIF` (default `0x8100`). VLAN IDs are
1–4094. Supply a resolved MAC for 802.1ad or IPv6 gateways in hand-written
topologies.

ASTF's generator still uses 32-bit keys. For an IPv6 client, use the low
32 bits in the profile: `2001:db8:fb::1000:1` maps to `16.0.0.1`.
The IPv6-only VIF supplies the upper 96 bits on the wire and selects IPv6
automatically. Server prefixes come from the ASTF profile. The plugin
rejects duplicate keys across clients, including different namespaces
and IPv6 prefixes, before replacing the previous topology.

Use `profiles` and `stats -a` to check completion. `topo save -f lab.yaml`
saves the current topology; `topo clear`, `topo load -f lab.yaml` and
`topo resolve` restore it. JSON and trusted Python files also work.
After traffic stops, use `emu_remove_profile` and `topo clear` to reset
the two services.

The same four clients also work with `astf/http_simple_cc.py`. A
single-worker loopback run with external EMU and `--bird-server`
completed 17 TCP connections at `-m 6 -d 1` while PyBird read and reset
its own static route. The ASTF gateway MACs came from EMU.

## BIRD and TX routing

`scripts/t-rex-64 -i --bird-server` supervises a native BIRD daemon and
TRex's PyBird ZMQ server alongside interactive STL or ASTF. BIRD uses
macOS sockets. By default its routes stay in its own tables. The legacy
stack has no Linux namespaces: `add_node` and `show_nodes` are unavailable.
Use `sync_routes` to select next-hop MACs for generated packets.

Run as a regular user. The launcher looks for the native executable at
`../bird-macos/build-macos/release/bird` relative to the TRex repository
root. Set `TREX_BIRD` to an absolute executable path to override it. The
tested binary reports `3.4.1+branch.darwin.55eefb619e37`. The launcher
creates a private directory for `bird.conf` and `bird.ctl`, starting with
router ID `192.0.2.1` and only the Device protocol. It never loads the
BIRD checkout's example configuration. `--check-config` checks engine
arguments offline; executable and service checks happen at startup.

From `scripts/`, in the first terminal:

```sh
./t-rex-64 -i --cfg cfg/loopback.yaml --bird-server --iom 0
```

Wait for `PyBird listening on 127.0.0.1:4509`. In a second terminal,
run `./trex-console -s 127.0.0.1` from `scripts/`. At the prompt:

```text
plugins load bird
plugins bird show_status
plugins bird set_config -f cfg/bird-macos.conf
plugins bird wait_protocols --protocols device1 test_net --timeout 5
plugins bird show_protocols
plugins bird show_routes
plugins bird add_routes --first-ip 198.51.100.1 --total-routes 2 --next-hop "lo0"
plugins bird add_routes --first-ip 2001:db8:1::1 --total-routes 2 --next-hop "lo0"
plugins bird wait_protocols --protocols bird_cfg_routes bird_cfg_routes6 --timeout 5
plugins bird show_routes
plugins bird show_config
plugins bird set_empty_config
plugins unload bird
quit
```

The [example](../scripts/cfg/bird-macos.conf) installs a `203.0.113.0/24`
blackhole route inside BIRD. `add_routes` appends consecutive IPv4 `/32`
or IPv6 `/128` host routes. PyBird reserves `bird_cfg_routes` for IPv4
and `bird_cfg_routes6` for IPv6. Keep the double quotes around `"lo0"`:
BIRD uses them to distinguish an interface from a next-hop address.
`set_config -f` also accepts the three route generation arguments above.
Quote configuration paths containing spaces.
`wait_protocols` waits for each exact name to report `up` (default timeout
60 seconds; `0` checks once). Check `show_routes` separately for the
expected prefixes.

### Steer generated traffic

On private loopback, after `add_routes` above and before `set_empty_config`:

```text
plugins bird sync_routes -p 0 --peers bird_cfg_routes=02:11:22:33:44:55 bird_cfg_routes6=02:11:22:33:44:66
plugins bird show_tx_routes -p 0
plugins bird clear_tx_routes -p 0
```

Each mapping names a BIRD protocol and the unicast MAC to use for its
selected paths. For example, `--peers peer4=02:11:22:33:44:55` imports
the preferred unicast routes learned from BGP protocol `peer4`. Choose
MACs reachable from the selected TRex port. The plugin imports `master4`
and `master6` and ignores alternate paths, blackholes and other tables.
The longest matching prefix among imported routes determines the Ethernet
destination after STL field writes or ASTF packet generation. Unmatched
packets and multicast Ethernet destinations retain their original MACs.
The egress port, IP headers and macOS routing tables stay unchanged.

Each `sync_routes` replaces one acquired port's entire snapshot atomically.
Run it again after withdrawals, or use `--follow 30 --interval 0.5` to
refresh in the foreground while traffic runs. An unknown protocol, failed
query or invalid mapping leaves the last snapshot installed. Clearing
BIRD configuration alone does not clear the snapshot. Use `clear_tx_routes`
or release the port. Forced acquisition also clears it. Python clients can
call `trex.pybird.tx_routes.sync_routes(bird, client, port, peers)`,
`client.get_tx_routes(port)` and `client.set_tx_routes(port, [])`.

Loading the plugin normally acquires the single configuration writer;
unloading it or exiting the console releases the writer. A second console
can inspect BIRD concurrently with `-r`, without acquiring TRex ports or
the BIRD writer. For example, while the first console holds the writer:

```sh
printf 'plugins load bird\nplugins bird show_status\nplugins bird show_routes\n' > inspect-bird.txt
./trex-console -s 127.0.0.1 -r --batch inspect-bird.txt </dev/null
```

In read-only mode, the plugin rejects configuration changes. An invalid
upload leaves the last accepted configuration intact.
`set_empty_config` restores the startup configuration. Ctrl+C in the
first terminal stops all three processes and removes the directory.
Save any configuration you wish to keep separately.

**Use on a trusted machine.** PyBird RPC is unauthenticated and binds to
`127.0.0.1` only. Set `TREX_BIRD_PORT` in both terminals to change the
port. Load only trusted configurations: protocol peers use the host
network and may open listeners or send packets. The alpha rejects the
words `include`, `kernel`, `vpp`, `cli`, `log`, `mrtdump` and `mrt`,
including in comments, to avoid external configuration, route exporters,
extra control sockets and file output. This check is not a sandbox.

The Python API is `trex.pybird.pybird_zmq_client.PyBirdClient`. Call
`connect()`, then `get_status()`, `get_protocols_info()` or
`get_routes_info()`. For changes, call `acquire()` before `set_config()`
and `release()` before `disconnect()`. Configuration acceptance can
precede convergence. Use `check_protocols_up()` with exact protocol names
and verify the expected prefixes in `get_routes_info()`.

## Manage TRex over JSON-RPC

From `scripts/`, start the per-user daemon without `sudo`. The default
configuration is the private loop. The daemon snapshots the YAML at
startup. The engine starts only on a client request.

```sh
./trex_daemon_server start
./trex_daemon_server show
PYTHONPATH=automation/trex_control_plane/stf ../.venv/bin/python - <<'PY'
from trex_stf_lib.trex_client import CTRexClient
client = CTRexClient('127.0.0.1')
client.start_stateless(c=2)
try:
    print(client.get_running_status())
finally:
    client.stop_trex()
PY
./trex_daemon_server stop
```

Use `start-live` to run in the foreground, `-p` to change port 8090,
and `restart --cfg PATH` to select a new configuration. Repeat the
configuration and profile options on restart. State, the configuration
snapshot, `daemon.log` and `engine.log` live in `~/.trex/daemon/<port>/`;
`TREX_DAEMON_HOME` overrides the parent. `stop` also terminates the
managed engine and its supervised services.

The daemon supports reservations, status, statistics, logs, interactive
STL/ASTF and STF/ASTF batches. For example, use
`client.start_trex('cap2/dns.yaml', 2, l=50, block_to_success=False)` for
a short run and check `client.get_running_status()` and `client.get_trex_log()`.
Profile paths resolve from `scripts/`. Only installed profiles under
`cap2/` and `astf/` are allowed by default. Repeated `--profiles DIR`
arguments replace those roots. Trust every file there: Python profiles
execute as the daemon user. Remote file uploads, arbitrary command lines,
configuration changes and system-wide process control are disabled.

TRex control services listen on IPv4 loopback. They assume trusted local
users; a reservation provides coordination only. For management from
another machine, forward the port over SSH:
`ssh -N -L 8090:127.0.0.1:8090 USER@MAC`. Connect the client to
`127.0.0.1`. Forward ports 4501 (RPC) and 4500 (statistics) as well for
the interactive console or GUI. Starting an engine through the daemon
opens the ports in the operator's chosen configuration.

## Stateless GUI and packet editor

The Apple Silicon application uses these matching `tosva70` forks:

| Sibling directory | Source | Tested revision |
| --- | --- | --- |
| `trex-gui-macos` | [trex-stateless-gui](https://github.com/tosva70/trex-stateless-gui) with local macOS packaging, v3.08 traffic controls and batch reply validation | `60c429e` (base `fbdd181`) |
| `trex-java-sdk` | [trex-java-sdk](https://github.com/tosva70/trex-java-sdk) with UTF-8 byte counts and incomplete message handling | `1de62bd` (base `ef8598d`) |
| `trex-packet-editor` | [trex-packet-editor](https://github.com/tosva70/trex-packet-editor) with the local ZeroMQ close fix | `381d3b1` (base `5793e52`) |

Use an arm64 JDK 21 (`JAVA_HOME`) and Maven 3.9 (`MVN`). From
`trex-macos/`, build the app and start the engine:

```sh
(cd ../trex-gui-macos && bash build-macos.sh)
cd scripts
./t-rex-64 -i --cfg cfg/loopback.yaml --scapy-server --iom 0
```

Open `trex-gui-macos/target/TRex.app` in Finder. Connect to `127.0.0.1`
with RPC 4501, statistics 4500 and Scapy 4507. The optional Scapy service
uses TRex's Python environment. `TREX_SCAPY_PORT` changes its port.
On macOS, expression-valued packet fields accept Python literals. The
GUI can also inspect STL ports and statistics while Scapy is offline.

To test the editor and traffic controls with the loopback engine above,
run this from `trex-gui-macos/`:

```sh
target/TRex.app/Contents/MacOS/TRex --check-loopback=4501:4500:4507 --check-editor --check-traffic
```

Omit `--check-traffic` for a read-only editor check. The traffic check
requires both private loopback endpoints with the expected MACs, no
owners and no streams. It loads a YAML profile built from the editor's
UDP frame, validates 2,048 packets/s, sends one burst of 1,024 frames,
checks TX and RX counter deltas, removes its stream and releases both ports.
It never forces acquisition or clears counters.

For the additional `--check-controls` test, use the supervised engine
started by `macos/check_tools.py gui`. The GUI deliberately submits a
duplicate stream, checks that the rejected upload leaves no streams, then
loads two continuous streams at a combined 128 packets/s. It pauses both,
changes their combined rate to 256 packets/s, resumes, stops, and replaces
the profile with the burst above. TRex requires continuous streams without
a duration for pause. The test stops the private engine even if the GUI exits
unexpectedly.

The build packages OpenJFX 21, the matching SDK and editor, and a `jlink`
runtime. It uses `macos/build/m2` for Maven dependencies by default
(`TREX_MAVEN_REPO` overrides it). This is a local build without distribution
signing or notarization. Runtime state defaults to
`~/Library/Application Support/TRex/` (`TREX_GUI_HOME`).

## Workers and queues

From `scripts/`, try three workers on the in-process loop:

```sh
./t-rex-64 -i --software -c 3 --cfg cfg/loopback.yaml --iom 0
```

`-c N` overrides YAML `c: N` for every active port pair. TRex allocates
one RX and one TX queue per worker on each port. At startup TRex checks the
queue counts reported by each device, including in mixed configurations.
Thunderbolt currently reports up to three queues per direction. For a
Thunderbolt cable, match the worker count on both Macs: the peer must have
an RX queue for each TX queue the sender uses.

With multiple queues the STL and ASTF workers poll RX even when they have no local
streams to transmit. Expect high CPU use while idle. Packets from different
queues can arrive out of order. Use `-c 1` for tests that require a single
ordered stream.

STL and ASTF workers service RX while retrying a full TX queue so the peer can keep
sending. ASTF also does this with one queue. It saves the received packets
for the next normal pass through the flow table. After 1,024 retries ASTF
counts any unsent packets as drops and returns to the scheduler.

STF assigns TX queues to the workers and uses one RX core for all ports.
That core rotates through the queues, including queue zero, and handles
latency, NAT learning and RX checks. A full TX queue gets up to 1,024
retries. `--queue-drop` skips the retries. `Total_queue_full` counts
retry events, `Total_queue_drop` counts unsent packets, and the upstream
`Total-sw-err` includes both. `Total-pkt-drop` compares accepted TX
packets with received packets. On shutdown, the RX core polls while the
workers finish their last bursts, then drains pending packets for up to
10 ms before reporting final counters.

Use `client.get_xstats(port)` or `stats --xz --port 0 1` to inspect TX
pressure by queue. TRex adds the following counters for each configured
TX queue, starting at `trex_tx_q0_`. Take readings before and after a
stream, with the ports idle, to compare totals. `client.clear_stats()`
sets the client's baseline without resetting the device.

| Suffix | What it counts |
| --- | --- |
| `short_bursts` | Calls where the driver accepted fewer packets than requested, including retries. |
| `zero_bursts` | Short calls where the driver accepted no packets. |
| `unsent_attempts` | Sum of packet shortfalls across those calls. Retried packets can count more than once. |
| `retry_bursts` | Additional calls made by the worker to send the remainder, including successful retries. |
| `worker_drops` | Unsent packets freed by the worker after it stopped retrying or used `--queue-drop`. |

For example, when a driver accepts 24 of 32 packets, then zero of eight,
then all eight, TRex records two short bursts, one zero burst, 16 unsent
attempts, two retries and zero drops. Compare the accepted TX and peer RX
counts separately to measure loss on the path.

By default TRex needs `N × port pairs + 2` logical CPUs, including the
control and RX threads. For an explicit `platform`, use socket 0 and give
each `dual_if` an equal-length list of at least `N` thread IDs. The first
`N` IDs per pair, `master_thread_id` and `rx_thread_id` must all be distinct.
Darwin EAL records the requested CPU masks. Each worker requests interactive
QoS, and macOS decides where to schedule it. TRex's `low_end` mode selects
one worker per pair and maps all threads to the configured low-end CPU.

To test a larger configuration without opening physical devices, use
`macos/smoke.py --pcap-scale PORTS WORKERS` from the repository root.
It creates one private TX file per queue, runs STL, STF DNS and ASTF UDP,
and checks the files against the port counters. It also checks the last
port's IPv6 capture, the address range for each pair and the IPv4 and UDP
checksums. The ASTF test verifies outgoing requests only.

```sh
.venv/bin/python macos/smoke.py --pcap-scale 2 16
.venv/bin/python macos/smoke.py --pcap-scale 8 7
.venv/bin/python macos/smoke.py --pcap-scale 32 1
```

These examples require 18, 30 and 18 logical CPUs respectively.
Choose fewer ports or workers on smaller Macs.
The three examples passed on the Studio with 640, 1,120 and 640 STL
packets respectively, exactly 20 in each TX file. The same checks also
passed with 6 ports and 9 workers per pair, and with 16 ports and 3
workers per pair.

### ASTF receive steering

With multiple workers, interactive and batch ASTF select receive-side
scaling (RSS) independently on each port. Queue zero belongs to a worker.
The client key steers replies to the worker that allocated the source
port. The server key distributes incoming flows. A pair can combine a
hardware-steered port with a software-steered port.

On an ordinary port, TRex checks the advertised TCP and UDP hash types
for IPv4 and IPv6, key size, hash algorithm and redirection table (RETA)
size. It programs the table before starting RX and reads back the key,
hash settings and table after startup. Tables larger than 256 entries
repeat the first 256 buckets to match the eight bits used by TRex's
tuple generator, including with three workers. A verified port logs
`ASTF hardware RSS` and `RETA … verified`. Shared ports use the
[isolated rule](#share-connectx-5-with-macos) instead.

If the device lacks the required capabilities or rejects the mapping,
TRex uses software steering on that port. `--software` forces this choice
while keeping the requested workers and queues. The NIC can still distribute
packets with its default RSS. A worker that receives another worker's
reply forwards it through a ring. Even with hardware RSS, client flow
table misses get this ownership check. TCP segmentation stays in software.
RX steering does not change the TX checksum setting.

## Port selection and hardware precautions

The engine requires an explicit `--cfg` with `-i` or `-f`. Use one
YAML list entry with an ordered `interfaces` list. Ports are paired as
0/1, 2/3, etc.
Use `dummy` for an unused peer. Each `loop_NAME` must occur twice in the
same process, with distinct vdev names.

**Starting the engine opens the ports selected in the configuration.**
Use `--check-config` to inspect the port map, CPU layout and EAL arguments
without opening any devices. This offline check cannot verify device
availability, peer readiness or actual queue capacity.

- **Thunderbolt:** `--vdev=net_thunderbolt0,dev=rdma_enN,zero_copy=0`
  selects the specified RDMA port (replace `N` with its number). Both Macs
  need Thunderbolt RDMA and a matching DPDK driver on the cable. The
  macOS IP interface can stay up. Hardware zero copy has extra memory and
  packet constraints, including `ext_dpdk_opt: ["--base-virtaddr=0x8000000000"]`.
  See `doc/guides/nics/thunderbolt.rst` in `dpdk-macos` for details.
- **PCAP:** use an explicit [file or live Ethernet port](#use-pcap-file-ports).
  A file-only configuration disables PCI and opens no network interfaces.
- **ConnectX-5:** select an explicit PCI function in `dddd:bb:dd.f` or
  `bb:dd.f` form. TRex passes each selected function to EAL with `-a`.
  Darwin mlx5 takes exclusive ownership by default. For
  [shared operation](#share-connectx-5-with-macos), append `,share_port=1`
  to that function's address or set it globally in `dpdk_devargs`.
  Both paths require a compatible realmlx5 driver.
  Route SSH over a separate management interface. Check the actual route:
  a `.local` name can resolve to a link-local address on the test NIC.
- **Intel I225/I226:** use the [PCIPass PCI address](#intel-ethernet-with-pcipass)
  of a dedicated device. Opening the device resets it and restarts link negotiation.
  For a card already serving macOS through DPDK Host, use the
  [HostIf bridge](#share-intel-ethernet-with-macos) and leave its PCI address out of TRex.
- **Mixed ports:** YAML order determines TRex port numbers across buses.
  `dpdk_devargs` applies only to PCI functions. Set peer MAC addresses for
  the actual topology; the example MACs belong to `loop_trex`.
- **MTU and queues:** the engine defaults to MTU 1500, caps it at 9000, and
  checks the common device limits at startup. It adjusts `rx_desc` and
  `tx_desc` to the shared queue limits. It rounds up to a multiple of
  every device's alignment, capped at the largest common valid depth.
  The loop driver supports 16–512 descriptors. TRex byte counters include
  four FCS bytes per frame; captured packet bytes exclude the FCS.

Linux network namespaces are unavailable. See the
[BIRD and TX routing](#bird-and-tx-routing) for host socket support.

### Startup failures, sleep and device removal

If a port or queue fails to start, TRex reports `TRex setup failed`,
stops and closes the ports it has initialized, restores the terminal
and exits with status 1. This also applies to errors during batch ARP
resolution and ASTF client setup. SIGINT and SIGTERM interrupt unlimited
ARP retries. Check the port and queue in the diagnostic before retrying.

**After sleep or unplug, start a new process.** The engine watches the
configured PCI functions from before EAL initialization and enables
removal interrupts on ports that advertise them. When PCIPass or mlx5
reports device removal, the engine restores the terminal and exits with
status 3. It skips normal teardown because stopping queues could access
invalid mappings. Final statistics and buffered capture data may be lost.
The PCI bus retains its SIGBUS and SIGSEGV handlers.

After wake or reconnection, verify the port names, addresses and link
state again. For shared Intel, wait for the DPDK Host worker to recover.
Check the new worker, queue assignment and peer before restarting the
bridge. Its secondary also exits with status 3 on removal; the old
queue cannot be reused across sleep.

## Intel Ethernet with PCIPass

Use an Intel device already held by the PCIPass driver extension. It has
no BSD interface. `trex-cfg -s` shows `igc / PCIPass` and its PCI address.
Discovery leaves the MAC, link and MTU blank because reading the device
would require opening it. TRex uses the factory MAC at startup unless you
specify a source address.

Check who is using the device before starting TRex. `trex-cfg -s --json`
reports `PCIPassClientEntries` for each supported PCIPass function.
When the count is nonzero, the listing flags the port and `-c` prints a
warning to stderr while still generating YAML. The registry can include
secondary clients and stale entries. A count of zero cannot guarantee
exclusive access. Coordinate with the owner of any active DPDK Host
interface on that function.

For a dedicated card, set `IGC_PCI` to the current address from your listing
and `PEER_MAC` to the destination MAC of your Ethernet peer. From `scripts/`:

```sh
./trex-cfg -c "${IGC_PCI:?}" --dest-macs "${PEER_MAC:?}" --workers 4 -o ../macos/build/igc.yaml
./t-rex-64 -i --cfg ../macos/build/igc.yaml --check-config
```

Check for exactly one `-a` with the selected address and a `dummy` peer.
Only start this configuration with exclusive access. For a running shared
worker use the [HostIf bridge](#share-intel-ethernet-with-macos) instead.

```sh
./t-rex-64 -i --cfg ../macos/build/igc.yaml --no-flow-control-change --iom 0
```

Expect `net_igc` and a negotiated link. Add `--astf` for stateful TCP
and UDP. The I225 tested here supports one to four workers and 8–32,768
descriptors per queue in multiples of eight. Darwin DPDK currently maps
one PCIPass device per process and chooses PA mode automatically. The
extension owns the device exclusively.

To combine a dedicated Intel port with a shared mlx5 port, put the
sharing option on the mlx5 address in `interfaces` and omit global
`dpdk_devargs`. For example, using illustrative PCI addresses:

```yaml
  interfaces: ["0001:07:00.0", "0002:03:00.0,share_port=1"]
```

Give the shared port a dedicated `src_mac` and both ports a static
`dest_mac`. Check for exactly `-a 0001:07:00.0` and
`-a 0002:03:00.0,share_port=1,mprq_en=0` in this example's offline output.
Offline STL and ASTF checks covered both port orders with each ConnectX-5
function. Simultaneous Intel and shared ConnectX-5 hardware operation
remains untested.

## Share Intel Ethernet with macOS

Use this path for **low-rate STL traffic** on a card already in DPDK
Host's shared mode. The host worker keeps the card, queue zero and the
macOS network interface running. Ask the worker owner for an application
MAC, exclusive use of its queue, a free lcore and the exact static build
directory used to install `dpdk-hostif`. The MAC list in
`/var/run/dpdk-host/status.json` assigns queues starting at one. A listing
does not tell you whether another application is using a queue.

Use only the `running` entry in `share` mode for the current PCI address.
An `unplugged` entry can retain its old MAC list after re-enumeration.
An empty `app_macs` list leaves no queue for the bridge. Ask the owner
for a new assignment if the address or worker changes. Changing the list
can restart the worker and interrupt the host interface.

The bridge runs a separate DPDK secondary. It sends on the assigned TX
queue and receives only from the worker's `hostif_rx_N` ring. It will
stop if that ring is absent, including on cards using direct hardware
steering. It never configures the card or polls its hardware RX queues.
TRex keeps its own EAL instance. A private ZeroMQ `start_capture_port`
connection and a local datagram socket carry Ethernet frames between them.

From the repository root, build the native engine first. Set `HOSTIF_BUILD`
to the worker's existing Meson build directory:

```sh
.venv/bin/python macos/build_hostif.py "$HOSTIF_BUILD" --tests
.venv/bin/python macos/check_hostif.py
```

The builder reads the example secondary's compilation and link commands,
checks driver order, and records worker and secondary SHA-256 hashes. It
leaves the worker build untouched. The tests also need `net_ring` in that
build. They use private runtimes with PCI disabled and require no root access.
If the worker installation changes, rebuild against its matching build.
In particular, the shared-memory naming change in DPDK `dff76cf` requires
updating the primary and secondary together. The engine's independent
DPDK build can be newer. The latest virtual compatibility tests used
independent engine and worker builds at `e6edc4e`.

Set `HOSTIF_PCI` and `HOSTIF_LCORE` to the assigned PCI address and
unused secondary lcore. Set `HOSTIF_MAC` to the assigned application MAC
and `PEER_MAC` to a unicast receiver you control. Replace the example
addresses below with those same two values and save `macos/build/hostif.yaml`:

```yaml
- version: 2
  interfaces:
    - "--vdev=net_thunderbolt0,dev=loop_hostif,zero_copy=0"
    - "--vdev=net_thunderbolt1,dev=loop_hostif,zero_copy=0"
  port_mtu: 1500
  port_info:
    - src_mac: "02:00:00:01:10:01"
      dest_mac: "02:00:00:01:10:02"
    - src_mac: "02:00:00:01:10:02"
      dest_mac: "02:00:00:01:10:01"
```

First verify the worker and review the TRex port list:

```sh
.venv/bin/python macos/hostif.py --check --device "${HOSTIF_PCI:?}" --lcore "${HOSTIF_LCORE:?}" \
  --mac "${HOSTIF_MAC:?}" --peer "${PEER_MAC:?}"
./scripts/t-rex-64 -i --cfg macos/build/hostif.yaml --check-config
```

`--check` reads the installation, process, supervisor status and registry
without attaching. It compares the application MAC with configured local
addresses and I/O Registry addresses, including controllers without a BSD
interface. If `ifconfig` displays `02:00:00:00:00:00` on every interface,
confirm the peer address with the receiver. For a local DHCP receiver,
compare `networksetup -getmacaddress en0` with the `chaddr` in the
current lease (`ipconfig getpacket en0`), substituting its interface name.
For the two loop ports expect `--no-pci`. To also use
shared ConnectX-5 ports, append a separate pair as described in
[Share ConnectX-5](#share-connectx-5-with-macos) and keep the same MTU.
Only the mlx5 functions should appear after `-a`. TRex continues to open
them directly through the kernel driver. The HostIf secondary sees only
the selected Intel function.

Start the engine, leaving both loop endpoints idle and unowned:

```sh
./scripts/t-rex-64 -i --cfg macos/build/hostif.yaml --no-flow-control-change --iom 0
```

In another terminal with the same variables, after reserving the
application queue, start the bridge. Run the Python controller as the
TRex user. It uses `sudo -n`
only for the secondary because the worker's runtime is root-only. The
terminal needs existing sudo authorization for that command.

```sh
.venv/bin/python macos/hostif.py --device "${HOSTIF_PCI:?}" --lcore "${HOSTIF_LCORE:?}" \
  --mac "${HOSTIF_MAC:?}" --peer "${PEER_MAC:?}" --port 0 \
  --max-pps 10 --max-frames 30
```

Wait for `Ready on TRex port 0`. The controller finds the other endpoint
by the engine's `loop_device` field and acquires only that endpoint,
without force. Connect `./scripts/trex-console -a 0` or an STL client to
the generator port. Use finite streams with the configured MACs. Only
frames between this pair of MACs pass, up to 1,514 bytes excluding FCS.
The default transmit limit is 100 frames in any rolling second. Exceeding
either limit stops forwarding. Stop the stream, allow replies to drain,
then use Ctrl+C in the bridge terminal before stopping TRex or the worker.
Worker loss requires a fresh attachment. Local locks protect against a
second TRex bridge using the same queue or lcore.

TRex port counters describe the local loop. Compare the secondary's
accepted TX and delivered RX counts with the peer's observations to
measure the external path. The active bridge port reports
`to_endpoint_packets` and `to_endpoint_drops` for frames matching its BPF
filter, and `from_endpoint_packets` and `from_endpoint_drops` for the
return path. These counters live in `rx_info.capture_port` and start at
zero each time the capture port opens. The controller stops on a reported
drop and checks the packet totals against the local channel at shutdown.

The PCI-disabled tests returned all 72 frames
at 60, 128 and 1,514 bytes with one and three workers. They also exercised
a concurrent second pair, split Ethernet headers, a full TX ring, worker
loss and cleanup. Offline checks covered one and three workers, with
the private pair alone and on either side of a shared mlx5 pair. The
Intel function was absent from the engine's EAL arguments in all six
configurations. A separate test used the actual DPDK primary and HostIf
PMD with simulated IOKit, returning 72 application frames and forwarding
72 host frames while another loop delivered 72 frames.

`check_hostif.py` also attaches three secondaries to one virtual primary,
using different numbers for each queue and its lcore. The test checks that
a second queue cannot reuse a busy lcore and that queues 1 and 3 continue
after queue 2 disconnects. A separate run with three TRex pairs and the
DPDK primary returned all 88 application replies and delivered 88 host
frames per run, with no outstanding buffers. This passed at one and three
workers per pair, both normally and with the primary and PMD instrumented
by AddressSanitizer and UndefinedBehaviorSanitizer.

A paced check sent three distinct 94-byte IPv6 UDP frames through
synthetic queue 1.
The return frames matched byte for byte after swapping the MACs, with
at least one second between frames. This passed with one and three
workers, including a second active loop and both pair orders. Physical
shared Intel traffic and simultaneous operation with kernel mlx5 still
need validation.

## Two Macs over Thunderbolt 5

On each Mac, use `ibv_devices` to identify the cabled `rdma_enN` port and
check for `PORT_ACTIVE` with `ibv_devinfo -d rdma_enN`. Run
`networksetup -listallhardwareports` on each Mac and exchange the Ethernet
addresses for those ports. Save a separate `tb5.yaml` on each Mac, replacing
`rdma_en6` with the local device and the first `dest_mac` with the peer's
address. The second entry is an unused placeholder.

```yaml
- version: 2
  interfaces: ["--vdev=net_thunderbolt0,dev=rdma_en6,pack=1,zero_copy=0", "dummy"]
  c: 3
  port_mtu: 4070
  rx_desc: 512
  tx_desc: 512
  port_info:
    - dest_mac: "02:00:00:00:00:02"
    - dest_mac: "02:00:00:00:00:fe"
```

From `scripts/`, check that each map contains only the intended device,
`dummy` and `--no-pci`. Then start the two engines:

```sh
./t-rex-64 -i --software --cfg tb5.yaml --check-config
./t-rex-64 -i --software --cfg tb5.yaml --iom 0
```

Connect a console to each engine. To run both consoles on the first Mac,
forward the second Mac's control ports through SSH in a separate terminal:

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:5501:127.0.0.1:4501 \
  -L 127.0.0.1:5500:127.0.0.1:4500 USER@SECOND_MAC
```

Use `./trex-console -s 127.0.0.1 -a 0` for the first engine and
`./trex-console -s 127.0.0.1 -p 5501 --async_port 5500 -a 0` for the second.
Check `portattr` for `UP` on both sides before sending the one-packet burst
above. `stats` should show port 0 TX on the sender and port 0 RX on the peer.
Repeat in reverse. The data path needs no IP configuration on the cable.
Stop both engines and the tunnel when finished.

### ASTF across the cable

Use a dedicated link. Keep the client Mac's Thunderbolt device at port 0
and `dummy` at port 1. On the server Mac, reverse the `interfaces` and
`port_info` lists together so `dummy` is port 0 and the device is port 1.
Use each Mac's local RDMA device and the other Mac's destination MAC.
Add `--astf` to both engines' check and launch commands above. Check for
`Mode: ASTF` and `--no-pci` on each side.

Connect the consoles as above, omitting `-a 0` on both. Start the same
profile on both sides, giving the server time to start first:

```text
start -f astf/http_simple.py --servers-only -d 30
```

Once `profiles` on the server shows `STATE_TX`, run on the client:

```text
start -f astf/http_simple.py --clients 0 -m 5 -d 2
```

Use `stats -a` to compare the client counters on the first Mac with the
server counters on the second. The role options belong to the console's
`start` command. For IPv6, add `--ipv6` to both `start` commands.

### STF and latency with a reflector

Use the dedicated cable and the three-worker `tb5.yaml` above on the
generator. Set `dest_mac` to the reflector's hardware address and add
`ext_dpdk_opt: ["--base-virtaddr=0x8000000000"]` alongside `port_mtu`.
Keep the second port `dummy`. Only the client side of the capture goes
onto the cable. The peer swaps the Ethernet addresses and sends each
frame back. This topology checks packet delivery and round-trip latency;
use the ASTF setup above for live TCP connections.

After reserving both ends, run the Darwin DPDK `dpdk-testpmd` on the
reflector. Substitute its local RDMA name for `rdma_en2`:

```sh
dpdk-testpmd -l 0-3 --no-pci --no-telemetry --in-memory \
  --base-virtaddr=0x8000000000 --vdev=net_thunderbolt0,dev=rdma_en2,pack=1,zero_copy=0 \
  -- --port-topology=loop --forward-mode=macswap --no-numa --no-mlockall \
  --no-flush-rx --disable-link-check --nb-cores=3 --rxq=3 --txq=3 \
  --rxd=512 --txd=512 --mbuf-size=4224 --total-num-mbufs=16384 --max-pkt-len=4088
```

From `scripts/` on the generator, check for one Thunderbolt port, one
dummy and `--no-pci` before running the two short batches:

```sh
./t-rex-64 --software --cfg tb5.yaml -f cap2/dns.yaml --check-config
./t-rex-64 --software --cfg tb5.yaml -f cap2/dns.yaml -d 1 -m 60 \
  -pubd --no-key --no-flow-control-change --iom 0
./t-rex-64 --software --cfg tb5.yaml -f cap2/dns.yaml -d 1 -l 25 --lo \
  --lm 1 --l-pkt-mode 1 -k 1 -pubd --no-key --no-flow-control-change --iom 0
```

Press Enter in `testpmd` to stop forwarding and close the port. Its
cumulative RX and TX counts should each equal the sum of the measured
TRex frames **plus** the 25 warm-up probes. Check both processes have
exited before releasing the cable.

## Adding ConnectX-5

Use the full PCI address reported by Darwin DPDK, including the domain.
For a single ConnectX-5, replace the Thunderbolt entry with that address
and keep `dummy`. For a mixed pair, keep the Thunderbolt device at index
0 and replace `dummy` with the PCI address. Set the corresponding
`port_info` entry to the Ethernet peer's MAC. Use an MTU supported by
both ports, the switch and the peer. Check the EAL arguments for exactly
one `-a` containing the intended PCI function before starting the engine.
The single-port and mixed hardware tests used `-c 1`. The shared two-port
test below used `-c 3`.

Use a dedicated unicast profile with the test network's source and
destination addresses. Verify reception at the peer and filter any replies
by the test flow: other packets can arrive on a physical Ethernet port.
After shutdown, verify the macOS interface can reach the peer again.

## Share ConnectX-5 with macOS

Use a compatible Darwin mlx5 build with shared-port and flow-isolation
support, and run from an administrator account. Coordinate access with
other users of the card before opening either port. Reserve a distinct,
locally administered unicast MAC for each TRex port and verify that the
addresses are unused on the network. TRex checks the source MACs against
one another, the addresses reported by `getifaddrs()` and the network
controller addresses in the I/O Registry. If the registry changes
during the scan, TRex retries with a fresh interface list and iterator.
It refuses the configuration immediately on a match, or after three
incomplete scans. On some macOS versions,
`ifconfig` shows `02:00:00:00:00:00` on every interface. Use
`networksetup -listallhardwareports` to cross-check the hardware addresses.
Check any custom bridge or virtual interface addresses separately if
macOS hides them.

This example connects two functions over an untagged, bidirectional
Ethernet path. Save it as `cx5.yaml` in `scripts/`. Replace both PCI
addresses and MACs for your setup. Each `dest_mac` is the peer's static
unicast address. Use an MTU already supported along the whole path.

```yaml
- version: 2
  interfaces: ["00c3:03:00.0", "00c3:03:00.1"]
  dpdk_devargs: ["share_port=1"]
  port_mtu: 9000
  rx_desc: 512
  tx_desc: 512
  port_info:
    - src_mac: "02:74:72:78:15:a1"
      dest_mac: "02:74:72:78:14:b2"
    - src_mac: "02:74:72:78:14:b2"
      dest_mac: "02:74:72:78:15:a1"
```

Check the map offline first:

```sh
./t-rex-64 --astf -f astf/udp1.py -d 1 -m 60 -c 3 --cfg cx5.yaml --check-config
```

Expect exactly two `-a` arguments, each ending in `,share_port=1,mprq_en=0`.
Global `dpdk_devargs` applies to every configured PCI function. Use
the [per-function form](#intel-ethernet-with-pcipass) for mixed PCI
devices. TRex rejects a combination of the two forms and adds `mprq_en=0`
automatically. Omit promiscuous mode, `ip`, `default_gw`
and client configuration files. Shared RX uses static Ethernet addresses;
broadcast ARP traffic stays with the host. Once both ports and test MACs
are cleared for use, a short UDP run is:

```sh
./t-rex-64 --astf -f astf/udp1.py -d 1 -m 60 -c 3 --cfg cx5.yaml \
  -pubd --no-key --no-flow-control-change --iom 0
```

TRex enables flow isolation before configuring each port. Once all queues
and pretest setup are ready, it installs one ingress rule per shared port
matching only that port's `src_mac` as the packet destination. Other
traffic stays with macOS. With multiple workers, the rule explicitly
requests TCP and UDP hashing for IPv4 and IPv6. STL uses the driver's
default key and one queue per worker. Hardware-steered ASTF supplies its
own key and queue mapping. If the driver rejects that mapping, TRex tries
the default key with the same hash types. If RSS fails, TRex tries queue
zero with the same MAC match. Failure to isolate or install an exact match
stops startup. There is no retry in exclusive mode.

Check for `shared isolated RX dst` with the intended MAC on each port,
then `ASTF hardware RSS` or `ASTF software steering` for multi-worker ASTF.
TRex skips changes to host MACs, link state, pause settings, multicast
and promiscuous mode, and skips hardware counter resets. On shutdown it
destroys only its own rules. Look for `isolated flow removed` on each
port and verify that both host interfaces are still up. A failure to remove
a rule, stop a port or close a device produces a nonzero exit status.

### Reading shared-port counters

Use `stats --xz --port 0 1` in the console or `client.get_xstats(port_id)`
in Python. Compare two readings taken while the same ports are open.
Use `rx_good_packets`, `tx_good_packets` and the corresponding queue
counters to count TRex traffic. Physical counters such as `rx_phy_packets`
include other traffic on the link. The driver reports bytes for TRex queues
without the FCS; TRex port totals include four more bytes per packet.

If a driver counter read fails, the Python client raises `TRexError` and
the console reports the error. A failed port reading prevents publication
of the aggregate and rejects a request for a new baseline. Individual
`get_port_stats` RPCs for healthy ports still work. A successful refresh
resumes publication. At startup and in batch mode TRex retries a failed
port read up to five times, 10 ms apart. A persistent failure stops the
run with a nonzero exit status and suppresses incomplete totals.

For mlx5 extended counters, a failed read or reset leaves the previous baseline intact.
If the initial sample failed, the first complete sample establishes the
baseline. Older drivers can return `ENOTSUP` for optional counter groups;
those groups read as zero, so a zero alone cannot establish that the
device measured no events.

## Hardware validation

### Intel I225-LMvP over PCIe

On the Studio, DPDK `net_igc` opened a dedicated I225-LMvP (`8086:5502`)
through PCIPass 0.6/6 at 2.5 Gbit/s full duplex, MTU 1500. Its Ethernet
peer was the Studio's separate 10 GbE interface using IPv6 link-local
sockets. Only the Intel function was passed to EAL. Promiscuous mode was
off. Both `testpmd` and TRex shut down cleanly with `ad29754`.

| Test | Result |
| --- | --- |
| STL, two workers | Requested depths of seven became eight. The peer received all 3,200 frames at 128, 512 and 1,518 bytes. TRex captured 256 UDP datagrams across both RX queues. |
| STL, four workers | Requested 509 RX and 511 TX descriptors became 512 each. A burst of 80,000 frames reached the peer at 2.37 Gbit/s. The I225 received all 80,000 frames offered at 2.45 Gbit/s in the reverse test. |
| STL, simultaneous traffic | 80,000 frames each way. The peer measured 2.13 Gbit/s from TRex and offered 2.43 Gbit/s toward TRex. |
| STF, one worker | The peer verified all 25 one-way UDP payloads from PCAP replay. The TX total was 4,850 bytes including FCS. With no reflector, the peer count measures delivery; `Total-pkt-drop` compares local TX and RX. |
| ASTF, three workers | Both hardware RSS and `--software` completed 45 TCP and 45 UDP echo flows each. The peer checked the requests and TRex captured all 45 TCP responses of 1,024 bytes in each run. |

The rate tests used 1,518-byte frames including FCS and lasted about
0.4–0.5 seconds per burst. Rates include preamble and inter-frame gap.
TX timing used the peer's first and last receive timestamps; RX offered
rate used the peer's send interval. The native socket receiver checked
every payload from TRex. I225 counters confirmed the reverse counts.
An earlier Python receiver lost 60,528 datagrams to a full socket buffer.
The native receiver recorded zero socket drops in the measured runs.

TRex read back the 40-byte ASTF key and all 128 RETA entries after
startup. Grouping 256 peer UDP destination ports by their expected IPv6
Toeplitz hash exercised every entry twice. The hardware RX queues received
exactly 86, 86 and 84 packets, and all captured payloads matched.
The link-local IPv6 addresses also exercised software redirection on
client flow table misses.

With `--checksum-offload --defer-start-queues`, `net_igc` accepted IPv4,
TCP and UDP TX checksum offload. It started RX and TX with the device
after declining separate queue startup. The peer verified 25 STF datagrams
each over IPv4 and IPv6. The three-queue IPv6 ASTF test completed 45 UDP
echoes and 45 TCP echoes with 1,024-byte TCP payloads.

With both software and hardware TX checksums, a 4,096-byte TCP echo test
transferred 184,320 bytes each way across 45 completed connections per
run. TRex v3.08 flagged `tcps_rcvdupack` and
`tcps_rcvwinupd` once per connection. Each captured extra ACK advertised
a larger receive window at the same sequence and acknowledgment numbers.
There were no retransmissions.

### Three-queue ConnectX-5 ASTF

The Studio ran five one-second batch tests between two shared 100 Gbit/s
ports at MTU 9000 with 512 RX/TX descriptors. Four runs used explicit
256-entry RSS actions on both isolated rules. The last forced software
steering with `--software`. These were functional checks at approximately
55–60 new flows/s.

| Profile | IP | Steering | Completed flows | Packets sent and received | Client RX queues 0 / 1 / 2 | Redirects |
| --- | --- | --- | ---: | ---: | --- | ---: |
| `udp1.py` | IPv4 | Hardware | 57 | 114 | 19 / 19 / 19 | 0 |
| `http_simple.py` | IPv4 | Hardware | 51 | 1,600 | 425 / 425 / 425 | 0 |
| `udp1.py` | IPv6 | Hardware | 57 | 114 | 19 / 19 / 19 | 0 |
| `http_simple.py` | IPv6 | Hardware | 51 | 1,593 | 425 / 425 / 425 | 0 |
| `udp1.py` | IPv4 | Software | 57 | 114 | 57 / 0 / 0 | 38 |

All 3,535 packets arrived (3,638,467 bytes including FCS). In the software
run, queue zero forwarded 19 replies to each of the other workers. There
were no packet drops, redirect drops or software errors. Every run removed
both rules. Both host links stayed active at 100 Gbit/s and MTU 9000 with
no host errors or drops.

After the restart into realmlx5 0.1.18 kernel build `40669EBB`, a repeat
with the updated profile setup and shutdown code completed the same 273
flows. All 3,521 packets arrived (3,637,447 bytes including FCS). The two
HTTP runs used 1,588 IPv4 and 1,591 IPv6 packets. Client queue counts and
redirects matched the table. All ten rules were removed, all five processes
exited successfully and both links retained their settings with zero host
errors or drops. Both test windows logged the
[DevX diagnostic](#connectx-5-startup-diagnostics). These ConnectX-5 tests
used isolated RSS actions. The Intel test above exercised the port-wide
RETA on hardware.

On realmlx5 0.1.18 build `89DC21A7`, the IPv4 `udp1.py` test passed
after the Ethernet mask fix. With `-m 60 -d 1 -c 3 --defer-start-queues
--checksum-offload`, both ports installed 256-entry isolated RSS actions.
The driver started all 12 queues with the devices. The client received
19 / 19 / 19 packets and the server received 19 / 29 / 9. All 57 exchanges
completed: 114 packets and 26,733 bytes including FCS, with no redirects,
drops or software errors.

A diagnostic build counted IPv4 and UDP TX checksum requests on all
114 packets. On RX it independently recomputed both checksums and checked
the MAC addresses and lengths of every packet. All passed. TRex removed
both rules and closed both ports. The host interfaces, bridge and routes
matched their pre-test settings. Both links retained MTU 9000, 100 Gbit/s
full duplex and flow control, with no increase in errors or drops.

On December 27, 2026, a repeat after reboot used TRex `cde2b02`, DPDK
`dc928d1` and the installed realmlx5 `1.0fc1` SDK and kernel build
`60183DDC`. The one-second profile was capped at 60 exchanges. It completed
57, with the same queue distribution and 26,733 bytes including FCS.
All 114 packets requested IPv4 and UDP TX offload and passed the independent
RX checks. All 12 queues started with the devices. TRex removed both rules,
leaving no active or held channels or shared regions. Host settings were
unchanged, and the PCIe TX error count stayed at two on each port.

With TRex `8766c2d`, DPDK `e6edc4e`, the `2954fbd` realmlx5 SDK and
kernel build `78444979`, the same one-second test completed 57 exchanges.
An instrumented build verified all 114 transmitted and received frames,
26,733 bytes in each total including FCS, with no drops or checksum
errors. The client RX queues received 19/19/19 packets and the server
queues 19/29/9. Hardware RSS handled every packet without software
redirection. The ports started all 12 queues automatically. Both rules
were removed, host settings stayed unchanged and the driver reported
zero regions and zero active or held channels after exit.

### Three-queue ConnectX-5 STL

The Studio sent 24 IPv4 UDP flows per direction between two shared
100 Gbit/s ports at MTU 9000, with 512 descriptors per queue and software
checksums. On realmlx5 0.1.18 build `86D96D9F`, the first capture delivered
all 288 frames, but both ports received every frame on queue zero. The test
stopped there. With an Ethernet-only match, mlx5 needs explicit RSS types
to expand the rule into TCP and UDP matches.

With TRex `0d85d46` and DPDK `98e0836`, the repeat used the driver's
default key and explicit hash types. Both ports used all three RX queues
throughout the run. Every captured frame matched its expected MACs, IP
addresses, UDP ports, checksums and payload.

| Traffic | Frame bytes incl. FCS | RX port | RX queues 0 / 1 / 2 | Measured Gbit/s |
| --- | ---: | ---: | --- | ---: |
| Capture | 1,518 | 0 | 54 / 54 / 36 | — |
| Capture | 1,518 | 1 | 42 / 48 / 54 | — |
| Forward, 3 s | 1,518 | 1 | 25,200 / 28,800 / 32,400 | 0.354432 |
| Reverse, 3 s | 1,518 | 0 | 32,400 / 32,400 / 21,600 | 0.354399 |
| Duplex, 6 s | 9,018 | 0 | 194,400 / 194,400 / 129,600 | 6.246247 |
| Duplex, 6 s | 9,018 | 1 | 151,200 / 172,800 / 194,400 | 6.247216 |

The duplex test offered 86,400 packets/s per direction and measured
**12.493463 Gbit/s combined**. The measurements use TRex RX counter
deltas over the middle two or five seconds, adding 24 bytes per packet
for FCS, preamble and inter-frame gap. Physical port totals also counted
unrelated traffic.

All 1,209,888 frames arrived (9,612,609,984 bytes including FCS). The
[DevX diagnostic](#connectx-5-startup-diagnostics) appeared again. The
engine exited successfully, removed both rules and left no active or
held channels or shared regions. Host interface settings, bridges and
routes were unchanged, with no increase in host errors or drops.

### ConnectX-5 jumbo throughput

On December 26, 2026, TRex `0d85d46` with DPDK `983785f` drove the two
physical ports through the same switch. Both functions shared the Studio's
Thunderbolt 5 connection. This run used three workers, 2,048 RX and 1,024
TX descriptors per queue, software checksums and 24 IPv4 UDP flows per
direction. Every frame was 9,018 bytes including FCS (IP MTU 9,000).

| Direction | Requested Gbit/s per direction | Step (s) | TX Gbit/s | RX Gbit/s | Frames received |
| --- | ---: | ---: | ---: | ---: | ---: |
| Port 0 to 1 | 20 | 3 | 19.999 | 20.001 | 831,480 |
| Port 0 to 1 | 28 | 3 | 28.000 | 27.999 | 1,163,664 |
| Port 0 to 1 | 40 | 3 | 40.000 | 39.998 | 1,662,384 |
| Port 0 to 1 | 100 | 6 | **47.235** | **47.234** | 3,925,584 |
| Port 1 to 0 | 100 | 6 | 47.203 | 47.203 | 3,923,184 |
| Duplex | 10 | 3 | 19.998 | 19.998 | 831,744 |
| Duplex | 14 | 3 | 27.997 | 27.997 | 1,164,432 |
| Duplex | 20 | 3 | 40.001 | 40.001 | 1,663,584 |
| Duplex | 30 | 3 | 39.827 | 39.830 | 1,662,696 |
| Duplex | 50 | 3 | 39.923 | 39.941 | 1,663,968 |
| Duplex | 100 | 9 | **40.003** | **40.005** | 4,989,576 |
| Port 0 to 1, repeat | 100 | 8 | 46.971 | 46.971 | 5,204,064 |

Duplex rows sum the two sending ports in the TX column and the two
receiving ports in the RX column. At the highest requested load each port
sent and received about **20 Gbit/s**. Adding TX to RX would count the
same frames twice. The RX queues on port 0 received 935,460 / 935,460 /
623,640 frames; those on port 1 received 727,713 / 831,672 / 935,631.

Rates use TRex queue packet counts at half a second after start and half
a second before stop, with 9,038 wire bytes per packet including preamble
and inter-frame gap. Each counter read was timed independently. The
one-way peak TX sample spanned five seconds and measured 47.13 Gbit/s
excluding preamble and gap. Its wire-rate bounds from the read timestamps
were 47.199–47.270 Gbit/s. These results apply to this topology and frame
size. They do not establish the limiting component or the standard-MTU rate.
This run predates the [per-queue TX retry counters](#workers-and-queues).
Its zero packet loss leaves open whether the driver returned short bursts.

The first attempt ended after the 288-frame probe because the test
classified Ethernet PAUSE as an error. The repeat tracked flow control
separately: two TX PAUSE frames per physical port during the probe and
none during the rate steps. All 288 probe captures matched. Including
that probe, the complete run delivered **28,686,648 of 28,686,648 frames**
(258,696,191,664 bytes including FCS). The engine removed both rules
and exited successfully. No channels or shared regions remained, host
settings matched, and host errors and drops did not increase.

### ConnectX-5 TX backpressure

On December 27, 2026, TRex `515ae13` with DPDK `7593191` and realmlx5
`1.0fc1` repeated three loads with the same topology, queues, flows,
9,018-byte frames and rate calculation. This run recorded the return
value of each TX burst. A short return means the driver accepted fewer
frames than requested. Zero returns are a subset of short returns.

| Direction | Requested Gbit/s per direction | Step (s) | TX Gbit/s | RX Gbit/s | Frames received | Short returns | Zero returns |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Duplex | 10 | 3 | 19.998 | 19.998 | 833,328 | 0 | 0 |
| Port 0 to 1 | 60 | 4 | 46.853 | 46.853 | 2,602,056 | 6,289,440 | 6,219,266 |
| Duplex | 30 | 4 | 39.777 | 39.792 | 2,213,544 | 4,909,663 | 4,892,356 |

TRex retried all 11,199,103 short returns. Repeated attempts to send
the same frames explain why this count exceeds the frame count.
The two higher loads showed TX backpressure on all sending queues.
These counters alone cannot identify the limiting component. Neither
physical port sent or received Ethernet PAUSE during the rate steps.

All 288 probe captures matched. Including the probe, **5,649,216 of
5,649,216 frames** arrived (50,944,629,888 bytes including FCS), with
zero worker drops. The [startup diagnostic](#connectx-5-startup-diagnostics)
appeared nine times per port. The engine removed both rules and left
zero channels and registered regions. Host settings were unchanged,
with no increase in host errors, drops or PCIe errors.

### Three-queue Thunderbolt 5 STF and latency

The Mac Studio used one physical port and one `dummy`. The MacBook Pro
ran the [MAC reflector](#stf-and-latency-with-a-reflector) continuously.
Each batch used a one-second duration. The last three ran one second
of ICMP warm-up at 25 probes/s before measurement.

| Batch | Measured frames sent and received | RX queues 0 / 1 / 2 | Reported average / maximum round trip |
| --- | ---: | --- | --- |
| STF IPv4 DNS, 60 flows | 60 | 20 / 20 / 20 | — |
| STF IPv6 HTTP, 6 flows | 84 | 28 / 28 / 28 | — |
| STF latency only | 25 | 25 / 0 / 0 | 23 / 48 µs |
| ASTF latency only | 25 | 25 / 0 / 0 | 15 / 45 µs |
| STF IPv4 DNS, 45 flows and 28 probes | 73 | 43 / 15 / 15 | 24 / 89 µs |

The generator counted 267 measured frames (21,303 bytes including FCS)
in each direction. The reflector received and returned all 342 frames
including the 75 warm-up probes. The mixed run continued probing while
the last flows finished. The sampled Ethernet addresses and IP, TCP,
UDP and ICMP checksums matched. There were no drops, software TX errors
or latency errors. Both host interfaces retained their original settings.

### Three-queue Thunderbolt 5 ASTF

The Mac Studio ran clients on port 0 and the MacBook Pro ran servers on
port 1 over the dedicated cable, with PCI disabled, MTU 4070, 512 RX/TX
descriptors and three workers on each Mac. Both engines used `pack=1`,
`zero_copy=0` and `--base-virtaddr=0x8000000000`. The test used the HTTP
PCAP from `http_simple.py` and a UDP request/reply program. The Python
client requested 75 flows per second for two seconds per run.

| IP version | HTTP connections closed | UDP exchanges completed |
| --- | ---: | ---: |
| IPv4 | 150 | 153 |
| IPv6 | 153 | 153 |

All 10,007 packets arrived. A separate run through `trex-console` on both
engines used `--servers-only` and `--clients 0` with the bundled
`http_simple.py` and `udp1.py` profiles. It completed 30 HTTP connections
and 12 UDP exchanges per IP version, with all 1,908 packets received.

In both tests, application bytes, port bytes and per-queue packet counts
matched in both directions. Neither side reported ASTF errors, port errors
or missed packets. Both engines exited successfully after RPC shutdown
with the same memory-unmap diagnostic as STL below.

### Three-queue Thunderbolt 5 STL throughput

A Mac Studio and MacBook Pro exchanged bounded bursts of 4,088-byte Ethernet
frames (including FCS) on a dedicated 80 Gbit/s link with PCI disabled.
Both used the [three-worker configuration](#two-macs-over-thunderbolt-5)
and `--base-virtaddr=0x8000000000`. Rates in Gbit/s use receiver
`rx_good_bytes` deltas and exclude the FCS. Full TX queues can extend the
burst beyond its requested duration.

| Build | Sample window | Studio → MacBook | MacBook → Studio | Simultaneous, combined | Packets verified |
| --- | ---: | ---: | ---: | ---: | ---: |
| Initial benchmark | 9 s | 75.07 | 75.07 | 131.24 | 97,370,960 |
| Integrated engine | 4 s | 75.08 | 75.07 | 134.70 | 48,685,480 |

Each row covers two one-way tests and one simultaneous test. All transmitted
packets arrived with matching byte counts and no errors or misses.

### Thunderbolt shutdown diagnostic

Multi-queue runs logged `IOConnectUnmapMemory failed: kr=0xe00002c2`
during shutdown. Both engines exited successfully and released their ports.
On the MacBook, a standalone test linked only to Apple's `librdma` and
`libSystem` reproduced the diagnostic with no packets sent or received.
After moving three queue pairs through INIT, RTR and RTS, the second and
third `ibv_destroy_qp()` calls each logged it twice and returned zero.
Reversing the teardown order or omitting buffer registration produced
the same result. One active queue pair and three unconnected queue pairs
closed quietly.

Moving each queue pair to `IBV_QPS_ERR` immediately before destruction
eliminated the warnings. Four three-queue runs varied the destruction
order and completion queue lifetime. Each produced four warnings without
the state change and none with it. All 12 state changes and subsequent
destroys succeeded.

The MacBook also ran a private build of `dpdk-testpmd` with the Thunderbolt
change on top of `e847831`. With PCI disabled, `rdma_en2`
completed three starts and stops in one process with three RX and TX
queues, 256 descriptors each. The driver sent one HELLO per start, with
no Ethernet frames and no unmap warnings. The Thunderbolt driver now
includes this change in `84f522b`. These checks establish a workaround; they
cannot establish whether the original calls leaked mappings inside macOS.

### Single-queue functional checks

- **Thunderbolt 5 EMU:** each Mac ran the supervised engine and EMU with
  one physical port, a `dummy` partner and filtered service mode. Two ARP
  clients resolved each other's MACs. All three Studio frames and both
  MacBook frames arrived, with matching source MACs and IPv4 addresses in
  the captures. Both profiles were removed, the processes stopped and
  their private listeners closed. PCI was disabled on both Macs.
- **Thunderbolt 5:** native TRex on a Mac Studio and MacBook Pro, one
  physical port and one `dummy` per engine. Both sides reported 80 Gbit/s.
  The console profile worked in both directions. Simultaneous STL bursts
  at MTUs 1500 and 9000 matched packet and byte counts with zero errors.
  The MTU 9000 run sent 71,032 packets per direction, including 32 captured
  9,018-byte frames per direction with verified MACs, IP IDs and payloads.
- **Thunderbolt zero copy:** with `zero_copy=1,pack=0`, MTU 4000 and the
  base address above, `rx_zero_copy_frames` and `tx_zero_copy_frames` both
  counted all 32 unpacked 64-byte packets with changing IP IDs per side.
  Packed packets and shared or multisegment buffers can still take the copy
  path. Check the driver counters for the specific stream.
- **ConnectX-5:** one 100 Gbit/s port, realmlx5 0.1.18, MTU 9000. A
  temporary UDP peer on DGX1 returned all 321 packets at frame sizes 64,
  1,518, 4,018 and 9,018 bytes. The peer checked the sequence and payload;
  TRex captured and verified every reply.
- **Mixed pair:** the Studio ran Thunderbolt as port 0 and ConnectX-5 as
  port 1. It exchanged 289 packets each way with the MacBook while receiving
  all 289 expected DGX1 echoes. One additional Ethernet frame did not match
  the test filter. DGX1's pause, discard, CRC error and out-of-buffer counters
  showed no increase in either Ethernet test. The two ports ran independent
  streams; this test did not forward traffic between them.

### ConnectX-5 startup diagnostics

Both single-queue ConnectX-5 runs logged `DevX query ESW vport context failed`
during startup. The ports came up, all test traffic passed and both engines exited
cleanly. Earlier logs can contain stale `errno` values: the Darwin shim
returned a negative error while DPDK read `errno`. With `9e628be`, an
offline test of the common query with the shim's fake backend reported
`EINVAL` for a channel refusal and `EIO` for a firmware refusal.

On kernel build `89DC21A7`, two traces of `QUERY_ESW_VPORT_CONTEXT`
(`0x752`) showed the same result nine times per port per run: the backend
returned 0 with channel status `RMX_REFUSED` (1), firmware status 0 and
syndrome 0. `rmx_cmd()` returned `-22` and DPDK logged `errno=22` each
time. The driver reported a channel refusal with no firmware error.

Kernel build `60183DDC` returned the same nine refusals on each port.
The realmlx5 maintainer confirmed that this build's command filter rejects
the e-switch metadata query before it reaches firmware. The maintainer
added the query to the driver source after this build. On `78444979`,
all 18 reads succeeded with zero channel status, firmware status and
syndrome. The only channel refusals were for `ACCESS_REGISTER_USER`
(`0xb0c`), once per port at startup. The mlx5 driver uses an optional
MTUTC register read to determine timestamp mode and falls back to the
device clock frequency when the read is unavailable.

The first run stopped before traffic with `mask enables non supported bits`.
The mlx5 Ethernet validator checks the full match mask, including padding
that Apple Clang can leave untouched in a C++ initializer. TRex now clears
the full specification and mask before setting the destination MAC.
An offline check with the linked mlx5 validator rejected 1,020 of 1,024
cases before the fix and accepted all 1,024 afterwards. The
[physical repeat](#three-queue-connectx-5-astf) then passed with the
same DevX messages.

## Checks

`python3 macos/build.py check` runs C++ platform checks and
[`smoke.py`](smoke.py). It uses temporary configurations, private localhost
ports and an isolated console home. It checks small and jumbo packet pools
for DMA eligibility with PCI disabled, listener ownership, device selection
and refusals, console history, per-queue packet counts in both directions
on two and four ports, software flow statistics and latency sequences,
BPF capture, STL field updates, MTUs 1500, 4070 and 9000, buffer pool
recovery, and restart after RPC, SIGINT, keyboard Ctrl+C and SIGTERM shutdown.
The PCAP checks read the first frame from each of six files, exercise
infinite replay and validate all 12 deferred queue starts. They compare
every byte of untagged, VLAN and QinQ frames at MTUs 1500 and 9000, and
check three-worker STL, STF and ASTF output against counters, checksums and filters.
They also check that invalid configurations leave files untouched, force
header and packet write failures with child process file size limits, and
detect a truncated second record. Replay of that truncated file fails
after the first port starts; replacing the input and retrying succeeds.
Other startup tests cover an unanswered gateway, SIGTERM during unlimited
ARP resolution and three ASTF client configuration failures.

The platform checks inject device events before EAL startup. They verify
that adding a device and removing an unrelated function leave TRex
running, and removing the watched function produces status 3. Separate
PCI-disabled tests simulated removal during probe, configuration and
traffic with one and three workers. They checked terminal restoration,
the PCI fault handlers and exit without normal teardown. A virtual
HostIf primary also accepted a fresh secondary after simulated removal.
These checks did not put the Mac to sleep or disconnect hardware.

ASTF checks cover console detection and profile loading, TCP and UDP on
one to three queues per port, 16- and 500-descriptor queues, captured IPv4
and IPv6 checksums, TCP MSS at MTUs 1280 and 1500, application byte counts,
profile reload and shutdown during traffic. Batch checks cover Python and
JSON, tunables, broken profile references, setup failure, client masks,
server-only operation, dummy ports, completion and SIGTERM during traffic.
STF checks cover malformed YAML and captures, HTTP, DNS, DHCP, RTSP, SIP,
multiple payload edits on one packet, captured and inserted VLAN tags,
IPv4 and IPv6 checksums, NAT learning, RX checks, latency probes and shutdown
under load. Both batch modes exercise latency-only masks, VLAN/ICMP
probes, warm-up counters and SIGTERM before traffic starts. A short STF
run with each loop end paired with a dummy checks sequence continuity
and the final histogram after warm-up. Unpacked HTTP
traffic on shallow queues exercises retry and immediate-drop accounting.
Offline checks cover shared port arguments and MAC validation, common
descriptor alignments, Toeplitz queue ownership, RETA sizes, mixed
capabilities and isolated rule actions. Simulated queue callbacks cover
deferred startup, automatically started queues, missing state information
and failures, including a start call that leaves the queue stopped.
The platform test also configures three RX queues on DPDK's `net_null`
device, programs the RSS key and RETA, reads them back after startup and
checks that the wrong key or a changed table entry fails verification.
`net_null` stores these settings without steering packets. Only the test
binary links this driver; `--build-dpdk` builds it by default.

Separate fault tests used disposable builds and PCI-disabled loops. A
failed command write or acknowledgment read on the first, middle or
last worker prevented every TRex callback, including the main callback.
All 36 failures returned status 1 and stopped and closed all 96 ports
opened across those runs. The six modes were interactive STL and ASTF,
batch STF and ASTF, and latency-only STF and ASTF. Each also passed
without a fault. Counter-read tests covered 48 RPCs, six failed Python
reads or resets, three recoveries, startup failure and eight batch cases.

After building the optional components, run the integration checks from
`trex-macos/`. The GUI check requires a logged-in graphical session.

```sh
.venv/bin/python -u macos/check_tools.py
# Or select one or more groups:
.venv/bin/python -u macos/check_tools.py sdk config console simulator emu daemon gui
.venv/bin/python -u macos/check_tools.py bird
```

The `sdk` group uses temporary SDK layouts and a small Ninja build to
check package selection, missing files and stale header dependencies.
The other checks read NIC information and use private loopback for all
traffic. They cover acquisition conflicts, gratuitous ARP with refresh
disabled and enabled, both simulator binaries, the console EMU plugin,
two-way ARP, resource counters, port conflicts, daemon lifecycle and
profile restrictions. The `console` group round-trips ASTF topologies,
checks BPF recorders, FIFO timeouts and the final 100 queued frames
with a local reader, and verifies
2,048 numbered packets in each of the TX PCAP and RX PCAPNG files.
It also checks that a failed copy can be retried and that SIGTERM
preserves both named files while removing five temporary recordings.
The `emu` group verifies ARP and IPv6 neighbor discovery, gateway MACs,
both VLAN tags and TCP/UDP checksums in both directions on three ASTF
workers. It checks IPv6 topology persistence in Python, YAML and JSON.
The GUI check initializes the main view and tests read-only startup
with Scapy offline. With Scapy running, it verifies a packet-editor PCAP
round trip, UTF-8 profile metadata and traffic controls with three workers.
An independent client uses RX capture timestamps to check both rates and
the pause, and verifies both MACs, checksums, padding and all 1,024 burst
frames. It also checks that an existing owner and a previously loaded
stream survive refused runs.

The default run skips BIRD when the sibling executable is absent and
`TREX_BIRD` is unset. The `bird` group requires it. It tests the console
plugin alongside an STL burst, fragmented upload of 128 static routes,
batch scripts, read-only consoles, writer cleanup, failed updates, reset
and port conflicts.
Two independent instances exchange six prefixes each over IPv4 and IPv6
BGP on `127.0.0.1` and `::1`, including generated host routes. One peer
then withdraws its exports while the other continues advertising. Captures
verify STL and ASTF next hops, longest-prefix selection, VLAN and QinQ,
and restoration of the original destination after withdrawal. The test
uses distinct ephemeral ports and synthetic next hops via `lo0`. No
interface aliases or changes to macOS routing tables are required.

To exercise Darwin EAL and the Thunderbolt driver independently, run
from the TRex repository root. The examples below use the default
`../dpdk-macos/build-trex` path. Substitute your selected build directory
if you use a worktree or a custom `DPDK_BUILD`.

```sh
../dpdk-macos/build-trex/app/dpdk-test -l 0,1 --no-pci --no-huge --no-shconf \
  --no-telemetry -m 256 -- alarm_autotest interrupt_autotest epoll_autotest thunderbolt_pmd_autotest
../dpdk-macos/build-trex/app/dpdk-test --no-pci --no-huge --no-shconf \
  --no-telemetry -m 64 -- threads_autotest
```

The second command also tests startup without a CPU list. On the 30-CPU
Studio, EAL selected CPUs 0–29 and all eight thread tests passed. With
`-l 0,1`, the control threads had CPUs 2–29 available. A separate check
verified the workers' names, masks and QoS before and after 2,048 short-lived
threads with each of three CPU configurations, including remapped lcores.

To test the PCAP driver without live BPF access, run:

```sh
env DPDK_TEST_PCAP_IFACE= /usr/bin/sandbox-exec \
  -p '(version 1)(allow default)(deny file-read* file-write* (regex #"^/dev/bpf"))' \
  ../dpdk-macos/build-trex/app/dpdk-test -l 0,1 --no-pci --no-huge --no-shconf \
  --no-telemetry -m 256 -- pcap_pmd_autotest pcapng_autotest
```

On the test Mac, 31 PCAP tests and all four PCAPNG tests passed with
five live-interface tests skipped. A separate run with simulated Ethernet
handles and carrier changes passed all 36 PCAP tests. The file tests
include a 128 KiB record split across multiple buffers, VLAN insertion
on a cloned packet, truncated VLAN headers, full-size tagged frames with
and without scatter, and seven invalid stream lists
that must leave an existing output file intact. In a separate
four-worker check, 64 starts delivered 16,768 records and exactly one
end-of-file event per start. `--no-pci` alone does not disable live libpcap.

To check ethdev MTU validation and queue state on a virtual port, run:

```sh
../dpdk-macos/build-trex/app/dpdk-test -l 0 --no-pci --no-huge --no-shconf \
  --no-telemetry -m 128 --vdev=net_null0 -- ethdev_api
```

The port must reject MTU 67036 and retain its previous MTU. A separate
file-only check verified the default, minimum and maximum MTUs at 20
snapshot lengths from 14 to 262144 bytes. On a PCAP port, `testpmd` and
`/ethdev/info` agreed with scatter both enabled and disabled.

The file-only DPDK multiprocess test needs shared memory. On Darwin, omit
`--no-huge`, `--legacy-mem`, `--no-shconf` and `--in-memory`. Give the two processes a
private runtime directory with a short path for their Unix sockets:

```sh
(
  runtime=$(mktemp -d ./pcap-mp.XXXXXXXX) || exit 1
  trap 'rm -rf "$runtime"' EXIT
  env RUNTIME_DIRECTORY="$runtime" DPDK_TEST_PCAP_IFACE= /usr/bin/sandbox-exec \
    -p '(version 1)(allow default)(deny file-read* file-write* (regex #"^/dev/bpf"))' \
    ../dpdk-macos/build-trex/app/dpdk-test -l 0 --no-pci --no-telemetry -m 64 -- pcap_mp_autotest
)
```

This test passed ten consecutive runs in each of the standalone PCAP
and combined DPDK builds. A secondary preserved the primary's capture,
copied two timestamped packets, replayed four packets and closed its
handles. The primary saw the secondary's packet and byte counts. The queues
stayed started and only the input that reached EOF reported link down.
Each queue has one owner. Secondary file output requires libpcap's
`pcap_dump_open_append()`. With libpcap 1.6.2 the secondary replayed
the input and left both output ports detached. The primary's captures
remained intact. Apple libpcap and 1.6.2 each passed 293 sanitized
reader cases, including truncated records after valid packets. TRex
itself runs as a single EAL process.

To repeat the test with logical core 64 mapped to CPU 2, remove `-l 0`
and add `DPDK_TEST_PARAMS='--lcores 64@2'` to the `env` command above.
The test runner inserts the extra EAL arguments before `--`. The secondary
uses the primary's core mapping without parsing the same options twice.

Darwin's default EAL uses dynamic POSIX shared memory. Meson gives
each test that needs it a separate file prefix and disables PCI and
telemetry. With four lcores, 20 of 38 such tests passed in the combined
build and 22 passed in the full native build. The rest reported skips.
Both builds passed `memory_autotest`, `multiprocess_autotest`,
`timer_secondary_autotest`, `pdump_autotest` and `pcap_mp_autotest`
with `--lcores 64@0,65@1,66@2`.

The EAL tests also covered command and acknowledgment failures,
delayed acknowledgments, service startup rollback and retry, and
logical core selection after remapping. Separate IPC tests checked
socket path limits, failed binds, control thread affinity errors,
cleanup on primary exit and retry after failed startup. All 40 cases
passed with each atomic implementation, with and without address and
undefined behavior sanitizers.

To exercise DPDK service callbacks with three workers and nonconsecutive
logical core IDs, run:

```sh
../dpdk-macos/build-trex/app/dpdk-test --lcores 64@0,66@1,68@2,70@3 \
  --no-pci --no-telemetry --no-huge --no-shconf -m 256 -- \
  service_autotest service_perf_autotest
```

All 15 functional and five performance cases passed with three workers.
With zero, one or two workers, the functional suite ran six, ten or
14 cases respectively and skipped the rest. Separate tests paused
workers and application threads just before callback entry. After a
stop, delayed calls left the service idle. When the ID was reused,
the delayed application call returned `-ENOEXEC` without running the
replacement. The same tests passed with compiler built-ins and C11
atomics, including runs under ThreadSanitizer and under AddressSanitizer
with UndefinedBehaviorSanitizer.

### DPDK build checks

The combined engine links selected static archives. To check DPDK's
installed headers, shared drivers and `pkg-config` files independently,
run the upstream build script in a fresh, dedicated build directory:

```sh
(
  cd ../dpdk-macos || exit 1
  DPDK_BUILD_TEST_DIR=$(mktemp -d -t dpdk-validation) || exit 1
  export DPDK_BUILD_TEST_DIR
  echo "Builds and staged installation: $DPDK_BUILD_TEST_DIR"
  export DPDK_MESON_OPTIONS='platform=generic enable_drivers=bus/vdev,mempool/ring,net/pcap,net/null,net/ring developer_mode=disabled'
  devtools/test-meson-builds.sh -v
)
```

The script stages an installation under the build directory. On the
Studio, all six native configurations passed, including minimal and
generic builds, both atomic implementations, and ten C and C++ header
checks. Both `gcc` and `clang` resolved to Apple Clang 21. The script
skipped unavailable cross-compilers. The staged `helloworld` example
ran on two cores with `net_null0` and PCI disabled, using both static and
shared DPDK. For the shared run, `DYLD_LIBRARY_PATH` and EAL `-d` pointed
to the staged libraries and drivers.

`devtools/check-abi.sh` requires versioned ELF shared libraries. It now
reports missing inputs when pointed at a Mach-O-only installation.
The Darwin checks verify symbol exports and linkage. A full `abidiff`
comparison still requires an ELF build and libabigail.

A second build matrix included mlx5. Loading the shared PMD before its
PCI bus used to crash `helloworld` during driver registration. With
`5197f20`, all 11 static and shared launch cases passed, including
loading the driver directory and explicitly loading mlx5 first. Separate
tests exercised unloading, reloading, nested loads and concurrent loads.

With PCI disabled, a simulated DevX backend verified that probing one
function opens only that function, even when another refuses access.
It also exercised MTU, clock and extended counter failures. Two DPDK
processes tested secondary attachment before and after device start,
queue count changes, failed allocation and mapping, retry and detach.
These checks used real EAL process communication and simulated device
channels. See [hardware results](#three-queue-connectx-5-astf) for the
physical runs and the kernel builds they used.

Separate PCI-disabled tests injected failures during DMA registration
and heap growth. They checked that failed attempts kept the previous
I/O addresses, removed new shared memory objects and allowed retries.
Reusing part of a mapped run preserved the remaining segments in all
952 cases. A mixed memory test used the TRex allocator, PCIPass mapper
and mlx5 registration cache with simulated device calls. In each of
three memory configurations, 58,336 packet buffers had valid device
addresses and mlx5 keys. Physical Intel and mlx5 sharing still needs
its own test.

## DPDK changes

The tested `fixes` branch starts at DPDK v26.11 (`b848f8e`). The macOS
port consists of the EAL, PCI and HostIf changes (`d56c832`), mlx5
(`653c10b`), Thunderbolt (`3db7733`) and platform build and test changes
(`ce4ba5b`, the tested `macos` tip). The additional commit `e6edc4e`
contains the general fixes, including reporting bus cleanup failures
through `rte_eal_cleanup()`.

The following table records the original development revisions used in
earlier tests. Their changes are now grouped into the commits above.

| Commit | Change |
| --- | --- |
| `c33dccf` | Give affinity functions C linkage for C++ callers. |
| `9d0f62e` | Clean up expired and canceled one-shot alarms, pending entries and the interrupt handle. |
| `7c899a6` | Check signed nanosecond deadlines and roll back failed alarm registrations. |
| `0b66e42` | Keep interrupt delivery active until the last callback is removed. |
| `9fe5942` | Release the queue and propagate errors when interrupt setup fails. |
| `ad29754` | Stop PCIPass interrupt notifications and close both pipe descriptors on PCI unmap while retaining the required DMA mappings. |
| `9e628be` | Report the actual Darwin DevX command error for general commands, object queries and modifications. |
| `480326f` | Write an explicit PCAPNG interface snapshot length readable by Apple libpcap. |
| `3d44eed` | Build capture tests with the libpcap dependency already detected by Meson. |
| `d28a60b` | Support Darwin MAC and media queries in `net/pcap` and handle microsecond-only live timestamps. |
| `1dece92` | Apply the requested snapshot length when opening PCAP handles at probe. |
| `4007af7` | Report queue information and honor deferred RX and TX starts in `net/pcap`. |
| `683d5a4` | Bound the advertised MTU for large snapshot lengths. |
| `4941ac8` | Release replay buffers on failed or repeated setup and reload input on reconfiguration. |
| `7ca8ba0` | Retain the original stream limits, close unused PCAP handles and free TX bounce buffers. |
| `a152c87` | Check the PCAP header write and count failed packet writes as TX errors. |
| `139e6d9` | Validate `phy_mac` before opening a shared interface. |
| `80b689a` | Require inbound filtering for `rx_iface_in` at probe and restart. |
| `0121357` | Close partially reopened streams when a port fails to restart. |
| `57bd58e` | Preserve the full record length when receiving packets across multiple buffers. |
| `d5b2eb0` | Report EOF after the last configured RX queue drains. |
| `96bd85e` | Read initial carrier state with link interrupts enabled and check timer setup. |
| `78e55f1` | Count libpcap drops across 32-bit rollover, reset and restart. |
| `4c0c770` | Report replay and scattered RX allocation failures in `rx_nombuf`. |
| `a9c6b09` | Use the same atomic counter samples for port and queue statistics. |
| `44db4af` | Keep automatic PCAP test traffic off arbitrary host interfaces. |
| `d49157c` | Restore the test interface before checking link callbacks and skip initially down links. |
| `aaadcdb` | Preserve incomplete VLAN headers, count replay bytes before stripping and synchronize runtime strip changes. |
| `109cfdd` | Insert VLAN tags on cloned packets backed by a separate data pool. |
| `fb83092` | Reject missing stream names, excess queues and conflicting stream types before opening files or interfaces. |
| `24ebd1d` | Detect the default CPU set, keep saved affinity separate across reused thread handles and let workers request their own QoS. |
| `85e41f0` | Preserve PCAP files, replay, timestamps and queue state across secondary attach and detach; track kernel drops per handle. |
| `649c3fe` | Validate the full 32-bit MTU request before storing the 16-bit port MTU. |
| `039bc38` | Include the Ethernet FCS in the advertised PCAP frame limit while preserving the capture length. |
| `37cb1c6` | Check RX buffer space for a full VLAN frame and report the configured scatter mode in telemetry. |
| `5a9dc80` | Keep the membership test's key array local to avoid a linker alignment warning. |
| `d57a3cd` | Use atomic initialization and cleanup guards with C11 atomics enabled. |
| `6df3e2e` | Detect shared DPDK linkage and discover `.dylib` drivers on Darwin. |
| `b49bc17` | Install relative links for versioned and unversioned drivers. |
| `ef2ad0d` | Let C and C++ applications include the mbuf header with warnings treated as errors. |
| `6c4e018` | Keep test names and EAL arguments separate when using `DPDK_TEST_PARAMS`. |
| `3b935fc` | Display the sampled PTP and system times consistently and handle clock read failures. |
| `1e0c91d` | Use Apple linker flags and relocatable archive paths for static `pkg-config` consumers. |
| `cc947d1` | Give the IPsec gateway example local route tables and use the IPv6 capacity for IPv6 routes. |
| `1052c1f` | Select a portable instruction set for non-x86 build tests and locate staged Darwin libraries. |
| `22545e6` | Preserve spaces in patch validation paths. |
| `491c816` | Check changes to packed declarations per file, excluding patch context. |
| `918ac94` | Preserve library and header paths when invoking the ABI checker. |
| `e50667c` | Preserve source, build and staged installation paths with spaces in Meson build tests. |
| `aba5c43` | Free the test skip list if command line initialization fails. |
| `435a1a3` | Resolve the DPDK source directory before checking maintainer coverage and stop if `MAINTAINERS` is missing. |
| `6904033` | Propagate Darwin mlx5 port counter failures and preserve the last complete baseline. |
| `0d429b2` | Use the correct atomic pointer type for non-x86 mlx5 clock reads. |
| `7e9440f` | Give generated Mach-O PMD placeholders a valid C declaration without defining a symbol. |
| `5197f20` | Order DPDK initializers across newly loaded macOS plugins and their dependencies. |
| `61217f4` | Select the exact mlx5 PCI function and query its existing DevX channel. |
| `783d56c` | Initialize and release the mlx5 send queue lock in primary and secondary processes. |
| `02242bd` | Return MTU and clock errors to ethdev and skip MTU writes after a failed read. |
| `1d57cb0` | Release failed secondary attachments and allow a retry after queue setup fails. |
| `b19aeb9` | Wait for device start before mapping a stopped port's transmit doorbell in a secondary process. |
| `097e1ea` | Roll back failed Darwin DMA registration before publishing new I/O addresses or callbacks. |
| `3f42a41` | Unlink failed allocations and skip DMA unmap callbacks for pages that were never mapped. |
| `20ed79e` | Keep PCIPass mappings live when EAL reuses only part of an earlier allocation. |
| `98e0836` | Separate application and EAL mappings, serialize overlapping requests and allow retry after a failed application unmap. |
| `8f600ee` | Allow a file prefix for independent DPDK process groups on macOS. |
| `33a6519` | Report unplugged PCIPass devices. |
| `c54a929` | Add the HostIf network extension. |
| `98f93ef` | Add the DPDK driver for HostIf. |
| `983785f` | Add the card-sharing worker, supervisor and example secondary application. |
| `682838c` | Reject unused or released memory segments in PA address translation while preserving valid IOVA zero. |
| `5092af6`, `461a67b` | Validate secondary queues and segmented ARP replies, handle short sends and detect primary loss through the final reply. |
| `74653a1`, `f5f63d6` | Synchronize HostIf slot reuse and shared counters across C11, DriverKit and standalone builds without changing the ring layout. |
| `1105a55`, `864a63e` | Check primary MACs and descriptors, sort segmented frames and handle removal, supervisor loss and failed link changes. |
| `1930cf9`, `cb8df99`, `753273d` | Fix HostIf link following, cleanup, receive buffer limits, short-frame padding and drop and queue statistics. |
| `27bea70`, `0351a16` | Preserve queue order, validate settings as a unit and restart only affected workers. |
| `dff76cf`, `270c7be` | Isolate shared segments by runtime directory and recognize equivalent IPC paths. |
| `7d91832`, `9df37b1`, `bdafa22`, `235a7cd` | Preserve PCI and prefix settings in child tests and verify secondary attachment, directional capture and timer completion. |
| `1aa0253`, `0b52e79` | Support external DriverKit build directories, verify signed bundles and fix standalone HostIf client accounting and cleanup. |
| `222f010` | Use native Arm compiler targeting and detect one NUMA node on macOS. |
| `30a4489`, `4f4b799`, `4b35ce4`, `5fd7bd8`, `0d16c3b` | Fix the default build for ixgbe, bnx2x, bnxt and HiNIC; check the SXE2 eventfd dependency. |
| `07da553`, `27d0975`, `81cea51`, `c50ce72` | Resolve Intel byte-order macro conflicts and match SFC and Ionic log formats to the macOS integer types. |
| `e8effa1`, `020745b`, `a95e054` | Test HostIf media requests and queue capabilities, document macOS drivers and list their source and test paths in MAINTAINERS. |
| `90e79e7`, `61bef60` | Correct PCI MMIO export annotations and check experimental and internal symbols in Mach-O archives. |
| `dc928d1` | Validate PCI configuration and MMIO transfers against the register space and reported BAR sizes in both processes. |
| `7593191` | Compile the Darwin Arm CPU feature helper only for arm64. |
| `77bec2a`, `668b479` | Require clean capture EOF and test secondary replay with and without libpcap append support. |
| `73119c6` | Fail the ABI check when versioned ELF libraries are missing or the search fails. |
| `ff7c7a7`, `7faddf4`, `12c70c6`, `cd1224b` | Verify secondary object creation and lookup, synchronize timer and mbuf tests, and release buffers on test failures. |
| `e8beab0`, `9a24f41` | Register Darwin dynamic-memory tests and cover the test Meson files in MAINTAINERS. |
| `dc96f13` | Cancel partial worker launches before any application callback runs and propagate pipe errors. |
| `fceca3e`, `994955b`, `0e9970f`, `a5f0cfd` | Check worker eligibility, roll back failed service starts and finish pending cancellations before retry. |
| `d737a11`, `ad5bd73`, `17e68be`, `89682d0` | Check CPU and lcore bounds, validate service selections after remapping and reject malformed lcore groups. |
| `5d1e3c0`, `dff3acb` | Preserve control thread error codes and release IPC resources on failed startup and primary exit. |
| `39698ba`, `d6a0688` | Reject truncated runtime directory and Unix socket paths before using them. |
| `93c2062`, `d068e76`, `7efcc03`, `fc6b16a` | Include all contributing lcores in service totals and preserve counter resets during callbacks and ID reuse. |
| `062e8a3`, `331c191` | Validate service IDs and synchronize flag changes with callbacks. |
| `5cd158e`, `39f180b`, `3c38c95` | Skip gaps in service IDs, preserve other workers' mappings and track outstanding callbacks after unmapping. |
| `1208b29`, `5bed2d3` | Synchronize threaded service tests and select workers by availability. |
| `fb80f4c`, `76975d2`, `8a271a0` | Track application iterations, reject removal while callbacks can run and prevent delayed entry after ID reuse. |
| `3f5fc14`, `8288810` | Wait for the last fail-safe Rx proxy and SoftNIC callbacks before teardown. |

The unfiltered native DPDK build passed with `-Dwerror=true`. Its
PCI-disabled tests covered HostIf, multiprocess attachment, pdump,
secondary timers, multiprocess PCAP, Thunderbolt, threads, epoll and
memory. The combined TRex build uses `-Dplatform=generic` and the
selected PMDs described above.

Apple Clang also cross-compiled DPDK for `x86_64-apple-macos26.0`
with `-Dwerror=true`. The static configuration used compiler atomic
built-ins and the shared configuration used C11 atomics. Each build
produced six PMDs, 21 dynamic libraries, 28 archives and
`dpdk-helloworld`. The checks covered architecture and linkage. Runtime
tests used arm64.

The tested build includes `86a71a5`, which locks each Thunderbolt loopback
queue independently, and `84f522b`, which moves queue pairs into the error
state before destruction. All 14 Thunderbolt PMD tests passed with PCI
disabled on this build.

TRex-specific code stays in the TRex repositories. The engine uses standard DPDK mbuf
reference counts, a registered dynamic field for tunnel metadata, and a
common adapter for `net_thunderbolt`, `mlx5_pci`, `net_igc` and `net_pcap` with optional
hardware RSS. PCIPass supplies device I/O addresses in PA mode; mlx5 uses
virtual addresses. TRex requests I/O-capable packet pools even without
hugepages; `RTE_MEMPOOL_F_NO_IOVA_CONTIG` would
make mlx5 skip registration. The external DPDK tree needs no TRex-specific
mbuf layout or driver patches.
