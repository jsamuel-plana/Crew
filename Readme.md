# Crew
> An Experimental Performance Evaluation of Kernel-Space and User-Space Packet Filtering Architectures: A Comparative Study of Netfilter, eBPF/XDP and TUN-Based Deep Packet Inspection.

Crew is an experimental research project comparing the performance of kernel-level packet filtering against TUN/TAP-based user-space filtering under concurrent network traffic. The aim is to provide real benchmarks and metrics showing the performance gaps between the approaches, and which one should be used under which conditions.

## Research contributions
- [ ] **A conventional kernel firewall baseline (Netfilter)**
  - [x] [Netfilter kernel module](netfilter/netfilter.c) that drops ICMP
  - [ ] TCP port rule matching the other filters
- [ ] **A high-performance eBPF/XDP filtering implementation**
  - [x] [XDP program](ebpf/ebpf.c) with a fixed TCP port rule
  - [x] ICMP drop at the XDP layer
  - [ ] [LPM trie source-address blocklist](ebpf/cracks/)
- [ ] **A custom multithreaded C++ user-space DPI implementation**
  - [x] [TUN/TAP device wrapper](tuntap/)
  - [x] [IPv4 parser](ipparser/) with checksum verification
  - [x] [Rule-based firewall engine](firewall/firewall.hpp) (addresses, protocol, destination port)
  - [x] [Single-threaded driver](src/main.cpp) connecting the three
  - [ ] Multithreading
  - [ ] Payload inspection (DPI)
- [ ] **Benchmarks and comparison**

## Repository layout

| Component | Purpose |
| --- | --- |
| [User-space driver](src/main.cpp) | Reads from `tun0`, parses, evaluates rules, logs verdicts |
| [Driver notes](src/scrap_file.cpp) | Rough notes and an unfinished version of the driver; not part of the build |
| [TUN/TAP device](tuntap/) | `TDevice`, an RAII wrapper around the Linux TUN/TAP device |
| [IPv4 parser](ipparser/) | IPv4 header parser |
| [Firewall engine](firewall/firewall.hpp) | Header-only rule engine |
| [XDP filter](ebpf/ebpf.c) | Standalone XDP filter |
| [XDP blocklist](ebpf/cracks/) | Draft XDP blocklist using an LPM trie map |
| [Netfilter module](netfilter/netfilter.c) | Kernel module that drops ICMP from a Netfilter hook |
| [Preprint](paper/crew.pdf) | Working paper, built from the [LaTeX source](paper/crew.tex) |
| [Build file](CMakeLists.txt) | Builds the user-space `research` executable only |

## User-space filter

```
tun0 -> TDevice::read -> parse_ipv4 -> FirewallEngine::evaluate -> log verdict
```

- **TUN/TAP device:** `TDevice` creates the interface, sets its MTU and brings it up. It supports TUN and TAP modes, non-blocking I/O and a multi-queue flag. The driver uses a single non-blocking TUN queue with an MTU of 1500.
- **IPv4 parser:** `parse_ipv4` validates the version, header length, total length and header checksum, and returns `std::expected<IPPacket, IPError>`. Options and payload are views into the read buffer, so they are not copied.
- **Firewall engine:** rules can match on source network, destination network (both CIDR), protocol and destination port. Rules are checked in insertion order and the first match wins. If nothing matches, the default action applies.

The driver allows everything by default, with one hard-coded rule that drops TCP packets to destination port `9999`. On `SIGINT` or `SIGTERM` it prints the allowed, dropped and invalid packet totals.

## eBPF/XDP filters

The [XDP filter](ebpf/ebpf.c) bounds-checks the Ethernet, IPv4 and TCP headers and returns `XDP_DROP` for two kinds of traffic: all IPv4 ICMP packets, including pings, and TCP packets to destination port `9999`. The user-space driver has the same TCP rule but does not drop ICMP. Everything else passes, including non-IPv4 traffic, other protocols such as UDP, and non-first TCP fragments.

The [XDP blocklist](ebpf/cracks/) is a draft of a source-address blocklist:

- [Shared types](ebpf/cracks/cracks.h): the LPM trie key and the blocked value type
- [Kernel program](ebpf/cracks/cracks.bpf.c): the `blocklist` map (up to 2048 entries) and an XDP program that looks up each packet's source address in it
- [User-space helpers](ebpf/cracks/cracks.c) for parsing CIDR blocks into trie keys and opening the pinned map

It cannot block traffic yet, because it has no program loader and no functions to add or remove blocklist entries.

## Netfilter module

The [Netfilter module](netfilter/netfilter.c) is the start of the conventional kernel firewall baseline. It registers an IPv4 hook at `NF_INET_PRE_ROUTING` with the highest standard priority (`NF_IP_PRI_FIRST`), so it sees incoming packets before the routing decision. It returns `NF_DROP` for every ICMP packet, including pings, and `NF_ACCEPT` for everything else.

Unlike XDP, this hook runs after the kernel has allocated a socket buffer for the packet. Comparing the cost of dropping the same traffic at these two points is one of the goals of this project.

The hook is registered in the initial network namespace only, so it does not filter traffic inside containers that have their own namespace. The module has no kernel build file yet, so there are no build steps for it below.

## Rules in each filter

| Traffic | User space | XDP filter | Netfilter module |
| --- | --- | --- | --- |
| ICMP | Allow | Drop | Drop |
| TCP to destination port `9999` | Drop | Drop | Allow |
| Other IPv4 | Allow | Allow | Allow |

## Building and running

Crew requires Linux, because it depends on `/dev/net/tun` and the Linux kernel headers.

### User-space filter

Requires CMake 3.20+ and a compiler and standard library with C++23 support, including `std::expected` and `std::byteswap`.

```bash
cmake -S . -B build
cmake --build build
```

Creating the interface requires root or `CAP_NET_ADMIN`:

```bash
sudo ./build/research
```

The driver does not assign an address, so in another terminal give `tun0` one and send traffic into its subnet:

```bash
sudo ip addr add 10.0.0.1/24 dev tun0
```

```bash
ping 10.0.0.2      # logged as allow
```

```bash
nc 10.0.0.2 9999   # logged as drop
```

Neither command gets a reply, because nothing answers behind `tun0`. Addresses in the log are printed as 32-bit integers.

### XDP filter

Requires clang with the BPF target, the libbpf headers and iproute2. CMake does not build this program. Replace `eth0` with your interface:

```bash
clang -O2 -g -target bpf -c ebpf/ebpf.c -o ebpf.o
```

```bash
sudo ip link set dev eth0 xdpgeneric obj ebpf.o sec xdp
```

To detach it:

```bash
sudo ip link set dev eth0 xdpgeneric off
```

If clang cannot find `asm/types.h` on Debian or Ubuntu, add `-I/usr/include/$(uname -m)-linux-gnu`.

## Current limitations

- The user-space driver only records verdicts. Allowed packets are not forwarded or written back to the device.
- Rules are hard-coded in the [driver](src/main.cpp); there is no configuration file or command-line interface.
- The three filters do not enforce the same rules yet, so their performance cannot be compared fairly.
- Only IPv4 is supported. The user-space driver counts IPv6 packets as invalid, the XDP filter passes them, and the Netfilter module does not see them.
- There are no automated tests, benchmark tooling or benchmark results yet.
