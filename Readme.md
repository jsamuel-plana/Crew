# Crew
> An Experimental Performance Evaluation of Kernel-Space and User-Space Packet Filtering Architectures: A Comparative Study of Netfilter, eBPF/XDP and TUN-Based Deep Packet Inspection.

Crew is an experimental research project comparing the performance of kernel-level packet filtering against TUN/TAP-based user-space filtering under concurrent network traffic. The aim is to provide real benchmarks and metrics showing the performance gaps between the approaches, and which one should be used under which conditions.

## Research contributions
- [ ] **A conventional kernel firewall baseline (Netfilter)**
  - [x] [Netfilter kernel module](netfilter/netfilter.c) that drops ICMP
  - [x] TCP port rule matching the other filters
  - [ ] Kernel build file
- [ ] **A high-performance eBPF/XDP filtering implementation**
  - [x] [XDP program](ebpf/ebpf.c) with a fixed TCP port rule
  - [x] ICMP drop at the XDP layer
  - [ ] [LPM trie source-address blocklist](ebpf/cracks/) (add and remove functions drafted)
- [ ] **A custom multithreaded C++ user-space DPI implementation**
  - [x] [TUN/TAP device wrapper](tuntap/)
  - [x] [IPv4 parser](ipparser/) with checksum verification
  - [x] [Rule-based firewall engine](firewall/firewall.hpp) (addresses, protocol, destination port)
  - [x] [Single-threaded driver](src/main.cpp) connecting the three
  - [ ] Delivery of allowed packets (written back to `tun0`, but not forwarded to a destination)
  - [ ] Multithreading
  - [ ] Payload inspection (DPI)
- [ ] **Benchmarks and comparison**

## Repository layout

| Component | Purpose |
| --- | --- |
| [User-space driver](src/main.cpp) | Reads from `tun0`, parses, evaluates rules, logs verdicts, writes allowed packets back |
| [Driver notes](src/scrap_file.cpp) | Rough notes and an unfinished version of the driver; not part of the build |
| [TUN/TAP device](tuntap/) | `TDevice`, an RAII wrapper around the Linux TUN/TAP device |
| [IPv4 parser](ipparser/) | IPv4 header parser |
| [Firewall engine](firewall/firewall.hpp) | Header-only rule engine |
| [XDP filter](ebpf/ebpf.c) | Standalone XDP filter |
| [XDP blocklist](ebpf/cracks/) | Draft XDP blocklist using an LPM trie map |
| [Netfilter module](netfilter/netfilter.c) | Kernel module that drops ICMP and TCP port `9999` from a Netfilter hook |
| [TCP echo server](tcp/tcp_server.c) | Draft `epoll` echo server on port `8080`, intended as an endpoint for test traffic |
| [Preprint](paper/crew.pdf) | Working paper, built from the [LaTeX source](paper/crew.tex) |
| [Build file](CMakeLists.txt) | Builds the user-space `research` executable only |

## User-space filter

```
tun0 -> TDevice::read -> parse_ipv4 -> FirewallEngine::evaluate -> allow: TDevice::write -> tun0
                                                                -> drop: discard
```

- **TUN/TAP device:** `TDevice` creates the interface, sets its MTU and brings it up. It supports TUN and TAP modes, non-blocking I/O and a multi-queue flag. The driver uses a single non-blocking TUN queue with an MTU of 1500.
- **IPv4 parser:** `parse_ipv4` validates the version, header length, total length and header checksum, and returns `std::expected<IPPacket, IPError>`. Options and payload are views into the read buffer, so they are not copied.
- **Firewall engine:** rules can match on source network, destination network (both CIDR), protocol and destination port. Rules are checked in insertion order and the first match wins. If nothing matches, the default action applies.

The driver allows everything by default, with two hard-coded rules: one drops TCP packets to destination port `9999` and the other drops all ICMP packets. It logs every verdict. On `SIGINT` or `SIGTERM` it prints the allowed, dropped, invalid and failed-write totals.

Allowed packets are written back to `tun0` unchanged, and the kernel treats them as newly received on that interface. This is not full forwarding: the destination address is the same as before, so the kernel discards the packet unless that address is local or a route leads elsewhere.

## eBPF/XDP filters

The [XDP filter](ebpf/ebpf.c) bounds-checks the Ethernet, IPv4 and TCP headers and returns `XDP_DROP` for two kinds of traffic: all IPv4 ICMP packets, including pings, and TCP packets to destination port `9999`. Everything else passes, including non-IPv4 traffic, other protocols such as UDP, and non-first TCP fragments.

The [XDP blocklist](ebpf/cracks/) is a draft of a source-address blocklist:

- [Shared types](ebpf/cracks/cracks.h): the LPM trie key and the blocked value type
- [Kernel program](ebpf/cracks/cracks.bpf.c): the `blocklist` map (up to 2048 entries) and an XDP program that looks up each packet's source address in it. It also drops all ICMP packets and packets with an invalid IPv4 header
- [User-space helpers](ebpf/cracks/cracks.c) for parsing CIDR blocks into trie keys, opening the pinned map, and adding and removing entries

It cannot block traffic yet. Neither source file compiles, the add and remove functions are not connected to the pinned map, and there is no program loader.

## Netfilter module

The [Netfilter module](netfilter/netfilter.c) is the start of the conventional kernel firewall baseline. It registers an IPv4 hook at `NF_INET_PRE_ROUTING` with the highest standard priority (`NF_IP_PRI_FIRST`), so it sees incoming packets before the routing decision. It returns `NF_DROP` for every ICMP packet, including pings, and for TCP packets to destination port `9999`. Everything else gets `NF_ACCEPT`, including non-first fragments, which carry no TCP header. ICMP drops are logged at a limited rate.

Unlike XDP, this hook runs after the kernel has allocated a socket buffer for the packet. Comparing the cost of dropping the same traffic at these two points is one of the goals of this project.

The hook is registered in the initial network namespace only, so it does not filter traffic inside containers that have their own namespace. The module has no kernel build file yet, so there are no build steps for it below. It compiles against Linux 6.8 headers with a one-line `Makefile` containing `obj-m := netfilter.o`.

## TCP echo server

The [TCP echo server](tcp/tcp_server.c) is a draft single-threaded `epoll` server meant to give the filters real TCP traffic to handle. It is designed to listen on port `8080`, which no filter blocks, and echo back what it receives. It does not compile yet.

## Rules in each filter

| Traffic | User space | XDP filter | Netfilter module |
| --- | --- | --- | --- |
| ICMP | Drop | Drop | Drop |
| TCP to destination port `9999` | Drop | Drop | Drop |
| Other IPv4 | Allow | Allow | Allow |

The XDP blocklist is a separate program and is not part of this comparison.

## Building and running

Crew requires Linux, because it depends on `/dev/net/tun` and the Linux kernel headers.

### User-space filter

Requires CMake 3.20+ and a compiler and standard library with C++23 support, including `std::expected` and `std::byteswap`.

> **Note:** the driver does not compile at commit `e662bdf` because of syntax errors in [`src/main.cpp`](src/main.cpp) on lines 148 and 168-169. The steps below apply once those are fixed.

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
echo hi | nc -u -w1 10.0.0.2 5000   # logged as allow
```

```bash
nc 10.0.0.2 9999                    # logged as drop (rule 1)
```

```bash
ping 10.0.0.2                       # logged as drop (rule 2)
```

None of these commands gets a reply, because nothing answers behind `tun0`. Addresses in the log are printed as 32-bit integers.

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

- Four files do not compile at commit `e662bdf`: the [driver](src/main.cpp), both blocklist sources ([kernel](ebpf/cracks/cracks.bpf.c), [user space](ebpf/cracks/cracks.c)) and the [TCP echo server](tcp/tcp_server.c).
- The user-space driver writes allowed packets back to `tun0`, but they are not forwarded to a destination, so there is no complete data path to benchmark.
- The Netfilter module does not re-read its IP header pointer after `pskb_may_pull`, which can move the packet data.
- Rules are hard-coded in every filter; there is no configuration file or command-line interface.
- The three filters now have the same rules, but they still differ in header validation, logging and which traffic they see, so their performance cannot be compared fairly yet. The [preprint](paper/crew.pdf) lists the differences.
- Only IPv4 is supported. The user-space driver counts IPv6 packets as invalid, the XDP filter passes them, and the Netfilter module does not see them.
- There are no automated tests, benchmark tooling or benchmark results yet.
