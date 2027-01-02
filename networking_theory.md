# The Journey of a Packet, and Why Every Hop Exists

A deep dive from `send()` in one program to `recv()` in a program on another continent, with the historical reason behind each technology on the way. It includes the IP addressing and subnetting foundations (classes, CIDR, masks, reserved addresses, routing tables) at the point of the journey where a host first needs them, a trust-boundary model (switch vs router, with an Active Directory analogy), and a closing set of clarifications on where reliability lives, how UDP really works, and which "handshakes" are which.

**Scenario:** a browser on Host A writes to a TCP socket connected to an HTTPS server on Host B, far away. Almost every layer below is a scar from a past problem, so each section says what the layer does and why it exists.

**Running theme:** networking and Active Directory solve the same problem: fast trust inside a boundary, strict control at the edge. Switches and VLANs are the high-trust zone, routers and firewalls are the boundary (see [8.5](#85-trust-boundaries-switch-vs-router-and-the-active-directory-analogy)).

---

## Table of contents

- 0\. [Before the first byte: names and connections](#0-before-the-first-byte-names-and-connections)
- 1\. [The socket API and the system call](#1-the-socket-api-and-the-system-call)
- 2\. [TCP: a reliable pipe from an unreliable network](#2-tcp-a-reliable-pipe-from-an-unreliable-network)
- 3\. [IP: the narrow waist](#3-ip-the-narrow-waist)
- 4\. [The routing decision on Host A: local or remote?](#4-the-routing-decision-on-host-a-local-or-remote)
  - 4.1 [The question the kernel asks](#41-the-question-the-kernel-asks)
  - 4.2 [Where the mask came from: classful addressing](#42-where-the-mask-came-from-classful-addressing-1981-1993)
  - 4.3 [CIDR and the left-to-right rule](#43-cidr-and-the-left-to-right-rule)
  - 4.4 [Worked example: splitting a /24 into two /25s](#44-worked-example-splitting-a-24-into-two-25s)
  - 4.5 [Allocation vs internal design: CIDR, FLSM, VLSM](#45-allocation-vs-internal-design-cidr-flsm-vlsm)
  - 4.6 [Reserved addresses: network ID and broadcast](#46-reserved-addresses-network-id-and-broadcast)
  - 4.7 [The routing table: from boot to default gateway](#47-the-routing-table-from-boot-to-default-gateway)
- 5\. [IP vs MAC, ARP and Ethernet: the local hop](#5-ip-vs-mac-arp-and-ethernet-the-local-hop)
- 6\. [Inside the machine: driver, NIC, DMA](#6-inside-the-machine-driver-nic-dma)
- 7\. [The switch](#7-the-switch)
- 8\. [The home/office router: NAT and friends](#8-the-homeoffice-router-nat-and-friends)
  - 8.5 [Trust boundaries: switch vs router, and the Active Directory analogy](#85-trust-boundaries-switch-vs-router-and-the-active-directory-analogy)
- 9\. [The access network: the last mile](#9-the-access-network-the-last-mile)
- 10\. [The ISP: aggregation, IGPs, MPLS, queues](#10-the-isp-aggregation-igps-mpls-queues)
- 11\. [Between networks: BGP](#11-between-networks-bgp-and-the-global-internet)
- 12\. [The long haul: submarine cable](#12-the-long-haul-submarine-cable)
- 13\. [The destination side](#13-the-destination-side-mirror-image)
- 14\. [When something goes wrong](#14-when-something-goes-wrong)
- 15\. [The latency budget](#15-the-latency-budget)
- 16\. [Why it is layered this way](#16-the-big-picture-why-its-layered-this-way)
- 17\. [Where reliability actually lives](#17-where-reliability-actually-lives)
- 18\. [UDP: what it does and does not do](#18-udp-what-it-does-and-does-not-do)
- 19\. [Which handshake is which](#19-which-handshake-is-which)
- [Appendix: encapsulation, header sizes, timeline, glossary, sources](#appendix)

---

## 0. Before the first byte: names and connections

Your program never starts with an IP address. It starts with a name, and it needs a connection.

### DNS

`getaddrinfo("example.com")` uses the host's name-resolution facilities. These may consult local sources (such as `/etc/hosts`) and caches before querying a recursive resolver. That resolver can answer from its cache or, on a cache miss, perform iterative queries through the DNS hierarchy: root, TLD, then authoritative servers. A lookup therefore does not necessarily contact a root server.

- **Why it exists:** in the ARPANET era a single file, `HOSTS.TXT`, maintained at SRI and copied by every host, mapped names to addresses. By the early 1980s it could not scale (constant edits, name collisions, bandwidth to distribute it). Paul Mockapetris designed DNS in 1983 as a hierarchical, delegated, cached database. Delegation is the key idea: nobody has to run the whole thing.

### The three-way handshake

`connect()` triggers SYN, SYN/ACK, ACK. The handshake normally costs one round trip before the connection is established. TCP can carry data in handshake segments in some circumstances (including the final ACK), so it is too absolute to say that no data can move before the handshake completes. An intercontinental RTT can be roughly 150-300 ms, depending heavily on the route.

(-- LOAD_IMAGE = "https://www.ionos.com/digitalguide/fileadmin/DigitalGuide/Schaubilder/EN-tcp.png" --)
*The TCP three-way handshake: SYN, SYN/ACK, ACK between the two endpoints.*

- **Why:** both sides must agree on initial sequence numbers so that stale packets from old connections are not mistaken for new ones.
- TLS then adds one more round trip in TLS 1.3 (two in TLS 1.2) for key exchange.

#### How the TCP Three-Way Handshake Works Under the Hood using my HTTP-server as example

When you open `localhost:8080` in your browser, **the OS kernel—not your C code—handles the entire TCP three-way handshake** automatically in the background as soon as your server calls `listen()`.

1. **Client Initiates (`SYN`):** The browser calls `connect()`, prompting its OS kernel to send a `SYN` packet to `127.0.0.1:8080`.
2. **Server Kernel Responds (`SYN-ACK`):** Because your socket is in the `listen()` state, the server's kernel automatically replies with `SYN-ACK` and places the half-open connection into a **SYN queue**.
3. **Handshake Completes (`ACK`):** The browser's kernel receives `SYN-ACK` and sends back the final `ACK`. At this point, `connect()` unblocks on the client (allowing the browser to immediately send its `GET` request), while the server's kernel moves the established connection into a completed **Accept queue** (bounded by `MAX_PENDING_CONNECTIONS`).
4. **Application Pops the Connection (`accept()`):** When your C loop calls `accept()`, it sends **zero network packets**—it simply pops the already-completed connection off the kernel's Accept queue and returns a new file descriptor (`fd`) ready for `read()` and `write()`.


---

## 1. The socket API and the system call

Your program calls `send(fd, buf, 5000, 0)`. The "socket" is a file descriptor, and that is a design choice.

- **History:** Unix's philosophy was "everything is a file." Berkeley's Computer Systems Research Group (Bill Joy and others) built the sockets API into **4.2BSD (1983)**, funded by DARPA to put TCP/IP into Unix. BSD spread through universities, so the Berkeley socket API became the universal interface. Windows (Winsock), Linux, macOS and Android all still expose essentially the same calls: `socket`, `bind`, `connect`, `listen`, `accept`, `send`, `recv`.
- **Why a system call:** the network stack lives in the kernel so it can multiplex many programs onto one network card, enforce protection between processes, and run protocol timers (retransmission) even while your program is asleep.

`send()` traps into the kernel. In the ordinary Linux TCP path, the kernel generally copies user data into kernel-managed socket/networking memory (represented through structures such as `sk_buff`) before transmission. This is not universal: specialized zero-copy APIs and other optimized paths can avoid particular copies. A successful call returns the number of bytes accepted, which can be smaller than the requested length; applications must handle partial writes. Blocking calls may wait for buffer space, while nonblocking calls may report `EAGAIN` / `EWOULDBLOCK`.

The call's return value means the local socket accepted that many bytes, **not** that the peer received or processed them.

> "Sent" means "queued," not "delivered." That distinction explains a huge class of bugs.

---

## 2. TCP: a reliable pipe from an unreliable network

The kernel's TCP layer now owns your bytes. It will:

**Segment them.** Your 5000 bytes are cut into segments no larger than the **MSS** (Maximum Segment Size), typically 1460 bytes on Ethernet (1500 MTU minus 20 bytes IP and 20 bytes TCP). Each gets a TCP header: source port, destination port, sequence number, ACK number, flags, window size, checksum, options.

**Number them.** Sequence numbers count *bytes*, not packets, so the receiver can reorder, deduplicate and acknowledge precisely.

**Wait for permission.** Two mechanisms gate transmission:

- **Flow control** (the receiver's advertised window): "I only have this much receive-buffer space."
- **Congestion control** (the sender's own congestion window, `cwnd`): "The network might only have this much capacity." A new connection starts with an implementation-selected initial congestion window and grows during slow start. An initial window of up to 10 MSS became common, but it is not a universal requirement; RFC 6928 is Experimental.

### Why TCP exists and why it looks like this

- **1974:** Vint Cerf and Bob Kahn publish the internetworking design. Originally TCP did everything, both packet delivery and reliability, in one protocol.
- **1978:** The protocol is split into **TCP and IP**. The push came largely from people working on real-time voice (notably Danny Cohen), which does not want retransmission delays, with Jon Postel supporting the layering. The split gave us IP as a thin best-effort layer, with TCP for reliability and **UDP** for applications that do not want it. That split is the core of the architecture.
- **January 1, 1983, the "flag day":** ARPANET switched from the older NCP protocol to TCP/IP. Everything had to convert on one day. That was feasible for a few hundred hosts and is unthinkable today, which is why the IPv6 transition has been gradual, with both protocols running side by side.
- **The end-to-end argument (Saltzer, Reed, Clark, 1981-84):** reliability can only be completely guaranteed at the endpoints, so the network in the middle should stay simple. This is why routers do not remember your connection and why the internet grew so fast: new applications needed no permission from the network.
- **Congestion collapse (October 1986):** throughput between Lawrence Berkeley Lab and UC Berkeley, about 400 yards apart, fell from roughly 32 kbit/s to roughly 40 bit/s. Hosts retransmitted aggressively into an already congested network, making it worse. **Van Jacobson's 1988 fix**, developed with Mike Karels (slow start, congestion avoidance, better RTT estimation), is why the internet did not die. TCP's AIMD (additive increase, multiplicative decrease) behavior descends from it. CUBIC (standardized in RFC 9438) is widely deployed, including as a common Linux default; defaults vary by operating system and configuration. Google's **BBR** (first published in 2016) is a model-based alternative.
- **Ports:** 16-bit numbers that let many sockets share one IP address. Ports 0-1023 are the system (well-known) port range. On Unix-like systems, binding to ports below 1024 generally still requires privilege (for example, root or the appropriate capability), although exact rules vary by operating system and configuration.
- **Network byte order:** multi-byte header fields go on the wire big-endian. The endianness argument was heated enough that Danny Cohen's 1980 paper was titled "On Holy Wars and a Plea for Peace." Big-endian won for the wire.

### TLS in between

If this is HTTPS, your bytes were first encrypted by TLS (usually a library in your browser's process, above the socket) into records, and those records are what TCP carries.

- **Origin:** Netscape's SSL (1995), because merchants needed credit-card safety on the web. Standardized as TLS 1.0 in 1999. **TLS 1.3** (RFC 8446, 2018) cut the handshake and removed legacy cryptography.

### A footnote on QUIC

**QUIC** (RFC 9000, 2021, the basis of HTTP/3) moves transport into user space over UDP. The reasons are historical too:

- TCP is baked into kernels and middleboxes that drop or mangle anything unfamiliar ("ossification").
- TCP has head-of-line blocking across multiplexed streams.
- Running over UDP was the only deployable path to a new transport.

---

## 3. IP: the narrow waist

Each TCP segment is handed to the IP layer, which prepends an IPv4 header of at least 20 bytes (up to 60 bytes when options are present): version, header length, TTL, protocol (6 = TCP, 17 = UDP), header checksum, **source IP, destination IP**. It is now an **IP packet** (also called an IP datagram). IPv6 instead has a fixed 40-byte base header and optional extension headers.

Key design points:

- **Addresses are 32 bits (IPv4).** In the 1970s 4.3 billion addresses looked like plenty for a research network. They were not (see NAT below). **IPv6** (128-bit, first specified in 1995 and revised as RFC 2460 in 1998) fixes this and also drops the header checksum and in-network fragmentation. Adoption is real but slow, because NAT made IPv4 "good enough."
- **An IP address has two parts:** a **network prefix** (which network) and a **host part** (which device on it). Where the boundary falls is what sections 4.2-4.4 are about, and it decides whether a packet is delivered locally or handed to a router.
- **TTL (time to live):** decremented at every router; at zero the packet is dropped. Routing loops happen, and without TTL a looping packet would circulate forever. `traceroute` exploits this.
- **The header checksum covers only the header.** Routers modify the header (TTL) at every hop, so they need a cheap recomputation, and payload integrity is left to the endpoints (the end-to-end argument again).
- **Fragmentation and MTU:** IPv4 routers were historically allowed to fragment oversized packets. IPv4 Path MTU Discovery commonly uses the Don't Fragment (DF) bit and ICMP "fragmentation needed" messages; modern mechanisms can also probe with packetization-layer PMTUD. IPv6 routers never fragment packets: the source may use a Fragment extension header, and Packet Too Big ICMPv6 messages support path MTU discovery. Blocking the relevant ICMP messages can cause black-hole PMTUD problems (for example, some VPN connections work while larger transfers hang).

### IPv4 header breakdown
Bytes 0-3:
    (4bits)Version (4 or 6)
    (4bits)IHL: Internet Header Length, it is how big the IP header is in 32-bit words, standard
    minimum is 5 so (5 * 4 bytes = 20 bytes)
    (6bits)DSCP, marks traffic priority (e.g. voice/video vs. bulk downloads)
    (2bits)ECN lets routers signal network congestion without dropping packets.
    (16bits)Total Lenght: The total size of the packet (header + data) in bytes, up to 65,535 bytes.

Bytes 4-7:
    (16bits)Identification: A shared ID tag stamped on all fragments belonging to the same original
    packet so the reciever knows which pieces go together.
    (3bits)Flags: Bit 0 is reserved and stays 0, Bit 1 is DF (Don't fragment), and Bit 2 is MF (More
    Fragments) - set to 1 on every fragment except the last one.
    (13bits)Fragment offset: Tells the receiving host exactly where this piece fits in the original
    payload (measured in 8-byte blocks).

Bytes 8-11:
    (8bits)TTL: The hop countdown we covered earlier.
    (8bits)Protocol: Tells the destination kernel which Layer 4 protocol sits inside the payload
    (e.g., 1 = ICMP, 6 = TCP, 17 = UDP)
    (16bits)Header Checksum: Error detection hash covered earlier. (Every router recalculates this
    when it decrements TTL)

Bytes 12-15:
    (32bits)Source IP Address: the sender's IPv4 address.

Bytes 16-19:
    (32bits)Destination IP Address: the receiver's IPv4 address.

Bytes 20+:
    Immediatly begins the TCP/UDP/ICMP header (unless IP Options are present)

### IPv6 header breakdown

Bytes 0-3:
    (4bits)Version: Always 6.
    (8bits)Traffic Class: Replaces IPv4's DSCP (6 bits) + ECN (2 bits) for priority and congestion
    signaling.
    (20bits)Flow Label: New in IPv6, tags packets belonging to the same stream (like a video call) so
    routers can route them consistently without inspecting TCP/UDP ports.

Bytes 4-7:
    (16bits)Payload Length: Size of the data after the 40-byte header (unlike IPv4's Total Length,
    which included the header).
    (8bits)Next Header: Replaces IPv4's Protocol field - points either directly to TCP (6) / UDP (17),
    or to an optional Extension Header.
    (8bits)Hop Limit: Replaces TTL - exact same 8-bit countdown.

Bytes 8-23 (16 bytes):
    (128bits)Source IP Address: Four times wider than IPv4's 32-bit address.

Bytes 24-39 (16 bytes):
    (128bits)Destination IP Address: Four times wider than IPv4's 32-bit address.

Bytes 40+:
    Immediately begins the TCP/UDP/ICMPv6 header, or an Extension Header if extra features are needed.


### Why packets at all? (The deepest history)

The whole premise, chopping data into independently routed chunks, is **packet switching**:
The premise of packet switching is to break data into small, self-contained packets and share network links on demand instead of reserving a dedicated path for an entire conversation. Each packet carries its own routing metadata (like source, destination, sequence info, and error checks), so a link is only occupied for the brief moment a packet crosses it and immediately frees up for other traffic.

#### Why same-socket packets usually share a route

When your OS kernel splits a socket buffer into TCP segments and wraps them in IP packets, every packet in that connection shares the same 5-tuple:

- Source IP & Port
- Destination IP & Port
- Protocol (TCP)

Modern routers use Equal-Cost Multi-Path (ECMP) routing to spread traffic across multiple links, and they hash that 5-tuple to pick an outgoing link. Because the 5-tuple stays identical for the life of the socket, routers deliberately pin all packets of that flow to the same path to prevent packets from arriving out of order (which TCP interprets as packet loss).

When routes do change mid-connection:

- **Link failure or BGP reconvergence:** a physical fiber cut or routing update forces downstream routers to point traffic down a backup path.
- **Multipath protocols (MPTCP or QUIC):** Multipath TCP splits one socket across multiple interfaces (like Wi-Fi + 5G), creating distinct subflows with different IP addresses.

- **Paul Baran** (RAND, early 1960s) proposed distributed, redundant networks carrying small "message blocks."
- **Donald Davies** (UK National Physical Laboratory, mid-1960s) independently invented the idea, coined the word **"packet,"** and built a working local network at NPL.
- **Leonard Kleinrock** supplied queueing theory showing statistical multiplexing works.
- The popular story is that the internet was built to survive nuclear war. That is a simplification. Baran's work was motivated by survivable command and control, but the actual **ARPANET** (first message **October 29, 1969**, UCLA to SRI, famously "LO" before the crash) was built for **resource sharing**: letting expensive computers be used from far away.
- **Versus the telephone model:** circuit switching reserves a path for the whole call, which wastes capacity on bursty computer traffic (long silences, brief floods). Packets let many conversations share the same wire and pay only for what is sent. AT&T famously doubted it would work.

---

## 4. The routing decision on Host A: local or remote?

### 4.1 The question the kernel asks

Before sending, the kernel asks: *which route should I use for this destination?*

The kernel performs a routing-table lookup. A directly connected route means the destination is on-link, so the host resolves the destination's link-layer address (with ARP for IPv4). A route through a gateway means the host resolves the **next-hop gateway's** link-layer address instead. In a simple single-interface setup, the connected route is derived from the interface address and subnet mask by comparing the destination against the local prefix. Real systems can have multiple interfaces, more-specific routes, host routes, VPN routes and policy-routing rules, so the routing table—not a single subnet comparison—is the general decision mechanism.

For a far-away host with no more-specific route, the match is often the default route (`0.0.0.0/0`), pointing at the **default gateway**. To understand how connected routes are formed, you need to know what the prefix mask means.

#### ARP
Address Resolution Protocol (ARP) is the Layer 2/3 glue that lets IPv4 devices on the same local network actually reach each other's hardware. While routing tables decide which next-hop IP a packet needs (either a local peer or a default gateway), Ethernet frames still need a destination MAC address to cross the wire. To find it, a host checks its local neighbor cache first and, on a miss, broadcasts an ARP request asking who owns that IP; the owner replies unicast with its MAC, and the host caches the mapping for a limited time so it doesn't have to broadcast before every packet.

ARP cache poisoning (often called ARP spoofing) exploits that caching behavior and ARP's lack of authentication. Because classic ARP is stateless, hosts and routers will typically overwrite an existing (IP -> MAC) cache entry whenever a new ARP reply arrives—even if nobody ever asked for it. An attacker on the same LAN can send unsolicited or forged ARP replies claiming the gateway's IP belongs to their own MAC (and vice versa to the gateway), redirecting frames through the attacker for man-in-the-middle interception or dropping them to cause a denial of service.

An ARP request bypasses the IP layer completely and is constructed directly inside a raw Layer 2 Ethernet frame using EtherType 0x0806 and the universal broadcast destination MAC address ff:ff:ff:ff:ff:ff. Because this "all-1s" address is hardwired into networking hardware, every Ethernet switch floods the frame out of all active ports in that local VLAN, and every network card accepts it and hands it to its OS kernel. Every device on the subnet inspects the ARP payload's target IP field—unrelated hosts silently discard it, while only the machine owning that IP caches the sender's address and responds directly via a unicast ARP reply, keeping the broadcast strictly contained within the local broadcast domain since routers never forward ff:ff:ff:ff:ff:ff frames.

### 4.2 Where the mask came from: classful addressing (1981-1993)

Originally the mask was *implied* by the address itself. RFC 791 (1981) divided the 32-bit space into five **classes**, decided by the **leading bits of the first octet**, each with a fixed network/host split. A device looked at the first few bits, knew the class, and therefore knew the mask.

(-- LOAD_IMAGE = "https://www.firewallflow.com/wp-content/uploads/2025/08/IPv4-Address-Classes-1024x683.webp" --)
*The five IPv4 address classes and where each splits network from host.*

| Class | Leading bits | First octet | Default mask | Network / host bits | Hosts per network (usable) | Purpose |
|---|---|---|---|---|---|---|
| **A** | `0` | 1-126 (block 0-127) | `255.0.0.0` (/8) | 8 / 24 | 16,777,214 (~16.7 M) | Huge networks |
| **B** | `10` | 128-191 | `255.255.0.0` (/16) | 16 / 16 | 65,534 (65,536 total) | Medium networks |
| **C** | `110` | 192-223 | `255.255.255.0` (/24) | 24 / 8 | 254 (256 total) | Small networks |
| **D** | `1110` | 224-239 | n/a | n/a | n/a | Multicast (one stream to many) |
| **E** | `1111` | 240-255 | n/a | n/a | n/a | Reserved / experimental |

(-- LOAD_IMAGE = "https://www.practicalnetworking.net/wp-content/uploads/2019/11/ip-address-classes-1024x424.png" --)
*The same table as a reference chart: first-octet ranges and the octet boundaries of each class.*

Notes:

- `127.0.0.0/8` sits inside Class A but is reserved for **loopback** (`127.0.0.1`), and `0.0.0.0/8` is reserved too, which is why Class A's usable first octets are 1-126.
- For conventional IPv4 subnets from `/0` through `/30`, the usual usable-host count is `2^h - 2`, where `h` is the number of host bits: the all-zeros host is the network address and the all-ones host is the directed-broadcast address. This formula does not apply to `/31` point-to-point links (two usable endpoint addresses) or `/32` host routes.
- **Why it died:** allocations were forced onto octet boundaries. A company needing 300 addresses had to take a Class B and waste almost 65,000. Large organizations got whole Class A blocks of ~16.7 million addresses. Class B space was draining fast by the early 1990s.
- **Subnetting (RFC 950, 1985)** let an organization carve its own block into smaller networks using extra mask bits, but allocation from the registries was still classful.
- **CIDR (RFC 1518/1519, 1993)** removed classes entirely and allowed any prefix length (`/22`, `/19`...) and route aggregation. That, plus NAT, is what bought IPv4 another 30 years.

### 4.3 CIDR and the left-to-right rule

An IPv4 address is 32 bits (4 octets x 8 bits). The subnet mask is also 32 bits and is always read **left to right**: a `1` bit locks in *network*, a `0` bit leaves *host* free. CIDR notation (`/25`) is just a count of how many leading bits are `1`.

```
                network portion    host portion
        <--------------------------><----->
mask:   11111111.11111111.11111111.10000000   ->   255.255.255.128   ->   /25
```

(-- LOAD_IMAGE = "https://www.freecodecamp.org/news/content/images/2021/04/network-and-host-bits.png" --)
*An IP address split into network bits and host bits by its subnet mask.*

(-- LOAD_IMAGE = "https://cf-assets.www.cloudflare.com/slt3lc6tev37/2pBqIHUTSlxI7EW9XZPKf3/551ab3390ab9ab86fee15c73fd245f6c/subnet-diagram.svg" --)
*A network divided into subnets, with a router between them.*

For a conventional IPv4 subnet, two addresses belong to the same prefix when their leading bits match for the prefix length. For example, `104.x.x.x` (first bit `0`) and `192.x.x.x` (first bit `1`) cannot share a prefix of `/1` or longer. A `/0` prefix matches every IPv4 address. Actual forwarding decisions, however, are made by routing-table lookup; connected-subnet routes are only one kind of route.

### 4.4 Worked example: splitting a /24 into two /25s

```
IP:    104.198.112.125   ->  last octet 125 = 01111101
Mask:  255.255.255.128   ->  last octet 128 = 10000000
```

| Network bit | Host bits |
|-------------|-----------|
| `0`         | `1111101` |

That single bit splits the /24 into two /25 subnets:

| Subnet | Address range | Usable hosts | Broadcast |
|--------|---------------|--------------|-----------|
| `104.198.112.0/25`   | `.0` - `.127`   | `.1` - `.126`   | `.127` |
| `104.198.112.128/25` | `.128` - `.255` | `.129` - `.254` | `.255` |

A few common sizes (usable hosts = addresses - 2):

| Mask | Addresses | Usable hosts | Netmask |
|------|-----------|--------------|---------|
| /30 | 4 | 2 | 255.255.255.252 |
| /29 | 8 | 6 | 255.255.255.248 |
| /28 | 16 | 14 | 255.255.255.240 |
| /27 | 32 | 30 | 255.255.255.224 |
| /26 | 64 | 62 | 255.255.255.192 |
| /25 | 128 | 126 | 255.255.255.128 |
| /24 | 256 | 254 | 255.255.255.0 |
| /23 | 512 | 510 | 255.255.254.0 |
| /22 | 1024 | 1022 | 255.255.252.0 |
| /16 | 65,536 | 65,534 | 255.255.0.0 |

Special cases: a **/31** (RFC 3021) has just two addresses and is used on point-to-point links, with no network or broadcast address; a **/32** is a single host.

### 4.5 Allocation vs internal design: CIDR, FLSM, VLSM

Two separate questions are easy to mix up:

- **Classful vs classless/CIDR:** CIDR (Classless Inter-Domain Routing) is an addressing and routing architecture using arbitrary-length prefixes. It applies to address allocation, routing-table entries, and route aggregation; it is not merely a registry allocation policy.
- **FLSM vs VLSM:** these describe subnet-design choices within an address block. **FLSM** uses the same prefix length for every subnet; **VLSM** uses different prefix lengths to size subnets to their needs. VLSM is useful when subnet sizes differ, but equal-sized subnets remain perfectly reasonable when they suit the design.

(-- LOAD_IMAGE = "https://www.practicalnetworking.net/wp-content/uploads/2019/11/rir-map.png" --)
*IANA delegates address space to the five Regional Internet Registries, which allocate to organizations (classful vs classless is about this step).*

(-- LOAD_IMAGE = "https://www.practicalnetworking.net/wp-content/uploads/2019/11/image-4.png" --)
*VLSM: each subnet in the topology is sized to its need instead of everything being the same size.*

### 4.6 Reserved addresses: network ID and broadcast

For a conventional IPv4 subnet with a prefix length from /0 through /30, the first and last addresses are normally the network address and directed-broadcast address. There are important exceptions: /31 is used on point-to-point links without network/broadcast reservation, and /32 identifies one host route.

| Address | Role | Assignable to a host? |
|---|---|---|
| `.0` (first, in this /24 example) | **Network ID**: names the group, not a device | No |
| `.1` (by convention) | Gateway | Yes |
| `.2` - `.254` | Usable hosts | Yes |
| `.255` (last, in this /24 example) | **Broadcast**: reaches every host on the subnet | No |

- **Network ID** (`192.168.1.0`) works like a postal code: it names the neighborhood, not a house. Routers store one entry (`192.168.1.0/24`) instead of memorizing every device inside it.
- **Broadcast address** (`192.168.1.255`) is the IP-level "everyone on this subnet" address. Do not confuse it with the **Ethernet broadcast MAC** `FF:FF:FF:FF:FF:FF` that ARP requests use (section 5). They live at different layers: the IP broadcast is carried inside a frame that is sent to the broadcast MAC, but ARP does not use the `.255` IP address at all. An ARP request is "who has `192.168.1.1`?" sent to `FF:FF:FF:FF:FF:FF`, and only the owner replies, by unicast.
- **Why `ping 192.168.1.0` fails** (on a /24): `.0` is a network identifier, not a device. No NIC will ever answer "that's me," so no MAC resolves and the packet is dropped. The rule depends on the prefix: in a `/23` such as `192.168.0.0/23`, the address `192.168.1.0` is an ordinary unicast host address.
- IPv6 has no broadcast at all (multicast replaced it).

### 4.7 The routing table: from boot to default gateway

A routing table is not a static file. It is a live structure the kernel keeps in RAM and updates as interfaces come up and down.

**Example (`ip route` / `route -n` style):**

| Destination | Gateway | Genmask | Metric | Interface |
|-----------------|-----------------|-----------------|--------|-----------|
| `0.0.0.0`       | `10.13.254.254` | `0.0.0.0`       | 100    | eth0      |
| `10.13.0.0`     | `0.0.0.0`       | `255.255.0.0`   | 100    | eth0      |
| `192.168.122.0` | `0.0.0.0`       | `255.255.255.0` | 0      | virbr0    |

**How it is built, in order:**

1. **Boot:** the kernel brings up `lo` (loopback, `127.0.0.0/8`) so local apps can talk without touching real hardware.
2. **Link activation:** once an interface (`eth0`, `virbr0`, ...) gets an IP and mask, the kernel calculates the local network and adds a "directly connected" route automatically. No gateway needed.
3. **DHCP handoff:** DHCP supplies a default gateway, and the kernel adds a default route (`0.0.0.0/0`), for example `default via 10.13.254.254 dev eth0`. This is the gateway of last resort, used only when nothing more specific matches.

(-- LOAD_IMAGE = "https://www.practicalnetworking.net/wp-content/uploads/2016/01/packtrav-hhr-initial.png" --)
*A router sits on the boundary between networks. Each interface has its own IP and its own MAC.*

(-- LOAD_IMAGE = "https://www.practicalnetworking.net/wp-content/uploads/2016/01/packtrav-hhr-routing-table.png" --)
*A router's table maps networks to interfaces (directly connected) or next-hop addresses (static or learned routes).*

**Matching a packet.** A packet carries only a destination IP, with no mask. The kernel compares it against every route, and if more than one matches, the **longest prefix match** (most specific mask) wins. Metric only breaks ties between routes of the *same* prefix length.

```
Routes:  10.0.0.0/8    10.10.0.0/16    10.10.20.0/24
Dest:    10.10.20.50
Winner:  10.10.20.0/24   <-  most specific match
```

A route is really a policy statement: *"traffic to this destination leaves through this door."* If no route matches and there is no default route, the packet is dropped.

**Classful and CIDR history:** early routing tables held one entry per classful network. CIDR (RFC 1519, 1993) introduced arbitrary-length prefixes and route aggregation, which saved the global routing table from collapse in the early 1990s.

The kernel now needs the next hop's **MAC address**.

---

## 5. IP vs MAC, ARP and Ethernet: the local hop

### 5.1 Two addresses, two jobs

- **IP address**: identifies the endpoint and is used for end-to-end routing. For a packet crossing the internet it stays the same from sender to receiver, *unless a NAT device rewrites it* (section 8). Private addresses (`10.x`, `172.16-31.x`, `192.168.x`) are not globally routable at all.
- **MAC address**: identifies a NIC on the *current link* only. It is **rewritten at every hop**, because it only means something between two devices on the same physical segment. Every interface has its own MAC, so a router with two interfaces has two.

A computer does not address an Ethernet frame to an ordinary Layer 2 switch. For a remote destination, it addresses the frame to the MAC address of its next-hop router; the switch transparently forwards that frame out the appropriate port. The path is physically `Host A → Switch → Router`, but the Layer 2 destination is the router's MAC, not the switch's MAC.
The rule that routers rewrite Layer 2 MAC headers at every hop is not a universal requirement of Layer 3 routing, but rather a practical necessity of multi-access Layer 2 protocols like Ethernet. Because Ethernet is designed around the assumption that multiple devices—such as switches, hosts, and other routers—can share the same physical network segment, frames must carry explicit source and destination MAC addresses for local hop-by-hop delivery. Rewriting these addresses at each router ensures that intermediate switches know which physical port leads to the next hop, while allowing network interface cards (NICs) to filter incoming traffic in hardware and discard irrelevant frames before burdening the router's CPU. In contrast, when two routers are connected over a dedicated point-to-point link where no other devices can exist on the wire—such as serial PPP or HDLC connections, label-switched MPLS paths, or virtual Layer 3 tunnels like WireGuard and GRE—MAC addressing is completely unnecessary and omitted from the framing altogether. Ultimately, this demonstrates that MAC rewriting is strictly a local transport mechanism dictated by the underlying physical or shared medium, rather than an inherent rule of IP routing itself.

```
Hop 1 (PC -> router LAN port):    Eth[src A, dst B]   IP[src 104.x.x.x, dst 203.x.x.x]
Hop 2 (router WAN port -> next):  Eth[src C, dst D]   IP[src 104.x.x.x, dst 203.x.x.x]
                                       ^ rewritten every hop      ^ same end to end
                                                            (A = PC, B/C = router NICs, D = next hop)
```

(-- LOAD_IMAGE = "https://www.practicalnetworking.net/wp-content/uploads/2016/01/packtrav-hhr-route-interface.png" --)
*Router forwarding to a directly connected network: the IP header is unchanged, but the Ethernet header is stripped and rebuilt with the router's MAC as source.*

(-- LOAD_IMAGE = "https://www.practicalnetworking.net/wp-content/uploads/2016/01/packtrav-hhr-route-nexthop1.png" --)
*Forwarding to a next-hop router: again a brand new Layer 2 header for this hop, same Layer 3 header.*

### 5.2 ARP

**ARP** ("who has 192.168.1.1?") is used to resolve an IPv4 address on the local link, not just to find a router. An ARP request is normally sent as an Ethernet **broadcast** to `FF:FF:FF:FF:FF:FF`; the owner replies by **unicast**, and the result is cached. The request carries the sender's own MAC so the target can answer directly.

(-- LOAD_IMAGE = "https://www.practicalnetworking.net/wp-content/uploads/2016/01/packtrav-hth-1.png" --)
*Before ARP: Host A knows Host B's IP but has an empty ARP table, so it cannot build the Layer 2 header.*

(-- LOAD_IMAGE = "https://www.practicalnetworking.net/wp-content/uploads/2016/01/packtrav-hth-2.png" --)
*The ARP request is broadcast to everyone on the link.*

(-- LOAD_IMAGE = "https://www.practicalnetworking.net/wp-content/uploads/2016/01/packtrav-hth-3.png" --)
*The ARP reply comes back by unicast, and both sides learn each other's mapping.*

- **History:** ARP (RFC 826, David Plummer, 1982) exists because IP addresses are logical and Ethernet addresses are physical, and something has to bridge the two on a shared medium. IPv6 replaces ARP with Neighbor Discovery over ICMPv6.

The IP packet is wrapped in an **Ethernet frame**: destination MAC, source MAC, EtherType (0x0800 = IPv4), payload (max **1500 bytes**), and a 32-bit **CRC** (frame check sequence).

### Why Ethernet looks like this

- **1973:** Bob Metcalfe at Xerox PARC, inspired by Norman Abramson's **ALOHAnet** (a radio packet network in Hawaii, 1971), designed Ethernet as a shared coaxial "ether" using **CSMA/CD**: listen before sending; if a collision occurs, back off a random time and retry.
- **The 64-byte minimum frame** exists so a sender is still transmitting when a collision signal returns from the far end of the cable, so collisions are always detectable. The size was derived from maximum cable length and signal speed.
- **The 1500-byte MTU** is the conventional Ethernet payload limit. It represents a long-standing interoperability choice and a practical trade-off among framing overhead, buffering, serialization time and compatibility. It is not safe to attribute the original choice to one simple cause such as RAM cost. Jumbo frames (often around 9000 bytes) can be used where the relevant path and devices are configured to support them.
- **48-bit MAC addresses** are commonly used on Ethernet and Wi-Fi. Universally administered addresses are allocated from IEEE-assigned address blocks; the familiar 24-bit OUI is common but not the only allocation format. Locally administered addresses can be selected by software or administrators, and operating systems may randomize Wi-Fi MAC addresses for privacy. Therefore, uniqueness is an allocation goal for universally administered addresses, not an absolute guarantee.
- **The CRC** catches link-level corruption cheaply in hardware. Note the layering: Ethernet's CRC protects one hop; TCP's weaker 16-bit checksum protects end to end (and the end-to-end argument says only the end-to-end check is truly sufficient).
- Modern Ethernet is generally **switched, full-duplex and point-to-point**. CSMA/CD is not used on those links; it remains relevant to legacy shared, half-duplex Ethernet rather than being an active requirement kept for backward compatibility.

### If you are on Wi-Fi

IEEE 802.11 (first standard published in 1997) uses its own frame formats and channel-access mechanisms, including **CSMA/CA** (collision *avoidance*). Wi-Fi commonly uses link-layer acknowledgments and retransmissions, encryption (for example WPA2/WPA3) and rate adaptation. Modern full-duplex switched Ethernet does not need CSMA/CD or routine link-layer retransmission in the same way; Ethernet also has mechanisms for detecting frame corruption.

---

## 6. Inside the machine: driver, NIC, DMA

The kernel prepares transmit descriptors and buffers for the NIC. The NIC commonly **DMAs** packet data from RAM, avoiding a CPU copy of every byte into the device. This is distinct from any earlier user-to-kernel copy: DMA does not imply that the whole `send()` path was zero-copy. Modern NICs also do:

- **Checksum offload** and **TSO/GSO:** the kernel hands the NIC a blob of up to ~64 KB and the NIC cuts it into MSS-sized segments, because per-packet CPU cost became the bottleneck as links reached 10/25/100 Gbit/s.
- **RSS and multiple queues** to spread receive work across cores.
- **Interrupt moderation / NAPI** (polling under load) to avoid interrupt storms.

**Why this matters historically:** link speeds outgrew CPUs. A 100 Gbit/s link can deliver a minimum-size packet every ~7 ns, so the stack evolved toward batching, offload and bypass techniques (DPDK, XDP).

The NIC then serializes the frame onto the wire: line coding and signaling at the physical layer (for example PAM-5 on gigabit twisted pair, a 16-level PAM-based code on 10GBASE-T, and PAM-4 on high-speed fiber and backplane lanes), with the preamble used for clock sync.

At the very edge of the NIC, where digital bits leave the MAC chip and become physical voltage or light waves on the cable, you enter the PHY (Physical Layer) and its SerDes (Serializer/Deserializer) block. Here is the physical chain from a digital frame in the NIC's buffer to voltage transitions on the wire:

#### 1. The clock source: crystal oscillator and PLL frequency synthesizer

- **Crystal oscillator:** on the NIC PCB sits a tiny quartz crystal (typically oscillating at a very stable, low frequency like 25 MHz or 156.25 MHz).
- **PLL (Phase-Locked Loop) synthesizer:** a 25 MHz crystal is way too slow for 10 Gbps or 100 Gbps Ethernet. The PLL takes that clean 25 MHz reference tick and multiplies it up into an ultra-high-frequency, low-jitter bit clock (e.g., 10.3125 GHz or 25.78125 GHz). That clock defines the exact width of every single symbol window on the wire.

#### 2. Digital framing and line coding (PCS)

Before touching the wire, the NIC's PCS (Physical Coding Sublayer) modifies the raw frame bytes so the receiver can recover the clock and avoid electrical drift:

- **Preamble & SFD:** prepends 7 bytes of alternating 10101010 plus 1 byte of 10101011 (Start Frame Delimiter) so the far-end receiver locks onto the incoming rhythm before the real MAC header arrives.
- **Scrambling & block coding (e.g., 64b/66b):** raw data might contain 500 zeros in a row, which would produce a flat DC voltage with no transitions for the receiver's clock to track. The PCS scrambles the bits and wraps 64 data bits into a 66-bit block with guaranteed transitions (01 or 10 sync headers).
- **Symbol mapping (NRZ vs. PAM4):**
  - NRZ (2 levels): 0 = low voltage, 1 = high voltage (1 bit per symbol window).
  - PAM4 (4 levels, used in 50G/100G/400G+): groups 2 bits into 4 discrete voltage levels (00 = -3, 01 = -1, 10 = +1, 11 = +3), doubling the bit rate within the same symbol window.

#### 3. The serializer and DAC (digital-to-analog)

- **Parallel-to-serial shift register (SerDes):** inside the NIC chip, data moves on wide, slow parallel buses (e.g., 64 or 128 bits wide at ~400 MHz). The serializer loads a wide word and, driven by the high-speed PLL clock, shifts it out one symbol at a time at multi-gigahertz speed.
- **TX driver / high-speed DAC:** for PAM4 or copper Ethernet (like 10GBASE-T using PAM16), an ultra-fast DAC (Digital-to-Analog Converter) translates those discrete digital symbol codes into precise analog voltage steps across a differential copper pair (TX+ and TX- swinging in opposite directions to cancel electromagnetic noise). If it's fiber, the electrical driver modulates a laser diode's light intensity instead.

#### 4. The window and voltage transitions on the wire

- **Unit Interval (UI):** the PLL clock slices time into fixed windows called Unit Intervals (for example, at 25.78125 GBaud, one UI is just 38.8 picoseconds wide).
- **The "eye":** at the center of each UI window, the voltage settles at its target level (+V or -V for NRZ; one of 4 levels for PAM4). On an oscilloscope, overlapping thousands of these windows forms an "eye diagram" - the open middle of the eye is the clean sampling window, while the sloped edges are the finite rise/fall time as the voltage transitions from one symbol to the next.

#### 5. The receive path: CDR and ADC (analog-to-digital)

On the receiving NIC, everything runs in reverse:

- **CDR (Clock and Data Recovery):** there is no separate clock wire in Ethernet. The receiver's own PLL locks onto the rising and falling voltage edges of the incoming signal, nudging its internal sampling clock until its sampling strobes land dead-center in the middle of each UI window.
- **Slicer / high-speed ADC:** at each clock tick in the center of the window, a comparator (for simple NRZ) or a multi-gigahertz ADC (for PAM4 and 10GBASE-T copper) measures the exact analog voltage level, runs digital signal processing (DSP / equalization) to undo cable attenuation and reflections, and converts the voltage back into digital bits for the deserializer.

---

## 7. The switch

Your frame reaches a **switch**.

### How local frames find their port

Unlike a router, which looks at Layer 3 IP addresses and rewrites Layer 2 MAC headers, an ordinary Layer 2 switch operates strictly at the Data Link layer. It forwards Ethernet frames unmodified (same source MAC, same destination MAC, same FCS) between physical ports on the same LAN or VLAN.

#### 1. How a switch learns: the CAM table (MAC address table)

A switch boots up with an empty CAM (Content Addressable Memory) table, a fast hardware lookup table mapping MAC address to physical port, VLAN and aging timer (typically 300 seconds). It builds this table automatically without manual configuration using two rules on every arriving frame:

1. **Learn (inspect source MAC):** when a frame enters Port 3 with Src MAC = Host A, the switch records Host A -> Port 3 (or resets its aging timer).
2. **Forward or flood (inspect destination MAC):** the switch checks its CAM table for Dst MAC:
   - **Known unicast (hit):** if Dst MAC is in the table (e.g., Router R1 -> Port 1), it sends the frame only out Port 1, creating a private, collision-free point-to-point path between Port 3 and Port 1.
   - **Unknown unicast (miss):** if Dst MAC is not in the table yet, the switch floods the frame out all active ports in that VLAN except the incoming port until the target replies and gets learned.
   - **Broadcast / multicast (`ff:ff:ff:ff:ff:ff`):** always flooded out all ports in that VLAN (except the source port), which is how ARP requests reach every local host.

#### 2. Forwarding modes: store-and-forward vs. cut-through

- **Store-and-forward (standard):** the switch buffers the entire incoming frame, checks the 32-bit CRC / FCS trailer to make sure no bits were corrupted on the wire, and drops damaged frames before forwarding.
- **Cut-through (ultra-low latency / data centers):** the switch reads only the first 6 bytes (Dst MAC) and immediately starts streaming the frame out the egress port before the rest of the frame has even finished arriving, trading error-checking at each hop for sub-microsecond latency.

#### 3. Why loops break switches (and how STP fixes it)

Because Ethernet frames have no TTL field (unlike IP packets), plugging two switches together with redundant cables creates an infinite broadcast storm: broadcast/unknown frames loop forever, multiplying every millisecond while constantly overwriting the CAM table (MAC flapping). Spanning Tree Protocol (STP / RSTP) prevents this by electing a root bridge and logically blocking redundant ports until a primary link fails.

#### 4. VLANs (IEEE 802.1Q): splitting one switch into many

A switch can carve its ports into isolated virtual LANs by inserting a 4-byte 802.1Q VLAN tag into the Ethernet header between Src MAC and EtherType on trunk links (switch-to-switch or switch-to-router), while stripping the tag on access ports connected to normal hosts. Broadcasts and CAM tables stay strictly isolated per VLAN—so traffic cannot cross between VLANs without passing through a router (or a Layer 3 switch).

- **History:** early Ethernet used **hubs** (repeaters), where every frame went to everyone, a single collision domain. **Learning bridges/switches** (late 1980s-1990s) gave each port its own collision domain and later made full duplex possible.
- **Spanning Tree Protocol:** loops in a bridged network make broadcasts circulate forever (layer 2 has no TTL). Radia Perlman invented STP at DEC (1985) to compute a loop-free tree automatically. She also wrote the poem "Algorhyme" about it.
- **VLANs (802.1Q):** carve one physical switch into several isolated broadcast domains, because broadcast domains do not scale and organizations wanted logical segmentation. Traffic between VLANs must go through a router (or a layer-3 switch).

A conventional Layer 2 switch forwards frames using Layer 2 information such as destination MAC address and VLAN membership; it does not need to inspect IP addresses to perform ordinary bridging. A Layer 3 / multilayer switch can also route IP packets. Within one subnet, hosts generally do not need to know whether a switch is in the path.

---

## 8. The home/office router: NAT and friends

The default gateway receives the frame addressed to its interface MAC, removes the incoming link-layer encapsulation, and examines the IP packet. It then performs a route lookup and forwards the packet using the link-layer technology of the selected outgoing interface. Its jobs include:

### NAT / PAT (Network Address & Port Translation)

With common home-router IPv4 source NAT/PAT (NAPT), your host has a private address like 192.168.1.23. The router rewrites the source IP to a public address (usually its own public IP given by the ISP) and often rewrites the ephemeral source port to keep concurrent flows distinct—recording a 5-tuple translation mapping (Private IP:Port <-> Public IP:Translated Port) in a state table so returning replies can be translated back (and recalculating TCP/UDP checksums since they cover the IP pseudo-header). Other NAT forms can translate destination addresses (DNAT / port forwarding) or use different endpoint mapping behaviors.

(-- LOAD_IMAGE = "https://www.practicalnetworking.net/wp-content/uploads/2017/10/nat-series-intro-graphic.gif" --)
*NAT in motion: private addresses are translated to a shared public address on the way out and back again on the way in.*

- **Why**: IPv4 address exhaustion. Proposed in RFC 1631 (1994) as a stopgap, with private ranges defined in RFC 1918 (1996). IANA's free pool of IPv4 blocks ran out in 2011.
- Architectural impact: NAT was supposed to be temporary and became permanent, reshaping the internet's architecture: hosts behind NAT cannot be reached from outside by default, which led to NAT traversal techniques like UDP hole punching, STUN/TURN/ICE (WebRTC), and a heavy bias toward client-server designs.
- Double NAT / CGNAT: Many mobile and fiber ISPs now run Carrier-Grade NAT (100.64.0.0/10, RFC 6598) upstream, adding a second layer of NAT between your home router and the public internet.

### Firewall / Stateful Inspection

A stateful firewall tracks active flows in a connection table and applies traffic policy using connection state; a common home-router policy permits inbound replies belonging to established outbound connections while dropping unsolicited inbound packets. This filtering is a firewall function, not an inherent property of NAT—NAT and stateful firewalling are combined in consumer routers, but they are distinct mechanisms (in IPv6, where NAT is normally absent, your router still runs a stateful firewall with the exact same default policy).

### DHCP (Dynamic Host Configuration Protocol) & Local Services

How your host automatically got its IP address, subnet mask, default gateway, and DNS server in the first place. Descended from BOOTP and standardized in 1993 (RFC 1531 / RFC 2131), DHCP runs over UDP (ports 67/68) using the 4-step DORA broadcast/unicast exchange (Discover -> Offer -> Request -> Acknowledge) to lease addresses for a fixed time. Home routers also typically act as a local DNS forwarder/cache (handing out their own LAN IP as your DNS server and forwarding queries upstream).

### Forwarding & Re-encapsulation

For IPv4, the router decrements TTL by 1 and updates the IPv4 header checksum whenever it modifies TTL and/or translated addresses. (IPv6 decrements Hop Limit and has no IP header checksum.) It then resolves the next-hop Layer 2 address and sends the packet out the selected WAN interface, wrapped in the link-layer framing required by that access technology (e.g., Ethernet, PPPoE, DOCSIS, or GPON).


### 8.5 Trust boundaries: switch vs router, and the Active Directory analogy

A useful but limited mental model: networking and Active Directory (AD) both involve boundaries and policy, but they solve different problems. A VLAN defines Layer 2 reachability; AD trusts govern authentication relationships. Neither one automatically guarantees that everything inside its boundary is trustworthy.

| Layer | High-trust zone | Boundary |
|---|---|---|
| Identity (AD) | Domains within one forest (parent-child and tree-root trusts are automatic and transitive) | Forest boundary / explicit forest trust |
| Network | VLAN (a Layer 2 broadcast domain; it often maps to one IP subnet) | Router / firewall |
| Host (Linux) | Local process via loopback | Kernel routing table |

**Layer 2 (switches).** Devices in the same Layer 2 broadcast domain can exchange frames by MAC address. Without extra controls (host firewalls, port isolation, 802.1X, segmentation), broad lateral reachability may exist; a VLAN is not automatically a high-trust zone. This mirrors AD **domains inside a forest**, where trust between domains is automatic (the forest, not an individual tree, is AD's security boundary).

**Layer 3 (routers).** A router joins IP networks and is a natural place to enforce policy, but forwarding alone does not imply filtering: ACLs or firewall rules must be configured to restrict traffic. This is only loosely analogous to an AD **forest boundary**: AD forest trust controls authentication, whereas a router controls packet forwarding and may enforce reachability policy.

```
AD:   Domain A <-> Domain B   automatic trust (same forest)      Forest A  X  Forest B    no trust by default
Net:  Host 1  <-> Host 2      same VLAN / same switch            VLAN 10 -> VLAN 20       must cross a router / ACL
```

(-- LOAD_IMAGE = "https://www.freecodecamp.org/news/content/images/2021/04/home-network-diagram.png" --)
*A simple network and subnet: everything on one side talks freely, and the router/gateway is where control is applied.*

**Security takeaway:** a flat VLAN can permit broad Layer 2 reachability, making lateral movement easier if other controls are absent. But same-VLAN communication can still be restricted by host firewalls, port isolation, private VLANs, 802.1X and other controls. Likewise, a router is a security enforcement point only when ACLs or firewall policy are applied. Internal connectivity and security policy should be designed separately.

*Caveats:* the analogy is for intuition, not equivalence. AD trust is about who may **authenticate** to whom, while a network boundary is about who may **reach** whom. And a VLAN is only a security boundary if inter-VLAN traffic is forced through something that enforces policy.

---

## 9. The access network: the last mile

How the packet leaves your premises depends on the technology:

- **DSL:** data over copper phone lines, above the voice band. Often wrapped in **PPPoE** (RFC 2516, 1999), which exists to reuse dial-up-style login, accounting and billing machinery over Ethernet-like links.
- **Cable (DOCSIS, 1997):** the cable-TV equivalent, sharing a coaxial segment among neighbors with scheduled time slots.
- **Fiber (GPON / XGS-PON):** the packet becomes light, shared passively among many homes through splitters. The ISP's **OLT** schedules upstream transmission so subscribers do not collide.
- **Mobile (4G/5G):** radio to a tower, then GTP tunnels through the operator's core to a gateway that does NAT.

**Why the last mile is so varied:** it has to reuse whatever physical plant already existed (phone copper, TV coax, power poles), because digging up every street is the dominant cost. Each legacy shapes the protocols, which is why you see oddly specific numbers like PPPoE's 1492-byte MTU (8 bytes of encapsulation overhead).

---

## 10. The ISP: aggregation, IGPs, MPLS, queues

Your packet enters the ISP's access/aggregation layer, then its **core**. Core routers do not do per-flow work. They do a **FIB lookup** (longest-prefix match on the destination, exactly the rule from section 4.7) in specialized hardware (ASICs with TCAM or algorithmic tries), decrement TTL, and push the packet out the next interface at line rate with microsecond-scale latency.

### Interior routing protocols (IGPs)

- **RIP** (distance-vector, Bellman-Ford; RFC 1058, 1988): derived from earlier distance-vector routing ideas, including work in Xerox network environments. Simple, but slow to converge and capped at 15 hops. It illustrates the "counting to infinity" problem of distance-vector protocols.
- **OSPF** (work began in the late 1980s; first standardized in RFC 1131 in 1989) and **IS-IS** (originating in DECnet/OSI work): **link-state** protocols. Routers in the same area (OSPF) or level (IS-IS) exchange link-state information, build a topology database for that scope, and run **Dijkstra's** shortest-path algorithm. They can converge faster and scale to large networks through hierarchy; not every router necessarily has a complete map of the entire autonomous system. IS-IS remains popular with large ISPs partly because it runs directly over the data-link layer and is extensible.

### MPLS

**MPLS** (RFC 3031, 2001) often sits in the middle: the ingress router attaches a short **label**, and core routers swap labels instead of doing IP lookups.

- **Why:** in the mid-1990s IP lookup in software was slow, and ATM was the "serious" way to switch fast. Ipsilon, Cisco's tag switching and IBM's ARIS all proposed label-based forwarding, which merged into MPLS.
- IP lookup hardware has since gotten fast, but MPLS survived because labels enable **traffic engineering** and **VPNs** (carrying customers' separate address spaces across one backbone).

### Queues and buffers

Every router output port has a queue. When bursts exceed link capacity, packets wait or are dropped. Drops are the signal TCP uses to slow down.

- Queues that are too large cause **bufferbloat** (seconds of latency under load), which is why AQM algorithms like **CoDel** and **fq_codel** exist.
- **ECN** (explicit congestion notification) marks packets instead of dropping them.

---

## 11. Between networks: BGP and the global internet

The internet is made of tens of thousands of independently administered **autonomous systems** (ISPs, content providers, universities, enterprises). Counts depend on whether one means ASNs allocated by registries, ASNs assigned to operators, or ASNs visible in the global routing table. Around 79,000 ASNs were visible from one APNIC measurement vantage point in October 2026; visibility varies by vantage point and time. To exchange inter-domain reachability information, networks commonly speak **BGP** (Border Gateway Protocol).

- **Prehistory:** ARPANET was a single network. In the 1980s **NSFNET** (backbone speeds from 56 kbit/s to T1 in 1988, then T3) tied regional academic networks together. The early inter-domain protocol, **EGP**, assumed a tree-shaped topology with one backbone, which broke as the network became a mesh.
- **BGP** was sketched in January 1989 at an IETF meeting by Yakov Rekhter and Kirk Lougheed, famously on a couple of napkins (the "two-napkin protocol"). BGP-4 (1994-95) added CIDR support.
- **NSFNET was decommissioned in April 1995**, replaced by commercial providers interconnecting at **NAPs**: the birth of the modern commercial, multi-provider internet. Today interconnection happens at **IXPs** (neutral exchange points) and via private peering.
- **Policy, not shortest path:** BGP routes are chosen by business relationships. Customers pay you (prefer them), peers swap traffic for free, providers are paid by you (last resort). It is a *path-vector* protocol that carries the full AS path, so loops are detectable. Common customer-provider-peer business relationships are often modeled as "valley-free" routing, but BGP does not enforce that model as a universal rule. Policy can produce economically sensible routes that are not latency-optimal, so a packet may take a surprisingly roundabout geographic route.
- **Weakness:** BGP was built on trust. Anyone can announce a prefix they do not own. Hijacks and leaks make news regularly (for example YouTube / Pakistan Telecom in 2008). **RPKI Route Origin Validation (ROV)** is an important mitigation: it checks whether an AS is authorized to originate a prefix. It does not validate the entire AS path and does not prevent every route leak or routing-policy failure.

**Tier-1** networks reach the entire internet through settlement-free peering alone, without buying transit. A growing share of traffic avoids traditional long-haul transit: large content providers and CDNs often peer directly with access ISPs or place caches inside their networks. The exact path depends on commercial agreements and topology. This walkthrough assumes the far-away host is not served from a nearby CDN cache.

---

## 12. The long haul: submarine cable

The overwhelming majority of intercontinental data traffic travels over **submarine fiber**, not satellite. The often-quoted figure is around 99%, but it should be treated as an industry estimate rather than a precisely measured global total; definitions and measurement methods vary.

- **1858:** first transatlantic telegraph cable; it operated for only a few weeks. **1866:** a durable one.
- **1956, TAT-1:** first transatlantic *telephone* cable system. It used two coaxial cables (one per direction) with vacuum-tube repeaters, and opened with 36 channels (sources differ on whether one of those carried telegraph lines rather than voice), soon expanded to 48.
- **1966-1970:** Charles Kao and George Hockham theorized that glass could carry light with low loss. **Corning produced the first low-loss fiber in 1970** (~20 dB/km; modern fiber is ~0.2 dB/km).
- **1988, TAT-8:** first transatlantic fiber cable.
- **Late 1980s:** the **erbium-doped fiber amplifier (EDFA)** made it possible to amplify the optical signal directly, without converting to electricity, and for many wavelengths at once. That enabled **DWDM**: dozens of wavelengths per fiber, each carrying 100-800 Gbit/s. Modern cable systems can provide aggregate capacities of many tens or hundreds of terabits per second across multiple fiber pairs, depending on the system. Optical repeaters are commonly spaced on the order of roughly 50-100 km and are powered by high-voltage DC supplied through the cable.

Your packet's bits are now one of many modulated colors of light, handled by **optical transport** gear (formerly SONET/SDH, now OTN and coherent optics) that has no concept of IP.

**Propagation delay:** light in glass travels at roughly 2/3 c, about **5 µs per km**. A ~15,000 km path costs ~75 ms one way from propagation alone. That is a hard physical floor. It is why latency between distant continents cannot be engineered away, why handshakes hurt, and why LEO satellites (Starlink) can beat fiber on very long routes: light in vacuum is roughly 45-50% faster than in glass.

At the far shore the cable lands at a **landing station**, hands off to a terrestrial backbone, and the packet is back in router-land.

---

## 13. The destination side (mirror image)

The packet crosses the destination ISP's backbone and reaches Host B's network, often a **datacenter**:

- **Edge, routing and load balancing:** these are related but distinct functions. **Anycast** lets multiple sites advertise the same IP prefix so routing directs a client toward one site. **ECMP** distributes flows across equal-cost next-hop paths in the network fabric. A **load balancer** then distributes connections or requests among backend servers; L4 balancers may hash on the 5-tuple, while L7 proxies can inspect application requests and may terminate TLS. A deployment may use some or all of these mechanisms.
- **Datacenter fabric:** a **Clos / leaf-spine** topology. Charles Clos devised it in 1953 for telephone exchanges, to build large non-blocking switches from small ones. It is back because it offers many equal-cost paths, so **ECMP** hashes flows across them. Hashing on the 5-tuple keeps one connection on one path, which avoids reordering.
- **Server NIC** -> DMA into RAM -> interrupt/NAPI -> driver builds an `sk_buff`.

### Kernel receive path

1. **Ethernet:** check the destination MAC, strip the frame.
2. **IP:** validate the IPv4 header checksum (IPv6 has no IP header checksum), check the destination, run relevant netfilter hooks, and pass the payload up when appropriate (protocol/next-header = TCP).
3. **TCP:** look up the socket by 4-tuple, verify the checksum, check the sequence number. In order -> append to the **receive buffer**. Out of order -> hold it and send duplicate ACKs. Duplicate -> discard.
4. **ACK** goes back. Receivers may delay acknowledgments briefly to acknowledge multiple segments together or piggyback an ACK on outgoing data; they may also ACK more promptly depending on the implementation and traffic pattern. The delay is not a universal fixed Linux value. ACKs provide feedback TCP uses for reliability and congestion/window management.
5. The kernel marks the socket readable. The server process, sleeping in `epoll_wait()`, wakes. (*Why epoll:* the older `select()`/`poll()` scale linearly with the number of connections, the "C10K problem" of 1999; epoll/kqueue scale with the number of *ready* sockets.) It calls `recv()` and the bytes are copied into its buffer.

TLS decrypts the records, and the application sees exactly what your program wrote.

The ACK and any response retrace the path **in reverse**, but not necessarily the same way: BGP routing is often **asymmetric**, and the return path may cross completely different networks and cables.

---

## 14. When something goes wrong

- **Loss:** a router queue overflows or a link flips a bit. TCP's retransmission timer (RTO) or three duplicate ACKs (**fast retransmit**) trigger a resend, and the congestion window shrinks. **SACK** (selective acknowledgment) lets the receiver tell the sender exactly what is missing.
- **Reordering:** TCP buffers and reassembles; the application never sees it.
- **Corruption:** the Ethernet CRC drops bad frames at the next hop; TCP's checksum catches what slips through; TLS authentication catches deliberate or subtle tampering.
- **Link or router failure:** routing protocols may reconverge, with times ranging from very fast to much longer depending on the protocol, topology and configuration. TCP may recover through retransmission if connectivity returns quickly enough, but an existing connection is not guaranteed to survive every route change or prolonged outage.
- **Middleboxes:** NATs expire idle mappings and firewalls drop odd packets. That is why TCP keepalives exist, and why "ossification" is a real problem.
- **Addressing and routing mistakes:** a wrong mask makes a host think a remote address is local (it ARPs for it and gets no answer) or a local one remote (it sends it to the gateway needlessly). A missing default route means anything not directly connected is dropped. Pinging a network ID or broadcast address fails because no device owns it.

---

## 15. The latency budget

Rough contributions for a far-away host:

| Segment | Typical contribution |
|---|---|
| Syscall + TCP/IP + NIC (each end) | microseconds |
| Home LAN / Wi-Fi | 1-10 ms |
| Access network (DSL / cable / fiber / LTE) | 2-30 ms |
| ISP + backbone routers (per hop ~µs, queues vary) | 1-20 ms total |
| **Propagation across continents / oceans** | **50-150 ms one way (highly route- and distance-dependent)** |
| Destination datacenter | under 1 ms |

An intercontinental RTT can be roughly 200-350 ms on a long, indirect or near-antipodal route, but actual values vary widely with geography, cable routing, terrestrial backhaul, queues and endpoint location. Propagation is often the dominant floor on long routes. TCP and TLS handshakes each consume round trips; HTTP usually adds request/response exchanges rather than a separate transport-style handshake. TLS 1.3, QUIC early data and CDNs can reduce perceived setup latency or distance.

---

## 16. The big picture: why it's layered this way

- **Layering** (Link / Internet / Transport / Application) lets technologies evolve with limited changes to other layers. Ethernet, Wi-Fi and fiber can carry IP without requiring TCP to be rewritten. QUIC is a separate transport protocol that runs over UDP; it can be adopted by applications without changing the underlying Ethernet, Wi-Fi or IP infrastructure. The **hourglass model** puts IP at the waist: *many things over IP, IP over many link technologies.* That narrow waist helped the internet absorb new link technologies and applications.
- **OSI vs TCP/IP:** the seven-layer OSI model (ISO, 1984) was the committee-designed "official" standard with enormous political backing; TCP/IP had running code. Dave Clark's 1992 line captures it: *"We reject kings, presidents and voting. We believe in rough consensus and running code."* OSI's vocabulary survives (people still say "layer 2 / 3 / 7"), but its protocols mostly lost.
- **Postel's robustness principle** ("be conservative in what you send, liberal in what you accept") helped early interoperability and is now blamed for protocol ossification and security trouble.
- **Best effort + end-to-end:** push intelligence to the edges. The result is an extremely evolvable internet, but also one where security, identity and quality of service had to be bolted on afterward.
- **Boundaries create order, trust enables communication, control enables security.** The same rule repeats at every layer: AD forest -> trust boundary -> router / firewall -> subnet boundary -> host and its kernel routing table.

### Every layer is the answer to a past problem

| Problem | Solution |
|---|---|
| `HOSTS.TXT` couldn't scale | DNS |
| Circuit switching wasted capacity on bursty traffic | Packet switching |
| Unreliable links and networks | TCP |
| Congestion collapse (1986) | Jacobson's congestion control |
| Shared-cable collisions | Ethernet / CSMA/CD, later switches |
| Bridge loops | Spanning Tree |
| Fixed class boundaries wasted addresses (a Class B for 300 hosts) | Subnetting (1985), then CIDR / VLSM |
| Routing table explosion | CIDR aggregation |
| IPv4 address exhaustion | NAT (and slowly, IPv6) |
| Slow software IP lookup (1990s) | MPLS |
| Single-backbone inter-domain routing broke | BGP |
| TCP ossification and head-of-line blocking | QUIC |
| Crossing oceans | Fiber and EDFA/DWDM |

---

## 17. Where reliability actually lives

A common mental model: *"The reliability comes from the kernel networking stack and the application's ability to parse, validate, paginate, compress and so on; the components in between are low-intelligence and only rewrite headers."* This is mostly right, and is essentially the end-to-end argument. Some refinements:

### What each party guarantees

- **Delivery guarantees** (ordering, retransmission, deduplication, flow and congestion control) come from **TCP in the endpoints' kernels**. Nothing in the middle remembers your bytes. If a router drops a packet it does not know or care; the sender's retransmission timer notices the missing ACK.
- **Meaning** (parsing, validation, framing, pagination, request-level retries, idempotency) is the **application's** job. TCP gives you a byte stream with *no message boundaries*, so the app must define where a message ends (length prefixes, delimiters, HTTP's `Content-Length` or chunked encoding). TCP also cannot tell you the other side *processed* your request, only that its kernel received the bytes. A server can crash after the ACK and before acting on the data, which is why applications need their own acknowledgments, timeouts and idempotent retries.
- **Integrity and security** are split: TCP's checksum is weak, so **TLS** provides cryptographic integrity, and apps often add their own checksums for important data (file transfers, storage systems).

### The middle is simple in the forwarding path, not dumb overall

"Only rewrites headers" fits the **data plane** of a core router: look up the destination, decrement TTL, forward. But the network has real intelligence elsewhere:

- **Control planes** are sophisticated distributed systems. OSPF/IS-IS and BGP exchange reachability information, detect failures and may reconverge. If connectivity returns quickly enough, TCP may recover through retransmission, but routing reconvergence does not guarantee that every existing connection survives an outage.
- **Queue management** (fq_codel, ECN marking, traffic shaping) actively shapes who gets bandwidth and signals congestion.
- **Middleboxes** are the exception to the simple-middle ideal. NATs keep per-connection state, stateful firewalls track flows, and DPI boxes, CDNs, load balancers and proxies sometimes terminate your TCP connection entirely and open a new one. These violate the pure end-to-end design, which is why protocol evolution got hard (ossification) and why QUIC encrypts nearly everything: to stop the middle from having opinions about the packet.
- **Link layers** add local reliability where needed: Wi-Fi retransmits per frame, cellular uses HARQ. These are optimizations, not guarantees, because endpoints cannot rely on them.

### The key insight: the network is allowed to lose your packets

IP's contract is "best effort": it may drop, duplicate, delay or reorder. That sounds like a weakness, but it is what makes the middle cheap and scalable. Routers need no per-connection state, so they can be fast, and can fail and be replaced without breaking anyone's session. The Saltzer-Reed-Clark argument is that endpoints would have to verify correctness anyway (a "reliable" network could still hand you corrupted data from a buggy router or a bad disk), so building full reliability into the middle is redundant work at best.

### A nuance on "parse, validate, paginate, compress"

These are application-layer *conventions*, not reliability in the strict sense. Reliability means "what I sent arrives intact and in order." Compression and pagination are about efficiency and usability; parsing and validation are about semantic correctness. Only the application can know those things, since the network cannot tell a valid JSON body from garbage. TLS is an in-between case: usually a library in the application's process (kernel TLS exists, too), but behaving like a transport-layer service.

### Compact version

| Layer | Responsibility |
|---|---|
| **Kernel stacks at the endpoints** | TCP provides an ordered byte stream without duplicate delivery to the receiving application while the connection remains viable; it cannot guarantee eventual delivery through every failure. |
| **Application** | Make those bytes mean something (framing, validation, retries, idempotency) |
| **Network in between** | Forward packets and compute routes; some devices also maintain state or terminate connections (NATs, firewalls, proxies, load balancers) |

---

## 18. UDP: what it does and does not do

### What UDP actually is

UDP is **IP plus two things**: port numbers (so many sockets can share one IP) and a checksum (optional over IPv4, mandatory over IPv6). That is the whole protocol, with an **8-byte header** (source port, destination port, length, checksum).

- Each `sendto()` becomes exactly **one datagram**, preserving message boundaries (unlike TCP's byte stream).
- After that it is on its own: a datagram may be **lost, duplicated or reordered**. UDP itself provides no acknowledgment or retransmission to tell the sender what happened.
- No handshake, no connection state in the kernel, no congestion control, no retransmission.

### UDP does not resend dropped packets

A common misconception is that UDP "stops and keeps resending a packet if it's dropped." **That is not UDP.** UDP never resends anything. If a datagram is dropped it is gone, and neither the sender's kernel nor your program is told. `sendto()` returns as soon as the kernel has accepted the datagram for transmission, so it cannot know whether the packet was dropped one hop later.

The retransmission behavior is provided by **TCP**, subject to retransmission limits, connection timeouts and implementation policy. The sender retains unacknowledged data, uses timers and other loss-detection signals, and retransmits when appropriate; TCP does not promise to retry forever.

Likely sources of the mix-up:

- **A swapped label.** The mnemonic: TCP is registered mail, UDP is postcards dropped in a mailbox.
- **Protocols that retry on top of UDP.** DNS clients, DHCP, TFTP and QUIC all resend over UDP, but the resending is done by the application or library, not by UDP.
- **"Stop-and-wait."** A simple retransmission scheme: send one packet, stop until it is acknowledged, resend after a timeout. **TFTP** works exactly this way, in the application layer over UDP. TCP uses a more efficient *sliding window* instead of stopping after each packet.

| | Resends dropped data? | Who does it |
|---|---|---|
| **UDP** | No | Nobody, unless your app adds it |
| **TCP** | Yes, automatically | The kernel's TCP stack |
| **QUIC / TFTP / DNS retries** | Yes | The library or app, running over UDP |

### How reliability is built on top of UDP

You rebuild only the TCP pieces you need:

- **Sequence numbers:** detect loss (gaps), duplicates and reordering.
- **Acknowledgments:** per packet or cumulative (for example a bitmask of the last 32 packets received).
- **Retransmission:** timeout based on measured RTT. You can resend the data in a *new* packet with a new packet number, which makes loss detection less ambiguous than TCP's retransmission.
- **Reordering buffer:** hold early arrivals until the gap fills.
- **Flow and congestion control:** without these you can overwhelm the receiver or contribute to network congestion. QUIC requires congestion control; RFC 9002 specifies a NewReno-based reference algorithm, while implementations can use other congestion controllers. Do not assume every QUIC deployment uses CUBIC or BBR.
- **Connection setup and teardown,** if you want sessions.

### Why bother, if it reimplements TCP?

Because you choose *which* guarantees to apply, per message or per stream:

1. **Selective reliability.** A game sends player position 60 times a second. If one update is lost, resending it is pointless because a newer one is already on the way. Reliable-ordered delivery would hurt, since TCP would stall everything behind the lost packet. Games typically mix channels: unreliable for positions, reliable-ordered for chat or "player died" events.
2. **No head-of-line blocking.** In TCP one lost segment blocks all later bytes, even those belonging to unrelated multiplexed requests (HTTP/2's problem). Over UDP you can make streams independent so a loss on stream 3 delays only stream 3. This is one of the main reasons HTTP/3 exists.
3. **Latency.** Real-time voice and video often prefer a missing packet to a packet that arrives too late to be useful. Depending on the application and remaining playout time, systems may conceal loss, use forward error correction, or request selective retransmission.
4. **Deployability.** TCP lives in kernels and is frozen by middleboxes. A new transport in user space over UDP ships with an app update, with no OS or router changes. NATs and firewalls generally pass UDP but often drop unfamiliar IP protocols, so UDP is the only practical carrier for a new transport. (Some networks do block or throttle UDP/QUIC, which is why browsers keep a fallback to HTTP over TCP.)
5. **Faster setup.** QUIC combines transport and TLS 1.3 cryptographic setup. A new connection normally uses a 1-RTT handshake. On eligible resumed connections, QUIC can send 0-RTT early application data before the handshake completes; this does not mean the handshake itself has finished in zero RTT, and early data has replay-related restrictions.
6. **Message orientation.** A DNS query fits in one datagram, so a connection handshake would cost more than the request itself. The application simply retries on timeout.

### Examples along the spectrum

| Protocol | Reliability approach |
|---|---|
| **DNS** | Almost none: client timeout and retry; transaction ID matches replies to queries; falls back to TCP for large responses |
| **DHCP, NTP, SNMP, syslog** | Application-level retry, or tolerate loss |
| **RTP (voice/video)** | Sequence numbers and timestamps for reordering and loss detection; no retransmission by default; codec hides gaps; RTCP reports loss so the sender can adapt bitrate |
| **Games (ENet, Valve networking, Quake lineage)** | Per-channel choice of unreliable, reliable or ordered |
| **TFTP** | Stop-and-wait with ACKs in the application |
| **QUIC** | Reliable ordered streams, congestion control and encryption over UDP; independent streams avoid TCP's cross-stream head-of-line blocking. Commonly implemented in user space. |
| **WireGuard, DTLS** | Tunnels/secure transports; inner traffic (often TCP) handles its own reliability |

### Subtlety: reliability on top of reliability

Running a TCP connection inside a TCP-based tunnel can backfire. A loss triggers retransmission timers at both levels, and they interact badly ("TCP meltdown"). That is one reason VPNs like WireGuard use UDP as the outer carrier.

### So is "UDP reliable" ever correct?

People almost never claim UDP *is* reliable. They say a protocol *over* UDP is reliable, or that UDP is "reliable enough" for a use case. Both are about **usage**, not the stack. The stack itself promises only:

- **Best-effort delivery:** a datagram may arrive, not arrive, arrive more than once, or arrive out of order. UDP itself does not report loss to the sender.
- **Message boundaries and error detection:** UDP preserves datagram boundaries at the transport layer; it does not turn a datagram into a byte stream. The checksum detects many accidental errors but is not cryptographic and cannot guarantee detection of every corruption. UDP checksums are optional in ordinary IPv4 use (a zero checksum means none was supplied) and mandatory in IPv6 except for narrowly defined exceptions. At the socket API, a receive buffer smaller than the datagram can cause the application-visible data to be truncated; that is an API-buffer issue, not UDP splitting one message into several.

Reliability is a property of a *conversation* between endpoints that keep state (what has been sent, what has been acknowledged). TCP keeps that state in the kernel. With UDP nobody keeps it unless your code does, and UDP, by design, remembers nothing.

Where the phrase misleads:

- **Same-machine or quiet LAN use:** datagrams almost always arrive, which is luck of the environment, not a guarantee. It fails under load (a full socket receive buffer silently drops datagrams even on localhost).
- **"UDP is faster":** true mainly because it skips handshakes and retransmission waits, not because packets travel faster. Add your own reliability layer and you pay much of the same cost TCP does.

### Does UDP use a three-way handshake?

**No.** UDP itself has no handshake of any kind. There is no connection to set up, so the first thing your program sends is already the data. The three-way handshake is a TCP feature that exists to establish shared state (initial sequence numbers). UDP keeps no such state.

Things that can look like a UDP handshake but are not:

- **`connect()` on a UDP socket:** sends nothing over the network. It only tells the kernel to remember a default destination (so you can use `send()` instead of `sendto()`) and to filter incoming datagrams to that peer. It is purely local bookkeeping; the other side never knows.
- **Protocols built on UDP that do their own handshake:** QUIC (combined with TLS 1.3), DTLS and WireGuard. The handshake belongs to the protocol above UDP.
- **Request/response patterns:** DNS or NTP look like a two-message exchange, but that is just an application-level request and reply.

Consequences: UDP cannot tell whether anyone is listening. Sending to a closed port may produce an ICMP "port unreachable" (some systems surface it to your socket, some do not), but there is no guarantee you will hear anything. With TCP, a failed handshake makes `connect()` return an error. The lack of a handshake is also where much of UDP's speed advantage comes from (no round trip before the first data byte), and it is why UDP is easier to abuse for spoofed-source **amplification attacks**, and why QUIC adds address validation in its own handshake.

---

## 19. Which handshake is which

When people say "the handshake," check which layer they mean.

### The TCP handshake is between endpoints, not routers

The TCP three-way handshake is between the two **endpoints** (your kernel and the server's kernel). Routers in the middle forward the SYN, SYN/ACK and ACK like any other packets and are not parties to it.

### Your home router (NAT/firewall) *watches* the handshake

It does not participate, but when your SYN passes through, it creates a connection-tracking entry (the NAT mapping and the stateful firewall's "this outbound connection may receive replies" rule). The handshake triggers state in the router without the router being a party to it.

### Handshakes that really involve a router or access point

| Handshake | Between | Purpose |
|---|---|---|
| **Wi-Fi 4-way handshake (WPA2 and WPA3)** | Your device and the access point (often your router) | Derive fresh link encryption keys from keying material established during authentication. With WPA2-Personal, the pre-shared key is derived from the passphrase; with WPA2-Enterprise, 802.1X/EAP authentication establishes keying material instead. WPA3-Personal performs SAE (a password-authenticated key exchange) before the 4-way handshake. This is link-layer security and normally occurs before ordinary IP communication. |
| **DHCP (DORA: Discover, Offer, Request, Acknowledge)** | Your device and the router/DHCP server | Obtain IP address, gateway and DNS server; four messages but carried over UDP, an application-level protocol |
| **ARP** | Your device and an IPv4 neighbor on the local link | Resolve that neighbor's IPv4 address to a MAC address; commonly two messages (broadcast request, unicast reply), not really a handshake |
| **PPPoE discovery and session setup** | Your router and the ISP (DSL) | Session establishment and authentication |

### Router-to-router handshakes

- **BGP** runs over TCP, so two routers first do an ordinary TCP three-way handshake between themselves, then exchange BGP OPEN messages to negotiate parameters and establish a session.
- **OSPF / IS-IS** routers exchange "hello" packets to discover neighbors and form adjacencies.

These exchanges are about *routes*, not your traffic.

### The TLS handshake is also end-to-end

The **TLS handshake** (for HTTPS over TCP) happens between your browser and the server, *inside* the TCP connection, after the TCP handshake. Ordinary routers forward the encrypted connection without participating in TLS. Without TLS termination or interception, they cannot decrypt protected application data, although some metadata (such as a visible SNI value in a ClientHello) may remain observable; Encrypted ClientHello can protect some of that metadata.

### Summary

| Handshake | Scope | Layer |
|---|---|---|
| TCP three-way | End to end (kernel to kernel) | Transport |
| TLS | End to end (app/library to server) | Above transport |
| QUIC | End to end | Transport over UDP |
| Wi-Fi 4-way | Device to access point | Link |
| DHCP DORA | Device to local server | Application (UDP) |
| BGP session | Router to router | Application (TCP) |
| OSPF/IS-IS hello | Neighbor routers | Routing protocol |

---

## Appendix

### A. Encapsulation: what the bytes look like at each stage

```
Application data (after TLS):   [ TLS record ............................ ]
TCP segment:                    [ TCP hdr 20+ ][ TLS record ............. ]
IP packet:                      [ IP hdr 20 ][ TCP hdr ][ data .......... ]
Ethernet frame:  [ Eth hdr 14 ][ IP hdr ][ TCP hdr ][ data ..... ][ FCS 4 ]
On the wire:     [ Preamble+SFD 8 ][ frame ][ inter-frame gap 12 ]
```

Each hop rewrites or replaces the outer layer:

| Hop | What changes |
|---|---|
| Switch | Normally forwards the frame without changing its Ethernet addresses; VLAN handling, tagging, or other Layer 2 features can affect frame processing. |
| Router | Removes the incoming link-layer header and builds a new link-layer encapsulation for the outgoing link (not necessarily Ethernet); decrements IPv4 TTL / IPv6 Hop Limit; updates the IPv4 header checksum. Source and destination IP addresses normally remain unchanged unless a feature such as NAT rewrites them. |
| NAT | Depending on the NAT type, source and/or destination IP addresses and possibly transport ports are rewritten; relevant IPv4 and TCP/UDP checksums are adjusted. |
| MPLS core | Label pushed at ingress, swapped per hop, popped at egress |
| Destination | Headers are processed layer by layer; data is made available to the application. Copies may occur in the normal path, but zero-copy and other optimized paths can avoid particular copies. |

### B. Header and overhead numbers

| Item | Size |
|---|---|
| Ethernet header (no VLAN tag) | 14 bytes |
| Ethernet FCS (CRC-32) | 4 bytes |
| Preamble + start delimiter | 8 bytes |
| Inter-frame gap | 12 byte-times of idle transmission time (not part of the Ethernet frame) |
| Max Ethernet payload (MTU) | 1500 bytes |
| Total transmission-time equivalent for a full-size frame including preamble/SFD and IFG | 1538 byte-times (the IFG is idle time, not frame bytes) |
| IPv4 header (no options) | 20 bytes |
| IPv6 header | 40 bytes |
| TCP header (no options) | 20 bytes (up to 60 with options) |
| UDP header | 8 bytes |
| Typical TCP MSS on Ethernet | 1460 bytes |
| PPPoE MTU | 1492 bytes |
| Minimum Ethernet frame | 64 bytes |

### C. Timeline

| Year | Event |
|---|---|
| 1858 | First transatlantic telegraph cable (operated for only a few weeks) |
| 1953 | Charles Clos publishes the non-blocking switching network design |
| 1956 | TAT-1, first transatlantic telephone cable |
| Early 1960s | Paul Baran's distributed networks at RAND |
| Mid-1960s | Donald Davies at NPL coins "packet" |
| 1969 | First ARPANET message (October 29) |
| 1970 | Corning produces low-loss optical fiber |
| 1971 | ALOHAnet radio packet network |
| 1973 | Ethernet designed at Xerox PARC |
| 1974 | Cerf and Kahn publish the TCP design |
| 1978 | TCP and IP split, which makes room for a separate datagram transport |
| 1980 | UDP specified (RFC 768) |
| 1980 | Danny Cohen's "Holy Wars" endianness paper |
| 1981 | RFC 791 defines IPv4 and the classful address scheme (Classes A-E) |
| 1981-84 | End-to-end argument (Saltzer, Reed, Clark) |
| 1982 | ARP (RFC 826) |
| 1983 | ARPANET flag day (Jan 1) switches to TCP/IP; DNS designed; 4.2BSD ships sockets |
| 1984 | OSI reference model standardized |
| 1985 | Subnetting standardized (RFC 950); Spanning Tree Protocol (Radia Perlman) |
| 1986 | Congestion collapse at LBL |
| 1988 | Jacobson's congestion control; RIP (RFC 1058); TAT-8 fiber cable |
| 1989 | BGP sketched on napkins; OSPF work begins |
| 1993 | CIDR (RFC 1518/1519) replaces classful addressing; DHCP |
| 1994 | NAT proposed (RFC 1631); BGP-4 |
| 1995 | SSL at Netscape; NSFNET decommissioned (April) |
| 1996 | Private address ranges (RFC 1918) |
| 1997 | IEEE 802.11 Wi-Fi; DOCSIS cable |
| 1998 | IPv6 revised as RFC 2460 (first specified 1995) |
| 1999 | TLS 1.0; PPPoE (RFC 2516); the "C10K problem" named |
| 2000 | /31 prefixes on point-to-point links (RFC 3021) |
| 2001 | MPLS (RFC 3031) |
| 2008 | YouTube / Pakistan Telecom BGP hijack |
| 2011 | IANA IPv4 free pool exhausted |
| 2016 | BBR congestion control released |
| 2018 | TLS 1.3 (RFC 8446) |
| 2021 | QUIC standardized (RFC 9000, with RFC 9002 for loss detection and congestion control) |
| 2022 | RFC 9293 replaces RFC 793 as the TCP specification (STD 7) |

### D. Glossary

| Term | Meaning |
|---|---|
| **AIMD** | Additive increase, multiplicative decrease; the classic model used by Reno-style TCP congestion control, but not a universal description of every modern algorithm (for example, CUBIC and BBR differ) |
| **AS** | Autonomous system; an independently administered network in BGP |
| **BGP** | Border Gateway Protocol; inter-domain, policy-based, path-vector routing |
| **Broadcast address** | The last address in a subnet (all host bits 1); reaches every host on it. Distinct from the Ethernet broadcast MAC `FF:FF:FF:FF:FF:FF` that ARP uses |
| **Broadcast domain** | The Layer 2 scope in which broadcasts are propagated. A VLAN commonly defines one broadcast domain; an IP subnet is a Layer 3 concept and often maps one-to-one to a VLAN, but the two are not identical. A Layer 2 switch normally extends a VLAN's broadcast domain; a router does not forward ordinary Layer 2 broadcasts. |
| **CIDR** | Classless Inter-Domain Routing; an architecture using arbitrary-length IP prefixes for addressing and routing, including route aggregation |
| **Classful addressing** | The 1981-1993 scheme where the first bits of an address fixed its class (A-E) and thus its mask |
| **CSMA/CD, CSMA/CA** | Collision detection (Ethernet) and collision avoidance (Wi-Fi) |
| **cwnd** | Congestion window; the sender's estimate of how much the network can hold |
| **DMA** | Direct memory access; a NIC can read or write buffers in RAM without the CPU copying each byte to or from the device. This does not mean the entire networking path is copy-free. |
| **DWDM** | Dense wavelength-division multiplexing; many colors per fiber |
| **ECMP** | Equal-cost multipath; spread flows over several equal paths |
| **ECN** | Explicit congestion notification; mark instead of drop |
| **EDFA** | Erbium-doped fiber amplifier; amplifies light directly |
| **FIB** | Forwarding information base; the router's lookup table |
| **FLSM / VLSM** | Fixed- / variable-length subnet masks; how an organization sizes its own subnets |
| **IGP** | Interior gateway protocol (OSPF, IS-IS, RIP) |
| **IXP** | Internet exchange point; neutral peering location |
| **Longest prefix match** | When several routes match a destination, the one with the longest (most specific) mask wins |
| **Loopback** | `127.0.0.0/8`; traffic that never leaves the host (`lo` interface) |
| **MSS** | Maximum segment size; largest TCP payload per segment |
| **MTU** | Maximum transmission unit; the largest network-layer packet a link can carry in its payload (for Ethernet, the common IP MTU is 1500 bytes) |
| **NAT / CGNAT** | Network address translation / carrier-grade NAT |
| **Network ID** | For conventional IPv4 subnets through /30, the address with all host bits 0; /31 point-to-point links and /32 host routes are exceptions |
| **NIC** | Network interface card |
| **Ossification** | Middleboxes freezing protocols by dropping anything unfamiliar |
| **PMTUD** | Path MTU discovery |
| **RPKI** | Resource public key infrastructure; cryptographic route origin validation |
| **RTO** | Retransmission timeout |
| **SACK** | Selective acknowledgment |
| **Subnet mask** | 32-bit mask (ones then zeros) separating network prefix from host bits; written dotted (`255.255.255.0`) or as a `/24` |
| **TSO/GSO** | TCP Segmentation Offload (NIC hardware segments large TCP buffers) / Generic Segmentation Offload (kernel networking stack defers segmentation of large logical packets) |
| **TTL** | Time to live; hop limit on an IP packet |

### E. Where to go deeper

- **TCP internals:** slow start, congestion avoidance, fast retransmit and recovery, CUBIC vs BBR, delayed ACKs, Nagle's algorithm
- **Addressing and routing:** VLSM design, route summarization, `ip route` and policy routing, inter-VLAN routing (router-on-a-stick, layer-3 switches), IPv6 addressing and Neighbor Discovery
- **BGP:** path selection order (local preference, AS path length, MED), communities, route reflectors, RPKI
- **Active Directory trusts:** forest vs domain trusts, transitivity, selective authentication (the identity-side counterpart of network segmentation)
- **Submarine cables:** repeater powering, coherent optics, landing stations, cable repair ships
- **Linux receive path:** NIC ring, NAPI, GRO, netfilter hooks, socket lookup, `sk_buff` lifecycle
- **QUIC:** packet number spaces, loss detection, connection migration, 0-RTT security trade-offs
- **Primary sources:** RFC 9293 (TCP; it obsoletes RFC 793), RFC 791 (IPv4), RFC 950 (subnetting), RFC 1518/1519 and RFC 4632 (CIDR), RFC 3021 (/31 links), RFC 8200 (IPv6), RFC 768 (UDP), RFC 826 (ARP), RFC 1034/1035 (DNS), RFC 1918 (private addresses), RFC 4271 (BGP-4), RFC 8446 (TLS 1.3), RFC 9000 (QUIC), RFC 9002 (QUIC loss detection and congestion control), RFC 9438 (CUBIC), RFC 6928 (TCP initial window; Experimental), RFC 8085 (UDP usage guidelines); Saltzer, Reed and Clark, "End-to-End Arguments in System Design"; Van Jacobson and Michael Karels, "Congestion Avoidance and Control" (SIGCOMM 1988)
