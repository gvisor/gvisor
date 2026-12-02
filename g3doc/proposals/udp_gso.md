# UDP Generic Segmentation Offload

## Decision

Netstack implements the Linux `UDP_SEGMENT` socket ABI for IPv4 and IPv6 UDP sockets. A segmented write becomes one aggregate packet
through transport and IP output. The NIC splits it after output filtering, route
selection, and neighbor resolution. Local delivery segments at the UDP receive boundary.

This placement gives filters and NAT one logical packet, uses the selected route for MTU
decisions, and makes neighbor queues hold whole writes. Packet references preserve
one send-buffer charge. Hostinet and plugin sockets reject the feature rather than
sending an aggregate as one datagram.

## Goals and non-goals

The goals are Linux-compatible option and control-message behavior, independent datagrams with correct headers and checksums,
bounded queues, and consistent backpressure and checkpoint ownership.

The design does not implement UDP receive offload, pass UDP aggregates to host
or link GSO, emulate the feature on hostinet or plugin backends, or provide
general ICMP-based path MTU discovery. TCP changes suppress SYNs with a zero
MSS when a route cannot carry the minimum TCP header and clear DF for
`IP_PMTUDISC_WANT` when the route MTU is locked.

## Architecture

The UDP endpoint allocates one aggregate `PacketBuffer` with one UDP header and
GSO metadata. IP output filters and translates the aggregate. The NIC resolves
the next hop, creates standalone datagrams, and applies permitted IP fragmentation.

```mermaid
flowchart LR
    app[Application] --> socket[Sentry UDP socket]
    socket --> udp[UDP endpoint aggregate]
    udp --> ip[IP output and NAT]
    ip --> nic[NIC and neighbor resolution]
    nic --> segment[UDP segmentation]
    segment --> fragment[Per-datagram IP fragmentation]
    fragment --> link[Queueing discipline and link]
    ip --> local[Local IP delivery]
    local --> receive[UDP receive segmentation]
```

## Socket ABI

`SOL_UDP` and `SOL_UDPLITE` expose `UDP_SEGMENT` as an integer option on netstack UDP sockets. Values from 0 through 65535 select each datagram's
payload size; zero is the default and disables segmentation. Ordinary writes use
the socket value. `UDP_NO_CHECK6_TX` independently controls IPv6 checksum suppression.

A `sendmsg` control message at `SOL_UDP` with type `UDP_SEGMENT` contains exactly one native 16-bit value and overrides the socket value
for that write, including zero to disable segmentation. Non-UDP sockets ignore UDP
control messages. UDP sockets reject malformed lengths and unknown control types with `EINVAL`.

A write is limited to one maximum-sized IP packet and at most 128 datagrams. An empty segmented write produces one empty datagram.
Hostinet and plugin sockets return `ENOPROTOOPT` for a valid-sized option value
and `EINVAL` for a short option value or per-write control message; they do not
forward that message to their external backend.

## Send path

The transport validates segment size, checksum mode, payload limit, and MTU before
sending the aggregate. GSO metadata carries fragmentation policy, route-MTU
choice, IPv4 identifier base, and write ownership state. Segmentation rewrites
lengths, recomputes checksums, and advances IPv4 identifiers from that base.

```mermaid
sequenceDiagram
    App->>UDP: payload and effective segment size
    UDP->>UDP: allocate and charge one aggregate
    UDP->>IP: aggregate with GSO metadata
    IP->>IP: filter, NAT, and record egress MTU
    IP->>NIC: submit aggregate through selected route
    NIC->>NIC: resolve neighbor and create datagrams
    loop Each standalone datagram
        NIC->>Link: write with permitted IP fragmentation
    end
    NIC-->>UDP: submission result
    UDP-->>App: original payload length on success
```

Loopback receive queues use independent buffers without sender completion state.
An ICMP error for an aggregate uses its original payload before receive
segmentation, so the socket error queue reports one error for the write.

## MTU, fragmentation, and checksums

Route MTUs exclude the base IP header; netlink supplies configured MTU and lock state. Connected sockets refresh cached routes when the route-table generation changes.
Validation uses the smaller of payload size and requested segment size and includes
UDP and experiment option or extension headers.

`IP_PMTUDISC_PROBE`, `INTERFACE`, and `OMIT` select the device MTU; other strategies
select the route MTU. Postrouting records the selected egress MTU, which the NIC checks
before retaining an unresolved aggregate. IPv4 `DONT`, `INTERFACE`, and `OMIT`
permit local fragmentation for UDP GSO and clear DF on segments when the largest
standalone segment exceeds the route MTU. IPv4 `WANT` uses the whole aggregate:
final-route output sets DF only when the complete UDP datagram fits the final
route MTU and that MTU is not locked, and clears DF otherwise. Ordinary
`INTERFACE` writes
reject payloads whose UDP and experiment headers push them above the device MTU
minus the base IP header. Ordinary writes and zero-GSO overrides that
prohibit local fragmentation are checked again after OUTPUT DNAT selects the
final route. IPv6 `WANT`, `DONT`, and `OMIT` permit source fragmentation.

`SO_NO_CHECK` affects ordinary IPv4 writes, while `UDP_NO_CHECK6_TX` affects ordinary
IPv6 writes. Segmented writes reject applicable suppression with `EINVAL`. Each GSO
datagram receives its checksum after output NAT.

For `UDP_NO_CHECK6_TX`, clones, forwarding copies, virtual links, and fragments
preserve deliberate suppression. NAT does not recalculate a suppressed IPv6 checksum,
and receive offload cannot mark it validated. IPv6 receivers therefore apply normal
UDP validation to a zero checksum.

## Ownership and accounting

The aggregate owns one charge for its reserved headers and full payload. Segments, fragments, forwarding copies, and pending clones retain it.
The charge is released and writable waiters wake with its final dependent packet.
Veth peer network input prevents later peer queues from inheriting the original sender's ownership, which is released after input handling completes. Bridge transit, sender neighbor queues, and the veth backlog retain their existing accounting.
Receive queues and packet capture use independent storage where shared backing
would violate ownership.

`UDPWriteResult` retains the originating endpoint, statistics, and original send-buffer charge. Successful aggregate IP submission increments the endpoint and stack UDP datagram counters once. Writes whose network submission fails do not count as sent datagrams, including when socket-level `ENOBUFS` is suppressed. Packets dropped by output filters after successful IP submission retain the submission count. Link writes and local delivery end sender completion ownership at terminal handoff. Qdisc and other pending packets save their originating endpoint, statistics, and send-buffer charge so restore can recreate and release that ownership. A NIC ID remains reserved until detach and queue cleanup finishes, and a move keeps its source ID reserved until destination creation finishes. This prevents old cleanup from detaching a replacement NIC and prevents a successful move from sharing its link with same-link source recreation. Close-triggered creation runs after the old link is detached. Pending-removal markers allow a same-stack veth peer to finish nested removal during link cleanup. Restore reinitializes pending-removal state before lifecycle operations. Successful writes return the original payload length.

When local fragmentation is prohibited, IPv4 rejects an oversized aggregate during unresolved-neighbor processing and releases it immediately. IPv6 retains a fitting tail after returning `EMSGSIZE` so neighbor resolution can emit it, while an all-oversized aggregate is rejected before queueing. Permitted fragmentation proceeds under the selected final-route MTU. Every standalone datagram is attempted after transmission errors, and the first error is returned. Final-route MTU rejections carry the final route and MTU back to UDP, which queues an enabled `RECVERR` notification with the initial route-resolved destination for ordinary, zero-GSO, and segmented writes.

## Neighbor resolution and failures

Each neighbor queue holds at most 256 packet buffers. Charged neighbor queues
additionally bound retained memory to 256 full-MTU packet buffers. FIFO and TBF
queues retain their packet-count limits and reject an entry whose current
independent storage, original-write charges, and retained ancestors exceed 128
maximum-sized UDP packets and their packet-buffer overhead.
Eviction removes whole older components while retaining the newest component
when it fits. A newest component that exceeds either bound by itself is evicted
too. At most 64 resolutions have queues; another
resolution aborts and drains the oldest queue.

```mermaid
sequenceDiagram
    UDP->>NIC: aggregate with final route and MTU
    NIC->>NIC: validate segment MTU before retention
    alt IPv4 validation fails
        NIC-->>UDP: EMSGSIZE and release aggregate
    else IPv6 has no fitting segment
        NIC-->>UDP: EMSGSIZE and release aggregate
    else IPv6 fitting tail or valid aggregate
        NIC->>Resolver: start or join resolution
        NIC->>NIC: enqueue within bounds
        alt Resolution succeeds
            Resolver->>NIC: remote link address
            NIC->>Link: segmented standalone datagrams
        else Resolution fails
            Resolver->>NIC: failure notification
            NIC->>NIC: handle failure and release aggregate
        end
    end
```

After route and network-header validation succeeds, a write that exceeds an
applicable MTU or IP packet-size limit returns `EMSGSIZE`. With extended errors enabled, a final-route MTU rejection queues a
local error reporting the largest usable packet size and route-resolved
destination. Such rejections without final-route metadata return `EMSGSIZE` without
queueing that error. For an IPv6 error, `msg_name` is a `sockaddr_in6`. A
non-mapped IPv6 destination retains its port, while IPv4 and v4-mapped routes
use the connected peer port or zero when unconnected. For an IPv4 error, it is a
`sockaddr_in`.
IPv4 writes larger than 65,535 bytes return `EMSGSIZE` without
queueing an error.

## Checkpoint and restore

A pending aggregate saves its source endpoint identity, statistics, and original
send-buffer charge. Checkpoint rejects a pending write whose owner or statistics
are absent. Restore recreates one charge per write across all saved pending
packets and reattaches release ownership before resolution. A completed
reassembly attaches only its completed output to this gather, so the output
retains every merged write charge until its release. Saved parent releases are
reconnected separately in merge order. Fragmentation and multicast timers are
armed only after the stack
clock and packet ownership are
ready. Reassembly timeout processing removes expired UDP charges before invoking
handlers, so reentrant insertion and eviction use only live charges. Release
waits for both handlers and their final packet callbacks. Multicast cleanup
uses the earliest saved pending-route expiration, including immediate cleanup
for an elapsed expiration.

```mermaid
sequenceDiagram
    Stack->>Queue: capture pending aggregates and routes
    Stack->>Stack: validate ownership
    Stack->>Queue: serialize pending aggregates
    Stack->>Endpoint: resolve saved owner and recreate charge
    Stack->>Queue: attach shared release ownership
    Stack->>Resolver: restart pending resolution
    Resolver-->>Queue: resolution or failure
    Queue->>Endpoint: release charge with final packet
```

## Alternatives considered

-   Segmenting in the UDP endpoint would repeat output processing and neighbor
    resolution, expose segments to filters, and complicate aggregate errors.
-   Link or host GSO would depend on offload capabilities and would not cover
    every queue or local path; rejecting unsupported backends avoids one-datagram fallback.
-   Per-segment charges would weaken backpressure. Demux lookup during restore
    would be unreliable for unregistered or closed endpoints, so writes retain explicit ownership.

## Limits

Segmentation is bounded software work in netstack. A successful send does not
wait for asynchronous queue draining or remote reception. Path MTU behavior
uses route and device selection, socket options, and local fragmentation policy,
without ICMP-based transport path MTU feedback.
