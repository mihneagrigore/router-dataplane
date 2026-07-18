# Router Dataplane

A software implementation of a router dataplane written in C, featuring IPv4 forwarding, efficient Longest Prefix Match (LPM), dynamic ARP resolution, and ICMP support.

## Features

- IPv4 packet forwarding
- Efficient Longest Prefix Match (LPM) using a binary trie
- Dynamic ARP table management
- Packet queueing while waiting for ARP resolution
- ICMP support:
  - Echo Reply
  - Time Exceeded
  - Destination Unreachable

---

## Packet Forwarding

The router forwards IPv4 packets according to its routing table.

In a typical scenario, packets sent from one host to another are forwarded through the router according to the routing table. Before the first packet is forwarded, ARP resolution is performed to determine the MAC address of the next hop. Once the address is known, subsequent packets are forwarded normally.

---

## Efficient Longest Prefix Match (LPM)

Instead of performing a linear search through the routing table, this implementation uses a **binary trie** for route lookup.

At startup, all routing table entries are inserted into the trie. During packet forwarding, the destination IP address is traversed bit by bit while keeping track of the longest matching prefix encountered. The stored route corresponding to the longest prefix is then selected as the next hop.

This reduces lookup complexity from **O(n)** to **O(32)**, since at most 32 bits of an IPv4 address are examined.

---

## Dynamic ARP Resolution

The router maintains a dynamic ARP table instead of relying on a predefined static mapping.

When the MAC address of the next hop is unknown:

1. The packet is temporarily placed in a queue.
2. An ARP Request is broadcast.
3. Upon receiving the corresponding ARP Reply, the ARP table is updated.
4. All queued packets waiting for that address are transmitted.

This approach allows the router to resolve unknown hardware addresses dynamically while preventing packet loss.

---

## ICMP Support

The router generates the appropriate ICMP messages for common networking scenarios.

The implementation supports:

- **Time Exceeded** – generated when a packet's TTL reaches zero.
- **Destination Unreachable** – generated when no valid route exists for the destination.
- **Echo Reply** – generated when the router itself receives an ICMP Echo Request.

---

## Complexity

| Operation | Complexity |
|-----------|------------|
| Route lookup (LPM) | **O(32)** |
| ARP lookup | **O(n)** (current implementation) |
| Trie construction | **O(routes × 32)** |

---

## Technologies

- C
- IPv4
- ICMP
- ARP
- Binary Trie
- Ethernet
