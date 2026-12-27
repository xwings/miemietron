---
eatmycode_version: "3.0.0"
---
# Ingress Task Routes

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: selecting the owner for ingress source or behavior changes.

## Routes

| Source paths / task trigger | Responsibility | Read next |
| --- | --- | --- |
| `src/inbound/`; proxy authentication, listeners, access lists, transparent TCP | HTTP, SOCKS, mixed, redir and TPROXY TCP | [Inbound](../modules/inbound.md) |
| `src/tun/`; device, routes, DNS hijack, clients' pings, TPROXY UDP | Linux interception | [TUN](../modules/tun.md) |
| `src/stack/`; raw TUN packets, the TCP implementation, transparent UDP sockets | Userspace stack | [Stack](../modules/stack.md) |
| `src/sniffer/`; host in the first bytes, `sniffer` options | HTTP, TLS and QUIC inspection | [Sniffer](../modules/sniffer.md) |
