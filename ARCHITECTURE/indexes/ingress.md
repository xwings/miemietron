---
eatmycode_version: "2.0.0"
---
# Ingress Task Routes

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: selecting the owner for ingress source or behavior changes.

## Routes

| Source paths / task trigger | Responsibility | Read next |
| --- | --- | --- |
| `src/inbound/`; proxy auth/listeners, access lists, transparent TCP | HTTP/SOCKS/mixed/redir/TPROXY TCP | [Inbound](../modules/inbound.md) |
| `src/tun/`; device/routes/hijack, clients' pings, standalone TPROXY UDP | Linux interception and engine wiring | [TUN](../modules/tun.md) |
| `src/stack/`; raw TUN packets, the TCP implementation and transparent UDP helpers | Userspace stack | [Stack](../modules/stack.md) |
| `src/sniffer/`, fixtures; packet/stream domain parsing, `sniffer` options | HTTP/TLS/QUIC inspection and its policy | [Sniffer](../modules/sniffer.md) |
