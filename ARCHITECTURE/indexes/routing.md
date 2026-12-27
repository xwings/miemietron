---
eatmycode_version: "3.0.0"
---
# Routing Task Routes

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: selecting the owner for routing source or behavior changes.

## Routes

| Source paths / task trigger | Responsibility | Read next |
| --- | --- | --- |
| `src/dns/`; answers, cache, FakeIP, hosts, nameservers | Resolution and mappings | [DNS](../modules/dns.md) |
| `src/conn/`; metadata, retry, relay, UDP sessions, `/connections` | From inbound to outbound | [Connection](../modules/conn.md) |
| `src/rules/`; parsing, matching, lists, geo databases, lists in DNS and sniffer options | Rule engine | [Rules](../modules/rules.md) |
