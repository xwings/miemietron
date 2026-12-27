---
eatmycode_version: "3.0.0"
---
# Outbound Task Routes

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: selecting the owner for outbound source or behavior changes.

## Routes

| Source paths / task trigger | Responsibility | Read next |
| --- | --- | --- |
| `src/proxy/`; protocol framing, registry, providers, members of groups | Outbound construction and dialing | [Outbounds](../modules/outbounds.md) |
| `src/proxy_group/`; member choice, liveness, probes, histories | Policies and health checks | [Proxy groups](../modules/proxy-groups.md) |
