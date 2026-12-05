# System connectivity monitoring

The lab is Linux-first: registered systems are Ubuntu targets on the private
`192.168.56.0/24` host-only network. Vagrant's NAT interface is retained for
VM management, while lab traffic uses the host-only addresses. This does not
make the environment air-gapped. Monitoring is restricted to the configured
private lab range, and the API remains loopback-only.

InfraSecure distinguishes stored inventory from observed connectivity:

- **Registered** means a system record exists in PostgreSQL.
- **Reachable** means the last monitoring request received one ICMP echo reply.
- **Unreachable** means that request received no reply before its timeout. A
  powered-off host and a host that filters ICMP can both appear this way.
- **Running** is a VM or operating-system power state. This feature does not
  query VirtualBox or an in-guest agent, so it does not report that state.
- **Healthy** requires service or operating-system checks. ICMP alone does not
  establish health.

The Infrastructure view displays the registered hostname, IP address, operating
system, latest connectivity result, check time, and last successful check. These
machine details are the registered values; this check does not discover or
overwrite them.

Use **Check connectivity** to explicitly request a refresh. The normal
dashboard refresh only reads saved results and does not probe machines. The
backend sends one ICMP echo per eligible registered address, with a one-second
timeout and at most five probes in flight. It probes only private addresses in
`192.168.56.0/24`; missing, invalid, public, and out-of-scope addresses are not
probed. A failed check updates the latest status but preserves the previous
successful-check timestamp.

The API is `POST /api/systems/monitor`. The development server in
`backend\run.py` listens on `127.0.0.1`, not on all network interfaces. Change
the allowlisted network in backend configuration only when the isolated lab
network intentionally changes. The monitoring endpoint also rejects requests
whose client address is not loopback.
