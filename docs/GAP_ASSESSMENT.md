# RouterWR — Gap Assessment vs MikroTik RouterOS / OPNsense / OpenWrt

Date: 2026-12-22. Version assessed: v0.25.0 (IPv6 phase 3: RDNSS/DNSSL in RA and DHCPv6 server stateful/stateless with leases).

## 1. Codebase structure

- **Platform:** v0.21.0 adds multi-architecture static builds and `--service` mode (run on any Linux boot without PID 1).
- **Source:** `src/` — 16 modules (board, cli, commands, config, main, net, services, sha256, util, web, web_assets).
- **Web UI:** `web/app.js` (1,662 lines) + `web/login.html` + `web/app.css` (embedded via `mkweb.py`).
- **Scripts:** `scripts/` — build, QEMU demo, multi-WAN demo, net demo, initramfs builders.
- **Docs:** `docs/` — ARCHITECTURE, COMPATIBILITY, TESTING, PORTING, GAP_ASSESSMENT.
- **Binary:** static binaries for seven architectures built from the same code (`scripts/build-arch.sh`): `routerwr-x86_64`, `routerwr-mips` (MIPS BE), `routerwr-arm64`, `routerwr-armhf`, `routerwr-i686`, `routerwr-riscv64`, `routerwr-powerpc` (v0.21.0). Runs as PID 1 inside an initramfs or as a service (`--service`, `scripts/install.sh`) on any normal Linux (systemd/OpenRC/container/VM).
- **Target hardware:** ED500 (MIPS) + QEMU Malta for validation; any Linux host via service mode.

## 2. Implemented subsystems

### 2.1 Console / CLI
- Menu tree: interface, ip, system, user, log. Sub-menus for ethernet, bridge, bridge port, vlan, address, route, pool, arp, firewall (filter/nat/address-list), dhcp-server (lease/network), dhcp-client, dns (cache/static), system (identity/resource/clock/routerboard/logging/ntp/client/backup).
- Tokenizer with quotes, backslash, `[find ...]`.
- Arguments `key=value`, item numbers, `print where key=value` or `key~text`.
- `print detail`, `export`, `import`, `move` (firewall filter + nat only).
- Login with iterated SHA-256 (2000 rounds, `p2` salt; legacy single-round hashes accepted) and constant-time compare. Web login locks for 60 s after 5 failures; console login has no lockout. Missing: PBKDF2/Argon2 and console lockout.
- History, line editing, `?` help.

### 2.2 Interfaces
- Ethernet: name, MTU, admin state, monitor.
- Bridge: software bridge (Linux), bridge ports.
- VLAN: SIOCSIFVLAN, interface rename.
- No STP config, no VLAN filtering, no hardware offload, no DSA.

### 2.3 IPv4 addressing
- Multiple IPv4 per interface via netlink RTM_NEWADDR/DELADDR.
- ARP table read-only (kernel neighbor table).

### 2.4 Routing
- IPv4 real routes in main table via netlink RTM_NEWROUTE/DELROUTE.
- Fields: dst-address, gateway, interface, distance (metric), check-gateway=ping, blackhole, comment, disabled.
- Connected routes and DHCP client dynamic routes.
- Reconciliation without orphaned routes (`config_apply_routes()`).
- Multi-WAN failover: multiple default routes with different distance; health monitor pings gateway every 500 ms (2 failures → inactive, 1 success → recovered); traffic switches automatically.
- No alternate routing tables, no VRF, no policy routing, no recursive routes, no ECMP, no dynamic routing (OSPF/BGP/RIP).

### 2.4b IPv6
- `/ipv6 address add/set/remove/enable/disable/print/export` with netlink AF_INET6 (RTM_NEWADDR/DELADDR).
- `/ipv6 route add/set/remove/enable/disable/print/export` with netlink AF_INET6 (RTM_NEWROUTE/DELROUTE), including `::/0` and interface-only routes.
- Stateless reconciliation (`config_apply_ipv6()`): one-shot CLI invocations, the serial console and the web service all read the live kernel tables and add/remove addresses and static routes accordingly; `active` flag per route; IPv6 forwarding enabled while IPv6 is configured and the router is not locked.
- `/ipv6 neighbor print` (read-only NDP cache via RTM_GETNEIGH AF_INET6).
- `/ipv6 firewall filter` add/set/remove/enable/disable/print/move/export (input/forward/output, accept/drop/reject, IPv6 CIDR src/dst, tcp/udp/icmpv6, dst-port, in/out-interface, connection-state) applied with `ip6tables` when available (same multi-call binary as iptables), warning once and keeping the rules saved when there is no legacy backend.
- `/ipv6 nd` — real Router Advertisements (PIO, MTU, SLLA, M/O flags, preference, lifetimes) with RDNSS (option 25) and DNSSL (option 31).
- `/ipv6 dhcp-client` — DHCPv6 client with IA_NA/IA_PD, Rapid Commit, DNS and dynamic kernel addresses.
- `/ipv6 dhcp-server` — stateful IA_NA and stateless Information-Request server (UDP 547, Rapid Commit, DNS, FQDN, range, T1/T2, status codes) with in-memory leases and `lease print`.
- `/ipv6 firewall nat` (NAT66), IPv6 firewall filter, ICMPv6 ping and `check-gateway=ping`.
- Web: IPv6 Addresses/Routes/Neighbors/Firewall/ND/DHCP Client/DHCP Server pages; `/api/state` (`ipv6Addrs`, `ipv6Routes`, `ipv6Filters`, `ipv6Neighbors`, `ipv6Nd`, `ipv6DhcpClients`, `ipv6DhcpServers`, `ipv6DhcpLeases`, `ipv6Nats`).

### 2.5 Firewall
- Filter rules: persistent, real filtering via external `iptables` binary.
- src-address, dst-address, src-address-list, dst-address-list (expanded up to 32 entries per side with CIDR intersection).
- protocol, src-port, dst-port, in-interface, out-interface.
- `move` to reorder rules; reapplies firewall.
- No stateful tracking config, no raw table, no connection tracking helpers, no mangle.

### 2.6 NAT
- masquerade (POSTROUTING), src-nat (SNAT), dst-nat (DNAT with to-ports for port forwarding).
- Matches: src-address, dst-address, address lists, protocol, dst-port, in-interface, out-interface.
- Real backend: iptables + kernel NAT modules (nf_conntrack, nf_nat, iptable_nat, xt_nat, xt_MASQUERADE) compiled and loaded.
- No redirect, netmap, to-addresses ranges, TCP flags, conntrack helpers (FTP/SIP/PPTP).

### 2.7 DHCP server
- Real UDP 67/68 server. DISCOVER/OFFER, REQUEST/ACK, NAK.
- address-pool, lease-time, dynamic leases visible in print.
- Networks per subnet: gateway, DNS (multiple), domain, NTP server (options 6/15/42).
- Named pools (`/ip pool`). DHCP chooses most specific enabled network.
- Leases exported with expires=epoch. No relay, no option sets, no PXE/bootfile.
- One network per subnet (most specific wins). One pool per server.

### 2.8 DHCP client
- Real DISCOVER/OFFER/REQUEST/ACK. Applies address, mask, gateway, DNS.
- Dynamic routes and DNS marked as dynamic (not exported).
- One client per interface in practice. No NTP option negotiation.

### 2.9 DNS
- UDP + TCP port 53 on IPv4 and IPv6 (`::` with `IPV6_V6ONLY`). Forwarding to IPv4/IPv6 upstreams. Cache with TTL.
- Static A, AAAA, CNAME, NS, MX, TXT, PTR and SRV records (v0.26.0), wildcard `*.`, ANY returns all, NODATA when the name exists without the type.
- allow-remote-requests enforced (v0.26.0): loopback and directly connected subnets are served, other sources get REFUSED until `yes`.
- No DoH/DoT, no DNSSEC.

### 2.10 NTP
- SNTP client (UDP 123, IPv4 or IPv6 servers). enabled, servers, synced/status/server/stratum/last-sync.
- Sets system clock via settimeofday.
- NTPv4 server (v0.26.0): `/system ntp server` on UDP 123 IPv4+IPv6, 48-byte mode 4 replies, stratum from the synced client (else 3 local clock, refid `LOCL`), echoed originate timestamp, request counter. No broadcast, no authentication. Tested against BusyBox ntpd (client) and raw UDP queries.

### 2.11 Users
- add, set, remove, enable, disable, print. Groups: full, read, write.
- Iterated SHA-256 (2000 rounds) with `p2` salt; legacy hashes still verify. Web brute-force lockout (5 failures -> 60 s, HTTP 429 + log).
- `read` group enforced (web `/api/exec` 403; CLI restricted to print/monitor/export/ping/info/help/quit). `write` and `full` still behave the same; no per-command permissions beyond read-only.

### 2.12 System
- Identity, resource, clock, routerboard, logging, backup save.
- reboot, shutdown, reset-configuration (as PID 1).
- No scheduler, no packages, no updates, no SNMP.

### 2.13 Web UI
- Visual clone of WebFig 7.17 (CSS, fonts, icons from CHR; RouterWR logo/title). Security headers, same-origin POST check, web login lockout, read-only group and default-password warning added in 0.16.0.
- Login with cookie session (rw_sid).
- Pages: Search, Interfaces (Interface/Ethernet/VLAN), Bridge (Bridge/Ports), IP (ARP, Addresses, DHCP Client, DHCP Server (DHCP/Networks/Leases), DNS (Settings/Static/Cache), Firewall (Filter/NAT/Address Lists), Pool, Routes), System (Export, Identity, NTP Client, Password, Resources, Users), Log, Tools (Ping, Terminal), Quick Set.
- Terminal web: real command execution with output.
- Ping tool: IPv4 address + packet count.
- No auto-refresh, no HTTPS, no WebSocket.

### 2.14 API HTTP
- /api/state (full state without secrets), /api/exec (returns output), /api/export.
- Session cookie auth. No REST CRUD, no binary API, no Winbox.

### 2.15 Export/Import
- Atomic save (temp file, fsync, rename). Config as text commands.
- Dynamic DHCP entries not exported. Leases exported with expires=.

### 2.16 Monitoring
- Interface traffic (Rx/Tx bytes, rates). Log with filter.
- No SNMP, no graphing, no alerting.

## 3. Build and test results

### Build
- **Status:** SUCCESS
- **Command:** `sh scripts/build.sh` (run in WSL2 Kali)
- **Output:** `routerwr-host` (1.08 MB), `routerwr-mips` (2.09 MB), `routerwr-initramfs.cpio.gz` (11.7 MB), `routerwr-client.cpio.gz` (1.33 MB)
- **Exit:** 0

### Tests (last full run: 2026-12-16)
- **Command:** `python3 scripts/qemu-demo.py`
- **Result:** 206 PASS, 0 FAIL
  - 73 console/web checks
  - 56 TAP network checks
  - 19 multi-WAN checks
  - 54 socket fallback checks
  - 4 final checks
- **Log:** `out/demo-v11-routes.log`

### Multi-WAN test (separate)
- **Command:** `python3 scripts/qemu-multiwan-demo.py`
- **Result:** 19 PASS, 0 FAIL
- **Log:** `out/qemu-multiwan-demo.log`

### Known test limitations
- Socket fallback mode omits 2 TCP dst-nat checks (short frames in slirp).
- Multi-WAN test requires TAP mode (not socket).
- No persistence test (initramfs is RAM; config lost on reboot).
- No physical ED500 test.
- No HTTPS/session brute-force test.

## 4. Gap assessment vs MikroTik RouterOS / OPNsense / OpenWrt

### 4.1 Critical gaps (blocks production use)

| Capability | MikroTik | OPNsense | OpenWrt | RouterWR status |
|---|---|---|---|---|
| IPv6 | Full | Full | Full | Mostly (v0.26.0): real dual-stack addresses/routes, NDP read, IPv6 firewall + NAT66, ICMPv6 ping, `check-gateway=ping`, RA/SLAAC (`/ipv6 nd` + RDNSS/DNSSL), DHCPv6 client (IA_NA + IA_PD + DNS), DHCPv6 server (stateful + stateless + leases), DNS over IPv6 UDP/TCP (static PTR/SRV included) and IPv6 DNS/NTP upstreams; missing NPTv6, editable NDP |
| HTTPS / TLS | Yes | Yes | Yes | **Missing** (HTTP only) |
| SSH | Yes | Yes | Yes | **Missing** |
| VPN (any) | Full (IPsec, WG, L2TP, PPTP, OVPN, SSTP) | Full (IPsec, OVPN, WG) | Full (WG, OVPN, IPsec) | **Missing entirely** |
| Dynamic routing (OSPF/BGP/RIP) | Full | Full (FRR) | Partial (Babel, OSPF, BGP) | **Missing entirely** |
| Stateful firewall / conntrack | Full | Full (pf) | Full (nftables) | Partial (iptables external, no conntrack config) |
| NAT advanced (redirect, netmap, helpers) | Full | Full | Full | Partial (masquerade/src-nat/dst-nat only) |
| Persistent storage | Yes (flash) | Yes (disk) | Yes (overlay) | **Missing** (RAM only, no disk/NAND test) |
| Wireless | Full | No | Full | **Missing** (not applicable to ED500 but expected for router) |

### 4.2 High-value gaps (expected by users)

| Capability | Status in RouterWR |
|---|---|
| SNMP (monitoring) | Partial (read-only v2c agent, MIB-II basics; v0.20.0) |
| NTP server | Implemented (v0.26.0): NTPv4 UDP 123 IPv4+IPv6, stratum from synced client or local clock, no authentication/broadcast |
| Scheduler / cron | Missing |
| Packages / updates | Missing |
| Scripting engine | Missing |
| Mangle / QoS / queues | Missing |
| Raw table / prerouting | Missing |
| Connection tracking helpers (FTP/SIP/PPTP) | Missing |
| DHCP relay | Missing |
| DHCP option sets / PXE / bootfile | Missing |
| DNS: AAAA, MX, CNAME, TXT, NS, PTR, SRV records | Implemented for /ip dns static (v0.26.0); dynamic AAAA upstream answers in cache still partial |
| DNS over HTTPS / TLS / DNSSEC | Missing |
| DNS allow-remote-requests enforcement | Implemented (v0.26.0): loopback/connected subnets served, others REFUSED unless `yes` |
| IPv6 DNS | UDP/TCP 53 on `::`, AAAA/PTR/SRV and IPv6 upstream transport (v0.26.0) |
| Bridge: STP, VLAN filtering, hw offload | Missing |
| Bridge: RSTP/MSTP | Missing |
| Interface bonding / teaming | Missing |
| VLAN on bridge (802.1Q) | Missing (VLAN on physical only) |
| QoS / traffic shaping / queues | Missing |
| Port forwarding UI helpers | Partial (dst-nat exists) |
| UPnP / NAT-PMP | Missing |
| DDNS (dynamic DNS client) | Missing |
| Bandwidth test / speed test | Missing |
| Graphing / statistics | Missing |
| Email / alerts | Missing |
| User manager / RADIUS | Missing |
| Safe mode / undo | Missing |
| Winbox | Missing |
| REST API (CRUD) | Missing (only exec/state/export) |
| WebSocket / live updates | Missing |
| Auto-refresh in web UI | Missing |
| KDF for passwords (PBKDF2/argon2) | Partial (2000-round iterated SHA-256 with p2 salt, not PBKDF2/argon2) |
| Brute-force protection | Partial (web login lockout 5 failures / 60 s; console has none) |
| Per-command permissions by group | Partial (read-only enforced; write == full) |
| Security headers / CSRF origin check | Implemented (CSP, X-Frame-Options DENY, Referrer-Policy, Permissions-Policy; same-origin POST check) |
| print where with and/or expressions | Missing (single condition only) |
| move in menus other than firewall | Missing |
| print detail for all menus (e.g. ARP) | Partial |
| Leases state management (offered/waiting) | Missing |
| DHCP client NTP option | Missing |

### 4.3 Medium-value gaps (nice to have)

| Capability | Status |
|---|---|
| Console: find with combined conditions | Missing |
| Column customization in print | Missing |
| Custom scripts / scheduler | Missing |
| Netwatch (host monitoring) | Implemented (ICMP probes, up/down scripts, v0.20.0) |
| Tool: traceroute, bandwidth test | Missing (ping only) |
| Tool: torch (traffic monitor) | Missing |
| Hotspot / captive portal | Missing |
| Proxy / web proxy | Missing |
| SOCKS proxy | Missing |
| IP accounting | Missing |
| IP settings (TTL, etc.) | Missing |
| IPv4 settings (arp, route cache) | Missing |
| Firewall: address lists from DNS | Missing |
| Firewall: layer7 protocol | Missing |
| Firewall: time-based rules | Missing |
| NAT: hairpin / NAT reflection | Missing |
| DHCP: static leases by MAC (exists but limited) | Partial |
| DHCP: conflict detection | Missing |
| DNS: DoH/DoT upstream | Missing |
| NTP: multiple servers, fallback | Partial |
| Logging: to file, remote syslog | Missing (console only) |
| Backup: scheduled, encrypted | Missing (manual only) |
| Users: SSH keys, certificates | Missing |
| Certificates management | Missing |
| IPsec / IKE policies | Missing |
| WireGuard interface management | Missing |
| OpenVPN server/client | Missing |
| L2TP server/client | Missing |
| PPTP | Missing |
| GRE / IPIP / EoIP tunnels | Missing |
| VPLS / MPLS | Missing |
| BGP / OSPF / RIP | Missing |
| Multicast (IGMP/PIM) | Missing |
| IPv6 NPTv6 | Missing (DHCPv6 client/server, RA + RDNSS/DNSSL, NAT66, IPv6 ping and check-gateway exist since v0.25.0) |
| PPPoE client/server | Missing |
| LTE/modem support | Missing |
| SNMP agent | Partial (v2c read-only, v0.20.0) |
| NetFlow / sFlow / IPFIX | Missing |
| RADIUS client/server | Missing |
| TACACS+ | Missing |
| 802.1X | Missing |
| UPS monitoring | Missing |
| Watchdog | Missing |
| LCD / LED control | Missing (ED500 specific) |
| Fan control | Missing (ED500 specific) |
| PoE control | Missing (ED500 specific) |

### 4.4 What RouterWR does well (competitive advantages)

1. **Single binary, no dependencies** — the same C11 code builds static for seven architectures (x86_64, MIPS BE, ARM64, ARMhf, i686, RISC-V, PowerPC) and runs as PID 1 or as a systemd/OpenRC service.
2. **Real kernel networking** — netlink/ioctl, not shell wrappers.
3. **Visual fidelity** — WebFig 7.17 clone is pixel-accurate.
4. **Multi-WAN failover** — real, tested with TAP.
5. **Real NAT** — masquerade, src-nat, dst-nat with port forwarding.
6. **Real DHCP/DNS/NTP** — not stubs, tested end-to-end.
7. **Config as code** — export/import as console commands, atomic save.
8. **Portable** — `scripts/install.sh` deploys `/usr/sbin/routerwr --service` on any Linux; auto-update selects the asset for the running architecture.
9. **No license** — free, no MikroTik license needed.
10. **Tested** — 351 host checks, 68 IPv6 phase 1 namespace checks, 131 IPv6 phase 2/3 namespace checks, 29 DNS checks, 15 SNMP checks, 48 multi-architecture checks and 297 QEMU checks, 0 failures.

## 5. Recommended next implementation target

### Recommendation: **HTTPS/TLS, `/ipv6 dhcp-server` and persistent configuration storage**

**Done in v0.25.0 (IPv6 phase 3):**
- `/ipv6 nd` RDNSS (option 25) and DNSSL (option 31) records in the real Router Advertisements, configured with `dns-server` and `dns-domain`.
- `/ipv6 dhcp-server` — stateful DHCPv6 (Solicit/Request/Renew/Rebind/Confirm/Release/Decline, IA_NA, Rapid Commit, T1/T2, DNS, FQDN) and stateless Information-Request, with in-memory leases, validation and export/import.
- `/ipv6 dhcp-server lease print` and `/api/state` (`ipv6DhcpServers`, `ipv6DhcpLeases`); web page IP → IPv6 DHCP Server (DHCP Server/Leases tabs).

**Done in v0.24.0 (IPv6 phase 2):**
- `/ipv6 nd` — real Router Advertisements per interface (prefix PIO, MTU, SLLA, M/O flags, preference, lifetimes, interval), falling back to the /64 delegated by a bound DHCPv6 client.
- `/ipv6 dhcp-client` — UDP 546/547 DHCPv6 client with DUID-LL, IA_NA, IA_PD, Rapid Commit, DNS and status handling; dynamic addresses in the kernel.
- `/ipv6 firewall nat` — NAT66 (masquerade, src-nat, dst-nat) on the ip6tables nat table with graceful degradation.
- `check-gateway=ping` for IPv6 routes (real ICMPv6 probing, 2-failure withdrawal) and ICMPv6 `/ping` in CLI and web UI.
- Web UI: IPv6 ND, IPv6 DHCP Client, IPv6 Firewall Filter/NAT tabs, IPv6 route reachability; `/api/state` fields.

**Done in v0.23.0 (IPv6 phase 1):**
- `/ipv6 address` and `/ipv6 route` with real netlink AF_INET6, stateless reconciliation with the kernel, IPv6 forwarding management.
- `/ipv6 neighbor print` (read-only NDP cache).
- `/ipv6 firewall filter` with ip6tables (add/set/remove/enable/disable/print/move/export).

**Remaining IPv6 work (phase 4):**
- NPTv6, per-prefix route preference, editable neighbor discovery.
- DNS over IPv6 upstreams.
- Prefix delegation from the DHCPv6 server (`/ipv6 dhcp-server` IA_PD) and lease persistence across reboots.
- Real NAT66 verification on a host/image with legacy ip6tables and the `nat` table (the host WSL test skips it; QEMU MIPS needs the ip6tables modules).

**Alternative candidates considered:**
- **HTTPS/TLS:** HTTP-only management is the largest security gap; narrow, self-contained scope.
- **Persistent storage (disk/NAND):** Needed for production but a porting task, not a feature gap.
- **VPN (WireGuard):** High value; depends on a solid dual-stack (now in place).
- **Dynamic routing (OSPF/BGP):** High value but complex.
- **Stateful firewall / conntrack config:** iptables backend already provides basic conntrack; own netlink backend later.