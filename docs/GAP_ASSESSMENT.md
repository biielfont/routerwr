# RouterWR — Gap Assessment vs MikroTik RouterOS / OPNsense / OpenWrt

Date: 2026-12-16. Version assessed: v0.11 (real routing + multi-WAN).

## 1. Codebase structure

- **Language:** C (C11), ~28k lines total.
- **Source:** `src/` — 16 modules (board, cli, commands, config, main, net, services, sha256, util, web, web_assets).
- **Web UI:** `web/app.js` (1,662 lines) + `web/login.html` + `web/app.css` (embedded via `mkweb.py`).
- **Scripts:** `scripts/` — build, QEMU demo, multi-WAN demo, net demo, initramfs builders.
- **Docs:** `docs/` — ARCHITECTURE, COMPATIBILITY, TESTING, PORTING, GAP_ASSESSMENT.
- **Binary:** static MIPS BE (`routerwr-mips`), runs as PID 1 on QEMU Malta 24Kf.
- **Target hardware:** ED500 (MIPS) + QEMU Malta for validation.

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
- No IPv6, no alternate routing tables, no VRF, no policy routing, no recursive routes, no ECMP, no dynamic routing (OSPF/BGP/RIP).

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
- UDP + TCP port 53. Forwarding to upstreams. Cache with TTL.
- Static A records, wildcard `*.`, NODATA for other types.
- allow-remote-requests stored but socket always listens.
- No DoH/DoT, no DNSSEC, no other record types (AAAA, MX, CNAME, etc.).

### 2.10 NTP
- SNTP client (UDP 123). enabled, servers, synced/status/server/stratum/last-sync.
- Sets system clock via settimeofday.
- No NTP server, no broadcast, no authentication. Tested against BusyBox ntpd.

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
| IPv6 | Full | Full | Full | **In progress (v0.11+): address config, routes, DNS AAAA, neighbor cache, web UI** |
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
| SNMP (monitoring) | Missing |
| NTP server | Missing (client only) |
| Scheduler / cron | Missing |
| Packages / updates | Missing |
| Scripting engine | Missing |
| Mangle / QoS / queues | Missing |
| Raw table / prerouting | Missing |
| Connection tracking helpers (FTP/SIP/PPTP) | Missing |
| DHCP relay | Missing |
| DHCP option sets / PXE / bootfile | Missing |
| DNS: AAAA, MX, CNAME, SRV, PTR, TXT records | Missing (A only) |
| DNS over HTTPS / TLS / DNSSEC | Missing |
| DNS allow-remote-requests enforcement | Stored but not enforced |
| IPv6 DNS | Missing |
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
| Netwatch (host monitoring) | Missing |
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
| IPv6 (all) | Missing |
| PPPoE client/server | Missing |
| LTE/modem support | Missing |
| SNMP agent | Missing |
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

1. **Single binary, no dependencies** — runs as PID 1, minimal footprint.
2. **Real kernel networking** — netlink/ioctl, not shell wrappers.
3. **Visual fidelity** — WebFig 7.17 clone is pixel-accurate.
4. **Multi-WAN failover** — real, tested with TAP.
5. **Real NAT** — masquerade, src-nat, dst-nat with port forwarding.
6. **Real DHCP/DNS/NTP** — not stubs, tested end-to-end.
7. **Config as code** — export/import as console commands, atomic save.
8. **Portable** — same binary on QEMU, ED500, or generic Linux.
9. **No license** — free, no MikroTik license needed.
10. **Tested** — 206 automated checks, 0 failures.

## 5. Recommended next implementation target

### Recommendation: **IPv6 support (dual-stack)**

**Rationale:**
1. IPv6 is the single most-requested capability missing from any modern router. MikroTik, OPNsense, and OpenWrt all have full IPv6. Without it, RouterWR cannot be used on modern networks.
2. IPv6 touches every subsystem: addresses, routes, firewall, NAT (NAT64/NPT), DHCP (DHCPv6/SLAAC), DNS (AAAA records), NTP, neighbor discovery (NDP), and the web UI.
3. It is a foundational capability — VPN, dynamic routing, and other features depend on dual-stack networking being in place first.
4. The current IPv4-only architecture makes it impossible to compete with any of the three reference platforms.
5. The codebase is well-structured for extension: netlink already supports AF_INET6, the config model is command-based and extensible, and the web UI is data-driven.

**Scope of IPv6 work:**
- `/ipv6 address` — add/remove/set/print (netlink RTM_NEWADDR with AF_INET6).
- `/ipv6 route` — add/remove/set/print (netlink RTM_NEWROUTE with AF_INET6).
- `/ipv6 firewall` — filter + NAT64/NPT (may reuse iptables ip6tables).
- `/ipv6 dhcp-client` — SLAAC + DHCPv6.
- `/ipv6 dhcp-server` — DHCPv6 (stateful + stateless).
- `/ipv6 nd` — neighbor discovery settings.
- DNS: AAAA records, IPv6 upstreams.
- Web UI: IPv6 pages mirroring IPv4 ones.
- Dual-stack default routes and failover.

**Alternative candidates considered:**
- **HTTPS/TLS:** Important but narrower scope; can be done in parallel.
- **VPN (WireGuard):** High value but depends on IPv6 for modern deployments.
- **Persistent storage (disk/NAND):** Needed for production but is a porting task, not a feature gap.
- **Dynamic routing (OSPF/BGP):** High value but complex; depends on solid dual-stack.
- **Stateful firewall / conntrack config:** Important but iptables backend already provides basic conntrack.

IPv6 is the highest-value target because it is a prerequisite for almost everything else on the list and is the most glaring omission versus all three reference platforms.