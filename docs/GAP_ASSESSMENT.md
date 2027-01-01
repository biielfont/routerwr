# RouterWR — Gap Assessment vs MikroTik RouterOS / OPNsense / OpenWrt

Date: 2027-01-01. Version assessed: **v0.32.0** (WireGuard in pure C:
Noise_IKpsk2 handshake, TUN device, UDP IPv4+IPv6, peers, preshared keys,
allowed-address routes and endpoint roaming with real handshake/ping tests
against the Linux kernel implementation and an independent Python peer; on top
of v0.31.0 dynamic state persistence, v0.30.0 HTTPS/TLS 1.3 web UI and pure-C
SSH-2 server, v0.29.0 x86_64 installer ISO with persistent disk install,
login empty-user rejection, `.rw`-only releases and v0.28.0 `.rw` packages +
live ISO).

Legend: **[x] done** (implemented with real backend and reproducible test) ·
**[~] partial** · **[ ] not done**.

## 1. Codebase structure

- **Platform:** static single binaries for seven architectures built from the
  same C11 source (`scripts/build-arch.sh`): `routerwr-x86_64`, `routerwr-mips`
  (BE), `routerwr-arm64`, `routerwr-armhf`, `routerwr-i686`,
  `routerwr-riscv64`, `routerwr-powerpc`, each with a deterministic `.rw`
  update package (`scripts/mkpackage.py`). Runs as PID 1 in an initramfs or as
  a service (`--service`, `scripts/install.sh`) on any Linux. An x86_64
  installer ISO (BIOS+UEFI, Alpine virt kernel + BusyBox + RouterWR as PID 1)
  is built by `scripts/mkimage-x86.sh`; it installs RouterWR on a disk (FAT32
  partition, GRUB BIOS+UEFI) and the installed system keeps configuration,
  users and logs across reboots in `/persist`.
- **Source (`src/`):** `board`, `cli`, `commands`, `config`, `crypto`,
  `license`, `main`, `net`, `rsa`, `services`, `sha256`, `snmp`, `ssh`, `tls`,
  `update`, `util`, `web`, `web_assets`, `wg` (C modules) plus embedded
  production/test keys headers. No external crypto/TLS/SSH library.
- **Web UI (`web/`):** `app.js`, `app.css`, `login.html`, `index.html`,
  embedded into `src/web_assets.c` by `scripts/mkweb.py`.
- **Tests:** `tests/test_host.py`, `tests/dhcp_selftest.py`,
  `tests/dns_selftest.py`, `tests/ipv6_selftest.py`,
  `tests/ipv6_phase2_selftest.py`, `tests/snmp_selftest.py`,
  `tests/arch_selftest.py`, `tests/image_selftest.py`,
  `tests/tls_ssh_selftest.py`, `scripts/qemu-demo.py`,
  `scripts/qemu-multiwan-demo.py`, `scripts/qemu-net-demo.py`.
- **Target hardware:** ED500 (MIPS) and QEMU Malta for validation; x86_64 PCs,
  routers and VMs via the installer ISO; any Linux host via service mode.

## 2. Implemented subsystems — done and not done

### 2.1 Console / CLI
- [x] Menu tree: `/interface`, `/ip` (address, route, pool, arp, dhcp-server
  (lease, network, option, option sets, relay), dhcp-client, dns
  (cache, static), firewall (filter, nat, address-list)), `/ipv6` (address,
  route, neighbor, nd, dhcp-client, dhcp-server, firewall filter/nat),
  `/system` (identity, resource, clock, routerboard, logging, ntp, backup,
  license, package update, scheduler, snmp, web, ssh), `/user`, `/log`, `/snmp`,
  `/tool` (ping, traceroute, dns-lookup, wol, netwatch), `/export`, `/import`.
- [x] SSH-2 server exposing the same CLI (shell and `exec`, password and
  public key auth; read-only group limited to shell); interactive ANSI/VT100
  terminal shared by serial console, web terminal and SSH shell (v0.30.0).
- [x] Tokenizer with quotes, backslash escaping, `[find ...]`.
- [x] `key=value` args, item numbers/ranges, `print where key=value` and
  `key~text`, `print detail`, `export`, `import`, `move` (firewall filter/nat,
  IPv6 filter/nat).
- [x] Two-word menu items (`/ip dhcp-server option sets ...`) resolved for
  absolute paths, export/import and autocompletion.
- [x] History, line editing, `?` help, ANSI/VT100 interactive terminal shared
  by serial console and web terminal.
- [ ] `find` with combined `and`/`or` conditions.
- [ ] Column customization in `print`.
- [ ] Safe mode / undo/redo of configuration changes.

### 2.2 Interfaces
- [x] Ethernet: name, MTU, admin state, MAC, monitor; board-detected names
  (generic scan, Malta, ED500 `lan1..lan4` profile).
- [x] Bridge (software bridge via Linux), bridge ports.
- [x] VLAN on physical interface (8021Q ioctl), interface rename.
- [ ] STP / RSTP / MSTP.
- [ ] VLAN filtering / VLAN on bridge / hardware offload / DSA.
- [ ] Interface bonding / teaming.
- [ ] Wireless (not applicable to ED500; expected on a general router).

### 2.3 IPv4 addressing and ARP
- [x] Multiple IPv4 addresses per interface via netlink `RTM_NEWADDR/DELADDR`.
- [x] ARP table read-only (kernel neighbour table), `print`/detail/where.
- [ ] Editable ARP entries, gratuitous ARP, ARP modes (proxy, reply-only).

### 2.4 Routing (IPv4)
- [x] Real routes in the main table via netlink `RTM_NEWROUTE/DELROUTE`:
  `dst-address`, `gateway`, `interface`, `distance` (metric),
  `check-gateway=ping`, `blackhole`, `comment`, `disabled`; connected and
  DHCP-client dynamic routes; stateless reconciliation without orphans.
- [x] Multi-WAN failover: health monitor pings gateway every 500 ms (2
  failures → inactive, 1 success → recovered); traffic switches and returns.
- [ ] Alternate routing tables, policy routing (PBR), rules, marks.
- [ ] VRF, ECMP, recursive routes.
- [ ] Dynamic routing: OSPF, BGP, RIP, BFD.
- [ ] VRRP / HA.
- [ ] Multicast (IGMP/PIM).

### 2.4b IPv6
- [x] `/ipv6 address` and `/ipv6 route` with netlink AF_INET6, stateless
  reconciliation, IPv6 forwarding management, `active` flag.
- [x] `/ipv6 neighbor print` (NDP cache, read-only).
- [x] `/ipv6 firewall filter` (ip6tables backend, add/set/remove/enable/
  disable/print/move/export) and `/ipv6 firewall nat` (NAT66: masquerade,
  src-nat, dst-nat) with graceful degradation when no legacy backend exists.
- [x] `/ipv6 nd`: real Router Advertisements (PIO, MTU, SLLA, M/O, preference,
  lifetimes, interval) + RDNSS (option 25) and DNSSL (option 31).
- [x] `/ipv6 dhcp-client`: IA_NA/IA_PD, Rapid Commit, DNS, dynamic addresses.
- [x] `/ipv6 dhcp-server`: stateful IA_NA and stateless Information-Request,
  Rapid Commit, DNS, FQDN, range, T1/T2, status codes, leases, export/import.
- [x] ICMPv6 ping and `check-gateway=ping` for IPv6 routes.
- [x] DNS server over IPv6 UDP/TCP, IPv6 DNS/NTP upstreams (v0.26.0).
- [ ] NPTv6.
- [ ] Editable neighbour discovery entries (static NDP).
- [ ] Per-prefix route preference.
- [ ] Prefix delegation (IA_PD) from `/ipv6 dhcp-server`.
- [x] DHCPv6 lease persistence across reboots (v0.31.0): persisted to
  `etc/routerwr-dhcp6-leases.state` on every change, restored at startup,
  invalid/expired lines ignored, removed server/prefix clears the entries.
- [ ] NAT66 verified with real `ip6tables` legacy backend in QEMU/TAP.

### 2.5 Firewall
- [x] Filter rules persisted and applied via external `iptables` binary
  (input/forward/output, accept/drop/reject, protocol, src/dst, ports,
  in/out-interface, connection-state new/established/related/invalid/
  untracked, src/dst address lists expanded with CIDR intersection, `move`).
- [x] Address lists (`/ip firewall address-list` and IPv6 equivalent).
- [ ] Own firewall backend via netlink/nftables (remove `iptables`/`ip6tables`
  dependency).
- [ ] Raw/prerouting table, mangle, connection tracking helpers (FTP/SIP/PPTP).
- [ ] Layer-7 matching, time-based rules, DNS-based address lists.
- [ ] NAT: redirect, netmap, to-addresses ranges, hairpin/NAT reflection,
  TCP flags, UPnP/NAT-PMP.

### 2.6 NAT (IPv4)
- [x] masquerade (POSTROUTING), src-nat (SNAT), dst-nat (DNAT with
  `to-ports`); matches on addresses, address lists, protocol, dst-port,
  in/out-interface; real kernel NAT modules for Malta.
- [ ] Advanced NAT features listed in 2.5.

### 2.7 DHCP server
- [x] Real UDP 67/68 server: DISCOVER/OFFER, REQUEST/ACK, NAK; pools
  (`/ip pool`), lease-time, dynamic leases, `print`/`detail`/`where`.
- [x] Networks per subnet: gateway, DNS (multiple), domain, NTP server
  (options 3/6/15/42); most specific enabled network wins.
- [x] Static reservations by MAC (manual lease without `expires` → static
  never expires, outside-pool allowed); leases export with `expires=`.
- [x] Custom options `/ip dhcp-server option` (name, code 1..254, literal
  text ≤255 or `0x` hex bytes, comment, disabled) and `/ip dhcp-server option
  sets` (CSV list of existing option names), referenced from `/ip dhcp-server`
  and `/ip dhcp-server network` with `dhcp-option-set=`; emitted after the
  standard options in `dhcp_send_reply` (server set first, then network set,
  deduplicated, standard codes 1/3/6/12/15/28/42/51/53/54/58/59 skipped,
  ≤312 bytes), rename updates references, removal blocked while in use,
  export/import, web tabs.
- [x] DHCP relay `/ip dhcp-relay` (name, interface, dhcp-server IPv4,
  local-address optional, comment, disabled): client→server forwarding
  (giaddr = local-address or interface IPv4, hops+1, UDP 67), server→client
  reply (broadcast if flag 0x8000 or ciaddr 0, else unicast), per-entry
  sockets rebuilt when config/interface address changes, gated by the
  `dhcp-server` feature.
- [x] Lease persistence across reboots / disk storage (v0.31.0): dynamic v4
  leases in `routerwr.conf` (`expires=<epoch>`), DHCPv6 leases in
  `etc/routerwr-dhcp6-leases.state`; verified across a `--service` restart
  (same address/MAC/hostname, DISCOVER keeps the address, Renew keeps the
  DHCPv6 address).
- [ ] Conflict detection (ICMP/ARP probe before offer).
- [ ] Offered/waiting lease states, lease table UI actions beyond remove.
- [ ] Per-server multiple pools / client-class matching / vendor classes.

### 2.8 DHCP client
- [x] Real DISCOVER/OFFER/REQUEST/ACK; applies address, mask, gateway, DNS;
  dynamic routes/DNS marked dynamic (not exported); one client per interface.
- [ ] DHCP option 42 (NTP) negotiation, client identifier/hostname options
  beyond current, route-metric per client.

### 2.9 DNS
- [x] UDP + TCP port 53 on IPv4 and IPv6 (`::`, `IPV6_V6ONLY`), IPv4/IPv6
  upstreams, cache with TTL, `allow-remote-requests` enforced for directly
  connected subnets and loopback.
- [x] Static records: A, AAAA, CNAME, NS, MX, TXT, PTR, SRV; wildcard `*.`,
  ANY returns all, NODATA when name exists without type.
- [ ] DNS over HTTPS / TLS upstream and DNSSEC.
- [ ] Local DNS zones/forwarders per domain, conditional forwarding.

### 2.10 NTP
- [x] SNTP client (UDP 123, IPv4/IPv6 servers), sets system clock, sync state.
- [x] NTPv4 server `/system ntp server` on UDP 123 IPv4+IPv6 (48-byte mode 4
  replies, stratum from synced client or 3 local, refid upstream/`LOCL`, echo
  originate, request counter).
- [ ] NTP authentication (symmetric keys), multicast/broadcast server.

### 2.11 Users / AAA
- [x] `add/set/remove/enable/disable/print`; groups `full`, `read`, `write`;
  iterated SHA-256 (2000 rounds, `p2` salt) with constant-time compare; legacy
  hashes verify and migrate; `read` enforced (web `/api/exec` 403, CLI limited
  to print/monitor/export/ping/info/help/quit, SSH `exec` rejected with
  `permission denied: read-only user` while the SSH shell stays available);
  web login lockout (5 failures → 60 s, HTTP 429 + log); SSH password and
  public key authentication against the same users, disabled users rejected
  (v0.30.0).
- [ ] Argon2/PBKDF2 KDF.
- [ ] Console login lockout.
- [ ] Per-command permissions for `write` group (currently `write` == `full`).
- [ ] RADIUS / TACACS+ client, 802.1X.

### 2.12 System
- [x] Identity, resource, clock, routerboard, logging (rules + actions:
  memory/disk/remote syslog, rotating file, topic matching, prefix),
  backup save/load/list/restore, scheduler (interval, on-event, runs, last run),
  SNMP settings, `/system license` (RSA-2048, levels free/basic/pro, 24 h trial
  then locked, no revocation, free updates), `/system package update`
  (GitHub release check, signed `SHA256SUMS`, `.rw` package validation,
  staging and boot extraction/apply, installing to `/routerwr` on the
  installed x86_64 system), reboot/shutdown/reset-configuration as PID 1,
  `/system web` (HTTPS/TLS, redirect, session timeout, certificate print/add)
  and `/system ssh` (enabled, port, auth methods, authorized keys), both
  applied live (v0.30.0).
- [x] Persistent configuration, users, license and logs on disk (v0.29.0): the
  installer ISO creates a FAT32 partition mounted at `/persist` with bind
  mounts for `/etc`, `/var/log` and `/routerwr`; atomic writers fsync the
  parent directory after rename (`rw_fsync_parent`) and `/system reboot`
  syncs. Verified across a clean `/system reboot` in QEMU BIOS and UEFI
  (identity and new admin password persisted, old empty password rejected).
- [x] Lease and DNS cache persistence (v0.31.0): DHCPv4 dynamic leases in
  `routerwr.conf`, DHCPv6 leases in `etc/routerwr-dhcp6-leases.state`, DNS
  cache in `etc/routerwr-dns-cache.state`; all next to the configuration so
  they land in `/persist/etc` on the installed disk.
- [ ] NAND storage on the ED500.
- [ ] Encrypted/scheduled backups.
- [ ] Certificates management, watchdogs, LCD/LED/fan/PoE (ED500 specific).

### 2.13 Web UI
- [x] WebFig 7.17 visual clone with RouterWR branding, header/sidebar/search,
  pages: Interfaces, Bridge, IP (ARP, Addresses, DHCP Client, DHCP Server with
  DHCP/Networks/Option/Option Sets/Relay/Leases tabs, DNS, Firewall, Pool,
  Routes), IPv6 (Addresses/Routes/Neighbors/ND/DHCP Client/DHCP Server/
  Firewall), System (Backup, Export, Identity, License, Logging, NTP Client,
  NTP Server, Password, Resources, Scheduler, SNMP, SSH, Update, Users, Web),
  Log, Tools (Ping, Traceroute, DNS Lookup, Wake-on-LAN, Netwatch), Quick Set,
  Terminal.
- [x] Security headers (CSP, X-Frame-Options DENY, Referrer-Policy,
  Permissions-Policy, nosniff), same-origin POST check, read-only group,
  default-password warning, ETag/304, keep-alive, per-connection threads,
  light state polling (1 s) and one-request-per-action `exec` with `state`.
- [x] HTTPS / TLS 1.3 (v0.30.0): own pure-C TLS 1.3 server
  (`TLS_AES_128_GCM_SHA256`, X25519 + HelloRetryRequest), self-signed ECDSA
  P-256 certificate generated at start (`etc/routerwr-tls.crt`/`.key`, key
  0600) or replaced on demand, HTTPS on 443 by default, HTTP 80 always on with
  optional 308 redirect, configurable session timeout (`never`/durations),
  System → Web page with certificate details and Regenerate button; verified
  with OpenSSL/curl/paramiko-style clients and headless Chrome.
- [x] Web UI pages for System → SSH (server settings, auth toggles, host key
  status, authorized keys table with New/Enable/Disable/Remove).
- [ ] Authenticated REST CRUD API (only `/api/state`, `/api/exec`,
  `/api/export`), WebSocket live updates, Winbox, mobile-specific layout.
- [ ] User-installable CA-signed certificate upload (currently place
  `etc/routerwr-tls.crt`/`.key` yourself or use the generated self-signed one).

### 2.14 Export / Import / Backup
- [x] Atomic save (temp file, fsync, rename), config as console commands,
  export/import of every subsystem including DHCP options/option sets/relay.
- [x] Backup save/load/list/restore (conf snapshots in `<dir conf>`).
- [x] Dynamic leases (DHCPv4/DHCPv6) and DNS cache persistence across
  restarts (v0.31.0); NTP client sync state is still runtime only.

### 2.15 Monitoring
- [x] Interface traffic counters and rates; log with filters; SNMPv2c
  read-only agent (system + ifTable GET/GETNEXT/GETBULK); Netwatch ICMP
  probes with up/down scripts and counters.
- [ ] SNMP v3, traps, write access, full MIBs.
- [ ] Graphing/statistics, NetFlow/sFlow/IPFIX, email alerts.
- [ ] Torch / live traffic monitor per IP/connection.

### 2.16 Packaging and bootable images
- [x] `.rw` update packages: `RWRW1` ASCII header (`asset`, `version`, `arch`,
  `size`, `sha256`), blank line, raw architecture binary; built by
  `scripts/mkpackage.py`; covered by the signed `SHA256SUMS`; validated on
  download (header, identity, payload size/hash) and re-verified and extracted
  on boot apply. Releases publish only the 7 `.rw` packages + installer ISO +
  `SHA256SUMS` + `SHA256SUMS.sig` (v0.29.0; raw binaries are no longer
  uploaded, they are built in `out/` for the tests).
- [x] x86_64 installer ISO (`routerwr-x86_64.iso`, v0.29.0): Alpine v3.25
  `virt` kernel/initramfs/modloop with network, storage (`sd_mod`, `nvme`,
  `sr_mod`), HID and TUN modules, BusyBox static userland, single GRUB entry
  booting straight into the installer; asks for the target disk (>= 64 MiB)
  and confirmation, writes MBR + GRUB BIOS core, creates a FAT32 partition
  (`ROUTERWR`), copies kernel, installed-system initramfs, RouterWR,
  `BOOTX64.EFI`, grub-pc modules, grub.cfg and a default
  `/etc/routerwr.conf` (identity `RouterWR`, DHCP client on `ether1`). The
  installed system boots from disk in BIOS and UEFI (GRUB timeout 0), mounts
  the partition at `/persist` and bind-mounts `/etc`, `/var/log`, `/routerwr`;
  verified in QEMU BIOS and UEFI across a clean `/system reboot` (web login,
  `/api/state`, DHCP lease, CLI, changed identity and admin password persist,
  old empty password rejected; 28 PASS / 0 FAIL).
- [ ] Bootable images/installers for the other six architectures (x86_64 only).
- [ ] Installed-system upgrade verified on the QEMU installed disk (apply
  target `/routerwr` is implemented; `.rw` apply is tested on MIPS devroot).
- [ ] Pinned SHA-256 checksums for the downloaded Alpine kernel/initramfs files
  (currently fetched over HTTPS from the pinned `v3.25` branch and cached).

## 3. Build and test results (v0.30.0, 2026-12-31)

### Build
- `python3 scripts/mkweb.py` → `src/web_assets.c` regenerated (System → Web
  and System → SSH pages).
- `sh scripts/build.sh`: SUCCESS, 0 errors (only the known static
  `getaddrinfo` MIPS warning): `out/routerwr-host`, `out/routerwr-mips`,
  initramfs images.
- `sh scripts/build-arch.sh`: 7 static binaries + 7 `.rw` packages, 0 warnings
  (`out/routerwr-x86_64.rw` 3 691 152 B, `out/routerwr-mips.rw` 3 710 292 B).
- `sh scripts/mkimage-x86.sh`: `out/routerwr-x86_64.iso` 70 785 024 B (Alpine
  7.3.9-0-virt + modloop modules, installer initramfs 32 211 328 B, system
  initramfs 7 955 619 B, single-entry GRUB ISO, BIOS+UEFI).
- CI release stages only the 7 `.rw` + ISO + `SHA256SUMS` +
  `SHA256SUMS.sig`.

### Tests
- `tests/tls_ssh_selftest.py` (new): **61 PASS / 0 SKIP / 0 FAIL** — CLI
  validation/set/export/import, certificate and host key files 0600, HTTPS
  TLS 1.3 handshake and fingerprint served == CLI, HTTPS login + cookie,
  `/api/state` web/certificate/ssh blocks, 308 redirect on/off, session-timeout
  expiry and never, live certificate regeneration, HTTPS disable/enable live,
  SSH host key, `ssh-keyscan` banner, OpenSSH login with ed25519/ecdsa/rsa
  keys, public-key-auth on/off, disabled key rejected, OpenSSH rekey with
  `RekeyLimit=512` in exec and shell, SSH disable/enable live, paramiko
  password OK/bad, read-only group exec denial, logs.
- Web UI (headless Chrome 1440×900 over HTTPS, CDP): **24 PASS / 0 FAIL** —
  System → Web and System → SSH forms, certificate details, Regenerate,
  invalid port rejection with error toast, New SSH Key form, row
  Disable/Enable/Remove, live on/off of SSH and auth toggles, search, 0
  console errors; screenshots `docs/screenshots/12-system-web.png` and
  `13-system-ssh.png`.
- `tests/test_host.py`: **435 PASS**.
- `tests/image_selftest.py`: **28 PASS / 0 FAIL** (14 BIOS + 14 UEFI: installer
  prompts, disk write + reboot, disk-only boot, web login/state/DHCP lease/CLI,
  identity+password change, clean `/system reboot`, old empty password
  rejected, new password and identity persist, CLI works).
- `tests/dhcp_selftest.py`: **64 / 0**; `tests/dns_selftest.py`: **66 / 0**;
  `tests/ipv6_selftest.py`: **68 / 0 / 1 skipped**;
  `tests/ipv6_phase2_selftest.py`: **131 / 0 / 1 skipped**;
  `tests/snmp_selftest.py`: **15 / 0**; `tests/arch_selftest.py`: **48 / 0**
  (7 binaries via qemu-user); `tools/license.py selftest`: ok.
- `scripts/qemu-demo.py`: **309 PASS / 0 FAIL** (Malta + TAP/socket + multi-WAN,
  including signed package checks and login checks).
- `node --check web/app.js`: OK. New: `tests/wg_selftest.py`: **56 / 0**; headless Chrome WireGuard UI: **14 / 0**.

## 4. Gap table vs MikroTik / OPNsense / OpenWrt

### 4.1 Critical gaps (block production use)

| Capability | MikroTik | OPNsense | OpenWrt | RouterWR v0.32.0 |
|---|---|---|---|---|
| HTTPS / TLS | Yes | Yes | Yes | **[x] Done** (v0.30.0): TLS 1.3 server in pure C, self-signed ECDSA P-256 cert, HTTPS 443 default, redirect from HTTP, session timeout; no CA-signed cert upload UI |
| SSH | Yes | Yes | Yes | **[x] Done** (v0.30.0): SSH-2 server, password + public key (ed25519/ecdsa/rsa), shell + exec, rekey, read-only group; no SFTP/SCP, port forwarding or agent forwarding |
| VPN (WireGuard/IPsec/OVPN/L2TP) | Full | Full | Full | **[~] Partial**: WireGuard done (v0.32.0): real TUN devices, peers with preshared key, allowed-address routes, UDP IPv4/IPv6, Noise_IKpsk2 handshake, keepalive and roaming, tested against the kernel implementation and a Python peer; IPsec/OVPN/L2TP missing |
| Persistent storage (config, leases) | Yes (flash) | Yes (disk) | Yes (overlay) | **[~] Partial**: config/users/license/logs/leases/DNS cache persist on the installer disk (v0.31.0; restart-verified in selftests, QEMU BIOS+UEFI verified for config/users/logs); no NAND/ED500 test |
| Own firewall backend (no iptables) | Yes | Yes (pf) | Yes (nftables) | **[ ] Missing** (external iptables/ip6tables) |
| Dynamic routing (OSPF/BGP/RIP) | Full | Full (FRR) | Partial | **[ ] Missing entirely** |
| IPv6 | Full | Full | Full | **[~] Mostly**: dual-stack, firewall, NAT66, RA+RDNSS/DNSSL, DHCPv6 client/server, IPv6 DNS/NTP; missing NPTv6, editable NDP, IA_PD server, NAT66 hardware verification |
| Stateful firewall / conntrack | Full | Full (pf) | Full (nftables) | **[~] Partial**: conntrack states match works, config helpers/mangle/raw missing |
| NAT advanced (redirect, netmap, helpers, hairpin) | Full | Full | Full | **[~] Partial**: masquerade/src-nat/dst-nat only |
| Wireless | Full | No | Full | **[ ] Missing** (not applicable to ED500) |
| Working persistence + disk images | Yes | Yes | Yes | **[~] Partial**: x86_64 installer ISO (BIOS+UEFI) with persistent FAT32 disk install verified across reboot; leases and DNS cache persisted across restarts (v0.31.0); no images for other architectures |

### 4.2 High-value gaps (expected by users) — done ✅ / partial 🟡 / missing ❌

| Capability | Status in RouterWR v0.32.0 |
|---|---|
| HTTPS / TLS | ✅ TLS 1.3 server in pure C, self-signed ECDSA P-256 cert, HTTPS on 443, optional HTTP→HTTPS 308 redirect, configurable session timeout (v0.30.0) |
| SSH server | ✅ SSH-2, password + public key auth, CLI shell + exec, rekey, host key persistent, read-only group restricted from exec (v0.30.0) |
| WireGuard VPN | ✅ pure-C Noise_IKpsk2 handshake, TUN device, UDP IPv4+IPv6, peers with preshared key/allowed-address/endpoint/keepalive, roaming, kernel routes, CLI + web page; verified against the Linux kernel WireGuard and a Python peer (v0.32.0) |
| SNMP monitoring | ✅ read-only v2c agent (system + ifTable, v0.20.0) |
| NTP server | ✅ NTPv4 UDP 123 IPv4+IPv6, no auth/broadcast (v0.26.0) |
| Scheduler / cron | ✅ `/system scheduler` interval/on-event/runs (v0.19.0) |
| Packages / signed updates | ✅ `.rw` packages per architecture validated and extracted on boot, signed `SHA256SUMS`; releases publish only `.rw` + ISO + manifest (v0.29.0) |
| Bootable image / VM appliance | 🟡 x86_64 installer ISO BIOS+UEFI with persistent disk install (config/users/logs; verified across reboot; leases + DNS cache persisted since v0.31.0); other architectures missing (v0.29.0) |
| Login username handling | ✅ empty username rejected in web and serial console, no `admin` prefill (v0.29.0) |
| Scripting engine | ❌ (only scheduler running CLI lines) |
| Logging: file + remote syslog | ✅ rules/actions, disk file rotation, remote syslog (v0.19.0) |
| Backup: manual / scheduled / encrypted | 🟡 manual save/load/restore; scheduled+encrypted missing |
| Mangle / QoS / queues | ❌ |
| Raw/prerouting table, conntrack helpers | ❌ |
| DHCP relay | ✅ v0.27.0 |
| DHCP option sets / PXE / bootfile | ✅ v0.27.0 (`/ip dhcp-server option`, option sets, `dhcp-option-set=`) |
| DNS static records A/AAAA/CNAME/NS/MX/TXT/PTR/SRV | ✅ v0.22.0/v0.26.0 |
| DNS over HTTPS/TLS, DNSSEC | ❌ |
| DNS allow-remote-requests enforcement | ✅ v0.26.0 |
| IPv6 DNS (UDP/TCP 53 on `::`, IPv6 upstreams) | ✅ v0.26.0 |
| Bridge: STP/RSTP/MSTP, VLAN filtering, hw offload | ❌ |
| VLAN on bridge (802.1Q) | ❌ (physical interface only) |
| Interface bonding / teaming | ❌ |
| QoS / traffic shaping / queues | ❌ |
| UPnP / NAT-PMP | ❌ |
| DDNS (dynamic DNS client) | ❌ |
| Bandwidth test / speed test | ❌ (traceroute, dns-lookup, wol, ping exist) |
| Graphing / statistics | ❌ |
| Email / alerting | ❌ |
| RADIUS / 802.1X / TACACS+ | ❌ |
| Safe mode / undo | ❌ |
| Winbox | ❌ |
| REST API (CRUD) | ❌ (only exec/state/export) |
| WebSocket / live updates | ❌ |
| Auto-refresh in web UI | ✅ light poll every 1 s for header/traffic |
| PBKDF2/Argon2 KDF | 🟡 iterated SHA-256 (2000 rounds, p2 salt) |
| Console brute-force lockout | ❌ (web has 5-failure/60 s lockout) |
| Per-command permissions by group | 🟡 read-only enforced; write == full |
| Security headers / CSRF origin check | ✅ |
| `print where` with and/or expressions | ❌ (single condition) |
| `move` outside firewall | ❌ |
| Lease persistence / offered-waiting states | 🟡 leases persist across restarts ✅ (v0.31.0: DHCPv4 dynamic leases in `routerwr.conf`, DHCPv6 leases in `etc/routerwr-dhcp6-leases.state`, DNS cache in `etc/routerwr-dns-cache.state`); offered/waiting states ❌ |
| DHCP conflict detection | ❌ |
| DHCP client NTP option | ❌ |
| PPPoE client/server | ❌ |

### 4.3 Medium/longer-term gaps

| Capability | Status |
|---|---|
| Hotspot / captive portal | ❌ |
| Web proxy / SOCKS proxy | ❌ |
| IP accounting / torch | ❌ |
| IP settings (TTL, rp-filter, ICMP options) | ❌ |
| Firewall: layer7, time-based rules, DNS address lists | ❌ |
| NTP authentication / broadcast | ❌ |
| NTP multiple servers fallback | 🟡 list of servers, no health selection |
| Certificates management | ❌ |
| IPsec / IKE, WireGuard, OpenVPN, L2TP, PPTP, SSTP | ❌ (WireGuard done in v0.32.0) |
| GRE / IPIP / EoIP / VXLAN tunnels | ❌ |
| VPLS / MPLS | ❌ |
| OSPF / BGP / RIP / BFD / Babel | ❌ |
| Multicast (IGMP/PIM) | ❌ |
| LTE / USB modem, PPPoE | ❌ |
| NetFlow / sFlow / IPFIX | ❌ |
| Watchdog, UPS, LCD/LED/fan/PoE (ED500 specific) | ❌ |
| VRRP / HA | ❌ |
| IPv6 NPTv6, static NDP, per-prefix preference, DHCPv6 IA_PD server | ❌ |
| NAT66 verified on real ip6tables in QEMU | ❌ (skipped on WSL host) |
| ED500 profile in QEMU with `lan1..lan4` | ❌ |
| Real NAND/ED500 persistence test | ❌ (disk persistence verified on the x86_64 installer QEMU disk, BIOS+UEFI) |

### 4.4 What RouterWR does well (competitive advantages)

1. **Single static binary, 7 architectures**, runs as PID 1 or `--service` on
   any Linux; no runtime dependencies beyond optional iptables/ip6tables.
2. **Real kernel networking** (netlink/ioctl/raw sockets), not shell wrappers:
   routes, addresses, DHCP/DHCPv6, DNS, NTP, RA, relay, firewall backend.
3. **Visual fidelity** — WebFig 7.17 clone with RouterWR branding.
4. **Multi-WAN failover** — real, tested with TAP.
5. **Real NAT** (masquerade/src-nat/dst-nat) with port forwarding.
6. **Config as code** — export/import of every subsystem, atomic save,
   backup/restore, scheduler, signed `.rw` updates.
7. **Licensing without revocation**, 24 h trial → locked, levels
   free/basic/pro, offline RSA-2048 verification.
8. **Bootable installer ISO with disk persistence** — BIOS+UEFI x86_64 image
   that installs RouterWR on disk and keeps configuration, users and logs
   (and, since v0.31.0, DHCPv4/DHCPv6 leases and the DNS cache) across
   reboots, verified end-to-end in QEMU (v0.29.0) and by restart selftests.
9. **Self-contained security stack** — TLS 1.3 and an SSH-2 server implemented
   in pure C inside the same static binary (no OpenSSL, no libssh, no
   daemon), configured live from CLI/web and covered by an end-to-end test
   with OpenSSH/paramiko/TLS clients (v0.30.0).
10. **End-to-end tested** — see `docs/TESTING.md` v0.32.0 for real figures.

## 5. Roadmap (ordered priority) — done / pending

### Phase A — production safety (bloqueantes)
- [x] HTTPS/TLS for the web UI (v0.30.0): own pure-C TLS 1.3 server with
  self-signed ECDSA P-256 certificate, HTTPS on 443 by default, optional
  HTTP→HTTPS redirect, configurable session timeout; CA-signed certificate
  upload and HSTS header still pending.
- [x] SSH server (v0.30.0): SSH-2, password + public key authentication,
  full CLI shell + captured `exec`, read-only group restricted from `exec`;
  SFTP/SCP, port forwarding and per-command perms for `write` still pending.
- [x] Persistent storage for config, users, license and logs on disk, tested
  across a clean reboot in QEMU BIOS+UEFI, with an x86_64 installer ISO (v0.29.0).
- [x] Persistent leases + DNS cache on disk (v0.31.0): DHCPv6 leases in
  `etc/routerwr-dhcp6-leases.state`, DNS cache in `etc/routerwr-dns-cache.state`
  (atomic writes, restored at startup, malformed/expired lines ignored),
  DHCPv4 dynamic leases in `routerwr.conf`; verified across restarts.
- [ ] NAND/ED500 storage test.
- [ ] Own firewall backend by netlink (nftables rule set) removing the
  external iptables/ip6tables binary; then add mangle/raw/helpers.
- [ ] Console login lockout; Argon2/PBKDF2 KDF; per-command `write` perms.

### Phase B — connectivity
- [x] WireGuard (v0.32.0): interfaces and peers in the configuration and CLI,
  own Noise_IKpsk2 handshake in pure C, real TUN device, UDP listener on IPv4
  and IPv6, preshared keys, persistent keepalive, endpoint roaming,
  allowed-address routes (IPv4/IPv6) removed with the peer, web page with
  interfaces/peers tabs; verified end to end against the Linux kernel
  WireGuard (both handshake directions, real ping) and an independent Python
  peer.
- [ ] VPN: IPsec/OVPN/L2TP later.
- [ ] PPPoE client/server, DDNS, UPnP/NAT-PMP.
- [ ] Policy routing / alternate tables / ECMP / VRF.

### Phase C — switching & QoS
- [ ] STP/RSTP, VLAN filtering, VLAN on bridge, bonding.
- [ ] Queues (HTB/CAKE), mangle/marks, torch, IP accounting.
- [ ] Dynamic routing (OSPF first, then BGP/RIP), VRRP.

### Phase D — polish
- [ ] DNS DoH/DoT + DNSSEC; NTP auth; SNMP v3/traps; NetFlow/sFlow;
  graphing; email alerts; certificates; RADIUS/802.1X.
- [ ] REST CRUD API, WebSocket live state, Safe Mode/undo, Winbox.
- [ ] IPv6 phase 4: NPTv6, static NDP, IA_PD server, per-prefix preference,
  NAT66 hardware verification.
- [ ] ED500 profile QEMU test with `lan1..lan4`; real NAND persistence test.

### Done in v0.32.0
- [x] WireGuard core (`src/wg.c`/`.h`, new): Noise_IKpsk2
  (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`) initiation (148 B), response
  (92 B), cookie and transport messages on pure-C crypto, MAC1/MAC2, TAI64N
  timestamps with replay rejection, 64-bit anti-replay, rekey 120 s / reject
  180 s / retry 5 s / passive keepalive 10 s, real TUN device
  (`/dev/net/tun`, MTU 1420), UDP listener on IPv4 and IPv6, persistent
  keepalive, endpoint roaming, cryptokey routing by `allowed-address` with
  real kernel routes (IPv4 and IPv6) removed when the peer or interface goes
  away; dedicated poll thread per device.
- [x] Config, CLI and web: `RW_IF_WIREGUARD`, `rw_wg_peer` (up to 16 devices
  and 32 peers each), export/import with `/interface wireguard add ...` and
  `/interface wireguard peers add ...` (defaults omitted), full CLI
  (`print`, `print detail`, `add`, `set`, `remove`, `enable`, `disable`,
  `[find name=...]`, `[find interface=...]`, `[find public-key=...]`) with key
  and address validation and atomic `set`, `/api/state` `wgIfs`/`wgPeers`
  and a WireGuard menu in the web UI (WireGuard/Peers tabs, New forms,
  Enable/Disable/Remove, refresh after changes).
- [x] Tests: `tests/crypto_selftest.c` (KATs for ChaCha20-Poly1305, BLAKE2s,
  SipHash-2-4, X25519); new `tests/wg_selftest.py` **56 PASS / 0 FAIL** (CLI
  and export/import offline, TUN/UDP/addresses, RouterWR-initiated handshake
  with PSK against the kernel WireGuard peer configured via generic netlink +
  real ping 0% loss, kernel-initiated handshake with roaming + ping,
  independent Python peer with PSK and 1 s keepalive + encrypted ICMP echo
  through the TUN, counters, negative handshakes, live print detail/peers/
  export, route removal on peer delete, disable/enable/remove); headless
  Chrome UI test 14 PASS / 0 FAIL, screenshot
  `docs/screenshots/14-wireguard.png`; regression green:
  `tests/test_host.py` 435, `scripts/qemu-demo.py` 309 PASS,
  `tests/dhcp_selftest.py` 69, `tests/dns_selftest.py` 68,
  `tests/ipv6_selftest.py` 68, `tests/ipv6_phase2_selftest.py` 136,
  `tests/tls_ssh_selftest.py` 61, `tests/snmp_selftest.py` 15,
  `tests/arch_selftest.py` 48, `scripts/build.sh` and
  `scripts/build-arch.sh` clean.

### Done in v0.31.0
- [x] DHCPv6 lease persistence (`src/services.c`): `v6_leases_save_locked()`
  writes `etc/routerwr-dhcp6-leases.state` atomically on every lease mutation
  and on cleanup when something changed; `v6_leases_load_locked()` restores
  valid unexpired leases in `services_start()` before the serving threads,
  ignoring corrupt/expired lines.
- [x] DNS cache persistence (`src/services.c`): `dns_cache_load()` restores
  `etc/routerwr-dns-cache.state` at startup; mutations set a dirty flag and
  `state_persist_thread()` writes once after one quiet second through
  `dns_cache_persist_tick()` (coalesces lookup bursts).
- [x] DHCPv4 dynamic lease persistence across restarts covered by tests
  (`routerwr.conf` `expires=`, lease and `/api/state` after restart, same
  address offered).
- [x] Tests: `tests/dhcp_selftest.py` 69 checks, `tests/ipv6_phase2_selftest.py`
  136 checks / 1 skipped, `tests/dns_selftest.py` 68 checks,
  `tests/tls_ssh_selftest.py` 61 PASS (banner version read from `src/util.h`);
  regression `tests/test_host.py` 435, `scripts/qemu-demo.py` 309 PASS,
  `tests/arch_selftest.py` 48, `tests/ipv6_selftest.py` 68,
  `tests/snmp_selftest.py` 15.

### Done in v0.30.0
- [x] Pure-C crypto primitives (`src/crypto.c`: SHA-512, HMAC-SHA256, HKDF,
  AES-128 CTR/GCM, X25519, Ed25519, P-256 ECDSA) and RSA verification
  generalized to 2048–4096 bit keys; no external TLS/SSH/crypto library.
- [x] TLS 1.3 web server (`src/tls.c`, `src/web.c`): `TLS_AES_128_GCM_SHA256`,
  X25519 with HelloRetryRequest, self-signed ECDSA P-256 certificate in
  `etc/routerwr-tls.crt`/`.key` (key 0600), HTTPS on 443 by default (live
  enable/disable and port change), HTTP 80 kept with optional 308 redirect,
  configurable `session-timeout` checked on every request, `/system web
  print|set|certificate print|add`, `/api/state` `web`/`certificate` blocks.
- [x] SSH-2 server (`src/ssh.c`): `SSH-2.0-RouterWR_<ver>`, curve25519-sha256
  KEX, persistent ECDSA P-256 host key, aes128-ctr + hmac-sha2-256, password
  and public key auth (ed25519/ecdsa/rsa), shell + exec, rekey, 8 attempts /
  8 connections / 60 s handshake, read-only group exec denial, live
  enable/disable and port change, `/system ssh print|set|key ...`.
- [x] Web UI pages System → Web and System → SSH (settings, certificate
  details + Regenerate, authorized keys table with New/Enable/Disable/Remove),
  search entries, new screenshots.
- [x] Tests: `tests/tls_ssh_selftest.py` 61 PASS / 0 SKIP / 0 FAIL; Chrome
  headless UI test 24 PASS / 0 FAIL; regression `tests/test_host.py` 435,
  `scripts/qemu-demo.py` 309 PASS, `tests/arch_selftest.py` 48,
  `tests/dhcp_selftest.py` 64, `tests/dns_selftest.py` 66,
  `tests/ipv6_selftest.py` 68, `tests/ipv6_phase2_selftest.py` 131,
  `tests/snmp_selftest.py` 15.

### Done in v0.29.0
- [x] x86_64 installer ISO (BIOS+UEFI, single GRUB entry, BusyBox installer):
  chooses and erases a disk, writes MBR + GRUB BIOS core, creates a FAT32
  `ROUTERWR` partition, copies kernel + system initramfs + RouterWR + UEFI
  `BOOTX64.EFI` + grub-pc + grub.cfg + default config; installed system boots
  from disk with GRUB timeout 0 and mounts the partition at `/persist` with
  bind-mounts for `/etc`, `/var/log`, `/routerwr`.
- [x] Disk persistence fixed and verified across `/system reboot` in QEMU BIOS
  and UEFI: `rw_fsync_parent()` after atomic renames (config, files, packages,
  update binary), `touch`/`ln` in the system initramfs, sync on reboot; new
  password and identity persist, old empty password rejected.
- [x] Empty username rejected on web (`/login?error=1`) and serial console
  (`Login failed, incorrect username or password`); login page no longer
  prefills `admin`.
- [x] `update_boot_apply()` installs to `/routerwr` on the installed x86_64
  system; releases/CI publish only the 7 `.rw` packages + installer ISO +
  `SHA256SUMS` + `SHA256SUMS.sig`.
- [x] Tests: `tests/image_selftest.py` 28 PASS / 0 FAIL (installer + disk boot
  + persistence, BIOS+UEFI), `scripts/qemu-demo.py` 309 PASS / 0 FAIL,
  `tests/test_host.py` 435 PASS, `tests/arch_selftest.py` 48 PASS.

### Done in v0.28.0
- [x] `.rw` update packages for all 7 architectures: `RWRW1` header + payload,
  deterministic `scripts/mkpackage.py`, signed-manifest coverage, header /
  identity / payload hash validation on download, staged `.rw` and verified
  extraction on boot.
- [x] Bootable x86_64 live ISO (Alpine v3.25 virt kernel + modules, BusyBox
  static, GRUB BIOS+UEFI, RouterWR as PID 1, identity + DHCP client on ether1);
  QEMU BIOS and UEFI smoke tests in `tests/image_selftest.py`.
- [x] Release/CI publish 7 raw binaries + 7 `.rw` + `routerwr-x86_64.iso` +
  `SHA256SUMS` + `SHA256SUMS.sig`.
- [x] Tests: `tests/test_host.py` 435 PASS, `tests/image_selftest.py` 8 PASS,
  `scripts/qemu-demo.py` 306 PASS / 0 FAIL, `tests/arch_selftest.py` 48 PASS.

### Done in v0.27.0
- [x] `/ip dhcp-server option`: custom DHCP options (literal or hex), max
  `RW_MAX_DHCP_OPTION` 32.
- [x] `/ip dhcp-server option sets`: named option lists, max 16; rename
  updates references; removal blocked while used by server/network.
- [x] `dhcp-option-set=` on `/ip dhcp-server` and `/ip dhcp-server network`;
  options sent after standard ones, skip standard codes/hostname/disabled/
  duplicates, 312-byte limit.
- [x] `/ip dhcp-relay`: real relay thread forwarding client→server and
  server→client with giaddr selection, hop limit, socket rebuild on config
  changes; licensed `dhcp-server`; CLI/export/import/web/state.
- [x] Tests: new `tests/dhcp_selftest.py` (64 checks, real DHCP/relay in
  network namespaces), `tests/test_host.py` 425 PASS, `scripts/qemu-demo.py`
  +2 web checks, docs updated.

### Done in v0.26.0
- [x] DNS over IPv6 UDP/TCP, IPv6 upstreams, `allow-remote-requests`
  enforced, PTR/SRV records, NTPv4 server IPv4+IPv6.

### Done in v0.25.0
- [x] RDNSS/DNSSL in RA; stateful/stateless DHCPv6 server with leases;
  web IPv6 DHCP Server/Leases pages.

### Remaining IPv6 work (phase 4)
- [ ] NPTv6, static/editable NDP, per-prefix route preference.
- [ ] DHCPv6 server IA_PD delegation.
- [ ] Real NAT66 verification with legacy ip6tables in QEMU/TAP.
