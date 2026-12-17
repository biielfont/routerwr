# RouterWR Changelog

## RouterWR 0.17.0 build (2026-12-17)

RouterWR 0.17.0 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.17.0 (2026-12-17):

*) license - license revocation is removed completely: no /system license revoke command, no revocation tokens, no revoked license state, no revoke lines in the update manifest and no revocation tools or UI; a valid signed license simply stays valid for its hardware until it expires; updates remain free for everyone;
*) web - new login page and RouterWR brand: dark teal grid background, white sign-in card, custom SVG mark, show/hide password button, larger touch-friendly fields and an "Offline licensing / Free updates" footer;
*) web - the interface embeds the Inter variable font (OFL, latin subset) as base64 woff2 in app.css, so typography no longer depends on system or internet fonts and every screen renders the same on any device; the header now shows the RouterWR mark;
*) license - the license state is reloaded into a private copy and swapped under a mutex, so the CLI, web and monitor threads never see a half-verified license (this could briefly make feature checks fail right after a reload);

## RouterWR 0.16.0 build (2026-12-17)

RouterWR 0.16.0 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.16.0 (2026-12-17):

*) branding - the web login page and header now use the RouterWR logo and title instead of MikroTik/RouterOS trademarks, and /export starts with a RouterWR configuration header;
*) security - every web response carries X-Frame-Options DENY, Content-Security-Policy, Referrer-Policy and Permissions-Policy headers; POST requests whose Origin/Referer does not match the router Host are rejected with 403, including /api/exec;
*) security - web login is throttled: 5 failed attempts lock further logins for 60 seconds (HTTP 429 with Retry-After) and failed attempts are written to the system log;
*) security - password hashes use a per-user 48-bit salt (p2 prefix) and a 2000-round SHA-256 chain verified in constant time; legacy 16-hex salted single-hash entries still verify and are upgraded on the next password change;
*) users - read-only users (group=read) are enforced: the web terminal/API refuses commands with 403 and the CLI only allows print, monitor, export, ping, info, help and quit for them;
*) system - an enabled full-access account without a password is reported as defaultPassword in /api/state, shown as a red warning banner with a direct link in the web UI and logged as a warning at boot;

## RouterWR 0.15.0 build (2026-12-17)

RouterWR 0.15.0 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.15.0 (2026-12-17):

*) firewall - filter rules accept connection-state=new,established,related,invalid,untracked (comma separated, normalized to lowercase) and are applied with iptables -m state --state, so "drop NEW but accept ESTABLISHED,RELATED" style rules work on real traffic; shown as a CONNECTION-STATE column in /ip firewall filter print, in print detail, in export and as a Connection State field in the web Filter Rules form;
*) dhcp-server - leases added by hand are now static reservations that never expire: /ip dhcp-server lease add without expires= creates a permanent entry (expires=0 also means never), the server always hands that address out even outside the pool, and DHCP renew/release from the client no longer turns it into a dynamic lease or clears it; a lease with an explicit expires=<unix> keeps the old dynamic behaviour; the lease table shows flag S, status static and expires-after never, and the export omits expires= for static reservations;

## RouterWR 0.14.0 build (2026-12-17)

RouterWR 0.14.0 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.14.0 (2026-12-17):

*) license - redesigned licensing with free/basic/pro levels and explicit feature bundles applied by the backend: free is the base router (interfaces, addresses, routes, IPv6, ARP, ping), basic adds dhcp-server, dns-server, firewall and nat, pro adds bridge, vlan and multiwan; an explicit features list can only add known capabilities on top of the level and legacy update entries are accepted but gate nothing;
*) license - an unlicensed router now starts a full 24-hour trial (all features, tracked in routerwr.trial with clock rollback protection in routerwr.seen) and is locked afterwards: IP forwarding off, every optional feature disabled, firewall and NAT emptied, DHCP/DNS stop answering and check-gateway probes are ignored, while CLI and web stay reachable to import a license; /system license print shows access, effective-level and trial-remaining;
*) update - updates are free for everyone: check-for-updates and install no longer require a license (they work unlicensed or with an expired license) and the update screen shows "Updates: Free for everyone";
*) web - System > License shows access, effective level, trial remaining and effective features;

## RouterWR 0.13.5 build (2026-12-17)

RouterWR 0.13.5 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.13.5 (2026-12-17):

*) license - removed the hw=any wildcard: every license must carry the 16-hex hardware id of one device, and a signed license with any other value is rejected as malformed; tools/license.py no longer generates or accepts wildcard licenses;

## RouterWR 0.13.4 build (2026-12-17)

RouterWR 0.13.4 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.13.4 (2026-12-17):

*) license - the parser copied "<b64 payload>.<b64 signature>" into a 512-byte buffer, so a valid license key longer than about 515 characters (longer holder name, hw id plus features, expiry) was truncated and rejected as invalid-signature or malformed; the buffer now holds the full RW_LICENSE_MAX key and long keys import correctly;
*) web - System > License can load a license from a .lic file with a "Load from file..." picker in addition to pasting the key (the file content is read locally into the key box, then Import works as before);

## RouterWR 0.13.3 build (2026-12-17)

RouterWR 0.13.3 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.13.3 (2026-12-17):

*) web - the status bar Tx/Rx indicator and the interface Tx/Rx columns stayed at 0 bps because the UI only fetched /api/state on load or Refresh; a lightweight poll every 2 s now refreshes the traffic counters and rate cells without re-rendering the page (inputs, forms and terminal keep their state);

## RouterWR 0.13.2 build (2026-12-17)

RouterWR 0.13.2 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.13.2 (2026-12-17):

*) update - check-for-updates could not resolve api.github.com because the initramfs has no /etc/resolv.conf; RouterWR now generates /etc/resolv.conf from /ip dns (static servers plus DHCP-client servers) at boot, on /ip dns set and on every DHCP lease, so BusyBox wget resolves names;
*) update - a 404 from the release feed now explains that the repository may be private or the asset may be missing;
*) tests - host checks for /etc/resolv.conf generation and rewrite when DNS servers change;

## RouterWR 0.13.1 build (2026-12-17)

RouterWR 0.13.1 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.13.1 (2026-12-17):

*) route - config_apply_routes() re-applies every wanted route with CREATE|REPLACE instead of trusting the applied-route cache; routes that the kernel dropped when an address disappeared (for example a DHCP client address renewal or removing a static address) are restored;
*) lab - scripts/qemu-web-live.py configures ether1 as a DHCP client on the QEMU user-mode NIC (internet through the host connection) and pins NIC MACs so the software-id is stable across restarts;

## RouterWR 0.13.0 build (2026-12-17)

RouterWR 0.13.0 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.13.0 (2026-12-17):

*) update - release manifests are signed (SHA256SUMS.sig, RSA-2048) and verified against the update public key embedded in the router before any checksum, install or boot apply; TLS is no longer relied upon;
*) update - boot apply re-verifies the signed manifest and the staged binary hash; edited staged binaries or manifests are not applied;
*) license - update permission re-verifies the license file on disk on every call; clock roll-back protection with routerwr.seen; software-id v2 includes all board MAC addresses;
*) license - tools/license.py accepts dashed hardware ids, generates license ids when omitted, and adds sign-file/verify-file and mkhdr --kind update;
*) build - release builds ignore ROUTERWR_HWID, ROUTERWR_ROOT, update URL/asset/target overrides; enable FORTIFY_SOURCE and stack protector, strip binaries and fail if test key material is present;
*) build - GitHub Actions signs SHA256SUMS with the RW_UPDATE_SIGNING_KEY secret and refuses to publish a release without a signed manifest;

## RouterWR 0.12.0 build (2026-12-16)

RouterWR 0.12.0 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.12.0 (2026-12-16):

*) license - RSA-2048 license keys (RW1.<payload>.<signature>) bound to a hardware-id, with expiry, levels basic/pro and features update, multiwan;
*) license - /system license print, import key=...|file=...|<pos>, remove; web System -> License;
*) license - key persisted in routerwr.lic with atomic install; invalid keys keep the file but grant no features;
*) update - /system package update print, check-for-updates, install; web System -> Update;
*) update - checks GitHub releases, downloads the architecture asset and verifies it against SHA256SUMS;
*) update - staged binary applied on boot (staged-status active), requires a valid license with the update feature;
*) build - RW_RELEASE=1 trusts only the production public key; local/test builds use tests/keys/test-key.json;
*) build - GitHub Actions builds host and mipsbe with the release key, publishes SHA256SUMS and creates releases from tags;

## RouterWR 0.11.0 build (2026-12-16)

RouterWR 0.11.0 build

Architectures: x86, arm64, mipsbe, arm, mmips, smips, ppc (TileGX is not included).
CHR disk images: x86 and arm64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.11.0 (2026-12-16):

*) routing - real IPv4 routing with netlink, dst/prefix, gateway, interface, distance, comment, disabled, check-gateway=ping;
*) routing - blackhole routes, connected routes, DHCP client dynamic routes;
*) routing - multi-WAN failover with automatic switching via check-gateway=ping health monitor;
*) routing - route reconciliation without orphaned routes;
*) nat - real masquerade, src-nat, dst-nat with port forwarding via iptables;
*) firewall - real filtering with iptables backend, address lists with CIDR intersection;
*) dhcp - real DHCP server and client with pools, networks, leases;
*) dns - real DNS server UDP/TCP 53 with forwarding, cache, static A records;
*) ntp - real SNTP client with clock setting;
*) web - WebFig 7.17 visual clone with real backend for all implemented features;
*) console - full RouterOS-style console with menus, print/add/set/remove, export/import;
*) users - SHA-256 password hashing, groups (full/read/write);
*) bridge - software bridge with ports and VLAN;
*) interfaces - ethernet, bridge, VLAN with MTU and admin state;

## RouterWR 0.10.0 build (2026-12-15)

RouterWR 0.10.0 build

What's new in 0.10.0 (2026-12-15):

*) nat - real NAT with masquerade, src-nat, dst-nat (to-ports) via iptables;
*) nat - kernel NAT modules compiled and loaded (nf_conntrack, nf_nat, iptable_nat, xt_nat, xt_MASQUERADE);
*) web - NAT table with 16 columns and 12-field form;
*) web - tested with ping WAN by masquerade and HTTP port forwarding by dst-nat in TAP;

## RouterWR 0.9.0 build (2026-12-14)

RouterWR 0.9.0 build

What's new in 0.9.0 (2026-12-14):

*) web - complete visual rewrite as exact WebFig 7.17 copy with only real functions;
*) web - shell, sidebar, Quick Set, tables, forms, login, terminal;
*) web - uses real WebFig 7.17 CSS, fonts, icons and logo from CHR;

## RouterWR 0.1.0 build (2026-12-14)

RouterWR 0.1.0 build

What's new in 0.1.0 (2026-12-14):

*) core - router runs as PID 1 on Linux MIPS big-endian;
*) console - login, menus, navigation, help, history;
*) interfaces - ethernet, bridge, VLAN;
*) ip - address, route, pool, arp;
*) firewall - filter rules with real iptables backend;
*) users - add, set, remove, enable, disable;
*) system - identity, resource, clock, routerboard, logging, backup;
*) config - atomic save, export, import, replay at boot;
*) web - basic web interface on TCP 80;