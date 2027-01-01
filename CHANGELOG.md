# RouterWR Changelog

## RouterWR 0.32.0 build (2027-01-01)

RouterWR 0.32.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.32.0 (2027-01-01):

*) wireguard - built-in WireGuard VPN in pure C (src/wg.c on top of src/crypto.c, no external dependency): Noise_IKpsk2 (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) handshake with initiation (148 bytes), response (92 bytes), cookie messages and transport packets, MAC1 against the recipient public key, TAI64N timestamps with replay rejection, 64-bit transport anti-replay counter, rekey after 120 s, reject after 180 s, retry every 5 s and passive keepalive every 10 s; real TUN device (/dev/net/tun, MTU 1420, max 15 chars), UDP listener on IPv4 and IPv6 (IPV6_V6ONLY), persistent keepalive, endpoint roaming, and allowed-address routes installed/removed in the main routing table (IPv4 and IPv6) that follow peer and interface changes; up to 16 WireGuard interfaces and 32 peers each;
*) cli - /interface wireguard add/set/remove/enable/disable/print/print detail with name (1-15 chars), listen-port (default 13231), mtu (576-9000, default 1420), private-key (generated when omitted) and comment, and /interface wireguard peers add/set/remove/enable/disable/print/print detail with interface, public-key, preshared-key, allowed-address (CSV of IPv4/IPv6 CIDRs), endpoint-address, endpoint-port, persistent-keepalive, comment and disabled; [find name=wg0] / [find interface=wg0] / [find public-key=<b64>] selectors, 32-byte base64 key validation, atomic set, explicit errors and full export/import (/interface wireguard add ... and /interface wireguard peers add ... omitting default listen-port/mtu and disabled=no);
*) web-ui - new WireGuard menu (after Bridge) with WireGuard and Peers tabs: interfaces table (status, name, listen port, MTU, public key, private key, comment) and peers table (interface, public key, preshared key, allowed address, endpoint, keepalive, last handshake, Rx, Tx, comment), New WireGuard Interface and New WireGuard Peer native forms, Enable/Disable/Remove toolbar and a refresh after changes so the running state appears; /api/state adds wgIfs and wgPeers; /api/state?light=1 unchanged;
*) tests - new tests/wg_selftest.py (56 checks, root, unshare -n): offline CLI/export/import checks, crypto KATs (ChaCha20-Poly1305, BLAKE2s, SipHash, X25519 via tests/crypto_selftest.c), live TUN links with MTU 1420 and addresses, UDP sockets on both listen ports, RouterWR-initiated handshake with PSK against the kernel WireGuard peer configured through generic netlink and real ping with 0% loss, kernel-initiated handshake with endpoint roaming and ping, independent Python peer with PSK and 1 s keepalive receiving keepalives and an encrypted ICMP echo through the RouterWR TUN, state counters, negative handshakes (bad MAC1, unknown static key, replayed timestamp get no response), live print detail/print/export, removing a peer removes its allowed-address route, and disable/enable/remove of wg1; web UI checked with headless Chrome at 1440x900 (14 PASS, no console errors, screenshot docs/screenshots/14-wireguard.png); regression green: tests/test_host.py 435 PASS, scripts/qemu-demo.py 309 PASS, tests/arch_selftest.py 48 PASS, tests/dhcp_selftest.py 69 PASS, tests/dns_selftest.py 68 PASS, tests/ipv6_selftest.py 68 PASS, tests/ipv6_phase2_selftest.py 136 PASS, tests/tls_ssh_selftest.py 61 PASS, tests/snmp_selftest.py 15 PASS, tools/license.py selftest ok;
*) docs - README, CHANGELOG, COMPATIBILITY, ARCHITECTURE, PORTING, GAP_ASSESSMENT, TESTING and AGENTS updated;

## RouterWR 0.31.0 build (2026-12-31)

RouterWR 0.31.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.31.0 (2026-12-31):

*) dhcp6-leases-persistence - bound DHCPv6 leases are now persisted across restarts in etc/routerwr-dhcp6-leases.state next to the configuration (write is atomic: temp file, fsync, rename, fsync parent dir): one line per active lease with interface, server osname, client DUID, IAID, address, hostname, bound and expires; every lease mutation (Solicit with Rapid Commit, Request, Renew/Rebind, Release/Decline) and the thread cleanup (expired lease, removed server, changed prefix) rewrites the file only when something changed; at startup services_start() restores the leases before the serving threads start, validating the hex DUID, IAID, IPv6 address and timestamps and silently dropping malformed or expired lines (logged as "dhcp6: restored N persisted lease(s)" / "ignored N invalid lease state line(s)"); a renewing client keeps its address after a restart;
*) dns-cache-persistence - the DNS cache is now persisted across restarts in etc/routerwr-dns-cache.state (header "# RouterWR DNS cache v1", one entry per cached response with qtype, qclass, ttl, expires, base64 name/data/raw response); every cache mutation marks the cache dirty and the new state_persist_thread() writes the file once after one quiet second so bursts of lookups coalesce into a single atomic write; at startup dns_cache_load() restores unexpired entries and drops malformed/expired ones, so cached names still resolve when the upstream is temporarily unreachable after a restart;
*) dhcp-leases - DHCPv4 dynamic leases already persisted in routerwr.conf (expires=<epoch>, reloaded on import); persistence across a service restart is now covered by tests;
*) tests - tests/dhcp_selftest.py adds 5 checks for dynamic DHCPv4 lease persistence (routerwr.conf line, lease and /api/state after restart, same address offered again) -> 69 checks; tests/ipv6_phase2_selftest.py adds 5 checks for DHCPv6 lease persistence (state file, corrupt/expired lines ignored on reload, lease restored and Renew keeps the address, removing the server clears the file) -> 136 checks / 1 skipped; tests/dns_selftest.py adds 2 checks (cache file written, cached answer served after restart with the upstream down) -> 68 checks; tests/tls_ssh_selftest.py reads the expected SSH banner version from src/util.h instead of hardcoding it; regression green: tests/test_host.py 435 PASS, scripts/qemu-demo.py 309 PASS, tests/arch_selftest.py 48 PASS, tests/ipv6_selftest.py 68 PASS, tests/snmp_selftest.py 15 PASS, tools/license.py selftest ok;
*) docs - README, CHANGELOG, COMPATIBILITY, ARCHITECTURE, GAP_ASSESSMENT, TESTING and AGENTS updated;

## RouterWR 0.30.0 build (2026-12-31)

RouterWR 0.30.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.30.0 (2026-12-31):

*) https - the management web UI now speaks HTTPS with TLS 1.3 using a pure-C TLS 1.3 server (src/tls.c on top of the new src/crypto.c, no OpenSSL or other external dependency): TLS_AES_128_GCM_SHA256, X25519 key exchange with HelloRetryRequest, HKDF-SHA256 key schedule, ECDSA P-256 (ecdsa_secp256r1_sha256) server certificates and Finished/CertificateVerify; the server generates a self-signed ECDSA P-256 certificate and key on first start (etc/routerwr-tls.crt and etc/routerwr-tls.key, key mode 0600) and reuses them across restarts; HTTPS is enabled by default on TCP 443 while plain HTTP stays on TCP 80; /system web set https-enabled=, https-port=, redirect-http= and session-timeout= apply live without a restart; with redirect-http=yes the HTTP port answers 308 to the HTTPS URL; /system web certificate print shows subject, serial, validity, key type and SHA-256 fingerprint and /system web certificate add regenerates the certificate live (the served fingerprint changes immediately);
*) web-session - web sessions now expire according to the configurable session-timeout (never, or seconds/minutes/hours/days such as 5m, 1h, 1d); the expiry is checked on every request so shortening the timeout takes effect immediately;
*) ssh - new SSH-2 server (src/ssh.c, pure C, no external dependency): SSH-2.0-RouterWR_<version> banner, curve25519-sha256 and curve25519-sha256@libssh.org key exchange, persistent ECDSA P-256 host key in etc/routerwr-ssh-host.key (mode 0600), aes128-ctr with hmac-sha2-256 (encrypt-and-MAC), EXT_INFO server-sig-algs, password authentication against the RouterWR users (disabled users rejected) and public key authentication for ssh-ed25519, ecdsa-sha2-nistp256 and ssh-rsa (rsa-sha2-256 signatures), max 8 attempts; session channel with pty-req/env/window-change, interactive shell on the real RouterWR CLI terminal (ANSI/VT100, paste a RW1. license key in the shell to import it) and exec (captured like /api/exec, output up to 32768 bytes); rekeying on KEXINIT; the read group can open a shell but exec is denied with "permission denied: read-only user"; max 8 concurrent connections and 60 s handshake timeout; the server follows /system ssh set enabled=, port=, password-auth= and public-key-auth= live; /system ssh key add/set/remove/print/enable/disable manages authorized keys (type="ssh-rsa" for RSA keys) and persists them in the configuration;
*) cli - new /system web (print, set, certificate print/add) and /system ssh (print, set, key add/set/remove/print/enable/disable) menus with validation, completion and export/import: /system web set https-enabled=yes https-port=443 redirect-http=no session-timeout=1h, /system ssh set enabled=yes port=22 password-auth=yes public-key-auth=yes, /system ssh key add user=admin key="ssh-ed25519 AAAA..." comment=...;
*) web-ui - System > Web page (HTTPS enable, port, redirect HTTP, session timeout, HTTP/HTTPS status, certificate details and Regenerate button) and System > SSH page (enable, port, password/public key auth, status, host key state, authorized keys table with New / Enable / Disable / Remove); both in search, status refreshed without re-rendering the form;
*) crypto - new src/crypto.c (SHA-512, HMAC-SHA256, HKDF, AES-128 CTR/GCM, X25519, Ed25519, P-256 ECDSA sign/verify, constant-time compare) and RSA verification generalized to 2048-4096 bit keys; rw_random_bytes() and base64 helpers in src/util.c;
*) tests - new tests/tls_ssh_selftest.py (61 PASS / 0 SKIP / 0 FAIL): CLI defaults/validation/set/export/import, certificate files mode 0600, HTTPS TLS 1.3 handshake and fingerprint served == CLI, HTTPS login and cookie, /api/state web/certificate/ssh blocks, 308 redirect on/off, session-timeout expiry and never, live certificate regeneration, HTTPS enable/disable live, SSH host key, ssh-keyscan banner, OpenSSH login with ed25519/ecdsa/rsa keys, public-key-auth on/off, disabled key rejected, OpenSSH rekey with RekeyLimit=512 in exec and shell, SSH enable/disable live, paramiko password login and read-only exec denial, log entries; web UI verified in headless Chrome 1440x900 (24 PASS / 0 FAIL, 0 console errors); regression green: tests/test_host.py 435 PASS, scripts/qemu-demo.py 309 PASS, tests/arch_selftest.py 48 PASS, tests/dhcp_selftest.py 64, tests/dns_selftest.py 66, tests/ipv6_selftest.py 68, tests/ipv6_phase2_selftest.py 131, tests/snmp_selftest.py 15, tools/license.py selftest ok;
*) docs - README, CHANGELOG, COMPATIBILITY, ARCHITECTURE, GAP_ASSESSMENT, PORTING, TESTING and AGENTS updated; new screenshots docs/screenshots/12-system-web.png and 13-system-ssh.png;

## RouterWR 0.29.0 build (2026-12-30)

RouterWR 0.29.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.29.0 (2026-12-30):

*) installer-iso - scripts/mkimage-x86.sh now builds an installer ISO instead of a RAM-only live image: it boots straight into a BusyBox installer (single GRUB entry "RouterWR Installer", no serial/debug menu), lists disks of at least 64 MiB, asks for the target disk and confirms erasing it, writes an MBR with the GRUB BIOS core, creates a 0x0c FAT32 partition (label ROUTERWR, 2 MiB BIOS boot gap), copies vmlinuz, the installed-system initramfs, routerwr, the UEFI BOOTX64.EFI, the grub-pc modules and grub.cfg, writes a default /etc/routerwr.conf (identity RouterWR + DHCP client on ether1) and reboots; the installed system has its own initramfs that mounts the persistent partition at /persist and bind-mounts /etc, /var/log and /routerwr, boots from disk with GRUB timeout 0 in BIOS and UEFI, and keeps configuration, users and logs across reboots;
*) persistence - atomic writers (config_save, rw_write_file_atomic, update.c package apply/destination copies) now fsync the parent directory after rename via the new rw_fsync_parent() so directory entries reach the disk and a rename cannot leave a renamed file unlinked after a clean reboot; the installed-system initramfs includes touch and ln, and /system reboot syncs before rebooting; verified across reboot in QEMU BIOS and UEFI (new admin password accepted, old empty password rejected, identity persisted);
*) login-empty-user - the web login page no longer prefills admin and an empty username is rejected everywhere: web POST /login with an empty username redirects to /login?error=1, and the serial console login rejects an empty username with "Login failed, incorrect username or password" without asking for a password (an empty username is no longer treated as admin);
*) releases - GitHub releases now publish only the 7 .rw packages, routerwr-x86_64.iso, SHA256SUMS and SHA256SUMS.sig; the duplicated raw binaries are no longer uploaded (they are still built in out/ for the tests);
*) updater - update_boot_apply() installs to /routerwr on an installed x86_64 system when /routerwr is a regular file on a different device than / (the persistent binary bind-mounted by the system initramfs), instead of logging "no persistent boot target";
*) tests - tests/image_selftest.py rewritten: for BIOS and UEFI it boots the ISO with an empty virtual disk and drives the installer through the QEMU monitor (sendkey), waits for install and reboot, boots the installed disk alone, checks web UI/login/state/DHCP lease/CLI, changes identity and admin password, reboots via /system reboot, boots again and checks the old empty password is rejected, the new password and identity persist and CLI works: 28 PASS / 0 FAIL (14 per firmware). scripts/qemu-demo.py adds 3 checks for the login page and empty username rejection -> 309 PASS / 0 FAIL; tests/test_host.py 435 PASS;
*) build-bios-grub - scripts/mkimage-x86.sh embeds the GRUB BIOS core image into the synthetic MBR gap with a deterministic Python step instead of calling grub-bios-setup, which opens a host block device to guess the root device and therefore fails for unprivileged users such as CI runners (release build step 7); boot.img gets the BPB and partition table of the target disk, kernel sector 1 and the two-NOP drive check, and core.img is written at LBA 1 with its contiguous blocklist (start sector 2, length core sectors minus one, segment 0x820, no Reed-Solomon redundancy, which the boot code skips when the redundancy field is zero); verified by building the ISO as an unprivileged user in an Ubuntu 24.04 chroot and running tests/image_selftest.py (28 PASS / 0 FAIL, BIOS + UEFI);
*) docs - README, CHANGELOG, COMPATIBILITY, ARCHITECTURE, GAP_ASSESSMENT, PORTING, TESTING and AGENTS updated for the installer ISO, disk persistence, release assets and login behaviour;

## RouterWR 0.28.0 build (2026-12-30)

RouterWR 0.28.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.28.0 (2026-12-30):

*) rw-packages - releases now publish a .rw update package for every architecture next to the raw binary; a .rw container is an ASCII header (magic RWRW1, asset, version, arch, size, payload sha256), a blank line and the raw architecture binary as payload, built deterministically by the new scripts/mkpackage.py and covered as a whole by the signed SHA256SUMS;
*) updater - /system package update selects routerwr-<arch>.rw, verifies the signed manifest and the package SHA-256, rejects malformed headers, wrong payload size/hash or asset/version identity mismatches, and stages upgrade/routerwr-<version>.rw; on boot update_boot_apply re-verifies manifest+package hash+identity, extracts the payload, installs the executable and leaves the staged package for audit; raw binaries remain published for manual installs and v0.27 clients;
*) live-iso - new scripts/mkimage-x86.sh builds out/routerwr-x86_64.iso, a bootable live image for PCs and VMs with the Alpine Linux v3.25 virt kernel (7.3.9-0-virt) and its network modules, BusyBox static userland and RouterWR x86_64 as PID 1; preloaded config sets identity RouterWR and adds a DHCP client on ether1; GRUB BIOS+UEFI menu offers VGA/teclado and serial 115200 consoles; the image runs in RAM and configuration changes are lost on reboot (disk persistence is the next roadmap item);
*) ci-release - the workflow installs busybox-static/xorriso/grub/mtools, builds the ISO and publishes 7 raw binaries, 7 .rw packages, routerwr-x86_64.iso, SHA256SUMS and SHA256SUMS.sig in the GitHub release; adds a QEMU x86_64 live ISO smoke test (BIOS and UEFI with OVMF);
*) tests - tests/test_host.py adds .rw package builder checks plus malformed/wrong-identity/non-package rejection and boot extraction checks (435 PASS); tests/image_selftest.py boots the ISO in QEMU BIOS and UEFI and verifies web login, /api/state, DHCP lease on ether1 and CLI via /api/exec; scripts/qemu-demo.py adds malformed .rw package rejection checks; tests/arch_selftest.py expects .rw assets;
*) docs - README, COMPATIBILITY, ARCHITECTURE, GAP_ASSESSMENT, TESTING and AGENTS document the .rw format, ISO artifacts and tests;

## RouterWR 0.27.0 build (2026-12-30)

RouterWR 0.27.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.27.0 (2026-12-30):

*) dhcp-option - new /ip dhcp-server option menu (name, code 1..254, value as literal text up to 255 bytes or 0x hex pairs 1..255, comment, disabled) with add/set/remove/enable/disable/print/print detail/print where/export; renaming an option updates every option set that references it and an option used by a set cannot be removed;
*) dhcp-option-sets - new /ip dhcp-server option sets menu (name, options CSV list of existing option names, comment, disabled); /ip dhcp-server and /ip dhcp-server network accept dhcp-option-set=; the server appends the option set of the server and then the one of the network to Offer and Ack replies after the standard options, skipping standard codes (1,3,6,12,15,28,42,51,53,54,58,59), disabled options and duplicates, up to 312 bytes; renaming updates references, a set used by a server or network cannot be removed, empty options= clears the list and export always writes options="";
*) dhcp-relay - new /ip dhcp-relay menu (name, interface, dhcp-server IPv4, local-address optional IPv4, comment, disabled) with a real relay thread per entry: client->server forwarding with giaddr set to local-address (or the interface IPv4 when empty) and hops incremented up to 16, server->client replies broadcast when the broadcast flag is set or ciaddr is 0 and unicast to ciaddr:68 otherwise; sockets are rebuilt when the configuration or the interface address changes and the service is gated by the dhcp-server feature;
*) cli - two-word menu tokens (option sets) are merged for absolute paths, export/import and autocompletion; print detail of options, option sets and relay includes comment; empty options= on an option set is accepted;
*) web - DHCP Server gains Option, Option Sets and Relay tabs with forms and enable/disable/remove actions, dhcp-option-set field on the DHCP and Networks forms; /api/state adds dhcpOptions, dhcpOptionSets, dhcpRelays and optionSet on servers and networks;
*) tests - new tests/dhcp_selftest.py (64 checks in network namespaces: CLI validation, print/detail, delete protections, export/import, rename and clear, real DHCP Offer/Ack with custom literal/hex options and skipped standard/disabled options, real relay client->server->client with giaddr/hops and local-address fallback, web state/actions) passing 3 consecutive runs; tests/test_host.py 425 PASS; scripts/qemu-demo.py adds web checks for DHCP options, option sets and relay (303 PASS / 0 FAIL);
*) docs - docs/GAP_ASSESSMENT.md rewritten with the real done/not-done state of every subsystem and the ordered roadmap; README, COMPATIBILITY, ARCHITECTURE and TESTING updated;

## RouterWR 0.26.0 build (2026-12-23)

RouterWR 0.26.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.26.0 (2026-12-23):

*) dns-ipv6 - the built-in DNS server listens on IPv6 UDP and TCP port 53 (:: with IPV6_V6ONLY) alongside IPv4, answering static records and cached entries over both families; DNS upstreams (servers=) accept IPv6 addresses and are queried over AF_INET6; /system ntp client servers= accepts IPv6 addresses too;
*) dns-allow-remote-requests - allow-remote-requests is enforced: loopback and clients from directly connected subnets (or the router's own addresses) are always served, while other sources receive REFUSED until allow-remote-requests=yes is configured;
*) dns-static-ptr-srv - /ip dns static adds PTR (reverse name to host name) and SRV (address="<priority> <weight> <port> <target>") record types with validation, print, export/import, web form selector and answers over UDP/TCP IPv4/IPv6 and ANY;
*) ntp-server - new /system ntp server (set/print/enable/disable/export, enabled) starts a real NTPv4 server on UDP 123 for IPv4 and IPv6: mode 3 client requests get 48-byte mode 4 replies with LI=0, stratum from the synced NTP client (or 3 on the local clock), refid from the upstream or LOCAL, echoed originate timestamp and current transmit timestamp; served requests are counted in /api/state;
*) cli - autocompletion for type= in /ip dns static (A, AAAA, CNAME, NS, MX, TXT, PTR, SRV) and for enabled= in /system ntp server; print/export include the new NTP server settings;
*) web - System -> NTP Server page (Enabled, Status, Port, Stratum, Requests Served, Time Source) with the ntp-server-set form; DNS form offers PTR/SRV; NTP Client/Server fields mention IPv6; /api/state ntp gains serverEnabled, serverActive and serverRequests;
*) tests - tests/dns_selftest.py grows from 29 to 66 checks: IPv6 UDP/TCP queries on ::1, a fake IPv6 upstream on 2001:db8:aa::53 with caching, PTR/SRV answers, validation and export/import, allow-remote-requests=no refusing a client in a separate network namespace (veth + ip netns) while loopback is still served, allow-remote-requests=yes answering that client, NTPv4 replies over 127.0.0.1 and ::1 (length/header, stratum 3, echoed originate timestamp, current transmit timestamp, LOCAL refid) and no reply when disabled; tests/test_host.py 386 PASS; scripts/qemu-demo.py adds four web checks for PTR/SRV, allow-remote-requests + IPv6 DNS servers and the NTP server (301 PASS / 0 FAIL);

## RouterWR 0.25.0 build (2026-12-22)

RouterWR 0.25.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.25.0 (2026-12-22):

*) ipv6-nd-dns - /ipv6 nd accepts dns-server= (up to 3 IPv6 resolvers, comma separated) and dns-domain= (search list, dots normalised and "none" clears it); Router Advertisements now carry RFC 8106 RDNSS (option 25) and DNSSL (option 31) records with a lifetime of three RA intervals (capped at 7200 s), wire-format domain labels padded to 8 bytes; stored in config, exported/imported and shown in print detail, print and the web ND page;
*) ipv6-dhcp-server - /ipv6 dhcp-server add/set/remove/enable/disable/print/print detail/print where/export with interface (one server per interface), prefix (must be a /64), range (start-end inside the prefix, default whole prefix), dns-server, lease-time (default 1d), preferred-lifetime (default 12h), rapid-commit, stateless, comment and disabled; validation rejects missing/unknown interfaces, non-/64 prefixes, reversed or off-prefix ranges, non-IPv6 DNS and preferred > lease;
*) ipv6-dhcp-server-daemon - a UDP 547 server per enabled interface (DHCPv6 multicast ff02::1:2, SO_BINDTODEVICE, DUID-LL) handling Solicit, Request, Renew, Rebind, Confirm, Release, Decline and Information-Request; stateful IA_NA leases from the configured range with T1=lease/2 and T2=4*lease/5, Rapid Commit when enabled, Address/NotOnLink/NoAddrsAvail/NoBinding status codes, ClientID/ServerID checks, DNS servers (option 23) and FQDN hostname (option 39), 128 leases kept in memory and expired/offline leases reclaimed; stateless mode answers only Information-Request (no addresses, IA_NA gets NoAddrsAvail); the service is gated by the licensed dhcp-server feature;
*) ipv6-dhcp-server-leases - /ipv6 dhcp-server lease print/print detail/print where (address, DUID, IAID, interface, hostname, expires) and /api/state ipv6DhcpLeases + per-server lease count and configuration (ipv6DhcpServers);
*) web - IP -> IPv6 DHCP Server page with DHCP Server and Leases tabs, add form, enable/disable/remove actions; IPv6 ND page shows and edits DNS Server and DNS Domain; forms and actions wired to the real CLI;
*) tests - tests/ipv6_phase2_selftest.py grows to 131 checks: RDNSS/DNSSL byte-by-byte in the captured Router Advertisement, ND DNS validation/export/import, full DHCPv6 server CLI validation, raw Solicit/Advertise/Request/Reply/Renew/Rebind/Confirm/Release/Decline/Information-Request exchanges against a real client socket on dummy0 (Rapid Commit, stateless mode, NoBinding, NotOnLink, NoAddrsAvail, FQDN, DNS, T1/T2, lease list, expiry, export/import, disable/enable/remove and web state); scripts/qemu-demo.py adds three checks for the web IPv6 ND DNS and IPv6 DHCP server add/export/remove flow (297 PASS / 0 FAIL);

## RouterWR 0.24.0 build (2026-12-21)

RouterWR 0.24.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.24.0 (2026-12-21):

*) ipv6-ping - /ping, /api/exec and Tools -> Ping detect IPv6 hosts (an address containing ':') and send real ICMPv6 Echo Requests with hop-limit reporting; net_ping6 filters incoming raw ICMPv6 packets in a poll loop by type, id, sequence and source address, so multicast listener reports, neighbor discovery and replies from other hosts no longer cause timeouts or false successes;
*) ipv6-check-gateway - /ipv6 route check-gateway=ping probes the router's IPv6 gateways with raw ICMPv6 Echo Requests bound to the resolved interface (multiwan license feature); a route is marked reachable after a reply and unreachable (and withdrawn from the kernel) after two failed probes; the health tick re-applies IPv6 routes after probing and ipv6 route print / web state show reachable;
*) ipv6-nd - /ipv6 nd add/set/remove/enable/disable/print/print detail/print where/export with interface, prefix, ra-interval, ra-lifetime, hop-limit, mtu, managed-address-configuration, other-configuration, reachable-time, retransmit-time, prefix-valid-lifetime, prefix-preferred-lifetime, autonomous, on-link, ra-preference (low/medium/high), comment and disabled; a background thread sends real ICMPv6 Router Advertisements (type 134, hop limit 255, ff02::1) with MTU, Source Link-Layer Address and Prefix Information options, honouring ra-interval and prefix lifetimes; when prefix is empty it advertises the /64 delegated by a bound /ipv6 dhcp-client on the same interface; disabling, changing or removing an entry resets its schedule and logs ipv6/nd events;
*) ipv6-dhcp-client - /ipv6 dhcp-client add/set/remove/enable/disable/print/print detail/print where/export with interface, request=address/prefix/address,prefix, prefix-interface, comment and disabled; a UDP (546/547) DHCPv6 client using DUID-LL, IA_NA and IA_PD, Rapid Commit, Solicit/Advertise/Request/Reply, Server ID, DNS servers (option 23) and status codes; bound leases add dynamic addresses to the kernel (owner dhcp6:<iface>: IA_NA as /128 on the client interface, the delegated prefix as /64 address on the prefix interface) that survive config reconciliation; disabling or removing the client withdraws them; /api/state exposes status, address, prefix, dns and expires;
*) ipv6-nat66 - /ipv6 firewall nat add/set/remove/enable/disable/print/print detail/print where/move/export with chain dstnat/srcnat, action masquerade/src-nat/dst-nat, src-address, dst-address, protocol, dst-port, in-interface, out-interface, to-addresses, comment and disabled; applied to the ip6tables nat table (dstnat to PREROUTING, srcnat to POSTROUTING) gated by the firewall and nat license features, degrading with a logged warning and stored rules when the legacy ip6tables backend or nat table is unavailable;
*) web - IP -> IPv6 ND and IPv6 DHCP Client pages, IPv6 Firewall with Filter Rules / NAT tabs, IPv6 Routes shows Check Gateway and Reachable; forms and actions for nd, dhcp-client and nat66; /api/state adds ipv6Nd, ipv6DhcpClients, ipv6Nats and checkGateway/reachable in ipv6Routes;
*) traceroute - /tool traceroute now sends UDP probes and reads ICMP errors through the socket error queue (IP_RECVERR) instead of a raw ICMP socket, so it works for unprivileged users (no root/CAP_NET_RAW required, e.g. in CI or --service installs); same output (per-hop address, loss, sent, average latency and reached status) and clean error reporting;
*) paths - rw_path() now resolves to absolute paths (/etc/routerwr.conf, /var/log/routerwr.log, /tmp, /etc/resolv.conf) when no ROUTERWR_ROOT sandbox is set; release binaries started outside / previously wrote config, trial, log and update state relative to the current directory (e.g. ./etc/routerwr.conf). Also arch_selftest.py skips the on-disk config read-back and the fake update feed when run against release binaries (which intentionally ignore ROUTERWR_ROOT and ROUTERWR_UPDATE_URL) and the CI smoke test rebuilds with the test key before running it;
*) release - the GitHub release publishes routerwr-mips again together with x86_64, arm64, armhf, i686, riscv64 and powerpc, plus SHA256SUMS and SHA256SUMS.sig (the CI dist step had been deleting out/routerwr-mips before copying the binaries);
*) tests - new tests/ipv6_phase2_selftest.py runs in a private network namespace (unshare -n) with dummy0 (ether1), a veth pair eth0/peer0 (ether2) and a fake on-link gateway responder; 74 checks: CLI validation rejections, IPv6 ping (::1 and a local global address), CRUD/print/export/import for nd, dhcp-client, nat66 and check-gateway routes, real Router Advertisement frames captured with AF_PACKET (IPv6 header, checksum, hop limit, M/O flags, preference, lifetimes, MTU, SLLA, PIO, repeat interval), a fake DHCPv6 server (IA_NA, IA_PD, DNS) checking Solicit/Request contents and that the kernel gets the dynamic addresses, check-gateway=ping with one reachable and one unreachable gateway (active/installed vs inactive/absent), NAT66 ip6tables rules when a legacy backend exists (skipped otherwise), /api/state and /api/exec for the new pages, and address withdrawal when the client is disabled; scripts/qemu-demo.py adds web IPv6 phase 2 add/export/remove checks;

## RouterWR 0.23.0 build (2026-12-21)

RouterWR 0.23.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.23.0 (2026-12-21):

*) ipv6 - real IPv6 dual-stack: /ipv6 address and /ipv6 route configure real kernel addresses and routes through netlink AF_INET6 (RTM_NEWADDR/DELADDR, RTM_NEWROUTE/DELROUTE), with add/set/remove/enable/disable/print/print detail/print where/export/import; addresses validate as IPv6 CIDR, gateways as IPv6, duplicates are rejected, set validates the whole change before writing and rolls back on error, and continuity between CLI invocations is stateless (config_apply_ipv6() reads the live kernel tables and reconciles addresses and static routes, so removing or disabling an entry withdraws it from the kernel on the next pass);
*) ipv6-forwarding - IPv6 forwarding is enabled while IPv6 addresses are configured and the router is not locked by licensing (and turned off when the last configured address goes away or the trial expires); IPv6 route print shows active/inactive per route;
*) ipv6-ndp - /ipv6 neighbor print lists the kernel NDP cache (address, MAC, state, interface) read-only via RTM_GETNEIGH AF_INET6;
*) ipv6-firewall - /ipv6 firewall filter add/set/remove/enable/disable/print/print detail/print where/move/export with chain input/forward/output, action accept/drop/reject, IPv6 CIDR src-address/dst-address, protocol tcp/udp/icmpv6/any, dst-port for tcp/udp, in/out-interface, connection-state and comment; applied with ip6tables (the same multi-call iptables binary invoked as ip6tables via rw_run_path), gated by the firewall license feature; on hosts without a working legacy ip6tables backend a warning is logged once and the rules stay saved;
*) web - IP menu adds IPv6 Addresses, Routes, Neighbors and Firewall pages with the native WebFig style, add/edit/remove/enable/disable/move and forms; /api/state gains ipv6Filters and ipv6Neighbors and ipv6Routes entries carry active;
*) tests - new tests/ipv6_selftest.py runs inside a private network namespace (unshare -n) with a dummy interface driven through ether1, checks 68 items: CLI validation rejections, real kernel addresses/routes via netlink (ip -6), print/detail/where, disable/enable reconciliation, set rollback, IPv6 firewall rules and move, export/import round trip, live NDP neighbors, --service startup with web login and /api/state contents, /api/exec add/remove reflected in the kernel, IPv6 forwarding on/off, and ip6tables contents when a legacy backend exists (skipped otherwise); scripts/qemu-demo.py adds web IPv6 add/export/remove checks;

## RouterWR 0.22.0 build (2026-12-21)

RouterWR 0.22.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.22.0 (2026-12-21):

*) dns-static - /ip dns static now supports A, AAAA, CNAME, NS, MX and TXT records and answers them for real on UDP and TCP (previously only A was answered and AAAA was accepted but ignored): AAAA returns the 16-byte IPv6 address, CNAME (also returned for A/AAAA queries so clients follow the alias) and NS return encoded target names, MX takes address="<preference> <host>" and returns the 2-byte preference plus host, TXT returns length-prefixed strings up to 127 characters; ANY returns every matching record, a name that exists without the requested type returns NOERROR with zero answers (NODATA), wildcards *.name apply to every type; the record value buffer grows to 128 characters;
*) dns-static-cli - /ip dns static add/set validate the type (lower-case accepted, error "unsupported DNS record type" for anything else) and the value per type (IPv4 for A, IPv6 for AAAA, host name for CNAME/NS, "<preference> <host>" up to 65535 for MX, text for TXT) with explicit failure messages; set validates type and address together and leaves the record untouched on error; duplicates are detected per name+type+value; print shows the real type and print detail/where include type, address, ttl, disabled and comment; export writes type= for every non-A record, escapes quotes/backslashes in the value and import round-trips values with spaces and quoted text;
*) web - IP -> DNS -> Static shows the real record type, the "New Static DNS Entry" form has a Type selector (A, AAAA, CNAME, NS, MX, TXT) and /api/state dnsStatic entries include type;
*) tests - new tests/dns_selftest.py runs the real service inside an isolated network namespace (unshare -n) and checks 29 items: CLI validation rejections for every type, duplicate detection, print/detail/export, export/import round trip with spaces and escaped quotes, and live UDP 53 answers for A, AAAA, ANY, NODATA, CNAME (on CNAME and A queries, lower-case type), MX, TXT (including quotes), NS, wildcard and query-id echo; scripts/qemu-demo.py adds checks for mixed record types in the console and AAAA add/remove over the web API;

## RouterWR 0.21.0 build (2026-12-20)

RouterWR 0.21.0 build

Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, powerpc (all static).

What's new in 0.21.0 (2026-12-20):

*) platform - the same code now builds for seven architectures with scripts/build-arch.sh: routerwr-x86_64, routerwr-mips (big-endian static), routerwr-arm64, routerwr-armhf, routerwr-i686, routerwr-riscv64 and routerwr-powerpc; missing toolchains are skipped with a notice, RW_RELEASE=1 strips the binaries and rejects any test-key material, and the CI builds and publishes all of them plus the SHA256SUMS manifest;
*) service mode - new --service flag runs RouterWR as a full router on a normal Linux boot (systemd, OpenRC, container, VM) instead of requiring PID 1: firewall, interfaces, routes, license enforcement, DHCP, DNS, NTP, scheduler, netwatch, SNMP and the web UI all start in the background; --web-port PORT and --web-bind ADDR set the management UI socket (default TCP 80 on all addresses); scripts/install.sh picks the binary for the running architecture and installs it as /usr/sbin/routerwr with a systemd unit (scripts/routerwr.service) or OpenRC service, with --uninstall and --port/--web-bind options;
*) updates - update_asset_name() selects the matching release asset for aarch64/arm64, armv7l/arm, i386..i686, riscv64 and ppc/powerpc in addition to mips and x86_64, so check-for-updates and install work on every published architecture;
*) tests - tests/arch_selftest.py runs every built binary through QEMU user-mode emulation and checks --version, architecture-name and board-name, config save/export, error exit codes, --web-port validation, --service in --help and that each architecture's update check picks the right asset (48 checks); the CI runs it after the release build;

## RouterWR 0.20.0 build (2026-12-18)

RouterWR 0.20.0 build

Architectures: mipsbe (static), x86_64.

What's new in 0.20.0 (2026-12-18):

*) snmp - read-only SNMPv2c agent on UDP (disabled by default, port 161, community public, contact and location configurable with /snmp set enabled= port= community= contact= location= and /snmp print); a dedicated thread answers GET, GETNEXT and GETBULK over a basic MIB-II (system: sysDescr, sysObjectID, sysUpTime, sysContact, sysName, sysLocation, sysServices; interfaces: ifIndex, ifDescr, ifType, ifMtu, ifSpeed, ifPhysAddress, ifAdminStatus, ifOperStatus, ifInOctets, ifOutOctets with real kernel counters); wrong community is ignored, unknown objects return noSuchObject, SET is refused with notWritable, SNMPv1 is ignored; web page System -> SNMP and /api/state snmp;
*) netwatch - /tool netwatch add/set/remove/enable/disable/print with host (IPv4 or hostname), interval (compound 1s..1d, default 30s), up-script, down-script, comment and disabled; a background thread probes each host with ICMP when due and records status up/down/unknown, since, checks, up and down counters and last-check; up-script/down-script run once on every state change, transitions are logged in the netwatch topic; web page Tools -> Netwatch with New, Enable, Disable, Remove and /api/state netwatch; the table refreshes live while the page is open, keeping the selection;

## RouterWR 0.19.0 build (2026-12-18)

RouterWR 0.19.0 build

Architectures: mipsbe (static), x86_64.

What's new in 0.19.0 (2026-12-18):

*) logging - configurable logging with /system logging rules (topics -> action, optional prefix, comment, disabled) and /system logging action (memory, disk, remote syslog over UDP RFC 3164 with remote-address=IP[:port] and syslog-facility=kern,user,daemon,local0..local7); topics match all, info, warning, error or a topic name; the log file rotates to .old at 256 KiB; the default configuration keeps the previous behaviour (info,warning,error to memory and disk); full CLI (add/set/remove/enable/disable/print/print detail/print where/export/import) and web page System -> Logging (Rules and Actions tabs);
*) backup - /system backup save, load, remove and print store real configuration snapshots as routerwr-<name>.conf next to the configuration and listed with size and creation time; load replays the snapshot live (tearing down and rebuilding addresses, bridge ports, bridges and VLANs, then firewall, routes, DNS resolver and license state) and reports rejected lines; web page System -> Backup with New, Remove and a Restore button per backup;
*) scheduler - /system scheduler add/set/remove/enable/disable/print with compound intervals (1m30s, 1d2h, w), on-event commands run in the background every second, run counter, last run and next run times, export/import and web page System -> Scheduler;
*) web - System menu adds Backup, Logging and Scheduler pages in the native WebFig style, /api/state includes logging (rules, actions, log file size and rotation size), scheduler (with nextIn/runs/lastRun) and backups; logging actions only show a syslog facility and remote address when their target is remote;

## RouterWR 0.18.0 build (2026-12-18)

RouterWR 0.18.0 build

Architectures: mipsbe (static), x86_64.
Workflow run: https://github.com/biielfont/routerwr/actions

What's new in 0.18.0 (2026-12-18):

*) web - the interface follows the MikroTik WebFig layout with RouterWR branding in a sober dark purple palette (#382057 / #291542 / #523678), a large bold router identity in the header, the hexagonal R mark and an Inter wordmark while the ANSI terminal colours are kept;
*) terminal - a real interactive ANSI terminal engine in C (src/cli.c, exposed at /api/term) shared by the serial console and the web Terminal: VT100/ANSI parser, cursor movement, colours, scrollback, line editing, history, Tab completion and F1 help;
*) license - paste a license key (RW1...) directly into the Terminal and it is installed immediately without pressing Enter or typing a command (quotes and stray spaces are tolerated); the web License page only keeps "Load from file..." + Import;
*) tools - new /tool commands with CLI, web pages and search: traceroute (ICMP/UDP path trace with per-hop loss and latency), dns-lookup (A, AAAA, CNAME, MX, NS, PTR, SRV, TXT against the configured servers or an explicit server) and wol (Wake-on-LAN magic packet, optional interface and broadcast address);
*) performance - the web server now uses one thread per connection (up to 16, keep-alive HTTP/1.1 with 20 s idle timeout), so a slow ping/traceroute/DNS never blocks the UI; network diagnostics run without the global configuration lock; state-changing actions take one round-trip (/api/exec state=1 returns the fresh state with the result); the traffic poll asks only for interface counters (/api/state?light=1, about 420 bytes instead of 5.7 KB) and refreshes once per second; app.css/app.js are revalidated with ETag/304; the light state reads counters with a single ioctl and two sysfs reads per interface;
*) web - Tools menu adds Traceroute, DNS Lookup and Wake-on-LAN pages with Finished/Sent status badges and monospace output; the Content-Security-Policy now allows the embedded data: font (font-src 'self' data:) so the Inter font loads without console errors;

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