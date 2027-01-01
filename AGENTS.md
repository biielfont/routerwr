# RouterWR — estado vivo

> Lee este archivo al empezar. El proyecto RouterOS del ED500 vive en
> `../routeros-port` y **no se toca desde aquí**.

## Estado

- **v0.32.0 — WireGuard** (terminada con pruebas en verde; commit/tag/release al cerrar): implementación propia en C puro (`src/wg.c`/`src/wg.h`, nuevo) usando `src/crypto.c` (X25519, ChaCha20-Poly1305, BLAKE2s): Noise_IKpsk2 (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, `WireGuard v1 zx2c4 Jason@zx2c4.com`), iniciación 148 B, respuesta 92 B, cookie 64 B (MAC2 con ceros), transporte con cabecera 16 B (nonce = 4 ceros + contador LE64), MAC1 verificado siempre con `d->pub` (nuestra clave pública), TAI64N con rechazo de timestamps repetidos, anti-replay de 64 bits, `WG_INIT_RATE`, rekey 120 s / reject 180 s / retry 5 s / keepalive pasivo 10 s; `wg_dev_open()` abre `/dev/net/tun` (`IFF_TUN|IFF_NO_PI`, MTU 1420, sin `rw_hw_allowed()`; inactivo si no aplica), `wg_bind_udp()` IPv4+IPv6 (`IPV6_V6ONLY`), hilo `wg_thread()` con `poll()` TUN+UDP4+UDP6 (20 ms), `wg_tun_in()` con cryptokey routing, keepalive persistente, roaming de endpoint, `wg_sync()`/`wg_peers_sync()` reconcilian config (preservan sesión si pubkey+PSK no cambian; las rutas solo se tocan si cambian `enabled`/`allowed-address`), `wg_apply_routes()` instala rutas `allowed-address` IPv4/IPv6 (`net_route_add`/`net_route6_add`/del, métrica 0), `wg_publish()` refleja `wg_active`/`wg_public`/contadores; los timers reciben un `now` re-leído tras procesar los paquetes (evita el underflow `now - created_ms` en uint64 que expulsaba claves recién instaladas). **Config** `src/config.h`/`.c`: `RW_IF_WIREGUARD` al final del enum, `rw_iface.listen_port`/`private_key`/`comment`/`wg_public`/`wg_active`, struct `rw_wg_peer` (`interface`, `public_key`, `preshared_key`, `allowed_address`, `endpoint_address`, `endpoint_port`, `persistent_keepalive`, `comment`, `disabled`), `wg_peers[RW_MAX_WG_PEER 32]`, `WG_MAX_DEV 16`/`WG_MAX_PEER 32`/`WG_MAX_CIDR 16`, defaults 13231/1420, export/import `/interface wireguard add ...` (omite `listen-port` si 13231, `mtu` si 1420 y `disabled=no`) y `/interface wireguard peers add ...` (interface, public-key, preshared-key, allowed-address, endpoint-address/port, persistent-keepalive, disabled, comment); `config_apply_routes`/`config_bringup` saltan ifaces WG. **CLI** `src/cli.c`/`cli_internal.h`/`commands.c`: `M_IF_WIREGUARD`/`M_IF_WIREGUARD_PEER`, `[find name=...]` (iface), `[find interface=...]`/`[find public-key=<b64>]` (peer) vía `resolve_find`, `print`/`print detail`/`add`/`set`/`remove`/`enable`/`disable`, nombres 1-15, clave base64 de 32 B validada (`public-key is required and must be a valid 32-byte base64 key`), `name is required and must have 1-15 characters`, `interface %s already exists`, `cannot rename a WireGuard interface; remove and re-add`, `bad allowed-address: %s`, `endpoint-port requires endpoint-address`, `bad persistent-keepalive: %s`, `set` atómico, claves generadas con `rw_random_bytes()` si faltan. **Servicios** `src/services.c`: `wg_thread_start()` en `services_start()`. **Web** `src/web.c`: `state_wg()` → `wgIfs` (`i`,`name`,`listenPort`,`mtu`,`privateKey`,`publicKey`,`comment`,`disabled`,`active`) y `wgPeers` (`i`,`interface`,`publicKey`,`presharedKey`,`allowedAddress`,`endpointAddress`,`endpointPort`,`persistentKeepalive`,`currentEndpoint`,`lastHandshake`,`rxBytes`,`txBytes`,`comment`,`disabled`); `web/app.js`: menú WireGuard tras Bridge, `renderWg` (pestañas WireGuard/Peers, `wgEndpointText`/`wgHandshakeText`/`fmtBytes`), formularios `wireguard`/`wg-peer`, acciones `wireguard-add`/`wg-peer-add`, Enable/Disable/Remove de la toolbar, búsqueda, y en `exec()` un `load()` extra a los 500 ms si la página es WireGuard (los dispositivos los abre/cierra el hilo en segundo plano); `web_assets.c` regenerado (1639276 B). **Versión** `RW_VERSION` → `0.32.0` (fecha 2027-01-01). **Pruebas**: `tests/crypto_selftest.c` nuevo (KATs ChaCha20-Poly1305, BLAKE2s, SipHash-2-4, X25519; ALL OK); `tests/wg_selftest.py` nuevo **56 PASS / 0 SKIP / 0 FAIL** en `unshare -n` (CLI/export/import offline; KATs; TUN `wg0`/`wg1` MTU 1420, direcciones y UDP 13231/13232; peer de kernel por generic netlink (`--nl-config`/`--nl-get`, `listen_port` `<H`, `endpoint` family `<H` + port `>H`, `allowedips` anidado) con PSK → handshake iniciado por RouterWR y ping a 10.9.0.2 con 0 % loss; `wg1` sin PSK → handshake iniciado por el kernel con roaming y ping a 10.10.0.1; peer Python independiente `PyWgInitiator` con PSK y keepalive 1 s → keepalives y eco ICMP cifrado por el TUN; contadores en `/api/state`; negativos MAC1/clave desconocida/timestamp repetido sin respuesta; logs; `print detail`/peers/export en vivo; borrar peer retira la ruta; disable/enable/remove de `wg1`); UI web Chrome headless 1440×900 **14 PASS / 0 FAIL** (captura `docs/screenshots/14-wireguard.png`, 0 errores de consola). Regresión: `tests/test_host.py` **435 PASS**, `scripts/qemu-demo.py` **309 PASS / 0 FAIL**, `tests/dhcp_selftest.py` 69/0, `tests/dns_selftest.py` 68/0, `tests/ipv6_selftest.py` 68/0/1, `tests/ipv6_phase2_selftest.py` 136/0/1, `tests/tls_ssh_selftest.py` 61/0, `tests/snmp_selftest.py` 15/0, `tests/arch_selftest.py` 48/0, `sh scripts/build.sh` rc=0 (solo aviso conocido `getaddrinfo` MIPS), `sh scripts/build-arch.sh` rc=0, `tools/license.py selftest` ok, `node --check web/app.js` OK. Detalle en `docs/TESTING.md` ("v0.32.0"). WireGuard no tiene gate de licencia (como SSH/HTTPS/SNMP/NTP).
- **v0.31.0 — Persistencia de leases DHCP/DHCPv6 y caché DNS** (local, pendiente de commit/tag/release): `src/services.c` añade el bloque "Dynamic state persistence" con `state_file_path()` (directorio de `board_config_path()`: `etc/` junto a la configuración o `ROUTERWR_ROOT/etc` en test) y `hex_nibble()`/`hex_decode()`/`parse_long_strict()`/`parse_u32_strict()`. **DHCPv6**: `v6_leases_save_locked()` escribe atómicamente (`rw_write_file_atomic`, temporal+`fsync`+`rename`+`rw_fsync_parent`) `etc/routerwr-dhcp6-leases.state` (cabecera `# RouterWR DHCPv6 leases v1`, una línea `lease iface= osname= duid=<hex> iaid= address= hostname= bound= expires=` por lease no caducado) bajo `config_lock()` tras cada mutación de `g_v6_leases` (Solicit rapid-commit, Request, Renew/Rebind, Release/Decline) y en la limpieza de `dhcp6_server_thread()` (caducado, servidor borrado, prefijo cambiado) solo si cambió algo; `v6_leases_load_locked()` se ejecuta en `services_start()` antes de lanzar los hilos, valida DUID/IAID/IPv6/fechas, ignora líneas corruptas o caducadas y logea `dhcp6: restored N persisted lease(s) from ...` / `ignored N invalid lease state line(s)`. **DNS**: `dns_cache_load()` restaura `etc/routerwr-dns-cache.state` (`entry qtype= qclass= ttl= expires= name=<b64> data=<b64> resp=<b64>` con `rw_b64_encode()`/`rw_b64_decode()`, descartando caducadas/malformadas, log `dns: restored N cached entries` / `ignored N invalid cache state line(s)`); cada mutación de caché (`cache_store`, `cache_remove_oldest`, purga de caducados) marca `g_dns_cache_dirty` (0 limpio, 1 cambiado, 2 cambiado y un tick en silencio) y el nuevo hilo `state_persist_thread()` (cada 1 s, lanzado en `services_start()`) llama a `dns_cache_persist_tick()`, que escribe una sola vez tras un segundo sin cambios (agrupa ráfagas). **DHCPv4**: ya persistía en `etc/routerwr.conf` (`config_save()` en `lease_commit`/`lease_release`, líneas `/ip dhcp-server lease add ... expires=<epoch>`), ahora verificado. **Versión**: `RW_VERSION` → `0.31.0` (fecha 2026-12-31). **Pruebas**: `tests/dhcp_selftest.py` **69 checks / 0 failed** (+5: línea en `routerwr.conf` con `expires=`/hostname, lease y `/api/state` tras reinicio `--service` en `bound`/`dynamic=yes`, DISCOVER con misma IP/MAC recibe la misma dirección); `tests/ipv6_phase2_selftest.py` **136 checks / 0 failed / 1 skipped** (+5: fichero de leases con address/duid/iaid/`hostname=-`, línea corrupta y caducada añadidas e ignoradas al reiniciar, solo se restaura el lease válido con `expires` futuro, RENEW tras reinicio conserva la dirección, borrar el servidor DHCPv6 deja el fichero sin leases; además `capture_ra()` señala con `cap_ready` cuando el socket AF_PACKET está ligado y la prueba espera ese evento en vez de `time.sleep(0.1)`, evitando perder la RA inmediata bajo carga); `tests/dns_selftest.py` **68 checks / 0 failed** (+2: fichero de caché con `entry ... expires=`, `upstream.lan` respondido desde la caché persistida tras reiniciar con el upstream falso cerrado); `tests/tls_ssh_selftest.py` **61 PASS / 0 SKIP / 0 FAIL** (el banner esperado de `ssh-keyscan` se lee de `src/util.h` en vez de fijar `0.30.0`). Regresión: `sh scripts/build.sh` rc=0 (solo warning conocido `getaddrinfo` MIPS), `sh scripts/build-arch.sh` rc=0 (7 binarios + 7 `.rw`), `tests/test_host.py` **435 PASS**, `tests/snmp_selftest.py` 15/0, `tests/ipv6_selftest.py` 68/0/1, `tests/arch_selftest.py` 48/0, `scripts/qemu-demo.py` **309 PASS / 0 FAIL**, `tools/license.py selftest` ok, `node --check web/app.js` OK; sin cambios en `web/`. Detalle en `docs/TESTING.md` ("v0.31.0").
- **v0.30.0 — HTTPS/TLS en la web y servidor SSH** (terminada con pruebas en verde; commit/tag/release al cerrar): criptografía propia en C puro sin dependencias: `src/crypto.c`/`.h` (SHA-512, HMAC-SHA256, HKDF, AES-128 CTR/GCM, X25519, Ed25519, P-256 ECDSA sign/verify, `rw_ct_equal`), `src/tls.c`/`.h` (TLS 1.3 cliente/servidor completo con HRR, certificado autofirmado ECDSA P-256, PEM), `src/rsa.c`/`.h` generalizado a RSA 2048–4096; `src/util.c`/`.h` añaden `rw_random_bytes()` y base64. **Web HTTPS**: `src/web.c` añade estado TLS thread-local, `web_conn_serve(fd,use_tls)`, `web_https_thread` supervisora que sigue en caliente `config.web.https_enabled/https_port` y genera/reutiliza el certificado en `etc/routerwr-tls.crt`/`.key` (clave 0600, log `generated self-signed ECDSA P-256 TLS certificate` / `regenerated self-signed TLS certificate`), HTTP 80 siempre activo, redirect 308 HTTP→HTTPS si `redirect-http=yes`, TTL de sesión configurable (`session-timeout`, `never` o `Ns/Nm/Nh/Nd`, expiración evaluada en cada `session_check`). **SSH** `src/ssh.c`/`.h`: servidor SSH-2 propio (`SSH-2.0-RouterWR_<ver>`) con KEX `curve25519-sha256[@libssh.org]`, host key `ecdsa-sha2-nistp256` persistente en `etc/routerwr-ssh-host.key` (hex 64, 0600), `aes128-ctr` + `hmac-sha2-256`, EXT_INFO `server-sig-algs`, userauth `password` (`config_check_password` + usuario no disabled) y `publickey` (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa` con firma `rsa-sha2-256`), máx. 8 intentos, canal `session` (`pty-req`/`env`/`window-change`, `shell` con `cli_term_create`+`cli_io_lock`, `exec` con memfd 32768 B), rekey por KEXINIT, `exec` rechazado al grupo `read` (`permission denied: read-only user`), hilo `ssh_thread` que sigue `config.ssh.enabled/port` en caliente, `g_cfg.ssh.active/host_key_ready`, máx. 8 conexiones, timeout de handshake 60 s, `ssh_start()` en `services_start()`. **Config** `src/config.h`/`.c`: structs `rw_web` (`https_enabled=1`, `https_port` 443, `redirect_http=0`, `session_timeout` 3600) y `rw_ssh` (`enabled=0`, `port` 22, `password_auth=1`, `public_key_auth=1`, `keys[]` hasta `RW_MAX_SSH_KEY` 16, runtime `active`/`host_key_ready`), defaults, export/import (`/system web set ...`, `/system ssh set ...`, `/system ssh key add ...`, RSA exportado como `type="ssh-rsa"`). **CLI** `src/cli.c`/`cli_internal.h`/`commands.c`: `/system web print|set|certificate print|add` y `/system ssh print|set|key add|set|remove|print|enable|disable` con validación de claves y errores explícitos. **Web UI** `web/app.js`: System → Web (HTTPS on/off, puerto, redirect, session timeout, estado, certificado con huella y botón Regenerate) y System → SSH (enabled, puerto, password/public-key auth, estado, host key, tabla de claves con New/Enable/Disable/Remove), búsqueda y `pollTraffic` refresca solo los textos de estado; `web_assets.c` regenerado. **Pruebas**: `tests/tls_ssh_selftest.py` nuevo **61 PASS / 0 SKIP / 0 FAIL** (CLI, ficheros 0600, export/import, HTTPS TLS 1.3 + huella servida==CLI, login HTTPS, `/api/state` `web`/`certificate`/`ssh`, redirect 308, TTL de sesión, regeneración en vivo, HTTPS on/off en caliente, host key, `ssh-keyscan`, login OpenSSH con claves ed/ec/rs, public-key-auth on/off, clave deshabilitada, rekey OpenSSH `RekeyLimit=512` en exec y shell, SSH on/off en caliente, paramiko password, grupo `read` sin exec pero con shell, logs); UI web con Chrome headless 1440×900 **24 PASS / 0 FAIL** (formularios Web/SSH, errores, regenerar, alta/baja/disable/enable de clave, on/off en caliente, búsqueda, 0 errores de consola; capturas `docs/screenshots/12-system-web.png` y `13-system-ssh.png`). Regresión: `tests/test_host.py` **435 PASS**; `tests/snmp_selftest.py` 15/0; `tests/ipv6_selftest.py` 68/0/1; `tests/ipv6_phase2_selftest.py` 131/0/1; `tests/dns_selftest.py` 66/0; `tests/dhcp_selftest.py` 64/0; `tests/arch_selftest.py` 48/0; `scripts/qemu-demo.py` **309 PASS / 0 FAIL**; `sh scripts/build.sh` y `sh scripts/build-arch.sh` limpios; `tools/license.py selftest` ok; `node --check web/app.js` OK. Detalle en `docs/TESTING.md` ("v0.30.0").
- **v0.29.0 — ISO instalador con disco persistente, login vacío rechazado y release solo `.rw`** (terminada con pruebas en verde; commit/tag/release al cerrar): `scripts/mkimage-x86.sh` rehecho como instalador: kernel `vmlinuz-virt` + `initramfs-virt` + `modloop-virt` de Alpine `v3.25` (kernel `7.3.9-0-virt`, cacheado en `out/image-cache`), módulos `sd_mod`, `sr_mod`, `cdrom`, `nvme`, `nvme-core`, `hid`, `uhid`, `hid-generic`, `usbhid`, `tun` extraídos de `modloop-virt`; initramfs instalador (`/init` → `/installer` BusyBox: lista discos ≥ 64 MiB, elige por `tty0` ecoando a `ttyS0`, confirma `[y/N]`, escribe MBR + `bios-grub.bin` (295 sectores, core 148093 B; `boot.img` + `core.img` en LBA 1 embebidos por un paso Python determinista dentro de `scripts/mkimage-x86.sh`, sin `grub-bios-setup` porque exige root y rompía el paso 7 del CI, sin códigos Reed-Solomon), partición 0x0c FAT32 `ROUTERWR` con hueco BIOS, copia `vmlinuz`, `initramfs.cpio.gz`, `routerwr`, `BOOTX64.EFI`, `grub-pc/*`, `grub.cfg` y `/etc/routerwr.conf` (identidad `RouterWR` + DHCP cliente en `ether1`), `sync; umount; reboot -f`); initramfs del sistema instalado (`/init` monta proc/sys/devtmpfs/devpts/tmpfs, modprobe storage/HID/TUN, monta la partición en `/persist`, bind-mount `/persist/etc`→`/etc`, `/persist/var/log`→`/var/log`, `touch`+bind-mount `/persist/routerwr`→`/routerwr`, carga NICs, `exec /routerwr`), GRUB del disco `timeout=0` con una entrada `linux /boot/vmlinuz console=tty0 loglevel=4` + `initrd /boot/initramfs.cpio.gz` (BIOS `core.img` con `-p '(,msdos1)/boot/grub'` y UEFI `grub-mkstandalone`); ISO con `grub-mkrescue` y una sola entrada `RouterWR Installer`. Persistencia: `rw_fsync_parent(path)` nuevo en `src/util.c`/`.h` (abre el directorio padre y hace `fsync`) llamado tras cada `rename` atómico (`config_save`, `rw_write_file_atomic`, `package_extract`, copia del binario en `update_boot_apply`, staging `.rw`); initramfs instalado con `touch` y `ln`; `/system reboot` hace `sync`. `src/update.c`: `update_boot_apply()` usa `/routerwr` en sistema x86_64 instalado si es fichero regular en otro dispositivo que `/`. Login vacío: `src/web.c` `handle_login()` rechaza usuario vacío (`/login?error=1`), `src/cli.c` `cli_login()` rechaza usuario vacío sin pedir contraseña, `web/login.html` sin prefill `admin`/`data-defaultuser`; `web_assets.c` regenerado. `.github/workflows/build.yml`: release solo con los 7 `.rw` + ISO + `SHA256SUMS` + `SHA256SUMS.sig`; check de claves de test extrae el payload de cada `.rw`; deps `kmod squashfs-tools qemu-utils ovmf`; prueba de imagen = instalación+persistencia. `tests/image_selftest.py` reescrito (instala con `sendkey` por el monitor de QEMU, arranca el disco sin CD, valida web/login/estado/DHCP/CLI, cambia identidad y contraseña, `/system reboot`, segundo arranque con contraseña vieja rechazada y nueva+identidad persistentes): **28 PASS / 0 FAIL** (14 BIOS + 14 UEFI). `scripts/qemu-demo.py`: **309 PASS / 0 FAIL** (+3 checks login vacío); `tests/test_host.py` **435 PASS**; `tests/arch_selftest.py` 48/0; `dhcp_selftest.py` 64/0; `dns_selftest.py` 66/0; `ipv6_selftest.py` 68/0/1; `ipv6_phase2_selftest.py` 131/0/1; `snmp_selftest.py` 15/0; `tools/license.py selftest` ok; `node --check web/app.js` OK. Detalle en `docs/TESTING.md` ("v0.29.0").
- **v0.28.0 — Paquetes de actualización `.rw` e ISO live x86_64 (BIOS+UEFI)** (publicada: commit `819c664`, tag `v0.28.0`): `scripts/mkpackage.py` empaqueta un binario en un contenedor `.rw` determinista con cabecera ASCII `RWRW1` + `asset`, `version`, `arch`, `size`, `sha256` (payload), línea en blanco y payload binario; rechaza versión/archivo/asset inválidos. `src/update.c`: `RW_PACKAGE_MAGIC`, `RW_PACKAGE_MAX_HEADER 1024`, `RW_PACKAGE_MAX_PAYLOAD 512 MiB`, struct `rw_package`, `hash_range`, `package_token_ok`, `package_parse` (cabecera, campos, asset `.rw` sin `/`, tamaño exacto y SHA-256 del payload) y `package_extract` (extrae a temporal, `fsync`, `chmod 0755`, `rename`); `update_asset_name()` devuelve `routerwr-<arch>.rw`; `update_install()` verifica el manifiesto firmado y el SHA-256 del paquete completo, valida cabecera e identidad (`asset`/`version`), y deja el paquete en `upgrade/routerwr-<ver>.rw`; `update_boot_apply()` reverifica manifiesto+hash, valida identidad, extrae el payload, lo copia al destino ejecutable y conserva el `.rw` staged para auditoría. `update.h` actualizado. `scripts/build-arch.sh` genera `out/routerwr-<arch>.rw` junto a cada binario (`RW_VERSION` leído de `src/util.h`). `scripts/mkimage-x86.sh`: descarga/cachea `vmlinuz-virt` e `initramfs-virt` de Alpine `v3.25` (`netboot`, kernel `7.3.9-0-virt`), copia `/usr/lib/modules` a `/lib/modules`, monta initramfs con BusyBox estático + `/init` (proc/sys/devtmpfs/devpts/tmpfs, `modprobe` de drivers, `exec /routerwr`) + `/etc/routerwr.conf` (identidad `RouterWR`, DHCP cliente en `ether1`) y crea `out/routerwr-x86_64.iso` con `grub-mkrescue` (BIOS+UEFI; entradas VGA por defecto y consola serie 115200). `tests/image_selftest.py` arranca la ISO en QEMU con `hostfwd` (BIOS y UEFI con OVMF) y verifica login web, `/api/state`, lease `10.0.2.15` en `ether1` y CLI por `/api/exec`: **8 PASS / 0 FAIL** (4+4). `.github/workflows/build.yml`: instala `busybox-static xorriso grub-pc-bin grub-efi-amd64-bin mtools` (y `ovmf`/`qemu-system-x86` para el smoke), construye la ISO, copia a `dist/` 7 binarios + 7 `.rw` + `.iso`, firma `SHA256SUMS` (cubre todos los `routerwr-*`) y publica todo en el release. `tests/test_host.py`: **435 PASS** (incluye constructor `mkpackage.py`, rechazo de paquete con payload/hash/identidad malos o no-`.rw`, staging `upgrade/routerwr-<ver>.rw`, extracción idéntica al aplicar en boot, tampering no aplicado); `scripts/qemu-demo.py`: **306 PASS / 0 FAIL** (añade rechazo de payload corrupto, identidad incorrecta y asset no `.rw` en release firmado); `tests/arch_selftest.py` **48/0** con assets `.rw`; `tests/dhcp_selftest.py` 64/0; `tests/dns_selftest.py` 66/0; `tests/ipv6_selftest.py` 68/0/1; `tests/ipv6_phase2_selftest.py` 131/0/1; `tests/snmp_selftest.py` 15/0; `tools/license.py selftest` ok. Detalle en `docs/TESTING.md` ("v0.28.0"). Nota: la ISO es live en RAM (sin persistencia); `docs/GAP_ASSESSMENT.md` actualizado con el nuevo estado y roadmap.
- **v0.27.0 — DHCP avanzado: opciones personalizadas, option sets y DHCP relay** (publicada: commit `bf827dd`, tag `v0.27.0`, CI en verde, release con 7 binarios + `SHA256SUMS` + `SHA256SUMS.sig` verificados): `src/config.h`/`.c`: `RW_MAX_DHCP_OPTION 32`, `RW_MAX_DHCP_OPTION_SET 16`, `RW_MAX_DHCP_RELAY 8`; structs `rw_dhcp_option` (`name`, `code`, `value`, `comment`, `disabled`), `rw_dhcp_option_set` (`name`, `options[256]` CSV, `comment`, `disabled`), `rw_dhcp_relay` (`name`, `interface`, `dhcp_server`, `local_address`, `comment`, `disabled`); `dhcp_option_set[256]` en `rw_dhcp_server` y `rw_dhcp_network`; limpieza en `reset_keep_physical`/`cleanup_iface_refs`; export de option, option sets (siempre `options="%s"`, incluso vacío), `dhcp-option-set=` y relay. `src/cli.c`/`cli_internal.h`: menús `M_IP_DHCP_SERVER_OPTION`, `M_IP_DHCP_SERVER_OPTION_SET`, `M_IP_DHCP_RELAY`, `resolve_find`, params/descripciones y `merge_two_word_menus(tok, nt)` que une `option` + `sets` en `exec_line_internal` y en el autocompletado. `src/commands.c`: add/set/remove/enable/disable/print/print detail/where/export de los tres menús con validación (code 1..254, hex `0x` de bytes pares 1..255, `options is required`, `bad options list`, `no such DHCP option set`, IPv4 obligatoria en relay), renombrado que actualiza referencias (option → sets; set → servers/networks) y borrado bloqueado si está en uso (`failure: ... is used by ...`); `add_dhcp_option_set`/`set_dhcp_option_set` aceptan `options=""` (vacía la lista); `print detail` incluye `comment`. `src/services.c`: `dhcp_std_opt_code`, `dhcp_option_bytes`, `dhcp_collect_options`, `dhcp_send_reply` añade las opciones personalizadas tras las estándar y el hostname (omite códigos estándar 1/3/6/12/15/28/42/51/53/54/58/59, deshabilitadas y duplicados; límite 312 bytes; orden set del servidor y luego set de la red); `dhcp_relay_thread` con `cfd` UDP 67 (`SO_REUSEADDR|SO_BROADCAST|SO_BINDTODEVICE`) y `sfd` UDP 67 ligado a `giaddr` por entrada, reenvío cliente→servidor (`giaddr`=`local-address` o IPv4 de la interfaz, `hops+1` si <16) y servidor→cliente (broadcast si flag 0x8000 o `ciaddr==0`, si no unicast a `ciaddr:68`), rebuild por clave `osname|giaddr|server`, cierre de sockets no usados, gate feature `dhcp-server`. `src/web.c`: `dhcpOptions`, `dhcpOptionSets`, `dhcpRelays` y `optionSet` en servidores/redes. `web/app.js`: pestañas Option/Option Sets/Relay con formularios y acciones; `web_assets.c` regenerado. Prueba nueva `tests/dhcp_selftest.py` **64 checks / 0 failed** (3 ejecuciones en `unshare -n`: topología `dummy0`→ether1 LAN DHCP, veth `eth0`/`peer0`→ether2 lado cliente del relay, veth `eth1`/`srv0`(netns servidor)→ether3 uplink; CLI, print/detail, protecciones de borrado, export/import, renombrado/vaciado, Offer/Ack reales con opciones 66/67/150/224/3/53, relay real ida/vuelta con `giaddr`/`hops`, `local-address` vacío, disable/enable y web). `tests/test_host.py` **425 PASS**; `scripts/qemu-demo.py` **303 PASS / 0 FAIL**; `tests/dns_selftest.py` 66/0; `tests/ipv6_selftest.py` 68/0/1; `tests/ipv6_phase2_selftest.py` 131/0/1; `tests/snmp_selftest.py` 15/0; `tests/arch_selftest.py` 48/0; `tools/license.py selftest` ok; `node --check web/app.js` OK. `docs/GAP_ASSESSMENT.md` reescrito con hecho/no hecho por subsistema y hoja de ruta ordenada. Detalle en `docs/TESTING.md` ("v0.27.0").
- **v0.26.0 — DNS sobre IPv6, `allow-remote-requests` aplicado, PTR/SRV y servidor NTP** (publicada: commit `efce4d9`, tag `v0.26.0`, CI en verde, release con 7 binarios + `SHA256SUMS` + `SHA256SUMS.sig`): `src/config.h`/`.c`: `rw_ntp` añade `server_enabled` (config/export `/system ntp server set enabled=yes`) y estado runtime `server_active`/`server_requests`; `rw_dns_static.type` documenta PTR/SRV. `src/services.c`: `parse_dns_list` en `commands.c` acepta IPv4/IPv6 (`inet_pton`); `dns_udp_query_port` y `ntp_query_server` usan `sockaddr_storage` y eligen AF_INET/AF_INET6; `dns_udp_thread`/`dns_tcp_thread` delegan en `dns_udp_serve`/`dns_tcp_serve`/`dns_open_udp`/`dns_open_tcp` y nuevos `dns_udp6_thread`/`dns_tcp6_thread` escuchan en `::` con `IPV6_V6ONLY`; `dns_client_allowed` (loopback o subred conectada vía `getifaddrs`) y `dns_refused` (RCODE 5) aplican `allow-remote-requests`; `dns_static_answer` responde PTR (12) y SRV (33, priority/weight/port/target); `ntp_serve_reply`, `ntp_server_bind4/6` y `ntp_server_thread` (UDP 123 IPv4+IPv6, sondeo con `poll`, salida mode 4, LI=0, stratum del cliente NTP sincronizado o 3 local, refid del upstream o `LOCL`, originate ecoado, transmit del reloj, contador de peticiones); `services_start` lanza los 4 hilos. `src/commands.c`: `dns_record_type`/`dns_record_value_ok` con PTR/SRV y validaciones; `print_ntp_server`, `set_ntp_server` (asigna solo tras validar), `enable`/`disable` y dispatch `M_SYSTEM_NTP_SERVER` en print/set/enable. `src/cli.c`/`cli_internal.h`: menú `M_SYSTEM_NTP_SERVER` hijo `server` de `ntp`, descripción, params `type=`/`enabled=` y autocompletado. `src/web.c`: `ntp` añade `serverEnabled`, `serverActive`, `serverRequests`. `web/app.js`: System → NTP Server (`ntp-server-set`), selector PTR/SRV en DNS, placeholders IPv6, búsqueda y `DEFAULT_TABS`; `web_assets.c` regenerado. Prueba `tests/dns_selftest.py` ampliada a **66 checks / 0 failed**: DNS IPv6 UDP/TCP en `::1`, upstream falso IPv6 `2001:db8:aa::53` con caché, PTR/SRV (validación, print, export/import, respuestas), `allow-remote-requests=no` rechaza cliente en otro netns (veth + `ip netns`) y `=yes` lo atiende, NTPv4 por 127.0.0.1 y `::1` y sin respuesta al deshabilitar. `tests/test_host.py` **386 PASS**, `scripts/qemu-demo.py` **301 PASS / 0 FAIL**, `tests/ipv6_selftest.py` 68/0/1, `tests/ipv6_phase2_selftest.py` 131/0/1, `tests/snmp_selftest.py` 15/15, `tests/arch_selftest.py` 48/48, `tools/license.py selftest` ok, `node --check web/app.js` OK. Detalle en `docs/TESTING.md` ("v0.26.0").
- **v0.25.0 — IPv6 fase 3: RDNSS/DNSSL en RA y servidor DHCPv6 stateful/stateless** (local, pendiente de commit/release): `src/config.h`/`.c`: `RW_MAX_DHCP6_SERVER 8`, `rw_dhcp6_server` (`interface`, `prefix`, `range`, `dns_server`, `lease_time` 1d, `preferred_lifetime` 12h, `rapid_commit`, `stateless`, `comment`, `disabled`) en `dhcp6_servers[]`, `rw_ipv6_nd` amplía `dns_server[64]` (RDNSS) y `dns_domain[128]` (DNSSL), defaults/limpieza en `reset_keep_physical` y export `/ipv6 dhcp-server add ...` + `dns-server`/`dns-domain` en `/ipv6 nd`. `src/net.h`/`.c`: `rw_ra_params` con `rdnss`/`dnssl`/`dns_lifetime`; `net_ra_send` añade RDNSS (opción 25) y DNSSL (opción 31, etiquetas wire-format con padding a 8 bytes). `src/services.c`: `ra_thread` pasa RDNSS/DNSSL con `dns_lifetime = ra_interval*3` (máx 7200); `dhcp6_server_thread` (UDP 547 por interfaz, `SO_REUSEPORT`, `SO_BINDTODEVICE`, `IPV6_JOIN_GROUP` a `ff02::1:2`, DUID-LL con MAC) y `dhcp6_srv_handle` (Solicit/Advertise/Request/Reply/Renew/Rebind/Confirm/Release/Decline/Information-Request, Rapid Commit, T1=lease/2, T2=lease*4/5, IA_NA + IAADDR, DNS opt 23, FQDN opt 39, estados Success/NoAddrsAvail/NoBinding/NotOnLink, ServerID/ClientID check, `g_v6_leases[128]`, limpieza de caducados y de prefijo cambiado, stateless solo Information-Request; feature licenciada `dhcp-server` comprobada en el hilo). `src/services.h`: `rw_dhcp6_lease`, `services_dhcp6_leases()`, `services_dhcp6_server_lease_count()`. `src/cli.c`/`cli_internal.h`: menús `M_IPV6_DHCP_SERVER`/`M_IPV6_DHCP_SERVER_LEASE`, `resolve_find` por `interface`/`address`, params y descripciones. `src/commands.c`: print/detail/where de servidor y leases, add/set/remove/enable/disable con validación (`valid_domain_name`, `v6_split_cidr`, `v6_valid_dns_list`, `v6_range_parse`, `dhcp6_server_valid`) y una sola entrada por interfaz; ND valida `dns-server` IPv6 y normaliza `dns-domain` (`none` lo vacía). `src/web.c`: `ipv6Nd` añade `dns`/`dnsDomain`; `ipv6DhcpServers` (config + `leases`) e `ipv6DhcpLeases`. `web/app.js`: IP → IPv6 DHCP Server con pestañas DHCP Server/Leases, formulario nuevo, acciones enable/disable/remove, columnas RDNSS/DNSSL y campos DNS en ND. Prueba `tests/ipv6_phase2_selftest.py` ampliada a **131 checks / 0 failed / 1 skipped**: RDNSS/DNSSL byte a byte en la RA capturada, validación/export/import de ND DNS y servidor DHCPv6, cliente DHCPv6 crudo sobre `dummy0` (Rapid Commit, Advertise/Request, Renew/Rebind/Confirm/Release/Decline, NoBinding/NotOnLink/NoAddrsAvail, stateless, FQDN, DNS, T1/T2, leases, export/import y web). `scripts/qemu-demo.py`: +3 checks web IPv6 ND DNS y DHCPv6 server → **297 PASS / 0 FAIL**; `tests/test_host.py` **351 PASS**, `tests/ipv6_selftest.py` **68/0/1**, `tests/dns_selftest.py` **29/29**, `tests/snmp_selftest.py` **15/15**, `tests/arch_selftest.py` **48/48** (7 arqs), `tools/license.py selftest` ok, `node --check web/app.js` OK. Detalle en `docs/TESTING.md` ("v0.25.0").
- **v0.24.0 — IPv6 fase 2: ping IPv6, `check-gateway=ping`, ND/RA, DHCPv6 cliente y NAT66** (publicada: release v0.24.0): `src/net.c`/`.h` añaden `net_ping6` (ICMPv6 Echo con bucle `poll` que filtra tipo/id/secuencia/**origen** y lee `IPV6_HOPLIMIT`), `net_ping_gateway6` (atado a la interfaz, valida origen) y `net_ra_send` (RA ICMPv6 134 crudo, hop limit 255, M/O, preferencia, MTU, SLLA, PIO, `ff02::1`). `src/config.h`/`.c`: `rw_ipv6_nd`, `rw_dhcp6_client`, `ipv6_nats[]`/`nipv6_nats` (`RW_MAX_IPV6_NAT 32`), `RW_MAX_IPV6_ND`/`RW_MAX_DHCP6_CLIENT`, defaults, limpieza, export `/ipv6 nd`, `/ipv6 dhcp-client`, `/ipv6 firewall nat`; `config_apply_ipv6()` ya no purga direcciones `dynamic` (DHCPv6), `config_apply_ipv6_firewall()` añade la tabla `nat` de `ip6tables` (dstnat→PREROUTING, srcnat→POSTROUTING; MASQUERADE/SNAT/DNAT; features `firewall` y `nat`; si no hay tabla/backend avisa `IPv6 NAT table unavailable; NAT66 rules are stored but not applied`); `config_route_health_tick()` sondea gateways IPv6 con `check-gateway=ping` (feature `multiwan`, `probe_fail`, 1 acierto→`reachable`, 2 fallos→`unreachable`) y reaplica rutas IPv6 al final. `src/commands.c`/`src/cli.c`/`src/cli_internal.h`: menús `M_IPV6_FW_NAT`, `M_IPV6_ND`, `M_IPV6_DHCP_CLIENT`, validación, duplicados, `set` atómico, `print detail`/`where`, `move` en NAT66, autocompletado; `nat6_read_args` lee `to-ports` (rechazado en IPv6). `src/services.c`: `ra_thread` (cada 250 ms, `ra-interval`, resuelve el `/64` del dhcp-client bound del mismo interfaz si `prefix` vacío, log `ipv6/nd`) y `dhcp6_client_thread` (UDP 546/547, DUID-LL, IA_NA/IA_PD, Rapid Commit, Solicit→Advertise→Request→Reply, ServerID, DNS, Status; direcciones dinámicas `owner=dhcp6:<iface>`, IA_NA `/128` y prefijo `/64`; `dhcp6_gc` retira dinámicas al deshabilitar/borrar y reaplica). `src/web.c`/`web/app.js`: IP → IPv6 ND, IPv6 DHCP Client, IPv6 Firewall con pestañas Filter Rules/NAT, IPv6 Routes con Check Gateway y flag; `/api/state` añade `ipv6Nd`, `ipv6DhcpClients`, `ipv6Nats` y `checkGateway`/`reachable`; `web_assets.c` regenerado. Prueba nueva `tests/ipv6_phase2_selftest.py` (en `unshare -n` con `dummy0` para `ether1`, veth `eth0`/`peer0` para `ether2` y responder AF_PACKET como gateway on-link; RA real por AF_PACKET, servidor DHCPv6 falso en Python, `--service` + `/api/state` + `/api/exec`; NAT66 se omite sin ip6tables legacy): **74 checks / 0 failed / 1 skipped** (3 ejecuciones seguidas). `scripts/qemu-demo.py`: +3 checks web IPv6 fase 2 → **294 PASS / 0 FAIL**. `tests/test_host.py` **351 PASS**, `tests/ipv6_selftest.py` **68/0/1**, `tests/dns_selftest.py` **29/29**, `tests/snmp_selftest.py` **15/15**, `tests/arch_selftest.py` **48/48** (7 arqs), `tools/license.py selftest` ok, `node --check web/app.js` OK. Fix de CI: `net_traceroute()` (`src/net.c`) ya no usa socket ICMP crudo (fallaba sin root con `traceroute: cannot open socket: Operation not permitted`), sino UDP + `IP_RECVERR`/`MSG_ERRQUEUE` (`tr_drain_err`); probado como usuario `nobody` (traceroute a 127.0.0.1 → hop 1 reached). Segundo fix de CI: `rw_path()` (`src/board.c`) devuelve rutas **absolutas** cuando `rw_root()` está vacío (antes, en release fuera de `/`, `etc/routerwr.conf` y `var/log/routerwr.log` se escribían relativos al cwd); `tests/arch_selftest.py` omite con `SKIP` la relectura de config y el update ficticio con binarios release (no respetan `ROUTERWR_ROOT`/`ROUTERWR_UPDATE_URL`; 42 PASS/12 SKIP como `nobody`) y el workflow recompila con la clave de test antes del smoke (48 PASS/0 SKIP). Tercer ajuste del workflow: el paso de release borraba `out/routerwr-mips` antes de copiar a `dist/`, así que la release salía sin el binario MIPS (ED500); ahora `dist/` lleva los 7 binarios + `SHA256SUMS` + `SHA256SUMS.sig`. Detalle en `docs/TESTING.md` ("v0.24.0").
- **v0.23.0 — IPv6 dual-stack real** (local, pendiente de commit/release): `src/net.h`/`src/net.c` añaden `net_ip6_add`/`net_ip6_del` (netlink `RTM_NEWADDR`/`RTM_DELADDR` `AF_INET6`), `route6_talk`/`net_route6_add`/`net_route6_del` (`RTM_NEWROUTE`/`RTM_DELROUTE`), `net_ipv6_addr_list`, `net_route6_list` (`RTM_GETROUTE` dump, `rw_ipv6_route_live`), `net_ndp_list` (`RTM_GETNEIGH` `AF_INET6`), `net_ipv6_forward_set`/`net_ipv6_accept_ra_set` y `parse_cidr6`; `nl_addattr` marcado `noinline` (warning `-Wstringop-overflow` en `route6_talk`). `src/util.c`/`.h`: `rw_run_path(path, argv0, args, out, outn)` ejecuta un binario multi-call con `argv[0]` explícito. `src/config.h`/`.c`: `RW_MAX_IPV6_FILTER 64`, `ipv6_filters[]`/`nipv6_filters`, `reset_keep_physical()` limpia IPv6, export `/ipv6 address|route|firewall filter`; `config_apply_ipv6()` es **sin estado** (lee las tablas vivas del kernel: añade direcciones/rutas estáticas configuradas, retira direcciones globales y rutas `RTPROT_STATIC` que sobran, marca `active`, forwarding solo si hay direcciones aplicadas y la licencia no está bloqueada); `config_apply_ipv6_firewall()` vacía `filter` de `ip6tables` y añade cada regla (`-s -d -p --dport -m state --state -i -o -j`), sin backend legacy avisa una vez y deja las reglas guardadas; ambos con gate `getpid()!=1 && !rw_service_mode && getenv("ROUTERWR_IPV6")==NULL` y feature `firewall` (el firewall). `src/main.c` y `license_enforce()` aplican IPv6 y apagan forwarding IPv6 al bloquear. `src/commands.c`/`src/cli.c`/`src/cli_internal.h`: `/ipv6 address`, `/ipv6 route`, `/ipv6 neighbor` (solo lectura) y `/ipv6 firewall filter` completos con validación, duplicados, `set` atómico con rollback, `print detail`/`print where`, `move` en firewall y errores explícitos; menús `M_IPV6_FIREWALL`/`M_IPV6_FW_FILTER` con autocompletado. `src/web.c`: `state_ipv6()` añade `ipv6Filters`, `ipv6Neighbors` y `active` en `ipv6Routes`. `web/app.js`: IP → IPv6 Addresses/Routes/Neighbors/Firewall con formularios y acciones; `web_assets.c` regenerado. Prueba nueva `tests/ipv6_selftest.py` (en `unshare -n` con `dummy0` para `ether1`, netlink real verificado con `ip -6`, NDP, firewall, export/import, `--service` + `/api/state` + `/api/exec`, forwarding on/off; `ip6tables` se omite si no hay backend legacy): **68 checks / 0 failed / 1 skipped**. `scripts/qemu-demo.py`: +3 checks web IPv6 → **291 PASS / 0 FAIL**. `tests/test_host.py` **351 PASS**, `tests/dns_selftest.py` **29/29**, `tests/snmp_selftest.py` **15/15**, `tests/arch_selftest.py` **48/48**. Detalle en `docs/TESTING.md` ("v0.23.0").
- **v0.22.0 — Registros DNS estáticos A, AAAA, CNAME, NS, MX y TXT** (local, pendiente de commit/release): `src/config.h` amplía `rw_dns_static.address` a 128. `src/services.c`: `dns_static_answer()` reescrita con `dns_put_rr()`/`dns_encode_name()` responde A (1), AAAA (28), CNAME (5, también en consultas A/AAAA), NS (2, solo NS/ANY), MX (15, `address="<pref> <host>"` → preferencia de 2 bytes + nombre), TXT (16, cadenas con longitud, hasta 127 caracteres); ANY (255) devuelve todos; nombre existente sin ese tipo → NOERROR con 0 respuestas (NODATA); wildcard `*.` para todos los tipos; `found_name` + contador de respuestas en cabecera. `src/commands.c`: `dns_record_type()` (normaliza a mayúsculas: A/AAAA/CNAME/NS/MX/TXT; error `unsupported DNS record type`), `dns_record_value_ok()` valida por tipo (A IPv4, AAAA IPv6, CNAME/NS nombre de host sin `*`, MX `"<pref> <host>"` 0..65535, TXT < 128); `add`/`set` con errores explícitos, `set` valida tipo+dirección antes de escribir (atómico) y duplicados por nombre+tipo+valor; `print`/`print detail` muestran el tipo real y `comment`; `src/config.c` exporta `type=` para no-A y escapa comillas/barras invertidas en `address` (el tokenizador las lee escapadas; valores con espacios y comillas sobreviven al import). `src/web.c`: `dnsStatic` incluye `type`. `web/app.js`: tabla muestra el tipo real y el formulario "New Static DNS Entry" tiene selector Type. Prueba nueva `tests/dns_selftest.py` (se reejecuta en `unshare -n`, arranca `--service` y consulta UDP 53 real): **29 checks / 0 failed**. `scripts/qemu-demo.py`: +2 checks (`dns static record types`, `web dns static add/remove AAAA`) → **288 PASS / 0 FAIL**. `tests/test_host.py` **351 PASS**, `tests/arch_selftest.py` **48/48**, `snmp_selftest.py` **15/15**. Detalle en `docs/TESTING.md` ("v0.22.0").
- **v0.21.0 — Multiplataforma / multiarquitectura y modo servicio** (local, pendiente de commit/release): `scripts/build-arch.sh` compila el mismo código para 7 arquitecturas estáticas (`routerwr-x86_64`, `routerwr-mips`, `routerwr-arm64`, `routerwr-armhf`, `routerwr-i686`, `routerwr-riscv64`, `routerwr-powerpc`; omite con `[skip]` las toolchains ausentes, `RW_RELEASE=1` quita símbolos y veta la clave de test). `src/main.c`: `--service` arranca el router completo (firewall, interfaces, rutas, licencia, servicios y web) fuera de PID 1 y queda como daemon; `--web-port PORT` y `--web-bind ADDR` (`web_set_port`/`web_set_bind` en `src/web.c`, 80 y any por defecto, rechaza 0). `rw_service_mode` (`src/util.c`/`.h`) sustituye las comprobaciones `getpid() == 1` en `config.c` (firewall/rutas), `license.c` (`license_enforce`) y `commands.c` (backup load) y habilita `rw_hw_allowed()` para root. `src/update.c`: `update_asset_name()` elige el asset de armhf/i686/riscv64/powerpc además de arm64/mips/x86_64. `scripts/install.sh` (detecta `uname -m`, instala `/usr/sbin/routerwr` + unidad systemd/OpenRC, `--uninstall/--from/--bindir/--port/--web-bind/--no-start`) y `scripts/routerwr.service`. CI instala las toolchains cruzadas, corre `build-arch.sh`, publica los 7 binarios con `SHA256SUMS` y ejecuta `tests/arch_selftest.py`. Probado: 7 binarios compilados sin avisos nuevos, `python3 tests/arch_selftest.py` **48 checks / 0 failed** (x86_64, arm64, armhf, i686, riscv64, powerpc con qemu-user: versión, architecture-name, board-name, export, errores, `--web-port 0`, `--service` en help y asset de update correcto), modo servicio en `unshare -n -u` (login 200 en puerto 18099, log, kill limpio), `install.sh` en montaje temporal, `tests/test_host.py` **351 PASS**, `license.py selftest ok`, QEMU 286 PASS/0 FAIL. Detalle en `docs/TESTING.md` ("v0.21.0") y `docs/PORTING.md`.
- **v0.20.0 — Agente SNMP v2c y Netwatch** (local, pendiente de commit/release): `src/snmp.c`/`.h` implementan un agente SNMPv2c **read-only** con BER propio (`snmp_handle_packet`: GET/GETNEXT/GETBULK sobre `system` 1.3.6.1.2.1.1.1..7.0 y `ifTable` 1.3.6.1.2.1.2.2.1.<col>.<idx>`, columnas 1,2,3,4,5,6,7,8,10,16; SET → `notWritable` 17, OID desconocido → `noSuchObject` 0x80, fin → `endOfMibView` 0x82; comunidad mala, versión ≠ v2c o paquete malformado se ignoran). `src/config.c`/`.h`: `rw_snmp` (`enabled`, `port` 161, `community` `public`, `contact`, `location`), `rw_netwatch` (máx. 16), defaults, limpieza y `export` (solo si SNMP difiere de defaults). CLI `/snmp print|set` (transaccional) y `/tool netwatch add|set|remove|enable|disable|print|export` (`host=`, `interval=` 1s..1d con `rw_parse_duration`, `up-script=`, `down-script=`, `comment=`, `disabled`; errores `bad interval`, `interval is out of range (1s..1d)`); `src/net.c` añade `net_probe_host()` (IPv4 o hostname → ICMP real). `src/services.c`: `snmp_thread()` (UDP `INADDR_ANY:<puerto>`, reacciona a cambios de puerto/enabled, log `snmp: agent listening on UDP port %d`) y `netwatch_thread()` (cada 1 s, ping fuera de `config_lock`, contadores `checks/up/down/since/last_check`, log `netwatch up|down <host>`, `up-script`/`down-script` con `cli_exec_line_quiet()` fuera del lock). `src/web.c`: `/api/state` añade `snmp` y `netwatch[]`. `web/app.js`: System → SNMP (`snmp-set`) y Tools → Netwatch (`renderNetwatch`, formulario `netwatch-add`, enable/disable/remove); `pollTraffic` repinta Netwatch si cambia una fila manteniendo la selección. Probado: `sh scripts/build.sh` 0 errores, `node --check web/app.js` OK, `tests/test_host.py` **351 PASS**, `tests/snmp_selftest.py` **15/15**, `tools/license.py selftest` ok, `scripts/qemu-demo.py` **286 PASS / 0 FAIL** (`out/qemu-demo-run.log`, SNMP real por UDP con `hostfwd=udp` y Netwatch con scripts/logs), Chrome headless 1440×900 (`snap_v20.py`: SNMP aplicado, Netwatch up en vivo, disable/remove, limpieza, 0 errores de consola). Detalle en `docs/TESTING.md` ("v0.20.0").
- **v0.19.0 — Logging configurable, backup/restore real y scheduler** (local, pendiente de commit/release): `src/util.h`/`util.c` añaden `rw_log_action` (memory/disk/remote: `server`, `port`, `facility`, `disabled`, `comment`), `rw_log_rule` (`topics`, `action`, `prefix`, `disabled`, `comment`), `rw_log_set_config()` y `rw_parse_duration()` compuesta (`s/m/h/d/w`, `1m30s`, `1d2h`); el logger solo escribe a las acciones que casan (`log_topics_match`: `all`/`info`/`warning`/`error`/topic; sin reglas, memoria+disco como antes), envía syslog UDP RFC 3164 con `log_send_remote()` fuera del mutex y rota el fichero a `.old` al pasar de 256 KiB (`log_rotate_if_needed`). `src/config.c`/`.h`: `config_log_defaults()` (memory, disk, remote desactivada 514 local0), `config_log_sync()`, `config_backup_path()`/`config_list_backups()` en `<dir config>/routerwr-<name>.conf`, `config_load_file()` (replay con `config_load_from`), `reset_keep_physical()` limpia logging/scheduler y `config_export()` escribe acciones, reglas y tareas. `src/commands.c`: `print_logging`/`print_log_actions`/`print_scheduler`/`print_backups`, `add/set/remove/enable/disable` de reglas, acciones (renombrar actualiza reglas; no se borra una acción usada) y scheduler; `/system backup save` (fflush+fsync, `backup saved to ...`, log `backup saved`), `load` (desmonta direcciones, bridge ports, bridges y VLANs; `config_load_file`, `maybe_save`, y como PID 1 firewall/interfaces/rutas/resolv.conf/licencia) y `remove` por índice o `name=`; `log_action_index`, `parse_log_target`, `parse_syslog_facility`, `parse_remote_addr`. `src/services.c`: `scheduler_thread()` cada 1 s copia las tareas vencidas bajo `config_lock`, guarda, ejecuta `cli_exec_line_quiet()` fuera del lock y logea `scheduler running <name>: <on-event>`. `src/cli.c`/`cli.h`: `M_SYSTEM_LOGGING_ACTION`, `M_SYSTEM_SCHEDULER`, descripciones y autocompletado (`topics=`, `action=`, `prefix=`, `target=`, `remote-address=`, `syslog-facility=`, `name=`, `interval=`, `on-event=`). `src/web.c`: `state_logging()` (`rules`, `actions` con remoteAddress/facility solo si target remote, `fileSize`, `fileMax`), `state_scheduler()` (`intervalText`, `nextIn`, `runs`, `lastRun`) y `state_backups()` en `/api/state`. `web/app.js`: System → Logging (Rules/Actions), Scheduler y Backup con formularios `log-rule`, `log-action`, `scheduler` y `backup` y botón `Restore` por fila. Probado: `sh scripts/build.sh` sin errores (solo aviso `getaddrinfo` MIPS), `node --check web/app.js` OK, `tests/test_host.py` **297 PASS** (incluido syslog UDP real a un socket local), `tools/license.py selftest` ok, `scripts/qemu-demo.py` **266 PASS / 0 FAIL** (`out/qemu-demo-run.log`), sonda en vivo (`probe_v19.py`/`probe_v19b.py`: estado con logging/scheduler/backups, backup/restore real, tarea `1s` ejecutando un backup) y Chrome headless 1440×900 (`snap_v19.py`: alta/baja/disable de regla, alta/baja de acción, alta y ejecución de scheduler, New y Restore de backup, 0 errores de consola). Detalle en `docs/TESTING.md` ("v0.19.0"). Lab 0.19.0 encendido en `http://127.0.0.1:18080/login`, `admin`/`RouterWR-Lan-7q4v`.
- **v0.18.0 — WebFig morado con marca RouterWR, terminal ANSI real en C, licencia pegada en Terminal, Tools nuevos y rendimiento web** (local, pendiente de commit/release): `src/web.c` sirve un **hilo por conexión** (máx. 16, fallback inline), HTTP/1.1 **keep-alive** (`Keep-Alive: timeout=20, max=1000`, `Connection: close` si el cliente lo pide) con `SO_RCVTIMEO`/`SO_SNDTIMEO` de 20 s, `ETag` + `304` en `app.css`/`app.js`, `send_json_error()` emite JSON válido (tenía la `{` perdida) y la CSP añade `font-src 'self' data:`. Captura de stdout de `/api/exec` y del terminal serializada con `cli_io_lock()`/`cli_io_unlock()` (`src/cli.c`, recursivo por hilo, envuelve `cli_lock`). Terminal interactivo ANSI/VT100 en C (`cli_term_*` en `src/cli.c`) compartido por la consola serie y `POST /api/term`, con mutex por sesión (`term_mu` + `gen`; orden `g_session_lock` → `term_mu` → `cli_io_lock`); pegar una clave `RW1.` en el terminal la importa al instante. Rendimiento: `GET /api/state?light=1` (~420 B: `ok`, `identity`, `uptime`, `interfaces` con contadores vía `net_if_counters()`), `POST /api/exec` con `state=1` devuelve `state` completo en la misma respuesta, `pollTraffic()` cada 1 s con `light=1` y `applyState()` en `web/app.js` (una petición por acción, sin `load()` extra). Herramientas: `/tool traceroute` (`net_traceroute`), `/tool dns-lookup` (A/AAAA/CNAME/MX/NS/PTR/SRV/TXT/ANY, `server=IP[:puerto]`), `/tool wol` (`net_wol`), despachadas por `cmd_tool_action()` sin `config_lock` (solo lo toman para resolver la interfaz) y sin entrar en `g_menus`; páginas web Tools → Traceroute / DNS Lookup / Wake-on-LAN. `web/app.css`/`web/login.html`/`web/index.html` con paleta morado oscuro (`#382057`/`#291542`/`#523678`), logo hexagonal v1, wordmark Inter y formularios nativos WebFig; System → License solo `Load from file...` + `Import` (sin textarea). Probado: `sh scripts/build.sh` sin errores (solo aviso `getaddrinfo` MIPS), `node --check web/app.js` OK, `tests/test_host.py` **208 PASS**, `scripts/qemu-demo.py` **261 PASS / 0 FAIL** (`out/qemu-demo-run.log`), sonda en vivo `bench2.py` (keep-alive, light 419 B / 4,7 ms, exec+state ~11 ms, traceroute de 1176 ms sin bloquear sondeos de 4-6 ms, 304, `/tool` OK, read-only 403) y Chrome headless 1440×900 (Tools, 0 errores de consola). Detalle en `docs/TESTING.md` ("v0.18.0").
- **v0.17.0 — Sin revocación, login y marca nuevos, fuente Inter incrustada**:
  se eliminó la revocación de licencias de todo el proyecto: fuera
  `license_apply_revocation`, `license_add_revoked`, `license_add_revoked_before`,
  `license_is_revoked`, `license_revoked_before_read` y el estado `revoked`
  (`src/license.c`/`license.h`); fuera `apply_revocations()` y
  `refresh_revocations()` y sus llamadas en `src/update.c` (el manifiesto firmado
  ya no aplica líneas `revoke`); fuera `cmd_license_revoke` y el subcomando
  `revoke` de `/system license` (`src/commands.c`, `src/cli.c`,
  `src/cli_internal.h`); fuera los subcomandos `revoke`, `revoke-all`,
  `verify-revocation` y `RW-REV1` de `tools/license.py`; fuera la UI de
  revocación de `web/app.js` y los tests/docs correspondientes. Fix de carrera:
  `license_load()` verifica en una copia local y la intercambia bajo
  `g_license_mu`; los lectores usan `license_snapshot(&lic)` (CLI, web,
  `license_has_feature`, etc.) en vez de `g_license` directo — antes el hilo
  monitor dejaba `access` vacío durante la verificación y las comprobaciones de
  features (firewall/VLAN) fallaban de forma intermitente. Web: `web/app.css`
  incrusta **Inter variable** (subconjunto latino, `woff2` base64, OFL) como
  `@font-face` con `font-weight:100 900`; se quitaron las fuentes `MT`;
  `.logo` de cabecera 24 px con la marca RouterWR; `web/login.html` rediseñado
  (fondo verde oscuro con rejilla, tarjeta blanca, marca SVG propia con "R",
  botón mostrar/ocultar contraseña, pie "Offline licensing · Free updates") y
  `web/index.html` con favicon y `#logo` SVG propios; `src/web_assets.c`
  regenerado con `scripts/mkweb.py`. `src/web.c` además acepta
  `Host: ...:80`/`Origin` sin puerto, normaliza mayúsculas y acepta
  `Sec-Fetch-Site: same-origin` en POST (los cross-site siguen 403) y registra
  el rechazo en el log. `src/util.h` → `0.17.0`.
  Probado: build `sh scripts/build.sh` 0 warnings y `RW_RELEASE=1 sh
  scripts/build.sh` 0 warnings, `node --check web/app.js` OK, host **173 PASS**
  (`tests/test_host.py`), `selftest ok`, `qemu-demo.py` **255 PASS / 0 FAIL**
  (`out/qemu-demo-run.log`), QEMU en vivo 0.17.0 **20 PASS** (`live_v17.py`,
  `docs/TESTING.md`); `docs/screenshots/01-login.png` actualizada desde el
  servidor en vivo. Lab 0.17.0 dejado encendido (`http://127.0.0.1:18080/` y
  relay LAN `http://192.168.31.187/`, `admin`/`RouterWR-Lan-7q4v`).
- **v0.16.0 — Marca propia, endurecimiento web y KDF de contraseñas**:
  `web/login.html` (título `RouterWR`, logo SVG propio y favicon propio) y
  `web/index.html` ya no usan `RouterOS`/`MikroTik`; `/export` empieza con
  `# Portable RouterWR configuration`; `src/web_assets.c` regenerado con
  `scripts/mkweb.py`. `src/web.c`: cabeceras `X-Frame-Options: DENY`,
  `Content-Security-Policy` (`default-src 'self'; img-src 'self' data:; …;
  frame-ancestors 'none'; base-uri 'none'; form-action 'self'`),
  `Referrer-Policy: no-referrer`, `Permissions-Policy` y `nosniff`; POST con
  `Origin`/`Referer` de otro origen → 403; login web bloqueado 60 s tras 5
  fallos (HTTP 429 + `Retry-After`, log de fallos y bloqueo); cookie de logout
  con `SameSite=Lax`. `src/config.c`/`.h`: sal `p2` + 12 hex y cadena SHA-256
  de 2000 rondas (`RW_KDF_ITER`) con comparación en tiempo constante; los
  hashes viejos (16 hex, 1 ronda) verifican y se migran al cambiar contraseña;
  `config_has_default_password()` + warning en `main.c` al arrancar. `read`
  aplicado: `/api/exec` 403 y `cli.c` (`g_cli_group`) solo permite
  print/monitor/export/ping/info/help/quit. `/api/state` añade
  `defaultPassword`; `web/app.js` pinta banner rojo "Security warning…" con
  enlace a `#system/password`; `login.html` muestra el mensaje de bloqueo.
  Probado: build `sh scripts/build.sh` 0 warnings (host, MIPS, release),
  `node --check web/app.js` OK, host **209 PASS**, `qemu-demo.py` **264 PASS /
  0 FAIL** (`out/qemu-demo-run.log`), QEMU en vivo por `127.0.0.1:18080`
  **14 PASS** (`live_v16.py`, `docs/TESTING.md`), QEMU detenido (0 procesos
  `qemu-system`). Release `v0.16.0` publicado desde el tag (commits
  `aa3f614` código y `b1ad988` docs; run CI `50106430165` en `success`):
  assets `routerwr-mips` (1370144 B, sha256 `6c09aaf5…`), `routerwr-x86_64`
  (544000 B, sha256 `dfa998a5…`), `SHA256SUMS` y `SHA256SUMS.sig` verificados
  (hash de cada binario coincide con el manifiesto y firma RSA válida con
  `keys/update-signing-key.json`).
- **v0.15.0 — Firewall con `connection-state` y reservas DHCP estáticas**:
  `rw_filter.conn_state` (`src/config.h`) acepta
  `new,established,related,invalid,untracked` normalizado a minúsculas por
  `normalize_conn_state()` (`src/commands.c`, en `add`/`set`, rechaza tokens
  desconocidos); `config_apply_firewall()` añade `-m state --state <MAYÚSCULAS>`
  y `config_export()` escribe `connection-state=`; `print` muestra columna
  `CONNECTION-STATE`, `print detail` el campo, y la web (`connState` en
  `/api/state`, columna Connection State y campo en el formulario) lo envía.
  Leases DHCP: una lease añadida a mano sin `expires=` es **reserva estática**
  (`expires=0` = nunca): `pick_lease()` la entrega siempre aunque esté fuera del
  pool, `lease_commit()` no la convierte en dinámica ni pisa el hostname,
  `lease_release()` no la borra; `print` (`S`, `static`, `never`), `print detail`
  (`dynamic=no`), `export` (sin `expires=`) y la web (`fmtExpires(0)`→`never`)
  la reflejan; con `expires=<unix>` explícito sigue siendo dinámica.
  Probado: build `sh scripts/build.sh` 0 warnings, `node --check web/app.js` OK,
  host **204 PASS** (`tests/test_host.py`), `qemu-demo.py` **261 PASS**
  (`out/qemu-demo-run.log`, incluye `connection-state=new` no corta el reply
  ESTABLISHED del ping propio, `connection-state=established` sí lo corta,
  `connState` en `/api/state`, y cliente BusyBox real recibiendo la reserva
  `192.168.88.50` fuera del pool en TAP y socket); QEMU en vivo 0.15.0 por
  `/api/exec` y `/api/state` (14 PASS, `docs/TESTING.md`), QEMU detenido al
  terminar (el router en vivo queda apagado). Release `v0.15.0` publicado desde
  el tag (commit `947adf7`; runs CI `50097214950` main y `50097255264` tag en
  `success`): assets `routerwr-mips` (1370076 B), `routerwr-x86_64` (539904 B),
  `SHA256SUMS` y `SHA256SUMS.sig` verificados (hash de cada binario coincide
  con el manifiesto y firma RSA válida con `keys/update-signing-key.json`).
- **v0.14.0 — Rediseño de licencias: niveles, trial 24 h y updates gratis**:
  `src/license.c`/`license.h` aplican niveles
  `free` (sin features opcionales), `basic` (`dhcp-server,dns-server,firewall,nat`)
  y `pro` (las 7: + `bridge,vlan,multiwan`); `features=` solo añade conocidas y
  `update` se acepta pero no limita. Sin licencia: 24 h de prueba completa
  (`routerwr.trial`, `access: trial`, `effective-level: pro`) y después
  `access: locked` (`ip_forward=0` vía `net_ip_forward_set`, features 0,
  firewall/NAT vaciados, DHCP/DNS sin responder, `check-gateway` ignorado);
  `license_enforce()` + `license_monitor_thread` cada 2 s lo aplican en
  caliente y `license_has_feature()` gatea firewall/NAT (`config.c`),
  DHCP/DNS (`services.c`) y bridge/VLAN (`commands.c`). Updates gratis: fuera
  los gates `license_update_allowed()` de `update_install()` (y la función ya no
  existe); `print update detail` y la web muestran `updates: free` /
  "Updates: Free for everyone".
  `tools/license.py`: niveles nuevos, `normalize_features` nuevo; `selftest`
  ampliado. (Las funciones de revocación que añadió esa versión se eliminaron en
  v0.17.0.) Overrides
  de trial (`ROUTERWR_TRIAL_START` / `rw.trial_start=`) solo con
  `-DRW_LICENSE_TEST_KEY`. Probado: build `sh scripts/build.sh` 0 warnings,
  `node --check web/app.js` OK, host **174 PASS**, `selftest ok`,
  `qemu-demo.py` **252 PASS** (`out/qemu-demo-run.log`), QEMU en vivo 0.14.0
  con `licencias/` regenerado (free/basic/pro, caduca 2 h y 3 rechazos firmados
  con la clave de producción para `4722a11205d01502`): 21 PASS por `/api/exec` y
  `/api/state` (ver `docs/TESTING.md`). Pendiente verificación visual en
  navegador de la UI nueva. Router en vivo dejado **sin licencia** (trial).
  Release `v0.14.0` publicado desde el tag (commit `d7effae`, run
  `50072880817` y `50072869306` en `success`): assets `routerwr-mips`,
  `routerwr-x86_64`, `SHA256SUMS` y `SHA256SUMS.sig` verificados (hash de cada
  binario coincide con el manifiesto y la firma valida con
  `keys/update-signing-key.json`).
- **v0.13.5 — Sin comodín `hw=any`**: `license_verify_text()` exige 16 hex en
  `hw` (cualquier otro valor es `malformed`) y `hw_ok` compara exactamente con
  `g_hwid`; `tools/license.py` ya no genera ni acepta `any`. Probado: host 129
  PASS, `selftest ok`, QEMU en vivo con `licencias/` regenerado atado a
  `4722a11205d01502` (01–04 válidas, 05 hardware-mismatch, 06 expired, 07
  `hw=any` firmada → malformed). Router sin licencia.
- **v0.13.4 — Licencia desde fichero y claves largas**: `license_verify_text()`
  usaba `payload[512]` para `"<b64 payload>.<b64 firma>"` (hasta 1023), así que
  claves > ~515 caracteres fallaban con `invalid-signature`/`malformed`; ahora
  `payload[RW_LICENSE_MAX]`. Web: System > License añade `Load from file...`
  (`#license-file`, FileReader → textarea `key` → Import). Probado: host 124
  PASS, QEMU en vivo con 7 licencias en `licencias/` firmadas con la clave de
  producción para `4722a11205d01502` (01–05 válidas con sus niveles/features/
  caducidad, 06 y 07 rechazadas), import por `/api/exec` y remove por web OK.
  El router se deja **sin licencia** para que la active el usuario.
- **v0.13.3 — Tx/Rx de la barra de estado**: `web/app.js` no sondeaba
  `/api/state`, así que Tx/Rx bps se quedaba en 0; `pollTraffic()` cada 2 s
  (oculto si `document.hidden`) actualiza tasas y celdas `data-rate-iface` sin
  re-render. Probado con `node --check`, app.js servido con el código nuevo y
  dos lecturas de `/api/state` a 2,2 s con ping en marcha (ether1 Tx 25 815 bps,
  Rx 4 225 bps). Pendiente verificación visual en navegador.
- **Web del laboratorio en la LAN**: WSL está en `networkingMode=mirrored` y
  la política de entrada Hyper-V bloquea la LAN (requiere admin), así que la
  exposición se hace con `scripts/web-lan-relay.py` en Windows (`0.0.0.0:80`
  → `127.0.0.1:18080`) y `qemu-web-live.py --bind 127.0.0.1` con
  `ROUTERWR_LAB_PASSWORD` para poner contraseña a `admin` (si no se pasa, queda
  sin contraseña). Probado: `http://192.168.31.187` (y .30/.1) → login 200,
  `/api/state` 200 autenticado y 401 sin sesión, contraseña incorrecta →
  `/login?error=1`. El repo `biielfont/routerwr` ya es **público** y
  `check-for-updates` real en el QEMU en vivo da `status: up to date`
  (`latest=0.13.2`).
- **v0.13.2 — `check-for-updates` resolviendo DNS**: `services_dns_write_resolv_conf()`
  (`src/services.c`) escribe `/etc/resolv.conf` desde `/ip dns` (servidores
  estáticos + dinámicos del DHCP, sin duplicados; respeta `ROUTERWR_ROOT` vía
  `rw_path`) al arrancar, en `/ip dns set`, al aplicar lease DHCP y antes de
  cada descarga (`update.c fetch`). Antes la initramfs no tenía
  `/etc/resolv.conf` y `wget` fallaba con `bad address 'api.github.com'`.
  `fetch()` añade pista en 404 (repo privado/asset inexistente). Probado: host
  116 PASS, QEMU en vivo resuelve y hace TLS contra `api.github.com`; con
  `cli/cli` (público) y `rw.update_url=` de test: `latest=2.108.0
  available=yes`. **El repo `biielfont/routerwr` es privado y la API de GitHub
  devuelve 404 sin token**, así que el feed por defecto solo funcionará si el
  repo pasa a público (decisión pendiente del usuario).
- **v0.13.1 — Cliente DHCP en WAN y rutas re-aplicadas**: `config_apply_routes()`
  (`src/config.c`) emite siempre `net_route_add` (`CREATE|REPLACE`) para cada
  ruta deseada en vez de fiarse de la caché `g_route_applied`; así se recuperan
  las rutas que el kernel borra cuando desaparece la dirección de la subred
  (renovación del lease DHCP o borrado de una IP estática). `qemu-web-live.py`:
  `ether1` usa `/ip dhcp-client add interface=ether1` sobre la NIC user-mode de
  QEMU (internet por la conexión del host) y MACs `pcnet` fijas
  (`52:54:00:12:34:01/02`) para que el `software-id` sea estable. Probado: host
  111 PASS, `qemu-net-demo.py` 57 PASS, QEMU en vivo con `bound`, ping a 8.8.8.8
  y 1.1.1.1, licencia `RW-LAB-0001` válida y web HTTP 200 en
  `http://127.0.0.1:18080/login` (`localhost` puede resolver a IPv6 y colgarse).
- **v0.13 — Endurecimiento de licencias y actualizaciones**: verificación RSA
  movida a `src/rsa.c`/`src/rsa.h` (compartida por licencia y update). El
  manifiesto de update viaja firmado (`SHA256SUMS` + `SHA256SUMS.sig`, 512 hex,
  RSA-2048 PKCS#1 v1.5 SHA-256) y `src/update.c` lo verifica contra
  `src/update_prod_key.h` (`src/update_test_key.h` solo con
  `-DRW_LICENSE_TEST_KEY`) antes de leer checksums, instalar o aplicar en boot;
  TLS no es la defensa. `update_boot_apply()` reverifica manifiesto y hash del
  staged.
  reimportable, bloquea `install`. `license_update_allowed()` reverifica desde
  disco. Anti-rollback de reloj con `routerwr.seen` (margen 300 s). `software-id`
  v2: `routerwr-hwid-v2|board|model|serial|macs=<todas>|arch`. `ROUTERWR_HWID`,
  `ROUTERWR_ROOT`, `ROUTERWR_UPDATE_URL/ASSET`, `ROUTERWR_UPGRADE_TARGET` y
  `rw.update_url=` solo existen con `-DRW_LICENSE_TEST_KEY`; release usa
  `-D_FORTIFY_SOURCE=2 -fstack-protector-strong`, `strip` y falla si aparece
  `RW_TEST_KEY_ENABLED`. `tools/license.py`: `--hw` acepta
  `XXXX-XXXX-XXXX-XXXX`, `--id` opcional (`RW-YYYYMMDD-XXXXXX`), `sign-file`,
  `verify-file`, `mkhdr --kind update`. Clave privada de updates offline:
  `keys/update-signing-key.json` (no versionada); el workflow la toma del secret
  `RW_UPDATE_SIGNING_KEY` (ya configurado en el repo), firma `dist/SHA256SUMS`
  en `dist/SHA256SUMS.sig` y el job de release falla si falta la firma. Los
  jobs usan `runs-on: ubuntu-24.04` porque en Ubuntu 26.04 no hay
  `gcc-mips-linux-gnu`/`libc6-dev-mips-cross`. Release `v0.13.0` publicado y
  verificado (firma válida con la clave de updates de producción, checksums
  OK, sin material de test en los binarios). Probado: host 111 PASS, QEMU 239 PASS
  (`out/demo-v13-security.log`), release simulado en copia limpia (0 warnings,
  sin marcador ni overrides, clave de test rechazada, clave de producción
  aceptada).
- **v0.12 — Licencias RSA-2048 y actualizaciones firmadas**: licencias
  `RW1.<base64url(payload)>.<base64url(firma RSA-2048 PKCS#1 v1.5 SHA-256)>`
  con payload `v=1;id=...;holder=...;hw=<16 hex|any>;level=<basic|pro>;features=update,multiwan;issued=<unix>;expires=<unix|0>`;
  verificación en C puro (`src/license.c` + `src/sha256.c`), hardware-id
  `software-id` (SHA-256 de placa/modelo/serie/MAC/arquitectura; serie desde
  device-tree), persistencia atómica en `<dir conf>/routerwr.lic`. Claves:
  `prod-1` (`keys/signing-key.json`, offline, **no versionada**;
  `src/license_prod_key.h` pública) y `test-1` (`tests/keys/test-key.json`,
  `src/license_test_key.h`); `RW_RELEASE=1` en `scripts/build.sh` confía solo en
  `prod-1`, los builds locales/test también en `test-1`. CLI `/system license`
  (`print`, `import key=...|file=...|<pos>`, `remove`), `/system package update`
  (`print`, `check-for-updates`, `install`); `/system resource print` muestra
  `license`, `license-level` y `software-id`. El update consulta
  `https://api.github.com/repos/biielfont/routerwr/releases/latest`
  (`ROUTERWR_UPDATE_URL` / `rw.update_url=` lo sobrescriben), elige asset por
  arquitectura (`routerwr-mips`, `routerwr-x86_64`, `routerwr-arm64`), descarga
  con `wget` y verifica SHA-256 contra `SHA256SUMS`, hace staging en
  `<storage>/upgrade/routerwr-<ver>` + `state` + `check`/`notes`, y
  `update_boot_apply()` aplica el binario al arrancar
  (`ROUTERWR_UPGRADE_TARGET` o `/flash/rw/routerwr/routerwr`); `install` exige
  licencia válida con feature `update`. Web: System → License y System → Update,
  `license`/`update` en `/api/state`. Herramientas: `tools/license.py`
  (`genkey`, `mkhdr`, `sign`, `verify`, `inspect`, `selftest`),
  `tests/test_host.py` (70 PASS) y `scripts/release_notes.py`. Workflow
  `.github/workflows/build.yml` reescrito: pruebas host, build release
  (`RW_RELEASE=1`, host + mipsbe), `SHA256SUMS` y release al empujar tag
  `vX.Y.Z`. Probado en host (70 PASS) y en QEMU (233 PASS, registro
  `out/demo-v12-license.log`).
- **v0.11 — Enrutamiento real y multi-WAN**: `/ip route` guarda y aplica rutas
  IPv4 reales en la tabla principal del kernel con `dst-address`, `gateway`,
  `interface`, `distance` (métrica), `check-gateway=ping`, `blackhole`,
  `comment` y `disabled`; `add/set/remove/enable/disable/print/print detail`,
  `print where` y `export`/`import`. `config_apply_routes()` reconcilia las
  rutas deseadas (estáticas, blackhole y dinámicas del DHCP cliente) contra las
  aplicadas, sin dejar rutas huérfanas. Un hilo de salud hace ping ICMP al
  gateway cada 500 ms (2 fallos → `reachable=no`, 1 éxito → `reachable=yes`) y
  reaplica: con dos rutas por defecto de distinta `distance`, el tráfico sale
  por WAN1, conmuta a WAN2 si el gateway primario deja de responder o cae su
  interfaz, y vuelve a WAN1 al recuperarse; el masquerade existente funciona en
  la salida activa sin tocar reglas NAT. CLI y web (tabla de 9 columnas y
  formulario de 7 campos) completos; probado en QEMU con dos uplinks TAP reales
  y en Chromium real a 1440×900.
- **v0.10 — NAT real** (anterior): `/ip firewall nat` aplica de verdad `masquerade`,
  `src-nat` y `dst-nat` (con `to-ports`) mediante `iptables`; acepta direcciones,
  address lists, protocolo, `dst-port` e interfaces de entrada/salida. Se
  compilaron los módulos NAT del kernel Malta en `out/nat-modules/`
  (`nf_conntrack` con NAT, `nf_nat`, `iptable_nat`, `xt_nat`,
  `xt_MASQUERADE`), se cargan al arrancar y se añadieron `xt_tcpudp`/`xt_state`
  a la initramfs. CLI y web (tabla de 16 columnas y formulario de 12 campos)
  completos; probado en QEMU con ping WAN por masquerade y port forwarding HTTP
  por dst-nat en TAP, y en Chromium real a 1440×900.
- **v0.9** interfaz web rehecha como **copia visual exacta de WebFig 7.17** y **solo con funciones reales**: shell `#page.grid`, header real sin Safe Mode/undo/redo ni botones no funcionales, sidebar `#nav-menu` de 140 px con Search, Interfaces, Bridge, IP, System, Log y Tools; Quick Set de una columna y 900 px; tablas `.wndw`/`.table`; formularios `.form--item-width`/`.acc`/`.f-item`; login real y terminal blanco. Usa la hoja de estilos, fuentes e iconos/logo reales de WebFig 7.17 capturados de CHR como capa visual; HTML, JS, API y lógica son propios de RouterWR. Validada en Chromium real a 1440×900, 2026-12-16.
- Probado en **QEMU Malta MIPS big-endian** con kernel 5.6.3:
  login, interfaces, IPv4, rutas reales con métrica/blackhole/check-gateway,
  multi-WAN con failover y retorno, ping, bridge, VLAN, firewall (filtrado real),
  address lists de firewall con `src-address-list`/`dst-address-list`,
  NAT real con masquerade y dst-nat/port forwarding HTTP,
  export/import, usuarios, DHCP servidor, DHCP cliente, DNS UDP/TCP con caché,
  pools nombrados, registros DNS estáticos, cliente NTP/SNTP, redes DHCP con
  gateway/DNS/dominio/NTP por subred e interfaz web en TCP 80 copia visual exacta de WebFig 7.17.
- Prueba automática: `python3 scripts/qemu-demo.py` → 309 PASS (v0.32.0; consola/web con
  licencias/niveles/trial, IPv6 fase 2 (nd, dhcp-client, nat66), TAP, multi-WAN con dos TAP,
  fallback socket y bloqueo con trial vencido; el fallback omite 2 checks TCP de
  dst-nat por tramas cortas de `-netdev socket` con `pcnet`, el modo TAP los
  valida). Registro: `out/qemu-demo-run.log`.
- La web cubre todo el estado actual y **solo lo que RouterWR permite**: Search,
  Interfaces (Interface/Ethernet/VLAN), Bridge (Bridge/Ports), WireGuard (WireGuard/Peers), IP (ARP,
  Addresses, DHCP Client, DHCP Server con DHCP/Networks/Leases, DNS con
  Settings/Static/Cache, Firewall con Filter Rules/NAT/Address Lists, Pool, Routes con
  Comment/Dst. Address/Gateway/Distance/Check Gateway/Interface y formulario con
  Blackhole, IPv6 con Addresses/Routes/Neighbors/ND/DHCP Client y Firewall con
  Filter Rules/NAT), System
  (Backup, Export, Identity, License, Logging con Rules/Actions, NTP Client,
  Password, Resources, Scheduler, SNMP, SSH, Update, Users, Web), Log, Tools → Ping,
  Traceroute, DNS Lookup, Wake-on-LAN, Netwatch, Quick Set y Terminal real. Se quitaron
  los menús, pestañas, columnas,
  campos y botones sin backend (WiFi, WireGuard, Routing, Queues, Files,
  RADIUS, Supout, etc.), los campos DNS DoH, el antiguo Password, las columnas
  inventadas y las acciones no soportadas; Move solo aparece en Firewall y los
  leases solo tienen Remove. `/api/exec` devuelve `output`.
- La web se validó en Chromium real a 1440×900 contra `scripts/qemu-web-live.py`
  y comparada visualmente con capturas de CHR 7.17; capturas actualizadas en
  `docs/screenshots/` (01-login a 11-ip-routes). También se
  probaron en navegador: alta/baja de un Pool con selección y toolbar,
  formulario New Pool, Ping real (2 y 4 paquetes), Terminal con
  `/system identity print`, alta/baja y Enable/Disable en Address Lists,
  filtro con `src-address-list` desde el formulario, alta/baja de una regla
  NAT dst-nat con todos los campos en Firewall → NAT, alta/baja de una ruta con
  Check Gateway/Interface/Distance/Comment en IP → Routes (9 columnas, `th == td`)
  y revisión de menú, pestañas, columnas y campos en todas las pantallas.
- La prueba de red arranca un cliente BusyBox real en un segundo QEMU y
  demuestra lease, gateway, DNS con registro estático, caché, export/import,
  modo DHCP cliente y sincronización NTP usando un tercer QEMU BusyBox con
  `ntpd -n -l` como servidor stratum 1.
- La prueba multi-WAN (`scripts/qemu-multiwan-demo.py`, solo TAP) usa tres NICs
  y dos uplinks TAP reales (`10.10.1.1/24` y `10.10.2.1/24`); un responder
  AF_PACKET por `198.51.100.1` cuenta el tráfico masquerade. Demuestra WAN1,
  conmutación a WAN2 al matar el gateway primario, retorno a WAN1 al
  recuperarlo, y caída/recuperación de la interfaz `ether1`.
- El ED500 físico y la NAND **no se han tocado**.

## Comandos

```bash
cd routerwr
ROUTERWR_LAB_PASSWORD='<pass>' python3 scripts/qemu-web-live.py --bind 127.0.0.1  # QEMU solo loopback, admin con contraseña
python scripts\web-lan-relay.py      # en Windows: 0.0.0.0:80 -> 127.0.0.1:18080 para verlo en la LAN
python scripts\web-lan-relay.py --stop
sh scripts/build.sh          # host + MIPS + initramfs router y cliente
sh scripts/build-arch.sh     # estáticos x86_64/mips/arm64/armhf/i686/riscv64/powerpc + .rw
python3 tests/arch_selftest.py # ejecuta cada binario con qemu-user (48 checks)
sh scripts/mkimage-x86.sh    # ISO instalador x86_64 BIOS+UEFI (funciona sin root): out/routerwr-x86_64.iso
python3 tests/image_selftest.py # instala en disco virtual y prueba persistencia en QEMU BIOS/UEFI (28 checks, requiere OVMF opcional)
python3 scripts/mkpackage.py --version X --arch x86_64 --binary out/routerwr-x86_64 --out out/routerwr-x86_64.rw
python3 tests/ipv6_selftest.py # IPv6 real en unshare -n: netlink, NDP, firewall, web (68 checks, root)
python3 tests/ipv6_phase2_selftest.py # IPv6 fases 2-3 en unshare -n: ping, RA, DHCPv6 (cliente/servidor y leases persistentes), check-gateway, NAT66, DHCPv6 server (136 checks, root)
python3 tests/dns_selftest.py  # DNS real en unshare -n, UDP/TCP 53 IPv4/IPv6 + NTP server + caché persistente (68 checks, root)
python3 tests/dhcp_selftest.py # DHCP avanzado en unshare -n: options, option sets, Offer/Ack y relay reales, lease persistente, web (69 checks, root)
python3 tests/snmp_selftest.py # SNMPv2c sobre harness (15 checks)
python3 tests/tls_ssh_selftest.py # HTTPS/TLS, certificado, sesión, SSH password/publickey, rekey (61 checks, root)
python3 tests/wg_selftest.py # WireGuard real en unshare -n: TUN/UDP, handshake con kernel y peer Python, rutas, web (56 checks, root)
sh scripts/qemu-run.sh       # consola interactiva
python3 scripts/qemu-demo.py # ver docs/TESTING.md (v0.17.0): sin revocación, niveles/trial, update firmado sin licencia, web endurecida, TAP, multi-WAN y fallback
python3 tests/test_host.py   # ver docs/TESTING.md (v0.17.0): licencias, niveles, trial/bloqueo, update firmado, reloj y KDF de contraseñas
python3 scripts/qemu-net-demo.py # 57 PASS, DHCP cliente/servidor, DNS y export en QEMU
python3 scripts/qemu-web-live.py # QEMU con web en 127.0.0.1:18080 para navegador
python3 scripts/qemu-web-live.py --stop
```

- Kernel QEMU: `/opt/routerwr/malta-validation/vmlinux` (snapshot fijado con
  sus `.ko`; lo prefieren `mkinitramfs.sh` y los scripts QEMU). Si no existe,
  se usa `/opt/ros-port/malta-src/vmlinux`. **No depender del árbol
  `/opt/ros-port/malta-src` en vivo**: el otro proyecto lo recompila (pasó a
  netfilter/NAT integrados y `br_init` anulado con `bridge2.ko` propio) y
  cambia los módulos debajo. `mkinitramfs.sh` omite módulos integrados
  (`modules.builtin`) y `.ko` más antiguos que `vmlinux`. Los módulos NAT se
  compilan con `sh scripts/build-nat-modules.sh` y quedan en `out/nat-modules/`.
- Toolchain: `/opt/toolchain/bin/mips-buildroot-linux-gnu-gcc`.
- CPU obligatoria en QEMU: `24Kf` (P5600 rompe el userland de este kernel).
- Login inicial: `admin` + contraseña vacía.

## Siguiente

Hoja de ruta completa y estado hecho/no hecho en `docs/GAP_ASSESSMENT.md` (secciones 2, 4 y 5). Extras de release completados en v0.28.0 (`.rw` + ISO live x86_64), v0.29.0 (ISO instalador con persistencia en disco BIOS+UEFI, release solo `.rw` + ISO, login vacío rechazado), v0.30.0 (HTTPS/TLS en la web y servidor SSH), v0.31.0 (persistencia de leases DHCP/DHCPv6 y caché DNS) y v0.32.0 (WireGuard); el orden de producto sigue:

1. Backend de firewall/colas propio por netlink (quitar `iptables`/`ip6tables`; mangle/raw/helpers, colas HTB/CAKE, torch).
2. Routing dinámico (OSPF, luego BGP/RIP), VRRP, policy routing/tablas alternas.
3. Resto (ver `docs/GAP_ASSESSMENT.md` §5): IPv6 fase 4 (NPTv6, NDP editable, route preference, IA_PD servidor, NAT66 en QEMU), PERFIL `ed500` con `lan1..lan4`, resto de VPN (IPsec/OVPN/L2TP), PPPoE/DDNS/UPnP, DNS DoH/DNSSEC, SNMP v3/traps, scheduler endurecido, Netwatch TCP/HTTP, API REST/WebSocket, Safe Mode, RADIUS/802.1X, Argon2/PBKDF2 y bloqueo de consola.

## Reglas

- No escribir NAND ni tocar el ED500 desde este proyecto.
- No incluir código de MikroTik. Excepción autorizada por el usuario para la
  capa visual: se usa la hoja de estilos e iconos de WebFig 7.17 capturados de
  CHR para que la interfaz sea reconocible; la tipografía es Inter (OFL), el
  logo y el login son propios de RouterWR, y la lógica, el HTML y el JavaScript
  son propios.
- No declarar una función terminada sin prueba reproducible.
- Mantener el binario sin dependencias externas salvo el backend opcional de
  firewall.
- Actualizar `docs/TESTING.md` con cada prueba real.
- La prueba de red usa un puente TAP temporal; si no hay permiso, cae a
  `-netdev socket`. El modo TAP valida ARP real y es el predeterminado. El
  fallback socket descarta tramas Ethernet cortas (<60 bytes), así que omite el
  SYN/TCP de port forwarding; no debilitar la prueba TCP de TAP por eso.
- No dejar procesos QEMU, TAP ni puentes vivos al terminar una prueba.
- No matar procesos QEMU ajenos: otro chat trabaja en `routeros-port`.
