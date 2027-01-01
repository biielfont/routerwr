# Registro de pruebas

> La revocación de licencias se eliminó por completo en v0.17.0; las
> menciones de entradas anteriores se retiraron al quitar la función.

## 2027-01-01 — v0.32.0: WireGuard (interfaces, peers, handshake real y rutas)

**Cambios probados**

- **Implementación (`src/wg.c`/`.h`, nuevo)**: WireGuard completo en C puro
  sobre `crypto.c`, sin dependencias. Noise_IKpsk2
  (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, `WireGuard v1 zx2c4
  Jason@zx2c4.com`), mensajes de iniciación (148 B), respuesta (92 B), cookie
  (64 B, MAC2 con ceros) y transporte (cabecera 16 B, nonce = 4 ceros +
  contador LE64). MAC1 con la clave pública del destinatario, MAC2 y límite
  `WG_INIT_RATE` (10 ms) contra floods, TAI64N con rechazo de timestamps
  repetidos, contador anti-replay de 64 bits, `WG_REKEY_AFTER` 120 s,
  `WG_REJECT_AFTER` 180 s, reintento cada 5 s, keepalive pasivo 10 s.
  Dispositivo TUN real (`/dev/net/tun`, `IFF_TUN|IFF_NO_PI`, MTU 1420),
  UDP IPv4+IPv6 (`IPV6_V6ONLY`), hilo propio con `poll()` sobre TUN y ambos
  sockets (20 ms), keepalive persistente por peer, roaming de endpoint cuando
  no está configurado y rutas `allowed-address` en la tabla principal
  (`net_route_add`/`net_route6_add`/del, métrica 0) que se retiran al borrar
  el peer o la interfaz.
- **Configuración (`src/config.h`/`.c`)**: `RW_IF_WIREGUARD`,
  `rw_iface.listen_port/private_key/comment` y estado en ejecución
  `wg_public`/`wg_active`; `rw_wg_peer` (`interface`, `public_key`,
  `preshared_key`, `allowed_address`, `endpoint_address`, `endpoint_port`,
  `persistent_keepalive`, `comment`, `disabled`) con hasta 32 peers por
  interfaz y 16 dispositivos. Export/import con `/interface wireguard add
  name=... listen-port=... mtu=... private-key="..." comment="..."` y
  `/interface wireguard peers add interface=... public-key="..."
  preshared-key="..." allowed-address=... endpoint-address=...
  endpoint-port=... persistent-keepalive=... disabled=no comment="..."`,
  omitiendo los valores por defecto (13231/1420) y `disabled=no`.
- **CLI (`src/cli.c`, `src/cli_internal.h`, `src/commands.c`)**:
  `/interface wireguard print|print detail|add|set|remove|enable|disable` y
  `/interface wireguard peers print|print detail|add|set|remove|enable|disable`,
  con `[find name=wg0]` / `[find interface=wg0]` / `[find public-key=<b64>]`,
  claves base64 de 32 B validadas, `name is required and must have 1-15
  characters`, `cannot rename a WireGuard interface; remove and re-add`,
  `bad allowed-address`, `endpoint-port requires endpoint-address`,
  `bad persistent-keepalive`, y `set` atómico que no deja cambios parciales.
- **Web (`src/web.c`, `web/app.js`, `src/web_assets.c`)**: `/api/state` añade
  `wgIfs` (nombre, puerto, MTU, claves, comentario, disabled, active) y
  `wgPeers` (interface, claves, allowed-address, endpoint, keepalive,
  handshake, rx/tx, comentario, disabled); menú WireGuard con pestañas
  WireGuard/Peers, formularios New WireGuard Interface y New WireGuard Peer,
  toolbar Enable/Disable/Remove y refresco del estado en ejecución tras aplicar
  un cambio. `web_assets.c` regenerado (1639276 B).
- **Servicios (`src/services.c`)**: `wg_thread_start()` en `services_start()`.
- **Versión**: `RW_VERSION` → `0.32.0` (`src/util.h`, fecha 2027-01-01).
- **Pruebas**: `tests/crypto_selftest.c` (nuevo) valida los KAT de
  ChaCha20-Poly1305, BLAKE2s, SipHash-2-4 y X25519 usados por WireGuard
  (vectores conocidos y derivación RFC 7748).
- **Pruebas**: `tests/wg_selftest.py` (nuevo, `unshare -n`, root)
  **56 PASS / 0 FAIL**: CLI/print/detail/export/import offline con claves
  explícitas y generadas (la pública se deriva de la privada), rechazos y
  `set` atómico, alta/baja de wg0/wg1, peers y protecciones; después en vivo:
  enlaces TUN `wg0`/`wg1` con MTU 1420 y direcciones aplicadas, sockets UDP
  ligados a 13231/13232, peer de kernel configurado por netlink, **handshake
  iniciado por RouterWR con PSK y ping real 10.9.0.2 → 0 % loss**,
  **handshake iniciado por el kernel con roaming del endpoint y ping a
  10.10.0.1**, peer Python independiente (PSK, keepalive 1 s) con keepalives
  tras el handshake y eco ICMP cifrado a través del TUN, contadores
  `lastHandshake`/`rxBytes`/`txBytes`/`currentEndpoint` en `/api/state`, logs
  del listener y de los rechazos, negativos (MAC1 incorrecto, clave estática
  desconocida, timestamp repetido → sin respuesta), `print detail`/peers en
  vivo, borrar un peer retira su ruta `allowed-address`, y disable/enable/
  remove de `wg1` recrea el dispositivo y reaplica dirección y ruta.
- **Pruebas**: UI web con Chrome headless 1440×900 **14 PASS / 0 FAIL**
  (menú y página WireGuard, tabla vacía con columnas reales, formulario New
  Interface → dispositivo activo con claves, captura en
  `docs/screenshots/14-wireguard.png`, pestaña Peers con columnas y
  formulario, fila del peer con endpoint/keepalive/`never`, toolbar
  Enable/Disable/Remove, búsqueda, 0 errores de consola).
- **Regresión**: `tests/test_host.py` **435 PASS**, `scripts/qemu-demo.py`
  **309 PASS / 0 FAIL**, `tests/dhcp_selftest.py` 69/0,
  `tests/dns_selftest.py` 68/0, `tests/ipv6_selftest.py` 68/0/1,
  `tests/ipv6_phase2_selftest.py` 136/0/1, `tests/tls_ssh_selftest.py` 61/0,
  `tests/snmp_selftest.py` 15/0, `tests/arch_selftest.py` 48/0,
  `sh scripts/build.sh` rc=0 (solo el aviso conocido de `getaddrinfo` en
  MIPS), `sh scripts/build-arch.sh` rc=0 (7 binarios + 7 `.rw`),
  `tools/license.py selftest` ok, `node --check web/app.js` OK.

## 2026-12-31 — v0.31.0: persistencia de leases DHCPv6 y caché DNS

**Cambios probados**

- **Estado dinámico persistente (`src/services.c`)**: bloque "Dynamic state
  persistence" con `state_file_path()` (directorio de `board_config_path()`;
  `etc/` junto a la configuración, o `ROUTERWR_ROOT/etc` en pruebas) y helpers
  `hex_nibble()`, `hex_decode()`, `parse_long_strict()` y `parse_u32_strict()`.
  - **Leases DHCPv6**: `v6_leases_save_locked()` escribe
    `etc/routerwr-dhcp6-leases.state` (cabecera `# RouterWR DHCPv6 leases v1` y
    una línea `lease iface= osname= duid=<hex> iaid= address= hostname= bound=
    expires=` por lease no caducado) con `rw_write_file_atomic()`; se llama bajo
    `config_lock()` tras cada mutación de `g_v6_leases` (Solicit con Rapid
    Commit, Request, Renew/Rebind, Release/Decline) y desde la limpieza de
    `dhcp6_server_thread()` (caducados, servidor borrado o prefijo cambiado)
    solo si hubo cambios. `v6_leases_load_locked()` se ejecuta en
    `services_start()` antes de lanzar los hilos: valida DUID hex, IAID, IPv6 y
    fechas, descarta líneas malformadas o caducadas y registra `dhcp6:
    restored N persisted lease(s) from ...` / `ignored N invalid lease state
    line(s)`.
  - **Caché DNS**: `dns_cache_load()` carga `etc/routerwr-dns-cache.state`
    (`entry qtype= qclass= ttl= expires= name=<b64> data=<b64> resp=<b64>` con
    `rw_b64_encode()`/`rw_b64_decode()`) al arrancar, descartando caducadas y
    malformadas (`dns: restored N cached entries` / `ignored N invalid cache
    state line(s)`). Cada mutación marca `g_dns_cache_dirty` (0 limpio, 1
    cambiado, 2 cambiado y un tick en silencio) y el nuevo hilo
    `state_persist_thread()` (cada 1 s, lanzado en `services_start()`) llama a
    `dns_cache_persist_tick()`, que escribe con `rw_write_file_atomic()` solo
    tras un segundo sin cambios (una ráfaga de consultas se agrupa en una
    escritura).
  - **DHCPv4**: ya persistía en `etc/routerwr.conf` (`config_save()` en
    `lease_commit`/`lease_release`, líneas `/ip dhcp-server lease add ...
    expires=<epoch>`), ahora verificado de extremo a extremo.
- **Versión**: `RW_VERSION` → `0.31.0` (`src/util.h`, fecha 2026-12-31).
- **Pruebas**: `tests/tls_ssh_selftest.py` lee la versión esperada de
  `src/util.h` en la comprobación de `ssh-keyscan` (ya no fija `0.30.0`);
  `tests/ipv6_phase2_selftest.py`: `capture_ra()` señala con `cap_ready` cuando
  el socket AF_PACKET está ligado y la prueba espera ese evento en vez de un
  `sleep` fijo (elimina una carrera que podía perder la RA inmediata bajo
  carga).

**Pruebas**

- **`tests/dhcp_selftest.py`**: **69 checks / 0 failed** (+5): la lease dinámica
  está en `etc/routerwr.conf` con `expires=` y el hostname; tras reiniciar
  `--service`, `/ip dhcp-server lease print detail` y `/api/state.leases`
  muestran la misma IP/MAC/hostname en `bound` (`dynamic=yes`), y un cliente que
  hace DISCOVER con esa IP y MAC recibe la misma dirección.
- **`tests/ipv6_phase2_selftest.py`**: **136 checks / 0 failed / 1 skipped**
  (+5): el lease DHCPv6 se escribe en `etc/routerwr-dhcp6-leases.state`
  (`address`, `duid`, `iaid`, `hostname=-`); se añaden al fichero una línea
  corrupta y otra caducada, se reinicia el servicio y solo se restaura el lease
  válido (misma IP/DUID/IAID/interfaz, `expires` futuro); un RENEW tras el
  reinicio conserva la dirección; al borrar el servidor DHCPv6 el fichero queda
  sin leases.
- **`tests/dns_selftest.py`**: **68 checks / 0 failed** (+2): la caché se
  escribe en `etc/routerwr-dns-cache.state` (`entry ... expires=`) y, tras
  reiniciar el servicio con el upstream falso cerrado, `upstream.lan` se
  responde desde la caché persistida.
- **Regresión completa (build v0.31.0)**: `sh scripts/build.sh` rc=0 (solo el
  warning conocido `getaddrinfo` de MIPS), `sh scripts/build-arch.sh` rc=0 (7
  binarios + 7 `.rw`), `tests/test_host.py` **435 PASS**,
  `tests/snmp_selftest.py` 15/0, `tests/ipv6_selftest.py` 68/0/1,
  `tests/arch_selftest.py` 48/0, `tests/tls_ssh_selftest.py` **61 PASS / 0 SKIP
  / 0 FAIL**, `scripts/qemu-demo.py` **309 PASS / 0 FAIL**,
  `tools/license.py selftest` ok, `node --check web/app.js` OK (sin cambios en
  `web/`); sin procesos `routerwr-host`/QEMU propios residuales.

## 2026-12-31 — v0.30.0: HTTPS/TLS en la web y servidor SSH

**Cambios probados**

- **Criptografía propia (`src/crypto.c`/`.h`, `src/util.c`/`.h`, `src/rsa.c`/`.h`)**:
  SHA-512, HMAC-SHA256, HKDF, AES-128 CTR/GCM, X25519, Ed25519, P-256 ECDSA
  sign/verify y comparación en tiempo constante en C puro sin dependencias;
  `rw_random_bytes()` y base64 en `util.c`; verificación RSA generalizada a
  claves de 2048–4096 bits (`BN_LIMBS 128`). `src/tls.c`/`.h`: TLS 1.3
  (`TLS_AES_128_GCM_SHA256`, X25519 con HelloRetryRequest, HKDF-SHA256,
  certificado autofirmado ECDSA P-256 `ecdsa_secp256r1_sha256`,
  Finished/CertificateVerify), PEM y gestión del certificado.
- **Web HTTPS (`src/web.c`, `src/config.h`/`.c`, `web/app.js`)**: estado TLS
  thread-local, `web_conn_serve(fd, use_tls)`, `web_https_thread` supervisora
  que sigue en caliente `config.web.https_enabled/https_port` y llama a
  `tls_cert_ensure()` (`etc/routerwr-tls.crt`/`.key`, clave 0600, logs
  `generated self-signed ECDSA P-256 TLS certificate` /
  `regenerated self-signed TLS certificate`); HTTP 80 sigue activo y con
  `redirect-http=yes` responde 308 a la URL HTTPS. HTTPS activo por defecto en
  TCP 443 (`RW_WEB_HTTPS_PORT`), `session-timeout` configurable (`never` o
  duración; `session_expiry()` y expiración evaluada en cada `session_check`).
  `/api/state` añade `web` (`httpsEnabled`, `httpsPort`, `redirectHttp`,
  `sessionTimeout`, `httpPort`, `httpsActive`, `certificate{present,subject,
  serial,notBefore,notAfter,fingerprint,keyAlg,keyBits}`) y `ssh`.
  CLI `/system web print|set|certificate print|add` (`M_SYSTEM_WEB`,
  `M_SYSTEM_WEB_CERT`); `set` sobre `certificate` regenera en vivo e imprime
  `certificate regenerated: <fp>`.
- **SSH (`src/ssh.c`/`.h`, `src/services.c`, `src/config.h`/`.c`)**:
  `SSH-2.0-RouterWR_<ver>` (`ssh-keyscan` lo lee), KEX
  `curve25519-sha256[@libssh.org]`, host key ECDSA P-256 persistente en
  `etc/routerwr-ssh-host.key` (hex 64, 0600), `aes128-ctr` + `hmac-sha2-256`
  (encrypt-and-MAC), EXT_INFO `server-sig-algs`, userauth `password`
  (`config_check_password` y usuario no `disabled`) y `publickey`
  (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa` con firma `rsa-sha2-256`),
  máximo 8 intentos, canal `session` (`pty-req`/`env`/`window-change`,
  `shell` con `cli_term_create(user,0,1)` + `cli_io_lock`, `exec` con memfd
  32768 B), rekey por KEXINIT, máximo 8 conexiones, timeout de handshake 60 s;
  `exec` denegado al grupo `read` (`permission denied: read-only user`) pero
  el shell funciona. `ssh_thread` sigue `enabled/port` en caliente;
  `ssh_start()` se llama desde `services_start()`. CLI `/system ssh
  print|set|key add|set|remove|print|enable|disable` (`M_SYSTEM_SSH`,
  `M_SYSTEM_SSH_KEY`); `add_ssh_key` acepta `type base64 [comment]` en `key=` y
  exporta RSA como `type="ssh-rsa"`; errores `key already exists`,
  `malformed public key`, `no such user`, type mismatch, `no such SSH key`.
- **UI web (System → Web y System → SSH)**: `renderWeb()` (HTTPS enable, puerto,
  redirect, session timeout, estado HTTP/HTTPS, versión TLS, datos del
  certificado y botón Regenerate) y `renderSsh()` (enabled, puerto,
  password/public-key auth, estado, host key, tabla de claves con
  New/Enable/Disable/Remove), formulario `ssh-key` en `addFormDef`, ramas
  `web-set`/`ssh-set`/`ssh-key-add` en `handleForm`, entradas en `MENU`,
  `ALIASES` y `SEARCH_INDEX`, y refresco de solo los textos de estado en
  `pollTraffic`. `web_assets.c` regenerado con `scripts/mkweb.py`;
  `node --check web/app.js` OK.

**Pruebas**

- **`tests/tls_ssh_selftest.py` (nuevo)**: **61 PASS / 0 SKIP / 0 FAIL** con
  `routerwr-host` compilado con `-DRW_LICENSE_TEST_KEY` en `ROUTERWR_ROOT`
  temporal: defaults y errores de `/system web`/`/system ssh` por CLI, `set`
  persistente, claves add/print/disable/enable y todos los errores anteriores,
  `certificate add/print` y ficheros 0600, export/import (incluido
  `disabled=yes comment=...` con `type="ssh-rsa"`), arranque `--service
  --web-port --web-bind 127.0.0.1`, handshake TLS 1.3 por HTTPS y huella servida
  == CLI, `GET /login` HTTPS, login HTTPS + cookie, `/api/state` con bloques
  `web`/`certificate`/`ssh`, redirect 308 y vuelta a 200, `session-timeout=2s`
  expira la cookie y `never` no expira, regeneración de certificado en vivo
  (huella servida/state/CLI nueva, serial nuevo, clave 0600), HTTPS
  disable/enable en caliente (API por HTTP cuando HTTPS está apagado), host key
  0600 de 64 hex, `ssh-keyscan` con `SSH-2.0-RouterWR_0.30.0`, login OpenSSH con
  claves ed25519/ecdsa/rsa, `public-key-auth=no` rechaza y `=yes` restaura,
  clave deshabilitada rechaza y re-habilitada funciona, rekey OpenSSH
  `RekeyLimit=512` en exec (`newkeys >= 3`) y en shell (`newkeys >= 4`, dos
  identidades) con la misma host key, SSH disable/enable en caliente (conexión
  rechazada), paramiko: password OK, password mala rechazada, `op` (grupo
  `read`) exec denegado rc 1 y shell print OK, `password-auth=no` rechaza y
  `=yes` restaura, y log con `HTTPS management UI listening on TCP <p>`,
  `SSH server listening on TCP <p>`, `ssh user admin logged in`,
  `regenerated self-signed TLS certificate` y `SSH server stopped`.
  (Diagnóstico durante la prueba: con umbrales de rekey extremos
  `REKEY_PACKETS=2/3` el cliente paramiko se bloquea en su propio hilo lector
  al recibir `CHANNEL_CLOSE`; no es un fallo del servidor — el rekey se
  verificó con OpenSSH `RekeyLimit=512` en shell y exec.)
- **UI web con Chrome headless 1440×900** (CDP sobre HTTPS, certificado
  autofirmado ignorado): **24 PASS / 0 FAIL**, sin errores de consola ni
  excepciones: login HTTPS, System → Web muestra ajustes y certificado (huella
  de 64 hex, Subject/Serial/Not Before/Not After/Key/Fingerprint), `web-set`
  aplica `redirect-http=yes` y lo quita, botón Regenerate cambia la huella,
  puerto inválido `70000` se rechaza con toast de error y la config no cambia,
  System → SSH muestra ajustes y 3 claves con botones Disable/Remove, el
  formulario New SSH Key lista usuarios y añade la 4.ª clave (`ui-extra`,
  `ssh-ed25519`), Disable/Enable/Remove por fila, `ssh-set` apaga y enciende el
  servidor en caliente (estado `stopped`/`running`), alterna password/public-key
  auth, y la búsqueda encuentra SSH y Web. Capturas nuevas:
  `docs/screenshots/12-system-web.png` y `docs/screenshots/13-system-ssh.png`.
- **Regresión completa (build v0.30.0)**:
  `sh scripts/build.sh` rc=0, `sh scripts/build-arch.sh` rc=0 (7 binarios +
  7 `.rw` + initramfs), `tests/test_host.py` **435 PASS**,
  `tests/snmp_selftest.py` 15/0, `tests/ipv6_selftest.py` 68/0/1,
  `tests/ipv6_phase2_selftest.py` 131/0/1, `tests/dns_selftest.py` 66/0,
  `tests/dhcp_selftest.py` 64/0, `tests/arch_selftest.py` 48/0,
  `scripts/qemu-demo.py` **309 PASS / 0 FAIL**, `tools/license.py selftest` ok,
  `node --check web/app.js` OK; sin procesos `routerwr-host`/QEMU residuales.
- **ISO instalador y persistencia (regresión)**: `sh scripts/mkimage-x86.sh`
  rc=0 (`out/routerwr-x86_64.iso` 70 785 024 B, initramfs instalador
  32 211 328 B, initramfs sistema 7 955 619 B) y `tests/image_selftest.py`
  **28 PASS / 0 FAIL** (14 BIOS + 14 UEFI con el binario v0.30.0: instalación
  en disco virtual, arranque de disco, login web/estado/DHCP/CLI, cambio de
  identidad y contraseña, `/system reboot` y persistencia).

## 2026-12-30 — v0.29.0: ISO instalador con disco persistente, login vacío rechazado y release solo `.rw`

**Cambios probados**

- **ISO instalador x86_64 (`scripts/mkimage-x86.sh`)**: la ISO ya no es live en
  RAM. Arranca directo en un instalador BusyBox (una sola entrada GRUB
  `RouterWR Installer`, sin menú serie ni consola de depuración): lista discos
  de `/sys/block/*` de al menos 64 MiB, pide el disco destino por `tty0`
  (la pregunta se ecoa también a `ttyS0`), confirma `[y/N]`, escribe el MBR con
  el core de GRUB BIOS (`bios-grub.bin`, 295 sectores), crea una partición
  0x0c FAT32 con etiqueta `ROUTERWR` y 2 MiB de hueco BIOS, copia `vmlinuz`,
  `initramfs.cpio.gz` del sistema instalado, `routerwr`, `BOOTX64.EFI`,
  `grub-pc/*`, `grub.cfg` y un `/etc/routerwr.conf` por defecto (identidad
  `RouterWR` + cliente DHCP en `ether1`), y reinicia. El initramfs del sistema
  instalado monta la partición en `/persist` y hace bind-mount de `/persist/etc`
  → `/etc`, `/persist/var/log` → `/var/log` y `/persist/routerwr` →
  `/routerwr`; GRUB del disco arranca con `timeout=0` en BIOS y UEFI.
- **Persistencia en FAT32 (`src/util.c`/`.h`, `src/config.c`, `src/update.c`)**:
  nuevo `rw_fsync_parent(path)` que abre el directorio padre y hace `fsync`;
  tras cada `rename` atómico (`config_save`, `rw_write_file_atomic`,
  `package_extract`, copia del binario en `update_boot_apply` y staging
  `.rw`) se llama para que la entrada del directorio llegue al disco. El
  initramfs instalado incluye `touch` y `ln`. Comprobado que un reinicio
  limpio (`/system reboot`, que hace `sync` antes de `reboot`) conserva
  identidad, contraseña y configuración en un disco virtual FAT32, sin
  corrupción del sistema de ficheros.
- **Login vacío (`web/login.html`, `src/web.c`, `src/cli.c`)**:
  `handle_login()` rechaza `user[0] == '\0'` → `/login?error=1`; `cli_login()`
  rechaza usuario vacío con `Login failed, incorrect username or password` sin
  pedir contraseña; la página de login ya no lleva `value="admin"` ni
  `data-defaultuser`. `src/web_assets.c` regenerado con `scripts/mkweb.py`.
- **Actualizador (`src/update.c`)**: `update_boot_apply()` usa `/routerwr` como
  destino en un sistema x86_64 instalado cuando `/routerwr` es un fichero
  regular en otro dispositivo que `/` (el binario persistente montado por el
  initramfs del sistema), en vez de registrar "no persistent boot target".
- **GRUB BIOS sin root (`scripts/mkimage-x86.sh`)**: el paso 7 del CI
  (`ubuntu-24.04`, usuario sin privilegios) fallaba en `grub-bios-setup`
  (`guessing the root device failed`, necesita abrir el disco del host). Ahora
  `mkimage-x86.sh` embebe `core.img` en el hueco del MBR con un paso Python
  determinista: `boot.img` recibe BPB y tabla de particiones del MBR sintético,
  `kernel_sector=1`, `boot_drive=0xff` y los dos NOP del chequeo de unidad;
  `core.img` se escribe en LBA 1 con su blocklist contiguo (inicio 2, longitud
  sectores del core − 1, segmento 0x820) y redundancia Reed-Solomon 0 (el
  código de arranque la omite con redundancia 0). Verificado construyendo la
  ISO como usuario sin privilegios en un chroot Ubuntu 24.04 (rc=0, ISO
  55 695 360 B, `bios-grub.bin` 148 480 B) y ejecutando
  `ROUTERWR_IMAGE=... python3 tests/image_selftest.py` → **28 PASS / 0 FAIL**.
- **Release e CI (`.github/workflows/build.yml`)**: `dist/` y el release
  publican solo los 7 `routerwr-<arch>.rw`, `routerwr-x86_64.iso`,
  `SHA256SUMS` y `SHA256SUMS.sig`; los binarios crudos duplicados ya no se
  suben (siguen en `out/` para las pruebas). El check de claves de test extrae
  el payload de cada `.rw`. Dependencias nuevas: `kmod`, `squashfs-tools`,
  `qemu-utils`, `ovmf`.
- **Pruebas**: `tests/image_selftest.py` reescrito: para BIOS y UEFI arranca la
  ISO con un disco virtual vacío y conduce el instalador por el monitor de
  QEMU (`sendkey`), espera instalación+reinicio, arranca el disco solo, valida
  web/login/`/api/state`/lease DHCP/CLI, cambia identidad y contraseña de
  `admin`, reinicia con `/system reboot`, vuelve a arrancar y comprueba que la
  contraseña vacía antigua ya no entra, que la nueva contraseña y la identidad
  persisten y que la CLI funciona → **28 PASS / 0 FAIL** (14 por firmware).
  `scripts/qemu-demo.py` añade 3 checks (login sin prefill, usuario vacío web
  rechazado, usuario vacío por consola rechazado) → **309 PASS / 0 FAIL**.
  `tests/test_host.py` **435 PASS**.

**Comandos**

```bash
sh scripts/build.sh                                  # 0 errores (solo aviso getaddrinfo MIPS)
python3 tests/test_host.py                           # 435 PASS
python3 tests/arch_selftest.py                       # 48 checks, 0 failed
python3 tools/license.py selftest                    # selftest ok
python3 tests/snmp_selftest.py                       # 15 checks, 0 failed
python3 tests/dhcp_selftest.py                       # 64 checks, 0 failed
python3 tests/dns_selftest.py                        # 66 checks, 0 failed
python3 tests/ipv6_selftest.py                       # 68 checks, 0 failed, 1 skipped
python3 tests/ipv6_phase2_selftest.py                # 131 checks, 0 failed, 1 skipped
RW_NO_INITRAMFS=1 sh scripts/build-arch.sh           # 7 binarios + 7 .rw
sh scripts/mkimage-x86.sh                            # out/routerwr-x86_64.iso (también sin root)
python3 tests/image_selftest.py                      # 28 PASS / 0 FAIL (BIOS + UEFI)
python3 scripts/qemu-demo.py > out/qemu-demo-run.log 2>&1   # 309 PASS / 0 FAIL
node --check web/app.js                              # OK
```

**Resultado host y multiarquitectura**

- `Host license/update tests: 435 PASS` sin fallos.
- `tests/arch_selftest.py`: 48/0 en 7 arquitecturas.
- `tests/dhcp_selftest.py` 64/0, `tests/dns_selftest.py` 66/0,
  `tests/ipv6_selftest.py` 68/0/1, `tests/ipv6_phase2_selftest.py` 131/0/1,
  `tests/snmp_selftest.py` 15/0, `tools/license.py selftest` ok.
- `scripts/build.sh`: 0 errores (solo el aviso conocido `getaddrinfo` de MIPS).
  Paquetes `.rw` del build de test: `out/routerwr-x86_64.rw` 3 280 056 B (los
  demás entre 2 576 762 B y 3 306 584 B).

**Resultado instalador y persistencia (`tests/image_selftest.py`: 28 PASS / 0 FAIL)**

- BIOS (SeaBIOS) y UEFI (`/usr/share/ovmf/OVMF.fd`): 14 checks cada uno — la
  ISO arranca y pide el disco, confirma el borrado, instala y reinicia;
  el disco arranca solo con web `/login` 200, login `admin` + contraseña vacía,
  `/api/state` (`identity: RouterWR`, `version: 0.29.0`, `ether1`), lease DHCP
  `10.0.2.15` en `ether1`, `/system identity set name=DiskRouter` y
  `/user set admin password=persist123` aceptados; `/system reboot` limpio;
  tras el segundo arranque la contraseña vacía antigua es rechazada
  (`/login?error=1`), `admin`/`persist123` entra, `/api/state` devuelve
  `identity: DiskRouter` y `/system identity print` por `/api/exec` funciona.
- Artefactos del build local: `out/initramfs-installer.cpio.gz` 31 837 071 B,
  `out/initramfs-system.cpio.gz` 7 767 792 B, `out/routerwr-x86_64.iso`
  70 408 192 B. No queda ningún proceso QEMU vivo al terminar.

**Resultado QEMU MIPS (`out/qemu-demo-run.log`: 309 PASS, 0 FAIL)**

- Suite completa en verde con los 3 checks nuevos de login vacío; el resto de
  checks (actualización `.rw`, licencias/niveles/trial, IPv6, DNS/NTP, DHCP
  opciones/option sets/relay, firewall/NAT, multi-WAN, web) siguen en verde.

## 2026-12-30 — v0.28.0: paquetes `.rw` e ISO live x86_64 (BIOS+UEFI)

**Cambios probados**

- **Paquete `.rw`**: nuevo `scripts/mkpackage.py` que empaqueta
  `routerwr-<arch>` en un contenedor determinista con cabecera ASCII
  `RWRW1`, líneas `asset=routerwr-<arch>.rw`, `version=<ver>`, `arch=<arch>`,
  `size=<bytes payload>`, `sha256=<sha256 payload>`, línea en blanco y el
  binario como payload; rechaza versiones/arquitecturas/asset inválidos.
  `scripts/build-arch.sh` lee `RW_VERSION` de `src/util.h` y genera
  `out/routerwr-<arch>.rw` junto a cada binario.
- **Actualizador (`src/update.c`, `src/update.h`)**: `update_asset_name()`
  elige `routerwr-<arch>.rw`; `RW_PACKAGE_MAGIC "RWRW1"`,
  `RW_PACKAGE_MAX_HEADER 1024`, `RW_PACKAGE_MAX_PAYLOAD 512 MiB`; struct
  `rw_package`; `package_parse()` valida cabecera, campos, extensión `.rw`,
  identidad, tamaño exacto y SHA-256 del payload; `package_extract()` extrae
  a temporal, hace `fsync`+`chmod 0755` y renombra. `update_install()`
  verifica `SHA256SUMS` firmado y el SHA-256 del paquete, valida cabecera e
  identidad (`asset`/`version`) y estagea `upgrade/routerwr-<ver>.rw`;
  `update_boot_apply()` reverifica manifiesto+hash del paquete, identidad,
  extrae el payload, lo copia al destino ejecutable y conserva el `.rw` para
  auditoría. Se rechazan paquetes corruptos, con hash de payload incorrecto,
  con `asset`/`version` que no casan, con `asset` que no termina en `.rw` y
  activos que no son un paquete `.rw`.
- **ISO live x86_64**: nuevo `scripts/mkimage-x86.sh` (Alpine `v3.25`
  `netboot`: `vmlinuz-virt`, `initramfs-virt`, kernel `7.3.9-0-virt`; módulos
  de `/usr/lib/modules`; BusyBox estático; `/init` que monta proc/sys/dev/
  devpts/tmpfs, carga drivers y hace `exec /routerwr`; `/etc/routerwr.conf`
  con identidad `RouterWR` y `/ip dhcp-client add interface=ether1
  add-default-route=yes use-peer-dns=yes`; `grub-mkrescue` BIOS+UEFI con
  entradas VGA y serie 115200). Salida `out/routerwr-x86_64.iso`. La imagen es
  live en RAM (sin persistencia).
- **CI/release**: `.github/workflows/build.yml` instala
  `busybox-static xorriso grub-pc-bin grub-efi-amd64-bin mtools` (y `ovmf` +
  `qemu-system-x86` para el smoke), construye la ISO, copia a `dist/` los 7
  binarios crudos, los 7 `.rw` y la ISO, firma `SHA256SUMS` (cubre todos los
  `routerwr-*`) y publica todo en el release.
- **Pruebas**: `tests/test_host.py` ampliado con `make_package()`,
  `unpack_payload()`, `serve_release()` sirviendo `routerwr-mips.rw`, checks
  de staging `.rw`, extracción idéntica al aplicar en boot, rechazo de
  payload/hash/identidad/asset inválidos, tampering no aplicado y pruebas
  directas de `mkpackage.py` (contenedor esperado y rechazos) → **435 PASS**.
  Nuevo `tests/image_selftest.py`: arranca la ISO en QEMU x86_64 con
  `hostfwd` (BIOS y UEFI con OVMF), login `admin` sin contraseña,
  `/api/state`, lease DHCP `10.0.2.15` en `ether1` y CLI vía `/api/exec` →
  **8 PASS / 0 FAIL**. `scripts/qemu-demo.py` sirve `routerwr-mips.rw`,
  comprueba staging `.rw` y añade rechazo de payload corrupto, identidad
  incorrecta y asset no `.rw` con manifiesto firmado → **306 PASS / 0 FAIL**.
  `tests/arch_selftest.py` espera assets `.rw` y `serve_feed()` publica el
  `.rw` → **48 PASS / 0 FAIL**.
- **Docs**: README, CHANGELOG, COMPATIBILITY, ARCHITECTURE, GAP_ASSESSMENT,
  PORTING y AGENTS actualizados con el formato `.rw`, la ISO, los artefactos de
  release y los resultados reales.

**Comandos**

```bash
sh scripts/build.sh                                  # 0 warnings (host + MIPS + initramfs)
python3 tests/test_host.py                           # 435 PASS
python3 tests/dhcp_selftest.py                       # 64 checks, 0 failed
python3 tests/dns_selftest.py                        # 66 checks, 0 failed
python3 tests/ipv6_selftest.py                       # 68 checks, 0 failed, 1 skipped
python3 tests/ipv6_phase2_selftest.py                # 131 checks, 0 failed, 1 skipped
python3 tests/snmp_selftest.py                       # 15 checks, 0 failed
python3 tools/license.py selftest                    # selftest ok
RW_NO_INITRAMFS=1 sh scripts/build-arch.sh           # 7 binarios + 7 .rw
python3 tests/arch_selftest.py                       # 48 checks, 0 failed
sh scripts/mkimage-x86.sh                            # out/routerwr-x86_64.iso
python3 tests/image_selftest.py                      # 8 PASS / 0 FAIL (BIOS + UEFI)
python3 scripts/qemu-demo.py > out/qemu-demo-run.log 2>&1   # 306 PASS / 0 FAIL
node --check web/app.js                              # OK (sin cambios web en 0.28.0)
```

**Resultado host y multiarquitectura**

- `Host license/update tests: 435 PASS` sin fallos. Incluye el constructor
  `.rw` real (`scripts/mkpackage.py`), las comprobaciones de manifiesto
  firmado, el rechazo de paquetes mal formados o con identidad incorrecta, el
  staging `upgrade/routerwr-<ver>.rw`, la extracción del binario idéntico al
  aplicar en el arranque y que un paquete staged manipulado no se aplica.
- `tests/arch_selftest.py`: **48 PASS / 0 FAIL** en 7 arquitecturas
  (`routerwr-<arch>.rw` como asset de update en cada una).
- `tests/dhcp_selftest.py` 64/0, `tests/dns_selftest.py` 66/0,
  `tests/ipv6_selftest.py` 68/0/1, `tests/ipv6_phase2_selftest.py` 131/0/1,
  `tests/snmp_selftest.py` 15/0, `tools/license.py selftest` ok.
- `scripts/build.sh`: 0 errores (solo el aviso conocido `getaddrinfo` de MIPS);
  `out/routerwr-x86_64` (3277712 B) y `out/routerwr-x86_64.rw` (3277856 B)
  con el build de test.

**Resultado ISO live (`tests/image_selftest.py`: 8 PASS / 0 FAIL)**

- BIOS (SeaBIOS) y UEFI (`/usr/share/ovmf/OVMF.fd`): la ISO arranca, RouterWR
  sirve `/login` (HTTP 200 con la marca), el login `admin` sin contraseña
  funciona, `/api/state` devuelve `identity: RouterWR` y `version: 0.28.0` con
  `ether1` presente, el cliente DHCP preconfigurado obtiene `10.0.2.15` y
  `/api/exec` ejecuta `/system identity print` → `name: RouterWR`.
- La ISO release se construyó con `out/routerwr-x86_64.iso` = 45 434 880 B y
  `out/initramfs-x86_64.cpio.gz` = 6 864 887 B (kernel Alpine
  `7.3.9-0-virt`, initramfs con módulos de red). `out/image-cache/` conserva
  los ficheros descargados. No queda ningún proceso QEMU vivo al terminar.

**Resultado QEMU MIPS (`out/qemu-demo-run.log`: 306 PASS, 0 FAIL)**

- Suite completa en verde con la actualización `.rw`: `update detail` muestra
  `download-url: .../routerwr-mips.rw`, el staging es
  `upgrade/routerwr-<ver>.rw` con el SHA-256 del paquete, se rechazan
  checksum mismatch, payload manipulado, identidad incorrecta, asset no `.rw`,
  release sin firma y firma incorrecta, y el router sigue funcionando con el
  binario actual. El resto de checks (licencias/niveles/trial, IPv6, DNS/NTP,
  DHCP opciones/option sets/relay, firewall/NAT, multi-WAN, web) siguen en
  verde.

## 2026-12-17 — v0.17.0: sin revocación, login y logo nuevos, Inter incrustada y fix de carrera de licencia

**Cambios probados**

- Revocación eliminada por completo, sin compatibilidad: fuera
  `license_apply_revocation`, `license_add_revoked`, `license_add_revoked_before`,
  `license_is_revoked`, `license_revoked_before_read` y el estado `revoked`
  (`src/license.c`/`license.h`); fuera `apply_revocations()` y
  `refresh_revocations()` de `src/update.c` (el manifiesto firmado solo firma
  checksums); fuera `cmd_license_revoke` y el subcomando `revoke` de
  `/system license` (`src/commands.c`, `src/cli.c`, `src/cli_internal.h`); fuera
  `revoke`, `revoke-all`, `verify-revocation`, `RW-REV1` y sus funciones de
  `tools/license.py`; fuera la UI de revocación de `web/app.js`; fuera checks,
  manifiestos y fixtures de revocación de `tests/test_host.py`,
  `scripts/qemu-demo.py` y `docs/`. `rg -i 'revok|revoc|REV1'` no da resultados
  en `src/`, `web/`, `tools/`, `tests/`, `scripts/` ni `.github/`.
- Carrera de licencia: `license_load()` verifica sobre una copia local, aplica
  el trial con `license_update_access(rw_license *)` e intercambia la licencia
  bajo `g_license_mu`; todos los lectores usan `license_snapshot(&lic)` (CLI,
  web, `license_has_feature`, `license_enforce`, etc.) y
  `license_effective_level()` usa `_Thread_local`. Antes el hilo monitor
  (cada 2 s) dejaba `g_license` vacía durante la verificación y, de forma
  intermitente, `address list blocks ping` / `vlan requires a license` fallaban
  con `access` vacío.
- Web: `web/app.css` incrusta Inter variable (subconjunto latino, `woff2`
  base64, OFL, `font-weight:100 900`, `font-display:swap`) y usa
  `--font-family-body: "Inter","Segoe UI",system-ui,…`; se quitaron las dos
  `@font-face` con `font-family:"MT"`. Ya no hay peticiones de fuentes externas:
  la tipografía es idéntica en cualquier equipo sin Internet.
- Logo y login: `web/login.html` rehecho (fondo teal oscuro con rejilla y
  degradados, tarjeta blanca de 404 px, marca SVG propia `brand-mark` con "R",
  campos de 46 px, botón mostrar/ocultar contraseña `#pw-toggle` con
  `aria-pressed`, `<button class="btn btn-dark-green btn-login">Log in</button>`,
  pie "RouterWR · Offline licensing · Free updates", favicon propio, mismo
  `class="login"`, `name="username"`, `error=1`/`error=2`); `web/index.html` con
  favicon y `#logo` SVG propio visible en la cabecera (`.logo` 24 px,
  `border-radius:6px`). `src/web_assets.c`/`.h` regenerados con
  `python scripts/mkweb.py`.
- `src/web.c`: `authority_matches()`/`post_is_same_origin()` aceptan
  `Host …:80`/`Origin` sin puerto, mayúsculas y `Sec-Fetch-Site: same-origin`;
  los POST cross-site siguen 403 y se registran en el log.
- `src/util.h` → `0.17.0`; `CHANGELOG.md` con la entrada 0.17.0; README,
  `docs/COMPATIBILITY.md`, `docs/GAP_ASSESSMENT.md`, `AGENTS.md` al día sin
  revocación.
- `docs/screenshots/01-login.png` regenerada desde el servidor en vivo 0.17.0 a
  1280×800 (Chrome headless); el login también se revisó a 500×860 (móvil).

**Comandos**

```bash
sh scripts/build.sh                     # 0 warnings (host + MIPS + initramfs)
node --check web/app.js                 # rc=0
python3 tests/test_host.py              # 173 PASS
python3 tools/license.py selftest       # selftest ok
python3 scripts/qemu-demo.py > out/qemu-demo-run.log 2>&1   # rc=0
RW_RELEASE=1 sh scripts/build.sh        # 0 warnings (clave de producción)
sh scripts/build.sh                     # build de test restaurado
ROUTERWR_LAB_PASSWORD=… python3 scripts/qemu-web-live.py --bind 127.0.0.1 \
  --web-port 18080 --serial-port 18081  # + live_v17.py
```

**Resultado host (`tests/test_host.py`, 173 PASS)**

- `Host license/update tests: 173 PASS` sin fallos; `tools/license.py selftest`
  → `selftest ok` (subcomandos disponibles: `genkey`, `mkhdr`, `sign`,
  `sign-file`, `verify-file`, `verify`, `inspect`, `selftest`).
- Build de test y build `RW_RELEASE=1` terminan sin warnings ni errores; tras
  las pruebas se restaura el build de test.

**Resultado QEMU (`out/qemu-demo-run.log`: 255 PASS, 0 FAIL)**

- Suite completa en verde incluyendo `web login page` (login nuevo: `RouterWR`,
  `Router management`, `class="login"`, `name="username"`), `web assets`,
  `web security headers`, `web cross-origin POST rejected`,
  `web cross-site header rejected`, `web same-origin POST with default :80 host
  allowed`, `web same-origin Sec-Fetch-Site POST allowed behind proxy`,
  `web login throttled after failures`, licencias/niveles/trial, updates gratis
  sin licencia, TAP real, multi-WAN con dos TAP y fallback socket.

**QEMU en vivo (0.17.0, `live_v17.py`: 20 PASS)**

- Lab de test con `ROUTERWR_LAB_PASSWORD=… python3 scripts/qemu-web-live.py
  --bind 127.0.0.1 --web-port 18080 --serial-port 18081`.
- Login en vivo con el diseño nuevo (`brand-mark`, `#pw-toggle`, "Offline
  licensing", sin `MikroTik`/`RouterOS`) y cabeceras de seguridad; `/app.css`
  contiene `@font-face` de Inter (`font-weight:100 900`, `data:font/woff2;base64`)
  y ninguna fuente `MT`; `/app.js` sin rastro de revocación y con el aviso de
  contraseña; `/` con `#logo` SVG en la cabecera; `/api/state` con
  `version: 0.17.0`, `defaultPassword: false` y licencia sin campos de
  revocación; `/system license print` sin estado `revoked`.
- `/system license revoke key=RW-REV1.abc.def` → `ok: false` (el subcomando ya
  no existe); `Origin: http://evil.example` en `/api/exec` → 403; usuario
  `operator` (`group=read`) lee estado y recibe 403 al ejecutar; `/export` con
  cabecera RouterWR y `password-hash="p2…"`; cambio de contraseña del admin y
  re-login con la nueva (KDF) OK; `/log print` conserva `has no password`.
- Al terminar las comprobaciones el lab se detuvo (`--stop`) y se volvió a
  arrancar el 0.17.0 con la contraseña de laboratorio para el uso del usuario
  (`http://127.0.0.1:18080/` y relay LAN `http://192.168.31.187/`).

## 2026-12-17 — v0.16.0: marca propia, endurecimiento web y KDF de contraseñas

**Cambios probados**

- Marca: `web/login.html` (título `RouterWR`, logo propio SVG inline en el
  encabezado y favicon propio) y `web/index.html` (título `RouterWR`) ya no
  contienen `RouterOS` ni `MikroTik`; `/export` empieza con
  `# Portable RouterWR configuration` (`src/config.c`); `scripts/release_notes.py`
  sin "RouterOS-style". Se regeneró `src/web_assets.c` con `scripts/mkweb.py`.
- `src/web.c`: todas las respuestas llevan `X-Frame-Options: DENY`,
  `Content-Security-Policy` (`default-src 'self'; img-src 'self' data:; …;
  frame-ancestors 'none'; base-uri 'none'; form-action 'self'`),
  `Referrer-Policy: no-referrer`, `Permissions-Policy` y `nosniff`; los POST
  con `Origin`/`Referer` de otro origen que el `Host` se rechazan con 403
  (`cross-origin request rejected`); el login web bloquea 60 s tras 5 intentos
  fallidos (HTTP 429 con `Retry-After`, log `too many failed logins … locked
  for 60 seconds` y `failed login from web for user …`), se resetea al acierto;
  la cookie de logout añade `SameSite=Lax`.
- `src/config.c`/`src/config.h`: `config_set_password()` usa sal `p2` +
  12 hex (48 bits) y `hash_password()` aplica 2000 rondas SHA-256 encadenadas
  (`RW_KDF_ITER`); `salt_is_current()` distingue el formato antiguo (16 hex, 1
  ronda), que sigue verificando; `config_check_password()` compara en tiempo
  constante; `config_has_default_password()` detecta cuentas `full` activas sin
  contraseña; `main.c` lo registra como warning al arrancar como PID 1.
- Usuarios: `handle_exec()` en web rechaza `group=read` con 403; `cli.c`
  carga el grupo del usuario (`g_cli_group`) y solo permite `print`, `monitor`,
  `export`, `ping`, `info`, `help` y `quit` a `read` (`permission denied:
  read-only user`).
- Web: `/api/state` añade `defaultPassword`; `web/app.js` pinta el aviso rojo
  "Security warning: an administrator account has no password. Set a password."
  con enlace a `#system/password`; `login.html` muestra "Too many failed
  attempts. Try again in a minute." para `?error=2`.
- Versión `0.16.0` en `src/util.h`; `CHANGELOG.md` con la entrada 0.16.0.

**Comandos**

```bash
sh scripts/build.sh                     # 0 warnings (host + MIPS + initramfs + release)
node --check web/app.js                 # rc=0
python3 tests/test_host.py              # 209 PASS
python3 scripts/qemu-demo.py            # ver resultado abajo
```

**Resultado host (`tests/test_host.py`, 209 PASS)**

- `user add name=kdfuser password=Secret123` → `/export` muestra
  `password-hash="p2<12 hex>$<64 hex>"`; ningún usuario nuevo queda con el
  formato antiguo de sal de 16 hex; la cabecera de `/export` es RouterWR y no
  aparece `RouterOS`. `selftest` de licencias/release OK (`RELEASE_BUILD_DONE`,
  sin marcador de test en el binario release).

**Resultado QEMU (`out/qemu-demo-run.log`)

- Consola y red: toda la suite previa sigue verde (firewall `connection-state`,
  reservas DHCP estáticas, licencias/niveles/trial, update firmado,
  TAP, multi-WAN, fallback, DHCP/DNS/NTP).
- Web: `web login page` comprueba `RouterWR` y `Router management` y la
  ausencia de `MikroTik`/`RouterOS`; `web security headers` valida
  `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, CSP con
  `default-src 'self'` y `frame-ancestors 'none'`; `web state` incluye
  `defaultPassword: true`; `web cross-origin POST rejected` (403 con
  `Origin: http://evil.example`); `web password change` incluye usuario
  `group=read` que entra, lee `/api/state`, recibe 403 al ejecutar
  `/system identity set name=Hacked`; `web login throttled after failures`
  (5 fallos → login correcto devuelve 429).
- Total: **264 PASS, 0 FAIL** (`out/qemu-demo-run.log`).

**QEMU en vivo (0.16.0, web por `127.0.0.1:18080`, 14 PASS)**

- Build de test, `ROUTERWR_LAB_PASSWORD=... python3 scripts/qemu-web-live.py
  --bind 127.0.0.1 --web-port 18080 --serial-port 18081` (lab con
  `operator`/`operator` `group=read` y `admin` con contraseña) y script
  temporal `live_v16.py`; al terminar `qemu-web-live.py --stop`.
- Login servido con marca RouterWR y sin `MikroTik`/`RouterOS`; cabeceras de
  seguridad presentes; `/app.js` con `defaultPassword` y `Security warning`;
  `version: 0.16.0`; `/api/state` del admin con `defaultPassword: false`;
  `/log print` contiene `has no password` (warning de arranque capturado antes
  de fijar la contraseña del lab).
- `Origin: http://evil.example` en `/api/exec` → 403; `operator` lee estado pero
  recibe 403 al ejecutar; `/export` con cabecera RouterWR y `password-hash="p2…"`;
  cambio de contraseña de `admin`, re-login con la nueva (KDF) OK; 5 fallos
  seguidos → 429 con `Retry-After`.
- QEMU detenido al final (`pgrep -af qemu-system` sin resultados).

**Release v0.16.0**

- Commit de código `aa3f614`, tag `v0.16.0`, commit de docs `b1ad988`;
  run CI `50106430165` (push main) en `success`.
- Release `v0.16.0` publicada desde el tag con assets `routerwr-mips`
  (1370144 B), `routerwr-x86_64` (544000 B), `SHA256SUMS` (162 B) y
  `SHA256SUMS.sig` (513 B). Descargados y verificados: hash de cada binario
  coincide con `SHA256SUMS` y la firma RSA-2048 (512 hex) valida con
  `keys/update-signing-key.json`.

## 2026-12-17 — v0.15.0: firewall con `connection-state` y reservas DHCP estáticas

**Cambios probados**

- `src/config.h`/`src/config.c`: `rw_filter.conn_state[64]`; `config_apply_firewall()`
  añade `-m state --state <ESTADOS>` cuando la regla fija `connection-state`
  (lista en mayúsculas separada por comas) y lo exporta como `connection-state=`.
- `src/commands.c`: `normalize_conn_state()` valida y normaliza a minúsculas la
  lista `new,established,related,invalid,untracked` en `add`/`set` (rechaza
  tokens vacíos o desconocidos); columna `CONNECTION-STATE` en
  `/ip firewall filter print` y `connection-state="..."` en `print detail`.
- `src/services.c`/`src/commands.c`/`src/config.c`/`src/web.c`: una lease añadida
  a mano sin `expires=` es una **reserva estática** (`expires=0`): el servidor
  la entrega siempre aunque esté fuera del pool (`pick_lease`), `lease_commit`
  no la convierte en dinámica ni pisa su hostname, `lease_release` no la borra;
  `print` la muestra con flag `S`, `status static` y `expires-after never`,
  `print detail` con `dynamic=no`, `export` la emite sin `expires=` y la web la
  marca con `S` y `never`. Con `expires=<unix>` explícito sigue siendo dinámica.
- `src/web.c`/`web/app.js`: JSON `firewall[].connState`, columna
  `Connection State` en Filter Rules y campo `Connection State` en el
  formulario (envía `connection-state=`); `fmtExpires(0)` devuelve `never`.

**Comandos**

```bash
sh scripts/build.sh                     # 0 warnings (host + MIPS + initramfs)
node --check web/app.js                 # rc=0
python3 tests/test_host.py              # 204 PASS
python3 scripts/qemu-demo.py            # ver resultado abajo
```

**Resultado host (`tests/test_host.py`, 204 PASS)**

- `connection-state=ESTABLISHED,Related` se guarda como
  `connection-state="established,related"`, aparece en `print` (columna
  `CONNECTION-STATE`) y en `export`; `established,bogus` y `nope` se rechazan
  con `bad connection-state`; `set 0 connection-state=new` actualiza.
- `lease add` sin `expires=` → `static`/`never`/`dynamic=no` en `print` y
  `print detail`, se exporta sin `expires=`, persiste como estática al recargar
  la configuración desde disco (`status="static"`), reserva su dirección
  (`lease address ... is already used`); con `expires=<futuro>` sigue `bound`
  dinámica; `print where status=static` filtra correctamente.

**Resultado QEMU (`out/qemu-demo-run.log`)**

- Consola: `connection-state="new"` en `print detail`; un ping del propio
  router sale por OUTPUT como NEW y su reply entra por INPUT como ESTABLISHED,
  así que `drop connection-state=new` **no** lo corta
  (`firewall connection-state new does not drop established reply`), sin
  `backend rejected` en `/log print`; tras `set <n> connection-state=established`
  el mismo ping da `received=0` (`firewall connection-state established blocks
  ping reply`) y al quitar la regla vuelve `received=1`.
- Web: `/api/state` devuelve `connState: "established,related"` para la regla
  `forward accept tcp 443`.
- Red TAP y fallback socket: con la reserva `192.168.88.50` para
  `52:54:00:aa:bb:01` fuera del pool (`.100–.150`) el cliente BusyBox recibe
  `192.168.88.50` (`client gets static reservation outside pool`) y la lease
  sigue siendo `static`/`never`/`staticclient` tras el handshake DHCP
  (`static lease survives client handshake`).
- Total: **261 PASS, 0 FAIL** (`out/qemu-demo-run.log`). El resto de la suite
  (licencias, trial, updates, multi-WAN) sigue verde sin cambios.

**QEMU en vivo (0.15.0, web por `127.0.0.1:18080`, 14 PASS)**

- Build de test, `ROUTERWR_LAB_PASSWORD=... python3 scripts/qemu-web-live.py --bind 127.0.0.1`
  (web solo local, sin relay) y script temporal `live_v15.py` por `/api/exec`
  y `/api/state`; al terminar `qemu-web-live.py --stop`.
- `/app.js` servido contiene `Connection State`, `connState` y `never`;
  `version: 0.15.0` en `/system resource print`.
- Alta `connection-state=ESTABLISHED,Related` → `ok`, `connState` en
  `/api/state` = `established,related`, `print detail` con
  `connection-state="established,related"`; `connection-state=bogus` rechazado
  con `bad connection-state`; regla eliminada.
- Lease `192.168.77.50` para `52:54:00:99:88:77` → `status: static`,
  `expires: 0` en `/api/state`; `print` con `static`/`never`/`liveprinter`;
  `export` sin `expires=`; lease eliminada y estado limpio.
- QEMU detenido al final (sin procesos `qemu-system-mips` vivos).

## 2026-12-17 — v0.14.0: niveles free/basic/pro, trial 24 h y updates gratis

**Cambios probados**

- `src/license.c`/`license.h`: `build_effective_features()` aplica el bundle del
  nivel (`free` = nada opcional, `basic` = `dhcp-server,dns-server,firewall,nat`,
  `pro` = las 7 con `bridge,vlan,multiwan`) y la lista explícita `features=`
  solo añade conocidas (`update` se acepta pero no limita nada). Sin licencia:
  `routerwr.trial` guarda el primer arranque; 24 h con `access: trial` y todas
  las features; después `access: locked` (`ip_forward=0`, features a 0,
  firewall/NAT vaciados, DHCP/DNS no responden, `check-gateway` ignorado).
  `license_enforce()` + `license_monitor_thread` (cada 2 s) aplican el cambio en
  caliente. `license_update_allowed()` eliminada: `update_install()` ya no pide
  licencia.
- `tools/license.py`: niveles nuevos, `normalize_features()` nuevo, `selftest`
  ampliado.
- `web/app.js`: System → License con Access/Effective Level/Trial Remaining;
  System → Update con "Updates: Free for everyone".

> Nota (v0.17.0): las funciones de revocación que existieron entre v0.13 y
> v0.16 se eliminaron por completo; los checks correspondientes ya no están en
> la suite ni en las herramientas.

**Comandos**

```bash
sh scripts/build.sh                     # 0 warnings (host + MIPS + initramfs)
node --check web/app.js                 # rc=0
python3 tools/license.py selftest       # selftest ok
python3 tests/test_host.py              # 174 PASS
python3 scripts/qemu-demo.py            # 252 PASS
```

**Resultado QEMU (`out/qemu-demo-run.log`)**

- Licencia/trial en consola: `unlicensed router starts 24h trial`,
  `license valid` (pro con las 7 features, `access: licensed`,
  `effective-level: pro`), `update detail` con `updates: free`,
  `update installs without a license (free updates)`,
  `update install with license`.
- Arranque con `rw.trial_start=1` (trial vencido): `expired trial boots locked`
  (`access: locked`, `effective-level: locked`, `features: -`),
  `locked router refuses bridge feature`, `locked router refuses vlan feature`,
  `locked router still shows resources`.
- Red TAP, multi-WAN y fallback socket siguen verdes con el gating nuevo
  (funcionan dentro del trial de 24 h de un arranque fresco).
- Total: **252 PASS, 0 FAIL**.

**Resultado host (`tests/test_host.py`, 174 PASS)**

- Actualizaciones gratis: `update print detail` muestra `updates: free`;
  `install` sin licencia deja `staged-update: yes`.
- Niveles: `free` importa y queda `features: -`, `bridge` y `vlan` rechazados
  (`bridge feature`/`vlan feature`); `basic` → `dhcp-server,dns-server,firewall,nat`
  y sigue sin bridge/vlan; `pro` → las 7.
- Trial/bloqueo con `ROUTERWR_ROOT` nuevo: al arrancar `access: trial`,
  `effective-level: pro`, `trial-remaining:`; con `ROUTERWR_TRIAL_START=1`
  queda `access: locked`, `features: -`.
**QEMU en vivo (0.14.0, web por `/api/exec` y `/api/state`, 21 PASS)**

- Build de test (`sh scripts/build.sh`); QEMU con `scripts/qemu-web-live.py`
  (web en `127.0.0.1:18080`, `admin` / contraseña de laboratorio, MACs fijas →
  `software-id: 4722a11205d01502`).
- `licencias/` regenerado con `keys/signing-key.json` (clave de producción):
  `01-free-este-equipo.lic`, `02-basic-este-equipo.lic`,
  `03-pro-este-equipo.lic`, `04-pro-caduca-en-2h.lic`,
  `05-rechazo-otro-equipo.lic`, `06-rechazo-ya-caducada.lic`,
  `07-rechazo-hw-any.lic` y `LEEME.txt`.
- Comprobaciones: `/app.js` servido contiene "Trial Remaining", "Effective
  Level" y "Free for everyone"; estado inicial `status: missing`, `access: trial`,
  `effectiveLevel: pro`, `trialRemaining > 80000`, 7 features; update
  `licenseOk: true`, `updatesFree: true`.
- Rechazos por `/api/exec`: 05 → `hardware-mismatch`, 06 → `expired`,
  07 (`hw=any` firmada de verdad) → `failure: invalid license payload`.
- 01 → `valid`, `access: licensed`, `level: free`, `effectiveLevel: free`,
  `features: []`; `features: -` en print; `/interface bridge add` rechazado con
  `bridge feature`. 02 → `features: [dhcp-server, dns-server, firewall, nat]`.
  03 → las 7 features.
- 04 importa válida; `print detail` de update sigue diciendo `updates: free`.
- `remove` → vuelve a `status: missing`, `access: trial`.
- Estado final del router en vivo: **sin licencia** (trial de 24 h activo),
  `software-id: 4722a11205d01502`, versión servida `0.14.0`; el QEMU en vivo
  sigue arrancado para la web (`http://192.168.31.187` → 200 vía relay).
- Release `v0.14.0`: push de `main` (`d7effae`) + tag; runs
  `50072880817` (tag) y `50072869306` (main) en `success`. Assets por API:
  `routerwr-mips` (1 370 072 B, sha256 `c0297712…96b4`),
  `routerwr-x86_64` (539 904 B, sha256 `264f64cb…6279`), `SHA256SUMS`
  coinciden con los hashes calculados; `SHA256SUMS.sig` (512 hex) valida con
  la clave pública de `keys/update-signing-key.json`.
- Pendiente: verificación visual en navegador de la UI nueva (Chrome de la
  sesión sin debugging remoto; se validó el HTML/JS servido y `node --check`).

## 2026-12-17 — v0.13.5: licencias siempre atadas al software-id (sin `hw=any`)

**Agujero**

- El parser de licencias (`src/license.c`) aceptaba `hw=any` como comodín: un
  único fichero firmado con la clave de producción activaba cualquier router.
  `tools/license.py` también lo generaba y lo daba por válido. Era una facilidad
  de pruebas con la demo `01-pro-cualquier-equipo.lic`.

**Arreglo**

- `src/license.c`: el campo `hw` debe ser exactamente 16 hex (`is_hex16`) o la
  licencia es `malformed`; `out->hw_ok = !strcmp(fields[3], g_hwid)`.
- `tools/license.py`: `normalize_hwid()`/`parse_license()` rechazan cualquier
  valor que no sea 16 hex; `verify_license()` compara directamente con el
  hardware-id; ayuda y README actualizados (`--hw 0123456789abcdef`).

**Pruebas**

```bash
sh scripts/build.sh            # 0 warnings
python3 tests/test_host.py     # 129 PASS
python3 tools/license.py selftest  # selftest ok
```

- Host: licencia `hw=any` firmada con la clave de test → rechazada
  (`format`/`malformed`) y el router queda sin licencia; `make_license(..., "any")`
  lanza `ValueError`; el resto de pruebas (hardware-mismatch, etc.) siguen verdes.
- QEMU en vivo (0.13.5) con el juego regenerado en `licencias/`, todas firmadas
  con la clave de producción y atadas a `4722a11205d01502`:
  - `01-pro-este-equipo.lic` → valid, pro, `update,multiwan`
  - `02-basic-este-equipo.lic` → valid, basic, `update`
  - `03-pro-sin-update.lic` → valid, pro, `multiwan`
  - `04-pro-caduca-en-2h.lic` → valid (caduca 15:27 UTC; luego `expired`)
  - `05-rechazo-otro-equipo.lic` → `hardware-mismatch`
  - `06-rechazo-ya-caducada.lic` → `expired`
  - `07-rechazo-hw-any.lic` (firmada de verdad con `hw=any`) → `malformed`,
    `failure: invalid license payload`
- Estado final del router: `status: missing`, `software-id: 4722a11205d01502`,
  a la espera de que el usuario active una licencia.

## 2026-12-17 — v0.13.4: importar licencia desde fichero y claves largas

> Nota: la demo `01-pro-cualquier-equipo.lic` (`hw=any`) de esta ronda se
> eliminó en v0.13.5; ver la sección anterior.

**Caso real encontrado**

- Al generar licencias para el QEMU de laboratorio (`software-id
  4722a11205d01502`) con la clave de producción, las claves de más de ~515
  caracteres se rechazaban: `invalid-signature` (clave 517) o `malformed`
  (527/531/541/554) mientras la de 510 y la de 506 funcionaban.
- Causa: en `license_verify_text()` (`src/license.c`) el buffer
  `char payload[512]` guarda en realidad `"<b64 payload>.<b64 firma>"`, que
  puede llegar a `RW_LICENSE_MAX - 1` (1023) caracteres; con un titular más
  largo la copia se truncaba en 511 y se perdía parte de la firma o del
  payload. `tools/license.py verify` daba las claves por válidas.

**Arreglo**

- `payload[512]` → `payload[RW_LICENSE_MAX]` en `license_verify_text()`.
- `web/app.js`: en System > License, además de pegar la clave, hay un selector
  "Load from file..." (`<input type="file" id="license-file" accept=".lic,
  .txt,.key,.rw1,text/plain">`) que lee el `.lic` en el navegador (FileReader),
  lo pone en la caja `name=key` y muestra "Loaded <fichero> (<bytes> bytes)";
  Import sigue enviando `/system license import key=...` por `/api/exec`.

**Pruebas**

```bash
sh scripts/build.sh            # 0 warnings
python3 tests/test_host.py     # 124 PASS (4 nuevos: licencia con titular largo)
node --check web/app.js        # ok
```

- Host: licencia con titular `Long Holder Name`×4 → clave > 515 caracteres,
  importa, `status: valid`, `license-id: RW-LONG-0001`, titular impreso; luego
  se reimporta la corta y sigue válida.
- QEMU en vivo (0.13.4), `licencias/` generadas con `keys/signing-key.json`
  (clave de producción) para `4722a11205d01502`:
  - `01-pro-cualquier-equipo.lic` → valid, pro, `update,multiwan`, `hw=any`, never
  - `02-pro-este-equipo.lic` → valid, pro, `update,multiwan`, hw correcto
  - `03-basic-este-equipo.lic` → valid, basic, `update`
  - `04-pro-sin-update.lic` → valid, pro, `multiwan`
  - `05-pro-caduca-en-30min.lic` → valid, `expires: 2026-12-17` (caduca 13:45 UTC)
  - `06-otro-equipo.lic` → rechazada (hardware id)
  - `07-ya-caducada.lic` → rechazada (expirada)
- Import por la web: `POST /api/exec` con `/system license import key=<02>` →
  `ok=True`, `/api/state` `license.status=valid id=RW-LAB-0002 level=pro
  features=update,multiwan`; `/system license remove` → `status=missing`.
- `http://192.168.31.187/login` HTTP 200; `app.js` servido contiene
  `license-file`. La lectura del fichero con FileReader solo se validó con
  `node --check` y el código servido (sin navegador real conectado en ese
  momento); el pegado/Import por `/api/exec` sí está probado.
- Estado final: router SIN licencia (`status: missing`, `license: missing`),
  DHCP `bound`, web HTTP 200, a la espera de que el usuario la active.
- `licencias/LEEME.txt` describe cada fichero y las formas de activar.

## 2026-12-17 — v0.13.3: Tx/Rx bps en la barra de estado

**Causa**

- `web/app.js` solo llamaba a `/api/state` al cargar y al pulsar Refresh; el
  indicador Tx/Rx de la barra de estado calcula la tasa entre dos muestras, así
  que la primera (sin muestra previa) quedaba en 0 bps y nunca se actualizaba.
  Los contadores del router sí se movían: `/api/state` daba para `ether1`
  `rxBytes=124652`, `txBytes=493350` con la sesión en vivo.

**Arreglo**

- `pollTraffic()` en `web/app.js` sondea `/api/state` cada 2 s (pausado si
  `document.hidden`), actualiza `updateIfaceRates`/`updateTraffic` y solo
  reescribe los `span[data-rate-iface]` de las tablas de interfaces/ethernet/
  bridge; no re-renderiza la página, así que inputs, formularios y terminal no
  pierden foco ni estado.

**Pruebas**

- `node --check web/app.js` → sin errores.
- Tras reconstruir (`scripts/build.sh`, 0 warnings; host 116 PASS) y reiniciar
  el QEMU en vivo, `http://192.168.31.187/app.js` sirve el nuevo código
  (`pollTraffic=True`, `data-rate-iface=True`).
- Con un `ping 8.8.8.8 count=40 size=1400` en marcha, dos lecturas de
  `/api/state` separadas 2,2 s dieron `ether1`: rxBytes 26260→27407, txBytes
  304208→311217 ⇒ Tx 25 815 bps, Rx 4 225 bps; `ether2`/`br1` quietos (0 bps).
  Es exactamente la entrada que usa `pollTraffic()`.
- No se pudo ver el render en navegador real (Chrome sin sesión de depuración
  remota en ese momento); la comprobación visual del indicador queda pendiente
  de abrir `http://192.168.31.187` y ver moverse Tx/Rx.
- `software-id` `4722a11205d01502`, licencia `RW-LAB-0001` válida, DHCP
  `bound`, web `http://192.168.31.187/login` HTTP 200.

## 2026-12-17 — Web del laboratorio accesible desde la LAN

**Problema**

- WSL2 está en `networkingMode=mirrored` y la política Hyper-V de entrada
  (`DefaultInboundAction: Block`) bloquea conexiones desde la LAN a los sockets
  de WSL; la regla necesita administrador. Además, `localhost` en Windows
  resolvía a IPv6 y agotaba el tiempo, mientras `127.0.0.1` funcionaba.

**Solución**

- `scripts/qemu-web-live.py`: `--bind` (por defecto `0.0.0.0`) para el
  `hostfwd`; con `--bind 127.0.0.1` el QEMU queda solo en loopback (necesario
  para el reenviador) y `ROUTERWR_LAB_PASSWORD` añade
  `/user set admin password=...` al SETUP.
- `scripts/web-lan-relay.py` (Windows): escucha en `0.0.0.0:80` y reenvía a
  `127.0.0.1:18080` (el puerto 18080 está ocupado en Windows por el propio
  espejo de WSL; el 80 estaba libre). `--stop` lo para con `out/web-lan-relay.pid`.

**Pruebas realizadas**

```bash
# en WSL
ROUTERWR_LAB_PASSWORD='<pass>' python3 scripts/qemu-web-live.py --bind 127.0.0.1
# en Windows (desde routerwr/)
python scripts\web-lan-relay.py
```

- `http://192.168.31.187/login`, `http://192.168.30.187/login`,
  `http://192.168.1.161/login` y `http://127.0.0.1/login` → HTTP 200
  (5 580 bytes) desde Windows; `/` autenticado → 200; `/api/state` → 200 con
  `RouterWR-Lab`, versión `0.13.2` y licencia `RW-LAB-0001`.
- Contraseña incorrecta → redirección a `/login?error=1`; `/api/state` sin
  sesión → HTTP 401.
- `admin` tiene contraseña temporal en esta instancia (`RouterWR-Lan-7q4v`);
  se puede cambiar en System → Users o con `/user set admin password=...`.
  Si se reinicia con `qemu-web-live.py` sin `ROUTERWR_LAB_PASSWORD`, `admin`
  vuelve a quedar sin contraseña (la config vive en RAM).
- QEMU sigue con DHCP `bound` (`10.0.2.15/24`), `software-id`
  `4722a11205d01502`, licencia válida y `ping 8.8.8.8` → `received=3`.

## 2026-12-17 — v0.13.2: `check-for-updates` real contra GitHub

**Caso real encontrado**

- En el QEMU en vivo, `/system package update check-for-updates` fallaba con
  `download failed (wget exit 1): wget: bad address 'api.github.com'`: la
  initramfs no tiene `/etc/resolv.conf` y RouterWR no lo generaba, así que
  `wget` (libc `getaddrinfo`) no podía resolver aunque `/ip dns` tuviera
  servidores (estáticos o del DHCP cliente). La demo de updates usaba un feed
  local por IP (`10.0.2.2`) y no lo detectaba.

**Arreglo**

- `services_dns_write_resolv_conf()` (`src/services.c`, declarada en
  `services.h`) escribe `/etc/resolv.conf` (vía `rw_path`, así que respeta
  `ROUTERWR_ROOT` en builds de test) con los servidores de `/ip dns` y del
  cliente DHCP, sin duplicados. Se llama al arrancar (`src/main.c`), en
  `/ip dns set` (`src/commands.c`), al aplicar un lease DHCP
  (`dhcp_client_apply`) y justo antes de cada descarga de `update.c` (`fetch`).
- `fetch()` añade al error de wget una pista cuando ve un 404: el repositorio
  puede ser privado o faltar el asset.

**Pruebas**

```bash
sh scripts/build.sh                 # host + MIPS + initramfs (0 warnings)
python3 tests/test_host.py          # 116 PASS (2 nuevos de resolv.conf)
```

- Host: `/ip dns set servers=10.0.2.3,1.1.1.1` escribe ambas líneas
  `nameserver`; cambiar a `192.0.2.53` reescribe el fichero sin la anterior.
- QEMU en vivo (build 0.13.2): `check-for-updates` ya resuelve y completa TLS
  contra `api.github.com`; el repo `biielfont/routerwr` devuelve
  `HTTP/1.1 404 Not Found` porque es privado (comprobado con `curl`: 404 sin y
  con `User-Agent`; un repo público como `cli/cli` devuelve 200). El error
  ahora termina en `(404: not found; the release repository may be private or
  the asset may not exist)`.
- Instancia temporal con `rw.update_url=https://api.github.com/repos/cli/cli/releases/latest`
  (solo build de test): `update check: current=0.13.1 latest=2.108.0
  available=yes`, `status: new version available`, `upgradable: yes`; demuestra
  DNS → TLS → JSON → parseo de GitHub de extremo a extremo con el feed real.
- `ping 8.8.8.8` → `received=3`; web `http://127.0.0.1:18080/login` → HTTP 200.

**Pendiente de decisión**

- Para que el router pueda consultar los releases reales de
  `biielfont/routerwr`, el repositorio debe ser público (o publicar el feed en
  una URL pública, o autenticar con un token, que sería extraíble del router y
  por tanto peor opción de seguridad).

## 2026-12-17 — v0.13.1: cliente DHCP en WAN y re-aplicación de rutas

**Caso real encontrado**

- En el QEMU en vivo (`scripts/qemu-web-live.py`), al pasar `ether1` de IP
  estática a cliente DHCP se hizo `remove` de la IP estática mientras la ruta
  por defecto estática seguía aplicada. El kernel borra las rutas cuyo gateway
  está en la subred cuando desaparece la dirección; RouterWR no re-aplicó la
  ruta dinámica del DHCP porque `g_route_applied` aún tenía la misma clave
  (`0.0.0.0/0`, gateway `10.0.2.2`, `eth0`, métrica 1) y la consideraba
  aplicada. `ping 8.8.8.8` daba `Network is unreachable` aunque
  `/ip route print` mostrara la ruta dinámica activa. El mismo fallo afectaría
  a la renovación del lease (el cliente DHCP borra y re-añade su dirección).
  Tras `disable`/`enable` del cliente DHCP (que limpia la caché) la ruta se
  re-aplicó y el ping volvió a funcionar.

**Arreglo**

- `config_apply_routes()` (`src/config.c`) emite siempre `net_route_add`
  (`CREATE|REPLACE`, idempotente) para cada ruta deseada y solo usa
  `g_route_applied` para saber qué debe borrar; así se recupera cualquier
  deriva entre la caché y el kernel.
- `scripts/qemu-web-live.py`: `ether1` se configura con
  `/ip dhcp-client add interface=ether1` sobre la NIC user-mode de QEMU (sale a
  internet por la conexión real del host) y las dos NICs `pcnet` llevan MAC
  fijas (`52:54:00:12:34:01`, `52:54:00:12:34:02`) para que el `software-id`
  no cambie entre arranques.

**Compilación y pruebas**

```bash
sh scripts/build.sh            # host + MIPS + initramfs (0 warnings)
python3 tests/test_host.py     # 111 PASS
python3 scripts/qemu-net-demo.py  # 57 PASS, 0 FAIL (out/qemu-net-demo-v14.log)
```

- `qemu-net-demo.py` — 57 PASS: cliente DHCP del servidor y del router, lease
  `10.0.2.15/24` vía `10.0.2.2`, DNS `10.0.2.3`, gateway ping, DNS forwarding y
  caché, export; sin regresiones de rutas/import/export.

**QEMU en vivo (`scripts/qemu-web-live.py`)**

- Arranque limpio con el nuevo SETUP: `/ip dhcp-client print` → `bound`,
  `10.0.2.15/24`, gateway `10.0.2.2`, DNS `10.0.2.3`, 23h59m; `/ip address
  print` muestra `D 10.0.2.15/24`; `/ip route print` muestra `AD 0.0.0.0/0 via
  10.0.2.2`. `/ping address=8.8.8.8 count=3` → `received=3` (15–17 ms);
  `/ping address=1.1.1.1 count=2` → `received=2`.
- También comprobado antes del arreglo en la instancia ya arrancada:
  `disable`/`enable` del cliente DHCP re-aplicó la ruta y el ping pasó de
  `Network is unreachable` a `received=3`.
- Dos reinicios seguidos con MACs fijas: `software-id: 4722a11205d01502` en
  ambos; licencia de prueba `RW-LAB-0001` (`pro`, `update,multiwan`) firmada con
  `tests/keys/test-key.json` para ese hwid → `status: valid`; `/system/resource
  print` → `version: 0.13.1`, `license: valid`, `license-level: pro`.
- `http://127.0.0.1:18080/login` desde Windows → HTTP 200 (5 580 bytes);
  `http://localhost:18080` en este Windows resolvió a IPv6 y agotó el tiempo,
  así que el enlace bueno es `127.0.0.1`.

## 2026-12-17 — v0.13: endurecimiento de licencias y actualizaciones

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root.
- QEMU 11.1.0: `qemu-system-mips`, kernel Malta 5.6.3 #8
  (`/opt/routerwr/malta-validation/vmlinux`, CPU `24Kf`).
- Build de release simulado en `/tmp/rw-release-check` (copia limpia sin
  `out/`, `.git/` ni `keys/`): `RW_RELEASE=1 RW_NO_INITRAMFS=1 sh scripts/build.sh`.

**Cambios de seguridad comprobados**

- Manifiesto firmado: el release incluye `SHA256SUMS` y `SHA256SUMS.sig`
  (firma RSA-2048 PKCS#1 v1.5 SHA-256 en 512 hex). `src/update.c` verifica la
  firma con la clave pública de updates embebida (`src/update_prod_key.h`;
  `src/update_test_key.h` solo con `-DRW_LICENSE_TEST_KEY`) antes de leer
  checksums, instalar o aplicar; ya no se depende de TLS.
- Sin firma o con firma de otra clave el `install` falla (`not signed`,
  `update manifest signature is invalid`).
- `update_boot_apply()` reverifica el manifiesto firmado y el SHA-256 del
  binario staged al arrancar; editar el binario staged o el manifiesto en disco
  impide la aplicación (probado en host).
- `license_update_allowed()` reverificaba la licencia desde disco en cada
  llamada (firma, hardware, caducidad y feature), sin confiar en la copia en
  memoria (retirada en v0.14.0: las actualizaciones son gratis).
- Anti-rollback de reloj: `routerwr.seen` guarda el último instante visto; si
  el reloj retrocede más de 300 s se evalúa la caducidad con ese instante
  (`routerwr.seen` con fecha futura + licencia de 1 año → `expired`).
- `software-id` v2 (`routerwr-hwid-v2|board|model|serial|macs=<todas las MAC>|arch`).
- Overrides de test eliminados de builds de release: `ROUTERWR_HWID`,
  `ROUTERWR_UPDATE_URL`, `ROUTERWR_UPDATE_ASSET`, `ROUTERWR_UPGRADE_TARGET`,
  `ROUTERWR_ROOT` y `rw.update_url=` solo se compilan con
  `-DRW_LICENSE_TEST_KEY`. En el binario release no aparece ninguno de esos
  strings (`strings` = 0 ocurrencias).
- Herramientas: `--hw` acepta `XXXX-XXXX-XXXX-XXXX` (se normaliza a 16 hex);
  `--id` es opcional y se genera `RW-YYYYMMDD-XXXXXX`; `sign-file`/`verify-file`
  firman y verifican manifiestos; `mkhdr --kind update` genera cabeceras de
  actualización.
- Release: `-D_FORTIFY_SOURCE=2 -fstack-protector-strong`, `strip` de host y
  MIPS, y comprobación de que `RW_TEST_KEY_ENABLED` no aparece en los binarios
  (falla el build si aparece). El workflow instala `libc6-dev-mips-cross`,
  imprime versiones del toolchain, firma `dist/SHA256SUMS` con el secret
  `RW_UPDATE_SIGNING_KEY` y el job de release falla si falta
  `dist/SHA256SUMS.sig`.

**Compilación y pruebas host**

```bash
sh scripts/build.sh            # host + MIPS + initramfs router y cliente (0 warnings)
python3 tests/test_host.py     # 111 PASS
```

- `tests/test_host.py` — 111 PASS: los 70 checks anteriores más manifiesto sin
  firmar rechazado, manifiesto firmado con clave que no es la de updates
  rechazado, reloj atrasado → `expired`, `id` generado, `hw` con
  guiones normalizado, y `update_boot_apply` que no aplica un binario staged
  manipulado ni un manifiesto manipulado y sí aplica el auténtico tras
  reinstalar.
- `tools/license.py selftest` y `sign-file`/`verify-file` con la clave de
  updates de producción: firma de 512 hex verificada; las cabeceras
  `src/update_prod_key.h` y `src/license_prod_key.h` coinciden byte a byte con
  la clave pública de `keys/update-signing-key.json` y `keys/signing-key.json`.

**Build de release simulado (copia limpia, `RW_RELEASE=1`)**

- 0 warnings; `routerwr-host` 544 976 bytes y `routerwr-mips` 1 369 756 bytes
  (stripped).
- `grep -a RW_TEST_KEY_ENABLED` en ambos binarios: ausente.
- `strings` en `routerwr-host`: 0 ocurrencias de `ROUTERWR_HWID`,
  `ROUTERWR_UPDATE_URL`, `ROUTERWR_UPDATE_ASSET`, `ROUTERWR_UPGRADE_TARGET` y
  `ROUTERWR_ROOT`.
- Con `ROUTERWR_HWID=0123456789abcdef`: `software-id: cfdc77a437d8af5b` (se
  ignora el override y se calcula del hardware real).
- Licencia firmada con `tests/keys/test-key.json` → `failure: invalid license
  signature`; licencia firmada con `keys/signing-key.json` → importada
  (`RW-PROD-CHECK`, `pro`, `update,multiwan`).

**GitHub Actions y release v0.13.0 publicado**

- El primer run de CI falló en `Install dependencies`: `ubuntu-latest` ya
  apunta a Ubuntu 26.04 ("resolute") y allí no existen `gcc-mips-linux-gnu` ni
  `libc6-dev-mips-cross` (`E: Unable to locate package`). Se fijó
  `runs-on: ubuntu-24.04` en los dos jobs.
- Se creó el secret `RW_UPDATE_SIGNING_KEY` en el repo con el contenido de
  `keys/update-signing-key.json` (cifrado con la clave pública de secrets de
  GitHub; la clave privada sigue sin versionarse).
- Run de `main` (`62c6155`, id 50035069784): `build` success. Artifact
  descargado y revisado: `routerwr-mips` 1 369 244 bytes, `routerwr-x86_64`
  527 616 bytes; `RW_TEST_KEY_ENABLED`, `test-1`, `ROUTERWR_HWID` y
  `ROUTERWR_ROOT` ausentes en ambos (el `.sig` no estaba porque el secret se
  creó con el run ya iniciado).
- Run del tag `v0.13.0` (id 50035386094): `build` y `release` success. Release
  `v0.13.0` publicado (no draft, no prerelease) con notas generadas de
  `CHANGELOG.md` y assets `routerwr-mips`, `routerwr-x86_64`, `SHA256SUMS` y
  `SHA256SUMS.sig` (513 bytes = 512 hex + salto de línea).
- Assets descargados del release y comprobados: SHA-256 de ambos binarios
  coincide con `SHA256SUMS`; `tools/license.py verify-file` con
  `keys/update-signing-key.json` → `signature valid`; con
  `tests/keys/update-test-key.json` → `error: invalid file signature`;
  marcador y overrides de test ausentes en los dos binarios publicados.

**Pruebas QEMU (`scripts/qemu-demo.py`) — 239 PASS, 0 FAIL**

```bash
python3 scripts/qemu-demo.py   # registro: out/demo-v13-security.log
```

- 4 checks nuevos respecto a v0.12 en la sección de actualizaciones: release
  sin firmar rechazado, release firmado con otra clave rechazado, y en
  `print detail`, `signature-url` y `signed-manifest: yes`.
- Resto de la demo (consola/web, TAP real, multi-WAN con dos TAP, fallback
  socket): sin regresiones.

## 2026-12-16 — v0.12: licencias RSA-2048 y actualizaciones firmadas

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root.
- QEMU 11.1.0: `qemu-system-mips`, kernel Malta 5.6.3 #8 (`vmlinux`
  `/opt/routerwr/malta-validation/vmlinux`, snapshot con sus `.ko` para que el
  resultado no cambie cuando se recompila `/opt/ros-port/malta-src`), CPU `24Kf`.
- El kernel compartido `/opt/ros-port/malta-src` pasó durante la sesión a tener
  netfilter/NAT integrados y `br_init` anulado (el otro proyecto carga su
  `bridge2.ko`), de modo que la initramfs anterior fallaba al cargar módulos o
  al crear un bridge. Se fijó el snapshot y `scripts/mkinitramfs.sh` y los
  scripts QEMU lo prefieren si existe; además omiten módulos integrados
  (`modules.builtin`) o más antiguos que `vmlinux`.

**Compilación**

```bash
sh scripts/build.sh            # host + MIPS + initramfs router y cliente
python3 tests/test_host.py     # 70 PASS
```

`scripts/build.sh` sin `RW_RELEASE` compila host y MIPS con
`-DRW_LICENSE_TEST_KEY` (confía en `prod-1` y `test-1`). Build de release
(prueba manual en `/tmp/rw-relbuild` sin `RW_CFLAGS`):

- licencia firmada con `tests/keys/test-key.json` → `failure: invalid license signature` (rechazada);
- licencia firmada con `keys/signing-key.json` → importada (`RW-PROD-CHECK`, `pro`, `update,multiwan`).

**Pruebas host (`tests/test_host.py`) — 70 PASS**

- `tools/license.py selftest`, clave de test y generación de cabeceras.
- `/system license print` ausente; import de claves manipuladas (firma,
  hardware ajeno, expirada, formato inválido, payload corrupto); licencia válida
  con persistencia en `routerwr.lic` entre sesiones; `hw=any`; feature
  `multiwan` y `update`; `remove`; archivo inválido conservado sin features.
- `/system package update print/check-for-updates/install` contra un release de
  prueba servido por HTTP local: selección de asset, `SHA256SUMS`, staging en
  `<storage>/upgrade/routerwr-<ver>`, `state`, aplicación en el siguiente
  arranque (`ROUTERWR_UPGRADE_TARGET`), checksum incorrecto rechazado, feed
  ausente reportado y `print` conservando el último check bueno.

**Pruebas QEMU (`scripts/qemu-demo.py`) — 233 PASS, 0 FAIL**

```bash
python3 scripts/qemu-demo.py   # registro: out/demo-v12-license.log
```

- Consola y web (96 PASS): incluye licencia (`/system license print` inicial
  `missing`, rechazo de hardware ajeno, expirada, manipulada y malformada,
  import de licencia de test, persistencia, `print detail`, `/system resource`
  con `license: valid`/`license-level: pro`, no exportada en `/export`) y
  actualizaciones (`print`, `check-for-updates` contra un release HTTP de
  prueba en `10.0.2.2`, `print detail`, `install` bloqueado sin licencia,
  `install` con licencia, staging y SHA-256, checksum incorrecto rechazado,
  `up to date`, feed caído y recuperación). Web: estado `license`/`update` en
  `/api/state`, pantallas `system/license` y `system/update`, `/system license
  print` y `/system package update check-for-updates` vía Terminal.
- Red TAP real (56 PASS), multi-WAN con dos TAP (19 PASS), fallback socket
  (54 PASS) y cierres (4 PASS): sin regresiones.
- `wget` HTTPS de BusyBox usa su TLS interno (avisa de que no valida el
  certificado); las pruebas QEMU usan HTTP local para el feed. La integridad se
  valida con SHA-256 contra `SHA256SUMS`.
- La demo lee la salida serie de QEMU en un hilo mientras corre la sección web:
  si nadie drena la tubería, se llena (64 KB), QEMU se bloquea y aparecían
  timeouts/cierres de conexión intermitentes en las peticiones web. Con el
  drenaje se ejecutaron 3 pasadas completas seguidas (233 PASS cada una) más la
  pasada final registrada arriba.

## 2026-12-16 — v0.11: enrutamiento real y multi-WAN con failover

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root; `/media` tmpfs para
  `TMPDIR` y `CLIENT_ROOT`.
- QEMU 11.1.0: `qemu-system-mips` con kernel Malta 5.6.3, `-M malta`, CPU `24Kf`.
- Navegador: Chromium local de la app a 1440×900 con `scripts/qemu-web-live.py`.

**Comando**

```bash
export TMPDIR=/media CLIENT_ROOT=/media/routerwr-client-root PYTHONDONTWRITEBYTECODE=1
cd routerwr
sh scripts/build.sh   # BUILD_EXIT:0
python3 scripts/qemu-demo.py
```

Resultado: **206 PASS, 0 FAIL** (73 PASS de consola y web, 56 PASS de red con
TAP real, 19 PASS de multi-WAN con dos TAP, 54 PASS de red con fallback socket y
4 PASS finales). Registro: `out/demo-v11-routes.log`. Logs auxiliares:
`out/build.log`, `out/qemu-net-demo-tap.log`, `out/qemu-net-demo-socket.log`,
`out/qemu-multiwan-demo.log`, `out/qemu-multiwan-router.log` y
`out/qemu-multiwan-client.log`.

**Cambios comprobados**

- `src/config.h`: `rw_route` ampliado con `iface`, `check_gateway`, `blackhole`,
  `comment` y estado runtime `reachable`, `active` y `probe_fail`.
- `src/net.c`/`src/net.h`: `net_route_add()`/`net_route_del()` usan netlink
  `RTM_NEWROUTE`/`RTM_DELROUTE` en la tabla principal con `RTA_PRIORITY`
  (métrica), `RTA_OIF`, `RTA_GATEWAY` y `RTN_BLACKHOLE`; el borrado tolera
  `ESRCH`/`ENOENT`. Añadidos `net_if_is_up()` y `net_ping_gateway()` (ICMP crudo
  con `SO_BINDTODEVICE`, timeout 600 ms).
- `src/config.c`: `config_apply_routes()` construye el conjunto deseado desde
  `g_cfg.routes` (estáticas, blackhole y dinámicas DHCP), omite deshabilitadas,
  `check-gateway=ping` no alcanzables e interfaces caídas/deshabilitadas,
  resuelve la interfaz por `interface`, gateway con nombre de interfaz o subred
  conectada, y reconcilia contra `g_route_applied[]` con
  `NLM_F_CREATE|NLM_F_REPLACE`; marca `active` y no toca la tabla si no hay rutas
  configuradas. `config_route_health_tick()` sondea cada gateway con ping ICMP
  (2 fallos consecutivos → `reachable=no`, 1 éxito → `reachable=yes`) y llama a
  `config_apply_routes()`. Exporta todos los campos de ruta.
- `src/commands.c`: `/ip route` acepta `dst-address`, `gateway`, `interface`,
  `distance` (1..255), `check-gateway=ping|none`, `blackhole`, `comment` y
  `disabled`; valida prefijos, gateways, interfaces, distancia y combinaciones
  de blackhole; `print` muestra 6 columnas con flags `X/A/I/C/S/D/B` y
  `print detail` incluye todos los campos; `set` conserva el estado runtime
  cuando corresponde y hace rollback si falla la aplicación; `remove`,
  `enable` y `disable` reconcilian el kernel; `rename_refs` actualiza `iface`.
- `src/services.c`: las rutas dinámicas del DHCP cliente pasan por
  `config_apply_routes()` (sin llamadas directas a netlink); nuevo hilo
  `route_monitor_thread` que ejecuta `config_route_health_tick()` cada 500 ms.
- `src/main.c`: aplica rutas tras `config_bringup()`. `src/board.c`: Malta
  registra `ether3`/`eth2` si existe la tercera NIC.
- `src/web.c`/`web/app.js`: `state_routes()` serializa `iface`, `checkGateway`,
  `blackhole`, `active`, `reachable` y `comment`; tabla Routes con columnas
  Comment, Dst. Address, Gateway, Distance, Check Gateway e Interface (9 `th` y
  9 `td`), flags `A/I/X/B/D`; formulario New Route con Dst. Address, Gateway,
  Interface, Distance, Check Gateway, Blackhole y Comment; Quick Set elige la
  ruta por defecto activa de menor `distance`; Search actualizado.
- Pruebas CLI/web/import: `scripts/qemu-demo.py` añade ruta extendida con
  `interface=ether1 distance=5 check-gateway=ping comment=testroute` (detalle,
  `print where comment~`, export, disable/enable, remove), ruta blackhole
  (detalle, export, remove), 11 casos inválidos rechazados, alta/baja de ruta
  normal y blackhole por `/api/exec` y estado web; `scripts/mkinitramfs.sh`
  incluye una ruta blackhole en `/etc/routerwr-import.conf` y
  `scripts/qemu-net-demo.py` valida su importación y borrado.
- Multi-WAN real (`scripts/qemu-multiwan-demo.py`, solo TAP): RouterWR con tres
  NICs (`ether1`→`rwwan0` 10.10.1.1/24, `ether2`→`rwwan1` 10.10.2.1/24,
  `ether3`→`rwlan0` en puente `rwbr0` con `rwlan1` y cliente BusyBox). Un
  responder AF_PACKET en cada TAP responde por `198.51.100.1` y cuenta las
  peticiones ICMP con su IP origen masquerade. Se configura una sola regla
  `chain=srcnat action=masquerade src-address=192.168.88.0/24` (sin
  `out-interface`) y dos rutas por defecto `distance=1`/`2` con
  `check-gateway=ping`. La prueba demuestra: tráfico por WAN1 con origen
  `10.10.1.2`; al quitar `10.10.1.1/24` de `rwwan0`, WAN1 pasa a
  `reachable=no`/`active=no`, WAN2 a activo y el ping del cliente sale por
  `10.10.2.2`; al restaurar la IP, WAN1 vuelve a `reachable=yes`/`active=yes` y
  el tráfico vuelve a `10.10.1.2`; la regla masquerade no cambia. También se
  deshabilita/habilita `ether1` y se comprueba la conmutación a WAN2 y el
  retorno a WAN1. El cliente BusyBox usa el modo `rw_multiwan=1` y emite
  `CLIENT_MW_PING rc=...`.
- Navegador (Chromium 1440×900, live QEMU): IP → Routes muestra 4 rutas
  (WAN1, Lab, Blackhole y Backup deshabilitada), 9 encabezados y 9 celdas por
  fila (`th == td == 9`), comentarios visibles y sin desbordamiento horizontal.
  El formulario New Route expone Dst. Address, Gateway, Interface, Distance,
  Check Gateway, Blackhole y Comment; se dio de alta una ruta
  `192.0.2.128/25` con `gateway=10.0.2.2`, `interface=ether1`, `distance=15`,
  `check-gateway=ping` y `comment=GUI test`, se comprobó en estado y tabla, y se
  eliminó con selección + Remove. Sin errores de consola. Captura:
  `docs/screenshots/11-ip-routes.png`.
- Limpieza: QEMU live detenido (`STOPPED`), sin procesos `qemu-system-mips`,
  sin TAP ni `rwbr0` residuales; `/media` desmontado; logs temporales de prueba
  eliminados; `/opt/ros-port` no se modificó.

**Pendiente / límites**

- `NET_TAP=0` no puede validar TCP dst-nat por la limitación de tramas cortas
  del backend socket; no es un fallo del NAT (TAP pasa el mismo caso). La
  prueba multi-WAN se ejecuta solo en modo TAP porque necesita dos uplinks
  reales.
- Rutas IPv4 en tabla principal y `check-gateway=ping`; sin IPv6, tablas
  alternativas, VRF, policy routing, rutas recursivas, ECMP explícito ni routing
  dinámico (OSPF/BGP/RIP).

## 2026-12-16 — v0.10: NAT real (masquerade, src-nat, dst-nat y port forwarding)

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root; `/media` tmpfs para
  `TMPDIR` y `CLIENT_ROOT`.
- QEMU 11.1.0: `qemu-system-mips` con kernel Malta 5.6.3, `-M malta`, CPU `24Kf`.
- Navegador: Chromium local de la app a 1440×900 con `scripts/qemu-web-live.py`.

**Comando**

```bash
export TMPDIR=/media CLIENT_ROOT=/media/routerwr-client-root PYTHONDONTWRITEBYTECODE=1
cd routerwr
sh scripts/build.sh   # BUILD_EXIT:0
python3 scripts/qemu-demo.py
```

Resultado: **170 PASS, 0 FAIL** (61 PASS de consola y web, 55 PASS de red con
TAP real, 53 PASS de red con fallback socket y 1 PASS final). Registro:
`out/demo-v10-nat.log`. Logs auxiliares: `out/build.log`, `out/net-v10-tap.log`,
`out/net-v10-socket.log`, `out/web-live-start.log`.

**Cambios comprobados**

- Kernel NAT: `scripts/build-nat-modules.sh` copia `/opt/ros-port/malta-src` a
  `/tmp/routerwr-nat-build`, activa `CONFIG_NF_NAT=m`, `CONFIG_IP_NF_NAT=m` y
  `CONFIG_NETFILTER_XT_TARGET_MASQUERADE=m`, ejecuta `make modules` y copia
  cinco módulos a `out/nat-modules/`: `nf_conntrack.ko` (recompilado con NAT),
  `nf_nat.ko`, `iptable_nat.ko`, `xt_nat.ko` y `xt_MASQUERADE.ko`, todos con
  vermagic `5.6.3 mod_unload MIPS32_R2 32BIT`. `/opt/ros-port` no se modificó y
  la copia temporal `/tmp/malta-nat` se borró.
- Initramfs y carga: `scripts/mkinitramfs.sh` usa el `nf_conntrack.ko` de
  `out/nat-modules/` (imprescindible para alinear los IDs de extensión con
  `nf_nat`) y añade `nf_nat`, `iptable_nat`, `xt_nat`, `xt_MASQUERADE`,
  `xt_tcpudp` y `xt_state`. `src/net.c` carga `nf_nat`, `iptable_nat`, `xt_nat`,
  `xt_MASQUERADE` e `ipt_MASQUERADE` en orden. Antes de añadir `xt_tcpudp`,
  `iptables` rechazaba las reglas con `dst-port` (`backend rejected one or more
  NAT rules`); tras añadirlo, todas las reglas se aplican.
- `src/config.h`: `rw_nat` ampliado con `src_list`, `dst_list`, `proto`,
  `dst_port`, `in_if` y `to_port`.
- `src/config.c`: `config_apply_firewall()` vacía la tabla `nat` si hay reglas
  o si `nat_active`; aplica `masquerade` en POSTROUTING, `src-nat` con SNAT
  `--to-source`, y `dst-nat` con DNAT `--to-destination` y `--to-ports`.
  Matches: `src`/`dst`, `src-address-list`/`dst-address-list` expandidas con
  `fw_side_values` e intersección CIDR (límite 32), `protocol`, `dst-port`,
  `in-interface` en PREROUTING y `out-interface` en POSTROUTING. Exporta todos
  los campos. Un fallo de tabla NAT se avisa una vez sin romper el filtrado.
- CLI (`src/commands.c`): validaciones de cadena, acción, puertos e interfaces;
  `print` con 12 columnas y `print detail` con todos los campos; `move` de NAT
  reaplica el firewall; `export nat` e importación round-trip.
- Web (`src/web.c`, `web/app.js`): `state_nat()` serializa `srcList`, `dstList`,
  `proto`, `dstPort`, `inIf` y `toPort`; tabla NAT con 16 columnas y formulario
  con Action (masquerade/src-nat/dst-nat), Chain, Src./Dst. Address, Src./Dst.
  Address List, Protocol, Dst. Port, In./Out. Interface, To Addresses y To
  Ports.
- Pruebas automáticas: `scripts/qemu-demo.py` añade `nat rules`, `nat detail`,
  `nat move`, `export nat`, `nat remove` y `web nat extended`; el cliente
  BusyBox de `scripts/mkclient-initramfs.sh` añade `httpd`, `/www/nat.txt` con
  `NATOK`, modo `rw_nat=1` (ping a `10.0.2.2`) y modo `rw_httpd=1` (httpd en
  8080 con autocomprobación `CLIENT_HTTPD_SELF=NATOK`).
- NAT real en QEMU (`scripts/qemu-net-demo.py`, modo TAP): un cliente sin NAT
  no hace ping a la WAN (`CLIENT_NAT_PING_RC=1`); tras añadir `chain=srcnat
  action=masquerade out-interface=ether1`, el ping a `10.0.2.2` funciona
  (`CLIENT_NAT_PING_RC=0`); sin dst-nat, HTTP al puerto 8080 de la WAN falla;
  tras añadir `chain=dstnat action=dst-nat in-interface=ether1 protocol=tcp
  dst-port=8080 to-addresses=192.168.88.100 to-ports=8080`, el puerto 8080
  reenviado devuelve `NATOK` desde el cliente. `export nat` muestra ambas reglas.
- Fallback `NET_TAP=0`: los checks de masquerade (`ping` WAN antes/después) y
  `nat dst-nat configured`/`export nat` pasan; se omiten las dos comprobaciones
  TCP de dst-nat porque el SYN de 58 bytes queda por debajo del mínimo Ethernet
  de 60 bytes y `-netdev socket` con `pcnet` lo descarta (se confirmó por la
  captura y por el log del cliente). El modo TAP valida el port forwarding real.
- Navegador (Chromium 1440×900, live QEMU): Firewall → NAT muestra encabezados
  de 16 columnas y celdas de 16 (`th == td == 16`); el formulario New NAT Rule
  expone 12 campos con nombres `chain`, `action`, `src`, `dst`, `srcList`,
  `dstList`, `proto`, `dstPort`, `inIf`, `outIf`, `toAddr`, `toPort`. Se dio de
  alta una regla `dstnat`/`dst-nat`/`tcp`/`8080`/`ether1`/`192.168.88.50`/`80`
  desde el formulario, se comprobó en estado y tabla, y se eliminó con
  Remove/checkboxes; después quedó solo la regla masquerade inicial. Sin
  errores de consola. Captura:
  `docs/screenshots/10-firewall-nat.png`.
- Limpieza: QEMU live detenido (`STOPPED`), sin procesos `qemu-system`, sin TAP
  ni `rwbr0`; `/media` desmontado; `/tmp/malta-nat` y pcaps temporales
  borrados.

**Pendiente / límites**

- `NET_TAP=0` no puede validar TCP dst-nat por la limitación de tramas cortas
  del backend socket; no es un fallo del NAT (TAP pasa el mismo caso).
- NAT avanzado (`redirect`, `netmap`, helpers FTP/SIP) y backend netlink propio
  quedan fuera de v0.10.

## 2026-12-16 — v0.9: Firewall Address Lists reales

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root.
- QEMU 11.1.0: `qemu-system-mips` para RouterWR en `127.0.0.1:18080` con
  `scripts/qemu-web-live.py`.
- Navegador: Chromium local de la app a 1440×900.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 scripts/qemu-demo.py
```

Resultado: **150 PASS, 0 FAIL** (55 PASS de consola y web, 47 PASS de red con TAP
real, 47 PASS de red con fallback socket y 1 PASS final). Registro:
`out/demo-v09-webfig.log`.

**Cambios comprobados**

- `config.h`/`config.c`: `rw_addr_list_entry` y `g_cfg.addr_list` con hasta 256
  entradas (`list`, `address`, `comment`, `disabled`); `rw_filter` admite
  `src_list` y `dst_list`. `export` genera `/ip firewall address-list add ...`,
  exporta `src-address-list`/`dst-address-list` y el replay al arrancar lo
  importa.
- `config_apply_firewall()` expande las entradas habilitadas de cada lista a
  reglas `iptables` (una por entrada; intersección CIDR si la regla también fija
  `src-address`/`dst-address`; una lista vacía no coincide; límite de 32
  entradas por lado con aviso). Corregido el tamaño de `args` para reglas con
  todos los campos.
- CLI: nuevo menú `/ip firewall address-list` con `print`, `add`, `set`,
  `remove`, `enable`, `disable`, `print detail` y `export`; validación de
  nombre y dirección IPv4/CIDR, sin duplicados por lista+dirección. Los filtros
  aceptan `src-address-list=` y `dst-address-list=` en `add`/`set` y los
  muestran en `print`.
- Web: `/api/state` incluye `addrLists` y `srcList`/`dstList` en `firewall`.
  Firewall tiene la pestaña Address Lists (Comment, List, Address) con New,
  Enable/Disable/Remove y formulario List/Address/Comment; Filter Rules añade
  las columnas Src. Address List y Dst. Address List y el formulario permite
  ambas listas. Search indexa Address Lists.
- Pruebas CLI nuevas en `scripts/qemu-demo.py`: entrada `gwlist` con
  `10.0.2.2`, ping bloqueado con `src-address-list=gwlist` (`received=0`),
  `disable 0` restaura (`received=1`), `enable 0` bloquea y `remove 0` limpia;
  export valida la línea de `wanlist`.
- Pruebas web nuevas: alta de `weblist`/`192.0.2.10` con comentario, filtro con
  `src-address-list=weblist`, comprobación de `addrLists` y `srcList` en
  `/api/state`, y baja de ambos.

**Validación en navegador real (Chromium, 1440×900)**

- Pestaña Firewall → Address Lists: `th == td == 6`, alta desde New Address
  List Entry (`blocked`, `10.0.2.2`, comentario `gateway`), fila visible,
  Disable deja `disabled=true` y flag `X`, Enable vuelve a `disabled=false`.
- Filter Rules: `th == td == 14`; nuevas columnas Src. Address List y Dst.
  Address List; formulario con los campos `srcList`/`dstList`; alta real de una
  regla `accept tcp src-address-list=blocked` visible en estado y tabla y baja
  con Remove.
- Consola sin errores (solo avisos de autofocus). Captura nueva:
  `docs/screenshots/09-firewall-address-lists.png`.

## 2026-12-16 — v0.8: WebFig 7.17 exacta y solo con funciones reales

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root.
- QEMU 11.1.0: `qemu-system-mips` para RouterWR en `127.0.0.1:18080` con
  `scripts/qemu-web-live.py`.
- Navegador: Chromium local de la app a 1440×900.
- Referencia visual: CSS real `style-692511ab2675.css`, fuentes
  `400.woff2`/`700.woff2`, `mikrotik_logo.svg`, `favicon.svg` y DOM de WebFig
  7.17 capturados de una CHR 7.17 de referencia (ya apagada y borrada).

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 scripts/qemu-demo.py
```

Resultado: **143 PASS, 0 FAIL** (48 PASS de consola y web, 47 PASS de red con TAP
real, 47 PASS de red con fallback socket y 1 PASS final).

**Cambios comprobados**

- `web/app.css` es la hoja de estilos real de WebFig 7.17 con las fuentes
  `400.woff2`/`700.woff2` incrustadas como data URI, más estilos mínimos para
  toast y widgets propios.
- `web/login.html`: login real con logo MikroTik y `.login`, `.brand`, `.form`;
  se quitaron el dock (Apps/Graphs/License/Help) y los créditos, que no eran
  funcionales. Mantiene POST a `/login` con `username`/`password` y `?error=1`.
- `web/index.html`: `#startup`, `#page.grid`, `header` con `#MenuSwitch`,
  `#identity`, `#status`, Quick Set/Advanced/Terminal y menú general con Show
  Passwords y Logout. Se quitaron undo/redo, Safe Mode, Design Skin, Help
  Center, Get Apps, About y Reboot porque no tenían función real.
- `web/app.js`: menú lateral solo con Search, Interfaces, Bridge, IP (ARP,
  Addresses, DHCP Client, DHCP Server, DNS, Firewall, Pool, Routes), System
  (Export, Identity, NTP Client, Password, Resources, Users), Log y Tools
  (Ping). Se eliminaron todos los menús y rutas `unsupported/*` (WiFi, WireGuard,
  PPP, Mesh, IPv6, MPLS, Routing, Queues, Dot1X, Files, RADIUS, Make
  Supout.rif), `renderUnsupported`, los botones Pin y el alta falsa de ARP.
- Quick Set: solo `Internet` (IP Address, Netmask, Gateway, MAC Address) y
  `System` (Router Identity editable, Board Name, Version, Uptime, Password...)
  con `Apply Configuration`. Sin Configuration, Address Acquisition, Local
  Network, VPN, Release/Renew, Reset/Reboot/Check For Updates ni breadcrumb
  Ethernet.
- Interfaces: solo pestañas Interface/Ethernet/VLAN. Interface: Name, Type,
  Actual MTU, Tx, Rx; Ethernet: Name, MAC, Speed, Duplex, Tx, Rx (sin New ni
  Remove); VLAN: Name, VLAN ID, Interface, MTU, MAC. Sin Comment, L2 MTU
  duplicado, columnas packet/FP inventadas ni panel Actions/Configuration.
- Bridge: solo pestañas Bridge (Name, L2 MTU, Tx, Rx, MAC) y Ports (Interface,
  Bridge). Sin Type/Protocol Mode/Priority/Path Cost/Horizon ni pestañas extra.
- Addresses (Address, Network, Interface), Routes (Dst. Address, Gateway,
  Distance), Pool (Comment, Name, Addresses; sin pestaña Used Addresses ni Next
  Pool), ARP (IP Address, MAC Address, Interface, Status; sin New ni columnas
  Bridge Port/Host Name). Todos sin Comment inventado salvo donde el backend lo
  guarda. Move solo aparece en Firewall.
- DNS Settings: Servers, Dynamic Servers, Allow Remote Requests, Cache Size,
  Enabled; sin Use DoH Server ni Verify DoH Certificate; panel derecho solo
  Configuration → Static/Cache (sin Adlist/Forwarders). DNS Static sin Regexp.
  DNS Cache sin cambios (Name, Type, Data, TTL).
- DHCP Server: solo DHCP (Interface, Lease Time, Address Pool), Networks y
  Leases (Address, MAC, Host Name, Status, Expires After). Sin Options/Option
  Sets/Option Matcher/Alerts, sin Name/Relay/Add ARP For Leases. Leases solo
  tiene New y Remove (el CLI no permite enable/disable en leases).
- DHCP Client: sin pestaña DHCP Client Options; columnas Interface, IP Address,
  Gateway, DNS. El alta conserva Add Default Route y Use Peer DNS porque el CLI
  los acepta.
- Firewall: solo Filter Rules (Record order, Action, Chain, Src/Dst Address,
  Protocol, Dst. Port, In/Out Interface) y NAT (Record order, Action, Chain,
  Src/Dst Address, Out. Interface, To Addresses). Toolbar con Move solo aquí.
- Users: solo tabla Users (Name, Group); sin Groups/SSH Keys/SSH Private
  Keys/Active Users ni Allowed Address/Last Logged In.
- Log: columnas #/Time/Topics/Message (sin Buffer); filtro por texto y Refresh.
  ARP mantiene Actions → Refresh.
- Tools → Ping: solo General (Ping To, Packet Count) y Output (Result); sin VRF,
  Interface, ARP Ping, Timeout, Src. Address, Packet Size, TTL, DSCP ni Dont
  Fragment.
- System → Password: solo User, New Password, Confirm Password; sin Old
  Password. System → NTP Client: Enabled, NTP Servers, Status, Synced, Synced
  Server, Synced Stratum, Last Sync; sin Mode, VRF, Freq. Drift ni System
  Offset. System → Resources: Uptime, Free/Total Memory, CPU, CPU Count, CPU
  Load, Free/Total HDD Space, Architecture Name, Board Name, Version; sin CPU
  Frequency, Sector Writes, Bad Blocks ni Build Time.
- Search: índice solo con las pantallas reales; tabla sin columna Comment.
- Altas disponibles: Address, Route, Firewall Rule, NAT Rule, Pool, Static DNS
  Entry, DHCP Server, DHCP Network, Static Lease, DHCP Client, Bridge, Bridge
  Port, VLAN y User.
- `scripts/qemu-demo.py` sigue pasando sin cambios: `web login page` valida
  `RouterOS`, `MikroTik` (logo `alt`), `class="login"`, `name="username"`;
  `web assets` valida `.wndw`, `.sidenav`, `.form--item-width`, `.login`; `web
  login` valida `id="content"`, `class="sidenav"`, `id="nav-menu"`,
  `id="identity"` e `id="id_Quick_Set"`.

**Validación en navegador real (Chromium, 1440×900)**

- Login sin dock ni créditos; Quick Set solo con Internet y System; capturados.
- Recorrido de todas las rutas y pestañas reales; en las tablas con filas se
  comprobó que el número de `th` coincide con el de `td` de la primera fila, y
  la consola no mostró errores (solo avisos de autofocus).
- Menú: 19 enlaces reales (Search, Interfaces, Bridge, 8 de IP, 6 de System, Log,
  Ping); sin menús vacíos ni rutas `unsupported`.
- Interfaces: Interface 8 columnas, Ethernet 9, VLAN 8; Ethernet sin New ni
  Remove; VLAN solo New VLAN; Bridge 8/5 columnas; Addresses 6, Routes 6, Pool 6,
  ARP 7; DNS Static 9, Cache 7; DHCP Server DHCP 6 / Networks 9 / Leases 8 y
  Leases solo New+Remove; DHCP Client 7; Firewall Filter 12 y NAT 10 con Move;
  Users 5; Log 7; Search 6.
- Formularios: Ping (`General`/`Output`, campos Ping To y Packet Count), Identity,
  Password (User/New/Confirm), NTP (7 campos), Resources (11 campos), Export
  (textarea con 1354 bytes y Download), Search.
- Ping real con 10.0.2.2: 2 paquetes → `sent=2 received=2 packet-loss=0%`; 4
  paquetes → `sent=4 received=4 packet-loss=0%`; estado `FINISHED`.
- Pool: New Pool con Name/Ranges; alta de `tmpui`
  (`192.168.99.10-192.168.99.20`), selección de fila con Enable/Disable/Remove
  activos y sin Move; Remove deja solo `lanpool`.
- Terminal: `/system identity print` con salida real.
- Capturas actualizadas en `docs/screenshots/` (1440×900): `01-login.png`,
  `02-quickset.png`, `03-interfaces.png`, `04-ping.png`,
  `05-dhcp-networks.png`, `06-firewall.png`, `07-password.png`,
  `08-terminal.png`.

**Límites**

- La comprobación en navegador fue manual con las herramientas de preview; no
  hay test E2E automático de UI en la suite. La suite solo valida por HTTP que
  las páginas y assets contienen la estructura esperada.
- La interfaz ya no muestra menús sin backend; las funciones no implementadas
  de RouterOS no aparecen.
- La capa visual usa CSS/fuentes/iconos/logo reales de WebFig 7.17 capturados de
  CHR; esto es una excepción explícita a la regla de no incluir recursos de
  MikroTik, pedida por el usuario para lograr una copia exacta.
- La CHR de referencia y su QEMU se apagaron y se borraron los temporales al
  terminar; no se dejó ningún QEMU, TAP ni puente propio vivo.

## 2026-12-16 — v0.7: `move`, Tools/Ping, Password y validación en navegador

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root.
- QEMU 11.1.0, `qemu-system-mips`.
- Máquina: `malta`, CPU `24Kf`, 256 MiB.
- Kernel: Linux 5.6.3, `/opt/ros-port/malta-src/vmlinux`.
- RouterWR: `out/routerwr-initramfs.cpio.gz`; cliente BusyBox en
  `out/routerwr-client.cpio.gz`.
- Navegador: Chromium local de la app a 1440x900 contra
  `scripts/qemu-web-live.py` (TCP 80 con `hostfwd` a `127.0.0.1:18080`).

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 scripts/qemu-demo.py
```

Resultado: **143 PASS, 0 FAIL**: 48 PASS de consola y web, 47 PASS de red con
TAP real, 47 PASS de red con fallback socket y 1 PASS final.

**Cambios comprobados en QEMU**

- `move`: `/ip firewall filter move 1 destination=0` pone la regla aceptada
  delante de la de drop; `remove 0` deja la regla original. La web aplica el
  mismo cambio con sus botones de subir/bajar (comprobado también en Chromium).
- Web Tools → Ping ejecuta `/ping` real y devuelve la salida (`received=1`).
- Web System → Password cambia la contraseña de un usuario y permite iniciar
  sesión con la nueva contraseña; el test QEMU usa un usuario temporal y lo
  borra al terminar.
- Las interfaces muestran tasa Rx/Tx; Quick Set usa dos columnas; Log tiene
  filtro; los errores de formulario muestran el mensaje real del router; los
  submenús se cierran al navegar.
- `scripts/qemu-web-live.py` arranca QEMU con configuración de demo y web en
  `127.0.0.1:18080`; `--stop` lo termina.

**Pruebas nuevas**

```text
PASS  firewall move
PASS  firewall remove moved rule
PASS  web firewall move
PASS  web ping
PASS  web password change
```

**Validación en navegador real (Chromium, 1440x900)**

- Login con `admin`, Quick Set con estado real, Interfaces con tasas, menú
  lateral y submenús.
- IP → DHCP Server → Networks: alta de `192.168.92.0/24` mediante el
  formulario New → Network, comprobación de la fila y baja con el botón Remove.
- Firewall → Filter Rules: botón Move down cambia el orden de las reglas y
  Move up lo restaura.
- Tools → Ping: formulario con `10.0.2.2` y cuenta 2; resultado real
  `sent=2 received=2 packet-loss=0%`.
- System → Password: cambio de contraseña de `admin` y login posterior con la
  nueva contraseña.
- Log: filtro de texto `web` deja solo la línea de arranque de la interfaz.
- Terminal web: `/system identity print` muestra `name: RouterWR-Lab`.
- Capturas guardadas en `docs/screenshots/`: `01-login.png`, `02-quickset.png`,
  `03-interfaces.png`, `04-ping.png`, `05-dhcp-networks.png`,
  `06-firewall.png`, `07-password.png`, `08-terminal.png`. La validación visual
  se hizo con el navegador local de la app; no sustituye una prueba E2E
  automática de UI.

**Límites**

- La comprobación en navegador fue manual con las herramientas de preview; no
  hay Playwright instalado en el proyecto ni un test E2E de UI en la suite.
- Las tasas Rx/Tx se recalculan al cargar el estado (no hay refresco
  automático); Ping solo acepta dirección y número de paquetes.
- Solo se muestran los menús con backend real en RouterWR.

## 2026-12-16 — v0.6: DHCP networks, `print detail`/`where` y web Networks

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root.
- QEMU 11.1.0, `qemu-system-mips`.
- Máquina: `malta`, CPU `24Kf`, 256 MiB.
- Kernel: Linux 5.6.3, `/opt/ros-port/malta-src/vmlinux`.
- RouterWR: `out/routerwr-initramfs.cpio.gz`.
- Cliente real: BusyBox MIPS en `out/routerwr-client.cpio.gz`.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 scripts/qemu-demo.py
```

Resultado: **138 PASS, 0 FAIL**: 43 PASS de consola y web, 47 PASS de red con
TAP real, 47 PASS de red con fallback socket y 1 PASS final.

**Cambios comprobados**

- `/ip dhcp-server network add address=192.168.88.0/24 gateway=... dns-server=...
  domain=lan` se lista en `print`, se exporta y se reimporta; el servidor DHCP
  usa `address-pool=lanpool lease-time=10m` y su tabla muestra INTERFACE,
  ADDRESS-POOL, LEASE-TIME.
- Las respuestas DHCP incluyen DNS múltiple (opción 6), dominio (15) y NTP
  (42) tomados de la red habilitada de prefijo más específico. El cliente
  BusyBox `udhcpc` de la prueba recibe `dns=192.168.88.1 10.0.2.3`, `domain=lan`
  y `ntp=192.168.88.1` y lo imprime en `CLIENT_OPTIONS`.
- `/interface print where name=ether1` filtra por igualdad;
  `/ip dhcp-server network print detail` muestra `address="..." gateway="..."`;
  `/ip dhcp-server network print where domain~la` filtra por subcadena.
- La web añade la pestaña Networks en DHCP Server, el formulario New DHCP
  Network y elimina Gateway/DNS del formulario New DHCP Server; quita las
  columnas Gateway/DNS de la tabla de servidores DHCP.
- `/api/state` incluye `dhcpNetworks`.

**Pruebas nuevas**

```text
PASS  dhcp network
PASS  print where equality
PASS  print detail
PASS  print where substring
PASS  web dhcp network add/remove
PASS  dhcp network configured
PASS  export dhcp network
PASS  import dhcp network
PASS  client receives DHCP options
```

**Límites**

- `print where` admite una sola condición; `print detail` cubre los menús con
  tabla principales, no ARP.
- La interfaz web se validó por API, `node --check web/app.js` y estado JSON,
  sin revisión visual en navegador en esta tanda.
- Solo se muestran los menús con backend real en RouterWR.

## 2026-12-16 — v0.5: web con árbol RouterOS 7 y Terminal real

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root.
- QEMU 11.1.0, `qemu-system-mips`.
- Máquina: `malta`, CPU `24Kf`, 256 MiB.
- Kernel: Linux 5.6.3, `/opt/ros-port/malta-src/vmlinux`.
- RouterWR: `out/routerwr-initramfs.cpio.gz`.
- Cliente real: BusyBox MIPS en `out/routerwr-client.cpio.gz`.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 scripts/qemu-demo.py
```

Resultado: **125 PASS, 0 FAIL**: 38 PASS de consola y web, 43 PASS de red con
TAP real, 43 PASS de red con fallback socket y 1 PASS final.

**Cambios comprobados**

- Menú web con la agrupación de RouterOS 7 WebFig: Interfaces (Interface,
  Ethernet, VLAN), Bridge (Bridge, Ports), IP (Addresses, Routes, Pool, ARP,
  DNS, DHCP Server, DHCP Client, Firewall), System (Identity, NTP Client,
  Resources, Users, Export), Log. Las rutas usan `#pagina/pestana`.
- Firewall integra las pestañas Filter Rules y NAT.
- Routes tiene las pestañas All Routes y Routes (solo estáticas).
- Pool es la entrada del menú IP y la página se titula Pool.
- El Terminal web ejecuta el comando, muestra la salida y guarda historial.

**Pruebas nuevas de la API web**

```text
PASS  web terminal output
PASS  web terminal error output
```

- `POST /api/exec` con `/system identity print` devuelve `ok: true` y
  `output` con `name: WebFigTest`.
- Un comando inválido devuelve `ok: false` y `output` con `failure:`.
- `node --check web/app.js` pasa sin errores de sintaxis.
- Las 43 pruebas de red de cada modo (TAP y socket) siguen pasando sin cambios.

**Límites**

- La interfaz se validó por API y por sintaxis de JavaScript, sin revisión
  visual en navegador en esta tanda.
- Solo se muestran los menús con backend real en RouterWR; los menús de
  RouterOS sin implementar (IPv6, Routing, Queues, etc.) no aparecen.

## 2026-12-16 — v0.4: pools, DNS estático y cliente NTP

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root.
- QEMU 11.1.0, `qemu-system-mips`.
- Máquina: `malta`, CPU `24Kf`, 256 MiB.
- Kernel: Linux 5.6.3, `/opt/ros-port/malta-src/vmlinux`.
- RouterWR: `out/routerwr-initramfs.cpio.gz`.
- Cliente real: BusyBox MIPS en `out/routerwr-client.cpio.gz` (dos usos:
  cliente DHCP/DNS y servidor NTP con `rw_ntpd=1`).
- Web: servidor HTTP propio en TCP 80, `hostfwd` a un puerto libre del host.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 scripts/qemu-demo.py
```

Resultado: **123 PASS, 0 FAIL**: 36 PASS de consola y web, 43 PASS de red con
TAP real, 43 PASS de red con fallback socket y 1 PASS final.

**Funciones nuevas comprobadas por consola**

- `/ip pool add name=lanpool ranges=192.168.88.100-192.168.88.150` se lista en
  `/ip pool print`; `/ip dhcp-server add ... pool=lanpool` acepta el nombre y
  el pool se exporta.
- `/ip dns static add name=router.lan address=192.168.88.1 ttl=60` se lista en
  `/ip dns static print` y se exporta.
- `/system ntp client set enabled=yes servers=...` muestra `enabled: yes`,
  `servers:` y `mode: unicast` en `/system ntp client print`.

**Funciones nuevas comprobadas por web**

```text
PASS  web state extended
PASS  web pool add/remove
PASS  web dns static add/remove
PASS  web ntp set
```

`/api/state` incluye las claves `pools`, `dnsStatic` y `ntp`. Los formularios
web crean y borran un pool, crean y borran un registro DNS estático y activan y
desactivan el cliente NTP mediante `/api/exec`; el estado siguiente refleja los
cambios.

**Pruebas de red nuevas (idénticas en TAP y socket: 43 PASS cada modo)**

```text
PASS  ip pool configured
PASS  dhcp server configured
PASS  dns static configured
PASS  client resolves static DNS
PASS  dns TCP static query works
PASS  export ip pool
PASS  export dns static
PASS  ntp server guest ready
PASS  ntp client syncs
PASS  ntp client sets clock
PASS  export ntp client
PASS  ntp client disables
PASS  import dhcp server
PASS  import dhcp lease
PASS  import dhcp client
PASS  import dns
PASS  import pool
PASS  import dns static
PASS  import ntp
```

Qué demuestra:

- El servidor DHCP de RouterWR entrega un lease desde el pool nombrado
  `lanpool` y el cliente BusyBox lo obtiene (`192.168.88.100`).
- El cliente resuelve `router.lan` contra el router (`CLIENT_DNS_STATIC=1`) y
  el DNS TCP del host responde el registro estático.
- `/system clock` se fuerza a `2020-01-01` y el cliente NTP de RouterWR se
  sincroniza contra un tercer QEMU BusyBox que ejecuta `ntpd -n -l` en modo
  servidor stratum 1; el estado pasa a `synced: yes`, `stratum: 1` y la fecha
  del router deja de ser 2020. Después se deshabilita y vuelve a `synced: no`.
- `/export` incluye pool, DNS estático y NTP; `/import` de la fixture
  reconstruye servidor DHCP, lease, cliente DHCP deshabilitado, DNS, pool,
  registro estático y NTP.
- Al terminar no quedan QEMU de prueba, ni el puente `rwbr0` ni las TAP.

**Límites**

- El DNS estático solo responde registros A (y ANY/NODATA); no hay AAAA, MX,
  CNAME ni DNSSEC. El wildcard es solo prefijo `*.`.
- NTP es solo cliente unicast (SNTP); no hay servidor NTP ni autenticación.
- La prueba de NTP usa BusyBox `ntpd` porque el puerto UDP 123 del host WSL no
  se puede abrir. Es un servidor NTP real dentro de QEMU.
- Sigue sin haber persistencia en disco/NAND (initramfs en RAM).

## 2026-12-16 — v0.3: interfaz web propia y suite TAP + fallback

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root.
- QEMU 11.1.0, `qemu-system-mips`.
- Máquina: `malta`, CPU `24Kf`, 256 MiB.
- Kernel: Linux 5.6.3, `/opt/ros-port/malta-src/vmlinux`.
- RouterWR: `out/routerwr-initramfs.cpio.gz`.
- Cliente real: BusyBox MIPS en `out/routerwr-client.cpio.gz`.
- Web: servidor HTTP propio en TCP 80, `hostfwd` a un puerto libre del host.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 scripts/qemu-demo.py
```

Resultado: **89 PASS, 0 FAIL**: 30 PASS de consola y web, 29 PASS de red con
TAP real, 29 PASS de red con fallback socket y 1 PASS final.

**Pruebas web**

```text
PASS  web login page
PASS  web assets
PASS  web login
PASS  web state
PASS  web exec
PASS  web state updated
PASS  web state extended
PASS  web nat add/remove
PASS  web user add/remove
PASS  web toggle
PASS  web export
PASS  web identity reset
PASS  web logout
```

Qué demuestra:

- `/login` sirve la página de acceso y `/app.css` los recursos propios.
- El login con `admin` y contraseña vacía crea la cookie de sesión `rw_sid`.
- `/api/state` devuelve la identidad `RouterWR` y al menos dos interfaces.
- `/api/state` incluye `user`, `resources`, `logs`, `arp`, `users`, `nat`,
  `bridgePorts` y `dnsCache`; las interfaces traen `rxBytes`, `txBytes` y
  `speed`; el bridge port `br1/ether2` y la VLAN `vlan10` (padre `ether1`,
  VLAN 10) aparecen; los usuarios no exponen hash, sal ni contraseña; los
  recursos traen CPU, memoria y disco reales.
- `/api/exec` ejecuta `/system identity set name=WebFigTest`; el siguiente
  `/api/state` ya muestra `WebFigTest`.
- El alta y baja de una regla NAT se refleja en `state.nat`.
- El alta y baja de un usuario `read` se refleja en `state.users` y la
  contraseña nunca aparece en el JSON.
- Deshabilitar y habilitar la VLAN cambia `disabled` en el estado.
- `/api/export` incluye el cambio de identidad.
- El comando de restauración devuelve la identidad a `RouterWR`.
- `/logout` invalida la sesión: `/api/state` responde 401.

**Revisión visual de la interfaz**

Se abrió RouterWR en Chromium local contra QEMU y se revisaron las pantallas de
login, Quick Set, Interfaces, Bridge y su pestaña Ports, VLAN, NAT, Users, ARP,
Log, DHCP Server con el formulario de lease estático, DNS Cache, System con la
pestaña Resources y Terminal. La consola del navegador no mostró errores de
JavaScript. Se probaron formularios y acciones reales contra QEMU: alta/baja de
NAT, alta/baja de usuario sin exponer secretos, alta/baja de lease estático,
bridge port y VLAN, deshabilitar/habilitar VLAN y apertura de los formularios de
bridge y bridge port. En una revisión anterior el formulario New Bridge creó un
bridge real (`uibr1`) y la tabla de interfaces se actualizó.

**Revisión visual del rediseño WebFig (7.17+)**

Se revisaron en Chromium el login, Quick Set sin sidebar, Interfaces, Bridge con
el desplegable de New y el formulario New Bridge visible sin scroll, DHCP Server
con desplegable, System, Search con sus 16 resultados y Terminal blanco sin
sidebar. La búsqueda filtra al escribir y las pestañas cambian de panel. A 1280,
1024 y 800 px no hay desbordamiento horizontal; en 800 px la sidebar se abre
desde el botón de menú. La consola del navegador no mostró errores de JavaScript
en las pantallas revisadas. Safe Mode muestra un aviso de no disponible. Esta
revisión es manual; no es una prueba E2E de todos los botones.

**Pruebas de red**

Cada modo ejecuta 29 PASS. La suite completa ejecuta los dos modos:

- **TAP real**: puente temporal `rwbr0` con dos TAP, ARP dinámico real y
  `CLIENT_ARP_MODE=dynamic`. El cliente BusyBox recibe lease del pool
  `192.168.88.100-150`, gateway `192.168.88.1`, DNS `192.168.88.1`, hace ping al
  gateway y resuelve `example.com` con respuesta DNS real.
- **Fallback socket**: sin TAP, `CLIENT_ARP_MODE=static`; el cliente fija la MAC
  del gateway por la limitación de `pcnet` con `-netdev socket`. DHCP, DNS UDP,
  DNS TCP, caché, export e import se validan igual.

Al terminar, la suite cierra sus dos QEMU y borra el puente y las TAP. No mata
procesos QEMU ajenos.

**Límites**

- La web usa HTTP sin TLS; la contraseña y la cookie viajan sin cifrar.
- La interfaz web cubre los menús propios actuales; no es la WebFig completa
  de RouterOS.
- La revisión visual no sustituye una prueba automática de navegador para cada
  formulario.

## 2026-12-14 — v0.2: DHCP servidor, DHCP cliente y DNS en QEMU

**Entorno**

- Host: WSL2 Kali Linux, x86_64, ejecutado como root.
- QEMU 11.1.0, `qemu-system-mips`.
- Máquina: `malta`, CPU `24Kf`, 256 MiB.
- Kernel: Linux 5.6.3, `/opt/ros-port/malta-src/vmlinux`.
- RouterWR: `out/routerwr-initramfs.cpio.gz`.
- Cliente real: BusyBox MIPS en `out/routerwr-client.cpio.gz`.
- Dos NIC `pcnet` por invitado.

**Topología**

```text
             host WSL
  10.0.2.0/24 (QEMU user)          puente temporal (TAP)
 +----------------+          +---------------------------+
 | RouterWR       |          | rwbr0                     |
 | ether1 (WAN)   |          |                           |
 | ether2 (LAN) --+----------+-- TAP rwlan0               |
 +----------------+          |                           |
                             |   TAP rwlan1              |
                             +------------+--------------+
                                          |
                                  +----------------+
                                  | Cliente BusyBox|
                                  | udhcpc/ping/   |
                                  | nslookup       |
                                  +----------------+
```

La WAN usa `-netdev user` con `hostfwd` TCP 53 para probar DNS sobre TCP. La LAN
usa un puente Linux temporal con dos TAP. Esto conserva ARP real entre los dos
invitados. Al terminar, el script borra el puente, las TAP y los dos QEMU.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 scripts/qemu-demo.py
```

Resultado de esta versión (v0.2): **46 PASS**. La suite clásica de 17 PASS se
ejecuta primero y después `qemu-net-demo.py` añade 28 PASS de red y el PASS
final.

Si no se puede crear el puente TAP, la prueba cae al backend `-netdev socket`.
En ese fallback el cliente fija la MAC del gateway porque el backend
`-netdev socket` con `pcnet` no entrega tramas ARP de 42 bytes en este kernel;
las tramas DHCP/DNS, más largas, sí pasan. Es una limitación del entorno de
validación, no del hardware real.

```bash
NET_TAP=0 python3 scripts/qemu-demo.py   # fuerza el fallback
```

**Salida de red**

```text
PASS  dhcp server configured
PASS  dns configured
PASS  client receives DHCP lease
PASS  client lease is in pool
PASS  client gateway is router
PASS  client DNS is router
PASS  client pings gateway
PASS  client resolves via router DNS
PASS  client sees DNS answer
PASS  lease table shows client
PASS  dns cache shows query
PASS  dns TCP query works
PASS  export dhcp server
PASS  export dhcp lease
PASS  export dns
PASS  import dhcp server
PASS  import dhcp lease
PASS  import dhcp client
PASS  import dns
PASS  dhcp client binds
PASS  dhcp client applies address
PASS  dhcp client applies route
PASS  dhcp client applies DNS
PASS  dhcp client gateway ping
PASS  dhcp client DNS forwarding
PASS  dhcp client DNS cache
PASS  export dhcp client
PASS  all network checks
```

**Qué demuestra**

- El cliente BusyBox ejecuta `udhcpc` real contra RouterWR y recibe
  `192.168.88.100/24`, gateway `192.168.88.1`, DNS `192.168.88.1` y lease de
  600 s.
- `ping` del cliente al gateway funciona con ARP real en el modo TAP.
- `nslookup example.com 192.168.88.1` resuelve a través del reenviador DNS de
  RouterWR; la respuesta se ve en `/ip dns cache print`.
- El lease aparece en `/ip dhcp-server lease print` como `bound`.
- `/export` incluye servidor DHCP, lease y DNS.
- `/import` de un fichero con los menús nuevos reconstruye servidor, lease,
  cliente deshabilitado y DNS.
- En el segundo QEMU, `/ip dhcp-client add interface=ether1` obtiene
  `10.0.2.15/24`, gateway `10.0.2.2` y DNS `10.0.2.3` de QEMU slirp; aplica
  dirección, ruta y DNS; el ping al gateway y el DNS a través del router
  funcionan; la caché se llena; `/export` incluye el cliente.
- Al terminar no queda ningún `qemu-system-mips` ni el puente `rwbr0`.

**Límites**

- El initramfs es RAM: no se probó persistencia tras reinicio. La configuración
  y los leases se guardan en `/etc/routerwr.conf`, pero ese fichero desaparece
  al apagar QEMU. La persistencia real se probará con disco o NAND.
- No se probó el ED500 físico ni la NAND.
- NAT sigue sin backend; el firewall usa el `iptables` externo de la imagen.
- El fallback `NET_TAP=0` necesita la MAC fija del gateway por el `pcnet`; el
  modo por defecto (TAP) no la necesita.

## 2026-12-14 — v0.1 en QEMU Malta (MIPS big-endian)

**Entorno**

- Host: WSL2 Kali Linux, x86_64.
- QEMU 11.1.0, `qemu-system-mips`.
- Máquina: `malta`, CPU `24Kf`, 256 MiB.
- Kernel: Linux 5.6.3, `/opt/ros-port/malta-src/vmlinux`.
- Initramfs: `out/routerwr-initramfs.cpio.gz`.
- Dos NIC `pcnet`: `eth0` y `eth1`.
- Red de usuario QEMU: 10.0.2.0/24, gateway 10.0.2.2.

**Por qué CPU 24Kf**

Con `-cpu P5600` el kernel arranca, pero cualquier binario de usuario falla con
`Failed to execute /init (error -8)`. El mismo kernel y el mismo initramfs
funcionan con `24Kf` y `34Kf`. Es una limitación de la combinación
P5600/EVA de este kernel de validación, no de RouterWR. La prueba usa `24Kf`.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 scripts/qemu-demo.py
```

**Resultado clásico**

```text
PASS  login admin with empty password
PASS  resource board
PASS  resource version
PASS  interface ether1
PASS  interface ether2
PASS  ip address
PASS  default route
PASS  ping gateway
PASS  firewall drop blocks ping
PASS  firewall remove restores ping
PASS  bridge br1
PASS  vlan10
PASS  firewall rule
PASS  export address
PASS  export bridge
PASS  login with new password
PASS  config still loaded
PASS  all QEMU checks
```

Qué demuestra cada bloque:

- El binario MIPS BE estático arranca como PID 1.
- Login, consola, parser, menús y `print` funcionan.
- Netlink añade IPv4 y rutas; `ping` real recibe respuestas de 10.0.2.2.
- `SIOCBRADDBR`/`SIOCBRADDIF` crean el bridge y añaden `ether2`.
- `SIOCSIFVLAN` crea `vlan10` sobre `ether1`.
- La regla de firewall se guarda, se imprime, se exporta y **filtra**: con la
  regla `drop` el ping deja de recibir respuestas; al quitarla vuelve.
- `export` genera líneas reimportables.
- Cambiar la contraseña y volver a entrar funciona.
- La configuración permanece en memoria y se puede listar tras el login.

## Importación directa de licencia pegada en la terminal (2026-12-18)

`src/cli.c` detecta una clave `RW1.<payload>.<firma>` pegada (con o sin comillas,
espacios o saltos de línea) y la instala sin escribir ningún comando:

- En `exec_line_internal()` (consola serie, `/api/exec` y terminal web): si la
  línea normalizada es una clave, llama a `license_install()` y muestra
  `imported license: id=... level=... features=...`; una clave mal formada o con
  firma inválida responde `failure: ...`. Respeta el grupo `read`.
- En `cli_term_feed()`: si en un prompt vacío llega un bloque de texto que es
  una clave (pegado en la web), la muestra en verde y la importa al instante,
  sin pulsar Enter. Las claves no se guardan en el historial (`Up`).
- Banner de trial/bloqueo: "Paste your license key (RW1...) right here to
  install it, or use WebFig." (sustituye la referencia a `/system license import`).
- Web: System > License solo tiene **License File** (`Load from file...`) y
  **Import**; no hay textarea para pegar la clave, se pega en Terminal o se
  carga el archivo.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 tests/test_host.py
```

**Resultado**

- `sh scripts/build.sh`: 0 warnings/errors (host, MIPS, initramfs).
- `tests/test_host.py`: **184 PASS**. Casos nuevos: `pasted license key imported
  without command`, `pasted key persisted`, `pasted key with quotes and
  whitespace imported`, `pasted tampered key rejected`, `pasted malformed key
  rejected` (invocando `out/routerwr-host --exec "<clave>"` sin comando).
- En vivo (`http://127.0.0.1:18080/#terminal`, QEMU Malta, `admin`): pegado el
  bloque de 561 caracteres `RW1...` con `vtSend` sin Enter -> aparece
  `imported license: id=RW-LAB-PASTE level=pro
  features=dhcp-server,dns-server,firewall,nat,bridge,vlan,multiwan`;
  `/system license print` -> `status: valid`, `access: licensed`; después
  `/system license remove` -> `status: missing` (el lab queda en trial).
  Captura de trabajo (no versionada): `rw3-terminal-paste.png`.

## v0.18.0: rendimiento web y Tools nuevos (2026-12-18)

**Qué se probó**

- Servidor web con hilo por conexión (máx. 16, aceptación inline si está
  lleno), HTTP/1.1 keep-alive (`Keep-Alive: timeout=20, max=1000`,
  `Connection: close` si el cliente lo pide), `SO_RCVTIMEO`/`SO_SNDTIMEO` de
  20 s.
- Captura de stdout de `/api/exec` y del terminal serializada con
  `cli_io_lock()` (recursivo por hilo, envuelve `cli_lock`).
- `GET /api/state?light=1`: solo `ok`, `identity`, `uptime` e `interfaces`
  (`name`, `present`, `up`, `rxBytes`, `txBytes`); los contadores se leen con
  `net_if_counters()` (un ioctl + dos lecturas sysfs por interfaz).
- `POST /api/exec` con `state=1`: devuelve `"state":{...}` completo en la
  misma respuesta (una petición por acción en la UI).
- Frontend (`web/app.js`): `exec()` y los formularios aplican `res.state` sin
  segundo viaje; `pollTraffic()` cada 1 s con `/api/state?light=1` (fusiona
  contadores sin re-render); `applyState()` centraliza identidad, tasas y
  render.
- Terminal: mutex por sesión (`term_mu` + `gen`) en vez de retener
  `g_session_lock`; orden de bloqueo `g_session_lock` → `term_mu` →
  `cli_io_lock` (nunca al revés); sesiones nuevas/borradas incrementan `gen`
  y destruyen su terminal bajo `term_mu`.
- `/tool traceroute`, `/tool dns-lookup` y `/tool wol`: `cmd_tool_action()`
  (`src/commands.c`), `net_traceroute()`/`net_wol()`/`resolve_v4()`
  (`src/net.c`), `services_dns_lookup()` (`src/services.c`), sin entrar en
  `g_menus` (se despachan directamente desde `M_TOOL`, `[1/2]` como `ping`);
  corren sin `config_lock` (solo lo toman para resolver la interfaz de `wol`).
  `dns-lookup` acepta `server=IP` o `server=IP:puerto`.
- Web: Tools → Traceroute, DNS Lookup, Wake-on-LAN (`renderTraceroute`,
  `renderDnsLookup`, `renderWol`, `toolResults`/`toolForm`, acciones
  `traceroute-run`, `dns-lookup-run`, `wol-run`), badges `FINISHED`/`SENT`,
  salida en `<pre class="ping-output">`; entradas en `MENU`, `ALIASES`,
  `routeInfo`/`currentMenuRoute`, `SEARCH_INDEX`, `render()`.
- `send_json_error()` ahora emite JSON válido (faltaba la `{` inicial).
- `Content-Security-Policy` añade `font-src 'self' data:` para que la fuente
  Inter incrustada cargue sin errores de consola.
- `app.css`/`app.js` con `ETag` por versión y respuesta `304 Not Modified`
  ante `If-None-Match`.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 tests/test_host.py
python3 scripts/qemu-demo.py
node --check web/app.js
```

**Resultado**

- `sh scripts/build.sh`: 0 errores/avisos nuevos (solo el aviso conocido de
  `getaddrinfo` en el enlace estático MIPS).
- `tests/test_host.py`: **208 PASS** (184 → 208). Casos nuevos con servidor
  DNS UDP local del propio test: `tool dns-lookup A record`, `AAAA record`,
  `MX record`, `TXT record`, `NXDOMAIN reported`, `rejects unknown type`,
  `reports unreachable server`; `tool traceroute reaches loopback`,
  `rejects bad host`; `tool wol rejects bad mac`, `sends magic packet`
  (`-` -> `wake-on-lan: magic packet sent to aa:bb:cc:dd:ee:ff`),
  `rejects unknown interface`.
- `scripts/qemu-demo.py`: **261 PASS / 0 FAIL** (`out/qemu-demo-run.log`).
  Casos web nuevos: `web keep-alive reuses one connection`,
  `web exec returns fresh state in one round-trip`,
  `web asset ETag revalidation`, `web /tool traceroute`, `web /tool wol`,
  `web concurrent client served during slow tool` (ping de 900 ms en un
  cliente mientras otro obtiene `/api/state?light=1` en <500 ms).
- Sonda en vivo contra el lab (`bench2.py`, QEMU Malta, `admin`):
  - keep-alive: cabecera `keep-alive`, socket reutilizado;
  - `/api/state?light=1`: **419 B** y media **4,7 ms** (mín 3,4 / máx 17,2)
    frente a **5699 B** y ~10-30 ms de `/api/state` completo;
  - `exec` + `state=1`: **~11 ms**, `state` presente en la respuesta;
  - 30 sondeos light por una conexión keep-alive: **125 ms** (12,2 KB);
  - mientras corre un `traceroute` de **1176 ms**, los sondeos light tardan
    **6,2 / 3,9 / 3,9 ms** (antes quedaban bloqueados tras el comando);
  - `app.js`: 103769 B, `ETag="rw-0.18.0-js"`, revalidación → **HTTP 304**,
    0 bytes;
  - `/tool traceroute address=10.0.2.2 hop-limit=3 count=1 timeout=500`:
    `ok=true`, salida con `# ADDRESS LOSS SENT AVG STATUS`;
  - `/tool dns-lookup name=example.com type=A server=10.0.2.3`: `ok=true`,
    `example.com A 172.66.147.243 135s ...`;
  - `/tool wol mac=aa:bb:cc:dd:ee:ff interface=ether1 address=192.168.88.255`:
    `ok=true`, `wake-on-lan: magic packet sent ... interface: eth0`;
  - usuario `group=read` en `/api/exec` → HTTP 403
    `read-only user cannot execute commands`.
- Navegador (Chrome headless 1440×900 contra el lab):
  - menú Tools: `ping=Ping, traceroute=Traceroute, dns-lookup=DNS Lookup,
    wol=Wake-on-LAN`;
  - Traceroute a `10.0.2.2`, hops 3, 1 sonda: salida y badge `FINISHED`;
  - DNS Lookup `example.com` A con `server=10.0.2.3`: 82 ms, tabla
    `NAME TYPE DATA TTL`;
  - Wake-on-LAN `aa:bb:cc:dd:ee:ff` por `ether1`: 62 ms, badge `SENT`;
  - `exec()` de la UI (alta+baja de entrada en address-list ×5):
    74-172 ms por acción completa con estado y re-render (una sola petición
    por acción); petición `pollTraffic` medida desde la página: **419 B**;
  - **0 errores de consola** (antes la CSP bloqueaba la fuente `data:`).
  Capturas de trabajo (no versionadas): `rw-tools-traceroute.png`,
  `rw-tools-dns.png`, `rw-tools-wol.png`.
- `node --check web/app.js`: OK.

## v0.19.0: logging configurable, backup/restore real y scheduler (2026-12-18)

**Qué se probó**

- `/system logging action add/set/remove/enable/disable/print`:
  `target=memory|disk|remote`, `remote-address=IP[:puerto]` (IP validada),
  `syslog-facility=kern|user|daemon|local0..local7`, `comment`, `disabled`;
  una acción usada por una regla no se puede borrar; renombrar actualiza las
  reglas. `/system logging add/set/remove/enable/disable/print`:
  `topics=...` (lista separada por comas: `all`, `info`, `warning`, `error` o
  nombre de topic), `action=`, `prefix=`, `comment`, `disabled`;
  `print detail`/`print where`, `export`/`import`.
- Logger (`src/util.c`): con reglas configuradas solo escribe a las acciones
  que casan (`log_topics_match`), con `nlog_rules==0` mantiene memoria+disco;
  `config_log_defaults()` crea `memory`, `disk` y `remote` (desactivada, 514,
  local0); `config_log_sync()` aplica la configuración tras cada cambio y al
  cargar; syslog remoto real por UDP (datagrama RFC 3164 `<PRI>Mmm dd hh:mm:ss
  host tag: mensaje`, facility local0 → PRI 134 para info); rotación del
  fichero a `.old` al superar 256 KiB.
- `/system backup save name=...`: exporta la configuración a
  `<dir config>/routerwr-<name>.conf` con `fflush` + `fsync`, imprime
  `backup saved to <ruta>` y registra `backup saved backup <name>`;
  `name` por defecto `backup`; nombre validado (`bad backup name`).
  `load name=...`: restaura la configuración, la guarda, reconcilia
  direcciones/bridge ports/bridges/VLANs y reaplica firewall, interfaces,
  rutas, `/etc/resolv.conf` y licencia (solo como PID 1); errores
  `no such backup: <name>`, `backup name is required`, `bad backup name`.
  `remove <índice>|name=<name>` y `print` (NAME/SIZE/CREATION-TIME).
- `/system scheduler add/set/remove/enable/disable/print`: `interval` con
  `rw_parse_duration()` compuesta (`s/m/h/d/w`, p. ej. `1m30s`, `1d2h`),
  `on-event` obligatorio, `comment`, `disabled`; `scheduler_thread()`
  (`src/services.c`) cada 1 s copia las tareas vencidas bajo `config_lock`,
  actualiza `runs`/`last_run`/`next_run`, guarda y ejecuta
  `cli_exec_line_quiet()` fuera del lock; log `scheduler running <name>:
  <on-event>` en el topic `scheduler`.
- `src/web.c`: `/api/state` añade `logging` (`rules`, `actions`,
  `fileSize`, `fileMax`), `scheduler` (`name`, `interval`, `intervalText`,
  `onEvent`, `lastRun`, `nextRun`, `nextIn`, `runs`, `comment`, `disabled`) y
  `backups` (`name`, `size`, `created`); las acciones no `remote` envían
  `remoteAddress`/`facility` vacíos.
- `web/app.js`: System → Logging (pestañas Rules y Actions, formularios
  `log-rule`/`log-action`, enable/disable/remove, tamaño del log en la barra
  de estado), System → Scheduler (tabla con Interval/Next Run/Last Run/Runs/
  On Event y formulario `scheduler`) y System → Backup (tabla con Size/
  Creation Time, botón `Restore` por fila y formulario `backup`); entradas en
  `MENU`, `ALIASES` (`System:Logging`, `System:Logging.Actions`,
  `System:Scheduler`, `System:Backup`), `SEARCH_INDEX` y `renderSystem`.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 tests/test_host.py
python3 tools/license.py selftest
python3 scripts/qemu-demo.py
node --check web/app.js
```

**Resultado**

- `sh scripts/build.sh`: 0 errores/avisos nuevos (solo el aviso conocido de
  `getaddrinfo` en el enlace estático MIPS).
- `tests/test_host.py`: **297 PASS** (208 → 297). Casos nuevos: reglas y
  acciones por defecto, alta de acción remota, rechazo de `target`/puerto
  inválidos y de acción remota habilitada sin dirección, regla con
  `topics=dhcp,error`, rechazo de acción inexistente, acción en uso no se
  borra, `disable` + `print detail`, `export` con logging, persistencia entre
  procesos, **entrega UDP real de syslog a un socket local** (`<134>... backup:
  SYS:saved backup syslogtest`), limpieza de la config temporal, backup
  `save`/`print`/`load`/`remove` (identidad y logging revertidos, `no such
  backup`, `bad backup name`), scheduler (alta, `print detail`, `bad
  interval`, `on-event` requerido, `disabled` inválido, `export`, disable/
  enable, `set` de intervalo, remove).
- `tools/license.py selftest`: `selftest ok`.
- `scripts/qemu-demo.py`: **266 PASS / 0 FAIL** (`out/qemu-demo-run.log`).
  Casos web nuevos: `/api/state` incluye `logging`, `scheduler` y `backups`;
  `web logging rules and actions` (acción remota y regla visibles en el
  estado con `fileMax=262144`), `web logging rejects unknown action`,
  `web backup save/restore/remove` (identidad restaurada), `web scheduler runs
  task in background` (tarea `1s` que ejecuta `/system backup save name=auto1`
  y aparece en el log) y limpieza posterior.
- Sonda en vivo contra el lab 0.19.0 (`probe_v19.py`, `probe_v19b.py`,
  QEMU Malta, `admin`): versión `0.19.0`, estado con `logging`/`scheduler`/
  `backups`; alta de acción `probe` (`127.0.0.1:5514`, `local4`, desactivada)
  y regla `dhcp,error` → `probe` con prefijo `PRB:` visibles en el estado y
  borrables; `backup save name=live1` (`backup saved to etc/routerwr-live1.conf`,
  `size=2028`) → `identity set ProbeAfter` → `backup load name=live1` →
  identidad `ProbeBefore`; scheduler `interval=1s` con
  `on-event="/system backup save name=auto1"`: `runs=4`, backup `auto1` creado
  y log `scheduler running live1s`; todo limpiado después.
- Navegador (Chrome headless 1440×900 contra el lab, `snap_v19.py`):
  - System: `Backup`, `Logging`, `Scheduler` en el submenú;
  - Logging → Rules: alta de regla `dhcp,error`/`disk`/`UIRULE:`/`from ui`
    desde New, selección + Disable (fila `disabled`) y Remove;
    Actions: alta de acción `uisys` remota (`127.0.0.1:5514`, `local2`) y
    Remove; en el estado las acciones `memory`/`disk` ya no muestran facility;
  - Scheduler: alta de `uisched` (`2s`, `/system backup save name=uiauto`,
    `from ui`); en segundo plano se crea el backup `uiauto`;
  - Backup: New → `uiback`; botón `Restore` de la fila `uiback2` tras cambiar
    la identidad → la cabecera y `/api/state` pasan a `UIBefore`
    (log `backup restored backup uiback2`);
  - **0 errores de consola**.
  Capturas de trabajo (no versionadas): `rw-v19-logging.png`,
  `rw-v19-logging-after.png`, `rw-v19-logrule-form.png`,
  `rw-v19-logactions.png`, `rw-v19-logactions-after.png`,
  `rw-v19-scheduler.png`, `rw-v19-scheduler-running.png`,
  `rw-v19-backup.png`, `rw-v19-backup-after.png`,
  `rw-v19-backup-restored.png`.
- `node --check web/app.js`: OK.

## v0.20.0: agente SNMP v2c y Netwatch (2026-12-18)

**Qué se probó**

- `/snmp print` y `/snmp set enabled=yes|no port=<1-65535>
  community=<texto> contact=<texto> location=<texto>` (transaccional: si un
  campo falla no cambia nada); desactivado por defecto, puerto 161, comunidad
  `public`; `print detail`, `export` (solo si difiere de los valores por
  defecto) y persistencia entre procesos.
- Agente SNMPv2c de solo lectura (`src/snmp.c`): BER propio, hilo UDP
  `snmp_thread()` que escucha en `INADDR_ANY:<puerto>` cuando está activo
  (reacciona en caliente a cambios de puerto o `enabled`), GET/GETNEXT/
  GETBULK; SET → `notWritable` (17); OID desconocido → `noSuchObject` (0x80);
  fin de MIB → `endOfMibView` (0x82); comunidad incorrecta, versión distinta
  de v2c o paquete malformado se ignoran sin respuesta. MIB-II: grupo
  `system` (7 objetos, incluido `sysServices`) y `ifTable` (columnas 1,2,3,
  4,5,6,7,8,10,16 por interfaz), orden lexicográfico real.
- Netwatch (`/tool netwatch add/set/remove/enable/disable/print [detail]`):
  `host=`, `interval=` (`rw_parse_duration`, 1s..1d; errores `bad interval` /
  `interval is out of range (1s..1d)`), `up-script=`, `down-script=`,
  `comment=`, `disabled`; `print` muestra STATE/SINCE/INTERVAL/LAST-CHECK/
  CHECKS/UP/DOWN, `status=up|down|unknown`, `checks`, `up`, `down`, `since`,
  `last-check`; `print where host=...`; `export`/`import`; como mucho 16
  entradas (`RW_MAX_NETWATCH`). El hilo `netwatch_thread()` revisa cada 1 s
  las entradas vencidas, hace ping ICMP real fuera de `config_lock`
  (`net_probe_host()`), actualiza contadores, registra `netwatch <host>
  up|down` y ejecuta `up-script`/`down-script` con `cli_exec_line_quiet()`.
- `/api/state` añade `snmp` (`enabled`, `port`, `community`, `contact`,
  `location`) y `netwatch[]` (`i`, `host`, `interval`, `intervalText`,
  `status`, `since`, `lastCheck`, `checks`, `up`, `down`, `upScript`,
  `downScript`, `comment`, `disabled`).
- `web/app.js`: System → SNMP (formulario `snmp-set`) y Tools → Netwatch
  (tabla con State/Since/Interval/Last Check/Checks/Up/Down y scripts,
  formulario `netwatch-add`, enable/disable/remove). Mientras la página
  Netwatch está abierta, el sondeo periódico repinta la tabla si cambia
  alguna fila, conservando la selección.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 tests/test_host.py
python3 tools/license.py selftest
python3 tests/snmp_selftest.py    # tras borrar out/snmp-harness
python3 scripts/qemu-demo.py
node --check web/app.js
```

**Resultado**

- `sh scripts/build.sh`: 0 errores/avisos nuevos (solo el aviso conocido de
  `getaddrinfo` en el enlace estático MIPS).
- `tests/test_host.py`: **351 PASS** (297 → 351). Casos nuevos: SNMP valores
  por defecto, `set`/validaciones/export/persistencia; netwatch alta,
  `print detail`, rechazos de host/intervalo, `set`, export, disable/enable,
  remove y reemplazo por mismo host.
- `tests/snmp_selftest.py` (`tests/snmp_harness.c` con dos interfaces
  simuladas `ether0`/`ether1`): **15 checks, 0 failed** (GET sysDescr y
  multi-varbind, comunidad mala ignorada, SNMPv1 ignorado, GETNEXT,
  `endOfMibView`, SET `notWritable`, OID malformado ignorado, GETBULK,
  `noSuchObject`, `ifNumber` → `ifIndex.1`, caminata de `ifDescr`,
  `ifPhysAddress`/`ifInOctets`/`ifOutOctets`/`ifAdminStatus`/
  `ifOperStatus`, caminata completa de 7 + 2×10 objetos).
- `tools/license.py selftest`: `selftest ok`.
- `scripts/qemu-demo.py`: **286 PASS / 0 FAIL** (`out/qemu-demo-run.log`).
  Casos nuevos: SNMP real por UDP contra el QEMU (`hostfwd=udp` puerto 161):
  GET de identidad/contacto/ubicación/uptime, GETNEXT, caminata de
  `ifDescr`/`ifPhysAddress`/`ifInOctets`/`ifOutOctets`, GETBULK del grupo
  `system`, SET rechazado, comunidad incorrecta ignorada y el agente deja de
  responder al desactivarlo. Netwatch: `10.0.2.2` queda `up` y `192.0.2.99`
  `down` con scripts `nwserial`/`nwdown` ejecutados y logs
  `netwatch ... up/down`; versión web: alta desde `/api/exec`, sonda en vivo
  con `up-script` creando el backup `nwup`, limpieza posterior. Se restaura la
  regla `drop icmp` que esperan las pruebas de firewall web.
- Navegador (Chrome headless 1440×900 contra el lab 0.20.0, `snap_v20.py`):
  - System muestra `SNMP` y Tools muestra `Netwatch`;
  - SNMP: valores iniciales (desactivado, 161, `public`, contacto y
    ubicación vacíos); tras Apply con Enabled/1161/`uimon`/`ops@example.com`/
    `Rack 42` el estado los refleja y el formulario recuerda `Agent: SNMPv2c
    read-only · UDP 1161`;
  - Netwatch: alta de `10.0.2.2` (`1s`, up-script `/system backup save
    name=uiup`, comentario `from ui`); la fila pasa de `unknown` a `up` (U,
    4 checks, 4 up) **sin recargar la página**; selección + Disable (fila
    `disabled`) y Remove; limpieza: SNMP vuelve a valores por defecto,
    netwatch vacío y backup `uiup` borrado;
  - **0 errores de consola**.
  Capturas de trabajo (no versionadas): `rw-v20-snmp.png`,
  `rw-v20-snmp-after.png`, `rw-v20-netwatch.png`,
  `rw-v20-netwatch-live.png`.
- `node --check web/app.js`: OK.

## v0.21.0: multiplataforma / multiarquitectura y modo servicio (2026-12-20)

**Qué se probó**

- `scripts/build-arch.sh`: compila el mismo código para todas las toolchains
  presentes en `out/`: `routerwr-x86_64` (host `cc`), `routerwr-mips`
  (`/opt/toolchain/.../mips-buildroot-linux-gnu-gcc`), `routerwr-arm64`
  (`aarch64-linux-gnu-gcc`), `routerwr-armhf` (`arm-linux-gnueabihf-gcc`),
  `routerwr-i686` (`i686-linux-gnu-gcc`), `routerwr-riscv64`
  (`riscv64-linux-gnu-gcc`) y `routerwr-powerpc` (`powerpc-linux-gnu-gcc`),
  todos estáticos (`-static -pthread`). Omite con `[skip]` las toolchains que
  falten; `RW_RELEASE=1` quita símbolos y comprueba que no haya material de la
  clave de test.
- `--service` (`src/main.c`, `src/util.c`, `src/config.c`, `src/license.c`,
  `src/commands.c`): arranque completo (firewall, interfaces, rutas, licencia,
  servicios y web) fuera de PID 1 cuando `rw_service_mode` está activo; acceso a
  hardware permitido para root; bucle de daemon sin consola. `--web-port` y
  `--web-bind` (`web_set_port`/`web_set_bind` en `src/web.c`) cambian el socket
  de la web (80 y todas las direcciones por defecto); `--web-port 0` se rechaza
  antes de arrancar.
- `scripts/install.sh`: detecta la arquitectura con `uname -m`, copia el binario
  correspondiente a `/usr/sbin/routerwr`, instala `scripts/routerwr.service`
  (sustituyendo `ExecStart` con `--service` y los flags de puerto/bind) o un
  servicio OpenRC, con `--uninstall`, `--from`, `--bindir`, `--no-start`.
- `src/update.c` (`update_asset_name`): selecciona `routerwr-arm64`,
  `routerwr-armhf`, `routerwr-i686`, `routerwr-riscv64` o `routerwr-powerpc`
  según `uname -m`, además de `routerwr-mips` y `routerwr-x86_64`.
- CI (`.github/workflows/build.yml`): instala las toolchains cruzadas, ejecuta
  `scripts/build-arch.sh` con `RW_RELEASE=1`, publica todos los binarios en
  `dist/` con `SHA256SUMS`, corre `tests/arch_selftest.py` y comprueba que
  ningún binario contiene la clave de test.
- `scripts/release_notes.py`: lista las siete arquitecturas.

**Comando**

```bash
cd routerwr
sh scripts/build-arch.sh
python3 tests/arch_selftest.py
sh scripts/build.sh
python3 tests/test_host.py
python3 tools/license.py selftest
python3 scripts/qemu-demo.py
```

**Resultado**

- `sh scripts/build-arch.sh` (`RW_NO_INITRAMFS=1`): **7 binarios**, 0 errores y
  0 avisos nuevos (solo el `getaddrinfo` conocido del enlace estático).
- `tests/arch_selftest.py` (qemu-user, sin QEMU de sistema): **48 checks,
  0 failed** para x86_64, arm64, armhf, i686, riscv64 y powerpc: `--version`,
  `architecture-name` correcto (`aarch64`, `armv7l`, `i686`, `riscv64`, `ppc`,
  `x86_64`), `board-name`, guardado/export de configuración, código de salida
  de error, rechazo de `--web-port 0`, `--help` con `--service` y elección del
  asset correcto en `check-for-updates` + `print detail` contra un release JSON
  falso. `out/routerwr-mips` arranca con `qemu-mips` (`RouterWR 0.21.0`).
- Modo servicio (`unshare -n -u`, host x86_64): `--service --web-port 18099
  --web-bind 127.0.0.1` responde `200` en `/login` en menos de 0,25 s, no ocupa
  el 18080, el log registra `RouterWR 0.21.0 running as service on generic
  (x86_64)` y `management UI listening on TCP 18099`, y el proceso termina
  limpio con `kill`; `--help` documenta `--service`, `--web-port` y
  `--web-bind`.
- `scripts/install.sh`: `sh -n` OK; en un montaje temporal de `/etc/systemd`
  instala `/tmp/instbin/routerwr` desde `out/`, detecta la unidad, `--uninstall`
  la retira; nunca toca `/usr/sbin/routerwr` real de la máquina de pruebas.
- `tests/test_host.py`: **351 PASS**; `tools/license.py selftest`: `selftest ok`.
- `tests/snmp_selftest.py`: **15 checks, 0 failed**.
- `scripts/qemu-demo.py` con el binario 0.21.0 (`sh scripts/build.sh` +
  `python3 scripts/qemu-demo.py`): **286 PASS / 0 FAIL** (`out/qemu-demo-run.log`),
  sin dejar QEMU ni TAP abiertos.
- `node --check web/app.js`: OK.

## v0.22.0: registros DNS estáticos A/AAAA/CNAME/NS/MX/TXT (2026-12-21)

**Qué se probó**

- `scripts/build.sh` (host con `-DRW_LICENSE_TEST_KEY`) compila sin avisos
  nuevos; `web/app.js` regenerado a `src/web_assets.c` con `scripts/mkweb.py`.
- `src/services.c`: `dns_static_answer()` responde A, AAAA, CNAME, NS, MX y
  TXT con `dns_put_rr()` y `dns_encode_name()`; CNAME contesta a cualquier
  tipo de consulta del nombre, ANY (255) devuelve todos los registros, un
  nombre existente sin el tipo pedido devuelve NOERROR con 0 respuestas
  (NODATA) y los wildcards `*.` aplican a todos los tipos.
- `src/commands.c`: `dns_record_type()` normaliza el tipo (minúsculas
  aceptadas), `dns_record_value_ok()` valida el valor por tipo (A IPv4, AAAA
  IPv6, CNAME/NS nombre de host, MX `"<pref> <host>"` 0..65535, TXT hasta 127
  caracteres); `add`/`set` fallan con mensajes explícitos, `set` valida tipo y
  dirección antes de escribir (no deja el registro a medias) y los duplicados
  se detectan por nombre+tipo+valor; `print`/`print detail` muestran el tipo
  real y el comentario; `export` escribe `type=` para todo lo que no sea A.
- `src/web.c` + `web/app.js`: `dnsStatic` en `/api/state` incluye `type`, la
  tabla muestra el tipo y el formulario "New Static DNS Entry" tiene selector
  Type (A/AAAA/CNAME/NS/MX/TXT).
- `tests/dns_selftest.py` (nuevo): reejecuta el test entero dentro de
  `unshare -n` (solo `lo` levantado, sin tocar el puerto 53 del host),
  configura con `--exec`, arranca el binario real con `--service` y consulta
  el servidor DNS integrado por UDP 53 con un cliente DNS propio en Python.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 tests/dns_selftest.py
python3 tests/test_host.py
python3 tests/arch_selftest.py
python3 scripts/qemu-demo.py
```

**Resultado**

- `tests/dns_selftest.py`: **29 checks, 0 failed**:
  - rechazo de A con IPv4 inválida, AAAA con IPv4, CNAME con nombre inválido,
    MX sin preferencia y con preferencia > 65535, tipo SRV no soportado, TXT
    sin valor y `set` a AAAA con IPv4 (el registro A original queda intacto);
  - duplicado por nombre+tipo+valor rechazado;
  - `print` con los seis tipos, `print detail` con `type=`, `address=`, `ttl`
    y `comment`; `/export` conserva las líneas de todos los tipos (incluidos
    valores con espacios como `"10 router.lan"` y `"v=spf1 -all"`, y comillas
    escapadas en un TXT `v=spf1 include:"mail.lan" -all`); reimportar el
    export en una raíz nueva mantiene MX, TXT y el TXT con comillas;
  - TXT con comillas se responde tal cual por UDP 53;
  - respuestas reales por UDP 53: A `192.168.88.1` ttl 60, AAAA
    `2001:db8::1`, ANY con A+AAAA (2 respuestas), NODATA para AAAA de un
    nombre TXT, CNAME `alias.lan -> router.lan.` (también en consulta A),
    tipo en minúsculas aceptado, MX `10 router.lan.`, TXT `v=spf1 -all`, NS
    `ns1.lan.`, wildcard `host.wild.lan -> 10.0.0.7` con el nombre de la
    consulta como owner, eco del id de consulta y nombre desconocido →
    SERVFAIL (rcode 2) sin upstream.
- `tests/test_host.py`: **351 PASS**; `tools/license.py selftest`: `selftest ok`.
- `tests/arch_selftest.py`: **48 checks, 0 failed** (7 binarios con la
  versión 0.22.0).
- `tests/snmp_selftest.py`: **15 checks, 0 failed**.
- `scripts/qemu-demo.py`: **288 PASS / 0 FAIL** (`out/qemu-demo-run.log`),
  con las dos comprobaciones nuevas (tipos mixtos en consola y alta/baja de
  AAAA por la API web).
- `node --check web/app.js`: OK.

## v0.23.0: IPv6 dual-stack real (2026-12-21)

**Qué se probó**

- `src/net.c`/`src/net.h`: direcciones IPv6 reales por netlink `AF_INET6`
  (`net_ip6_add`/`net_ip6_del`), rutas IPv6 (`net_route6_add`/`net_route6_del`
  con `route6_talk`), volcado de la tabla IPv6 del kernel (`net_route6_list`),
  lista de direcciones vivas (`net_ipv6_addr_list`), caché NDP de solo lectura
  (`net_ndp_list` vía `RTM_GETNEIGH`) y sysctls de forwarding/accept-ra
  (`net_ipv6_forward_set`); `nl_addattr` marcado `noinline` para evitar
  `-Wstringop-overflow` en `route6_talk`.
- `src/config.c`: `config_apply_ipv6()` es **sin estado**: lee las tablas
  vivas del kernel, añade las direcciones y rutas estáticas configuradas,
  elimina las direcciones globales y rutas estáticas (`RTPROT_STATIC`) que ya
  no se quieren (quitadas, deshabilitadas o con interfaz caída) y marca
  `active` en cada ruta; activa el forwarding IPv6 solo si hay direcciones
  aplicadas y la licencia no está bloqueada. `config_apply_ipv6_firewall()`
  vacía `filter` de `ip6tables` (políticas ACCEPT) y añade cada regla
  habilitada con `-t filter -A CHAIN -s -d -p --dport -m state --state -i -o -j`;
  usa `rw_run_path(path, "ip6tables", ...)` sobre el binario multi-call; sin
  backend legacy registra un aviso una vez y deja las reglas guardadas.
  `reset_keep_physical()` limpia IPv6 y `config_export()` escribe
  `/ipv6 address`, `/ipv6 route` y `/ipv6 firewall filter`. `license_enforce()`
  apaga el forwarding IPv6 y reaplica firewall/IPv6 al bloquear.
- `src/commands.c` + `src/cli.c`: `/ipv6 address`, `/ipv6 route`,
  `/ipv6 neighbor` y `/ipv6 firewall filter` completos (`add/set/remove/
  enable/disable/print/print detail/print where/export/import`, `move` en
  firewall), validación (IPv6 CIDR, gateway IPv6, prefijo 0..128, cadena de
  firewall, acción, protocolo tcp/udp/icmpv6/any, `dst-port` solo tcp/udp,
  `connection-state`, interfaz existente), duplicados, `set` atómico con
  rollback y aplicación al kernel fuera del replay.
- `src/web.c` + `web/app.js`: `/api/state` añade `ipv6Filters`,
  `ipv6Neighbors` y `active` en `ipv6Routes`; menú IP → IPv6 Addresses,
  Routes, Neighbors (solo lectura) y Firewall con formularios, acciones
  enable/disable/remove/move y `SEARCH_INDEX`; `web_assets.c` regenerado.
- `tests/ipv6_selftest.py` (nuevo): se reejecuta dentro de `unshare -n` con
  `lo` y una interfaz `dummy0` (mapeada a `ether1`) levantadas, configura por
  `--exec`, comprueba el kernel con `ip -6`, lee NDP real y arranca el servicio
  con `--service` para validar la API web.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 tests/ipv6_selftest.py
python3 tests/test_host.py
python3 tests/dns_selftest.py
python3 tests/snmp_selftest.py
python3 tests/arch_selftest.py
python3 scripts/qemu-demo.py
```

**Resultado**

- `tests/ipv6_selftest.py`: **68 checks, 0 failed, 1 skipped**:
  - rechazos: IPv6 inválida/IPv4/`/129`/interfaz inexistente/sin dirección,
    ruta con dst/gateway inválidos, sin gateway ni interfaz, distancia fuera
    de rango, cadena/acción/protocolo/connection-state/interfaz de firewall
    inválidos, `dst-port` con `icmpv6`, protocolo `icmp` rechazado en IPv6;
  - direcciones IPv6 reales en el kernel (`2001:db8::1/64`,
    `2001:db8:2::1/64`) verificadas con `ip -6 addr show dev dummy0`,
    duplicado rechazado;
  - rutas IPv6 reales (`2001:db8:10::/64 via 2001:db8::2`, `::/0`, ruta por
    interfaz) verificadas con `ip -6 route show`; duplicado rechazado;
  - `print`, `print detail`, `print where`; `disable`/`enable` de dirección y
    ruta retiran/restauran en el kernel; `set` inválido no deja cambios y
    `set` válido actualiza;
  - firewall IPv6: alta de 3 reglas, `print`, `print detail`, `print where`,
    `set`, `enable`, `disable`, `move`, `remove`;
  - `export` escribe direcciones, rutas y firewall IPv6; reimportar en una
    raíz nueva restaura direcciones, rutas y reglas con sus comentarios;
  - `ip -6 neigh replace` → `/ipv6 neighbor print` muestra dirección, MAC,
    estado y `dummy0`; `set` sobre vecinos se rechaza (solo lectura);
  - `--service` arranca en el namespace aislado, login web OK,
    `/api/state` trae `ipv6Addrs`, `ipv6Routes` (con `active: true`),
    `ipv6Filters` e `ipv6Neighbors`; forwarding IPv6 en `1`; por
    `/api/exec` se añade y quita una dirección y una ruta IPv6 reflejadas en
    el kernel; al quitar todas las direcciones el forwarding vuelve a `0`;
  - `ip6tables`: **skip** en el host WSL por no haber backend legacy funcional
    (el test lo detecta y omite la comprobación de reglas aplicadas; el
    binario registra el aviso y conserva las reglas guardadas).
- `tests/test_host.py`: **351 PASS**; `tools/license.py selftest`: `selftest ok`.
- `tests/dns_selftest.py`: **29 checks, 0 failed**.
- `tests/snmp_selftest.py`: **15 checks, 0 failed**.
- `tests/arch_selftest.py`: **48 checks, 0 failed** (7 binarios con la
  versión 0.23.0).
- `scripts/qemu-demo.py`: **291 PASS / 0 FAIL** (`out/qemu-demo-run.log`),
  con las tres comprobaciones web nuevas (alta IPv6 por la API, export IPv6 y
  baja IPv6).
- `node --check web/app.js`: OK.

## v0.24.0: IPv6 fase 2 — ND/RA, DHCPv6 cliente, NAT66, check-gateway y ping IPv6 (2026-12-21)

**Qué se probó**

- `src/net.c`: `net_ping6()` (ICMPv6 Echo real con bucle de recepción por
  `poll` que filtra por tipo, id, secuencia y dirección de origen, y lee
  `IPV6_HOPLIMIT`), `net_ping_gateway6()` (sondeo del gateway atado a la
  interfaz con `SO_BINDTODEVICE`, misma validación de origen) y
  `net_ra_send()` (Router Advertisement ICMPv6 134 crudo con hop limit 255,
  flags M/O, preferencia, MTU, Source Link-Layer Address y Prefix Information;
  destino `ff02::1` con scope). `/ping` y Tools → Ping usan IPv6 cuando el
  host contiene `:`.
- `src/config.h`/`.c`: `rw_ipv6_nd`, `rw_dhcp6_client`, `ipv6_nats[]`
  (`RW_MAX_IPV6_NAT 32`), export `/ipv6 nd`, `/ipv6 dhcp-client` y
  `/ipv6 firewall nat`; `config_apply_ipv6()` conserva las direcciones
  dinámicas DHCPv6 (`dynamic`, `owner=dhcp6:<iface>`);
  `config_apply_ipv6_firewall()` añade la tabla `nat` de `ip6tables`
  (dstnat → PREROUTING, srcnat → POSTROUTING con MASQUERADE/SNAT/DNAT);
  `config_route_health_tick()` sondea los gateways IPv6 con
  `check-gateway=ping` (feature `multiwan`): 1 acierto → `reachable`,
  2 fallos → `unreachable` y la ruta sale del kernel al final del tick.
- `src/commands.c` + `src/cli.c` + `src/cli_internal.h`: menús
  `M_IPV6_FW_NAT`, `M_IPV6_ND`, `M_IPV6_DHCP_CLIENT` con validación,
  duplicados, `set` atómico, `print detail`/`print where`, `move` en NAT66 y
  autocompletado; `nat6_read_args` lee `to-ports` y valida que IPv6 no lo
  admite.
- `src/services.c`: hilo `ra_thread` (cada 250 ms, envía RA cuando toca según
  `ra-interval`, resuelve el `/64` del `/ipv6 dhcp-client` bound con el mismo
  interfaz si `prefix` está vacío, log topic `ipv6/nd`) y cliente DHCPv6 UDP
  546/547 `dhcp6_client_thread` (DUID-LL, IA_NA/IA_PD, Rapid Commit,
  Solicit/Advertise/Request/Reply, Server ID, DNS, Status; aplica dirección
  `/128` y prefijo `/64` al kernel, retira dinámicas al deshabilitar/borrar).
- `src/web.c` + `web/app.js`: IP → IPv6 ND, IPv6 DHCP Client, IPv6 Firewall
  con pestañas Filter Rules/NAT, columna Check Gateway/flag en IPv6 Routes;
  `/api/state` añade `ipv6Nd`, `ipv6DhcpClients`, `ipv6Nats` y
  `checkGateway`/`reachable` en `ipv6Routes`; `web_assets.c` regenerado.
- `tests/ipv6_phase2_selftest.py` (nuevo): se reejecuta en `unshare -n` con
  `dummy0` (ether1), un veth `eth0`/`peer0` (ether2) y un responder
  AF_PACKET que hace de gateway on-link; arranca `--service` para web, RA y
  DHCPv6 reales.

**Comando**

```bash
cd routerwr
sh scripts/build.sh
python3 tests/ipv6_phase2_selftest.py
python3 tests/ipv6_selftest.py
python3 tests/test_host.py
python3 tests/dns_selftest.py
python3 tests/snmp_selftest.py
python3 tools/license.py selftest
sh scripts/build-arch.sh
python3 tests/arch_selftest.py
node --check web/app.js
python3 scripts/qemu-demo.py
```

**Resultado**

- `sh scripts/build.sh`: OK (host, MIPS big-endian estático e initramfs).
- `sh scripts/build-arch.sh`: los 7 binarios estáticos
  (`x86_64`, `mips`, `arm64`, `armhf`, `i686`, `riscv64`, `powerpc`).
- `tests/ipv6_phase2_selftest.py`: **74 checks, 0 failed, 1 skipped**
  (ejecutado 3 veces seguidas con el mismo resultado):
  - rechazos de validación CLI de `/ipv6 nd`, `/ipv6 dhcp-client`,
    `/ipv6 firewall nat` y `check-gateway` en rutas;
  - ping IPv6 por CLI a `::1` y a una dirección global local;
  - CRUD, `print where`, `move`, export/import de nd, dhcp-client, nat66 y
    ruta con `check-gateway=ping`;
  - Router Advertisement real capturado con AF_PACKET en `dummy0` (cabecera
    IPv6 y checksum ICMPv6 válidos, hop limit 255, flags M/O, preferencia
    high, vidas útil/preferida, MTU 1500, SLLA con la MAC real de `dummy0`,
    PIO `/64 2001:db8:1::` L+A y sin repetición antes de `ra-interval`);
  - DHCPv6 real contra un servidor falso en Python: Solicit con ClientID
    (DUID-LL), IA_NA, IA_PD, Elapsed, ORO(DNS) y Rapid Commit; Request tras
    Advertise con ServerID y ClientID; estado `bound` en la web con
    dirección `2001:db8:77::10/128`, prefijo `2001:db8:8800::/56`, DNS y
    caducidad; el kernel recibe la dirección IA_NA y `2001:db8:8800::1/64`;
    las dinámicas sobreviven a la reconciliación; al deshabilitar el cliente
    desaparecen del kernel y de la configuración;
  - `check-gateway=ping` IPv6: la ruta hacia el gateway respondido queda
    `reachable`, activa y en el kernel (`2001:db8:50::/64 via
    2001:db8:bb::2 dev eth0`); la del gateway que no responde queda
    `reachable=no`, inactiva y fuera del kernel;
  - `/api/state` (ipv6Nd con `sent`, ipv6DhcpClients, ipv6Nats,
    `checkGateway`/`reachable`) y `/api/exec` (alta/baja de NAT66, print de
    nd, ping IPv6);
  - NAT66 en `ip6tables`: **skip** en el host WSL (no hay backend legacy
    funcional; el binario registra el aviso `IPv6 NAT table unavailable;
    NAT66 rules are stored but not applied` y conserva las reglas).
- `tests/ipv6_selftest.py`: **68 checks, 0 failed, 1 skipped**.
- `tests/test_host.py`: **351 PASS**.
- `tests/dns_selftest.py`: **29 checks, 0 failed**.
- `tests/snmp_selftest.py`: **15 checks, 0 failed**.
- `tests/arch_selftest.py`: **48 checks, 0 failed** (7 binarios con la
  versión 0.24.0).
- `tools/license.py selftest`: `selftest ok`.
- `node --check web/app.js`: OK.
- `scripts/qemu-demo.py`: **294 PASS / 0 FAIL** (`out/qemu-demo-run.log`),
  con las tres comprobaciones web nuevas (alta, export y baja de nd,
  dhcp-client y nat66 por la API).
- **Fix de CI (traceroute sin root):** el job de GitHub Actions corre como
  usuario sin privilegios y `tests/test_host.py` falló en `host command ok:
  /tool traceroute address=127.0.0.1` con `traceroute: cannot open socket:
  Operation not permitted` (usaba un socket ICMP crudo). `net_traceroute()`
  se reescribió con UDP + `IP_RECVERR` y `recvmsg(MSG_ERRQUEUE)`
  (`tr_drain_err()` en `src/net.c`), que no necesita `CAP_NET_RAW`. Verificado
  en local compilando con `-DRW_LICENSE_TEST_KEY` (`tests/test_host.py`:
  **351 PASS**) y ejecutando como `nobody`:
  `--exec "/tool traceroute address=127.0.0.1 hop-limit=2 count=1 timeout=500"`
  → `1 127.0.0.1 0% 1 0.3ms reached`, tanto como `nobody` como root.
  (`/ping` y el sondeo `check-gateway` siguen usando sockets ICMP/ICMPv6
  crudos y por tanto requieren root, como en RouterOS/iputils.)
- **Fix de CI (rutas absolutas y smoke multi-arquitectura):** al ejecutar los
  binarios *release* (`RW_RELEASE=1`, como hace el CI) fuera de `/`,
  `rw_path()` devolvía rutas relativas (`etc/routerwr.conf`,
  `var/log/routerwr.log`, `tmp/...`) porque `rw_root()` está vacío en release
  (solo los builds de test respetan `ROUTERWR_ROOT`); la configuración, el
  trial, el log y el estado de updates se escribían en el directorio actual.
  Ahora `rw_path()` devuelve siempre rutas absolutas cuando no hay sandbox
  (`/etc/routerwr.conf`, `/var/log/routerwr.log`, ...). Además
  `tests/arch_selftest.py` detecta si el binario es de test (existe
  `root/etc/routerwr.conf`) y con binarios release omite con `SKIP` la
  relectura de config en disco y la elección de asset del update ficticio
  (`ROUTERWR_UPDATE_URL` no existe en release), y el paso de smoke del
  workflow recompila `out/` con la clave de test antes de ejecutarlo (los
  binarios release ya están en `dist/`). Verificado:
  - `tests/arch_selftest.py` con binarios release y usuario `nobody`
    (equivalente al runner): **42 PASS, 12 SKIP, 0 FAIL** (6 arqs × 7 checks;
    sin tocar `/etc`);
  - `tests/arch_selftest.py` con binarios de test (`sh scripts/build-arch.sh`
    sin `RW_RELEASE`): **48 PASS, 0 SKIP, 0 FAIL**;
  - rebuildeado `sh scripts/build.sh`: `test_host.py` **351 PASS**,
    `ipv6_selftest.py` **68/0/1**, `ipv6_phase2_selftest.py` **74/0/1**,
    `qemu-demo.py` **294 PASS / 0 FAIL**;
  - `git status` limpio (antes quedaban `etc/` y `var/` sueltos en el repo).
- **Fix de release (routerwr-mips ausente):** tras el primer CI en verde se
  vio que la release v0.24.0 sólo tenía `x86_64`, `arm64`, `armhf`, `i686`,
  `riscv64`, `powerpc` + `SHA256SUMS`/`.sig`: el paso de release del workflow
  hacía `rm -f out/routerwr-host out/routerwr-mips` antes de copiar a `dist/`
  (v0.17.0 sí publicaba `routerwr-mips`, que es el asset que usa el ED500).
  Se quitó `out/routerwr-mips` de ese `rm`; el release publica ahora los 7
  binarios. Verificado en el CI: `Release build` construye los 7 (incluido
  `routerwr-mips` con `mips-linux-gnu-gcc`), `Check release binaries contain
  no test keys` pasa con los 7 y el job `release` sube los 8 assets
  (7 binarios + `SHA256SUMS` + `SHA256SUMS.sig`).

## v0.25.0: IPv6 fase 3 — RDNSS/DNSSL en RA y servidor DHCPv6 stateful/stateless (2026-12-22)

**Qué se probó**

- `src/config.h`/`.c`: `RW_MAX_DHCP6_SERVER 8`, `rw_dhcp6_server` (`interface`,
  `prefix`, `range`, `dns_server`, `lease_time` 1d, `preferred_lifetime` 12h,
  `rapid_commit`, `stateless`, `comment`, `disabled`) en `dhcp6_servers[]`
  (limpiado en `reset_keep_physical`, exportado como
  `/ipv6 dhcp-server add ...`); `rw_ipv6_nd` añade `dns_server[64]` y
  `dns_domain[128]` (exportados como `dns-server=`/`dns-domain=`).
- `src/net.c`/`.h`: `net_ra_send()` añade RDNSS (opción 25: reserved 0,
  lifetime, dirección) y DNSSL (opción 31: reserved 0, lifetime, etiquetas
  wire-format con padding a múltiplo de 8) cuando `rdnss`/`dnssl` no están
  vacíos.
- `src/services.c`: `ra_thread` pasa RDNSS/DNSSL con vida
  `ra_interval*3` (máx 7200 s); `dhcp6_server_thread` abre UDP 547 por
  interfaz (`SO_REUSEADDR`/`SO_REUSEPORT`, `SO_BINDTODEVICE`, unión a
  `ff02::1:2`, DUID-LL con la MAC) y `dhcp6_srv_handle` atiende Solicit,
  Request, Renew, Rebind, Confirm, Release, Decline e Information-Request con
  IA_NA/IAADDR, Rapid Commit, T1=`lease/2`, T2=`lease*4/5`, DNS (23), FQDN (39)
  y estados Success/NoAddrsAvail/NoBinding/NotOnLink; `g_v6_leases[128]` con
  limpieza de caducados y de prefijo cambiado; modo `stateless` solo responde
  Information-Request; el hilo exige la feature licenciada `dhcp-server`.
- `src/services.h`: `rw_dhcp6_lease`, `services_dhcp6_leases()` y
  `services_dhcp6_server_lease_count()` (bajo `config_lock()` recursivo).
- `src/cli.c`/`src/cli_internal.h` y `src/commands.c`: menús
  `M_IPV6_DHCP_SERVER`/`M_IPV6_DHCP_SERVER_LEASE`, `add/set/remove/enable/
  disable/print/print detail/print where` (servidor y leases), validación
  (`interface` obligatoria y existente, `/64`, `range` dentro del prefijo y
  con guion, `dns-server` IPv6, `lease-time`, `preferred-lifetime` ≤ lease, un
  servidor por interfaz), `dns-server`/`dns-domain` en `/ipv6 nd`.
- `src/web.c` y `web/app.js`: `ipv6Nd` con `dns`/`dnsDomain`,
  `ipv6DhcpServers` (configuración + `leases`) e `ipv6DhcpLeases`; página
  IP → IPv6 DHCP Server (pestañas DHCP Server/Leases, formulario y acciones
  enable/disable/remove), columnas RDNSS/DNSSL y campos DNS en el formulario
  de ND; `web_assets.c` regenerado con `scripts/mkweb.py`.
- `tests/ipv6_phase2_selftest.py`: RDNSS/DNSSL comprobados byte a byte en la
  RA capturada (tipo 25/31, len 3, reserved 0, lifetime 900,
  `2001:db8:1::53` y `\x03lan\x07example\x00` + padding), validaciones y
  export/import de `dns-server`/`dns-domain`; validaciones del servidor
  DHCPv6 (interface, /48, rangos invertidos/sin guion/fuera de prefijo, DNS
  IPv4, lease-time, preferred > lease), alta por `/api/exec`, duplicado
  rechazado, `print`/`print detail`/`export`, estado web; cliente DHCPv6
  crudo en `dummy0` (UDP 546) contra el servidor real: Solicit+Rapid Commit
  → Reply con DUID-LL del servidor, IA_NA (IAID, T1 300, T2 480), IAADDR en
  rango (pref 300, valid 600), 2 DNS y hostname `host1.lan`; Request,
  Renew, Rebind, Renew con IAID desconocido → NoBinding, Confirm dentro/fuera
  de enlace → Success/NotOnLink, ServerID erróneo/ausente y ServerID en
  Solicit ignorados, Release y Decline con borrado del lease, Renew posterior
  → NoBinding, Information-Request con DNS+Success y descarte con ServerID,
  `stateless=yes` (Solicit ignorado, Information-Request con IA_NA →
  NoAddrsAvail), `stateless=no rapid-commit=no` → Advertise sin Rapid Commit
  y sin lease, Request → Reply que lo crea, Request fuera de enlace →
  NotOnLink, `lease print`/`where`, disable/enable, export/import y remove.
- `scripts/qemu-demo.py`: +3 checks (`web ipv6 nd dns and dhcp-server
  add`, `web export ipv6 nd dns and dhcp-server`, `web ipv6 nd dns and
  dhcp-server remove`).

**Resultado**

- `sh scripts/build.sh`: compila sin errores ni avisos nuevos (7
  arquitecturas + assets web).
- `tests/test_host.py`: **351 PASS**.
- `tests/ipv6_selftest.py`: **68 checks, 0 failed, 1 skipped** (NAT66 si no
  hay `ip6tables` legacy).
- `tests/ipv6_phase2_selftest.py`: **131 checks, 0 failed, 1 skipped**.
- `tests/dns_selftest.py`: **29/0**; `tests/snmp_selftest.py`: **15/0**;
  `tools/license.py selftest`: ok; `node --check web/app.js`: ok.
- `tests/arch_selftest.py` (binarios de test, 7 arqs): **48/0**.
- `scripts/qemu-demo.py`: **297 PASS / 0 FAIL** (`out/qemu-demo-run.log`).

## v0.26.0: DNS sobre IPv6, `allow-remote-requests` aplicado, PTR/SRV y servidor NTP (2026-12-23)

**Qué se probó**

- `src/config.h`/`.c`: `rw_ntp` añade `server_enabled` (config/export
  `/system ntp server set enabled=yes`) y el estado runtime `server_active`
  (bool atómico) y `server_requests`; `rw_dns_static.type` documenta PTR/SRV.
- `src/services.c`: `dns_udp_thread`/`dns_tcp_thread` delegan en
  `dns_udp_serve`/`dns_tcp_serve`/`dns_open_udp`/`dns_open_tcp` y los nuevos
  `dns_udp6_thread`/`dns_tcp6_thread` escuchan en `::` (UDP y TCP) con
  `IPV6_V6ONLY`; `dns_udp_query_port`/`ntp_query_server` usan
  `sockaddr_storage` y eligen AF_INET/AF_INET6 según la dirección del upstream;
  `dns_client_allowed` (loopback o subred conectada vía `getifaddrs`) y
  `dns_refused` (RCODE 5, RA=1) aplican `allow-remote-requests`; `dns_process`
  recibe `allowed` y responde REFUSED a orígenes no locales; `dns_static_answer`
  responde PTR (12, nombre) y SRV (33, prioridad/peso/puerto + target) también
  en ANY; `ntp_put_ts`, `ntp_serve_reply` (48 bytes, versión del cliente 1..4 o
  4, modo 4, LI=0, stratum del cliente NTP sincronizado + 1 o 3 local, refid
  del upstream o `LOCL`, originate ecoado de req[40..47], receive/transmit
  actuales, precisión -20, root dispersion 0x00000100), `ntp_server_bind4/6`
  (UDP 123 con `SO_REUSEADDR`) y `ntp_server_thread` (poll de ambos sockets
  cada 500 ms, arranca/para al cambiar `server_enabled`, cuenta peticiones
  servidas); `services_start` lanza los 4 hilos nuevos.
- `src/commands.c`: `parse_dns_list` acepta IPv4/IPv6 (`inet_pton`) para
  `/ip dns set servers=` y `/system ntp client set servers=`; `dns_record_type`
  añade PTR/SRV; `dns_record_value_ok` valida PTR (host sin `*`) y SRV
  (`<priority> <weight> <port> <target>`, rangos ≤ 65535, target host válido);
  `print_ntp_server`, `set_ntp_server` (valida antes de asignar: un `enabled=maybe`
  no cambia el estado), `enable`/`disable` y dispatch `M_SYSTEM_NTP_SERVER`.
- `src/cli.c`/`src/cli_internal.h`: menú `M_SYSTEM_NTP_SERVER` (`server` hijo de
  `ntp`), parámetros `type=` (DNS static) y `enabled=` (NTP server),
  autocompletado de valores para `type=` (A/AAAA/CNAME/NS/MX/TXT/PTR/SRV).
- `src/web.c` y `web/app.js`: `ntp` añade `serverEnabled`, `serverActive` y
  `serverRequests`; System → NTP Server (Enabled, Status, Port, Stratum,
  Requests Served, Time Source, acción `ntp-server-set`), selector PTR/SRV en
  el formulario DNS static, placeholders de DNS/NTP con IPv6, búsqueda y
  `DEFAULT_TABS`; `web_assets.c` regenerado con `scripts/mkweb.py`.
- `tests/dns_selftest.py` (ampliada de 29 a **66 checks**): validación CLI de
  PTR/SRV (11 rechazos mal formados), `print`/`print detail`/`export`/import de
  todos los tipos, upstream IPv6 y NTP client IPv6, `/system ntp server
  print`; sobre `--service` real en `unshare -n`: PTR/SRV/AAAA/TXT/etc. por UDP
  IPv4, respuestas por UDP y TCP en `::1`, upstream falso IPv6 en
  `2001:db8:aa::53` (consulta y caché), wildcard, `allow-remote-requests=no`
  rechaza con RCODE 5 a un cliente en otro netns (`veth` + `ip netns`, src
  `10.20.0.2`) mientras loopback responde, `=yes` lo atiende, NTPv4 por
  `127.0.0.1:123` y `[::1]:123` (48 bytes, LI=0/VN=4/mode=4, stratum 3, eco de
  originate, transmit actual, refid `LOCL`) y sin respuesta con `enabled=no`.
- `tests/test_host.py`: +17 checks (PTR/SRV alta/print/rechazos, upstreams
  mixtos IPv4/IPv6, IPv6 NTP client, NTP server set/print/bool inválido sin
  efecto, export con NTP server y PTR/SRV) → **386 PASS**.
- `scripts/qemu-demo.py`: +4 checks web (`web dns static PTR/SRV add`,
  `web dns static PTR/SRV remove`, `web dns allow-remote-requests and IPv6
  servers`, `web ntp server set` con `serverEnabled`/`serverActive`/export y
  disable) → **301 PASS / 0 FAIL** (`out/qemu-demo-run.log`).

**Resultado**

- `sh scripts/build.sh`: 0 errores, 0 avisos nuevos (host + MIPS + initramfs).
- `sh scripts/build-arch.sh` (test key): 7 binarios (x86_64, mips, arm64,
  armhf, i686, riscv64, powerpc) sin avisos nuevos; `tests/arch_selftest.py`
  **48/0**.
- `tests/test_host.py` **386 PASS**; `tests/dns_selftest.py` **66/0** (también
  con el binario estático); `tests/snmp_selftest.py` **15/0**;
  `tests/ipv6_selftest.py` **68/0/1**; `tests/ipv6_phase2_selftest.py`
  **131/0/1**; `tools/license.py selftest` ok; `node --check web/app.js` ok.
- `scripts/qemu-demo.py`: **301 PASS / 0 FAIL**; sin QEMU, TAP ni netns
  residuales.

## v0.27.0: DHCP avanzado — opciones personalizadas, option sets y DHCP relay (2026-12-30)

**Qué se probó**

- `src/config.h`/`.c`: `RW_MAX_DHCP_OPTION 32`, `RW_MAX_DHCP_OPTION_SET 16`,
  `RW_MAX_DHCP_RELAY 8`; structs `rw_dhcp_option` (`name`, `code`, `value`,
  `comment`, `disabled`), `rw_dhcp_option_set` (`name`, `options[256]` CSV,
  `comment`, `disabled`) y `rw_dhcp_relay` (`name`, `interface`, `dhcp_server`,
  `local_address`, `comment`, `disabled`); `dhcp_option_set[256]` en
  `rw_dhcp_server` y `rw_dhcp_network`; limpieza en
  `reset_keep_physical`/`cleanup_iface_refs`; export de option, option sets
  (siempre `options="%s"`, incluso vacío), `dhcp-option-set=` y relay.
- `src/cli.c`/`cli_internal.h`: menús `M_IP_DHCP_SERVER_OPTION`,
  `M_IP_DHCP_SERVER_OPTION_SET`, `M_IP_DHCP_RELAY`, `resolve_find`,
  descripciones/params y `merge_two_word_menus()` para unir `option` + `sets`
  en `exec_line_internal` y en el autocompletado.
- `src/commands.c`: add/set/remove/enable/disable/print/print detail/where/
  export de los tres menús, validación (`code must be` 1..254, `bad value` para
  hex impar, `options is required`, `bad options list`, `no such DHCP option
  set`, IPv4 obligatoria en relay), renombrado que actualiza referencias
  (option → option sets; option set → servidores y redes) y borrado bloqueado
  si está en uso (`failure: ... is used by ...`); `add_dhcp_option_set`/
  `set_dhcp_option_set` aceptan `options=""` (vacía la lista); `print detail`
  incluye `comment`.
- `src/services.c`: `dhcp_std_opt_code`, `dhcp_option_bytes`,
  `dhcp_collect_options` y `dhcp_send_reply` añaden las opciones personalizadas
  tras las estándar y el hostname (omiten códigos estándar
  1/3/6/12/15/28/42/51/53/54/58/59, deshabilitadas y duplicados; límite 312
  bytes; primero el set del servidor y luego el de la red). `dhcp_relay_thread`
  mantiene por entrada un `cfd` UDP 67 (`SO_REUSEADDR|SO_BROADCAST|SO_BINDTODEVICE`
  en la interfaz cliente) y un `sfd` UDP 67 ligado a `giaddr`, reenvía
  cliente→servidor (`giaddr`=`local-address` o IPv4 de la interfaz, `hops+1` si
  <16) y servidor→cliente (broadcast si flag 0x8000 o `ciaddr==0`, si no
  unicast a `ciaddr:68`), reconstruye sockets si cambia la config o la IPv4 de
  la interfaz, cierra los no usados y exige la feature `dhcp-server`.
- `src/web.c`/`web/app.js`: pestañas Option/Option Sets/Relay en DHCP Server,
  formularios y acciones, `dhcp-option-set` en DHCP y Networks; `/api/state`
  añade `dhcpOptions`, `dhcpOptionSets`, `dhcpRelays` y `optionSet`;
  `web_assets.c` regenerado; `node --check web/app.js` OK.
- Prueba nueva `tests/dhcp_selftest.py` en `unshare -n` (topología `dummy0`
  → `ether1` LAN DHCP, veth `eth0`/`peer0` → `ether2` lado cliente del relay,
  veth `eth1`/`srv0` (netns servidor) → `ether3` uplink; licencia `pro`
  importada y `--service --web-port ... --web-bind 127.0.0.1`):
  **64 checks / 0 failed**, 3 ejecuciones seguidas. Cubre validación CLI
  (códigos, hex, duplicados, `code=0`, hex impar, set inexistente, relay con
  servidor inválido), `print detail` de option/option sets/servidor/red/relay,
  protecciones de borrado (option usada por set, set usado por servidor o red),
  export/import, renombrado de option y de set, `dhcp-option-set=` vacío y
  `options=` vacío; Offer/Ack reales en la LAN: opciones 66/67 literales, 150
  hex una sola vez, set del servidor gana sobre el de la red, opción 224
  deshabilitada omitida, códigos estándar 3/53 omitidos, opciones estándar 1/3/6/
  15/42 presentes, lease visible en `/api/state`; relay real ida y vuelta:
  Discover del cliente en ether2 llega a 10.20.0.2 con `giaddr`/`hops`/origen
  correctos, Offer vuelve al cliente, `local-address` vacío usa la IPv4 de la
  interfaz (10.30.0.1), web limpia `local-address`, deshabilita (no reenvía ni
  responde), rehabilita, fija `local-address` y vuelve a reenviar.
- `tests/test_host.py`: 15 checks nuevos de option, option
  sets, renombrado, borrado bloqueado, servidor/red con `dhcp-option-set`,
  relay, export y persistencia entre procesos; total **425 PASS**.
- `scripts/qemu-demo.py`: +2 checks web (`web dhcp option and option set
  add/remove`, `web dhcp relay add/disable/remove`) → **303 PASS / 0 FAIL**
  (`out/qemu-demo-run.log`).
- `docs/GAP_ASSESSMENT.md` reescrito con el estado real hecho/no hecho por
  subsistema y hoja de ruta ordenada; README, COMPATIBILITY, ARCHITECTURE y
  AGENTS.md actualizados.

**Resultado**

- `python3 scripts/mkweb.py` → `src/web_assets.c/.h` regenerados.
- `sh scripts/build.sh`: 0 errores, solo el aviso conocido `getaddrinfo`
  estático de MIPS; `out/routerwr-host`, `out/routerwr-mips` e initramfs.
- `RW_NO_INITRAMFS=1 sh scripts/build-arch.sh`: 7 binarios estáticos
  (x86_64, mips, arm64, armhf, i686, riscv64, powerpc), 0 warnings.
- `tests/dhcp_selftest.py` **64/0** (3 veces); `tests/test_host.py` **425
  PASS**; `tests/dns_selftest.py` **66/0**; `tests/ipv6_selftest.py`
  **68/0/1**; `tests/ipv6_phase2_selftest.py` **131/0/1**;
  `tests/snmp_selftest.py` **15/0**; `tests/arch_selftest.py` **48/0**;
  `tools/license.py selftest` ok; `node --check web/app.js` ok.
- `scripts/qemu-demo.py`: **303 PASS / 0 FAIL**; sin QEMU, TAP ni netns
  residuales.

## Próximas pruebas obligatorias

1. Reiniciar QEMU con un disco persistente y verificar configuración y leases.
2. Probar el perfil `ed500` en QEMU con nombres `lan1..lan4`.
3. Probar en el ED500 solo por TFTP/RAM, sin escribir NAND.
4. Añadir HTTPS y probar expiración, cierre y fuerza bruta de sesiones web.
5. Probar SSH (contraseña y clave pública) y WireGuard con handshake real.
