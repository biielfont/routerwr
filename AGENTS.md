# RouterWR — estado vivo

> Lee este archivo al empezar. El proyecto RouterOS del ED500 vive en
> `../routeros-port` y **no se toca desde aquí**.

## Estado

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
- **v0.14.0 — Rediseño de licencias: niveles, trial 24 h, updates gratis y
  revocación offline**: `src/license.c`/`license.h` aplican niveles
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
  "Updates: Free for everyone". Revocación offline: token
  `RW-REV1.<b64url(v=1;before=<unix>|id=<id>)>.<firma>` aplicado con
  `/system license revoke key=|file=|posicional` o web (System → License →
  Revocation Token → Apply Revocation), persistido en `routerwr.revoked` y
  `routerwr.revoked-before`; `SHA256SUMS` firmado acepta `revoke <id>` y
  `revoke-before <unix>` (`apply_revocations`, `update_boot_apply`).
  `tools/license.py`: niveles nuevos, `normalize_features` nuevo, subcomandos
  `revoke`, `revoke-all`, `verify-revocation`; `selftest` ampliado. Overrides
  de trial (`ROUTERWR_TRIAL_START` / `rw.trial_start=`) solo con
  `-DRW_LICENSE_TEST_KEY`. Probado: build `sh scripts/build.sh` 0 warnings,
  `node --check web/app.js` OK, host **174 PASS**, `selftest ok`,
  `qemu-demo.py` **252 PASS** (`out/qemu-demo-run.log`), QEMU en vivo 0.14.0
  con `licencias/` regenerado (free/basic/pro, caduca 2 h, 3 rechazos y tokens
  `08-revocacion-individual.rev` / `09-revocacion-todas.rev` firmados con la
  clave de producción para `4722a11205d01502`): 21 PASS por `/api/exec` y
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
  staged. Revocación: líneas `revoke <id>` del manifiesto firmado se aplican a
  `routerwr.revoked` junto a la licencia; estado `revoked` sin features, no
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
- Prueba automática: `python3 scripts/qemu-demo.py` → 264 PASS (consola/web con
  licencias/niveles/trial/revocación offline, TAP, multi-WAN con dos TAP,
  fallback socket y bloqueo con trial vencido; el fallback omite 2 checks TCP de
  dst-nat por tramas cortas de `-netdev socket` con `pcnet`, el modo TAP los
  valida). Registro: `out/qemu-demo-run.log`.
- La web cubre todo el estado actual y **solo lo que RouterWR permite**: Search,
  Interfaces (Interface/Ethernet/VLAN), Bridge (Bridge/Ports), IP (ARP,
  Addresses, DHCP Client, DHCP Server con DHCP/Networks/Leases, DNS con
  Settings/Static/Cache, Firewall con Filter Rules/NAT/Address Lists, Pool, Routes con
  Comment/Dst. Address/Gateway/Distance/Check Gateway/Interface y formulario con
  Blackhole), System
  (Export, Identity, License, NTP Client, Password, Resources, Update, Users),
  Log, Tools → Ping, Quick Set y Terminal real. Se quitaron los menús, pestañas, columnas,
  campos y botones sin backend (WiFi, WireGuard, IPv6, Routing, Queues, Files,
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
sh scripts/qemu-run.sh       # consola interactiva
python3 scripts/qemu-demo.py # 264 PASS, incluye niveles/trial/revocación offline, update firmado sin licencia, web endurecida, TAP, multi-WAN y fallback
python3 tests/test_host.py   # 209 PASS, licencias, niveles, trial/bloqueo, revocación offline, update firmado, reloj y KDF de contraseñas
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

1. Persistencia real de configuración y leases con disco o NAND.
2. Logging a fichero y backups programados.
3. Backend de firewall propio por netlink (quitar el `iptables` externo).
4. HTTPS y API REST más completa; ampliar la web solo cuando exista backend real para más funciones.
5. Perfil `ed500` probado en QEMU con `lan1..lan4`.

## Reglas

- No escribir NAND ni tocar el ED500 desde este proyecto.
- No incluir código de MikroTik. Excepción autorizada por el usuario para la
  capa visual: se usa la hoja de estilos, fuentes e iconos/logo reales de WebFig
  7.17 capturados de CHR para que la interfaz sea copia exacta; la lógica, el HTML
  y el JavaScript de RouterWR son propios.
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
