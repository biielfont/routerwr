# Registro de pruebas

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
  reservas DHCP estáticas, licencias/niveles/trial/revocación, update firmado,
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
  (licencias, trial, revocación, updates, multi-WAN) sigue verde sin cambios.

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

## 2026-12-17 — v0.14.0: niveles free/basic/pro, trial 24 h, updates gratis y revocación offline

**Cambios probados**

- `src/license.c`/`license.h`: `build_effective_features()` aplica el bundle del
  nivel (`free` = nada opcional, `basic` = `dhcp-server,dns-server,firewall,nat`,
  `pro` = las 7 con `bridge,vlan,multiwan`) y la lista explícita `features=`
  solo añade conocidas (`update` se acepta pero no limita nada). Sin licencia:
  `routerwr.trial` guarda el primer arranque; 24 h con `access: trial` y todas
  las features; después `access: locked` (`ip_forward=0`, features a 0,
  firewall/NAT vaciados, DHCP/DNS no responden, `check-gateway` ignorado).
  `license_enforce()` + `license_monitor_thread` (cada 2 s) aplican el cambio en
  caliente. Revocación offline: token
  `RW-REV1.<b64url(v=1;before=<unix>|id=<id>)>.<firma>` persistido en
  `routerwr.revoked`/`routerwr.revoked-before`. `license_update_allowed()`
  eliminada: `update_install()` ya no pide licencia.
- `tools/license.py`: niveles nuevos, `normalize_features()` nuevo, subcomandos
  `revoke`, `revoke-all`, `verify-revocation`, `selftest` ampliado.
- `web/app.js`: System → License con Access/Effective Level/Trial Remaining y
  Revocation Token (`revkey`, `#revoke-file`, `#license-revoke-btn` → `/api/exec`
  `/system license revoke key=...`); System → Update con
  "Updates: Free for everyone".

**Comandos**

```bash
sh scripts/build.sh                     # 0 warnings (host + MIPS + initramfs)
node --check web/app.js                 # rc=0
python3 tools/license.py selftest       # selftest ok
python3 tests/test_host.py              # 174 PASS
python3 scripts/qemu-demo.py            # 252 PASS
```

**Resultado QEMU (`out/qemu-demo-run.log`)**

- Licencia/trial/revocación en consola: `unlicensed router starts 24h trial`,
  `license valid` (pro con las 7 features, `access: licensed`,
  `effective-level: pro`), `update detail` con `updates: free`,
  `update installs without a license (free updates)`,
  `update install with license`, `license revoked from signed manifest`,
  `revoked license still gets free updates`,
  `offline token revokes current license`, `offline-revoked license reported`,
  `revoke-all token applies`, `revoke-all leaves no valid license`,
  `license issued after cutoff survives revoke-all`,
  `fresh license valid after revoke-all`.
- Arranque con `rw.trial_start=1` (trial vencido): `expired trial boots locked`
  (`access: locked`, `effective-level: locked`, `features: -`),
  `locked router refuses bridge feature`, `locked router refuses vlan feature`,
  `locked router still shows resources`.
- Red TAP, multi-WAN y fallback socket siguen verdes con el gating nuevo
  (funcionan dentro del trial de 24 h de un arranque fresco).
- Total: **252 PASS, 0 FAIL**.

**Resultado host (`tests/test_host.py`, 174 PASS)**

- Actualizaciones gratis: `update print detail` muestra `updates: free`;
  `install` sin licencia deja `staged-update: yes`; con licencia revocada
  también instala.
- Niveles: `free` importa y queda `features: -`, `bridge` y `vlan` rechazados
  (`bridge feature`/`vlan feature`); `basic` → `dhcp-server,dns-server,firewall,nat`
  y sigue sin bridge/vlan; `pro` → las 7.
- Trial/bloqueo con `ROUTERWR_ROOT` nuevo: al arrancar `access: trial`,
  `effective-level: pro`, `trial-remaining:`; con `ROUTERWR_TRIAL_START=1`
  queda `access: locked`, `features: -`.
- Revocación offline: token `RW-REV1.` verificado por `tools/license.py`;
  token basura rechazado (`format`); revocar `RW-PRO-0002` → `status=revoked`,
  `access=locked`, no reimportable; una licencia posterior importa válida;
  `revoke-all` con `before` futuro revoca la actual y una licencia emitida
  después del corte sobrevive.
- Manifiesto firmado: `revoke-before 1` persiste `routerwr.revoked-before`.

**QEMU en vivo (0.14.0, web por `/api/exec` y `/api/state`, 21 PASS)**

- Build de test (`sh scripts/build.sh`); QEMU con `scripts/qemu-web-live.py`
  (web en `127.0.0.1:18080`, `admin` / contraseña de laboratorio, MACs fijas →
  `software-id: 4722a11205d01502`).
- `licencias/` regenerado con `keys/signing-key.json` (clave de producción):
  `01-free-este-equipo.lic`, `02-basic-este-equipo.lic`,
  `03-pro-este-equipo.lic`, `04-pro-caduca-en-2h.lic`,
  `05-rechazo-otro-equipo.lic`, `06-rechazo-ya-caducada.lic`,
  `07-rechazo-hw-any.lic`, `08-revocacion-individual.rev` (id `RW-LAB-PRO-03`),
  `09-revocacion-todas.rev` (`before` = instante de generación) y `LEEME.txt`.
- Comprobaciones: `/app.js` servido contiene "Revocation Token",
  "Apply Revocation", "Trial Remaining", "Effective Level", "Free for
  everyone"; estado inicial `status: missing`, `access: trial`,
  `effectiveLevel: pro`, `trialRemaining > 80000`, 7 features; update
  `licenseOk: true`, `updatesFree: true`.
- Rechazos por `/api/exec`: 05 → `hardware-mismatch`, 06 → `expired`,
  07 (`hw=any` firmada de verdad) → `failure: invalid license payload`.
- 01 → `valid`, `access: licensed`, `level: free`, `effectiveLevel: free`,
  `features: []`; `features: -` en print; `/interface bridge add` rechazado con
  `bridge feature`. 02 → `features: [dhcp-server, dns-server, firewall, nat]`.
  03 → las 7 features.
- `08-revocacion-individual.rev` vía `/system license revoke key=...` →
  `status=revoked`, `access=locked`, `RW-LAB-PRO-03` y no reimportable.
- 04 importa válida; `09-revocacion-todas.rev` → `status=revoked` para
  `RW-LAB-EXP-04`; `print detail` de update sigue diciendo `updates: free`.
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
- Revocación: líneas `revoke <license-id>` dentro del manifiesto firmado. Se
  aplican al hacer `check-for-updates`/`install` a `routerwr.revoked` junto a la
  licencia; la licencia pasa a `status: revoked`, sin nivel ni features, no se
  puede reimportar y bloquea `install`. Otras licencias siguen siendo válidas.
- `license_update_allowed()` reverifica la licencia desde disco en cada
  llamada (firma, hardware, revocación, caducidad y feature), no confía en la
  copia en memoria.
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
  rechazado, revocación aplicada desde manifiesto firmado (lista persistida,
  `status: revoked`, sin features, no reimportable, bloquea `install`, otra
  licencia sigue válida), reloj atrasado → `expired`, `id` generado, `hw` con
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

- 6 checks nuevos respecto a v0.12 en la sección de actualizaciones: licencia
  revocada válida antes, revocación desde manifiesto firmado, bloqueo de
  `install`, otra licencia sigue válida, release sin firmar rechazado, release
  firmado con otra clave rechazado; en `print detail`, `signature-url` y
  `signed-manifest: yes`.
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

## Próximas pruebas obligatorias

1. Reiniciar QEMU con un disco persistente y verificar configuración y leases.
2. Probar el perfil `ed500` en QEMU con nombres `lan1..lan4`.
3. Probar en el ED500 solo por TFTP/RAM, sin escribir NAND.
4. Probar DHCP relay, reservas por MAC y varios servidores DHCP con pools
   nombrados.
5. Añadir HTTPS y probar expiración, cierre y fuerza bruta de sesiones web.
