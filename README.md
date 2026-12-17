# RouterWR

**Repository:** https://github.com/biielfont/routerwr
**Releases:** https://github.com/biielfont/routerwr/releases

RouterWR es un sistema de router **propio**, con una consola y un modelo de
configuración inspirados en RouterOS. No contiene código de MikroTik y no
necesita licencia de MikroTik.

> **Estado real:** es una **base funcional v0.14**, no un clon completo de
> RouterOS. La consola, la configuración, las interfaces, las direcciones IPv4,
> el enrutamiento IPv4 real con multi-WAN y failover automático
> (`check-gateway=ping`), los puentes, las VLAN, los usuarios, el firewall con
> filtrado real, el NAT real (masquerade, src-nat y dst-nat con port
> forwarding), el servidor y el cliente DHCP, los pools nombrados, el DNS con
> caché y registros estáticos, el cliente NTP, las **licencias firmadas con
> RSA-2048 ligadas al hardware**, las **actualizaciones desde los releases de
> GitHub con verificación SHA-256** y una **interfaz web de gestión en TCP 80
> que es una copia visual exacta de WebFig 7.17** ya funcionan. Winbox y una API
> REST completa son los siguientes bloques. La tabla exacta está en
> [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

Probado en **QEMU Malta, MIPS big-endian**, con el kernel Linux 5.6.3 que ya
usa el proyecto del ED500. El ED500 físico no se toca en esta fase.

## Lo que ya funciona

- Arranque como `init` de Linux (PID 1) en MIPS big-endian.
- Login por consola: usuario `admin`, contraseña vacía en el primer arranque.
- Consola por menús: `interface`, `ip`, `system`, `user`, `log`.
- Navegación con `/`, `..`, `?`, `help`, historial con flechas.
- Comandos `print`, `add`, `set`, `remove`, `enable`, `disable`, `monitor`,
  `export`, `import`, `ping`, `quit`.
- `/interface`: ethernet, bridge, bridge port y VLAN, con `mtu`, `name` y
  estado administrativo.
- `/ip address`: varias IPv4 por interfaz mediante netlink.
- `/ip route`: rutas IPv4 reales en la tabla principal del kernel con
  `dst-address`, `gateway`, `interface`, `distance` (métrica),
  `check-gateway=ping`, `blackhole`, `comment` y `disabled`; `add`, `set`,
  `remove`, `enable`, `disable`, `print`, `print detail`, `print where` y
  `export`/`import`. Las rutas conectadas y las dinámicas del DHCP cliente
  aparecen en `print`; las estáticas se reconcilian en el kernel sin dejar rutas
  huérfanas.
- **Multi-WAN con failover automático**: varias rutas por defecto con distinta
  `distance`; un hilo de salud hace ping ICMP al gateway (`check-gateway=ping`,
  2 fallos consecutivos → inactiva, 1 éxito → recuperada) y retira/instala la
  ruta en el kernel. Si el gateway primario deja de responder o su interfaz cae,
  el tráfico sale por la siguiente ruta; al recuperarse vuelve a la primaria. El
  masquerade existente funciona en la salida activa sin cambiar reglas NAT.
- `/ip firewall filter`: reglas persistentes, `print`, `export` y **filtrado
  real** con el backend `iptables` incluido en la imagen de prueba; acepta
  `src-address-list`, `dst-address-list` y `connection-state`
  (`new,established,related,invalid,untracked`, aplicado con
  `iptables -m state --state`).
- `/ip firewall address-list`: listas de direcciones IPv4/CIDR con `add`, `set`,
  `remove`, `enable`, `disable`, `print` y `export`; las reglas de filtro que
  usan las listas se aplican de verdad en `iptables`, expandiendo las entradas
  habilitadas (intersección CIDR si la regla también fija `src-address` o
  `dst-address`).
- `/ip firewall nat`: NAT real con `iptables` y módulos netfilter del kernel;
  acciones `masquerade` (POSTROUTING), `src-nat` (SNAT) y `dst-nat` (DNAT con
  `to-ports` para port forwarding). Acepta `src-address`, `dst-address`,
  `src-address-list`, `dst-address-list`, `protocol`, `dst-port`,
  `in-interface` y `out-interface`; las listas se expanden hasta 32 entradas
  habilitadas por lado. Incluye `add`, `set`, `remove`, `enable`, `disable`,
  `print`, `print detail`, `move` y `export`.
- `/ip dhcp-server`: servidor DHCP real en UDP 67/68, con `address-pool`,
  `lease-time`, leases dinámicos visibles en `print`, exportación e importación.
  Los leases añadidos a mano (`/ip dhcp-server lease add address=... mac-address=...`)
  son reservas estáticas que no caducan y se entregan siempre, aunque la
  dirección quede fuera del pool; con `expires=<unix>` se comportan como lease
  dinámico.
- `/ip dhcp-server network`: red por subred con gateway, DNS, dominio y servidor
  NTP; el servidor DHCP elige la red más específica habilitada y entrega las
  opciones 6 (varios DNS), 15 (dominio) y 42 (NTP).
- `print detail` y `print where clave=valor` / `clave~texto` en los menús con
  tabla: interfaces, direcciones, rutas, firewall, NAT, address lists, pools,
  leases, DHCP, DNS estático y usuarios.
- `/ip firewall filter move <n> destination=<m>` y el equivalente en NAT
  reordenan reglas y reaplican el firewall; la web tiene botones de subir/bajar.
- Web con **Tools → Ping** real, **System → Password** para cambiar la contraseña
  del usuario actual, tráfico Rx/Tx en vivo por interfaz, filtro de Log y Quick
  Set con la disposición real de WebFig 7.17 (una columna, 900 px).
- `/ip dhcp-client`: cliente DHCP real; aplica dirección, máscara, gateway y
  DNS del servidor externo a la interfaz y a la tabla de rutas.
- `/ip pool`: pools nombrados con rango IPv4; el servidor DHCP los acepta con
  `pool=<nombre>` o `address-pool=<nombre>`.
- `/ip dns`: servidor DNS en UDP/TCP 53 con reenvío a upstreams y caché
  consultable con `/ip dns cache print`.
- `/ip dns static`: registros A estáticos con TTL, wildcard `*.` simple y
  respuesta NODATA para otros tipos; se responden de verdad en UDP y TCP.
- `/system ntp client`: cliente SNTP real en UDP 123 con `enabled`, `servers`,
  estado `synced/status/server/stratum/last-sync` y ajuste del reloj del
  sistema.
- **Interfaz web réplica visual de WebFig 7.17** en TCP 80, con login por
  usuarios de RouterWR y sesión por cookie `rw_sid`. Reproduce el shell real de
  WebFig: header de 41 px con `#MenuSwitch`, identidad, tráfico, botones Quick
  Set/Advanced/Terminal y menú general (Show Passwords y Logout); sidebar de
  140 px con `#nav-menu`; `#page.grid`; Quick Set y Terminal ocultando la
  sidebar. Las pantallas usan las clases y el DOM de WebFig: `.wndw`,
  `.wndw--titlebar`, `.wndw--tools`, `.table`, `.form--item-width`, `.acc`,
  `.f-item`, `.form--confirm`, `.toolbar`, `.terminal`. La capa visual usa la hoja
  de estilos, fuentes e iconos reales de WebFig 7.17 capturados de CHR; el
  logo, el título, el HTML, el JavaScript, la API y la lógica son propios de
  RouterWR (marca RouterWR en login/cabecera y `/export`). Endurecimiento web:
  cabeceras `X-Frame-Options: DENY`, CSP, `Referrer-Policy: no-referrer`,
  `Permissions-Policy` y `nosniff`; POST de otro origen rechazado con 403;
  bloqueo de 60 s tras 5 fallos de login (HTTP 429); usuarios `group=read`
  solo lectura (no pueden ejecutar comandos); aviso visible y en log si una
  cuenta `full` no tiene contraseña. Las contraseñas usan sal `p2` de 48 bits
  y 2000 rondas SHA-256 (los hashes antiguos siguen verificando). La interfaz
  muestra **solo lo que RouterWR tiene y usa**, sin menús ni pestañas inventadas:
  Quick Set, Search, Interfaces (Interface/Ethernet/VLAN), Bridge
  (Bridge/Ports), IP (ARP, Addresses, DHCP Client, DHCP Server con
  DHCP/Networks/Leases, DNS con Settings/Static/Cache, Firewall con Filter
  Rules/NAT/Address Lists, Pool, Routes), System (Export, Identity, License,
  NTP Client, Password, Resources, Update, Users), Log, Tools → Ping y
  Terminal.
- **API HTTP mínima**: `/api/state`, `/api/exec`, `/api/export`, `/login` y
  `/logout`. La misma sesión web protege la API. `/api/state` incluye user,
  resources, logs, arp, users, nat, addrLists, bridgePorts, dnsCache, pools,
  dnsStatic, dhcpNetworks y ntp, además de interfaces con tráfico, velocidad, dúplex y
  estado. `/api/exec`
  devuelve `ok` y `output` con lo que imprime la consola.
- **Terminal web real**: ejecuta comandos de RouterWR y muestra la salida en la
  propia página, con historial con flechas; los errores salen en rojo.
- `/ip arp`: tabla ARP real del kernel, en modo lectura.
- `/system license`: `print` (estado, id, titular, nivel, `access`,
  `effective-level`, features efectivas, hardware licenciado, `software-id`,
  `trial-remaining` y caducidad), `import key=...|file=...|<posición>`,
  `remove` y `revoke key=...|file=...|<posición>` (token de revocación offline).
  La clave se guarda en `routerwr.lic` junto a la configuración; una clave
  inválida conserva el archivo pero no concede ninguna feature. Sin licencia hay
  24 h de prueba completa y después el router queda bloqueado.
- `/system package update`: `print`, `print detail`, `check-for-updates` e
  `install`. Consulta el último release de GitHub, descarga el binario de la
  arquitectura y `SHA256SUMS` con `wget`, verifica el SHA-256, deja el binario
  en staging (`staged-status: installed`) y en el siguiente arranque lo aplica
  al destino (`staged-status: active`). Las actualizaciones son **gratis para
  todo el mundo**: `check-for-updates` e `install` no dependen de la licencia
  (funcionan sin licencia, con licencia revocada o caducada).
- `/system identity`, `resource`, `clock`, `routerboard`, `logging`, `backup`.
- `/user`: alta, cambio de contraseña, grupos, habilitar/deshabilitar.
- Configuración de texto en `/etc/routerwr.conf` (en el ED500, si existe
  `/flash/rw`, en `/flash/rw/routerwr/routerwr.conf`), guardado atómico y
  replay al arrancar.
- Ping ICMP real desde la consola.

## Compilar y probar en QEMU

Requisitos en WSL/Linux:

- `gcc`, `make`, `cpio`, `gzip`, `qemu-system-mips`.
- Toolchain MIPS big-endian: `/opt/toolchain/bin/mips-buildroot-linux-gnu-gcc`.
- Kernel Malta 5.6.3: `/opt/routerwr/malta-validation/vmlinux` (snapshot fijado
  con sus módulos `.ko`, preferido si existe; si no, `/opt/ros-port/malta-src/vmlinux`).
- BusyBox estático MIPS: `/opt/ros-port/busybox-1.36.1/busybox`.

El backend de firewall es opcional. Si no existe
`/opt/routerwr/iptables/iptables`, constrúyelo una vez:

```bash
cd routerwr
sh scripts/build-iptables.sh
```

El kernel Malta del proyecto no trae `CONFIG_NF_NAT`. RouterWR compila los cinco
módulos NAT que necesita (`nf_conntrack`, `nf_nat`, `iptable_nat`, `xt_nat` y
`xt_MASQUERADE`) en una copia temporal de `/opt/ros-port/malta-src` y los deja en
`out/nat-modules/`:

```bash
sh scripts/build-nat-modules.sh
```

`scripts/build.sh` lo ejecuta solo si faltan los módulos. La imagen de prueba
incluye esos módulos y `xt_tcpudp`/`xt_state`; si un kernel no los tiene, el NAT
avisa una vez (`NAT table unavailable`) y las reglas quedan guardadas sin
aplicar, sin romper el filtrado.

Después:

```bash
sh scripts/build.sh
sh scripts/qemu-run.sh
```

Login inicial:

```text
RouterWR Login: admin
Password:
[admin@RouterWR] >
```

Prueba automática completa (arranca QEMU, entra, configura IP, rutas reales,
ping, puente, VLAN, firewall, exporta, cambia la contraseña y ejecuta las
pruebas de red DHCP/DNS/NAT y multi-WAN de extremo a extremo):

```bash
python3 scripts/qemu-demo.py
```

El registro de la consola queda en `out/qemu-demo.log`; las pruebas de red
escriben `out/qemu-net-demo-tap.log`, `out/qemu-net-demo-socket.log` y
`out/qemu-multiwan-demo.log`. Resultado actual: **264 PASS, 0 FAIL**
(v0.16.0, 2026-12-17), incluyendo `connection-state` en filtros (bloqueo real
de ping con `-m state`), reserva DHCP estática entregada a un cliente real
fuera del pool, marca RouterWR en la web, cabeceras de seguridad, POST
cross-origin rechazado, usuario `read` sin permiso de ejecución y bloqueo del
login tras fallos. Registro: `out/qemu-demo-run.log`.

La prueba de red crea un puente temporal en el host con dos TAP y conecta dos
QEMU Malta: RouterWR y un cliente BusyBox real (`udhcpc`, `ping`, `nslookup`,
`httpd`). Necesita permiso para `ip tuntap`/`ip link` (ejecuta WSL como root).
Valida NAT real (masquerade con ping a WAN y port forwarding HTTP con dst-nat)
en modo TAP. La suite completa ejecuta siempre los dos modos: TAP real y
fallback `-netdev socket`. En el fallback el cliente fija la MAC del gateway y
se omiten las dos comprobaciones TCP de dst-nat porque `-netdev socket` con
`pcnet` descarta tramas cortas (<60 bytes), incluido el SYN de 58 bytes; el
masquerade real se valida en ambos modos y el modo TAP valida el camino
completo. Para ejecutar solo la prueba de red con el fallback:

```bash
NET_TAP=0 python3 scripts/qemu-net-demo.py
```

La prueba multi-WAN (`scripts/qemu-multiwan-demo.py`, solo TAP) arranca
RouterWR con tres NICs: dos uplinks TAP reales (`rwwan0` 10.10.1.1/24 y
`rwwan1` 10.10.2.1/24) y una LAN TAP con puente y cliente BusyBox. Un responder
AF_PACKET en las TAP responde por `198.51.100.1` y cuenta las peticiones ICMP
con su IP origen masquerade. Verifica salida por WAN1, conmutación a WAN2 al
quitar el gateway primario, retorno a WAN1 al restaurarlo, y también la
caída/recuperación de la interfaz `ether1`; el masquerade es una sola regla
`src-address=192.168.88.0/24` sin `out-interface`.

## Interfaz web

La gestión web se sirve desde el propio router en **TCP 80**:

```text
http://<ip-del-router>/
```

Usuario inicial `admin`, contraseña vacía (el mismo usuario de la consola). La
interfaz es una **copia visual de WebFig 7.17** en su login, cabecera, sidebar,
Quick Set de una columna y 900 px, tablas `.wndw`/`.table` con pestañas y
toolbar, formularios `.form--item-width`, panel derecho `.toolbar` y terminal
blanco. La hoja de estilos, las fuentes y los iconos son los reales de
WebFig 7.17 capturados de CHR; el logo y el título son RouterWR, y el HTML, el
JavaScript, la API y la lógica son
propios de RouterWR. **Solo están las funciones reales de RouterWR**; los menús,
pestañas, columnas y botones que no tienen backend se quitaron. Las pantallas
reflejan el estado real del router:

- **Quick Set**: resumen real de Internet (IP, máscara, gateway, MAC) y System
  (Router Identity editable, placa, versión, uptime) con Apply Configuration.
- **Search**: busca solo entre las pantallas reales.
- **Interfaces**: pestañas Interface (tipo, Actual MTU, tasa Tx/Rx),
  Ethernet (MAC, velocidad, dúplex, Tx/Rx) y VLAN (VLAN ID, interfaz padre, MTU,
  MAC); alta de bridge/VLAN, Enable/Disable/Remove.
- **Bridge**: pestañas Bridge (L2 MTU, Tx/Rx, MAC) y Ports (Interface, Bridge),
  alta y baja de ambos.
- **Addresses, Routes, Pool y ARP**: direcciones IPv4, rutas reales
  (Comment, Dst. Address, Gateway, Distance, Check Gateway, Interface; alta con
  Dst. Address, Gateway, Interface, Distance, Check Gateway, Blackhole y
  Comment; Enable/Disable/Remove), pools nombrados y tabla ARP del kernel en
  modo lectura.
- **DHCP Server**: pestañas DHCP (Interface, Lease Time, Address Pool), Networks
  (Address, Gateway, DNS, Domain, NTP) y Leases (Address, MAC, Host Name,
  Status, Expires After); alta/baja y Enable/Disable donde el CLI lo permite.
- **DHCP Client**: interfaz, IP, gateway y DNS recibidos; alta con Add Default
  Route y Use Peer DNS, Enable/Disable/Remove.
- **DNS**: Settings (Servers, Dynamic Servers, Allow Remote Requests, Cache
  Size, Enabled) con panel derecho Configuration → Static/Cache; tablas Static
  (Name, Type A, Value, TTL) y Cache (Name, Type, Data, TTL).
- **Firewall**: pestañas Filter Rules (con columnas Src. Address List y Dst.
  Address List), NAT (Action, Chain, Src./Dst. Address, Src./Dst. Address List,
  Protocol, Dst. Port, In./Out. Interface, To Addresses, To Ports) y Address
  Lists (Comment, List, Address) con columnas reales, selección de filas y
  Enable/Disable/Remove/Move; NAT tiene alta con Action masquerade/src-nat/
  dst-nat, Chain, direcciones, listas, protocolo, puerto, interfaces y
  To Addresses/To Ports; Address Lists tiene alta con List/Address/Comment y
  Move solo en Filter Rules/NAT.
- **Users**: solo la tabla Users (Name, Group) y alta/baja; sin exponer hash,
  sal ni contraseña.
- **Log**: Time, Topics, Message, filtro por texto y Refresh.
- **Tools → Ping**: solo Ping To y Packet Count; envía ICMP real y muestra la
  salida.
- **System**: Export (descarga), Identity, License (estado, id, titular, nivel,
  Access, Effective Level, Trial Remaining, features, hardware, caducidad;
  importar clave, quitar y Revocation Token con Load from file / Apply
  Revocation), NTP Client (Enabled, Servers, Status, Synced, Synced Server,
  Synced Stratum, Last Sync), Password (New/Confirm), Resources (uptime,
  memoria, CPU, disco, arquitectura, placa, versión) y Update (versión
  instalada, última disponible, estado, staged, "Updates: Free for everyone" y
  check-for-updates / install).
- **Terminal**: consola web con salida real de comandos e historial.

### Capturas de la interfaz

Validada en Chromium real a 1440x900 contra RouterWR en QEMU:

- [Login](docs/screenshots/01-login.png)
- [Quick Set](docs/screenshots/02-quickset.png)
- [Interfaces con tasa Rx/Tx](docs/screenshots/03-interfaces.png)
- [Tools → Ping](docs/screenshots/04-ping.png)
- [DHCP Server → Networks](docs/screenshots/05-dhcp-networks.png)
- [Firewall: Filter Rules y NAT](docs/screenshots/06-firewall.png)
- [System → Password](docs/screenshots/07-password.png)
- [Terminal web](docs/screenshots/08-terminal.png)
- [Firewall: Address Lists](docs/screenshots/09-firewall-address-lists.png)
- [Firewall: NAT](docs/screenshots/10-firewall-nat.png)
- [IP → Routes](docs/screenshots/11-ip-routes.png)

En QEMU se accede con `hostfwd` a TCP 80:

```bash
qemu-system-mips ... -netdev user,id=n0,hostfwd=tcp:127.0.0.1:8080-:80 ...
# abrir http://127.0.0.1:8080/
```

Para abrir una sesión ya configurada y probar en el navegador:

```bash
python3 scripts/qemu-web-live.py    # http://127.0.0.1:18080/login
python3 scripts/qemu-web-live.py --stop
```

## Primeros comandos

```text
/interface print
/ip address add address=10.0.2.15/24 interface=ether1
/ip route add dst-address=0.0.0.0/0 gateway=10.0.2.2 interface=ether1 distance=1 check-gateway=ping comment=WAN1
/ip route add dst-address=0.0.0.0/0 gateway=10.0.2.2 interface=ether1 distance=2 check-gateway=ping comment=WAN2
/ip route add dst-address=203.0.113.0/24 blackhole=yes distance=10 comment=blackhole
/ip route print detail
/ping address=10.0.2.2 count=2
/interface bridge add name=br1
/interface bridge port add bridge=br1 interface=ether2
/interface vlan add name=vlan10 interface=ether1 vlan-id=10
/ip firewall filter add chain=input action=drop protocol=icmp
/ip firewall filter add chain=forward action=accept protocol=tcp dst-port=443 connection-state=established,related
/ip firewall filter move 1 destination=0
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1
/ip firewall nat add chain=dstnat action=dst-nat in-interface=ether1 protocol=tcp dst-port=8080 to-addresses=192.168.88.100 to-ports=8080
/export
```

Servidor DHCP y DNS para una LAN:

```text
/ip address add address=192.168.88.1/24 interface=ether2
/ip pool add name=lanpool ranges=192.168.88.100-192.168.88.150
/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1 domain=lan ntp-server=192.168.88.1
/ip dhcp-server add interface=ether2 address-pool=lanpool lease-time=10m
/ip dhcp-server lease add address=192.168.88.100 mac-address=52:54:00:aa:bb:02 hostname=client1
/ip dhcp-server lease print
/ip dhcp-server network print detail
/ip dhcp-server network print where domain=lan
/ip dhcp-server network print where domain~lan
/ip dns set enabled=yes allow-remote-requests=yes servers=10.0.2.3 cache-size=128
/ip dns static add name=router.lan address=192.168.88.1 ttl=60
/ip dns cache print
/system ntp client set enabled=yes servers=10.0.2.2
/system ntp client print
```

Cliente DHCP en la WAN:

```text
/ip dhcp-client add interface=ether1 add-default-route=yes use-peer-dns=yes
/ip dhcp-client print
/ip address print
/ip route print
/ip dns print
```

La configuración se guarda después de cada cambio. `/export` incluye rutas,
firewall con sus listas y NAT, DHCP servidor, redes DHCP, leases, DHCP cliente,
DNS, DNS estático, pools y cliente NTP;
`/import file=...` los vuelve a aplicar con el mismo parser de la consola. Las direcciones, rutas y DNS
obtenidos por DHCP cliente son dinámicos y no se exportan.

## Licencias y actualizaciones

La clave de licencia tiene la forma `RW1.<payload>.<firma>`: payload ASCII en
base64url (`v=1;id=...;holder=...;hw=<16 hex>;level=<free|basic|pro>;[features=...;]issued=<unix>;expires=<unix|0>`)
y firma RSA-2048 PKCS#1 v1.5 SHA-256 en base64url. RouterWR verifica la firma en
C puro (`src/rsa.c` con big-int propio y `src/sha256.c`), comprueba `hw` contra
su hardware-id (`software-id`, SHA-256 v2 de placa/modelo/serie/todas las
MAC/arquitectura) y la caducidad. Cada licencia va atada a un único hardware-id:
no existe comodín `any` (cualquier otro valor se rechaza como malformado).

Niveles y features (aplicadas de verdad por el backend):

- `free`: router base (interfaces, direcciones IPv4, rutas, IPv6, ARP, ping,
  web/CLI, export/import). Ninguna feature opcional.
- `basic`: añade `dhcp-server`, `dns-server`, `firewall` y `nat`.
- `pro`: añade `bridge`, `vlan` y `multiwan` (sondeo `check-gateway` y
  failover). Es el nivel completo.
- Una lista explícita `features=` solo puede **añadir** features conocidas
  encima del nivel; `update` se acepta en payloads antiguos pero no limita
  nada.
- **Actualizaciones gratis para todo el mundo**: `check-for-updates` e
  `install` no dependen de la licencia (funcionan sin licencia o con una
  licencia revocada/caducada).

Sin licencia: el router arranca con **24 h de prueba completa** (todas las
features, como `pro`), guardadas en `routerwr.trial`. Pasadas las 24 h queda
`access: locked`: `ip_forward` a 0, todas las features a 0, firewall/NAT se
vacían, DHCP/DNS dejan de responder y `check-gateway` se ignora. CLI y web
siguen accesibles para importar una licencia o una revocación.

Endurecimiento de licencias:

- La licencia se reverifica desde disco en cada acción privilegiada y un hilo
  (`license_monitor_thread`) recarga y reaplica el enforcement cada 2 s, así que
  un cambio de licencia/revocación se nota en caliente.
- Anti-rollback de reloj: `routerwr.seen` guarda el último instante visto y la
  caducidad y el trial nunca se evalúan con un reloj anterior (margen 300 s).
- Revocación offline: tokens `RW-REV1.<payload>.<firma>` firmados con la clave
  de licencias. El payload es `v=1;before=<unix>` (todo lo emitido hasta esa
  fecha) y/o `v=1;id=<license-id>`. Se aplican con
  `/system license revoke key=...|file=...` o desde System → License
  (Revocation Token / Apply Revocation), se guardan en `routerwr.revoked`
  (ids) y `routerwr.revoked-before` (unix) y no necesitan red. Una licencia con
  `issued <= revoked-before` o cuyo id esté en la lista pasa a
  `status: revoked` y pierde nivel y features.
- Las líneas `revoke <license-id>` y `revoke-before <unix>` de un manifiesto de
  actualización firmado (`SHA256SUMS`) se aplican igualmente al comprobar,
  instalar o aplicar en arranque.
- En builds `RW_RELEASE=1` no existen overrides de entorno (`ROUTERWR_HWID`,
  `ROUTERWR_ROOT`, URL/asset/target de update, `rw.update_url=`,
  `ROUTERWR_TRIAL_START`, `rw.trial_start=`).

```bash
# Firmar una licencia con la clave de test (solo builds locales/QEMU)
python3 tools/license.py sign --key tests/keys/test-key.json \
    --holder "Test" --hw 0123456789abcdef --level pro --expires 0
# --level free|basic|pro; --id es opcional (RW-YYYYMMDD-XXXXXX);
# --hw acepta 0123-4567-89ab-cdef
# Revocar sin red (id concreto o todo lo emitido hasta una fecha):
python3 tools/license.py revoke --key keys/signing-key.json --id RW-2026-0001
python3 tools/license.py revoke-all --key keys/signing-key.json --before 1797516274
python3 tools/license.py verify-revocation --key keys/signing-key.json --file revoke.rev
```

Claves privadas offline (no versionadas, en `keys/`, ignorada por git):
`keys/signing-key.json` (licencias) y `keys/update-signing-key.json`
(manifiestos de actualización). En el repo solo están sus públicas:
`src/license_prod_key.h` y `src/update_prod_key.h`. Los builds con
`RW_RELEASE=1` confían únicamente en las claves de producción; los builds
locales y de test también aceptan `tests/keys/test-key.json` y
`tests/keys/update-test-key.json` (`-DRW_LICENSE_TEST_KEY`).

```text
/system license print
/system license import key=RW1....      # CLI; or web: System > License > Load from file... / paste
/system license remove
/system license revoke key=RW-REV1....   # web: System > License > Revocation Token
/system package update print
/system package update check-for-updates
/system package update install
```

El feed por defecto es
`https://api.github.com/repos/biielfont/routerwr/releases/latest` (en builds de
test se puede sobrescribir con `ROUTERWR_UPDATE_URL` o `rw.update_url=` en
`/proc/cmdline`; en release no). El asset se elige por arquitectura
(`routerwr-mips`, `routerwr-x86_64`, `routerwr-arm64`).

Integridad de actualizaciones (no depende de TLS): cada release debe publicar
`SHA256SUMS`, `SHA256SUMS.sig` (firma RSA-2048 de los bytes exactos de
`SHA256SUMS`, 512 caracteres hex) y los binarios. El router verifica la firma
con `src/update_prod_key.h` antes de leer los checksums; después compara el
SHA-256 del binario descargado y, al arrancar, `update_boot_apply()` vuelve a
verificar el manifiesto firmado y el hash del binario staged antes de
reemplazar el ejecutable. Las líneas `revoke <license-id>` y
`revoke-before <unix>` del manifiesto firmado se aplican a la lista de
revocación. Un release sin `.sig` o con firma
inválida no se instala (TLS solo protege la confidencialidad, no la
autenticidad).

El repositorio incluye un workflow de GitHub Actions
(`.github/workflows/build.yml`) que ejecuta las pruebas host, compila host y
`mipsbe` con `RW_RELEASE=1`, publica `routerwr-mips`, `routerwr-x86_64`,
`SHA256SUMS` y `SHA256SUMS.sig`, y al empujar un tag `vX.Y.Z` crea el release
con las notas generadas desde `CHANGELOG.md` (`scripts/release_notes.py`). La
firma del manifiesto usa el secret de repositorio `RW_UPDATE_SIGNING_KEY`
(contenido de `keys/update-signing-key.json`); si el secret no existe, el job
de release falla indicándolo. El workflow instala `gcc-mips-linux-gnu` y
`libc6-dev-mips-cross`, imprime las versiones del toolchain, y comprueba que
los binarios publicados no contienen material de claves de test.

## ED500

RouterWR no escribe NAND ni toca el trabajo de RouterOS del otro chat. Para el
ED500 el camino previsto es:

1. Compilar RouterWR como binario MIPS BE estático (ya se hace).
2. Ponerlo como `/init` en un initramfs de prueba y arrancarlo por TFTP/RAM.
3. Mapear `ether1..ether4` a `lan1..lan4` en `src/board.c`.
4. Guardar configuración y logs en `/flash/rw/routerwr`.
5. Añadir después los drivers propios de LED, reset, switch y WAN.

Detalle: [docs/PORTING.md](docs/PORTING.md).

## Estructura

| Ruta | Qué es |
|---|---|
| `src/board.c` | Detección de placa, serie y mapa de puertos (HAL). |
| `src/rsa.c` | Verificación RSA-2048 PKCS#1 v1.5 SHA-256 en C puro (licencias y manifiestos). |
| `src/license.c` | Licencias, hardware-id, revocación, anti-rollback de reloj y persistencia. |
| `src/update.c` | Check/install/apply de actualizaciones, manifiesto firmado y SHA-256. |
| `src/net.c` | Interfaces, bridge, VLAN, IP, rutas, vecinos, ping y módulos. |
| `src/config.c` | Modelo, replay, guardado, export y backend de firewall. |
| `src/services.c` | Hilos DHCP servidor, DHCP cliente, DNS UDP/TCP y caché. |
| `src/web.c` | Servidor HTTP, sesiones, login, API y recursos embebidos. |
| `web/` | HTML/JS propios sobre la capa visual real de WebFig 7.17 (CSS, fuentes e iconos de referencia; logo y título RouterWR). |
| `src/cli.c` | Menús, parser, consola, login e historial. |
| `src/commands.c` | Comandos y tablas de `print`. |
| `scripts/mkweb.py` | Genera `src/web_assets.c` y `src/web_assets.h` desde `web/`. |
| `scripts/build.sh` | Build host + MIPS + initramfs de router y cliente. |
| `scripts/build-nat-modules.sh` | Compila los módulos NAT del kernel Malta en `out/nat-modules/`. |
| `scripts/qemu-demo.py` | Suite QEMU; al final ejecuta la prueba de red. |
| `scripts/qemu-net-demo.py` | DHCP/DNS/NAT de extremo a extremo con dos QEMU. |
| `scripts/qemu-multiwan-demo.py` | Multi-WAN real con dos TAP, failover y retorno. |
| `scripts/mkclient-initramfs.sh` | Cliente BusyBox real para la prueba de red. |
| `scripts/release_notes.py` | Notas de release de RouterWR desde `CHANGELOG.md`. |
| `tools/license.py` | Generar claves, firmar/verificar/inspeccionar licencias y `mkhdr`. |
| `tests/test_host.py` | Pruebas host de licencias y actualizaciones. |
| `docs/` | Arquitectura, portabilidad, compatibilidad y pruebas. |

## Aviso

RouterOS es una marca de MikroTik. RouterWR es un proyecto independiente. La
capa visual de la web incrusta la hoja de estilos, fuentes e iconos de
WebFig 7.17 capturados de una CHR de referencia, por petición expresa del
usuario para que la interfaz sea copia exacta (el logo y el título son propios
de RouterWR); no se incluye código de lógica ni
binarios de RouterOS. El kernel Linux, BusyBox y `iptables` tienen sus propias
licencias. `iptables` es un ejecutable separado, solo para la imagen de
validación; el núcleo de RouterWR no lo enlaza.
