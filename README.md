# RouterWR

**Repository:** https://github.com/biielfont/routerwr
**Releases:** https://github.com/biielfont/routerwr/releases

RouterWR es un sistema de router **propio**, con una consola y un modelo de
configuración inspirados en RouterOS. No contiene código de MikroTik y no
necesita licencia de MikroTik.

> **Estado real:** es una **base funcional v0.32**, no un clon completo de
> RouterOS. La consola, la configuración, las interfaces, las direcciones IPv4
> e **IPv6 dual-stack real** (fase 1: direcciones y rutas IPv6 en el kernel por
> netlink, vecinos NDP y firewall IPv6; fase 2: `ping` IPv6,
> `check-gateway=ping` IPv6, Router Advertisements con `/ipv6 nd`, cliente
> DHCPv6 IA_NA/IA_PD con `/ipv6 dhcp-client` y NAT66 con
> `/ipv6 firewall nat`; fase 3: RDNSS/DNSSL en los RA y servidor DHCPv6
> stateful/stateless con `/ipv6 dhcp-server` y leases), el enrutamiento IPv4 real con
> multi-WAN y failover automático
> (`check-gateway=ping`), los puentes, las VLAN, los usuarios, el firewall con
> filtrado real, el NAT real (masquerade, src-nat y dst-nat con port
> forwarding), el servidor y el cliente DHCP (con opciones personalizadas,
> option sets y relay DHCP), los pools nombrados, el DNS con
> caché y registros estáticos, el cliente y el servidor NTP (IPv4/IPv6), el logging configurable con
> syslog UDP, el scheduler, el backup/restore real, Netwatch, el agente SNMP
> v2c, las **licencias firmadas con RSA-2048 ligadas al hardware**, las
> **actualizaciones .rw desde los releases de GitHub con verificación SHA-256**,
> **HTTPS con TLS 1.3** (certificado autofirmado ECDSA P-256 propio, sin
> dependencias externas), un **servidor SSH** (contraseña y clave pública
> ed25519/ecdsa/rsa, shell del CLI, `exec`, rekey), **WireGuard** (interfaces
> TUN reales, peers con clave pública, preshared key, allowed-address,
> endpoint y keepalive, handshake Noise_IKpsk2 propio en C, keepalive y
> roaming) y una **interfaz web de
> gestión (HTTP 80 + HTTPS 443) que es una copia visual exacta de WebFig 7.17**
> ya funcionan. El **mismo código se compila para siete
> arquitecturas** (x86_64, MIPS BE, ARM64, ARMhf, i686, RISC-V y PowerPC) y
> puede correr como `init` (PID 1) o como **servicio (`--service`) en cualquier
> Linux**; además se publica una **ISO instalador x86_64** arrancable en BIOS y
> UEFI que instala RouterWR en disco con configuración persistente entre
> reinicios (pensada para virtualizar o instalar en PCs/routers x64). Los
> leases DHCPv4/DHCPv6 y la caché DNS también sobreviven a un reinicio (ficheros
> de estado junto a la configuración). Winbox, el resto de VPN
> (IPsec/OpenVPN/L2TP), firewall/colas propias por netlink y una API REST
> completa son los siguientes bloques. La
> tabla exacta está en
> [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

Probado en **QEMU Malta, MIPS big-endian** con el kernel Linux 5.6.3 que ya usa
el proyecto del ED500, los binarios de las otras seis arquitecturas en
emulación de usuario (`qemu-user`) y la ISO instalador x86_64 en QEMU (BIOS y
UEFI con OVMF, instalación en disco virtual y persistencia tras reinicio). El
ED500 físico no se toca en esta fase.

## Multiplataforma y multiarquitectura

```bash
sh scripts/build-arch.sh              # 7 binarios + 7 paquetes .rw
python3 tests/arch_selftest.py        # 48 comprobaciones con qemu-user (binarios de test)
routerwr --service                    # router completo como servicio (root)
routerwr --service --web-port 8080 --web-bind 127.0.0.1
sudo sh scripts/install.sh            # /usr/sbin/routerwr + unidad systemd/OpenRC
sudo sh scripts/install.sh --from dist --uninstall

sh scripts/mkimage-x86.sh             # out/routerwr-x86_64.iso (instalador BIOS + UEFI)
python3 tests/image_selftest.py       # instala en disco virtual y valida persistencia (BIOS + UEFI)
```

- `--service` arranca firewall, interfaces (incluidos los dispositivos
  WireGuard), rutas, licencia, DHCP, DNS, NTP, scheduler, netwatch, SNMP, web
  (HTTP + HTTPS) y SSH (si está habilitado) sin
  ser PID 1 (systemd, OpenRC, contenedor, VM). Requiere root para tocar la red.
- `--web-port` / `--web-bind` cambian el puerto (80 por defecto) y la dirección
  de escucha de la web. HTTPS escucha en 443 por defecto y SSH en 22 si se
  habilita; se configuran en caliente con `/system web set https-enabled=yes
  https-port=443 redirect-http=no session-timeout=1h` y `/system ssh set
  enabled=yes port=22 password-auth=yes public-key-auth=yes`.
- El auto-actualizador elige el paquete `.rw` de la arquitectura en ejecución
  (`routerwr-arm64.rw`, `routerwr-armhf.rw`, `routerwr-i686.rw`,
  `routerwr-riscv64.rw`, `routerwr-powerpc.rw`, `routerwr-mips.rw`,
  `routerwr-x86_64.rw`). La release publica solo los paquetes `.rw` (los
  binarios crudos se siguen generando en `out/` para las pruebas).
- La release incluye `routerwr-x86_64.iso`, un **instalador**: arranca directo
  en un instalador BusyBox (una entrada GRUB `RouterWR Installer`, sin menú),
  pide el disco destino, confirma el borrado, escribe MBR + GRUB BIOS, crea una
  partición FAT32 (`ROUTERWR`) y copia kernel `virt` de Alpine v3.25, initramfs
  del sistema, RouterWR, `BOOTX64.EFI` y GRUB. El sistema instalado arranca de
  disco en BIOS y UEFI con identidad `RouterWR`, cliente DHCP en `ether1` y
  **persistencia real** de configuración, usuarios y logs en el disco (montado
  en `/persist` con bind-mount de `/etc`, `/var/log` y `/routerwr`).
- `docs/PORTING.md` describe los binarios, el modo servicio y cómo añadir
  perfiles de placa para hardware propio.

Cada release publica: los 7 paquetes de actualización `routerwr-<arch>.rw`, la
ISO instalador `routerwr-x86_64.iso`, `SHA256SUMS` (con el SHA-256 de todos
ellos) y la firma RSA-2048 `SHA256SUMS.sig`.

## Lo que ya funciona

- Arranque como `init` de Linux (PID 1) en MIPS big-endian o como servicio
  (`--service`) en cualquier Linux (x86_64, ARM64, ARMhf, i686, RISC-V,
  PowerPC, MIPS).
- Login por consola y web: usuario `admin`, contraseña vacía en el primer
  arranque; un usuario vacío se rechaza (no se interpreta como `admin`).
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
- `/ipv6`: IPv6 dual-stack real con `/ipv6 address`, `/ipv6 route`,
  `/ipv6 neighbor` (lectura de la tabla NDP del kernel), `/ipv6 firewall
  filter` y `/ipv6 firewall nat` (NAT66: masquerade/src-nat/dst-nat con
  `ip6tables` si el host lo tiene, degradando con aviso si no). Direcciones y
  rutas IPv6 se aplican al kernel por netlink `AF_INET6` con reconciliación
  sin estado (quitar o deshabilitar una entrada la retira del kernel),
  forwarding IPv6 activo mientras hay IPv6 configurado, `print detail`/`print
  where`/`export`/`import`/`move` y páginas web IPv6
  (Addresses/Routes/Neighbors/Firewall con pestañas Filter/NAT).
- **IPv6 fase 2**: `ping` detecta direcciones IPv6 (`::1`, globales) por CLI
  y web; `/ipv6 route check-gateway=ping` sondea el gateway IPv6 y retira la
  ruta tras dos fallos; `/ipv6 nd` envía Router Advertisements reales
  (SLAAC: prefijo, MTU, prefijo on-link/autónomo, flags M/O, preferencia); e
  `/ipv6 dhcp-client` obtiene dirección (IA_NA) y prefijo delegado (IA_PD)
  por DHCPv6 real (UDP 546/547, DUID-LL, Rapid Commit, DNS), los instala en
  el kernel como direcciones dinámicas y los retira al deshabilitar o borrar
  el cliente. Páginas web IP → IPv6 ND e IPv6 DHCP Client.
- **IPv6 fase 3**: `/ipv6 nd` acepta `dns-server` (RDNSS, opción 25) y
  `dns-domain` (DNSSL, opción 31) que se envían en las Router Advertisements
  reales; `/ipv6 dhcp-server` sirve DHCPv6 stateful (IA_NA, Rapid Commit, DNS,
  FQDN, T1/T2, Release/Decline/Confirm/Renew/Rebind) y stateless
  (Information-Request) sobre UDP 547 con hasta 128 leases persistidos en
  `etc/routerwr-dhcp6-leases.state` (sobreviven a un reinicio; las líneas
  corruptas o caducadas se ignoran al cargar) y `/ipv6 dhcp-server lease print`;
  páginas web IP → IPv6 DHCP Server
  (DHCP Server/Leases) y campos DNS en IPv6 ND.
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
  Los leases dinámicos se guardan en `routerwr.conf` con `expires=<epoch>` y se
  restauran al arrancar (sobreviven a un reinicio mientras no caduquen).
  Los leases añadidos a mano (`/ip dhcp-server lease add address=... mac-address=...`)
  son reservas estáticas que no caducan y se entregan siempre, aunque la
  dirección quede fuera del pool; con `expires=<unix>` se comportan como lease
  dinámico.
- **Persistencia del estado dinámico**: los leases DHCPv6 se escriben
  atómicamente en `etc/routerwr-dhcp6-leases.state` en cada alta/renovación/
  liberación/limpieza y se restauran al arrancar (una línea corrupta o caducada
  se ignora); la caché DNS se vuelca tras un segundo sin consultas en
  `etc/routerwr-dns-cache.state` y se recarga al arrancar, de modo que los
  nombres ya resueltos siguen respondiendo aunque el upstream no esté
  disponible (los ficheros viven junto a la configuración, en `/etc` del
  sistema instalado o `/flash/rw/routerwr` en el ED500).
- `/ip dhcp-server network`: red por subred con gateway, DNS, dominio y servidor
  NTP; el servidor DHCP elige la red más específica habilitada y entrega las
  opciones 6 (varios DNS), 15 (dominio) y 42 (NTP).
- `/ip dhcp-server option`: opciones DHCP personalizadas (`name`, `code` 1..254,
  `value` texto o `0x` hex, `comment`, `disabled`). `/ip dhcp-server option sets`
  agrupa opciones por nombre (`options=a,b,c`); `/ip dhcp-server` y
  `/ip dhcp-server network` las referencian con `dhcp-option-set=`. El servidor
  envía primero el set del servidor y luego el de la red, omitiendo códigos
  estándar, opciones deshabilitadas y duplicados (máx. 312 bytes). Renombrar
  actualiza las referencias y no se puede borrar una opción o set en uso.
- `/ip dhcp-relay`: relay DHCP real (`name`, `interface` lado cliente,
  `dhcp-server` IPv4, `local-address` opcional, `comment`, `disabled`);
  reenvía cliente→servidor con `giaddr` (`local-address` o IPv4 de la interfaz)
  y `hops+1`, y devuelve la respuesta al cliente (broadcast o unicast según flags
  y `ciaddr`). Requiere la feature `dhcp-server`.
- `print detail` y `print where clave=valor` / `clave~texto` en los menús con
  tabla: interfaces, direcciones, rutas, firewall, NAT, address lists, pools,
  leases, DHCP, DNS estático y usuarios.
- `/ip firewall filter move <n> destination=<m>` y el equivalente en NAT
  reordenan reglas y reaplican el firewall; la web tiene botones de subir/bajar.
- Web con **Tools → Ping**, Traceroute, DNS Lookup y Wake-on-LAN reales,
  **System → Password** para cambiar la contraseña del usuario actual,
  **System → Logging/Scheduler/Backup/SNMP**, **Tools → Netwatch**, tráfico Rx/Tx en vivo por interfaz,
  filtro de Log y Quick Set con la disposición real de WebFig 7.17 (una
  columna, 900 px).
- `/ip dhcp-client`: cliente DHCP real; aplica dirección, máscara, gateway y
  DNS del servidor externo a la interfaz y a la tabla de rutas.
- `/ip pool`: pools nombrados con rango IPv4; el servidor DHCP los acepta con
  `pool=<nombre>` o `address-pool=<nombre>`.
- `/ip dns`: servidor DNS en UDP/TCP 53 **IPv4 e IPv6** con reenvío a upstreams
  IPv4 o IPv6, caché consultable con `/ip dns cache print` y persistida entre
  reinicios en `etc/routerwr-dns-cache.state`, y
  `allow-remote-requests` aplicado (loopback y subredes conectadas siempre;
  el resto recibe REFUSED hasta `=yes`).
- `/ip dns static`: registros **A, AAAA, CNAME, NS, MX, TXT, PTR y SRV** con TTL,
  wildcard `*.` simple y respuesta NODATA para otros tipos; se responden de
  verdad en UDP y TCP IPv4/IPv6 (CNAME contesta a cualquier consulta del nombre,
  ANY devuelve todos los registros, MX usa
  `address="<preferencia> <host>"` y SRV
  `address="<prioridad> <peso> <puerto> <target>"`).
- `/system ntp client`: cliente SNTP real en UDP 123 (servidores IPv4 o IPv6)
  con `enabled`, `servers`, estado `synced/status/server/stratum/last-sync` y
  ajuste del reloj del sistema.
- `/system ntp server`: servidor NTPv4 real en UDP 123 IPv4 e IPv6 con
  `enabled`, `print` (enabled/status/port/stratum/requests); responde a
  peticiones modo 3 con 48 bytes en modo 4, stratum del cliente sincronizado o
  3 con reloj local (`LOCL`) y originate ecoado.
- **WireGuard**: `/interface wireguard add/set/remove/enable/disable/print`
  (`listen-port`, `mtu` 576..9000, `private-key` generada si se omite,
  `comment`; la clave pública se deriva siempre de la privada) y
  `/interface wireguard peers add/set/remove/enable/disable/print` con
  `interface`, `public-key`, `preshared-key`, `allowed-address` (lista CSV de
  CIDR IPv4/IPv6), `endpoint-address`, `endpoint-port`, `persistent-keepalive`,
  `comment` y `disabled`. Implementación propia en C puro (`src/wg.c`):
  Noise_IKpsk2 con X25519, ChaCha20-Poly1305 y BLAKE2s, MAC1/MAC2, timestamps
  TAI64N, anti-replay de 64 bits, rekey a los 120 s, dispositivo TUN real
  (`/dev/net/tun`, MTU 1420), UDP en IPv4 e IPv6 (13231 por defecto),
  keepalive persistente, roaming de endpoint y rutas `allowed-address` en la
  tabla principal (IPv4/IPv6, métrica 0) que se retiran al borrar el peer o la
  interfaz. Hasta 16 interfaces y 32 peers por interfaz. Página web WireGuard
  (pestañas WireGuard/Peers, alta, Enable/Disable/Remove). Handshake y ping
  reales probados contra el WireGuard del kernel Linux y con un peer Python
  independiente.
- **Interfaz web réplica visual de WebFig 7.17** en TCP 80, con login por
  usuarios de RouterWR y sesión por cookie `rw_sid`. Reproduce el shell real de
  WebFig: header de 41 px con `#MenuSwitch`, identidad, tráfico, botones Quick
  Set/Advanced/Terminal y menú general (Show Passwords y Logout); sidebar de
  140 px con `#nav-menu`; `#page.grid`; Quick Set y Terminal ocultando la
  sidebar. Las pantallas usan las clases y el DOM de WebFig: `.wndw`,
  `.wndw--titlebar`, `.wndw--tools`, `.table`, `.form--item-width`, `.acc`,
  `.f-item`, `.form--confirm`, `.toolbar`, `.terminal`. La hoja de estilos e
  iconos vienen de WebFig 7.17 capturados de CHR; la tipografía es **Inter
  variable** (OFL, subconjunto latino) incrustada en `app.css` como `woff2`
  base64, así que la interfaz no depende de fuentes del sistema ni de Internet
  y los acentos y símbolos se ven igual en cualquier equipo. El logo, la página
  de login, el HTML, el JavaScript, la API y la lógica son propios de RouterWR:
  login rediseñado (fondo oscuro con rejilla, tarjeta blanca, marca SVG propia
  con la "R" de rutas, botón de mostrar/ocultar contraseña y pie con
  "Offline licensing · Free updates"), marca RouterWR en cabecera
  (`#logo`) y `/export`. Endurecimiento web:
  cabeceras `X-Frame-Options: DENY`, CSP, `Referrer-Policy: no-referrer`,
  `Permissions-Policy` y `nosniff`; POST de otro origen rechazado con 403;
  bloqueo de 60 s tras 5 fallos de login (HTTP 429); usuarios `group=read`
  solo lectura (no pueden ejecutar comandos); aviso visible y en log si una
  cuenta `full` no tiene contraseña. Las contraseñas usan sal `p2` de 48 bits
  y 2000 rondas SHA-256 (los hashes antiguos siguen verificando). La interfaz
  muestra **solo lo que RouterWR tiene y usa**, sin menús ni pestañas inventadas:
  Quick Set, Search, Interfaces (Interface/Ethernet/VLAN), Bridge
  (Bridge/Ports), WireGuard (WireGuard/Peers), IP (ARP, Addresses, DHCP Client, DHCP Server con
  DHCP/Networks/Option/Option Sets/Relay/Leases, DNS con Settings/Static/Cache, Firewall con Filter
  Rules/NAT/Address Lists, Pool, Routes), System (Backup, Export, Identity,
  License, Logging con Rules/Actions, NTP Client, NTP Server, Password, Resources,
  Scheduler, SNMP, Update, Users), Log, Tools → Ping, Traceroute, DNS Lookup,
  Wake-on-LAN, Netwatch y Terminal.
- **API HTTP mínima**: `/api/state`, `/api/exec`, `/api/export`, `/login` y
  `/logout`. La misma sesión web protege la API. `/api/state` incluye user,
  resources, logs, arp, users, nat, addrLists, bridgePorts, dnsCache, pools,
  dnsStatic, dhcpNetworks, dhcpOptions, dhcpOptionSets, dhcpRelays, ntp, logging, scheduler, backups, snmp,
  netwatch, wgIfs y wgPeers, además de
  interfaces con tráfico, velocidad, dúplex y
  estado. `/api/exec`
  devuelve `ok` y `output` con lo que imprime la consola.
- **Terminal web real**: ejecuta comandos de RouterWR y muestra la salida en la
  propia página, con historial con flechas; los errores salen en rojo.
- `/ip arp`: tabla ARP real del kernel, en modo lectura.
- `/system license`: `print` (estado, id, titular, nivel, `access`,
  `effective-level`, features efectivas, hardware licenciado, `software-id`,
  `trial-remaining` y caducidad), `import key=...|file=...|<posición>` y
  `remove`. No existe revocación: una licencia firmada válida para este equipo
  sigue siendo válida hasta su caducidad.
  La clave se guarda en `routerwr.lic` junto a la configuración; una clave
  inválida conserva el archivo pero no concede ninguna feature. Sin licencia hay
  24 h de prueba completa y después el router queda bloqueado.
- `/system package update`: `print`, `print detail`, `check-for-updates` e
  `install`. Consulta el último release de GitHub, descarga el paquete `.rw`
  de la arquitectura y `SHA256SUMS` con `wget`, verifica el SHA-256 del paquete
  contra el manifiesto firmado, valida la cabecera `RWRW1` (asset, versión,
  arquitectura, tamaño y SHA-256 del payload) y deja el paquete en staging
  (`upgrade/routerwr-<versión>.rw`, `staged-status: installed`). En el
  siguiente arranque se reverifica el manifiesto, el hash y la identidad,
  se extrae el binario y se aplica al destino (`staged-status: active`). Las
  actualizaciones son **gratis para todo el mundo**: `check-for-updates` e
  `install` no dependen de la licencia (funcionan sin licencia, con licencia
  caducada o en router bloqueado).
- `/system identity`, `resource`, `clock`, `routerboard`.
- `/system logging`: reglas `topics` → `action` con prefijo, `comment` y
  `disabled`; acciones `memory`, `disk` y `remote` (syslog UDP RFC 3164 con
  `remote-address=IP[:puerto]` y `syslog-facility=kern|user|daemon|local0..local7`);
  rotación del fichero a `.old` al pasar de 256 KiB. `add`, `set`, `remove`,
  `enable`, `disable`, `print`, `print detail`, `print where`, `export` e
  `import`; acciones y reglas tienen páginas propias en System → Logging.
- `/system backup`: `save name=...` escribe `routerwr-<name>.conf` junto a la
  configuración, `load name=...` restaura la configuración en caliente
  (direcciones, bridges, VLANs, firewall, rutas y servicios), `remove` y
  `print` con tamaño y fecha; página System → Backup con `Restore` por fila.
- `/system scheduler`: tareas con intervalo compuesto (`1m30s`, `1d2h`, `w`) y
  `on-event` ejecutado en segundo plano cada segundo, con `runs`, `last-run` y
  `next-run`; `add`, `set`, `remove`, `enable`, `disable`, `print`, `export` e
  `import`, y página System → Scheduler.
- `/tool traceroute`, `/tool dns-lookup` y `/tool wol`, con páginas propias en
  Tools.
- `/tool netwatch`: monitorización de hosts con ping ICMP periódico
  (`interval` compuesto, 1s..1d, 30s por defecto), estado `up`/`down`/`unknown`,
  contadores `checks`/`up`/`down`, `since`, `last-check`, `up-script` y
  `down-script` ejecutados al cambiar de estado (en segundo plano, vía
  `cli_exec_line_quiet`), logs en el topic `netwatch`, `add`, `set`, `remove`,
  `enable`, `disable`, `print detail`, `export`/`import`; página Tools → Netwatch.
- `/snmp`: agente SNMPv2c de solo lectura por UDP (desactivado por defecto,
  puerto 161, comunidad `public`, `contact`, `location`); responde GET,
  GETNEXT y GETBULK sobre MIB-II básica (`system`: sysDescr, sysObjectID,
  sysUpTime, sysContact, sysName, sysLocation, sysServices; e `interfaces`:
  ifIndex, ifDescr, ifType, ifMtu, ifSpeed, ifPhysAddress, ifAdminStatus,
  ifOperStatus, ifInOctets, ifOutOctets) con contadores reales, ignora
  comunidades incorrectas y rechaza SET con `notWritable`; página System → SNMP.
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

Para las demás arquitecturas (ARM64, ARMhf, i686, RISC-V, PowerPC) y el modo
servicio:

```bash
sh scripts/build-arch.sh                  # todas las toolchains disponibles
RW_NO_INITRAMFS=1 sh scripts/build-arch.sh
python3 tests/arch_selftest.py            # ejecuta cada binario con qemu-user
./out/routerwr-x86_64 --service --web-port 8080 --web-bind 127.0.0.1
```

Para construir la ISO instalador x86_64 y probarla en QEMU (BIOS y, si hay
OVMF, UEFI):

```bash
sudo apt-get install -y busybox-static xorriso grub-pc-bin grub-efi-amd64-bin mtools kmod squashfs-tools ovmf qemu-system-x86
sh scripts/mkimage-x86.sh                 # out/routerwr-x86_64.iso
qemu-img create -f qcow2 disk.qcow2 512M
qemu-system-x86_64 -m 512 -cdrom out/routerwr-x86_64.iso \
  -drive file=disk.qcow2,if=virtio,format=qcow2
qemu-system-x86_64 -m 512 -drive file=disk.qcow2,if=virtio,format=qcow2 \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:8080-:80
python3 tests/image_selftest.py           # 14 checks BIOS + 14 checks UEFI
```

El instalador arranca directo (una sola entrada GRUB, sin menú de consola),
lista los discos de 64 MiB o más y pide el destino; al confirmar crea una
partición FAT32 `ROUTERWR` con MBR + GRUB BIOS y copia el kernel, el initramfs
del sistema, RouterWR y GRUB UEFI, más una configuración inicial con identidad
`RouterWR` y cliente DHCP en `ether1`. El sistema instalado arranca de disco
(BIOS o UEFI) con GRUB sin menú, monta la partición en `/persist` y conserva
configuración, usuarios y logs entre reinicios; la web queda en TCP 80
(usuario `admin`, contraseña vacía en el primer arranque). La imagen descarga
el kernel, el initramfs y `modloop` `virt` de Alpine `v3.25` la primera vez y
los cachea en `out/image-cache/`; se puede fijar otra rama con
`RW_ALPINE_RELEASE`. El instalador puede teclearse por consola VGA o por la
consola serie.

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
`out/qemu-multiwan-demo.log`. Resultado actual: **309 PASS, 0 FAIL**
(v0.32.0, 2027-01-01), incluyendo actualizaciones `.rw` firmadas y rechazo de
paquetes manipulados o con identidad incorrecta, login web/consola con usuario
vacío rechazado (sin prefill `admin`), `connection-state` en
filtros, reserva DHCP estática entregada a un cliente real fuera del pool,
registros DNS estáticos A/AAAA/CNAME/NS/MX/TXT/PTR/SRV,
`allow-remote-requests` y upstreams DNS IPv6, servidor NTP
(`/system ntp server`) por la API web, opciones DHCP, option sets y relay por
la API web, alta/baja IPv6 (dirección, ruta, regla de firewall, `/ipv6 nd`,
`/ipv6 dhcp-client`, NAT66 y `/ipv6 dhcp-server`), cabeceras de seguridad, POST
cross-origin rechazado, usuario `read` sin permiso de ejecución y bloqueo del
login tras fallos. Registro: `out/qemu-demo-run.log`.
Las pruebas de host incluyen `tests/test_host.py` (**435 PASS**, con
`.rw`/staging/extracción y rechazo de paquetes corruptos),
`tests/image_selftest.py` (**28 PASS**: 14 checks BIOS + 14 UEFI con OVMF —
instalación en disco virtual, arranque de disco, DHCP, cambio de identidad y
contraseña, `/system reboot` y persistencia verificada, además de rechazo de
la contraseña vacía antigua), `tests/arch_selftest.py` (48 checks con `qemu-user`),
`tests/ipv6_selftest.py` (68 checks en `unshare -n`, red IPv6 real por
netlink), `tests/ipv6_phase2_selftest.py` (136 checks en `unshare -n`: ping
IPv6, RA real capturado con RDNSS/DNSSL, DHCPv6 cliente y servidor con leases
persistentes entre reinicios, `check-gateway=ping` y NAT66), `tests/dns_selftest.py`
(68 checks: DNS IPv4/IPv6 UDP/TCP, PTR/SRV, upstream IPv6, caché persistente
tras reinicio con el upstream caído, `allow-remote-requests` con cliente en
otro netns y servidor NTPv4), `tests/dhcp_selftest.py` (69 checks en
`unshare -n`: opciones personalizadas, option sets, emisión en Offer/Ack,
relay cliente→servidor y vuelta, lease DHCPv4 persistente entre reinicios,
web) y `tests/tls_ssh_selftest.py`
(**61 PASS**: HTTPS TLS 1.3 con certificado propio, huella, login y cookie
HTTPS, redirect 308, TTL de sesión, regeneración de certificado y HTTPS
on/off en caliente; SSH con host key persistente, `ssh-keyscan`, login OpenSSH
con claves ed25519/ecdsa/rsa, public-key-auth on/off, clave deshabilitada,
rekey `RekeyLimit=512` en exec y shell, SSH on/off en caliente, paramiko
password y grupo `read`, logs), `tests/wg_selftest.py` (**56 PASS** en
`unshare -n`: CLI/export/import, KATs de cripto, TUN y UDP reales, handshake
iniciado por RouterWR con PSK contra el WireGuard del kernel y ping 0 % loss,
handshake iniciado por el kernel con roaming y ping, peer Python con PSK y
keepalive 1 s con eco ICMP cifrado por el TUN, contadores, negativos MAC1/clave
desconocida/timestamp repetido, `print detail`/peers/export en vivo, borrado de
peer retira la ruta, disable/enable/remove de la interfaz) y la UI WireGuard con
Chrome headless (**14 PASS**, sin errores de consola).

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

Usuario inicial `admin`, contraseña vacía (el mismo usuario de la consola; un
usuario vacío no se rellena ni se acepta). La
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
  importar clave y quitar), NTP Client (Enabled, Servers, Status, Synced, Synced Server,
  Synced Stratum, Last Sync), NTP Server (Enabled, Status, Port, Stratum,
  Requests Served, Time Source), Password (New/Confirm), Resources (uptime,
  memoria, CPU, disco, arquitectura, placa, versión), SSH (Enabled, Port,
  Password Authentication, Public Key Authentication, Status, Host Key y
  Authorized Keys con New / Enable / Disable / Remove), Web (HTTPS Enabled,
  HTTPS Port, Redirect HTTP to HTTPS, Session Timeout, HTTP Port, HTTPS
  Status, certificado con Subject/Serial/Not Before/Not After/Key/Fingerprint
  SHA-256 y botón Regenerate) y Update (versión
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
- [System → Web](docs/screenshots/12-system-web.png)
- [System → SSH](docs/screenshots/13-system-ssh.png)
- [WireGuard: interfaces](docs/screenshots/14-wireguard.png)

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
  licencia caducada).

Sin licencia: el router arranca con **24 h de prueba completa** (todas las
features, como `pro`), guardadas en `routerwr.trial`. Pasadas las 24 h queda
`access: locked`: `ip_forward` a 0, todas las features a 0, firewall/NAT se
vacían, DHCP/DNS dejan de responder y `check-gateway` se ignora. CLI y web
siguen accesibles para importar una licencia.

Endurecimiento de licencias:

- La licencia se reverifica desde disco en cada acción privilegiada y un hilo
  (`license_monitor_thread`) recarga y reaplica el enforcement cada 2 s, así que
  un cambio de licencia se nota en caliente.
- Anti-rollback de reloj: `routerwr.seen` guarda el último instante visto y la
  caducidad y el trial nunca se evalúan con un reloj anterior (margen 300 s).
- En builds `RW_RELEASE=1` no existen overrides de entorno (`ROUTERWR_HWID`,
  `ROUTERWR_ROOT`, URL/asset/target de update, `rw.update_url=`,
  `ROUTERWR_TRIAL_START`, `rw.trial_start=`).

```bash
# Firmar una licencia con la clave de test (solo builds locales/QEMU)
python3 tools/license.py sign --key tests/keys/test-key.json \
    --holder "Test" --hw 0123456789abcdef --level pro --expires 0
# --level free|basic|pro; --id es opcional (RW-YYYYMMDD-XXXXXX);
# --hw acepta 0123-4567-89ab-cdef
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
reemplazar el ejecutable. Un release sin `.sig` o con firma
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
| `src/license.c` | Licencias, hardware-id, trial/bloqueo, anti-rollback de reloj y persistencia. |
| `src/update.c` | Check/install/apply de actualizaciones, manifiesto firmado y SHA-256. |
| `src/net.c` | Interfaces, bridge, VLAN, IP, rutas, vecinos, ping y módulos. |
| `src/config.c` | Modelo, replay, guardado, export y backend de firewall. |
| `src/services.c` | Hilos DHCP servidor, DHCP cliente, DNS UDP/TCP y caché. |
| `src/wg.c` | WireGuard: Noise_IKpsk2, TUN, UDP, peers, rutas y timers. |
| `src/web.c` | Servidor HTTP, sesiones, login, API y recursos embebidos. |
| `web/` | HTML/JS propios sobre la capa visual real de WebFig 7.17 (CSS, fuentes e iconos de referencia; logo y título RouterWR). |
| `src/cli.c` | Menús, parser, consola, login e historial. |
| `src/commands.c` | Comandos y tablas de `print`. |
| `scripts/mkweb.py` | Genera `src/web_assets.c` y `src/web_assets.h` desde `web/`. |
| `scripts/build.sh` | Build host + MIPS + initramfs de router y cliente. |
| `scripts/build-arch.sh` | Build estático para todas las arquitecturas disponibles (x86_64, mips, arm64, armhf, i686, riscv64, powerpc). |
| `scripts/install.sh` | Instala el binario de la arquitectura en ejecución como servicio (systemd/OpenRC). |
| `scripts/routerwr.service` | Unidad systemd de referencia para `--service`. |
| `tests/arch_selftest.py` | Ejecuta cada binario multiarquitectura con `qemu-user` (48 checks con binarios de test; con binarios release omite read-back de config y update ficticio). |
| `tests/ipv6_selftest.py` | IPv6 dual-stack real en `unshare -n`: netlink, NDP, `--service`, API web e `ip6tables` si existe. |
| `tests/ipv6_phase2_selftest.py` | IPv6 fases 2 y 3 en `unshare -n`: ping IPv6, RA real (AF_PACKET) con RDNSS/DNSSL, DHCPv6 cliente y servidor (stateful/stateless, leases), `check-gateway=ping` IPv6, NAT66 y API web. |
| `tests/dns_selftest.py` | DNS real en `unshare -n` sobre UDP/TCP 53 IPv4/IPv6: PTR/SRV, upstream IPv6, `allow-remote-requests` con cliente en otro netns y servidor NTPv4. |
| `tests/wg_selftest.py` | WireGuard real en `unshare -n`: CLI, TUN/UDP, handshake con el kernel Linux y peer Python, rutas, negativos y web. |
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
