# Compatibilidad con RouterOS

RouterWR copia **la forma de trabajar**: consola por menús, comandos
`print/add/set/remove`, argumentos `clave=valor`, `[find ...]`, `export` e
`import`. No es un clon binario ni contiene código de MikroTik.

## Implementado

| Área | Comandos | Estado |
|---|---|---|
| Consola | navegación, `?`, `help`, historial, login | Funciona |
| Sistema | `/system identity`, `resource`, `clock`, `routerboard` | Funciona |
| Logging | `/system logging add/set/remove/enable/disable/print`, `/system logging action ...`, `/log print` | Funciona: reglas `topics` → `action` (con prefijo, `all`/`info`/`warning`/`error`/nombre de topic); acciones `memory`, `disk` y `remote` (syslog UDP RFC 3164, `remote-address=IP[:puerto]`, `syslog-facility=kern/user/daemon/local0..local7`), `print detail`/`where`, `export`/`import` y rotación del fichero a `.old` al pasar de 256 KiB. Sin reglas configuradas escribe en memoria y disco como antes |
| Licencia | `/system license print`, `import key=...|file=...|<posición>`, `remove` | Funciona: clave `RW1.<payload>.<firma>` RSA-2048 SHA-256 ligada al hardware-id, caducidad, niveles `free`/`basic`/`pro` con features aplicadas por el backend (`dhcp-server,dns-server,firewall,nat,bridge,vlan,multiwan`), trial de 24 h sin licencia y bloqueo después; persiste en `routerwr.lic` |
| Actualizaciones | `/system package update print`, `check-for-updates`, `install` | Funciona (v0.29.0): release de GitHub (solo `.rw` + ISO + `SHA256SUMS` + firma), paquete `.rw` por arquitectura (`RWRW1` + asset/version/arch/size/sha256 + binario), verificación SHA-256 del paquete contra `SHA256SUMS` firmado, validación de cabecera/identidad/payload, staging en `upgrade/routerwr-<ver>.rw` y extracción+aplicación en el arranque (también sobre `/routerwr` en un sistema x86_64 instalado); gratis para todo el mundo (no depende de la licencia) |
| Sistema | `reboot`, `shutdown`, `reset-configuration` | Funciona como PID 1 |
| Web (HTTPS/TLS) | `/system web print`, `set https-enabled= https-port= redirect-http= session-timeout=`, `/system web certificate print/add` | Funciona (v0.30.0): TLS 1.3 propio en C puro (`TLS_AES_128_GCM_SHA256`, X25519 con HelloRetryRequest, certificado autofirmado ECDSA P-256 generado al arrancar en `etc/routerwr-tls.crt`/`.key` 0600), HTTPS activo por defecto en 443 y HTTP en 80 con redirect 308 opcional, TTL de sesión configurable (`never`, `5m`…`7d`, evaluado en cada petición), regeneración y on/off en caliente; UI System → Web con datos y huella SHA-256 del certificado |
| SSH | `/system ssh print`, `set enabled= port= password-auth= public-key-auth=`, `/system ssh key add/set/remove/print/enable/disable` | Funciona (v0.30.0): servidor SSH-2 propio (`SSH-2.0-RouterWR_<ver>`), KEX `curve25519-sha256` y `curve25519-sha256@libssh.org`, host key ECDSA P-256 persistente (`etc/routerwr-ssh-host.key`, 0600), `aes128-ctr` + `hmac-sha2-256`, auth `password` (usuarios RouterWR, deshabilitados rechazados) y `publickey` (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa` con firma `rsa-sha2-256`), canal `session` con shell del CLI (terminal ANSI/VT100, pegar `RW1.` importa la licencia) y `exec` capturado, rekey por KEXINIT, 8 intentos y 8 conexiones máx., grupo `read` sin `exec` pero con shell; deshabilitado por defecto (puerto 22); UI System → SSH |
| Plataforma | `scripts/build-arch.sh`, `--service`, `--web-port`, `--web-bind`, `scripts/install.sh` | Funciona (v0.28.0): estáticos para x86_64, MIPS BE, ARM64, ARMhf, i686, RISC-V y PowerPC, cada uno con su paquete `.rw`; modo servicio en systemd/OpenRC/contenedor/VM y web en puerto y dirección configurables |
| Imagen instalador x86_64 | `scripts/mkimage-x86.sh`, `out/routerwr-x86_64.iso`, `tests/image_selftest.py` | Funciona (v0.29.0): ISO instalador en BIOS y UEFI con kernel Alpine v3.25 `virt` y módulos (red, almacenamiento, HID, TUN), BusyBox estático y GRUB; arranca directo en el instalador (pide disco, confirma borrado, escribe MBR + GRUB BIOS, partición FAT32 `ROUTERWR` con kernel, initramfs del sistema, RouterWR, `BOOTX64.EFI` y `grub.cfg`); el sistema instalado arranca de disco con identidad `RouterWR`, DHCP cliente en `ether1` y **persistencia** de configuración, usuarios y logs en `/persist` (bind-mount de `/etc`, `/var/log`, `/routerwr`); probado en QEMU BIOS/UEFI: instalación, login web, `/api/state`, lease DHCP, CLI, `/system reboot`, cambio de contraseña/identidad persistente y rechazo de la contraseña vacía antigua (28 PASS) |
| Copias | `/system backup save/load/remove/print` | Funciona: `routerwr-<name>.conf` junto a la configuración; `load` restaura en caliente (reconcilia direcciones, bridges, VLANs, firewall, rutas y servicios) y guarda el resultado |
| Config | `export`, `import`, guardado atómico | Funciona |
| Usuarios | `add`, `set`, `remove`, `enable`, `disable`, `print` | Funciona |
| Interfaces | `print`, `set`, `enable`, `disable`, `monitor` | Funciona |
| Ethernet | `print`, `set`, `monitor` | Funciona |
| Bridge | `add`, `remove`, `print` | Funciona |
| Bridge port | `add`, `remove`, `print`, `enable`, `disable` | Funciona |
| VLAN | `add`, `remove`, `print` | Funciona |
| WireGuard | `/interface wireguard print`, `print detail`, `add`, `set`, `remove`, `enable`, `disable`; `/interface wireguard peers ...` | Funciona (v0.32.0): implementación propia en C puro (`src/wg.c`: Noise_IKpsk2 con X25519/ChaCha20-Poly1305/BLAKE2s, MAC1/MAC2, TAI64N, anti-replay 64 bits, rekey 120 s, reject 180 s), dispositivo TUN real (`/dev/net/tun`, MTU 1420), UDP IPv4/IPv6 en `listen-port` (13231 por defecto), `private-key` (generada si se omite) y `public-key` derivada, peers con `public-key`, `preshared-key`, `allowed-address` (CSV IPv4/IPv6), `endpoint-address`/`endpoint-port`, `persistent-keepalive`, roaming de endpoint y contadores; rutas `allowed-address` en la tabla principal que se retiran al borrar el peer/interfaz; CLI con `[find name=...]`/`[find interface=...]`/`[find public-key=...]`, `export`/`import`, `/api/state` (`wgIfs`/`wgPeers`) y página web WireGuard (pestañas WireGuard/Peers, alta, Enable/Disable/Remove); sin gate de licencia |
| IPv4 | `/ip address add/remove/set/print` | Funciona (varias por interfaz) |
| Rutas | `/ip route add/set/remove/enable/disable/print/export` | Funciona: IPv4 reales en la tabla principal del kernel con `dst-address`, `gateway`, `interface`, `distance` (métrica), `check-gateway=ping`, `blackhole`, `comment` y `disabled`; `print detail`/`print where`, rutas conectadas y dinámicas DHCP, reconciliación sin rutas huérfanas y multi-WAN con failover/retorno automático |
| IPv6 | `/ipv6 address`, `/ipv6 route`, `/ipv6 neighbor`, `/ipv6 nd`, `/ipv6 dhcp-client`, `/ipv6 dhcp-server`, `/ipv6 firewall filter`, `/ipv6 firewall nat` | Funciona (v0.25.0): dual-stack real; direcciones y rutas IPv6 aplicadas en el kernel por netlink `AF_INET6` y reconciliadas sin estado (quitar/deshabilitar una entrada la retira del kernel), `forwarding` IPv6 activado mientras hay IPv6 configurado, vecinos NDP leídos en vivo (`print`), `check-gateway=ping` IPv6 con sondeo ICMPv6 real y retirada tras 2 fallos (feature `multiwan`), `ping` IPv6 desde CLI y web, `print detail`/`print where`/`export`/`import`/`move` |
| IPv6 ND / RA (SLAAC) | `/ipv6 nd add/set/remove/enable/disable/print/print detail/export` | Funciona (v0.25.0): Router Advertisements ICMPv6 134 reales por interfaz con `prefix` (PIO `/64`, on-link, autónomo, vidas útil/preferida), `ra-interval`, `ra-lifetime`, `hop-limit`, `mtu`, `managed-address-configuration`, `other-configuration`, `reachable-time`, `retransmit-time`, `ra-preference=low/medium/high`, `dns-server` (hasta 3 resolvers IPv6, RDNSS opción 25), `dns-domain` (lista de búsqueda, DNSSL opción 31), `comment` y `disabled`; SLLA con la MAC de la interfaz; si `prefix` está vacío anuncia el `/64` delegado por `/ipv6 dhcp-client` en esa interfaz; hilo propio que respeta el intervalo; RDNSS/DNSSL con vida de 3 intervalos (máx 7200 s) |
| IPv6 DHCPv6 servidor | `/ipv6 dhcp-server add/set/remove/enable/disable/print/print detail/print where/export`, `/ipv6 dhcp-server lease print/print detail/print where` | Funciona (v0.25.0): servidor UDP 547 por interfaz (un servidor por interfaz, DUID-LL), `prefix` `/64`, `range` dentro del prefijo, `dns-server` (opción 23), `lease-time` (1d), `preferred-lifetime` (12h), `rapid-commit`, `stateless`, `comment` y `disabled`; atiende Solicit/Request/Renew/Rebind/Confirm/Release/Decline/Information-Request con IA_NA + IAADDR, T1=lease/2, T2=4·lease/5, estados Success/NoAddrsAvail/NoBinding/NotOnLink, Rapid Commit, FQDN (opción 39) y hasta 128 leases persistidos en `etc/routerwr-dhcp6-leases.state` (v0.31.0; sobreviven a un reinicio, con limpieza de caducados y de líneas inválidas al cargar); en modo `stateless` solo responde Information-Request (IA_NA → NoAddrsAvail); el servicio requiere la feature licenciada `dhcp-server` |
| IPv6 DHCPv6 cliente | `/ipv6 dhcp-client add/set/remove/enable/disable/print/print detail/export` | Funciona (v0.24.0): cliente DHCPv6 real sobre UDP 546/547 con DUID-LL, `request=address`/`prefix`/`address,prefix`, IA_NA e IA_PD, Rapid Commit, Solicit/Advertise/Request/Reply, `prefix-interface`; instala la dirección `/128` y el `/64` del prefijo delegado como direcciones dinámicas del kernel, DNS de la opción 23 y caducidad; deshabilitar o borrar retira las direcciones; estado visible en `print` y en la web |
| IPv6 firewall | `/ipv6 firewall filter add/set/remove/enable/disable/print/move/export` | Funciona (v0.23.0): `chain=input/forward/output`, `action=accept/drop/reject/…`, `src-address`/`dst-address` IPv6/CIDR, `protocol=tcp/udp/icmpv6`, `dst-port` (tcp/udp), `in-interface`/`out-interface`, `connection-state`, `comment` y `disabled`; aplica con `ip6tables` (binario multi-call `iptables`/`ip6tables`) y degrada con aviso si el host no tiene backend legacy |
| IPv6 NAT (NAT66) | `/ipv6 firewall nat add/set/remove/enable/disable/print/move/export` | Funciona (v0.24.0): `chain=dstnat/srcnat`, `action=masquerade/src-nat/dst-nat` (dst-nat exige `to-addresses`; `to-ports` no soportado en IPv6), `src-address`/`dst-address` IPv6/CIDR, `protocol`, `dst-port`, `in-interface`/`out-interface`, `to-addresses`, `comment` y `disabled`; aplica en la tabla `nat` de `ip6tables` (dstnat → PREROUTING, srcnat → POSTROUTING) con features `firewall` y `nat`; sin backend legacy o sin tabla `nat` avisa una vez y conserva las reglas guardadas |
| Firewall | `/ip firewall filter` | Guarda, exporta, filtra con `iptables` (incluye `src-address-list`/`dst-address-list` y `connection-state=new,established,related,invalid,untracked` vía `-m state --state`) y reordena con `move` |
| Address Lists | `/ip firewall address-list add/set/remove/enable/disable/print` | Funciona; direcciones IPv4/CIDR, comentario, exportación y aplicación real en filtros |
| NAT | `/ip firewall nat add/set/remove/enable/disable/print/move/export` | Funciona: masquerade, src-nat y dst-nat con port forwarding (`to-ports`), direcciones, address lists, protocolo, puerto e interfaces; backend `iptables` real con módulos NAT del kernel cargados al arrancar |
| Diagnóstico | `/ping` | Funciona: ICMP real (IPv4) e ICMPv6 real cuando la dirección contiene `:` (`::1`, globales); Tools → Ping y `/api/exec` usan la misma detección |
| Herramientas | `/tool traceroute`, `/tool dns-lookup`, `/tool wol` | Funciona: traceroute UDP+ICMP por saltos (errores ICMP leídos por `IP_RECVERR`, no requiere root), consultas DNS A/AAAA/CNAME/MX/NS/PTR/SRV/TXT/ANY contra los servidores configurados o `server=IP[:puerto]`, y Wake-on-LAN por interfaz/dirección |
| Scheduler | `/system scheduler add/set/remove/enable/disable/print` | Funciona: intervalo compuesto (`1m30s`, `1d2h`, `w`), `on-event` ejecutado cada segundo por un hilo en segundo plano (log topic `scheduler`, `runs`/`last-run`/`next-run`), `export`/`import` |
| Pools | `/ip pool add/set/remove/enable/disable/print` | Funciona; el servidor DHCP los usa por nombre |
| DHCP servidor | `/ip dhcp-server add/set/remove/enable/disable/print` | Funciona (UDP 67/68 real); `address-pool` y `pool` aceptados, `dhcp-option-set=` |
| Redes DHCP | `/ip dhcp-server network add/set/remove/enable/disable/print` | Funciona; gateway, DNS múltiple, dominio y NTP por subred, `dhcp-option-set=` |
| Opciones DHCP | `/ip dhcp-server option add/set/remove/enable/disable/print` | Funciona (v0.27.0): `name`, `code` 1..254, `value` texto (≤255) o `0x` hex de bytes pares, `comment`, `disabled`; se emiten en Offer/Ack tras las estándar (sin códigos estándar, deshabilitadas ni duplicados, máx. 312 bytes) |
| Option sets DHCP | `/ip dhcp-server option sets add/set/remove/enable/disable/print` | Funciona (v0.27.0): `name`, `options` lista CSV de opciones existentes, `comment`, `disabled`; referenciables desde `/ip dhcp-server` y `/ip dhcp-server network` con `dhcp-option-set=`; renombrar actualiza referencias y no se borra si está en uso |
| Relay DHCP | `/ip dhcp-relay add/set/remove/enable/disable/print` | Funciona (v0.27.0): `name`, `interface` (lado cliente), `dhcp-server` IPv4, `local-address` opcional (si falta, IPv4 de la interfaz), `comment`, `disabled`; reenvía cliente→servidor con `giaddr`/`hops+1` y servidor→cliente (broadcast si flag o `ciaddr` 0, si no unicast); feature `dhcp-server` |
| Leases DHCP | `/ip dhcp-server lease add/remove/print` | Funciona; acepta `mac-address=`. Una lease añadida a mano es una **reserva estática** que no caduca (`expires=0` = nunca, flag `S`, `status="static"`, `expires-after="never"`, se exporta sin `expires=`) y el servidor la entrega siempre, incluso fuera del pool; con `expires=<unix>` explícito se comporta como lease dinámica (`D`/`X`, `bound`/`expired`). Las dinámicas se persisten en `routerwr.conf` con `expires=<epoch>` y sobreviven a un reinicio (v0.31.0) |
| Salida | `print detail`, `print where clave=valor`, `print where clave~texto` | Funciona en menús con tabla; una condición por consulta |
| DHCP cliente | `/ip dhcp-client add/set/remove/enable/disable/print` | Funciona; aplica IP, ruta y DNS |
| DNS | `/ip dns set/print`, `/ip dns cache print` | Funciona (v0.26.0; caché persistente v0.31.0): UDP/TCP 53 en IPv4 e IPv6 (`::` con `IPV6_V6ONLY`), reenvío y caché guardada en `etc/routerwr-dns-cache.state` y restaurada al arrancar, servidores upstream IPv4 o IPv6, `allow-remote-requests` aplicado (loopback y subredes conectadas siempre; resto REFUSED hasta `=yes`) |
| DNS estático | `/ip dns static add/set/remove/enable/disable/print` | Funciona (v0.26.0) en UDP/TCP IPv4 e IPv6; tipos A, AAAA, CNAME, NS, MX, TXT, PTR (nombre inverso → host) y SRV (`address="<prioridad> <peso> <puerto> <target>"`), ANY devuelve todo, wildcard `*.` simple y NODATA si el nombre existe sin ese tipo |
| NTP | `/system ntp client set/print`, `/system ntp server set/print/enable/disable`, `/system clock` | Funciona (v0.26.0): cliente SNTP UDP 123 (servidores IPv4 o IPv6) que fija el reloj y servidor NTPv4 real en UDP 123 IPv4+IPv6 (respuesta modo 4 de 48 bytes, stratum del cliente sincronizado o 3 local con `LOCL`, originate ecoado, contador de peticiones en `/api/state` y web System → NTP Server) |
| ARP | `/ip arp print` | Funciona (tabla del kernel, solo lectura) |
| Gestión web | login, menú, tablas, formularios y terminal en TCP 80 | Funciona; **copia visual exacta de WebFig 7.17** y solo con funciones reales (shell, sidebar reducida a Search/Interfaces/Bridge/IP/System/Log/Tools, login real, Quick Set 900 px, tablas `.wndw`/`.table`, formularios y panel derecho). Backend real en Interfaces (Interface/Ethernet/VLAN), Bridge (Bridge/Ports), Addresses, Route List (Comment, Dst. Address, Gateway, Distance, Check Gateway, Interface; alta con Blackhole), IPv6 (Addresses/Routes/Neighbors/Firewall), IP Pool, ARP, DHCP Server (DHCP/Networks/Option/Option Sets/Relay/Leases), DHCP Client, DNS (Settings/Static/Cache), Firewall (Filter Rules/NAT/Address Lists), Users, Log, Tools → Ping, System (Backup, Export, Identity, License, Logging, NTP Client, NTP Server, Password, Resources, Scheduler, SNMP, Update, Users) y Terminal. Sin menús ni pestañas vacías |
| API HTTP | `/api/state`, `/api/exec`, `/api/export` | Funciona con sesión por cookie; `/api/exec` devuelve `output`; estado completo sin secretos |

## Parcial o limitado

- **Firewall**: el backend ejecuta `iptables` si existe. Si no, avisa y las
  reglas no filtran. La imagen QEMU incluye un `iptables` estático y la prueba
  demuestra que un `drop` corta el ping, también con `src-address-list`,
  `dst-address-list` y `connection-state` (`-m state --state`, módulo
  `xt_state`). No hay `connection-nat-state`, `connection-mark`, `limit`,
  `tcp-flags`, `jump` a cadenas propias ni `passthrough`. Las listas expanden hasta 32 entradas habilitadas por
  lado y cada combinación origen/destino genera una regla; el objetivo es un
  backend propio por netlink para no depender de un binario externo.
- **NAT**: el backend `iptables` requiere los módulos NAT del kernel. La imagen
  de validación los incluye mediante `scripts/build-nat-modules.sh` (compila
  `nf_conntrack` con NAT, `nf_nat`, `iptable_nat`, `xt_nat` y
  `xt_MASQUERADE` en `out/nat-modules/`); si la tabla `nat` no está disponible,
  RouterWR avisa una vez y guarda las reglas sin aplicarlas. Soporta
  `masquerade`, `src-nat` y `dst-nat` con `src-address`, `dst-address`,
  address lists (hasta 32 entradas habilitadas por lado), `protocol`, `dst-port`,
  `in-interface` y `out-interface`, más `to-addresses`/`to-ports`. No hay
  `redirect`, `netmap`, `to-addresses` con rango, flags TCP ni helpers de
  conntrack (FTP/SIP/PPTP).
- **Rutas**: IPv4 en la tabla principal con `check-gateway=ping`. No hay
  tablas de enrutamiento alternativas, VRF, policy routing/marcas, rutas
  recursivas, ECMP explícito ni routing dinámico (OSPF/BGP/RIP). El failover
  multi-WAN se basa en `distance` + `check-gateway=ping`; el monitor sondea
  cada 500 ms con timeout de 600 ms y retira la ruta tras 2 fallos
  consecutivos. Las rutas `blackhole` no aceptan gateway, interfaz ni
  `check-gateway=ping`. El fallback `-netdev socket` no se usa para la prueba
  multi-WAN (requiere dos TAP reales).
- **IPv6**: dual-stack real con direcciones y rutas estáticas, firewall IPv6,
  NAT66, `check-gateway=ping`, `ping` ICMPv6, RA/SLAAC con `/ipv6 nd`
  (RDNSS/DNSSL incluidos), cliente DHCPv6 (IA_NA + IA_PD) y servidor DHCPv6
  stateful/stateless con leases; DNS escucha en IPv6 y consulta upstreams
  IPv6 (v0.26.0). No hay neighbor discovery editable ni NPTv6. El firewall IPv6 y NAT66 usan `ip6tables` legacy
  (el mismo binario multi-call que `iptables`); si el kernel/host no lo ofrece
  se avisa una vez y las reglas quedan guardadas sin aplicar.
- **Bridge**: bridge software de Linux. No hay offload al switch, STP
  configurable, VLAN filtering ni `hw=yes`.
- **Login**: consola, web propia (HTTP 80 + HTTPS 443 con TLS 1.3, v0.30.0) y
  SSH-2 (v0.30.0); un usuario vacío se rechaza en la web y en la consola (ya no
  se interpreta como `admin`). Sin Telnet. La API HTTP es mínima y no sustituye
  a una API REST completa de RouterOS.
- **Imagen instalador x86_64**: construida con el kernel `virt` de Alpine
  v3.25 (`vmlinuz-virt` + `initramfs-virt` + `modloop-virt`) y los módulos de
  red, almacenamiento (`sd_mod`, `nvme`, `sr_mod`, `cdrom`), HID y `tun`. No
  incluye todos los drivers de todas las NICs físicas. El instalador escribe
  MBR + GRUB BIOS y crea una única partición FAT32 (`ROUTERWR`) para todo el
  disco (hasta 2 TiB); el sistema instalado monta esa partición en `/persist`
  y conserva configuración, usuarios y logs entre reinicios. Las actualizaciones
  `.rw` se aplican sobre `/routerwr` (bind-mount del binario persistente). La
  config inicial añade DHCP cliente en `ether1` y la web queda en TCP 80/443 con
  `admin` sin contraseña (como en cualquier primer arranque); los leases
  DHCPv4/DHCPv6 y la caché DNS se guardan en `/persist/etc` y sobreviven a un
  reinicio (v0.31.0).
- **Contraseñas**: sal de 48 bits con prefijo `p2` y cadena SHA-256 iterada
  2000 veces, comparación en tiempo constante; los hashes antiguos (sal de
  16 hex y una sola ronda) siguen funcionando y se migran al cambiar la
  contraseña. El login web bloquea 60 s tras 5 fallos (HTTP 429) y hay aviso
  visible y en log si una cuenta `full` está sin contraseña. Sigue siendo
  SHA-256 iterado, no PBKDF2/Argon2.
- **Grupos**: `read` está aplicado (web devuelve 403 en `/api/exec` y la CLI
  solo permite print, monitor, export, ping, info, help y quit). `write` y
  `full` aún se comportan igual (sin permisos por comando).
- **DHCP servidor**: una red por subred (gana la habilitada de prefijo más
  específico), DNS múltiple/dominio/NTP vía opciones 6/15/42, un pool por
  servidor. Opciones personalizadas y option sets (v0.27.0) permiten PXE/bootfile
  (66/67) y otras opciones; el relay DHCP es una entrada independiente
  (`/ip dhcp-relay`) con sockets propios por entrada. Sin detección de conflictos
  ni estados `offered`/`waiting`; los leases dinámicos se escriben en
  `routerwr.conf` con `expires=<epoch>` y sobreviven a un reinicio (v0.31.0).
- **DHCP cliente**: un cliente por interfaz en la práctica; no negocia NTP ni
  otros options; el DNS estático tiene prioridad sobre el dinámico.
- **Salida CLI**: `print where` acepta una sola condición (`clave=valor` o
  `clave~texto`); no hay expresiones `and`/`or`, `find` combinado ni columnas
  personalizadas. `print detail` no cubre aún todos los menús (por ejemplo ARP).
- **Reordenar**: `move` solo está en `/ip firewall filter` y `/ip firewall nat`;
  no existe en otros menús ni con `destination` por nombre.
- **Web**: la capa visual es copia exacta de WebFig 7.17 (CSS, fuentes e
  iconos reales de CHR; logo y título propios de RouterWR); la lógica, el HTML y el JS son propios. La
  interfaz muestra solo las funciones con backend; no hay menús, pestañas ni
  campos inventados. Las tasas Rx/Tx se actualizan al refrescar el estado; no
  hay auto-refresco periódico. Ping solo soporta dirección IPv4 y número de
  paquetes. HTTPS con TLS 1.3 (certificado autofirmado ECDSA P-256 propio)
  está activo por defecto en 443 y en HTTP 80 se puede redirigir con 308
  (v0.30.0). Las respuestas llevan `X-Frame-Options: DENY`,
  `Content-Security-Policy`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy` y `X-Content-Type-Options: nosniff`; los POST con
  `Origin`/`Referer` de otro origen se rechazan con 403.
- **DNS**: reenvío, caché y registros estáticos A, AAAA, CNAME, NS, MX, TXT,
  PTR y SRV (y wildcard `*.` simple), sin DoH/DoT ni DNSSEC. La caché se
  persiste en `etc/routerwr-dns-cache.state` y se recarga al arrancar (entradas
  caducadas o malformadas se descartan), de modo que un nombre ya resuelto
  sigue respondiendo aunque el upstream no esté disponible (v0.31.0).
  `allow-remote-requests=no` solo atiende loopback y orígenes de subredes
  directamente conectadas; el resto recibe REFUSED.
- **NTP**: cliente SNTP unicast y servidor NTPv4 sin autenticación, modo
  broadcast ni control (solo responde a peticiones de cliente modo 3). La
  sincronización se prueba contra BusyBox `ntpd` en QEMU.
- **Leases**: los DHCPv4 dinámicos se guardan en `routerwr.conf` con
  `expires=<epoch>`; los DHCPv6, en `etc/routerwr-dhcp6-leases.state` (texto con
  DUID/IAID/address/hostname/bound/expires; las líneas corruptas o caducadas se
  ignoran al cargar). Ambos sobreviven a un reinicio (v0.31.0). No hay estado
  `offered`, `waiting` ni liberación automática al expirar. Las leases estáticas
  (añadidas a mano o importadas sin `expires=`) no caducan, no se borran con un
  DHCP release del cliente y se entregan aunque estén fuera del pool; las
  dinámicas (con `expires=`) sí caducan y se omiten al exportar cuando ya
  vencieron.

## Todavía no existe

- Backend real para todos los menús y opciones de RouterOS. La interfaz solo
  muestra las funciones que RouterWR ya tiene implementadas y en uso.
- API binaria o REST completa.
- Winbox.
- NPTv6.
- NAT avanzado (`redirect`, `netmap`, helpers de conntrack FTP/SIP) y mangle.
- Cortafuegos con `connection-mark`, raw, queues y cadenas propias.
- VPN distintas de WireGuard (IPsec, L2TP, PPTP, OpenVPN).
- Routing dinámico (OSPF, BGP, RIP).
- Wireless y hotspot.
- NTP autenticado (claves simétricas/modo 6), modo broadcast y paquetes propios con dependencias.
  SNMP existe solo como agente v2c de solo lectura con MIB-II básica (sin v3,
  traps ni escritura).
- Scripting de RouterOS y modo seguro.
- Licencias, packages y RouterBOOT.

## Hoja de ruta propuesta

1. **v0.2 — Red real**: DHCP servidor, DHCP cliente y DNS completados y
   probados en QEMU.
2. **v0.3 — Gestión**: interfaz web propia y API HTTP mínima.
3. **v0.4 — Servicios**: pools, DNS estático y cliente NTP completados y
   probados en QEMU.
4. **v0.5 — Persistencia y gestión**: logging a fichero, backups, scheduler,
   leases persistentes con disco, HTTPS, más menús y permisos por comando
   (logging configurable, backup/restore y scheduler reales en v0.19.0).
5. **v0.6 — ED500**: perfil probado en placa, almacenamiento persistente,
   LEDs, reset, switch y WAN; firewall propio por netlink.
6. **v1.0 — Router completo**: IPv6, VPN, routing dinámico, colas y
   actualización segura (NAT real en v0.10 y rutas/multi-WAN reales en v0.11).

El orden puede cambiar. La regla es no declarar nada como terminado sin una
prueba reproducible.
