# Arquitectura de RouterWR

## Idea central

RouterWR es un **userland de router** que corre sobre Linux. No es un kernel
nuevo. Así el mismo binario puede correr en QEMU, en el ED500 o en hardware
propio, siempre que el kernel Linux exponga las interfaces de red.

La regla de portabilidad es simple: RouterWR solo usa APIs estándar de Linux
(`ioctl`, netlink, `/proc`, `/sys`). No llama a `ip`, `brctl` ni `vconfig`.
El único programa externo opcional es `iptables`, para el backend de firewall.
WireGuard es implementación propia sobre `/dev/net/tun` y UDP (no usa el
WireGuard del kernel ni `wg`).

## Capas

```text
+---------------------------------------------------+
| Consola / CLI / WebFig propia / API HTTP / Winbox |
+---------------------------------------------------+
| Config: modelo, replay, export, guardado          |
+---------------------------------------------------+
| Servicios: IP, rutas, bridge, VLAN, firewall,      |
| WireGuard, DHCP servidor/cliente, DNS (hilos)      |
+---------------------------------------------------+
| net.c: netlink + ioctl + sysfs + socket            |
+---------------------------------------------------+
| board.c: HAL de placa y mapa de puertos            |
+---------------------------------------------------+
| Linux: drivers DSA/PHY/switch, netfilter, etc.     |
+---------------------------------------------------+
```

### HAL de placa (`src/board.c`)

Detecta la placa por `/proc/device-tree/model`, `compatible` o por los nombres
de `/sys/class/net`. Devuelve:

- Identidad: `malta`, `ed500` o `generic`.
- Puertos lógicos `ether1..N` y su nombre Linux real (`eth0`, `lan1`...).
- Ruta de almacenamiento (`/etc/routerwr` o `/flash/rw/routerwr`).

Añadir una placa nueva es añadir un perfil aquí. No se toca el resto del
sistema.

### Red (`src/net.c`)

- **Interfaces**: `SIOCGIFFLAGS`, `SIOCSIFFLAGS`, `SIOCSIFMTU`.
- **Direcciones IPv4**: netlink `RTM_NEWADDR` / `RTM_DELADDR`. Permite varias
  direcciones por interfaz.
- **Rutas IPv4**: netlink `RTM_NEWROUTE` / `RTM_DELROUTE` en la tabla
  principal, con `RTA_PRIORITY` (métrica), `RTA_OIF`, `RTA_GATEWAY` y
  `RTN_BLACKHOLE`. `net_ping_gateway()` envía ICMP crudo atado a la interfaz
  (`SO_BINDTODEVICE`) para el monitor de salud.
- **Vecinos ARP**: netlink `RTM_NEWNEIGH`; el servidor DHCP fija el vecino del
  cliente con su MAC para evitar un ARP innecesario.
- **IPv6**: `RTM_NEWADDR`/`RTM_DELADDR` y `RTM_NEWROUTE`/`RTM_DELROUTE` con
  `AF_INET6` (direcciones y rutas IPv6 reales), `RTM_GETROUTE` para volcar la
  tabla IPv6 del kernel (`net_route6_list()`), `RTM_GETNEIGH` con `AF_INET6`
  para la caché NDP (`net_ndp_list()`, solo lectura), `getifaddrs()` para
  enumerar direcciones IPv6 vivas (`net_ipv6_addr_list()`) y sysctls
  `/proc/sys/net/ipv6/conf/{all,default}/forwarding` para el reenvío
  (`net_ipv6_forward_set()`). `config_apply_ipv6()` reconoce el estado desde
  cero en cada pasada (añade lo que falta y elimina direcciones/rutas estáticas
  que sobran, sin caché en memoria), de modo que la consola puntual, la
  consola serie y el servicio web convergen al mismo resultado; activa el
  forwarding mientras hay direcciones IPv6 aplicadas y el router no está
  bloqueado por licencia. `net_ping6()` y `net_ping_gateway6()` envían ICMPv6
  Echo crudo con bucle `poll` que filtra por tipo, id, secuencia y dirección
  de origen (los sockets ICMPv6 crudos reciben también MLD/ND y respuestas de
  otros hosts); `net_ping_gateway6()` ata el socket a la interfaz con
  `SO_BINDTODEVICE` para el sondeo `check-gateway=ping` de rutas IPv6 (el tick
  de salud las marca `reachable`/`unreachable` y reaplica las rutas).
  `net_ra_send()` construye y envía Router Advertisements ICMPv6 134 crudos
  (hop limit 255, `ff02::1`, flags M/O, MTU, SLLA, PIO y, si están
  configurados, RDNSS/DNSSL con vida 3×`ra-interval`) desde el hilo
  `ra_thread` de `services.c`.
- **DHCPv6 cliente**: `dhcp6_client_thread()` (en `services.c`) abre UDP
  `[::]:546` atado a la interfaz, construye DUID-LL, IA_NA/IA_PD y Rapid
  Commit, hace Solicit → Advertise → Request → Reply y guarda dirección,
  prefijo, DNS y caducidad. Las direcciones aplicadas al kernel llevan
  `dynamic=1` y `owner="dhcp6:<iface>"`; `config_apply_ipv6()` no las purga
  en la reconciliación y `dhcp6_gc()` las retira cuando el cliente se
  deshabilita o se borra.
- **DHCPv6 servidor**: `dhcp6_server_thread()` (en `services.c`) abre UDP 547
  por interfaz (`SO_REUSEADDR`/`SO_REUSEPORT`, `SO_BINDTODEVICE`, unión a
  `ff02::1:2`), usa DUID-LL con la MAC de la interfaz y atiende
  Solicit/Request/Renew/Rebind/Confirm/Release/Decline/Information-Request en
  `dhcp6_srv_handle()`: IA_NA + IAADDR desde `range` dentro del `prefix` /64,
  T1=`lease/2`, T2=`lease*4/5`, Rapid Commit, estados Success/NoAddrsAvail/
  NoBinding/NotOnLink, DNS (opción 23) y FQDN (opción 39). Los leases viven en
  `g_v6_leases[128]` (protegidos por `config_lock()`), se consultan con
  `services_dhcp6_leases()`/`services_dhcp6_server_lease_count()` y se limpian
  al caducar o si cambia el prefijo. Cada mutación (y la limpieza con cambios)
  llama a `v6_leases_save_locked()`, que escribe atómicamente
  `etc/routerwr-dhcp6-leases.state` junto a la configuración; al arrancar,
  `v6_leases_load_locked()` restaura los leases no caducados validando DUID,
  IAID, IPv6 y fechas e ignorando líneas corruptas (v0.31.0). El servicio exige
  la feature licenciada `dhcp-server`.
- **Bridge**: `SIOCBRADDBR`, `SIOCBRDELBR`, `SIOCBRADDIF`, `SIOCBRDELIF`.
- **VLAN**: `SIOCSIFVLAN` y renombrado con `SIOCSIFNAME`.
- **Ping**: socket ICMP crudo (IPv4) e ICMPv6 crudo cuando el host contiene `:`.
- **Módulos**: carga `.ko` con `finit_module` desde `/lib/modules`.

El código de red solo modifica el sistema si RouterWR corre como PID 1 o si
existe `ROUTERWR_HW=1`. En un PC normal se puede probar la consola sin tocar la
red del host.

### Configuración (`src/config.c`)

El estado vive en memoria (`rw_config`) y se guarda en un fichero de texto
(`/etc/routerwr.conf`; en el ED500, `/flash/rw/routerwr/routerwr.conf` si
`/flash/rw` existe). Todas las rutas de disco pasan por `rw_path()`
(`src/board.c`), que antepone `ROUTERWR_ROOT` solo en builds de test y, sin
sandbox, devuelve siempre rutas absolutas (`/etc/...`, `/var/log/...`,
`/tmp/...`) aunque el proceso se arranque desde otro directorio. Un mutex recursivo (`g_cfg_mutex`) protege configuración,
leases y runtime entre la consola y los hilos de servicio. Cada línea es un
comando de la consola:

```text
/interface bridge add name="br1"
/ip address add address="10.0.2.15/24" interface="ether1"
```

Al arrancar, RouterWR limpia el estado no físico y **reproduce** el fichero con
el mismo parser de la consola. Así hay una sola implementación y el `export`
siempre es reimportable.

Guardado: fichero temporal, `fsync`, `rename`. Nunca se deja un fichero a
medias. Las direcciones, rutas y DNS obtenidos por DHCP cliente se marcan como
`dynamic` y no se exportan: al arrancar se vuelven a pedir. Los leases DHCP sí
se exportan con `expires=<epoch>` y se reconstruyen al importar.

Además de `routerwr.conf`, el estado dinámico se guarda en ficheros de texto
junto a la configuración (mismo directorio de `board_config_path()`, resuelto
por `state_file_path()` en `src/services.c`):

- `routerwr-dhcp6-leases.state`: leases DHCPv6 del servidor (v0.31.0).
- `routerwr-dns-cache.state`: respuestas DNS en caché con su TTL y caducidad
  (v0.31.0), en base64; `state_persist_thread()` la vuelca tras un segundo sin
  consultas para agrupar ráfagas y `dns_cache_load()` la recarga al arrancar.

Todos se escriben con `rw_write_file_atomic()` (temporal + `fsync` + `rename` +
`rw_fsync_parent`), de modo que un reinicio nunca encuentra un fichero a medias.

Las rutas tienen un gestor central, `config_apply_routes()`: construye el
conjunto deseado desde `g_cfg.routes` (estáticas, blackhole y dinámicas del
DHCP cliente), omite las deshabilitadas, las `check-gateway=ping` aún no
alcanzables y las interfaces caídas/deshabilitadas, resuelve la interfaz de
salida por `interface`, por gateway con nombre de interfaz o por subred
conectada, y lo compara con `g_route_applied[]`. Borra las rutas sobrantes y
añade las que faltan con `NLM_F_CREATE|NLM_F_REPLACE`; después marca `active`.
`config_route_health_tick()` sondea los gateways con `check-gateway=ping`
(timeout 600 ms, 2 fallos consecutivos → `reachable=no`, 1 éxito →
`reachable=yes`) y llama a `config_apply_routes()` en cada tick.

### Consola (`src/cli.c` y `src/commands.c`)

- Árbol de menús estático; `merge_two_word_menus()` une tokens de dos palabras
  como `option sets` antes de resolver el menú y en el autocompletado.
- Tokenizador con comillas, `\` y `[find ...]`.
- Argumentos `clave=valor`, números de elemento y filtros `print where`.
- `print detail` y `print where clave=valor|clave~texto` usan un formato de
  detalle común por tabla que también sirve para filtrar.
- `move <n> destination=<m>` reordena `/ip firewall filter` y `/ip firewall nat`
  y reaplica el firewall al cambiar reglas de filtro.
- `/ip firewall address-list` guarda entradas `list`/`address`/`comment` y
  `disabled`; `add`, `set`, `remove`, `enable`, `disable`, `print` y `export`
  reaplican el firewall. Los filtros aceptan `src-address-list` y
  `dst-address-list`.
- Comandos por menú; prefijos únicos aceptados.
- Historial, edición de línea y `?`.
- Login con SHA-256 + sal. No hay todavía KDF lento ni bloqueo por intentos.

### Servicios (`src/services.c`)

Cuando RouterWR es PID 1, arranca hilos POSIX después de aplicar la
configuración. Los hilos de servicios de red son:

- `dhcp_server_thread`: abre UDP 67 en cada interfaz con servidor habilitado;
  responde DISCOVER/OFFER, REQUEST/ACK y NAK con pool, gateway, DNS y lease.
  Guarda el lease, lo persiste y fija el vecino ARP del cliente. Tras las
  opciones estándar añade las personalizadas de `/ip dhcp-server option` y los
  option sets referenciados por el servidor y por la red (`dhcp_collect_options()`,
  `dhcp_option_bytes()`; omite códigos estándar 1/3/6/12/15/28/42/51/53/54/58/59,
  opciones deshabilitadas y duplicados; límite 312 bytes).
- `dhcp_relay_thread`: un hilo que mantiene por cada entrada `/ip dhcp-relay`
  habilitada un socket cliente (`cfd`, UDP 67 con `SO_BINDTODEVICE` en la
  interfaz) y uno servidor (`sfd`, UDP 67 ligado a `giaddr`, que es
  `local-address` o la IPv4 de la interfaz). Reenvía cliente→servidor con
  `giaddr`, `hops+1` (máx. 16), y servidor→cliente con broadcast
  (`255.255.255.255:68`) si el flag 0x8000 está puesto o `ciaddr==0`, o unicast
  a `ciaddr:68`. Los sockets se reconstruyen cuando cambia la configuración o la
  IPv4 de la interfaz; requires la feature `dhcp-server`.
- `dhcp_client_thread`: abre UDP 68 en cada interfaz con cliente habilitado;
  hace DISCOVER/OFFER/REQUEST/ACK, aplica dirección, ruta y DNS dinámicos, y
  renueva antes de que expire el lease.
- `dhcp6_client_thread` y `dhcp6_server_thread`: cliente (UDP 546) y servidor
  (UDP 547) DHCPv6; el servidor persiste sus leases IPv6 en
  `etc/routerwr-dhcp6-leases.state`, los restaura al arrancar y los expone a
  `/ipv6 dhcp-server lease print` y `/api/state`.
- `dns_udp_thread`, `dns_tcp_thread`, `dns_udp6_thread` y `dns_tcp6_thread`:
  escuchan en 53 IPv4 e IPv6 (`::` con `IPV6_V6ONLY`). `dns_client_allowed()`
  aplica `allow-remote-requests` (loopback y subredes conectadas siempre;
  resto REFUSED con `dns_refused()`). Responden primero `/ip dns static` (A,
  AAAA, CNAME, NS, MX, TXT, PTR y SRV; ANY devuelve todo; wildcard `*.` simple;
  NODATA para otros tipos; `dns_static_answer()` construye cada RR con
  `dns_put_rr()` y `dns_encode_name()`), reenvían a los upstreams configurados
  (estáticos IPv4/IPv6 o dinámicos del DHCP cliente), guardan respuestas en una
  caché con TTL y responden SERVFAIL si no hay upstream. La caché se persiste
  en `etc/routerwr-dns-cache.state` (v0.31.0) mediante `state_persist_thread()`
  y se restaura al arrancar con `dns_cache_load()`.
- `ntp_thread`: cliente SNTP en UDP 123 (servidores IPv4 o IPv6). Consulta los
  servidores de `/system ntp client`, guarda `synced/status/server/stratum/last-sync`
  y fija el reloj del sistema con `settimeofday` cuando la respuesta es válida.
- `ntp_server_thread`: servidor NTPv4 en UDP 123 IPv4 e IPv6 cuando
  `/system ntp server enabled=yes`. Responde a peticiones de cliente (modo 3)
  con 48 bytes en modo 4, stratum del cliente sincronizado + 1 o 3 con reloj
  local (`LOCL`), originate ecoado y contadores en `/api/state`.
- `route_monitor_thread`: cada 500 ms llama a `config_route_health_tick()` para
  sondear los gateways con `check-gateway=ping` y reconciliar las rutas en el
  kernel. Es el que provoca el failover y el retorno automático de multi-WAN.

El DHCP resuelve el `pool` por rango directo o por nombre de `/ip pool`. Para
cada petición busca la red `/ip dhcp-server network` habilitada cuyo prefijo
coincide con la subred del servidor (la más específica gana) y entrega su
gateway, lista de DNS, dominio y NTP en las opciones 3, 6, 15 y 42; si no hay
red, usa la dirección del propio router como gateway y DNS.
Los servicios no conocen nombres de placa: reciben `interface` del modelo y lo
traducen con la HAL.

### Interfaz web (`src/web.c` y `web/`)

`web_start()` lanza dos hilos: `web_thread` escucha en TCP 80 y
`web_https_thread` supervisa el servidor TLS: sigue en caliente
`config.web.https_enabled` y `https_port` (443 por defecto), llama a
`tls_cert_ensure()` para generar o cargar el certificado autofirmado
ECDSA P-256 en `etc/routerwr-tls.crt`/`.key` (clave 0600) y escucha con
`rw_tls_accept()`. El servidor HTTP/HTTPS es propio y pequeño: un hilo por
conexión (máximo 16, fallback inline), keep-alive, ETag/304 y tiempos límite
de lectura/escritura; `web_conn_serve(fd, use_tls)` atiende cada conexión con
o sin TLS. Con `redirect-http=yes`, una petición HTTP normal responde 308 a la
URL HTTPS. Las sesiones tienen TTL configurable (`session-timeout`); la
expiración se comprueba en cada petición.

- **Login**: valida contra los usuarios de RouterWR con
  `config_check_password()`. Crea una sesión y envía la cookie `rw_sid` con
  `HttpOnly` y `SameSite=Lax`.
- **Páginas**: `/login`, `/` y `/logout`.
- **API**: `/api/state` devuelve usuario, identidad, placa, versión, uptime,

  recursos, logs, interfaces (con tráfico, velocidad y dúplex), direcciones,
  rutas (con `iface`, `checkGateway`, `blackhole`, `active`, `reachable` y
  `comment`), bridge ports, DHCP (servidores, redes, opciones, option sets,
  relays y leases), DNS y caché DNS, pools, DNS estático,
    estado NTP, addrLists, firewall, NAT, usuarios sin secretos y ARP; `/api/exec` ejecuta
  una línea de la consola con el mutex de configuración y captura su salida en
  un `memfd` para devolverla en `output`; `/api/export` devuelve la configuración
  exportada.
- **Recursos**: `scripts/mkweb.py` convierte `web/login.html`,
  `web/index.html`, `web/app.css` y `web/app.js` en `src/web_assets.c` y
  `src/web_assets.h`. El binario no necesita ficheros externos.
- **Aspecto**: copia visual exacta de **WebFig 7.17** y **solo con funciones
  reales**. Shell con `#startup`, `#page.grid`, `header` de 41 px (`#MenuSwitch`,
  `#identity`, `#status`, botones Quick Set/Advanced/Terminal y menú general con
  Show Passwords y Logout), `nav.sidenav` de 140 px con
  `#nav-menu`/`#nav-menu-list` y submenús `.level-2`, y `main#content`. El login
  reproduce `.login`, `.brand` y `.form` con el logo real, sin dock ni créditos
  no funcionales. Quick Set usa `.form--item-width` de 900 px,
  `.form--titlebar`, `.acc` Internet/System, `.f-item`, `.f-item-sep` y
  `Apply Configuration`. Las tablas usan `.wndw`, `.wndw--titlebar`, `.tabs`,
  `.wndw--tools`, `.table` con un `tbody` por fila, `.splash`, `.toolbar` derecho
  y `#statusbar`. Los formularios usan `.form--item-width`, `.acc-list`,
  `.acc-cont`, `.f-item`, `.rovalue` y `.form--confirm`. El terminal usa
  `.terminal`. La capa visual incrusta la hoja de estilos, las fuentes
  `400.woff2`/`700.woff2` y los iconos/logo reales de WebFig 7.17 capturados de
  CHR; `login.html`, `index.html`, `app.js`, la API y la lógica son propios de
  RouterWR. El menú contiene solo funciones reales: Search, Interfaces, Bridge,
  IP (ARP, Addresses, DHCP Client, DHCP Server, DNS, Firewall, Pool, Routes),
  System (Backup, Export, Identity, License, Logging, NTP Client, NTP Server,
  Password, Resources, Scheduler, SNMP, SSH, Update, Users, Web), Log y Tools
  (Ping, Traceroute, DNS Lookup, Wake-on-LAN, Netwatch). Las pantallas usan solo
  pestañas, columnas, campos y botones con backend: Interfaces (Interface/Ethernet/VLAN), Bridge (Bridge/Ports), DNS
  Settings/Static/Cache, DHCP Server (DHCP/Networks/Leases), Firewall (Filter
  Rules/NAT/Address Lists), Users, Log, Quick Set, Ping, System y Terminal. No hay menús ni
  pestañas vacías. Las rutas usan `#pagina/pestana` para enlazar cada pestaña.

El servidor web usa el mismo modelo de configuración y la misma HAL que la
consola: no tiene nombres de placa ni rutas de plataforma cableadas.

### Criptografía, TLS y SSH (`src/crypto.c`, `src/tls.c`, `src/ssh.c`)

Todo es C puro y estático, sin OpenSSL ni librerías externas:

- **`crypto.c`**: SHA-512, HMAC-SHA256, HKDF, AES-128 CTR y GCM, X25519,
  Ed25519, P-256 ECDSA (firma y verificación) y comparación en tiempo
  constante (`rw_ct_equal`). `rsa.c` verifica RSA PKCS#1 v1.5 SHA-256 de 2048
  a 4096 bits. `util.c` aporta `rw_random_bytes()` (`getrandom`/`/dev/urandom`)
  y base64.
- **`tls.c`**: servidor TLS 1.3 con `TLS_AES_128_GCM_SHA256`, X25519 con
  HelloRetryRequest, agenda de claves HKDF-SHA256, certificado autofirmado
  ECDSA P-256 (`ecdsa_secp256r1_sha256`), Finished/CertificateVerify, PEM y
  gestión del certificado en `etc/routerwr-tls.crt`/`.key`.
- **`ssh.c`**: servidor SSH-2 (`SSH-2.0-RouterWR_<ver>`) con KEX
  `curve25519-sha256[@libssh.org]`, host key ECDSA P-256 persistente en
  `etc/routerwr-ssh-host.key` (hex 64, 0600), `aes128-ctr` + `hmac-sha2-256`
  (encrypt-and-MAC, MAC sobre `seq || paquete plano`), EXT_INFO
  `server-sig-algs`, userauth `password` (usuarios de RouterWR, no
  deshabilitados) y `publickey` (`ssh-ed25519`, `ecdsa-sha2-nistp256`,
  `ssh-rsa` con firma `rsa-sha2-256`), máximo 8 intentos, canal `session`
  (`pty-req`/`env`/`window-change`, `shell` con el terminal ANSI compartido
  `cli_term_create()` + `cli_io_lock`, `exec` con `memfd` de 32768 B),
  rekey por KEXINIT, máximo 8 conexiones simultáneas y timeout de handshake
  de 60 s. El grupo `read` puede abrir shell pero `exec` se rechaza con
  `permission denied: read-only user`. `ssh_thread` sigue en caliente
  `config.ssh.enabled`/`port` (por defecto deshabilitado, puerto 22) y
  `services_start()` lanza `ssh_start()`.

### WireGuard (`src/wg.c`)

WireGuard vive en un módulo propio que usa las primitivas de `crypto.c`
(X25519, ChaCha20-Poly1305, BLAKE2s) y no depende de ninguna librería ni
binario externo:

- **Protocolo**: Noise_IKpsk2 (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`,
  `WireGuard v1 zx2c4 Jason@zx2c4.com`), mensajes de iniciación (148 B),
  respuesta (92 B), cookie (64 B, MAC2 con ceros) y transporte (cabecera de
  16 B con tipo, receiver y contador LE64; nonce = 4 ceros + contador). MAC1
  se verifica siempre con nuestra clave pública; TAI64N rechaza timestamps
  repetidos; un contador anti-replay de 64 bits protege el transporte;
  `WG_INIT_RATE` limita las iniciaciones aceptadas.
- **Dispositivo**: `wg_dev_open()` abre `/dev/net/tun` (`IFF_TUN|IFF_NO_PI`,
  nombre de hasta 15 caracteres), lo sube con MTU 1420 y aplica las
  direcciones configuradas en la interfaz; si no aplica (sin TUN o sin
  permisos) el dispositivo queda inactivo sin romper el arranque.
  `wg_bind_udp()` liga UDP en IPv4 e IPv6 (`IPV6_V6ONLY`) al `listen-port`
  (13231 por defecto).
- **Hilo**: `wg_thread()` hace `poll()` sobre el TUN y ambos sockets UDP con
  20 ms de espera; `wg_tun_in()` enruta cada paquete saliente por el peer cuyo
  `allowed-address` casa (cryptokey routing) y, si no hay clave, inicia el
  handshake; `wg_timers()` gestiona rekey (120 s), expiración (180 s),
  reintentos (5 s) y keepalive pasivo (10 s); los keepalives persistentes y el
  roaming de endpoint se resuelven por peer.
- **Rutas y sincronización**: `wg_sync()` reconcilia la configuración con los
  dispositivos y peers vivos (reutiliza la sesión si la clave pública y la PSK
  no cambian), instala las rutas `allowed-address` IPv4/IPv6 en la tabla
  principal con métrica 0 y las retira al desaparecer el peer o la interfaz.
  `wg_publish()` refleja claves públicas, `wg_active` y contadores en la
  configuración para `print`, `/api/state` y la web.
- **Integración**: `config.c` define `RW_IF_WIREGUARD` y `rw_wg_peer`
  (export/import), `commands.c` los comandos CLI, `services.c` lanza el hilo
  y `web.c` emite `wgIfs`/`wgPeers`.

## Arranque como PID 1

1. Monta `/proc`, `/sys` y `/dev` (devtmpfs).
2. Detecta la placa.
3. Carga módulos de red (bridge, 8021q, netfilter) si existen.
4. Lee la configuración y la reproduce.
5. Aplica firewall si hay backend.
6. Levanta las interfaces y el reenvío IPv4.
7. Arranca los hilos DHCP/DNS/NTP, el monitor de rutas y el servidor web si es
   PID 1.
8. Muestra login y consola.

### ISO instalador x86_64 y sistema instalado

`scripts/mkimage-x86.sh` construye `out/routerwr-x86_64.iso` sin tocar el
código del router. La ISO arranca directo en un instalador (una sola entrada
GRUB `RouterWR Installer`, `console=tty0 loglevel=4`, sin menú ni consola de
depuración) y deja RouterWR instalado en disco con persistencia:

1. Descarga (y cachea en `out/image-cache/`) `vmlinuz-virt`,
   `initramfs-virt` y `modloop-virt` de Alpine Linux `v3.25` (kernel
   `7.3.9-0-virt`). De `initramfs-virt` salen los módulos (red, `vfat`,
   `virtio_blk`...); de `modloop-virt` se extraen `sd_mod`, `sr_mod`, `cdrom`,
   `nvme`, `nvme-core`, `hid`, `uhid`, `hid-generic`, `usbhid` y `tun`; se
   copian a `/lib/modules` y se regenera `modules.dep` con `depmod -b`.
2. **Initramfs instalador** (BusyBox estático; `/init` → `/installer`): lista
   los discos de `/sys/block/*` de 64 MiB o más, pide el destino por `tty0`
   (la pregunta se ecoa a `ttyS0`), confirma `[y/N]`, escribe el MBR con el
   core de GRUB BIOS (`out/bios-grub.bin`, 295 sectores: `boot.img` con la
   tabla de particiones del MBR sintético y `core.img` en LBA 1, embebido por
   un paso Python determinista sin `grub-bios-setup` para no necesitar root),
   crea la partición 0x0c FAT32
   `ROUTERWR` (2 MiB de hueco BIOS, resto del disco), copia `vmlinuz`,
   `initramfs.cpio.gz`, `routerwr`, `BOOTX64.EFI` (`grub-mkstandalone`),
   `grub-pc/*`, `grub.cfg` y `/etc/routerwr.conf` (identidad `RouterWR`,
   DHCP cliente en `ether1`), y hace `sync; umount; reboot -f`.
3. **Initramfs del sistema instalado** (BusyBox estático; `initramfs-system.cpio.gz`):
   monta proc/sys/devtmpfs/devpts/tmpfs, carga almacenamiento/HID/TUN, busca
   la partición con `/routerwr`, la monta en `/persist`, crea `/persist/etc`,
   `/persist/etc/routerwr`, `/persist/var/log`, bind-monta `/persist/etc` →
   `/etc`, `/persist/var/log` → `/var/log` y `touch`+bind-mount
   `/persist/routerwr` → `/routerwr`, carga las NICs, sube `lo` y hace
   `exec /routerwr`.
4. **GRUB del disco**: `timeout=0` y una sola entrada
   `linux /boot/vmlinuz console=tty0 loglevel=4` + `initrd /boot/initramfs.cpio.gz`;
   BIOS con `core.img` sobre `(,msdos1)/boot/grub` y UEFI con `BOOTX64.EFI`.

La configuración (`/etc/routerwr.conf`), los usuarios, la licencia y los logs
viven en la partición FAT32 y sobreviven a los reinicios. Los escritores
atómicos (`config_save`, `rw_write_file_atomic`, `update.c`) hacen `fsync` del
fichero y de su directorio padre (`rw_fsync_parent`) tras el `rename`, y
`/system reboot` hace `sync` antes de reiniciar. En un sistema x86_64
instalado, `update_boot_apply()` instala el binario actualizado en `/routerwr`
(fichero regular en otro dispositivo que `/`, es decir el bind-mount
persistente). Los leases DHCPv4 (en `routerwr.conf`), los leases DHCPv6
(`routerwr-dhcp6-leases.state`) y la caché DNS (`routerwr-dns-cache.state`)
también viven en `/persist/etc` y sobreviven a un reinicio (v0.31.0).
`tests/image_selftest.py` conduce el instalador en QEMU con `sendkey` por el
monitor, arranca el disco solo y verifica BIOS y UEFI: login web, `/api/state`,
lease `10.0.2.15` en `ether1`, `/api/exec`, cambio de identidad y contraseña,
`/system reboot`, y tras el segundo arranque persistencia de ambos y rechazo
de la contraseña vacía antigua.

## Actualizador y paquetes `.rw`

`src/update.c` consulta el último release de GitHub, elige el asset
`routerwr-<arch>.rw` según `g_board.arch` (o `ROUTERWR_UPDATE_ASSET` en builds
de test), descarga el paquete, `SHA256SUMS` y `SHA256SUMS.sig`, y confía en el
manifiesto solo si la firma RSA-2048 verifica contra la clave pública
incrustada. El paquete `.rw` es un contenedor propio:

```text
RWRW1
asset=routerwr-x86_64.rw
version=0.30.0
arch=x86_64
size=<bytes del payload>
sha256=<sha256 del payload>

<binario estático de la arquitectura>
```

La cabecera ASCII (máximo 1024 bytes) se genera con `scripts/mkpackage.py`;
`SHA256SUMS` cubre el paquete completo (cabecera + payload). En `install`,
tras verificar el SHA-256 del paquete contra el manifiesto firmado,
`package_parse()` valida la cabecera, `asset`, `version`, `arch`, que el
tamaño declarado coincida con el fichero y que el SHA-256 del payload
coincida; el paquete se guarda en `<storage>/upgrade/routerwr-<versión>.rw` y
se registra en el estado. En el arranque, `update_boot_apply()` vuelve a
verificar el manifiesto firmado y el hash del paquete staged, comprueba que
`asset` y `version` coinciden con el estado, extrae el payload a un temporal,
lo copia al destino ejecutable y marca el staged como `active`; el `.rw`
queda en staging para auditoría. Cualquier fallo (manifiesto ausente o mal
firmado, hash distinto, cabecera inválida, identidad que no casa, payload
corrupto) se rechaza con un error explícito y no toca el destino.

## Rutas y multi-WAN

`/ip route` guarda rutas IPv4 con `dst-address`, `gateway`, `interface`,
`distance`, `check-gateway` (`ping` o vacío), `blackhole`, `comment` y
`disabled`. Las rutas conectadas se derivan de `/ip address` y las del DHCP
cliente se marcan como dinámicas. `config_apply_routes()` instala en la tabla
principal del kernel solo las rutas habilitadas y alcanzables, con su métrica
(`RTA_PRIORITY`), y retira las que ya no pertenecen al conjunto deseado. Si no
hay rutas configuradas no toca la tabla, de modo que la ruta por defecto
existente no se rompe.

Para multi-WAN se configuran varias rutas por defecto con distinta `distance`
(por ejemplo WAN1 con 1 y WAN2 con 2) y `check-gateway=ping`. El hilo de salud
hace ping ICMP al gateway de cada ruta; tras dos fallos consecutivos marca la
ruta como no alcanzable y la retira, y el kernel pasa a usar la siguiente ruta
por métrica. Cuando el gateway vuelve a responder, la ruta se reinstala y vuelve
a preferirse. Si la interfaz de salida está deshabilitada o caída, la ruta
queda fuera del conjunto deseado. El masquerade de `/ip firewall nat` sin
`out-interface` se aplica a cualquier salida, así que sigue funcionando en la
WAN activa sin cambiar reglas NAT al conmutar.

## Firewall

`/ip firewall filter` y `/ip firewall nat` guardan reglas y generan un conjunto
de comandos. Si existe `iptables` (`/sbin`, `/usr/sbin`...), RouterWR lo ejecuta
para aplicar la tabla. Si no existe, avisa y las reglas quedan solo en la
configuración.

Las reglas de filtro pueden usar `src-address-list` y `dst-address-list`. Al
aplicar, cada lado se expande con las entradas habilitadas de esa lista: sin
`src-address`/`dst-address` se genera una regla por entrada; si la regla también
fija una dirección o prefijo, se calcula la intersección CIDR. Una lista sin
entradas habilitadas no genera ninguna regla. La expansión se limita a 32
entradas por lado y se registra un aviso si se supera. Cada combinación de
origen y destino se añade a `iptables`.

El NAT usa la misma vía: `chain=srcnat` con `action=masquerade` genera
`-t nat -A POSTROUTING ... -j MASQUERADE`; `action=src-nat` usa SNAT
(`--to-source`); `action=dst-nat` en `chain=dstnat` usa DNAT
(`--to-destination`, con `--to-ports` si hay `to-ports`). Los matches comunes
son `src-address`, `dst-address`, `src-address-list`, `dst-address-list`,
`protocol` y `dst-port`; `in-interface` se aplica en PREROUTING y
`out-interface` en POSTROUTING. Las listas se expanden con la misma
intersección CIDR y el mismo límite de 32 entradas por lado. RouterWR vacía y
reconstruye la tabla `nat` cuando hay reglas o cuando el NAT estaba activo, y
separa el error de NAT del de filtros: si la tabla no está disponible avisa una
vez y no rompe el filtrado.

El kernel Malta de `/opt/ros-port` no trae `CONFIG_NF_NAT`. Para la validación,
`scripts/build-nat-modules.sh` compila `nf_conntrack` (con NAT), `nf_nat`,
`iptable_nat`, `xt_nat` y `xt_MASQUERADE` desde una copia temporal de
`/opt/ros-port/malta-src` y los guarda en `out/nat-modules/`. La initramfs usa
ese `nf_conntrack` (los IDs de extensión deben coincidir con `nf_nat`) y añade
`xt_tcpudp` y `xt_state`; `net_module_init()` en `src/net.c` carga `nf_nat`,
`iptable_nat`, `xt_nat`, `xt_MASQUERADE` e `ipt_MASQUERADE` en ese orden. Sin
esos módulos, las reglas NAT se guardan y exportan, pero no se aplican.

El **firewall IPv6** (`/ipv6 firewall filter`, `config_apply_ipv6_firewall()`)
reutiliza la misma vía: vacía la tabla `filter` de `ip6tables` (políticas
ACCEPT), y por cada regla habilitada añade `-t filter -A CHAIN` con
`-s`/`-d`, `-p`, `--dport`, `-m state --state`, `-i`/`-o` y `-j`. El binario
`iptables` de la imagen es multi-call: `rw_run_path(path, "ip6tables", ...)`
lanza el mismo ejecutable con `argv[0] = "ip6tables"` y el kernel escoge la
familia IPv6. Si no hay backend `ip6tables` legacy funcional se registra un
aviso una vez y las reglas IPv6 quedan guardadas y exportadas sin aplicar. El
firewall IPv6 está gateado por la feature `firewall` de la licencia.

El **NAT66** (`/ipv6 firewall nat`, misma función) añade tras el filtro la
tabla `nat` de `ip6tables`: vacía `PREROUTING`/`POSTROUTING`, las reglas
`dstnat` van a `PREROUTING` y las `srcnat` a `POSTROUTING` con
`MASQUERADE`/`SNAT`/`DNAT`. Está gateado por las features `firewall` y `nat`;
si la tabla `nat` no existe en el backend se registra un aviso una vez
(`IPv6 NAT table unavailable; NAT66 rules are stored but not applied`) y las
reglas quedan guardadas.

Esto es un **puente temporal**. El objetivo es un backend propio por netlink,
sin depender de un binario externo. El ED500 necesitará además un kernel con
netfilter/NAT y los módulos correspondientes.

## Por qué no hay un daemon separado

La consola, los servicios, el servidor web y el estado son el mismo proceso.
Es más simple y encaja con un router pequeño. El servidor HTTP es un hilo que
habla con el mismo modelo de configuración protegido por `g_cfg_mutex`.

## Seguridad

- La contraseña se guarda con sal y SHA-256 iterado (2000 rondas). Para
  producción hay que migrar a PBKDF2/scrypt/argon2 y añadir bloqueo por
  intentos en consola.
- La administración está disponible por consola serie, por la web con HTTPS
  (TLS 1.3, certificado autofirmado ECDSA P-256 propio, HTTPS en 443 activo
  por defecto) y por SSH (deshabilitado por defecto; contraseña o clave
  pública). La API usa la sesión por cookie del login web, con TTL
  configurable.
- HTTP en TCP 80 sigue activo para compatibilidad; con `redirect-http=yes`
  responde 308 a HTTPS. No se debe exponer TCP 80 a una red no confiable sin
  activar el redirect.
- El certificado autofirmado no valida contra una CA: el navegador muestra un
  aviso hasta instalar un certificado propio en `etc/routerwr-tls.crt`/`.key`.
  El host key de SSH es ECDSA P-256 y persiste en `etc/routerwr-ssh-host.key`.
