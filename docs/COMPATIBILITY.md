# Compatibilidad con RouterOS

RouterWR copia **la forma de trabajar**: consola por menús, comandos
`print/add/set/remove`, argumentos `clave=valor`, `[find ...]`, `export` e
`import`. No es un clon binario ni contiene código de MikroTik.

## Implementado

| Área | Comandos | Estado |
|---|---|---|
| Consola | navegación, `?`, `help`, historial, login | Funciona |
| Sistema | `/system identity`, `resource`, `clock`, `routerboard`, `logging` | Funciona |
| Licencia | `/system license print`, `import key=...|file=...|<posición>`, `remove`, `revoke key=...|file=...|<posición>` | Funciona: clave `RW1.<payload>.<firma>` RSA-2048 SHA-256 ligada al hardware-id, caducidad, niveles `free`/`basic`/`pro` con features aplicadas por el backend (`dhcp-server,dns-server,firewall,nat,bridge,vlan,multiwan`), trial de 24 h sin licencia y bloqueo después; revocación offline con tokens `RW-REV1` (por id o `before`); persiste en `routerwr.lic` |
| Actualizaciones | `/system package update print`, `check-for-updates`, `install` | Funciona: release de GitHub, asset por arquitectura, verificación SHA-256 contra `SHA256SUMS`, staging y aplicación en el arranque; gratis para todo el mundo (no depende de la licencia); aplica líneas `revoke <id>` y `revoke-before <unix>` del manifiesto firmado |
| Sistema | `reboot`, `shutdown`, `reset-configuration` | Funciona como PID 1 |
| Copias | `/system backup save` | Funciona |
| Config | `export`, `import`, guardado atómico | Funciona |
| Usuarios | `add`, `set`, `remove`, `enable`, `disable`, `print` | Funciona |
| Interfaces | `print`, `set`, `enable`, `disable`, `monitor` | Funciona |
| Ethernet | `print`, `set`, `monitor` | Funciona |
| Bridge | `add`, `remove`, `print` | Funciona |
| Bridge port | `add`, `remove`, `print`, `enable`, `disable` | Funciona |
| VLAN | `add`, `remove`, `print` | Funciona |
| IPv4 | `/ip address add/remove/set/print` | Funciona (varias por interfaz) |
| Rutas | `/ip route add/set/remove/enable/disable/print/export` | Funciona: IPv4 reales en la tabla principal del kernel con `dst-address`, `gateway`, `interface`, `distance` (métrica), `check-gateway=ping`, `blackhole`, `comment` y `disabled`; `print detail`/`print where`, rutas conectadas y dinámicas DHCP, reconciliación sin rutas huérfanas y multi-WAN con failover/retorno automático |
| Firewall | `/ip firewall filter` | Guarda, exporta, filtra con `iptables` (incluye `src-address-list`/`dst-address-list` y `connection-state=new,established,related,invalid,untracked` vía `-m state --state`) y reordena con `move` |
| Address Lists | `/ip firewall address-list add/set/remove/enable/disable/print` | Funciona; direcciones IPv4/CIDR, comentario, exportación y aplicación real en filtros |
| NAT | `/ip firewall nat add/set/remove/enable/disable/print/move/export` | Funciona: masquerade, src-nat y dst-nat con port forwarding (`to-ports`), direcciones, address lists, protocolo, puerto e interfaces; backend `iptables` real con módulos NAT del kernel cargados al arrancar |
| Diagnóstico | `/ping` | Funciona (ICMP real) |
| Pools | `/ip pool add/set/remove/enable/disable/print` | Funciona; el servidor DHCP los usa por nombre |
| DHCP servidor | `/ip dhcp-server add/set/remove/enable/disable/print` | Funciona (UDP 67/68 real); `address-pool` y `pool` aceptados |
| Redes DHCP | `/ip dhcp-server network add/set/remove/enable/disable/print` | Funciona; gateway, DNS múltiple, dominio y NTP por subred |
| Leases DHCP | `/ip dhcp-server lease add/remove/print` | Funciona; acepta `mac-address=`. Una lease añadida a mano es una **reserva estática** que no caduca (`expires=0` = nunca, flag `S`, `status="static"`, `expires-after="never"`, se exporta sin `expires=`) y el servidor la entrega siempre, incluso fuera del pool; con `expires=<unix>` explícito se comporta como lease dinámica (`D`/`X`, `bound`/`expired`) |
| Salida | `print detail`, `print where clave=valor`, `print where clave~texto` | Funciona en menús con tabla; una condición por consulta |
| DHCP cliente | `/ip dhcp-client add/set/remove/enable/disable/print` | Funciona; aplica IP, ruta y DNS |
| DNS | `/ip dns set/print`, `/ip dns cache print` | Funciona UDP/TCP 53, reenvío y caché |
| DNS estático | `/ip dns static add/set/remove/enable/disable/print` | Funciona en UDP/TCP; tipos A/ANY y wildcard `*.` simple |
| NTP | `/system ntp client set/print`, `/system clock` | Funciona (SNTP UDP 123 real, fija el reloj) |
| ARP | `/ip arp print` | Funciona (tabla del kernel, solo lectura) |
| Gestión web | login, menú, tablas, formularios y terminal en TCP 80 | Funciona; **copia visual exacta de WebFig 7.17** y solo con funciones reales (shell, sidebar reducida a Search/Interfaces/Bridge/IP/System/Log/Tools, login real, Quick Set 900 px, tablas `.wndw`/`.table`, formularios y panel derecho). Backend real en Interfaces (Interface/Ethernet/VLAN), Bridge (Bridge/Ports), Addresses, Route List (Comment, Dst. Address, Gateway, Distance, Check Gateway, Interface; alta con Blackhole), IP Pool, ARP, DHCP Server (DHCP/Networks/Leases), DHCP Client, DNS (Settings/Static/Cache), Firewall (Filter   Rules/NAT/Address Lists), Users, Log, Tools → Ping, System (Export, Identity, License, NTP Client, Password, Resources, Update) y Terminal. Sin menús ni pestañas vacías |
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
- **Rutas**: IPv4, tabla principal y `check-gateway=ping` únicamente. No hay
  IPv6, tablas de enrutamiento alternativas, VRF, policy routing/marcas, rutas
  recursivas, ECMP explícito ni routing dinámico (OSPF/BGP/RIP). El failover
  multi-WAN se basa en `distance` + `check-gateway=ping`; el monitor sondea
  cada 500 ms con timeout de 600 ms y retira la ruta tras 2 fallos
  consecutivos. Las rutas `blackhole` no aceptan gateway, interfaz ni
  `check-gateway=ping`. El fallback `-netdev socket` no se usa para la prueba
  multi-WAN (requiere dos TAP reales).
- **Bridge**: bridge software de Linux. No hay offload al switch, STP
  configurable, VLAN filtering ni `hw=yes`.
- **Login**: consola y web propia. Sin SSH, Telnet ni HTTPS. La API HTTP es
  mínima y no sustituye a una API REST completa de RouterOS.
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
  servidor; sin relay, sin option sets ni bootfile/PXE.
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
  paquetes. La contraseña se envía por HTTP sin cifrar, igual que el login
  (no hay TLS). Las respuestas llevan `X-Frame-Options: DENY`,
  `Content-Security-Policy`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy` y `X-Content-Type-Options: nosniff`; los POST con
  `Origin`/`Referer` de otro origen se rechazan con 403.
- **DNS**: reenvío, caché y registros estáticos A (y wildcard `*.` simple),
  sin otros tipos de registro, DoH/DoT ni DNSSEC. `allow-remote-requests` se
  guarda, pero el socket escucha siempre; el filtro de origen queda pendiente.
- **NTP**: solo cliente unicast (SNTP), sin servidor NTP, modo broadcast ni
  autenticación. La sincronización se prueba contra BusyBox `ntpd` en QEMU.
- **Leases**: se guardan como configuración, no en una base separada; no hay
  estado `offered`, `waiting` ni liberación automática al expirar. Las leases
  estáticas (añadidas a mano o importadas sin `expires=`) no caducan, no se
  borran con un DHCP release del cliente y se entregan aunque estén fuera del
  pool; las dinámicas (con `expires=`) siguen el comportamiento anterior.

## Todavía no existe

- Backend real para todos los menús y opciones de RouterOS. La interfaz solo
  muestra las funciones que RouterWR ya tiene implementadas y en uso.
- API binaria o REST completa.
- Winbox.
- IPv6.
- NAT avanzado (`redirect`, `netmap`, helpers de conntrack FTP/SIP) y mangle.
- Cortafuegos con `connection-mark`, raw, queues y cadenas propias.
- VPN (WireGuard, IPsec, L2TP, PPTP, OpenVPN).
- Routing dinámico (OSPF, BGP, RIP).
- Wireless y hotspot.
- SNMP, servidor NTP, scheduler, paquetes y actualizaciones.
- Scripting de RouterOS y modo seguro.
- Licencias, packages y RouterBOOT.

## Hoja de ruta propuesta

1. **v0.2 — Red real**: DHCP servidor, DHCP cliente y DNS completados y
   probados en QEMU.
2. **v0.3 — Gestión**: interfaz web propia y API HTTP mínima.
3. **v0.4 — Servicios**: pools, DNS estático y cliente NTP completados y
   probados en QEMU.
4. **v0.5 — Persistencia y gestión**: logging a fichero, backups, scheduler,
   leases persistentes con disco, HTTPS, más menús y permisos por comando.
5. **v0.6 — ED500**: perfil probado en placa, almacenamiento persistente,
   LEDs, reset, switch y WAN; firewall propio por netlink.
6. **v1.0 — Router completo**: IPv6, VPN, routing dinámico, colas y
   actualización segura (NAT real en v0.10 y rutas/multi-WAN reales en v0.11).

El orden puede cambiar. La regla es no declarar nada como terminado sin una
prueba reproducible.
