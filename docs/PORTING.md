# Portar RouterWR a otra placa

## Un binario, todas las arquitecturas

RouterWR es C11 + POSIX sin dependencias externas (solo la libc y pthreads), así
que el mismo código compila para cualquier arquitectura con un toolchain de
Linux. `scripts/build-arch.sh` genera los binarios estáticos y, junto a cada
uno, su paquete `.rw` (`scripts/mkpackage.py`); el auto-actualizador
(`src/update.c`) busca `routerwr-<arch>.rw` en el release:

| Binario            | Compilador                     | `uname -m` típico     |
|--------------------|--------------------------------|-----------------------|
| `routerwr-x86_64`  | `cc` (host)                    | `x86_64`              |
| `routerwr-mips`    | `mips-buildroot-linux-gnu-gcc` | `mips`                |
| `routerwr-arm64`   | `aarch64-linux-gnu-gcc`        | `aarch64` / `arm64`   |
| `routerwr-armhf`   | `arm-linux-gnueabihf-gcc`      | `armv7l` / `armv6l`   |
| `routerwr-i686`    | `i686-linux-gnu-gcc`           | `i386..i686`          |
| `routerwr-riscv64` | `riscv64-linux-gnu-gcc`        | `riscv64`             |
| `routerwr-powerpc` | `powerpc-linux-gnu-gcc`        | `ppc` / `ppc64`       |

`scripts/build-arch.sh` genera `routerwr-<arch>` y su paquete
`routerwr-<arch>.rw` (cabecera `RWRW1` + binario) en `out/`; el release publica
solo los `.rw` de las 7 arquitecturas y, para x86_64, la **ISO instalador**
`routerwr-x86_64.iso` generada por `scripts/mkimage-x86.sh` (BIOS+UEFI;
instala en disco FAT32 con persistencia en `/persist`).

```bash
sh scripts/build-arch.sh                 # compila todas las toolchains disponibles + .rw
sh scripts/build-arch.sh routerwr-arm64  # solo una
RW_RELEASE=1 RW_NO_INITRAMFS=1 sh scripts/build-arch.sh   # release, clave de producción
python3 tests/arch_selftest.py           # ejecuta cada binario con qemu-user
sh scripts/mkimage-x86.sh                # ISO instalador x86_64 (busybox-static, xorriso, GRUB, kmod, squashfs-tools)
python3 tests/image_selftest.py          # instala en disco virtual y prueba persistencia en QEMU BIOS/UEFI
```

Si falta una toolchain, el script la omite con `[skip]` y sigue; la CI instala
`gcc-*-linux-gnu` y `libc6-dev-*-cross` para todas. Los binarios son estáticos
(`-static -pthread`), por lo que funcionan igual en sistemas glibc o musl.

## Modo servicio: RouterWR sobre cualquier Linux

Además de correr como `init` (PID 1) dentro de un initramfs, RouterWR puede
ejecutarse como **servicio** en un Linux normal (systemd, OpenRC, contenedor,
máquina virtual) con el mismo binario:

```bash
routerwr --service                      # demonio: servicios + web en segundo plano
routerwr --service --web-port 8080 --web-bind 127.0.0.1
sudo sh scripts/install.sh              # instala en /usr/sbin/routerwr + unidad systemd/OpenRC
sudo sh scripts/install.sh --from dist  # desde un release descargado
sudo sh scripts/install.sh --uninstall
```

`--service` activa el acceso a hardware (netlink, iptables, sysctls) sin exigir
PID 1 — hay que lanzarlo como root — y arranca lo mismo que en PID 1: firewall,
interfaces (también los dispositivos WireGuard sobre `/dev/net/tun`), rutas,
licencia, DHCP, DNS, NTP, scheduler, netwatch, SNMP, web
(HTTP + HTTPS) y SSH (si está habilitado). La configuración vive en
`/etc/routerwr.conf` y el log en `/var/log/routerwr.log`.
`scripts/routerwr.service` es la unidad systemd de referencia (admite
`NetworkNamespacePath=/run/netns/routerwr` para no tocar la red del host). Sin
systemd/OpenRC el instalador deja el comando manual.

La web escucha por defecto en TCP 80 (todas las direcciones) y HTTPS en TCP 443
con un certificado autofirmado ECDSA P-256 propio generado en
`etc/routerwr-tls.crt`/`.key` (clave 0600); el SSH escucha en TCP 22 solo si se
habilita con `/system ssh set enabled=yes` (host key ECDSA P-256 en
`etc/routerwr-ssh-host.key`). `--web-port` y `--web-bind` cambian el puerto y la
dirección del HTTP; HTTPS, SSH, redirect y expiración de sesión se configuran
en caliente con `/system web set` y `/system ssh set` sin tocar el código. TLS
y SSH son C puro dentro del binario: no necesitan OpenSSL, libssh ni ningún
demonio externo en la placa. WireGuard también: su Noise_IKpsk2 se implementa
en `src/wg.c` con la criptografía de `src/crypto.c` y solo necesita
`/dev/net/tun` y UDP; no usa el módulo `wireguard` del kernel ni el binario
`wg`. La sección "Contrato de hardware" lista los requisitos del TUN.

## Contrato de hardware

RouterWR necesita que Linux ya vea la placa. Como mínimo:

- Consola serie y `/dev/console` (o ningún dispositivo de consola en modo
  servicio).
- `/proc`, `/sys` y `devtmpfs`.
- IPv4 y netlink.
- Interfaz por puerto físico (DSA, switch o NIC normal).
- Para bridge: módulo `bridge` (o `CONFIG_BRIDGE=y`).
- Para VLAN: módulo `8021q` (o `CONFIG_VLAN_8021Q=y`).
- Para firewall: `ip_tables`/`iptable_filter` y un `iptables` disponible.
- Para NAT: `nf_conntrack` construido con `CONFIG_NF_NAT=m`, `nf_nat`,
  `iptable_nat`, `xt_nat`, `xt_MASQUERADE` y `xt_tcpudp` (o equivalentes
  integrados en el kernel). RouterWR los carga al arrancar; en el kernel Malta
  de validación se compilan con `scripts/build-nat-modules.sh`.
- Sockets UDP/TCP, broadcast y multicast para DHCP (67/68) y DNS (53).
- Para WireGuard: `/dev/net/tun` (`CONFIG_TUN=y`; el módulo `wireguard` del
  kernel **no** es necesario, RouterWR hace el protocolo) y UDP en el
  `listen-port` de cada interfaz (13231 por defecto).
- Un reloj monótono (`clock_gettime`) para leases, TTL de caché y timers de
  WireGuard.

DHCP y DNS son userland puro: no necesitan un driver de placa. Solo necesitan
que Linux exponga la interfaz con su nombre real y que el perfil la traduzca a
`ether1..N`.

RouterWR no carga drivers de hardware. Esa es tarea del kernel o de módulos
propios. Esto mantiene el sistema pequeño y portable.

## Arranque en modo servicio (systemd)

```ini
[Unit]
Description=RouterWR router
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/sbin/routerwr --service
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

En un host que ya tiene su red gestionada por NetworkManager/systemd-networkd,
ejecuta RouterWR en su propio network namespace (`ip netns add routerwr`,
`NetworkNamespacePath=/run/netns/routerwr` en la unidad, o
`unshare -n routerwr --service`) para que sus direcciones, rutas y firewall no
choquen con los del host. En un router dedicado, en cambio, interesa que gestione
las interfaces reales.

## Añadir un perfil de placa

En `src/board.c`, dentro de `board_detect()`, añade un bloque:

```c
if (strstr(model, "MiPlaca")) {
    rw_strlcpy(g_board.id, "miplaca", sizeof(g_board.id));
    rw_strlcpy(g_board.name, "miplaca", sizeof(g_board.name));
    rw_strlcpy(g_board.model, "Mi Router", sizeof(g_board.model));
    rw_strlcpy(g_board.storage, "/flash/rw/routerwr", sizeof(g_board.storage));
    board_add_port("ether1", "lan1");
    board_add_port("ether2", "lan2");
    board_add_port("ether3", "wan");
}
```

- `logical` es el nombre que ve el usuario (`ether1`).
- `osname` es el nombre real de Linux (`lan1`, `eth0`).
- El orden de `board_add_port` define los números de interfaz.
- Si un puerto no existe, RouterWR lo marca como inválido y no rompe el resto.

## Almacenamiento

`g_board.storage` describe el almacenamiento previsto. La ruta real la decide
`board_config_path()`:

- Perfil `ed500` con `/flash/rw` montado:
  `/flash/rw/routerwr/routerwr.conf`.
- Resto: `/etc/routerwr.conf`.

En una placa con NAND persistente, monta la partición en `/flash/rw` **antes**
de lanzar RouterWR. Así la configuración, los leases DHCPv4 (`routerwr.conf`),
los leases DHCPv6 (`routerwr-dhcp6-leases.state`) y la caché DNS
(`routerwr-dns-cache.state`, mismo directorio que `board_config_path()`)
sobreviven al reinicio (v0.31.0). El initramfs de QEMU es RAM: la
configuración se pierde al apagar.

El guardado es atómico (temporal + `fsync` + `rename`). Si el almacenamiento
falla, RouterWR sigue funcionando en memoria y avisa por el log; no bloquea la
consola ni los servicios.

## ED500: plan concreto

El ED500 es un MIPS32 big-endian (GRX350) con:

- Kernel Linux 5.6.3 del proyecto.
- Consola `ttyLTQ0` a 115200.
- Puertos DSA `lan1..lan4` y PHY XWAY.
- NAND con `rootfs_0` y `/flash/rw`.
- WAN xDSL VRX518, sin driver en RouterOS.

Pasos, sin tocar la NAND desde RouterWR:

1. Compilar `routerwr` como MIPS BE estático con la toolchain del proyecto.
2. Crear un initramfs de prueba con `/init` = routerwr y los módulos.
3. Arrancar por TFTP/RAM con el kernel del ED500.
4. Verificar que `board_detect()` elige el perfil `ed500` y que
   `/interface print` muestra `ether1..ether4` sobre `lan1..lan4`.
5. Probar IP, ruta, ping, bridge, VLAN, DHCP y DNS **en RAM**.
6. Solo después, mover el initramfs a un `.y3` o a la NAND, con backup y consola.
7. Añadir drivers propios de LED, reset, switch y WAN en fases separadas.

El perfil `ed500` ya existe en `src/board.c`. No se ha probado en la placa.

## Hardware propio

Para fabricar hardware propio, lo más simple es:

- Elegir un SoC con soporte Linux mainline o un kernel propio estable.
- Exponer cada puerto como interfaz Linux (DSA o driver propio).
- Dejar que RouterWR haga bridge, VLAN, IP, rutas y firewall.
- Añadir un perfil de placa con los nombres reales.

Ventaja: el mismo binario y la misma configuración sirven para QEMU, ED500 y
hardware nuevo. Lo único que cambia es el perfil de la placa y los drivers del
kernel.

## Lo que RouterWR no hace todavía

- No programa el switch (offload). Usa el bridge software de Linux.
- No controla LEDs, botones ni reset.
- No habla con PHY ni con la WAN xDSL.
- No tiene OTA, A/B ni recuperación.

Esas piezas se añadirán como módulos del HAL, no dentro del CLI.
