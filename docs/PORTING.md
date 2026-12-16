# Portar RouterWR a otra placa

## Contrato de hardware

RouterWR necesita que Linux ya vea la placa. Como mínimo:

- Consola serie y `/dev/console`.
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
- Un reloj monótono (`clock_gettime`) para leases y TTL de caché.

DHCP y DNS son userland puro: no necesitan un driver de placa. Solo necesitan
que Linux exponga la interfaz con su nombre real y que el perfil la traduzca a
`ether1..N`.

RouterWR no carga drivers de hardware. Esa es tarea del kernel o de módulos
propios. Esto mantiene el sistema pequeño y portable.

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
de lanzar RouterWR. Así la configuración y los leases DHCP sobreviven al
reinicio. El initramfs de QEMU es RAM: la configuración se pierde al apagar.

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
