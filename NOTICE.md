# Aviso de propiedad y terceros

El código de RouterWR (`src/`, `scripts/`, `docs/`) es propiedad del autor del
proyecto. No se publica con una licencia de código abierto.

RouterWR no contiene código, binarios ni recursos de MikroTik. RouterOS es una
marca de MikroTik. El proyecto es independiente.

La imagen de prueba en QEMU usa componentes de terceros con sus propias
licencias:

- **Linux** (GPLv2): kernel del sistema.
- **BusyBox** (GPLv2): shell y utilidades del initramfs de prueba.
- **iptables** (GPLv2): ejecutable separado para validar el filtrado. No está
  enlazado con RouterWR y se puede quitar de la imagen.

Para distribuir un producto hay que cumplir las licencias de esos componentes
y decidir si se mantienen o se sustituyen. El núcleo de RouterWR no depende de
`iptables` para arrancar ni para la configuración.
