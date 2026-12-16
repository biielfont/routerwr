#!/bin/sh
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
if [ -z "${KERNEL:-}" ]; then
    if [ -f /opt/routerwr/malta-validation/vmlinux ]; then
        KERNEL=/opt/routerwr/malta-validation/vmlinux
    else
        KERNEL=/opt/ros-port/malta-src/vmlinux
    fi
fi
INITRD=${INITRD:-$HERE/out/routerwr-initramfs.cpio.gz}
MEM=${MEM:-256M}

exec qemu-system-mips \
    -M malta -cpu 24Kf -m "$MEM" \
    -kernel "$KERNEL" -initrd "$INITRD" \
    -append "console=ttyS0 panic=1" \
    -netdev user,id=n0 -device pcnet,netdev=n0 \
    -netdev user,id=n1 -device pcnet,netdev=n1 \
    -nographic -monitor none
