#!/bin/sh
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
CROSS=${CROSS:-/opt/toolchain/bin/mips-buildroot-linux-gnu-gcc}
CC=${CC:-cc}

mkdir -p "$HERE/out"

echo "[web] embedding management assets"
python3 "$HERE/scripts/mkweb.py"

echo "[1/3] host build"
make -C "$HERE" clean >/dev/null
rm -f "$HERE"/src/*.o
make -C "$HERE" CC="$CC" TARGET="$HERE/out/routerwr-host"

echo "[2/3] MIPS big-endian static build"
make -C "$HERE" clean >/dev/null
rm -f "$HERE"/src/*.o
make -C "$HERE" CC="$CROSS" LDFLAGS="-static -pthread" TARGET="$HERE/out/routerwr-mips"

echo "[3/3] initramfs"
if [ ! -f "$HERE/out/nat-modules/nf_nat.ko" ] && [ -d /opt/ros-port/malta-src ]; then
    echo "[nat] building NAT kernel modules"
    sh "$HERE/scripts/build-nat-modules.sh" >/dev/null || \
        echo "warning: NAT kernel modules were not built" >&2
fi
"$HERE/scripts/mkinitramfs.sh"
"$HERE/scripts/mkclient-initramfs.sh"

ls -l "$HERE/out/routerwr-host" "$HERE/out/routerwr-mips" \
      "$HERE/out/routerwr-initramfs.cpio.gz" \
      "$HERE/out/routerwr-client.cpio.gz"
