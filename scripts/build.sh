#!/bin/sh
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
CROSS=${CROSS:-/opt/toolchain/bin/mips-buildroot-linux-gnu-gcc}
CC=${CC:-cc}
# Local and QEMU test builds also trust tests/keys/test-key.json so the
# license tests can sign keys offline. Release builds set RW_RELEASE=1 and
# only trust the production public key.
if [ "${RW_RELEASE:-0}" = "1" ]; then
    RW_CFLAGS="-D_FORTIFY_SOURCE=2 -fstack-protector-strong"
else
    RW_CFLAGS="-DRW_LICENSE_TEST_KEY"
fi

mkdir -p "$HERE/out"

echo "[web] embedding management assets"
python3 "$HERE/scripts/mkweb.py"

echo "[1/3] host build"
make -C "$HERE" clean >/dev/null
rm -f "$HERE"/src/*.o
make -C "$HERE" CC="$CC" RW_CFLAGS="$RW_CFLAGS" TARGET="$HERE/out/routerwr-host"

echo "[2/3] MIPS big-endian static build"
make -C "$HERE" clean >/dev/null
rm -f "$HERE"/src/*.o
make -C "$HERE" CC="$CROSS" RW_CFLAGS="$RW_CFLAGS" LDFLAGS="-static -pthread" TARGET="$HERE/out/routerwr-mips"

if [ "${RW_RELEASE:-0}" = "1" ]; then
    echo "[release] stripping binaries and checking for test key material"
    strip "$HERE/out/routerwr-host" 2>/dev/null || true
    MSTRIP="${CROSS%gcc}strip"
    if [ -x "$MSTRIP" ] || command -v "$MSTRIP" >/dev/null 2>&1; then
        "$MSTRIP" "$HERE/out/routerwr-mips" || true
    fi
    if grep -a -q "RW_TEST_KEY_ENABLED" "$HERE/out/routerwr-host" "$HERE/out/routerwr-mips"; then
        echo "error: test signing key marker found in a release binary" >&2
        exit 1
    fi
fi

if [ "${RW_NO_INITRAMFS:-0}" = "1" ]; then
    echo "[3/3] initramfs skipped (RW_NO_INITRAMFS=1)"
    ls -l "$HERE/out/routerwr-host" "$HERE/out/routerwr-mips"
    exit 0
fi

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
