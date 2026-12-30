#!/bin/sh
# Build RouterWR for every cross toolchain available on this machine.
#
# Outputs out/routerwr-<arch> static binaries plus the signed-manifest update
# packages out/routerwr-<arch>.rw (built with scripts/mkpackage.py) whose names
# match the assets that src/update.c picks for each architecture:
#
#   routerwr-x86_64   host build (CC, usually cc)
#   routerwr-mips     CROSS (default /opt/toolchain/bin/mips-buildroot-linux-gnu-gcc)
#   routerwr-arm64    aarch64-linux-gnu-gcc
#   routerwr-armhf    arm-linux-gnueabihf-gcc
#   routerwr-i686     i686-linux-gnu-gcc
#   routerwr-riscv64  riscv64-linux-gnu-gcc
#   routerwr-powerpc  powerpc-linux-gnu-gcc
#
# Missing toolchains are skipped with a notice, so the script works on a
# minimal CI image as well as on a full development box.
#
# Usage:
#   sh scripts/build-arch.sh                 # all available toolchains
#   sh scripts/build-arch.sh routerwr-arm64  # only the named targets
#   RW_NO_INITRAMFS=1 sh scripts/build-arch.sh
#   RW_RELEASE=1 sh scripts/build-arch.sh    # production key, stripped
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
CC=${CC:-cc}
CROSS=${CROSS:-/opt/toolchain/bin/mips-buildroot-linux-gnu-gcc}
mkdir -p "$HERE/out"

if [ "${RW_RELEASE:-0}" = "1" ]; then
    RW_CFLAGS="-D_FORTIFY_SOURCE=2 -fstack-protector-strong"
else
    RW_CFLAGS="-DRW_LICENSE_TEST_KEY"
fi

echo "[web] embedding management assets"
python3 "$HERE/scripts/mkweb.py"

# arch:compiler pairs; the compiler name is looked up in PATH when it is not
# an absolute path.
TARGETS="routerwr-x86_64:$CC
routerwr-mips:$CROSS
routerwr-arm64:aarch64-linux-gnu-gcc
routerwr-armhf:arm-linux-gnueabihf-gcc
routerwr-i686:i686-linux-gnu-gcc
routerwr-riscv64:riscv64-linux-gnu-gcc
routerwr-powerpc:powerpc-linux-gnu-gcc"

WANT="$*"
built=""
skipped=""
RW_VERSION=$(sed -n 's/^#define RW_VERSION "\(.*\)"/\1/p' "$HERE/src/util.h")

for spec in $TARGETS; do
    name=${spec%%:*}
    cc=${spec#*:}
    if [ -n "$WANT" ]; then
        case " $WANT " in
            *" $name "*) ;;
            *) continue ;;
        esac
    fi
    case "$cc" in
        /*) [ -x "$cc" ] || cc_ok=0 ;;
        *) cc_ok=$(command -v "$cc" >/dev/null 2>&1 && echo 1 || echo 0) ;;
    esac
    if [ "${cc_ok:-1}" = "0" ]; then
        echo "[skip] $name: compiler $cc not found"
        skipped="$skipped $name"
        continue
    fi
    echo "[build] $name with $cc"
    make -C "$HERE" clean >/dev/null
    rm -f "$HERE"/src/*.o
    if ! make -C "$HERE" CC="$cc" RW_CFLAGS="$RW_CFLAGS" \
            LDFLAGS="-static -pthread" TARGET="$HERE/out/$name" \
            >"$HERE/out/build-$name.log" 2>&1; then
        echo "error: $name failed; see out/build-$name.log" >&2
        grep -E 'error' "$HERE/out/build-$name.log" | head -10 >&2 || true
        exit 1
    fi
    if grep -E 'warning:' "$HERE/out/build-$name.log" | grep -v getaddrinfo >/dev/null; then
        echo "warning: $name has compiler warnings:"
        grep -E 'warning:' "$HERE/out/build-$name.log" | grep -v getaddrinfo | head -5
    fi
    if [ "${RW_RELEASE:-0}" = "1" ]; then
        strip "$HERE/out/$name" 2>/dev/null || true
        if grep -a -q "RW_TEST_KEY_ENABLED" "$HERE/out/$name"; then
            echo "error: test signing key marker found in $name" >&2
            exit 1
        fi
    fi
    arch=${name#routerwr-}
    python3 "$HERE/scripts/mkpackage.py" --version "$RW_VERSION" \
        --arch "$arch" --binary "$HERE/out/$name" \
        --out "$HERE/out/$name.rw" >/dev/null
    built="$built $name"
done

make -C "$HERE" clean >/dev/null
rm -f "$HERE"/src/*.o

echo
echo "built:${built:- (none)}"
[ -n "$skipped" ] && echo "skipped:$skipped"
for name in $built; do
    ls -l "$HERE/out/$name" | awk '{printf "  %-22s %s bytes\n", $9, $5}'
    [ -f "$HERE/out/$name.rw" ] && \
        ls -l "$HERE/out/$name.rw" | awk '{printf "  %-22s %s bytes\n", $9, $5}'
done

[ "${RW_NO_INITRAMFS:-0}" = "1" ] && exit 0
if [ -x "$HERE/out/routerwr-mips" ] && [ -f "$HERE/out/nat-modules/nf_nat.ko" -o -d /opt/ros-port/malta-src ]; then
    if [ ! -f "$HERE/out/nat-modules/nf_nat.ko" ]; then
        echo "[nat] building NAT kernel modules"
        sh "$HERE/scripts/build-nat-modules.sh" >/dev/null || \
            echo "warning: NAT kernel modules were not built" >&2
    fi
    echo "[initramfs] Malta MIPS validation image"
    "$HERE/scripts/mkinitramfs.sh"
    "$HERE/scripts/mkclient-initramfs.sh"
    ls -l "$HERE/out/routerwr-initramfs.cpio.gz" "$HERE/out/routerwr-client.cpio.gz"
fi
