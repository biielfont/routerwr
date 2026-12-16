#!/bin/sh
# Optional helper: build a static MIPS iptables-legacy for the QEMU image.
# RouterWR does not link to iptables. It is a separate GPL tool used as the
# firewall backend during validation. Remove it for a product image that must
# not ship GPL binaries.
set -eu

SRC=${IPTABLES_SRC:-/opt/routerwr/src}
PREFIX=${IPTABLES_PREFIX:-/opt/routerwr/iptables}
VERSION=1.8.10
CROSS=${CROSS:-/opt/toolchain/bin/mips-buildroot-linux-gnu-}

if [ -x "$PREFIX/iptables" ]; then
    echo "already built: $PREFIX/iptables"
    exit 0
fi

mkdir -p "$SRC" "$PREFIX"
cd "$SRC"
if [ ! -d "iptables-$VERSION" ]; then
    if [ ! -f "iptables-$VERSION.tar.xz" ]; then
        wget -q "https://www.netfilter.org/projects/iptables/files/iptables-$VERSION.tar.xz"
    fi
    tar xf "iptables-$VERSION.tar.xz"
fi
cd "iptables-$VERSION"

if [ ! -f Makefile ]; then
    PATH="${CROSS%/*}:$PATH" ./configure \
        --host=mips-buildroot-linux-gnu \
        --disable-nftables --enable-static --disable-shared \
        --prefix="$PREFIX"
fi
PATH="${CROSS%/*}:$PATH" make -j4 LDFLAGS=-static

# The normal link is a PIE binary with an interpreter. Relink the same objects
# as a true static executable so it runs in the tiny initramfs.
cd iptables
OBJS=$(ls xtables_legacy_multi-*.o)
"${CROSS}gcc" -static -no-pie -o "$PREFIX/iptables" $OBJS \
    ../extensions/libext.a ../libxtables/.libs/libxtables.a -lm \
    ../libiptc/.libs/libip4tc.a ../extensions/libext4.a \
    ../libiptc/.libs/libip6tc.a ../extensions/libext6.a
chmod 755 "$PREFIX/iptables"

if "${CROSS}readelf" -l "$PREFIX/iptables" | grep -q INTERP; then
    echo "ERROR: iptables is still dynamic" >&2
    exit 1
fi
echo "static iptables: $PREFIX/iptables"
