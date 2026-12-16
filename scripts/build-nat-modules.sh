#!/bin/sh
# Optional helper: build the NAT kernel modules for the Malta validation kernel.
# The base kernel tree has CONFIG_NF_NAT disabled, so this script copies it to a
# temporary directory, enables NAT as modules and copies the four .ko files to
# out/nat-modules. The original kernel tree is never modified.
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
BASE=${KERNEL_SRC:-/opt/ros-port/malta-src}
OUT=${NAT_MODULES_OUT:-$HERE/out/nat-modules}
CROSS=${CROSS:-/opt/toolchain/bin/mips-buildroot-linux-gnu-}
TMP=${NAT_MODULES_BUILD:-/tmp/routerwr-nat-build}

if [ -f "$OUT/nf_conntrack.ko" ] && [ -f "$OUT/nf_nat.ko" ] && \
   [ -f "$OUT/iptable_nat.ko" ] && [ -f "$OUT/xt_nat.ko" ] && \
   [ -f "$OUT/xt_MASQUERADE.ko" ]; then
    echo "already built: $OUT"
    exit 0
fi
if [ ! -d "$BASE" ]; then
    echo "missing kernel tree: $BASE" >&2
    exit 1
fi

rm -rf "$TMP"
cp -a "$BASE" "$TMP"
cd "$TMP"
./scripts/config --module NF_NAT --module IP_NF_NAT \
    --module NETFILTER_XT_TARGET_MASQUERADE
make ARCH=mips CROSS_COMPILE="$CROSS" olddefconfig >/dev/null
make ARCH=mips CROSS_COMPILE="$CROSS" -j"${NAT_BUILD_JOBS:-4}" modules
mkdir -p "$OUT"
cp net/netfilter/nf_conntrack.ko "$OUT/"
cp net/netfilter/nf_nat.ko "$OUT/"
cp net/netfilter/xt_nat.ko "$OUT/"
cp net/netfilter/xt_MASQUERADE.ko "$OUT/"
cp net/ipv4/netfilter/iptable_nat.ko "$OUT/"
rm -rf "$TMP"
echo "NAT modules: $OUT"
