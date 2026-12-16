#!/bin/sh
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
ROOT="$HERE/out/initramfs-root"
BIN="$HERE/out/routerwr-mips"
BUSYBOX=${BUSYBOX:-/opt/ros-port/busybox-1.36.1/busybox}
# Prefer a pinned validation kernel snapshot (vmlinux + matching .ko files) so
# the tests do not change when the shared /opt/ros-port tree is rebuilt.
if [ -z "${MALTA:-}" ]; then
    if [ -f /opt/routerwr/malta-validation/vmlinux ]; then
        MALTA=/opt/routerwr/malta-validation
    else
        MALTA=/opt/ros-port/malta-src
    fi
fi

if [ ! -x "$BIN" ]; then
    echo "missing $BIN; run scripts/build.sh first" >&2
    exit 1
fi

rm -rf "$ROOT"
mkdir -p "$ROOT/bin" "$ROOT/sbin" "$ROOT/etc" "$ROOT/proc" "$ROOT/sys"
mkdir -p "$ROOT/dev" "$ROOT/tmp" "$ROOT/var/log" "$ROOT/var/run" "$ROOT/run" "$ROOT/rw" "$ROOT/lib/modules"
chmod 1777 "$ROOT/tmp"

cp "$BIN" "$ROOT/init"
chmod 755 "$ROOT/init"

# Test fixture: exercises /import for the DHCP/DNS menus. It is not loaded at
# boot; the network test imports it explicitly.
cat > "$ROOT/etc/routerwr-import.conf" <<'EOF'
/ip dns set enabled=yes allow-remote-requests=yes cache-size=64 servers="10.0.2.3"
/ip dhcp-server add interface="ether2" address-pool="192.168.89.100-192.168.89.150" lease-time=1h
/ip dhcp-server network add address="192.168.89.0/24" gateway="192.168.89.1" dns-server="192.168.89.1" domain="import.lan"
/ip dhcp-server lease add address="192.168.89.100" mac-address="52:54:00:aa:bb:02" hostname="importclient" expires=2000000000
/ip dhcp-client add interface="ether1" add-default-route=no use-peer-dns=no disabled=yes
/ip pool add name="importpool" ranges="192.168.90.100-192.168.90.120"
/ip dns static add name="import.lan" address="192.168.90.1"
/ip route add dst-address="203.0.113.0/24" blackhole=yes distance=10 comment="importblackhole"
/system ntp client set enabled=yes servers="10.0.2.2"
EOF

if [ -x "$BUSYBOX" ]; then
    cp "$BUSYBOX" "$ROOT/bin/busybox"
    chmod 755 "$ROOT/bin/busybox"
    for a in sh mount insmod ls cat echo sleep dmesg ping ip ifconfig ps free df sync poweroff reboot mkdir rm cp mv wget sha256sum ssl_client; do
        ln -sf busybox "$ROOT/bin/$a"
    done
fi

# Optional validation backend. RouterWR never needs it to boot; it only uses it
# to enforce /ip firewall rules when the kernel has the legacy tables.
IPTABLES=${IPTABLES:-/opt/routerwr/iptables/iptables}
if [ -x "$IPTABLES" ]; then
    cp "$IPTABLES" "$ROOT/sbin/iptables"
    chmod 755 "$ROOT/sbin/iptables"
    echo "  firewall backend: iptables"
fi

# Kernel modules needed by the Malta validation kernel. On a real board these
# can be built-in or live in /lib/modules/<release>.
# A module listed in modules.builtin is already in vmlinux: loading the stale
# .ko would abort with "exports duplicate symbol".
module_is_builtin() {
    [ -f "$MALTA/modules.builtin" ] || return 1
    grep -q "/$1\.ko\$" "$MALTA/modules.builtin"
}

mod_is_stale() {
    [ -f "$MALTA/vmlinux" ] && [ "$1" -ot "$MALTA/vmlinux" ]
}

copy_mod() {
    name=$1
    path=$2
    if module_is_builtin "$name"; then
        echo "  module $name (built-in)"
        return 0
    fi
    f=$(find "$MALTA" -path "*/$path" 2>/dev/null | head -1)
    if [ -n "$f" ]; then
        if mod_is_stale "$f"; then
            echo "  module $name (stale, skipped)"
            return 0
        fi
        cp "$f" "$ROOT/lib/modules/$name.ko"
        echo "  module $name"
    fi
}

copy_mod libcrc32c lib/libcrc32c.ko
copy_mod llc net/llc/llc.ko
copy_mod stp net/802/stp.ko
copy_mod garp net/802/garp.ko
copy_mod bridge net/bridge/bridge.ko
copy_mod 8021q net/8021q/8021q.ko
copy_mod x_tables net/netfilter/x_tables.ko
copy_mod ip_tables net/ipv4/netfilter/ip_tables.ko
copy_mod iptable_filter net/ipv4/netfilter/iptable_filter.ko
copy_mod nf_defrag_ipv4 net/ipv4/netfilter/nf_defrag_ipv4.ko
copy_mod nf_defrag_ipv6 net/ipv6/netfilter/nf_defrag_ipv6.ko
# NAT modules for the validation kernel. They live in out/nat-modules when
# built by scripts/build-nat-modules.sh; otherwise look in the kernel tree.
# nf_conntrack must come from the same build: the extension IDs depend on
# CONFIG_NF_NAT.
NAT_MODULES=${NAT_MODULES:-$HERE/out/nat-modules}
copy_nat_mod() {
    name=$1
    rel=$2
    if module_is_builtin "$name"; then
        echo "  module $name (built-in)"
        return 0
    fi
    if [ -f "$NAT_MODULES/$name.ko" ] && ! mod_is_stale "$NAT_MODULES/$name.ko"; then
        cp "$NAT_MODULES/$name.ko" "$ROOT/lib/modules/$name.ko"
        echo "  module $name"
    else
        copy_mod "$name" "$rel"
    fi
}
copy_nat_mod nf_conntrack net/netfilter/nf_conntrack.ko
copy_mod nf_reject_ipv4 net/ipv4/netfilter/nf_reject_ipv4.ko
copy_mod ipt_REJECT net/ipv4/netfilter/ipt_REJECT.ko
copy_mod xt_tcpudp net/netfilter/xt_tcpudp.ko
copy_mod xt_state net/netfilter/xt_state.ko
copy_nat_mod nf_nat net/netfilter/nf_nat.ko
copy_nat_mod iptable_nat net/ipv4/netfilter/iptable_nat.ko
copy_nat_mod xt_nat net/netfilter/xt_nat.ko
copy_nat_mod xt_MASQUERADE net/netfilter/xt_MASQUERADE.ko

(cd "$ROOT" && find . -print0 | cpio --null -o -H newc --owner=0:0 2>/dev/null | gzip -9) \
    > "$HERE/out/routerwr-initramfs.cpio.gz"

echo "initramfs: $HERE/out/routerwr-initramfs.cpio.gz"
