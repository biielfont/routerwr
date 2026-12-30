#!/bin/sh
# Build a bootable RouterWR x86_64 live ISO.
#
# The image contains the Linux virt kernel and modules from Alpine Linux
# (pinned release, downloaded on first build and cached under
# out/image-cache/), a BusyBox static userland and the RouterWR x86_64 binary
# as PID 1. It boots on BIOS and UEFI machines/VMs; write it to a USB stick
# or attach it as a CD-ROM. This is a live (RAM) image: configuration changes
# are lost on reboot until the persistent storage roadmap item is done.
#
# Requirements (Debian/Ubuntu/Kali):
#   busybox-static xorriso grub-pc-bin grub-efi-amd64-bin mtools cpio gzip
#
# Usage:
#   sh scripts/mkimage-x86.sh
#   RW_ALPINE_RELEASE=v3.25 sh scripts/mkimage-x86.sh
#   RW_IMAGE_CACHE=/path/to/cache sh scripts/mkimage-x86.sh
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
OUT="$HERE/out"
BIN="$OUT/routerwr-x86_64"
ISO="$OUT/routerwr-x86_64.iso"
ALPINE_RELEASE=${RW_ALPINE_RELEASE:-v3.25}
ALPINE_BASE=${RW_ALPINE_BASE:-https://dl-cdn.alpinelinux.org/alpine/$ALPINE_RELEASE/releases/x86_64/netboot}
CACHE=${RW_IMAGE_CACHE:-$OUT/image-cache}
ROOT="$OUT/image-root"
ISO_ROOT="$OUT/image-iso"

if [ ! -x "$BIN" ]; then
    echo "missing $BIN; run sh scripts/build-arch.sh routerwr-x86_64 first" >&2
    exit 1
fi

if [ -z "${BUSYBOX:-}" ]; then
    for candidate in /bin/busybox /usr/bin/busybox "$(command -v busybox 2>/dev/null || true)"; do
        if [ -n "$candidate" ] && [ -x "$candidate" ]; then
            BUSYBOX="$candidate"
            break
        fi
    done
fi
if [ -z "${BUSYBOX:-}" ] || [ ! -x "$BUSYBOX" ]; then
    echo "busybox not found; install busybox-static (or set BUSYBOX)" >&2
    exit 1
fi
for tool in xorriso grub-mkrescue cpio gzip curl; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "missing build tool: $tool" >&2
        exit 1
    fi
done
if ! "$BUSYBOX" --list 2>/dev/null | grep -qx modprobe; then
    echo "$BUSYBOX has no modprobe applet" >&2
    exit 1
fi

mkdir -p "$CACHE"
fetch_cached() {
    name=$1
    dest="$CACHE/$name"
    if [ ! -s "$dest" ]; then
        echo "[image] downloading $ALPINE_BASE/$name"
        curl -fsSL --retry 3 -m 300 -o "$dest.tmp" "$ALPINE_BASE/$name"
        mv "$dest.tmp" "$dest"
    fi
}
fetch_cached vmlinuz-virt
fetch_cached initramfs-virt

echo "[image] assembling initramfs"
rm -rf "$ROOT" "$ISO_ROOT"
mkdir -p "$ROOT/bin" "$ROOT/sbin" "$ROOT/etc" "$ROOT/proc" "$ROOT/sys" \
         "$ROOT/dev" "$ROOT/tmp" "$ROOT/run" "$ROOT/var/log" "$ROOT/etc/routerwr" \
         "$ROOT/lib"

# Kernel modules and dependency metadata from Alpine's virt initramfs.
MODTMP="$CACHE/extract"
rm -rf "$MODTMP"
mkdir -p "$MODTMP"
(cd "$MODTMP" && gzip -dc "$CACHE/initramfs-virt" | cpio -idmu --quiet 2>/dev/null)
if [ ! -d "$MODTMP/usr/lib/modules" ]; then
    echo "Alpine initramfs-virt did not contain usr/lib/modules" >&2
    exit 1
fi
cp -a "$MODTMP/usr/lib/modules" "$ROOT/lib/modules"
rm -rf "$MODTMP"
KV=$(ls "$ROOT/lib/modules" | head -1)
if [ -z "$KV" ] || [ ! -f "$ROOT/lib/modules/$KV/modules.dep" ]; then
    echo "cannot determine kernel modules directory" >&2
    exit 1
fi
echo "[image] kernel modules: $KV"

cp "$BUSYBOX" "$ROOT/bin/busybox"
chmod 755 "$ROOT/bin/busybox"
for applet in sh mount umount modprobe insmod rmmod lsmod ip ifconfig udhcpc \
              cat echo sleep ls mkdir rmdir rm cp mv dmesg sync poweroff reboot \
              halt wget sha256sum grep sed awk sort head tail free ps df kill \
              killall route netstat nslookup ping sysctl mdev mountpoint chmod \
              chown id uname date printf test true false expr tr cut tee xargs \
              find which; do
    ln -sf busybox "$ROOT/bin/$applet"
done
ln -sf ../bin/busybox "$ROOT/sbin/modprobe"
ln -sf ../bin/busybox "$ROOT/sbin/insmod"
ln -sf ../bin/busybox "$ROOT/sbin/rmmod"
ln -sf ../bin/busybox "$ROOT/sbin/lsmod"
ln -sf ../bin/busybox "$ROOT/sbin/ip"
ln -sf ../bin/busybox "$ROOT/sbin/ifconfig"
ln -sf ../bin/busybox "$ROOT/sbin/udhcpc"

cp "$BIN" "$ROOT/routerwr"
chmod 755 "$ROOT/routerwr"

cat > "$ROOT/etc/routerwr.conf" <<'EOF'
# Portable RouterWR configuration
/system identity set name="RouterWR"
/ip dhcp-client add interface="ether1" add-default-route=yes use-peer-dns=yes
EOF

cat > "$ROOT/init" <<'EOF'
#!/bin/busybox sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
/bin/mount -t proc proc /proc 2>/dev/null
/bin/mount -t sysfs sysfs /sys 2>/dev/null
/bin/mount -t devtmpfs devtmpfs /dev 2>/dev/null
/bin/mkdir -p /dev/pts /tmp /run /var/log /etc/routerwr
/bin/mount -t devpts devpts /dev/pts 2>/dev/null
/bin/mount -t tmpfs tmpfs /tmp 2>/dev/null
/bin/mount -t tmpfs tmpfs /run 2>/dev/null
# Load common virt/VM and physical NIC drivers available in the virt kernel.
for m in virtio_net virtio_blk e1000 e1000e vmxnet3 r8169 8139too 8139cp \
         pcnet32 igb igbvf ixgbe tg3 ena hv_netvsc xen-netfront forcedeth \
         alx atl1c via-rhine sis900 ne2k-pci; do
    /sbin/modprobe "$m" 2>/dev/null
done
/bin/ip link set lo up 2>/dev/null
# RouterWR takes over as PID 1: it mounts /proc, /sys and /dev if needed,
# brings up the configured interfaces and starts the services and web UI.
exec /routerwr
EOF
chmod 755 "$ROOT/init"

(cd "$ROOT" && find . -print0 | cpio --null -o -H newc --owner=0:0 2>/dev/null | gzip -9) \
    > "$OUT/initramfs-x86_64.cpio.gz"

echo "[image] building GRUB ISO (BIOS + UEFI)"
mkdir -p "$ISO_ROOT/boot/grub"
cp "$CACHE/vmlinuz-virt" "$ISO_ROOT/boot/vmlinuz-virt"
cp "$OUT/initramfs-x86_64.cpio.gz" "$ISO_ROOT/boot/initramfs-x86_64.cpio.gz"
cat > "$ISO_ROOT/boot/grub/grub.cfg" <<'EOF'
set default=0
set timeout=5
set timeout_style=menu
insmod all_video
serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial

menuentry "RouterWR live (VGA / teclado)" {
    linux /boot/vmlinuz-virt console=ttyS0,115200 console=tty0 loglevel=4
    initrd /boot/initramfs-x86_64.cpio.gz
}

menuentry "RouterWR live (consola serie 115200)" {
    linux /boot/vmlinuz-virt console=tty0 console=ttyS0,115200 loglevel=4
    initrd /boot/initramfs-x86_64.cpio.gz
}

menuentry "RouterWR live (VGA, modo debug)" {
    linux /boot/vmlinuz-virt console=ttyS0,115200 console=tty0 loglevel=7
    initrd /boot/initramfs-x86_64.cpio.gz
}
EOF

rm -f "$ISO"
grub-mkrescue -o "$ISO" "$ISO_ROOT" > "$OUT/mkimage-x86.log" 2>&1 || {
    tail -20 "$OUT/mkimage-x86.log" >&2
    echo "grub-mkrescue failed; see out/mkimage-x86.log" >&2
    exit 1
}
ls -l "$ISO" "$OUT/initramfs-x86_64.cpio.gz" | awk '{printf "  %-24s %s bytes\n", $9, $5}'
echo "image: $ISO"
