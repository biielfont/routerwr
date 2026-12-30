#!/bin/sh
# Build the RouterWR x86_64 installer ISO.
#
# The ISO boots straight into the RouterWR installer on the local console
# (VGA/keyboard; serial only mirrors installer log lines). The installer
# partitions the selected disk (MBR, one FAT32 partition starting at sector
# 2048 with GRUB BIOS core.img embedded in the gap), formats it, and copies
# the kernel, the system initramfs, the RouterWR binary and the GRUB
# BIOS/UEFI boot files onto it. The installed system boots from disk with
# persistent /etc (configuration, licenses, backups) and /var/log.
#
# The image contains the Alpine Linux virt kernel and modules (pinned
# release, downloaded on first build and cached under out/image-cache/), a
# BusyBox static userland and the RouterWR x86_64 binary.
#
# Requirements (Debian/Ubuntu/Kali):
#   busybox-static xorriso grub-pc-bin grub-efi-amd64-bin mtools cpio gzip
#   curl kmod squashfs-tools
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
IROOT="$OUT/installer-root"
ISO_ROOT="$OUT/image-iso"
VERSION=$(sed -n 's/^#define RW_VERSION "\(.*\)"/\1/p' "$HERE/src/util.h")
GRUB_PC=/usr/lib/grub/i386-pc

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
for tool in xorriso grub-mkrescue grub-mkimage grub-mkstandalone \
            cpio gzip curl depmod unsquashfs; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "missing build tool: $tool" >&2
        exit 1
    fi
done
if [ ! -d "$GRUB_PC" ]; then
    echo "missing GRUB i386-pc modules in $GRUB_PC (install grub-pc-bin)" >&2
    exit 1
fi
for applet in modprobe mkdosfs mount umount findfs partprobe dd; do
    if ! "$BUSYBOX" --list 2>/dev/null | grep -qx "$applet"; then
        echo "$BUSYBOX has no $applet applet" >&2
        exit 1
    fi
done

mkdir -p "$CACHE"
fetch_cached() {
    name=$1
    dest="$CACHE/$name"
    if [ ! -s "$dest" ]; then
        echo "[image] downloading $ALPINE_BASE/$name"
        curl -fsSL --retry 3 -m 600 -o "$dest.tmp" "$ALPINE_BASE/$name"
        mv "$dest.tmp" "$dest"
    fi
}
fetch_cached vmlinuz-virt
fetch_cached initramfs-virt
fetch_cached modloop-virt

echo "[image] assembling kernel modules"
rm -rf "$ROOT" "$IROOT" "$ISO_ROOT"
mkdir -p "$ROOT/bin" "$ROOT/sbin" "$ROOT/etc" "$ROOT/proc" "$ROOT/sys" \
         "$ROOT/dev" "$ROOT/tmp" "$ROOT/run" "$ROOT/var/log" "$ROOT/etc/routerwr" \
         "$ROOT/lib" "$ROOT/persist" "$ROOT/mnt"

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

# Storage, HID and TUN modules that Alpine's netboot initramfs leaves in
# modloop-virt (the virt kernel has ahci/ata_piix/libata built in, but not
# sd_mod/sr_mod/nvme/vfat's helpers beyond those already copied above).
MLOOP="${TMPDIR:-/tmp}/rw-modloop-$$"
rm -rf "$MLOOP"
mkdir -p "$MLOOP"
unsquashfs -no-progress -d "$MLOOP" "$CACHE/modloop-virt" >/dev/null 2>&1 || {
    echo "cannot extract $CACHE/modloop-virt" >&2
    exit 1
}
MSRC="$MLOOP/modules/$KV/kernel"
[ -d "$MSRC" ] || MSRC=$(find "$MLOOP" -type d -path "*/modules/$KV/kernel" | head -1)
if [ -z "$MSRC" ] || [ ! -d "$MSRC" ]; then
    echo "modloop-virt has no modules/$KV/kernel" >&2
    exit 1
fi
for rel in drivers/scsi/sd_mod.ko drivers/scsi/sr_mod.ko drivers/cdrom/cdrom.ko \
           drivers/nvme/host/nvme.ko drivers/nvme/host/nvme-core.ko \
           drivers/hid/hid.ko drivers/hid/uhid.ko drivers/hid/hid-generic.ko \
           drivers/hid/usbhid/usbhid.ko drivers/net/tun.ko; do
    if [ -f "$MSRC/$rel" ]; then
        dst="$ROOT/lib/modules/$KV/kernel/$rel"
        mkdir -p "$(dirname "$dst")"
        cp "$MSRC/$rel" "$dst"
    else
        echo "[image] warning: $rel not found in modloop-virt" >&2
    fi
done
rm -rf "$MLOOP"
depmod -b "$ROOT" "$KV" 2>"$OUT/depmod.log" || {
    cat "$OUT/depmod.log" >&2
    echo "depmod failed" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# System initramfs: boots the installed router from disk with persistent /etc
# and /var/log bind-mounted from the FAT32 partition that holds the binary.
# ---------------------------------------------------------------------------
cp "$BUSYBOX" "$ROOT/bin/busybox"
chmod 755 "$ROOT/bin/busybox"
for applet in sh mount umount modprobe insmod rmmod lsmod ip ifconfig udhcpc \
              cat echo sleep ls mkdir rmdir rm cp mv dmesg sync poweroff reboot \
              halt wget sha256sum grep sed awk sort head tail free ps df kill \
              killall route netstat nslookup ping sysctl mdev mountpoint chmod \
              chown id uname date printf test true false expr tr cut tee xargs \
              find which findfs readlink stat touch ln; do
    ln -sf busybox "$ROOT/bin/$applet"
done
for applet in modprobe insmod rmmod lsmod ip ifconfig udhcpc; do
    ln -sf ../bin/busybox "$ROOT/sbin/$applet"
done

cp "$BIN" "$ROOT/routerwr"
chmod 755 "$ROOT/routerwr"

cat > "$ROOT/init" <<'EOF'
#!/bin/busybox sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
/bin/mount -t proc proc /proc 2>/dev/null
/bin/mount -t sysfs sysfs /sys 2>/dev/null
/bin/mount -t devtmpfs devtmpfs /dev 2>/dev/null
/bin/mkdir -p /dev/pts /tmp /run /var/log /etc /persist 2>/dev/null
/bin/mount -t devpts devpts /dev/pts 2>/dev/null
/bin/mount -t tmpfs tmpfs /tmp 2>/dev/null
/bin/mount -t tmpfs tmpfs /run 2>/dev/null
# Storage and HID/TUN modules first so the persistent partition can be found.
for m in virtio_blk sd_mod sr_mod cdrom nvme vfat fat nls_cp437 nls_iso8859-1 \
         nls_utf8 uhid hid usbhid tun; do
    /sbin/modprobe "$m" 2>/dev/null
done
# Locate the RouterWR FAT32 partition (label ROUTERWR with /routerwr on it).
PERSIST=""
tries=0
while [ $tries -lt 15 ]; do
    for dev in /dev/sd?[0-9] /dev/vd?[0-9] /dev/hd?[0-9] /dev/xvd?[0-9] \
               /dev/nvme?n?p[0-9] /dev/mmcblk?p[0-9]; do
        [ -b "$dev" ] || continue
        if /bin/mount -t vfat -o rw "$dev" /persist 2>/dev/null; then
            if [ -f /persist/routerwr ]; then
                PERSIST="$dev"
                break
            fi
            /bin/umount /persist 2>/dev/null
        fi
    done
    [ -n "$PERSIST" ] && break
    tries=$((tries + 1))
    /bin/sleep 1
done
if [ -n "$PERSIST" ]; then
    /bin/mkdir -p /persist/etc /persist/etc/routerwr /persist/var/log
    /bin/mount --bind /persist/etc /etc
    /bin/mount --bind /persist/var/log /var/log
    /bin/touch /persist/.routerwr-boot
    : > /routerwr
    /bin/mount --bind /persist/routerwr /routerwr
fi
# Load common virt/VM and physical NIC drivers available in the virt kernel.
for m in virtio_net e1000 e1000e vmxnet3 r8169 8139too 8139cp \
         pcnet32 igb igbvf ixgbe tg3 ena hv_netvsc xen-netfront forcedeth \
         alx atl1c via-rhine sis900 ne2k-pci usb-storage xhci-pci ehci-pci \
         uhci-hcd ohci-pci; do
    /sbin/modprobe "$m" 2>/dev/null
done
/bin/ip link set lo up 2>/dev/null
# RouterWR takes over as PID 1: it mounts /proc, /sys and /dev if needed,
# brings up the configured interfaces and starts the services and web UI.
exec /routerwr
EOF
chmod 755 "$ROOT/init"

echo "[image] packing system initramfs"
(cd "$ROOT" && find . -print0 | cpio --null -o -H newc --owner=0:0 2>/dev/null | gzip -9) \
    > "$OUT/initramfs-system.cpio.gz"

# ---------------------------------------------------------------------------
# GRUB artifacts for the installed disk: BIOS core image placed in the MBR
# gap (the installer dd's it and writes the partition table) and a
# standalone UEFI binary that boots /EFI/BOOT/BOOTX64.EFI.
# ---------------------------------------------------------------------------
GTMP="${TMPDIR:-/tmp}/rw-grub-$$"
DISK_GRUB="$GTMP/disk-grub.cfg"
rm -rf "$GTMP"
mkdir -p "$GTMP"
cat > "$DISK_GRUB" <<'EOF'
set default=0
set timeout=0
search --no-floppy --file --set=root /boot/vmlinuz
menuentry "RouterWR" {
    linux /boot/vmlinuz console=tty0 loglevel=4
    initrd /boot/initramfs.cpio.gz
}
EOF

echo "[image] preparing GRUB BIOS core"
mkdir -p "$GTMP/gd"
for f in "$GRUB_PC"/*; do
    ln -sf "$f" "$GTMP/gd/$(basename "$f")"
done
grub-mkimage -O i386-pc -d "$GTMP/gd" -p '(,msdos1)/boot/grub' \
    -o "$GTMP/core.img" \
    biosdisk part_msdos fat normal boot linux configfile search \
    search_fs_file search_fs_uuid echo test all_video
# Synthetic MBR: one bootable 0x0c partition at sector 2048 (matches what the
# installer writes).  core.img is embedded right after the MBR the same way
# grub-bios-setup does it (boot.img takes the BPB and partition table of the
# target disk, the kernel sector is set to 1 and the buggy-BIOS drive check
# becomes two NOPs; core.img's first sector already carries the blocklist for
# a contiguous core at LBA 1 with segment 0x820 and no Reed-Solomon
# redundancy, which the boot code skips when the redundancy field is 0), but
# without opening any host block device, so it also works as an unprivileged
# user (CI runners cannot open /dev/sd* for grub-bios-setup's root guess).
dd if=/dev/zero of="$GTMP/disk.img" bs=512 count=8192 2>/dev/null
{
    printf '\200\376\377\377\014\376\377\377'
    printf '\000\010\000\000'
    printf '\000\030\000\000'
} | dd of="$GTMP/disk.img" bs=1 seek=446 conv=notrunc 2>/dev/null
printf '\125\252' | dd of="$GTMP/disk.img" bs=1 seek=510 conv=notrunc 2>/dev/null
if ! python3 - "$GRUB_PC/boot.img" "$GTMP/core.img" "$GTMP/disk.img" >"$OUT/grub-bios.log" 2>&1 <<'PY'
import struct, sys
boot_path, core_path, disk_path = sys.argv[1:4]
boot = bytearray(open(boot_path, "rb").read())
core = open(core_path, "rb").read()
disk = bytearray(open(disk_path, "rb").read())
if len(boot) != 512:
    raise SystemExit("boot.img is not 512 bytes")
if len(core) < 1024:
    raise SystemExit("core.img is too small")
nsec = (len(core) + 511) // 512
# include/grub/i386/pc/boot.h offsets in boot.img.
boot[0x3:0x5a] = disk[0x3:0x5a]            # copy the possible DOS BPB
boot[0x5c:0x64] = struct.pack("<Q", 1)      # kernel_sector: core starts at LBA 1
boot[0x64] = 0xff                           # boot_drive: use the BIOS drive
boot[0x66:0x68] = b"\x90\x90"               # hard-disk drive check workaround
boot[0x1b8:0x1fe] = disk[0x1b8:0x1fe]       # NT magic, disk signature, MBR
boot[0x1fe:0x200] = b"\x55\xaa"
# core.img sector 0: blocklist at the end of the sector, entry at offset 500
# and terminator at 488; data sectors follow contiguously from LBA 2.
core0 = bytearray(core[:512])
core0[488:500] = b"\0" * 12
core0[500:512] = struct.pack("<QHH", 2, nsec - 1, 0x820)
body = bytes(core0) + core[512:] + b"\0" * (nsec * 512 - len(core))
disk[0:512] = boot
disk[512:512 + len(body)] = body
open(disk_path, "wb").write(disk)
print("BIOS GRUB embedded: boot sector + %d core sectors" % nsec)
PY
then
    cat "$OUT/grub-bios.log" >&2
    echo "BIOS GRUB embedding failed" >&2
    exit 1
fi
CORE_BYTES=$(wc -c < "$GTMP/core.img")
BIOS_SECTORS=$((1 + (CORE_BYTES + 511) / 512 + 4))
dd if="$GTMP/disk.img" of="$OUT/bios-grub.bin" bs=512 count="$BIOS_SECTORS" 2>/dev/null
echo "[image] BIOS GRUB blob: $BIOS_SECTORS sectors ($CORE_BYTES core bytes)"

echo "[image] preparing GRUB UEFI standalone image"
grub-mkstandalone -O x86_64-efi -o "$GTMP/BOOTX64.EFI" \
    --modules="part_msdos fat normal boot linux search search_fs_file search_fs_uuid configfile echo test" \
    --locales="" --fonts="" --themes="" \
    "boot/grub/grub.cfg=$DISK_GRUB" >"$OUT/grub-efi.log" 2>&1 || {
    cat "$OUT/grub-efi.log" >&2
    echo "grub-mkstandalone failed" >&2
    exit 1
}
cp "$GTMP/BOOTX64.EFI" "$OUT/BOOTX64.EFI"

# ---------------------------------------------------------------------------
# Installer initramfs: BusyBox + /installer + payload (kernel, system
# initramfs, RouterWR binary and GRUB files) embedded in RAM, so the ISO can
# be booted from CD-ROM or USB and never needs to mount itself.
# ---------------------------------------------------------------------------
echo "[image] assembling installer initramfs"
mkdir -p "$IROOT/bin" "$IROOT/sbin" "$IROOT/etc" "$IROOT/proc" "$IROOT/sys" \
         "$IROOT/dev" "$IROOT/tmp" "$IROOT/run" "$IROOT/payload/grub-pc" \
         "$IROOT/target"
cp "$BUSYBOX" "$IROOT/bin/busybox"
chmod 755 "$IROOT/bin/busybox"
cp -a "$ROOT/lib" "$IROOT/lib"
for applet in sh mount umount modprobe insmod rmmod lsmod ip ifconfig cat echo \
              sleep ls mkdir rmdir rm cp mv dmesg sync poweroff reboot halt \
              grep sed awk sort head tail free ps df kill killall mountpoint \
              chmod chown id uname date printf test true false expr tr cut tee \
              xargs find which findfs partprobe mkdosfs stty cttyhack chvt \
              readlink stat dd wc du hexdump od; do
    ln -sf busybox "$IROOT/bin/$applet"
done
for applet in modprobe insmod rmmod lsmod ip ifconfig; do
    ln -sf ../bin/busybox "$IROOT/sbin/$applet"
done
cp "$CACHE/vmlinuz-virt" "$IROOT/payload/vmlinuz"
cp "$OUT/initramfs-system.cpio.gz" "$IROOT/payload/initramfs.cpio.gz"
cp "$BIN" "$IROOT/payload/routerwr"
chmod 755 "$IROOT/payload/routerwr"
cp "$OUT/BOOTX64.EFI" "$IROOT/payload/BOOTX64.EFI"
cp "$OUT/bios-grub.bin" "$IROOT/payload/bios-grub.bin"
cp -a "$GRUB_PC"/. "$IROOT/payload/grub-pc/"

cat > "$IROOT/init" <<'EOF'
#!/bin/busybox sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
/bin/mount -t proc proc /proc 2>/dev/null
/bin/mount -t sysfs sysfs /sys 2>/dev/null
/bin/mount -t devtmpfs devtmpfs /dev 2>/dev/null
/bin/mkdir -p /dev/pts /tmp /run /target 2>/dev/null
/bin/mount -t devpts devpts /dev/pts 2>/dev/null
/bin/mount -t tmpfs tmpfs /tmp 2>/dev/null
/bin/mount -t tmpfs tmpfs /run 2>/dev/null
# Load disk/USB/virtio drivers so the target disk and NICs appear.
for m in virtio_blk sd_mod sr_mod cdrom nvme vfat fat nls_cp437 nls_iso8859-1 \
         nls_utf8 uhid hid usbhid tun usb-storage xhci-pci ehci-pci uhci-hcd \
         ohci-pci ahci virtio_net e1000 e1000e r8169 pcnet32; do
    /sbin/modprobe "$m" 2>/dev/null
done
/bin/sleep 1
# The installer runs on the local console (tty0).
exec /bin/sh /installer
EOF
chmod 755 "$IROOT/init"

cat > "$IROOT/installer" <<'EOF'
#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
VERSION="@VERSION@"

# Show installer messages on the local console and mirror them to the serial
# port (if present) for unattended logs.
log() {
    echo "$*" > /dev/tty0
    if [ -c /dev/ttyS0 ]; then
        echo "$*" > /dev/ttyS0 2>/dev/null
    fi
}
ask() {
    printf "%s" "$1" > /dev/tty0
    if [ -c /dev/ttyS0 ]; then
        printf "%s" "$1" > /dev/ttyS0 2>/dev/null
    fi
}
read_line() {
    read -r "$1" < /dev/tty0
}

fail() {
    log ""
    log "Installation failed: $*"
    ask "Press Enter to reboot..."
    read_line _junk || true
    reboot -f
    exit 1
}

log ""
log "  RouterWR $VERSION installer"
log "  ----------------------------------------"
log ""

# List candidate disks (skip loop/ram/cdrom/zram/dm/md, require >= 64 MiB).
COUNT=0
for d in /sys/block/*; do
    name=${d##*/}
    case "$name" in
        loop*|ram*|sr*|fd*|zram*|dm-*|md*|nbd*) continue ;;
    esac
    [ -b "/dev/$name" ] || continue
    size=$(cat "$d/size" 2>/dev/null || echo 0)
    [ "$size" -ge 131072 ] || continue
    COUNT=$((COUNT + 1))
    eval "DISK_$COUNT=$name"
    eval "DSIZE_$COUNT=$size"
done

if [ "$COUNT" -eq 0 ]; then
    log "No installable disk found (need a disk of at least 64 MiB)."
    ask "Press Enter to reboot..."
    read_line _junk || true
    reboot -f
    exit 1
fi

log "Available disks:"
i=1
while [ "$i" -le "$COUNT" ]; do
    eval "nm=\$DISK_$i"
    eval "sz=\$DSIZE_$i"
    log "  [$i] /dev/$nm ($((sz / 2048)) MB)"
    i=$((i + 1))
done
log ""
log "All data on the selected disk will be erased."
log "Do not select the disk that contains the installation media."

SEL=""
while :; do
    if [ "$COUNT" -eq 1 ]; then
        ask "Install to disk [1]: "
    else
        ask "Select disk [1-$COUNT]: "
    fi
    read_line SEL || reboot -f
    [ -z "$SEL" ] && SEL=1
    case "$SEL" in
        *[!0-9]*) SEL="" ;;
    esac
    if [ -n "$SEL" ] && [ "$SEL" -ge 1 ] && [ "$SEL" -le "$COUNT" ]; then
        break
    fi
    log "Invalid selection."
    SEL=""
done
eval "name=\$DISK_$SEL"
eval "SECTORS=\$DSIZE_$SEL"
DISK="/dev/$name"
log "Selected disk: $DISK ($((SECTORS / 2048)) MB)"

ANS=""
while :; do
    ask "Install RouterWR on $DISK and erase all data on it? [y/N]: "
    read_line ANS || reboot -f
    case "$ANS" in
        y|Y|yes|YES|Yes) break ;;
        *) log "Installation cancelled."; sleep 1; reboot -f; exit 0 ;;
    esac
done

# Partition table: MBR, one bootable FAT32 (0x0c) partition at sector 2048.
COUNT_SECTORS=$((SECTORS - 2048))
[ "$COUNT_SECTORS" -gt 4294967295 ] && COUNT_SECTORS=4294967295
if [ "$COUNT_SECTORS" -lt 65536 ]; then
    fail "disk is too small"
fi
log "Writing partition table and GRUB BIOS core..."
dd if=/dev/zero of="$DISK" bs=512 count=2048 conv=notrunc 2>/dev/null || fail "cannot write $DISK"
dd if=/payload/bios-grub.bin of="$DISK" bs=512 conv=notrunc 2>/dev/null || fail "cannot write GRUB BIOS blob"

le32() {
    v=$1
    printf "\\$(printf '%03o' $((v & 255)))"
    printf "\\$(printf '%03o' $(((v >> 8) & 255)))"
    printf "\\$(printf '%03o' $(((v >> 16) & 255)))"
    printf "\\$(printf '%03o' $(((v >> 24) & 255)))"
}
{
    printf '\200\376\377\377\014\376\377\377'
    le32 2048
    le32 "$COUNT_SECTORS"
} | dd of="$DISK" bs=1 seek=446 conv=notrunc 2>/dev/null || fail "cannot write MBR"
printf '\125\252' | dd of="$DISK" bs=1 seek=510 conv=notrunc 2>/dev/null || fail "cannot write MBR signature"

sync
partprobe "$DISK" 2>/dev/null || true
case "$DISK" in
    *[0-9]) PART="${DISK}p1" ;;
    *) PART="${DISK}1" ;;
esac
n=0
while [ ! -b "$PART" ] && [ "$n" -lt 15 ]; do
    sleep 1
    partprobe "$DISK" 2>/dev/null || true
    n=$((n + 1))
done
[ -b "$PART" ] || fail "partition $PART did not appear"
log "Partition ready: $PART"

log "Formatting $PART as FAT32..."
mkdosfs -F 32 -n ROUTERWR "$PART" >/dev/null 2>&1 || fail "mkdosfs failed on $PART"
mount -t vfat -o rw,umask=0022 "$PART" /target 2>/dev/null || fail "cannot mount $PART"
mkdir -p /target/EFI/BOOT /target/boot/grub/i386-pc /target/etc/routerwr /target/var/log \
    || fail "cannot create directories"

log "Copying RouterWR files to disk..."
cp /payload/vmlinuz /target/boot/vmlinuz || fail "cannot copy kernel"
cp /payload/initramfs.cpio.gz /target/boot/initramfs.cpio.gz || fail "cannot copy initramfs"
cp /payload/routerwr /target/routerwr || fail "cannot copy routerwr"
cp /payload/BOOTX64.EFI /target/EFI/BOOT/BOOTX64.EFI || fail "cannot copy UEFI boot loader"
cp -a /payload/grub-pc/* /target/boot/grub/i386-pc/ || fail "cannot copy GRUB modules"

cat > /target/boot/grub/grub.cfg <<'GRUBCFG'
set default=0
set timeout=0
search --no-floppy --file --set=root /boot/vmlinuz
menuentry "RouterWR" {
    linux /boot/vmlinuz console=tty0 loglevel=4
    initrd /boot/initramfs.cpio.gz
}
GRUBCFG

cat > /target/etc/routerwr.conf <<'RWCONF'
# Portable RouterWR configuration
/system identity set name="RouterWR"
/ip dhcp-client add interface="ether1" add-default-route=yes use-peer-dns=yes
RWCONF

sync
umount /target || fail "cannot unmount target"
sync
log ""
log "RouterWR $VERSION installed on $DISK."
log "Remove the installation media; the system will now boot from disk."
log "Rebooting in 3 seconds..."
sleep 3
reboot -f
EOF
sed "s/@VERSION@/$VERSION/" "$IROOT/installer" > "$IROOT/installer.tmp"
mv "$IROOT/installer.tmp" "$IROOT/installer"
chmod 755 "$IROOT/installer"

echo "[image] packing installer initramfs"
(cd "$IROOT" && find . -print0 | cpio --null -o -H newc --owner=0:0 2>/dev/null | gzip -9) \
    > "$OUT/initramfs-installer.cpio.gz"

echo "[image] building GRUB ISO (BIOS + UEFI)"
mkdir -p "$ISO_ROOT/boot/grub"
cp "$CACHE/vmlinuz-virt" "$ISO_ROOT/boot/vmlinuz"
cp "$OUT/initramfs-installer.cpio.gz" "$ISO_ROOT/boot/initramfs-installer.cpio.gz"
cat > "$ISO_ROOT/boot/grub/grub.cfg" <<'EOF'
set default=0
set timeout=0
menuentry "RouterWR Installer" {
    linux /boot/vmlinuz console=tty0 loglevel=4
    initrd /boot/initramfs-installer.cpio.gz
}
EOF

rm -f "$ISO"
grub-mkrescue -o "$ISO" "$ISO_ROOT" > "$OUT/mkimage-x86.log" 2>&1 || {
    tail -20 "$OUT/mkimage-x86.log" >&2
    echo "grub-mkrescue failed; see out/mkimage-x86.log" >&2
    exit 1
}
rm -rf "$GTMP" "$ISO_ROOT"
ls -l "$ISO" "$OUT/initramfs-system.cpio.gz" "$OUT/initramfs-installer.cpio.gz" \
    | awk '{printf "  %-28s %s bytes\n", $9, $5}'
echo "image: $ISO"
