#!/bin/sh
# Build a tiny second QEMU guest used only by the network test. It runs a real
# BusyBox udhcpc client on Ethernet, then pings the RouterWR gateway and asks
# RouterWR for a DNS name.
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
ROOT=${CLIENT_ROOT:-/tmp/routerwr-client-root}
BUSYBOX=${BUSYBOX:-/opt/ros-port/busybox-1.36.1/busybox}

rm -rf "$ROOT"
mkdir -p "$ROOT/bin" "$ROOT/sbin" "$ROOT/etc" "$ROOT/dev" "$ROOT/proc" "$ROOT/sys" "$ROOT/tmp" "$ROOT/www"
: > "$ROOT/etc/ntp.conf"
printf 'NATOK\n' > "$ROOT/www/nat.txt"

cp "$BUSYBOX" "$ROOT/bin/busybox"
chmod 755 "$ROOT/bin/busybox"
for a in sh mount ifconfig route arp udhcpc ping nslookup ntpd httpd wget cat echo chmod sleep poweroff ls; do
    ln -sf busybox "$ROOT/bin/$a"
done
mknod "$ROOT/dev/console" c 5 1
mknod "$ROOT/dev/null" c 1 3
chmod 666 "$ROOT/dev/console" "$ROOT/dev/null"

cat > "$ROOT/init" <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
ifconfig lo up
ifconfig eth0 up
cat > /etc/udhcpc.script <<'SCRIPT'
#!/bin/sh
[ "$1" = "bound" ] || exit 0
ifconfig "$interface" "$ip" netmask "$subnet" up
[ -n "$router" ] && route add default gw "$router" "$interface"
# The socket-netdev fallback in this validation kernel drops short ARP
# frames. Only that fallback asks for a pinned gateway MAC.
arp_mode=dynamic
case "$(cat /proc/cmdline)" in
    *rw_static_arp=1*)
        [ -n "$router" ] && arp -s "$router" 52:54:00:12:34:57
        arp_mode=static
        ;;
esac
echo "$ip" > /tmp/client-ip
echo "CLIENT_ARP_MODE=$arp_mode" >/dev/console
echo "CLIENT_LEASE ip=$ip subnet=$subnet gateway=$router dns=$dns lease=$lease" >/dev/console
echo "CLIENT_OPTIONS domain=$domain ntp=$ntpsrv dns=$dns" >/dev/console
SCRIPT
chmod +x /etc/udhcpc.script
echo "CLIENT_START" >/dev/console
udhcpc -i eth0 -s /etc/udhcpc.script -B -q -n -t 8 -T 2
echo "CLIENT_UDHCPC_RC=$?" >/dev/console
case "$(cat /proc/cmdline)" in
    *rw_multiwan=1*)
        ip=$(cat /tmp/client-ip 2>/dev/null)
        echo "CLIENT_MW_READY ip=$ip" >/dev/console
        while true; do
            ping -c 1 -W 2 198.51.100.1 >/dev/null 2>&1
            echo "CLIENT_MW_PING rc=$?" >/dev/console
            sleep 1
        done
        ;;
esac
ifconfig eth0 >/dev/console 2>&1
route -n >/dev/console 2>&1
ping -c 2 -W 2 192.168.88.1 >/dev/console 2>&1
echo "CLIENT_PING_RC=$?" >/dev/console
dnsout=$(nslookup example.com 192.168.88.1 2>&1)
dnsrc=$?
echo "$dnsout" >/dev/console
case "$dnsout" in
    *"Name:"*) dnsanswer=1 ;;
    *) dnsanswer=0 ;;
esac
echo "CLIENT_DNS_ANSWER=$dnsanswer" >/dev/console
echo "CLIENT_DNS_RC=$dnsrc" >/dev/console
staticout=$(nslookup router.lan 192.168.88.1 2>&1)
case "$staticout" in
    *"Address 1: 192.168.88.1"*|*"Address: 192.168.88.1"*) dnsstatic=1 ;;
    *) dnsstatic=0 ;;
esac
echo "CLIENT_DNS_STATIC=$dnsstatic" >/dev/console
ip=$(cat /tmp/client-ip 2>/dev/null)
case "$(cat /proc/cmdline)" in
    *rw_nat=1*)
        ping -c 2 -W 2 10.0.2.2 >/dev/console 2>&1
        echo "CLIENT_NAT_PING_RC=$?" >/dev/console
        ;;
esac
case "$(cat /proc/cmdline)" in
    *rw_httpd=1*)
        httpd -f -p 8080 -h /www >/dev/null 2>&1 &
        sleep 1
        httpdout=$(wget -q -O - http://127.0.0.1:8080/nat.txt 2>/dev/null)
        echo "CLIENT_HTTPD_SELF=$httpdout" >/dev/console
        echo "CLIENT_HTTPD_READY ip=$ip" >/dev/console
        while true; do sleep 60; done
        ;;
esac
case "$(cat /proc/cmdline)" in
    *rw_ntpd=1*)
        echo "CLIENT_NTPD_START" >/dev/console
        ntpd -n -l >/dev/console 2>&1 &
        sleep 2
        echo "CLIENT_NTPD_READY ip=$ip" >/dev/console
        while true; do sleep 60; done
        ;;
esac
echo "CLIENT_DONE" >/dev/console
poweroff -f
EOF
chmod 755 "$ROOT/init"

(cd "$ROOT" && find . -print0 | cpio --null -o -H newc --owner=0:0 2>/dev/null | gzip -9) \
    > "$HERE/out/routerwr-client.cpio.gz"

echo "client initramfs: $HERE/out/routerwr-client.cpio.gz"
