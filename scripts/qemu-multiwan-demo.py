#!/usr/bin/env python3
"""Real two-uplink multi-WAN failover test for RouterWR.

The router QEMU has three NICs:
  ether1 -> TAP rwwan0 (host gateway 10.10.1.1/24, router 10.10.1.2/24)
  ether2 -> TAP rwwan1 (host gateway 10.10.2.1/24, router 10.10.2.2/24)
  ether3 -> TAP rwlan0, bridged with rwlan1 to a BusyBox DHCP client

A small AF_PACKET responder on the two WAN TAPs plays the external host
198.51.100.1 and records the masqueraded source address of every ICMP echo
request.  This keeps the test independent of host source-address selection
while still using two real Ethernet segments.
"""
import os
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
QEMU = os.environ.get("QEMU", "qemu-system-mips")
def default_kernel():
    for p in ("/opt/routerwr/malta-validation/vmlinux",
              "/opt/ros-port/malta-src/vmlinux"):
        if os.path.exists(p):
            return p
    return "/opt/ros-port/malta-src/vmlinux"


KERNEL = os.environ.get("KERNEL", default_kernel())
INITRD = os.environ.get("INITRD", os.path.join(ROOT, "out", "routerwr-initramfs.cpio.gz"))
CLIENT_INITRD = os.environ.get(
    "CLIENT_INITRD", os.path.join(ROOT, "out", "routerwr-client.cpio.gz"))
LOG = os.environ.get("MULTIWAN_LOG", os.path.join(ROOT, "out", "qemu-multiwan-demo.log"))

PROMPT = rb"\[admin@RouterWR\][^\r\n]*> "
LOGIN = rb"RouterWR Login: "
PASSWORD = rb"Password: "

TAP_WAN1 = "rwwan0"
TAP_WAN2 = "rwwan1"
TAP_LAN = "rwlan0"
TAP_CLIENT = "rwlan1"
BRIDGE = "rwbr0"
EXTERNAL_IP = "198.51.100.1"


def run_ip(*args):
    subprocess.run(["ip"] + list(args), check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def cleanup_taps():
    for cmd in (["link", "del", BRIDGE],
                ["tuntap", "del", "dev", TAP_WAN1, "mode", "tap"],
                ["tuntap", "del", "dev", TAP_WAN2, "mode", "tap"],
                ["tuntap", "del", "dev", TAP_LAN, "mode", "tap"],
                ["tuntap", "del", "dev", TAP_CLIENT, "mode", "tap"]):
        try:
            run_ip(*cmd)
        except Exception:
            pass


def setup_taps():
    cleanup_taps()
    for tap in (TAP_WAN1, TAP_WAN2, TAP_LAN, TAP_CLIENT):
        run_ip("tuntap", "add", "dev", tap, "mode", "tap")
    run_ip("link", "add", BRIDGE, "type", "bridge")
    run_ip("link", "set", TAP_LAN, "master", BRIDGE)
    run_ip("link", "set", TAP_CLIENT, "master", BRIDGE)
    for dev in (TAP_WAN1, TAP_WAN2, TAP_LAN, TAP_CLIENT, BRIDGE):
        run_ip("link", "set", dev, "up")
    run_ip("addr", "add", "10.10.1.1/24", "dev", TAP_WAN1)
    run_ip("addr", "add", "10.10.2.1/24", "dev", TAP_WAN2)


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


class WanResponder(threading.Thread):
    """Reply to ICMP echo requests for 198.51.100.1 and count them."""

    def __init__(self, ifname, counts, lock, stop):
        super().__init__(daemon=True)
        self.ifname = ifname
        self.counts = counts
        self.lock = lock
        self.stop = stop
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                  socket.htons(0x0800))
        self.sock.bind((ifname, 0))
        self.sock.settimeout(0.2)

    def run(self):
        while not self.stop.is_set():
            try:
                frame, _ = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(frame) < 14 + 20 + 8 or frame[12:14] != b"\x08\x00":
                continue
            ip = frame[14:]
            ihl = (ip[0] & 0x0f) * 4
            if ihl < 20 or len(ip) < ihl + 8 or ip[9] != 1:
                continue
            src_ip = socket.inet_ntoa(ip[12:16])
            dst_ip = socket.inet_ntoa(ip[16:20])
            icmp = ip[ihl:]
            if icmp[0] != 8 or dst_ip != EXTERNAL_IP:
                continue
            with self.lock:
                self.counts[self.ifname][src_ip] = \
                    self.counts[self.ifname].get(src_ip, 0) + 1
            payload = icmp[8:]
            icmp_reply = bytearray(8 + len(payload))
            icmp_reply[0] = 0
            icmp_reply[1] = 0
            icmp_reply[4:8] = icmp[4:8]
            icmp_reply[8:] = payload
            icmp_reply[2:4] = struct.pack("!H", checksum(bytes(icmp_reply)))
            total_len = 20 + len(icmp_reply)
            ip_reply = bytearray(20)
            ip_reply[0] = 0x45
            ip_reply[2:4] = struct.pack("!H", total_len)
            ip_reply[4:6] = ip[4:6]
            ip_reply[8] = 64
            ip_reply[9] = 1
            ip_reply[12:16] = socket.inet_aton(EXTERNAL_IP)
            ip_reply[16:20] = ip[12:16]
            ip_reply[10:12] = struct.pack("!H", checksum(bytes(ip_reply)))
            reply = frame[6:12] + frame[0:6] + b"\x08\x00" + \
                bytes(ip_reply) + bytes(icmp_reply)
            try:
                self.sock.send(reply)
            except OSError:
                pass
        try:
            self.sock.close()
        except OSError:
            pass


class Qemu:
    def __init__(self, netdevs, initrd=INITRD, serial_log=None,
                 append_extra=""):
        append = "console=ttyS0 panic=1"
        if append_extra:
            append += " " + append_extra
        cmd = [
            QEMU, "-M", "malta", "-cpu", "24Kf", "-m", "256M",
            "-kernel", KERNEL, "-initrd", initrd,
            "-append", append,
        ]
        for d in netdevs:
            cmd += ["-netdev", d[0], "-device", d[1]]
        cmd += ["-nographic", "-monitor", "none"]
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, bufsize=0,
        )
        self.buf = b""
        self.all = bytearray()
        self.log = serial_log or LOG

    def close(self):
        try:
            if self.proc.poll() is None:
                self.proc.terminate()
                self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        with open(self.log, "ab") as f:
            f.write(self.all)

    def read_until(self, pattern, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            m = re.search(pattern, self.buf)
            if m:
                out = self.buf[:m.end()]
                self.buf = self.buf[m.end():]
                return out
            r, _, _ = select.select([self.proc.stdout], [], [], 0.2)
            if r:
                chunk = os.read(self.proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                self.all.extend(chunk)
                self.buf += chunk
        tail = bytes(self.all[-3500:]).decode("latin-1", "replace")
        raise RuntimeError("timeout waiting for %r\n--- tail ---\n%s" %
                           (pattern, tail))

    def drain(self, timeout=0.3):
        end = time.time() + timeout
        while time.time() < end:
            r, _, _ = select.select([self.proc.stdout], [], [], 0.05)
            if not r:
                break
            chunk = os.read(self.proc.stdout.fileno(), 4096)
            if not chunk:
                break
            self.all.extend(chunk)
            self.buf += chunk
        out = self.buf
        self.buf = b""
        return out.decode("latin-1", "replace")

    def send(self, text):
        self.proc.stdin.write(text.encode("latin-1"))
        self.proc.stdin.flush()

    def login(self):
        self.read_until(LOGIN, timeout=70)
        self.send("admin\r")
        self.read_until(PASSWORD, timeout=10)
        self.send("\r")
        self.read_until(PROMPT, timeout=20)

    def command(self, cmd, timeout=30):
        self.send(cmd + "\r")
        out = self.read_until(PROMPT, timeout=timeout)
        text = out.decode("latin-1", "replace")
        if "failure:" in text:
            raise RuntimeError("command failed: %s\n%s" % (cmd, text))
        return text


PASSES = 0


def check(name, condition, detail=""):
    global PASSES
    if condition:
        PASSES += 1
        print("PASS  %s" % name)
    else:
        print("FAIL  %s %s" % (name, detail))
        raise AssertionError(name)


def route_line(out, gateway):
    for line in out.splitlines():
        if 'dst-address="0.0.0.0/0"' in line and \
                'gateway="%s"' % gateway in line:
            return line
    return ""


def main():
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    open(LOG, "wb").close()
    router = None
    client = None
    stop = threading.Event()
    counts = {TAP_WAN1: {}, TAP_WAN2: {}}
    lock = threading.Lock()
    responders = []

    def count(ifname, src_ip):
        with lock:
            return counts[ifname].get(src_ip, 0)

    def total(ifname):
        with lock:
            return sum(counts[ifname].values())

    def wait_count(ifname, src_ip, above, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if count(ifname, src_ip) > above:
                return True
            time.sleep(0.2)
        return False

    try:
        setup_taps()
        for tap in (TAP_WAN1, TAP_WAN2):
            r = WanResponder(tap, counts, lock, stop)
            r.start()
            responders.append(r)

        router = Qemu([
            ("tap,id=n0,ifname=%s,script=no,downscript=no" % TAP_WAN1,
             "pcnet,netdev=n0"),
            ("tap,id=n1,ifname=%s,script=no,downscript=no" % TAP_WAN2,
             "pcnet,netdev=n1"),
            ("tap,id=n2,ifname=%s,script=no,downscript=no" % TAP_LAN,
             "pcnet,netdev=n2"),
        ], serial_log=os.path.join(ROOT, "out", "qemu-multiwan-router.log"))
        router.login()
        router.command("/ip address add address=10.10.1.2/24 interface=ether1")
        router.command("/ip address add address=10.10.2.2/24 interface=ether2")
        router.command("/ip address add address=192.168.88.1/24 interface=ether3")
        router.command("/ip firewall nat add chain=srcnat action=masquerade "
                       "src-address=192.168.88.0/24")
        router.command("/ip pool add name=lanpool ranges=192.168.88.100-192.168.88.150")
        router.command("/ip dhcp-server network add address=192.168.88.0/24 "
                       "gateway=192.168.88.1 dns-server=192.168.88.1")
        router.command("/ip dhcp-server add interface=ether3 address-pool=lanpool "
                       "lease-time=10m")
        router.command("/ip route add dst-address=0.0.0.0/0 gateway=10.10.1.1 "
                       "interface=ether1 distance=1 check-gateway=ping comment=WAN1")
        router.command("/ip route add dst-address=0.0.0.0/0 gateway=10.10.2.1 "
                       "interface=ether2 distance=2 check-gateway=ping comment=WAN2")

        out = ""
        for _ in range(24):
            time.sleep(0.5)
            out = router.command("/ip route print detail")
            l1 = route_line(out, "10.10.1.1")
            l2 = route_line(out, "10.10.2.1")
            if (all(x in l1 for x in ('active=yes', 'reachable=yes', 'distance=1',
                                      'check-gateway="ping"', 'interface="ether1"',
                                      'comment="WAN1"')) and
                    all(x in l2 for x in ('active=yes', 'reachable=yes', 'distance=2',
                                          'check-gateway="ping"', 'interface="ether2"',
                                          'comment="WAN2"'))):
                break
        l1 = route_line(out, "10.10.1.1")
        l2 = route_line(out, "10.10.2.1")
        check("multiwan routes installed with distance and check-gateway",
              all(x in l1 for x in ('active=yes', 'reachable=yes', 'distance=1',
                                    'check-gateway="ping"', 'interface="ether1"',
                                    'comment="WAN1"')) and
              all(x in l2 for x in ('active=yes', 'reachable=yes', 'distance=2',
                                    'check-gateway="ping"', 'interface="ether2"',
                                    'comment="WAN2"')), out)
        out = router.command("/ip route print")
        check("multiwan route table shows both uplinks",
              "10.10.1.1" in out and "10.10.2.1" in out and
              "ether1" in out and "ether2" in out, out)

        client = Qemu([
            ("tap,id=c0,ifname=%s,script=no,downscript=no" % TAP_CLIENT,
             "pcnet,netdev=c0,mac=52:54:00:aa:bb:01"),
        ], initrd=CLIENT_INITRD, append_extra="rw_multiwan=1",
            serial_log=os.path.join(ROOT, "out", "qemu-multiwan-client.log"))
        raw = client.read_until(rb"CLIENT_MW_READY ip=[0-9.]+\r\n", timeout=90)
        ready = raw.decode("latin-1", "replace")
        check("multiwan client gets DHCP lease",
              "CLIENT_LEASE" in ready and "CLIENT_MW_READY" in ready, ready)
        raw = client.read_until(rb"CLIENT_MW_PING rc=0\r\n", timeout=20)
        check("multiwan client ping succeeds initially",
              b"CLIENT_MW_PING rc=0" in raw, raw.decode("latin-1", "replace"))

        check("WAN1 carries masqueraded traffic",
              wait_count(TAP_WAN1, "10.10.1.2", 1) and
              total(TAP_WAN2) == 0,
              "counts=%s" % counts)

        # Kill the primary gateway: remove its IP from the host TAP.
        run_ip("addr", "del", "10.10.1.1/24", "dev", TAP_WAN1)
        out = ""
        for _ in range(30):
            time.sleep(0.5)
            out = router.command("/ip route print detail")
            l1 = route_line(out, "10.10.1.1")
            l2 = route_line(out, "10.10.2.1")
            if ('reachable=no' in l1 and 'active=no' in l1 and
                    'active=yes' in l2 and 'reachable=yes' in l2):
                break
        l1 = route_line(out, "10.10.1.1")
        l2 = route_line(out, "10.10.2.1")
        check("failover marks WAN1 unreachable and WAN2 active",
              'reachable=no' in l1 and 'active=no' in l1 and
              'active=yes' in l2 and 'reachable=yes' in l2, out)

        time.sleep(0.5)
        client.drain(0.3)
        raw = client.read_until(rb"CLIENT_MW_PING rc=0\r\n", timeout=15)
        check("client ping succeeds through WAN2",
              b"CLIENT_MW_PING rc=0" in raw, raw.decode("latin-1", "replace"))
        wan1_before = count(TAP_WAN1, "10.10.1.2")
        wan2_before = total(TAP_WAN2)
        check("WAN2 carries masqueraded traffic after failover",
              wait_count(TAP_WAN2, "10.10.2.2", wan2_before) and
              count(TAP_WAN1, "10.10.1.2") == wan1_before,
              "counts=%s" % counts)
        out = router.command("/ip firewall nat print")
        check("masquerade rule unchanged across failover",
              "masquerade" in out and "192.168.88.0/24" in out and
              "ether1" not in out and "ether2" not in out, out)

        # Restore the primary gateway.
        run_ip("addr", "add", "10.10.1.1/24", "dev", TAP_WAN1)
        out = ""
        for _ in range(30):
            time.sleep(0.5)
            out = router.command("/ip route print detail")
            l1 = route_line(out, "10.10.1.1")
            l2 = route_line(out, "10.10.2.1")
            if ('reachable=yes' in l1 and 'active=yes' in l1 and
                    'active=yes' in l2 and 'reachable=yes' in l2):
                break
        l1 = route_line(out, "10.10.1.1")
        l2 = route_line(out, "10.10.2.1")
        check("recovery marks WAN1 reachable and active",
              'reachable=yes' in l1 and 'active=yes' in l1 and
              'active=yes' in l2 and 'reachable=yes' in l2, out)

        time.sleep(0.5)
        client.drain(0.3)
        raw = client.read_until(rb"CLIENT_MW_PING rc=0\r\n", timeout=15)
        check("client ping succeeds after recovery",
              b"CLIENT_MW_PING rc=0" in raw, raw.decode("latin-1", "replace"))
        wan1_before = count(TAP_WAN1, "10.10.1.2")
        wan2_before = total(TAP_WAN2)
        check("traffic returns to WAN1 after recovery",
              wait_count(TAP_WAN1, "10.10.1.2", wan1_before) and
              total(TAP_WAN2) == wan2_before,
              "counts=%s" % counts)

        # Interface-down failover: disable ether1 and check WAN2 takes over.
        out = router.command("/interface print")
        eth1_idx = None
        for line in out.splitlines():
            if "ether1" in line:
                parts = line.split()
                if parts and parts[0].isdigit():
                    eth1_idx = int(parts[0])
                    break
        check("ether1 index found", eth1_idx is not None, out)
        router.command("/interface disable %d" % eth1_idx)
        out = ""
        for _ in range(30):
            time.sleep(0.5)
            out = router.command("/ip route print detail")
            l1 = route_line(out, "10.10.1.1")
            l2 = route_line(out, "10.10.2.1")
            if 'active=no' in l1 and 'active=yes' in l2:
                break
        l1 = route_line(out, "10.10.1.1")
        l2 = route_line(out, "10.10.2.1")
        check("interface down removes WAN1 and keeps WAN2 active",
              'active=no' in l1 and 'active=yes' in l2, out)
        time.sleep(0.5)
        client.drain(0.3)
        raw = client.read_until(rb"CLIENT_MW_PING rc=0\r\n", timeout=15)
        check("client ping succeeds while WAN1 interface is down",
              b"CLIENT_MW_PING rc=0" in raw, raw.decode("latin-1", "replace"))
        wan2_before = total(TAP_WAN2)
        check("WAN2 carries traffic while WAN1 interface is down",
              wait_count(TAP_WAN2, "10.10.2.2", wan2_before),
              "counts=%s" % counts)
        router.command("/interface enable %d" % eth1_idx)
        out = ""
        for _ in range(30):
            time.sleep(0.5)
            out = router.command("/ip route print detail")
            l1 = route_line(out, "10.10.1.1")
            l2 = route_line(out, "10.10.2.1")
            if ('reachable=yes' in l1 and 'active=yes' in l1 and
                    'active=yes' in l2):
                break
        l1 = route_line(out, "10.10.1.1")
        l2 = route_line(out, "10.10.2.1")
        check("interface enable restores WAN1",
              'reachable=yes' in l1 and 'active=yes' in l1 and
              'active=yes' in l2, out)
        time.sleep(0.5)
        client.drain(0.3)
        raw = client.read_until(rb"CLIENT_MW_PING rc=0\r\n", timeout=15)
        check("client ping succeeds after WAN1 interface returns",
              b"CLIENT_MW_PING rc=0" in raw, raw.decode("latin-1", "replace"))
        wan1_before = count(TAP_WAN1, "10.10.1.2")
        check("traffic returns to WAN1 after interface enable",
              wait_count(TAP_WAN1, "10.10.1.2", wan1_before),
              "counts=%s" % counts)

        print("PASS  all multi-WAN checks")
        return 0
    finally:
        stop.set()
        for r in responders:
            r.join(timeout=2)
        if client is not None:
            client.close()
        if router is not None:
            router.close()
        cleanup_taps()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("MULTIWAN DEMO ERROR: %s" % exc, file=sys.stderr)
        sys.exit(1)
