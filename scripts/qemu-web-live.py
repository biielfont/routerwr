#!/usr/bin/env python3
"""Start or stop a configured RouterWR QEMU for live web/browser work."""
import argparse
import os
import re
import select
import signal
import socket
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "out")
QEMU = os.environ.get("QEMU", "qemu-system-mips")
def default_kernel():
    for p in ("/opt/routerwr/malta-validation/vmlinux",
              "/opt/ros-port/malta-src/vmlinux"):
        if os.path.exists(p):
            return p
    return "/opt/ros-port/malta-src/vmlinux"


KERNEL = os.environ.get("KERNEL", default_kernel())
INITRD = os.path.join(OUT, "routerwr-initramfs.cpio.gz")
PIDFILE = os.path.join(OUT, "web-live.pid")
LOG = os.path.join(OUT, "web-live-console.log")

SETUP = [
    "/system identity set name=RouterWR-Lab",
    # WAN: the QEMU user-mode NIC (SLIRP) provides DHCP and exits through the
    # host's real network connection, so ether1 gets internet like a cable.
    "/ip dhcp-client add interface=ether1",
    "/ip route add dst-address=198.51.100.0/24 gateway=10.0.2.2 interface=ether1 distance=5 check-gateway=ping comment=Lab",
    "/ip route add dst-address=203.0.113.0/24 blackhole=yes distance=10 comment=Blackhole",
    "/ip route add dst-address=192.0.2.0/24 gateway=10.0.2.2 interface=ether1 distance=20 comment=Backup disabled=yes",
    "/interface bridge add name=br1",
    "/interface bridge port add bridge=br1 interface=ether2",
    "/interface vlan add name=vlan10 interface=ether1 vlan-id=10",
    "/ip pool add name=lanpool ranges=192.168.88.100-192.168.88.150",
    "/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 "
    "dns-server=192.168.88.1,10.0.2.3 domain=lan ntp-server=192.168.88.1",
    "/ip dhcp-server add interface=ether2 address-pool=lanpool lease-time=10m",
    "/ip dhcp-server lease add address=192.168.88.100 mac-address=52:54:00:aa:bb:02 "
    "hostname=laptop",
    "/ip dns set enabled=yes allow-remote-requests=yes servers=10.0.2.3 cache-size=128",
    "/ip dns static add name=router.lan address=192.168.88.1 ttl=60",
    "/ip firewall filter add chain=input action=accept protocol=icmp",
    "/ip firewall filter add chain=input action=drop protocol=tcp dst-port=23",
    "/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1",
    "/user add name=operator group=read password=operator",
    "/log print",
]


def stop_existing():
    if not os.path.exists(PIDFILE):
        return
    try:
        pid = int(open(PIDFILE).read().strip())
    except ValueError:
        return
    try:
        os.kill(pid, signal.SIGTERM)
        time.sleep(0.5)
    except ProcessLookupError:
        pass
    except PermissionError:
        pass
    try:
        os.remove(PIDFILE)
    except OSError:
        pass


class Serial:
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.buf = b""
        self.log = bytearray()

    def close(self):
        self.sock.close()

    def read_until(self, pattern, timeout=90):
        deadline = time.time() + timeout
        rx = re.compile(pattern)
        while time.time() < deadline:
            m = rx.search(self.buf)
            if m:
                out = self.buf[:m.end()]
                self.buf = self.buf[m.end():]
                return out
            r, _, _ = select.select([self.sock], [], [], 0.2)
            if r:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
                self.buf += chunk
                self.log.extend(chunk)
        raise RuntimeError("timeout waiting for %r; tail=%r" %
                           (pattern, bytes(self.log[-1200:])))

    def send(self, text):
        self.sock.sendall(text.encode("latin-1"))

    def command(self, cmd, timeout=30):
        self.buf = b""
        self.send(cmd + "\r")
        out = self.read_until(rb"\[admin@[^\]]+\][^\r\n]*> ", timeout=timeout)
        return out.decode("latin-1", "replace")


def wait_http(port, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/login" % port, timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(1)
    return False


def start(web_port, serial_port, bind_host="0.0.0.0"):
    stop_existing()
    if not os.path.exists(INITRD):
        raise RuntimeError("missing %s; run scripts/build.sh first" % INITRD)
    setup = list(SETUP)
    lab_password = os.environ.get("ROUTERWR_LAB_PASSWORD", "")
    if lab_password:
        setup.insert(1, "/user set admin password=" + lab_password)
    try:
        os.remove(LOG)
    except OSError:
        pass
    with open(LOG, "wb") as logf:
        cmd = [
            QEMU, "-M", "malta", "-cpu", "24Kf", "-m", "256M",
            "-kernel", KERNEL, "-initrd", INITRD,
            "-append", "console=ttyS0 panic=1",
            # Fixed MACs keep the router's software-id (hardware-id) stable
            # across restarts of this lab VM.
            "-netdev", "user,id=n0,hostfwd=tcp:%s:%d-:80" % (bind_host, web_port),
            "-device", "pcnet,netdev=n0,mac=52:54:00:12:34:01",
            "-netdev", "user,id=n1", "-device", "pcnet,netdev=n1,mac=52:54:00:12:34:02",
            "-serial", "tcp:127.0.0.1:%d,server=on,wait=off" % serial_port,
            "-display", "none", "-monitor", "none",
            "-pidfile", PIDFILE,
        ]
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=logf,
                                stderr=logf, start_new_session=True)
    open(PIDFILE, "w").write(str(proc.pid))
    ser = Serial(serial_port)
    try:
        ser.read_until(rb"RouterWR Login:", timeout=90)
        ser.send("admin\r")
        ser.read_until(rb"Password:", timeout=10)
        ser.send("\r")
        ser.read_until(rb"\[admin@[^\]]+\][^\r\n]*> ", timeout=20)
        for cmd in setup:
            out = ser.command(cmd)
            if "failure:" in out:
                print("setup warning: %s -> %s" % (cmd, out.strip()))
    finally:
        with open(LOG, "ab") as f:
            f.write(ser.log)
        ser.close()
    if not wait_http(web_port, timeout=30):
        raise RuntimeError("web UI did not answer on 127.0.0.1:%d" % web_port)
    print("READY http://%s:%d/login pid=%d" %
          ("127.0.0.1" if bind_host.startswith("127.") else "<this-host-ip>",
           web_port, proc.pid))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--web-port", type=int, default=18080)
    ap.add_argument("--serial-port", type=int, default=18081)
    ap.add_argument("--bind", default="0.0.0.0",
                    help="host address for the web forward (0.0.0.0 = LAN, "
                         "127.0.0.1 = local only)")
    ap.add_argument("--stop", action="store_true")
    args = ap.parse_args()
    if args.stop:
        stop_existing()
        print("STOPPED")
        return 0
    start(args.web_port, args.serial_port, args.bind)
    return 0


if __name__ == "__main__":
    sys.exit(main())
