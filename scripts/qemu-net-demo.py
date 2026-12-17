#!/usr/bin/env python3
import ipaddress
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time
import urllib.request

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
LOG = os.environ.get("NET_LOG", os.path.join(ROOT, "out", "qemu-net-demo.log"))

PROMPT = rb"\[admin@RouterWR\][^\r\n]*> "
LOGIN = rb"RouterWR Login: "
PASSWORD = rb"Password: "


TAP_RW = "rwlan0"
TAP_CLIENT = "rwlan1"
TAP_BRIDGE = "rwbr0"


def run_ip(*args):
    subprocess.run(["ip"] + list(args), check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def cleanup_tap():
    for cmd in (["link", "del", TAP_BRIDGE],
                ["tuntap", "del", "dev", TAP_RW, "mode", "tap"],
                ["tuntap", "del", "dev", TAP_CLIENT, "mode", "tap"]):
        try:
            run_ip(*cmd)
        except Exception:
            pass


def setup_tap():
    cleanup_tap()
    run_ip("tuntap", "add", "dev", TAP_RW, "mode", "tap")
    run_ip("tuntap", "add", "dev", TAP_CLIENT, "mode", "tap")
    run_ip("link", "add", TAP_BRIDGE, "type", "bridge")
    run_ip("link", "set", TAP_RW, "master", TAP_BRIDGE)
    run_ip("link", "set", TAP_CLIENT, "master", TAP_BRIDGE)
    run_ip("link", "set", TAP_RW, "up")
    run_ip("link", "set", TAP_CLIENT, "up")
    run_ip("link", "set", TAP_BRIDGE, "up")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Qemu:
    def __init__(self, netdevs, initrd=INITRD, serial_log=None, pcap=None,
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
        if pcap:
            cmd += ["-object", "filter-dump,id=dump,netdev=n1,file=%s" % pcap]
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
        raise RuntimeError("timeout waiting for %r\n--- tail ---\n%s" % (pattern, tail))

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


def check(name, condition, detail=""):
    if condition:
        print("PASS  %s" % name)
    else:
        print("FAIL  %s %s" % (name, detail))
        raise AssertionError(name)


def dns_query_tcp(port, name="example.com"):
    q = struct.pack(">HHHHHH", 0x4a21, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\0" + struct.pack(">HH", 1, 1)
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(struct.pack(">H", len(q)) + q)
    hdr = s.recv(2)
    if len(hdr) != 2:
        s.close()
        return None
    n = struct.unpack(">H", hdr)[0]
    data = b""
    while len(data) < n:
        part = s.recv(n - len(data))
        if not part:
            break
        data += part
    s.close()
    return data


def tcp_dns_ok(port):
    try:
        r = dns_query_tcp(port)
    except Exception:
        return False
    if r is None or len(r) < 12:
        return False
    rcode = r[3] & 0x0f
    an = struct.unpack(">H", r[6:8])[0]
    return rcode == 0 and an > 0


def tcp_dns_static_ok(port, ip_bytes):
    try:
        r = dns_query_tcp(port, "router.lan")
    except Exception:
        return False
    if r is None or len(r) < 12:
        return False
    rcode = r[3] & 0x0f
    an = struct.unpack(">H", r[6:8])[0]
    return rcode == 0 and an > 0 and ip_bytes in r


def start_server_router(use_tap):
    wan_port = free_port()
    nat_port = free_port()
    lan_port = 0 if use_tap else free_port()
    if use_tap:
        lan = f"tap,id=n1,ifname={TAP_RW},script=no,downscript=no"
    else:
        lan = f"socket,id=n1,listen=127.0.0.1:{lan_port}"
    netdevs = [
        (f"user,id=n0,hostfwd=tcp:127.0.0.1:{wan_port}-:53,hostfwd=tcp:127.0.0.1:{nat_port}-:8080",
         "pcnet,netdev=n0"),
        (lan, "pcnet,netdev=n1"),
    ]
    q = Qemu(netdevs, pcap=os.environ.get("NET_PCAP"))
    try:
        q.login()
    except Exception:
        q.close()
        raise
    q.command("/ip address add address=10.0.2.15/24 interface=ether1")
    q.command("/ip route add dst-address=0.0.0.0/0 gateway=10.0.2.2")
    q.command("/ip dns set servers=10.0.2.3 allow-remote-requests=yes")
    q.command("/ip address add address=192.168.88.1/24 interface=ether2")
    q.command("/ip pool add name=lanpool ranges=192.168.88.100-192.168.88.150")
    out = q.command("/ip pool print")
    check("ip pool configured", "lanpool" in out and "192.168.88.100-192.168.88.150" in out, out)
    q.command("/ip dhcp-server network add address=192.168.88.0/24 "
              "gateway=192.168.88.1 dns-server=192.168.88.1,10.0.2.3 "
              "domain=lan ntp-server=192.168.88.1")
    out = q.command("/ip dhcp-server network print")
    check("dhcp network configured",
          "192.168.88.0/24" in out and "192.168.88.1" in out and "lan" in out, out)
    q.command("/ip dhcp-server add interface=ether2 "
              "address-pool=lanpool lease-time=10m")
    out = q.command("/ip dhcp-server print")
    check("dhcp server configured", "lanpool" in out and "ether2" in out, out)
    # Static reservation outside the pool: the client must always get it.
    q.command("/ip dhcp-server lease add address=192.168.88.50 "
              "mac-address=52:54:00:aa:bb:01 hostname=staticclient")
    out = q.command("/ip dhcp-server lease print")
    check("static lease configured",
          "192.168.88.50" in out and "staticclient" in out and "static" in out and
          "never" in out, out)
    q.command("/ip dns static add name=router.lan address=192.168.88.1 ttl=60")
    out = q.command("/ip dns static print")
    check("dns static configured", "router.lan" in out and "192.168.88.1" in out, out)
    out = q.command("/ip dns print")
    check("dns configured", "10.0.2.3" in out and "yes" in out, out)
    return q, lan_port, wan_port, nat_port


def run_server_test():
    q = None
    client = None
    use_tap = os.environ.get("NET_TAP", "1") != "0"
    try:
        if use_tap:
            try:
                setup_tap()
            except Exception as exc:
                cleanup_tap()
                if os.environ.get("NET_REQUIRE_TAP") == "1":
                    raise RuntimeError("TAP bridge required but setup failed: %s" % exc)
                print("note: TAP unavailable (%s); using socket fallback" % exc)
                use_tap = False
        if not use_tap:
            print("note: socket fallback pins the gateway MAC; ARP is not validated")
        q, lan_port, wan_port, nat_port = start_server_router(use_tap)
        if use_tap:
            netdevs = [(f"tap,id=c0,ifname={TAP_CLIENT},script=no,downscript=no",
                        "pcnet,netdev=c0,mac=52:54:00:aa:bb:01")]
            client_extra = "rw_nat=1"
        else:
            netdevs = [(f"socket,id=c0,connect=127.0.0.1:{lan_port}",
                        "pcnet,netdev=c0,mac=52:54:00:aa:bb:01")]
            client_extra = "rw_static_arp=1 rw_nat=1"
        client = Qemu(netdevs, initrd=CLIENT_INITRD,
                      append_extra=client_extra)
        raw = client.read_until(rb"CLIENT_DONE", timeout=90)
        text = raw.decode("latin-1", "replace")
        m = re.search(
            r"CLIENT_LEASE ip=([0-9.]+) subnet=([0-9.]+) gateway=([0-9.]+) "
            r"dns=([0-9.]+)", text)
        check("client receives DHCP lease", m is not None, text)
        ip, subnet, gateway, dns = m.group(1), m.group(2), m.group(3), m.group(4)
        check("client gets static reservation outside pool",
              ip == "192.168.88.50", "ip=%s\n%s" % (ip, text))
        check("client gateway is router", gateway == "192.168.88.1", text)
        check("client DNS is router", dns == "192.168.88.1", text)
        check("client receives DHCP options",
              "CLIENT_OPTIONS domain=lan ntp=192.168.88.1 dns=192.168.88.1 10.0.2.3" in text,
              text)
        expected_arp = "dynamic" if use_tap else "static"
        check("client ARP mode is %s" % expected_arp,
              "CLIENT_ARP_MODE=%s" % expected_arp in text, text)
        check("client pings gateway", "CLIENT_PING_RC=0" in text, text)
        check("client resolves via router DNS", "CLIENT_DNS_RC=0" in text, text)
        check("client sees DNS answer",
              "example.com" in text and "CLIENT_DNS_ANSWER=1" in text, text)
        check("client resolves static DNS", "CLIENT_DNS_STATIC=1" in text, text)
        check("client WAN ping fails without NAT", "CLIENT_NAT_PING_RC=0" not in text, text)

        out = q.command("/ip dhcp-server lease print")
        check("static lease survives client handshake",
              ip in out and "static" in out and "never" in out and
              "staticclient" in out, out)
        out = q.command("/ip dns cache print")
        check("dns cache shows query", "example.com" in out, out)
        check("dns TCP query works", tcp_dns_ok(wan_port), "hostfwd TCP DNS failed")
        check("dns TCP static query works",
              tcp_dns_static_ok(wan_port, bytes([192, 168, 88, 1])),
              "hostfwd TCP static DNS failed")
        out = q.command("/export")
        check("export ip pool", "/ip pool add name=\"lanpool\"" in out, out)
        check("export dhcp server", "/ip dhcp-server add" in out, out)
        check("export dhcp network",
              "/ip dhcp-server network add address=\"192.168.88.0/24\"" in out, out)
        check("export dhcp lease", "/ip dhcp-server lease add" in out, out)
        check("export dns", "/ip dns set" in out, out)
        check("export dns static", "/ip dns static add name=\"router.lan\"" in out, out)

        # NAT test: masquerade lets the LAN guest reach the WAN gateway, and
        # dst-nat forwards a WAN TCP port to an HTTP server on the LAN guest.
        if client is not None:
            client.close()
            client = None
        q.command("/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1 src-address=192.168.88.0/24")
        out = q.command("/ip firewall nat print")
        check("nat masquerade configured",
              "masquerade" in out and "192.168.88.0/24" in out and "ether1" in out, out)
        if use_tap:
            netdevs = [(f"tap,id=c0,ifname={TAP_CLIENT},script=no,downscript=no",
                        "pcnet,netdev=c0,mac=52:54:00:aa:bb:01")]
            nat_extra = "rw_nat=1 rw_httpd=1"
        else:
            netdevs = [(f"socket,id=c0,connect=127.0.0.1:{lan_port}",
                        "pcnet,netdev=c0,mac=52:54:00:aa:bb:01")]
            nat_extra = "rw_static_arp=1 rw_nat=1 rw_httpd=1"
        client = Qemu(netdevs, initrd=CLIENT_INITRD, append_extra=nat_extra)
        raw = client.read_until(rb"CLIENT_HTTPD_READY ip=[0-9.]+\r\n", timeout=90)
        nat_text = raw.decode("latin-1", "replace")
        check("client WAN ping works with masquerade", "CLIENT_NAT_PING_RC=0" in nat_text, nat_text)
        m = re.search(r"CLIENT_HTTPD_READY ip=([0-9.]+)", nat_text)
        check("http client ready for port forward", m is not None, nat_text)
        lan_ip = m.group(1) if m else "192.168.88.100"

        def nat_http():
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/nat.txt" % nat_port, timeout=3) as resp:
                    return resp.status == 200 and b"NATOK" in resp.read()
            except Exception:
                return False

        if use_tap:
            check("WAN HTTP fails without dst-nat", not nat_http(), "unexpected HTTP success")
        q.command("/ip firewall nat add chain=dstnat action=dst-nat in-interface=ether1 "
                  "protocol=tcp dst-port=8080 to-addresses=%s to-ports=8080" % lan_ip)
        out = q.command("/ip firewall nat print")
        check("nat dst-nat configured",
              "dst-nat" in out and "8080" in out and lan_ip in out and "ether1" in out, out)
        # The socket-netdev fallback drops short Ethernet frames, including the
        # 58-byte TCP SYN used by the HTTP request. TAP validates the real path.
        if use_tap:
            http_ok = False
            for _ in range(6):
                if nat_http():
                    http_ok = True
                    break
                time.sleep(0.5)
            check("port forward reaches LAN HTTP server", http_ok, "HTTP through dst-nat failed")
        out = q.command("/export")
        check("export nat", '/ip firewall nat add chain="srcnat" action="masquerade"' in out and
              'action="dst-nat"' in out and 'to-ports="8080"' in out, out)

        # NTP test: a second BusyBox guest runs as a stratum-1 NTP server.
        if client is not None:
            client.close()
            client = None
        if use_tap:
            netdevs = [(f"tap,id=c0,ifname={TAP_CLIENT},script=no,downscript=no",
                        "pcnet,netdev=c0,mac=52:54:00:aa:bb:01")]
            ntp_extra = "rw_ntpd=1"
        else:
            netdevs = [(f"socket,id=c0,connect=127.0.0.1:{lan_port}",
                        "pcnet,netdev=c0,mac=52:54:00:aa:bb:01")]
            ntp_extra = "rw_ntpd=1 rw_static_arp=1"
        client = Qemu(netdevs, initrd=CLIENT_INITRD, append_extra=ntp_extra)
        raw = client.read_until(rb"CLIENT_NTPD_READY ip=[0-9.]+\r\n", timeout=90)
        ntp_text = raw.decode("latin-1", "replace")
        m = re.search(r"CLIENT_NTPD_READY ip=([0-9.]+)", ntp_text)
        check("ntp server guest ready", m is not None, ntp_text)
        ntp_ip = m.group(1)
        q.command("/system clock set date=2020-01-01 time=01:00:00")
        q.command("/system ntp client set enabled=yes servers=" + ntp_ip)
        out = ""
        for _ in range(15):
            time.sleep(1)
            out = q.command("/system ntp client print")
            if "synced: yes" in out:
                break
        check("ntp client syncs",
              "synced: yes" in out and ("server: " + ntp_ip) in out and
              "stratum: 1" in out, out)
        out = q.command("/system clock print")
        check("ntp client sets clock", "date: 2020-01-01" not in out and "date:" in out, out)
        out = q.command("/export")
        check("export ntp client",
              "/system ntp client set enabled=yes" in out and ntp_ip in out, out)
        q.command("/system ntp client set enabled=no servers=")
        out = q.command("/system ntp client print")
        check("ntp client disables", "synced: no" in out and "disabled" in out, out)
    finally:
        if client is not None:
            client.close()
        if q is not None:
            q.close()
        if use_tap:
            cleanup_tap()


def run_client_test():
    q = None
    try:
        dns_port = free_port()
        netdevs = [
            (f"user,id=n0,hostfwd=tcp:127.0.0.1:{dns_port}-:53",
             "pcnet,netdev=n0"),
        ]
        q = Qemu(netdevs)
        q.login()

        q.command("/import file=/etc/routerwr-import.conf")
        out = q.command("/ip dhcp-server print")
        check("import dhcp server", "192.168.89.100-192.168.89.150" in out, out)
        out = q.command("/ip dhcp-server network print")
        check("import dhcp network",
              "192.168.89.0/24" in out and "import.lan" in out, out)
        out = q.command("/ip dhcp-server lease print")
        check("import dhcp lease", "192.168.89.100" in out, out)
        out = q.command("/ip dhcp-client print")
        check("import dhcp client", "ether1" in out and "disabled" in out, out)
        out = q.command("/ip dns print")
        check("import dns", "10.0.2.3" in out and "64" in out, out)
        out = q.command("/ip pool print")
        check("import pool", "importpool" in out and "192.168.90.100-192.168.90.120" in out, out)
        out = q.command("/ip dns static print")
        check("import dns static", "import.lan" in out and "192.168.90.1" in out, out)
        out = q.command("/system ntp client print")
        check("import ntp", "10.0.2.2" in out and "enabled: yes" in out, out)
        out = q.command("/ip route print detail")
        check("import route",
              'dst-address="203.0.113.0/24"' in out and
              'blackhole=yes' in out and 'distance=10' in out and
              'comment="importblackhole"' in out and 'active=yes' in out, out)
        q.command("/ip route remove 0")
        out = q.command("/ip route print")
        check("import route remove", "203.0.113.0/24" not in out, out)
        q.command("/ip dhcp-client remove 0")
        q.command("/ip dhcp-server lease remove 0")
        q.command("/ip dhcp-server remove 0")
        q.command("/ip dhcp-server network remove 0")
        q.command("/ip pool remove 0")
        q.command("/ip dns static remove 0")
        q.command("/system ntp client set enabled=no servers=")
        q.command("/ip dns set servers= allow-remote-requests=yes cache-size=128")

        q.command("/ip dhcp-client add interface=ether1")
        out = ""
        for _ in range(12):
            time.sleep(2)
            out = q.command("/ip dhcp-client print")
            if "bound" in out and "10.0.2.15" in out:
                break
        check("dhcp client binds", "bound" in out and "10.0.2.15" in out, out)
        out_addr = q.command("/ip address print")
        check("dhcp client applies address", "10.0.2.15/24" in out_addr, out_addr)
        out_route = q.command("/ip route print")
        check("dhcp client applies route", "10.0.2.2" in out_route, out_route)
        out_dns = q.command("/ip dns print")
        check("dhcp client applies DNS", "10.0.2.3" in out_dns, out_dns)
        out = q.command("/ping address=10.0.2.2 count=2", timeout=25)
        check("dhcp client gateway ping", "received=2" in out, out)
        check("dhcp client DNS forwarding", tcp_dns_ok(dns_port),
              "DNS query through DHCP client failed")
        out_cache = q.command("/ip dns cache print")
        check("dhcp client DNS cache", "example.com" in out_cache, out_cache)
        out = q.command("/export")
        check("export dhcp client",
              "/ip dhcp-client add interface=\"ether1\"" in out, out)
    finally:
        if q is not None:
            q.close()


def main():
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    open(LOG, "wb").close()
    run_server_test()
    run_client_test()
    print("PASS  all network checks")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("NET DEMO ERROR: %s" % exc, file=sys.stderr)
        sys.exit(1)
