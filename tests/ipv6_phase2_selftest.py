#!/usr/bin/env python3
"""End-to-end check for IPv6 phase 2 features (v0.24.0).

Runs out/routerwr-host (built with -DRW_LICENSE_TEST_KEY, see
scripts/build.sh) inside a private network namespace (unshare -n) with a
dummy0 interface mapped to ether1:

  * IPv6 ping (::1 and a local global address) through the CLI.
  * /ipv6 nd configuration and real Router Advertisement (ICMPv6 type 134)
    packets captured on dummy0 and validated byte by byte (checksum, M/O
    flags, preference, lifetimes, MTU and source link-layer options, PIO,
    RDNSS and DNSSL).
  * /ipv6 dhcp-server stateful IA_NA (Solicit/Advertise/Request/Reply,
    Rapid Commit, Renew, Rebind, Confirm, Release, Decline) and stateless
    Information-Request against raw DHCPv6 client messages, plus CLI,
    export/import, leases and web state.
  * /ipv6 dhcp-client against a fake DHCPv6 server (Solicit -> Advertise ->
    Request -> Reply with IA_NA + IA_PD + DNS): dynamic address, delegated
    prefix::1/64 on prefix-interface and DNS applied in the kernel.
  * /ipv6 route check-gateway=ping probing (reachable gateway installs the
    route, unreachable gateway keeps it inactive) with a licensed
    "multiwan" feature.
  * /ipv6 firewall nat (NAT66) configuration, export/import and, when a
    working legacy ip6tables backend exists, real rule installation.
  * Web API state (/api/state) and /api/exec for the new pages.

Requires root (unshare -n). Usage:

    sh scripts/build.sh
    python3 tests/ipv6_phase2_selftest.py
"""
import importlib.util
import json
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.environ.get("ROUTERWR_HOST", os.path.join(ROOT, "out", "routerwr-host"))
HWID = "0123456789abcdef"
TEST_KEY = os.path.join(HERE, "keys", "test-key.json")

spec = importlib.util.spec_from_file_location("rw_license_tool",
                                              os.path.join(ROOT, "tools", "license.py"))
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)

PASSES = 0
SKIPS = 0


def check(name, cond, detail=""):
    global PASSES
    if not cond:
        print("FAIL  %s\n%s" % (name, detail))
        raise SystemExit(1)
    PASSES += 1
    print("PASS  %s" % name)


def skip(name, why):
    global SKIPS
    SKIPS += 1
    print("SKIP  %s (%s)" % (name, why))


def sh(cmd):
    p = subprocess.run(["sh", "-c", cmd], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, timeout=30)
    return p.returncode, p.stdout


def base_env(root):
    env = dict(os.environ)
    env["ROUTERWR_ROOT"] = root
    env["ROUTERWR_HWID"] = HWID
    return env


def exec_cli(root, cmd, expect_ok=True, hw=True):
    env = base_env(root)
    if hw:
        env["ROUTERWR_IPV6"] = "1"
        env["ROUTERWR_ROUTES"] = "1"
        env["ROUTERWR_FW"] = "1"
        env["ROUTERWR_HW"] = "1"
    p = subprocess.run([BIN, "--no-login", "--exec", cmd], env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=60)
    out = p.stdout
    fail = "failure:" in out
    if expect_ok and (p.returncode != 0 or fail):
        print("command failed: %s\n%s" % (cmd, out))
        raise SystemExit(1)
    return p.returncode, out


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def have_ip6tables():
    for c in ("/bin/ip6tables", "/sbin/ip6tables", "/usr/bin/ip6tables",
              "/usr/sbin/ip6tables", "/usr/local/sbin/ip6tables",
              "/usr/local/bin/ip6tables", "/bin/ip6tables-legacy",
              "/sbin/ip6tables-legacy", "/usr/sbin/ip6tables-legacy"):
        if not os.access(c, os.X_OK):
            continue
        rc, _ = sh("%s -t filter -S >/dev/null 2>&1" % shlex.quote(c))
        if rc == 0:
            return c
    return None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Web:
    def __init__(self, port):
        self.port = port
        self.cookie = ""

    def login(self):
        body = urllib.parse.urlencode({"username": "admin", "password": ""}).encode()
        req = urllib.request.Request("http://127.0.0.1:%d/login" % self.port,
                                     data=body, method="POST")
        opener = urllib.request.build_opener(NoRedirect)
        try:
            resp = opener.open(req, timeout=10)
            hdrs = resp.headers
        except urllib.error.HTTPError as e:
            hdrs = e.headers
        sc = hdrs.get("Set-Cookie", "")
        m = re.search(r"rw_sid=([0-9a-f]+)", sc)
        if m:
            self.cookie = "rw_sid=" + m.group(1)
            return True
        return False

    def get(self, path):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path))
        if self.cookie:
            req.add_header("Cookie", self.cookie)
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace")

    def post(self, path, data):
        body = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path),
                                     data=body, method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        if self.cookie:
            req.add_header("Cookie", self.cookie)
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))

    def state(self):
        st, body = self.get("/api/state")
        return st, json.loads(body)


# --------------------------------------------------------------- DHCPv6 ----
def dh6_opt(code, val):
    return struct.pack(">HH", code, len(val)) + val


def dh6_parse(data, off):
    out = []
    while off + 4 <= len(data):
        code, ln = struct.unpack(">HH", data[off:off + 4])
        if off + 4 + ln > len(data):
            break
        out.append((code, data[off + 4:off + 4 + ln]))
        off += 4 + ln
    return out


def dh6_first(opts, code):
    for c, v in opts:
        if c == code:
            return v
    return None


class FakeDhcp6Server:
    """Minimal DHCPv6 server on dummy0 (multicast ff02::1:2, UDP 547)."""

    ADDR = "2001:db8:77::10"
    PREFIX = "2001:db8:8800::"
    PLEN = 56
    DNS = "2001:db8:53::53"
    SERVER_ID = b"\x00\x03\x00\x01\x02\x00\x00\x00\x00\x01"

    def __init__(self, ifname):
        self.ifname = ifname
        self.ifindex = socket.if_nametoindex(ifname)
        self.log = []          # (msgtype, opts dict)
        self.stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("::", 547))
        mreq = (socket.inet_pton(socket.AF_INET6, "ff02::1:2") +
                struct.pack("@I", self.ifindex))
        self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def ia_opts(self, iaid_na, iaid_pd):
        na = dh6_opt(3, struct.pack(">III", iaid_na, 3600, 7200) +
                     dh6_opt(5, socket.inet_pton(socket.AF_INET6, self.ADDR) +
                             struct.pack(">II", 3600, 7200)))
        pd = dh6_opt(25, struct.pack(">III", iaid_pd, 3600, 7200) +
                     dh6_opt(26, struct.pack(">IIB", 3600, 7200, self.PLEN) +
                             socket.inet_pton(socket.AF_INET6, self.PREFIX)))
        dns = dh6_opt(23, socket.inet_pton(socket.AF_INET6, self.DNS))
        return na + pd + dns

    def run(self):
        while not self.stop.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 4:
                continue
            mtype = data[0]
            xid = data[1:4]
            opts = dh6_parse(data, 4)
            codes = [c for c, _ in opts]
            cid = dh6_first(opts, 1)
            info = {"codes": codes, "cid": cid,
                    "sid": dh6_first(opts, 2),
                    "oro": dh6_first(opts, 6),
                    "elapsed": dh6_first(opts, 8),
                    "rapid": 14 in codes,
                    "na": dh6_first(opts, 3),
                    "pd": dh6_first(opts, 25)}
            if mtype == 1:    # Solicit
                self.log.append(("solicit", info))
                if cid is None or info["na"] is None or info["pd"] is None:
                    continue
                iaid_na = struct.unpack(">I", info["na"][:4])[0]
                iaid_pd = struct.unpack(">I", info["pd"][:4])[0]
                body = dh6_opt(1, cid) + dh6_opt(2, self.SERVER_ID) + \
                    self.ia_opts(iaid_na, iaid_pd)
                reply = bytes([2]) + xid + body    # Advertise
                self.sock.sendto(reply, addr)
            elif mtype == 3:  # Request
                self.log.append(("request", info))
                if cid is None or info["sid"] != self.SERVER_ID:
                    continue
                iaid_na = struct.unpack(">I", info["na"][:4])[0]
                iaid_pd = struct.unpack(">I", info["pd"][:4])[0]
                body = dh6_opt(1, cid) + dh6_opt(2, self.SERVER_ID) + \
                    self.ia_opts(iaid_na, iaid_pd)
                reply = bytes([7]) + xid + body    # Reply
                self.sock.sendto(reply, addr)

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


class Dhcp6TestClient:
    """Raw DHCPv6 client bound to ifname (UDP 546) to exercise RouterWR's
    DHCPv6 server. Sends to ff02::1:2 and returns (msgtype, options)."""

    def __init__(self, ifname, duid=None):
        self.ifname = ifname
        self.ifindex = socket.if_nametoindex(ifname)
        self.duid = duid or (b"\x00\x03\x00\x01" + bytes.fromhex("021122334455"))
        self.xid = 0x100000
        self.sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, 25, ifname.encode() + b"\0")
        self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF,
                             self.ifindex)
        self.sock.bind(("::", 546))
        self.sock.settimeout(0.2)

    def exchange(self, mtype, opts, xid=None, timeout=2.5):
        if xid is None:
            self.xid += 1
            xid = self.xid
        body = struct.pack("!I", (mtype << 24) | (xid & 0xffffff)) + b"".join(
            dh6_opt(c, v) for c, v in opts)
        deadline = time.time() + timeout
        next_tx = 0.0
        while time.time() < deadline:
            if time.time() >= next_tx:
                self.sock.sendto(body, ("ff02::1:2", 547, 0, self.ifindex))
                next_tx = time.time() + 0.7
            try:
                data, _addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            if len(data) < 4:
                continue
            rxid = (data[1] << 16) | (data[2] << 8) | data[3]
            if rxid != xid or data[0] not in (2, 7):
                continue
            return data[0], dh6_parse(data, 4)
        return None, []

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def d6_ia_na(iaid, addr=None, pref=0, valid=0):
    v = struct.pack(">III", iaid, 0, 0)
    if addr is not None:
        v += dh6_opt(5, socket.inet_pton(socket.AF_INET6, addr) +
                     struct.pack(">II", pref, valid))
    return (3, v)


def d6_iaaddr(opts):
    na = dh6_first(opts, 3)
    if na is None or len(na) < 12:
        return None
    v = dh6_first(dh6_parse(na, 12), 5)
    if v is None or len(v) < 24:
        return None
    return socket.inet_ntop(socket.AF_INET6, v[:16])


def d6_ia_status(opts):
    na = dh6_first(opts, 3)
    if na is None or len(na) < 12:
        return None
    v = dh6_first(dh6_parse(na, 12), 13)
    if v is None or len(v) < 2:
        return None
    return (v[0] << 8) | v[1]


# ------------------------------------------------------------ RA capture ----
def csum16(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff


class EchoResponder:
    """Fake on-link IPv6 gateway on the peer end of the eth0 veth pair.

    Answers Neighbor Solicitations for the gateway address and ICMPv6 Echo
    Requests addressed to it, so check-gateway=ping sees a real on-link host
    that is not a local address of the router namespace.
    """

    def __init__(self, dev, gw, mac_hex):
        self.dev = dev
        self.gw = socket.inet_pton(socket.AF_INET6, gw)
        self.mac = bytes.fromhex(mac_hex.replace(":", ""))
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        s.bind((self.dev, 0))
        s.settimeout(0.1)
        try:
            while not self.stop.is_set():
                try:
                    fr, sll = s.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if sll[2] == 4 or len(fr) < 54 or fr[12:14] != b"\x86\xdd":
                    continue
                ip6 = fr[14:]
                if ip6[6] != 58:
                    continue
                plen = (ip6[4] << 8) | ip6[5]
                icmp = ip6[40:40 + plen]
                if not icmp:
                    continue
                src = ip6[8:24]
                dst = ip6[24:40]
                reply = None
                if icmp[0] == 128 and dst == self.gw:
                    r = bytearray(icmp)
                    r[0] = 129
                    r[2:4] = b"\x00\x00"
                    reply = bytes(r)
                elif icmp[0] == 135 and len(icmp) >= 24 and icmp[8:24] == self.gw:
                    reply = struct.pack("!BBHI", 136, 0, 0, 0x60000000) + \
                        self.gw + bytes([2, 1]) + self.mac
                if reply is None:
                    continue
                pseudo = self.gw + src + struct.pack("!I", len(reply)) + \
                    b"\x00\x00\x00\x3a"
                cs = csum16(pseudo + reply)
                reply = reply[:2] + struct.pack("!H", cs) + reply[4:]
                hdr = struct.pack("!IHBB", 6 << 28, len(reply), 58, 64) + \
                    self.gw + src
                s.send(fr[6:12] + self.mac + b"\x86\xdd" + hdr + reply)
        finally:
            s.close()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=2)


def capture_ra(ifname, seconds, ready=None):
    """Captures IPv6 Router Advertisements on ifname with AF_PACKET."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    s.bind((ifname, 0))
    s.settimeout(0.2)
    if ready is not None:
        ready.set()
    out = []
    deadline = time.time() + seconds
    try:
        while time.time() < deadline:
            try:
                frame, sll = s.recvfrom(4096)
            except socket.timeout:
                continue
            if len(frame) < 14 + 40 + 16:
                continue
            if frame[12:14] != b"\x86\xdd":
                continue
            ip6 = frame[14:]
            if (ip6[0] >> 4) != 6 or ip6[6] != 58:
                continue
            icmp6 = ip6[40:]
            if icmp6[0] != 134:
                continue
            out.append((ip6, icmp6, sll))
    finally:
        s.close()
    return out


def parse_ra(ip6, icmp6):
    r = {}
    plen = (ip6[4] << 8) | ip6[5]
    r["icmp_len"] = len(ip6) - 40
    r["payload_len"] = plen
    r["hop_limit_hdr"] = ip6[7]
    r["src"] = socket.inet_ntop(socket.AF_INET6, ip6[8:24])
    r["dst"] = socket.inet_ntop(socket.AF_INET6, ip6[24:40])
    pseudo = ip6[8:24] + ip6[24:40] + struct.pack("!I", len(icmp6)) + \
        b"\x00\x00\x00\x3a"
    r["checksum_ok"] = csum16(pseudo + icmp6) == 0
    r["type"] = icmp6[0]
    r["code"] = icmp6[1]
    r["cur_hop"] = icmp6[4]
    r["flags"] = icmp6[5]
    r["lifetime"] = struct.unpack("!H", icmp6[6:8])[0]
    r["reachable"] = struct.unpack("!I", icmp6[8:12])[0]
    r["retrans"] = struct.unpack("!I", icmp6[12:16])[0]
    opts = []
    off = 16
    while off + 2 <= len(icmp6):
        otype = icmp6[off]
        olen = icmp6[off + 1] * 8
        if olen == 0 or off + olen > len(icmp6):
            break
        opts.append((otype, icmp6[off:off + olen]))
        off += olen
    r["opts"] = opts
    return r


def main():
    if "--inside" not in sys.argv:
        if os.geteuid() != 0:
            print("ipv6_phase2_selftest.py needs root (unshare -n)")
            return 1
        if not os.path.exists(BIN):
            print("missing %s; run sh scripts/build.sh first" % BIN)
            return 1
        if shutil.which("unshare") is None:
            print("unshare not found; install util-linux")
            return 1
        script = ("ip link set lo up && ip link add dummy0 type dummy && "
                  "ip link set dummy0 up && "
                  "ip link add eth0 type veth peer name peer0 && "
                  "ip link set eth0 up && ip link set peer0 up && "
                  "ip -6 addr add 2001:db8:aa::1/64 dev dummy0 && "
                  "ip -6 addr add fe80::1/64 dev dummy0 && "
                  "exec python3 %s --inside" % shlex.quote(os.path.abspath(__file__)))
        return subprocess.call(["unshare", "-n", "sh", "-c", script])

    root = tempfile.mkdtemp(prefix="rw-v6p2-")
    proc = None
    srv = None
    responder = None
    try:
        os.makedirs(os.path.join(root, "etc"))
        os.makedirs(os.path.join(root, "var", "log"))

        # --- fake on-link gateway behind eth0 (RouterWR ether2) -------------
        mm = re.search(r"link/ether ([0-9a-f:]+)", sh("ip link show peer0")[1])
        peer_mac = mm.group(1).lower() if mm else ""
        rc, out = sh("ip -6 neigh replace 2001:db8:bb::2 lladdr %s nud permanent dev eth0"
                     % peer_mac)
        check("fake gateway neighbor installed on eth0", rc == 0 and peer_mac != "",
              out)
        responder = EchoResponder("peer0", "2001:db8:bb::2", peer_mac)

        # --- CLI validation -------------------------------------------------
        for cmd, want in [
            ("/ipv6 nd add prefix=2001:db8:1::/64", "interface is required"),
            ("/ipv6 nd add interface=nope prefix=2001:db8:1::/64", "does not exist"),
            ("/ipv6 nd add interface=ether1 prefix=zz::/64", "bad IPv6 prefix"),
            ("/ipv6 nd add interface=ether1 ra-interval=1", "ra-interval"),
            ("/ipv6 nd add interface=ether1 ra-lifetime=9999", "ra-lifetime"),
            ("/ipv6 nd add interface=ether1 hop-limit=0", "hop-limit"),
            ("/ipv6 nd add interface=ether1 mtu=100", "mtu"),
            ("/ipv6 nd add interface=ether1 ra-preference=urgent", "ra-preference"),
            ("/ipv6 nd add interface=ether1 prefix-valid-lifetime=100 prefix-preferred-lifetime=200", "preferred"),
            ("/ipv6 nd add interface=ether1 dns-server=2001:db8::zz", "bad dns-server"),
            ("/ipv6 nd add interface=ether1 dns-server=192.0.2.1", "bad dns-server"),
            ("/ipv6 nd add interface=ether1 dns-domain=bad/domain", "bad dns-domain"),
            ("/ipv6 dhcp-client add request=address", "interface is required"),
            ("/ipv6 dhcp-client add interface=nope", "does not exist"),
            ("/ipv6 dhcp-client add interface=ether1 request=bogus", "bad request"),
            ("/ipv6 dhcp-client add interface=ether1 prefix-interface=nope", "does not exist"),
            ("/ipv6 firewall nat add chain=bogus action=masquerade", "bad chain"),
            ("/ipv6 firewall nat add chain=srcnat action=drop", "bad action"),
            ("/ipv6 firewall nat add chain=dstnat action=masquerade", "masquerade needs chain=srcnat"),
            ("/ipv6 firewall nat add chain=srcnat action=src-nat", "to-addresses must be an IPv6 address"),
            ("/ipv6 firewall nat add chain=dstnat action=dst-nat to-addresses=2001:db8::5 to-ports=80", "to-ports"),
            ("/ipv6 firewall nat add chain=srcnat action=masquerade src-address=10.0.0.0/8", "bad IPv6 src-address"),
            ("/ipv6 route add dst-address=2001:db8:50::/64 gateway=2001:db8:aa::1 check-gateway=bogus", "bad check-gateway"),
            ("/ipv6 route add dst-address=2001:db8:50::/64 interface=ether1 check-gateway=ping", "needs an IPv6 gateway"),
        ]:
            rc, out = exec_cli(root, cmd, expect_ok=False)
            check("reject: %s" % cmd[:68],
                  rc != 0 and "failure:" in out and want in out, out)

        # --- IPv6 ping through the CLI --------------------------------------
        rc, out = exec_cli(root, "/ping address=::1 count=1 timeout=900")
        check("CLI ping ::1 works over ICMPv6",
              rc == 0 and "sent=1 received=1" in out and "packet-loss=0%" in out, out)
        rc, out = exec_cli(root, "/ping address=2001:db8:aa::1 count=2 timeout=900")
        check("CLI ping local global IPv6 address works",
              rc == 0 and "sent=2 received=2" in out and "packet-loss=0%" in out, out)

        # --- /ipv6 nd CLI ---------------------------------------------------
        exec_cli(root, "/ipv6 nd add interface=ether1 prefix=2001:db8:1::/64 ra-interval=300 "
                       "ra-lifetime=600 hop-limit=64 mtu=1500 managed-address-configuration=yes "
                       "other-configuration=yes reachable-time=30000 retransmit-time=1000 "
                       "prefix-valid-lifetime=3600 prefix-preferred-lifetime=1800 "
                       "ra-preference=high dns-server=2001:db8:1::53 dns-domain=lan.example. "
                       "comment=ra-lan")
        rc, out = exec_cli(root, "/ipv6 nd print detail")
        check("nd print detail shows all fields",
              all(x in out for x in ('interface="ether1"', 'prefix="2001:db8:1::/64"',
                                     "ra-interval=300", "ra-lifetime=600", "hop-limit=64",
                                     "mtu=1500", "managed-address-configuration=yes",
                                     "other-configuration=yes", "reachable-time=30000",
                                     "retransmit-time=1000", "prefix-valid-lifetime=3600",
                                     "prefix-preferred-lifetime=1800", "autonomous=yes",
                                     "on-link=yes", 'ra-preference=high',
                                     'dns-server="2001:db8:1::53"',
                                     'dns-domain="lan.example"', 'comment="ra-lan"')), out)
        rc, out = exec_cli(root, "/ipv6 nd add interface=ether1 prefix=2001:db8:1::/64", expect_ok=False)
        check("duplicate nd entry rejected", rc != 0 and "already exists" in out, out)
        rc, out = exec_cli(root, "/ipv6 nd set 0 ra-interval=1", expect_ok=False)
        check("bad nd set rejected", rc != 0 and "ra-interval" in out, out)
        exec_cli(root, "/ipv6 nd set 0 comment=ra-lan2")
        rc, out = exec_cli(root, '/ipv6 nd print where comment~"ra-lan2"')
        check("nd print where filters rows", "ether1" in out and "2001:db8:1::/64" in out, out)
        exec_cli(root, "/ipv6 nd add interface=ether1 prefix=2001:db8:2::/64 disabled=yes")
        exec_cli(root, "/ipv6 nd disable 0")
        rc, out = exec_cli(root, "/ipv6 nd print")
        check("nd disable shows X flags for first entry",
              re.search(r"^\s*0\s+X\s", out, re.M) is not None, out)
        exec_cli(root, "/ipv6 nd enable 0")
        rc, out = exec_cli(root, "/ipv6 nd remove 1")
        check("nd remove deletes entry",
              "2001:db8:2::/64" not in out, out)

        # --- /ipv6 dhcp-client CLI ------------------------------------------
        exec_cli(root, "/ipv6 dhcp-client add interface=ether1 request=address,prefix "
                       "prefix-interface=ether1 disabled=yes comment=wan6")
        rc, out = exec_cli(root, "/ipv6 dhcp-client print detail")
        check("dhcp-client print detail shows configuration",
              all(x in out for x in ('interface="ether1"', "request=address,prefix",
                                     'prefix-interface="ether1"', 'comment="wan6"')), out)
        rc, out = exec_cli(root, "/ipv6 dhcp-client add interface=ether1", expect_ok=False)
        check("duplicate dhcp6 client rejected", rc != 0 and "already exists" in out, out)
        rc, out = exec_cli(root, "/ipv6 dhcp-client set 0 request=whatever", expect_ok=False)
        check("bad dhcp6 request rejected", rc != 0 and "bad request" in out, out)
        exec_cli(root, "/ipv6 dhcp-client set 0 comment=wan6-uplink")
        rc, out = exec_cli(root, '/ipv6 dhcp-client print where status=disabled')
        check("dhcp-client print where status=disabled matches",
              "ether1" in out and "wan6-uplink" in out, out)

        # --- /ipv6 firewall nat (NAT66) CLI ---------------------------------
        exec_cli(root, "/ipv6 firewall nat add chain=srcnat action=masquerade out-interface=ether1 comment=masq6")
        exec_cli(root, "/ipv6 firewall nat add chain=dstnat action=dst-nat dst-address=2001:db8:1::80/128 "
                       "protocol=tcp dst-port=80 in-interface=ether1 to-addresses=2001:db8:1::10 comment=web6")
        exec_cli(root, "/ipv6 firewall nat add chain=srcnat action=src-nat src-address=2001:db8:1::/64 "
                       "out-interface=ether1 to-addresses=2001:db8:aa::1 comment=snat6")
        rc, out = exec_cli(root, "/ipv6 firewall nat print detail")
        check("nat66 print detail shows rules",
              all(x in out for x in ('chain="srcnat" action="masquerade"', 'out-interface="ether1"',
                                     'chain="dstnat" action="dst-nat"', 'dst-port="80"',
                                     'to-addresses="2001:db8:1::10"', 'comment="web6"',
                                     'action="src-nat"', 'src-address="2001:db8:1::/64"')), out)
        rc, out = exec_cli(root, "/ipv6 firewall nat set 0 action=dst-nat", expect_ok=False)
        check("bad nat66 set rejected", rc != 0 and "dst-nat needs chain=dstnat" in out, out)
        exec_cli(root, "/ipv6 firewall nat set 2 comment=snat6b")
        exec_cli(root, "/ipv6 firewall nat disable 2")
        rc, out = exec_cli(root, "/ipv6 firewall nat print")
        check("nat66 disable marks rule X", re.search(r"^\s*2\s+X\s", out, re.M) is not None, out)
        exec_cli(root, "/ipv6 firewall nat enable 2")
        exec_cli(root, "/ipv6 firewall nat move 2 destination=1")
        rc, out = exec_cli(root, "/ipv6 firewall nat print detail")
        check("nat66 move reorders rules",
              out.index("masq6") < out.index("snat6b") < out.index("web6"), out)
        exec_cli(root, "/ipv6 firewall nat remove 1")
        rc, out = exec_cli(root, "/ipv6 firewall nat print")
        check("nat66 remove deletes rule", "snat6b" not in out and "web6" in out and "masq6" in out, out)

        # --- IPv6 routes with check-gateway and export/import ---------------
        exec_cli(root, "/ipv6 route add dst-address=2001:db8:50::/64 gateway=2001:db8:bb::2 "
                       "check-gateway=ping comment=probe-ok")
        exec_cli(root, "/ipv6 route add dst-address=2001:db8:51::/64 gateway=2001:db8:bb::99 "
                       "check-gateway=ping comment=probe-bad")
        rc, out = exec_cli(root, "/ipv6 route print detail")
        check("ipv6 route detail shows check-gateway",
              'check-gateway="ping"' in out and "comment=\"probe-ok\"" in out, out)
        exec_cli(root, "/export")
        conf = open(os.path.join(root, "etc", "routerwr.conf"), encoding="utf-8").read()
        check("export writes nd, dhcp-client, nat66 and route check-gateway",
              '/ipv6 nd add interface="ether1" prefix="2001:db8:1::/64"' in conf and
              "ra-interval=300" in conf and "ra-lifetime=600" in conf and
              "mtu=1500" in conf and "managed-address-configuration=yes" in conf and
              "ra-preference=high" in conf and
              'dns-server="2001:db8:1::53"' in conf and
              'dns-domain="lan.example"' in conf and
              '/ipv6 dhcp-client add interface="ether1"' in conf and
              'prefix-interface="ether1"' in conf and
              '/ipv6 firewall nat add chain="srcnat" action="masquerade"' in conf and
              '/ipv6 firewall nat add chain="dstnat" action="dst-nat"' in conf and
              'dst-address="2001:db8:50::/64" gateway="2001:db8:bb::2" check-gateway=ping' in conf, conf)
        root2 = tempfile.mkdtemp(prefix="rw-v6p2b-")
        try:
            os.makedirs(os.path.join(root2, "etc"))
            os.makedirs(os.path.join(root2, "var", "log"))
            shutil.copyfile(os.path.join(root, "etc", "routerwr.conf"),
                            os.path.join(root2, "etc", "routerwr.conf"))
            rc, out = exec_cli(root2, "/ipv6 nd print detail")
            check("import restores nd entry",
                  'prefix="2001:db8:1::/64"' in out and "ra-interval=300" in out and
                  'dns-server="2001:db8:1::53"' in out and
                  'dns-domain="lan.example"' in out and
                  'comment="ra-lan2"' in out, out)
            rc, out = exec_cli(root2, "/ipv6 dhcp-client print detail")
            check("import restores dhcp-client entry",
                  'interface="ether1"' in out and 'comment="wan6-uplink"' in out and
                  "prefix-interface=\"ether1\"" in out, out)
            rc, out = exec_cli(root2, "/ipv6 firewall nat print detail")
            check("import restores nat66 rules",
                  'action="masquerade"' in out and 'action="dst-nat"' in out and
                  'to-addresses="2001:db8:1::10"' in out, out)
            rc, out = exec_cli(root2, "/ipv6 route print detail")
            check("import restores ipv6 check-gateway route",
                  'dst-address="2001:db8:50::/64"' in out and 'check-gateway="ping"' in out, out)
        finally:
            shutil.rmtree(root2, ignore_errors=True)

        # --- license with multiwan so check-gateway probing is active -------
        key = L.load_key(TEST_KEY)
        lic = L.make_license(key, "RW-IPV6-P2", "IPv6 Phase 2", HWID, "pro",
                             None, 1700000000, 0)
        rc, out = exec_cli(root, "/system license import key=" + lic)
        check("pro license imported (features include multiwan)",
              "multiwan" in out and "firewall" in out and "nat" in out, out)

        # Configure the uplink address in RouterWR so the check-gateway probe
        # can resolve the on-link gateway (2001:db8:bb::2) to ether2 (eth0).
        exec_cli(root, "/ipv6 address add address=2001:db8:bb::1/64 interface=ether2 comment=uplink")

        # --- service + web + real RA + DHCPv6 + check-gateway ----------------
        port = free_port()
        srv = FakeDhcp6Server("dummy0")
        proc = subprocess.Popen([BIN, "--service", "--web-port", str(port),
                                 "--web-bind", "127.0.0.1"], env=base_env(root),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        web = Web(port)
        logged = False
        for _ in range(80):
            if proc.poll() is not None:
                break
            try:
                logged = web.login()
                if logged:
                    break
            except Exception:
                pass
            time.sleep(0.25)
        check("service starts and web login works", logged,
              "service exited early: rc=%s" % proc.poll())

        # --- Router Advertisement: disable+enable kicks an immediate RA -----
        st, res = web.post("/api/exec", {"cmd": "/ipv6 nd disable 0"})
        check("web exec disables nd entry", res.get("ok") is True,
              json.dumps(res)[:300])

        got = []
        cap_stop = threading.Event()
        cap_ready = threading.Event()

        def cap_worker():
            while not cap_stop.is_set() and not got:
                got.extend(capture_ra("dummy0", 0.4, cap_ready))
                cap_ready.clear()

        th = threading.Thread(target=cap_worker, daemon=True)
        th.start()
        # Wait until the capture socket is bound so the immediate RA cannot
        # be missed under load.
        cap_ready.wait(timeout=2.0)
        st, res = web.post("/api/exec", {"cmd": "/ipv6 nd enable 0"})
        check("web exec enables nd entry", res.get("ok") is True,
              json.dumps(res)[:300])
        deadline = time.time() + 3.0
        while time.time() < deadline and not got:
            time.sleep(0.05)
        cap_stop.set()
        th.join(timeout=2)
        check("Router Advertisement (ICMPv6 type 134) captured on dummy0",
              len(got) >= 1, "captured %d frames\nnd=%s\n%s" % (
                  len(got), json.dumps((web.state()[1].get("ipv6Nd") or [])),
                  sh("ip -6 addr show dev dummy0")[1]))
        ra = parse_ra(got[0][0], got[0][1])
        mm = re.search(r"link/ether ([0-9a-f:]+)", sh("ip link show dummy0")[1])
        mac = mm.group(1).lower() if mm else "?"
        mtu_opt = [v for t, v in ra["opts"] if t == 5]
        slla_opt = [v for t, v in ra["opts"] if t == 1]
        pio_opt = [v for t, v in ra["opts"] if t == 3]
        check("RA IPv6 header and ICMPv6 checksum are valid",
              ra["type"] == 134 and ra["code"] == 0 and ra["checksum_ok"] and
              ra["hop_limit_hdr"] == 255 and
              ra["dst"] == "ff02::1" and ra["src"].startswith("fe80:"), ra)
        check("RA header fields: hop limit, M/O flags, high preference, lifetimes",
              ra["cur_hop"] == 64 and (ra["flags"] & 0x88) == 0x88 and
              (ra["flags"] & 0x40) == 0x40 and ra["lifetime"] == 600 and
              ra["reachable"] == 30000 and ra["retrans"] == 1000, ra)
        check("RA MTU option advertises 1500",
              len(mtu_opt) == 1 and len(mtu_opt[0]) == 8 and
              struct.unpack("!I", mtu_opt[0][4:8])[0] == 1500, mtu_opt)
        check("RA Source Link-Layer Address option carries dummy0 MAC",
              len(slla_opt) == 1 and slla_opt[0][2:8].hex(":") == mac,
              "%s vs %s" % (slla_opt, mac))
        check("RA Prefix Information option: /64 2001:db8:1:: L+A, valid 3600, preferred 1800",
              len(pio_opt) == 1 and pio_opt[0][2] == 64 and
              (pio_opt[0][3] & 0xc0) == 0xc0 and
              struct.unpack("!I", pio_opt[0][4:8])[0] == 3600 and
              struct.unpack("!I", pio_opt[0][8:12])[0] == 1800 and
              socket.inet_ntop(socket.AF_INET6, pio_opt[0][16:32]) == "2001:db8:1::",
              pio_opt)
        rdnss_opt = [v for t, v in ra["opts"] if t == 25]
        dnssl_opt = [v for t, v in ra["opts"] if t == 31]
        check("RA RDNSS option (type 25, len 3): reserved 0, lifetime 900, 2001:db8:1::53",
              len(rdnss_opt) == 1 and len(rdnss_opt[0]) == 24 and
              rdnss_opt[0][1] == 3 and rdnss_opt[0][2:4] == b"\x00\x00" and
              struct.unpack("!I", rdnss_opt[0][4:8])[0] == 900 and
              socket.inet_ntop(socket.AF_INET6, rdnss_opt[0][8:24]) == "2001:db8:1::53",
              rdnss_opt)
        dnssl_wire = b"\x03lan\x07example\x00"
        check("RA DNSSL option (type 31, len 3): reserved 0, lifetime 900, wire-format lan.example padded",
              len(dnssl_opt) == 1 and len(dnssl_opt[0]) == 24 and
              dnssl_opt[0][1] == 3 and dnssl_opt[0][2:4] == b"\x00\x00" and
              struct.unpack("!I", dnssl_opt[0][4:8])[0] == 900 and
              dnssl_opt[0][8:8 + len(dnssl_wire)] == dnssl_wire and
              dnssl_opt[0][8 + len(dnssl_wire):24] == b"\x00" * (16 - len(dnssl_wire)),
              dnssl_opt)
        # ra-interval=300: no second RA in the next second.
        again = capture_ra("dummy0", 1.2)
        check("RA is not repeated before ra-interval elapses", len(again) == 0,
              "captured %d extra frames" % len(again))

        # --- DHCPv6 client: real Solicit/Advertise/Request/Reply ------------
        st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-client enable 0"})
        check("web exec enables dhcp-client", res.get("ok") is True, json.dumps(res)[:300])
        bound = None
        deadline = time.time() + 12.0
        last = None
        while time.time() < deadline:
            st, state = web.state()
            last = state
            cl = state.get("ipv6DhcpClients", [{}])[0]
            if cl.get("status") == "bound":
                bound = cl
                break
            time.sleep(0.3)
        check("DHCPv6 client reaches bound state", bound is not None,
              json.dumps((last or {}).get("ipv6DhcpClients", []))[:400] +
              "\nserver log: " + str([(m, o["codes"]) for m, o in srv.log]))
        sol = [o for m, o in srv.log if m == "solicit"]
        req = [o for m, o in srv.log if m == "request"]
        check("DHCPv6 Solicit carried ClientID, IA_NA, IA_PD, Elapsed, ORO(DNS) and Rapid Commit",
              len(sol) >= 1 and all(c in sol[0]["codes"] for c in (1, 3, 25, 8, 6, 14)) and
              sol[0]["oro"] == b"\x00\x17" and sol[0]["elapsed"] is not None and
              len(sol[0]["cid"]) == 10 and sol[0]["cid"][0:4] == b"\x00\x03\x00\x01",
              str([(m, o["codes"]) for m, o in srv.log]))
        check("DHCPv6 Request echoed ServerID and ClientID after Advertise",
              len(req) >= 1 and req[0]["sid"] == FakeDhcp6Server.SERVER_ID and
              sol[0]["cid"] == req[0]["cid"], str([(m, o["codes"]) for m, o in srv.log]))
        check("web state shows bound address, delegated prefix, DNS and expiry",
              bound.get("address") == "2001:db8:77::10/128" and
              bound.get("prefix") == "2001:db8:8800::/56" and
              bound.get("dns") == "2001:db8:53::53" and
              bound.get("expires", 0) > 0, json.dumps(bound))
        ka = sh("ip -6 addr show dev dummy0")[1]
        check("kernel got DHCPv6 IA_NA address 2001:db8:77::10/128 on dummy0",
              "inet6 2001:db8:77::10/128" in ka, ka)
        check("kernel got delegated prefix address 2001:db8:8800::1/64 on dummy0",
              "inet6 2001:db8:8800::1/64" in ka, ka)
        st, state = web.state()
        adyn = [a for a in state.get("ipv6Addrs", []) if a.get("address") in
                ("2001:db8:77::10/128", "2001:db8:8800::1/64")]
        check("dynamic DHCPv6 addresses survive config reconcile (not purged)",
              len(adyn) == 2 and all(a.get("disabled") is False for a in adyn),
              json.dumps(state.get("ipv6Addrs", []))[:400])

        # --- check-gateway=ping on IPv6 routes ------------------------------
        ok_route = None
        bad_route = None
        deadline = time.time() + 14.0
        while time.time() < deadline:
            st, state = web.state()
            rt = state.get("ipv6Routes", [])
            ok_route = next((r for r in rt if r.get("dst") == "2001:db8:50::/64"), None)
            bad_route = next((r for r in rt if r.get("dst") == "2001:db8:51::/64"), None)
            if (ok_route and ok_route.get("active") is True and
                    ok_route.get("reachable") is True and bad_route and
                    bad_route.get("reachable") is False):
                break
            time.sleep(0.3)
        check("web state exposes check-gateway and reachability on IPv6 routes",
              ok_route is not None and ok_route.get("checkGateway") == "ping" and
              ok_route.get("reachable") is True and bad_route is not None and
              bad_route.get("reachable") is False, json.dumps([ok_route, bad_route]))
        kr = sh("ip -6 route show")[1]
        check("reachable check-gateway route is active and installed in the kernel",
              ok_route.get("active") is True and
              re.search(r"2001:db8:50::/64 via 2001:db8:bb::2 dev eth0",
                        kr) is not None, kr)
        time.sleep(1.5)
        kr = sh("ip -6 route show")[1]
        check("unreachable check-gateway route stays inactive and absent from the kernel",
              bad_route.get("active") is False and "2001:db8:51::/64" not in kr, kr)

        # --- NAT66: best effort ip6tables enforcement -----------------------
        ip6t = have_ip6tables()
        if ip6t is None:
            skip("NAT66 ip6tables enforcement", "no working legacy ip6tables backend on this host")
        else:
            rc, nat_rules = sh("%s -t nat -S 2>&1" % shlex.quote(ip6t))
            check("ip6tables nat table has masquerade and dst-nat rules for NAT66",
                  "-A POSTROUTING -o dummy0 -j MASQUERADE" in nat_rules and
                  "-A PREROUTING -s 2001:db8:1::80/128 -p tcp -m tcp --dport 80 -i dummy0 "
                  "-j DNAT --to-destination 2001:db8:1::10" in nat_rules, nat_rules)

        # --- web API state and exec for the new pages ------------------------
        st, state = web.state()
        nd0 = (state.get("ipv6Nd") or [{}])[0]
        check("web state carries ipv6Nd with configuration and sent counter",
              nd0.get("iface") == "ether1" and nd0.get("prefix") == "2001:db8:1::/64" and
              nd0.get("raInterval") == 300 and nd0.get("preference") == "high" and
              nd0.get("sent", 0) >= 1 and nd0.get("disabled") is False, json.dumps(nd0))
        nats = state.get("ipv6Nats", [])
        check("web state carries ipv6Nats",
              len(nats) == 2 and nats[0].get("action") == "masquerade" and
              nats[1].get("action") == "dst-nat" and
              nats[1].get("toAddr") == "2001:db8:1::10", json.dumps(nats))
        st, res = web.post("/api/exec", {"cmd": "/ipv6 firewall nat add chain=srcnat action=src-nat "
                                                "out-interface=ether1 to-addresses=2001:db8:aa::1"})
        st, state = web.state()
        check("web exec adds a NAT66 rule",
              res.get("ok") is True and len(state.get("ipv6Nats", [])) == 3, json.dumps(res)[:300])
        st, res = web.post("/api/exec", {"cmd": "/ipv6 firewall nat remove 2"})
        st, state = web.state()
        check("web exec removes a NAT66 rule",
              res.get("ok") is True and len(state.get("ipv6Nats", [])) == 2, json.dumps(res)[:300])
        st, res = web.post("/api/exec", {"cmd": "/ipv6 nd print"})
        check("web exec returns nd print output",
              res.get("ok") is True and "2001:db8:1::/64" in (res.get("output") or ""),
              json.dumps(res)[:300])
        st, res = web.post("/api/exec", {"cmd": "/ping address=2001:db8:77::10 count=1 timeout=900"})
        check("web exec ping works with an IPv6 address",
              res.get("ok") is True and "sent=1 received=1" in (res.get("output") or ""),
              json.dumps(res)[:400])

        # --- disabling the client withdraws dynamic addresses ----------------
        st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-client disable 0"})
        time.sleep(1.2)
        ka = sh("ip -6 addr show dev dummy0")[1]
        st, state = web.state()
        check("disabling DHCPv6 client withdraws dynamic addresses from kernel and config",
              res.get("ok") is True and "2001:db8:77::10/128" not in ka and
              "2001:db8:8800::1/64" not in ka and
              state["ipv6DhcpClients"][0].get("status") == "disabled" and
              not any(a.get("address") in ("2001:db8:77::10/128", "2001:db8:8800::1/64")
                      for a in state.get("ipv6Addrs", [])),
              ka + "\n" + json.dumps(state.get("ipv6DhcpClients", []))[:300])

        # ================= /ipv6 dhcp-server (v0.25.0) =====================
        srv.close()
        time.sleep(0.2)

        for cmd, want in [
            ("/ipv6 dhcp-server add prefix=2001:db8:55::/64", "interface is required"),
            ("/ipv6 dhcp-server add interface=nope prefix=2001:db8:55::/64", "does not exist"),
            ("/ipv6 dhcp-server add interface=ether1 prefix=2001:db8:55::/48", "/64"),
            ("/ipv6 dhcp-server add interface=ether1 prefix=2001:db8:55::/64 range=::1010-::1000", "bad range"),
            ("/ipv6 dhcp-server add interface=ether1 prefix=2001:db8:55::/64 range=::1000", "bad range"),
            ("/ipv6 dhcp-server add interface=ether1 prefix=2001:db8:55::/64 range=2001:db8:66::1-2001:db8:66::9", "bad range"),
            ("/ipv6 dhcp-server add interface=ether1 prefix=2001:db8:55::/64 dns-server=10.0.0.1", "bad dns-server"),
            ("/ipv6 dhcp-server add interface=ether1 prefix=2001:db8:55::/64 lease-time=10s", "lease-time"),
            ("/ipv6 dhcp-server add interface=ether1 prefix=2001:db8:55::/64 lease-time=600s preferred-lifetime=900s", "preferred-lifetime"),
        ]:
            rc, out = exec_cli(root, cmd, expect_ok=False)
            check("reject: %s" % cmd[:68],
                  rc != 0 and "failure:" in out and want in out, out)

        st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server add interface=ether1 "
            "prefix=2001:db8:55::/64 range=::1000-::1010 "
            "dns-server=2001:db8:55::53,2001:db8:55::54 lease-time=600 "
            "preferred-lifetime=300 rapid-commit=yes comment=dhcp6-lan"})
        check("web exec adds IPv6 DHCP server", res.get("ok") is True,
              json.dumps(res)[:300])
        st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server add interface=ether1 prefix=2001:db8:56::/64"})
        check("duplicate IPv6 DHCP server rejected at runtime",
              res.get("ok") is False and "already uses" in (res.get("output") or ""),
              json.dumps(res)[:300])
        st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server print detail"})
        out = res.get("output") or ""
        check("ipv6 dhcp-server print detail shows configuration",
              res.get("ok") is True and all(x in out for x in (
                  'interface="ether1"', 'prefix="2001:db8:55::/64"',
                  'range="::1000-::1010"',
                  'dns-server="2001:db8:55::53,2001:db8:55::54"',
                  "lease-time=600s", "preferred-lifetime=300s", "rapid-commit=yes",
                  "stateless=no", 'comment="dhcp6-lan"')), out)
        st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server print"})
        out = res.get("output") or ""
        check("ipv6 dhcp-server print has table columns",
              "Columns:" in out and "INTERFACE" in out and "LEASE-TIME" in out and
              "PREFERRED" in out and "RAPID" in out and "STATELESS" in out, out)
        st, state = web.state()
        s6 = (state.get("ipv6DhcpServers") or [{}])[0]
        check("web state carries ipv6DhcpServers",
              s6.get("interface") == "ether1" and s6.get("prefix") == "2001:db8:55::/64" and
              s6.get("range") == "::1000-::1010" and
              s6.get("dns") == "2001:db8:55::53,2001:db8:55::54" and
              s6.get("leaseTime") == 600 and s6.get("preferredLifetime") == 300 and
              s6.get("rapidCommit") is True and s6.get("stateless") is False and
              s6.get("leases") == 0 and s6.get("disabled") is False, json.dumps(s6))

        # Give the service thread time to notice the new server and bind 547.
        time.sleep(1.5)
        dns_want = b"".join(socket.inet_pton(socket.AF_INET6, a)
                            for a in ("2001:db8:55::53", "2001:db8:55::54"))
        mac_d = re.search(r"link/ether ([0-9a-f:]+)", sh("ip link show dummy0")[1])
        srv_duid = b"\x00\x03\x00\x01" + bytes.fromhex(
            mac_d.group(1).replace(":", "") if mac_d else "00" * 6)
        cl6 = Dhcp6TestClient("dummy0")
        iaid = 0x0000a1b2
        fqdn = b"\x00" + b"\x05host1\x03lan\x00"
        try:
            # Solicit + Rapid Commit -> Reply (lease committed)
            mt, opts = cl6.exchange(1, [(1, cl6.duid), d6_ia_na(iaid),
                                        (14, b""), (39, fqdn)])
            sid = dh6_first(opts, 2)
            na = dh6_first(opts, 3)
            addr_raw = dh6_first(dh6_parse(na, 12), 5)[:16] if na and len(na) >= 12 and dh6_first(dh6_parse(na, 12), 5) else None
            addr = socket.inet_ntop(socket.AF_INET6, addr_raw) if addr_raw else None
            iaaddr = dh6_first(dh6_parse(na, 12), 5) if na and len(na) >= 12 else None
            check("Solicit with Rapid Commit is answered with Reply + Rapid Commit option",
                  mt == 7 and dh6_first(opts, 1) == cl6.duid and
                  dh6_first(opts, 14) == b"" and dh6_first(opts, 23) == dns_want,
                  str(opts)[:400])
            check("server DUID-LL carries type 3, Ethernet (1) and dummy0 MAC",
                  sid == srv_duid and len(sid) == 10, "%r vs %r" % (sid, srv_duid))
            check("Reply IA_NA: matching IAID, T1=300, T2=480, IAADDR pref 300 valid 600",
                  na is not None and len(na) >= 12 and
                  struct.unpack(">III", na[:12]) == (iaid, 300, 480) and
                  iaaddr is not None and len(iaaddr) == 24 and
                  struct.unpack(">II", iaaddr[16:24]) == (300, 600),
                  str(na)[:400])
            check("assigned address lies in range 2001:db8:55::1000-::1010",
                  addr_raw is not None and
                  addr_raw[:8] == socket.inet_pton(socket.AF_INET6, "2001:db8:55::")[:8] and
                  0x1000 <= int.from_bytes(addr_raw[8:16], "big") <= 0x1010, str(addr))
            st, state = web.state()
            leases = state.get("ipv6DhcpLeases", [])
            check("web state shows the bound lease (address, DUID, IAID, iface, hostname, expiry)",
                  len(leases) == 1 and leases[0].get("address") == addr and
                  leases[0].get("duid") == cl6.duid.hex() and
                  leases[0].get("iaid") == iaid and leases[0].get("iface") == "ether1" and
                  leases[0].get("hostname") == "host1.lan" and
                  leases[0].get("expires", 0) > 500, json.dumps(leases))
            st, state = web.state()
            check("server entry reports 1 active lease",
                  state["ipv6DhcpServers"][0].get("leases") == 1,
                  json.dumps(state.get("ipv6DhcpServers")))
            st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server lease print"})
            out = res.get("output") or ""
            check("ipv6 dhcp-server lease print lists the lease",
                  res.get("ok") is True and "Columns:" in out and addr in out and
                  "host1.lan" in out and cl6.duid.hex() in out, out)
            st, res = web.post("/api/exec", {"cmd": '/ipv6 dhcp-server lease print where hostname~"host1"'})
            out = res.get("output") or ""
            check("lease print where filters and lease detail shows all fields",
                  res.get("ok") is True and addr in out and "host1.lan" in out, out)
            st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server print detail"})
            check("server detail reports leases=1", "leases=1" in (res.get("output") or ""),
                  res.get("output") or "")

            # Request with ServerID -> Reply keeping the same address
            mt, opts = cl6.exchange(3, [(1, cl6.duid), (2, sid), d6_ia_na(iaid, addr)])
            check("Request with ServerID is answered with Reply and the same address",
                  mt == 7 and d6_iaaddr(opts) == addr and dh6_first(opts, 23) == dns_want,
                  str(opts)[:400])

            # Wrong / missing ServerID and ServerID in Solicit are ignored
            mt1, _ = cl6.exchange(3, [(1, cl6.duid),
                                      (2, b"\x00\x03\x00\x01\x00\x00\x00\x00\x00\x00"),
                                      d6_ia_na(iaid, addr)], timeout=0.8)
            mt2, _ = cl6.exchange(3, [(1, cl6.duid), d6_ia_na(iaid, addr)], timeout=0.8)
            mt3, _ = cl6.exchange(1, [(1, cl6.duid), (2, sid), d6_ia_na(iaid)], timeout=0.8)
            check("wrong/missing ServerID in Request and ServerID in Solicit are ignored",
                  mt1 is None and mt2 is None and mt3 is None,
                  "%s %s %s" % (mt1, mt2, mt3))

            # Renew / Rebind
            mt, opts = cl6.exchange(5, [(1, cl6.duid), (2, sid), d6_ia_na(iaid, addr)])
            check("Renew is answered with Reply and the same address",
                  mt == 7 and d6_iaaddr(opts) == addr, str(opts)[:400])
            mt, opts = cl6.exchange(6, [(1, cl6.duid), d6_ia_na(iaid, addr)])
            check("Rebind (no ServerID) is answered with Reply and the same address",
                  mt == 7 and d6_iaaddr(opts) == addr, str(opts)[:400])
            mt, opts = cl6.exchange(5, [(1, cl6.duid), (2, sid), d6_ia_na(iaid + 1, addr)])
            check("Renew for an unknown IAID returns IA_NA status NoBinding (3)",
                  mt == 7 and d6_ia_status(opts) == 3, str(opts)[:400])

            # Confirm
            mt, opts = cl6.exchange(4, [(1, cl6.duid), d6_ia_na(iaid, "2001:db8:55::1005")])
            check("Confirm for an on-link in-range address returns Success (0)",
                  mt == 7 and d6_ia_status(opts) == 0, str(opts)[:400])
            mt, opts = cl6.exchange(4, [(1, cl6.duid), d6_ia_na(iaid, "2001:db8:66::5")])
            check("Confirm for an off-link address returns NotOnLink (4)",
                  mt == 7 and d6_ia_status(opts) == 4, str(opts)[:400])

            # Release removes the lease; Renew then returns NoBinding
            mt, opts = cl6.exchange(8, [(1, cl6.duid), (2, sid), d6_ia_na(iaid)])
            check("Release is answered with Reply status Success (0)",
                  mt == 7 and dh6_first(opts, 13) == b"\x00\x00", str(opts)[:400])
            st, state = web.state()
            check("lease removed after Release",
                  state.get("ipv6DhcpLeases") == [] and
                  state["ipv6DhcpServers"][0].get("leases") == 0,
                  json.dumps(state.get("ipv6DhcpLeases")))
            mt, opts = cl6.exchange(5, [(1, cl6.duid), (2, sid), d6_ia_na(iaid, addr)])
            check("Renew after Release returns NoBinding (3)",
                  mt == 7 and d6_ia_status(opts) == 3, str(opts)[:400])

            # Decline removes the lease too
            mt, opts = cl6.exchange(3, [(1, cl6.duid), (2, sid), d6_ia_na(iaid, addr)])
            check("Request after Release reassigns an address",
                  mt == 7 and d6_iaaddr(opts) == addr, str(opts)[:400])
            mt, opts = cl6.exchange(9, [(1, cl6.duid), (2, sid), d6_ia_na(iaid, addr)])
            st, state = web.state()
            check("Decline is answered with Success and drops the lease",
                  mt == 7 and dh6_first(opts, 13) == b"\x00\x00" and
                  state.get("ipv6DhcpLeases") == [], str(opts)[:400])

            # Information-Request (stateless DNS) and ServerID rejection
            mt, opts = cl6.exchange(11, [(1, cl6.duid), (6, b"\x00\x17"), (8, b"\x00\x00")])
            check("Information-Request returns Reply with DNS and status Success",
                  mt == 7 and dh6_first(opts, 23) == dns_want and
                  dh6_first(opts, 2) == sid and dh6_first(opts, 1) == cl6.duid and
                  dh6_first(opts, 13) == b"\x00\x00", str(opts)[:400])
            mt, _ = cl6.exchange(11, [(1, cl6.duid), (2, sid)], timeout=0.8)
            check("Information-Request carrying a ServerID is discarded", mt is None, str(mt))

            # Stateless mode: only Information-Request is served, IA_NA says NoAddrsAvail
            st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server set 0 stateless=yes"})
            check("web exec sets stateless=yes", res.get("ok") is True, json.dumps(res)[:300])
            time.sleep(1.3)
            mt, _ = cl6.exchange(1, [(1, cl6.duid), d6_ia_na(iaid)], timeout=0.8)
            check("stateless server ignores Solicit", mt is None, str(mt))
            mt, opts = cl6.exchange(11, [(1, cl6.duid), d6_ia_na(iaid)])
            check("stateless Information-Request returns DNS + IA_NA NoAddrsAvail (2) + Success",
                  mt == 7 and dh6_first(opts, 23) == dns_want and
                  dh6_first(opts, 13) == b"\x00\x00" and d6_ia_status(opts) == 2,
                  str(opts)[:400])
            st, state = web.state()
            check("web state reflects stateless=yes with 0 leases",
                  state["ipv6DhcpServers"][0].get("stateless") is True and
                  state.get("ipv6DhcpLeases") == [], json.dumps(state.get("ipv6DhcpServers")))

            # Back to stateful without Rapid Commit -> Advertise, no lease yet
            st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server set 0 stateless=no rapid-commit=no"})
            check("web exec clears stateless and rapid-commit", res.get("ok") is True,
              json.dumps(res)[:300])
            time.sleep(1.3)
            cl6b = Dhcp6TestClient("dummy0")
            try:
                mt, opts = cl6b.exchange(1, [(1, cl6b.duid), d6_ia_na(iaid), (14, b"")])
                offered = d6_iaaddr(opts)
                st, state = web.state()
                check("Solicit without rapid-commit server gets Advertise without Rapid Commit and no lease",
                      mt == 2 and dh6_first(opts, 14) is None and offered is not None and
                      dh6_first(opts, 23) == dns_want and
                      state.get("ipv6DhcpLeases") == [], str(opts)[:400])
                mt, opts = cl6b.exchange(3, [(1, cl6b.duid), (2, sid), d6_ia_na(iaid, offered)])
                check("Request commits the offered address and returns Reply with T1/T2",
                      mt == 7 and d6_iaaddr(opts) == offered and
                      struct.unpack(">II", dh6_first(opts, 3)[4:12]) == (300, 480),
                      str(opts)[:400])
                st, state = web.state()
                check("one active lease after Request",
                      len(state.get("ipv6DhcpLeases", [])) == 1 and
                      state["ipv6DhcpLeases"][0].get("address") == offered,
                      json.dumps(state.get("ipv6DhcpLeases")))

                # --- DHCPv6 lease persistence across restart --------------
                lease_file = os.path.join(root, "etc", "routerwr-dhcp6-leases.state")
                saved = open(lease_file, encoding="utf-8").read() \
                    if os.path.exists(lease_file) else ""
                check("DHCPv6 lease is persisted to routerwr-dhcp6-leases.state",
                      "lease " in saved and ("address=%s" % offered) in saved and
                      ("duid=%s" % cl6b.duid.hex()) in saved and
                      ("iaid=%d" % iaid) in saved and "hostname=-" in saved,
                      saved[:800])
                # Corrupt and expired lines must be ignored on reload.
                with open(lease_file, "a", encoding="utf-8") as f:
                    f.write("this is not a lease line\n")
                    f.write("lease iface=ether1 osname=dummy0 duid=00030001000000000000 "
                            "iaid=1 address=2001:db8:55::1011 hostname=old bound=1 expires=2\n")
                try:
                    os.killpg(proc.pid, 15)
                except Exception:
                    pass
                try:
                    proc.wait(timeout=5)
                except Exception:
                    try:
                        os.killpg(proc.pid, 9)
                    except Exception:
                        pass
                port2 = free_port()
                proc = subprocess.Popen([BIN, "--service", "--web-port", str(port2),
                                         "--web-bind", "127.0.0.1"], env=base_env(root),
                                        stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL,
                                        start_new_session=True)
                web = Web(port2)
                relogged = False
                for _ in range(80):
                    if proc.poll() is not None:
                        break
                    try:
                        relogged = web.login()
                        if relogged:
                            break
                    except Exception:
                        pass
                    time.sleep(0.25)
                check("service restarts after DHCPv6 lease was persisted", relogged,
                      "service exited early: rc=%s" % proc.poll())
                st, state = web.state()
                leases = state.get("ipv6DhcpLeases", [])
                check("persisted DHCPv6 lease is restored after restart (only valid entries)",
                      len(leases) == 1 and leases[0].get("address") == offered and
                      leases[0].get("duid") == cl6b.duid.hex() and
                      leases[0].get("iaid") == iaid and leases[0].get("iface") == "ether1" and
                      leases[0].get("expires", 0) > 300, json.dumps(leases))
                time.sleep(1.5)
                mt, opts = cl6b.exchange(5, [(1, cl6b.duid), (2, sid),
                                              d6_ia_na(iaid, offered)])
                check("Renew after restart keeps the persisted address",
                      mt == 7 and d6_iaaddr(opts) == offered, str(opts)[:400])

                mt, opts = cl6b.exchange(3, [(1, cl6b.duid), (2, sid),
                                              d6_ia_na(iaid + 5, "2001:db8:66::5")])
                check("Request for an off-link address returns NotOnLink (4)",
                      mt == 7 and d6_ia_status(opts) == 4, str(opts)[:400])
            finally:
                cl6b.close()

            # CLI enable/disable flags and export/import
            st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server set 0 rapid-commit=yes"})
            check("web exec turns rapid-commit back on", res.get("ok") is True,
                  json.dumps(res)[:300])
            st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server disable 0"})
            st, res2 = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server print"})
            out2 = res2.get("output") or ""
            check("ipv6 dhcp-server disable marks the row with X",
                  res.get("ok") is True and
                  re.search(r"^\s*0\s+X\s", out2, re.M) is not None, out2)
            st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server enable 0"})
            check("ipv6 dhcp-server enable clears the flag", res.get("ok") is True,
                  json.dumps(res)[:300])

            exp_path = os.path.join(root, "etc", "dhcp6export.conf")
            st, res = web.post("/api/exec", {"cmd": '/export file="%s"' % exp_path})
            conf = open(exp_path, encoding="utf-8").read() if os.path.exists(exp_path) else ""
            check("export includes the IPv6 DHCP server",
                  res.get("ok") is True and
                  '/ipv6 dhcp-server add interface="ether1"' in conf and
                  'prefix="2001:db8:55::/64"' in conf and
                  'range="::1000-::1010"' in conf and
                  'dns-server="2001:db8:55::53,2001:db8:55::54"' in conf and
                  "lease-time=600s" in conf and "preferred-lifetime=300s" in conf and
                  "rapid-commit=yes" in conf and 'comment="dhcp6-lan"' in conf, conf)
            root3 = tempfile.mkdtemp(prefix="rw-v6p2c-")
            try:
                os.makedirs(os.path.join(root3, "etc"))
                os.makedirs(os.path.join(root3, "var", "log"))
                shutil.copyfile(exp_path, os.path.join(root3, "etc", "routerwr.conf"))
                rc, out = exec_cli(root3, "/ipv6 dhcp-server print detail")
                check("import restores the IPv6 DHCP server",
                      'interface="ether1"' in out and 'prefix="2001:db8:55::/64"' in out and
                      'range="::1000-::1010"' in out and "lease-time=600s" in out and
                      "preferred-lifetime=300s" in out and "rapid-commit=yes" in out and
                      'comment="dhcp6-lan"' in out, out)
            finally:
                shutil.rmtree(root3, ignore_errors=True)

            # Removing the server clears config, leases and closes its socket
            st, res = web.post("/api/exec", {"cmd": "/ipv6 dhcp-server remove 0"})
            time.sleep(1.3)
            st, state = web.state()
            check("removing the IPv6 DHCP server clears it and its leases",
                  res.get("ok") is True and state.get("ipv6DhcpServers") == [] and
                  state.get("ipv6DhcpLeases") == [],
                  json.dumps(state.get("ipv6DhcpServers")))
            saved_after = open(lease_file, encoding="utf-8").read() \
                if os.path.exists(lease_file) else ""
            check("removing the IPv6 DHCP server clears its persisted leases",
                  "lease " not in saved_after, saved_after[:400])
        finally:
            cl6.close()
    finally:
        if responder is not None:
            responder.close()
        if srv is not None:
            srv.close()
        if proc is not None:
            try:
                os.killpg(proc.pid, 15)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, 9)
                except ProcessLookupError:
                    pass
        shutil.rmtree(root, ignore_errors=True)

    print("\n%d checks, 0 failed%s" % (
        PASSES, (", %d skipped" % SKIPS) if SKIPS else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
