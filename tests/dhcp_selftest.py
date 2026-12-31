#!/usr/bin/env python3
"""End-to-end check for advanced DHCP server features: custom options,
option sets and the DHCP relay.

Runs out/routerwr-host (built with -DRW_LICENSE_TEST_KEY) inside a private
network namespace (unshare -n): CLI validation, export/import, a real DHCP
client exchange over dummy0 checking custom options / option sets (server and
network sets combined, standard codes and disabled options skipped), and a
real DHCP relay forwarding via a veth pair to a fake DHCP server in a second
network namespace.

Requires root. Usage:

    sh scripts/build.sh
    python3 tests/dhcp_selftest.py
"""
import importlib.util
import json
import os
import queue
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
SO_BINDTODEVICE = 25

spec = importlib.util.spec_from_file_location("rw_license_tool",
                                              os.path.join(ROOT, "tools", "license.py"))
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)

PASSES = 0


def check(name, cond, detail=""):
    global PASSES
    if not cond:
        print("FAIL  %s\n%s" % (name, detail))
        raise SystemExit(1)
    PASSES += 1
    print("PASS  %s" % name)


def base_env(root):
    env = dict(os.environ)
    env["ROUTERWR_ROOT"] = root
    env["ROUTERWR_HWID"] = HWID
    env["ROUTERWR_HW"] = "1"
    return env


def exec_cli(root, cmd, expect_ok=True):
    p = subprocess.run([BIN, "--no-login", "--exec", cmd], env=base_env(root),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=60)
    out = p.stdout
    fail = "failure:" in out
    if expect_ok and (p.returncode != 0 or fail):
        print("command failed: %s\n%s" % (cmd, out))
        raise SystemExit(1)
    return p.returncode, out


def run(cmd, check_ok=True):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=30)
    if check_ok and p.returncode != 0:
        print("command failed: %s\n%s" % (" ".join(cmd), p.stdout))
        raise SystemExit(1)
    return p.stdout


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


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

    def exec(self, cmd):
        st, res = self.post("/api/exec", {"cmd": cmd})
        return res


# ---------------------------------------------------------------- DHCP wire
MAGIC = 0x63825363


def dhcp_packet(op, xid, chaddr, msgtype, opts=None, ciaddr="0.0.0.0",
                yiaddr="0.0.0.0", siaddr="0.0.0.0", giaddr="0.0.0.0",
                flags=0x8000, hops=0):
    hdr = struct.pack("!BBBBIHHIIII", op, 1, 6, hops, xid, 0, flags,
                      struct.unpack("!I", socket.inet_aton(ciaddr))[0],
                      struct.unpack("!I", socket.inet_aton(yiaddr))[0],
                      struct.unpack("!I", socket.inet_aton(siaddr))[0],
                      struct.unpack("!I", socket.inet_aton(giaddr))[0])
    mac = bytes.fromhex(chaddr.replace(":", "")) + b"\x00" * 10
    out = bytearray(hdr + mac + b"\x00" * 64 + b"\x00" * 128 +
                    struct.pack("!I", MAGIC))
    for code, val in (opts or [(53, bytes([msgtype]))]):
        if isinstance(val, str):
            val = val.encode()
        out += bytes([code, len(val)]) + val
    out += b"\xff"
    if len(out) < 300:
        out += b"\x00" * (300 - len(out))
    return bytes(out)


def dhcp_parse(data):
    if len(data) < 240:
        return None
    (op, htype, hlen, hops, xid, secs, flags, ciaddr, yiaddr, siaddr,
     giaddr) = struct.unpack("!BBBBIHHIIII", data[:28])
    cookie = struct.unpack("!I", data[236:240])[0]
    opts = []
    pos = 240
    while pos < len(data):
        c = data[pos]
        pos += 1
        if c == 0:
            continue
        if c == 255:
            break
        if pos >= len(data):
            break
        ln = data[pos]
        pos += 1
        if pos + ln > len(data):
            break
        opts.append((c, data[pos:pos + ln]))
        pos += ln
    return {
        "op": op, "hops": hops, "xid": xid, "flags": flags,
        "ciaddr": socket.inet_ntoa(struct.pack("!I", ciaddr)),
        "yiaddr": socket.inet_ntoa(struct.pack("!I", yiaddr)),
        "siaddr": socket.inet_ntoa(struct.pack("!I", siaddr)),
        "giaddr": socket.inet_ntoa(struct.pack("!I", giaddr)),
        "cookie": cookie, "opts": opts,
        "chaddr": data[28:34],
    }


def opt_first(pkt, code):
    for c, v in pkt["opts"]:
        if c == code:
            return v
    return None


def opt_all(pkt, code):
    return [v for c, v in pkt["opts"] if c == code]


def dhcp_socket(dev, port, timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, dev.encode() + b"\0")
    s.bind(("0.0.0.0", port))
    s.settimeout(timeout)
    return s


def dhcp_exchange(sock, packet, want_xid, want_op=2, timeout=2.5, retry=0.5):
    deadline = time.time() + timeout
    next_tx = 0.0
    while time.time() < deadline:
        now = time.time()
        if now >= next_tx:
            sock.sendto(packet, ("255.255.255.255", 67))
            next_tx = now + retry
        try:
            data, _addr = sock.recvfrom(2048)
        except socket.timeout:
            continue
        pkt = dhcp_parse(data)
        if pkt is not None and pkt["xid"] == want_xid and pkt["op"] == want_op:
            return pkt
    return None


RELAY_SERVER = r'''
import json, socket, struct, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.20.0.2", 67))
s.settimeout(0.2)
print("READY", flush=True)
while True:
    try:
        data, addr = s.recvfrom(2048)
    except socket.timeout:
        continue
    except OSError:
        break
    if len(data) < 240:
        continue
    op, htype, hlen, hops, xid, secs, flags, ciaddr, yiaddr, siaddr, giaddr = \
        struct.unpack("!BBBBIHHIIII", data[:28])
    opts = []
    pos = 240
    while pos < len(data):
        c = data[pos]; pos += 1
        if c == 0:
            continue
        if c == 255:
            break
        if pos >= len(data):
            break
        ln = data[pos]; pos += 1
        if pos + ln > len(data):
            break
        opts.append((c, data[pos:pos+ln])); pos += ln
    mtype = next((v[0] for c, v in opts if c == 53 and len(v) == 1), 0)
    print(json.dumps({"xid": xid, "hops": hops,
                      "giaddr": socket.inet_ntoa(struct.pack("!I", giaddr)),
                      "src": addr[0], "sport": addr[1], "type": mtype,
                      "flags": flags}), flush=True)
    hdr = struct.pack("!BBBBIHHIIII", 2, htype, hlen, hops, xid, 0, flags, 0,
                      struct.unpack("!I", socket.inet_aton("10.30.0.50"))[0],
                      struct.unpack("!I", socket.inet_aton("10.20.0.2"))[0],
                      giaddr)
    rep = bytearray(hdr + data[28:44] + b"\x00" * 64 + b"\x00" * 128 +
                    struct.pack("!I", 0x63825363))
    rep += bytes([53, 1, 2, 54, 4]) + socket.inet_aton("10.20.0.2") + b"\xff"
    s.sendto(bytes(rep), addr)
'''


class FakeRelayServer:
    def __init__(self, netns, script_path):
        self.q = queue.Queue()
        self.proc = subprocess.Popen(
            ["ip", "netns", "exec", netns, "python3", script_path],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            start_new_session=True)
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()
        ready = self._next(5.0)
        if not ready or ready.get("ready") is not True:
            raise RuntimeError("fake relay server did not start: %r" % (ready,))

    def _read(self):
        for line in self.proc.stdout:
            line = line.strip()
            if line == "READY":
                self.q.put({"ready": True})
            elif line.startswith("{"):
                try:
                    self.q.put(json.loads(line))
                except ValueError:
                    pass

    def _next(self, timeout):
        try:
            return self.q.get(timeout=timeout)
        except queue.Empty:
            return None

    def next_request(self, timeout=2.5):
        item = self._next(timeout)
        if item is None or item.get("ready"):
            return None
        return item

    def drain(self):
        while True:
            try:
                self.q.get_nowait()
            except queue.Empty:
                break

    def close(self):
        try:
            os.killpg(self.proc.pid, 15)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=3)
        except Exception:
            try:
                os.killpg(self.proc.pid, 9)
            except Exception:
                pass


def main():
    if "--inside" not in sys.argv:
        if os.geteuid() != 0:
            print("dhcp_selftest.py needs root (unshare -n)")
            return 1
        if not os.path.exists(BIN):
            print("missing %s; run sh scripts/build.sh first" % BIN)
            return 1
        if shutil.which("unshare") is None:
            print("unshare not found; install util-linux")
            return 1
        # Board scan maps /sys/class/net (host view in WSL): dummy0 -> ether1
        # (DHCP server LAN), eth0 -> ether2 (relay client side) and
        # eth1 -> ether3 (relay uplink; peer srv0 moves to the server netns).
        script = ("ip link set lo up && "
                  "ip link add dummy0 type dummy && ip link set dummy0 up && "
                  "ip link add eth0 type veth peer name peer0 && "
                  "ip link set eth0 up && ip link set peer0 up && "
                  "ip link add eth1 type veth peer name srv0 && "
                  "ip link set eth1 up && ip link set srv0 up && "
                  "exec python3 %s --inside" % shlex.quote(os.path.abspath(__file__)))
        return subprocess.call(["unshare", "-n", "sh", "-c", script])

    root = tempfile.mkdtemp(prefix="rw-dhcp-")
    ns = "rwsrv%d" % os.getpid()
    proc = None
    relay_srv = None
    srv_script = None
    try:
        os.makedirs(os.path.join(root, "etc"))
        os.makedirs(os.path.join(root, "var", "log"))

        # --- CLI validation -------------------------------------------------
        for cmd, want in [
            ("/ip dhcp-server option add code=66 value=tftp.lan", "name is required"),
            ("/ip dhcp-server option add name=o1 value=x", "code is required"),
            ("/ip dhcp-server option add name=o1 code=0 value=x", "code must be"),
            ("/ip dhcp-server option add name=o1 code=255 value=x", "code must be"),
            ("/ip dhcp-server option add name=o1 code=66", "value is required"),
            ("/ip dhcp-server option add name=o1 code=66 value=0x123", "bad value"),
            ("/ip dhcp-server option add name=o1 code=66 value=0xzz", "bad value"),
            ("/ip dhcp-server option sets add name=s1", "options is required"),
            ("/ip dhcp-server option sets add name=s1 options=missing", "no such DHCP option"),
            ("/ip dhcp-server option sets add name=bad/name options=x", "valid name"),
            ("/ip dhcp-relay add interface=ether1 dhcp-server=10.0.0.2", "name is required"),
            ("/ip dhcp-relay add name=r1 dhcp-server=10.0.0.2", "interface is required"),
            ("/ip dhcp-relay add name=r1 interface=nope dhcp-server=10.0.0.2", "does not exist"),
            ("/ip dhcp-relay add name=r1 interface=ether1", "IPv4 address"),
            ("/ip dhcp-relay add name=r1 interface=ether1 dhcp-server=10.0.0", "IPv4 address"),
            ("/ip dhcp-relay add name=r1 interface=ether1 dhcp-server=10.0.0.2 local-address=bad", "bad local-address"),
        ]:
            rc, out = exec_cli(root, cmd, expect_ok=False)
            check("reject: %s" % cmd.split(" add ", 1)[1][:52],
                  rc != 0 and "failure:" in out and want in out, out)

        # --- valid configuration --------------------------------------------
        exec_cli(root, "/ip dhcp-server option add name=boot-url code=66 value=tftp.lan comment=pxe-boot")
        exec_cli(root, "/ip dhcp-server option add name=pxe-path code=67 value=pxelinux.0")
        exec_cli(root, "/ip dhcp-server option add name=tftp-ip code=150 value=0x0a00000a")
        exec_cli(root, "/ip dhcp-server option add name=tftp-ip2 code=150 value=0x0a00000b")
        exec_cli(root, "/ip dhcp-server option add name=ntp-custom code=42 value=192.168.50.1")
        exec_cli(root, "/ip dhcp-server option add name=std-gw code=3 value=0x01020304")
        exec_cli(root, "/ip dhcp-server option add name=std-msg code=53 value=0x05")
        exec_cli(root, "/ip dhcp-server option add name=disabled-opt code=224 value=0x01 disabled=yes")

        for cmd, want in [
            ("/ip dhcp-server option add name=boot-url code=66 value=x", "already exists"),
        ]:
            rc, out = exec_cli(root, cmd, expect_ok=False)
            check("reject duplicate option", rc != 0 and want in out, out)

        exec_cli(root, "/ip dhcp-server option sets add name=pxe "
                       "options=boot-url,pxe-path,tftp-ip,std-gw,std-msg comment=pxe-tftp")
        exec_cli(root, "/ip dhcp-server option sets add name=extra "
                       "options=ntp-custom,disabled-opt,tftp-ip2")
        rc, out = exec_cli(root, "/ip dhcp-server option sets add name=pxe options=boot-url",
                           expect_ok=False)
        check("reject duplicate option set", rc != 0 and "already exists" in out, out)

        exec_cli(root, "/ip pool add name=lanpool ranges=192.168.50.100-192.168.50.110")
        exec_cli(root, "/ip dhcp-server add interface=ether1 pool=lanpool lease-time=1h "
                       "gateway=192.168.50.1 dns-server=192.168.50.1 dhcp-option-set=pxe")
        exec_cli(root, "/ip dhcp-server network add address=192.168.50.0/24 "
                       "gateway=192.168.50.1 dns-server=192.168.50.1 domain=lan "
                       "ntp-server=192.168.50.1 dhcp-option-set=extra comment=lan-net")
        exec_cli(root, "/ip dhcp-relay add name=relay-lan interface=ether2 "
                       "dhcp-server=10.20.0.2 local-address=10.20.0.1 comment=relay-test")

        for cmd, want in [
            ("/ip dhcp-server option add name=boot-url code=66 value=x", "already exists"),
            ("/ip dhcp-server add interface=ether1 pool=lanpool dhcp-option-set=missing", "no such DHCP option set"),
            ("/ip dhcp-server network add address=192.168.60.0/24 dhcp-option-set=missing", "no such DHCP option set"),
            ("/ip dhcp-server set 0 dhcp-option-set=missing", "no such DHCP option set"),
            ("/ip dhcp-server network set 0 dhcp-option-set=missing", "no such DHCP option set"),
            ("/ip dhcp-relay add name=relay-lan interface=ether2 dhcp-server=10.20.0.2", "already exists"),
        ]:
            rc, out = exec_cli(root, cmd, expect_ok=False)
            check("reject: %s" % cmd.split(" ", 3)[3][:48],
                  rc != 0 and "failure:" in out and want in out, out)

        # --- print / detail -------------------------------------------------
        rc, out = exec_cli(root, "/ip dhcp-server option print detail")
        check("option print detail shows name/code/value/comment",
              all(x in out for x in ('name="boot-url" code=66 value="tftp.lan"',
                                     'name="tftp-ip" code=150 value="0x0a00000a"',
                                     'comment="pxe-boot"', 'name="disabled-opt"',
                                     "disabled=yes")), out)
        rc, out = exec_cli(root, "/ip dhcp-server option sets print detail")
        check("option sets print detail shows options list",
              all(x in out for x in ('name="pxe" options="boot-url,pxe-path,tftp-ip,std-gw,std-msg"',
                                     'name="extra" options="ntp-custom,disabled-opt,tftp-ip2"')), out)
        rc, out = exec_cli(root, "/ip dhcp-server print detail")
        check("dhcp server print detail shows dhcp-option-set",
              'dhcp-option-set="pxe"' in out and 'interface="ether1"' in out, out)
        rc, out = exec_cli(root, "/ip dhcp-server network print detail")
        check("dhcp network print detail shows dhcp-option-set",
              'dhcp-option-set="extra"' in out and 'address="192.168.50.0/24"' in out, out)
        rc, out = exec_cli(root, "/ip dhcp-relay print detail")
        check("relay print detail shows all fields",
              all(x in out for x in ('name="relay-lan"', 'interface="ether2"',
                                     'dhcp-server="10.20.0.2"',
                                     'local-address="10.20.0.1"',
                                     'comment="relay-test"')), out)

        # --- removal protections -------------------------------------------
        rc, out = exec_cli(root, "/ip dhcp-server option remove 0", expect_ok=False)
        check("cannot remove option used by option set",
              rc != 0 and "used by option set pxe" in out, out)
        rc, out = exec_cli(root, "/ip dhcp-server option sets remove 0", expect_ok=False)
        check("cannot remove option set used by DHCP server",
              rc != 0 and "used by DHCP server" in out, out)
        rc, out = exec_cli(root, "/ip dhcp-server option sets remove 1", expect_ok=False)
        check("cannot remove option set used by DHCP network",
              rc != 0 and "used by DHCP network" in out, out)

        # --- export / import ------------------------------------------------
        exec_cli(root, "/export")
        conf = open(os.path.join(root, "etc", "routerwr.conf"), encoding="utf-8").read()
        check("export writes options, option sets, dhcp-option-set and relay",
              all(x in conf for x in (
                  '/ip dhcp-server option add name="boot-url" code=66 value="tftp.lan" comment="pxe-boot"',
                  '/ip dhcp-server option add name="tftp-ip" code=150 value="0x0a00000a"',
                  '/ip dhcp-server option sets add name="pxe" options="boot-url,pxe-path,tftp-ip,std-gw,std-msg" comment="pxe-tftp"',
                  '/ip dhcp-server add interface="ether1" pool="lanpool" gateway="192.168.50.1" dns-server="192.168.50.1" dhcp-option-set="pxe" lease-time=3600',
                  '/ip dhcp-server network add address="192.168.50.0/24" gateway="192.168.50.1" dns-server="192.168.50.1" domain="lan" ntp-server="192.168.50.1" dhcp-option-set="extra" comment="lan-net"',
                  '/ip dhcp-relay add name="relay-lan" interface="ether2" dhcp-server="10.20.0.2" local-address="10.20.0.1" comment="relay-test"')), conf)

        root2 = tempfile.mkdtemp(prefix="rw-dhcp2-")
        try:
            os.makedirs(os.path.join(root2, "etc"))
            os.makedirs(os.path.join(root2, "var", "log"))
            shutil.copyfile(os.path.join(root, "etc", "routerwr.conf"),
                            os.path.join(root2, "etc", "routerwr.conf"))
            rc, out = exec_cli(root2, "/ip dhcp-server option print detail")
            ok1 = 'name="boot-url" code=66 value="tftp.lan"' in out
            rc, out = exec_cli(root2, "/ip dhcp-server option sets print detail")
            ok2 = 'name="pxe" options="boot-url,pxe-path,tftp-ip,std-gw,std-msg"' in out
            rc, out = exec_cli(root2, "/ip dhcp-relay print detail")
            ok3 = 'name="relay-lan" interface="ether2" dhcp-server="10.20.0.2" local-address="10.20.0.1"' in out
            check("export/import round trip restores options, sets and relay",
                  ok1 and ok2 and ok3, out)

            # Renaming an option updates option sets; renaming a set updates
            # servers/networks; clearing with an empty value works.
            exec_cli(root2, "/ip dhcp-server option set 0 name=boot-url2")
            rc, out = exec_cli(root2, "/ip dhcp-server option sets print detail")
            check("renaming option updates option set members",
                  'options="boot-url2,pxe-path,tftp-ip,std-gw,std-msg"' in out, out)
            exec_cli(root2, "/ip dhcp-server option sets set 0 name=pxe2")
            rc, out = exec_cli(root2, "/ip dhcp-server print detail")
            ok1 = 'dhcp-option-set="pxe2"' in out
            rc, out = exec_cli(root2, "/ip dhcp-server network print detail")
            ok2 = 'dhcp-option-set="extra"' in out
            check("renaming option set updates DHCP server", ok1 and ok2, out)
            exec_cli(root2, "/ip dhcp-server set 0 dhcp-option-set=")
            exec_cli(root2, "/ip dhcp-server network set 0 dhcp-option-set=")
            rc, out = exec_cli(root2, "/ip dhcp-server print detail")
            ok1 = 'dhcp-option-set=""' in out
            rc, out = exec_cli(root2, "/ip dhcp-server network print detail")
            ok2 = 'dhcp-option-set=""' in out
            check("empty dhcp-option-set clears references", ok1 and ok2, out)
            exec_cli(root2, "/ip dhcp-server option sets set 1 options=")
            rc, out = exec_cli(root2, "/ip dhcp-server option sets print detail")
            check("empty options list clears option set",
                  'name="extra" options=""' in out, out)
        finally:
            shutil.rmtree(root2, ignore_errors=True)

        # --- network setup --------------------------------------------------
        run(["ip", "netns", "add", ns])
        run(["ip", "link", "set", "srv0", "netns", ns])
        run(["ip", "netns", "exec", ns, "sh", "-c",
             "ip link set lo up; ip link set srv0 up; "
             "ip addr add 10.20.0.2/24 dev srv0; "
             "ip route add default via 10.20.0.1"])
        exec_cli(root, "/ip address add address=192.168.50.1/24 interface=ether1 comment=dhcp-lan")
        exec_cli(root, "/ip address add address=10.30.0.1/24 interface=ether2 comment=relay-client")
        exec_cli(root, "/ip address add address=10.20.0.1/24 interface=ether3 comment=relay-uplink")

        key = L.load_key(TEST_KEY)
        lic = L.make_license(key, "RW-DHCP", "DHCP Test", HWID, "pro",
                             None, 1700000000, 0)
        rc, out = exec_cli(root, "/system license import key=" + lic)
        check("pro license imported", "dhcp-server" in out, out)

        port = free_port()
        proc = subprocess.Popen([BIN, "--service", "--web-port", str(port),
                                 "--web-bind", "127.0.0.1"], env=base_env(root),
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                start_new_session=True)
        web = Web(port)
        logged = False
        for _ in range(80):
            if proc.poll() is not None:
                break
            try:
                if web.login():
                    logged = True
                    break
            except Exception:
                pass
            time.sleep(0.25)
        check("service starts and web login works", logged,
              "service exited early: rc=%s" % proc.poll())

        # Web state exposes the new tables and fields.
        st, state = web.state()
        opts = state.get("dhcpOptions") or []
        sets = state.get("dhcpOptionSets") or []
        relays = state.get("dhcpRelays") or []
        srv0 = (state.get("dhcpServers") or [{}])[0]
        net0 = (state.get("dhcpNetworks") or [{}])[0]
        check("web state includes dhcpOptions/dhcpOptionSets/dhcpRelays and optionSet",
              st == 200 and len(opts) == 8 and len(sets) == 2 and len(relays) == 1 and
              srv0.get("optionSet") == "pxe" and net0.get("optionSet") == "extra" and
              relays[0].get("dhcpServer") == "10.20.0.2" and
              relays[0].get("localAddress") == "10.20.0.1" and
              any(o.get("name") == "tftp-ip" and o.get("code") == 150 and
                  o.get("value") == "0x0a00000a" for o in opts),
              json.dumps({"opts": opts[:2], "sets": sets, "relays": relays,
                          "srv": srv0, "net": net0})[:1200])

        # --- DHCP server options over dummy0 --------------------------------
        time.sleep(1.2)  # let DHCP server/relay threads open their sockets
        cli = dhcp_socket("dummy0", 68, timeout=0.4)
        try:
            mac = "02:00:00:11:22:33"
            disc = dhcp_packet(1, 0x1001, mac, 1,
                               [(53, b"\x01"), (12, b"dhcpclient"),
                                (55, bytes([1, 3, 6, 15, 42, 66, 67, 150]))])
            offer = dhcp_exchange(cli, disc, 0x1001, 2, timeout=3.0)
            check("DHCP server sends Offer", offer is not None, "no Offer received")
            if offer is not None:
                check("Offer keeps xid, cookie and assigns an address from the pool",
                      offer["op"] == 2 and offer["xid"] == 0x1001 and
                      offer["cookie"] == MAGIC and
                      100 <= int(offer["yiaddr"].split(".")[3]) <= 110,
                      str(offer))
                o53 = opt_all(offer, 53)
                check("Offer has message type 53=Offer once",
                      o53 == [b"\x02"], str(o53))
                o3 = opt_all(offer, 3)
                check("standard option 3 is the network gateway, not the custom value",
                      o3 == [socket.inet_aton("192.168.50.1")], str(o3))
                check("standard option 1 mask and option 54 server id present",
                      opt_first(offer, 1) == socket.inet_aton("255.255.255.0") and
                      opt_first(offer, 54) == socket.inet_aton("192.168.50.1"),
                      str(offer["opts"]))
                check("network options: lease time, DNS, domain and NTP",
                      struct.unpack("!I", opt_first(offer, 51) or b"\0\0\0\0")[0] == 3600 and
                      opt_first(offer, 6) == socket.inet_aton("192.168.50.1") and
                      opt_first(offer, 15) == b"lan" and
                      opt_first(offer, 42) == socket.inet_aton("192.168.50.1"),
                      str(offer["opts"]))
                check("server option set: literal text options 66 and 67",
                      opt_first(offer, 66) == b"tftp.lan" and
                      opt_first(offer, 67) == b"pxelinux.0" and
                      opt_first(offer, 12) == b"dhcpclient",
                      "66=%r 67=%r" % (opt_first(offer, 66), opt_first(offer, 67)))
                o150 = opt_all(offer, 150)
                check("hex option 150 emitted once, server set wins over network set",
                      o150 == [bytes.fromhex("0a00000a")], str(o150))
                check("disabled option 224 is omitted",
                      opt_first(offer, 224) is None, str(opt_first(offer, 224)))
                check("custom standard codes 3 and 53 are skipped (single values)",
                      len(o3) == 1 and len(o53) == 1 and
                      opt_first(offer, 53) == b"\x02", str(offer["opts"]))

                req = dhcp_packet(1, 0x1002, mac, 3,
                                  [(53, b"\x03"), (50, socket.inet_aton(offer["yiaddr"])),
                                   (54, socket.inet_aton("192.168.50.1")),
                                   (12, b"dhcpclient")])
                ack = dhcp_exchange(cli, req, 0x1002, 2, timeout=3.0)
                check("DHCP Request receives Ack", ack is not None, "no Ack received")
                if ack is not None:
                    check("Ack has type 5, same address and the custom options",
                          opt_first(ack, 53) == b"\x05" and
                          ack["yiaddr"] == offer["yiaddr"] and
                          opt_first(ack, 66) == b"tftp.lan" and
                          opt_first(ack, 67) == b"pxelinux.0" and
                          opt_all(ack, 150) == [bytes.fromhex("0a00000a")] and
                          opt_all(ack, 3) == [socket.inet_aton("192.168.50.1")],
                          str(ack))
            st, state = web.state()
            leases = state.get("leases") or []
            check("lease is visible in web state",
                  any(l.get("address") == (offer or {}).get("yiaddr") and
                      l.get("hostname") == "dhcpclient" for l in leases),
                  json.dumps(leases)[:600])
        finally:
            cli.close()

        # --- DHCP relay -----------------------------------------------------
        srv_script = os.path.join(root, "relay_server.py")
        with open(srv_script, "w") as f:
            f.write(RELAY_SERVER)
        relay_srv = FakeRelayServer(ns, srv_script)
        time.sleep(1.2)  # relay thread bind sockets pointing at ether2/ether3

        cli = dhcp_socket("eth0", 68, timeout=0.4)
        try:
            mac = "02:00:00:aa:bb:cc"
            disc = dhcp_packet(1, 0x2001, mac, 1,
                               [(53, b"\x01"), (12, b"relayclient")])
            offer = dhcp_exchange(cli, disc, 0x2001, 2, timeout=4.0)
            fwd = relay_srv.next_request(1.0)
            check("relay forwards client Discover to 10.20.0.2 (giaddr/hops/source)",
                  fwd is not None and fwd.get("xid") == 0x2001 and
                  fwd.get("giaddr") == "10.20.0.1" and fwd.get("hops") == 1 and
                  fwd.get("src") == "10.20.0.1" and fwd.get("sport") == 67 and
                  fwd.get("type") == 1, str(fwd))
            check("relay returns the server Offer to the client over ether2",
                  offer is not None and offer["xid"] == 0x2001 and
                  offer["yiaddr"] == "10.30.0.50" and
                  offer["giaddr"] == "10.20.0.1" and
                  opt_first(offer, 53) == b"\x02", str(offer))

            # Clear local-address: relay must use the interface IPv4 (10.20.0.1).
            res = web.exec("/ip dhcp-relay set 0 local-address=")
            check("web clears relay local-address", res.get("ok") is True,
                  json.dumps(res)[:300])
            time.sleep(1.2)
            relay_srv.drain()
            disc2 = dhcp_packet(1, 0x2002, mac, 1,
                                [(53, b"\x01"), (12, b"relayclient")])
            offer2 = dhcp_exchange(cli, disc2, 0x2002, 2, timeout=4.0)
            fwd2 = relay_srv.next_request(1.0)
            check("relay without local-address uses interface IPv4 as giaddr",
                  fwd2 is not None and fwd2.get("giaddr") == "10.30.0.1" and
                  fwd2.get("src") == "10.30.0.1" and fwd2.get("hops") == 1 and
                  offer2 is not None and offer2["xid"] == 0x2002 and
                  offer2["yiaddr"] == "10.30.0.50", str(fwd2))

            # Disable: no forwarding, no offer.
            res = web.exec("/ip dhcp-relay disable 0")
            check("web disables relay", res.get("ok") is True,
                  json.dumps(res)[:300])
            time.sleep(1.4)
            relay_srv.drain()
            disc3 = dhcp_packet(1, 0x2003, mac, 1, [(53, b"\x01")])
            try:
                cli.sendto(disc3, ("255.255.255.255", 67))
                data = None
                try:
                    data, _ = cli.recvfrom(2048)
                except socket.timeout:
                    pass
            except OSError:
                data = None
            fwd3 = relay_srv.next_request(0.8)
            pkt3 = dhcp_parse(data) if data else None
            check("disabled relay does not forward or answer",
                  fwd3 is None and (pkt3 is None or pkt3["xid"] != 0x2003),
                  "fwd=%s pkt=%s" % (fwd3, pkt3))

            # Re-enable with explicit local-address and confirm it works again.
            res = web.exec("/ip dhcp-relay enable 0")
            check("web enables relay", res.get("ok") is True,
                  json.dumps(res)[:300])
            res = web.exec("/ip dhcp-relay set 0 local-address=10.20.0.1")
            check("web sets relay local-address", res.get("ok") is True,
                  json.dumps(res)[:300])
            time.sleep(1.4)
            relay_srv.drain()
            disc4 = dhcp_packet(1, 0x2004, mac, 1, [(53, b"\x01")])
            offer4 = dhcp_exchange(cli, disc4, 0x2004, 2, timeout=4.0)
            fwd4 = relay_srv.next_request(1.0)
            check("re-enabled relay forwards again",
                  fwd4 is not None and fwd4.get("xid") == 0x2004 and
                  fwd4.get("giaddr") == "10.20.0.1" and offer4 is not None and
                  offer4["xid"] == 0x2004, "fwd=%s offer=%s" % (fwd4, offer4))

            st, state = web.state()
            rel = (state.get("dhcpRelays") or [{}])[0]
            check("web state reflects relay local-address update",
                  rel.get("localAddress") == "10.20.0.1" and
                  rel.get("disabled") is False, json.dumps(rel))
        finally:
            cli.close()

        # --- DHCPv4 lease persistence across restart ------------------------
        conf = open(os.path.join(root, "etc", "routerwr.conf"),
                    encoding="utf-8").read()
        lease_lines = [l for l in conf.splitlines()
                       if l.startswith("/ip dhcp-server lease add") and
                       'mac-address="02:00:00:11:22:33"' in l]
        check("dynamic DHCPv4 lease is written to routerwr.conf with expires=",
              len(lease_lines) == 1 and "expires=" in lease_lines[0] and
              'hostname="dhcpclient"' in lease_lines[0], str(lease_lines))

        def stop_svc(p):
            try:
                os.killpg(p.pid, 15)
            except Exception:
                pass
            try:
                p.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(p.pid, 9)
                except Exception:
                    pass

        stop_svc(proc)
        proc = None
        port2 = free_port()
        proc = subprocess.Popen([BIN, "--service", "--web-port", str(port2),
                                 "--web-bind", "127.0.0.1"], env=base_env(root),
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                start_new_session=True)
        web2 = Web(port2)
        logged2 = False
        for _ in range(80):
            if proc.poll() is not None:
                break
            try:
                if web2.login():
                    logged2 = True
                    break
            except Exception:
                pass
            time.sleep(0.25)
        check("service restarts with the persisted configuration", logged2,
              "service exited early: rc=%s" % proc.poll())
        st, res = web2.post("/api/exec", {"cmd": "/ip dhcp-server lease print detail"})
        out = res.get("output") or ""
        check("dynamic DHCPv4 lease survives restart (bound, same address/mac/hostname)",
              res.get("ok") is True and ack is not None and
              ack["yiaddr"] in out and "02:00:00:11:22:33" in out and
              'hostname="dhcpclient"' in out and 'status="bound"' in out and
              "dynamic=yes" in out, out)
        st, state = web2.state()
        leases = state.get("leases") or []
        check("web state after restart reports the restored DHCPv4 lease",
              any(l.get("address") == (ack or {}).get("yiaddr") and
                  l.get("mac") == "02:00:00:11:22:33" and
                  l.get("status") == "bound" for l in leases),
              json.dumps(leases)[:600])

        time.sleep(1.2)
        cli2 = dhcp_socket("dummy0", 68, timeout=0.4)
        try:
            mac = "02:00:00:11:22:33"
            disc2 = dhcp_packet(1, 0x1003, mac, 1,
                                [(53, b"\x01"),
                                 (50, socket.inet_aton("192.168.50.109")),
                                 (12, b"dhcpclient")])
            offer2 = dhcp_exchange(cli2, disc2, 0x1003, 2, timeout=3.0)
            check("DHCPv4 client keeps its persisted lease address after restart",
                  offer2 is not None and ack is not None and
                  offer2["yiaddr"] == ack["yiaddr"], str(offer2))
        finally:
            cli2.close()
    finally:
        if relay_srv is not None:
            relay_srv.close()
        if proc is not None:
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
        run(["ip", "netns", "del", ns], check_ok=False)
        shutil.rmtree(root, ignore_errors=True)

    print("\n%d checks, 0 failed" % PASSES)
    return 0


if __name__ == "__main__":
    sys.exit(main())
