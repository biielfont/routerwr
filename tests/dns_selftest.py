#!/usr/bin/env python3
"""End-to-end check for the built-in DNS and NTP servers.

Covers /ip dns static record types (A, AAAA, CNAME, NS, MX, TXT, PTR, SRV and
wildcards), DNS over IPv4/IPv6 UDP and TCP, IPv6 upstream servers,
allow-remote-requests (loopback vs a client in a separate network namespace)
and /system ntp server (UDP 123 over IPv4 and IPv6).

Runs out/routerwr-host (built with -DRW_LICENSE_TEST_KEY, see
scripts/build.sh) inside a private network namespace (unshare -n, so port 53
on the host is never touched), configures records with --exec, starts the
real service with --service and queries the built-in servers directly.

Requires root (unshare -n, ip netns and loopback setup). Usage:

    sh scripts/build.sh
    python3 tests/dns_selftest.py
"""
import json
import os
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.environ.get("ROUTERWR_HOST", os.path.join(ROOT, "out", "routerwr-host"))
HWID = "0123456789abcdef"
UPSTREAM_V6 = "2001:db8:aa::53"

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "PTR": 12, "MX": 15, "TXT": 16,
         "AAAA": 28, "SRV": 33, "ANY": 255}
RTYPES = {v: k for k, v in TYPES.items()}

PASSES = 0


def check(name, cond, detail=""):
    global PASSES
    if not cond:
        print("FAIL  %s\n%s" % (name, detail))
        raise SystemExit(1)
    PASSES += 1
    print("PASS  %s" % name)


def exec_cli(root, cmd, expect_ok=True):
    env = dict(os.environ)
    env["ROUTERWR_ROOT"] = root
    env["ROUTERWR_HWID"] = HWID
    p = subprocess.run([BIN, "--no-login", "--exec", cmd], env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=60)
    out = p.stdout
    fail = "failure:" in out
    if expect_ok and (p.returncode != 0 or fail):
        print("command failed: %s\n%s" % (cmd, out))
        raise SystemExit(1)
    return p.returncode, out


def enc_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def make_query(name, qtype, qid=0x1234):
    return (struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) +
            enc_name(name) + struct.pack("!HH", TYPES[qtype], 1))


def skip_name(data, pos):
    while True:
        c = data[pos]
        if c == 0:
            return pos + 1
        if c & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + c


def dec_name(data, pos):
    labels = []
    jumped = False
    end = pos
    seen = 0
    while seen < 32:
        seen += 1
        c = data[pos]
        if c == 0:
            if not jumped:
                end = pos + 1
            break
        if c & 0xC0 == 0xC0:
            ptr = ((c & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                end = pos + 2
            jumped = True
            pos = ptr
            continue
        labels.append(data[pos + 1:pos + 1 + c].decode("ascii", "replace"))
        pos += 1 + c
    return ".".join(labels) + ".", end


def parse_response(data):
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    pos = 12
    for _ in range(qd):
        pos = skip_name(data, pos) + 4
    answers = []
    for _ in range(an):
        owner, pos = dec_name(data, pos)
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        rdata = data[pos:pos + rdlen]
        pos += rdlen
        tn = RTYPES.get(rtype, str(rtype))
        if rtype == 1 and rdlen == 4:
            val = socket.inet_ntop(socket.AF_INET, rdata)
        elif rtype == 28 and rdlen == 16:
            val = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype in (2, 5, 12):
            val, _ = dec_name(data, pos - rdlen)
        elif rtype == 15:
            pref = struct.unpack("!H", rdata[:2])[0]
            host, _ = dec_name(data, pos - rdlen + 2)
            val = "%d %s" % (pref, host)
        elif rtype == 33:
            pri, weight, port = struct.unpack("!HHH", rdata[:6])
            target, _ = dec_name(data, pos - rdlen + 6)
            val = "%d %d %d %s" % (pri, weight, port, target)
        elif rtype == 16:
            p = 0
            chunks = []
            while p < len(rdata):
                l = rdata[p]
                chunks.append(rdata[p + 1:p + 1 + l].decode("utf-8", "replace"))
                p += 1 + l
            val = "".join(chunks)
        else:
            val = rdata.hex()
        answers.append({"owner": owner, "type": tn, "ttl": ttl, "value": val})
    return {"id": qid, "flags": flags, "rcode": flags & 0x0F,
            "qd": qd, "an": an, "answers": answers}


def query(name, qtype, timeout=2.0, qid=0x1234, retries=1,
          family=socket.AF_INET, target="127.0.0.1"):
    pkt = make_query(name, qtype, qid)
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        for _ in range(retries):
            try:
                s.sendto(pkt, (target, 53))
                data, _ = s.recvfrom(2048)
                return parse_response(data)
            except socket.timeout:
                continue
        return None
    finally:
        s.close()


def tcp_query(name, qtype, family=socket.AF_INET, target="127.0.0.1",
              timeout=3.0):
    pkt = make_query(name, qtype)
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((target, 53))
        s.sendall(struct.pack("!H", len(pkt)) + pkt)
        hdr = b""
        while len(hdr) < 2:
            chunk = s.recv(2 - len(hdr))
            if not chunk:
                return None
            hdr += chunk
        rlen = struct.unpack("!H", hdr)[0]
        data = b""
        while len(data) < rlen:
            chunk = s.recv(rlen - len(data))
            if not chunk:
                return None
            data += chunk
        return parse_response(data)
    except (socket.timeout, OSError):
        return None
    finally:
        s.close()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(cmd, check_ok=True):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True)
    if check_ok and p.returncode != 0:
        print("command failed: %s\n%s" % (" ".join(cmd), p.stdout))
        raise SystemExit(1)
    return p.stdout


class FakeUpstream6(threading.Thread):
    """Fake DNS server on [UPSTREAM_V6]:53 answering upstream.lan A."""

    def __init__(self):
        threading.Thread.__init__(self)
        self.daemon = True
        self.count = 0
        self.lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.sock.bind((UPSTREAM_V6, 53))
        self.sock.settimeout(0.3)
        self.stop_flag = False

    def run(self):
        while not self.stop_flag:
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            with self.lock:
                self.count += 1
            qend = skip_name(data, 12)
            qtype = struct.unpack("!H", data[qend:qend + 2])[0]
            question = data[12:qend + 4]
            name, _ = dec_name(data, 12)
            hdr = data[:2] + struct.pack("!HHHHH", 0x8180 if name == "upstream.lan." else 0x8183,
                                         1, 0, 0, 0)
            if name == "upstream.lan." and qtype == 1:
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + \
                    socket.inet_pton(socket.AF_INET, "203.0.113.55")
                hdr = data[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                self.sock.sendto(hdr + question + ans, addr)
            else:
                self.sock.sendto(hdr + question, addr)

    def close(self):
        self.stop_flag = True
        try:
            self.sock.close()
        except OSError:
            pass


def ntp_query(family, target, timeout=2.0):
    req = bytearray(48)
    req[0] = 0x23  # LI=0, VN=4, mode=3 (client)
    now = time.time() + 2208988800.0
    struct.pack_into("!II", req, 40, int(now), int((now % 1) * (1 << 32)))
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(bytes(req), (target, 123))
        data, _ = s.recvfrom(512)
        return data, bytes(req)
    except (socket.timeout, OSError):
        return None
    finally:
        s.close()


REMOTE_CLIENT = r'''
import json, socket, struct, sys
name, qtype = sys.argv[1], int(sys.argv[2])
qid = 0x4242
q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
for l in name.rstrip(".").split("."):
    q += bytes([len(l)]) + l.encode()
q += b"\x00" + struct.pack("!HH", qtype, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
try:
    s.sendto(q, ("10.10.0.1", 53))
    data, _ = s.recvfrom(2048)
    rcode = data[3] & 0x0f
    an = struct.unpack("!H", data[6:8])[0]
    val = None
    if an:
        pos = 12
        while True:
            c = data[pos]
            if c == 0:
                pos += 1
                break
            if c & 0xC0 == 0xC0:
                pos += 2
                break
            pos += 1 + c
        pos += 4
        while True:
            c = data[pos]
            if c == 0:
                pos += 1
                break
            if c & 0xC0 == 0xC0:
                pos += 2
                break
            pos += 1 + c
        pos += 10
        rdlen = struct.unpack("!H", data[pos - 2:pos])[0]
        if rdlen == 4:
            val = socket.inet_ntoa(data[pos:pos + 4])
    print(json.dumps({"ok": True, "rcode": rcode, "an": an, "value": val}))
except Exception as e:
    print(json.dumps({"ok": False, "error": str(e)}))
'''


def main():
    if "--inside" not in sys.argv:
        # Re-run the whole test in a private network namespace so the real
        # DNS server on UDP 53 is reachable at 127.0.0.1 without touching the
        # host's port 53.
        if os.geteuid() != 0:
            print("dns_selftest.py needs root (unshare -n to isolate port 53)")
            return 1
        if not os.path.exists(BIN):
            print("missing %s; run sh scripts/build.sh first" % BIN)
            return 1
        if shutil.which("unshare") is None:
            print("unshare not found; install util-linux")
            return 1
        script = "ip link set lo up && exec python3 %s --inside" % shlex.quote(
            os.path.abspath(__file__))
        return subprocess.call(["unshare", "-n", "sh", "-c", script])

    root = tempfile.mkdtemp(prefix="rw-dns-")
    ns = "rwcli%d" % os.getpid()
    upstream = None
    procs = []
    try:
        os.makedirs(os.path.join(root, "etc"))
        os.makedirs(os.path.join(root, "var", "log"))

        # --- CLI validation -------------------------------------------------
        exec_cli(root, "/ip dns set enabled=yes allow-remote-requests=yes")
        exec_cli(root, "/ip dns static add name=router.lan address=192.168.88.1 ttl=60")
        exec_cli(root, "/ip dns static add name=router.lan type=AAAA address=2001:db8::1 ttl=60")
        exec_cli(root, "/ip dns static add name=alias.lan type=CNAME address=router.lan ttl=60")
        exec_cli(root, "/ip dns static add name=mail.lan type=MX address=\"10 router.lan\" ttl=60")
        exec_cli(root, "/ip dns static add name=txt.lan type=TXT address=\"v=spf1 -all\" ttl=60")
        exec_cli(root, "/ip dns static add name=lan type=NS address=ns1.lan ttl=60")
        exec_cli(root, "/ip dns static add name=*.wild.lan address=10.0.0.7 ttl=60")
        exec_cli(root, "/ip dns static add name=lower.lan type=cname address=router.lan ttl=60")
        exec_cli(root, "/ip dns static add name=quoted.lan type=TXT address=\"v=spf1 include:\\\"mail.lan\\\" -all\" ttl=60")
        exec_cli(root, "/ip dns static add name=1.88.168.192.in-addr.arpa type=PTR address=router.lan ttl=60")
        exec_cli(root, "/ip dns static add name=_http._tcp.lan type=SRV address=\"10 20 8080 web.lan\" ttl=60")
        exec_cli(root, "/ip dns set servers=2001:db8::53")
        rc, out = exec_cli(root, "/ip dns print")
        check("IPv6 DNS upstream accepted",
              "servers: 2001:db8::53" in out, out)
        exec_cli(root, "/system ntp client set servers=2001:db8::123")
        rc, out = exec_cli(root, "/system ntp client print")
        check("IPv6 NTP client server accepted",
              "servers: 2001:db8::123" in out, out)
        exec_cli(root, "/system ntp client set enabled=no servers=")
        exec_cli(root, "/system ntp server set enabled=yes")
        rc, out = exec_cli(root, "/system ntp server print")
        check("NTP server print reports enabled/port/stratum",
              "enabled: yes" in out and "port: 123" in out and
              "stratum: 3" in out, out)

        for cmd, want in [
            ("/ip dns static add name=bad1.lan address=999.1.1.1", "IPv4"),
            ("/ip dns static add name=bad2.lan type=AAAA address=192.0.2.1", "IPv6"),
            ("/ip dns static add name=bad3.lan type=CNAME address=\"not a host\"", "host name"),
            ("/ip dns static add name=bad4.lan type=MX address=mail.lan", "preference"),
            ("/ip dns static add name=bad5.lan type=MX address=\"70000 mail.lan\"", "preference"),
            ("/ip dns static add name=bad6.lan type=FOO address=\"1 2 3 x.lan\"", "unsupported"),
            ("/ip dns static add name=bad7.lan type=TXT address=", "address"),
            ("/ip dns static add name=bad8.lan type=SRV address=\"1 2 3\"", "priority"),
            ("/ip dns static add name=bad9.lan type=SRV address=\"1 2 70000 host.lan\"", "priority"),
            ("/ip dns static add name=bad10.lan type=SRV address=\"1 2 80 *\"", "priority"),
            ("/ip dns static add name=bad11.lan type=PTR address=\"not a host\"", "host name"),
            ("/ip dns static set 0 type=AAAA address=192.0.2.1", "bad address"),
            ("/ip dns set servers=300.1.1.1", "bad DNS server"),
            ("/ip dns set servers=2001:db8::zz", "bad DNS server"),
            ("/system ntp client set servers=bogus", "bad DNS server"),
            ("/system ntp server set enabled=maybe", "bad value"),
        ]:
            rc, out = exec_cli(root, cmd, expect_ok=False)
            check("reject: %s" % cmd.split(" ", 3)[3] if cmd.startswith("/ip dns static")
                  else "reject: %s" % cmd,
                  rc != 0 and "failure:" in out and want in out, out)

        # Failed set must not modify the record.
        rc, out = exec_cli(root, "/ip dns static print")
        check("failed set leaves A record untouched",
              'name="router.lan" type="A" address="192.168.88.1"' in out or
              ("router.lan" in out and "192.168.88.1" in out and "AAAA" in out), out)

        # Duplicate detection includes type: same name+type+value rejected.
        rc, out = exec_cli(root, "/ip dns static add name=router.lan type=AAAA address=2001:db8::1",
                           expect_ok=False)
        check("duplicate record rejected", rc != 0 and "already exists" in out, out)

        # --- print / export -------------------------------------------------
        rc, out = exec_cli(root, "/ip dns static print")
        check("print shows all record types",
              all(x in out for x in ("router.lan", "2001:db8::1", "AAAA", "CNAME",
                                     "alias.lan", "MX", "10 router.lan", "TXT",
                                     "v=spf1 -all", "NS", "ns1.lan", "*.wild.lan",
                                     "PTR", "1.88.168.192.in-addr.arpa",
                                     "SRV", "_http._tcp.lan",
                                     "10 20 8080 web.lan")), out)
        rc, out = exec_cli(root, "/ip dns static print detail")
        check("print detail shows type/address/ttl/comment",
              'type="AAAA"' in out and 'address="2001:db8::1"' in out and
              'name="mail.lan" type="MX" address="10 router.lan"' in out and
              'name="_http._tcp.lan" type="SRV" address="10 20 8080 web.lan"' in out, out)
        exec_cli(root, "/export")
        conf = open(os.path.join(root, "etc", "routerwr.conf"), encoding="utf-8").read()
        check("export keeps every record type",
              all(x in conf for x in (
                  '/ip dns static add name="router.lan" address="192.168.88.1" ttl=60',
                  '/ip dns static add name="router.lan" address="2001:db8::1" type=AAAA ttl=60',
                  '/ip dns static add name="alias.lan" address="router.lan" type=CNAME ttl=60',
                  '/ip dns static add name="mail.lan" address="10 router.lan" type=MX ttl=60',
                  '/ip dns static add name="txt.lan" address="v=spf1 -all" type=TXT ttl=60',
                  '/ip dns static add name="lan" address="ns1.lan" type=NS ttl=60',
                  '/ip dns static add name="*.wild.lan" address="10.0.0.7" ttl=60',
                  '/ip dns static add name="1.88.168.192.in-addr.arpa" address="router.lan" type=PTR ttl=60',
                  '/ip dns static add name="_http._tcp.lan" address="10 20 8080 web.lan" type=SRV ttl=60',
                  '/ip dns static add name="quoted.lan" address="v=spf1 include:\\"mail.lan\\" -all" type=TXT ttl=60')), conf)
        check("export writes IPv6 DNS upstream and NTP server",
              '/ip dns set enabled=yes allow-remote-requests=yes ' in conf and
              'servers="2001:db8::53"' in conf and
              '/system ntp server set enabled=yes' in conf, conf)

        # Re-import the exported configuration into a fresh root: values with
        # spaces and escaped quotes must survive the round trip.
        root2 = tempfile.mkdtemp(prefix="rw-dns2-")
        try:
            os.makedirs(os.path.join(root2, "etc"))
            os.makedirs(os.path.join(root2, "var", "log"))
            shutil.copyfile(os.path.join(root, "etc", "routerwr.conf"),
                            os.path.join(root2, "etc", "routerwr.conf"))
            rc, out = exec_cli(root2, "/ip dns static print detail")
            check("export/import round trip keeps values",
                  all(x in out for x in (
                      'name="mail.lan" type="MX" address="10 router.lan"',
                      'name="txt.lan" type="TXT" address="v=spf1 -all"',
                      'name="quoted.lan" type="TXT" address="v=spf1 include:"mail.lan" -all"',
                      'name="_http._tcp.lan" type="SRV" address="10 20 8080 web.lan"',
                      'name="1.88.168.192.in-addr.arpa" type="PTR" address="router.lan"')), out)
            rc, out = exec_cli(root2, "/system ntp server print")
            check("export/import keeps NTP server enabled",
                  "enabled: yes" in out, out)
        finally:
            shutil.rmtree(root2, ignore_errors=True)

        # --- network setup for the real service -----------------------------
        # veth pair: router side 10.10.0.1/32, client moved into its own
        # network namespace (10.20.0.2/24) so it is NOT in a connected subnet.
        run(["ip", "link", "add", "v0", "type", "veth", "peer", "name", "v1"])
        run(["ip", "link", "set", "v0", "up"])
        run(["ip", "addr", "add", "10.10.0.1/32", "dev", "v0"])
        run(["ip", "route", "add", "10.20.0.0/24", "dev", "v0"])
        run(["ip", "netns", "add", ns])
        run(["ip", "link", "set", "v1", "netns", ns])
        run(["ip", "netns", "exec", ns, "sh", "-c",
             "ip link set lo up; ip link set v1 up; "
             "ip addr add 10.20.0.2/24 dev v1; "
             "ip route add 10.10.0.1/32 dev v1; "
             "ip route add default via 10.10.0.1"])
        client_path = os.path.join(root, "remote_client.py")
        with open(client_path, "w") as f:
            f.write(REMOTE_CLIENT)

        def remote_query(name, qtype):
            out = run(["ip", "netns", "exec", ns, "python3", client_path,
                       name, str(qtype)])
            return json.loads(out.strip().splitlines()[-1])

        # Address for the fake IPv6 upstream (std -> lo).
        run(["ip", "-6", "addr", "add", UPSTREAM_V6 + "/128", "dev", "lo"])

        env = dict(os.environ)
        env["ROUTERWR_ROOT"] = root
        env["ROUTERWR_HWID"] = HWID

        def start_service():
            proc = subprocess.Popen([BIN, "--service", "--web-port", str(free_port()),
                                     "--web-bind", "127.0.0.1"], env=env,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL,
                                    start_new_session=True)
            procs.append(proc)
            up = None
            for _ in range(80):
                up = query("router.lan", "A", timeout=0.25)
                if up is not None:
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.25)
            return proc, up

        def stop_service(proc):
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

        upstream = FakeUpstream6()
        upstream.start()

        exec_cli(root, "/ip dns set enabled=yes allow-remote-requests=no "
                       "servers=" + UPSTREAM_V6)
        proc, up = start_service()
        check("DNS server answers in isolated namespace", up is not None,
              "service exited early: rc=%s" % proc.poll())

        a = query("router.lan", "A")
        check("A record", a is not None and a["rcode"] == 0 and a["an"] == 1 and
              a["answers"][0]["type"] == "A" and a["answers"][0]["value"] == "192.168.88.1" and
              a["answers"][0]["ttl"] == 60, str(a))
        aaaa = query("router.lan", "AAAA")
        check("AAAA record", aaaa is not None and aaaa["an"] == 1 and
              aaaa["answers"][0]["type"] == "AAAA" and
              aaaa["answers"][0]["value"] == "2001:db8::1", str(aaaa))
        anyr = query("router.lan", "ANY")
        vals = sorted((x["type"], x["value"]) for x in anyr["answers"]) if anyr else []
        check("ANY returns A + AAAA", anyr is not None and anyr["an"] == 2 and
              vals == [("A", "192.168.88.1"), ("AAAA", "2001:db8::1")], str(anyr))
        nod = query("txt.lan", "AAAA")
        check("NODATA for other type", nod is not None and nod["rcode"] == 0 and
              nod["an"] == 0, str(nod))
        cn = query("alias.lan", "CNAME")
        check("CNAME record", cn is not None and cn["rcode"] == 0 and cn["an"] == 1 and
              cn["answers"][0]["type"] == "CNAME" and
              cn["answers"][0]["value"] == "router.lan.", str(cn))
        ca = query("alias.lan", "A")
        check("CNAME returned for A query", ca is not None and ca["an"] == 1 and
              ca["answers"][0]["type"] == "CNAME" and
              ca["answers"][0]["value"] == "router.lan.", str(ca))
        lc = query("lower.lan", "CNAME")
        check("lower-case type accepted", lc is not None and lc["an"] == 1 and
              lc["answers"][0]["value"] == "router.lan.", str(lc))
        mx = query("mail.lan", "MX")
        check("MX record", mx is not None and mx["an"] == 1 and
              mx["answers"][0]["type"] == "MX" and
              mx["answers"][0]["value"] == "10 router.lan.", str(mx))
        txt = query("txt.lan", "TXT")
        check("TXT record", txt is not None and txt["an"] == 1 and
              txt["answers"][0]["type"] == "TXT" and
              txt["answers"][0]["value"] == "v=spf1 -all", str(txt))
        tq = query("quoted.lan", "TXT")
        check("TXT with quotes round-trips and answers",
              tq is not None and tq["an"] == 1 and
              tq["answers"][0]["value"] == 'v=spf1 include:"mail.lan" -all', str(tq))
        nsr = query("lan", "NS")
        check("NS record", nsr is not None and nsr["an"] == 1 and
              nsr["answers"][0]["type"] == "NS" and
              nsr["answers"][0]["value"] == "ns1.lan.", str(nsr))
        ptr = query("1.88.168.192.in-addr.arpa", "PTR")
        check("PTR record", ptr is not None and ptr["rcode"] == 0 and
              ptr["an"] == 1 and ptr["answers"][0]["type"] == "PTR" and
              ptr["answers"][0]["value"] == "router.lan.", str(ptr))
        srv = query("_http._tcp.lan", "SRV")
        check("SRV record", srv is not None and srv["rcode"] == 0 and
              srv["an"] == 1 and srv["answers"][0]["type"] == "SRV" and
              srv["answers"][0]["value"] == "10 20 8080 web.lan.", str(srv))
        w = query("host.wild.lan", "A")
        check("wildcard A record", w is not None and w["an"] == 1 and
              w["answers"][0]["value"] == "10.0.0.7" and
              w["answers"][0]["owner"] == "host.wild.lan.", str(w))
        qid = 0x55aa
        idchk = query("router.lan", "A", qid=qid)
        check("response keeps query id", idchk is not None and idchk["id"] == qid, str(idchk))
        miss = query("nowhere.lan", "A")
        check("unknown name is not answered locally (upstream NXDOMAIN -> SERVFAIL)",
              miss is not None and miss["rcode"] == 2 and miss["an"] == 0, str(miss))

        # --- DNS over IPv6 (UDP and TCP) ------------------------------------
        v6a = query("router.lan", "A", family=socket.AF_INET6, target="::1")
        check("A record over IPv6 UDP ::1",
              v6a is not None and v6a["rcode"] == 0 and v6a["an"] == 1 and
              v6a["answers"][0]["value"] == "192.168.88.1", str(v6a))
        v6srv = query("_http._tcp.lan", "SRV", family=socket.AF_INET6, target="::1")
        check("SRV record over IPv6 UDP ::1",
              v6srv is not None and v6srv["an"] == 1 and
              v6srv["answers"][0]["value"] == "10 20 8080 web.lan.", str(v6srv))
        v6ptr = query("1.88.168.192.in-addr.arpa", "PTR",
                      family=socket.AF_INET6, target="::1")
        check("PTR record over IPv6 UDP ::1",
              v6ptr is not None and v6ptr["an"] == 1 and
              v6ptr["answers"][0]["value"] == "router.lan.", str(v6ptr))
        v6tcp = tcp_query("router.lan", "A", family=socket.AF_INET6, target="::1")
        check("A record over IPv6 TCP ::1",
              v6tcp is not None and v6tcp["rcode"] == 0 and v6tcp["an"] == 1 and
              v6tcp["answers"][0]["value"] == "192.168.88.1", str(v6tcp))
        tcp4 = tcp_query("router.lan", "A")
        check("A record over IPv4 TCP 127.0.0.1",
              tcp4 is not None and tcp4["rcode"] == 0 and tcp4["an"] == 1 and
              tcp4["answers"][0]["value"] == "192.168.88.1", str(tcp4))

        # --- IPv6 upstream server -------------------------------------------
        v4q = query("upstream.lan", "A")
        check("resolves through IPv6 upstream",
              v4q is not None and v4q["rcode"] == 0 and v4q["an"] == 1 and
              v4q["answers"][0]["value"] == "203.0.113.55", str(v4q))
        with upstream.lock:
            hits = upstream.count
        check("fake IPv6 upstream received the query", hits >= 1, "hits=%d" % hits)
        v6q = query("upstream.lan", "A", family=socket.AF_INET6, target="::1")
        with upstream.lock:
            hits2 = upstream.count
        check("cached answer served over IPv6 without re-querying upstream",
              v6q is not None and v6q["an"] == 1 and
              v6q["answers"][0]["value"] == "203.0.113.55" and hits2 == hits,
              "hits=%d/%d %s" % (hits, hits2, v6q))

        # --- allow-remote-requests=no ---------------------------------------
        rem_no = remote_query("router.lan", 1)
        check("allow-remote-requests=no refuses non-local client",
              rem_no.get("ok") and rem_no.get("rcode") == 5, str(rem_no))
        lo_ok = query("router.lan", "A")
        check("loopback client still served with allow-remote-requests=no",
              lo_ok is not None and lo_ok["rcode"] == 0 and lo_ok["an"] == 1, str(lo_ok))

        # --- DNS cache persistence across restart ---------------------------
        cache_file = os.path.join(root, "etc", "routerwr-dns-cache.state")
        cache_txt = ""
        cache_deadline = time.time() + 6.0
        while time.time() < cache_deadline:
            if os.path.exists(cache_file):
                cache_txt = open(cache_file, encoding="utf-8").read()
                if "entry " in cache_txt:
                    break
            time.sleep(0.2)
        check("DNS cache is persisted to routerwr-dns-cache.state",
              "entry " in cache_txt and "expires=" in cache_txt, cache_txt[:400])
        stop_service(proc)
        upstream.close()
        upstream = None

        # --- allow-remote-requests=yes + NTP server over IPv4 and IPv6 ------
        exec_cli(root, "/ip dns set allow-remote-requests=yes")
        proc2, up2 = start_service()
        check("DNS server restarts with allow-remote-requests=yes", up2 is not None,
              "service exited early: rc=%s" % proc2.poll())
        cached2 = query("upstream.lan", "A")
        check("persisted DNS cache answers after restart with upstream down",
              cached2 is not None and cached2["rcode"] == 0 and
              cached2["an"] == 1 and
              cached2["answers"][0]["value"] == "203.0.113.55", str(cached2))
        rem_yes = remote_query("router.lan", 1)
        check("allow-remote-requests=yes answers non-local client",
              rem_yes.get("ok") and rem_yes.get("rcode") == 0 and
              rem_yes.get("an") == 1 and rem_yes.get("value") == "192.168.88.1",
              str(rem_yes))

        ntp4 = None
        for _ in range(20):
            ntp4 = ntp_query(socket.AF_INET, "127.0.0.1", timeout=0.5)
            if ntp4 is not None:
                break
            time.sleep(0.2)
        check("NTP server replies on 127.0.0.1:123", ntp4 is not None,
              "no NTP reply")
        if ntp4 is not None:
            data, req = ntp4
            check("NTP reply is 48 bytes, LI=0, VN=4, mode=4",
                  len(data) == 48 and (data[0] & 0x07) == 4 and
                  ((data[0] >> 3) & 0x07) == 4 and (data[0] >> 6) == 0,
                  data[:4].hex())
            check("NTP reply stratum 3 (local clock, client not synced)",
                  data[1] == 3, "stratum=%d" % data[1])
            check("NTP reply echoes originate timestamp",
                  data[24:32] == req[40:48], data[24:32].hex())
            tx = struct.unpack("!II", data[40:48])[0] - 2208988800
            check("NTP transmit timestamp is current time",
                  abs(tx - time.time()) < 10, "tx=%d now=%d" % (tx, time.time()))
            check("NTP reply has server refid LOCAL",
                  data[12:16] == b"LOCL", data[12:16].hex())
        ntp6 = ntp_query(socket.AF_INET6, "::1", timeout=1.0)
        check("NTP server replies over IPv6 ::1", ntp6 is not None and
              len(ntp6[0]) == 48 and (ntp6[0][0] & 0x07) == 4 and
              ntp6[0][1] == 3, "no/invalid reply")
        stop_service(proc2)

        # --- NTP server disabled: no reply, print/export reflect it --------
        exec_cli(root, "/system ntp server set enabled=no")
        rc, out = exec_cli(root, "/system ntp server print")
        check("NTP server print after disable",
              "enabled: no" in out and "status: stopped" in out, out)
        proc3, up3 = start_service()
        check("DNS server restarts after NTP server disable", up3 is not None,
              "service exited early: rc=%s" % proc3.poll())
        ntp_off = ntp_query(socket.AF_INET, "127.0.0.1", timeout=0.7)
        check("disabled NTP server does not reply", ntp_off is None,
              "unexpected reply")
        stop_service(proc3)
    finally:
        for p in procs:
            try:
                os.killpg(p.pid, 15)
            except Exception:
                pass
            try:
                p.wait(timeout=3)
            except Exception:
                try:
                    os.killpg(p.pid, 9)
                except Exception:
                    pass
        if upstream is not None:
            upstream.close()
        try:
            run(["ip", "netns", "del", ns], check_ok=False)
        except Exception:
            pass
        shutil.rmtree(root, ignore_errors=True)

    print("\n%d checks, 0 failed" % PASSES)
    return 0


if __name__ == "__main__":
    sys.exit(main())
