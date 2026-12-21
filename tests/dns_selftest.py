#!/usr/bin/env python3
"""End-to-end check for /ip dns static record types (A, AAAA, CNAME, NS, MX,
TXT and wildcards).

Runs out/routerwr-host (built with -DRW_LICENSE_TEST_KEY, see
scripts/build.sh) inside a private network namespace (unshare -n, so port 53
on the host is never touched), configures records with --exec, starts the
real service with --service and queries the built-in DNS server over UDP 53.

Requires root (unshare -n and loopback setup). Usage:

    sh scripts/build.sh
    python3 tests/dns_selftest.py
"""
import os
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.environ.get("ROUTERWR_HOST", os.path.join(ROOT, "out", "routerwr-host"))
HWID = "0123456789abcdef"

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "ANY": 255}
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
        elif rtype in (2, 5):
            val, _ = dec_name(data, pos - rdlen)
        elif rtype == 15:
            pref = struct.unpack("!H", rdata[:2])[0]
            host, _ = dec_name(data, pos - rdlen + 2)
            val = "%d %s" % (pref, host)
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


def query(name, qtype, timeout=2.0, qid=0x1234, retries=1):
    pkt = make_query(name, qtype, qid)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        for _ in range(retries):
            try:
                s.sendto(pkt, ("127.0.0.1", 53))
                data, _ = s.recvfrom(2048)
                return parse_response(data)
            except socket.timeout:
                continue
        return None
    finally:
        s.close()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    if "--inside" not in sys.argv:
        # Re-run the whole test in a private network namespace so the real
        # DNS server on UDP 53 is reachable at 127.0.0.1 without touching the
        # host's port 53 (only loopback is brought up there).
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
    proc = None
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

        for cmd, want in [
            ("/ip dns static add name=bad1.lan address=999.1.1.1", "IPv4"),
            ("/ip dns static add name=bad2.lan type=AAAA address=192.0.2.1", "IPv6"),
            ("/ip dns static add name=bad3.lan type=CNAME address=\"not a host\"", "host name"),
            ("/ip dns static add name=bad4.lan type=MX address=mail.lan", "preference"),
            ("/ip dns static add name=bad5.lan type=MX address=\"70000 mail.lan\"", "preference"),
            ("/ip dns static add name=bad6.lan type=SRV address=\"1 2 3 x.lan\"", "unsupported"),
            ("/ip dns static add name=bad7.lan type=TXT address=", "address"),
            ("/ip dns static set 0 type=AAAA address=192.0.2.1", "bad address"),
        ]:
            rc, out = exec_cli(root, cmd, expect_ok=False)
            check("reject: %s" % cmd.split(" ", 3)[3],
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
                                     "v=spf1 -all", "NS", "ns1.lan", "*.wild.lan")), out)
        rc, out = exec_cli(root, "/ip dns static print detail")
        check("print detail shows type/address/ttl/comment",
              'type="AAAA"' in out and 'address="2001:db8::1"' in out and
              'name="mail.lan" type="MX" address="10 router.lan"' in out, out)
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
                  '/ip dns static add name="quoted.lan" address="v=spf1 include:\\"mail.lan\\" -all" type=TXT ttl=60')), conf)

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
                      'name="quoted.lan" type="TXT" address="v=spf1 include:"mail.lan" -all"')), out)
        finally:
            shutil.rmtree(root2, ignore_errors=True)

        # --- real DNS server (this process is already in the private netns) --
        env = dict(os.environ)
        env["ROUTERWR_ROOT"] = root
        env["ROUTERWR_HWID"] = HWID
        proc = subprocess.Popen([BIN, "--service", "--web-port", str(free_port()),
                                 "--web-bind", "127.0.0.1"], env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)

        up = None
        for _ in range(80):
            up = query("router.lan", "A", timeout=0.25)
            if up is not None:
                break
            if proc.poll() is not None:
                break
            time.sleep(0.25)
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
        ns = query("lan", "NS")
        check("NS record", ns is not None and ns["an"] == 1 and
              ns["answers"][0]["type"] == "NS" and
              ns["answers"][0]["value"] == "ns1.lan.", str(ns))
        w = query("host.wild.lan", "A")
        check("wildcard A record", w is not None and w["an"] == 1 and
              w["answers"][0]["value"] == "10.0.0.7" and
              w["answers"][0]["owner"] == "host.wild.lan.", str(w))
        qid = 0x55aa
        idchk = query("router.lan", "A", qid=qid)
        check("response keeps query id", idchk is not None and idchk["id"] == qid, str(idchk))
        miss = query("nowhere.lan", "A")
        check("unknown name is not answered locally (no upstream -> SERVFAIL)",
              miss is not None and miss["rcode"] == 2 and miss["an"] == 0, str(miss))
    finally:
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

    print("\n%d checks, 0 failed" % PASSES)
    return 0


if __name__ == "__main__":
    sys.exit(main())
