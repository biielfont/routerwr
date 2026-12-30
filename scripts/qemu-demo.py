#!/usr/bin/env python3
import hashlib
import http.client
import http.cookiejar
import http.server
import importlib.util
import json
import os
import re
import select
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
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
LOG = os.environ.get("DEMO_LOG", os.path.join(ROOT, "out", "qemu-demo.log"))
LICENSE_TOOL = os.path.join(ROOT, "tools", "license.py")
TEST_KEY = os.path.join(ROOT, "tests", "keys", "test-key.json")
UPDATE_TEST_KEY = os.path.join(ROOT, "tests", "keys", "update-test-key.json")

PROMPT = rb"\[admin@RouterWR\][^\r\n]*> "
LOGIN = rb"RouterWR Login: "
PASSWORD = rb"Password: "


def router_version():
    with open(os.path.join(ROOT, "src", "util.h"), encoding="utf-8") as f:
        m = re.search(r'#define RW_VERSION "([^"]+)"', f.read())
    if not m:
        raise RuntimeError("RW_VERSION not found in src/util.h")
    return m.group(1)


def next_version(v):
    parts = [int(x) for x in re.findall(r"\d+", v)[:3]]
    while len(parts) < 3:
        parts.append(0)
    return "%d.%d.0" % (parts[0], parts[1] + 1)


def load_license_tool():
    spec = importlib.util.spec_from_file_location("rw_license_tool", LICENSE_TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ReleaseHandler(http.server.BaseHTTPRequestHandler):
    server_version = "RouterWRTest/1.0"
    payloads = {}

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        body = self.payloads.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ReleaseServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_package(binary, version, asset="routerwr-mips.rw", arch="mips",
                 payload_sha=None):
    digest = payload_sha or hashlib.sha256(binary).hexdigest()
    header = (
        "RWRW1\nasset=%s\nversion=%s\narch=%s\nsize=%d\nsha256=%s\n\n" %
        (asset, version, arch, len(binary), digest)
    ).encode("ascii")
    return header + binary


def serve_release(version, binary, base, sums_override=None,
                  signed=True, update_key=None, pkg_override=None):
    package = pkg_override if pkg_override is not None else make_package(binary, version)
    digest = hashlib.sha256(package).hexdigest()
    sums = sums_override if sums_override is not None else "%s  routerwr-mips.rw\n" % digest
    notes = "What's new in %s (2026-12-16):\n\n*) update - fixture release;\n" % version
    assets = [
        {
            "name": "routerwr-mips.rw",
            "content_type": "application/octet-stream",
            "size": len(package),
            "browser_download_url": base + "/download/routerwr-mips.rw",
        },
        {
            "name": "SHA256SUMS",
            "content_type": "text/plain",
            "size": len(sums),
            "browser_download_url": base + "/download/SHA256SUMS",
        },
    ]
    payloads = {
        "/download/routerwr-mips.rw": package,
        "/download/SHA256SUMS": sums.encode(),
    }
    if signed:
        tool = load_license_tool()
        ukey = update_key if update_key is not None else tool.load_key(UPDATE_TEST_KEY)
        sig = tool.sign_bytes(ukey, sums.encode()).hex() + "\n"
        assets.append({
            "name": "SHA256SUMS.sig",
            "content_type": "text/plain",
            "size": len(sig),
            "browser_download_url": base + "/download/SHA256SUMS.sig",
        })
        payloads["/download/SHA256SUMS.sig"] = sig.encode()
    doc = {
        "tag_name": "v" + version,
        "name": "RouterWR %s" % version,
        "body": notes,
        "html_url": "https://github.com/biielfont/routerwr/releases/tag/v%s" % version,
        "assets": assets,
    }
    payloads["/latest.json"] = json.dumps(doc).encode()
    ReleaseHandler.payloads = payloads

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# --- tiny SNMPv2c client (BER) used by the agent tests --------------------

def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _ber_tlv(tag, val):
    return bytes([tag]) + _ber_len(len(val)) + val


def _ber_int(n):
    if n == 0:
        return b"\x00"
    b = n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True)
    return b


def _ber_oid_enc(oid):
    out = bytearray()
    vals = [40 * oid[0] + oid[1]] + list(oid[2:])
    for v in vals:
        chunks = []
        while v > 0x7f:
            chunks.append((v & 0x7f) | 0x80)
            v >>= 7
        chunks.append(v)
        out.extend(reversed(chunks))
    return bytes(out)


def _ber_oid_dec(b):
    subs = []
    v = 0
    for x in b:
        v = (v << 7) | (x & 0x7f)
        if not x & 0x80:
            subs.append(v)
            v = 0
    first = subs[0]
    if first < 40:
        subs[0:1] = [0, first]
    elif first < 80:
        subs[0:1] = [1, first - 40]
    else:
        subs[0:1] = [2, first - 80]
    return tuple(subs)


def _ber_get(data, pos):
    tag = data[pos]
    ln = data[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7f
        ln = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    return tag, data[pos:pos + ln], pos + ln


def _snmp_packet(community, pdu_type, reqid, oids, a=0, b=0, version=1):
    vbs = b"".join(
        _ber_tlv(0x30, _ber_tlv(0x06, _ber_oid_enc(o)) + _ber_tlv(0x05, b""))
        for o in oids)
    pdu = _ber_tlv(pdu_type,
                   _ber_tlv(0x02, _ber_int(reqid)) + _ber_tlv(0x02, _ber_int(a)) +
                   _ber_tlv(0x02, _ber_int(b)) + _ber_tlv(0x30, vbs))
    return _ber_tlv(0x30, _ber_tlv(0x02, _ber_int(version)) +
                    _ber_tlv(0x04, community.encode()) + pdu)


def snmp_parse(data):
    tag, msg, _ = _ber_get(data, 0)
    if tag != 0x30:
        raise ValueError("not a sequence")
    pos = 0
    _, ver, pos = _ber_get(msg, pos)
    _, comm, pos = _ber_get(msg, pos)
    ptag, pdu, pos = _ber_get(msg, pos)
    if ptag != 0xa2:
        raise ValueError("not a GetResponse")
    q = 0
    _, rid, q = _ber_get(pdu, q)
    _, err, q = _ber_get(pdu, q)
    _, eidx, q = _ber_get(pdu, q)
    _, vbl, q = _ber_get(pdu, q)
    vbs = []
    r = 0
    while r < len(vbl):
        _, one, r = _ber_get(vbl, r)
        i = 0
        _, oid_b, i = _ber_get(one, i)
        vtag, vval, i = _ber_get(one, i)
        vbs.append((_ber_oid_dec(oid_b), vtag, vval))
    return {
        "version": int.from_bytes(ver, "big", signed=True),
        "community": comm.decode("latin-1"),
        "reqid": int.from_bytes(rid, "big", signed=True),
        "err": int.from_bytes(err, "big", signed=True),
        "errIndex": int.from_bytes(eidx, "big", signed=True),
        "varbinds": vbs,
    }


def snmp_value(vb):
    _, tag, val = vb
    if tag == 0x02:
        return int.from_bytes(val, "big", signed=True)
    if tag == 0x04:
        return val
    if tag in (0x41, 0x42, 0x43, 0x46):
        return int.from_bytes(val, "big")
    if tag == 0x06:
        return _ber_oid_dec(val)
    return None


def snmp_query(port, community, pdu_type, oids, a=0, b=0, timeout=0.5,
               retries=16, reqid=1337):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        pkt = _snmp_packet(community, pdu_type, reqid, oids, a, b)
        for _ in range(retries):
            try:
                sock.sendto(pkt, ("127.0.0.1", port))
                data, _ = sock.recvfrom(4096)
            except (socket.timeout, OSError):
                continue
            try:
                return snmp_parse(data)
            except Exception:
                continue
        return None
    finally:
        sock.close()


class Serial:
    def __init__(self, web_port=None, extra_append="", snmp_port=None):
        n0 = "user,id=n0"
        if web_port:
            n0 += ",hostfwd=tcp:127.0.0.1:%d-:80" % web_port
        if snmp_port:
            n0 += ",hostfwd=udp:127.0.0.1:%d-:161" % snmp_port
        append = "console=ttyS0 panic=1"
        if extra_append:
            append += " " + extra_append
        cmd = [
            QEMU, "-M", "malta", "-cpu", "24Kf", "-m", "256M",
            "-kernel", KERNEL, "-initrd", INITRD,
            "-append", append,
            "-netdev", n0, "-device", "pcnet,netdev=n0",
            "-netdev", "user,id=n1", "-device", "pcnet,netdev=n1",
            "-nographic", "-monitor", "none",
        ]
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, bufsize=0,
        )
        self.buf = b""
        self.all = bytearray()
        os.makedirs(os.path.dirname(LOG), exist_ok=True)

    def close(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        with open(LOG, "wb") as f:
            f.write(self.all)

    def read_until(self, pattern, timeout=40):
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
        tail = bytes(self.all[-2500:]).decode("latin-1", "replace")
        raise RuntimeError("timeout waiting for %r\n--- tail ---\n%s" % (pattern, tail))

    def send(self, text):
        data = text.encode("latin-1")
        if len(data) <= 96:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
            return
        # Long license keys are easier for the emulated serial line to swallow
        # when paced in small chunks.
        for i in range(0, len(data), 64):
            self.proc.stdin.write(data[i:i + 64])
            self.proc.stdin.flush()
            time.sleep(0.01)

    def login(self, password=""):
        self.read_until(LOGIN, timeout=60)
        self.login_after_prompt(password)

    def login_after_prompt(self, password=""):
        self.send("admin\r")
        self.read_until(PASSWORD, timeout=10)
        self.send(password + "\r")
        self.read_until(PROMPT, timeout=20)

    def command(self, cmd, timeout=30):
        self.send(cmd + "\r")
        out = self.read_until(PROMPT, timeout=timeout)
        text = out.decode("latin-1", "replace")
        if "failure:" in text:
            raise RuntimeError("command failed: %s\n%s" % (cmd, text))
        return text

    def command_expect_fail(self, cmd, timeout=30):
        self.send(cmd + "\r")
        out = self.read_until(PROMPT, timeout=timeout)
        return out.decode("latin-1", "replace")

    def logout(self):
        self.send("quit\r")
        self.read_until(LOGIN, timeout=10)


PASSES = 0


def pass_msg(name):
    global PASSES
    PASSES += 1
    print("PASS  %s" % name)


def check(name, condition, detail=""):
    if condition:
        pass_msg(name)
    else:
        print("FAIL  %s %s" % (name, detail))
        raise AssertionError(name)


def run_web_tests(port, version, newer):
    base = "http://127.0.0.1:%d" % port
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(jar),
    )
    page = None
    login_hdr = {}
    for _ in range(20):
        try:
            resp = opener.open(base + "/", timeout=3)
            login_hdr = resp.headers
            page = resp.read().decode("utf-8", "replace")
            break
        except Exception:
            time.sleep(0.5)
    if page is None:
        raise RuntimeError("web server did not start on %s" % base)
    check("web login page", "RouterWR" in page and "Router management" in page and
          "MikroTik" not in page and "RouterOS" not in page and
          'class="login"' in page and 'name="username"' in page, page)
    check("web login page does not prefill admin",
          'value="admin"' not in page and "data-defaultuser" not in page and
          "|| \"admin\"" not in page, page)
    empty_jar = http.cookiejar.CookieJar()
    empty_opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(empty_jar),
    )
    empty_form = urllib.parse.urlencode({"username": "", "password": ""}).encode()
    resp = empty_opener.open(urllib.request.Request(
        base + "/login", data=empty_form, method="POST"), timeout=5)
    resp.read()
    check("web empty username is rejected, not treated as admin",
          "error=1" in resp.geturl(), resp.geturl())
    check("web security headers",
          login_hdr.get("X-Frame-Options") == "DENY" and
          login_hdr.get("X-Content-Type-Options") == "nosniff" and
          login_hdr.get("Referrer-Policy") == "no-referrer" and
          "default-src 'self'" in (login_hdr.get("Content-Security-Policy") or "") and
          "frame-ancestors 'none'" in (login_hdr.get("Content-Security-Policy") or ""),
          str(login_hdr))
    css = opener.open(base + "/app.css", timeout=5).read().decode("utf-8", "replace")
    check("web assets", ".wndw" in css and ".sidenav" in css and
          ".form--item-width" in css and ".login" in css, css)

    form = urllib.parse.urlencode({"username": "admin", "password": ""}).encode()
    req = urllib.request.Request(base + "/login", data=form, method="POST")
    page = opener.open(req, timeout=5).read().decode("utf-8", "replace")
    check("web login", 'id="content"' in page and 'class="sidenav"' in page and
          'id="nav-menu"' in page and 'id="identity"' in page and
          'id="id_Quick_Set"' in page, page)

    js = opener.open(base + "/app.js", timeout=5).read().decode("utf-8", "replace")
    check("web license/update screens",
          '"system/license"' in js and '"system/update"' in js and
          'license-import' in js and 'update-check' in js, js[:200])

    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web state",
          state.get("identity") == "RouterWR" and len(state.get("interfaces", [])) >= 2 and
          state.get("defaultPassword") is True,
          str(state))
    bad_cmd = urllib.parse.urlencode({"cmd": "/system identity set name=CrossSite"}).encode()
    read_cmd = urllib.parse.urlencode({"cmd": "/system identity print"}).encode()
    try:
        opener.open(urllib.request.Request(base + "/api/exec", data=bad_cmd, method="POST",
                                           headers={"Origin": "http://evil.example"}),
                    timeout=5).read()
        xorigin_ok = False
    except urllib.error.HTTPError as exc:
        xorigin_ok = exc.code == 403
    check("web cross-origin POST rejected", xorigin_ok, "")
    xsite_ok = False
    try:
        opener.open(urllib.request.Request(base + "/api/exec", data=read_cmd, method="POST",
                                           headers={"Origin": "http://evil.example",
                                                    "Sec-Fetch-Site": "cross-site"}),
                    timeout=5).read()
    except urllib.error.HTTPError as exc:
        xsite_ok = exc.code == 403
    check("web cross-site header rejected", xsite_ok, "")
    host80_ok = False
    try:
        r = json.loads(opener.open(urllib.request.Request(
            base + "/api/exec", data=read_cmd, method="POST",
            headers={"Host": "127.0.0.1:80", "Origin": "http://127.0.0.1"}),
            timeout=5).read())
        host80_ok = r.get("ok") is True
    except Exception:
        host80_ok = False
    check("web same-origin POST with default :80 host allowed", host80_ok, "")
    proxy_ok = False
    try:
        r = json.loads(opener.open(urllib.request.Request(
            base + "/api/exec", data=read_cmd, method="POST",
            headers={"Host": "127.0.0.1:80", "Origin": "http://preview.local",
                     "Sec-Fetch-Site": "same-origin"}),
            timeout=5).read())
        proxy_ok = r.get("ok") is True
    except Exception:
        proxy_ok = False
    check("web same-origin Sec-Fetch-Site POST allowed behind proxy", proxy_ok, "")
    lic = state.get("license", {})
    upd = state.get("update", {})
    check("web state license/update",
          lic.get("status") == "valid" and lic.get("valid") is True and
          lic.get("level") == "pro" and lic.get("access") == "licensed" and
          lic.get("effectiveLevel") == "pro" and
          "dhcp-server" in (lic.get("features") or []) and
          "multiwan" in (lic.get("features") or []) and
          "update" not in (lic.get("features") or []) and
          upd.get("current") == version and upd.get("latest") == newer and
          upd.get("available") is True and upd.get("canInstall") is True and
          upd.get("licenseOk") is True and upd.get("updatesFree") is True,
          str(state)[:2000])

    cmd = urllib.parse.urlencode({"cmd": "/system identity set name=WebFigTest"}).encode()
    req = urllib.request.Request(base + "/api/exec", data=cmd, method="POST")
    result = json.loads(opener.open(req, timeout=5).read())
    check("web exec", result.get("ok") is True, str(result))
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web state updated", state.get("identity") == "WebFigTest", str(state))

    # --- multithreaded HTTP keep-alive, light state, exec+state, /tool -------
    def ka_connect():
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("POST", "/login",
                  urllib.parse.urlencode({"username": "admin", "password": ""}),
                  {"Content-Type": "application/x-www-form-urlencoded"})
        lr = c.getresponse()
        lr.read()
        return c, lr.getheader("Set-Cookie", "").split(";")[0]

    def ka_req(c, cookie, method, path, body=None, extra=None):
        h = {"Cookie": cookie, "Connection": "keep-alive"}
        if body is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        if extra:
            h.update(extra)
        c.request(method, path, body, h)
        r = c.getresponse()
        return r, r.read()

    hc1, ck1 = ka_connect()
    sock0 = hc1.sock
    r1, b1 = ka_req(hc1, ck1, "GET", "/api/state?light=1")
    r2, b2 = ka_req(hc1, ck1, "GET", "/api/state?light=1")
    light = json.loads(b2)
    check("web keep-alive reuses one connection",
          r1.status == 200 and r2.status == 200 and hc1.sock is sock0 and
          (r2.getheader("Connection") or "").lower() == "keep-alive" and
          len(b2) < 1500 and set(light.keys()) <= {"ok", "identity", "uptime", "interfaces"} and
          len(light.get("interfaces", [])) >= 2,
          "len=%d %s" % (len(b2), str(light)[:300]))
    r3, b3 = ka_req(hc1, ck1, "POST", "/api/exec",
                    urllib.parse.urlencode({"cmd": "/system identity print", "state": "1"}))
    ex = json.loads(b3)
    check("web exec returns fresh state in one round-trip",
          ex.get("ok") is True and isinstance(ex.get("state"), dict) and
          ex["state"].get("identity") == "WebFigTest" and
          ex["state"].get("user") == "admin", str(ex)[:300])
    r4, b4 = ka_req(hc1, ck1, "GET", "/app.js")
    etag = r4.getheader("ETag") or ""
    r5, b5 = ka_req(hc1, ck1, "GET", "/app.js", None, {"If-None-Match": etag})
    check("web asset ETag revalidation", r4.status == 200 and etag != "" and
          r5.status == 304 and b5 == b"", "etag=%r status=%d" % (etag, r5.status))
    r6, b6 = ka_req(hc1, ck1, "POST", "/api/exec",
                    urllib.parse.urlencode({"cmd": "/tool traceroute address=127.0.0.1 hop-limit=1 count=1 timeout=300"}))
    r7, b7 = ka_req(hc1, ck1, "POST", "/api/exec",
                    urllib.parse.urlencode({"cmd": "/tool wol mac=aa:bb:cc:dd:ee:ff address=127.0.0.1"}))
    t_out = json.loads(b6)
    w_out = json.loads(b7)
    check("web /tool traceroute", t_out.get("ok") is True and "127.0.0.1" in t_out.get("output", ""),
          str(t_out)[:300])
    check("web /tool wol", w_out.get("ok") is True and "magic packet sent to aa:bb:cc:dd:ee:ff" in w_out.get("output", ""),
          str(w_out)[:300])
    # A slow diagnostic must not stall other clients: threads per connection.
    slow = {}

    def slow_tool():
        c2, ck2 = ka_connect()
        t0 = time.time()
        rr, bb = ka_req(c2, ck2, "POST", "/api/exec",
                        urllib.parse.urlencode({"cmd": "/ping address=192.168.88.250 count=1 timeout=900"}))
        slow["ms"] = (time.time() - t0) * 1000.0
        slow["ok"] = rr.status == 200
        c2.close()

    th = threading.Thread(target=slow_tool)
    th.start()
    time.sleep(0.25)
    lat = []
    for _ in range(3):
        t0 = time.time()
        rp, bp = ka_req(hc1, ck1, "GET", "/api/state?light=1")
        lat.append((time.time() - t0) * 1000.0)
        if rp.status != 200:
            lat.append(99999)
    th.join()
    check("web concurrent client served during slow tool",
          slow.get("ok") is True and slow.get("ms", 0) > 700 and max(lat) < 500,
          "slow=%.0f ms, light polls max %.0f ms" % (slow.get("ms", 0), max(lat)))
    hc1.close()

    ifaces = state.get("interfaces", [])
    vlan = next((i for i in ifaces if i.get("type") == "vlan"), {})
    users = state.get("users", [])
    res = state.get("resources", {})
    bports = state.get("bridgePorts", [])
    ext_ok = (all(k in state for k in ("user", "resources", "logs", "arp", "users", "nat",
                                       "bridgePorts", "dnsCache", "pools", "dnsStatic", "ntp",
                                       "addrLists", "logging", "scheduler", "backups",
                                       "snmp", "netwatch")) and
              state.get("user") == "admin" and
              state.get("bridgePorts") is not None and
              any(p.get("bridge") == "br1" and p.get("iface") == "ether2" for p in bports) and
              vlan.get("parent") == "ether1" and vlan.get("vlanId") == 10 and
              all("rxBytes" in i and "txBytes" in i and "speed" in i for i in ifaces) and
              any(u.get("name") == "admin" and u.get("group") == "full" for u in users) and
              not any(k in u for u in users for k in ("hash", "salt", "password")) and
              len(state.get("logs", [])) > 0 and isinstance(state.get("arp"), list) and
              isinstance(state.get("dnsCache"), list) and
              isinstance(state.get("dhcpNetworks"), list) and
              res.get("cpuCount", 0) >= 1 and res.get("memTotal", 0) > 0 and res.get("diskTotal", 0) > 0 and
              any(e.get("list") == "wanlist" and e.get("address") == "192.0.2.0/24" for e in state.get("addrLists", [])))
    check("web state extended", ext_ok, str(state)[:2000])

    def exec_cmd(command):
        data = urllib.parse.urlencode({"cmd": command}).encode()
        req = urllib.request.Request(base + "/api/exec", data=data, method="POST")
        return json.loads(opener.open(req, timeout=5).read())

    # --- logging rules/actions, backup/restore and scheduler over the web --
    r1 = exec_cmd("/system logging action add name=rwsys target=remote "
                  "remote-address=127.0.0.1:5514 syslog-facility=local3 disabled=yes")
    r2 = exec_cmd("/system logging add topics=dhcp,error action=rwsys prefix=DHC:")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    lg = state.get("logging", {})
    sys_a = [a for a in lg.get("actions", []) if a.get("name") == "rwsys"]
    sys_r = [x for x in lg.get("rules", []) if x.get("prefix") == "DHC:"]
    check("web logging rules and actions",
          r1.get("ok") is True and r2.get("ok") is True and
          len(sys_a) == 1 and sys_a[0].get("target") == "remote" and
          sys_a[0].get("remoteAddress") == "127.0.0.1:5514" and
          sys_a[0].get("facility") == "local3" and
          len(sys_r) == 1 and sys_r[0].get("topics") == "dhcp,error" and
          sys_r[0].get("action") == "rwsys" and lg.get("fileMax") == 256 * 1024 and
          "fileSize" in lg, str(lg)[:1200])
    if sys_r:
        exec_cmd("/system logging remove %d" % sys_r[0].get("i"))
    if sys_a:
        exec_cmd("/system logging action remove %d" % sys_a[0].get("i"))
    r = exec_cmd("/system logging add topics=bogus action=nosuch")
    check("web logging rejects unknown action", r.get("ok") is False and
          "no such logging action" in (r.get("output") or ""), str(r)[:300])

    exec_cmd("/system identity set name=BackupTest")
    r = exec_cmd("/system backup save name=webtest")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    bk = [b for b in state.get("backups", []) if b.get("name") == "webtest"]
    exec_cmd("/system identity set name=AfterBackup")
    r2 = exec_cmd("/system backup load name=webtest")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    loaded_name = state.get("identity")
    exec_cmd("/system identity set name=WebFigTest")
    r3 = exec_cmd("/system backup remove name=webtest")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web backup save/restore/remove",
          r.get("ok") is True and len(bk) == 1 and bk[0].get("size", 0) > 0 and
          bk[0].get("created") and r2.get("ok") is True and loaded_name == "BackupTest" and
          r3.get("ok") is True and not any(b.get("name") == "webtest"
                                           for b in state.get("backups", [])),
          "bk=%s loaded=%r r2=%s" % (str(bk)[:400], loaded_name, str(r2)[:300]))

    r = exec_cmd('/system scheduler add name=websched interval=1s '
                 'on-event="/system backup save name=auto1" comment=web')
    due = None
    for _ in range(40):
        time.sleep(0.25)
        state = json.loads(opener.open(base + "/api/state", timeout=5).read())
        due = next((s for s in state.get("scheduler", []) if s.get("name") == "websched"), None)
        if due and due.get("runs", 0) >= 1 and any(b.get("name") == "auto1"
                                                   for b in state.get("backups", [])):
            break
    ran = bool(due and due.get("runs", 0) >= 1 and
               any(b.get("name") == "auto1" for b in state.get("backups", [])) and
               any("scheduler" in l and "running websched" in l for l in state.get("logs", [])))
    check("web scheduler runs task in background",
          r.get("ok") is True and ran and due.get("intervalText") == "1s" and
          due.get("onEvent") == "/system backup save name=auto1" and
          due.get("comment") == "web", str(due)[:600])
    if due:
        exec_cmd("/system scheduler remove %d" % due.get("i"))
    exec_cmd("/system backup remove name=auto1")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web scheduler/backup cleaned up",
          not any(s.get("name") == "websched" for s in state.get("scheduler", [])) and
          not any(b.get("name") == "auto1" for b in state.get("backups", [])),
          str(state.get("scheduler"))[:400])

    # --- SNMP settings over the web --------------------------------------
    r = exec_cmd('/snmp set enabled=yes port=1161 community=webmon '
                 'contact="web ops" location="Rack 7"')
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    snmp_s = state.get("snmp", {})
    check("web snmp settings",
          r.get("ok") is True and snmp_s.get("enabled") is True and
          snmp_s.get("port") == 1161 and snmp_s.get("community") == "webmon" and
          snmp_s.get("contact") == "web ops" and snmp_s.get("location") == "Rack 7",
          str(snmp_s)[:600])
    r = exec_cmd("/snmp set enabled=no port=161 community=public contact= location=")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web snmp reset",
          r.get("ok") is True and state.get("snmp", {}).get("enabled") is False and
          state.get("snmp", {}).get("port") == 161 and
          state.get("snmp", {}).get("community") == "public",
          str(state.get("snmp"))[:600])

    # --- netwatch over the web: live probe, up-script and cleanup --------
    # Drop-ICMP rules left over from the CLI firewall checks would block the
    # echo replies of the router's own probes: remove them first.
    for _ in range(8):
        state = json.loads(opener.open(base + "/api/state", timeout=5).read())
        drops = [x for x in state.get("firewall", [])
                 if x.get("action") == "drop" and x.get("proto") == "icmp"]
        if not drops:
            break
        exec_cmd("/ip firewall filter remove %d" % drops[0].get("i"))
    r = exec_cmd('/tool netwatch add host=10.0.2.2 interval=1s '
                 'up-script="/system backup save name=nwup" comment=webgw')
    nw = None
    backups = []
    for _ in range(80):
        time.sleep(0.25)
        state = json.loads(opener.open(base + "/api/state", timeout=5).read())
        nw = next((w for w in state.get("netwatch", []) if w.get("host") == "10.0.2.2"), None)
        backups = state.get("backups", [])
        if nw and nw.get("status") == "up" and nw.get("checks", 0) >= 1 and \
                any(b.get("name") == "nwup" for b in backups):
            break
    nw_ok = bool(nw and r.get("ok") is True and nw.get("status") == "up" and
                 nw.get("checks", 0) >= 1 and nw.get("up", 0) >= 1 and
                 nw.get("intervalText") == "1s" and nw.get("comment") == "webgw" and
                 nw.get("upScript") == "/system backup save name=nwup" and
                 any(b.get("name") == "nwup" for b in backups) and
                 any("netwatch" in l and "10.0.2.2 up" in l for l in state.get("logs", [])))
    check("web netwatch probes host and runs up-script", nw_ok, str(nw)[:600])
    if nw:
        exec_cmd("/tool netwatch remove %d" % nw.get("i"))
    exec_cmd("/system backup remove name=nwup")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web netwatch cleaned up",
          not any(w.get("host") == "10.0.2.2" for w in state.get("netwatch", [])) and
          not any(b.get("name") == "nwup" for b in state.get("backups", [])),
          str(state.get("netwatch"))[:400])
    # Restore the drop-icmp rule the web firewall tests expect to find.
    exec_cmd("/ip firewall filter add chain=input action=drop protocol=icmp")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("drop-icmp rule restored for web firewall tests",
          any(x.get("action") == "drop" and x.get("proto") == "icmp"
              for x in state.get("firewall", [])),
          str(state.get("firewall", []))[:400])

    r = exec_cmd("/system license print")
    check("web license print", r.get("ok") is True and
          "status: valid" in (r.get("output") or "") and
          "level: pro" in (r.get("output") or ""), str(r)[:2000])
    r = exec_cmd("/system package update check-for-updates")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web update check", r.get("ok") is True and
          ("latest-version: %s" % newer) in (r.get("output") or "") and
          state.get("update", {}).get("latest") == newer and
          state.get("update", {}).get("available") is True, str(r)[:2000])

    r = exec_cmd("/system identity print")
    check("web terminal output", r.get("ok") is True and
          "name: WebFigTest" in (r.get("output") or ""), str(r)[:2000])
    r = exec_cmd("/ip pool add name=badpool ranges=not-a-range")
    check("web terminal error output", r.get("ok") is False and
          "failure:" in (r.get("output") or ""), str(r)[:2000])

    r = exec_cmd("/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    nat_ok = (r.get("ok") is True and len(state.get("nat", [])) == 1 and
              state["nat"][0].get("outIf") == "ether1")
    r2 = exec_cmd("/ip firewall nat remove 0")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web nat add/remove", nat_ok and r2.get("ok") is True and state.get("nat") == [],
          str(state.get("nat")))

    r = exec_cmd("/ip firewall nat add chain=dstnat action=dst-nat in-interface=ether2 protocol=tcp dst-port=8080 to-addresses=192.168.88.50 to-ports=80")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    nat = state.get("nat", [])
    ok_nat_ext = (r.get("ok") is True and len(nat) == 1 and
                  nat[0].get("inIf") == "ether2" and nat[0].get("proto") == "tcp" and
                  nat[0].get("dstPort") == "8080" and nat[0].get("toAddr") == "192.168.88.50" and
                  nat[0].get("toPort") == "80")
    r2 = exec_cmd("/ip firewall nat remove 0")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web nat extended", ok_nat_ext and r2.get("ok") is True and state.get("nat") == [],
          str(nat)[:1000])

    r = exec_cmd("/ip route add dst-address=198.51.100.0/24 gateway=10.0.2.2 "
                 "interface=ether1 distance=7 check-gateway=ping comment=webroute")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    routes = [x for x in state.get("routes", []) if x.get("dst") == "198.51.100.0/24"]
    idx = routes[0].get("i") if routes else None
    r2 = exec_cmd("/ip route remove %d" % idx) if idx is not None else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    route_ok = (r.get("ok") is True and len(routes) == 1 and
                routes[0].get("gateway") == "10.0.2.2" and
                routes[0].get("iface") == "ether1" and
                routes[0].get("distance") == 7 and
                routes[0].get("checkGateway") == "ping" and
                routes[0].get("comment") == "webroute" and
                routes[0].get("blackhole") is False and
                r2.get("ok") is True and
                all(x.get("dst") != "198.51.100.0/24" for x in state.get("routes", [])))
    check("web route add/remove", route_ok, str(routes)[:1000])

    r = exec_cmd("/ip route add dst-address=203.0.113.0/24 blackhole=yes "
                 "distance=9 comment=webblackhole")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    routes = [x for x in state.get("routes", []) if x.get("dst") == "203.0.113.0/24"]
    idx = routes[0].get("i") if routes else None
    r2 = exec_cmd("/ip route remove %d" % idx) if idx is not None else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    bh_ok = (r.get("ok") is True and len(routes) == 1 and
             routes[0].get("blackhole") is True and
             routes[0].get("distance") == 9 and
             routes[0].get("comment") == "webblackhole" and
             r2.get("ok") is True and
             all(x.get("dst") != "203.0.113.0/24" for x in state.get("routes", [])))
    check("web route blackhole", bh_ok, str(routes)[:1000])

    r = exec_cmd("/ip firewall address-list add list=weblist address=192.0.2.10 comment=web")
    r1 = exec_cmd("/ip firewall filter add chain=input action=accept protocol=tcp src-address-list=weblist")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    alb = state.get("addrLists", [])
    wf = [x for x in state.get("firewall", []) if x.get("srcList") == "weblist"]
    al_idx = next((x.get("i") for x in alb if x.get("list") == "weblist"), None)
    fw_idx = wf[0].get("i") if wf else None
    rm_fw = exec_cmd("/ip firewall filter remove %d" % fw_idx) if fw_idx is not None else {"ok": False}
    rm_al = exec_cmd("/ip firewall address-list remove %d" % al_idx) if al_idx is not None else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    ok_al = (r.get("ok") is True and r1.get("ok") is True and
             any(x.get("list") == "weblist" and x.get("address") == "192.0.2.10" and x.get("comment") == "web" for x in alb) and
             len(wf) == 1 and rm_fw.get("ok") is True and rm_al.get("ok") is True and
             not any(x.get("list") == "weblist" for x in state.get("addrLists", [])) and
             not any(x.get("srcList") == "weblist" for x in state.get("firewall", [])))
    check("web address list and filter list", ok_al, str(alb)[:1000])

    r = exec_cmd("/ip firewall filter add chain=input action=accept protocol=tcp dst-port=22")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    rules = state.get("firewall", [])
    moved = None
    if len(rules) >= 2 and rules[-1].get("action") == "accept":
        moved = exec_cmd("/ip firewall filter move %d destination=0" % rules[-1].get("i"))
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    rules2 = state.get("firewall", [])
    ok_move = (r.get("ok") is True and moved is not None and moved.get("ok") is True and
               len(rules2) >= 2 and rules2[0].get("action") == "accept")
    if rules2 and rules2[0].get("action") == "accept":
        exec_cmd("/ip firewall filter remove 0")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web firewall move", ok_move and
          any(x.get("action") == "drop" for x in state.get("firewall", [])), str(rules2))

    r = exec_cmd("/ip firewall filter add chain=forward action=accept protocol=tcp "
                 "dst-port=443 connection-state=established,related")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    wst = [x for x in state.get("firewall", [])
           if x.get("chain") == "forward" and x.get("dstPort") == "443"]
    rm_st = exec_cmd("/ip firewall filter remove %d" % wst[0].get("i")) if wst else {"ok": False}
    check("web firewall connection-state",
          r.get("ok") is True and len(wst) == 1 and
          wst[0].get("connState") == "established,related" and
          rm_st.get("ok") is True, str(wst))

    r = exec_cmd("/ip firewall filter add chain=input action=accept protocol=icmp")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    accept_rules = [x for x in state.get("firewall", []) if x.get("action") == "accept"]
    moved = exec_cmd("/ip firewall filter move %d destination=0" % accept_rules[-1].get("i")) if accept_rules else {"ok": False}
    ping_r = exec_cmd("/ping address=10.0.2.2 count=1")
    cleanup = exec_cmd("/ip firewall filter remove 0") if accept_rules else {"ok": False}
    check("web ping", r.get("ok") is True and moved.get("ok") is True and
          ping_r.get("ok") is True and "received=1" in (ping_r.get("output") or "") and
          cleanup.get("ok") is True, "%s %s" % (ping_r, cleanup))

    r = exec_cmd("/user add name=webpw group=read password=oldpass1")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    pwuser = [u for u in state.get("users", []) if u.get("name") == "webpw"]
    pwidx = pwuser[0].get("i") if pwuser else None
    r2 = exec_cmd("/user set %d password=newpass2" % pwidx) if pwidx is not None else {"ok": False}
    login_ok = False
    ro_denied = False
    try:
        jar2 = http.cookiejar.CookieJar()
        opener2 = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(jar2),
        )
        form2 = urllib.parse.urlencode({"username": "webpw", "password": "newpass2"}).encode()
        opener2.open(urllib.request.Request(base + "/login", data=form2, method="POST"),
                     timeout=5).read()
        state2 = json.loads(opener2.open(base + "/api/state", timeout=5).read())
        login_ok = state2.get("user") == "webpw"
        ro_cmd = urllib.parse.urlencode({"cmd": "/system identity set name=Hacked"}).encode()
        try:
            opener2.open(urllib.request.Request(base + "/api/exec", data=ro_cmd, method="POST"),
                         timeout=5).read()
        except urllib.error.HTTPError as exc:
            ro_denied = exc.code == 403
    except Exception:
        login_ok = False
    r3 = exec_cmd("/user remove %d" % pwidx) if pwidx is not None else {"ok": False}
    check("web password change", r.get("ok") is True and r2.get("ok") is True and
          login_ok and ro_denied and r3.get("ok") is True,
          "%s %s %s %s" % (r2, login_ok, ro_denied, r3))

    r = exec_cmd("/ip dhcp-server network add address=192.168.91.0/24 gateway=192.168.91.1 dns-server=192.168.91.1 domain=weblan")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    nets = [n for n in state.get("dhcpNetworks", []) if n.get("address") == "192.168.91.0/24"]
    idx = nets[0].get("i") if nets else None
    r2 = exec_cmd("/ip dhcp-server network remove %d" % idx) if idx is not None else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    net_ok = (r.get("ok") is True and len(nets) == 1 and
              nets[0].get("gateway") == "192.168.91.1" and
              nets[0].get("dns") == "192.168.91.1" and
              nets[0].get("domain") == "weblan" and r2.get("ok") is True and
              all(n.get("address") != "192.168.91.0/24" for n in state.get("dhcpNetworks", [])))
    check("web dhcp network add/remove", net_ok, str(nets))

    r = exec_cmd("/ip pool add name=webpool ranges=192.168.90.10-192.168.90.20")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    pools = [p for p in state.get("pools", []) if p.get("name") == "webpool"]
    idx = pools[0].get("i") if pools else None
    r2 = exec_cmd("/ip pool remove %d" % idx) if idx is not None else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    pool_ok = (r.get("ok") is True and len(pools) == 1 and
               pools[0].get("ranges") == "192.168.90.10-192.168.90.20" and
               r2.get("ok") is True and
               all(p.get("name") != "webpool" for p in state.get("pools", [])))
    check("web pool add/remove", pool_ok, str(pools))

    r = exec_cmd("/ip dns static add name=web.lan address=192.168.90.1 ttl=120")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    static = [d for d in state.get("dnsStatic", []) if d.get("name") == "web.lan"]
    idx = static[0].get("i") if static else None
    r2 = exec_cmd("/ip dns static remove %d" % idx) if idx is not None else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    static_ok = (r.get("ok") is True and len(static) == 1 and
                 static[0].get("address") == "192.168.90.1" and
                 static[0].get("ttl") == 120 and r2.get("ok") is True and
                 all(d.get("name") != "web.lan" for d in state.get("dnsStatic", [])))
    check("web dns static add/remove", static_ok, str(static))

    r = exec_cmd('/ip dns static add name=web6.lan type=AAAA address=2001:db8::90 ttl=120')
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    static = [d for d in state.get("dnsStatic", []) if d.get("name") == "web6.lan"]
    idx = static[0].get("i") if static else None
    r2 = exec_cmd("/ip dns static remove %d" % idx) if idx is not None else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    static_ok = (r.get("ok") is True and len(static) == 1 and
                 static[0].get("type") == "AAAA" and
                 static[0].get("address") == "2001:db8::90" and
                 r2.get("ok") is True and
                 all(d.get("name") != "web6.lan" for d in state.get("dnsStatic", [])))
    check("web dns static add/remove AAAA", static_ok, str(static))

    r1 = exec_cmd("/ip dhcp-server option add name=webopt code=66 value=tftp.lan comment=webpxe")
    r2 = exec_cmd("/ip dhcp-server option sets add name=webset options=webopt comment=webpxe")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    dopts = [o for o in state.get("dhcpOptions", []) if o.get("name") == "webopt"]
    dsets = [s for s in state.get("dhcpOptionSets", []) if s.get("name") == "webset"]
    oi = dopts[0].get("i") if dopts else None
    si = dsets[0].get("i") if dsets else None
    r3 = exec_cmd("/ip dhcp-server option sets remove %d" % si) if si is not None else {"ok": False}
    r4 = exec_cmd("/ip dhcp-server option remove %d" % oi) if oi is not None else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web dhcp option and option set add/remove",
          r1.get("ok") is True and r2.get("ok") is True and len(dopts) == 1 and
          dopts[0].get("code") == 66 and dopts[0].get("value") == "tftp.lan" and
          len(dsets) == 1 and dsets[0].get("options") == "webopt" and
          r3.get("ok") is True and r4.get("ok") is True and
          all(o.get("name") != "webopt" for o in state.get("dhcpOptions", [])) and
          all(s.get("name") != "webset" for s in state.get("dhcpOptionSets", [])),
          "%s %s %s %s / %s / %s" % (r1, r2, r3, r4, dopts, dsets))

    r1 = exec_cmd("/ip dhcp-relay add name=webrelay interface=ether2 dhcp-server=192.0.2.2 local-address=192.0.2.1 comment=web")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    rels = [x for x in state.get("dhcpRelays", []) if x.get("name") == "webrelay"]
    ri = rels[0].get("i") if rels else None
    rel_fields = (len(rels) == 1 and rels[0].get("interface") == "ether2" and
                  rels[0].get("dhcpServer") == "192.0.2.2" and
                  rels[0].get("localAddress") == "192.0.2.1" and
                  rels[0].get("disabled") is False)
    r2 = exec_cmd("/ip dhcp-relay disable %d" % ri) if ri is not None else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    rels2 = [x for x in state.get("dhcpRelays", []) if x.get("name") == "webrelay"]
    dis_ok = len(rels2) == 1 and rels2[0].get("disabled") is True
    r3 = exec_cmd("/ip dhcp-relay remove %d" % ri) if ri is not None else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web dhcp relay add/disable/remove",
          r1.get("ok") is True and r2.get("ok") is True and r3.get("ok") is True and
          rel_fields and dis_ok and
          all(x.get("name") != "webrelay" for x in state.get("dhcpRelays", [])),
          "%s %s %s / %s / %s" % (r1, r2, r3, rels, rels2))

    r1 = exec_cmd("/ipv6 address add address=2001:db8:88::1/64 interface=ether1 comment=web6")
    r2 = exec_cmd("/ipv6 route add dst-address=2001:db8:88:1::/64 gateway=2001:db8:88::2 distance=7 comment=web6rt")
    r3 = exec_cmd("/ipv6 firewall filter add chain=forward action=drop protocol=tcp dst-port=23 src-address=2001:db8:dead::/48 comment=web6fw")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    v6a = [a for a in state.get("ipv6Addrs", []) if a.get("address") == "2001:db8:88::1/64"]
    v6r = [x for x in state.get("ipv6Routes", []) if x.get("dst") == "2001:db8:88:1::/64"]
    v6f = [x for x in state.get("ipv6Filters", []) if x.get("comment") == "web6fw"]
    check("web ipv6 add (address, route, filter)",
          r1.get("ok") is True and r2.get("ok") is True and r3.get("ok") is True and
          len(v6a) == 1 and v6a[0].get("iface") == "ether1" and v6a[0].get("comment") == "web6" and
          len(v6r) == 1 and v6r[0].get("gateway") == "2001:db8:88::2" and v6r[0].get("active") is True and
          len(v6f) == 1 and v6f[0].get("action") == "drop" and v6f[0].get("dstPort") == "23" and
          v6f[0].get("src") == "2001:db8:dead::/48",
          "%s %s %s / %s / %s / %s" % (r1, r2, r3, v6a, v6r, v6f))
    export6 = opener.open(base + "/api/export", timeout=5).read().decode("utf-8", "replace")
    check("web export ipv6",
          '/ipv6 address add address="2001:db8:88::1/64" interface="ether1" comment="web6"' in export6 and
          '/ipv6 route add dst-address="2001:db8:88:1::/64" gateway="2001:db8:88::2" distance=7 comment="web6rt"' in export6 and
          '/ipv6 firewall filter add chain="forward" action="drop"' in export6 and
          'src-address="2001:db8:dead::/48"' in export6, export6)
    r1 = exec_cmd("/ipv6 address remove %d" % v6a[0].get("i")) if v6a else {"ok": False}
    r2 = exec_cmd("/ipv6 route remove %d" % v6r[0].get("i")) if v6r else {"ok": False}
    r3 = exec_cmd("/ipv6 firewall filter remove %d" % v6f[0].get("i")) if v6f else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web ipv6 remove",
          r1.get("ok") is True and r2.get("ok") is True and r3.get("ok") is True and
          all(a.get("address") != "2001:db8:88::1/64" for a in state.get("ipv6Addrs", [])) and
          all(x.get("dst") != "2001:db8:88:1::/64" for x in state.get("ipv6Routes", [])) and
          all(x.get("comment") != "web6fw" for x in state.get("ipv6Filters", [])),
          "%s %s %s" % (r1, r2, r3))

    # IPv6 phase 2: ND (RA), DHCPv6 client and NAT66 through the web API.
    r1 = exec_cmd("/ipv6 nd add interface=ether1 prefix=2001:db8:88::/64 "
                  "ra-interval=300 ra-preference=high comment=web6nd")
    r2 = exec_cmd("/ipv6 dhcp-client add interface=ether1 request=address,prefix "
                  "prefix-interface=ether1 comment=web6dhcp")
    r3 = exec_cmd("/ipv6 firewall nat add chain=srcnat action=masquerade "
                  "out-interface=ether1 comment=web6nat")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    v6nd = [n for n in state.get("ipv6Nd", []) if n.get("comment") == "web6nd"]
    v6dc = [c for c in state.get("ipv6DhcpClients", []) if c.get("comment") == "web6dhcp"]
    v6nat = [n for n in state.get("ipv6Nats", []) if n.get("comment") == "web6nat"]
    check("web ipv6 phase2 add (nd, dhcp-client, nat66)",
          r1.get("ok") is True and r2.get("ok") is True and r3.get("ok") is True and
          len(v6nd) == 1 and v6nd[0].get("iface") == "ether1" and
          v6nd[0].get("prefix") == "2001:db8:88::/64" and v6nd[0].get("raInterval") == 300 and
          v6nd[0].get("preference") == "high" and
          len(v6dc) == 1 and v6dc[0].get("interface") == "ether1" and
          v6dc[0].get("prefixIface") == "ether1" and v6dc[0].get("request") == "address,prefix" and
          len(v6nat) == 1 and v6nat[0].get("chain") == "srcnat" and
          v6nat[0].get("action") == "masquerade" and v6nat[0].get("outIf") == "ether1",
          "%s %s %s / %s / %s / %s" % (r1, r2, r3, v6nd, v6dc, v6nat))
    export6 = opener.open(base + "/api/export", timeout=5).read().decode("utf-8", "replace")
    check("web export ipv6 phase2",
          '/ipv6 nd add interface="ether1" prefix="2001:db8:88::/64"' in export6 and
          'ra-interval=300' in export6 and 'ra-preference=high' in export6 and
          '/ipv6 dhcp-client add interface="ether1" prefix-interface="ether1"' in export6 and
          '/ipv6 firewall nat add chain="srcnat" action="masquerade" out-interface="ether1"' in export6,
          export6)
    r1 = exec_cmd("/ipv6 nd remove %d" % v6nd[0].get("i")) if v6nd else {"ok": False}
    r2 = exec_cmd("/ipv6 dhcp-client remove %d" % v6dc[0].get("i")) if v6dc else {"ok": False}
    r3 = exec_cmd("/ipv6 firewall nat remove %d" % v6nat[0].get("i")) if v6nat else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web ipv6 phase2 remove",
          r1.get("ok") is True and r2.get("ok") is True and r3.get("ok") is True and
          all(n.get("comment") != "web6nd" for n in state.get("ipv6Nd", [])) and
          all(c.get("comment") != "web6dhcp" for c in state.get("ipv6DhcpClients", [])) and
          all(n.get("comment") != "web6nat" for n in state.get("ipv6Nats", [])),
          "%s %s %s" % (r1, r2, r3))

    # IPv6 phase 3: ND DNS (RDNSS/DNSSL) and DHCPv6 server through the web API.
    r1 = exec_cmd("/ipv6 nd add interface=ether1 prefix=2001:db8:89::/64 "
                  "ra-interval=300 dns-server=2001:db8:89::53 dns-domain=lan.example "
                  "comment=web6nddns")
    r2 = exec_cmd("/ipv6 dhcp-server add interface=ether1 prefix=2001:db8:8a::/64 "
                  "range=::100-::1ff dns-server=2001:db8:8a::53 lease-time=600 "
                  "preferred-lifetime=300 rapid-commit=yes comment=web6srv")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    nd_dns = [n for n in state.get("ipv6Nd", []) if n.get("comment") == "web6nddns"]
    srv6 = [s for s in state.get("ipv6DhcpServers", []) if s.get("comment") == "web6srv"]
    check("web ipv6 nd dns and dhcp-server add",
          r1.get("ok") is True and r2.get("ok") is True and len(nd_dns) == 1 and
          nd_dns[0].get("dns") == "2001:db8:89::53" and
          nd_dns[0].get("dnsDomain") == "lan.example" and
          len(srv6) == 1 and srv6[0].get("interface") == "ether1" and
          srv6[0].get("prefix") == "2001:db8:8a::/64" and
          srv6[0].get("range") == "::100-::1ff" and
          srv6[0].get("dns") == "2001:db8:8a::53" and
          srv6[0].get("leaseTime") == 600 and srv6[0].get("preferredLifetime") == 300 and
          srv6[0].get("rapidCommit") is True and srv6[0].get("stateless") is False and
          srv6[0].get("leases") == 0,
          "%s %s / %s / %s" % (r1, r2, nd_dns, srv6))
    export6b = opener.open(base + "/api/export", timeout=5).read().decode("utf-8", "replace")
    check("web export ipv6 nd dns and dhcp-server",
          'dns-server="2001:db8:89::53"' in export6b and
          'dns-domain="lan.example"' in export6b and
          '/ipv6 dhcp-server add interface="ether1" prefix="2001:db8:8a::/64"' in export6b and
          'range="::100-::1ff"' in export6b and 'rapid-commit=yes' in export6b,
          export6b)
    r1 = exec_cmd("/ipv6 nd remove %d" % nd_dns[0].get("i")) if nd_dns else {"ok": False}
    r2 = exec_cmd("/ipv6 dhcp-server remove %d" % srv6[0].get("i")) if srv6 else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web ipv6 nd dns and dhcp-server remove",
          r1.get("ok") is True and r2.get("ok") is True and
          all(n.get("comment") != "web6nddns" for n in state.get("ipv6Nd", [])) and
          all(s.get("comment") != "web6srv" for s in state.get("ipv6DhcpServers", [])),
          "%s %s" % (r1, r2))

    r = exec_cmd("/system ntp client set enabled=yes servers=192.0.2.1")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    ntp = state.get("ntp", {})
    r2 = exec_cmd("/system ntp client set enabled=no servers=")
    check("web ntp set", r.get("ok") is True and r2.get("ok") is True and
          ntp.get("enabled") is True and ntp.get("servers") == ["192.0.2.1"], str(ntp))

    # v0.26.0: static PTR/SRV records, allow-remote-requests, IPv6 DNS
    # upstreams and /system ntp server through the web API.
    r = exec_cmd("/ip dns static add name=1.88.168.192.in-addr.arpa type=PTR address=router.lan ttl=90")
    r2 = exec_cmd('/ip dns static add name=_http._tcp.lan type=SRV address="10 20 8080 web.lan" ttl=90')
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    ptr = [d for d in state.get("dnsStatic", []) if d.get("name") == "1.88.168.192.in-addr.arpa"]
    srv = [d for d in state.get("dnsStatic", []) if d.get("name") == "_http._tcp.lan"]
    exp26 = opener.open(base + "/api/export", timeout=5).read().decode("utf-8", "replace")
    check("web dns static PTR/SRV add",
          r.get("ok") is True and r2.get("ok") is True and
          len(ptr) == 1 and ptr[0].get("type") == "PTR" and ptr[0].get("address") == "router.lan" and
          len(srv) == 1 and srv[0].get("type") == "SRV" and
          srv[0].get("address") == "10 20 8080 web.lan" and
          'type=PTR' in exp26 and 'type=SRV' in exp26,
          "%s %s / %s / %s" % (r, r2, ptr, srv))
    rem_results = []
    for idx in sorted([x.get("i") for x in (ptr + srv) if isinstance(x.get("i"), int)],
                      reverse=True):
        rem_results.append(exec_cmd("/ip dns static remove %d" % idx))
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web dns static PTR/SRV remove",
          len(rem_results) == 2 and all(r.get("ok") is True for r in rem_results) and
          all(d.get("name") not in ("1.88.168.192.in-addr.arpa", "_http._tcp.lan")
              for d in state.get("dnsStatic", [])),
          str(rem_results))

    r = exec_cmd("/ip dns set allow-remote-requests=no servers=2001:db8::53,192.0.2.53")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    dns = state.get("dns", {})
    r2 = exec_cmd("/ip dns set allow-remote-requests=yes servers=")
    check("web dns allow-remote-requests and IPv6 servers",
          r.get("ok") is True and r2.get("ok") is True and
          dns.get("allowRemote") is False and
          dns.get("servers") == ["2001:db8::53", "192.0.2.53"], str(dns))

    r = exec_cmd("/system ntp server set enabled=yes")
    time.sleep(0.9)
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    ntp = state.get("ntp", {})
    exp26 = opener.open(base + "/api/export", timeout=5).read().decode("utf-8", "replace")
    r2 = exec_cmd("/system ntp server set enabled=no")
    time.sleep(0.6)
    state2 = json.loads(opener.open(base + "/api/state", timeout=5).read())
    ntp2 = state2.get("ntp", {})
    check("web ntp server set",
          r.get("ok") is True and r2.get("ok") is True and
          ntp.get("serverEnabled") is True and ntp.get("serverActive") is True and
          isinstance(ntp.get("serverRequests"), int) and
          "/system ntp server set enabled=yes" in exp26 and
          ntp2.get("serverEnabled") is False and ntp2.get("serverActive") is False,
          "%s %s / %s / %s" % (r, r2, ntp, ntp2))

    r = exec_cmd("/user add name=webuser group=read password=webpass123")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    found = [u for u in state.get("users", []) if u.get("name") == "webuser"]
    raw = json.dumps(state)
    idx = found[0].get("i") if found else None
    r2 = exec_cmd("/user remove %d" % idx) if idx is not None else {"ok": False}
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    user_ok = (r.get("ok") is True and len(found) == 1 and found[0].get("group") == "read" and
               not any(k in found[0] for k in ("hash", "salt", "password")) and
               "webpass123" not in raw and r2.get("ok") is True and
               all(u.get("name") != "webuser" for u in state.get("users", [])))
    check("web user add/remove", user_ok, str(found))

    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    vidx = next((i.get("i") for i in state.get("interfaces", []) if i.get("type") == "vlan"), None)
    r1 = exec_cmd("/interface disable %d" % vidx) if vidx is not None else {"ok": False}
    st1 = json.loads(opener.open(base + "/api/state", timeout=5).read())
    d1 = any(i.get("i") == vidx and i.get("disabled") for i in st1.get("interfaces", []))
    r2 = exec_cmd("/interface enable %d" % vidx) if vidx is not None else {"ok": False}
    st2 = json.loads(opener.open(base + "/api/state", timeout=5).read())
    d2 = any(i.get("i") == vidx and not i.get("disabled") for i in st2.get("interfaces", []))
    check("web toggle", r1.get("ok") is True and r2.get("ok") is True and d1 and d2,
          "%s %s" % (r1, r2))

    export = opener.open(base + "/api/export", timeout=5).read().decode("utf-8", "replace")
    export_ok = ("WebFigTest" in export and "/ip pool add name=\"lanpool\"" in export and
                 "/ip dns static add name=\"router.lan\" address=\"192.168.88.1\"" in export)
    check("web export", "/system identity" in export and export_ok, export)

    reset = urllib.parse.urlencode({"cmd": "/system identity set name=RouterWR"}).encode()
    req = urllib.request.Request(base + "/api/exec", data=reset, method="POST")
    result = json.loads(opener.open(req, timeout=5).read())
    check("web identity reset", result.get("ok") is True, str(result))

    opener.open(base + "/logout", timeout=5).read()
    try:
        opener.open(base + "/api/state", timeout=5).read()
        logged_out = False
    except urllib.error.HTTPError as exc:
        logged_out = exc.code == 401
    check("web logout", logged_out, "API state still reachable")

    bad_form = urllib.parse.urlencode({"username": "admin", "password": "wrong-password"}).encode()
    for _ in range(5):
        try:
            opener.open(urllib.request.Request(base + "/login", data=bad_form, method="POST"),
                        timeout=5).read()
        except urllib.error.HTTPError:
            pass
    throttled = False
    try:
        opener.open(urllib.request.Request(base + "/login", data=form, method="POST"),
                    timeout=5).read()
    except urllib.error.HTTPError as exc:
        throttled = exc.code == 429
    check("web login throttled after failures", throttled, "login not rate limited")


def run_network_tests(mode):
    net = os.path.join(HERE, "qemu-net-demo.py")
    env = dict(os.environ)
    env["NET_TAP"] = "1" if mode == "tap" else "0"
    env["NET_REQUIRE_TAP"] = "1" if mode == "tap" else "0"
    env["NET_LOG"] = os.path.join(ROOT, "out", "qemu-net-demo-%s.log" % mode)
    env["PYTHONUNBUFFERED"] = "1"
    if mode == "tap":
        print("--- network test: TAP bridge, real ARP ---")
    else:
        print("--- network test: socket fallback, no TAP ---")
    sys.stdout.flush()
    proc = subprocess.Popen(
        [sys.executable, net], env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )
    count = 0
    for line in proc.stdout:
        sys.stdout.write(line)
        if line.startswith("PASS"):
            count += 1
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError("network test %s failed with exit code %d" % (mode, rc))
    return count


def run_multiwan_test():
    script = os.path.join(HERE, "qemu-multiwan-demo.py")
    env = dict(os.environ)
    env["MULTIWAN_LOG"] = os.path.join(ROOT, "out", "qemu-multiwan-demo.log")
    env["PYTHONUNBUFFERED"] = "1"
    print("--- multi-WAN failover test: two TAP uplinks ---")
    sys.stdout.flush()
    proc = subprocess.Popen(
        [sys.executable, script], env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )
    count = 0
    for line in proc.stdout:
        sys.stdout.write(line)
        if line.startswith("PASS"):
            count += 1
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError("multi-WAN test failed with exit code %d" % rc)
    return count


def main():
    version = router_version()
    newer = next_version(version)
    fixture_binary = b"RouterWR test binary " + newer.encode() + b"\n"
    srv = ReleaseServer(("0.0.0.0", 0), ReleaseHandler)
    feed_port = srv.server_address[1]
    feed_base = "http://10.0.2.2:%d" % feed_port
    serve_release(newer, fixture_binary, feed_base)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    web_port = free_port()
    snmp_port = free_port()
    s = Serial(web_port, "rw.update_url=%s/latest.json" % feed_base,
               snmp_port=snmp_port)
    try:
        s.read_until(LOGIN, timeout=60)
        s.send("\r")
        empty_out = s.read_until(LOGIN, timeout=10).decode("latin-1", "replace")
        check("serial empty login is rejected, not treated as admin",
              "Login failed" in empty_out and "Password:" not in empty_out, empty_out)
        s.login_after_prompt("")
        pass_msg("login admin with empty password")

        out = s.command("/system resource print")
        check("resource board", "board-name: MIPS Malta" in out, out)
        check("resource version", "version: %s" % version in out, out)
        check("resource license state",
              "license: missing" in out and "license-level: -" in out and
              re.search(r"software-id: [0-9a-f]{16}", out), out)

        out = s.command("/interface print")
        check("interface ether1", "ether1" in out, out)
        check("interface ether2", "ether2" in out, out)

        s.command("/ip address add address=10.0.2.15/24 interface=ether1")
        out = s.command("/ip address print")
        check("ip address", "10.0.2.15/24" in out, out)

        s.command("/ip route add dst-address=0.0.0.0/0 gateway=10.0.2.2")
        out = s.command("/ip route print")
        check("default route", "0.0.0.0/0" in out and "10.0.2.2" in out, out)

        s.command("/ip route add dst-address=198.51.100.0/24 gateway=10.0.2.2 "
                  "interface=ether1 distance=5 check-gateway=ping comment=testroute")
        out = ""
        line = ""
        for _ in range(12):
            time.sleep(0.5)
            out = s.command("/ip route print detail")
            line = next((l for l in out.splitlines()
                         if 'dst-address="198.51.100.0/24"' in l), "")
            if all(x in line for x in ('active=yes', 'reachable=yes')):
                break
        check("route extended detail",
              all(x in line for x in ('gateway="10.0.2.2"', 'distance=5',
                                      'check-gateway="ping"', 'interface="ether1"',
                                      'comment="testroute"', 'active=yes',
                                      'reachable=yes')), out)
        out = s.command("/ip route print where comment~testroute")
        check("route print where comment",
              "198.51.100.0/24" in out and "testroute" in out, out)
        out = s.command("/export")
        check("export route extended",
              '/ip route add dst-address="198.51.100.0/24" gateway="10.0.2.2" '
              'interface="ether1" distance=5 check-gateway=ping comment="testroute"' in out, out)
        s.command("/ip route disable 1")
        out = s.command("/ip route print detail")
        line = next((l for l in out.splitlines()
                     if 'dst-address="198.51.100.0/24"' in l), "")
        check("route disable",
              'disabled=yes' in line and 'active=no' in line, out)
        s.command("/ip route enable 1")
        out = ""
        line = ""
        for _ in range(12):
            time.sleep(0.5)
            out = s.command("/ip route print detail")
            line = next((l for l in out.splitlines()
                         if 'dst-address="198.51.100.0/24"' in l), "")
            if all(x in line for x in ('disabled=no', 'active=yes', 'reachable=yes')):
                break
        check("route enable",
              all(x in line for x in ('disabled=no', 'active=yes', 'reachable=yes')), out)
        s.command("/ip route remove 1")
        out = s.command("/ip route print")
        check("route remove", "198.51.100.0/24" not in out, out)

        s.command("/ip route add dst-address=203.0.113.0/24 blackhole=yes "
                  "distance=10 comment=blackhole")
        out = s.command("/ip route print detail")
        line = next((l for l in out.splitlines()
                     if 'dst-address="203.0.113.0/24"' in l), "")
        check("route blackhole",
              all(x in line for x in ('blackhole=yes', 'distance=10',
                                      'comment="blackhole"', 'active=yes')), out)
        out = s.command("/export")
        check("export route blackhole",
              '/ip route add dst-address="203.0.113.0/24" blackhole=yes '
              'distance=10 comment="blackhole"' in out, out)
        s.command("/ip route remove 1")
        out = s.command("/ip route print")
        check("route blackhole remove", "203.0.113.0/24" not in out, out)

        bad_ok = True
        bad_detail = ""
        for bad in (
            "/ip route add dst-address=not-a-prefix gateway=10.0.2.2",
            "/ip route add dst-address=198.51.100.0/24 gateway=10.0.2.2 distance=300",
            "/ip route add dst-address=198.51.100.0/24 gateway=10.0.2.2 distance=0",
            "/ip route add dst-address=198.51.100.0/24 gateway=noif",
            "/ip route add dst-address=198.51.100.0/24 gateway=10.0.2.2 interface=noif",
            "/ip route add dst-address=198.51.100.0/24 gateway=10.0.2.2 check-gateway=bad",
            "/ip route add dst-address=198.51.100.0/24 gateway=ether1 check-gateway=ping",
            "/ip route add dst-address=198.51.100.0/24 gateway=ether1 interface=ether1",
            "/ip route add dst-address=198.51.100.0/24 blackhole=yes gateway=10.0.2.2",
            "/ip route add dst-address=198.51.100.0/24 blackhole=yes interface=ether1",
            "/ip route add dst-address=198.51.100.0/24 blackhole=yes check-gateway=ping",
        ):
            text = s.command_expect_fail(bad)
            if "failure:" not in text:
                bad_ok = False
                bad_detail = bad + " -> " + text
                break
        check("route validation rejects bad values", bad_ok, bad_detail)

        out = s.command("/ping address=10.0.2.2 count=2", timeout=25)
        check("ping gateway", "received=2" in out, out)

        # --- licensing ---------------------------------------------------
        out = s.command("/system license print")
        m = re.search(r"software-id: ([0-9a-f]{16})", out)
        check("license print missing",
              "status: missing" in out and "licensed-hardware: -" in out, out)
        check("unlicensed router starts 24h trial",
              "access: trial" in out and "effective-level: pro" in out and
              "trial-remaining:" in out and "dhcp-server" in out, out)
        hwid = m.group(1) if m else ""

        L = load_license_tool()
        key = L.load_key(TEST_KEY)
        wrong = L.make_license(key, "RW-QEMU-WRONG", "Other Board",
                               "ffffffffffffffff", "pro", None, 1700000000, 0)
        txt = s.command_expect_fail("/system license import key=" + wrong)
        check("license wrong hardware rejected",
              "failure:" in txt and "hardware" in txt, txt)
        expired = L.make_license(key, "RW-QEMU-OLD", "Expired", hwid, "basic",
                                 None, 1700000000, 1700000100)
        txt = s.command_expect_fail("/system license import key=" + expired)
        check("license expired rejected", "failure:" in txt and "expired" in txt, txt)
        valid = L.make_license(key, "RW-QEMU-0001", "QEMU Board", hwid, "pro",
                               None, 1700000000, 0)
        tampered = valid[:-4] + ("BBBB" if valid.endswith("AAAA") else "AAAA")
        txt = s.command_expect_fail("/system license import key=" + tampered)
        check("license tampered rejected",
              "failure:" in txt and "signature" in txt, txt)
        txt = s.command_expect_fail("/system license import key=RW1.bad.key")
        check("license malformed rejected",
              "failure:" in txt and ("format" in txt or "encoding" in txt), txt)
        out = s.command("/system license print")
        check("license still missing after rejects", "status: missing" in out, out)

        out = s.command("/system license import key=" + valid)
        check("license import",
              "imported license: id=RW-QEMU-0001" in out and "level=pro" in out and
              "dhcp-server" in out and "multiwan" in out, out)
        out = s.command("/system license print")
        check("license valid",
              all(x in out for x in ("status: valid", "license-id: RW-QEMU-0001",
                                     "holder: QEMU Board", "level: pro",
                                     "access: licensed", "effective-level: pro",
                                     "features: dhcp-server,dns-server,firewall,nat,bridge,vlan,multiwan",
                                     "licensed-hardware: " + hwid,
                                     "software-id: " + hwid, "expires: never")), out)
        out = s.command("/system license print detail")
        check("license print detail", "key: " + valid in out, out)
        out = s.command("/system resource print")
        check("resource license valid",
              "license: valid" in out and "license-level: pro" in out, out)
        out = s.command("/export")
        check("license not exported with config", valid not in out, out)

        # --- package update ----------------------------------------------
        out = s.command("/system package update print")
        check("update print initial",
              "installed-version: %s" % version in out and
              "status: not checked" in out and "upgradable: no" in out and
              "staged-update: no" in out, out)
        out = s.command("/system package update check-for-updates", timeout=45)
        check("update check",
              "latest-version: %s" % newer in out and
              "status: new version available" in out and "upgradable: yes" in out, out)
        out = s.command("/system package update print detail")
        check("update detail",
              ("download-url: %s/download/routerwr-mips.rw" % feed_base) in out and
              ("sha256-url: %s/download/SHA256SUMS" % feed_base) in out and
              ("signature-url: %s/download/SHA256SUMS.sig" % feed_base) in out and
              "signed-manifest: yes" in out and
              "updates: free" in out and
              ("What's new in %s" % newer) in out, out)

        s.command("/system license remove")
        out = s.command("/system license print")
        check("license removed", "status: missing" in out, out)
        out = s.command("/system package update install", timeout=60)
        check("update installs without a license (free updates)",
              "staged-update: yes" in out and
              "staged-version: %s" % newer in out, out)
        s.command("/system license import key=" + valid)
        out = s.command("/system package update install", timeout=60)
        check("update install with license",
              "staged-update: yes" in out and
              "staged-version: %s" % newer in out, out)
        digest = hashlib.sha256(make_package(fixture_binary, newer)).hexdigest()
        out = s.command("/system package update print detail")
        check("update staged details",
              "staged-status: installed" in out and
              ("staged-sha256: " + digest) in out and
              ("staged-file:" in out and ".rw" in out), out)

        serve_release(newer, fixture_binary, feed_base,
                      sums_override="%s  routerwr-mips.rw\n" % ("0" * 64))
        txt = s.command_expect_fail("/system package update install", timeout=60)
        check("update checksum mismatch rejected",
              "failure:" in txt and "checksum mismatch" in txt, txt)

        bad_pkg = make_package(fixture_binary, newer, payload_sha="0" * 64)
        serve_release(newer, fixture_binary, feed_base, pkg_override=bad_pkg)
        txt = s.command_expect_fail("/system package update install", timeout=60)
        check("update package payload hash mismatch rejected",
              "invalid update package routerwr-mips.rw" in txt and
              "payload SHA-256 mismatch" in txt, txt)
        bad_pkg = make_package(fixture_binary, newer, asset="routerwr-other.rw")
        serve_release(newer, fixture_binary, feed_base, pkg_override=bad_pkg)
        txt = s.command_expect_fail("/system package update install", timeout=60)
        check("update package identity mismatch rejected",
              "invalid update package routerwr-mips.rw" in txt and
              "does not match the release" in txt, txt)
        bad_pkg = make_package(fixture_binary, newer, asset="routerwr-mips")
        serve_release(newer, fixture_binary, feed_base, pkg_override=bad_pkg)
        txt = s.command_expect_fail("/system package update install", timeout=60)
        check("update package non-.rw asset field rejected",
              "invalid update package routerwr-mips.rw" in txt and
              "invalid .rw package" in txt, txt)
        serve_release(newer, fixture_binary, feed_base)

        serve_release(version, fixture_binary, feed_base)
        out = s.command("/system package update check-for-updates", timeout=45)
        check("update check up to date",
              "latest-version: %s" % version in out and
              "status: up to date" in out and "upgradable: no" in out, out)

        ReleaseHandler.payloads = {}
        txt = s.command_expect_fail("/system package update check-for-updates",
                                    timeout=45)
        check("update feed failure reported",
              "failure:" in txt and "download failed" in txt, txt)

        serve_release(newer, fixture_binary, feed_base)
        out = s.command("/system package update check-for-updates", timeout=45)
        check("update check recovered",
              "latest-version: %s" % newer in out and "upgradable: yes" in out, out)

        # --- signed manifest and unsigned release -------------------------
        serve_release(newer, fixture_binary, feed_base, signed=False)
        txt = s.command_expect_fail("/system package update install", timeout=60)
        check("unsigned release rejected in qemu",
              "failure:" in txt and "not signed" in txt, txt)
        serve_release(newer, fixture_binary, feed_base, update_key=key)
        txt = s.command_expect_fail("/system package update install", timeout=60)
        check("wrongly signed release rejected in qemu",
              "failure:" in txt and "signature is invalid" in txt, txt)
        serve_release(newer, fixture_binary, feed_base)

        s.command("/ip firewall filter add chain=input action=drop protocol=icmp")
        out = s.command("/ping address=10.0.2.2 count=1", timeout=20)
        check("firewall drop blocks ping", "received=0" in out, out)
        s.command("/ip firewall filter remove 0")
        out = s.command("/ping address=10.0.2.2 count=1", timeout=20)
        check("firewall remove restores ping", "received=1" in out, out)

        # connection-state= is applied with iptables -m state. A ping started
        # by the router leaves via OUTPUT as NEW and its echo-reply enters
        # INPUT as ESTABLISHED: dropping only "new" in input must not break
        # it, while dropping "established" in input must.
        s.command("/ip firewall filter add chain=input action=drop protocol=icmp connection-state=new")
        out = s.command("/ip firewall filter print detail")
        check("firewall connection-state detail", 'connection-state="new"' in out, out)
        out = s.command("/ping address=10.0.2.2 count=1", timeout=20)
        check("firewall connection-state new does not drop established reply",
              "received=1" in out, out)
        out = s.command("/log print")
        check("firewall state match accepted by backend",
              "backend rejected" not in out, out)
        out = s.command("/ip firewall filter print")
        idx = next((l.split()[0] for l in out.splitlines()
                    if "drop" in l and "icmp" in l and l.split()[0].isdigit()), None)
        check("firewall connection-state rule index", idx is not None, out)
        s.command("/ip firewall filter set %s connection-state=established" % idx)
        out = s.command("/ping address=10.0.2.2 count=1", timeout=20)
        check("firewall connection-state established blocks ping reply",
              "received=0" in out, out)
        s.command("/ip firewall filter remove %s" % idx)
        out = s.command("/ping address=10.0.2.2 count=1", timeout=20)
        check("firewall connection-state remove restores ping", "received=1" in out, out)

        s.command("/ip firewall address-list add list=gwlist address=10.0.2.2 comment=gateway")
        out = s.command("/ip firewall address-list print")
        check("address list entry", "gwlist" in out and "10.0.2.2" in out and "gateway" in out, out)
        s.command("/ip firewall filter add chain=input action=drop protocol=icmp src-address-list=gwlist")
        out = s.command("/ping address=10.0.2.2 count=1", timeout=20)
        check("address list blocks ping", "received=0" in out, out)
        s.command("/ip firewall address-list disable 0")
        out = s.command("/ping address=10.0.2.2 count=1", timeout=20)
        check("address list disable restores ping", "received=1" in out, out)
        s.command("/ip firewall address-list enable 0")
        out = s.command("/ping address=10.0.2.2 count=1", timeout=20)
        check("address list enable blocks ping", "received=0" in out, out)
        s.command("/ip firewall filter remove 0")
        s.command("/ip firewall address-list remove 0")
        out = s.command("/ip firewall address-list print")
        check("address list remove", "gwlist" not in out, out)
        s.command("/ip firewall address-list add list=wanlist address=192.0.2.0/24")

        s.command("/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1 src-address=10.0.2.0/24")
        s.command("/ip firewall nat add chain=dstnat action=dst-nat in-interface=ether1 protocol=tcp dst-port=8080 to-addresses=192.168.88.50 to-ports=80 comment=web")
        out = s.command("/ip firewall nat print")
        check("nat rules", "masquerade" in out and "dst-nat" in out and "8080" in out and
              "to-ports" not in out and "80" in out and "ether1" in out and "tcp" in out, out)
        out = s.command("/ip firewall nat print detail")
        check("nat detail", 'to-ports="80"' in out and 'protocol="tcp"' in out and
              'dst-port="8080"' in out, out)
        s.command("/ip firewall nat move 1 destination=0")
        out = s.command("/ip firewall nat print")
        nlines = [l for l in out.splitlines() if "dst-nat" in l or "masquerade" in l]
        check("nat move", len(nlines) >= 2 and "dst-nat" in nlines[0] and "masquerade" in nlines[1], out)
        out = s.command("/export")
        check("export nat", '/ip firewall nat add chain="srcnat" action="masquerade"' in out and
              'to-ports="80"' in out and 'dst-port="8080"' in out and
              'in-interface="ether1"' in out, out)
        s.command("/ip firewall nat remove 1")
        s.command("/ip firewall nat remove 0")
        out = s.command("/ip firewall nat print")
        check("nat remove", "masquerade" not in out and "dst-nat" not in out, out)

        s.command("/interface bridge add name=br1")
        s.command("/interface bridge port add bridge=br1 interface=ether2")
        out = s.command("/interface bridge print")
        check("bridge br1", "br1" in out, out)

        s.command("/interface vlan add name=vlan10 interface=ether1 vlan-id=10")
        out = s.command("/interface vlan print")
        check("vlan10", "vlan10" in out, out)

        s.command("/ip pool add name=lanpool ranges=192.168.88.100-192.168.88.150")
        out = s.command("/ip pool print")
        check("ip pool", "lanpool" in out and "192.168.88.100-192.168.88.150" in out, out)

        s.command("/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1 domain=lan")
        out = s.command("/ip dhcp-server network print")
        check("dhcp network", "192.168.88.0/24" in out and "192.168.88.1" in out and "lan" in out, out)

        out = s.command("/interface print where name=ether1")
        check("print where equality", "ether1" in out and "ether2" not in out, out)
        out = s.command("/ip dhcp-server network print detail")
        check("print detail", 'address="192.168.88.0/24"' in out and 'gateway="192.168.88.1"' in out, out)
        out = s.command("/ip dhcp-server network print where domain~la")
        check("print where substring", "192.168.88.0/24" in out, out)

        s.command("/ip dns static add name=router.lan address=192.168.88.1 ttl=60")
        s.command("/ip dns static add name=router.lan type=AAAA address=2001:db8::1 ttl=60")
        s.command("/ip dns static add name=alias.lan type=CNAME address=router.lan ttl=60")
        out = s.command("/ip dns static print")
        check("dns static", "router.lan" in out and "192.168.88.1" in out and "60" in out, out)
        check("dns static record types",
              "AAAA" in out and "2001:db8::1" in out and "CNAME" in out and
              "alias.lan" in out and "router.lan" in out, out)

        s.command("/system ntp client set enabled=yes servers=192.0.2.1")
        out = s.command("/system ntp client print")
        check("ntp client", "enabled: yes" in out and "servers: 192.0.2.1" in out and
              "mode: unicast" in out, out)
        s.command("/system ntp client set enabled=no servers=")

        # --- SNMP v2c agent over real UDP (hostfwd udp -> guest 161) -------
        s.command('/snmp set enabled=yes port=161 community=routermon '
                  'contact=noc@example.com location=lab')
        out = s.command("/snmp print")
        check("snmp agent configured",
              "enabled: yes" in out and "port: 161" in out and
              "community: routermon" in out and "contact: noc@example.com" in out and
              "location: lab" in out, out)
        r = snmp_query(snmp_port, "routermon", 0xa0, [(1, 3, 6, 1, 2, 1, 1, 1, 0)])
        check("snmp GET sysDescr.0",
              r is not None and r["reqid"] == 1337 and r["err"] == 0 and
              r["varbinds"][0][0] == (1, 3, 6, 1, 2, 1, 1, 1, 0) and
              r["varbinds"][0][1] == 0x04 and
              ("RouterWR %s" % version).encode() in snmp_value(r["varbinds"][0]),
              str(r)[:500])
        r = snmp_query(snmp_port, "routermon", 0xa0,
                       [(1, 3, 6, 1, 2, 1, 1, 3, 0), (1, 3, 6, 1, 2, 1, 1, 4, 0),
                        (1, 3, 6, 1, 2, 1, 1, 5, 0), (1, 3, 6, 1, 2, 1, 1, 6, 0),
                        (1, 3, 6, 1, 2, 1, 1, 5, 1)], reqid=42)
        vals = [snmp_value(v) for v in r["varbinds"]] if r else []
        check("snmp GET uptime/contact/identity/location and noSuchObject",
              r is not None and r["err"] == 0 and
              isinstance(vals[0], int) and vals[0] >= 0 and
              r["varbinds"][0][1] == 0x43 and
              vals[1] == b"noc@example.com" and vals[2] == b"RouterWR" and
              vals[3] == b"lab" and r["varbinds"][4][1] == 0x80, str(r)[:600])
        r = snmp_query(snmp_port, "routermon", 0xa1,
                       [(1, 3, 6, 1, 2, 1, 1, 1, 0)], reqid=7)
        check("snmp GETNEXT sysDescr.0 -> sysObjectID.0",
              r is not None and r["err"] == 0 and
              r["varbinds"][0][0] == (1, 3, 6, 1, 2, 1, 1, 2, 0) and
              r["varbinds"][0][1] == 0x06, str(r)[:500])
        # Walk ifDescr column and locate ether1/ether2; check ifPhysAddress.
        oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 2)
        descrs = []
        for _ in range(12):
            r = snmp_query(snmp_port, "routermon", 0xa1, [oid], reqid=8)
            if r is None or r["varbinds"][0][1] != 0x04:
                break
            oid = r["varbinds"][0][0]
            descrs.append(snmp_value(r["varbinds"][0]))
        check("snmp GETNEXT walks ifDescr", b"ether1" in descrs and b"ether2" in descrs,
              str(descrs))
        r = snmp_query(snmp_port, "routermon", 0xa0, [(1, 3, 6, 1, 2, 1, 2, 2, 1, 6, 1)])
        mac = snmp_value(r["varbinds"][0]) if r else None
        check("snmp GET ifPhysAddress.1", isinstance(mac, bytes) and len(mac) == 6,
              str(r)[:400])
        r = snmp_query(snmp_port, "routermon", 0xa1, [(1, 3, 6, 1, 2, 1, 2, 2, 1, 10, 1)])
        rx = snmp_value(r["varbinds"][0]) if r else None
        check("snmp GETNEXT ifInOctets.1 counter",
              r is not None and r["varbinds"][0][1] == 0x41 and isinstance(rx, int) and rx >= 0,
              str(r)[:400])
        r = snmp_query(snmp_port, "routermon", 0xa5, [(1, 3, 6, 1, 2, 1, 1)], a=0, b=6, reqid=9)
        bulk_oids = [v[0][7] for v in r["varbinds"]] if r else []
        check("snmp GETBULK returns system group",
              r is not None and r["err"] == 0 and len(r["varbinds"]) == 6 and
              bulk_oids == [1, 2, 3, 4, 5, 6], str(r)[:600])
        r = snmp_query(snmp_port, "routermon", 0xa3, [(1, 3, 6, 1, 2, 1, 1, 5, 0)], reqid=10)
        check("snmp SET refused as notWritable",
              r is not None and r["err"] == 17 and r["errIndex"] == 1, str(r)[:400])
        wrong = snmp_query(snmp_port, "public", 0xa0, [(1, 3, 6, 1, 2, 1, 1, 1, 0)],
                           retries=3, timeout=0.3)
        check("snmp wrong community ignored", wrong is None, str(wrong)[:300])
        s.command("/snmp set enabled=no port=161 community=public contact= location=")
        time.sleep(1.2)
        gone = snmp_query(snmp_port, "public", 0xa0, [(1, 3, 6, 1, 2, 1, 1, 1, 0)],
                          retries=3, timeout=0.3)
        check("snmp agent stops when disabled", gone is None, str(gone)[:300])

        # --- netwatch over serial: up/down detection and scripts -----------
        s.command('/tool netwatch add host=10.0.2.2 interval=1s '
                  'up-script="/system backup save name=nwserial" comment=gw')
        s.command('/tool netwatch add host=192.0.2.99 interval=1s '
                  'down-script="/system backup save name=nwdown"')
        nw_out = ""
        for _ in range(60):
            time.sleep(0.3)
            nw_out = s.command("/tool netwatch print detail")
            if re.search(r'host="10\.0\.2\.2"[^\n]*status=up|status=up[^\n]*host="10\.0\.2\.2"', nw_out) and \
               re.search(r'host="192\.0\.2\.99"[^\n]*status=down|status=down[^\n]*host="192\.0\.2\.99"', nw_out) and \
               "checks=0" not in nw_out:
                break
        blocks = nw_out.split("host=")
        gw_block = next((b for b in blocks if b.startswith('"10.0.2.2"')), "")
        bad_block = next((b for b in blocks if b.startswith('"192.0.2.99"')), "")
        check("netwatch marks reachable host up and unreachable host down",
              "status=up" in gw_block and "status=down" in bad_block and
              "checks=0" not in gw_block and "checks=0" not in bad_block and
              "status=unknown" not in gw_block, nw_out)
        out = s.command("/system backup print")
        check("netwatch up-script and down-script ran",
              "nwserial" in out and "nwdown" in out, out)
        out = s.command("/log print")
        check("netwatch logs up/down transitions",
              "netwatch" in out and "10.0.2.2 up" in out and "192.0.2.99 down" in out, out)
        s.command("/tool netwatch remove 1")
        s.command("/tool netwatch remove 0")
        s.command("/system backup remove name=nwserial")
        s.command("/system backup remove name=nwdown")
        out = s.command("/tool netwatch print")
        check("netwatch entries removed", "10.0.2.2" not in out and "192.0.2.99" not in out, out)

        s.command("/ip firewall filter add chain=input action=drop protocol=icmp")
        out = s.command("/ip firewall filter print")
        check("firewall rule", "drop" in out and "icmp" in out, out)

        s.command("/ip firewall filter add chain=input action=accept protocol=tcp dst-port=22")
        s.command("/ip firewall filter move 1 destination=0")
        out = s.command("/ip firewall filter print")
        flines = out.splitlines()
        ai = next((n for n, l in enumerate(flines) if "accept" in l and "input" in l), -1)
        di = next((n for n, l in enumerate(flines) if "drop" in l and "input" in l), -1)
        check("firewall move", ai >= 0 and di >= 0 and ai < di, out)
        s.command("/ip firewall filter remove 0")
        out = s.command("/ip firewall filter print")
        check("firewall remove moved rule", "drop" in out and "accept" not in out, out)

        out = s.command("/export")
        check("export address", "/ip address add" in out and "10.0.2.15/24" in out, out)
        check("export bridge", "/interface bridge add name=\"br1\"" in out, out)
        check("export address list", '/ip firewall address-list add list="wanlist" address="192.0.2.0/24"' in out, out)

        # Keep draining the serial pipe while the web section runs: if nobody
        # reads QEMU's stdout the 64KB pipe fills, QEMU blocks and the guest
        # stalls (intermittent web timeouts).
        stop_drain = threading.Event()

        def drain_serial():
            while not stop_drain.is_set():
                try:
                    r, _, _ = select.select([s.proc.stdout], [], [], 0.1)
                    if r:
                        chunk = os.read(s.proc.stdout.fileno(), 65536)
                        if not chunk:
                            break
                        s.all.extend(chunk)
                except Exception:
                    break

        drainer = threading.Thread(target=drain_serial, daemon=True)
        drainer.start()
        try:
            run_web_tests(web_port, version, newer)
        finally:
            stop_drain.set()
            drainer.join(timeout=2)

        s.command("/user set admin password=rwtest")
        s.logout()
        s.login_after_prompt("rwtest")
        pass_msg("login with new password")

        out = s.command("/interface print")
        check("config still loaded", "br1" in out and "vlan10" in out, out)

        s.logout()
    finally:
        s.close()
        srv.shutdown()
        srv.server_close()

    # --- fresh boot with an already expired trial: router is locked --------
    s2 = Serial(extra_append="rw.trial_start=1")
    try:
        s2.login("")
        out = s2.command("/system license print")
        check("expired trial boots locked",
              all(x in out for x in ("status: missing", "access: locked",
                                     "effective-level: locked", "features: -")),
              out)
        txt = s2.command_expect_fail("/interface bridge add name=br0")
        check("locked router refuses bridge feature",
              "failure:" in txt and "bridge feature" in txt, txt)
        txt = s2.command_expect_fail("/interface vlan add name=vlan20 interface=ether1 vlan-id=20")
        check("locked router refuses vlan feature",
              "failure:" in txt and "vlan feature" in txt, txt)
        out = s2.command("/system resource print")
        check("locked router still shows resources", "board-name: MIPS Malta" in out, out)
        s2.logout()
    finally:
        s2.close()

    tap_passes = run_network_tests("tap")
    mw_passes = run_multiwan_test()
    socket_passes = run_network_tests("socket")
    total = PASSES + tap_passes + mw_passes + socket_passes + 1
    pass_msg("all QEMU checks (%d PASS)" % total)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("DEMO ERROR: %s" % exc, file=sys.stderr)
        sys.exit(1)
