#!/usr/bin/env python3
"""Host-side tests for RouterWR licensing and self-update (no QEMU needed).

Runs out/routerwr-host (built with -DRW_LICENSE_TEST_KEY) against a temporary
ROUTERWR_ROOT, signs licenses with tests/keys/test-key.json and serves a fake
GitHub release from a local HTTP server.
"""
import hashlib
import http.server
import importlib.util
import json
import os
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HOST = os.environ.get("ROUTERWR_HOST", os.path.join(ROOT, "out", "routerwr-host"))
TEST_KEY = os.path.join(HERE, "keys", "test-key.json")
UPDATE_TEST_KEY = os.path.join(HERE, "keys", "update-test-key.json")
HWID = "0123456789abcdef"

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


def router_version():
    with open(os.path.join(ROOT, "src", "util.h"), encoding="utf-8") as f:
        m = re.search(r'#define RW_VERSION "([^"]+)"', f.read())
    return m.group(1)


def next_version(v):
    parts = [int(x) for x in re.findall(r"\d+", v)[:3]]
    while len(parts) < 3:
        parts.append(0)
    return "%d.%d.0" % (parts[0], parts[1] + 1)


def run(root, cmd, hwid=HWID, extra=None):
    env = dict(os.environ)
    env["ROUTERWR_ROOT"] = root
    if hwid is not None:
        env["ROUTERWR_HWID"] = hwid
    else:
        env.pop("ROUTERWR_HWID", None)
    if extra:
        env.update(extra)
    p = subprocess.run([HOST, "--no-login", "--exec", cmd], env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=60)
    return p.returncode, p.stdout


def ok(root, cmd, **kw):
    rc, out = run(root, cmd, **kw)
    check("host command ok: %s" % cmd.split(" key=")[0], rc == 0, out)
    return out


def fail(root, cmd, **kw):
    rc, out = run(root, cmd, **kw)
    check("host command fails: %s" % cmd.split(" key=")[0], rc != 0 and "failure:" in out, out)
    return out


def fake_dns_server():
    """Minimal UDP DNS responder for /tool dns-lookup tests."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    stop = {"v": False}

    def enc(name):
        out = b""
        for lbl in name.strip(".").split("."):
            if lbl:
                out += bytes([len(lbl)]) + lbl.encode()
        return out + b"\x00"

    def handle():
        s.settimeout(0.2)
        while not stop["v"]:
            try:
                data, addr = s.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            i = 12
            labels = []
            while i < len(data) and data[i] != 0:
                ln = data[i]
                labels.append(data[i + 1:i + 1 + ln].decode("latin1"))
                i += 1 + ln
            qname = ".".join(labels)
            i += 1
            qtype, _qclass = struct.unpack(">HH", data[i:i + 4])
            question = data[12:i + 4]
            tid = data[:2]
            try:
                if qname == "nope.example":
                    resp = tid + b"\x81\x83" + struct.pack(">HHHH", 1, 0, 0, 0) + question
                else:
                    answers = []
                    if qtype == 1:
                        answers = [(1, socket.inet_aton("1.2.3.4"))]
                    elif qtype == 15:
                        answers = [(15, struct.pack(">H", 10) + enc("mail.test.example"))]
                    elif qtype == 16:
                        txt = b"v=spf1 -all"
                        answers = [(16, bytes([len(txt)]) + txt)]
                    elif qtype == 28:
                        answers = [(28, socket.inet_pton(socket.AF_INET6, "2001:db8::1"))]
                    body = b""
                    for t, rd in answers:
                        body += b"\xc0\x0c" + struct.pack(">HHIH", t, 1, 300, len(rd)) + rd
                    resp = tid + b"\x81\x80" + struct.pack(">HHHH", 1, len(answers), 0, 0) + question + body
                s.sendto(resp, addr)
            except OSError:
                break

    threading.Thread(target=handle, daemon=True).start()
    return s, port, stop


def license_value(key, **kw):
    return L.make_license(key, **kw)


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


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


PKG_ASSET = "routerwr-mips.rw"


def make_package(binary, version, asset=PKG_ASSET, arch="mips",
                 payload_sha=None, magic="RWRW1"):
    """Build a .rw package exactly like scripts/mkpackage.py."""
    digest = payload_sha or hashlib.sha256(binary).hexdigest()
    header = (
        "%s\nasset=%s\nversion=%s\narch=%s\nsize=%d\nsha256=%s\n\n" %
        (magic, asset, version, arch, len(binary), digest)
    ).encode("ascii")
    return header + binary


def unpack_payload(package):
    """Return the payload of a well-formed .rw package, or None."""
    sep = package.find(b"\n\n")
    if not package.startswith(b"RWRW1\n") or sep < 0:
        return None
    return package[sep + 2:]


def serve_release(version, binary, base, sums_override=None, tag=None,
                  signed=True, update_key=None, pkg_override=None):
    """Publish a fixture release. The manifest is signed with the update test
    key unless signed=False (missing asset) or update_key is given."""
    pkg = pkg_override if pkg_override is not None else make_package(binary, version)
    h = hashlib.sha256(pkg).hexdigest()
    sums = sums_override if sums_override is not None else "%s  %s\n" % (h, PKG_ASSET)
    notes = "What's new in %s (2026-12-16):\n\n*) update - fixture release;\n" % version
    assets = [
        {
            "name": PKG_ASSET,
            "content_type": "application/octet-stream",
            "size": len(pkg),
            "browser_download_url": base + "/download/" + PKG_ASSET,
        },
        {
            "name": "SHA256SUMS",
            "content_type": "text/plain",
            "size": len(sums),
            "browser_download_url": base + "/download/SHA256SUMS",
        },
    ]
    payloads = {
        "/latest.json": b"",
        "/download/" + PKG_ASSET: pkg,
        "/download/SHA256SUMS": sums.encode(),
    }
    if signed:
        key = update_key if update_key is not None else L.load_key(UPDATE_TEST_KEY)
        sig = L.sign_bytes(key, sums.encode()).hex() + "\n"
        assets.append({
            "name": "SHA256SUMS.sig",
            "content_type": "text/plain",
            "size": len(sig),
            "browser_download_url": base + "/download/SHA256SUMS.sig",
        })
        payloads["/download/SHA256SUMS.sig"] = sig.encode()
    doc = {
        "tag_name": tag if tag is not None else "v" + version,
        "name": "RouterWR %s" % version,
        "body": notes,
        "html_url": "https://github.com/biielfont/routerwr/releases/tag/v%s" % version,
        "assets": assets,
    }
    payloads["/latest.json"] = json.dumps(doc).encode()
    ReleaseHandler.payloads = payloads


def main():
    if not os.path.exists(HOST):
        print("missing %s; run sh scripts/build.sh first" % HOST)
        return 1
    version = router_version()
    newer = next_version(version)
    key = L.load_key(TEST_KEY)
    tmp = tempfile.mkdtemp(prefix="routerwr-host-")
    root = os.path.join(tmp, "root")
    os.makedirs(root)
    token = "0123456789abcdef"

    try:
        # --- license absent ------------------------------------------------
        out = ok(root, "/system resource print")
        check("resource shows running version", "version: %s" % version in out, out)
        check("resource shows missing license",
              "license: missing" in out and "software-id: %s" % HWID in out, out)
        out = ok(root, "/system license print")
        check("license print missing",
              "status: missing" in out and "software-id: %s" % HWID in out, out)
        out = ok(root, "/system package update print")
        check("update print initial",
              "installed-version: %s" % version in out and "status: not checked" in out and
              "upgradable: no" in out and "staged-update: no" in out, out)

        # --- rejected imports ---------------------------------------------
        other = L.make_license(key, "RW-WRONG", "Other Board", "ffffffffffffffff",
                               "pro", None, 1700000000, 0)
        out = fail(root, "/system license import key=" + other)
        check("wrong hardware rejected", "hardware" in out and "ffffffffffffffff" in out, out)

        expired = L.make_license(key, "RW-OLD", "Expired", HWID, "basic", None,
                                 1700000000, 1700000100)
        out = fail(root, "/system license import key=" + expired)
        check("expired license rejected", "expired" in out, out)

        tampered = L.make_license(key, "RW-TAMPER", "Tamper", HWID, "pro", None,
                                  1700000000, 0)
        tampered = tampered[:-4] + ("AAAA" if not tampered.endswith("AAAA") else "BBBB")
        out = fail(root, "/system license import key=" + tampered)
        check("tampered signature rejected", "signature" in out, out)

        prod = L.load_key(os.path.join(ROOT, "keys", "production-key-missing.json")) \
            if os.path.exists(os.path.join(ROOT, "keys", "production-key-missing.json")) else None
        del prod
        out = fail(root, "/system license import key=garbage")
        check("garbage license rejected", "format" in out, out)
        out = ok(root, "/system license print")
        check("license still missing after rejected imports", "status: missing" in out, out)

        # --- valid license -------------------------------------------------
        valid = L.make_license(key, "RW-TEST-0001", "Host Test", HWID, "pro",
                               None, 1700000000, 0)
        out = ok(root, "/system license import key=" + valid)
        check("license imported output",
              "imported license: id=RW-TEST-0001" in out and "level=pro" in out and
              "dhcp-server" in out and "multiwan" in out and
              "update" not in out.split("features=")[1], out)
        out = ok(root, "/system license print")
        check("license print valid",
              all(x in out for x in ("status: valid", "license-id: RW-TEST-0001",
                                     "holder: Host Test", "level: pro",
                                     "access: licensed",
                                     "effective-level: pro",
                                     "features: dhcp-server,dns-server,firewall,nat,bridge,vlan,multiwan",
                                     "licensed-hardware: " + HWID,
                                     "software-id: " + HWID, "expires: never")), out)
        out = ok(root, "/system license print detail")
        check("license print detail has key", "key: " + valid in out, out)
        out = ok(root, "/system resource print")
        check("resource shows valid license",
              "license: valid" in out and "license-level: pro" in out, out)
        lic_file = os.path.join(root, "etc", "routerwr.lic")
        check("license persisted", os.path.exists(lic_file) and
              open(lic_file, encoding="utf-8").read().strip() == valid, lic_file)

        # A long holder name used to push the key past 512 characters and the
        # C parser truncated "<b64 payload>.<b64 sig>" (payload[512]).
        long_holder = "Long Holder Name " * 4
        long_lic = L.make_license(key, "RW-LONG-0001", long_holder.strip(),
                                  HWID, "pro", "update,multiwan", 1700000000, 0)
        check("long license key exceeds 515 chars", len(long_lic) > 515,
              "len=%d" % len(long_lic))
        out = ok(root, "/system license import key=" + long_lic)
        check("long license imported", "RW-LONG-0001" in out, out)
        out = ok(root, "/system license print")
        check("long license valid", "status: valid" in out and
              "license-id: RW-LONG-0001" in out and long_holder.strip() in out, out)
        ok(root, "/system license import key=" + valid)
        out = ok(root, "/system license print")
        check("short license re-imported", "license-id: RW-TEST-0001" in out, out)

        # A license key pasted straight into the terminal (no command) is
        # imported directly; quotes and stray whitespace are tolerated.
        direct = L.make_license(key, "RW-PASTE-0001", "Pasted Key", HWID, "basic",
                                None, 1700000000, 0)
        out = ok(root, direct)
        check("pasted license key imported without command",
              "imported license: id=RW-PASTE-0001" in out and "level=basic" in out, out)
        out = ok(root, "/system license print")
        check("pasted key persisted",
              "license-id: RW-PASTE-0001" in out and "status: valid" in out, out)
        wrapped = '"' + direct[:30] + "\n " + direct[30:] + '"'
        out = ok(root, wrapped)
        check("pasted key with quotes and whitespace imported",
              "imported license: id=RW-PASTE-0001" in out, out)
        out = fail(root, wrapped[:20] + "AAAA" + wrapped[24:])
        check("pasted tampered key rejected", "failure:" in out, out)
        out = fail(root, "RW1.bad.key")
        check("pasted malformed key rejected", "failure:" in out, out)
        ok(root, "/system license import key=" + valid)

        # /etc/resolv.conf mirrors /ip dns so wget can resolve update hosts
        rc = os.path.join(root, "etc", "resolv.conf")
        if os.path.exists(rc):
            os.remove(rc)
        ok(root, "/ip dns set servers=10.0.2.3,1.1.1.1")
        txt = open(rc, encoding="utf-8").read() if os.path.exists(rc) else ""
        check("resolv.conf written from static dns servers",
              "nameserver 10.0.2.3" in txt and "nameserver 1.1.1.1" in txt, txt)
        ok(root, "/ip dns set servers=192.0.2.53")
        txt = open(rc, encoding="utf-8").read() if os.path.exists(rc) else ""
        check("resolv.conf rewritten when dns servers change",
              "nameserver 192.0.2.53" in txt and "1.1.1.1" not in txt, txt)
        ok(root, "/ip dns set servers=")

        # v0.26.0: DNS IPv6 upstreams, PTR/SRV records and /system ntp server
        out = ok(root, "/ip dns static add name=1.88.168.192.in-addr.arpa type=PTR address=router.lan ttl=60")
        out = ok(root, '/ip dns static add name=_http._tcp.lan type=SRV address="10 20 8080 web.lan" ttl=60')
        out = ok(root, "/ip dns static print detail")
        check("dns static PTR and SRV records",
              'type="PTR"' in out and 'name="_http._tcp.lan" type="SRV"' in out and
              'address="10 20 8080 web.lan"' in out, out)
        out = fail(root, '/ip dns static add name=bad.lan type=SRV address="1 2"')
        check("dns static rejects malformed SRV", "priority" in out, out)
        out = fail(root, '/ip dns static add name=bad.lan type=PTR address="not a host"')
        check("dns static rejects malformed PTR", "host name" in out, out)
        out = fail(root, "/ip dns static add name=bad.lan type=FOO address=x")
        check("dns static rejects unknown type", "unsupported" in out, out)
        ok(root, "/ip dns set servers=2001:db8::53,192.0.2.53")
        out = ok(root, "/ip dns print")
        check("dns accepts mixed IPv4/IPv6 upstreams",
              "servers: 2001:db8::53,192.0.2.53" in out, out)
        out = fail(root, "/ip dns set servers=not-an-ip")
        check("dns rejects bad IPv6 upstream", "bad DNS server" in out, out)
        out = ok(root, "/system ntp client set enabled=no servers=2001:db8::123")
        out = ok(root, "/system ntp client print")
        check("ntp client accepts IPv6 server",
              "servers: 2001:db8::123" in out, out)
        out = fail(root, "/system ntp client set servers=bogus")
        check("ntp client rejects bad server", "bad DNS server" in out, out)
        ok(root, "/system ntp client set servers=")
        ok(root, "/system ntp server set enabled=yes")
        out = ok(root, "/system ntp server print")
        check("ntp server set/print",
              "enabled: yes" in out and "port: 123" in out and "stratum: 3" in out, out)
        out = fail(root, "/system ntp server set enabled=maybe")
        check("ntp server rejects bad bool", "bad value" in out, out)
        out = ok(root, "/system ntp server print")
        check("ntp server failed set leaves state untouched", "enabled: yes" in out, out)
        out = ok(root, "/export")
        check("export includes ntp server and PTR/SRV records",
              "/system ntp server set enabled=yes" in out and
              "type=PTR" in out and "type=SRV" in out, out)
        ok(root, "/system ntp server set enabled=no")
        ok(root, "/ip dns set servers=")
        out = ok(root, "/ip dns static print")
        ids = [ln.split()[0] for ln in out.splitlines()
               if "in-addr.arpa" in ln or "_http._tcp.lan" in ln]
        for idx in sorted(ids, key=int, reverse=True):
            ok(root, "/ip dns static remove %s" % idx)

        # restart with same hardware -> loaded from file
        out = ok(root, "/system license print")
        check("license persists across restart", "status: valid" in out, out)
        # restart with different hardware -> hardware mismatch, features off
        out = ok(root, "/system license print", hwid="ffffffffffffffff")
        check("persisted license bound to hardware",
              "status: hardware-mismatch" in out and
              "licensed-hardware: %s" % HWID in out, out)
        out = ok(root, "/system resource print", hwid="ffffffffffffffff")
        check("mismatched license is not valid in resource",
              "license: hardware-mismatch" in out and "license-level: -" in out, out)

        # hw=any is not a wildcard: a properly signed license carrying it is
        # rejected as malformed and never enables the router.
        any_payload = ("v=1;id=RW-ANY;holder=Floating;hw=any;level=basic;"
                       "features=update;issued=1700000000;expires=0")
        anylic = "RW1.%s.%s" % (
            L.b64url_encode(any_payload.encode("ascii")),
            L.b64url_encode(L.sign_bytes(key, any_payload.encode("ascii"))))
        out = fail(root, "/system license import key=" + anylic)
        check("hw=any license rejected", "format" in out or "malformed" in out, out)
        out = ok(root, "/system license print", hwid="ffffffffffffffff")
        check("hw=any leaves router without a license",
              "status: missing" in out or "status: hardware-mismatch" in out, out)
        try:
            L.make_license(key, "RW-ANY2", "Floating", "any", "basic", None,
                           1700000000, 0)
            check("license tool refuses hw=any", False, "make_license accepted any")
        except ValueError:
            check("license tool refuses hw=any", True, "")

        # install a basic license bound to this board so the next checks have
        # a valid license to preserve across a bad import
        basic_lic = L.make_license(key, "RW-BASIC-0001", "Basic Host", HWID,
                                   "basic", None, 1700000000, 0)
        ok(root, "/system license import key=" + basic_lic)
        out = ok(root, "/system license print")
        check("basic license valid", "status: valid" in out and
              "license-id: RW-BASIC-0001" in out and "level: basic" in out, out)

        # whitespace/newlines around a key in a file are tolerated
        lic_txt = os.path.join(tmp, "license.txt")
        with open(lic_txt, "w", encoding="utf-8") as f:
            f.write("\n  " + valid + "\r\n")
        ok(root, "/system package update print")  # no-op between states
        out = fail(root, "/system license import key=not-a-key")
        check("bad key leaves existing license in place",
              "status" in out or "format" in out, out)
        out = ok(root, "/system license print", hwid="ffffffffffffffff")
        check("existing license survives bad import",
              "license-id: RW-BASIC-0001" in out and
              "licensed-hardware: %s" % HWID in out, out)
        out = ok(root, "/system license import file=" + lic_txt)
        check("license re-imported", "imported license: id=RW-TEST-0001" in out, out)
        out = ok(root, "/system license print")
        check("license re-import restored", "status: valid" in out and "level: pro" in out, out)

        # remove
        ok(root, "/system license remove")
        out = ok(root, "/system license print")
        check("license removed",
              "status: missing" in out and not os.path.exists(lic_file), out)

        # --- update check/install -----------------------------------------
        binary = b"RouterWR test binary " + newer.encode() + b"\n"
        srv = Server(("127.0.0.1", 0), ReleaseHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d" % port
        env = {
            "ROUTERWR_UPDATE_URL": base + "/latest.json",
            "ROUTERWR_UPDATE_ASSET": PKG_ASSET,
        }
        package = make_package(binary, newer)
        serve_release(newer, binary, base)

        out = ok(root, "/system package update check-for-updates", extra=env)
        check("update check finds newer release",
              all(x in out for x in ("installed-version: %s" % version,
                                     "latest-version: %s" % newer,
                                     "status: new version available",
                                     "upgradable: yes")), out)
        out = ok(root, "/system package update print detail", extra=env)
        check("update print detail",
              all(x in out for x in ("download-url: %s/download/%s" % (base, PKG_ASSET),
                                     "sha256-url: %s/download/SHA256SUMS" % base,
                                     "updates: free",
                                     "What's new in %s" % newer)), out)

        # updates are free for everyone: install works with no license at all
        target_dir = os.path.join(tmp, "firmware")
        os.makedirs(target_dir)
        target = os.path.join(target_dir, "routerwr")
        apply_env = dict(env)
        apply_env["ROUTERWR_UPGRADE_TARGET"] = target
        out = ok(root, "/system package update install", extra=apply_env)
        check("update installs without a license (free updates)",
              all(x in out for x in ("staged-update: yes",
                                     "staged-version: %s" % newer)), out)
        staged = os.path.join(root, "etc", "routerwr", "upgrade",
                              "routerwr-%s.rw" % newer)
        check("package staged without license",
              os.path.exists(staged) and open(staged, "rb").read() == package and
              unpack_payload(open(staged, "rb").read()) == binary, staged)

        # install with a valid license
        ok(root, "/system license import key=" + valid)
        out = ok(root, "/system package update install", extra=apply_env)
        check("update installed output",
              all(x in out for x in ("staged-update: yes",
                                     "staged-version: %s" % newer)), out)
        digest = hashlib.sha256(package).hexdigest()
        check("staged package present and identical",
              os.path.exists(staged) and open(staged, "rb").read() == package, staged)
        out = ok(root, "/system package update print detail", extra=apply_env)
        check("staged details and boot apply",
              all(x in out for x in ("staged-file: " + staged,
                                     "staged-sha256: " + digest,
                                     "staged-status: active",
                                     "staged-update: yes")), out)
        check("staged update applied on boot",
              os.path.exists(target) and open(target, "rb").read() == binary and
              open(staged, "rb").read() == package, out)
        check("target is executable", os.access(target, os.X_OK), target)
        check("staged .rw package is left for audit",
              open(staged, "rb").read().startswith(b"RWRW1\nasset=routerwr-mips.rw\n"),
              staged)

        # up to date feed
        serve_release(version, binary, base)
        out = ok(root, "/system package update check-for-updates", extra=env)
        check("update check up to date",
              "latest-version: %s" % version in out and "status: up to date" in out and
              "upgradable: no" in out, out)

        # newer feed with wrong checksum is rejected
        serve_release(newer, binary, base,
                      sums_override="%s  %s\n" % ("0" * 64, PKG_ASSET))
        out = fail(root, "/system package update install", extra=apply_env)
        check("checksum mismatch rejected", "checksum mismatch" in out, out)

        # A signed manifest covering a malformed package is still rejected:
        # the outer hash is valid, but the package header/payload is not.
        bad_pkg = make_package(binary, newer, payload_sha="0" * 64)
        serve_release(newer, binary, base, pkg_override=bad_pkg)
        out = fail(root, "/system package update install", extra=apply_env)
        check("malformed .rw payload rejected",
              "invalid update package %s" % PKG_ASSET in out and
              "payload SHA-256 mismatch" in out, out)
        bad_pkg = make_package(binary, newer, asset="routerwr-other.rw")
        serve_release(newer, binary, base, pkg_override=bad_pkg)
        out = fail(root, "/system package update install", extra=apply_env)
        check("signed package with wrong identity rejected",
              "invalid update package %s" % PKG_ASSET in out and
              "does not match the release" in out, out)
        bad_pkg = b"not a routerwr package"
        serve_release(newer, binary, base, pkg_override=bad_pkg)
        out = fail(root, "/system package update install", extra=apply_env)
        check("signed non-package asset rejected",
              "invalid update package %s" % PKG_ASSET in out, out)

        # absent feed reports error
        bad_env = dict(env)
        bad_env["ROUTERWR_UPDATE_URL"] = base + "/missing.json"
        out = fail(root, "/system package update check-for-updates", extra=bad_env)
        check("update check failure reported", "download failed" in out, out)
        # A failed check in a new session keeps the last good result visible.
        out = ok(root, "/system package update print", extra=bad_env)
        check("update print keeps last good check",
              "latest-version: %s" % newer in out and
              "status: new version available" in out, out)

        # --- boot apply re-verifies the signed manifest ---------------------
        serve_release(newer, binary, base)
        ok(root, "/system package update install", extra=apply_env)
        with open(staged, "ab") as f:
            f.write(b"X")
        with open(target, "wb") as f:
            f.write(b"old-target")
        out = ok(root, "/system package update print", extra=apply_env)
        check("tampered staged package is not applied on boot",
              open(target, "rb").read() == b"old-target", out)
        ok(root, "/system package update install", extra=apply_env)
        sums_file = os.path.join(root, "etc", "routerwr", "upgrade", "SHA256SUMS")
        with open(sums_file, "a", encoding="utf-8") as f:
            f.write("tamper\n")
        out = ok(root, "/system package update print", extra=apply_env)
        check("tampered manifest blocks boot apply",
              open(target, "rb").read() == b"old-target", out)
        ok(root, "/system package update install", extra=apply_env)
        out = ok(root, "/system package update print", extra=apply_env)
        check("authentic staged update applies on boot after re-install",
              open(target, "rb").read() == binary, out)

        # --- manifest signature -------------------------------------------
        serve_release(newer, binary, base, signed=False)
        out = fail(root, "/system package update install", extra=apply_env)
        check("unsigned release rejected", "not signed" in out, out)

        serve_release(newer, binary, base, update_key=key)
        out = fail(root, "/system package update install", extra=apply_env)
        check("manifest signed with wrong key rejected",
              "manifest signature is invalid" in out, out)

        serve_release(newer, binary, base)
        out = ok(root, "/system package update install", extra=apply_env)
        check("signed release installs again",
              "staged-update: yes" in out and
              "staged-version: %s" % newer in out, out)

        # --- clock roll-back protection ------------------------------------
        future_exp = int(time.time()) + 365 * 86400
        clk = L.make_license(key, "RW-CLOCK", "Clock", HWID, "pro", None,
                             1700000000, future_exp)
        out = ok(root, "/system license import key=" + clk)
        check("time-limited license accepted with current clock",
              "imported license: id=RW-CLOCK" in out, out)
        seen_file = os.path.join(root, "etc", "routerwr.seen")
        with open(seen_file, "w", encoding="utf-8") as f:
            f.write("%d\n" % (int(time.time()) + 10 * 365 * 86400))
        out = ok(root, "/system license print")
        check("time-limited license expires when clock is rolled back",
              "status: expired" in out, out)
        out = ok(root, "/system resource print")
        check("rolled-back license gives no features",
              "license: expired" in out and "license-level: -" in out, out)
        if os.path.exists(seen_file):
            os.remove(seen_file)
        out = ok(root, "/system license print")
        check("license valid again with moving-forward clock",
              "status: valid" in out and "license-id: RW-CLOCK" in out, out)

        # --- license id/hwid input normalization ---------------------------
        auto_id = L.generate_license_id()
        check("generated license id format",
              bool(re.match(r"^RW-\d{8}-[0-9A-F]{6}$", auto_id)), auto_id)
        dash = L.make_license(key, auto_id, "Dashed", "0123-4567-89AB-CDEF",
                              "basic", None, 1700000000, 0)
        check("dashed hardware id normalized in payload",
              ";hw=0123456789abcdef;" in L.parse_license(dash)["payload"],
              dash[:80])
        out = ok(root, "/system license import key=" + dash)
        out = ok(root, "/system license print")
        check("dashed hwid license valid on this hardware",
              "status: valid" in out and
              "licensed-hardware: %s" % HWID in out, out)

        srv.shutdown()
        srv.server_close()

        # --- levels, 24h trial and locked state on a fresh root ------------
        root2 = os.path.join(tmp, "root2")
        os.makedirs(root2)
        now = int(time.time())
        out = ok(root2, "/system license print",
                 extra={"ROUTERWR_TRIAL_START": str(now)})
        check("unlicensed router starts 24h full trial",
              all(x in out for x in ("status: missing", "access: trial",
                                     "effective-level: pro", "trial-remaining:",
                                     "dhcp-server,", "multiwan")), out)
        locked_env = {"ROUTERWR_TRIAL_START": "1"}
        out = ok(root2, "/system license print", extra=locked_env)
        check("expired trial locks the router",
              all(x in out for x in ("access: locked", "effective-level: locked",
                                     "features: -")), out)

        free_lic = L.make_license(key, "RW-FREE-0001", "Free Host", HWID,
                                  "free", None, 1700000000, 0)
        out = ok(root2, "/system license import key=" + free_lic)
        check("free license imports", "level=free" in out, out)
        out = ok(root2, "/system license print", extra=locked_env)
        check("free level has no optional features",
              all(x in out for x in ("status: valid", "access: licensed",
                                     "level: free", "effective-level: free",
                                     "features: -")), out)
        out = fail(root2, "/interface bridge add name=br0")
        check("bridge refused on free level", "bridge feature" in out, out)
        out = fail(root2, "/interface vlan add name=vlan10 interface=ether1 vlan-id=10")
        check("vlan refused on free level", "vlan feature" in out, out)

        basic2 = L.make_license(key, "RW-BASIC-0002", "Basic Host", HWID,
                                "basic", None, 1700000000, 0)
        ok(root2, "/system license import key=" + basic2)
        out = ok(root2, "/system license print")
        check("basic level unlocks dhcp/dns/firewall/nat only",
              "features: dhcp-server,dns-server,firewall,nat\n" in out and
              "bridge" not in out and "vlan" not in out, out)
        out = fail(root2, "/interface bridge add name=br0", extra=locked_env)
        check("bridge refused on basic level", "bridge feature" in out, out)
        out = fail(root2, "/interface vlan add name=vlan10 interface=ether1 vlan-id=10",
                   extra=locked_env)
        check("vlan refused on basic level", "vlan feature" in out, out)

        pro2 = L.make_license(key, "RW-PRO-0002", "Pro Host", HWID, "pro",
                              None, 1700000000, 0)
        ok(root2, "/system license import key=" + pro2)
        out = ok(root2, "/system license print")
        check("pro level unlocks bridge/vlan/multiwan",
              "features: dhcp-server,dns-server,firewall,nat,bridge,vlan,multiwan" in out,
              out)

        # --- firewall connection-state and static DHCP leases --------------
        out = ok(root, "/ip firewall filter add chain=forward action=accept "
                       "protocol=tcp dst-port=443 connection-state=ESTABLISHED,Related")
        out = ok(root, "/ip firewall filter print detail")
        check("filter connection-state stored normalized",
              'connection-state="established,related"' in out, out)
        out = ok(root, "/ip firewall filter print")
        check("filter table has connection-state column",
              "CONNECTION-STATE" in out and "established,related" in out, out)
        out = ok(root, "/export")
        check("filter connection-state exported",
              'connection-state="established,related"' in out, out)
        out = fail(root, "/ip firewall filter add chain=input action=drop "
                         "connection-state=established,bogus")
        check("bad connection-state rejected", "bad connection-state" in out, out)
        out = fail(root, "/ip firewall filter set 0 connection-state=nope")
        check("bad connection-state on set rejected", "bad connection-state" in out, out)
        out = ok(root, "/ip firewall filter set 0 connection-state=new")
        out = ok(root, "/ip firewall filter print detail")
        check("filter connection-state updated",
              'connection-state="new"' in out and "established" not in out.split("connection-state=")[1][:40], out)

        out = ok(root, "/ip dhcp-server lease add address=10.9.0.50 "
                       "mac-address=52:54:00:11:22:33 hostname=printer")
        out = ok(root, "/ip dhcp-server lease print")
        check("static lease shown as static never",
              "10.9.0.50" in out and "printer" in out and "static" in out and
              "never" in out, out)
        out = ok(root, "/ip dhcp-server lease print detail")
        check("static lease detail not dynamic",
              'dynamic=no' in out and 'expires-after="never"' in out and
              'status="static"' in out, out)
        out = ok(root, "/export")
        lease_lines = [l for l in out.splitlines()
                       if l.startswith("/ip dhcp-server lease add") and "10.9.0.50" in l]
        check("static lease exported without expires",
              len(lease_lines) == 1 and "expires=" not in lease_lines[0],
              str(lease_lines))
        # New process: configuration is replayed from disk, the reservation
        # must still be there and still be static.
        out = ok(root, "/ip dhcp-server lease print detail")
        check("static lease persists as static",
              "10.9.0.50" in out and 'status="static"' in out, out)
        future = int(time.time()) + 3600
        ok(root, "/ip dhcp-server lease add address=10.9.0.51 "
                 "mac-address=52:54:00:11:22:44 hostname=temp expires=%d" % future)
        out = ok(root, "/ip dhcp-server lease print")
        check("explicit expires lease stays dynamic",
              "10.9.0.51" in out and "bound" in out and "temp" in out, out)
        out = ok(root, "/ip dhcp-server lease print where status=static")
        check("lease print where status=static",
              "10.9.0.50" in out and "10.9.0.51" not in out, out)
        out = fail(root, "/ip dhcp-server lease add address=10.9.0.50 "
                         "mac-address=52:54:00:aa:bb:cc")
        check("static lease reserves its address", "already used" in out, out)

        # --- DHCP options, option sets and DHCP relay ----------------------
        out = ok(root, "/ip dhcp-server option add name=pxe-url code=66 "
                       "value=tftp.lan comment=boot")
        out = ok(root, "/ip dhcp-server option add name=tftp-ip code=150 "
                       "value=0x0a000001")
        out = ok(root, "/ip dhcp-server option print detail")
        check("dhcp option print detail shows name, code, value and comment",
              'name="pxe-url" code=66 value="tftp.lan" comment="boot"' in out and
              'name="tftp-ip" code=150 value="0x0a000001"' in out, out)
        out = fail(root, "/ip dhcp-server option add name=bad code=0 value=x")
        check("dhcp option rejects code 0", "code must be" in out, out)
        out = fail(root, "/ip dhcp-server option add name=bad code=66 value=0x1")
        check("dhcp option rejects odd hex value", "bad value" in out, out)
        out = fail(root, "/ip dhcp-server option add name=pxe-url code=66 value=x")
        check("dhcp option duplicate name rejected", "already exists" in out, out)
        out = ok(root, "/ip dhcp-server option sets add name=pxe "
                       "options=pxe-url,tftp-ip comment=netboot")
        out = ok(root, "/ip dhcp-server option sets print detail")
        check("dhcp option set print detail lists options",
              'name="pxe" options="pxe-url,tftp-ip" comment="netboot"' in out, out)
        out = fail(root, "/ip dhcp-server option sets add name=broken options=missing")
        check("dhcp option set rejects unknown option", "no such DHCP option" in out, out)
        out = fail(root, "/ip dhcp-server option remove 0")
        check("dhcp option used by a set cannot be removed",
              "used by option set pxe" in out, out)
        out = ok(root, "/ip dhcp-server option set 0 name=boot-url")
        out = ok(root, "/ip dhcp-server option sets print detail")
        check("renaming a dhcp option updates option sets",
              'options="boot-url,tftp-ip"' in out, out)
        out = ok(root, "/ip pool add name=dhcpoptpool ranges=10.0.0.100-10.0.0.110")
        out = ok(root, "/ip dhcp-server add interface=loopback pool=dhcpoptpool "
                       "dhcp-option-set=pxe lease-time=1h")
        out = ok(root, "/ip dhcp-server network add address=10.0.0.0/24 "
                       "gateway=10.0.0.1 dhcp-option-set=pxe")
        out = fail(root, "/ip dhcp-server option sets remove 0")
        check("dhcp option set used by server/network cannot be removed",
              "is used by" in out, out)
        out = ok(root, "/ip dhcp-relay add name=relay1 interface=loopback "
                       "dhcp-server=10.0.0.2 local-address=10.0.0.1")
        out = ok(root, "/ip dhcp-relay print detail")
        check("dhcp relay print detail shows fields",
              'name="relay1" interface="loopback" dhcp-server="10.0.0.2" '
              'local-address="10.0.0.1"' in out, out)
        out = fail(root, "/ip dhcp-relay add name=relay2 interface=loopback "
                         "dhcp-server=not-an-ip")
        check("dhcp relay rejects bad server address", "IPv4 address" in out, out)
        out = ok(root, "/ip dhcp-relay disable 0")
        out = ok(root, "/ip dhcp-relay print")
        check("dhcp relay disable", "relay1" in out and " X " in out, out)
        out = ok(root, "/export")
        check("export writes dhcp options, option sets and relay",
              all(x in out for x in (
                  '/ip dhcp-server option add name="boot-url" code=66 value="tftp.lan" comment="boot"',
                  '/ip dhcp-server option sets add name="pxe" options="boot-url,tftp-ip" comment="netboot"',
                  'dhcp-option-set="pxe"',
                  '/ip dhcp-relay add name="relay1" interface="loopback" dhcp-server="10.0.0.2" local-address="10.0.0.1" disabled=yes')),
              out)
        out = ok(root, "/ip dhcp-server option sets print detail")
        check("dhcp option sets persist across processes",
              'name="pxe" options="boot-url,tftp-ip"' in out, out)
        out = ok(root, "/ip dhcp-relay print detail")
        check("dhcp relay persists across processes",
              'name="relay1"' in out and "disabled=yes" in out, out)

        # --- hardened credentials, export branding -------------------------
        out = ok(root, "/user add name=kdfuser password=Secret123")
        out = ok(root, "/export")
        kdf = re.search(r'/user add name="kdfuser" group="full" '
                        r'password-hash="(p2[0-9a-f]{12})\$([0-9a-f]{64})"', out)
        check("password stored with iterated KDF and p2 salt", kdf is not None, out)
        legacy = re.search(r'/user add name="kdfuser"[^\n]*password-hash="([0-9a-f]{16})\$', out)
        check("new password is not stored in legacy single-hash format",
              legacy is None, out)
        check("export header uses RouterWR branding",
              "# Portable RouterWR configuration" in out and "RouterOS" not in out,
              out[:300])

        # --- /tool: traceroute, dns-lookup, wol ----------------------------
        srv, dns_port, dns_stop = fake_dns_server()
        try:
            out = ok(root, "/tool dns-lookup name=test.example type=A "
                           "server=127.0.0.1:%d" % dns_port)
            check("tool dns-lookup A record",
                  "test.example" in out and "A" in out and "1.2.3.4" in out, out)
            out = ok(root, "/tool dns-lookup name=test.example type=AAAA "
                           "server=127.0.0.1:%d" % dns_port)
            check("tool dns-lookup AAAA record", "2001:db8::1" in out, out)
            out = ok(root, "/tool dns-lookup name=test.example type=MX "
                           "server=127.0.0.1:%d" % dns_port)
            check("tool dns-lookup MX record",
                  "MX" in out and "10 mail.test.example" in out, out)
            out = ok(root, "/tool dns-lookup name=test.example type=TXT "
                           "server=127.0.0.1:%d" % dns_port)
            check("tool dns-lookup TXT record", "v=spf1 -all" in out, out)
            out = fail(root, "/tool dns-lookup name=nope.example type=A "
                             "server=127.0.0.1:%d" % dns_port)
            check("tool dns-lookup NXDOMAIN reported", "NXDOMAIN" in out, out)
            out = fail(root, "/tool dns-lookup name=test.example type=BOGUS "
                             "server=127.0.0.1:%d" % dns_port)
            check("tool dns-lookup rejects unknown type",
                  "unknown record type" in out, out)
            out = fail(root, "/tool dns-lookup name=test.example type=A "
                             "server=127.0.0.1:1")
            check("tool dns-lookup reports unreachable server",
                  "no response from DNS server" in out, out)
        finally:
            dns_stop["v"] = True
            srv.close()

        out = ok(root, "/tool traceroute address=127.0.0.1 hop-limit=2 "
                       "count=1 timeout=300")
        check("tool traceroute reaches loopback",
              "traceroute to 127.0.0.1" in out and "127.0.0.1" in out and
              "reached" in out, out)
        out = fail(root, "/tool traceroute address=not-a-host.invalid count=1")
        check("tool traceroute rejects bad host", "invalid address" in out, out)
        out = fail(root, "/tool wol mac=zz:00:00:00:00:00")
        check("tool wol rejects bad mac", "bad mac" in out, out)
        out = ok(root, "/tool wol mac=aa:bb:cc:dd:ee:ff address=127.0.0.1")
        check("tool wol sends magic packet",
              "magic packet sent to aa:bb:cc:dd:ee:ff" in out, out)
        out = fail(root, "/tool wol mac=aa:bb:cc:dd:ee:ff interface=nosuchif0")
        check("tool wol rejects unknown interface",
              "interface nosuchif0 not found" in out, out)

        # --- logging rules and actions -------------------------------------
        out = ok(root, "/system logging print")
        check("default logging rules",
              "info,warning,error" in out and "memory" in out and "disk" in out, out)
        out = ok(root, "/system logging action print")
        check("default logging actions",
              all(x in out for x in ("memory", "disk", "remote")), out)
        out = ok(root, "/system logging action add name=remote target=remote "
                       "remote-address=127.0.0.1:5514 syslog-facility=local3")
        out = ok(root, "/system logging action print")
        check("logging remote action stored",
              "127.0.0.1:5514" in out and "local3" in out, out)
        out = fail(root, "/system logging action add name=bad target=bogus")
        check("logging action rejects bad target", "target must be" in out, out)
        out = fail(root, "/system logging action add name=bad2 target=remote "
                         "remote-address=not-an-ip")
        check("logging action rejects bad remote address",
              "bad remote-address" in out, out)
        out = fail(root, "/system logging action add name=bad3 target=remote")
        check("enabled remote action needs address",
              "remote-address is required" in out, out)
        out = ok(root, "/system logging add topics=dhcp,error action=remote prefix=DHCP:")
        out = ok(root, "/system logging print")
        check("logging rule added",
              "dhcp,error" in out and "remote" in out and "DHCP:" in out, out)
        out = fail(root, "/system logging add topics=dhcp action=nosuch")
        check("logging rule rejects unknown action",
              "no such logging action" in out, out)
        out = fail(root, "/system logging action remove 2")
        check("logging action in use cannot be removed",
              "is used by a rule" in out, out)
        out = ok(root, "/system logging disable 2")
        out = ok(root, "/system logging print detail")
        check("logging rule disabled detail",
              'action="remote"' in out and "disabled=yes" in out and
              'prefix="DHCP:"' in out, out)
        out = ok(root, "/export")
        check("logging configuration exported",
              '/system logging action add name="remote" target="remote" '
              'remote-address="127.0.0.1:5514" syslog-facility="local3"' in out and
              '/system logging add topics="dhcp,error" action="remote" '
              'prefix="DHCP:" disabled=yes' in out, out)
        out = ok(root, "/system logging action print")
        check("logging action persists in new process",
              "127.0.0.1:5514" in out and "local3" in out, out)
        out = ok(root, "/system logging add topics=all action=memory prefix=ALL:")
        out = ok(root, "/system logging print")
        check("logging rule with topics=all", "ALL:" in out, out)

        # Real UDP syslog delivery to a local listener.
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.bind(("127.0.0.1", 0))
        us.settimeout(3)
        uport = us.getsockname()[1]
        try:
            ok(root, "/system logging action add name=rwsys target=remote "
                     "remote-address=127.0.0.1:%d syslog-facility=local0" % uport)
            ok(root, "/system logging add topics=backup action=rwsys prefix=SYS:")
            ok(root, "/system backup save name=syslogtest")
            try:
                pkt, _ = us.recvfrom(2048)
                pkt = pkt.decode("utf-8", "replace")
                check("remote syslog UDP packet delivered",
                      pkt.startswith("<134>") and "backup: SYS:saved backup syslogtest" in pkt,
                      pkt)
            except socket.timeout:
                check("remote syslog UDP packet delivered", False, "timeout")
        finally:
            us.close()
        out = ok(root, "/system logging print detail")
        m = re.search(r"^(\d+)\s+.*prefix=\"SYS:\"", out, re.M)
        if m:
            ok(root, "/system logging remove %s" % m.group(1))
        out = ok(root, "/system logging action print detail")
        m = re.search(r"^(\d+)\s+.*name=\"rwsys\"", out, re.M)
        if m:
            ok(root, "/system logging action remove %s" % m.group(1))
        ok(root, "/system backup remove name=syslogtest")
        out = ok(root, "/export")
        check("temporary syslog test config cleaned up",
              'name="rwsys"' not in out and 'prefix="SYS:"' not in out, out)

        # --- backup / restore ----------------------------------------------
        out = ok(root, "/system identity set name=BeforeBackup")
        out = ok(root, "/system backup save name=snap1")
        check("backup save confirms path",
              "backup saved to" in out and "routerwr-snap1.conf" in out, out)
        logpath = os.path.join(root, "var", "log", "routerwr.log")
        check("log file receives events",
              os.path.exists(logpath) and
              "backup saved backup snap1" in open(logpath).read(), logpath)
        out = ok(root, "/system backup print")
        check("backup list shows saved backup",
              "snap1" in out and "CREATION-TIME" in out and "SIZE" in out, out)
        out = ok(root, "/system identity set name=AfterBackup")
        out = ok(root, "/system backup load name=snap1")
        check("backup load confirms",
              "restored backup snap1" in out and "backup snap1 restored" in out, out)
        out = ok(root, "/system identity print")
        check("backup restore reverts identity", "name: BeforeBackup" in out, out)
        out = ok(root, "/system logging action print")
        check("backup restore reverts logging config",
              "127.0.0.1:5514" in out, out)
        out = fail(root, "/system backup load name=nosuch")
        check("backup load missing rejected", "no such backup: nosuch" in out, out)
        out = fail(root, "/system backup save name=../evil")
        check("backup name validated", "bad backup name" in out, out)
        out = ok(root, "/system backup remove snap1")
        out = ok(root, "/system backup print")
        check("backup removed from list", "snap1" not in out, out)
        out = ok(root, "/export")
        check("logging rule topics=all exported",
              '/system logging add topics="all" action="memory" prefix="ALL:"' in out, out)

        # --- scheduler ------------------------------------------------------
        out = ok(root, '/system scheduler add name=test1 interval=1m30s '
                       'on-event="/system identity print" comment=nightly')
        out = ok(root, "/system scheduler print")
        check("scheduler task added",
              "test1" in out and "1m30s" in out and "/system identity print" in out, out)
        out = ok(root, "/system scheduler print detail")
        check("scheduler detail fields",
              'interval=1m30s' in out and 'on-event="/system identity print"' in out and
              "runs=0" in out and 'comment="nightly"' in out, out)
        out = fail(root, "/system scheduler add name=bad interval=xyz on-event=\"print\"")
        check("scheduler rejects bad interval", "bad interval: xyz" in out, out)
        out = fail(root, '/system scheduler add name=bad interval=1h')
        check("scheduler requires on-event", "on-event is required" in out, out)
        out = fail(root, '/system scheduler add name=bad interval=1h on-event="print" disabled=maybe')
        check("scheduler rejects bad disabled value", "bad value for argument disabled" in out, out)
        out = ok(root, "/export")
        check("scheduler task exported",
              '/system scheduler add name="test1" interval="1m30s" '
              'on-event="/system identity print" comment="nightly"' in out, out)
        out = ok(root, "/system scheduler disable 0")
        out = ok(root, "/system scheduler print detail")
        check("scheduler disable works",
              "disabled=yes" in out and 'name="test1"' in out, out)
        out = ok(root, "/system scheduler enable 0")
        out = ok(root, '/system scheduler set 0 interval=2h on-event="/system identity print"')
        out = ok(root, "/system scheduler print")
        check("scheduler task persists updated interval",
              "test1" in out and "2h" in out, out)
        out = ok(root, '/system scheduler add name=extra interval=1h on-event="print"')
        out = ok(root, "/system scheduler print")
        check("second scheduler task listed", "extra" in out and "test1" in out, out)
        out = ok(root, "/system scheduler remove 1")
        out = ok(root, "/system scheduler print")
        check("scheduler remove works", "extra" not in out and "test1" in out, out)

        # --- SNMP agent configuration --------------------------------------
        out = ok(root, "/snmp print")
        check("snmp defaults",
              all(x in out for x in ("enabled: no", "port: 161", "community: public")), out)
        out = ok(root, '/snmp set enabled=yes port=1161 community=monitor '
                       'contact="ops@example.com" location="Lab rack 1"')
        out = ok(root, "/snmp print")
        check("snmp settings applied",
              all(x in out for x in ("enabled: yes", "port: 1161", "community: monitor",
                                     "contact: ops@example.com", "location: Lab rack 1")), out)
        out = fail(root, "/snmp set port=70000")
        check("snmp rejects bad port", "bad value for argument port" in out, out)
        out = fail(root, "/snmp set community=")
        check("snmp rejects empty community", "bad community" in out, out)
        out = fail(root, "/snmp set enabled=maybe")
        check("snmp rejects bad enabled", "bad value for argument enabled" in out, out)
        out = ok(root, "/snmp print")
        check("snmp unchanged after rejects",
              "port: 1161" in out and "community: monitor" in out and
              "enabled: yes" in out, out)
        out = ok(root, "/export")
        check("snmp configuration exported",
              '/snmp set enabled=yes port=1161 community="monitor" '
              'contact="ops@example.com" location="Lab rack 1"' in out, out)
        out = ok(root, "/snmp print")
        check("snmp settings persist in new process", "port: 1161" in out, out)

        # --- netwatch -------------------------------------------------------
        out = ok(root, '/tool netwatch add host=10.0.2.2 interval=1m30s '
                       'up-script="/system identity print" '
                       'down-script="/system logging action add name=down target=memory" '
                       'comment=gateway')
        out = ok(root, "/tool netwatch print")
        check("netwatch entry added",
              "10.0.2.2" in out and "unknown" in out and "1m30s" in out, out)
        out = ok(root, "/tool netwatch print detail")
        check("netwatch detail fields",
              'host="10.0.2.2"' in out and "interval=1m30s" in out and
              "status=unknown" in out and 'up-script="/system identity print"' in out and
              'down-script="/system logging action add name=down target=memory"' in out and
              "checks=0" in out and 'comment="gateway"' in out, out)
        out = fail(root, "/tool netwatch add host=bad_host!")
        check("netwatch rejects bad host", "host is required" in out, out)
        out = fail(root, "/tool netwatch add host=10.0.2.3 interval=xyz")
        check("netwatch rejects bad interval", "bad interval: xyz" in out, out)
        out = fail(root, "/tool netwatch add host=10.0.2.3 interval=2d")
        check("netwatch rejects out of range interval",
              "interval is out of range" in out, out)
        out = ok(root, "/tool netwatch add host=10.0.2.3 interval=1m")
        out = ok(root, "/tool netwatch print")
        check("second netwatch entry listed", "10.0.2.2" in out and "10.0.2.3" in out, out)
        out = ok(root, '/tool netwatch set 1 interval=45s '
                       'up-script="/system identity set name=NetUp"')
        out = ok(root, "/tool netwatch print detail")
        check("netwatch set updates fields",
              'host="10.0.2.3"' in out and "interval=45s" in out and
              'up-script="/system identity set name=NetUp"' in out, out)
        out = ok(root, "/export")
        check("netwatch configuration exported",
              '/tool netwatch add host="10.0.2.2" interval="1m30s" '
              'up-script="/system identity print" '
              'down-script="/system logging action add name=down target=memory"' in out and
              '/tool netwatch add host="10.0.2.3" interval="45s" '
              'up-script="/system identity set name=NetUp"' in out, out)
        out = ok(root, "/tool netwatch disable 0")
        out = ok(root, "/tool netwatch print detail")
        check("netwatch disable works",
              "disabled=yes" in out and 'host="10.0.2.2"' in out, out)
        out = ok(root, "/tool netwatch enable 0")
        out = ok(root, "/tool netwatch add host=10.0.2.2 interval=2m")
        out = ok(root, "/tool netwatch print")
        check("netwatch add same host updates entry",
              out.count("10.0.2.2") == 1 and "2m" in out, out)
        out = fail(root, "/tool netwatch set 9 interval=1m")
        check("netwatch set rejects bad index", "no such netwatch entry 9" in out, out)
        out = ok(root, "/tool netwatch remove 1")
        out = ok(root, "/tool netwatch print")
        check("netwatch remove works", "10.0.2.3" not in out and "10.0.2.2" in out, out)
        out = ok(root, "/tool netwatch remove 0")
        out = ok(root, "/tool netwatch print")
        check("netwatch empty after remove", "10.0.2.2" not in out, out)

        # Reset SNMP to defaults: it then disappears from /export.
        out = ok(root, "/snmp set enabled=no port=161 community=public contact= location=")
        out = ok(root, "/export")
        check("snmp reset to defaults not exported",
              "/snmp set" not in out and "/tool netwatch add" not in out, out)

        # --- .rw package builder -------------------------------------------
        pkgdir = os.path.join(tmp, "pkgtest")
        os.makedirs(pkgdir, exist_ok=True)
        raw = os.path.join(pkgdir, "fake-binary")
        payload = b"\x7fELF\x02\x01\x01" + bytes(range(256)) * 3
        with open(raw, "wb") as f:
            f.write(payload)
        pkgout = os.path.join(pkgdir, "routerwr-mips.rw")
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts", "mkpackage.py"),
             "--version", "9.9.9", "--arch", "mips", "--binary", raw,
             "--out", pkgout],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
        expected = make_package(payload, "9.9.9", asset="routerwr-mips.rw",
                                arch="mips")
        got = open(pkgout, "rb").read() if os.path.exists(pkgout) else b""
        check("mkpackage builds the expected .rw container",
              r.returncode == 0 and got == expected and
              unpack_payload(got) == payload and
              b"RWRW1\nasset=routerwr-mips.rw\nversion=9.9.9\narch=mips\n" in got,
              r.stdout + repr(got[:160]))
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts", "mkpackage.py"),
             "--version", "9.9.9", "--arch", "mips", "--binary", raw,
             "--out", os.path.join(pkgdir, "routerwr-mips.raw")],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
        check("mkpackage rejects a non-.rw asset name",
              r.returncode != 0 and "plain .rw filename" in r.stdout, r.stdout)
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts", "mkpackage.py"),
             "--version", "9.9/9", "--arch", "mips", "--binary", raw,
             "--out", os.path.join(pkgdir, "routerwr-mips.rw")],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
        check("mkpackage rejects an invalid version",
              r.returncode != 0 and "invalid version" in r.stdout, r.stdout)

        print("\nHost license/update tests: %d PASS" % PASSES)
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
