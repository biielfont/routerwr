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
import socketserver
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


def serve_release(version, binary, base, sums_override=None, tag=None,
                  revokes=None, revoke_before=None, signed=True, update_key=None):
    """Publish a fixture release. The manifest is signed with the update test
    key unless signed=False (missing asset) or update_key is given."""
    h = hashlib.sha256(binary).hexdigest()
    sums = sums_override if sums_override is not None else "%s  routerwr-mips\n" % h
    for lic_id in (revokes or []):
        sums += "revoke %s\n" % lic_id
    if revoke_before is not None:
        sums += "revoke-before %d\n" % revoke_before
    notes = "What's new in %s (2026-12-16):\n\n*) update - fixture release;\n" % version
    assets = [
        {
            "name": "routerwr-mips",
            "content_type": "application/octet-stream",
            "size": len(binary),
            "browser_download_url": base + "/download/routerwr-mips",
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
        "/download/routerwr-mips": binary,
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
            "ROUTERWR_UPDATE_ASSET": "routerwr-mips",
        }
        serve_release(newer, binary, base)

        out = ok(root, "/system package update check-for-updates", extra=env)
        check("update check finds newer release",
              all(x in out for x in ("installed-version: %s" % version,
                                     "latest-version: %s" % newer,
                                     "status: new version available",
                                     "upgradable: yes")), out)
        out = ok(root, "/system package update print detail", extra=env)
        check("update print detail",
              all(x in out for x in ("download-url: %s/download/routerwr-mips" % base,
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
                              "routerwr-%s" % newer)
        check("binary staged without license",
              os.path.exists(staged) and open(staged, "rb").read() == binary,
              staged)

        # install with a valid license
        ok(root, "/system license import key=" + valid)
        out = ok(root, "/system package update install", extra=apply_env)
        check("update installed output",
              all(x in out for x in ("staged-update: yes",
                                     "staged-version: %s" % newer)), out)
        digest = hashlib.sha256(binary).hexdigest()
        check("staged binary present and identical",
              os.path.exists(staged) and open(staged, "rb").read() == binary, staged)
        out = ok(root, "/system package update print detail", extra=apply_env)
        check("staged details and boot apply",
              all(x in out for x in ("staged-file: " + staged,
                                     "staged-sha256: " + digest,
                                     "staged-status: active",
                                     "staged-update: yes")), out)
        check("staged update applied on boot",
              os.path.exists(target) and open(target, "rb").read() == binary and
              open(staged, "rb").read() == binary, out)
        check("target is executable", os.access(target, os.X_OK), target)

        # up to date feed
        serve_release(version, binary, base)
        out = ok(root, "/system package update check-for-updates", extra=env)
        check("update check up to date",
              "latest-version: %s" % version in out and "status: up to date" in out and
              "upgradable: no" in out, out)

        # newer feed with wrong checksum is rejected
        serve_release(newer, binary, base, sums_override="%s  routerwr-mips\n" % ("0" * 64))
        out = fail(root, "/system package update install", extra=apply_env)
        check("checksum mismatch rejected", "checksum mismatch" in out, out)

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
        check("tampered staged binary is not applied on boot",
              open(target, "rb").read() == b"old-target", out)
        ok(root, "/system package update install", extra=apply_env)
        sums_file = os.path.join(root, "etc", "routerwr", "upgrade", "SHA256SUMS")
        with open(sums_file, "a", encoding="utf-8") as f:
            f.write("revoke EVIL\n")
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

        # --- license revocation from a signed manifest ---------------------
        serve_release(newer, binary, base, revokes=["RW-TEST-0001"])
        out = ok(root, "/system package update check-for-updates", extra=env)
        check("signed revocation applied by check",
              "latest-version: %s" % newer in out, out)
        revoked_file = os.path.join(root, "etc", "routerwr.revoked")
        check("revocation list persisted",
              os.path.exists(revoked_file) and "RW-TEST-0001" in
              open(revoked_file, encoding="utf-8").read(), revoked_file)
        out = ok(root, "/system license print")
        check("revoked license reported",
              "status: revoked" in out and "license-id: RW-TEST-0001" in out, out)
        out = ok(root, "/system resource print")
        check("revoked license gives no features",
              "license: revoked" in out and "license-level: -" in out, out)
        # updates stay free even when the license was revoked
        out = ok(root, "/system package update install", extra=apply_env)
        check("revoked license still gets free updates",
              "staged-update: yes" in out and
              "staged-version: %s" % newer in out, out)
        out = fail(root, "/system license import key=" + valid)
        check("revoked license cannot be re-imported", "revoked" in out, out)

        # signed "revoke-before <unix>" lines are applied too (cutoff 1 keeps
        # the issued=1700000000 fixtures valid for the remaining checks)
        serve_release(newer, binary, base, revoke_before=1)
        out = ok(root, "/system package update check-for-updates", extra=env)
        before_file = os.path.join(root, "etc", "routerwr.revoked-before")
        check("manifest revoke-before persisted",
              os.path.exists(before_file) and
              open(before_file, encoding="utf-8").read().strip() == "1",
              before_file)

        fresh = L.make_license(key, "RW-TEST-0002", "Host Test 2", HWID, "pro",
                               None, 1700000000, 0)
        out = ok(root, "/system license import key=" + fresh)
        check("fresh license works after revocation",
              "imported license: id=RW-TEST-0002" in out, out)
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

        # --- offline revocation tokens -------------------------------------
        tok = L.make_revocation(key, rev_id="RW-PRO-0002")
        check("revocation token signed", tok.startswith("RW-REV1."), tok[:40])
        check("revocation tool verifies token",
              L.verify_revocation(L.public_key(key), tok) == "v=1;id=RW-PRO-0002",
              tok)
        out = fail(root2, "/system license revoke key=garbage")
        check("garbage revocation token rejected", "format" in out, out)
        out = ok(root2, "/system license revoke key=" + tok, extra=locked_env)
        check("offline revocation token applied",
              "status=revoked" in out and "access=locked" in out, out)
        out = ok(root2, "/system license print")
        check("offline-revoked license reported",
              "status: revoked" in out and "license-id: RW-PRO-0002" in out, out)
        out = fail(root2, "/system license import key=" + pro2,
                   extra=locked_env)
        check("offline-revoked license cannot be re-imported",
              "revoked" in out, out)

        later = L.make_license(key, "RW-PRO-0003", "Pro Host", HWID, "pro",
                               None, int(time.time()) + 20, 0)
        ok(root2, "/system license import key=" + later, extra=locked_env)
        out = ok(root2, "/system license print", extra=locked_env)
        check("new license after individual revocation is valid",
              "status: valid" in out and "license-id: RW-PRO-0003" in out, out)
        cutoff = int(time.time()) + 100
        tok_all = L.make_revocation(key, before=cutoff)
        check("revoke-all token created",
              L.verify_revocation(L.public_key(key), tok_all).startswith("v=1;before="),
              tok_all)
        out = ok(root2, "/system license revoke key=" + tok_all,
                 extra=locked_env)
        check("revoke-all locks the current license",
              "status=revoked" in out and "access=locked" in out, out)
        out = ok(root2, "/system license print", extra=locked_env)
        check("license issued before cutoff is revoked",
              "status: revoked" in out and "access: locked" in out, out)
        after = L.make_license(key, "RW-PRO-0004", "Pro Host Later", HWID,
                               "pro", None, cutoff + 1000, 0)
        out = ok(root2, "/system license import key=" + after,
                 extra=locked_env)
        out = ok(root2, "/system license print", extra=locked_env)
        check("license issued after cutoff survives revoke-all",
              "status: valid" in out and "license-id: RW-PRO-0004" in out, out)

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

        print("\nHost license/update tests: %d PASS" % PASSES)
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
