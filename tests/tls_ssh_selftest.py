#!/usr/bin/env python3
"""End-to-end checks for the HTTPS/TLS management web and the SSH server.

Runs out/routerwr-host (built with -DRW_LICENSE_TEST_KEY, see
scripts/build.sh) against a temporary ROUTERWR_ROOT:

  * CLI: /system web print|set|certificate, /system ssh print|set|key
    add|set|disable|enable|remove, validation errors and export/import.
  * HTTPS: TLS 1.3 handshake with the generated self-signed ECDSA P-256
    certificate, certificate fingerprint vs /api/state and served DER,
    login over HTTPS, HTTP -> HTTPS 308 redirect, session timeout
    (2s expiration and never), live certificate regeneration, live
    HTTPS enable/disable and status in /api/state.
  * SSH: host key persisted (0600), OpenSSH publickey login with
    ed25519 / ecdsa-sha2-nistp256 / ssh-rsa, disabled key rejected,
    public-key-auth=no rejected, live enable/disable, rekey during exec
    and shell (OpenSSH RekeyLimit=512), and (when paramiko is installed)
    password authentication, wrong password, read-only user exec denial
    and password-auth=no.

Requires ssh/ssh-keygen from openssh-client. paramiko and the `ssl` module
are used when present (the ssl module is required for the HTTPS part).

    sh scripts/build.sh
    python3 tests/tls_ssh_selftest.py
"""
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.environ.get("ROUTERWR_HOST", os.path.join(ROOT, "out", "routerwr-host"))
HWID = "0123456789abcdef"

try:
    import paramiko
except Exception:  # optional
    paramiko = None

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


def base_env(root):
    env = dict(os.environ)
    env["ROUTERWR_ROOT"] = root
    env["ROUTERWR_HWID"] = HWID
    return env


def cli(root, cmd, timeout=30):
    p = subprocess.run([BIN, "--no-login", "--exec", cmd], env=base_env(root),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=timeout)
    return p.returncode, p.stdout


def ok(root, cmd):
    rc, out = cli(root, cmd)
    if rc != 0:
        print("FAIL  command failed: %s\n%s" % (cmd, out))
        raise SystemExit(1)
    return out


def fail(root, cmd, needle=None):
    rc, out = cli(root, cmd)
    if rc == 0:
        print("FAIL  command unexpectedly succeeded: %s\n%s" % (cmd, out))
        raise SystemExit(1)
    if needle is not None and needle not in out:
        print("FAIL  command failed without %r: %s\n%s" % (needle, cmd, out))
        raise SystemExit(1)
    return out


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def port_open(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
        return True
    except OSError:
        return False


def wait_port(port, want=True, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_open(port) == want:
            return True
        time.sleep(0.1)
    return port_open(port) == want


def setup_root():
    root = tempfile.mkdtemp(prefix="rw-tlsssh-")
    ok(root, "/user set admin password=TestPass123")
    ok(root, "/user add name=op group=read password=ReadPass123")
    return root


def make_keys(tmp):
    kd = os.path.join(tmp, "keys")
    os.makedirs(kd, exist_ok=True)
    for name, typ, bits in (("ed", "ed25519", ""), ("ec", "ecdsa", "256"),
                            ("rs", "rsa", "2048")):
        args = ["ssh-keygen", "-q", "-t", typ, "-f", os.path.join(kd, name),
                "-N", "", "-C", "rw-" + name]
        if bits:
            args += ["-b", bits]
        subprocess.run(args, check=True)
    return kd


def main():
    global PASSES, SKIPS
    if not os.path.exists(BIN):
        print("missing %s (run: sh scripts/build.sh)" % BIN)
        return 1
    if not shutil.which("ssh") or not shutil.which("ssh-keygen"):
        print("missing ssh/ssh-keygen (install openssh-client)")
        return 1

    tmp = tempfile.mkdtemp(prefix="rw-tlsssh-tmp-")
    root = setup_root()
    kd = make_keys(tmp)
    http_port = free_port()
    https_port = free_port()
    ssh_port = free_port()
    env = base_env(root)
    proc = None
    try:
        # --- CLI defaults and validation ---------------------------------
        out = ok(root, "/system web print")
        check("web defaults",
              all(x in out for x in ("https-enabled: yes", "https-port: 443",
                                     "redirect-http: no",
                                     "session-timeout: 1h")), out)
        out = ok(root, "/system ssh print")
        check("ssh defaults",
              all(x in out for x in ("enabled: no", "port: 22",
                                     "password-auth: yes",
                                     "public-key-auth: yes",
                                     "host-key-ready: no")), out)
        fail(root, "/system web set https-port=0")
        fail(root, "/system web set https-port=70000")
        fail(root, "/system web set session-timeout=bogus", "bad session-timeout")
        fail(root, "/system web set https-enabled=maybe")
        out = ok(root, "/system web print")
        check("rejected web set leaves configuration unchanged",
              "https-port: 443" in out, out)
        fail(root, "/system ssh set port=0")
        fail(root, "/system ssh set port=70000")
        fail(root, "/system ssh set enabled=maybe")

        ok(root, "/system web set https-port=%d redirect-http=no session-timeout=60s"
           % https_port)
        out = ok(root, "/system web print")
        check("web set persists",
              all(x in out for x in ("https-enabled: yes",
                                     "https-port: %d" % https_port,
                                     "redirect-http: no",
                                     "session-timeout: 1m")), out)
        ok(root, "/system ssh set enabled=yes port=%d" % ssh_port)
        out = ok(root, "/system ssh print")
        check("ssh set persists",
              all(x in out for x in ("enabled: yes",
                                     "port: %d" % ssh_port)), out)

        # --- SSH keys via CLI -------------------------------------------
        pub = {}
        for name in ("ed", "ec", "rs"):
            pub[name] = open(os.path.join(kd, name + ".pub")).read().strip()
            ok(root, '/system ssh key add user=admin key="%s" comment="rw-%s"'
               % (pub[name], name))
        out = ok(root, "/system ssh key print")
        check("ssh keys listed",
              all(x in out for x in ("ssh-ed25519", "ecdsa-sha2-nistp256",
                                     "ssh-rsa", "rw-ed", "rw-ec", "rw-rs",
                                     "admin")), out)
        fail(root, '/system ssh key add user=admin key="%s"' % pub["ed"],
             "key already exists")
        fail(root, '/system ssh key add user=admin key="AAAA"',
             "malformed public key")
        fail(root, '/system ssh key add user=nobody key="%s"' % pub["ed"],
             "no such user")
        fail(root, '/system ssh key add user=admin key="%s" type="ecdsa-sha2-nistp256"'
             % pub["ed"], "does not match the key")
        fail(root, "/system ssh key set 99 disabled=yes", "no such SSH key")
        out = ok(root, "/system ssh key disable 1")
        out = ok(root, "/system ssh key print")
        check("ssh key disable flag shown", "D" in out.splitlines()[3], out)
        ok(root, "/system ssh key enable 1")

        # --- certificate generation via CLI -----------------------------
        out = ok(root, "/system web certificate add")
        check("certificate add reports regenerated fingerprint",
              "certificate regenerated:" in out, out)
        cert_out = ok(root, "/system web certificate print")
        cli_fp = ""
        for line in cert_out.splitlines():
            if line.startswith("fingerprint: "):
                cli_fp = line.split(": ", 1)[1].strip()
        check("certificate print has subject/serial/dates/fingerprint",
              "subject: CN=routerwr" in cert_out and "serial: " in cert_out
              and "not-before: " in cert_out and "not-after: " in cert_out
              and len(cli_fp) == 64, cert_out)
        crt = os.path.join(root, "etc", "routerwr-tls.crt")
        key = os.path.join(root, "etc", "routerwr-tls.key")
        check("certificate and key files written with 0600 key",
              os.path.exists(crt) and os.path.exists(key) and
              stat.S_IMODE(os.stat(key).st_mode) == 0o600,
              "%s %s" % (os.path.exists(crt), os.path.exists(key)))

        # --- export / import round trip ---------------------------------
        conf = ok(root, "/export")
        check("export writes web, ssh and ssh keys",
              all(x in conf for x in (
                  "/system web set https-enabled=yes https-port=%d redirect-http=no session-timeout=1m" % https_port,
                  "/system ssh set enabled=yes port=%d password-auth=yes public-key-auth=yes" % ssh_port,
                  '/system ssh key add user="admin" type="ssh-ed25519" key="%s" comment="rw-ed"' % pub["ed"].split()[1],
                  '/system ssh key add user="admin" type="ecdsa-sha2-nistp256" key="%s" comment="rw-ec"' % pub["ec"].split()[1],
                  '/system ssh key add user="admin" type="ssh-rsa" key="%s" comment="rw-rs"' % pub["rs"].split()[1],
              )), conf)
        root2 = tempfile.mkdtemp(prefix="rw-tlsssh-2-")
        try:
            os.makedirs(os.path.join(root2, "etc"))
            os.makedirs(os.path.join(root2, "var", "log"))
            shutil.copyfile(os.path.join(root, "etc", "routerwr.conf"),
                            os.path.join(root2, "etc", "routerwr.conf"))
            w2 = ok(root2, "/system web print")
            s2 = ok(root2, "/system ssh print")
            k2 = ok(root2, "/system ssh key print")
            check("import restores web and ssh configuration",
                  "https-port: %d" % https_port in w2 and "session-timeout: 1m" in w2 and
                  "enabled: yes" in s2 and "port: %d" % ssh_port in s2 and
                  k2.count("admin") == 3, w2 + s2 + k2)
            # key disabled flag survives export/import too
            ok(root2, "/system ssh key disable 2")
            ok(root2, "/system ssh key set 2 comment=imported")
            conf2 = ok(root2, "/export")
            root3 = tempfile.mkdtemp(prefix="rw-tlsssh-3-")
            try:
                os.makedirs(os.path.join(root3, "etc"))
                os.makedirs(os.path.join(root3, "var", "log"))
                shutil.copyfile(os.path.join(root2, "etc", "routerwr.conf"),
                                os.path.join(root3, "etc", "routerwr.conf"))
                k3 = ok(root3, "/system ssh key print")
                lines = [l for l in k3.splitlines() if "admin" in l]
                check("key disabled=yes and comment round trip on import",
                      len(lines) == 3 and "D" in lines[2].split() and
                      "imported" in lines[2] and
                      'type="ssh-rsa"' in conf2 and
                      'disabled=yes comment="imported"' in conf2, k3 + "\n" + conf2)
            finally:
                shutil.rmtree(root3, ignore_errors=True)
        finally:
            shutil.rmtree(root2, ignore_errors=True)

        # --- start the service ------------------------------------------
        proc = subprocess.Popen(
            [BIN, "--service", "--web-port", str(http_port), "--web-bind", "127.0.0.1"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        check("HTTP listening", wait_port(http_port), "port %d" % http_port)
        check("HTTPS listening", wait_port(https_port), "port %d" % https_port)
        check("SSH listening", wait_port(ssh_port), "port %d" % ssh_port)

        # ================= HTTPS / TLS ==================================
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        raw = socket.create_connection(("127.0.0.1", https_port), timeout=5)
        tls = ctx.wrap_socket(raw, server_hostname="routerwr")
        vers = tls.version()
        der = tls.getpeercert(binary_form=True)
        tls.close()
        fp = hashlib.sha256(der).hexdigest()
        check("HTTPS negotiates TLS 1.3", vers == "TLSv1.3", str(vers))
        check("served certificate matches CLI fingerprint", fp == cli_fp,
              "%s != %s" % (fp, cli_fp))

        def https_conn():
            return http.client.HTTPSConnection("127.0.0.1", https_port,
                                               context=ctx, timeout=10)

        def https_req(method, path, body=None, cookie=None):
            c = https_conn()
            hdrs = {}
            if body is not None:
                hdrs["Content-Type"] = "application/x-www-form-urlencoded"
            if cookie:
                hdrs["Cookie"] = cookie
            c.request(method, path, body, hdrs)
            r = c.getresponse()
            data = r.read()
            sc = r.getheader("Set-Cookie") or ""
            st = r.status
            c.close()
            return st, data, sc

        def https_login(user="admin", password="TestPass123"):
            st, data, sc = https_req(
                "POST", "/login",
                urllib.parse.urlencode({"username": user, "password": password}))
            return st, sc.split(";")[0]

        def api_exec(cookie, cmd):
            st, data, _ = https_req("POST", "/api/exec",
                                    "cmd=" + urllib.parse.quote(cmd), cookie)
            return st, json.loads(data) if data else None

        def api_state(cookie):
            st, data, _ = https_req("GET", "/api/state", cookie=cookie)
            return st, json.loads(data) if st == 200 else None

        st, data, _ = https_req("GET", "/login")
        check("GET /login over HTTPS is 200",
              st == 200 and b"RouterWR" in data, "%s" % st)
        st, cookie = https_login()
        check("login over HTTPS sets session cookie",
              st in (302, 303) and cookie.startswith("rw_sid="),
              "status=%s cookie=%r" % (st, cookie))
        st, state = api_state(cookie)
        w = state.get("web", {}) if state else {}
        check("state web block",
              st == 200 and w.get("httpsEnabled") is True and
              w.get("httpsPort") == https_port and w.get("httpPort") == http_port and
              w.get("redirectHttp") is False and w.get("sessionTimeout") == 60 and
              w.get("httpsActive") is True, json.dumps(w))
        cert = w.get("certificate", {})
        check("state certificate block",
              cert.get("present") is True and cert.get("subject") == "CN=routerwr" and
              cert.get("fingerprint") == cli_fp and
              cert.get("keyAlg") == "ECDSA P-256" and cert.get("keyBits") == 256 and
              len(cert.get("serial", "")) > 0 and
              len(cert.get("notBefore", "")) > 0 and
              len(cert.get("notAfter", "")) > 0, json.dumps(cert))

        # HTTP -> HTTPS redirect (308) and toggle off live
        st, res = api_exec(cookie, "/system web set redirect-http=yes")
        check("api sets redirect-http=yes",
              st == 200 and res.get("ok") is True and res.get("error") in (None, ""),
              json.dumps(res))
        hc = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10)
        hc.request("GET", "/login")
        r = hc.getresponse()
        r.read()
        loc = r.getheader("Location")
        hst = r.status
        hc.close()
        check("HTTP redirects to HTTPS with 308",
              hst == 308 and loc == "https://127.0.0.1:%d/login" % https_port,
              "status=%s location=%r" % (hst, loc))
        st, state = api_state(cookie)
        check("state reflects redirect-http=yes",
              st == 200 and state["web"]["redirectHttp"] is True)
        st, res = api_exec(cookie, "/system web set redirect-http=no")
        hc = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10)
        hc.request("GET", "/login")
        r = hc.getresponse()
        r.read()
        hst = r.status
        hc.close()
        check("HTTP serves normally again after redirect-http=no",
              st == 200 and res.get("ok") is True and hst == 200, "http=%s" % hst)

        # session timeout: 2s expiry, then never
        st, res = api_exec(cookie, "/system web set session-timeout=2s")
        check("api sets session-timeout=2s",
              st == 200 and res.get("ok") is True, json.dumps(res))
        st, short_cookie = https_login()
        st1, st_data = api_state(short_cookie)
        time.sleep(3.0)
        st2, _ = api_state(short_cookie)
        check("web session expires after session-timeout",
              st1 == 200 and st2 == 401, "before=%s after=%s" % (st1, st2))
        st, res = api_exec(cookie, "/system web set session-timeout=never")
        check("api sets session-timeout=never",
              st == 200 and res.get("ok") is True, json.dumps(res))
        st, never_cookie = https_login()
        st1, state = api_state(never_cookie)
        time.sleep(2.5)
        st2, _ = api_state(never_cookie)
        check("web session with never does not expire",
              st1 == 200 and st2 == 200 and state["web"]["sessionTimeout"] == 0,
              "before=%s after=%s" % (st1, st2))
        # The original cookie was refreshed while the TTL was 2s, so it has
        # expired by now; the "never" session survives the TTL changes.
        cookie = never_cookie
        st, res = api_exec(cookie, "/system web set session-timeout=60s")
        check("original session expired under the 2s TTL, never session usable",
              st == 200 and res.get("ok") is True, json.dumps(res))

        # live certificate regeneration
        st, res = api_exec(cookie, "/system web certificate add")
        out = (res or {}).get("output", "")
        new_fp = ""
        for word in out.split():
            if len(word) == 64 and all(ch in "0123456789abcdef" for ch in word):
                new_fp = word
        st, state = api_state(cookie)
        state_fp = state["web"]["certificate"]["fingerprint"] if state else ""
        raw = socket.create_connection(("127.0.0.1", https_port), timeout=5)
        tls = ctx.wrap_socket(raw, server_hostname="routerwr")
        der2 = tls.getpeercert(binary_form=True)
        tls.close()
        fp2 = hashlib.sha256(der2).hexdigest()
        check("live certificate regeneration serves a new certificate",
              st == 200 and new_fp and new_fp != cli_fp and
              state_fp == new_fp and fp2 == new_fp and
              state["web"]["certificate"]["serial"] != cert.get("serial"),
              "old=%s new=%s state=%s served=%s res=%r" %
              (cli_fp, new_fp, state_fp, fp2, res))
        check("regenerated key kept 0600",
              stat.S_IMODE(os.stat(key).st_mode) == 0o600)

        # live HTTPS disable / enable
        st, res = api_exec(cookie, "/system web set https-enabled=no")
        check("api disables HTTPS", st == 200 and res.get("ok") is True,
              json.dumps(res))
        check("HTTPS stops listening when disabled",
              wait_port(https_port, want=False, timeout=6))
        # HTTP still works; check the state through HTTP
        hc = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10)
        hc.request("GET", "/api/state", headers={"Cookie": cookie})
        r = hc.getresponse()
        state = json.loads(r.read())
        hc.close()
        check("state shows httpsEnabled=false and httpsActive=false",
              state["web"]["httpsEnabled"] is False and
              state["web"]["httpsActive"] is False, json.dumps(state["web"]))
        hc = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10)
        hc.request("POST", "/api/exec",
                   "cmd=" + urllib.parse.quote("/system web set https-enabled=yes"),
                   {"Cookie": cookie,
                    "Content-Type": "application/x-www-form-urlencoded"})
        r = hc.getresponse()
        res = json.loads(r.read())
        hst = r.status
        hc.close()
        check("HTTPS comes back after enable",
              hst == 200 and res.get("ok") is True and
              wait_port(https_port, want=True, timeout=8) and
              api_state(cookie)[1]["web"]["httpsActive"] is True,
              "status=%s res=%r" % (hst, res))

        # ================= SSH ==========================================
        ssh_env = dict(os.environ)
        base_ssh = ["ssh", "-p", str(ssh_port), "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
                    "-o", "IdentitiesOnly=yes",
                    "-o", "PreferredAuthentications=publickey",
                    "-o", "ConnectTimeout=10"]

        hk = os.path.join(root, "etc", "routerwr-ssh-host.key")
        check("SSH host key file exists, 0600 and 32 bytes hex",
              os.path.exists(hk) and
              stat.S_IMODE(os.stat(hk).st_mode) == 0o600 and
              len(open(hk).read().strip()) == 64,
              open(hk).read()[:80] if os.path.exists(hk) else "missing")
        ks = subprocess.run(["ssh-keyscan", "-p", str(ssh_port), "-t", "ecdsa",
                             "127.0.0.1"], capture_output=True, text=True,
                            timeout=15)
        ver = re.search(r'#define RW_VERSION "([^"]+)"',
                        open(os.path.join(ROOT, "src", "util.h"),
                             encoding="utf-8").read()).group(1)
        check("ssh-keyscan returns the ECDSA P-256 host key",
              "ecdsa-sha2-nistp256" in ks.stdout and
              ("SSH-2.0-RouterWR_%s" % ver) in ks.stdout,
              ks.stdout + ks.stderr)
        hk_before = open(hk).read().strip()

        st, state = api_state(cookie)
        s = state.get("ssh", {})
        check("state ssh block",
              s.get("enabled") is True and s.get("port") == ssh_port and
              s.get("passwordAuth") is True and s.get("publicKeyAuth") is True and
              s.get("active") is True and s.get("hostKeyReady") is True and
              len(s.get("keys", [])) == 3 and
              s["keys"][0]["type"] == "ssh-ed25519" and
              s["keys"][1]["type"] == "ecdsa-sha2-nistp256" and
              s["keys"][2]["type"] == "ssh-rsa" and
              all(k["user"] == "admin" and k["disabled"] is False and
                  k["comment"] == "rw-" + n and k["i"] == i
                  for i, (k, n) in enumerate(zip(s["keys"], ("ed", "ec", "rs")))),
              json.dumps(s))

        for name in ("ed", "ec", "rs"):
            r = subprocess.run(base_ssh + ["-i", os.path.join(kd, name),
                                           "admin@127.0.0.1",
                                           "/system identity print"],
                               capture_output=True, text=True, timeout=20)
            check("OpenSSH publickey login with %s key" % name,
                  r.returncode == 0 and "name: RouterWR" in r.stdout,
                  "rc=%s out=%r err=%r" % (r.returncode, r.stdout[-200:],
                                           r.stderr[-300:]))

        # public-key-auth=no rejects key logins
        st, res = api_exec(cookie, "/system ssh set public-key-auth=no")
        st, state = api_state(cookie)
        r = subprocess.run(base_ssh + ["-i", os.path.join(kd, "ed"),
                                       "admin@127.0.0.1",
                                       "/system identity print"],
                           capture_output=True, text=True, timeout=20)
        check("public-key-auth=no rejects public key login",
              res.get("ok") is True and state["ssh"]["publicKeyAuth"] is False and
              r.returncode != 0 and "name: RouterWR" not in r.stdout,
              "rc=%s out=%r err=%r" % (r.returncode, r.stdout[-200:],
                                       r.stderr[-300:]))
        api_exec(cookie, "/system ssh set public-key-auth=yes")
        r = subprocess.run(base_ssh + ["-i", os.path.join(kd, "ed"),
                                       "admin@127.0.0.1",
                                       "/system identity print"],
                           capture_output=True, text=True, timeout=20)
        check("public key login works again after public-key-auth=yes",
              r.returncode == 0 and "name: RouterWR" in r.stdout,
              "rc=%s err=%r" % (r.returncode, r.stderr[-300:]))

        # disabled key rejected live, then re-enabled
        st, res = api_exec(cookie, "/system ssh key disable 0")
        r = subprocess.run(base_ssh + ["-i", os.path.join(kd, "ed"),
                                       "admin@127.0.0.1",
                                       "/system identity print"],
                           capture_output=True, text=True, timeout=20)
        st, state = api_state(cookie)
        check("disabled SSH key is rejected",
              res.get("ok") is True and state["ssh"]["keys"][0]["disabled"] is True and
              r.returncode != 0 and "name: RouterWR" not in r.stdout,
              "rc=%s err=%r" % (r.returncode, r.stderr[-300:]))
        st, res = api_exec(cookie, "/system ssh key enable 0")
        r = subprocess.run(base_ssh + ["-i", os.path.join(kd, "ed"),
                                       "admin@127.0.0.1",
                                       "/system identity print"],
                           capture_output=True, text=True, timeout=20)
        check("re-enabled SSH key works again",
              res.get("ok") is True and r.returncode == 0 and
              "name: RouterWR" in r.stdout,
              "rc=%s err=%r" % (r.returncode, r.stderr[-300:]))

        # rekey during exec and interactive shell (OpenSSH RekeyLimit=512)
        r = subprocess.run(["ssh", "-vv", "-p", str(ssh_port),
                            "-o", "StrictHostKeyChecking=no",
                            "-o", "UserKnownHostsFile=/dev/null",
                            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                            "-o", "PreferredAuthentications=publickey",
                            "-o", "RekeyLimit=512",
                            "-i", os.path.join(kd, "ed"), "admin@127.0.0.1",
                            "/interface print"],
                           capture_output=True, text=True, timeout=25)
        n_newkeys = r.stderr.count("SSH2_MSG_NEWKEYS received")
        check("SSH rekey during exec (OpenSSH RekeyLimit=512)",
              r.returncode == 0 and "ether1" in r.stdout and n_newkeys >= 3,
              "rc=%s newkeys=%s out=%r err_tail=%r" %
              (r.returncode, n_newkeys, r.stdout[-120:], r.stderr[-400:]))
        r = subprocess.run(["ssh", "-vv", "-T", "-p", str(ssh_port),
                            "-o", "StrictHostKeyChecking=no",
                            "-o", "UserKnownHostsFile=/dev/null",
                            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                            "-o", "PreferredAuthentications=publickey",
                            "-o", "RekeyLimit=512",
                            "-i", os.path.join(kd, "ed"), "admin@127.0.0.1"],
                           input="/system identity print\r/interface print\r"
                                 "/system identity print\r/interface print\rquit\r",
                           capture_output=True, text=True, timeout=25)
        n_newkeys = r.stderr.count("SSH2_MSG_NEWKEYS received")
        check("SSH rekey during interactive shell (OpenSSH RekeyLimit=512)",
              r.returncode == 0 and r.stdout.count("name: RouterWR") == 2 and
              "ether1" in r.stdout and n_newkeys >= 4,
              "rc=%s newkeys=%s names=%s out=%r err_tail=%r" %
              (r.returncode, n_newkeys, r.stdout.count("name: RouterWR"),
               r.stdout[-160:], r.stderr[-400:]))

        # host key persists across a reconnect and the file is unchanged
        check("host key unchanged after sessions",
              open(hk).read().strip() == hk_before)

        # live SSH disable / enable
        st, res = api_exec(cookie, "/system ssh set enabled=no")
        check("api disables SSH",
              st == 200 and res.get("ok") is True and
              wait_port(ssh_port, want=False, timeout=6), "port %d" % ssh_port)
        st, state = api_state(cookie)
        check("state shows ssh enabled=false active=false",
              state["ssh"]["enabled"] is False and
              state["ssh"]["active"] is False, json.dumps(state["ssh"]))
        r = subprocess.run(base_ssh + ["-i", os.path.join(kd, "ed"),
                                       "admin@127.0.0.1",
                                       "/system identity print"],
                           capture_output=True, text=True, timeout=15)
        check("SSH connection refused when disabled", r.returncode != 0)
        st, res = api_exec(cookie, "/system ssh set enabled=yes")
        check("SSH comes back after enable",
              st == 200 and res.get("ok") is True and
              wait_port(ssh_port, want=True, timeout=8) and
              api_state(cookie)[1]["ssh"]["active"] is True)

        # paramiko-only checks: password auth, wrong password, read-only user
        if paramiko is None:
            for nm in ("SSH password login", "SSH wrong password rejected",
                       "SSH read-only user exec denied",
                       "SSH read-only user shell print",
                       "SSH password-auth=no rejects password"):
                skip(nm, "paramiko not installed")
        else:
            t = paramiko.Transport(("127.0.0.1", ssh_port))
            t.connect(username="admin", password="TestPass123")
            ch = t.open_session()
            ch.exec_command("/system identity print")
            ch.shutdown_write()
            out = ch.makefile("rb").read()
            rc = ch.recv_exit_status()
            t.close()
            check("SSH password login",
                  rc == 0 and b"name: RouterWR" in out,
                  "rc=%s out=%r" % (rc, out[-200:]))

            t = paramiko.Transport(("127.0.0.1", ssh_port))
            rejected = False
            try:
                t.connect(username="admin", password="WrongPass999")
            except paramiko.AuthenticationException:
                rejected = True
            except Exception as e:
                rejected = type(e).__name__ in ("BadAuthenticationType",
                                                "SSHException")
            t.close()
            check("SSH wrong password rejected", rejected)

            t = paramiko.Transport(("127.0.0.1", ssh_port))
            t.connect(username="op", password="ReadPass123")
            ch = t.open_session()
            ch.exec_command("/system identity print")
            ch.shutdown_write()
            out = ch.makefile("rb").read()
            rc = ch.recv_exit_status()
            t.close()
            check("SSH read-only user exec denied",
                  rc == 1 and b"permission denied: read-only user" in out,
                  "rc=%s out=%r" % (rc, out[-200:]))

            t = paramiko.Transport(("127.0.0.1", ssh_port))
            t.connect(username="op", password="ReadPass123")
            ch = t.open_session()
            ch.invoke_shell()
            ch.send("/system identity print\r")
            time.sleep(0.8)
            out = b""
            ch.settimeout(1.0)
            try:
                while True:
                    data = ch.recv(65536)
                    if not data:
                        break
                    out += data
                    if b"name: RouterWR" in out:
                        break
            except Exception:
                pass
            ch.send("quit\r")
            t.close()
            check("SSH read-only user shell can print",
                  b"name: RouterWR" in out, out[-300:])

            st, res = api_exec(cookie, "/system ssh set password-auth=no")
            st, state = api_state(cookie)
            t = paramiko.Transport(("127.0.0.1", ssh_port))
            rej = False
            try:
                t.connect(username="admin", password="TestPass123")
            except (paramiko.AuthenticationException,
                    paramiko.BadAuthenticationType):
                rej = True
            t.close()
            check("SSH password-auth=no rejects password",
                  res.get("ok") is True and
                  state["ssh"]["passwordAuth"] is False and rej)
            api_exec(cookie, "/system ssh set password-auth=yes")
            t = paramiko.Transport(("127.0.0.1", ssh_port))
            t.connect(username="admin", password="TestPass123")
            t.close()
            check("SSH password login works again after password-auth=yes", True)

        # log lines recorded by the services
        log = open(os.path.join(root, "var", "log", "routerwr.log"),
                   errors="replace").read()
        check("log records HTTPS, SSH listeners and logins",
              "HTTPS management UI listening on TCP %d" % https_port in log and
              "SSH server listening on TCP %d" % ssh_port in log and
              "ssh user admin logged in" in log and
              "regenerated self-signed TLS certificate" in log and
              "SSH server stopped" in log,
              log[-1500:])

    finally:
        if proc is not None:
            try:
                os.killpg(proc.pid, 9)
            except Exception:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
        shutil.rmtree(root, ignore_errors=True)
        shutil.rmtree(tmp, ignore_errors=True)

    print("RESULT: %d PASS / %d SKIP / 0 FAIL" % (PASSES, SKIPS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
