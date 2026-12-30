#!/usr/bin/env python3
"""Multi-architecture self-test for RouterWR.

Runs every out/routerwr-<arch> binary that is present through QEMU user-mode
emulation (qemu-aarch64, qemu-arm, qemu-i386, qemu-riscv64, qemu-ppc) and checks
that the static binary actually runs the CLI and reports the right architecture,
right update asset name and a working --service/--web-port parsing.

Usage:
    sh scripts/build-arch.sh          # or RW_NO_INITRAMFS=1 sh scripts/build-arch.sh
    python3 tests/arch_selftest.py

Set ROUTERWR_ARCHES="arm64 i686" to restrict the list.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import socket

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "out")

# arch suffix -> (emulator, uname machine, expected asset name)
ARCHES = [
    ("arm64", "qemu-aarch64", "aarch64", "routerwr-arm64.rw"),
    ("armhf", "qemu-arm", "armv7l", "routerwr-armhf.rw"),
    ("i686", "qemu-i386", "i686", "routerwr-i686.rw"),
    ("riscv64", "qemu-riscv64", "riscv64", "routerwr-riscv64.rw"),
    ("powerpc", "qemu-ppc", "ppc", "routerwr-powerpc.rw"),
]
HOST = ("x86_64", None, "x86_64", "routerwr-x86_64.rw")

PASSES = 0


def check(name, cond, detail=""):
    global PASSES
    if not cond:
        print("FAIL  %s\n%s" % (name, detail))
        raise SystemExit(1)
    PASSES += 1
    print("PASS  %s" % name)


def run(prefix, binary, args, root, extra=None, cwd=None):
    env = dict(os.environ)
    env["ROUTERWR_ROOT"] = root
    env["ROUTERWR_HWID"] = "0123456789abcdef"
    if extra:
        env.update(extra)
    p = subprocess.run(prefix + [binary] + args, env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, timeout=60, cwd=cwd)
    return p.returncode, p.stdout


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def serve_feed(asset):
    """Tiny standalone HTTP server (separate process so qemu-user does not
    matter) that serves a fake GitHub release JSON with one asset."""
    import http.server
    import json
    import threading
    state = {"port": None, "stop": False}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = json.dumps({
                "tag_name": "v99.0.0",
                "name": "v99.0.0",
                "body": "test",
                "assets": [
                    {"name": asset, "browser_download_url":
                     "http://127.0.0.1/download/%s" % asset},
                    {"name": "SHA256SUMS", "browser_download_url":
                     "http://127.0.0.1/download/SHA256SUMS"},
                    {"name": "SHA256SUMS.sig", "browser_download_url":
                     "http://127.0.0.1/download/SHA256SUMS.sig"},
                ],
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    state["port"] = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, state


def main():
    only = os.environ.get("ROUTERWR_ARCHES", "").split()
    entries = []
    host = os.path.join(OUT, "routerwr-x86_64")
    if os.path.exists(host) and (not only or "x86_64" in only):
        entries.append((HOST[0], [], host, HOST[2], HOST[3]))
    for name, emu, machine, asset in ARCHES:
        if only and name not in only:
            continue
        binary = os.path.join(OUT, "routerwr-" + name)
        if not os.path.exists(binary):
            print("SKIP  %s (no %s)" % (name, os.path.basename(binary)))
            continue
        q = shutil.which(emu)
        if not q:
            print("SKIP  %s (no %s)" % (name, emu))
            continue
        entries.append((name, [q], binary, machine, asset))
    if not entries:
        print("no architecture binaries found; run sh scripts/build-arch.sh")
        return 1

    for name, prefix, binary, machine, asset in entries:
        root = tempfile.mkdtemp(prefix="rw-arch-")
        try:
            os.makedirs(os.path.join(root, "etc"))
            os.makedirs(os.path.join(root, "var", "log"))
            rc, out = run(prefix, binary, ["--version"], root)
            check("%s --version" % name, rc == 0 and "RouterWR 0." in out, out)

            rc, res = run(prefix, binary, ["--no-login", "--exec",
                                           "/system resource print"], root)
            check("%s architecture-name %s" % (name, machine),
                  rc == 0 and ("architecture-name: %s" % machine) in res, res)
            check("%s reports board-name" % name,
                  rc == 0 and ("board-name: " in res), res)

            # Config round trip: set, export, read back from disk.
            # Only test builds (-DRW_LICENSE_TEST_KEY, e.g. build-arch.sh
            # without RW_RELEASE) honour ROUTERWR_ROOT; release builds write
            # /etc/routerwr.conf and ignore the environment override, so the
            # on-disk read-back is skipped when the sandbox has no config file.
            rc, out = run(prefix, binary, ["--no-login", "--exec",
                                           "/system identity set name=Arch-%s" % name], root)
            rc, out = run(prefix, binary, ["--no-login", "--exec", "/export"], root)
            conf = os.path.join(root, "etc", "routerwr.conf")
            test_build = os.path.exists(conf)
            if test_build:
                saved = open(conf, encoding="utf-8").read()
                check("%s config save/export" % name,
                      rc == 0 and (("# Portable RouterWR configuration" in saved) and
                                   ('name="Arch-%s"' % name) in saved), out[:400])
            else:
                check("%s export config" % name,
                      rc == 0 and "# Portable RouterWR configuration" in out,
                      out[:400])
                print("SKIP  %s config read-back from disk (release binary "
                      "ignores ROUTERWR_ROOT; writes /etc/routerwr.conf)" % name)

            # Bad command must fail with the usual error and non-zero exit.
            rc, out = run(prefix, binary, ["--no-login", "--exec", "/ip pool add name=x ranges=bad"], root)
            check("%s failure exit code" % name, rc != 0 and "failure:" in out, out)

            # --web-port validation works before any service starts.
            rc, out = run(prefix, binary, ["--web-port", "0", "--version"], root)
            check("%s rejects bad --web-port" % name, rc != 0 and "--web-port" in out, out)
            rc, out = run(prefix, binary, ["--help"], root)
            check("%s --help lists --service" % name, rc == 0 and "--service" in out, out)

            # Update asset selection: fake release with only this arch's asset.
            # ROUTERWR_UPDATE_URL only exists in test-key builds; a release
            # binary would query the real GitHub feed, so skip it there.
            if test_build:
                srv, st = serve_feed(asset)
                try:
                    url = "http://127.0.0.1:%d/latest" % st["port"]
                    rc, out = run(prefix, binary, ["--no-login", "--exec",
                                                   "/system package update check-for-updates"],
                                  root, extra={"ROUTERWR_UPDATE_URL": url})
                    rc2, det = run(prefix, binary, ["--no-login", "--exec",
                                                    "/system package update print detail"],
                                   root, extra={"ROUTERWR_UPDATE_URL": url})
                finally:
                    srv.shutdown()
                    srv.server_close()
                check("%s update picks %s" % (name, asset),
                      rc == 0 and rc2 == 0 and "latest-version: 99.0.0" in out and
                      ("download-url: http://127.0.0.1/download/%s" % asset) in det,
                      (out[-400:] + "\n" + det[-600:]))
            else:
                print("SKIP  %s update asset selection (needs a test-key build: "
                      "ROUTERWR_UPDATE_URL is not honoured by release binaries)" % name)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    print("\n%d checks, 0 failed" % PASSES)
    print("architecture binaries OK: %s" % ", ".join(e[0] for e in entries))
    return 0


if __name__ == "__main__":
    sys.exit(main())
