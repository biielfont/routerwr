#!/usr/bin/env python3
"""Boot the x86_64 live ISO in QEMU (BIOS and, when available, UEFI).

Requires out/routerwr-x86_64.iso (sh scripts/mkimage-x86.sh) and
qemu-system-x86_64. The VM gets a user-mode NIC with hostfwd to the RouterWR
web UI; the image preloads a DHCP client on ether1, so the test logs in with
the default empty admin password, reads /api/state and runs CLI commands
through /api/exec. UEFI is exercised when OVMF firmware is installed (set
ROUTERWR_IMAGE_SKIP_UEFI=1 to skip it, or ROUTERWR_IMAGE_ONLY=bios|uefi).
QEMU is always terminated before exit.

Usage:
    python3 tests/image_selftest.py
    ROUTERWR_IMAGE=/path/to/iso python3 tests/image_selftest.py
"""
import http.cookiejar
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ISO = os.environ.get("ROUTERWR_IMAGE", os.path.join(ROOT, "out", "routerwr-x86_64.iso"))
QEMU = shutil.which("qemu-system-x86_64")
PASSES = 0
FAILED = 0


def check(name, cond, detail=""):
    global PASSES, FAILED
    if cond:
        PASSES += 1
        print("PASS  %s" % name)
    else:
        FAILED += 1
        print("FAIL  %s\n%s" % (name, detail))


def router_version():
    src = open(os.path.join(ROOT, "src", "util.h"), encoding="utf-8").read()
    m = re.search(r'^#define RW_VERSION "([^"]+)"', src, re.M)
    return m.group(1) if m else "?"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http_get(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.status, r.read().decode("utf-8", "replace")


def find_uefi(logdir):
    """Return (firmware_args, description) for OVMF, or None."""
    combined = ("/usr/share/ovmf/OVMF.fd", "/usr/share/OVMF/OVMF.fd")
    for path in combined:
        if os.path.exists(path):
            return ["-bios", path], path
    pairs = [
        ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
        ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
        ("/usr/share/ovmf/OVMF_CODE_4M.fd", "/usr/share/ovmf/OVMF_VARS_4M.fd"),
        ("/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"),
        ("/usr/share/edk2/x64/OVMF_CODE.fd", "/usr/share/edk2/x64/OVMF_VARS.fd"),
    ]
    for code, vars_src in pairs:
        if os.path.exists(code) and os.path.exists(vars_src):
            vars_dst = os.path.join(logdir, "OVMF_VARS.fd")
            shutil.copyfile(vars_src, vars_dst)
            args = [
                "-drive",
                "if=pflash,format=raw,readonly=on,file=" + code,
                "-drive",
                "if=pflash,format=raw,file=" + vars_dst,
            ]
            return args, "%s + %s" % (code, vars_src)
    return None


def run_boot(label, use_uefi):
    logdir = tempfile.mkdtemp(prefix="rw-image-%s-" % label.lower())
    fw_args = []
    if use_uefi:
        uefi = find_uefi(logdir)
        if uefi is None:
            shutil.rmtree(logdir, ignore_errors=True)
            print("SKIP  [UEFI] OVMF firmware not found")
            return
        fw_args, desc = uefi
        print("UEFI firmware: %s" % desc)
    port = free_port()
    serial_log = os.path.join(logdir, "serial.log")
    qlog = os.path.join(logdir, "qemu.log")
    base = "http://127.0.0.1:%d" % port
    cmd = [
        QEMU, "-M", "pc", "-m", "512", "-display", "none", "-no-reboot",
        "-boot", "d", "-cdrom", ISO,
        "-serial", "file:" + serial_log,
        "-nic", "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:%d-:80" % port,
    ] + fw_args
    qf = open(qlog, "wb")
    proc = subprocess.Popen(cmd, stdout=qf, stderr=subprocess.STDOUT)
    try:
        body = None
        deadline = time.time() + 180
        last_err = ""
        while time.time() < deadline:
            if proc.poll() is not None:
                last_err = "qemu exited with %s" % proc.returncode
                break
            try:
                status, page = http_get(base + "/login", timeout=3)
                if status == 200 and "RouterWR" in page:
                    body = page
                    break
            except (urllib.error.URLError, OSError, TimeoutError) as e:
                last_err = str(e)
            time.sleep(2)
        check("[%s] live ISO boots and serves RouterWR login" % label,
              body is not None, last_err)
        if body is not None:
            cj = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(cj))
            form = urllib.parse.urlencode(
                {"username": "admin", "password": ""}).encode()
            opener.open(urllib.request.Request(base + "/login", data=form,
                                               method="POST"), timeout=5).read()
            state = json.loads(opener.open(base + "/api/state", timeout=5).read())
            ver = router_version()
            check("[%s] web login and /api/state work in the image" % label,
                  state.get("identity") == "RouterWR" and
                  state.get("version") == ver and
                  any(i.get("name") == "ether1" for i in state.get("interfaces", [])),
                  "%s" % {k: state.get(k) for k in ("identity", "version", "interfaces")})
            out = opener.open(urllib.request.Request(
                base + "/api/exec",
                data=urllib.parse.urlencode({"cmd": "/ip address print"}).encode(),
                method="POST"), timeout=5).read().decode("utf-8", "replace")
            check("[%s] image DHCP client on ether1 got a lease" % label,
                  "10.0.2.15" in out, out[:600])
            out = opener.open(urllib.request.Request(
                base + "/api/exec",
                data=urllib.parse.urlencode({"cmd": "/system identity print"}).encode(),
                method="POST"), timeout=5).read().decode("utf-8", "replace")
            check("[%s] CLI via web works in the image" % label,
                  "name: RouterWR" in out, out[:400])
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
        qf.close()
        if FAILED:
            for kind, path in (("serial", serial_log), ("qemu", qlog)):
                try:
                    text = open(path, "rb").read().decode("utf-8", "replace")
                except OSError:
                    continue
                print("--- %s %s log (tail) ---" % (label, kind))
                print(text[-3000:])
        shutil.rmtree(logdir, ignore_errors=True)


def main():
    if not QEMU:
        print("SKIP  qemu-system-x86_64 not found")
        return 0
    if not os.path.exists(ISO):
        print("SKIP  no %s; run sh scripts/mkimage-x86.sh" % ISO)
        return 0

    only = os.environ.get("ROUTERWR_IMAGE_ONLY", "").lower()
    if only not in ("", "bios", "uefi"):
        print("invalid ROUTERWR_IMAGE_ONLY=%s" % only)
        return 2
    if only in ("", "bios"):
        run_boot("BIOS", False)
    if only in ("", "uefi") and not os.environ.get("ROUTERWR_IMAGE_SKIP_UEFI"):
        probe = tempfile.mkdtemp(prefix="rw-uefi-")
        try:
            uefi = find_uefi(probe)
        finally:
            shutil.rmtree(probe, ignore_errors=True)
        if uefi is None:
            if only == "uefi":
                print("FAIL  OVMF firmware not found")
                return 1
            print("SKIP  [UEFI] OVMF firmware not found")
        else:
            run_boot("UEFI", True)

    print("\nImage test: %d PASS / %d FAIL" % (PASSES, FAILED))
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
