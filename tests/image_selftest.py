#!/usr/bin/env python3
"""Installer and installed-system test for the x86_64 ISO (BIOS and, when
available, UEFI).

For each firmware:
  1. Boot the ISO with an empty virtual disk attached and answer the installer
     prompts through the QEMU monitor (sendkey): select the disk, confirm the
     erase, wait for the installer to partition/format (FAT32), copy the kernel,
     initramfs, RouterWR binary and GRUB files, and reboot (QEMU is started
     with -no-reboot, so the reboot ends the first VM).
  2. Boot the same disk alone (no CD-ROM): the installed system must come up,
     serve the web UI, get a DHCP lease on ether1, and accept configuration
     changes (identity and admin password) through /api/exec.
  3. Reboot the installed system cleanly (/system reboot) and boot it again:
     the identity and the new password must have been persisted on the disk,
     and the old empty password must be rejected.

Requires out/routerwr-x86_64.iso (sh scripts/mkimage-x86.sh),
qemu-system-x86_64 and qemu-img. UEFI is exercised when OVMF firmware is
installed (set ROUTERWR_IMAGE_SKIP_UEFI=1 to skip it, or
ROUTERWR_IMAGE_ONLY=bios|uefi). Every VM and temporary file is cleaned up.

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
QEMU_IMG = shutil.which("qemu-img")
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


def read_text(path):
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def wait_serial(path, needles, timeout, proc):
    """Wait until any needle appears in the serial log (or QEMU exits)."""
    deadline = time.time() + timeout
    text = ""
    while time.time() < deadline:
        text = read_text(path)
        for needle in needles:
            if needle in text:
                return needle
        if proc.poll() is not None:
            return None
        time.sleep(0.4)
    return None


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)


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


def monitor_sendkey(sock_path, timeout=20):
    s = socket.socket(socket.AF_UNIX)
    deadline = time.time() + timeout
    while True:
        try:
            s.connect(sock_path)
            break
        except OSError:
            if time.time() > deadline:
                raise
            time.sleep(0.3)
    time.sleep(0.3)

    def send(key):
        s.sendall(("sendkey %s\n" % key).encode())
        time.sleep(0.2)

    return send, s


def start_vm(logdir, label, fw_args, disk, port, cdrom, monitor=None):
    serial_log = os.path.join(logdir, "serial-%s.log" % label)
    qlog = os.path.join(logdir, "qemu-%s.log" % label)
    cmd = [
        QEMU, "-M", "pc", "-m", "512", "-display", "none", "-no-reboot",
        "-drive", "file=%s,if=virtio,format=qcow2" % disk,
        "-serial", "file:" + serial_log,
    ]
    if port is not None:
        cmd += ["-nic", "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:%d-:80" % port]
    else:
        cmd += ["-nic", "none"]
    if cdrom:
        cmd += ["-boot", "d", "-cdrom", ISO]
    else:
        cmd += ["-boot", "c"]
    if monitor is not None:
        cmd += ["-monitor", "unix:%s,server,nowait" % monitor]
    cmd += fw_args
    qf = open(qlog, "wb")
    proc = subprocess.Popen(cmd, stdout=qf, stderr=subprocess.STDOUT)
    return proc, qf, serial_log, qlog


def http_open(base, opener, path, data=None, timeout=10):
    req = urllib.request.Request(base + path)
    if data is not None:
        req.data = urllib.parse.urlencode(data).encode()
        req.method = "POST"
    with opener.open(req, timeout=timeout) as r:
        return r.geturl(), r.read().decode("utf-8", "replace")


def login_opener(base, user, password):
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    url, body = http_open(base, opener, "/login", {"username": user, "password": password})
    return opener, url, body


def wait_web(base, proc, timeout=180):
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        if proc.poll() is not None:
            return False, "qemu exited with %s" % proc.returncode
        try:
            with urllib.request.urlopen(base + "/login", timeout=3) as r:
                page = r.read().decode("utf-8", "replace")
                if r.status == 200 and "RouterWR" in page:
                    return True, ""
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            last = str(e)
        time.sleep(1.5)
    return False, last or "timeout"


def run_firmware(label, use_uefi, ver):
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
    disk = os.path.join(logdir, "disk.qcow2")
    subprocess.run([QEMU_IMG, "create", "-f", "qcow2", disk, "512M"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs = []
    qfiles = []

    def boot(cycle, port, cdrom, monitor=None):
        proc, qf, slog, qlog = start_vm(
            logdir, "%s-%s" % (cycle, label.lower()), fw_args, disk, port,
            cdrom, monitor)
        procs.append(proc)
        qfiles.append(qf)
        return proc, slog, qlog

    try:
        # --- 1. installer ---------------------------------------------------
        proc, slog, qlog = boot("iso", None, True,
                                os.path.join(logdir, "monitor.sock"))
        needle = wait_serial(slog, ["Install to disk [1]: ", "Select disk"], 180, proc)
        check("[%s] installer boots and asks for the target disk" % label,
              needle is not None, read_text(slog)[-2000:])
        installed = False
        send = None
        msock = None
        if needle is not None:
            send, msock = monitor_sendkey(os.path.join(logdir, "monitor.sock"))
            send("ret")
            needle = wait_serial(slog, ["erase all data on it? [y/N]: "], 60, proc)
            check("[%s] installer asks to confirm erasing the disk" % label,
                  needle is not None, read_text(slog)[-2000:])
        if needle is not None:
            send("y")
            send("ret")
            msock.close()
            try:
                proc.wait(timeout=300)
            except subprocess.TimeoutExpired:
                pass
            text = read_text(slog)
            installed = (proc.poll() is not None and
                         ("installed on /dev/vda" in text) and
                         ("RouterWR %s installed" % ver in text))
            check("[%s] installer writes the disk and reboots" % label,
                  installed, text[-2000:])

        if not installed:
            return

        # --- 2. first boot from disk ---------------------------------------
        port = free_port()
        base = "http://127.0.0.1:%d" % port
        proc, slog, qlog = boot("disk1", port, False)
        ok, err = wait_web(base, proc)
        check("[%s] installed system boots from disk and serves the web UI" % label,
              ok, err + "\n" + read_text(slog)[-1500:])
        if not ok:
            return
        opener, url, body = login_opener(base, "admin", "")
        check("[%s] default empty admin password logs in on the installed system" % label,
              "sidenav" in body and "error=1" not in url, url)
        state = json.loads(http_open(base, opener, "/api/state")[1])
        check("[%s] /api/state works after install" % label,
              state.get("identity") == "RouterWR" and
              state.get("version") == ver and
              any(i.get("name") == "ether1" for i in state.get("interfaces", [])),
              "%s" % {k: state.get(k) for k in ("identity", "version")})
        deadline = time.time() + 40
        lease = ""
        while time.time() < deadline:
            lease = json.loads(http_open(base, opener, "/api/exec",
                                         {"cmd": "/ip address print"})[1]).get("output", "")
            if "10.0.2.15" in lease:
                break
            time.sleep(1)
        check("[%s] installed system DHCP client on ether1 got a lease" % label,
              "10.0.2.15" in lease, lease[:500])
        r1 = json.loads(http_open(base, opener, "/api/exec",
                                  {"cmd": "/system identity set name=DiskRouter"})[1])
        r2 = json.loads(http_open(base, opener, "/api/exec",
                                  {"cmd": "/user set admin password=persist123"})[1])
        check("[%s] configuration changes accepted on the installed system" % label,
              r1.get("ok") and r2.get("ok"), "%s %s" % (r1, r2))
        clean = False
        try:
            http_open(base, opener, "/api/exec", {"cmd": "/system reboot"}, timeout=5)
        except Exception:
            pass
        try:
            proc.wait(timeout=90)
            clean = True
        except subprocess.TimeoutExpired:
            pass
        check("[%s] installed system reboots cleanly" % label,
              clean and proc.returncode == 0, "rc=%s" % proc.returncode)
        if not clean:
            return

        # --- 3. second boot: persistence -----------------------------------
        port = free_port()
        base = "http://127.0.0.1:%d" % port
        proc, slog, qlog = boot("disk2", port, False)
        ok, err = wait_web(base, proc)
        check("[%s] installed system boots again from disk" % label,
              ok, err + "\n" + read_text(slog)[-1500:])
        if not ok:
            return
        opener0, url0, body0 = login_opener(base, "admin", "")
        check("[%s] old empty password is rejected after password change" % label,
              "error=1" in url0 and "sidenav" not in body0, url0)
        opener1, url1, body1 = login_opener(base, "admin", "persist123")
        check("[%s] new admin password persists across reboot" % label,
              "sidenav" in body1 and "error=1" not in url1, url1)
        state = json.loads(http_open(base, opener1, "/api/state")[1])
        check("[%s] identity and configuration persist across reboot" % label,
              state.get("identity") == "DiskRouter", "%s" % state.get("identity"))
        out = http_open(base, opener1, "/api/exec", {"cmd": "/system identity print"})[1]
        check("[%s] CLI via web works on the installed system" % label,
              "name: DiskRouter" in out, out[:400])
        try:
            http_open(base, opener1, "/api/exec", {"cmd": "/system reboot"}, timeout=5)
        except Exception:
            pass
        try:
            proc.wait(timeout=90)
        except subprocess.TimeoutExpired:
            pass
    finally:
        for proc in procs:
            stop(proc)
        for qf in qfiles:
            qf.close()
        if FAILED:
            for path in sorted(os.listdir(logdir)):
                if path.endswith(".log"):
                    text = read_text(os.path.join(logdir, path))
                    print("--- %s %s (tail) ---" % (label, path))
                    print(text[-3000:])
        if not os.environ.get("ROUTERWR_IMAGE_KEEP"):
            shutil.rmtree(logdir, ignore_errors=True)
        else:
            print("kept:", logdir)


def main():
    if not QEMU or not QEMU_IMG:
        print("SKIP  qemu-system-x86_64/qemu-img not found")
        return 0
    if not os.path.exists(ISO):
        print("SKIP  no %s; run sh scripts/mkimage-x86.sh" % ISO)
        return 0

    only = os.environ.get("ROUTERWR_IMAGE_ONLY", "").lower()
    if only not in ("", "bios", "uefi"):
        print("invalid ROUTERWR_IMAGE_ONLY=%s" % only)
        return 2
    ver = router_version()
    if only in ("", "bios"):
        run_firmware("BIOS", False, ver)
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
            run_firmware("UEFI", True, ver)

    print("\nImage test: %d PASS / %d FAIL" % (PASSES, FAILED))
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
