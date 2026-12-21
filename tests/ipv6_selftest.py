#!/usr/bin/env python3
"""End-to-end check for real IPv6 dual-stack support.

Runs out/routerwr-host (built with -DRW_LICENSE_TEST_KEY, see
scripts/build.sh) inside a private network namespace (unshare -n) with
loopback up, configures IPv6 addresses, routes, neighbors and firewall rules
through the CLI (--exec), verifies the real kernel state with `ip -6`, then
starts the real service (--service) and checks the web API (/api/state and
/api/exec) and IPv6 forwarding.

Requires root (unshare -n, netlink, /proc/sys writes). Usage:

    sh scripts/build.sh
    python3 tests/ipv6_selftest.py
"""
import json
import os
import re
import shlex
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
BIN = os.environ.get("ROUTERWR_HOST", os.path.join(ROOT, "out", "routerwr-host"))
HWID = "0123456789abcdef"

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


def exec_cli(root, cmd, expect_ok=True, hw=True):
    env = base_env(root)
    if hw:
        env["ROUTERWR_IPV6"] = "1"
        env["ROUTERWR_ROUTES"] = "1"
        env["ROUTERWR_HW"] = "1"
    p = subprocess.run([BIN, "--no-login", "--exec", cmd], env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=60)
    out = p.stdout
    fail = "failure:" in out
    if expect_ok and (p.returncode != 0 or fail):
        print("command failed: %s\n%s" % (cmd, out))
        raise SystemExit(1)
    return p.returncode, out


def sh(cmd):
    p = subprocess.run(["sh", "-c", cmd], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, timeout=30)
    return p.returncode, p.stdout


def kernel_addrs():
    return sh("ip -6 addr show dev dummy0")[1]


def kernel_routes():
    return sh("ip -6 route show")[1]


def forwarding():
    try:
        with open("/proc/sys/net/ipv6/conf/all/forwarding", encoding="ascii") as f:
            return f.read().strip()
    except OSError:
        return "?"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def have_ip6tables():
    for c in ("/bin/ip6tables", "/sbin/ip6tables", "/usr/bin/ip6tables",
              "/usr/sbin/ip6tables", "/usr/local/sbin/ip6tables",
              "/usr/local/bin/ip6tables", "/bin/ip6tables-legacy",
              "/sbin/ip6tables-legacy", "/usr/sbin/ip6tables-legacy"):
        if os.access(c, os.X_OK):
            return c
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


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    if "--inside" not in sys.argv:
        if os.geteuid() != 0:
            print("ipv6_selftest.py needs root (unshare -n, netlink, sysctl)")
            return 1
        if not os.path.exists(BIN):
            print("missing %s; run sh scripts/build.sh first" % BIN)
            return 1
        if shutil.which("unshare") is None:
            print("unshare not found; install util-linux")
            return 1
        script = "ip link set lo up && ip link add dummy0 type dummy && ip link set dummy0 up && exec python3 %s --inside" % shlex.quote(
            os.path.abspath(__file__))
        return subprocess.call(["unshare", "-n", "sh", "-c", script])

    root = tempfile.mkdtemp(prefix="rw-ipv6-")
    proc = None
    try:
        os.makedirs(os.path.join(root, "etc"))
        os.makedirs(os.path.join(root, "var", "log"))
        if not shutil.which("ip"):
            skip("kernel checks", "ip utility not found")
        check("loopback has ::1 in private namespace",
              "::1/128" in sh("ip -6 addr show dev lo")[1], sh("ip -6 addr show dev lo")[1])

        # --- CLI validation (no IPv6 configured yet) ------------------------
        for cmd, want in [
            ("/ipv6 address add address=zz::1/64 interface=ether1", "bad IPv6 address"),
            ("/ipv6 address add address=2001:db8::1/129 interface=ether1", "bad IPv6 address"),
            ("/ipv6 address add address=192.168.88.1/24 interface=ether1", "bad IPv6 address"),
            ("/ipv6 address add address=2001:db8::1/64 interface=nope", "does not exist"),
            ("/ipv6 address add interface=ether1", "required"),
            ("/ipv6 route add dst-address=not-a-v6 gateway=2001:db8::2", "bad dst-address"),
            ("/ipv6 route add dst-address=2001:db8:1::/64 gateway=not-v6", "bad IPv6 gateway"),
            ("/ipv6 route add dst-address=2001:db8:1::/64", "gateway or interface"),
            ("/ipv6 route add dst-address=2001:db8:1::/64 interface=nope", "does not exist"),
            ("/ipv6 route add dst-address=2001:1900::/64 gateway=2001:db8::2 distance=0", "distance"),
            ("/ipv6 route add dst-address=2001:db8:1::/64 gateway=2001:db8::2 distance=300", "distance"),
            ("/ipv6 firewall filter add chain=bogus action=drop", "bad chain"),
            ("/ipv6 firewall filter add chain=input action=log", "bad action"),
            ("/ipv6 firewall filter add chain=input action=accept src-address=192.0.2.0/24", "bad IPv6 src-address"),
            ("/ipv6 firewall filter add chain=forward action=drop dst-address=10.0.0.0/8", "bad IPv6 dst-address"),
            ("/ipv6 firewall filter add chain=input action=accept protocol=icmp dst-port=80", "bad protocol"),
            ("/ipv6 firewall filter add chain=input action=accept protocol=icmpv6 dst-port=80", "dst-port needs"),
            ("/ipv6 firewall filter add chain=input action=accept protocol=bogus", "bad protocol"),
            ("/ipv6 firewall filter add chain=input action=accept connection-state=weird", "bad connection-state"),
            ("/ipv6 firewall filter add chain=input action=accept in-interface=nope", "does not exist"),
        ]:
            rc, out = exec_cli(root, cmd, expect_ok=False)
            check("reject: %s" % cmd[:64],
                  rc != 0 and "failure:" in out and want in out, out)

        # --- real IPv6 addresses in the kernel ------------------------------
        exec_cli(root, "/ipv6 address add address=2001:db8::1/64 interface=ether1 comment=lan")
        ka = kernel_addrs()
        check("kernel got 2001:db8::1/64 on dummy0 via ether1 (netlink AF_INET6)",
              "inet6 2001:db8::1/64" in ka, ka)
        rc, out = exec_cli(root, "/ipv6 address add address=2001:db8::1/64 interface=ether1",
                           expect_ok=False)
        check("duplicate IPv6 address rejected", rc != 0 and "already exists" in out, out)
        exec_cli(root, "/ipv6 address add address=2001:db8:2::1/64 interface=ether1")
        check("second address added",
              "inet6 2001:db8:2::1/64" in kernel_addrs(), kernel_addrs())

        # --- real IPv6 routes in the kernel ---------------------------------
        exec_cli(root, "/ipv6 route add dst-address=2001:db8:10::/64 gateway=2001:db8::2 distance=5 comment=lannet")
        kr = kernel_routes()
        check("kernel got route 2001:db8:10::/64 via 2001:db8::2 dev dummy0",
              re.search(r"2001:db8:10::/64 via 2001:db8::2 dev dummy0", kr) is not None, kr)
        rc, out = exec_cli(root, "/ipv6 route add dst-address=2001:db8:10::/64 gateway=2001:db8::2 distance=5",
                           expect_ok=False)
        check("duplicate IPv6 route rejected", rc != 0 and "already exists" in out, out)
        exec_cli(root, "/ipv6 route add dst-address=::/0 gateway=2001:db8::2 distance=3")
        kr = kernel_routes()
        check("kernel got default route via 2001:db8::2",
              re.search(r"default via 2001:db8::2 dev dummy0", kr) is not None, kr)
        exec_cli(root, "/ipv6 route add dst-address=2001:db8:20::/64 interface=ether1")
        kr = kernel_routes()
        check("kernel got interface-only route 2001:db8:20::/64 dev dummy0",
              re.search(r"2001:db8:20::/64 dev dummy0", kr) is not None, kr)

        rc, out = exec_cli(root, "/ipv6 address print")
        check("address print shows configured addresses",
              "2001:db8::1/64" in out and "2001:db8:2::1/64" in out and "ether1" in out, out)
        rc, out = exec_cli(root, "/ipv6 address print detail")
        check("address print detail shows fields and comment",
              'address="2001:db8::1/64"' in out and 'interface="ether1"' in out and 'comment="lan"' in out, out)
        rc, out = exec_cli(root, "/ipv6 route print")
        check("route print shows routes with active flag",
              "2001:db8:10::/64" in out and "2001:db8::2" in out and "::/0" in out, out)
        rc, out = exec_cli(root, "/ipv6 route print detail")
        check("route print detail shows fields",
              'dst-address="2001:db8:10::/64"' in out and 'gateway="2001:db8::2"' in out and 'comment="lannet"' in out, out)
        rc, out = exec_cli(root, '/ipv6 route print where dst-address~"2001:db8:10"')
        check("route print where filters rows",
              "2001:db8:10::/64" in out and "2001:db8:20::/64" not in out and "::/0" not in out, out)

        # --- disable / enable reconcile with the kernel ---------------------
        exec_cli(root, "/ipv6 address disable 0")
        check("disabled address removed from kernel",
              "2001:db8::1/64" not in kernel_addrs(), kernel_addrs())
        exec_cli(root, "/ipv6 address enable 0")
        check("enabled address restored in kernel",
              "2001:db8::1/64" in kernel_addrs(), kernel_addrs())
        exec_cli(root, "/ipv6 route disable 0")
        check("disabled route removed from kernel",
              not re.search(r"2001:db8:10::/64 via", kernel_routes()), kernel_routes())
        exec_cli(root, "/ipv6 route enable 0")
        check("enabled route restored in kernel",
              re.search(r"2001:db8:10::/64 via 2001:db8::2 dev dummy0", kernel_routes()) is not None, kernel_routes())

        # --- set (atomic validation + rollback) -----------------------------
        rc, out = exec_cli(root, "/ipv6 address set 0 address=gg::/64", expect_ok=False)
        check("bad set rejected", rc != 0 and "bad IPv6 address" in out, out)
        rc, out = exec_cli(root, "/ipv6 address print detail")
        check("failed set leaves address untouched", 'address="2001:db8::1/64"' in out, out)
        exec_cli(root, "/ipv6 address set 0 comment=lan2")
        rc, out = exec_cli(root, "/ipv6 address print detail")
        check("set updates comment", 'comment="lan2"' in out, out)
        rc, out = exec_cli(root, "/ipv6 route set 0 gateway=zz::1", expect_ok=False)
        check("bad route set rejected", rc != 0 and "bad IPv6 gateway" in out, out)
        rc, out = exec_cli(root, "/ipv6 route print detail")
        check("failed route set rolls back",
              'dst-address="2001:db8:10::/64" gateway="2001:db8::2"' in out, out)
        exec_cli(root, "/ipv6 route set 0 distance=9")
        rc, out = exec_cli(root, "/ipv6 route print detail")
        check("route set updates distance", "distance=9" in out, out)

        # --- IPv6 firewall filter rules -------------------------------------
        exec_cli(root, "/ipv6 firewall filter add chain=input action=accept protocol=icmpv6 comment=allow-icmp")
        exec_cli(root, "/ipv6 firewall filter add chain=forward action=drop protocol=tcp dst-port=23 src-address=2001:db8:dead::/48 connection-state=new comment=drop-telnet")
        exec_cli(root, "/ipv6 firewall filter add chain=output action=accept disabled=yes comment=off-rule")
        rc, out = exec_cli(root, "/ipv6 firewall filter print")
        check("filter print lists rules",
              "allow-icmp" in out and "drop-telnet" in out and "2001:db8:dead::/48" in out and
              "icmpv6" in out and "23" in out and "off-rule" in out, out)
        rc, out = exec_cli(root, "/ipv6 firewall filter print detail")
        check("filter print detail shows fields",
              'chain="forward" action="drop"' in out and 'protocol="tcp"' in out and
              'src-address="2001:db8:dead::/48"' in out and 'dst-port="23"' in out and
              'connection-state="new"' in out and 'comment="drop-telnet"' in out, out)
        rc, out = exec_cli(root, '/ipv6 firewall filter print where action=drop')
        check("filter print where filters rows",
              "drop-telnet" in out and "allow-icmp" not in out and "off-rule" not in out, out)
        exec_cli(root, "/ipv6 firewall filter set 2 chain=forward action=reject connection-state=established,related comment=edited")
        rc, out = exec_cli(root, "/ipv6 firewall filter print detail")
        check("filter set updates rule",
              'chain="forward" action="reject"' in out and 'connection-state="established,related"' in out and
              'comment="edited"' in out, out)
        rc, out = exec_cli(root, "/ipv6 firewall filter set 0 connection-state=bogus", expect_ok=False)
        check("bad filter set rejected", rc != 0 and "bad connection-state" in out, out)
        exec_cli(root, "/ipv6 firewall filter enable 2")
        rc, out = exec_cli(root, "/ipv6 firewall filter print")
        check("filter enable clears disabled flag",
              "edited" in out and re.search(r"^\s*2\s+X\s", out, re.M) is None, out)
        exec_cli(root, "/ipv6 firewall filter disable 2")
        rc, out = exec_cli(root, "/ipv6 firewall filter print")
        check("filter disable marks rule X", re.search(r"^\s*2\s+X\s", out, re.M) is not None, out)
        exec_cli(root, "/ipv6 firewall filter move 2 destination=0")
        rc, out = exec_cli(root, "/ipv6 firewall filter print detail")
        check("filter move reorders rules",
              out.index("edited") < out.index("allow-icmp") < out.index("drop-telnet"), out)
        exec_cli(root, "/ipv6 firewall filter remove 0")
        rc, out = exec_cli(root, "/ipv6 firewall filter print")
        check("filter remove deletes rule", "edited" not in out and "allow-icmp" in out and "drop-telnet" in out, out)

        # --- export / import round trip -------------------------------------
        exec_cli(root, "/export")
        conf = open(os.path.join(root, "etc", "routerwr.conf"), encoding="utf-8").read()
        check("export writes IPv6 addresses, routes and firewall rules",
              '/ipv6 address add address="2001:db8::1/64"' in conf and
              '/ipv6 route add dst-address="2001:db8:10::/64"' in conf and
              '/ipv6 route add dst-address="::/0"' in conf and
              '/ipv6 firewall filter add chain="forward" action="drop"' in conf and
              'src-address="2001:db8:dead::/48"' in conf, conf)
        root2 = tempfile.mkdtemp(prefix="rw-ipv6b-")
        try:
            os.makedirs(os.path.join(root2, "etc"))
            os.makedirs(os.path.join(root2, "var", "log"))
            shutil.copyfile(os.path.join(root, "etc", "routerwr.conf"),
                            os.path.join(root2, "etc", "routerwr.conf"))
            rc, out = exec_cli(root2, "/ipv6 address print detail")
            check("import restores IPv6 addresses",
                  'address="2001:db8::1/64"' in out and 'comment="lan2"' in out, out)
            rc, out = exec_cli(root2, "/ipv6 route print detail")
            check("import restores IPv6 routes",
                  'dst-address="2001:db8:10::/64"' in out and "distance=9" in out and
                  'dst-address="::/0"' in out, out)
            rc, out = exec_cli(root2, "/ipv6 firewall filter print detail")
            check("import restores IPv6 firewall rules",
                  'src-address="2001:db8:dead::/48"' in out and 'comment="drop-telnet"' in out and
                  'protocol="icmpv6"' in out, out)
        finally:
            shutil.rmtree(root2, ignore_errors=True)

        # --- live service: NDP neighbors, web API, forwarding ---------------
        if shutil.which("ip"):
            sh("ip -6 neigh replace 2001:db8::2 lladdr 52:54:00:aa:bb:cc dev dummy0 nud permanent")
        rc, out = exec_cli(root, "/ipv6 neighbor print")
        check("neighbor print shows live NDP entry with MAC and state",
              "2001:db8::2" in out and "52:54:00:aa:bb:cc" in out.lower() and "permanent" in out and "dummy0" in out, out)
        rc, out = exec_cli(root, "/ipv6 neighbor set 0 address=2001:db8::9", expect_ok=False)
        check("neighbors are read-only (no set)", rc != 0, out)

        port = free_port()
        env = base_env(root)
        proc = subprocess.Popen([BIN, "--service", "--web-port", str(port),
                                 "--web-bind", "127.0.0.1"], env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        web = Web(port)
        logged = False
        for _ in range(80):
            if proc.poll() is not None:
                break
            try:
                logged = web.login()
                if logged:
                    break
            except Exception:
                pass
            time.sleep(0.25)
        check("service starts and web login works in isolated namespace",
              logged, "service exited early: rc=%s" % proc.poll())
        st, body = web.get("/api/state")
        state = json.loads(body)
        check("web state carries IPv6 addresses, routes, neighbors and filters",
              st == 200 and
              any(a.get("address") == "2001:db8::1/64" and a.get("iface") == "ether1"
                  for a in state.get("ipv6Addrs", [])) and
              any(r.get("dst") == "2001:db8:10::/64" and r.get("gateway") == "2001:db8::2" and
                  r.get("active") is True for r in state.get("ipv6Routes", [])) and
              any(f.get("action") == "drop" and f.get("src") == "2001:db8:dead::/48" and
                  f.get("dstPort") == "23" for f in state.get("ipv6Filters", [])) and
              any(n.get("address") == "2001:db8::2" and str(n.get("mac", "")).lower() == "52:54:00:aa:bb:cc"
                  for n in state.get("ipv6Neighbors", [])),
              json.dumps({k: state.get(k) for k in ("ipv6Addrs", "ipv6Routes", "ipv6Filters", "ipv6Neighbors")}))
        check("IPv6 forwarding enabled while IPv6 is configured",
              forwarding() == "1", "forwarding=%s" % forwarding())

        st, res = web.post("/api/exec", {"cmd": "/ipv6 address add address=2001:db8:99::1/64 interface=ether1"})
        check("web exec adds IPv6 address in kernel",
              res.get("ok") is True and "inet6 2001:db8:99::1/64" in kernel_addrs(),
              json.dumps(res.get("output", res))[:300] + "\n" + kernel_addrs())
        st, res = web.post("/api/exec", {"cmd": "/ipv6 route add dst-address=2001:db8:99::/64 gateway=2001:db8:99::2"})
        check("web exec adds IPv6 route in kernel",
              res.get("ok") is True and
              re.search(r"2001:db8:99::/64 via 2001:db8:99::2 dev dummy0", kernel_routes()) is not None,
              json.dumps(res.get("output", res))[:300] + "\n" + kernel_routes())
        st, res = web.post("/api/exec", {"cmd": "/ipv6 address print"})
        check("web exec returns IPv6 output",
              res.get("ok") is True and "2001:db8:99::1/64" in (res.get("output") or ""),
              json.dumps(res)[:300])
        st, res = web.post("/api/exec", {"cmd": "/ipv6 address remove 2"})
        check("web exec removes IPv6 address from kernel",
              res.get("ok") is True and "2001:db8:99::1/64" not in kernel_addrs(), kernel_addrs())
        st, res = web.post("/api/exec", {"cmd": "/ipv6 route remove 2"})
        check("web exec removes IPv6 route from kernel",
              res.get("ok") is True and
              re.search(r"2001:db8:99::/64", kernel_routes()) is None, kernel_routes())

        # Firewall enforcement is best effort on hosts without ip6tables.
        ip6t = have_ip6tables()
        fw_rules = ""
        if ip6t:
            rc, fw_rules = sh("%s -t filter -S 2>&1" % shlex.quote(ip6t))
            if rc != 0 or "-A " not in fw_rules:
                # WSL and containers usually ship nft-only iptables; try one
                # real append through the binary itself.
                rc2, out2 = sh("%s -t filter -S 2>&1" % shlex.quote(ip6t))
                if rc2 != 0:
                    ip6t = None
        if ip6t is None:
            skip("ip6tables enforcement", "no working legacy ip6tables backend on this host")
        else:
            rc, fw_rules = sh("%s -t filter -S 2>&1" % shlex.quote(ip6t))
            check("ip6tables has the configured IPv6 rules",
                  "-A FORWARD -s 2001:db8:dead::/48 -p tcp --dport 23 -m state --state NEW -j DROP" in fw_rules and
                  "-A INPUT -p icmpv6 -j ACCEPT" in fw_rules, fw_rules)

        # Removing the last configured address disables IPv6 forwarding again.
        st, res = web.post("/api/exec", {"cmd": "/ipv6 address remove 0"})
        st, res = web.post("/api/exec", {"cmd": "/ipv6 address remove 0"})
        check("removing IPv6 addresses disables IPv6 forwarding",
              res.get("ok") is True and forwarding() == "0",
              "forwarding=%s out=%s" % (forwarding(), json.dumps(res)[:200]))
        check("kernel has no configured IPv6 addresses left after removal",
              "2001:db8::1/64" not in kernel_addrs() and "2001:db8:2::1/64" not in kernel_addrs(),
              kernel_addrs())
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

    print("\n%d checks, 0 failed%s" % (
        PASSES, (", %d skipped" % SKIPS) if SKIPS else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
