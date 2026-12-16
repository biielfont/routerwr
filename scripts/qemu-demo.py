#!/usr/bin/env python3
import http.cookiejar
import json
import os
import re
import select
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
QEMU = os.environ.get("QEMU", "qemu-system-mips")
KERNEL = os.environ.get("KERNEL", "/opt/ros-port/malta-src/vmlinux")
INITRD = os.environ.get("INITRD", os.path.join(ROOT, "out", "routerwr-initramfs.cpio.gz"))
LOG = os.environ.get("DEMO_LOG", os.path.join(ROOT, "out", "qemu-demo.log"))

PROMPT = rb"\[admin@RouterWR\][^\r\n]*> "
LOGIN = rb"RouterWR Login: "
PASSWORD = rb"Password: "

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Serial:
    def __init__(self, web_port=None):
        n0 = "user,id=n0"
        if web_port:
            n0 += ",hostfwd=tcp:127.0.0.1:%d-:80" % web_port
        cmd = [
            QEMU, "-M", "malta", "-cpu", "24Kf", "-m", "256M",
            "-kernel", KERNEL, "-initrd", INITRD,
            "-append", "console=ttyS0 panic=1",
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
        self.proc.stdin.write(text.encode("latin-1"))
        self.proc.stdin.flush()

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


def run_web_tests(port):
    base = "http://127.0.0.1:%d" % port
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(jar),
    )
    page = None
    for _ in range(20):
        try:
            page = opener.open(base + "/", timeout=3).read().decode("utf-8", "replace")
            break
        except Exception:
            time.sleep(0.5)
    if page is None:
        raise RuntimeError("web server did not start on %s" % base)
    check("web login page", "RouterOS" in page and "MikroTik" in page and
          'class="login"' in page and 'name="username"' in page, page)
    css = opener.open(base + "/app.css", timeout=5).read().decode("utf-8", "replace")
    check("web assets", ".wndw" in css and ".sidenav" in css and
          ".form--item-width" in css and ".login" in css, css)

    form = urllib.parse.urlencode({"username": "admin", "password": ""}).encode()
    req = urllib.request.Request(base + "/login", data=form, method="POST")
    page = opener.open(req, timeout=5).read().decode("utf-8", "replace")
    check("web login", 'id="content"' in page and 'class="sidenav"' in page and
          'id="nav-menu"' in page and 'id="identity"' in page and
          'id="id_Quick_Set"' in page, page)

    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web state",
          state.get("identity") == "RouterWR" and len(state.get("interfaces", [])) >= 2,
          str(state))

    cmd = urllib.parse.urlencode({"cmd": "/system identity set name=WebFigTest"}).encode()
    req = urllib.request.Request(base + "/api/exec", data=cmd, method="POST")
    result = json.loads(opener.open(req, timeout=5).read())
    check("web exec", result.get("ok") is True, str(result))
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    check("web state updated", state.get("identity") == "WebFigTest", str(state))

    ifaces = state.get("interfaces", [])
    vlan = next((i for i in ifaces if i.get("type") == "vlan"), {})
    users = state.get("users", [])
    res = state.get("resources", {})
    bports = state.get("bridgePorts", [])
    ext_ok = (all(k in state for k in ("user", "resources", "logs", "arp", "users", "nat",
                                       "bridgePorts", "dnsCache", "pools", "dnsStatic", "ntp",
                                       "addrLists")) and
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
    except Exception:
        login_ok = False
    r3 = exec_cmd("/user remove %d" % pwidx) if pwidx is not None else {"ok": False}
    check("web password change", r.get("ok") is True and r2.get("ok") is True and
          login_ok and r3.get("ok") is True, "%s %s %s" % (r2, login_ok, r3))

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

    r = exec_cmd("/system ntp client set enabled=yes servers=192.0.2.1")
    state = json.loads(opener.open(base + "/api/state", timeout=5).read())
    ntp = state.get("ntp", {})
    r2 = exec_cmd("/system ntp client set enabled=no servers=")
    check("web ntp set", r.get("ok") is True and r2.get("ok") is True and
          ntp.get("enabled") is True and ntp.get("servers") == ["192.0.2.1"], str(ntp))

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
    web_port = free_port()
    s = Serial(web_port)
    try:
        s.login("")
        pass_msg("login admin with empty password")

        out = s.command("/system resource print")
        check("resource board", "board-name: MIPS Malta" in out, out)
        check("resource version", "version: 1.0.0" in out, out)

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

        s.command("/ip firewall filter add chain=input action=drop protocol=icmp")
        out = s.command("/ping address=10.0.2.2 count=1", timeout=20)
        check("firewall drop blocks ping", "received=0" in out, out)
        s.command("/ip firewall filter remove 0")
        out = s.command("/ping address=10.0.2.2 count=1", timeout=20)
        check("firewall remove restores ping", "received=1" in out, out)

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
        out = s.command("/ip dns static print")
        check("dns static", "router.lan" in out and "192.168.88.1" in out and "60" in out, out)

        s.command("/system ntp client set enabled=yes servers=192.0.2.1")
        out = s.command("/system ntp client print")
        check("ntp client", "enabled: yes" in out and "servers: 192.0.2.1" in out and
              "mode: unicast" in out, out)
        s.command("/system ntp client set enabled=no servers=")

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

        run_web_tests(web_port)

        s.command("/user set admin password=rwtest")
        s.logout()
        s.login_after_prompt("rwtest")
        pass_msg("login with new password")

        out = s.command("/interface print")
        check("config still loaded", "br1" in out and "vlan10" in out, out)

        s.logout()
    finally:
        s.close()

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
