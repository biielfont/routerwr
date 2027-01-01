#!/usr/bin/env python3
"""End-to-end checks for WireGuard (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s).

Runs in a private network namespace (unshare -n, as root):

  * Crypto KATs: builds and runs tests/crypto_selftest.c.
  * CLI: /interface wireguard add/set/print/enable/disable/remove and
    /interface wireguard peers add/set/print/enable/disable/remove with
    validation errors, atomic set, rename rejection, duplicate checks,
    export/import round trip, key derivation against Python X25519.
  * Web: /api/state wgIfs/wgPeers, live configuration through /api/exec.
  * Kernel WireGuard interop (Linux wireguard.ko via generic netlink in a
    second network namespace):
      - RouterWR initiates (PSK enabled) and pings the kernel peer;
      - kernel initiates to RouterWR (no endpoint configured on RouterWR,
        endpoint learned by roaming) and pings RouterWR;
      - allowed-address routes, handshake counters, current endpoint.
  * Independent Python peer (cryptography): full handshake with PSK,
    transport echo through the RouterWR TUN (real kernel reply), keepalive
    every second, and rejection of bad MAC1, unknown static key and
    replayed handshake timestamp.

Requires root, ip, ping, python cryptography. Usage:

    sh scripts/build.sh
    python3 tests/wg_selftest.py
"""
import base64
import hashlib
import hmac
import json
import os
import re
import shlex
import shutil
import socket
import struct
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
SELF = os.path.abspath(__file__)

PASSES = 0
SKIPS = 0

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey)
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives import serialization
except Exception:
    X25519PrivateKey = None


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


def sh(cmd, timeout=30):
    if isinstance(cmd, list) and len(cmd) == 1:
        cmd = cmd[0]
    p = subprocess.run(cmd, shell=isinstance(cmd, str), stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, timeout=timeout)
    return p.returncode, p.stdout


def b64(raw):
    return base64.b64encode(raw).decode()


def rawkey(b64s):
    return base64.b64decode(b64s)


def pub_b64(priv_raw):
    pk = X25519PrivateKey.from_private_bytes(priv_raw)
    return b64(pk.public_key().public_bytes(serialization.Encoding.Raw,
                                            serialization.PublicFormat.Raw))


def pub_raw(priv_raw):
    return rawkey(pub_b64(priv_raw))


# ---------------------------------------------------------------------------
# Kernel WireGuard helper (runs inside the peer netns with `--nl-config`)
# ---------------------------------------------------------------------------
NLA_F_NESTED = 1 << 15


def _al(n):
    return (n + 3) & ~3


def _nla(t, data):
    l = 4 + len(data)
    return struct.pack("<HH", l, t) + data + b"\0" * (_al(l) - l)


def _parse(data):
    out = []
    i = 0
    while i + 4 <= len(data):
        l, t = struct.unpack_from("<HH", data, i)
        if l < 4:
            break
        out.append((t & 0x3FFF, t, data[i + 4:i + l]))
        i += _al(l)
    return out


def _nl_sock():
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16)
    s.bind((0, 0))
    return s


def _nl_send(s, fam, cmd, attrs, flags=5):
    body = b"".join(attrs)
    genl = struct.pack("<BBH", cmd, 1, 0)
    s.send(struct.pack("<IHHII", 16 + len(genl) + len(body), fam, flags, 1, 0) +
           genl + body)


def _nl_recv(s):
    data = s.recv(65536)
    nl_len, nl_type = struct.unpack_from("<IH", data, 0)
    if nl_type == 2:
        return struct.unpack_from("<i", data, 16)[0], []
    return 0, _parse(data[20:nl_len])


def _nl_family(s):
    _nl_send(s, 16, 3, [_nla(2, b"wireguard\0")], 1)
    err, attrs = _nl_recv(s)
    for t, _, d in attrs:
        if t == 1:
            return struct.unpack("<H", d[:2])[0]
    raise RuntimeError("wireguard generic netlink family not found")


def _nl_allowed(family, addr, cidr):
    return _nla(NLA_F_NESTED | 0,
                _nla(1, struct.pack("<H", family)) +
                _nla(2, addr) + _nla(3, struct.pack("<B", cidr)))


def nl_config(spec):
    fam = None
    s = _nl_sock()
    try:
        fam = _nl_family(s)
    except Exception:
        return 1
    ifname = spec["ifname"]
    idx = _nla(1, struct.pack("<I", socket.if_nametoindex(ifname)))
    priv = rawkey(spec["private_key"])
    _nl_send(s, fam, 1, [idx, _nla(3, priv),
                         _nla(6, struct.pack("<H", spec.get("listen_port", 51820)))])
    rc, _ = _nl_recv(s)
    if rc != 0:
        print("set device failed: %d" % rc, file=sys.stderr)
        return 1
    for peer in spec.get("peers", []):
        attrs = _nla(1, rawkey(peer["public_key"]))
        if peer.get("preshared_key"):
            attrs += _nla(2, rawkey(peer["preshared_key"]))
        if peer.get("endpoint"):
            ip, port = peer["endpoint"]
            # Raw struct sockaddr_in: sa_family is host order, port is
            # network order (the kernel netlink API takes the struct as-is).
            attrs += _nla(4, struct.pack("<H", 2) + struct.pack(">H", port) +
                          socket.inet_aton(ip) + b"\0" * 8)
        if peer.get("keepalive"):
            attrs += _nla(5, struct.pack("<H", peer["keepalive"]))
        allowed = b""
        for cidr in peer.get("allowed", []):
            ip, plen = cidr.split("/")
            if ":" in ip:
                allowed += _nl_allowed(10, socket.inet_pton(socket.AF_INET6, ip),
                                       int(plen))
            else:
                allowed += _nl_allowed(2, socket.inet_aton(ip), int(plen))
        if allowed:
            attrs += _nla(NLA_F_NESTED | 9, allowed)
        _nl_send(s, fam, 1, [idx, _nla(NLA_F_NESTED | 8,
                                       _nla(NLA_F_NESTED | 0, attrs))])
        rc, _ = _nl_recv(s)
        if rc != 0:
            print("set peer failed: %d" % rc, file=sys.stderr)
            return 1
    return 0


def nl_get(ifname):
    s = _nl_sock()
    fam = _nl_family(s)
    idx = _nla(1, struct.pack("<I", socket.if_nametoindex(ifname)))
    _nl_send(s, fam, 0, [idx], 1 | 0x300)
    err, attrs = _nl_recv(s)
    out = {"public_key": "", "peers": []}
    for t, _, d in attrs:
        if t == 4:
            out["public_key"] = b64(d)
        elif t == 8:
            for _, _, pd in _parse(d):
                p = {"public_key": "", "rx_bytes": 0, "tx_bytes": 0,
                     "last_handshake": 0}
                for pt, _, v in _parse(pd):
                    if pt == 1:
                        p["public_key"] = b64(v)
                    elif pt == 6 and len(v) >= 8:
                        p["last_handshake"] = struct.unpack_from("<q", v, 0)[0]
                    elif pt == 7 and len(v) >= 8:
                        p["rx_bytes"] = struct.unpack_from("<Q", v, 0)[0]
                    elif pt == 8 and len(v) >= 8:
                        p["tx_bytes"] = struct.unpack_from("<Q", v, 0)[0]
                out["peers"].append(p)
    return out


# ---------------------------------------------------------------------------
# Independent Python WireGuard peer (initiator side)
# ---------------------------------------------------------------------------
def _hmac(key, data):
    return hmac.new(key, data, hashlib.blake2s).digest()


def _b2s(data, key=b"", size=32):
    if key:
        return hashlib.blake2s(data, digest_size=size, key=key).digest()
    return hashlib.blake2s(data, digest_size=size).digest()


def _kdf(ck, data, n):
    prk = _hmac(ck, data)
    out = []
    t = b""
    for i in range(1, n + 1):
        t = _hmac(prk, t + bytes([i]))
        out.append(t)
    return out


def _tai64n():
    ns = time.time_ns()
    sec = 0x400000000000000A + ns // 1000000000
    return struct.pack(">QI", sec, ns % 1000000000)


class PyWgInitiator:
    def __init__(self, priv_raw, peer_pub_raw, psk_raw=None, index=0x55667788):
        self.priv = X25519PrivateKey.from_private_bytes(priv_raw)
        self.pub = self.priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.peer_pub = peer_pub_raw
        self.psk = psk_raw if psk_raw is not None else b"\0" * 32
        self.index = index
        self.hs_ck = None
        self.hs_h = None
        self.remote_index = None
        self.send_key = None
        self.recv_key = None
        self.send_counter = 0

    def _init_sym(self):
        ck = _b2s(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
        h = _b2s(ck + b"WireGuard v1 zx2c4 Jason@zx2c4.com")
        return ck, h

    def create_initiation(self, static_priv_override=None, timestamp=None):
        ck, h = self._init_sym()
        static = self.priv
        if static_priv_override is not None:
            static = X25519PrivateKey.from_private_bytes(static_priv_override)
        static_pub = static.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        peer = X25519PublicKey.from_public_bytes(self.peer_pub)
        e = X25519PrivateKey.generate()
        epub = e.public_key().public_bytes(serialization.Encoding.Raw,
                                           serialization.PublicFormat.Raw)

        def mixh(d):
            nonlocal h
            h = _b2s(h + d)

        def mixk(d):
            nonlocal ck
            ck = _hmac(_hmac(ck, d), b"\x01")

        mixh(self.peer_pub)
        mixh(epub)
        mixk(epub)
        ck, k = _kdf(ck, e.exchange(peer), 2)
        msg = bytearray(148)
        struct.pack_into("<II", msg, 0, 1, self.index)
        msg[8:40] = epub
        msg[40:88] = ChaCha20Poly1305(k).encrypt(b"\0" * 12, static_pub, h)
        mixh(bytes(msg[40:88]))
        ck, k = _kdf(ck, static.exchange(peer), 2)
        ts = timestamp if timestamp is not None else _tai64n()
        msg[88:116] = ChaCha20Poly1305(k).encrypt(b"\0" * 12, ts, h)
        mixh(bytes(msg[88:116]))
        mac1 = _b2s(bytes(msg[:116]),
                    _b2s(b"mac1----" + self.peer_pub), 16)
        msg[116:132] = mac1
        if static_priv_override is None:
            self.e = e
            self.epub = epub
            self.hs_ck = ck
            self.hs_h = h
        return bytes(msg)

    def consume_response(self, resp):
        if len(resp) != 92 or struct.unpack_from("<I", resp, 0)[0] != 2:
            raise ValueError("bad response type/length")
        if struct.unpack_from("<I", resp, 8)[0] != self.index:
            raise ValueError("response receiver index mismatch")
        want_mac1 = _b2s(resp[:60], _b2s(b"mac1----" + self.pub), 16)
        if want_mac1 != resp[60:76]:
            raise ValueError("response MAC1 mismatch")
        ck, h = self.hs_ck, self.hs_h
        peer = X25519PublicKey.from_public_bytes(self.peer_pub)

        def mixh(d):
            nonlocal h
            h = _b2s(h + d)

        def mixk(d):
            nonlocal ck
            ck = _hmac(_hmac(ck, d), b"\x01")

        reph = resp[12:44]
        mixh(reph)
        mixk(reph)
        mixk(self.e.exchange(X25519PublicKey.from_public_bytes(reph)))
        mixk(self.priv.exchange(X25519PublicKey.from_public_bytes(reph)))
        ck, tau, key = _kdf(ck, self.psk, 3)
        mixh(tau)
        pt = ChaCha20Poly1305(key).decrypt(b"\0" * 12, resp[44:60], h)
        if pt != b"":
            raise ValueError("response empty payload not empty")
        send_key, recv_key = _kdf(ck, b"", 2)
        self.remote_index = struct.unpack_from("<I", resp, 4)[0]
        self.send_key = send_key
        self.recv_key = recv_key
        return True

    def seal(self, plaintext):
        ctr = self.send_counter
        self.send_counter += 1
        hdr = struct.pack("<IIQ", 4, self.remote_index, ctr)
        nonce = b"\0" * 4 + struct.pack("<Q", ctr)
        return hdr + ChaCha20Poly1305(self.send_key).encrypt(nonce, plaintext,
                                                             None)

    def open(self, msg):
        if len(msg) < 32 or struct.unpack_from("<I", msg, 0)[0] != 4:
            raise ValueError("not a transport packet")
        idx, ctr = struct.unpack_from("<IQ", msg, 4)
        if idx != self.index:
            raise ValueError("transport receiver index mismatch")
        nonce = b"\0" * 4 + struct.pack("<Q", ctr)
        return ctr, ChaCha20Poly1305(self.recv_key).decrypt(nonce, msg[16:],
                                                           None)


def _csum(data):
    if len(data) % 2:
        data += b"\0"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ipv4_icmp_echo(src, dst, ident, seq):
    payload = b"routerwr-wg-check"
    icmp = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + payload
    icmp = icmp[:2] + struct.pack("!H", _csum(icmp)) + icmp[4:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0x4242, 0, 64,
                     1, 0, socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", _csum(ip)) + ip[12:]
    return ip + icmp


# ---------------------------------------------------------------------------
# CLI / web helpers
# ---------------------------------------------------------------------------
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
    if "failure:" not in out:
        print("FAIL  command failed without failure: %s\n%s" % (cmd, out))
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


def wait_port(port, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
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

    def exec_ok(self, cmd):
        st, res = self.post("/api/exec", {"cmd": cmd})
        if not res.get("ok"):
            print("FAIL  api exec failed: %s\n%s" % (cmd, json.dumps(res)[:500]))
            raise SystemExit(1)
        return res.get("output", "")

    def state(self):
        st, body = self.get("/api/state")
        return json.loads(body)


def find_peer(state, iface, pub):
    for p in state.get("wgPeers", []):
        if p.get("interface") == iface and p.get("publicKey") == pub:
            return p
    return None


def find_if(state, name):
    for w in state.get("wgIfs", []):
        if w.get("name") == name:
            return w
    return None


# ---------------------------------------------------------------------------
# Offline CLI checks
# ---------------------------------------------------------------------------
def offline_cli(tmp):
    root = tempfile.mkdtemp(prefix="rw-wg-cli-")
    try:
        priv0 = bytes(range(41, 73))
        pub0 = pub_b64(priv0)
        kernel_priv = bytes(range(1, 33))
        kernel_pub = pub_b64(kernel_priv)
        psk = base64.b64encode(bytes(range(137, 169))).decode()

        out = ok(root, "/interface wireguard add name=wg0 listen-port=13231 "
                       "mtu=1420 comment=offline")
        det = ok(root, "/interface wireguard print detail")
        m = re.search(r'name="wg0".*?private-key="([^"]+)" public-key="([^"]+)"',
                      det)
        check("wireguard add generates keys and print detail shows them",
              m is not None and len(m.group(1)) == 44 and len(m.group(2)) == 44,
              det)
        check("generated public key matches X25519(private key)",
              m.group(2) == pub_b64(rawkey(m.group(1))), det)
        gen_priv = m.group(1)

        fail(root, "/interface wireguard add", "name is required")
        fail(root, "/interface wireguard add name=abcdefghijklmnop",
             "name is required")
        fail(root, "/interface wireguard add name=wg0", "already exists")
        fail(root, "/interface wireguard add name=wgx private-key=notbase64",
             "private-key must be a valid")
        fail(root, "/interface wireguard add name=wgx listen-port=0")
        fail(root, "/interface wireguard add name=wgx mtu=500")

        ok(root, "/interface wireguard add name=wg1 private-key=%s" % b64(priv0))
        det = ok(root, "/interface wireguard print detail")
        check("explicit private key stored and public key derived",
              ('name="wg1" listen-port=13231 private-key="%s" public-key="%s"'
               % (b64(priv0), pub0)) in det, det)
        lines = [l for l in ok(root, "/interface wireguard print").splitlines()
                 if re.match(r"\s*\d+\s", l)]
        check("print table lists both interfaces with columns",
              len(lines) == 2 and "wg0" in lines[0] and "wg1" in lines[1] and
              gen_priv == re.search(r'private-key="([^"]+)"', det).group(1), det)

        fail(root, "/interface wireguard set [find name=wg0] listen-port=70000")
        fail(root, "/interface wireguard set [find name=wg0] mtu=500")
        fail(root, "/interface wireguard set [find name=wg0] private-key=bad",
             "private-key must be a valid")
        fail(root, "/interface wireguard set [find name=wg0] name=wg9",
             "cannot rename a WireGuard interface")
        det = ok(root, "/interface wireguard print detail")
        check("failed set leaves configuration unchanged",
              'name="wg0" listen-port=13231' in det and "mtu=1420" in det and
              'private-key="%s"' % gen_priv in det, det)
        ok(root, "/interface wireguard set [find name=wg0] comment=lab mtu=1400 listen-port=13241")
        det = ok(root, "/interface wireguard print detail")
        check("set updates comment, mtu and listen-port",
              'name="wg0" listen-port=13241' in det and "mtu=1400" in det and
              'comment="lab"' in det, det)

        # --- peers ----------------------------------------------------------
        fail(root, "/interface wireguard peers add public-key=%s" % kernel_pub,
             "interface is required")
        fail(root, "/interface wireguard peers add interface=ether1 public-key=%s"
             % kernel_pub, "wireguard interface")
        fail(root, "/interface wireguard peers add interface=nope public-key=%s"
             % kernel_pub, "wireguard interface")
        fail(root, "/interface wireguard peers add interface=wg0 public-key=bad",
             "public-key is required")
        fail(root, "/interface wireguard peers add interface=wg0 public-key=%s "
                   "preshared-key=bad" % kernel_pub, "preshared-key must be")
        fail(root, "/interface wireguard peers add interface=wg0 public-key=%s "
                   "allowed-address=10.0.0.1/33" % kernel_pub, "bad allowed-address")
        fail(root, "/interface wireguard peers add interface=wg0 public-key=%s "
                   "allowed-address=not-an-ip" % kernel_pub, "bad allowed-address")
        fail(root, "/interface wireguard peers add interface=wg0 public-key=%s "
                   "endpoint-address=198.51.100.2" % kernel_pub,
             "endpoint-address and endpoint-port")
        fail(root, "/interface wireguard peers add interface=wg0 public-key=%s "
                   "endpoint-port=51820" % kernel_pub,
             "endpoint-port requires endpoint-address")
        fail(root, "/interface wireguard peers add interface=wg0 public-key=%s "
                   "endpoint-address=198.51.100.2 endpoint-port=0" % kernel_pub,
             "endpoint-address and endpoint-port")
        fail(root, "/interface wireguard peers add interface=wg0 public-key=%s "
                   "persistent-keepalive=abc" % kernel_pub, "bad persistent-keepalive")

        ok(root, '/interface wireguard peers add interface=wg0 public-key="%s" '
                 'preshared-key="%s" allowed-address="10.9.0.2/32,fd00::2/128" '
                 'endpoint-address=198.51.100.2 endpoint-port=51820 '
                 'persistent-keepalive=25s comment=peerA' % (kernel_pub, psk))
        fail(root, "/interface wireguard peers add interface=wg0 public-key=%s"
             % kernel_pub, "already exists")
        peers_out = ok(root, "/interface wireguard peers print")
        check("peer print table shows key, allowed, endpoint, keepalive and never",
              kernel_pub in peers_out and "10.9.0.2/32,fd00::2/128" in peers_out
              and "198.51.100.2:51820" in peers_out and "never" in peers_out,
              peers_out)
        det = ok(root, "/interface wireguard peers print detail")
        check("peer print detail shows all fields",
              ('interface="wg0" public-key="%s" preshared-key="%s" '
               'allowed-address="10.9.0.2/32,fd00::2/128" '
               'endpoint-address="198.51.100.2" endpoint-port=51820 '
               'persistent-keepalive=25s disabled=no' % (kernel_pub, psk)) in det
              and 'comment="peerA"' in det, det)

        fail(root, "/interface wireguard peers set [find interface=wg0] public-key=bad",
             "public-key must be a valid")
        det = ok(root, "/interface wireguard peers print detail")
        check("failed peer set leaves peer untouched",
              'public-key="%s"' % kernel_pub in det, det)
        ok(root, "/interface wireguard peers set [find interface=wg0] persistent-keepalive=off "
                 "comment=peerB")
        det = ok(root, "/interface wireguard peers print detail")
        check("peer set updates keepalive and comment",
              "persistent-keepalive=0s" in det and 'comment="peerB"' in det, det)
        fail(root, "/interface wireguard peers set [find interface=wg0] persistent-keepalive=99999",
             "bad persistent-keepalive")
        ok(root, "/interface wireguard peers set [find interface=wg0] endpoint-address=2001:db8::2 "
                 "endpoint-port=51821 persistent-keepalive=1m")
        det = ok(root, "/interface wireguard peers print detail")
        check("peer set updates IPv6 endpoint and duration keepalive",
              'endpoint-address="2001:db8::2" endpoint-port=51821' in det and
              "persistent-keepalive=60s" in det, det)
        ok(root, "/interface wireguard peers add interface=wg1 public-key=%s "
                 "allowed-address=10.20.0.2/32" % kernel_pub)
        fail(root, "/interface wireguard peers set [find interface=wg0] interface=wg1",
             "already exists")
        det = ok(root, "/interface wireguard peers print detail")
        check("failed interface move rejected duplicate and kept wg0",
              'interface="wg0" public-key="%s"' % kernel_pub in det, det)

        ok(root, "/interface wireguard peers disable [find interface=wg1]")
        out = ok(root, "/interface wireguard peers print")
        check("peer disable marks X flag",
              any(re.match(r"\s*1\s+X\s", l) for l in out.splitlines()), out)
        ok(root, "/interface wireguard peers enable [find interface=wg1]")
        out = ok(root, "/interface wireguard peers print")
        check("peer enable clears X flag",
              any(re.match(r"\s*1\s+-?\s", l) for l in out.splitlines()), out)

        # --- export / import ------------------------------------------------
        conf = ok(root, "/export")
        check("export writes wireguard interface and peers",
              ('/interface wireguard add name="wg0" listen-port=13241 '
               'private-key="%s" mtu=1400 comment="lab"' % gen_priv) in conf and
              ('/interface wireguard add name="wg1" private-key="%s"'
               % b64(priv0)) in conf and
              ('/interface wireguard peers add interface="wg0" public-key="%s" '
               'preshared-key="%s" allowed-address="10.9.0.2/32,fd00::2/128" '
               'endpoint-address="2001:db8::2" endpoint-port=51821 '
               'persistent-keepalive=60s comment="peerB"' % (kernel_pub, psk)) in conf
              and
              ('/interface wireguard peers add interface="wg1" public-key="%s" '
               'allowed-address="10.20.0.2/32"' % kernel_pub) in conf, conf)

        root2 = tempfile.mkdtemp(prefix="rw-wg-cli2-")
        try:
            os.makedirs(os.path.join(root2, "etc"))
            os.makedirs(os.path.join(root2, "var", "log"))
            shutil.copyfile(os.path.join(root, "etc", "routerwr.conf"),
                            os.path.join(root2, "etc", "routerwr.conf"))
            d2 = ok(root2, "/interface wireguard print detail")
            p2 = ok(root2, "/interface wireguard peers print detail")
            check("import restores wireguard interfaces and peers",
                  ('name="wg0" listen-port=13241 private-key="%s" public-key="%s" '
                   'mtu=1400 disabled=no' % (gen_priv, pub_b64(rawkey(gen_priv)))) in d2
                  and ('name="wg1"' in d2) and
                  ('interface="wg0" public-key="%s"' % kernel_pub) in p2 and
                  ('interface="wg1" public-key="%s"' % kernel_pub) in p2 and
                  "persistent-keepalive=60s" in p2, d2 + "\n" + p2)
        finally:
            shutil.rmtree(root2, ignore_errors=True)

        # --- remove ---------------------------------------------------------
        ok(root, "/interface wireguard peers remove [find interface=wg0]")
        out = ok(root, "/interface wireguard peers print")
        check("peer remove deletes only the selected peer",
              'interface="wg0"' not in "".join(
                  l for l in out.splitlines() if re.match(r"\s*\d+\s", l)) and
              "10.20.0.2/32" in out, out)
        ok(root, "/interface wireguard disable [find name=wg1]")
        det = ok(root, "/interface wireguard print detail")
        check("interface disable shows X flag",
              re.search(r'name="wg1".*disabled=yes', det) is not None, det)
        ok(root, "/interface wireguard remove [find name=wg0]")
        det = ok(root, "/interface wireguard print detail")
        check("interface remove deletes it and its peers",
              'name="wg0"' not in det and 'name="wg1"' in det and
              "wg0" not in ok(root, "/interface wireguard peers print")[0:400],
              det)

        # export -> import of wg0's generated key already verified above
        return root, gen_priv, priv0, pub0, kernel_priv, kernel_pub, psk
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise


# ---------------------------------------------------------------------------
# Main inside the private netns
# ---------------------------------------------------------------------------
def run_inside(tmp):
    root = tempfile.mkdtemp(prefix="rw-wg-live-")
    proc = None
    wgk_created = False
    kernel_ok = False
    web_port = free_port()
    try:
        # ---- crypto KATs ----------------------------------------------------
        cc = shutil.which("cc") or shutil.which("gcc")
        if cc:
            selftest = os.path.join(tmp, "crypto_selftest")
            rc, out = sh("%s -std=gnu11 -O2 -Isrc tests/crypto_selftest.c "
                         "src/crypto.c src/sha256.c -o %s" % (shlex.quote(cc),
                                                              shlex.quote(selftest)))
            if rc == 0:
                rc, out = sh([selftest])
                check("crypto KATs (ChaCha20-Poly1305, BLAKE2s, SipHash, X25519)",
                      rc == 0 and "ALL OK (0 failed)" in out, out)
            else:
                skip("crypto KATs", "cannot compile tests/crypto_selftest.c")
        else:
            skip("crypto KATs", "no C compiler")

        # ---- offline CLI / export / import ---------------------------------
        _, _, _, _, _, _, psk_b64 = offline_cli(tmp)

        # ---- start service --------------------------------------------------
        proc = subprocess.Popen(
            [BIN, "--service", "--web-port", str(web_port), "--web-bind", "127.0.0.1"],
            env=base_env(root), stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True)
        check("web listening", wait_port(web_port), "port %d" % web_port)
        web = Web(web_port)
        check("web login", web.login())

        st = web.state()
        check("state has empty wgIfs and wgPeers initially",
              st.get("wgIfs") == [] and st.get("wgPeers") == [], json.dumps(st)[:300])

        # Fixed keys for the live phase.
        wg0_priv = bytes(range(41, 73))
        wg1_priv = bytes(range(73, 105))
        wg0_pub = pub_b64(wg0_priv)
        wg1_pub = pub_b64(wg1_priv)
        kernel_priv = bytes(range(1, 33))
        kernel_pub = pub_b64(kernel_priv)
        py_priv = bytes(range(105, 137))
        py_pub = pub_b64(py_priv)
        psk_raw = bytes(range(137, 169))

        web.exec_ok('/interface wireguard add name=wg0 listen-port=13231 '
                    'mtu=1420 private-key="%s" comment=live' % b64(wg0_priv))
        web.exec_ok('/interface wireguard add name=wg1 listen-port=13232 '
                    'mtu=1420 private-key="%s" comment=responder' % b64(wg1_priv))
        deadline = time.time() + 5
        while time.time() < deadline:
            st = web.state()
            w0, w1 = find_if(st, "wg0"), find_if(st, "wg1")
            if w0 and w0.get("active") and w1 and w1.get("active"):
                break
            time.sleep(0.1)
        st = web.state()
        w0, w1 = find_if(st, "wg0"), find_if(st, "wg1")
        check("live wireguard interfaces become active",
              w0 is not None and w1 is not None and w0["active"] and w1["active"]
              and w0["publicKey"] == wg0_pub and w1["publicKey"] == wg1_pub
              and w0["listenPort"] == 13231 and w1["listenPort"] == 13232
              and w0["mtu"] == 1420, json.dumps(st.get("wgIfs"))[:500])
        rc, out = sh(["ip link show wg0"])
        rc2, out2 = sh(["ip link show wg1"])
        check("kernel has wg0 and wg1 TUN links with MTU 1420",
              rc == 0 and rc2 == 0 and "mtu 1420" in out and "mtu 1420" in out2,
              out + out2)
        udp = open("/proc/net/udp").read()
        check("UDP sockets bound on listen ports 13231 and 13232",
              ("%04X" % 13231) in udp and ("%04X" % 13232) in udp)

        web.exec_ok('/ip address add address=10.9.0.1/32 interface=wg0')
        web.exec_ok('/ip address add address=10.10.0.1/32 interface=wg1')
        rc, out = sh(["ip", "-4", "addr", "show", "dev", "wg0"])
        check("wg0 has configured address 10.9.0.1/32",
              "10.9.0.1/32" in out, out)
        rc, out = sh(["ip", "-4", "addr", "show", "dev", "wg1"])
        check("wg1 has configured address 10.10.0.1/32",
              "10.10.0.1/32" in out, out)

        # ---- kernel WireGuard peer in its own netns ------------------------
        if shutil.which("ip") is None:
            skip("kernel WireGuard interop", "ip utility not found")
        else:
            rc, out = sh("ip netns add wgk && "
                         "ip link add veth_r type veth peer name veth_k && "
                         "ip addr add 192.0.2.1/24 dev veth_r && "
                         "ip link set veth_r up && "
                         "ip link set veth_k netns wgk && "
                         "ip netns exec wgk ip link set lo up && "
                         "ip netns exec wgk ip addr add 192.0.2.2/24 dev veth_k && "
                         "ip netns exec wgk ip link set veth_k up && "
                         "ip netns exec wgk ip link add wgk0 type wireguard")
            if rc != 0:
                skip("kernel WireGuard interop",
                     "kernel wireguard module unavailable: %s" % out.strip())
            else:
                wgk_created = True
                spec = {
                    "ifname": "wgk0",
                    "private_key": b64(kernel_priv),
                    "listen_port": 51820,
                    "peers": [
                        {"public_key": wg0_pub, "preshared_key": b64(psk_raw),
                         "allowed": ["10.9.0.1/32"],
                         "endpoint": ["192.0.2.1", 13231]},
                        {"public_key": wg1_pub,
                         "allowed": ["10.10.0.1/32"],
                         "endpoint": ["192.0.2.1", 13232]},
                    ],
                }
                p = subprocess.run(["ip", "netns", "exec", "wgk", sys.executable,
                                    SELF, "--nl-config", json.dumps(spec)],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, timeout=20)
                rc2, out2 = sh("ip netns exec wgk ip addr add 10.9.0.2/32 dev wgk0 && "
                               "ip netns exec wgk ip addr add 10.10.0.2/32 dev wgk0 && "
                               "ip netns exec wgk ip link set wgk0 up && "
                               "ip netns exec wgk ip route add 10.9.0.1/32 dev wgk0 && "
                               "ip netns exec wgk ip route add 10.10.0.1/32 dev wgk0")
                check("kernel wireguard peer configured via netlink",
                      p.returncode == 0 and rc2 == 0, p.stdout + out2)
                kernel_ok = True

        if kernel_ok:
            # ---- RouterWR initiates (PSK) -> kernel peer -------------------
            web.exec_ok('/interface wireguard peers add interface=wg0 '
                        'public-key="%s" preshared-key="%s" '
                        'allowed-address=10.9.0.2/32 '
                        'endpoint-address=192.0.2.2 endpoint-port=51820 '
                        'comment=kernel' % (kernel_pub, psk_b64))
            rc, out = sh(["ip", "route", "show"])
            check("allowed-address route 10.9.0.2/32 dev wg0 installed",
                  re.search(r"10\.9\.0\.2(/32)? dev wg0", out) is not None, out)
            # First packet triggers the RouterWR-initiated handshake and is
            # dropped while the session is being established.
            sh(["ping", "-c", "1", "-W", "2", "10.9.0.2"], timeout=6)
            deadline = time.time() + 6
            warm = None
            while time.time() < deadline:
                warm = find_peer(web.state(), "wg0", kernel_pub)
                if warm and warm.get("lastHandshake"):
                    break
                time.sleep(0.1)
            check("first packet triggers RouterWR-initiated kernel handshake (PSK)",
                  warm is not None and warm["lastHandshake"] > 0,
                  json.dumps(warm))
            rc, out = sh(["ping", "-c", "6", "-i", "0.25", "-W", "1", "-w", "10",
                          "10.9.0.2"], timeout=20)
            check("ping 10.9.0.2 through RouterWR-initiated kernel handshake (PSK)",
                  rc == 0 and "0% packet loss" in out, out)
            deadline = time.time() + 3
            peer = None
            while time.time() < deadline:
                peer = find_peer(web.state(), "wg0", kernel_pub)
                if peer and peer.get("lastHandshake"):
                    break
                time.sleep(0.1)
            check("state peer kernel shows handshake, endpoint, rx and tx",
                  peer is not None and peer["lastHandshake"] > 0 and
                  peer["rxBytes"] > 0 and peer["txBytes"] > 0 and
                  peer["currentEndpoint"] == "192.0.2.2:51820" and
                  peer["presharedKey"] == psk_b64 and
                  peer["allowedAddress"] == "10.9.0.2/32", json.dumps(peer))
            p = subprocess.run(["ip", "netns", "exec", "wgk", sys.executable, SELF,
                                "--nl-get", "wgk0"], stdout=subprocess.PIPE,
                               text=True, timeout=20)
            kg = json.loads(p.stdout)
            kp = [x for x in kg["peers"] if x["public_key"] == wg0_pub]
            check("kernel peer has a completed handshake and received traffic",
                  kg["public_key"] == kernel_pub and len(kp) == 1 and
                  kp[0]["last_handshake"] > 0 and
                  kp[0]["rx_bytes"] > 0 and kp[0]["tx_bytes"] > 0,
                  p.stdout)

            # ---- kernel initiates -> RouterWR responder --------------------
            web.exec_ok('/interface wireguard peers add interface=wg1 '
                        'public-key="%s" allowed-address=10.10.0.2/32 '
                        'comment=kernel-b' % kernel_pub)
            time.sleep(0.6)
            peer1 = find_peer(web.state(), "wg1", kernel_pub)
            check("RouterWR does not initiate for a peer without endpoint",
                  peer1 is not None and peer1["lastHandshake"] == 0 and
                  peer1["currentEndpoint"] == "" and
                  peer1["endpointAddress"] == "", json.dumps(peer1))
            rc, out = sh(["ip", "route", "show"])
            check("allowed-address route 10.10.0.2/32 dev wg1 installed",
                  re.search(r"10\.10\.0\.2(/32)? dev wg1", out) is not None, out)
            rc, out = sh(["ip", "netns", "exec", "wgk", "ping", "-I", "10.10.0.2",
                          "-c", "12", "-i", "0.25", "-W", "1", "-w", "12",
                          "10.10.0.1"], timeout=20)
            check("kernel-initiated handshake and ping from wgk to 10.10.0.1",
                  rc == 0 and "0% packet loss" in out, out)
            deadline = time.time() + 3
            peer1 = None
            while time.time() < deadline:
                peer1 = find_peer(web.state(), "wg1", kernel_pub)
                if peer1 and peer1.get("lastHandshake"):
                    break
                time.sleep(0.1)
            check("state peer on wg1 learned endpoint by roaming and counted traffic",
                  peer1 is not None and peer1["lastHandshake"] > 0 and
                  peer1["rxBytes"] > 0 and peer1["txBytes"] > 0 and
                  peer1["currentEndpoint"].startswith("192.0.2.2:") and
                  peer1["presharedKey"] == "", json.dumps(peer1))
            p = subprocess.run(["ip", "netns", "exec", "wgk", sys.executable, SELF,
                                "--nl-get", "wgk0"], stdout=subprocess.PIPE,
                               text=True, timeout=20)
            kg = json.loads(p.stdout)
            kp = [x for x in kg["peers"] if x["public_key"] == wg1_pub]
            check("kernel has completed handshake for the RouterWR-responder peer",
                  len(kp) == 1 and kp[0]["last_handshake"] > 0 and
                  kp[0]["rx_bytes"] > 0 and kp[0]["tx_bytes"] > 0, p.stdout)
        else:
            skip("RouterWR-initiated kernel handshake", "kernel wireguard unavailable")
            skip("kernel-initiated RouterWR handshake", "kernel wireguard unavailable")

        # ---- independent Python peer (initiator) on wg0 --------------------
        web.exec_ok('/interface wireguard peers add interface=wg0 '
                    'public-key="%s" preshared-key="%s" '
                    'allowed-address=10.9.0.3/32 persistent-keepalive=1s '
                    'comment=python' % (py_pub, psk_b64))
        rc, out = sh(["ip", "route", "show"])
        check("allowed-address route 10.9.0.3/32 dev wg0 installed",
              re.search(r"10\.9\.0\.3(/32)? dev wg0", out) is not None, out)

        py = PyWgInitiator(py_priv, rawkey(wg0_pub), psk_raw)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.settimeout(2.0)
        py_port = s.getsockname()[1]
        init_pkt = py.create_initiation()
        s.sendto(init_pkt, ("127.0.0.1", 13231))
        try:
            resp, _ = s.recvfrom(4096)
            okresp = py.consume_response(resp)
        except Exception as e:
            okresp = False
            resp = repr(e).encode()
        check("Python peer handshake initiation accepted and PSK response verified",
              okresp is True, repr(resp)[:200])

        # Keepalive: RouterWR must send an empty transport message within ~2 s.
        ka_seen = False
        t0 = time.time()
        while time.time() - t0 < 2.6:
            try:
                msg, _ = s.recvfrom(4096)
            except socket.timeout:
                break
            try:
                ctr, pt = py.open(msg)
            except Exception:
                continue
            if pt == b"":
                ka_seen = True
                break
        check("RouterWR sends persistent keepalive (1s) after the handshake",
              ka_seen)

        # Transport echo: encrypted ICMP echo request through the RouterWR TUN.
        ident, seq = 0x5151, 7
        pkt = ipv4_icmp_echo("10.9.0.3", "10.9.0.1", ident, seq)
        s.sendto(py.seal(pkt), ("127.0.0.1", 13231))
        echo_ok = False
        wrong = 0
        t0 = time.time()
        while time.time() - t0 < 2.5:
            try:
                msg, _ = s.recvfrom(4096)
            except socket.timeout:
                break
            try:
                ctr, pt = py.open(msg)
            except Exception as e:
                wrong += 1
                continue
            if pt == b"":
                continue
            if len(pt) >= 28 and pt[0] >> 4 == 4 and pt[9] == 1:
                ihl = (pt[0] & 0x0F) * 4
                icmp = pt[ihl:]
                src = socket.inet_ntoa(pt[12:16])
                dst = socket.inet_ntoa(pt[16:20])
                if (src == "10.9.0.1" and dst == "10.9.0.3" and
                        icmp[0] == 0 and
                        struct.unpack_from("!HH", icmp, 4) == (ident, seq)):
                    echo_ok = True
                    break
        check("encrypted transport echo through RouterWR TUN returns to Python peer",
              echo_ok and wrong == 0, "echo=%s wrong=%d" % (echo_ok, wrong))

        deadline = time.time() + 2
        peer_py = None
        while time.time() < deadline:
            peer_py = find_peer(web.state(), "wg0", py_pub)
            if peer_py and peer_py.get("rxBytes") and peer_py.get("txBytes"):
                break
            time.sleep(0.1)
        check("state peer python shows handshake, endpoint, rx and tx",
              peer_py is not None and peer_py["lastHandshake"] > 0 and
              peer_py["rxBytes"] > 0 and peer_py["txBytes"] > 0 and
              peer_py["currentEndpoint"] == "127.0.0.1:%d" % py_port and
              peer_py["persistentKeepalive"] == 1 and
              peer_py["presharedKey"] == psk_b64, json.dumps(peer_py))

        # ---- negative handshake checks -------------------------------------
        neg = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        neg.bind(("127.0.0.1", 0))
        neg.settimeout(0.9)
        bad = bytearray(py.create_initiation())
        bad[120] ^= 0xFF
        neg.sendto(bytes(bad), ("127.0.0.1", 13231))
        got = False
        try:
            neg.recvfrom(4096)
            got = True
        except socket.timeout:
            pass
        check("handshake with bad MAC1 gets no response", not got)

        unknown_priv = bytes(range(200, 232))
        unknown = PyWgInitiator(unknown_priv, rawkey(wg0_pub), psk_raw,
                                index=0x22334455)
        neg.sendto(unknown.create_initiation(), ("127.0.0.1", 13231))
        got = False
        try:
            neg.recvfrom(4096)
            got = True
        except socket.timeout:
            pass
        check("handshake from an unknown static key gets no response", not got)

        neg.sendto(init_pkt, ("127.0.0.1", 13231))
        got = False
        try:
            neg.recvfrom(4096)
            got = True
        except socket.timeout:
            pass
        check("replayed handshake timestamp gets no response", not got)

        log = open(os.path.join(root, "var", "log", "routerwr.log"),
                   errors="replace").read()
        check("log records listener, invalid MAC1, unknown peer and replay",
              "wg wg0: listening on UDP port 13231, mtu 1420" in log and
              "invalid MAC1 in handshake initiation" in log and
              "handshake from unknown peer" in log and
              "replayed handshake timestamp" in log, log[-2500:])

        # ---- CLI print/export/state through the live service ---------------
        out = web.exec_ok("/interface wireguard print detail")
        check("live print detail marks running and shows public keys",
              ('name="wg0" listen-port=13231 private-key="%s" public-key="%s" '
               'mtu=1420 disabled=no running=yes' % (b64(wg0_priv), wg0_pub)) in out,
              out)
        out = web.exec_ok("/interface wireguard peers print")
        check("live peers print shows handshake (not never) and traffic",
              kernel_pub in out and "never" not in out.splitlines()[-1] and
              re.search(r"\b[0-9]+s ago|\b[0-9]+m[0-9]+s ago", out) is not None,
              out)
        conf = web.exec_ok("/export")
        check("live export includes wireguard lines",
              ('/interface wireguard add name="wg0" private-key="%s" '
               'comment="live"' % b64(wg0_priv)) in conf and
              ('/interface wireguard peers add interface="wg0" public-key="%s"'
               % py_pub) in conf and
              ('persistent-keepalive=1s comment="python"' in conf), conf[-1500:])

        # ---- remove peer, disable/enable interface -------------------------
        state = web.state()
        idx_py = peer_py["i"]
        web.exec_ok("/interface wireguard peers remove %d" % idx_py)
        time.sleep(0.3)
        rc, out = sh(["ip", "route", "show"])
        check("removing peer removes its allowed-address route",
              re.search(r"10\.9\.0\.3(/32)? dev wg0", out) is None and
              find_peer(web.state(), "wg0", py_pub) is None, out)

        web.exec_ok("/interface wireguard disable [find name=wg1]")
        deadline = time.time() + 3
        while time.time() < deadline:
            rc, _ = sh(["ip", "link", "show", "wg1"])
            if rc != 0:
                break
            time.sleep(0.1)
        rc, out = sh(["ip", "link", "show", "wg1"])
        deadline = time.time() + 3
        w1 = None
        while time.time() < deadline:
            w1 = find_if(web.state(), "wg1")
            if w1 is not None and not w1["active"]:
                break
            time.sleep(0.05)
        check("disabling wg1 removes the TUN device and marks it inactive",
              rc != 0 and w1 is not None and w1["disabled"] and not w1["active"],
              out + json.dumps(w1))
        web.exec_ok("/interface wireguard enable [find name=wg1]")
        deadline = time.time() + 4
        has_addr = False
        while time.time() < deadline:
            rc, out = sh(["ip", "-4", "addr", "show", "dev", "wg1"])
            if rc == 0 and "10.10.0.1/32" in out:
                has_addr = True
                break
            time.sleep(0.1)
        w1 = find_if(web.state(), "wg1")
        check("enabling wg1 recreates the device and re-applies its address",
              has_addr and w1 is not None and w1["active"] and not w1["disabled"],
              out + json.dumps(w1))
        rc, out = sh(["ip", "route", "show"])
        check("recreated wg1 restores its allowed-address route",
              re.search(r"10\.10\.0\.2(/32)? dev wg1", out) is not None, out)

        # ---- remove interface while service runs ---------------------------
        web.exec_ok("/interface wireguard remove [find name=wg1]")
        time.sleep(0.4)
        rc, out = sh(["ip", "link", "show", "wg1"])
        st = web.state()
        check("removing wg1 deletes the device, its peers and state",
              rc != 0 and find_if(st, "wg1") is None and
              all(p["interface"] != "wg1" for p in st.get("wgPeers", [])), out)
    finally:
        if proc is not None:
            try:
                os.killpg(proc.pid, 15)
            except Exception:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(proc.pid, 9)
                except Exception:
                    pass
        if wgk_created:
            sh(["ip", "netns", "del", "wgk"])
        sh(["ip", "link", "del", "veth_r"])
        shutil.rmtree(root, ignore_errors=True)


def main():
    if "--inside" not in sys.argv:
        if os.geteuid() != 0:
            print("wg_selftest.py needs root (unshare -n, netlink, /dev/net/tun)")
            return 1
        if X25519PrivateKey is None:
            print("wg_selftest.py needs the python cryptography module")
            return 1
        if not os.path.exists(BIN):
            print("missing %s (run: sh scripts/build.sh)" % BIN)
            return 1
        if shutil.which("unshare") is None:
            print("unshare not found; install util-linux")
            return 1
        if not os.path.exists("/dev/net/tun"):
            print("/dev/net/tun is not available (load the tun module)")
            return 1
        script = ("ip link set lo up && exec python3 %s --inside" %
                  shlex.quote(SELF))
        return subprocess.call(["unshare", "-n", "sh", "-c", script])

    tmp = tempfile.mkdtemp(prefix="rw-wg-tmp-")
    try:
        run_inside(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("RESULT: %d PASS / %d SKIP / 0 FAIL" % (PASSES, SKIPS))
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--nl-config":
        sys.exit(nl_config(json.loads(sys.argv[2])))
    if len(sys.argv) >= 2 and sys.argv[1] == "--nl-get":
        print(json.dumps(nl_get(sys.argv[2])))
        sys.exit(0)
    sys.exit(main())
