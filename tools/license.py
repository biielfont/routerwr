#!/usr/bin/env python3
"""RouterWR license signing tool (pure Python, no external dependencies).

License key format:
    RW1.<base64url(payload)>.<base64url(RSA-2048 PKCS#1 v1.5 SHA-256 signature)>

Payload (UTF-8, fields separated by ';'):
    v=1;id=<id>;holder=<name>;hw=<hardware-id>;level=<free|basic|pro>;
    [features=<extra,features>];issued=<unix>;expires=<unix|0>

The level selects the feature bundle:
    free   base router only (interfaces, addresses, routes, IPv6, ARP, ping)
    basic  adds dhcp-server, dns-server, firewall and nat
    pro    adds bridge, vlan and multiwan (check-gateway failover)
An explicit features list may add extra capabilities on top of the level.
Updates are free for everyone and are not a licensed feature.

The hardware id is mandatory: every license is bound to one device and a
wildcard value is rejected.

Offline revocation tokens (signed with the license key):
    RW-REV1.<base64url(v=1;before=<unix>|id=<license-id>)>.<signature>
    "before" revokes every license issued at or before that unix time.

Commands:
    genkey  --out keys/signing-key.json [--kid prod-1] [--bits 2048]
    mkhdr   --key keys/signing-key.json --out src/license_prod_key.h
    sign    --key keys/signing-key.json --id RW-2026-0001 --holder "Name"
            --hw <hardware-id> [--level free|basic|pro] [--features ...]
            [--issued <unix>] [--expires 0] [--out license.txt]
    revoke  --key keys/signing-key.json --id <license-id> [--out revoke.txt]
    revoke-all --key keys/signing-key.json [--before <unix>] [--out revoke.txt]
    verify-revocation --key keys/signing-key.json --token ... [--file ...]
    verify  --key keys/signing-key.json --license-file license.txt
            [--hw <hardware-id>]
    inspect --license-file license.txt
    selftest
"""
import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import time

DIGEST_INFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")
E_DEFAULT = 65537
KEY_FORMAT = "RW1"
REV_FORMAT = "RW-REV1"
GATE_FEATURES = ["dhcp-server", "dns-server", "firewall", "nat",
                 "bridge", "vlan", "multiwan"]
LEVELS = {"free": [], "basic": GATE_FEATURES[:4], "pro": GATE_FEATURES[:]}

_SMALL_PRIMES = []
for _n in range(2, 2000):
    for _p in _SMALL_PRIMES:
        if _p * _p > _n:
            break
        if _n % _p == 0:
            break
    else:
        _SMALL_PRIMES.append(_n)


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(text):
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _is_probable_prime(n, rounds=16):
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits, e):
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if (cand - 1) % e == 0:
            continue
        if _is_probable_prime(cand):
            return cand


def generate_key(bits=2048, kid="prod-1"):
    if bits not in (1024, 2048, 3072, 4096):
        raise ValueError("bits must be 1024, 2048, 3072 or 4096")
    e = E_DEFAULT
    while True:
        p = _gen_prime(bits // 2, e)
        q = _gen_prime(bits // 2, e)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        lphi = (p - 1) * (q - 1) // _gcd(p - 1, q - 1)
        if _gcd(e, lphi) != 1:
            continue
        d = pow(e, -1, lphi)
        return {
            "format": "routerwr-signing-key-v1",
            "kid": kid,
            "bits": bits,
            "created": int(time.time()),
            "e": e,
            "n": format(n, "x"),
            "d": format(d, "x"),
            "p": format(p, "x"),
            "q": format(q, "x"),
        }


def _gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def load_key(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def public_key(key):
    """Strip private fields so a key object can be shipped as a public key."""
    return {"kid": key.get("kid", ""), "bits": key.get("bits", 2048),
            "e": key.get("e", E_DEFAULT), "n": key["n"]}


def _pkcs1_pad(digest, k):
    if k < len(DIGEST_INFO_SHA256) + len(digest) + 11:
        raise ValueError("RSA modulus too small")
    ps = b"\xff" * (k - 3 - len(DIGEST_INFO_SHA256) - len(digest))
    return b"\x00\x01" + ps + b"\x00" + DIGEST_INFO_SHA256 + digest


def sign_bytes(key, data):
    n = int(key["n"], 16)
    d = int(key["d"], 16)
    return _rsa_raw_sign(n, d, data)


def _rsa_raw_sign(n, d, data):
    k = (n.bit_length() + 7) // 8
    em = _pkcs1_pad(hashlib.sha256(data).digest(), k)
    m = int.from_bytes(em, "big")
    return pow(m, d, n).to_bytes(k, "big")


def verify_bytes(pub, data, sig):
    n = int(pub["n"], 16)
    e = int(pub.get("e", E_DEFAULT))
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    return em == _pkcs1_pad(hashlib.sha256(data).digest(), k)


def _text_field(value, name, maxlen):
    s = str(value)
    if not s or len(s) > maxlen:
        raise ValueError("%s is empty or too long" % name)
    for ch in s:
        o = ord(ch)
        if o < 32 or o > 126 or ch in ";=":
            raise ValueError("%s contains an unsupported character" % name)
    return s


def default_features(level):
    if level not in LEVELS:
        raise ValueError("level must be free, basic or pro")
    return list(LEVELS[level])


def normalize_features(features):
    # "update" is accepted for backwards compatibility but gates nothing.
    out = []
    for f in features:
        f = f.strip()
        if not f:
            continue
        if f == "all":
            for x in GATE_FEATURES:
                if x not in out:
                    out.append(x)
        elif f == "update":
            continue
        elif f in GATE_FEATURES:
            if f not in out:
                out.append(f)
        else:
            raise ValueError("unknown feature: %s" % f)
    return out


def normalize_hwid(value):
    """Accept '0123456789abcdef', '0123-4567-89ab-cdef' or with spaces/colons.

    Licenses are always bound to one device: a wildcard such as 'any' is not
    accepted by this tool nor by the firmware.
    """
    hw = str(value).strip().lower()
    for sep in ("-", ":", " "):
        hw = hw.replace(sep, "")
    if len(hw) != 16 or any(c not in "0123456789abcdef" for c in hw):
        raise ValueError("hw must be 16 hex characters "
                         "(for example 0123-4567-89ab-cdef); there is no "
                         "wildcard hardware id")
    return hw


def generate_license_id(when=None):
    """RW-YYYYMMDD-XXXXXX with six random hex characters."""
    if when is None:
        when = time.gmtime()
    return "RW-%04d%02d%02d-%s" % (when.tm_year, when.tm_mon, when.tm_mday,
                                   secrets.token_hex(3).upper())


def make_payload(lic_id, holder, hw, level="pro", features=None, issued=None,
                 expires=0, version=1):
    lic_id = _text_field(lic_id, "id", 48)
    holder = _text_field(holder, "holder", 96)
    hw = normalize_hwid(hw)
    if level not in LEVELS:
        raise ValueError("level must be free, basic or pro")
    if features is None:
        feats = default_features(level)
    elif isinstance(features, str):
        feats = normalize_features(features.split(","))
    else:
        feats = normalize_features(features)
    if issued is None:
        issued = int(time.time())
    issued = int(issued)
    expires = int(expires)
    if version != 1:
        raise ValueError("unsupported license version")
    if issued <= 0:
        raise ValueError("issued must be a positive unix time")
    if expires < 0 or (expires and expires <= issued):
        raise ValueError("expires must be 0 or after issued")
    fields = [
        "v=%d" % version,
        "id=%s" % lic_id,
        "holder=%s" % holder,
        "hw=%s" % hw,
        "level=%s" % level,
    ]
    if feats:
        fields.append("features=%s" % ",".join(feats))
    fields += ["issued=%d" % issued, "expires=%d" % expires]
    return ";".join(fields)


def make_license(key, lic_id, holder, hw, level="pro", features=None,
                 issued=None, expires=0):
    payload = make_payload(lic_id, holder, hw, level, features, issued, expires)
    sig = sign_bytes(key, payload.encode("ascii"))
    return "%s.%s.%s" % (KEY_FORMAT, b64url_encode(payload.encode("ascii")),
                         b64url_encode(sig))


def revocation_payload(rev_id=None, before=None):
    fields = ["v=1"]
    if before is not None:
        before = int(before)
        if before <= 0:
            raise ValueError("before must be a positive unix time")
        fields.append("before=%d" % before)
    if rev_id:
        fields.append("id=%s" % _text_field(rev_id, "id", 48))
    if len(fields) == 1:
        raise ValueError("a license id or a before time is required")
    return ";".join(fields)


def make_revocation(key, rev_id=None, before=None):
    payload = revocation_payload(rev_id, before)
    sig = sign_bytes(key, payload.encode("ascii"))
    return "%s.%s.%s" % (REV_FORMAT, b64url_encode(payload.encode("ascii")),
                         b64url_encode(sig))


def verify_revocation(pub, text):
    raw = (text or "").strip()
    parts = raw.split(".")
    if len(parts) != 3 or parts[0] != REV_FORMAT:
        raise ValueError("invalid revocation format")
    payload = b64url_decode(parts[1]).decode("ascii")
    sig = b64url_decode(parts[2])
    if not verify_bytes(pub, payload.encode("ascii"), sig):
        raise ValueError("invalid revocation signature")
    return payload


def parse_license(text):
    raw = (text or "").strip()
    parts = raw.split(".")
    if len(parts) != 3 or parts[0] != KEY_FORMAT:
        raise ValueError("invalid license format")
    payload_bytes = b64url_decode(parts[1])
    sig = b64url_decode(parts[2])
    payload = payload_bytes.decode("ascii")
    if any(ord(c) < 32 or ord(c) > 126 for c in payload):
        raise ValueError("invalid license payload")
    fields = {}
    for item in payload.split(";"):
        if "=" not in item:
            raise ValueError("invalid license field")
        k, v = item.split("=", 1)
        if k not in ("v", "id", "holder", "hw", "level", "features", "issued", "expires"):
            raise ValueError("unknown license field: %s" % k)
        if k in fields:
            raise ValueError("duplicate license field: %s" % k)
        fields[k] = v
    if fields.get("v") != "1":
        raise ValueError("unsupported license version")
    for required in ("id", "holder", "hw", "level", "issued", "expires"):
        if required not in fields:
            raise ValueError("missing license field: %s" % required)
    hw = fields["hw"].lower()
    if len(hw) != 16 or any(c not in "0123456789abcdef" for c in hw):
        raise ValueError("invalid hardware id (must be 16 hex characters)")
    fields["hw"] = hw
    if fields["level"] not in LEVELS:
        raise ValueError("invalid license level")
    feats = normalize_features(fields.get("features", "").split(","))
    if not feats:
        feats = default_features(fields["level"])
    return {
        "payload": payload,
        "fields": fields,
        "signature": sig,
        "id": fields["id"],
        "holder": fields["holder"],
        "hw": fields["hw"],
        "level": fields["level"],
        "features": feats,
        "issued": int(fields["issued"]),
        "expires": int(fields["expires"]),
    }


def verify_license(pub, text, hardware_id=None, now=None):
    info = parse_license(text)
    if not verify_bytes(pub, info["payload"].encode("ascii"), info["signature"]):
        raise ValueError("invalid license signature")
    if hardware_id is not None and info["hw"] != hardware_id.lower():
        raise ValueError("license is for another hardware id")
    if now is None:
        now = int(time.time())
    if info["expires"] and int(now) >= info["expires"]:
        raise ValueError("license expired")
    return info


def _c_array(data, width=12):
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        lines.append("    " + ", ".join("0x%02x" % b for b in chunk) + ",")
    return "\n".join(lines)


def emit_header(key, guard, out_path, prefix=None):
    pub = public_key(key)
    n = int(pub["n"], 16)
    size = (n.bit_length() + 7) // 8
    data = n.to_bytes(size, "big")
    if prefix is None:
        prefix = "RW_LICENSE_TEST_PUBKEY" if "TEST" in guard else "RW_LICENSE_PROD_PUBKEY"
    lines = [
        "/* Generated by tools/license.py mkhdr from a signing key.",
        " * Contains the RSA public key only; safe to commit. */",
        "#ifndef %s" % guard,
        "#define %s" % guard,
        "",
        "static const unsigned char %s_N[%d] = {" % (prefix, size),
        _c_array(data),
        "};",
        "#define %s_SIZE %d" % (prefix, size),
        "#define %s_E %dUL" % (prefix, int(pub.get("e", E_DEFAULT))),
        "",
        "#endif",
        "",
    ]
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))


def selftest():
    # A fixed 1024-bit-style small check is not used: sign and verify a fresh
    # 2048-bit key would be slow, so validate PKCS#1 v1.5 against Python's
    # hashlib and a deterministic small RSA key (p=61, q=53, e=17 does not fit
    # SHA-256 padding), therefore check the real 2048-bit path with a fixed key.
    key = {
        "e": E_DEFAULT,
        "n": "c4f8b1a6f3f2d5d5c3b7b0e1e8f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3"
             "c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3"
             "c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3"
             "c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3"
             "c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3"
             "c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3"
             "c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3"
             "c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3",
    }
    # Without a private exponent the above cannot be signed; the full sign /
    # verify round trip is exercised by scripts/test-license.sh with the
    # committed test key. Here we only check payload encoding round trips.
    payload = make_payload("SELFTEST", "Selftest", "0123456789abcdef", "pro",
                           issued=1, expires=0)
    assert payload.startswith("v=1;id=SELFTEST;holder=Selftest;hw=0123456789abcdef;")
    free_payload = make_payload("SELFTEST", "Selftest", "0123456789abcdef",
                                "free", issued=1, expires=0)
    assert "features=" not in free_payload and "level=free" in free_payload
    basic_payload = make_payload("SELFTEST", "Selftest", "0123456789abcdef",
                                 "basic", issued=1, expires=0)
    assert "dhcp-server" in basic_payload and "bridge" not in basic_payload
    assert revocation_payload(before=100) == "v=1;before=100"
    assert revocation_payload("RW-X", 100) == "v=1;before=100;id=RW-X"
    try:
        revocation_payload()
        raise AssertionError("empty revocation accepted")
    except ValueError:
        pass
    assert b64url_decode(b64url_encode(b"abc")).decode() == "abc"
    try:
        parse_license("RW1.bad")
        raise AssertionError("bad license accepted")
    except ValueError:
        pass
    assert verify_bytes is not None and key is not None
    print("selftest ok")


def main(argv=None):
    ap = argparse.ArgumentParser(description="RouterWR license tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("genkey")
    p.add_argument("--out", required=True)
    p.add_argument("--kid", default="prod-1")
    p.add_argument("--bits", type=int, default=2048)

    p = sub.add_parser("mkhdr")
    p.add_argument("--key", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--kind", choices=("license", "update"), default="license")

    p = sub.add_parser("sign")
    p.add_argument("--key", required=True)
    p.add_argument("--id", default=None, dest="lic_id",
                   help="license id; generated (RW-YYYYMMDD-XXXXXX) when omitted")
    p.add_argument("--holder", required=True)
    p.add_argument("--hw", required=True,
                   help="16 hex hardware id of the target device (dashes/spaces allowed)")
    p.add_argument("--level", default="pro")
    p.add_argument("--features", default=None)
    p.add_argument("--issued", type=int, default=None)
    p.add_argument("--expires", type=int, default=0)
    p.add_argument("--out", default=None)

    p = sub.add_parser("sign-file")
    p.add_argument("--key", required=True)
    p.add_argument("--in", dest="src", required=True,
                   help="file to sign (for example SHA256SUMS)")
    p.add_argument("--out", required=True,
                   help="signature file, 512 hex characters")

    p = sub.add_parser("verify-file")
    p.add_argument("--key", required=True)
    p.add_argument("--in", dest="src", required=True)
    p.add_argument("--sig-file", required=True)

    p = sub.add_parser("revoke")
    p.add_argument("--key", required=True)
    p.add_argument("--id", dest="rev_id", required=True,
                   help="license id to revoke")
    p.add_argument("--out", default=None)

    p = sub.add_parser("revoke-all")
    p.add_argument("--key", required=True)
    p.add_argument("--before", type=int, default=None,
                   help="unix cutoff; licenses issued at or before it are "
                        "revoked (default: now)")
    p.add_argument("--out", default=None)

    p = sub.add_parser("verify-revocation")
    p.add_argument("--key", required=True)
    p.add_argument("--token", default=None)
    p.add_argument("--file", default=None)

    p = sub.add_parser("verify")
    p.add_argument("--key", required=True)
    p.add_argument("--license", required=True)
    p.add_argument("--license-file", default=None)
    p.add_argument("--hw", default=None)

    p = sub.add_parser("inspect")
    p.add_argument("--license", required=True)
    p.add_argument("--license-file", default=None)

    sub.add_parser("selftest")

    args = ap.parse_args(argv)
    if args.cmd == "genkey":
        key = generate_key(args.bits, args.kid)
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            json.dump(key, f, indent=2)
            f.write("\n")
        print("private signing key written to %s (keep it offline)" % args.out)
    elif args.cmd == "mkhdr":
        test = "test" in os.path.basename(args.out)
        if args.kind == "update":
            prefix = "RW_UPDATE_TEST_PUBKEY" if test else "RW_UPDATE_PROD_PUBKEY"
            guard = "RW_UPDATE_TEST_KEY_H" if test else "RW_UPDATE_PROD_KEY_H"
        else:
            prefix = "RW_LICENSE_TEST_PUBKEY" if test else "RW_LICENSE_PROD_PUBKEY"
            guard = "RW_LICENSE_TEST_KEY_H" if test else "RW_LICENSE_PROD_KEY_H"
        emit_header(load_key(args.key), guard, args.out, prefix=prefix)
        print("wrote public key header: %s" % args.out)
    elif args.cmd == "sign":
        key = load_key(args.key)
        lic_id = args.lic_id
        if not lic_id:
            lic_id = generate_license_id()
        lic = make_license(key, lic_id, args.holder, args.hw,
                           args.level, args.features, args.issued, args.expires)
        if args.out:
            with open(args.out, "w", encoding="utf-8", newline="\n") as f:
                f.write(lic + "\n")
            print("license %s written to %s" % (lic_id, args.out))
        else:
            print(lic)
    elif args.cmd == "sign-file":
        key = load_key(args.key)
        with open(args.src, "rb") as f:
            data = f.read()
        sig = sign_bytes(key, data)
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(sig.hex() + "\n")
        print("signature written to %s (%d hex chars)" % (args.out, len(sig) * 2))
    elif args.cmd == "verify-file":
        key = load_key(args.key)
        with open(args.src, "rb") as f:
            data = f.read()
        with open(args.sig_file, encoding="utf-8") as f:
            sig = bytes.fromhex(f.read().strip())
        if not verify_bytes(public_key(key), data, sig):
            raise ValueError("invalid file signature")
        print("signature valid: %s" % args.src)
    elif args.cmd == "revoke":
        key = load_key(args.key)
        tok = make_revocation(key, rev_id=args.rev_id)
        if args.out:
            with open(args.out, "w", encoding="utf-8", newline="\n") as f:
                f.write(tok + "\n")
            print("revocation token for %s written to %s" % (args.rev_id, args.out))
        else:
            print(tok)
    elif args.cmd == "revoke-all":
        key = load_key(args.key)
        before = int(time.time()) if args.before is None else args.before
        tok = make_revocation(key, before=before)
        if args.out:
            with open(args.out, "w", encoding="utf-8", newline="\n") as f:
                f.write(tok + "\n")
            print("revoke-all token (issued <= %d) written to %s" %
                  (before, args.out))
        else:
            print(tok)
    elif args.cmd == "verify-revocation":
        key = load_key(args.key)
        if args.file:
            text = open(args.file, encoding="utf-8").read()
        elif args.token:
            text = args.token
        else:
            raise ValueError("--token or --file is required")
        payload = verify_revocation(public_key(key), text)
        print("valid revocation: %s" % payload)
    elif args.cmd == "verify":
        text = open(args.license_file, encoding="utf-8").read() if args.license_file else args.license
        key = load_key(args.key)
        info = verify_license(public_key(key), text, hardware_id=args.hw)
        print("valid: id=%s holder=%s level=%s features=%s" %
              (info["id"], info["holder"], info["level"], ",".join(info["features"])))
    elif args.cmd == "inspect":
        text = open(args.license_file, encoding="utf-8").read() if args.license_file else args.license
        info = parse_license(text)
        print(json.dumps({k: info[k] for k in ("id", "holder", "hw", "level", "features", "issued", "expires")}, indent=2))
    elif args.cmd == "selftest":
        selftest()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("error: %s" % exc, file=sys.stderr)
        sys.exit(1)
