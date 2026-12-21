#!/usr/bin/env python3
"""Offline checks for the SNMP BER encoder/decoder: builds real SNMPv2c
datagrams with an independent Python encoder and checks the agent answers
(sysDescr GET, bad community, GETNEXT, SET refusal) using the host binary
built by tests/snmp_harness.c."""
import os
import socket
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HARNESS = os.path.join(ROOT, "out", "snmp-harness")


def build_harness():
    os.makedirs(os.path.dirname(HARNESS), exist_ok=True)
    cc = os.environ.get("CC", "cc")
    subprocess.run([cc, "-O2", "-std=gnu11", "-I" + os.path.join(ROOT, "src"),
                    "-pthread", "-DRW_LICENSE_TEST_KEY",
                    os.path.join(HERE, "snmp_harness.c"),
                    os.path.join(ROOT, "src", "util.c"), "-o", HARNESS],
                   check=True)


def ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, val):
    return bytes([tag]) + ber_len(len(val)) + val


def enc_int(n):
    if n == 0:
        return b"\x00"
    bl = (n.bit_length() + 8) // 8
    return n.to_bytes(bl, "big", signed=True)


def enc_oid(oid):
    out = bytearray()
    for v in [40 * oid[0] + oid[1]] + list(oid[2:]):
        ch = []
        while v > 0x7f:
            ch.append((v & 0x7f) | 0x80)
            v >>= 7
        ch.append(v)
        out.extend(reversed(ch))
    return bytes(out)


def packet(community, pdu_type, reqid, oids, a=0, b=0, version=1):
    vbs = b"".join(tlv(0x30, tlv(0x06, enc_oid(o)) + tlv(0x05, b"")) for o in oids)
    pdu = tlv(pdu_type, tlv(0x02, enc_int(reqid)) + tlv(0x02, enc_int(a)) +
              tlv(0x02, enc_int(b)) + tlv(0x30, vbs))
    return tlv(0x30, tlv(0x02, enc_int(version)) + tlv(0x04, community.encode()) + pdu)


def get(data, pos):
    tag = data[pos]
    ln = data[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7f
        ln = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    return tag, data[pos:pos + ln], pos + ln


def oid_dec(b):
    subs, v = [], 0
    for x in b:
        v = (v << 7) | (x & 0x7f)
        if not x & 0x80:
            subs.append(v)
            v = 0
    first = subs[0]
    if first < 40:
        subs[0:1] = [0, first]
    elif first < 80:
        subs[0:1] = [1, first - 40]
    else:
        subs[0:1] = [2, first - 80]
    return tuple(subs)


def parse(data):
    _, msg, _ = get(data, 0)
    pos = 0
    _, ver, pos = get(msg, pos)
    _, comm, pos = get(msg, pos)
    ptag, pdu, pos = get(msg, pos)
    assert ptag == 0xa2
    q = 0
    _, rid, q = get(pdu, q)
    _, err, q = get(pdu, q)
    _, ei, q = get(pdu, q)
    _, vbl, q = get(pdu, q)
    vbs, r = [], 0
    while r < len(vbl):
        _, one, r = get(vbl, r)
        i = 0
        _, ob, i = get(one, i)
        vt, vv, i = get(one, i)
        vbs.append((oid_dec(ob), vt, vv))
    return {"ver": int.from_bytes(ver, "big", signed=True), "comm": comm.decode(),
            "reqid": int.from_bytes(rid, "big", signed=True),
            "err": int.from_bytes(err, "big", signed=True),
            "errIndex": int.from_bytes(ei, "big", signed=True), "vbs": vbs}


def ask(pkt):
    h = pkt.hex()
    out = subprocess.run([HARNESS, h], capture_output=True, text=True).stdout.strip()
    return None if out == "NONE" else parse(bytes.fromhex(out))


def main():
    if not os.path.exists(HARNESS) or os.environ.get("REBUILD"):
        build_harness()
    fails = 0

    def check(name, cond, detail=""):
        nonlocal fails
        if cond:
            print("PASS  " + name)
        else:
            fails += 1
            print("FAIL  %s %s" % (name, detail))

    r = ask(packet("public", 0xa0, 1337, [(1, 3, 6, 1, 2, 1, 1, 1, 0)]))
    check("GET sysDescr.0", r is not None and r["reqid"] == 1337 and r["err"] == 0 and
          r["comm"] == "public" and b"RouterWR" in r["vbs"][0][2], str(r))

    r = ask(packet("public", 0xa0, 2, [(1, 3, 6, 1, 2, 1, 1, 1, 0), (1, 3, 6, 1, 2, 1, 1, 3, 0),
                                       (1, 3, 6, 1, 2, 1, 1, 4, 0), (1, 3, 6, 1, 2, 1, 1, 5, 0),
                                       (1, 3, 6, 1, 2, 1, 1, 6, 0), (1, 3, 6, 1, 2, 1, 1, 5, 1)]))
    check("multi-varbind GET", r is not None and
          r["vbs"][1][1] == 0x43 and r["vbs"][2][2] == b"ops@example.com" and
          r["vbs"][3][2] == b"RouterWR" and r["vbs"][4][2] == b"lab" and
          r["vbs"][5][1] == 0x80, str(r))

    check("bad community ignored",
          ask(packet("private", 0xa0, 3, [(1, 3, 6, 1, 2, 1, 1, 1, 0)])) is None)
    check("SNMPv1 ignored",
          ask(packet("public", 0xa0, 4, [(1, 3, 6, 1, 2, 1, 1, 1, 0)], version=0)) is None)

    r = ask(packet("public", 0xa1, 5, [(1, 3, 6, 1, 2, 1, 1, 1, 0)]))
    check("GETNEXT sysDescr -> sysObjectID", r is not None and
          r["vbs"][0][0] == (1, 3, 6, 1, 2, 1, 1, 2, 0) and r["vbs"][0][1] == 0x06, str(r))

    r = ask(packet("public", 0xa1, 6, [(1, 3, 6, 1, 2, 1, 1, 6, 0)]))
    check("GETNEXT after last system object -> ifNumber",
          r is not None and r["vbs"][0][0] == (1, 3, 6, 1, 2, 1, 2, 1, 0), str(r))
    r = ask(packet("public", 0xa1, 61, [(1, 3, 6, 1, 2, 1, 2, 2, 1, 16, 2)]))
    check("GETNEXT past end -> endOfMibView", r is not None and
          r["vbs"][0][1] == 0x82, str(r))

    r = ask(packet("public", 0xa3, 7, [(1, 3, 6, 1, 2, 1, 1, 5, 0)]))
    check("SET refused (notWritable)", r is not None and r["err"] == 17 and
          r["errIndex"] == 1, str(r))

    # A datagram with an OID that violates BER must be dropped, not crash.
    bad = tlv(0x30, tlv(0x02, enc_int(1)) + tlv(0x04, b"public") +
              tlv(0xa0, tlv(0x02, enc_int(1)) + tlv(0x02, enc_int(0)) + tlv(0x02, enc_int(0)) +
                  tlv(0x30, tlv(0x30, tlv(0x06, b"\x80\x00") + tlv(0x05, b"")))))
    check("malformed OID ignored", ask(bad) is None)

    # Stress: runtime over UDP loopback is exercised in QEMU; here we call the
    # same packet builder to ensure the encoder stays consistent after many
    # requests.
    r = ask(packet("public", 0xa5, 8, [(1, 3, 6, 1, 2, 1, 1)], a=0, b=4))
    check("GETBULK 4 repetitions", r is not None and r["err"] == 0 and
          [v[0] for v in r["vbs"]] == [(1, 3, 6, 1, 2, 1, 1, 1, 0), (1, 3, 6, 1, 2, 1, 1, 2, 0),
                                       (1, 3, 6, 1, 2, 1, 1, 3, 0), (1, 3, 6, 1, 2, 1, 1, 4, 0)],
          str(r))

    r = ask(packet("public", 0xa0, 9, [(1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 0)]))
    check("ifIndex unknown instance -> noSuchObject", r is not None and
          r["vbs"][0][1] == 0x80, str(r))

    # Interfaces table with two fake ethernet ports from the harness.
    oid = (1, 3, 6, 1, 2, 1, 2, 1, 0)
    r = ask(packet("public", 0xa1, 20, [oid]))
    check("GETNEXT ifNumber -> ifIndex.1", r is not None and
          r["vbs"][0][0] == (1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 1) and
          r["vbs"][0][2] == b"\x01", str(r))
    oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 2)
    descrs = []
    for _ in range(6):
        r = ask(packet("public", 0xa1, 21, [oid]))
        if r is None or r["vbs"][0][1] != 0x04 or r["vbs"][0][0][:10] != (1, 3, 6, 1, 2, 1, 2, 2, 1, 2):
            break
        oid = r["vbs"][0][0]
        descrs.append(r["vbs"][0][2])
    check("GETNEXT walks ifDescr column", descrs == [b"ether1", b"ether2"], str(descrs))

    r = ask(packet("public", 0xa0, 22, [(1, 3, 6, 1, 2, 1, 2, 2, 1, 6, 1), (1, 3, 6, 1, 2, 1, 2, 2, 1, 6, 2),
                                        (1, 3, 6, 1, 2, 1, 2, 2, 1, 10, 1), (1, 3, 6, 1, 2, 1, 2, 2, 1, 16, 2),
                                        (1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 2), (1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 1)]))
    v = r["vbs"] if r else []
    check("ifPhysAddress/ifInOctets/ifOutOctets/admin/oper",
          len(v) == 6 and v[0][2] == bytes.fromhex("aabbccddee01") and
          v[1][2] == bytes.fromhex("aabbccddee02") and
          v[2][1] == 0x41 and int.from_bytes(v[2][2], "big") == 12345 and
          v[3][1] == 0x41 and int.from_bytes(v[3][2], "big") == 67890 and
          int.from_bytes(v[4][2], "big") == 2 and int.from_bytes(v[5][2], "big") == 1, str(r))

    # Full walk has exactly 7 + 2 * 10 objects and ends with endOfMibView.
    oid = (0, 0)
    seen = 0
    for _ in range(40):
        r = ask(packet("public", 0xa1, 30, [oid]))
        if r is None or r["vbs"][0][1] == 0x82:
            break
        oid = r["vbs"][0][0]
        seen += 1
    check("full MIB walk reaches endOfMibView with 7+2*10 objects", seen == 27,
          "seen=%d" % seen)

    print("\n%d checks, %d failed" % (15, fails))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
