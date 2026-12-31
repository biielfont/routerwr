/* RouterWR TLS 1.3 server and self-signed certificate management.
 *
 * Implements the TLS 1.3 subset needed by the management UI:
 *   - TLS_AES_128_GCM_SHA256 (0x1301)
 *   - X25519 key exchange (0x001d), with HelloRetryRequest
 *   - ecdsa_secp256r1_sha256 server certificates (0x0403)
 *   - HKDF-SHA256 key schedule, Finished/CertificateVerify
 * Everything is self-contained C on top of crypto.c. */
#include "tls.h"
#include "board.h"
#include "crypto.h"
#include "sha256.h"
#include "util.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define TLS_RECORD_PLAIN_MAX 16384
#define TLS_RECORD_CT_MAX (16384 + 256)
#define TLS_HS_BUF_MAX 16384
#define TLS_CERT_MAX 2048
#define TLS_TRANSCRIPT_MAX 16384
#define TLS_FLIGHT_MAX 4096

/* ------------------------------------------------------------------ */
/* Small DER writer                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t *p;
    size_t len;
    size_t cap;
    int err;
} dbuf;

static void db_bytes(dbuf *b, const void *p, size_t n)
{
    if (b->err || b->len + n > b->cap) {
        b->err = 1;
        return;
    }
    memcpy(b->p + b->len, p, n);
    b->len += n;
}

static void db_u8(dbuf *b, uint8_t v)
{
    db_bytes(b, &v, 1);
}

static void db_len(dbuf *b, size_t len)
{
    if (len < 128) {
        db_u8(b, (uint8_t)len);
    } else if (len < 256) {
        db_u8(b, 0x81);
        db_u8(b, (uint8_t)len);
    } else {
        db_u8(b, 0x82);
        db_u8(b, (uint8_t)(len >> 8));
        db_u8(b, (uint8_t)len);
    }
}

static void db_tlv(dbuf *b, uint8_t tag, const void *v, size_t n)
{
    db_u8(b, tag);
    db_len(b, n);
    db_bytes(b, v, n);
}

static dbuf db_open(uint8_t *buf, size_t cap)
{
    dbuf b;

    b.p = buf;
    b.len = 0;
    b.cap = cap;
    b.err = 0;
    return b;
}

static size_t der_wrap(uint8_t *out, size_t cap, uint8_t tag, const uint8_t *v,
                       size_t n)
{
    dbuf b = db_open(out, cap);

    db_tlv(&b, tag, v, n);
    return b.err ? 0 : b.len;
}

static void put_utctime(dbuf *b, time_t t)
{
    struct tm tm;
    char s[32];

    gmtime_r(&t, &tm);
    snprintf(s, sizeof(s), "%02d%02d%02d%02d%02d%02dZ",
             (tm.tm_year + 1900) % 100, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec);
    db_tlv(b, 0x17, s, 13);
}

static const uint8_t oid_ec_pub[7] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
static const uint8_t oid_p256[8] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
static const uint8_t oid_ecdsa_sha256[8] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
static const uint8_t oid_cn[3] = { 0x55, 0x04, 0x03 };
static const uint8_t oid_bc[3] = { 0x55, 0x1d, 0x13 };
static const uint8_t oid_ku[3] = { 0x55, 0x1d, 0x0f };
static const uint8_t oid_eku[3] = { 0x55, 0x1d, 0x25 };
static const uint8_t oid_san[3] = { 0x55, 0x1d, 0x11 };
static const uint8_t oid_server_auth[8] = { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };

static size_t der_algid(uint8_t *out, size_t cap)
{
    uint8_t tmp[24];
    dbuf b = db_open(tmp, sizeof(tmp));

    db_tlv(&b, 0x06, oid_ecdsa_sha256, sizeof(oid_ecdsa_sha256));
    if (b.err)
        return 0;
    return der_wrap(out, cap, 0x30, tmp, b.len);
}

static size_t der_name(uint8_t *out, size_t cap)
{
    uint8_t atv[40], rdn[48], tmp[64];
    dbuf b, r;

    b = db_open(atv, sizeof(atv));
    db_tlv(&b, 0x06, oid_cn, sizeof(oid_cn));
    db_tlv(&b, 0x0c, "routerwr", 8);
    if (b.err)
        return 0;
    r = db_open(rdn, sizeof(rdn));
    db_tlv(&r, 0x30, atv, b.len);
    if (r.err)
        return 0;
    b = db_open(tmp, sizeof(tmp));
    db_tlv(&b, 0x31, rdn, r.len);
    if (b.err)
        return 0;
    return der_wrap(out, cap, 0x30, tmp, b.len);
}

static size_t der_validity(uint8_t *out, size_t cap, time_t now)
{
    uint8_t tmp[48];
    dbuf b = db_open(tmp, sizeof(tmp));

    put_utctime(&b, now - 86400);
    put_utctime(&b, now + 3650LL * 86400LL);
    if (b.err)
        return 0;
    return der_wrap(out, cap, 0x30, tmp, b.len);
}

static size_t der_spki(uint8_t *out, size_t cap, const uint8_t pub[64])
{
    uint8_t bitc[80], bitstr[84], algid[32], tmp[128];
    size_t alg_len, bit_len;
    dbuf b;

    b = db_open(bitc, sizeof(bitc));
    db_u8(&b, 0x00);
    db_u8(&b, 0x04);
    db_bytes(&b, pub, 64);
    if (b.err)
        return 0;
    bit_len = der_wrap(bitstr, sizeof(bitstr), 0x03, bitc, b.len);
    if (!bit_len)
        return 0;

    b = db_open(tmp, sizeof(tmp));
    db_tlv(&b, 0x06, oid_ec_pub, sizeof(oid_ec_pub));
    db_tlv(&b, 0x06, oid_p256, sizeof(oid_p256));
    if (b.err)
        return 0;
    alg_len = der_wrap(algid, sizeof(algid), 0x30, tmp, b.len);
    if (!alg_len)
        return 0;

    b = db_open(tmp, sizeof(tmp));
    db_bytes(&b, algid, alg_len);
    db_bytes(&b, bitstr, bit_len);
    if (b.err)
        return 0;
    return der_wrap(out, cap, 0x30, tmp, b.len);
}

static size_t der_ext(uint8_t *out, size_t cap, const uint8_t *oid,
                      size_t oidlen, int critical, const uint8_t *value,
                      size_t vlen)
{
    uint8_t tmp[512];
    dbuf b = db_open(tmp, sizeof(tmp));

    db_tlv(&b, 0x06, oid, oidlen);
    if (critical) {
        db_u8(&b, 0x01);
        db_u8(&b, 0x01);
        db_u8(&b, 0xff);
    }
    db_tlv(&b, 0x04, value, vlen);
    if (b.err)
        return 0;
    return der_wrap(out, cap, 0x30, tmp, b.len);
}

static int der_build_cert(const uint8_t priv[32], const uint8_t pub[64],
                          uint8_t *out, size_t outcap, size_t *outlen)
{
    uint8_t serial[16];
    uint8_t alg[32], name[48], validity[64], spki[160];
    uint8_t ext[512], extbuf[1024], extseq[1040], extwrap[1060];
    uint8_t t1[96], t2[160], t3[512];
    uint8_t tbsraw[1400], tbs[1404];
    uint8_t bitc[96], bitstr[100];
    uint8_t body[1600];
    uint8_t sig[80];
    size_t alg_len, name_len, val_len, spki_len;
    size_t extlen = 0, extseq_len, extwrap_len, siglen = 0, tbslen, n;
    size_t bitlen, bodylen, i;
    time_t now = time(NULL);
    dbuf b;

    rw_random(serial, sizeof(serial));
    serial[0] &= 0x7f;
    {
        int allzero = 1;

        for (i = 0; i < sizeof(serial); i++)
            if (serial[i] != 0) {
                allzero = 0;
                break;
            }
        if (allzero)
            serial[15] = 1;
    }
    i = 0;
    while (i + 1 < sizeof(serial) && serial[i] == 0)
        i++;

    alg_len = der_algid(alg, sizeof(alg));
    name_len = der_name(name, sizeof(name));
    val_len = der_validity(validity, sizeof(validity), now);
    spki_len = der_spki(spki, sizeof(spki), pub);
    if (!alg_len || !name_len || !val_len || !spki_len)
        return -1;

    /* basicConstraints: critical, CA:TRUE */
    {
        static const uint8_t bcval[5] = { 0x30, 0x03, 0x01, 0x01, 0xff };

        n = der_ext(ext, sizeof(ext), oid_bc, sizeof(oid_bc), 1, bcval,
                    sizeof(bcval));
        if (!n)
            return -1;
        memcpy(extbuf + extlen, ext, n);
        extlen += n;
    }
    /* keyUsage: critical, digitalSignature + keyCertSign */
    {
        static const uint8_t kuval[4] = { 0x03, 0x02, 0x02, 0x84 };

        n = der_ext(ext, sizeof(ext), oid_ku, sizeof(oid_ku), 1, kuval,
                    sizeof(kuval));
        if (!n)
            return -1;
        memcpy(extbuf + extlen, ext, n);
        extlen += n;
    }
    /* extKeyUsage: serverAuth */
    {
        dbuf q = db_open(t1, sizeof(t1));
        size_t eku_len;

        db_tlv(&q, 0x06, oid_server_auth, sizeof(oid_server_auth));
        if (q.err)
            return -1;
        eku_len = der_wrap(t2, sizeof(t2), 0x30, t1, q.len);
        if (!eku_len)
            return -1;
        n = der_ext(ext, sizeof(ext), oid_eku, sizeof(oid_eku), 0, t2,
                    eku_len);
        if (!n)
            return -1;
        memcpy(extbuf + extlen, ext, n);
        extlen += n;
    }
    /* subjectAltName: DNS routerwr, routerwr.local, localhost; IP 127.0.0.1, ::1 */
    {
        static const uint8_t ip4[4] = { 127, 0, 0, 1 };
        static const uint8_t ip6[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                         0, 0, 0, 1 };
        dbuf q = db_open(t1, sizeof(t1));
        size_t san_len;

        db_tlv(&q, 0x82, "routerwr", 8);
        db_tlv(&q, 0x82, "routerwr.local", 14);
        db_tlv(&q, 0x82, "localhost", 9);
        db_tlv(&q, 0x87, ip4, 4);
        db_tlv(&q, 0x87, ip6, 16);
        if (q.err)
            return -1;
        san_len = der_wrap(t2, sizeof(t2), 0x30, t1, q.len);
        if (!san_len)
            return -1;
        n = der_ext(ext, sizeof(ext), oid_san, sizeof(oid_san), 0, t2,
                    san_len);
        if (!n)
            return -1;
        memcpy(extbuf + extlen, ext, n);
        extlen += n;
    }

    extseq_len = der_wrap(extseq, sizeof(extseq), 0x30, extbuf, extlen);
    if (!extseq_len)
        return -1;
    extwrap_len = der_wrap(extwrap, sizeof(extwrap), 0xa3, extseq, extseq_len);
    if (!extwrap_len)
        return -1;

    b = db_open(tbsraw, sizeof(tbsraw));
    {
        static const uint8_t ver[5] = { 0xa0, 0x03, 0x02, 0x01, 0x02 };
        db_bytes(&b, ver, sizeof(ver));
    }
    db_tlv(&b, 0x02, serial + i, sizeof(serial) - i);
    db_bytes(&b, alg, alg_len);
    db_bytes(&b, name, name_len);
    db_bytes(&b, validity, val_len);
    db_bytes(&b, name, name_len);
    db_bytes(&b, spki, spki_len);
    db_bytes(&b, extwrap, extwrap_len);
    if (b.err)
        return -1;
    tbslen = der_wrap(tbs, sizeof(tbs), 0x30, tbsraw, b.len);
    if (!tbslen)
        return -1;

    if (!rw_p256_ecdsa_sign(priv, tbs, tbslen, sig, &siglen))
        return -1;

    b = db_open(bitc, sizeof(bitc));
    db_u8(&b, 0x00);
    db_bytes(&b, sig, siglen);
    if (b.err)
        return -1;
    bitlen = der_wrap(bitstr, sizeof(bitstr), 0x03, bitc, b.len);
    if (!bitlen)
        return -1;

    b = db_open(body, sizeof(body));
    db_bytes(&b, tbs, tbslen);
    db_bytes(&b, alg, alg_len);
    db_bytes(&b, bitstr, bitlen);
    if (b.err)
        return -1;
    bodylen = der_wrap(out, outcap, 0x30, body, b.len);
    if (!bodylen)
        return -1;
    *outlen = bodylen;
    (void)t3;
    return 0;
}

/* ------------------------------------------------------------------ */
/* PEM, key storage, certificate info                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t der[TLS_CERT_MAX];
    size_t der_len;
    uint8_t priv[32];
    uint8_t pub[64];
} tls_cert;

static pthread_mutex_t g_cert_mu = PTHREAD_MUTEX_INITIALIZER;
static tls_cert g_cert;
static int g_cert_loaded;

static void cert_paths(char *crt, size_t crtn, char *key, size_t keyn)
{
    rw_path("etc/routerwr-tls.crt", crt, crtn);
    rw_path("etc/routerwr-tls.key", key, keyn);
}

static int pem_encode(const char *label, const uint8_t *der, size_t len,
                      char *out, size_t outn)
{
    char b64[4096];
    int n, i;
    size_t used = 0, olen = strlen(label) + 10;

    if (len > 3000)
        return -1;
    n = rw_b64_encode(der, len, b64, sizeof(b64));
    if (n < 0)
        return -1;
    if (used + olen + 1 >= outn)
        return -1;
    used += (size_t)snprintf(out + used, outn - used, "-----BEGIN %s-----\n",
                             label);
    for (i = 0; i < n; i += 64) {
        int chunk = n - i > 64 ? 64 : n - i;

        if (used + (size_t)chunk + 2 >= outn)
            return -1;
        memcpy(out + used, b64 + i, (size_t)chunk);
        used += (size_t)chunk;
        out[used++] = '\n';
        out[used] = '\0';
    }
    if (used + olen + 1 >= outn)
        return -1;
    used += (size_t)snprintf(out + used, outn - used, "-----END %s-----\n",
                             label);
    return (int)used;
}

static int pem_decode(const char *pem, uint8_t *der, size_t dern)
{
    const char *p = strstr(pem, "-----BEGIN ");
    const char *end;
    char b64[4096];
    size_t used = 0;

    if (p == NULL)
        return -1;
    p = strchr(p, '\n');
    if (p == NULL)
        return -1;
    p++;
    end = strstr(p, "-----END ");
    if (end == NULL)
        return -1;
    while (p < end && used < sizeof(b64) - 1) {
        char c = *p++;

        if (c == '\r' || c == '\n' || c == ' ' || c == '\t')
            continue;
        b64[used++] = c;
    }
    b64[used] = '\0';
    return rw_b64_decode(b64, used, der, dern);
}

static int der_read_tlv(const uint8_t **pp, const uint8_t *end, uint8_t *tag,
                        const uint8_t **val, size_t *vlen)
{
    const uint8_t *p = *pp;
    size_t len;
    int i, nb;

    if (p >= end)
        return -1;
    *tag = *p++;
    if (p >= end)
        return -1;
    if (*p < 0x80) {
        len = *p++;
    } else {
        nb = *p++ & 0x7f;
        if (nb < 1 || nb > 2 || p + nb > end)
            return -1;
        len = 0;
        for (i = 0; i < nb; i++)
            len = (len << 8) | *p++;
    }
    if (p + len > end)
        return -1;
    *val = p;
    *vlen = len;
    *pp = p + len;
    return 0;
}

static void hex_str(const uint8_t *p, size_t n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < n; i++) {
        out[i * 2] = hx[p[i] >> 4];
        out[i * 2 + 1] = hx[p[i] & 0x0f];
    }
    out[n * 2] = '\0';
}

static void fmt_utctime(const uint8_t *v, size_t n, char *out, size_t outn)
{
    if (n == 13 && v[12] == 'Z') {
        char s[13];

        memcpy(s, v, 12);
        s[12] = '\0';
        snprintf(out, outn, "20%.2s-%.2s-%.2s %.2s:%.2s:%.2s UTC", s, s + 2,
                 s + 4, s + 6, s + 8, s + 10);
    } else {
        rw_strlcpy(out, "", outn);
    }
}

static void cert_info_parse(const tls_cert *c, rw_cert_info *out)
{
    uint8_t sha[32];
    rw_sha256_ctx sc;
    const uint8_t *p = c->der, *end = c->der + c->der_len;
    const uint8_t *val;
    size_t vlen;
    uint8_t tag;

    memset(out, 0, sizeof(*out));
    out->present = 1;
    rw_strlcpy(out->subject, "CN=routerwr", sizeof(out->subject));
    rw_strlcpy(out->key_alg, "ECDSA P-256", sizeof(out->key_alg));
    out->key_bits = 256;
    rw_sha256_init(&sc);
    rw_sha256_update(&sc, c->der, c->der_len);
    rw_sha256_final(&sc, sha);
    hex_str(sha, 32, out->fingerprint);

    if (der_read_tlv(&p, end, &tag, &val, &vlen) != 0 || tag != 0x30)
        return;
    end = val + vlen;
    p = val;
    if (der_read_tlv(&p, end, &tag, &val, &vlen) != 0 || tag != 0x30)
        return;
    end = val + vlen;
    p = val;
    if (der_read_tlv(&p, end, &tag, &val, &vlen) != 0 || tag != 0xa0)
        return;
    if (der_read_tlv(&p, end, &tag, &val, &vlen) != 0 || tag != 0x02)
        return;
    {
        size_t i = 0;

        while (i + 1 < vlen && val[i] == 0)
            i++;
        hex_str(val + i, vlen - i, out->serial);
    }
    if (der_read_tlv(&p, end, &tag, &val, &vlen) != 0)
        return;
    if (der_read_tlv(&p, end, &tag, &val, &vlen) != 0)
        return;
    if (der_read_tlv(&p, end, &tag, &val, &vlen) != 0 || tag != 0x30)
        return;
    {
        const uint8_t *vp = val, *vend = val + vlen;
        const uint8_t *v2;
        size_t l2;

        if (der_read_tlv(&vp, vend, &tag, &v2, &l2) == 0 && tag == 0x17)
            fmt_utctime(v2, l2, out->not_before, sizeof(out->not_before));
        if (der_read_tlv(&vp, vend, &tag, &v2, &l2) == 0 && tag == 0x17)
            fmt_utctime(v2, l2, out->not_after, sizeof(out->not_after));
    }
}

/* SEC1 ECPrivateKey: SEQ { INTEGER 1, OCTET STRING priv, [0] OID, [1] BIT STRING pub } */
static int key_der_write(const uint8_t priv[32], const uint8_t pub[64],
                         uint8_t *out, size_t cap, size_t *outlen)
{
    uint8_t content[160], bits[80], bitstr[84], oid[16], oidwrap[24];
    uint8_t pubwrap[100];
    dbuf b;
    size_t bitlen, oidseq, wl, total;

    b = db_open(content, sizeof(content));
    {
        static const uint8_t ver[3] = { 0x02, 0x01, 0x01 };
        db_bytes(&b, ver, 3);
    }
    db_tlv(&b, 0x04, priv, 32);
    oidseq = der_wrap(oid, sizeof(oid), 0x30, oid_p256, sizeof(oid_p256));
    if (!oidseq)
        return -1;
    wl = der_wrap(oidwrap, sizeof(oidwrap), 0xa0, oid, oidseq);
    if (!wl)
        return -1;
    db_bytes(&b, oidwrap, wl);

    {
        dbuf q = db_open(bits, sizeof(bits));

        db_u8(&q, 0x00);
        db_u8(&q, 0x04);
        db_bytes(&q, pub, 64);
        if (q.err)
            return -1;
        bitlen = der_wrap(bitstr, sizeof(bitstr), 0x03, bits, q.len);
        if (!bitlen)
            return -1;
    }
    wl = der_wrap(pubwrap, sizeof(pubwrap), 0xa1, bitstr, bitlen);
    if (!wl)
        return -1;
    db_bytes(&b, pubwrap, wl);
    if (b.err)
        return -1;
    total = der_wrap(out, cap, 0x30, content, b.len);
    if (!total)
        return -1;
    *outlen = total;
    return 0;
}

static int key_der_parse(const uint8_t *der, size_t len, uint8_t priv[32])
{
    size_t i;

    for (i = 0; i + 34 <= len && i < 16; i++) {
        if (der[i] == 0x04 && der[i + 1] == 0x20) {
            memcpy(priv, der + i + 2, 32);
            return 0;
        }
    }
    return -1;
}

static int cert_paths_mkdir(void)
{
    char dir[512];

    rw_path("etc", dir, sizeof(dir));
    rw_mkdir_p(dir, 0755);
    return 0;
}

static int cert_save_locked(const tls_cert *c)
{
    char crt[512], key[512], pem[4096];
    uint8_t kder[200];
    size_t klen = 0;
    int n;

    cert_paths_mkdir();
    cert_paths(crt, sizeof(crt), key, sizeof(key));
    n = pem_encode("CERTIFICATE", c->der, c->der_len, pem, sizeof(pem));
    if (n < 0)
        return -1;
    if (rw_write_file_atomic(crt, pem) != 0)
        return -1;
    if (key_der_write(c->priv, c->pub, kder, sizeof(kder), &klen) != 0)
        return -1;
    n = pem_encode("EC PRIVATE KEY", kder, klen, pem, sizeof(pem));
    if (n < 0)
        return -1;
    if (rw_write_file_atomic(key, pem) != 0)
        return -1;
    chmod(key, 0600);
    return 0;
}

static int cert_load_locked(tls_cert *c)
{
    char crt[512], key[512], buf[8192];
    uint8_t kder[256];
    int n;

    cert_paths(crt, sizeof(crt), key, sizeof(key));
    n = rw_read_file(crt, buf, sizeof(buf));
    if (n <= 0)
        return -1;
    memset(c, 0, sizeof(*c));
    n = pem_decode(buf, c->der, sizeof(c->der));
    if (n <= 0)
        return -1;
    c->der_len = (size_t)n;

    n = rw_read_file(key, buf, sizeof(buf));
    if (n <= 0)
        return -1;
    n = pem_decode(buf, kder, sizeof(kder));
    if (n <= 0)
        return -1;
    if (key_der_parse(kder, (size_t)n, c->priv) != 0)
        return -1;
    if (!rw_p256_pubkey(c->priv, c->pub))
        return -1;
    return 0;
}

static int cert_generate_locked(tls_cert *c)
{
    memset(c, 0, sizeof(*c));
    if (!rw_p256_keygen(c->priv, c->pub))
        return -1;
    if (der_build_cert(c->priv, c->pub, c->der, sizeof(c->der), &c->der_len) != 0)
        return -1;
    if (cert_save_locked(c) != 0)
        return -1;
    return 0;
}

int tls_cert_ensure(void)
{
    int rc;

    pthread_mutex_lock(&g_cert_mu);
    if (g_cert_loaded) {
        pthread_mutex_unlock(&g_cert_mu);
        return 0;
    }
    if (cert_load_locked(&g_cert) == 0) {
        g_cert_loaded = 1;
        pthread_mutex_unlock(&g_cert_mu);
        return 0;
    }
    rc = cert_generate_locked(&g_cert);
    if (rc == 0)
        g_cert_loaded = 1;
    pthread_mutex_unlock(&g_cert_mu);
    if (rc == 0)
        rw_log(0, "web", "generated self-signed ECDSA P-256 TLS certificate");
    else
        rw_log(2, "web", "cannot generate TLS certificate");
    return rc;
}

int tls_cert_regenerate(void)
{
    int rc;

    pthread_mutex_lock(&g_cert_mu);
    rc = cert_generate_locked(&g_cert);
    if (rc == 0)
        g_cert_loaded = 1;
    pthread_mutex_unlock(&g_cert_mu);
    if (rc == 0)
        rw_log(0, "web", "regenerated self-signed TLS certificate");
    return rc;
}

int tls_cert_info(rw_cert_info *out)
{
    if (out == NULL)
        return -1;
    memset(out, 0, sizeof(*out));
    if (tls_cert_ensure() != 0)
        return -1;
    pthread_mutex_lock(&g_cert_mu);
    cert_info_parse(&g_cert, out);
    pthread_mutex_unlock(&g_cert_mu);
    return 0;
}

int tls_cert_pem(char *out, size_t n)
{
    if (out == NULL || n == 0)
        return -1;
    out[0] = '\0';
    if (tls_cert_ensure() != 0)
        return -1;
    pthread_mutex_lock(&g_cert_mu);
    {
        int r = pem_encode("CERTIFICATE", g_cert.der, g_cert.der_len, out, n);

        pthread_mutex_unlock(&g_cert_mu);
        return r;
    }
}

int tls_key_pem(char *out, size_t n)
{
    if (out == NULL || n == 0)
        return -1;
    out[0] = '\0';
    if (tls_cert_ensure() != 0)
        return -1;
    pthread_mutex_lock(&g_cert_mu);
    {
        uint8_t kder[200];
        size_t klen = 0;
        int r = -1;

        if (key_der_write(g_cert.priv, g_cert.pub, kder, sizeof(kder), &klen) == 0)
            r = pem_encode("EC PRIVATE KEY", kder, klen, out, n);
        pthread_mutex_unlock(&g_cert_mu);
        return r;
    }
}

/* ------------------------------------------------------------------ */
/* TLS 1.3 record and handshake engine                                 */
/* ------------------------------------------------------------------ */

struct rw_tls {
    int fd;
    uint8_t sh_key[16], sh_iv[12];
    uint64_t sh_seq;
    uint8_t ch_key[16], ch_iv[12];
    uint64_t ch_seq;
    uint8_t s_key[16], s_iv[12];
    uint64_t s_seq;
    uint8_t c_key[16], c_iv[12];
    uint64_t c_seq;
    int out_state; /* 0 plaintext, 1 handshake, 2 app */
    int in_state;  /* 0 plaintext, 1 handshake, 2 app */
    int eof;
    int error;
    int close_sent;
    uint8_t rec[TLS_RECORD_CT_MAX + 64];
    size_t rec_len;
    size_t rec_pos;
    int rec_type;
    uint8_t hs[TLS_HS_BUF_MAX];
    size_t hs_len;
    uint8_t transcript[TLS_TRANSCRIPT_MAX];
    size_t tlen;
    char sni[128];
};

static void put16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static size_t get24(const uint8_t *p)
{
    return ((size_t)p[0] << 16) | ((size_t)p[1] << 8) | p[2];
}

static void put24(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}

static int tls_read_exact(int fd, void *buf, size_t n)
{
    size_t done = 0;

    while (done < n) {
        ssize_t r = recv(fd, (char *)buf + done, n - done, 0);

        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        done += (size_t)r;
    }
    return 0;
}

static int tls_write_exact(int fd, const void *buf, size_t n)
{
    size_t done = 0;

    while (done < n) {
        ssize_t r = send(fd, (const char *)buf + done, n - done, MSG_NOSIGNAL);

        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        done += (size_t)r;
    }
    return 0;
}

static void tls_nonce(uint8_t nonce[12], const uint8_t iv[12], uint64_t seq)
{
    int i;

    memcpy(nonce, iv, 12);
    for (i = 0; i < 8; i++)
        nonce[11 - i] ^= (uint8_t)(seq >> (8 * i));
}

static int tls_send_plain(rw_tls *t, uint8_t type, const uint8_t *data,
                          size_t len)
{
    uint8_t hdr[5];

    if (len > TLS_RECORD_PLAIN_MAX)
        return -1;
    hdr[0] = type;
    hdr[1] = 0x03;
    hdr[2] = type == 20 ? 0x03 : 0x01;
    put16(hdr + 3, (unsigned)len);
    if (tls_write_exact(t->fd, hdr, 5) != 0)
        return -1;
    if (len > 0 && tls_write_exact(t->fd, data, len) != 0)
        return -1;
    return 0;
}

/* Sends one encrypted record (inner plaintext = data || inner_type). */
static int tls_send_enc_one(rw_tls *t, const uint8_t key[16],
                            const uint8_t iv[12], uint64_t *seq,
                            uint8_t inner_type, const uint8_t *data, size_t len)
{
    uint8_t aad[5], nonce[12], pt[TLS_RECORD_PLAIN_MAX + 1];
    uint8_t ct[TLS_RECORD_PLAIN_MAX + 1 + 16];

    if (len > TLS_RECORD_PLAIN_MAX)
        return -1;
    memcpy(pt, data, len);
    pt[len] = inner_type;
    aad[0] = 0x17;
    aad[1] = 0x03;
    aad[2] = 0x03;
    put16(aad + 3, (unsigned)(len + 1 + 16));
    tls_nonce(nonce, iv, *seq);
    rw_aes128_gcm_encrypt(key, nonce, aad, 5, pt, len + 1, ct, ct + len + 1);
    (*seq)++;
    if (tls_write_exact(t->fd, aad, 5) != 0)
        return -1;
    if (tls_write_exact(t->fd, ct, len + 1 + 16) != 0)
        return -1;
    return 0;
}

static int tls_send_record(rw_tls *t, uint8_t type, const uint8_t *data,
                           size_t len)
{
    if (t->out_state == 0)
        return tls_send_plain(t, type, data, len);
    if (t->out_state == 1)
        return tls_send_enc_one(t, t->sh_key, t->sh_iv, &t->sh_seq, type, data,
                                len);
    return tls_send_enc_one(t, t->s_key, t->s_iv, &t->s_seq, type, data, len);
}

static int tls_send_alert(rw_tls *t, uint8_t level, uint8_t desc)
{
    uint8_t a[2];

    a[0] = level;
    a[1] = desc;
    (void)tls_send_record(t, 21, a, 2);
    return -1;
}

static int tls_recv_record(rw_tls *t)
{
    uint8_t hdr[5];
    size_t len;
    uint8_t *payload = t->rec + 64;
    uint8_t key[16], iv[12], nonce[12], tag[16];
    uint8_t *plain;
    uint64_t *seq;

    for (;;) {
        if (tls_read_exact(t->fd, hdr, 5) != 0)
            return t->in_state == 0 && t->out_state == 0 ? 1 : -1;
        if (hdr[0] != 20 && hdr[0] != 21 && hdr[0] != 22 && hdr[0] != 23)
            return -1;
        len = ((size_t)hdr[3] << 8) | hdr[4];
        if (len > TLS_RECORD_CT_MAX)
            return -1;
        if (len > 0 && tls_read_exact(t->fd, payload, len) != 0)
            return -1;
        if (hdr[0] == 20) /* ChangeCipherSpec: ignore */
            continue;
        break;
    }

    if (hdr[0] == 23) {
        size_t ptlen;
        int type;

        if (t->in_state == 0 || len < 17)
            return -1;
        if (t->in_state == 1) {
            memcpy(key, t->ch_key, 16);
            memcpy(iv, t->ch_iv, 12);
            seq = &t->ch_seq;
        } else {
            memcpy(key, t->c_key, 16);
            memcpy(iv, t->c_iv, 12);
            seq = &t->c_seq;
        }
        tls_nonce(nonce, iv, *seq);
        (*seq)++;
        memcpy(tag, payload + len - 16, 16);
        ptlen = len - 16;
        plain = payload; /* in-place: GCM authenticates before decrypting */
        if (rw_aes128_gcm_decrypt(key, nonce, hdr, 5, payload, ptlen, tag,
                                  plain) != 1)
            return -1;
        while (ptlen > 0 && plain[ptlen - 1] == 0)
            ptlen--;
        if (ptlen == 0)
            return -1;
        type = plain[ptlen - 1];
        ptlen--; /* drop inner content type */
        t->rec_type = type;
        t->rec_len = ptlen;
        t->rec_pos = 0;
        if (ptlen > 0)
            memmove(t->rec, plain, ptlen);
        return 0;
    }

    if (t->in_state >= 1 && hdr[0] != 21)
        return -1;
    if (len > sizeof(t->rec))
        return -1;
    if (len > 0)
        memmove(t->rec, payload, len);
    t->rec_type = hdr[0];
    t->rec_len = len;
    t->rec_pos = 0;
    return 0;
}

ssize_t rw_tls_read(rw_tls *t, void *buf, size_t n)
{
    if (t == NULL)
        return -1;
    for (;;) {
        if (t->rec_pos < t->rec_len && t->rec_type == 23) {
            size_t avail = t->rec_len - t->rec_pos;

            if (avail > n)
                avail = n;
            memcpy(buf, t->rec + t->rec_pos, avail);
            t->rec_pos += avail;
            return (ssize_t)avail;
        }
        if (t->eof)
            return 0;
        t->rec_pos = 0;
        t->rec_len = 0;
        if (tls_recv_record(t) != 0) {
            t->eof = 1;
            return 0;
        }
        if (t->rec_type == 23)
            continue;
        if (t->rec_type == 21) {
            if (t->rec_len >= 2 && (t->rec[1] == 0 || t->rec[0] == 2)) {
                t->eof = 1;
                return 0;
            }
            continue;
        }
        if (t->rec_type == 22) {
            /* Post-handshake messages are not expected from clients. */
            t->error = 1;
            t->eof = 1;
            return 0;
        }
    }
}

ssize_t rw_tls_write(rw_tls *t, const void *buf, size_t n)
{
    const uint8_t *p = buf;
    size_t off = 0;

    if (t == NULL || t->out_state != 2)
        return -1;
    while (off < n) {
        size_t chunk = n - off;

        if (chunk > TLS_RECORD_PLAIN_MAX)
            chunk = TLS_RECORD_PLAIN_MAX;
        if (tls_send_enc_one(t, t->s_key, t->s_iv, &t->s_seq, 23, p + off,
                             chunk) != 0)
            return -1;
        off += chunk;
    }
    return (ssize_t)n;
}

void rw_tls_close(rw_tls *t)
{
    if (t == NULL)
        return;
    if (!t->close_sent && t->out_state == 2) {
        uint8_t a[2] = { 1, 0 };

        t->close_sent = 1;
        (void)tls_send_enc_one(t, t->s_key, t->s_iv, &t->s_seq, 21, a, 2);
    }
    free(t);
}

const char *rw_tls_sni(const rw_tls *t)
{
    return t ? t->sni : "";
}

const char *rw_tls_version(const rw_tls *t)
{
    (void)t;
    return "TLSv1.3";
}

/* --- handshake helpers --- */

static void transcript_add(rw_tls *t, const uint8_t *data, size_t len)
{
    if (t->tlen + len > sizeof(t->transcript)) {
        t->error = 1;
        return;
    }
    memcpy(t->transcript + t->tlen, data, len);
    t->tlen += len;
}

static void transcript_hash(const rw_tls *t, uint8_t out[32])
{
    rw_sha256_ctx c;

    rw_sha256_init(&c);
    rw_sha256_update(&c, t->transcript, t->tlen);
    rw_sha256_final(&c, out);
}

static void hkdf_label(const uint8_t *secret, const char *label,
                       const uint8_t *context, size_t ctxlen, uint8_t *out,
                       size_t outlen)
{
    uint8_t info[128];
    size_t ll = strlen(label);
    size_t used;

    info[0] = (uint8_t)(outlen >> 8);
    info[1] = (uint8_t)outlen;
    info[2] = (uint8_t)(6 + ll);
    memcpy(info + 3, "tls13 ", 6);
    memcpy(info + 9, label, ll);
    used = 3 + 6 + ll;
    info[used++] = (uint8_t)ctxlen;
    if (ctxlen > 0) {
        memcpy(info + used, context, ctxlen);
        used += ctxlen;
    }
    rw_hkdf_expand(secret, info, used, out, outlen);
}

static void derive_secret(const uint8_t *secret, const char *label,
                          const uint8_t hash[32], uint8_t out[32])
{
    hkdf_label(secret, label, hash, 32, out, 32);
}

static void traffic_keys(const uint8_t secret[32], uint8_t key[16],
                         uint8_t iv[12])
{
    hkdf_label(secret, "key", NULL, 0, key, 16);
    hkdf_label(secret, "iv", NULL, 0, iv, 12);
}

static void finished_key(const uint8_t secret[32], uint8_t out[32])
{
    hkdf_label(secret, "finished", NULL, 0, out, 32);
}

static int tls_read_hs_msg(rw_tls *t, uint8_t *type, uint8_t **body,
                           size_t *blen)
{
    for (;;) {
        if (t->hs_len >= 4) {
            size_t need = 4 + get24(t->hs + 1);

            if (need > sizeof(t->hs))
                return -1;
            if (t->hs_len >= need) {
                *type = t->hs[0];
                *body = t->hs + 4;
                *blen = need - 4;
                memmove(t->hs, t->hs + need, t->hs_len - need);
                t->hs_len -= need;
                return 0;
            }
        }
        if (tls_recv_record(t) != 0)
            return -1;
        if (t->rec_type == 21)
            return -1;
        if (t->rec_type != 22)
            continue;
        if (t->hs_len + t->rec_len > sizeof(t->hs))
            return -1;
        memcpy(t->hs + t->hs_len, t->rec, t->rec_len);
        t->hs_len += t->rec_len;
    }
}

static void put_ext(uint8_t *p, size_t *off, uint16_t type, const uint8_t *data,
                    size_t len)
{
    put16(p + *off, type);
    put16(p + *off + 2, (unsigned)len);
    memcpy(p + *off + 4, data, len);
    *off += 4 + len;
}

static int parse_client_hello(rw_tls *t, const uint8_t *body, size_t blen,
                              uint8_t key_share[32], int *has_ks,
                              int *want_x25519, uint8_t session_id[32],
                              size_t *sidlen)
{
    const uint8_t *p = body, *end = body + blen;
    const uint8_t *ext, *extend;
    size_t extlen;
    unsigned cs_len, i;

    if (blen < 2 + 32 + 1 + 2)
        return -1;
    p += 2 + 32;
    if (p >= end)
        return -1;
    *sidlen = *p++;
    if (*sidlen > 32 || (size_t)(end - p) < *sidlen + 2 + 1 + 2)
        return -1;
    memcpy(session_id, p, *sidlen);
    p += *sidlen;
    cs_len = ((unsigned)p[0] << 8) | p[1];
    p += 2;
    if (cs_len < 2 || cs_len % 2 || (size_t)(end - p) < cs_len + 1 + 2)
        return -1;
    {
        int found = 0;

        for (i = 0; i < cs_len; i += 2)
            if (p[i] == 0x13 && p[i + 1] == 0x01)
                found = 1;
        if (!found)
            return -1;
    }
    p += cs_len;
    {
        unsigned comp_len = *p++;

        if ((size_t)(end - p) < comp_len + 2)
            return -1;
        p += comp_len;
    }
    extlen = ((size_t)p[0] << 8) | p[1];
    p += 2;
    if ((size_t)(end - p) < extlen)
        return -1;
    ext = p;
    extend = p + extlen;
    *has_ks = 0;
    *want_x25519 = 0;
    while (ext + 4 <= extend) {
        uint16_t et = (uint16_t)((ext[0] << 8) | ext[1]);
        size_t el = ((size_t)ext[2] << 8) | ext[3];

        ext += 4;
        if (ext + el > extend)
            break;
        if (et == 0x002b) {
            unsigned j;
            int ok = 0;

            if (el >= 3 && (size_t)ext[0] + 1 <= el && ext[0] >= 2) {
                for (j = 0; j + 2 <= ext[0]; j += 2)
                    if (ext[1 + j] == 0x03 && ext[2 + j] == 0x04)
                        ok = 1;
            }
            if (!ok)
                return -1;
        } else if (et == 0x0033) {
            if (el >= 2) {
                size_t total = ((size_t)ext[0] << 8) | ext[1];
                const uint8_t *q = ext + 2, *qend = q + total;

                if (qend > ext + el)
                    qend = ext + el;
                while (q + 4 <= qend) {
                    uint16_t grp = (uint16_t)((q[0] << 8) | q[1]);
                    size_t kl = ((size_t)q[2] << 8) | q[3];

                    q += 4;
                    if (q + kl > qend)
                        break;
                    if (grp == 0x001d && kl == 32 && !*has_ks) {
                        memcpy(key_share, q, 32);
                        *has_ks = 1;
                    }
                    q += kl;
                }
            }
        } else if (et == 0x000a) {
            if (el >= 2) {
                size_t total = ((size_t)ext[0] << 8) | ext[1];
                size_t j;

                for (j = 0; j + 2 <= total && 2 + j + 2 <= el; j += 2)
                    if (ext[2 + j] == 0x00 && ext[3 + j] == 0x1d)
                        *want_x25519 = 1;
            }
        } else if (et == 0x0000) {
            if (el >= 5) {
                size_t list_len = ((size_t)ext[0] << 8) | ext[1];
                const uint8_t *q = ext + 2, *qend = q + list_len;

                if (qend > ext + el)
                    qend = ext + el;
                while (q + 3 <= qend) {
                    uint8_t ntype = q[0];
                    size_t nl = ((size_t)q[1] << 8) | q[2];

                    q += 3;
                    if (q + nl > qend)
                        break;
                    if (ntype == 0 && nl > 0) {
                        size_t cp = nl < sizeof(t->sni) - 1 ? nl
                                                            : sizeof(t->sni) - 1;
                        memcpy(t->sni, q, cp);
                        t->sni[cp] = '\0';
                    }
                    q += nl;
                }
            }
        }
        ext += el;
    }
    return 0;
}

static int build_server_hello(uint8_t *out, size_t cap,
                              const uint8_t session_id[32], size_t sidlen,
                              const uint8_t pub[32], int hrr, size_t *outlen)
{
    static const uint8_t hrr_random[32] = {
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02,
        0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
        0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c
    };
    size_t used, base, eoff;

    if (2 + 32 + 1 + sidlen + 2 + 1 + 2 + 76 > cap)
        return -1;
    out[0] = 0x03;
    out[1] = 0x03;
    if (hrr)
        memcpy(out + 2, hrr_random, 32);
    else
        rw_random(out + 2, 32);
    out[34] = (uint8_t)sidlen;
    memcpy(out + 35, session_id, sidlen);
    used = 35 + sidlen;
    out[used++] = 0x13;
    out[used++] = 0x01;
    out[used++] = 0x00;
    base = used;
    eoff = base + 2;
    {
        uint8_t sv[2] = { 0x03, 0x04 };

        put_ext(out, &eoff, 0x002b, sv, 2);
    }
    if (hrr) {
        uint8_t grp[2] = { 0x00, 0x1d };

        put_ext(out, &eoff, 0x0033, grp, 2);
    } else {
        uint8_t ks[36];

        put16(ks, 0x001d);
        put16(ks + 2, 32);
        memcpy(ks + 4, pub, 32);
        put_ext(out, &eoff, 0x0033, ks, 36);
    }
    put16(out + base, (unsigned)(eoff - base - 2));
    *outlen = eoff;
    return 0;
}

static void hs_header(uint8_t *p, uint8_t type, size_t len)
{
    p[0] = type;
    put24(p + 1, len);
}

static int tls_handshake(rw_tls *t)
{
    uint8_t *chs = NULL;
    size_t chlen = 0;
    uint8_t type;
    uint8_t *body;
    size_t blen;
    uint8_t client_ks[32];
    int has_ks = 0, want_x25519 = 0;
    uint8_t sid[32];
    size_t sidlen = 0;
    uint8_t client_random[32];
    uint8_t eph_priv[32], eph_pub[32], shared[32];
    uint8_t zeros[32] = { 0 };
    uint8_t early[32], derived[32], hs_secret[32], c_hs[32], s_hs[32];
    uint8_t master[32], c_app[32], s_app[32];
    uint8_t th[32], empty_hash[32], fk[32], vd[32];
    uint8_t sh[200];
    size_t shlen = 0;
    uint8_t *outbuf = NULL;
    size_t o = 0;
    int rc = -1;

    outbuf = malloc(TLS_FLIGHT_MAX);
    chs = malloc(TLS_TRANSCRIPT_MAX);
    if (outbuf == NULL || chs == NULL)
        goto done;

    /* ---- ClientHello ---- */
    if (tls_read_hs_msg(t, &type, &body, &blen) != 0 || type != 1) {
        goto done;
    }
    if (blen > TLS_TRANSCRIPT_MAX)
        goto done;
    memcpy(chs, body, blen);
    chlen = blen;
    memcpy(client_random, body + 2, 32);
    if (parse_client_hello(t, body, blen, client_ks, &has_ks, &want_x25519,
                           sid, &sidlen) != 0) {
        rc = tls_send_alert(t, 2, 40);
        goto done;
    }

    if (!has_ks) {
        uint8_t hash_ctx[36], digest[32];
        rw_sha256_ctx sc;
        uint8_t msg[256];

        if (!want_x25519) {
            rc = tls_send_alert(t, 2, 40);
            goto done;
        }
        hs_header(msg, 1, chlen);
        rw_sha256_init(&sc);
        rw_sha256_update(&sc, msg, 4);
        rw_sha256_update(&sc, chs, chlen);
        rw_sha256_final(&sc, digest);
        hash_ctx[0] = 0xfe;
        hash_ctx[1] = 0x00;
        hash_ctx[2] = 0x00;
        hash_ctx[3] = 0x20;
        memcpy(hash_ctx + 4, digest, 32);
        t->tlen = 0;
        transcript_add(t, hash_ctx, 36);
        if (build_server_hello(sh, sizeof(sh), sid, sidlen, NULL, 1,
                               &shlen) != 0)
            goto done;
        hs_header(msg, 2, shlen);
        memcpy(msg + 4, sh, shlen);
        transcript_add(t, msg, 4 + shlen);
        if (tls_send_plain(t, 22, msg, 4 + shlen) != 0)
            goto done;
        t->hs_len = 0;
        if (tls_read_hs_msg(t, &type, &body, &blen) != 0 || type != 1)
            goto done;
        if (blen > TLS_TRANSCRIPT_MAX)
            goto done;
        memcpy(chs, body, blen);
        chlen = blen;
        memcpy(client_random, body + 2, 32);
        if (parse_client_hello(t, body, blen, client_ks, &has_ks,
                               &want_x25519, sid, &sidlen) != 0 || !has_ks) {
            rc = tls_send_alert(t, 2, 40);
            goto done;
        }
    }

    {
        uint8_t chdr[4];

        hs_header(chdr, 1, chlen);
        transcript_add(t, chdr, 4);
        transcript_add(t, chs, chlen);
    }

    /* ---- ServerHello ---- */
    rw_random(eph_priv, 32);
    rw_x25519_base(eph_pub, eph_priv);
    if (build_server_hello(sh, sizeof(sh), sid, sidlen, eph_pub, 0,
                           &shlen) != 0)
        goto done;
    {
        uint8_t msg[256];

        hs_header(msg, 2, shlen);
        memcpy(msg + 4, sh, shlen);
        transcript_add(t, msg, 4 + shlen);
        if (tls_send_plain(t, 22, msg, 4 + shlen) != 0)
            goto done;
    }
    t->out_state = 1;
    t->in_state = 1;

    if (rw_x25519(shared, eph_priv, client_ks) != 0) {
        rc = tls_send_alert(t, 2, 40);
        goto done;
    }

    /* ---- Key schedule ---- */
    {
        rw_sha256_ctx sc;

        rw_sha256_init(&sc);
        rw_sha256_final(&sc, empty_hash);
    }
    rw_hmac_sha256(zeros, 32, zeros, 32, early);
    derive_secret(early, "derived", empty_hash, derived);
    rw_hkdf_extract(derived, 32, shared, 32, hs_secret);
    transcript_hash(t, th);
    derive_secret(hs_secret, "c hs traffic", th, c_hs);
    derive_secret(hs_secret, "s hs traffic", th, s_hs);
    traffic_keys(s_hs, t->sh_key, t->sh_iv);
    traffic_keys(c_hs, t->ch_key, t->ch_iv);
    t->sh_seq = 0;
    t->ch_seq = 0;
    derive_secret(hs_secret, "derived", empty_hash, derived);
    rw_hkdf_extract(derived, 32, zeros, 32, master);

    /* ---- EncryptedExtensions ---- */
    hs_header(outbuf + o, 8, 2);
    outbuf[o + 4] = 0x00;
    outbuf[o + 5] = 0x00;
    transcript_add(t, outbuf + o, 6);
    o += 6;

    /* ---- Certificate ---- */
    {
        uint8_t cert[TLS_CERT_MAX];
        size_t clen = 0;
        size_t list_len;

        if (tls_cert_ensure() != 0) {
            rc = tls_send_alert(t, 2, 80);
            goto done;
        }
        pthread_mutex_lock(&g_cert_mu);
        if (g_cert_loaded) {
            clen = g_cert.der_len;
            memcpy(cert, g_cert.der, clen);
        }
        pthread_mutex_unlock(&g_cert_mu);
        if (clen == 0)
            goto done;
        list_len = 3 + clen + 2;
        if (o + 4 + 1 + 3 + list_len > TLS_FLIGHT_MAX)
            goto done;
        hs_header(outbuf + o, 11, 1 + 3 + list_len);
        outbuf[o + 4] = 0;
        put24(outbuf + o + 5, (unsigned)list_len);
        put24(outbuf + o + 8, (unsigned)clen);
        memcpy(outbuf + o + 11, cert, clen);
        put16(outbuf + o + 11 + clen, 0);
        transcript_add(t, outbuf + o, 4 + 1 + 3 + list_len);
        o += 4 + 1 + 3 + list_len;
    }

    /* ---- CertificateVerify ---- */
    {
        static const char ctx[] = "TLS 1.3, server CertificateVerify";
        uint8_t content[64 + sizeof(ctx) + 32];
        uint8_t sig[80];
        size_t siglen = 0, cl;

        memset(content, 0x20, 64);
        memcpy(content + 64, ctx, sizeof(ctx) - 1);
        cl = 64 + sizeof(ctx) - 1;
        content[cl++] = 0;
        transcript_hash(t, th);
        memcpy(content + cl, th, 32);
        cl += 32;
        pthread_mutex_lock(&g_cert_mu);
        if (!g_cert_loaded ||
            !rw_p256_ecdsa_sign(g_cert.priv, content, cl, sig, &siglen)) {
            pthread_mutex_unlock(&g_cert_mu);
            rc = tls_send_alert(t, 2, 80);
            goto done;
        }
        pthread_mutex_unlock(&g_cert_mu);
        if (o + 8 + siglen > TLS_FLIGHT_MAX)
            goto done;
        hs_header(outbuf + o, 15, 4 + siglen);
        put16(outbuf + o + 4, 0x0403);
        put16(outbuf + o + 6, (unsigned)siglen);
        memcpy(outbuf + o + 8, sig, siglen);
        transcript_add(t, outbuf + o, 8 + siglen);
        o += 8 + siglen;
    }

    /* ---- Finished ---- */
    finished_key(s_hs, fk);
    transcript_hash(t, th);
    rw_hmac_sha256(fk, 32, th, 32, vd);
    hs_header(outbuf + o, 20, 32);
    memcpy(outbuf + o + 4, vd, 32);
    transcript_add(t, outbuf + o, 36);
    o += 36;

    if (tls_send_record(t, 22, outbuf, o) != 0)
        goto done;

    /* ---- application secrets (transcript includes server Finished) ---- */
    transcript_hash(t, th);
    derive_secret(master, "c ap traffic", th, c_app);
    derive_secret(master, "s ap traffic", th, s_app);
    traffic_keys(s_app, t->s_key, t->s_iv);
    traffic_keys(c_app, t->c_key, t->c_iv);
    t->s_seq = 0;
    t->c_seq = 0;

    /* ---- client Finished (handshake keys) ---- */
    if (tls_read_hs_msg(t, &type, &body, &blen) != 0 || type != 20) {
        rc = tls_send_alert(t, 2, 51);
        goto done;
    }
    finished_key(c_hs, fk);
    transcript_hash(t, th);
    rw_hmac_sha256(fk, 32, th, 32, vd);
    if (blen != 32 || rw_ct_equal(vd, body, 32) != 1) {
        rc = tls_send_alert(t, 2, 51);
        goto done;
    }
    t->in_state = 2;
    t->out_state = 2;
    t->eof = 0;
    t->rec_len = 0;
    t->rec_pos = 0;
    rc = 0;

done:
    free(outbuf);
    free(chs);
    (void)client_random;
    return rc;
}

rw_tls *rw_tls_accept(int fd)
{
    rw_tls *t = calloc(1, sizeof(*t));

    if (t == NULL)
        return NULL;
    t->fd = fd;
    if (tls_handshake(t) != 0) {
        free(t);
        return NULL;
    }
    return t;
}
