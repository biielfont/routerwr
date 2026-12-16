/* RouterWR licenses.
 *
 * Format: RW1.<base64url(payload)>.<base64url(RSA-2048 PKCS#1 v1.5 SHA-256)>
 * Payload fields are separated by ';': v, id, holder, hw, level, features,
 * issued, expires. The router embeds only the RSA public key (see
 * license_prod_key.h) and verifies signatures locally; the private signing
 * key never ships in the binary. Licenses are bound to the 16-hex hardware id
 * unless the payload says hw=any.
 */
#define _GNU_SOURCE
#include "license.h"
#include "board.h"
#include "license_prod_key.h"
#include "sha256.h"
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef RW_LICENSE_TEST_KEY
#include "license_test_key.h"
#endif

rw_license g_license;
char g_hwid[17];

/* ------------------------------------------------------------------ */
/* Hardware id                                                         */
/* ------------------------------------------------------------------ */

void license_hwid(char *out, size_t n)
{
    if (n == 0)
        return;
    rw_strlcpy(out, g_hwid, n);
}

static int is_hex16(const char *s)
{
    int i;

    if (s == NULL || strlen(s) != 16)
        return 0;
    for (i = 0; i < 16; i++) {
        if (!isxdigit((unsigned char)s[i]))
            return 0;
    }
    return 1;
}

static void lower_copy(char *dst, const char *src, size_t n)
{
    size_t i;

    if (n == 0)
        return;
    for (i = 0; src[i] != '\0' && i + 1 < n; i++)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = '\0';
}

static void compute_hwid(void)
{
    const char *env = getenv("ROUTERWR_HWID");
    char mac[32] = "none";
    char seed[512];
    char hex[65];
    int i;

    if (is_hex16(env)) {
        lower_copy(g_hwid, env, sizeof(g_hwid));
        return;
    }
    for (i = 0; i < g_board.port_count; i++) {
        char path[256];
        char buf[32];
        int got;

        snprintf(path, sizeof(path), "/sys/class/net/%s/address",
                 g_board.ports[i].osname);
        got = rw_read_file(path, buf, sizeof(buf));
        if (got <= 0)
            continue;
        rw_trim(buf);
        if (buf[0] != '\0' && strcmp(buf, "00:00:00:00:00:00") != 0) {
            rw_strlcpy(mac, buf, sizeof(mac));
            break;
        }
    }
    snprintf(seed, sizeof(seed),
             "routerwr-hwid-v1|board=%s|model=%s|serial=%s|mac=%s|arch=%s",
             g_board.id, g_board.model, g_board.serial, mac, g_board.arch);
    rw_sha256_hex(seed, strlen(seed), hex);
    rw_strlcpy(g_hwid, hex, 17);
}

/* ------------------------------------------------------------------ */
/* Base64url                                                           */
/* ------------------------------------------------------------------ */

static int b64val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '-')
        return 62;
    if (c == '_')
        return 63;
    return -1;
}

static int b64url_decode(const char *in, size_t inlen, unsigned char *out,
                         size_t outcap, size_t *outlen)
{
    size_t i;
    size_t used = 0;
    uint32_t acc = 0;
    int bits = 0;

    while (inlen > 0 && in[inlen - 1] == '=')
        inlen--;
    if (inlen % 4 == 1)
        return -1;
    for (i = 0; i < inlen; i++) {
        int v = b64val((unsigned char)in[i]);

        if (v < 0)
            return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (used >= outcap)
                return -1;
            out[used++] = (unsigned char)((acc >> bits) & 0xff);
        }
    }
    if (bits > 0 && (acc & ((1U << bits) - 1U)) != 0)
        return -1;
    *outlen = used;
    return 0;
}

/* ------------------------------------------------------------------ */
/* RSA-2048 PKCS#1 v1.5 SHA-256 verification                           */
/* ------------------------------------------------------------------ */

#define BN_LIMBS 64 /* 2048 bits, 32-bit limbs */

static int bn_cmp(const uint32_t *a, const uint32_t *b, int n)
{
    int i;

    for (i = n - 1; i >= 0; i--) {
        if (a[i] != b[i])
            return a[i] > b[i] ? 1 : -1;
    }
    return 0;
}

static void bn_mul(uint32_t *out, const uint32_t *a, const uint32_t *b, int n)
{
    int i, j;

    memset(out, 0, sizeof(uint32_t) * (size_t)(2 * n));
    for (i = 0; i < n; i++) {
        uint64_t carry = 0;

        for (j = 0; j < n; j++) {
            uint64_t cur = (uint64_t)out[i + j] + (uint64_t)a[i] * b[j] + carry;

            out[i + j] = (uint32_t)cur;
            carry = cur >> 32;
        }
        out[i + n] = (uint32_t)carry;
    }
}

/* r = x mod m, where x has xlen limbs and 0 <= x < 2^(32*n), m has n limbs
 * with m < 2^(32*n). Uses shift-and-subtract so it is easy to audit. */
static void bn_mod(uint32_t *r, const uint32_t *x, int xlen, const uint32_t *m,
                   int n)
{
    int bit;

    memset(r, 0, sizeof(uint32_t) * (size_t)n);
    for (bit = xlen * 32 - 1; bit >= 0; bit--) {
        uint32_t carry = (x[bit / 32] >> (bit % 32)) & 1U;
        uint32_t overflow = 0;
        int i;

        for (i = 0; i < n; i++) {
            uint32_t next = r[i] >> 31;

            r[i] = (r[i] << 1) | carry;
            carry = next;
        }
        overflow = carry;
        if (overflow || bn_cmp(r, m, n) >= 0) {
            uint32_t borrow = 0;

            for (i = 0; i < n; i++) {
                uint64_t sub = (uint64_t)m[i] + borrow;

                borrow = ((uint64_t)r[i] < sub) ? 1U : 0U;
                r[i] = (uint32_t)((uint64_t)r[i] - sub);
            }
        }
    }
}

static void bn_powmod(uint32_t *res, const uint32_t *base_in, uint32_t e,
                      const uint32_t *m, int n)
{
    uint32_t base[BN_LIMBS];
    uint32_t prod[BN_LIMBS * 2];
    uint32_t tmp[BN_LIMBS];

    memcpy(base, base_in, sizeof(uint32_t) * (size_t)n);
    memset(res, 0, sizeof(uint32_t) * (size_t)n);
    res[0] = 1;
    while (e > 0) {
        if (e & 1U) {
            bn_mul(prod, res, base, n);
            bn_mod(tmp, prod, 2 * n, m, n);
            memcpy(res, tmp, sizeof(uint32_t) * (size_t)n);
        }
        e >>= 1;
        if (e > 0) {
            bn_mul(prod, base, base, n);
            bn_mod(tmp, prod, 2 * n, m, n);
            memcpy(base, tmp, sizeof(uint32_t) * (size_t)n);
        }
    }
}

static void bn_from_be(uint32_t *out, int n, const unsigned char *in, int len)
{
    int i;

    memset(out, 0, sizeof(uint32_t) * (size_t)n);
    for (i = 0; i < len; i++) {
        unsigned char b = in[len - 1 - i];

        out[i / 4] |= (uint32_t)b << (8 * (i % 4));
    }
}

static void bn_to_be(unsigned char *out, int len, const uint32_t *in, int n)
{
    int i;

    for (i = 0; i < len; i++) {
        uint32_t v = i / 4 < n ? in[i / 4] : 0;

        out[len - 1 - i] = (unsigned char)((v >> (8 * (i % 4))) & 0xff);
    }
}

static int rsa_verify_sha256(const unsigned char *n_be, int k, unsigned long e,
                             const unsigned char *msg, size_t msglen,
                             const unsigned char *sig)
{
    static const unsigned char digest_info[] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };
    uint32_t mod[BN_LIMBS], s[BN_LIMBS], m[BN_LIMBS];
    unsigned char em[256];
    unsigned char expected[256];
    unsigned char digest[32];
    size_t ps_len;
    int n;

    if (k != 256 || k > (int)sizeof(em))
        return 0;
    n = k / 4;
    bn_from_be(mod, n, n_be, k);
    if (mod[n - 1] == 0)
        return 0;
    bn_from_be(s, n, sig, k);
    if (bn_cmp(s, mod, n) >= 0)
        return 0;
    bn_powmod(m, s, (uint32_t)e, mod, n);
    bn_to_be(em, k, m, n);

    {
        rw_sha256_ctx ctx;

        rw_sha256_init(&ctx);
        rw_sha256_update(&ctx, msg, msglen);
        rw_sha256_final(&ctx, digest);
    }
    if ((size_t)k < sizeof(digest_info) + sizeof(digest) + 11)
        return 0;
    ps_len = (size_t)k - 3 - sizeof(digest_info) - sizeof(digest);
    expected[0] = 0x00;
    expected[1] = 0x01;
    memset(expected + 2, 0xff, ps_len);
    expected[2 + ps_len] = 0x00;
    memcpy(expected + 3 + ps_len, digest_info, sizeof(digest_info));
    memcpy(expected + 3 + ps_len + sizeof(digest_info), digest, sizeof(digest));
    {
        unsigned char diff = 0;
        size_t i;

        for (i = 0; i < (size_t)k; i++)
            diff |= (unsigned char)(em[i] ^ expected[i]);
        return diff == 0;
    }
}

typedef struct {
    const unsigned char *n;
    int size;
    unsigned long e;
} rw_pubkey;

static const rw_pubkey g_pubkeys[] = {
    { RW_LICENSE_PROD_PUBKEY_N, RW_LICENSE_PROD_PUBKEY_SIZE,
      RW_LICENSE_PROD_PUBKEY_E },
#ifdef RW_LICENSE_TEST_KEY
    { RW_LICENSE_TEST_PUBKEY_N, RW_LICENSE_TEST_PUBKEY_SIZE,
      RW_LICENSE_TEST_PUBKEY_E },
#endif
};

static int verify_signature(const unsigned char *msg, size_t msglen,
                            const unsigned char *sig, size_t siglen)
{
    size_t i;

    for (i = 0; i < sizeof(g_pubkeys) / sizeof(g_pubkeys[0]); i++) {
        if ((int)siglen != g_pubkeys[i].size)
            continue;
        if (rsa_verify_sha256(g_pubkeys[i].n, g_pubkeys[i].size,
                              g_pubkeys[i].e, msg, msglen, sig))
            return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* License parsing                                                     */
/* ------------------------------------------------------------------ */

static int parse_i64(const char *s, int64_t *out)
{
    int64_t v = 0;
    int i;

    if (s == NULL || s[0] == '\0')
        return -1;
    for (i = 0; s[i] != '\0'; i++) {
        if (!isdigit((unsigned char)s[i]))
            return -1;
        if (v > (INT64_MAX - 9) / 10)
            return -1;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return 0;
}

static int valid_text_field(const char *s, size_t maxlen)
{
    size_t len = strlen(s);
    size_t i;

    if (len == 0 || len > maxlen)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];

        if (c < 32 || c > 126 || c == ';' || c == '=')
            return 0;
    }
    return 1;
}

static int valid_features(const char *s)
{
    char buf[128];
    char *save = NULL;
    char *tok;

    if (s == NULL || s[0] == '\0')
        return 0;
    rw_strlcpy(buf, s, sizeof(buf));
    for (tok = strtok_r(buf, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        if (strcmp(tok, "update") != 0 && strcmp(tok, "multiwan") != 0)
            return 0;
    }
    return 1;
}

static void license_reset(rw_license *l, const char *status, const char *error)
{
    memset(l, 0, sizeof(*l));
    rw_strlcpy(l->status, status, sizeof(l->status));
    if (error != NULL)
        rw_strlcpy(l->error, error, sizeof(l->error));
}

/* Verify raw license text and fill *out. Returns 0 if the license is valid,
 * -1 otherwise; out always describes why. */
static int license_verify_text(const char *text, rw_license *out)
{
    char clean[RW_LICENSE_MAX];
    char payload[512];
    unsigned char sig[512];
    size_t used = 0;
    size_t payload_len = 0, sig_len = 0;
    char *dot1, *dot2;
    char fields[8][160];
    int have[8];
    static const char *names[8] = {
        "v", "id", "holder", "hw", "level", "features", "issued", "expires"
    };
    char *save = NULL;
    char *tok;
    size_t i;
    int64_t now = (int64_t)time(NULL);

    license_reset(out, "malformed", "invalid license format");

    /* Remove any whitespace so keys copied from email or web forms work. */
    for (i = 0; text != NULL && text[i] != '\0'; i++) {
        if (!isspace((unsigned char)text[i])) {
            if (used + 1 >= sizeof(clean))
                return -1;
            clean[used++] = text[i];
        }
    }
    clean[used] = '\0';
    if (used == 0) {
        license_reset(out, "missing", "");
        out->present = 0;
        return -1;
    }
    rw_strlcpy(out->key, clean, sizeof(out->key));
    out->present = 1;

    if (strncmp(clean, "RW1.", 4) != 0) {
        license_reset(out, "malformed", "invalid license format");
        out->present = 1;
        rw_strlcpy(out->key, clean, sizeof(out->key));
        return -1;
    }
    rw_strlcpy(payload, clean + 4, sizeof(payload));
    dot1 = strchr(payload, '.');
    if (dot1 == NULL) {
        license_reset(out, "malformed", "invalid license format");
        out->present = 1;
        rw_strlcpy(out->key, clean, sizeof(out->key));
        return -1;
    }
    *dot1 = '\0';
    dot2 = strchr(dot1 + 1, '.');
    if (dot2 != NULL || dot1[1] == '\0') {
        license_reset(out, "malformed", "invalid license format");
        out->present = 1;
        rw_strlcpy(out->key, clean, sizeof(out->key));
        return -1;
    }
    if (b64url_decode(dot1 + 1, strlen(dot1 + 1), sig, sizeof(sig), &sig_len) != 0 ||
        sig_len == 0) {
        license_reset(out, "malformed", "invalid license encoding");
        out->present = 1;
        rw_strlcpy(out->key, clean, sizeof(out->key));
        return -1;
    }
    if (b64url_decode(payload, strlen(payload), (unsigned char *)payload,
                      sizeof(payload), &payload_len) != 0) {
        license_reset(out, "malformed", "invalid license encoding");
        out->present = 1;
        rw_strlcpy(out->key, clean, sizeof(out->key));
        return -1;
    }
    payload[payload_len] = '\0';
    for (i = 0; i < payload_len; i++) {
        unsigned char c = (unsigned char)payload[i];

        if (c < 32 || c > 126) {
            license_reset(out, "malformed", "invalid license payload");
            out->present = 1;
            rw_strlcpy(out->key, clean, sizeof(out->key));
            return -1;
        }
    }

    /* The signature covers the exact payload bytes as decoded, before the
     * field parser splits the string in place. */
    out->signature_ok = verify_signature((const unsigned char *)payload,
                                         payload_len, sig, sig_len);

    /* Parse and validate fields; field values are only reported when the
     * signature check passes. */
    memset(have, 0, sizeof(have));
    for (tok = strtok_r(payload, ";", &save); tok != NULL;
         tok = strtok_r(NULL, ";", &save)) {
        char *eq = strchr(tok, '=');
        int idx = -1;

        if (eq == NULL || eq == tok)
            goto malformed;
        *eq = '\0';
        for (i = 0; i < 8; i++) {
            if (!strcmp(tok, names[i])) {
                idx = (int)i;
                break;
            }
        }
        if (idx < 0 || have[idx])
            goto malformed;
        if (!valid_text_field(eq + 1, sizeof(fields[0]) - 1))
            goto malformed;
        rw_strlcpy(fields[idx], eq + 1, sizeof(fields[0]));
        have[idx] = 1;
    }
    for (i = 0; i < 8; i++) {
        if (i == 5) /* features is optional */
            continue;
        if (!have[i])
            goto malformed;
    }
    if (strcmp(fields[0], "1") != 0)
        goto malformed;
    if (strcmp(fields[4], "basic") != 0 && strcmp(fields[4], "pro") != 0)
        goto malformed;
    if (strcmp(fields[3], "any") != 0) {
        if (!is_hex16(fields[3]))
            goto malformed;
        lower_copy(fields[3], fields[3], sizeof(fields[3]));
    }
    if (have[5]) {
        if (!valid_features(fields[5]))
            goto malformed;
    } else {
        rw_strlcpy(fields[5], strcmp(fields[4], "pro") == 0 ?
                   "update,multiwan" : "update", sizeof(fields[5]));
    }
    if (parse_i64(fields[6], &out->issued) != 0 || out->issued <= 0)
        goto malformed;
    if (parse_i64(fields[7], &out->expires) != 0 || out->expires < 0)
        goto malformed;
    if (out->expires != 0 && out->expires <= out->issued)
        goto malformed;

    out->hw_ok = strcmp(fields[3], "any") == 0 || !strcmp(fields[3], g_hwid);
    out->expired = out->expires != 0 && now >= out->expires;
    if (!out->signature_ok) {
        rw_strlcpy(out->status, "invalid-signature", sizeof(out->status));
        rw_strlcpy(out->error, "invalid license signature", sizeof(out->error));
        out->issued = 0;
        out->expires = 0;
        return -1;
    }
    rw_strlcpy(out->id, fields[1], sizeof(out->id));
    rw_strlcpy(out->holder, fields[2], sizeof(out->holder));
    rw_strlcpy(out->hw, fields[3], sizeof(out->hw));
    rw_strlcpy(out->level, fields[4], sizeof(out->level));
    rw_strlcpy(out->features, fields[5], sizeof(out->features));
    if (!out->hw_ok) {
        rw_strlcpy(out->status, "hardware-mismatch", sizeof(out->status));
        snprintf(out->error, sizeof(out->error),
                 "license is for hardware %s, this router is %s", out->hw,
                 g_hwid);
        /* Features are not honoured on a mismatched license. */
        memset(out->features, 0, sizeof(out->features));
        out->level[0] = '\0';
        return -1;
    }
    if (out->expired) {
        rw_strlcpy(out->status, "expired", sizeof(out->status));
        rw_strlcpy(out->error, "license expired", sizeof(out->error));
        memset(out->features, 0, sizeof(out->features));
        out->level[0] = '\0';
        return -1;
    }
    out->valid = 1;
    rw_strlcpy(out->status, "valid", sizeof(out->status));
    out->error[0] = '\0';
    return 0;

malformed:
    {
        char key[RW_LICENSE_MAX];
        rw_strlcpy(key, out->key, sizeof(key));
        license_reset(out, "malformed", "invalid license payload");
        out->present = 1;
        rw_strlcpy(out->key, key, sizeof(out->key));
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* Persistence                                                         */
/* ------------------------------------------------------------------ */

const char *license_path(void)
{
    static char path[512];
    char base[480];
    char *slash;

    rw_strlcpy(base, board_config_path(), sizeof(base));
    slash = strrchr(base, '/');
    if (slash != NULL) {
        *slash = '\0';
        snprintf(path, sizeof(path), "%s/routerwr.lic", base);
    } else {
        rw_strlcpy(path, "routerwr.lic", sizeof(path));
    }
    return path;
}

int license_load(void)
{
    char path[512];
    char buf[RW_LICENSE_MAX];
    int n;

    rw_strlcpy(path, license_path(), sizeof(path));
    n = rw_read_file(path, buf, sizeof(buf));
    if (n < 0) {
        license_reset(&g_license, "missing", "");
        return 0;
    }
    if (strlen(buf) >= RW_LICENSE_MAX - 1) {
        license_reset(&g_license, "unreadable", "license file is too large");
        g_license.present = 1;
        return 0;
    }
    license_verify_text(buf, &g_license);
    return 0;
}

void license_init(void)
{
    compute_hwid();
    license_load();
    if (g_license.valid) {
        rw_log(0, "license", "license valid: id=%s level=%s holder=%s",
               g_license.id, g_license.level, g_license.holder);
    } else if (!strcmp(g_license.status, "missing")) {
        rw_log(1, "license", "no license installed (software-id %s)", g_hwid);
    } else {
        rw_log(1, "license", "license %s: %s", g_license.status,
               g_license.error);
    }
}

int license_install(const char *text, char *err, size_t errn)
{
    rw_license tmp;

    if (text == NULL) {
        snprintf(err, errn, "license key is required");
        return -1;
    }
    if (license_verify_text(text, &tmp) != 0) {
        snprintf(err, errn, "%s",
                 tmp.error[0] ? tmp.error : "invalid license");
        rw_log(1, "license", "license import rejected: %s", tmp.status);
        return -1;
    }
    if (rw_write_file_atomic(license_path(), tmp.key) != 0) {
        snprintf(err, errn, "cannot save license: %s", strerror(errno));
        return -1;
    }
    g_license = tmp;
    rw_log(0, "license", "license imported: id=%s level=%s holder=%s",
           g_license.id, g_license.level, g_license.holder);
    return 0;
}

int license_remove(void)
{
    const char *path = license_path();

    if (unlink(path) != 0 && errno != ENOENT) {
        rw_log(2, "license", "cannot remove license: %s", strerror(errno));
        return -1;
    }
    license_reset(&g_license, "missing", "");
    rw_log(1, "license", "license removed");
    return 0;
}

int license_has_feature(const char *feature)
{
    char buf[128];
    char *save = NULL;
    char *tok;

    if (!g_license.valid || feature == NULL)
        return 0;
    rw_strlcpy(buf, g_license.features, sizeof(buf));
    for (tok = strtok_r(buf, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        if (!strcmp(tok, feature))
            return 1;
    }
    return 0;
}

int license_update_allowed(void)
{
    return license_has_feature("update");
}
