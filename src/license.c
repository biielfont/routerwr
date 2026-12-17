/* RouterWR licenses.
 *
 * Format: RW1.<base64url(payload)>.<base64url(RSA-2048 PKCS#1 v1.5 SHA-256)>
 * Payload fields are separated by ';': v, id, holder, hw, level, features,
 * issued, expires. The router embeds only the RSA public key (see
 * license_prod_key.h) and verifies signatures locally; the private signing
 * key never ships in the binary. Licenses are bound to the 16-hex hardware id
 * of the device; there is no wildcard ("hw=any" is rejected as malformed).
 */
#define _GNU_SOURCE
#include "license.h"
#include "board.h"
#include "license_prod_key.h"
#include "rsa.h"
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

static int mac_seen(const char *list, const char *mac)
{
    size_t n = strlen(mac);
    const char *p = list;

    while (*p != '\0') {
        const char *e = strchr(p, ',');
        size_t l = e ? (size_t)(e - p) : strlen(p);

        if (l == n && strncmp(p, mac, n) == 0)
            return 1;
        if (e == NULL)
            break;
        p = e + 1;
    }
    return 0;
}

static void compute_hwid(void)
{
#ifdef RW_LICENSE_TEST_KEY
    const char *env = getenv("ROUTERWR_HWID");
#endif
    char macs[256] = "";
    char seed[768];
    char hex[65];
    int i;

#ifdef RW_LICENSE_TEST_KEY
    if (is_hex16(env)) {
        lower_copy(g_hwid, env, sizeof(g_hwid));
        return;
    }
#endif
    for (i = 0; i < g_board.port_count; i++) {
        char path[256];
        char buf[32];
        int got;
        size_t used, need;

        snprintf(path, sizeof(path), "/sys/class/net/%s/address",
                 g_board.ports[i].osname);
        got = rw_read_file(path, buf, sizeof(buf));
        if (got <= 0)
            continue;
        rw_trim(buf);
        if (buf[0] == '\0' || strcmp(buf, "00:00:00:00:00:00") == 0)
            continue;
        if (mac_seen(macs, buf))
            continue;
        used = strlen(macs);
        need = strlen(buf) + (used > 0 ? 1 : 0);
        if (used + need + 1 >= sizeof(macs))
            continue;
        if (used > 0)
            macs[used++] = ',';
        rw_strlcpy(macs + used, buf, sizeof(macs) - used);
    }
    if (macs[0] == '\0')
        rw_strlcpy(macs, "none", sizeof(macs));
    snprintf(seed, sizeof(seed),
             "routerwr-hwid-v2|board=%s|model=%s|serial=%s|macs=%s|arch=%s",
             g_board.id, g_board.model, g_board.serial, macs, g_board.arch);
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

#ifdef RW_LICENSE_TEST_KEY
/* Present only in test builds. The release workflow greps the published
 * binaries for this string and fails if it appears, so a release can never
 * trust the test keys by accident. */
char rw_test_key_marker[] = "RW_TEST_KEY_ENABLED";
#endif

static int verify_signature(const unsigned char *msg, size_t msglen,
                            const unsigned char *sig, size_t siglen)
{
    size_t i;

#ifdef RW_LICENSE_TEST_KEY
    if (rw_test_key_marker[0] == '\0')
        return 0;
#endif
    for (i = 0; i < sizeof(g_pubkeys) / sizeof(g_pubkeys[0]); i++) {
        if ((int)siglen != g_pubkeys[i].size)
            continue;
        if (rw_rsa_verify_sha256(g_pubkeys[i].n, g_pubkeys[i].size,
                                 g_pubkeys[i].e, msg, msglen, sig, siglen))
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

/* ------------------------------------------------------------------ */
/* Side files stored next to the license key                           */
/* ------------------------------------------------------------------ */

static void license_aux_path(const char *name, char *out, size_t n)
{
    char base[480];
    char *slash;

    rw_strlcpy(base, board_config_path(), sizeof(base));
    slash = strrchr(base, '/');
    if (slash != NULL) {
        *slash = '\0';
        snprintf(out, n, "%s/%s", base, name);
    } else {
        rw_strlcpy(out, name, n);
    }
}

/* Clock roll-back protection: remember the latest wall-clock time seen when a
 * license was verified and never evaluate expiry earlier than that. */
static int64_t license_seen_read(void)
{
    char path[512], buf[32];
    char *end = NULL;
    long long v;

    license_aux_path("routerwr.seen", path, sizeof(path));
    if (rw_read_file(path, buf, sizeof(buf)) <= 0)
        return 0;
    rw_trim(buf);
    v = strtoll(buf, &end, 10);
    if (end == buf || v < 0)
        return 0;
    return (int64_t)v;
}

static void license_seen_write(int64_t t)
{
    char path[512], buf[32];

    license_aux_path("routerwr.seen", path, sizeof(path));
    snprintf(buf, sizeof(buf), "%lld\n", (long long)t);
    rw_write_file_atomic(path, buf);
}

static int64_t license_effective_now(void)
{
    int64_t now = (int64_t)time(NULL);
    int64_t seen = license_seen_read();

    if (now + 300 < seen) {
        rw_log(1, "license",
               "system clock is behind the last seen time; using last seen time");
        return seen;
    }
    if (now > seen + 60)
        license_seen_write(now);
    return now;
}

/* Revocation list: one license id per line, only ever appended from a signed
 * update manifest (see update.c). */
static int license_is_revoked(const char *id)
{
    char path[512], line[128];
    FILE *f;

    if (id == NULL || id[0] == '\0')
        return 0;
    license_aux_path("routerwr.revoked", path, sizeof(path));
    f = fopen(path, "r");
    if (f == NULL)
        return 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        char *nl = strpbrk(line, "\r\n");

        if (nl != NULL)
            *nl = '\0';
        if (strcmp(line, id) == 0) {
            fclose(f);
            return 1;
        }
    }
    fclose(f);
    return 0;
}

int license_add_revoked(const char *id)
{
    char path[512], buf[4096];
    size_t used, i, len;
    FILE *f;

    if (id == NULL)
        return 0;
    len = strlen(id);
    if (len == 0 || len > 48)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];

        if (c < 33 || c > 126 || c == ';' || c == '=')
            return 0;
    }
    if (license_is_revoked(id))
        return 0;
    license_aux_path("routerwr.revoked", path, sizeof(path));
    buf[0] = '\0';
    f = fopen(path, "r");
    if (f != NULL) {
        used = fread(buf, 1, sizeof(buf) - 1, f);
        buf[used] = '\0';
        fclose(f);
    }
    used = strlen(buf);
    if (used > 0 && buf[used - 1] != '\n') {
        if (used + 2 >= sizeof(buf))
            return -1;
        buf[used++] = '\n';
        buf[used] = '\0';
    }
    if (used + len + 2 >= sizeof(buf))
        return -1;
    memcpy(buf + used, id, len);
    used += len;
    buf[used++] = '\n';
    buf[used] = '\0';
    if (rw_write_file_atomic(path, buf) != 0)
        return -1;
    if (g_license.present && g_license.id[0] != '\0' &&
        strcmp(g_license.id, id) == 0)
        license_load();
    rw_log(1, "license", "license %s revoked", id);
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
    /* Holds "<b64 payload>.<b64 signature>" until it is split at the dot,
     * which can be up to RW_LICENSE_MAX - 1 characters (not just the payload),
     * so a licence with a longer holder name must not be cut here. */
    char payload[RW_LICENSE_MAX];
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
    int64_t now;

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
    /* Every license must be bound to one device: a 16-hex hardware id and
     * nothing else. A wildcard value would let a single signed license enable
     * every router, so it is rejected like any other malformed payload. */
    if (!is_hex16(fields[3]))
        goto malformed;
    lower_copy(fields[3], fields[3], sizeof(fields[3]));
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

    if (!out->signature_ok) {
        rw_strlcpy(out->status, "invalid-signature", sizeof(out->status));
        rw_strlcpy(out->error, "invalid license signature", sizeof(out->error));
        out->issued = 0;
        out->expires = 0;
        return -1;
    }
    now = license_effective_now();
    out->hw_ok = !strcmp(fields[3], g_hwid);
    out->expired = out->expires != 0 && now >= out->expires;
    rw_strlcpy(out->id, fields[1], sizeof(out->id));
    rw_strlcpy(out->holder, fields[2], sizeof(out->holder));
    rw_strlcpy(out->hw, fields[3], sizeof(out->hw));
    rw_strlcpy(out->level, fields[4], sizeof(out->level));
    rw_strlcpy(out->features, fields[5], sizeof(out->features));
    if (license_is_revoked(out->id)) {
        rw_strlcpy(out->status, "revoked", sizeof(out->status));
        rw_strlcpy(out->error, "license has been revoked",
                   sizeof(out->error));
        memset(out->features, 0, sizeof(out->features));
        out->level[0] = '\0';
        return -1;
    }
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

    license_aux_path("routerwr.lic", path, sizeof(path));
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

static int license_features_contain(const char *features, const char *feature)
{
    char buf[128];
    char *save = NULL;
    char *tok;

    if (feature == NULL || features == NULL)
        return 0;
    rw_strlcpy(buf, features, sizeof(buf));
    for (tok = strtok_r(buf, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        if (!strcmp(tok, feature))
            return 1;
    }
    return 0;
}

int license_has_feature(const char *feature)
{
    if (!g_license.valid)
        return 0;
    return license_features_contain(g_license.features, feature);
}

/* Privileged actions must not trust the copy cached in memory: verify the
 * license file currently on storage again (signature, hardware, revocation,
 * expiry and feature) on every call. */
int license_update_allowed(void)
{
    char path[512], buf[RW_LICENSE_MAX];
    rw_license tmp;
    int n;

    rw_strlcpy(path, license_path(), sizeof(path));
    n = rw_read_file(path, buf, sizeof(buf));
    if (n < 0 || strlen(buf) >= RW_LICENSE_MAX - 1)
        return 0;
    if (license_verify_text(buf, &tmp) != 0 || !tmp.valid)
        return 0;
    return license_features_contain(tmp.features, "update");
}
