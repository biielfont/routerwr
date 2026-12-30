/* RouterWR self-update.
 *
 * Checks the GitHub Releases API (or, in test builds only, a URL given by
 * ROUTERWR_UPDATE_URL or the kernel command line rw.update_url=...), compares
 * semantic versions, downloads the architecture .rw package plus SHA256SUMS
 * and its detached RSA signature SHA256SUMS.sig with BusyBox wget and stages
 * the verified package under <storage>/upgrade.
 *
 * A .rw package is an ASCII header (magic RWRW1, asset, version, arch, size,
 * payload sha256), a blank line and the raw architecture binary as payload.
 * SHA256SUMS covers the whole package and is trusted only after its RSA-2048
 * signature verifies against the update public key embedded in the binary;
 * TLS is not relied upon. On boot the package is verified again, its payload
 * hash is checked and the binary is extracted before replacing the target.
 * Updates are free for everyone: installing is never gated by a license.
 */
#define _GNU_SOURCE
#include "update.h"
#include "board.h"
#include "license.h"
#include "rsa.h"
#include "services.h"
#include "sha256.h"
#include "update_prod_key.h"
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef RW_LICENSE_TEST_KEY
#include "update_test_key.h"
#endif

#define RW_UPDATE_DEFAULT_URL \
    "https://api.github.com/repos/biielfont/routerwr/releases/latest"
#define RW_UPDATE_SUMS "SHA256SUMS"
#define RW_UPDATE_SUMS_SIG "SHA256SUMS.sig"
#define RW_UPDATE_MAX_JSON (512 * 1024)
/* Update assets are RouterWR .rw packages: ASCII header, blank line, binary. */
#define RW_PACKAGE_MAGIC "RWRW1"
#define RW_PACKAGE_MAX_HEADER 1024
#define RW_PACKAGE_MAX_PAYLOAD (512ULL * 1024 * 1024)

rw_update g_update;

const char *update_url(void)
{
    static char url[512];
    static int done = 0;

    if (done)
        return url;
    done = 1;
    url[0] = '\0';
#ifdef RW_LICENSE_TEST_KEY
    {
        const char *env = getenv("ROUTERWR_UPDATE_URL");

        if (env != NULL && env[0] != '\0')
            rw_strlcpy(url, env, sizeof(url));
    }
    if (url[0] == '\0') {
        char cmd[1024];

        if (rw_read_file("/proc/cmdline", cmd, sizeof(cmd)) > 0) {
            char *p = strstr(cmd, "rw.update_url=");

            if (p != NULL) {
                size_t i = 0;

                p += strlen("rw.update_url=");
                while (p[i] != '\0' && !isspace((unsigned char)p[i]) &&
                       i + 1 < sizeof(url)) {
                    url[i] = p[i];
                    i++;
                }
                url[i] = '\0';
            }
        }
    }
#endif
    if (url[0] == '\0')
        rw_strlcpy(url, RW_UPDATE_DEFAULT_URL, sizeof(url));
    return url;
}

const char *update_asset_name(void)
{
    static char name[64];
#if defined(RW_LICENSE_TEST_KEY)
    const char *env = getenv("ROUTERWR_UPDATE_ASSET");

    if (env != NULL && env[0] != '\0')
        return env;
#endif
    if (rw_starts(g_board.arch, "mips"))
        rw_strlcpy(name, "routerwr-mips.rw", sizeof(name));
    else if (!strcmp(g_board.arch, "x86_64") || !strcmp(g_board.arch, "amd64"))
        rw_strlcpy(name, "routerwr-x86_64.rw", sizeof(name));
    else if (!strcmp(g_board.arch, "aarch64") || !strcmp(g_board.arch, "arm64"))
        rw_strlcpy(name, "routerwr-arm64.rw", sizeof(name));
    else if (rw_starts(g_board.arch, "armv") || rw_starts(g_board.arch, "arm"))
        rw_strlcpy(name, "routerwr-armhf.rw", sizeof(name));
    else if (!strcmp(g_board.arch, "i386") || !strcmp(g_board.arch, "i486") ||
             !strcmp(g_board.arch, "i586") || !strcmp(g_board.arch, "i686"))
        rw_strlcpy(name, "routerwr-i686.rw", sizeof(name));
    else if (!strcmp(g_board.arch, "riscv64"))
        rw_strlcpy(name, "routerwr-riscv64.rw", sizeof(name));
    else if (rw_starts(g_board.arch, "ppc") || rw_starts(g_board.arch, "powerpc"))
        rw_strlcpy(name, "routerwr-powerpc.rw", sizeof(name));
    else
        rw_strlcpy(name, "routerwr-host.rw", sizeof(name));
    return name;
}

static void path_append(char *out, size_t n, const char *sub)
{
    size_t l = strlen(out);

    if (n == 0 || l + 1 >= n)
        return;
    out[l++] = '/';
    rw_strlcpy(out + l, sub, n - l);
}

static void storage_dir(const char *sub, char *out, size_t n)
{
    char base[384];
    const char *storage = g_board.storage;

    if (storage[0] == '\0')
        storage = "/etc/routerwr";
    rw_path(storage, base, sizeof(base));
    rw_strlcpy(out, base, n);
    if (sub != NULL && sub[0] != '\0')
        path_append(out, n, sub);
}

static void state_path(char *out, size_t n)
{
    char dir[384];

    storage_dir("upgrade", dir, sizeof(dir));
    snprintf(out, n, "%s/state", dir);
}

static void now_string(char *out, size_t n)
{
    time_t now = time(NULL);
    struct tm tmv;

    if (localtime_r(&now, &tmv) != NULL)
        strftime(out, n, "%Y-%m-%d %H:%M:%S", &tmv);
    else
        rw_strlcpy(out, "-", n);
}

static void state_write(void)
{
    char path[512];
    char text[1024];

    state_path(path, sizeof(path));
    snprintf(text, sizeof(text),
             "version=%s\nsha256=%s\nasset=%s\nfile=%s\nstatus=%s\n",
             g_update.staged_version, g_update.staged_sha256,
             g_update.staged_asset, rw_basename(g_update.staged_file),
             g_update.staged_status);
    if (rw_write_file_atomic(path, text) != 0)
        rw_log(2, "update", "cannot write %s: %s", path, strerror(errno));
}

static void state_read(void)
{
    char path[512];
    char line[512];
    FILE *f;
    char version[32] = "", sha[65] = "", file[160] = "", status[16] = "";
    char asset[64] = "";
    char dir[384];

    state_path(path, sizeof(path));
    f = fopen(path, "r");
    if (f == NULL)
        return;
    while (fgets(line, sizeof(line), f) != NULL) {
        char *nl = strpbrk(line, "\r\n");

        if (nl != NULL)
            *nl = '\0';
        if (rw_starts(line, "version="))
            rw_strlcpy(version, line + 8, sizeof(version));
        else if (rw_starts(line, "sha256="))
            rw_strlcpy(sha, line + 7, sizeof(sha));
        else if (rw_starts(line, "asset="))
            rw_strlcpy(asset, line + 6, sizeof(asset));
        else if (rw_starts(line, "file="))
            rw_strlcpy(file, line + 5, sizeof(file));
        else if (rw_starts(line, "status="))
            rw_strlcpy(status, line + 7, sizeof(status));
    }
    fclose(f);
    if (version[0] == '\0' || file[0] == '\0')
        return;
    g_update.staged = 1;
    rw_strlcpy(g_update.staged_version, version, sizeof(g_update.staged_version));
    rw_strlcpy(g_update.staged_sha256, sha, sizeof(g_update.staged_sha256));
    rw_strlcpy(g_update.staged_asset, asset, sizeof(g_update.staged_asset));
    rw_strlcpy(g_update.staged_status, status[0] ? status : "installed",
               sizeof(g_update.staged_status));
    storage_dir("upgrade", dir, sizeof(dir));
    if (file[0] == '/') {
        rw_strlcpy(g_update.staged_file, file, sizeof(g_update.staged_file));
    } else {
        rw_strlcpy(g_update.staged_file, dir, sizeof(g_update.staged_file));
        path_append(g_update.staged_file, sizeof(g_update.staged_file), file);
    }
}

static void check_path(char *out, size_t n)
{
    char dir[384];

    storage_dir("upgrade", dir, sizeof(dir));
    snprintf(out, n, "%s/check", dir);
}

static void notes_path(char *out, size_t n)
{
    char dir[384];

    storage_dir("upgrade", dir, sizeof(dir));
    snprintf(out, n, "%s/notes", dir);
}

static void check_state_write(void)
{
    char path[512], npath[512];
    char text[2048];

    check_path(path, sizeof(path));
    snprintf(text, sizeof(text),
             "latest=%s\nname=%s\nrelease_url=%s\nbinary_name=%s\n"
             "binary_url=%s\nsha256_url=%s\nsignature_url=%s\n"
             "last_check=%lld\nlast_check_str=%s\n"
             "available=%d\n",
             g_update.latest, g_update.name, g_update.release_url,
             g_update.binary_name, g_update.binary_url, g_update.sha256_url,
             g_update.sha256_sig_url,
             (long long)g_update.last_check, g_update.last_check_str,
             g_update.available);
    if (rw_write_file_atomic(path, text) != 0)
        rw_log(2, "update", "cannot write %s: %s", path, strerror(errno));
    if (g_update.notes[0] != '\0') {
        notes_path(npath, sizeof(npath));
        if (rw_write_file_atomic(npath, g_update.notes) != 0)
            rw_log(2, "update", "cannot write %s: %s", npath, strerror(errno));
    }
}

static void check_state_read(void)
{
    char path[512], npath[512];
    char line[512];
    FILE *f;

    check_path(path, sizeof(path));
    f = fopen(path, "r");
    if (f == NULL)
        return;
    while (fgets(line, sizeof(line), f) != NULL) {
        char *nl = strpbrk(line, "\r\n");

        if (nl != NULL)
            *nl = '\0';
        if (rw_starts(line, "latest="))
            rw_strlcpy(g_update.latest, line + 7, sizeof(g_update.latest));
        else if (rw_starts(line, "name="))
            rw_strlcpy(g_update.name, line + 5, sizeof(g_update.name));
        else if (rw_starts(line, "release_url="))
            rw_strlcpy(g_update.release_url, line + 12,
                       sizeof(g_update.release_url));
        else if (rw_starts(line, "binary_name="))
            rw_strlcpy(g_update.binary_name, line + 12,
                       sizeof(g_update.binary_name));
        else if (rw_starts(line, "binary_url="))
            rw_strlcpy(g_update.binary_url, line + 11,
                       sizeof(g_update.binary_url));
        else if (rw_starts(line, "sha256_url="))
            rw_strlcpy(g_update.sha256_url, line + 11,
                       sizeof(g_update.sha256_url));
        else if (rw_starts(line, "signature_url="))
            rw_strlcpy(g_update.sha256_sig_url, line + 14,
                       sizeof(g_update.sha256_sig_url));
        else if (rw_starts(line, "last_check="))
            g_update.last_check = strtoll(line + 11, NULL, 10);
        else if (rw_starts(line, "last_check_str="))
            rw_strlcpy(g_update.last_check_str, line + 15,
                       sizeof(g_update.last_check_str));
        else if (rw_starts(line, "available="))
            g_update.available = atoi(line + 10) ? 1 : 0;
    }
    fclose(f);
    if (g_update.latest[0] == '\0')
        return;
    g_update.checked = 1;
    notes_path(npath, sizeof(npath));
    if (rw_read_file(npath, g_update.notes, sizeof(g_update.notes)) < 0)
        g_update.notes[0] = '\0';
}

void update_init(void)
{
    memset(&g_update, 0, sizeof(g_update));
    rw_strlcpy(g_update.current, RW_VERSION, sizeof(g_update.current));
    rw_strlcpy(g_update.binary_name, update_asset_name(),
               sizeof(g_update.binary_name));
    state_read();
    check_state_read();
    if (g_update.checked)
        g_update.available = update_is_newer(g_update.latest, RW_VERSION);
    if (g_update.staged)
        rw_log(0, "update", "update %s staged (%s)", g_update.staged_version,
               g_update.staged_status);
}

void update_status_text(char *out, size_t n)
{
    if (g_update.error[0] != '\0')
        rw_strlcpy(out, "error", n);
    else if (!g_update.checked)
        rw_strlcpy(out, "not checked", n);
    else if (g_update.available)
        rw_strlcpy(out, "new version available", n);
    else
        rw_strlcpy(out, "up to date", n);
}

/* ------------------------------------------------------------------ */
/* Version compare                                                     */
/* ------------------------------------------------------------------ */

static int version_part(const char **pp)
{
    const char *p = *pp;
    int v = 0;

    while (isdigit((unsigned char)*p)) {
        if (v < 100000000)
            v = v * 10 + (*p - '0');
        p++;
    }
    if (*p == '.')
        p++;
    *pp = p;
    return v;
}

int update_is_newer(const char *a, const char *b)
{
    const char *pa = a, *pb = b;
    int i;

    if (a == NULL || b == NULL)
        return 0;
    for (i = 0; i < 4; i++) {
        int va = version_part(&pa);
        int vb = version_part(&pb);

        if (va != vb)
            return va > vb;
    }
    return 0;
}

static int valid_version_token(const char *s)
{
    size_t i, len = strlen(s);

    if (len == 0 || len > 31)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];

        if (!isalnum(c) && c != '.' && c != '-' && c != '_')
            return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Minimal JSON string reader for the releases payload                 */
/* ------------------------------------------------------------------ */

static int hex4(const char *p, unsigned *out)
{
    unsigned v = 0;
    int i;

    for (i = 0; i < 4; i++) {
        char c = p[i];

        v <<= 4;
        if (c >= '0' && c <= '9')
            v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f')
            v |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            v |= (unsigned)(c - 'A' + 10);
        else
            return -1;
    }
    *out = v;
    return 0;
}

/* Find "key": "value" anywhere at or after start and decode the JSON string
 * into out. Returns 1 when found and advances *next past the closing quote. */
static int json_get_string(const char *start, const char *key, char *out,
                           size_t outn, const char **next)
{
    char pattern[96];
    const char *p;
    size_t used = 0;

    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    p = start;
    for (;;) {
        const char *q = strstr(p, pattern);
        const char *v;

        if (q == NULL)
            return 0;
        v = q + strlen(pattern);
        while (*v == ' ' || *v == '\t' || *v == '\r' || *v == '\n')
            v++;
        if (*v != ':') {
            p = q + 1;
            continue;
        }
        v++;
        while (*v == ' ' || *v == '\t' || *v == '\r' || *v == '\n')
            v++;
        if (*v != '"') {
            p = q + 1;
            continue;
        }
        v++;
        while (*v != '\0') {
            char c = *v;

            if (c == '"')
                break;
            if (c == '\\') {
                v++;
                c = *v;
                if (c == '\0')
                    break;
                if (c == 'n')
                    c = '\n';
                else if (c == 'r')
                    c = '\r';
                else if (c == 't')
                    c = '\t';
                else if (c == 'u') {
                    unsigned cp = 0;

                    if (hex4(v + 1, &cp) == 0) {
                        v += 4;
                        if (cp >= 0x20 && cp < 0x80) {
                            c = (char)cp;
                        } else if (cp < 0x800) {
                            if (used + 2 < outn) {
                                out[used++] = (char)(0xc0 | (cp >> 6));
                                out[used++] = (char)(0x80 | (cp & 0x3f));
                            }
                            v++;
                            continue;
                        } else {
                            if (used + 3 < outn) {
                                out[used++] = (char)(0xe0 | (cp >> 12));
                                out[used++] = (char)(0x80 | ((cp >> 6) & 0x3f));
                                out[used++] = (char)(0x80 | (cp & 0x3f));
                            }
                            v++;
                            continue;
                        }
                    } else {
                        c = '?';
                    }
                }
                v++;
            } else {
                v++;
            }
            if (used + 1 < outn)
                out[used++] = c;
        }
        if (outn > 0)
            out[used] = '\0';
        if (next != NULL)
            *next = (*v == '"') ? v + 1 : v;
        return 1;
    }
}

static int find_asset_url(const char *json, const char *asset, char *out,
                          size_t outn)
{
    const char *p = strstr(json, "\"assets\"");
    const char *after;

    if (p == NULL)
        return -1;
    for (;;) {
        char name[160];

        if (!json_get_string(p, "name", name, sizeof(name), &after))
            break;
        if (!strcmp(name, asset)) {
            const char *url_pos = strstr(after, "\"browser_download_url\"");
            const char *name_pos = strstr(after, "\"name\"");

            if (url_pos == NULL)
                return -1;
            if (name_pos != NULL && name_pos < url_pos)
                return -1;
            if (json_get_string(url_pos, "browser_download_url", out, outn,
                                NULL))
                return 0;
            return -1;
        }
        p = after;
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* Download helpers                                                    */
/* ------------------------------------------------------------------ */

static int fetch(const char *url, const char *dest, char *err, size_t errn)
{
    char *argv[8];
    char out[300] = "";
    const char *wget = rw_file_exists("/bin/wget") ? "/bin/wget" : "wget";
    char dir[512];
    char *slash;
    int rc;

    rw_strlcpy(dir, dest, sizeof(dir));
    slash = strrchr(dir, '/');
    if (slash != NULL) {
        *slash = '\0';
        if (dir[0] != '\0')
            rw_mkdir_p(dir, 0755);
    }
    /* wget resolves hostnames through /etc/resolv.conf: make sure it matches
     * the router's DNS configuration right before downloading. */
    services_dns_write_resolv_conf();
    argv[0] = (char *)wget;
    argv[1] = "-q";
    argv[2] = "-T";
    argv[3] = "10";
    argv[4] = "-O";
    argv[5] = (char *)dest;
    argv[6] = (char *)url;
    argv[7] = NULL;
    rc = rw_run(argv, out, sizeof(out));
    if (rc != 0) {
        rw_trim(out);
        snprintf(err, errn, "download failed (wget exit %d)%s%s", rc,
                 out[0] ? ": " : "", out);
        if (strstr(out, "404") != NULL)
            snprintf(err + strlen(err),
                     errn > strlen(err) ? errn - strlen(err) : 0,
                     "%s", " (404: not found; the release repository may be "
                     "private or the asset may not exist)");
        return -1;
    }
    return 0;
}

static char *read_all(const char *path, size_t maxlen, size_t *outlen)
{
    FILE *f = fopen(path, "rb");
    char *buf;
    size_t len = 0;

    if (f == NULL)
        return NULL;
    buf = malloc(maxlen + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    while (len < maxlen) {
        size_t r = fread(buf + len, 1, maxlen - len, f);

        if (r == 0)
            break;
        len += r;
    }
    fclose(f);
    buf[len] = '\0';
    *outlen = len;
    return buf;
}

static int hash_file(const char *path, char hex[65])
{
    FILE *f = fopen(path, "rb");
    rw_sha256_ctx ctx;
    unsigned char buf[8192];
    unsigned char digest[32];
    size_t r;

    if (f == NULL)
        return -1;
    rw_sha256_init(&ctx);
    while ((r = fread(buf, 1, sizeof(buf), f)) > 0)
        rw_sha256_update(&ctx, buf, r);
    if (ferror(f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    rw_sha256_final(&ctx, digest);
    {
        size_t i;

        for (i = 0; i < sizeof(digest); i++)
            snprintf(hex + i * 2, 3, "%02x", digest[i]);
        hex[64] = '\0';
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* .rw update package                                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    char asset[64];
    char version[32];
    char arch[32];
    unsigned long long payload_size;
    char payload_sha256[65];
    unsigned long payload_offset;
} rw_package;

static int hash_range(FILE *f, unsigned long offset, unsigned long long len,
                      char hex[65])
{
    rw_sha256_ctx ctx;
    unsigned char buf[8192];
    unsigned char digest[32];
    size_t i;

    if (fseek(f, (long)offset, SEEK_SET) != 0)
        return -1;
    rw_sha256_init(&ctx);
    while (len > 0) {
        size_t want = len > sizeof(buf) ? sizeof(buf) : (size_t)len;
        size_t r = fread(buf, 1, want, f);

        if (r == 0)
            return -1;
        rw_sha256_update(&ctx, buf, r);
        len -= r;
    }
    rw_sha256_final(&ctx, digest);
    for (i = 0; i < sizeof(digest); i++)
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    hex[64] = '\0';
    return 0;
}

static int package_token_ok(const char *s)
{
    size_t i, len = strlen(s);

    if (len == 0 || len > 31)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];

        if (!isalnum(c) && c != '.' && c != '-' && c != '_')
            return 0;
    }
    return 1;
}

/* Parse and verify the header and payload hash of a .rw package. The outer
 * package hash is checked separately against the signed SHA256SUMS. */
static int package_parse(const char *path, rw_package *pkg, char *err,
                         size_t errn)
{
    FILE *f;
    unsigned char hdr[RW_PACKAGE_MAX_HEADER + 1];
    size_t n = 0;
    int c;
    long fsize;
    char *line, *save = NULL;
    char got[65];
    int first = 1, have_size = 0, have_sha = 0;
    unsigned long long declared = 0;

    memset(pkg, 0, sizeof(*pkg));
    f = fopen(path, "rb");
    if (f == NULL) {
        snprintf(err, errn, "cannot open package: %.60s", strerror(errno));
        return -1;
    }
    while (n < RW_PACKAGE_MAX_HEADER) {
        c = fgetc(f);
        if (c == EOF)
            break;
        hdr[n++] = (unsigned char)c;
        if (n >= 2 && hdr[n - 1] == '\n' && hdr[n - 2] == '\n')
            break;
    }
    if (n < 2 || hdr[n - 1] != '\n' || hdr[n - 2] != '\n') {
        snprintf(err, errn, "invalid .rw package header");
        fclose(f);
        return -1;
    }
    /* Drop the empty line: the header string ends at the last field's \n. */
    hdr[n - 1] = '\0';
    pkg->payload_offset = (unsigned long)n;
    if (fseek(f, 0, SEEK_END) != 0 || (fsize = ftell(f)) < 0 ||
        (unsigned long)fsize < pkg->payload_offset) {
        snprintf(err, errn, "truncated .rw package");
        fclose(f);
        return -1;
    }
    line = strtok_r((char *)hdr, "\n", &save);
    while (line != NULL) {
        char *eq;

        if (first) {
            first = 0;
            if (strcmp(line, RW_PACKAGE_MAGIC) != 0) {
                snprintf(err, errn, "not a RouterWR .rw package");
                fclose(f);
                return -1;
            }
            line = strtok_r(NULL, "\n", &save);
            continue;
        }
        eq = strchr(line, '=');
        if (eq != NULL) {
            *eq++ = '\0';
            if (!strcmp(line, "asset")) {
                rw_strlcpy(pkg->asset, eq, sizeof(pkg->asset));
            } else if (!strcmp(line, "version")) {
                rw_strlcpy(pkg->version, eq, sizeof(pkg->version));
            } else if (!strcmp(line, "arch")) {
                rw_strlcpy(pkg->arch, eq, sizeof(pkg->arch));
            } else if (!strcmp(line, "size")) {
                char *end = NULL;

                if (*eq == '\0' || *eq == '-')
                    declared = 0;
                else
                    declared = strtoull(eq, &end, 10);
                if (end == NULL || *end != '\0' || *eq == '-')
                    declared = 0;
                have_size = 1;
            } else if (!strcmp(line, "sha256")) {
                size_t i, len = strlen(eq);

                if (len != 64)
                    have_sha = 0;
                else {
                    for (i = 0; i < 64; i++) {
                        if (!isxdigit((unsigned char)eq[i]))
                            break;
                        pkg->payload_sha256[i] =
                            (char)tolower((unsigned char)eq[i]);
                    }
                    if (i == 64) {
                        pkg->payload_sha256[64] = '\0';
                        have_sha = 1;
                    } else {
                        have_sha = 0;
                    }
                }
            }
        }
        line = strtok_r(NULL, "\n", &save);
    }
    if (!first) {
        size_t alen = strlen(pkg->asset);

        if (alen < 4 || alen > 63 ||
            strcmp(pkg->asset + alen - 3, ".rw") != 0 ||
            strchr(pkg->asset, '/') != NULL)
            first = 1;
    }
    if (first || !package_token_ok(pkg->version) ||
        !package_token_ok(pkg->arch) || !have_size || !have_sha ||
        declared == 0 || declared > RW_PACKAGE_MAX_PAYLOAD ||
        declared != (unsigned long long)((unsigned long)fsize -
                                         pkg->payload_offset)) {
        snprintf(err, errn, "invalid .rw package fields");
        fclose(f);
        return -1;
    }
    pkg->payload_size = declared;
    if (hash_range(f, pkg->payload_offset, pkg->payload_size, got) != 0 ||
        strcmp(got, pkg->payload_sha256) != 0) {
        snprintf(err, errn, "package payload SHA-256 mismatch");
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

static int package_extract(const char *path, const rw_package *pkg,
                           const char *dest, char *err, size_t errn)
{
    FILE *in = fopen(path, "rb");
    FILE *out;
    unsigned char buf[8192];
    unsigned long long left = pkg->payload_size;
    char tmp[512];
    int fd;

    if (in == NULL) {
        snprintf(err, errn, "cannot open package: %.60s", strerror(errno));
        return -1;
    }
    if (fseek(in, (long)pkg->payload_offset, SEEK_SET) != 0) {
        fclose(in);
        snprintf(err, errn, "cannot seek package");
        return -1;
    }
    snprintf(tmp, sizeof(tmp), "%s.new.%ld", dest, (long)getpid());
    unlink(tmp);
    out = fopen(tmp, "wb");
    if (out == NULL) {
        fclose(in);
        snprintf(err, errn, "cannot write %.120s: %.40s", dest,
                 strerror(errno));
        return -1;
    }
    while (left > 0) {
        size_t want = left > sizeof(buf) ? sizeof(buf) : (size_t)left;
        size_t r = fread(buf, 1, want, in);

        if (r == 0 || fwrite(buf, 1, r, out) != r) {
            fclose(in);
            fclose(out);
            unlink(tmp);
            snprintf(err, errn, "cannot extract package payload");
            return -1;
        }
        left -= r;
    }
    fclose(in);
    fflush(out);
    fd = fileno(out);
    fsync(fd);
    fclose(out);
    chmod(tmp, 0755);
    if (rename(tmp, dest) != 0) {
        unlink(tmp);
        snprintf(err, errn, "cannot store %.120s: %.40s", dest,
                 strerror(errno));
        return -1;
    }
    rw_fsync_parent(dest);
    return 0;
}

static int parse_sums(const char *text, const char *asset, char out[65])
{
    const char *p = text;
    size_t alen = strlen(asset);

    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[512];
        char *name;
        char *hash;
        size_t i;

        if (len >= sizeof(line))
            len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == ' '))
            line[--len] = '\0';
        hash = line;
        name = strchr(line, ' ');
        if (name != NULL) {
            *name++ = '\0';
            while (*name == ' ' || *name == '*')
                name++;
            if (strlen(hash) == 64 && strlen(name) == alen &&
                !strcmp(name, asset)) {
                for (i = 0; i < 64; i++) {
                    unsigned char c = (unsigned char)hash[i];

                    if (!isxdigit(c))
                        return -1;
                    out[i] = (char)tolower(c);
                }
                out[64] = '\0';
                return 0;
            }
        }
        if (eol == NULL)
            break;
        p = eol + 1;
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* Manifest signature                                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    const unsigned char *n;
    int size;
    unsigned long e;
} rw_update_pubkey;

static const rw_update_pubkey g_update_pubkeys[] = {
    { RW_UPDATE_PROD_PUBKEY_N, RW_UPDATE_PROD_PUBKEY_SIZE,
      RW_UPDATE_PROD_PUBKEY_E },
#ifdef RW_LICENSE_TEST_KEY
    { RW_UPDATE_TEST_PUBKEY_N, RW_UPDATE_TEST_PUBKEY_SIZE,
      RW_UPDATE_TEST_PUBKEY_E },
#endif
};

/* The signature file holds the 256-byte RSA-2048 signature as 512 hex
 * characters (a trailing newline is fine). The signature covers the exact
 * bytes of SHA256SUMS as downloaded. */
static int verify_manifest(const char *sums, size_t sums_len,
                           const char *sighex)
{
    unsigned char sig[256];
    char hex[520];
    size_t i;

    if (sighex == NULL || sums == NULL)
        return 0;
    rw_strlcpy(hex, sighex, sizeof(hex));
    rw_trim(hex);
    if (strlen(hex) != 512)
        return 0;
    for (i = 0; i < 512; i++) {
        if (!isxdigit((unsigned char)hex[i]))
            return 0;
    }
    if (rw_hex_decode(hex, sig, sizeof(sig)) != (int)sizeof(sig))
        return 0;
    for (i = 0; i < sizeof(g_update_pubkeys) / sizeof(g_update_pubkeys[0]);
         i++) {
        const rw_update_pubkey *k = &g_update_pubkeys[i];

        if (k->size != (int)sizeof(sig))
            continue;
        if (rw_rsa_verify_sha256(k->n, k->size, k->e,
                                 (const unsigned char *)sums, sums_len, sig,
                                 sizeof(sig)))
            return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Check and install                                                   */
/* ------------------------------------------------------------------ */

int update_check(char *err, size_t errn)
{
    char url[512], dest[512], tmpdir[512];
    char *json = NULL;
    size_t len = 0;
    char tag[64] = "", name[160] = "", html[384] = "", body[2048] = "";
    char asset[64];
    char binurl[384] = "", sumurl[384] = "", sigurl[384] = "";
    char latest[32];
    int rc = -1;

    rw_strlcpy(asset, update_asset_name(), sizeof(asset));
    rw_strlcpy(url, update_url(), sizeof(url));
    rw_path("tmp", tmpdir, sizeof(tmpdir));
    rw_mkdir_p(tmpdir, 0777);
    rw_path("tmp/routerwr-update.json", dest, sizeof(dest));
    unlink(dest);

    g_update.last_check = (int64_t)time(NULL);
    now_string(g_update.last_check_str, sizeof(g_update.last_check_str));
    if (fetch(url, dest, err, errn) != 0) {
        rw_strlcpy(g_update.error, err, sizeof(g_update.error));
        goto out;
    }
    json = read_all(dest, RW_UPDATE_MAX_JSON, &len);
    unlink(dest);
    if (json == NULL) {
        snprintf(err, errn, "cannot read update feed");
        rw_strlcpy(g_update.error, err, sizeof(g_update.error));
        goto out;
    }
    if (!json_get_string(json, "tag_name", tag, sizeof(tag), NULL) ||
        tag[0] == '\0') {
        snprintf(err, errn, "update feed has no tag_name");
        rw_strlcpy(g_update.error, err, sizeof(g_update.error));
        goto out;
    }
    rw_strlcpy(latest, rw_starts(tag, "v") ? tag + 1 : tag, sizeof(latest));
    if (!valid_version_token(latest)) {
        snprintf(err, errn, "update feed has an invalid version: %s", tag);
        rw_strlcpy(g_update.error, err, sizeof(g_update.error));
        goto out;
    }
    json_get_string(json, "name", name, sizeof(name), NULL);
    json_get_string(json, "html_url", html, sizeof(html), NULL);
    json_get_string(json, "body", body, sizeof(body), NULL);
    find_asset_url(json, asset, binurl, sizeof(binurl));
    find_asset_url(json, RW_UPDATE_SUMS, sumurl, sizeof(sumurl));
    find_asset_url(json, RW_UPDATE_SUMS_SIG, sigurl, sizeof(sigurl));

    rw_strlcpy(g_update.latest, latest, sizeof(g_update.latest));
    if (name[0] != '\0')
        rw_strlcpy(g_update.name, name, sizeof(g_update.name));
    else
        snprintf(g_update.name, sizeof(g_update.name), "RouterWR %s", latest);
    rw_strlcpy(g_update.release_url, html[0] ? html :
               "https://github.com/biielfont/routerwr/releases",
               sizeof(g_update.release_url));
    rw_strlcpy(g_update.notes, body, sizeof(g_update.notes));
    rw_strlcpy(g_update.binary_name, asset, sizeof(g_update.binary_name));
    rw_strlcpy(g_update.binary_url, binurl, sizeof(g_update.binary_url));
    rw_strlcpy(g_update.sha256_url, sumurl, sizeof(g_update.sha256_url));
    rw_strlcpy(g_update.sha256_sig_url, sigurl,
               sizeof(g_update.sha256_sig_url));
    g_update.sha256[0] = '\0';
    g_update.available = update_is_newer(latest, RW_VERSION);
    g_update.checked = 1;
    g_update.error[0] = '\0';
    g_update.last_check = (int64_t)time(NULL);
    now_string(g_update.last_check_str, sizeof(g_update.last_check_str));
    check_state_write();
    rw_log(0, "update", "update check: current=%s latest=%s available=%s",
           RW_VERSION, latest, g_update.available ? "yes" : "no");
    rc = 0;
out:
    free(json);
    return rc;
}

static int copy_file(const char *src, const char *dst, char *err, size_t errn)
{
    FILE *in = fopen(src, "rb");
    FILE *out;
    unsigned char buf[8192];
    size_t r;
    char tmp[512];
    int fd;

    if (in == NULL) {
        snprintf(err, errn, "cannot open %.120s: %.40s", src, strerror(errno));
        return -1;
    }
    snprintf(tmp, sizeof(tmp), "%s.new.%ld", dst, (long)getpid());
    out = fopen(tmp, "wb");
    if (out == NULL) {
        fclose(in);
        snprintf(err, errn, "cannot write %.120s: %.40s", dst, strerror(errno));
        return -1;
    }
    while ((r = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, r, out) != r) {
            fclose(in);
            fclose(out);
            unlink(tmp);
            snprintf(err, errn, "cannot write %.120s: %.40s", dst, strerror(errno));
            return -1;
        }
    }
    fclose(in);
    fflush(out);
    fd = fileno(out);
    fsync(fd);
    fclose(out);
    chmod(tmp, 0755);
    if (rename(tmp, dst) != 0) {
        unlink(tmp);
        snprintf(err, errn, "cannot replace %s: %s", dst, strerror(errno));
        return -1;
    }
    rw_fsync_parent(dst);
    return 0;
}

void update_boot_apply(void)
{
    char staged_hash[65];
    char dir[384], sums_path[512], sig_path[520], wanted[65];
    char *sums = NULL, *sig = NULL;
    size_t sums_len = 0, sig_len = 0;
    const char *target;
    char err[192];
    rw_package pkg;
    char pkgtmp[512] = "";

    if (!g_update.staged || strcmp(g_update.staged_status, "installed") != 0)
        return;
    if (g_update.staged_sha256[0] == '\0' || g_update.staged_asset[0] == '\0') {
        rw_log(2, "update",
               "staged update %s has incomplete state; not applying",
               g_update.staged_version);
        return;
    }
    /* Do not trust the state file alone: the binary is only applied when the
     * signed manifest on storage still covers the staged asset and hash. */
    storage_dir("upgrade", dir, sizeof(dir));
    snprintf(sums_path, sizeof(sums_path), "%s/%s", dir, RW_UPDATE_SUMS);
    snprintf(sig_path, sizeof(sig_path), "%s/%s.sig", dir, RW_UPDATE_SUMS);
    sums = read_all(sums_path, 65536, &sums_len);
    sig = read_all(sig_path, 4096, &sig_len);
    if (sums == NULL || sig == NULL || !verify_manifest(sums, sums_len, sig) ||
        parse_sums(sums, g_update.staged_asset, wanted) != 0) {
        free(sums);
        free(sig);
        rw_log(2, "update",
               "staged update %s failed signed manifest verification; not applying",
               g_update.staged_version);
        return;
    }
    free(sums);
    free(sig);
    if (strcmp(wanted, g_update.staged_sha256) != 0) {
        rw_log(2, "update",
               "staged update %s hash disagrees with the signed manifest",
               g_update.staged_version);
        return;
    }
    if (hash_file(g_update.staged_file, staged_hash) != 0) {
        rw_log(2, "update", "staged update %s is missing or unreadable",
               g_update.staged_version);
        g_update.staged_status[0] = '\0';
        return;
    }
    if (strcmp(staged_hash, wanted) != 0) {
        rw_log(2, "update", "staged update %s failed checksum verification",
               g_update.staged_version);
        return;
    }
    if (package_parse(g_update.staged_file, &pkg, err, sizeof(err)) != 0) {
        rw_log(2, "update", "staged update %s is not a valid .rw package: %s",
               g_update.staged_version, err);
        return;
    }
    if (strcmp(pkg.asset, g_update.staged_asset) != 0 ||
        strcmp(pkg.version, g_update.staged_version) != 0) {
        rw_log(2, "update",
               "staged update %s package identity disagrees with state",
               g_update.staged_version);
        return;
    }
    target = NULL;
#ifdef RW_LICENSE_TEST_KEY
    target = getenv("ROUTERWR_UPGRADE_TARGET");
#endif
    if (target == NULL || target[0] == '\0') {
        if (!strcmp(g_board.id, "ed500") && rw_file_exists("/flash/rw"))
            target = "/flash/rw/routerwr/routerwr";
        else {
            /* Installed x86_64 system: the initramfs bind-mounts the
             * persistent routerwr binary over /routerwr, so it lives on a
             * different filesystem than the initramfs root. */
            struct stat st_root, st_bin;

            if (stat("/", &st_root) == 0 && stat("/routerwr", &st_bin) == 0 &&
                S_ISREG(st_bin.st_mode) && st_bin.st_dev != st_root.st_dev) {
                target = "/routerwr";
            } else {
                rw_log(0, "update",
                       "update %s verified and staged at %s; no persistent boot target",
                       g_update.staged_version, g_update.staged_file);
                return;
            }
        }
    }
    snprintf(pkgtmp, sizeof(pkgtmp), "%s/.apply.%s.%ld", dir,
             g_update.staged_version, (long)getpid());
    if (package_extract(g_update.staged_file, &pkg, pkgtmp, err,
                        sizeof(err)) != 0) {
        rw_log(2, "update", "cannot unpack update %s: %s",
               g_update.staged_version, err);
        return;
    }
    if (copy_file(pkgtmp, target, err, sizeof(err)) != 0) {
        unlink(pkgtmp);
        rw_log(2, "update", "cannot apply update %s: %s",
               g_update.staged_version, err);
        return;
    }
    unlink(pkgtmp);
    rw_strlcpy(g_update.staged_status, "active", sizeof(g_update.staged_status));
    state_write();
    rw_log(0, "update", "update %s applied to %s", g_update.staged_version,
           target);
}

int update_install(char *err, size_t errn)
{
    char asset[64];
    char dir[384], part[512], final[512], sums_path[512], sig_path[520];
    char *sums = NULL, *sig = NULL;
    size_t sums_len = 0, sig_len = 0;
    char wanted[65], got[65];
    rw_package pkg;
    char pkgerr[192];

    /* Updates are free for everyone: no license check gates an install. */
    /* Always refresh the release feed before downloading: a cached check may
     * be from an older boot. */
    if (update_check(err, errn) != 0)
        return -1;
    if (!g_update.available) {
        snprintf(err, errn, "no newer version available (running %s, latest %s)",
                 RW_VERSION, g_update.latest[0] ? g_update.latest : "-");
        return -1;
    }
    rw_strlcpy(asset, g_update.binary_name[0] ? g_update.binary_name :
               update_asset_name(), sizeof(asset));
    if (g_update.binary_url[0] == '\0' || g_update.sha256_url[0] == '\0') {
        snprintf(err, errn,
                 "release %s has no %s or %s asset",
                 g_update.latest, asset, RW_UPDATE_SUMS);
        return -1;
    }
    if (g_update.sha256_sig_url[0] == '\0') {
        snprintf(err, errn,
                 "release %s is not signed (missing %s asset)",
                 g_update.latest, RW_UPDATE_SUMS_SIG);
        rw_log(2, "update", "refusing unsigned release %s",
               g_update.latest);
        return -1;
    }
    storage_dir("upgrade", dir, sizeof(dir));
    if (rw_mkdir_p(dir, 0755) != 0) {
        snprintf(err, errn, "cannot create %s: %s", dir, strerror(errno));
        return -1;
    }
    snprintf(sums_path, sizeof(sums_path), "%s/%s", dir, RW_UPDATE_SUMS);
    snprintf(sig_path, sizeof(sig_path), "%s/%s.sig", dir, RW_UPDATE_SUMS);
    unlink(sums_path);
    unlink(sig_path);
    if (fetch(g_update.sha256_url, sums_path, err, errn) != 0)
        return -1;
    if (fetch(g_update.sha256_sig_url, sig_path, err, errn) != 0) {
        unlink(sums_path);
        return -1;
    }
    sums = read_all(sums_path, 65536, &sums_len);
    sig = read_all(sig_path, 4096, &sig_len);
    if (sums == NULL || sig == NULL) {
        free(sums);
        free(sig);
        unlink(sums_path);
        unlink(sig_path);
        snprintf(err, errn, "cannot read %s or its signature", RW_UPDATE_SUMS);
        return -1;
    }
    if (!verify_manifest(sums, sums_len, sig)) {
        free(sums);
        free(sig);
        unlink(sums_path);
        unlink(sig_path);
        snprintf(err, errn, "update manifest signature is invalid");
        rw_log(2, "update", "refusing release %s: %s signature is invalid",
               g_update.latest, RW_UPDATE_SUMS);
        return -1;
    }
    free(sig);
    /* sums_path and sig_path are kept on storage: update_boot_apply()
     * verifies them again before replacing the running binary. */
    if (parse_sums(sums, asset, wanted) != 0) {
        free(sums);
        snprintf(err, errn, "%s has no checksum for %s", RW_UPDATE_SUMS,
                 asset);
        return -1;
    }
    free(sums);

    snprintf(part, sizeof(part), "%s/routerwr-%s.rw.part", dir,
             g_update.latest);
    snprintf(final, sizeof(final), "%s/routerwr-%s.rw", dir, g_update.latest);
    unlink(part);
    if (fetch(g_update.binary_url, part, err, errn) != 0) {
        unlink(part);
        return -1;
    }
    if (hash_file(part, got) != 0) {
        unlink(part);
        snprintf(err, errn, "cannot hash downloaded %s", asset);
        return -1;
    }
    if (strcmp(got, wanted) != 0) {
        unlink(part);
        snprintf(err, errn, "checksum mismatch for %s: expected %s, got %s",
                 asset, wanted, got);
        rw_log(2, "update", "checksum mismatch for %s: expected %s got %s",
               asset, wanted, got);
        return -1;
    }
    if (package_parse(part, &pkg, pkgerr, sizeof(pkgerr)) != 0) {
        unlink(part);
        snprintf(err, errn, "invalid update package %s: %s", asset, pkgerr);
        rw_log(2, "update", "%s", err);
        return -1;
    }
    if (strcmp(pkg.asset, asset) != 0 ||
        strcmp(pkg.version, g_update.latest) != 0) {
        unlink(part);
        snprintf(err, errn,
                 "invalid update package %s: package identity does not match the release",
                 asset);
        rw_log(2, "update", "%s", err);
        return -1;
    }
    if (rename(part, final) != 0) {
        unlink(part);
        snprintf(err, errn, "cannot store %s: %s", final, strerror(errno));
        return -1;
    }
    rw_fsync_parent(final);
    g_update.staged = 1;
    rw_strlcpy(g_update.staged_version, g_update.latest,
               sizeof(g_update.staged_version));
    rw_strlcpy(g_update.staged_sha256, got, sizeof(g_update.staged_sha256));
    rw_strlcpy(g_update.staged_asset, asset, sizeof(g_update.staged_asset));
    rw_strlcpy(g_update.staged_file, final, sizeof(g_update.staged_file));
    rw_strlcpy(g_update.staged_status, "installed",
               sizeof(g_update.staged_status));
    state_write();
    rw_log(0, "update", "update %s downloaded and verified (sha256 %s)",
           g_update.staged_version, got);
    return 0;
}
