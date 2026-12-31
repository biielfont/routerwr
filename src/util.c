#define _GNU_SOURCE
#include "util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RW_LOG_MAX 256
#define RW_LOG_LEN 256
#define RW_LOG_FILE_MAX (256 * 1024)

static char g_log[RW_LOG_MAX][RW_LOG_LEN];
static int g_log_head = 0;
static int g_log_count = 0;
static int g_log_console = 1;
static int g_log_fd = -1;
static char g_log_path[512];
static rw_log_action g_log_actions[RW_MAX_LOG_ACTIONS];
static int g_log_nactions;
static rw_log_rule g_log_rules[RW_MAX_LOG_RULES];
static int g_log_nrules;
static pthread_t g_main_thread;
static int g_main_thread_valid;
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;

void rw_strlcpy(char *dst, const char *src, size_t n)
{
    size_t len;

    if (n == 0)
        return;
    if (src == NULL)
        src = "";
    len = strlen(src);
    if (len >= n)
        len = n - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

char *rw_strdup(const char *s)
{
    size_t n;
    char *p;

    if (s == NULL)
        s = "";
    n = strlen(s) + 1;
    p = malloc(n);
    if (p != NULL)
        memcpy(p, s, n);
    return p;
}

void rw_trim(char *s)
{
    char *p;
    size_t n;

    if (s == NULL)
        return;
    p = s;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;
    if (p != s)
        memmove(s, p, strlen(p) + 1);
    n = strlen(s);
    while (n > 0) {
        char c = s[n - 1];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
            break;
        s[--n] = '\0';
    }
}

int rw_starts(const char *s, const char *prefix)
{
    if (s == NULL || prefix == NULL)
        return 0;
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

int rw_parse_bool(const char *s, int *out)
{
    if (s == NULL)
        return -1;
    if (!strcmp(s, "yes") || !strcmp(s, "true") || !strcmp(s, "on") || !strcmp(s, "1")) {
        *out = 1;
        return 0;
    }
    if (!strcmp(s, "no") || !strcmp(s, "false") || !strcmp(s, "off") || !strcmp(s, "0")) {
        *out = 0;
        return 0;
    }
    return -1;
}

const char *rw_basename(const char *p)
{
    const char *s;

    if (p == NULL)
        return "";
    s = strrchr(p, '/');
    return s ? s + 1 : p;
}

int rw_read_file(const char *path, char *buf, size_t n)
{
    FILE *f;
    size_t got;

    if (n == 0)
        return -1;
    f = fopen(path, "rb");
    if (f == NULL)
        return -1;
    got = fread(buf, 1, n - 1, f);
    buf[got] = '\0';
    fclose(f);
    return (int)got;
}

int rw_write_file(const char *path, const char *data)
{
    FILE *f;
    size_t len;

    if (data == NULL)
        data = "";
    f = fopen(path, "wb");
    if (f == NULL)
        return -1;
    len = strlen(data);
    if (len > 0 && fwrite(data, 1, len, f) != len) {
        fclose(f);
        return -1;
    }
    if (fflush(f) != 0) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

int rw_file_exists(const char *path)
{
    struct stat st;

    return stat(path, &st) == 0;
}

int rw_mkdir_p(const char *path, int mode)
{
    char tmp[512];
    size_t len;
    size_t i;

    rw_strlcpy(tmp, path, sizeof(tmp));
    len = strlen(tmp);
    if (len == 0)
        return 0;
    if (tmp[len - 1] == '/')
        tmp[len - 1] = '\0';
    for (i = 1; tmp[i] != '\0'; i++) {
        if (tmp[i] != '/')
            continue;
        tmp[i] = '\0';
        if (mkdir(tmp, mode) != 0 && errno != EEXIST)
            return -1;
        tmp[i] = '/';
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

int rw_write_file_atomic(const char *path, const char *data)
{
    char tmp[512];
    char dir[512];
    char *slash;
    int fd;
    size_t len;
    size_t done;

    rw_strlcpy(dir, path, sizeof(dir));
    slash = strrchr(dir, '/');
    if (slash != NULL) {
        *slash = '\0';
        if (dir[0] != '\0' && rw_mkdir_p(dir, 0755) != 0)
            return -1;
    }
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return -1;
    len = strlen(data);
    done = 0;
    while (done < len) {
        ssize_t w = write(fd, data + done, len - done);
        if (w <= 0) {
            close(fd);
            unlink(tmp);
            return -1;
        }
        done += (size_t)w;
    }
    fsync(fd);
    close(fd);
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    rw_fsync_parent(path);
    return 0;
}

void rw_fsync_parent(const char *path)
{
    char dir[512];
    char *slash;
    int fd;

    if (path == NULL || path[0] == '\0')
        return;
    rw_strlcpy(dir, path, sizeof(dir));
    slash = strrchr(dir, '/');
    if (slash == NULL)
        rw_strlcpy(dir, ".", sizeof(dir));
    else if (slash == dir)
        dir[1] = '\0';
    else
        *slash = '\0';
    fd = open(dir, O_RDONLY | O_DIRECTORY);
    if (fd < 0)
        return;
    (void)fsync(fd);
    close(fd);
}

int rw_random_bytes(void *buf, size_t n)
{
    int fd;
    size_t done;

    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
        return -1;
    done = 0;
    while (done < n) {
        ssize_t r = read(fd, (char *)buf + done, n - done);
        if (r <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)r;
    }
    close(fd);
    return 0;
}

int rw_b64_encode(const uint8_t *in, size_t n, char *out, size_t outn)
{
    static const char tab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, o = 0;

    if (outn == 0)
        return -1;
    for (i = 0; i < n; i += 3) {
        size_t rem = n - i;
        uint32_t v = (uint32_t)in[i] << 16;

        if (rem > 1)
            v |= (uint32_t)in[i + 1] << 8;
        if (rem > 2)
            v |= in[i + 2];
        if (o + 4 >= outn)
            return -1;
        out[o++] = tab[(v >> 18) & 63];
        out[o++] = tab[(v >> 12) & 63];
        out[o++] = rem > 1 ? tab[(v >> 6) & 63] : '=';
        out[o++] = rem > 2 ? tab[v & 63] : '=';
    }
    out[o] = '\0';
    return (int)o;
}

static int b64val(char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

int rw_b64_decode(const char *in, size_t inlen, uint8_t *out, size_t outn)
{
    uint32_t acc = 0;
    int bits = 0;
    size_t i, o = 0;

    for (i = 0; i < inlen; i++) {
        char c = in[i];
        int v;

        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        if (c == '=')
            break;
        v = b64val(c);
        if (v < 0)
            return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= outn)
                return -1;
            out[o++] = (uint8_t)((acc >> bits) & 0xff);
        }
    }
    return (int)o;
}

int rw_parse_ipv4(const char *s, uint32_t *out)
{
    struct in_addr a;

    if (s == NULL || inet_pton(AF_INET, s, &a) != 1)
        return -1;
    *out = ntohl(a.s_addr);
    return 0;
}

int rw_parse_mac(const char *s, unsigned char mac[6])
{
    unsigned int v[6];
    int i;

    if (s == NULL || sscanf(s, "%x:%x:%x:%x:%x:%x",
                            &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
        return -1;
    for (i = 0; i < 6; i++) {
        if (v[i] > 255)
            return -1;
        mac[i] = (unsigned char)v[i];
    }
    return 0;
}

void rw_format_mac(const unsigned char mac[6], char *out, size_t n)
{
    snprintf(out, n, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* Parses durations such as "90", "30s", "10m", "1h" or compound forms like
 * "1m30s" / "1d2h". A bare number means seconds. */
int rw_parse_duration(const char *s, int *seconds)
{
    const char *p = s;
    long total = 0;
    int any = 0;

    if (s == NULL)
        return -1;
    while (*p) {
        char *end = NULL;
        long v, mult = 1;

        while (isspace((unsigned char)*p))
            p++;
        if (*p == '\0')
            break;
        errno = 0;
        v = strtol(p, &end, 10);
        if (errno != 0 || end == p || v < 0)
            return -1;
        p = end;
        if (*p != '\0' && !isspace((unsigned char)*p) &&
            !isdigit((unsigned char)*p)) {
            switch (tolower((unsigned char)*p)) {
            case 's': mult = 1; break;
            case 'm': mult = 60; break;
            case 'h': mult = 3600; break;
            case 'd': mult = 86400; break;
            case 'w': mult = 7 * 86400; break;
            default: return -1;
            }
            p++;
        }
        total += v * mult;
        if (total > 2147483647L)
            return -1;
        any = 1;
        if (*p != '\0' && !isspace((unsigned char)*p) &&
            !isdigit((unsigned char)*p))
            return -1;
    }
    if (!any)
        return -1;
    *seconds = (int)total;
    return 0;
}

int rw_parse_pool(const char *s, uint32_t *start, uint32_t *end)
{
    char buf[128];
    char *dash;

    if (s == NULL || strlen(s) >= sizeof(buf))
        return -1;
    rw_strlcpy(buf, s, sizeof(buf));
    dash = strchr(buf, '-');
    if (dash == NULL)
        return -1;
    *dash = '\0';
    rw_trim(buf);
    rw_trim(dash + 1);
    if (rw_parse_ipv4(buf, start) != 0 || rw_parse_ipv4(dash + 1, end) != 0)
        return -1;
    if (*start > *end)
        return -1;
    return 0;
}

uint32_t rw_prefix_to_mask(int prefix)
{
    if (prefix <= 0)
        return 0;
    if (prefix >= 32)
        return 0xffffffffu;
    return 0xffffffffu << (32 - prefix);
}

int rw_mask_to_prefix(uint32_t mask)
{
    int n = 0;

    while (mask & 0x80000000u) {
        n++;
        mask <<= 1;
    }
    return mask == 0 ? n : -1;
}

uint32_t rw_crc32(const void *data, size_t len)
{
    const unsigned char *p = data;
    uint32_t crc = 0xffffffffu;
    size_t i;
    int k;

    for (i = 0; i < len; i++) {
        crc ^= p[i];
        for (k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0xedb88320u & (uint32_t)(-(int32_t)(crc & 1)));
    }
    return ~crc;
}

int rw_run(char *const argv[], char *out, size_t outn)
{
    int fds[2];
    pid_t pid;
    int status = 0;
    size_t used = 0;

    if (out != NULL && outn > 0)
        out[0] = '\0';
    if (pipe(fds) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        close(fds[0]);
        dup2(fds[1], 1);
        dup2(fds[1], 2);
        close(fds[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(fds[1]);
    for (;;) {
        char buf[256];
        ssize_t r = read(fds[0], buf, sizeof(buf));
        if (r <= 0)
            break;
        if (out != NULL && used + (size_t)r + 1 < outn) {
            memcpy(out + used, buf, (size_t)r);
            used += (size_t)r;
            out[used] = '\0';
        }
    }
    close(fds[0]);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return -1;
}

int rw_run_path(const char *path, const char *argv0, char *const args[],
                char *out, size_t outn)
{
    int fds[2];
    pid_t pid;
    int status = 0;
    size_t used = 0;
    char *argv[32];
    int i, n = 0;

    if (path == NULL || path[0] == '\0')
        return -1;
    if (out != NULL && outn > 0)
        out[0] = '\0';
    argv[n++] = (char *)(argv0 != NULL && argv0[0] ? argv0 : path);
    for (i = 0; args != NULL && args[i] != NULL && n < 30; i++)
        argv[n++] = args[i];
    argv[n] = NULL;
    if (pipe(fds) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        close(fds[0]);
        dup2(fds[1], 1);
        dup2(fds[1], 2);
        close(fds[1]);
        execv(path, argv);
        _exit(127);
    }
    close(fds[1]);
    for (;;) {
        char buf[256];
        ssize_t r = read(fds[0], buf, sizeof(buf));
        if (r <= 0)
            break;
        if (out != NULL && used + (size_t)r + 1 < outn) {
            memcpy(out + used, buf, (size_t)r);
            used += (size_t)r;
            out[used] = '\0';
        }
    }
    close(fds[0]);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return -1;
}

void rw_log_init(const char *path)
{
    g_main_thread = pthread_self();
    g_main_thread_valid = 1;
    if (path != NULL && path[0] != '\0') {
        char dir[512];
        rw_strlcpy(g_log_path, path, sizeof(g_log_path));
        rw_strlcpy(dir, path, sizeof(dir));
        char *slash = strrchr(dir, '/');
        if (slash != NULL) {
            *slash = '\0';
            if (dir[0] != '\0')
                rw_mkdir_p(dir, 0755);
        }
        g_log_fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    }
}

void rw_log_set_console(int on)
{
    g_log_console = on;
}

void rw_log_set_config(const rw_log_action *actions, int nactions,
                       const rw_log_rule *rules, int nrules)
{
    pthread_mutex_lock(&g_log_lock);
    memset(g_log_actions, 0, sizeof(g_log_actions));
    memset(g_log_rules, 0, sizeof(g_log_rules));
    g_log_nactions = 0;
    g_log_nrules = 0;
    if (actions != NULL) {
        if (nactions > RW_MAX_LOG_ACTIONS)
            nactions = RW_MAX_LOG_ACTIONS;
        for (int i = 0; i < nactions; i++)
            g_log_actions[i] = actions[i];
        g_log_nactions = nactions;
    }
    if (rules != NULL) {
        if (nrules > RW_MAX_LOG_RULES)
            nrules = RW_MAX_LOG_RULES;
        for (int i = 0; i < nrules; i++)
            g_log_rules[i] = rules[i];
        g_log_nrules = nrules;
    }
    pthread_mutex_unlock(&g_log_lock);
}

/* A rule's "topics" list matches when it names the message's subsystem
 * (e.g. "dhcp"), its severity ("info", "warning", "error") or "all". */
static int log_topics_match(const char *topics, int level, const char *topic)
{
    const char *lvl = level == 2 ? "error" : level == 1 ? "warning" : "info";
    const char *p = topics;

    if (topics == NULL || topics[0] == '\0')
        return 0;
    while (*p) {
        char tok[32];
        size_t n = 0;

        while (*p == ',' || isspace((unsigned char)*p))
            p++;
        if (*p == '\0')
            break;
        while (*p && *p != ',' && !isspace((unsigned char)*p) && n + 1 < sizeof(tok))
            tok[n++] = (char)tolower((unsigned char)*p++);
        tok[n] = '\0';
        if (n == 0)
            continue;
        if (!strcmp(tok, "all"))
            return 1;
        if (!strcmp(tok, lvl))
            return 1;
        if (topic != NULL && strcasecmp(tok, topic) == 0)
            return 1;
    }
    return 0;
}

static void log_rotate_if_needed(void)
{
    struct stat st;
    char old[560];

    if (g_log_fd < 0 || g_log_path[0] == '\0')
        return;
    if (fstat(g_log_fd, &st) != 0 || st.st_size < RW_LOG_FILE_MAX)
        return;
    close(g_log_fd);
    snprintf(old, sizeof(old), "%s.old", g_log_path);
    rename(g_log_path, old);
    g_log_fd = open(g_log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
}

/* RFC 3164 syslog datagram over UDP. Called without g_log_lock held. */
static void log_send_remote(const char *server, int port, int facility,
                            int level, const char *ts_mon, const char *topic,
                            const char *msg)
{
    struct sockaddr_in sa;
    char pkt[512];
    int pri, sev, len, fd;

    if (server == NULL || server[0] == '\0' || port <= 0 || port > 65535)
        return;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, server, &sa.sin_addr) != 1)
        return;
    sev = level == 2 ? 3 : level == 1 ? 4 : 6; /* err, warning, info */
    pri = ((facility & 31) * 8) + sev;
    len = snprintf(pkt, sizeof(pkt), "<%d>%s RouterWR %s: %s", pri, ts_mon,
                   topic ? topic : "system", msg);
    if (len <= 0)
        return;
    if (len > (int)sizeof(pkt))
        len = (int)sizeof(pkt);
    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return;
    (void)sendto(fd, pkt, (size_t)len, MSG_DONTWAIT,
                 (struct sockaddr *)&sa, sizeof(sa));
    close(fd);
}

void rw_log(int level, const char *topic, const char *fmt, ...)
{
    char msg[RW_LOG_LEN];
    char line[RW_LOG_LEN + 128];
    char ts[32];
    char ts_mon[32];
    va_list ap;
    time_t now;
    struct tm tmv;
    int idx, i, j;
    int do_memory = 0, do_disk = 0;
    int matched[RW_MAX_LOG_ACTIONS];
    char matched_prefix[RW_MAX_LOG_ACTIONS][32];
    struct {
        char server[64];
        int port;
        int facility;
        char prefix[32];
    } remote[RW_MAX_LOG_ACTIONS];
    int nremote = 0;
    const char *tname = topic ? topic : "system";
    const char *lvl_text = level == 2 ? "error" : level == 1 ? "warning" : "info";

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    now = time(NULL);
    localtime_r(&now, &tmv);
    strftime(ts, sizeof(ts), "%H:%M:%S", &tmv);
    strftime(ts_mon, sizeof(ts_mon), "%b %d %H:%M:%S", &tmv);

    pthread_mutex_lock(&g_log_lock);
    for (i = 0; i < RW_MAX_LOG_ACTIONS; i++)
        matched[i] = 0;
    if (g_log_nrules == 0) {
        /* No rules configured: keep the built-in memory + disk behaviour. */
        for (i = 0; i < g_log_nactions; i++) {
            if (g_log_actions[i].target == 0)
                matched[i] = 1;
            else if (g_log_actions[i].target == 1)
                matched[i] = 1;
        }
    } else {
        for (i = 0; i < g_log_nrules; i++) {
            rw_log_rule *r = &g_log_rules[i];
            if (r->disabled)
                continue;
            if (!log_topics_match(r->topics, level, tname))
                continue;
            for (j = 0; j < g_log_nactions; j++) {
                if (!strcmp(g_log_actions[j].name, r->action)) {
                    if (!matched[j]) {
                        matched[j] = 1;
                        rw_strlcpy(matched_prefix[j], r->prefix,
                                   sizeof(matched_prefix[j]));
                    }
                    break;
                }
            }
        }
    }
    for (i = 0; i < g_log_nactions; i++) {
        rw_log_action *a = &g_log_actions[i];
        if (!matched[i] || a->disabled)
            continue;
        if (a->target == 0) {
            do_memory = 1;
        } else if (a->target == 1) {
            do_disk = 1;
        } else if (a->target == 2 && nremote < RW_MAX_LOG_ACTIONS) {
            rw_strlcpy(remote[nremote].server, a->server,
                       sizeof(remote[nremote].server));
            remote[nremote].port = a->port;
            remote[nremote].facility = a->facility;
            rw_strlcpy(remote[nremote].prefix, matched_prefix[i],
                       sizeof(remote[nremote].prefix));
            nremote++;
        }
    }
    if (do_memory) {
        const char *pref = "";
        /* Prefix of the first enabled matching memory action, when set. */
        for (i = 0; i < g_log_nactions; i++) {
            if (matched[i] && !g_log_actions[i].disabled &&
                g_log_actions[i].target == 0) {
                pref = matched_prefix[i];
                break;
            }
        }
        snprintf(line, sizeof(line), "%s %s %s%s", ts, tname, pref, msg);
        idx = (g_log_head + g_log_count) % RW_LOG_MAX;
        if (g_log_count == RW_LOG_MAX) {
            g_log_head = (g_log_head + 1) % RW_LOG_MAX;
            idx = (g_log_head + g_log_count - 1) % RW_LOG_MAX;
        } else {
            g_log_count++;
        }
        rw_strlcpy(g_log[idx], line, RW_LOG_LEN);
    }
    if (do_disk && g_log_fd >= 0) {
        char pref[32] = "";
        for (i = 0; i < g_log_nactions; i++) {
            if (matched[i] && !g_log_actions[i].disabled &&
                g_log_actions[i].target == 1) {
                rw_strlcpy(pref, matched_prefix[i], sizeof(pref));
                break;
            }
        }
        dprintf(g_log_fd, "%s %s %s%s\n", ts, tname, pref, msg);
        log_rotate_if_needed();
    }
    pthread_mutex_unlock(&g_log_lock);

    for (i = 0; i < nremote; i++) {
        char pmsg[RW_LOG_LEN + 40];
        snprintf(pmsg, sizeof(pmsg), "%s%s", remote[i].prefix, msg);
        log_send_remote(remote[i].server, remote[i].port,
                        remote[i].facility, level, ts_mon, tname, pmsg);
    }

    if (g_log_console &&
        (!g_main_thread_valid || pthread_equal(pthread_self(), g_main_thread))) {
        if (level == 2)
            fprintf(stdout, "error: %s\n", msg);
        else if (level == 1)
            fprintf(stdout, "warning: %s\n", msg);
        else
            fprintf(stdout, "%s\n", msg);
        fflush(stdout);
    }
    (void)lvl_text;
}

void rw_log_print(void)
{
    int i;

    pthread_mutex_lock(&g_log_lock);
    for (i = 0; i < g_log_count; i++) {
        int idx = (g_log_head + i) % RW_LOG_MAX;
        printf("%s\n", g_log[idx]);
    }
    pthread_mutex_unlock(&g_log_lock);
}

int rw_log_count(void)
{
    return g_log_count;
}

const char *rw_log_line(int i)
{
    if (i < 0 || i >= g_log_count)
        return "";
    return g_log[(g_log_head + i) % RW_LOG_MAX];
}

int rw_log_get(int i, char *out, size_t n)
{
    int ok = -1;

    if (out == NULL || n == 0)
        return -1;
    out[0] = '\0';
    pthread_mutex_lock(&g_log_lock);
    if (i >= 0 && i < g_log_count) {
        rw_strlcpy(out, g_log[(g_log_head + i) % RW_LOG_MAX], n);
        ok = 0;
    }
    pthread_mutex_unlock(&g_log_lock);
    return ok;
}

void rw_log_flush(void)
{
    if (g_log_fd >= 0)
        fsync(g_log_fd);
}

int rw_service_mode = 0;

int rw_hw_allowed(void)
{
    static int cached = -1;

    if (cached < 0)
        cached = (getpid() == 1 || rw_service_mode ||
                  getenv("ROUTERWR_HW") != NULL) ? 1 : 0;
    return cached;
}

uint64_t rw_meminfo_value(const char *key)
{
    FILE *f;
    char line[256];
    uint64_t v = 0;

    f = fopen("/proc/meminfo", "r");
    if (f == NULL)
        return 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        if (rw_starts(line, key)) {
            v = strtoull(line + strlen(key), NULL, 10) * 1024ull;
            break;
        }
    }
    fclose(f);
    return v;
}

void rw_cpu_model(char *out, size_t n)
{
    FILE *f;
    char line[256];

    rw_strlcpy(out, "unknown", n);
    f = fopen("/proc/cpuinfo", "r");
    if (f == NULL)
        return;
    while (fgets(line, sizeof(line), f) != NULL) {
        if (rw_starts(line, "cpu model") || rw_starts(line, "model name") ||
            rw_starts(line, "Processor")) {
            char *colon = strchr(line, ':');
            if (colon != NULL) {
                rw_strlcpy(out, colon + 1, n);
                rw_trim(out);
                break;
            }
        }
    }
    fclose(f);
}

int rw_cpu_load_percent(int ncpu)
{
    FILE *f;
    double load = 0.0;
    int pct;

    f = fopen("/proc/loadavg", "r");
    if (f == NULL)
        return 0;
    if (fscanf(f, "%lf", &load) != 1)
        load = 0.0;
    fclose(f);
    pct = ncpu > 0 ? (int)((load * 100.0) / ncpu) : (int)load;
    if (pct < 0)
        pct = 0;
    if (pct > 100)
        pct = 100;
    return pct;
}

uint64_t rw_uptime_sec(void)
{
    FILE *f;
    double up = 0.0;

    f = fopen("/proc/uptime", "r");
    if (f == NULL)
        return 0;
    if (fscanf(f, "%lf", &up) != 1)
        up = 0.0;
    fclose(f);
    return (uint64_t)up;
}

void rw_fmt_duration(uint64_t sec, char *out, size_t n)
{
    uint64_t w, d, h, m, s;
    char buf[96];
    size_t used = 0;

    w = sec / (7 * 86400);
    sec %= 7 * 86400;
    d = sec / 86400;
    sec %= 86400;
    h = sec / 3600;
    sec %= 3600;
    m = sec / 60;
    s = sec % 60;
    buf[0] = '\0';
#define APPEND_FMT(...) do { \
        int _r = snprintf(buf + used, sizeof(buf) - used, __VA_ARGS__); \
        if (_r > 0) used += (size_t)_r; \
    } while (0)
    if (w) APPEND_FMT("%lluw", (unsigned long long)w);
    if (d) APPEND_FMT("%llud", (unsigned long long)d);
    if (h) APPEND_FMT("%lluh", (unsigned long long)h);
    if (m) APPEND_FMT("%llum", (unsigned long long)m);
    if (s || used == 0) APPEND_FMT("%llus", (unsigned long long)s);
#undef APPEND_FMT
    rw_strlcpy(out, buf, n);
}

void rw_fmt_bytes(uint64_t bytes, char *out, size_t n)
{
    static const char *units[] = { "B", "KiB", "MiB", "GiB", "TiB" };
    double v = (double)bytes;
    int u = 0;

    while (v >= 1024.0 && u < 4) {
        v /= 1024.0;
        u++;
    }
    if (u == 0)
        snprintf(out, n, "%.0f%s", v, units[u]);
    else
        snprintf(out, n, "%.1f%s", v, units[u]);
}

void rw_fmt_time(char *out, size_t n, int with_date)
{
    time_t now = time(NULL);
    struct tm tmv;

    localtime_r(&now, &tmv);
    if (with_date)
        strftime(out, n, "%Y-%m-%d %H:%M:%S", &tmv);
    else
        strftime(out, n, "%H:%M:%S", &tmv);
}

void rw_fmt_date_time(char *out, size_t n)
{
    time_t now = time(NULL);
    struct tm tmv;

    localtime_r(&now, &tmv);
    strftime(out, n, "%b/%d/%Y %H:%M:%S", &tmv);
}
