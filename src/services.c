#define _GNU_SOURCE
#include "services.h"
#include "board.h"
#include "cli.h"
#include "config.h"
#include "license.h"
#include "net.h"
#include "snmp.h"
#include "ssh.h"
#include "util.h"
#include "wg.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define DHCP_SERVER_PORT 67
#define DHCP_CLIENT_PORT 68
#define DNS_PORT 53
#define DNS_MAX_PACKET 1500
#define DHCP_MAGIC 0x63825363u

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

static void fmt_ip(uint32_t ip, char *out, size_t n)
{
    snprintf(out, n, "%u.%u.%u.%u", (ip >> 24) & 0xff, (ip >> 16) & 0xff,
             (ip >> 8) & 0xff, ip & 0xff);
}

static int ip_in_pool(uint32_t ip, uint32_t start, uint32_t end)
{
    return ip >= start && ip <= end;
}

static uint32_t broadcast_of(uint32_t ip, int prefix)
{
    return ip | ~rw_prefix_to_mask(prefix);
}

/* ------------------------------------------------------------------ */
/* Dynamic state persistence                                           */
/* ------------------------------------------------------------------ */

/* Dynamic state files (DHCPv6 leases, DNS cache) live next to the running
 * configuration so they follow the board storage (flash on Malta/ED500, the
 * installed disk on x86_64) and ROUTERWR_ROOT in tests. */
static void state_file_path(const char *name, char *out, size_t n)
{
    char base[512];
    char *slash;

    rw_strlcpy(base, board_config_path(), sizeof(base));
    slash = strrchr(base, '/');
    if (slash != NULL) {
        size_t len;
        *slash = '\0';
        rw_strlcpy(out, base, n);
        len = strlen(out);
        if (len + 1 < n) {
            out[len++] = '/';
            rw_strlcpy(out + len, name, n - len);
        }
    } else {
        rw_strlcpy(out, name, n);
    }
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Decodes an even-length hex string into at most max bytes. Returns the byte
 * count or -1 when malformed or too long. */
static int hex_decode(const char *s, unsigned char *out, int max)
{
    size_t len, i;

    if (s == NULL)
        return -1;
    len = strlen(s);
    if (len == 0 || (len & 1) || len > (size_t)max * 2)
        return -1;
    for (i = 0; i < len; i += 2) {
        int hi = hex_nibble(s[i]);
        int lo = hex_nibble(s[i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i / 2] = (unsigned char)((hi << 4) | lo);
    }
    return (int)(len / 2);
}

static int parse_long_strict(const char *s, long *out)
{
    char *end = NULL;
    long v;

    if (s == NULL || s[0] == '\0')
        return -1;
    errno = 0;
    v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0')
        return -1;
    *out = v;
    return 0;
}

static int parse_u32_strict(const char *s, uint32_t *out)
{
    char *end = NULL;
    unsigned long v;

    if (s == NULL || s[0] == '\0' || s[0] == '-')
        return -1;
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v > 0xffffffffUL)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

/* ------------------------------------------------------------------ */
/* DNS cache                                                           */
/* ------------------------------------------------------------------ */

typedef struct {
    int used;
    char name[256];
    uint16_t qtype;
    uint16_t qclass;
    unsigned char resp[DNS_MAX_PACKET];
    int resp_len;
    time_t expires;
    uint32_t ttl;
    char data[128];
} dns_cache_entry;

static dns_cache_entry g_cache[RW_MAX_DNS_CACHE];
static int g_cache_used;
/* 0 = clean, 1 = changed, 2 = changed and quiet for one tick. Set to 1 by
 * every cache mutation; state_persist_thread writes the cache file only after
 * one quiet second so bursts of lookups coalesce into a single write. */
static int g_dns_cache_dirty;
static pthread_mutex_t g_cache_lock = PTHREAD_MUTEX_INITIALIZER;
#define DNS_CACHE_STATE_FILE "routerwr-dns-cache.state"
#define DNS_CACHE_LINE_MAX 2800

static const char *dns_type_name(uint16_t t)
{
    switch (t) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 6: return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    default: return "OTHER";
    }
}

int services_dns_cache_count(void)
{
    int n;

    pthread_mutex_lock(&g_cache_lock);
    n = g_cache_used;
    pthread_mutex_unlock(&g_cache_lock);
    return n;
}

int services_dns_cache_snapshot(rw_dns_cache_entry *out, int max)
{
    int i, n = 0;
    time_t now = time(NULL);

    if (out == NULL || max <= 0)
        return 0;
    pthread_mutex_lock(&g_cache_lock);
    for (i = 0; i < RW_MAX_DNS_CACHE && n < max; i++) {
        dns_cache_entry *e = &g_cache[i];
        long left;
        if (!e->used)
            continue;
        left = (long)(e->expires - now);
        if (left < 0)
            left = 0;
        memset(&out[n], 0, sizeof(out[n]));
        rw_strlcpy(out[n].name, e->name, sizeof(out[n].name));
        rw_strlcpy(out[n].type, dns_type_name(e->qtype), sizeof(out[n].type));
        rw_strlcpy(out[n].data, e->data, sizeof(out[n].data));
        out[n].ttl = (int)left;
        n++;
    }
    pthread_mutex_unlock(&g_cache_lock);
    return n;
}

void services_dns_cache_print(void)
{
    int i;

    printf("Columns: NAME, TYPE, TTL, DATA\n");
    printf("%-3s %-32s %-6s %-7s %s\n", "#", "NAME", "TYPE", "TTL", "DATA");
    pthread_mutex_lock(&g_cache_lock);
    for (i = 0; i < RW_MAX_DNS_CACHE; i++) {
        dns_cache_entry *e = &g_cache[i];
        long left;

        if (!e->used)
            continue;
        left = (long)(e->expires - time(NULL));
        if (left < 0)
            left = 0;
        printf("%-3d %-32s %-6s %-7ld %s\n", i, e->name,
               dns_type_name(e->qtype), left,
               e->data[0] ? e->data : "-");
    }
    pthread_mutex_unlock(&g_cache_lock);
}

static void cache_remove_oldest(void)
{
    int i;

    for (i = 0; i < RW_MAX_DNS_CACHE; i++) {
        if (g_cache[i].used && g_cache[i].expires <= time(NULL)) {
            g_cache[i].used = 0;
            g_cache_used--;
            g_dns_cache_dirty = 1;
            return;
        }
    }
    for (i = 0; i < RW_MAX_DNS_CACHE; i++) {
        if (g_cache[i].used) {
            g_cache[i].used = 0;
            g_cache_used--;
            g_dns_cache_dirty = 1;
            return;
        }
    }
}

/* Restores the persisted DNS cache at startup (entries whose TTL already
 * elapsed are dropped). Runs before the DNS serving threads start. */
static void dns_cache_load(void)
{
    size_t size = RW_MAX_DNS_CACHE * DNS_CACHE_LINE_MAX + 256;
    char path[512], *buf, *line, *save = NULL;
    int r, n = 0, bad = 0;

    state_file_path(DNS_CACHE_STATE_FILE, path, sizeof(path));
    buf = malloc(size);
    if (buf == NULL)
        return;
    r = rw_read_file(path, buf, size);
    if (r <= 0) {
        free(buf);
        return;
    }
    pthread_mutex_lock(&g_cache_lock);
    for (line = strtok_r(buf, "\n", &save); line != NULL;
         line = strtok_r(NULL, "\n", &save)) {
        char tmp[DNS_CACHE_LINE_MAX];
        char *tok, *tsave = NULL;
        char name_b64[400] = "", data_b64[220] = "", resp_b64[2100] = "";
        unsigned char name[256], data[128], resp[DNS_MAX_PACKET];
        long qtype = -1, qclass = -1, ttl = -1, expires = -1;
        int nlen, dlen = 0, rlen, slot;

        if (line[0] == '#' || line[0] == '\0')
            continue;
        if (strncmp(line, "entry ", 6) != 0 || strlen(line) >= sizeof(tmp)) {
            bad++;
            continue;
        }
        rw_strlcpy(tmp, line + 6, sizeof(tmp));
        for (tok = strtok_r(tmp, " ", &tsave); tok != NULL;
             tok = strtok_r(NULL, " ", &tsave)) {
            char *eq = strchr(tok, '=');
            if (eq == NULL)
                continue;
            *eq++ = '\0';
            if (!strcmp(tok, "qtype")) {
                if (parse_long_strict(eq, &qtype) != 0) qtype = -1;
            } else if (!strcmp(tok, "qclass")) {
                if (parse_long_strict(eq, &qclass) != 0) qclass = -1;
            } else if (!strcmp(tok, "ttl")) {
                if (parse_long_strict(eq, &ttl) != 0) ttl = -1;
            } else if (!strcmp(tok, "expires")) {
                if (parse_long_strict(eq, &expires) != 0) expires = -1;
            } else if (!strcmp(tok, "name")) {
                rw_strlcpy(name_b64, eq, sizeof(name_b64));
            } else if (!strcmp(tok, "data")) {
                rw_strlcpy(data_b64, eq, sizeof(data_b64));
            } else if (!strcmp(tok, "resp")) {
                rw_strlcpy(resp_b64, eq, sizeof(resp_b64));
            }
        }
        if (qtype < 0 || qtype > 65535 || qclass < 0 || qclass > 65535 ||
            ttl < 0 || expires <= (long)time(NULL)) {
            bad++;
            continue;
        }
        nlen = rw_b64_decode(name_b64, strlen(name_b64), name, sizeof(name) - 1);
        if (data_b64[0] != '\0')
            dlen = rw_b64_decode(data_b64, strlen(data_b64), data, sizeof(data) - 1);
        rlen = rw_b64_decode(resp_b64, strlen(resp_b64), resp, sizeof(resp));
        if (nlen <= 0 || dlen < 0 || rlen <= 0) {
            bad++;
            continue;
        }
        name[nlen] = '\0';
        data[dlen] = '\0';
        for (slot = 0; slot < RW_MAX_DNS_CACHE; slot++) {
            if (!g_cache[slot].used)
                break;
        }
        if (slot >= RW_MAX_DNS_CACHE)
            break;
        memset(&g_cache[slot], 0, sizeof(g_cache[slot]));
        g_cache[slot].used = 1;
        rw_strlcpy(g_cache[slot].name, (char *)name, sizeof(g_cache[slot].name));
        g_cache[slot].qtype = (uint16_t)qtype;
        g_cache[slot].qclass = (uint16_t)qclass;
        memcpy(g_cache[slot].resp, resp, (size_t)rlen);
        g_cache[slot].resp_len = rlen;
        g_cache[slot].ttl = (uint32_t)ttl;
        g_cache[slot].expires = (time_t)expires;
        rw_strlcpy(g_cache[slot].data, (char *)data, sizeof(g_cache[slot].data));
        g_cache_used++;
        n++;
    }
    pthread_mutex_unlock(&g_cache_lock);
    free(buf);
    if (n > 0)
        rw_log(0, "dns", "restored %d cached entries from %s", n, path);
    if (bad > 0)
        rw_log(1, "dns", "ignored %d invalid cache state line(s)", bad);
}

static void dns_cache_persist_tick(void)
{
    size_t size = RW_MAX_DNS_CACHE * DNS_CACHE_LINE_MAX + 256;
    char path[512], *buf;
    size_t off = 0;
    int i;
    time_t now = time(NULL);

    pthread_mutex_lock(&g_cache_lock);
    if (g_dns_cache_dirty == 0) {
        pthread_mutex_unlock(&g_cache_lock);
        return;
    }
    if (g_dns_cache_dirty == 1) {
        /* Wait for one quiet interval so a burst of lookups coalesces into a
         * single write. */
        g_dns_cache_dirty = 2;
        pthread_mutex_unlock(&g_cache_lock);
        return;
    }
    g_dns_cache_dirty = 0;
    buf = malloc(size);
    if (buf == NULL) {
        g_dns_cache_dirty = 1;
        pthread_mutex_unlock(&g_cache_lock);
        return;
    }
    off += (size_t)snprintf(buf + off, size - off, "# RouterWR DNS cache v1\n");
    for (i = 0; i < RW_MAX_DNS_CACHE; i++) {
        dns_cache_entry *e = &g_cache[i];
        char n64[400], d64[220], r64[2100];

        if (!e->used || e->expires <= now)
            continue;
        if (rw_b64_encode((const uint8_t *)e->name, strlen(e->name), n64,
                          sizeof(n64)) < 0 ||
            rw_b64_encode((const uint8_t *)e->data, strlen(e->data), d64,
                          sizeof(d64)) < 0 ||
            rw_b64_encode(e->resp, (size_t)e->resp_len, r64, sizeof(r64)) < 0)
            continue;
        if (size - off < DNS_CACHE_LINE_MAX)
            break;
        off += (size_t)snprintf(buf + off, size - off,
                                "entry qtype=%u qclass=%u ttl=%u expires=%ld "
                                "name=%s data=%s resp=%s\n",
                                (unsigned)e->qtype, (unsigned)e->qclass,
                                (unsigned)e->ttl, (long)e->expires,
                                n64, d64, r64);
    }
    pthread_mutex_unlock(&g_cache_lock);
    state_file_path(DNS_CACHE_STATE_FILE, path, sizeof(path));
    if (rw_write_file_atomic(path, buf) != 0)
        rw_log(1, "dns", "cannot persist cache: %s", strerror(errno));
    free(buf);
}

static int cache_get(const char *name, uint16_t qtype, uint16_t qclass,
                     unsigned char *out, size_t outn, int *ttl)
{
    int i;

    pthread_mutex_lock(&g_cache_lock);
    for (i = 0; i < RW_MAX_DNS_CACHE; i++) {
        dns_cache_entry *e = &g_cache[i];
        if (!e->used || e->qtype != qtype || e->qclass != qclass)
            continue;
        if (strcasecmp(e->name, name) != 0)
            continue;
        if (e->expires <= time(NULL)) {
            e->used = 0;
            if (g_cache_used > 0)
                g_cache_used--;
            g_dns_cache_dirty = 1;
            continue;
        }
        if ((size_t)e->resp_len > outn) {
            pthread_mutex_unlock(&g_cache_lock);
            return -1;
        }
        memcpy(out, e->resp, (size_t)e->resp_len);
        *ttl = (int)(e->expires - time(NULL));
        pthread_mutex_unlock(&g_cache_lock);
        return e->resp_len;
    }
    pthread_mutex_unlock(&g_cache_lock);
    return -1;
}

static int dns_skip_name(const unsigned char *pkt, int len, int off)
{
    while (off < len) {
        unsigned char c = pkt[off];
        if (c == 0) {
            off++;
            return off;
        }
        if ((c & 0xc0) == 0xc0) {
            off += 2;
            return off <= len ? off : -1;
        }
        if (c > 63)
            return -1;
        off += 1 + c;
    }
    return -1;
}

static int dns_read_name(const unsigned char *pkt, int len, int off,
                         char *out, size_t outn)
{
    size_t used = 0;
    int hops = 0;

    while (off < len && hops < 32) {
        unsigned char c = pkt[off];
        if (c == 0) {
            if (used == 0 && outn > 0)
                out[0] = '.';
            else if (outn > 0)
                out[used < outn ? used : outn - 1] = '\0';
            return off + 1;
        }
        if ((c & 0xc0) == 0xc0) {
            int ptr;
            if (off + 1 >= len)
                return -1;
            ptr = ((c & 0x3f) << 8) | pkt[off + 1];
            if (ptr >= len)
                return -1;
            off = ptr;
            hops++;
            continue;
        }
        if (c > 63 || off + 1 + c > len)
            return -1;
        if (used > 0 && used + 1 < outn)
            out[used++] = '.';
        if (used + c >= outn)
            return -1;
        memcpy(out + used, pkt + off + 1, c);
        used += c;
        out[used] = '\0';
        off += 1 + c;
        hops++;
    }
    return -1;
}

static int dns_parse_question(const unsigned char *pkt, int len, char *name,
                              size_t name_n, uint16_t *qtype, uint16_t *qclass,
                              int *qend)
{
    int off;

    if (len < 12)
        return -1;
    off = dns_read_name(pkt, len, 12, name, name_n);
    if (off < 0 || off + 4 > len)
        return -1;
    *qtype = (uint16_t)((pkt[off] << 8) | pkt[off + 1]);
    *qclass = (uint16_t)((pkt[off + 2] << 8) | pkt[off + 3]);
    *qend = off + 4;
    return 0;
}

static int cache_store(const unsigned char *query, int qlen,
                       const unsigned char *resp, int rlen,
                       const char *name, uint16_t qtype, uint16_t qclass)
{
    int qd, an, i, off, first = 1;
    uint32_t min_ttl = 0xffffffffu;
    char data[128] = "";
    int slot = -1;
    int limit;

    if (qlen < 12 || rlen < 12 || rlen > DNS_MAX_PACKET)
        return -1;
    if ((resp[3] & 0x0f) != 0)
        return -1;
    an = (resp[6] << 8) | resp[7];
    if (an <= 0)
        return -1;
    qd = (resp[4] << 8) | resp[5];
    off = 12;
    for (i = 0; i < qd; i++) {
        off = dns_skip_name(resp, rlen, off);
        if (off < 0 || off + 4 > rlen)
            return -1;
        off += 4;
    }
    for (i = 0; i < an; i++) {
        int type, cls;
        uint32_t ttl, rdlen;
        off = dns_skip_name(resp, rlen, off);
        if (off < 0 || off + 10 > rlen)
            return -1;
        type = (resp[off] << 8) | resp[off + 1];
        cls = (resp[off + 2] << 8) | resp[off + 3];
        ttl = ((uint32_t)resp[off + 4] << 24) | ((uint32_t)resp[off + 5] << 16) |
              ((uint32_t)resp[off + 6] << 8) | resp[off + 7];
        rdlen = ((uint32_t)resp[off + 8] << 8) | resp[off + 9];
        off += 10;
        if (off + (int)rdlen > rlen)
            return -1;
        if (first && cls == 1) {
            if (type == 1 && rdlen == 4) {
                snprintf(data, sizeof(data), "%u.%u.%u.%u", resp[off],
                         resp[off + 1], resp[off + 2], resp[off + 3]);
            } else if (type == 28 && rdlen == 16) {
                struct in6_addr a6;
                memcpy(&a6, resp + off, 16);
                inet_ntop(AF_INET6, &a6, data, sizeof(data));
            } else if (type == 5) {
                dns_read_name(resp, rlen, off, data, sizeof(data));
            }
            first = 0;
        }
        if (ttl < min_ttl)
            min_ttl = ttl;
        off += (int)rdlen;
    }
    if (min_ttl == 0xffffffffu)
        return -1;
    if (min_ttl < 5)
        min_ttl = 5;
    if (min_ttl > 86400)
        min_ttl = 86400;

    limit = g_cfg.dns.cache_size;
    if (limit <= 0 || limit > RW_MAX_DNS_CACHE)
        limit = RW_MAX_DNS_CACHE;

    pthread_mutex_lock(&g_cache_lock);
    for (i = 0; i < limit; i++) {
        if (g_cache[i].used && g_cache[i].qtype == qtype &&
            g_cache[i].qclass == qclass && !strcasecmp(g_cache[i].name, name)) {
            slot = i;
            break;
        }
        if (!g_cache[i].used && slot < 0)
            slot = i;
    }
    if (slot < 0) {
        cache_remove_oldest();
        for (i = 0; i < limit; i++) {
            if (!g_cache[i].used) {
                slot = i;
                break;
            }
        }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_cache_lock);
        return -1;
    }
    if (!g_cache[slot].used)
        g_cache_used++;
    g_cache[slot].used = 1;
    rw_strlcpy(g_cache[slot].name, name, sizeof(g_cache[slot].name));
    g_cache[slot].qtype = qtype;
    g_cache[slot].qclass = qclass;
    memcpy(g_cache[slot].resp, resp, (size_t)rlen);
    g_cache[slot].resp_len = rlen;
    g_cache[slot].ttl = min_ttl;
    g_cache[slot].expires = time(NULL) + (time_t)min_ttl;
    rw_strlcpy(g_cache[slot].data, data, sizeof(g_cache[slot].data));
    g_dns_cache_dirty = 1;
    pthread_mutex_unlock(&g_cache_lock);
    return 0;
}

/* ------------------------------------------------------------------ */
/* DNS server                                                          */
/* ------------------------------------------------------------------ */

void services_dns_write_resolv_conf(void)
{
    char path[512];
    char servers[RW_MAX_DNS_SERVERS * 2][64];
    char buf[1024];
    size_t used = 0;
    int n = 0, i, j;

    config_lock();
    for (i = 0; i < g_cfg.dns.nservers && n < RW_MAX_DNS_SERVERS * 2; i++)
        rw_strlcpy(servers[n++], g_cfg.dns.servers[i], 64);
    for (i = 0; i < g_cfg.dns.ndynamic && n < RW_MAX_DNS_SERVERS * 2; i++) {
        int dup = 0;

        for (j = 0; j < n; j++) {
            if (!strcmp(servers[j], g_cfg.dns.dynamic_servers[i])) {
                dup = 1;
                break;
            }
        }
        if (!dup)
            rw_strlcpy(servers[n++], g_cfg.dns.dynamic_servers[i], 64);
    }
    config_unlock();

    used += (size_t)snprintf(buf + used, sizeof(buf) - used,
                             "# Generated by RouterWR from /ip dns\n");
    for (i = 0; i < n && used < sizeof(buf) - 64; i++) {
        if (servers[i][0] == '\0')
            continue;
        used += (size_t)snprintf(buf + used, sizeof(buf) - used,
                                 "nameserver %s\n", servers[i]);
    }
    rw_path("/etc/resolv.conf", path, sizeof(path));
    if (rw_write_file_atomic(path, buf) != 0)
        rw_log(1, "dns", "cannot write %s", path);
}

static int dns_upstreams(char list[][64], int max)
{
    int n = 0, i;

    config_lock();
    if (g_cfg.dns.nservers > 0) {
        for (i = 0; i < g_cfg.dns.nservers && n < max; i++)
            rw_strlcpy(list[n++], g_cfg.dns.servers[i], 64);
    } else {
        for (i = 0; i < g_cfg.dns.ndynamic && n < max; i++)
            rw_strlcpy(list[n++], g_cfg.dns.dynamic_servers[i], 64);
    }
    config_unlock();
    return n;
}

static int dns_udp_query_port(const char *server, int port, const unsigned char *query,
                              int qlen, unsigned char *resp, int respn)
{
    struct sockaddr_storage dst;
    socklen_t dlen;
    struct timeval tv;
    struct in_addr v4;
    struct in6_addr v6;
    int fd, family;
    ssize_t n;

    memset(&dst, 0, sizeof(dst));
    if (inet_pton(AF_INET, server, &v4) == 1) {
        struct sockaddr_in *sa = (struct sockaddr_in *)&dst;
        sa->sin_family = AF_INET;
        sa->sin_port = htons((uint16_t)(port > 0 ? port : DNS_PORT));
        sa->sin_addr = v4;
        dlen = sizeof(*sa);
        family = AF_INET;
    } else if (inet_pton(AF_INET6, server, &v6) == 1) {
        struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&dst;
        sa6->sin6_family = AF_INET6;
        sa6->sin6_port = htons((uint16_t)(port > 0 ? port : DNS_PORT));
        sa6->sin6_addr = v6;
        dlen = sizeof(*sa6);
        family = AF_INET6;
    } else {
        return -1;
    }
    fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (sendto(fd, query, (size_t)qlen, 0,
               (struct sockaddr *)&dst, dlen) < 0) {
        close(fd);
        return -1;
    }
    n = recv(fd, resp, (size_t)respn, 0);
    close(fd);
    if (n < 12)
        return -1;
    return (int)n;
}

static int dns_udp_query(const char *server, const unsigned char *query,
                         int qlen, unsigned char *resp, int respn)
{
    return dns_udp_query_port(server, DNS_PORT, query, qlen, resp, respn);
}

static int dns_servfail(const unsigned char *query, int qlen,
                        unsigned char *out, int outn)
{
    int qend;

    if (qlen < 12 || outn < 12)
        return -1;
    memcpy(out, query, (size_t)(qlen < outn ? qlen : outn));
    out[2] = 0x81;
    out[3] = 0x82;
    out[6] = 0;
    out[7] = 0;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    qend = dns_skip_name(query, qlen, 12);
    if (qend >= 0 && qend + 4 <= outn)
        return qend + 4;
    return 12;
}

/* Builds a minimal error reply (REFUSED) for a well-formed query. */
static int dns_refused(const unsigned char *query, int qlen,
                       unsigned char *out, int outn)
{
    int qend;

    if (qlen < 12 || outn < 12)
        return -1;
    memcpy(out, query, (size_t)(qlen < outn ? qlen : outn));
    out[2] = (unsigned char)(0x80 | (query[2] & 0x01));
    out[3] = 0x85; /* RA=1, rcode REFUSED */
    out[6] = 0;
    out[7] = 0;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    qend = dns_skip_name(query, qlen, 12);
    if (qend >= 0 && qend + 4 <= outn)
        return qend + 4;
    return 12;
}

/* Clients from loopback or from a directly connected subnet (or the router's
 * own addresses) are always served; other source addresses are only accepted
 * when allow-remote-requests is enabled. */
static int dns_client_allowed(int family, const void *addr)
{
    struct ifaddrs *list = NULL, *ifa;
    int allow, ok = 0;

    config_lock();
    allow = g_cfg.dns.allow_remote;
    config_unlock();
    if (allow)
        return 1;
    if (family == AF_INET) {
        const struct in_addr *a = addr;
        if ((ntohl(a->s_addr) >> 24) == 127)
            return 1;
    } else if (family == AF_INET6) {
        if (IN6_IS_ADDR_LOOPBACK((const struct in6_addr *)addr))
            return 1;
    }
    if (getifaddrs(&list) != 0)
        return 0;
    for (ifa = list; ifa != NULL && !ok; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL || ifa->ifa_netmask == NULL ||
            ifa->ifa_addr->sa_family != family)
            continue;
        if (family == AF_INET) {
            uint32_t ip = ntohl(((struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr);
            uint32_t mask = ntohl(((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr);
            uint32_t src = ntohl(((const struct in_addr *)addr)->s_addr);
            if (mask != 0 && (src & mask) == (ip & mask))
                ok = 1;
        } else {
            const struct sockaddr_in6 *sin6 =
                (const struct sockaddr_in6 *)ifa->ifa_addr;
            struct in6_addr mask =
                ((const struct sockaddr_in6 *)ifa->ifa_netmask)->sin6_addr;
            const struct in6_addr *src = addr;
            int b, any = 0, same = 1;

            for (b = 0; b < 16; b++) {
                if (mask.s6_addr[b])
                    any = 1;
                if ((src->s6_addr[b] & mask.s6_addr[b]) !=
                    (sin6->sin6_addr.s6_addr[b] & mask.s6_addr[b])) {
                    same = 0;
                    break;
                }
            }
            if (any && same)
                ok = 1;
        }
    }
    freeifaddrs(list);
    return ok;
}

static void dns_trim_dot(char *s)
{
    size_t n = strlen(s);

    while (n > 0 && s[n - 1] == '.')
        s[--n] = '\0';
}

static int dns_name_matches(const char *pattern, const char *name)
{
    char pat[128], q[256];

    rw_strlcpy(pat, pattern, sizeof(pat));
    rw_strlcpy(q, name, sizeof(q));
    dns_trim_dot(pat);
    dns_trim_dot(q);
    if (pat[0] == '*' && pat[1] == '.') {
        size_t ql = strlen(q), sl = strlen(pat + 1);
        if (ql > sl && !strcasecmp(q + ql - sl, pat + 1))
            return 1;
        return 0;
    }
    return strcasecmp(pat, q) == 0;
}

static int dns_encode_name(const char *name, unsigned char *out, int outn);

static const char *dns_static_type(const rw_dns_static *d)
{
    return d->type[0] != '\0' ? d->type : "A";
}

/* Append one resource record (owner name compressed to the question name). */
static int dns_put_rr(unsigned char *out, int outn, int total, uint16_t type,
                      uint32_t ttl, const unsigned char *rdata, int rdlen)
{
    if (total + 12 + rdlen > outn)
        return -1;
    out[total++] = 0xc0;
    out[total++] = 0x0c;
    out[total++] = (unsigned char)(type >> 8);
    out[total++] = (unsigned char)(type & 0xff);
    out[total++] = 0x00;
    out[total++] = 0x01; /* IN */
    out[total++] = (unsigned char)(ttl >> 24);
    out[total++] = (unsigned char)(ttl >> 16);
    out[total++] = (unsigned char)(ttl >> 8);
    out[total++] = (unsigned char)ttl;
    out[total++] = (unsigned char)(rdlen >> 8);
    out[total++] = (unsigned char)(rdlen & 0xff);
    memcpy(out + total, rdata, (size_t)rdlen);
    return total + rdlen;
}

/* Answer a query from /ip dns static (A, AAAA, CNAME, NS, MX, TXT; ANY
 * returns every matching record). Returns the response length, 0 when there
 * is no static entry for the name, or -1 on error. A matching name without
 * the requested type yields NOERROR with zero answers (NODATA). */
static int dns_static_answer(const unsigned char *query, int qlen,
                             const char *name, uint16_t qtype, uint16_t qclass,
                             int qend, unsigned char *out, int outn)
{
    int i, found_name = 0, total, ancount = 0;

    if (qclass != 1 && qclass != 255)
        return 0;
    if (qlen < 12 || qend > qlen || qend > outn)
        return -1;
    memcpy(out, query, (size_t)qend);
    out[2] = (unsigned char)(0x80 | (query[2] & 0x01)); /* QR=1, copy RD */
    out[3] = 0x80; /* RA=1, rcode NOERROR */
    out[4] = 0;
    out[5] = 1;
    out[6] = out[7] = 0;
    out[8] = out[9] = out[10] = out[11] = 0;
    total = qend;

    config_lock();
    for (i = 0; i < g_cfg.ndns_static; i++) {
        rw_dns_static *d = &g_cfg.dns_static[i];
        const char *rt;
        uint32_t ttl;
        unsigned char rdata[300];
        int rdlen = 0;
        struct in_addr v4;
        struct in6_addr v6;

        if (d->disabled)
            continue;
        if (!dns_name_matches(d->name, name))
            continue;
        found_name = 1;
        if (ancount >= 32)
            continue;
        rt = dns_static_type(d);
        ttl = d->ttl > 0 ? (uint32_t)d->ttl : 3600;

        if (!strcmp(rt, "A")) {
            if (qtype != 1 && qtype != 255)
                continue;
            if (inet_pton(AF_INET, d->address, &v4) != 1)
                continue;
            memcpy(rdata, &v4, 4);
            rdlen = 4;
            total = dns_put_rr(out, outn, total, 1, ttl, rdata, rdlen);
        } else if (!strcmp(rt, "AAAA")) {
            if (qtype != 28 && qtype != 255)
                continue;
            if (inet_pton(AF_INET6, d->address, &v6) != 1)
                continue;
            memcpy(rdata, &v6, 16);
            rdlen = 16;
            total = dns_put_rr(out, outn, total, 28, ttl, rdata, rdlen);
        } else if (!strcmp(rt, "CNAME") || !strcmp(rt, "NS")) {
            uint16_t rtype = !strcmp(rt, "CNAME") ? 5 : 2;
            /* A CNAME answers any query type for the name (clients follow
             * it); NS only answers NS and ANY queries. */
            if (rtype == 2 && qtype != 2 && qtype != 255)
                continue;
            rdlen = dns_encode_name(d->address, rdata, (int)sizeof(rdata));
            if (rdlen < 0)
                continue;
            total = dns_put_rr(out, outn, total, rtype, ttl, rdata, rdlen);
        } else if (!strcmp(rt, "PTR")) {
            if (qtype != 12 && qtype != 255)
                continue;
            rdlen = dns_encode_name(d->address, rdata, (int)sizeof(rdata));
            if (rdlen < 0)
                continue;
            total = dns_put_rr(out, outn, total, 12, ttl, rdata, rdlen);
        } else if (!strcmp(rt, "SRV")) {
            unsigned int pri, weight, port;
            char target[128], extra;
            if (qtype != 33 && qtype != 255)
                continue;
            if (sscanf(d->address, "%u %u %u %127s %c", &pri, &weight, &port,
                       target, &extra) != 4)
                continue;
            if (pri > 65535 || weight > 65535 || port > 65535)
                continue;
            rdata[0] = (unsigned char)(pri >> 8);
            rdata[1] = (unsigned char)(pri & 0xff);
            rdata[2] = (unsigned char)(weight >> 8);
            rdata[3] = (unsigned char)(weight & 0xff);
            rdata[4] = (unsigned char)(port >> 8);
            rdata[5] = (unsigned char)(port & 0xff);
            rdlen = dns_encode_name(target, rdata + 6, (int)sizeof(rdata) - 6);
            if (rdlen < 0)
                continue;
            rdlen += 6;
            total = dns_put_rr(out, outn, total, 33, ttl, rdata, rdlen);
        } else if (!strcmp(rt, "MX")) {
            const char *sp;
            int pref;
            if (qtype != 15 && qtype != 255)
                continue;
            sp = strchr(d->address, ' ');
            if (sp == NULL)
                continue;
            pref = atoi(d->address);
            if (pref < 0 || pref > 65535)
                continue;
            rdata[0] = (unsigned char)(pref >> 8);
            rdata[1] = (unsigned char)(pref & 0xff);
            rdlen = dns_encode_name(sp + 1, rdata + 2, (int)sizeof(rdata) - 2);
            if (rdlen < 0)
                continue;
            rdlen += 2;
            total = dns_put_rr(out, outn, total, 15, ttl, rdata, rdlen);
        } else if (!strcmp(rt, "TXT")) {
            size_t len = strlen(d->address), off = 0;
            if (qtype != 16 && qtype != 255)
                continue;
            while (off < len && rdlen + 1 + 255 <= (int)sizeof(rdata)) {
                size_t chunk = len - off;
                if (chunk > 255)
                    chunk = 255;
                rdata[rdlen++] = (unsigned char)chunk;
                memcpy(rdata + rdlen, d->address + off, chunk);
                rdlen += (int)chunk;
                off += chunk;
            }
            if (rdlen == 0)
                rdata[rdlen++] = 0; /* empty TXT string */
            total = dns_put_rr(out, outn, total, 16, ttl, rdata, rdlen);
        } else {
            continue;
        }
        if (total < 0)
            break;
        ancount++;
    }
    config_unlock();
    if (!found_name)
        return 0;
    if (total < 0)
        return -1;
    out[6] = (unsigned char)(ancount >> 8);
    out[7] = (unsigned char)(ancount & 0xff);
    return total;
}

static int dns_process(const unsigned char *query, int qlen,
                       unsigned char *out, int outn, int allowed)
{
    char name[256];
    uint16_t qtype, qclass;
    int qend, cached, ttl;
    char upstreams[RW_MAX_DNS_SERVERS][64];
    int nup, i;

    if (qlen < 12 || (query[2] & 0x80) != 0)
        return -1;
    if (dns_parse_question(query, qlen, name, sizeof(name), &qtype, &qclass,
                           &qend) != 0)
        return -1;
    if (!allowed)
        return dns_refused(query, qlen, out, outn);
    /* DNS server is a licensed feature (basic and above, or during trial). */
    if (!license_has_feature("dns-server"))
        return dns_servfail(query, qlen, out, outn);

    config_lock();
    if (!g_cfg.dns.enabled) {
        config_unlock();
        return dns_servfail(query, qlen, out, outn);
    }
    config_unlock();

    {
        int st = dns_static_answer(query, qlen, name, qtype, qclass, qend,
                                   out, outn);
        if (st > 0)
            return st;
        if (st < 0)
            return dns_servfail(query, qlen, out, outn);
    }

    cached = cache_get(name, qtype, qclass, out, (size_t)outn, &ttl);
    if (cached > 0) {
        if (cached >= 2) {
            out[0] = query[0];
            out[1] = query[1];
        }
        return cached;
    }

    nup = dns_upstreams(upstreams, RW_MAX_DNS_SERVERS);
    for (i = 0; i < nup; i++) {
        int n = dns_udp_query(upstreams[i], query, qlen, out, outn);
        if (n > 0 && (out[3] & 0x0f) == 0) {
            cache_store(query, qlen, out, n, name, qtype, qclass);
            out[0] = query[0];
            out[1] = query[1];
            return n;
        }
    }
    return dns_servfail(query, qlen, out, outn);
}

/* ------------------------------------------------------------------ */
/* /tool dns-lookup                                                    */
/* ------------------------------------------------------------------ */

static uint16_t dns_type_code(const char *name)
{
    static const struct { const char *n; uint16_t c; } types[] = {
        { "A", 1 }, { "NS", 2 }, { "CNAME", 5 }, { "SOA", 6 }, { "PTR", 12 },
        { "MX", 15 }, { "TXT", 16 }, { "AAAA", 28 }, { "SRV", 33 }, { "ANY", 255 },
    };
    size_t i;

    if (name == NULL)
        return 0;
    for (i = 0; i < sizeof(types) / sizeof(types[0]); i++)
        if (!strcasecmp(name, types[i].n))
            return types[i].c;
    return 0;
}

static int dns_encode_name(const char *name, unsigned char *out, int outn)
{
    int o = 0;
    const char *p = name;

    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);

        if (len == 0) {
            p++;
            continue;
        }
        if (len > 63 || o + 1 + (int)len + 1 > outn)
            return -1;
        out[o++] = (unsigned char)len;
        memcpy(out + o, p, len);
        o += (int)len;
        if (dot == NULL)
            break;
        p = dot + 1;
    }
    if (o + 1 > outn)
        return -1;
    out[o++] = 0;
    return o;
}

/* Sends a DNS query to the given server (or the configured upstream servers
 * when server is NULL) and prints the answers. Returns the number of answers
 * printed, or -1 on error with err filled in. */
int services_dns_lookup(const char *name, const char *type_name,
                        const char *server, char *err, size_t errn)
{
    unsigned char query[512], resp[DNS_MAX_PACKET];
    char upstreams[RW_MAX_DNS_SERVERS][64];
    char data[512];
    char clean[256];
    uint16_t qtype;
    int qlen, nlen, n, i, an, rcode, off, printed = 0, rlen = 0;
    int nup = 0;

    qtype = dns_type_code(type_name ? type_name : "A");
    if (qtype == 0) {
        snprintf(err, errn, "unknown record type: %s", type_name);
        return -1;
    }
    rw_strlcpy(clean, name, sizeof(clean));
    {
        size_t l = strlen(clean);
        while (l > 0 && clean[l - 1] == '.')
            clean[--l] = '\0';
    }
    if (clean[0] == '\0') {
        snprintf(err, errn, "name is required");
        return -1;
    }
    memset(query, 0, sizeof(query));
    {
        unsigned int id = (unsigned int)time(NULL) ^ ((unsigned int)getpid() << 8);
        query[0] = (unsigned char)(id >> 8);
        query[1] = (unsigned char)id;
    }
    query[2] = 0x01; /* RD */
    query[5] = 1;    /* QDCOUNT = 1 */
    nlen = dns_encode_name(clean, query + 12, sizeof(query) - 12 - 4);
    if (nlen < 0) {
        snprintf(err, errn, "bad name: %s", name);
        return -1;
    }
    qlen = 12 + nlen;
    query[qlen++] = (unsigned char)(qtype >> 8);
    query[qlen++] = (unsigned char)qtype;
    query[qlen++] = 0;
    query[qlen++] = 1; /* IN */

    if (server == NULL || server[0] == '\0')
        nup = dns_upstreams(upstreams, RW_MAX_DNS_SERVERS);
    if (nup == 0) {
        if (server == NULL || server[0] == '\0') {
            snprintf(err, errn, "no DNS server configured (use server=)");
            return -1;
        }
        {
            /* server=IP or server=IP:port (the port override is handy for
             * local test resolvers and non-standard setups). */
            char srv[80];
            char *colon;
            int port = DNS_PORT;

            rw_strlcpy(srv, server, sizeof(srv));
            colon = strchr(srv, ':');
            if (colon != NULL && strchr(colon + 1, ':') == NULL) {
                *colon = '\0';
                port = atoi(colon + 1);
            }
            n = dns_udp_query_port(srv, port, query, qlen, resp, sizeof(resp));
            if (n > 0)
                rlen = n;
        }
    } else {
        for (i = 0; i < nup && rlen <= 0; i++)
            rlen = dns_udp_query(upstreams[i], query, qlen, resp, sizeof(resp));
    }
    if (rlen < 12) {
        snprintf(err, errn, "no response from DNS server");
        return -1;
    }
    rcode = resp[3] & 0x0f;
    if (rcode != 0) {
        static const char *const names[] = {
            "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"
        };
        snprintf(err, errn, "%s", rcode < 6 ? names[rcode] : "DNS error");
        return -1;
    }
    an = (resp[6] << 8) | resp[7];
    off = 12;
    off = dns_skip_name(resp, rlen, off);
    if (off < 0 || off + 4 > rlen) {
        snprintf(err, errn, "malformed DNS response");
        return -1;
    }
    off += 4;
    printf("%-28s %-6s %-44s %s\n", "NAME", "TYPE", "DATA", "TTL");
    for (i = 0; i < an; i++) {
        char owner[256];
        int type, cls, rr_off, rd_start;
        uint32_t ttl, rdlen;

        /* dns_read_name() only yields the text; dns_skip_name() gives the
         * offset right after the (possibly compressed) owner name. */
        owner[0] = '\0';
        dns_read_name(resp, rlen, off, owner, sizeof(owner));
        rd_start = dns_skip_name(resp, rlen, off);
        if (rd_start < 0 || rd_start + 10 > rlen)
            break;
        type = (resp[rd_start] << 8) | resp[rd_start + 1];
        cls = (resp[rd_start + 2] << 8) | resp[rd_start + 3];
        ttl = ((uint32_t)resp[rd_start + 4] << 24) | ((uint32_t)resp[rd_start + 5] << 16) |
              ((uint32_t)resp[rd_start + 6] << 8) | resp[rd_start + 7];
        rdlen = ((uint32_t)resp[rd_start + 8] << 8) | resp[rd_start + 9];
        rr_off = rd_start + 10;
        off = rr_off + (int)rdlen;
        if (off > rlen)
            break;
        (void)cls;
        data[0] = '\0';
        if (type == 1 && rdlen == 4) {
            inet_ntop(AF_INET, resp + rr_off, data, sizeof(data));
        } else if (type == 28 && rdlen == 16) {
            inet_ntop(AF_INET6, resp + rr_off, data, sizeof(data));
        } else if (type == 2 || type == 5 || type == 12) {
            dns_read_name(resp, rlen, rr_off, data, sizeof(data));
        } else if (type == 15 && rdlen >= 3) {
            char host[256];
            dns_read_name(resp, rlen, rr_off + 2, host, sizeof(host));
            snprintf(data, sizeof(data), "%u %s",
                     (unsigned)((resp[rr_off] << 8) | resp[rr_off + 1]), host);
        } else if (type == 33 && rdlen >= 7) {
            char host[256];
            dns_read_name(resp, rlen, rr_off + 6, host, sizeof(host));
            snprintf(data, sizeof(data), "%u %u %u %s",
                     (unsigned)((resp[rr_off] << 8) | resp[rr_off + 1]),
                     (unsigned)((resp[rr_off + 2] << 8) | resp[rr_off + 3]),
                     (unsigned)((resp[rr_off + 4] << 8) | resp[rr_off + 5]), host);
        } else if (type == 16) {
            /* TXT: one or more length-prefixed character strings. */
            int p = rr_off;
            size_t used = 0;
            while (p < rr_off + (int)rdlen && resp[p] > 0) {
                int l = resp[p];
                if (p + 1 + l > rr_off + (int)rdlen)
                    break;
                if (used + 1 < sizeof(data)) {
                    size_t copy = (size_t)l;
                    if (used + copy + 1 >= sizeof(data))
                        copy = sizeof(data) - used - 2;
                    memcpy(data + used, resp + p + 1, copy);
                    used += copy;
                    data[used] = '\0';
                }
                p += 1 + l;
            }
        } else {
            snprintf(data, sizeof(data), "(%u bytes)", (unsigned)rdlen);
        }
        printf("%-28s %-6s %-44s %us\n", owner[0] ? owner : clean,
               dns_type_name((uint16_t)type), data, (unsigned)ttl);
        printed++;
    }
    if (printed == 0) {
        snprintf(err, errn, "no records of type %s for %s",
                 dns_type_name(qtype), clean);
        return -1;
    }
    return printed;
}

static void dns_udp_serve(int fd, int family)
{
    for (;;) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        unsigned char query[DNS_MAX_PACKET], resp[DNS_MAX_PACKET];
        ssize_t n;
        int rn, allowed;

        flen = sizeof(from);
        n = recvfrom(fd, query, sizeof(query), 0,
                     (struct sockaddr *)&from, &flen);
        if (n <= 0)
            continue;
        if (family == AF_INET6)
            allowed = dns_client_allowed(family,
                        &((struct sockaddr_in6 *)&from)->sin6_addr);
        else
            allowed = dns_client_allowed(family,
                        &((struct sockaddr_in *)&from)->sin_addr);
        rn = dns_process(query, (int)n, resp, sizeof(resp), allowed);
        if (rn > 0)
            sendto(fd, resp, (size_t)rn, 0,
                   (struct sockaddr *)&from, flen);
    }
}

static int dns_open_udp(int family)
{
    int fd = socket(family, SOCK_DGRAM, 0);
    int one = 1;

    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (family == AF_INET6) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
        {
            struct sockaddr_in6 addr;
            memset(&addr, 0, sizeof(addr));
            addr.sin6_family = AF_INET6;
            addr.sin6_addr = in6addr_any;
            addr.sin6_port = htons(DNS_PORT);
            if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
                close(fd);
                return -1;
            }
        }
    } else {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        addr.sin_port = htons(DNS_PORT);
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

static void *dns_udp_thread(void *arg)
{
    int fd;

    (void)arg;
    fd = dns_open_udp(AF_INET);
    if (fd < 0) {
        rw_log(2, "dns", "cannot bind UDP 53: %s", strerror(errno));
        return NULL;
    }
    rw_log(0, "dns", "UDP server listening on port 53");
    dns_udp_serve(fd, AF_INET);
    return NULL;
}

static void *dns_udp6_thread(void *arg)
{
    int fd;

    (void)arg;
    fd = dns_open_udp(AF_INET6);
    if (fd < 0) {
        rw_log(1, "dns", "IPv6 UDP server not available on port 53: %s",
               strerror(errno));
        return NULL;
    }
    rw_log(0, "dns", "UDP server listening on port 53 (IPv6)");
    dns_udp_serve(fd, AF_INET6);
    return NULL;
}

static int tcp_read_full(int fd, void *buf, size_t n)
{
    size_t done = 0;

    while (done < n) {
        ssize_t r = recv(fd, (char *)buf + done, n - done, 0);
        if (r <= 0)
            return -1;
        done += (size_t)r;
    }
    return 0;
}

static int tcp_write_full(int fd, const void *buf, size_t n)
{
    size_t done = 0;

    while (done < n) {
        ssize_t r = send(fd, (const char *)buf + done, n - done, 0);
        if (r <= 0)
            return -1;
        done += (size_t)r;
    }
    return 0;
}

static void dns_tcp_serve(int fd, int family)
{
    for (;;) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        int c, qlen, rn, allowed;
        struct timeval tv;
        unsigned char hdr[2], query[DNS_MAX_PACKET], resp[DNS_MAX_PACKET];

        flen = sizeof(from);
        c = accept(fd, (struct sockaddr *)&from, &flen);
        if (c < 0)
            continue;
        if (family == AF_INET6)
            allowed = dns_client_allowed(family,
                        &((struct sockaddr_in6 *)&from)->sin6_addr);
        else
            allowed = dns_client_allowed(family,
                        &((struct sockaddr_in *)&from)->sin_addr);
        tv.tv_sec = 3;
        tv.tv_usec = 0;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (tcp_read_full(c, hdr, 2) != 0) {
            close(c);
            continue;
        }
        qlen = (hdr[0] << 8) | hdr[1];
        if (qlen < 12 || qlen > DNS_MAX_PACKET ||
            tcp_read_full(c, query, (size_t)qlen) != 0) {
            close(c);
            continue;
        }
        rn = dns_process(query, qlen, resp, sizeof(resp), allowed);
        if (rn > 0) {
            hdr[0] = (unsigned char)(rn >> 8);
            hdr[1] = (unsigned char)(rn & 0xff);
            if (tcp_write_full(c, hdr, 2) == 0)
                tcp_write_full(c, resp, (size_t)rn);
        }
        close(c);
    }
}

static int dns_open_tcp(int family)
{
    int fd = socket(family, SOCK_STREAM, 0);
    int one = 1;

    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (family == AF_INET6) {
        struct sockaddr_in6 addr;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
        memset(&addr, 0, sizeof(addr));
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = in6addr_any;
        addr.sin6_port = htons(DNS_PORT);
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
            listen(fd, 4) != 0) {
            close(fd);
            return -1;
        }
    } else {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        addr.sin_port = htons(DNS_PORT);
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
            listen(fd, 4) != 0) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

static void *dns_tcp_thread(void *arg)
{
    int fd;

    (void)arg;
    fd = dns_open_tcp(AF_INET);
    if (fd < 0) {
        rw_log(2, "dns", "cannot bind TCP 53: %s", strerror(errno));
        return NULL;
    }
    rw_log(0, "dns", "TCP server listening on port 53");
    dns_tcp_serve(fd, AF_INET);
    return NULL;
}

static void *dns_tcp6_thread(void *arg)
{
    int fd;

    (void)arg;
    fd = dns_open_tcp(AF_INET6);
    if (fd < 0) {
        rw_log(1, "dns", "IPv6 TCP server not available on port 53: %s",
               strerror(errno));
        return NULL;
    }
    rw_log(0, "dns", "TCP server listening on port 53 (IPv6)");
    dns_tcp_serve(fd, AF_INET6);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* DHCP packet helpers                                                 */
/* ------------------------------------------------------------------ */

struct dhcp_msg {
    uint8_t op;
    uint8_t htype;
    uint8_t hlen;
    uint8_t hops;
    uint32_t xid;
    uint16_t secs;
    uint16_t flags;
    uint32_t ciaddr;
    uint32_t yiaddr;
    uint32_t siaddr;
    uint32_t giaddr;
    uint8_t chaddr[16];
    uint8_t sname[64];
    uint8_t file[128];
    uint32_t cookie;
    uint8_t options[312];
} __attribute__((packed));

static const uint8_t *dhcp_opt(const struct dhcp_msg *m, int len, uint8_t code,
                               int *olen)
{
    const uint8_t *p = m->options;
    const uint8_t *end = (const uint8_t *)m + len;

    while (p < end) {
        uint8_t c = *p++;
        uint8_t l;
        if (c == 0)
            continue;
        if (c == 255)
            break;
        if (p >= end)
            break;
        l = *p++;
        if (p + l > end)
            break;
        if (c == code) {
            *olen = l;
            return p;
        }
        p += l;
    }
    return NULL;
}

static uint8_t dhcp_msg_type(const struct dhcp_msg *m, int len)
{
    int l = 0;
    const uint8_t *p = dhcp_opt(m, len, 53, &l);
    return (p != NULL && l >= 1) ? p[0] : 0;
}

static int opt_put_u8(uint8_t *p, int n, uint8_t code, uint8_t v)
{
    if (n + 3 > 312)
        return n;
    p[n++] = code;
    p[n++] = 1;
    p[n++] = v;
    return n;
}

static int opt_put_u32(uint8_t *p, int n, uint8_t code, uint32_t v)
{
    if (n + 6 > 312)
        return n;
    p[n++] = code;
    p[n++] = 4;
    v = htonl(v);
    memcpy(p + n, &v, 4);
    return n + 4;
}

static int opt_put_bytes(uint8_t *p, int n, uint8_t code, const void *v, uint8_t len)
{
    if (n + 2 + len > 312)
        return n;
    p[n++] = code;
    p[n++] = len;
    memcpy(p + n, v, len);
    return n + len;
}

static int dhcp_pack_ip_list(const char *list, uint8_t *out, int max)
{
    int count = 0;
    const char *p = list;

    if (list == NULL)
        return 0;
    while (*p && count < max) {
        char item[32];
        size_t len = 0;
        uint32_t ip;

        while (*p == ',' || *p == ' ' || *p == '\t')
            p++;
        if (*p == '\0')
            break;
        while (*p && *p != ',' && *p != ' ' && *p != '\t' &&
               len < sizeof(item) - 1)
            item[len++] = *p++;
        item[len] = '\0';
        if (rw_parse_ipv4(item, &ip) == 0) {
            out[count * 4] = (uint8_t)(ip >> 24);
            out[count * 4 + 1] = (uint8_t)(ip >> 16);
            out[count * 4 + 2] = (uint8_t)(ip >> 8);
            out[count * 4 + 3] = (uint8_t)ip;
            count++;
        }
    }
    return count;
}

static int dhcp_std_opt_code(int code)
{
    switch (code) {
    case 1: case 3: case 6: case 12: case 15: case 28:
    case 42: case 51: case 53: case 54: case 58: case 59:
        return 1;
    }
    return 0;
}

/* Decode a configured option value: 0x-prefixed hex bytes or literal text. */
static int dhcp_option_bytes(const char *value, uint8_t *out, int *outn)
{
    size_t len;

    if (value == NULL || value[0] == '\0')
        return -1;
    len = strlen(value);
    if (value[0] == '0' && (value[1] == 'x' || value[1] == 'X')) {
        size_t i, hex = len - 2;
        if (hex < 2 || hex % 2 != 0 || hex / 2 > 255)
            return -1;
        for (i = 0; i < hex; i++) {
            unsigned char c = (unsigned char)value[2 + i];
            if (!isxdigit(c))
                return -1;
        }
        for (i = 0; i < hex / 2; i++) {
            unsigned int b = 0;
            char pair[3];
            pair[0] = value[2 + i * 2];
            pair[1] = value[3 + i * 2];
            pair[2] = '\0';
            sscanf(pair, "%2x", &b);
            out[i] = (uint8_t)b;
        }
        *outn = (int)(hex / 2);
        return 0;
    }
    if (len > 255)
        return -1;
    memcpy(out, value, len);
    *outn = (int)len;
    return 0;
}

static int dhcp_send_reply(int fd, const struct dhcp_msg *req, int reqlen,
                           uint8_t type, uint32_t yiaddr, uint32_t server,
                           uint32_t mask, uint32_t gateway, const char *dns_list,
                           const char *domain, const char *ntp_list,
                           int lease_time, const char *hostname,
                           const rw_dhcp_option *opts, int nopts)
{
    struct dhcp_msg rep;
    struct sockaddr_in dst;
    int n = 0;

    (void)reqlen;
    memset(&rep, 0, sizeof(rep));
    rep.op = 2;
    rep.htype = 1;
    rep.hlen = 6;
    rep.xid = req->xid;
    rep.flags = req->flags;
    rep.yiaddr = htonl(yiaddr);
    rep.siaddr = htonl(server);
    memcpy(rep.chaddr, req->chaddr, 16);
    rep.cookie = htonl(DHCP_MAGIC);
    n = opt_put_u8(rep.options, n, 53, type);
    n = opt_put_u32(rep.options, n, 54, server);
    if (type != 6) {
        int prefix = rw_mask_to_prefix(mask);
        if (prefix < 0)
            prefix = 24;
        n = opt_put_u32(rep.options, n, 51, (uint32_t)lease_time);
        n = opt_put_u32(rep.options, n, 1, mask);
        n = opt_put_u32(rep.options, n, 3, gateway);
        {
            uint8_t list[32 * 4];
            int cnt = dhcp_pack_ip_list(dns_list, list, 32);
            if (cnt == 0)
                cnt = dhcp_pack_ip_list(NULL, list, 0);
            if (cnt > 0)
                n = opt_put_bytes(rep.options, n, 6, list, (uint8_t)(cnt * 4));
            else
                n = opt_put_u32(rep.options, n, 6, server);
            if (domain != NULL && domain[0] != '\0')
                n = opt_put_bytes(rep.options, n, 15, domain,
                                  (uint8_t)strlen(domain));
            cnt = dhcp_pack_ip_list(ntp_list, list, 32);
            if (cnt > 0)
                n = opt_put_bytes(rep.options, n, 42, list, (uint8_t)(cnt * 4));
        }
        n = opt_put_u32(rep.options, n, 28, broadcast_of(yiaddr, prefix));
        n = opt_put_u32(rep.options, n, 58, (uint32_t)(lease_time / 2));
        n = opt_put_u32(rep.options, n, 59, (uint32_t)(lease_time * 7 / 8));
        if (hostname != NULL && hostname[0] != '\0')
            n = opt_put_bytes(rep.options, n, 12, hostname,
                              (uint8_t)strlen(hostname));
        if (opts != NULL) {
            int oi, oj;
            for (oi = 0; oi < nopts; oi++) {
                uint8_t bytes[256];
                int blen = 0, dup = 0;

                if (opts[oi].disabled || opts[oi].code < 1 || opts[oi].code > 254)
                    continue;
                if (dhcp_std_opt_code(opts[oi].code))
                    continue;
                for (oj = 0; oj < oi; oj++) {
                    if (!opts[oj].disabled && opts[oj].code == opts[oi].code) {
                        dup = 1;
                        break;
                    }
                }
                if (dup)
                    continue;
                if (dhcp_option_bytes(opts[oi].value, bytes, &blen) != 0 || blen <= 0)
                    continue;
                if (n + 2 + blen + 1 > 312)
                    break;
                n = opt_put_bytes(rep.options, n, (uint8_t)opts[oi].code,
                                  bytes, (uint8_t)blen);
            }
        }
    }
    if (n + 1 <= 312)
        rep.options[n++] = 255;

    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(DHCP_CLIENT_PORT);
    dst.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    if (sendto(fd, &rep, sizeof(rep), 0, (struct sockaddr *)&dst,
               sizeof(dst)) < 0)
        return -1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* DHCP server                                                         */
/* ------------------------------------------------------------------ */

typedef struct {
    char osname[64];
    int fd;
} srv_sock;

static srv_sock g_srv_socks[RW_MAX_DHCP_SERVER];

static int lease_find_mac_locked(const unsigned char mac[6])
{
    int i;

    for (i = 0; i < g_cfg.nleases; i++) {
        if (g_cfg.leases[i].used && !memcmp(g_cfg.leases[i].mac, mac, 6))
            return i;
    }
    return -1;
}

static int lease_find_ip_locked(uint32_t ip, const unsigned char mac[6])
{
    int i;

    for (i = 0; i < g_cfg.nleases; i++) {
        if (!g_cfg.leases[i].used)
            continue;
        if (g_cfg.leases[i].expires != 0 && g_cfg.leases[i].expires <= time(NULL))
            continue;
        if (g_cfg.leases[i].address == ip &&
            memcmp(g_cfg.leases[i].mac, mac, 6) != 0)
            return i;
    }
    return -1;
}

static int static_ip_used_locked(uint32_t ip)
{
    int i;

    for (i = 0; i < g_cfg.naddrs; i++) {
        char tmp[64];
        char *slash;
        uint32_t a;

        if (g_cfg.addrs[i].disabled)
            continue;
        rw_strlcpy(tmp, g_cfg.addrs[i].address, sizeof(tmp));
        slash = strchr(tmp, '/');
        if (slash)
            *slash = '\0';
        if (rw_parse_ipv4(tmp, &a) == 0 && a == ip)
            return 1;
    }
    return 0;
}

static uint32_t pick_lease(const unsigned char mac[6], uint32_t requested,
                           uint32_t start, uint32_t end, uint32_t server,
                           int prefix)
{
    int idx;
    int i;
    uint32_t bcast = broadcast_of(server, prefix);
    time_t now = time(NULL);

    config_lock();
    idx = lease_find_mac_locked(mac);
    if (idx >= 0 && g_cfg.leases[idx].expires == 0) {
        /* Static reservation: always handed out, even outside the pool. */
        uint32_t ip = g_cfg.leases[idx].address;
        config_unlock();
        return ip;
    }
    if (idx >= 0 && g_cfg.leases[idx].expires > now &&
        ip_in_pool(g_cfg.leases[idx].address, start, end)) {
        uint32_t ip = g_cfg.leases[idx].address;
        config_unlock();
        return ip;
    }
    if (requested >= start && requested <= end && requested != server &&
        requested != bcast &&
        lease_find_ip_locked(requested, mac) < 0 &&
        !static_ip_used_locked(requested)) {
        config_unlock();
        return requested;
    }
    for (i = 0; i <= (int)(end - start); i++) {
        uint32_t ip = start + (uint32_t)i;
        if (ip == server || ip == bcast)
            continue;
        if (lease_find_ip_locked(ip, mac) >= 0)
            continue;
        if (static_ip_used_locked(ip))
            continue;
        config_unlock();
        return ip;
    }
    config_unlock();
    return 0;
}

static void lease_commit(const unsigned char mac[6], uint32_t ip,
                         const char *hostname, int lease_time)
{
    int idx;
    int i;
    time_t now = time(NULL);

    config_lock();
    idx = lease_find_mac_locked(mac);
    if (idx < 0) {
        for (i = 0; i < g_cfg.nleases; i++) {
            if (!g_cfg.leases[i].used) {
                idx = i;
                break;
            }
        }
        if (idx < 0 && g_cfg.nleases < RW_MAX_LEASE)
            idx = g_cfg.nleases++;
    }
    if (idx >= 0) {
        int is_static = g_cfg.leases[idx].used && g_cfg.leases[idx].expires == 0;
        g_cfg.leases[idx].used = 1;
        if (!is_static) {
            g_cfg.leases[idx].address = ip;
            g_cfg.leases[idx].expires = now + lease_time;
        }
        memcpy(g_cfg.leases[idx].mac, mac, 6);
        if (hostname != NULL && !is_static)
            rw_strlcpy(g_cfg.leases[idx].hostname, hostname,
                       sizeof(g_cfg.leases[idx].hostname));
        if (config_save() != 0)
            rw_log(1, "dhcp", "cannot persist lease: %s", strerror(errno));
    }
    config_unlock();
}

static void lease_release(const unsigned char mac[6])
{
    int idx;

    config_lock();
    idx = lease_find_mac_locked(mac);
    if (idx >= 0 && g_cfg.leases[idx].expires != 0) {
        /* Static reservations survive a DHCP release. */
        g_cfg.leases[idx].used = 0;
        if (config_save() != 0)
            rw_log(1, "dhcp", "cannot persist lease release: %s",
                   strerror(errno));
    }
    config_unlock();
}

/* Resolve option set names (comma separated) into option copies. Must be
 * called with config_lock held. */
static int dhcp_collect_options(const char *setnames, rw_dhcp_option *out,
                                int nout)
{
    char tmp[256];
    char *p, *save = NULL;
    int n = 0;

    if (setnames == NULL || setnames[0] == '\0')
        return 0;
    rw_strlcpy(tmp, setnames, sizeof(tmp));
    for (p = strtok_r(tmp, ",", &save); p != NULL;
         p = strtok_r(NULL, ",", &save)) {
        char tmp2[256];
        char *q, *save2 = NULL;
        rw_dhcp_option_set *os = NULL;
        int si;

        rw_trim(p);
        if (!p[0])
            continue;
        for (si = 0; si < g_cfg.ndhcp_option_sets; si++) {
            if (!strcmp(g_cfg.dhcp_option_sets[si].name, p)) {
                if (!g_cfg.dhcp_option_sets[si].disabled)
                    os = &g_cfg.dhcp_option_sets[si];
                break;
            }
        }
        if (os == NULL)
            continue;
        rw_strlcpy(tmp2, os->options, sizeof(tmp2));
        for (q = strtok_r(tmp2, ",", &save2); q != NULL;
             q = strtok_r(NULL, ",", &save2)) {
            int oi, dup = 0;
            rw_trim(q);
            if (!q[0])
                continue;
            for (oi = 0; oi < g_cfg.ndhcp_options; oi++) {
                if (!strcmp(g_cfg.dhcp_options[oi].name, q)) {
                    int k;
                    if (g_cfg.dhcp_options[oi].disabled)
                        break;
                    for (k = 0; k < n; k++) {
                        if (!strcmp(out[k].name, q)) {
                            dup = 1;
                            break;
                        }
                    }
                    if (!dup && n < nout)
                        out[n++] = g_cfg.dhcp_options[oi];
                    break;
                }
            }
        }
    }
    return n;
}

static void dhcp_handle_server(int fd, const rw_dhcp_server *srv,
                               const char *osname, uint32_t server_ip,
                               int prefix, const struct dhcp_msg *req,
                               int reqlen)
{
    uint8_t type = dhcp_msg_type(req, reqlen);
    uint8_t mac[6];
    uint32_t start, end, requested = 0, mask;
    uint32_t gateway;
    uint32_t ip;
    int l = 0;
    const uint8_t *p;
    char hostname[64] = "";
    char dns_buf[128], ntp_buf[128], server_str[32];
    char domain_buf[64] = "";
    rw_dhcp_network net;
    int have_net = 0, best_prefix = -1, ni;
    int lease_time = srv->lease_time > 0 ? srv->lease_time : 3600;
    rw_dhcp_option opts[RW_MAX_DHCP_OPTION];
    int nopts = 0;

    if (type == 0 || req->op != 1 || req->hlen != 6)
        return;
    memcpy(mac, req->chaddr, 6);
    if (rw_parse_pool(srv->pool, &start, &end) != 0)
        return;
    mask = rw_prefix_to_mask(prefix);
    config_lock();
    for (ni = 0; ni < g_cfg.ndhcp_networks; ni++) {
        rw_dhcp_network *cand = &g_cfg.dhcp_networks[ni];
        char tmp[64];
        char *slash;
        uint32_t nip, nmask;
        int nprefix = 32;

        if (cand->disabled)
            continue;
        rw_strlcpy(tmp, cand->address, sizeof(tmp));
        slash = strchr(tmp, '/');
        if (slash != NULL) {
            *slash = '\0';
            nprefix = atoi(slash + 1);
        }
        if (rw_parse_ipv4(tmp, &nip) != 0 || nprefix < 0 || nprefix > 32)
            continue;
        nmask = rw_prefix_to_mask(nprefix);
        if ((server_ip & nmask) == (nip & nmask) && nprefix > best_prefix) {
            best_prefix = nprefix;
            net = *cand;
            have_net = 1;
        }
    }
    nopts = dhcp_collect_options(srv->dhcp_option_set, opts,
                                 RW_MAX_DHCP_OPTION);
    if (have_net)
        nopts += dhcp_collect_options(net.dhcp_option_set, opts + nopts,
                                      RW_MAX_DHCP_OPTION - nopts);
    config_unlock();
    fmt_ip(server_ip, server_str, sizeof(server_str));
    gateway = server_ip;
    if (srv->gateway[0])
        rw_parse_ipv4(srv->gateway, &gateway);
    rw_strlcpy(dns_buf, srv->dns_server[0] ? srv->dns_server : server_str,
               sizeof(dns_buf));
    ntp_buf[0] = '\0';
    if (have_net) {
        uint32_t g;
        if (net.gateway[0] && rw_parse_ipv4(net.gateway, &g) == 0)
            gateway = g;
        if (net.dns_server[0])
            rw_strlcpy(dns_buf, net.dns_server, sizeof(dns_buf));
        if (net.ntp_server[0])
            rw_strlcpy(ntp_buf, net.ntp_server, sizeof(ntp_buf));
        rw_strlcpy(domain_buf, net.domain, sizeof(domain_buf));
    }
    p = dhcp_opt(req, reqlen, 50, &l);
    if (p != NULL && l == 4)
        requested = ntohl(*(const uint32_t *)p);
    p = dhcp_opt(req, reqlen, 12, &l);
    if (p != NULL && l > 0) {
        int n = l < (int)sizeof(hostname) - 1 ? l : (int)sizeof(hostname) - 1;
        memcpy(hostname, p, (size_t)n);
        hostname[n] = '\0';
    }
    if (req->ciaddr != 0)
        requested = ntohl(req->ciaddr);

    if (type == 1) {
        ip = pick_lease(mac, requested, start, end, server_ip, prefix);
        if (ip != 0)
            dhcp_send_reply(fd, req, reqlen, 2, ip, server_ip, mask, gateway,
                            dns_buf, domain_buf, ntp_buf, lease_time, hostname,
                            opts, nopts);
        return;
    }
    if (type == 3) {
        p = dhcp_opt(req, reqlen, 54, &l);
        if (p != NULL && l == 4) {
            uint32_t sid = ntohl(*(const uint32_t *)p);
            if (sid != server_ip)
                return;
        }
        ip = pick_lease(mac, requested, start, end, server_ip, prefix);
        if (ip == 0 || (requested != 0 && requested != ip)) {
            dhcp_send_reply(fd, req, reqlen, 6, 0, server_ip, mask, gateway,
                            dns_buf, domain_buf, ntp_buf, lease_time, hostname,
                            opts, nopts);
            return;
        }
        dhcp_send_reply(fd, req, reqlen, 5, ip, server_ip, mask, gateway,
                        dns_buf, domain_buf, ntp_buf, lease_time, hostname,
                        opts, nopts);
        {
            char ipstr[32], err[128];
            fmt_ip(ip, ipstr, sizeof(ipstr));
            if (net_neigh_add(osname, ipstr, mac, err, sizeof(err)) != 0)
                rw_log(1, "dhcp", "cannot add neighbor %s: %s", ipstr, err);
        }
        lease_commit(mac, ip, hostname, lease_time);
        return;
    }
    if (type == 7) {
        lease_release(mac);
    } else if (type == 4) {
        lease_release(mac);
    }
}

static int dhcp_srv_socket(const char *osname)
{
    struct sockaddr_in addr;
    int fd;
    int one = 1;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    if (net_socket_bind_device(fd, osname) != 0) {
        close(fd);
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(DHCP_SERVER_PORT);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void *dhcp_server_thread(void *arg)
{
    (void)arg;
    for (;;) {
        rw_dhcp_server srvs[RW_MAX_DHCP_SERVER];
        char osnames[RW_MAX_DHCP_SERVER][64];
        int n = 0, i, j;
        int used[RW_MAX_DHCP_SERVER] = { 0 };
        int map[RW_MAX_DHCP_SERVER] = { 0 };
        struct pollfd pfds[RW_MAX_DHCP_SERVER];
        int nfds = 0;

        config_lock();
        for (i = 0; i < g_cfg.ndhcp_servers && n < RW_MAX_DHCP_SERVER; i++) {
            rw_iface *ifp;
            /* DHCP server is a licensed feature (basic and above, or trial). */
            if (!license_has_feature("dhcp-server"))
                break;
            if (g_cfg.dhcp_servers[i].disabled)
                continue;
            ifp = config_find_if(g_cfg.dhcp_servers[i].interface);
            if (ifp == NULL)
                continue;
            srvs[n] = g_cfg.dhcp_servers[i];
            rw_strlcpy(osnames[n], ifp->osname, sizeof(osnames[n]));
            {
                uint32_t ps, pe;
                if (config_resolve_pool(srvs[n].pool, &ps, &pe) == 0) {
                    snprintf(srvs[n].pool, sizeof(srvs[n].pool),
                             "%u.%u.%u.%u-%u.%u.%u.%u",
                             (ps >> 24) & 0xff, (ps >> 16) & 0xff,
                             (ps >> 8) & 0xff, ps & 0xff, (pe >> 24) & 0xff,
                             (pe >> 16) & 0xff, (pe >> 8) & 0xff, pe & 0xff);
                } else {
                    srvs[n].pool[0] = '\0';
                }
            }
            n++;
        }
        config_unlock();

        for (i = 0; i < n; i++) {
            int found = -1;
            for (j = 0; j < RW_MAX_DHCP_SERVER; j++) {
                if (g_srv_socks[j].fd >= 0 &&
                    !strcmp(g_srv_socks[j].osname, osnames[i])) {
                    found = j;
                    break;
                }
            }
            if (found < 0) {
                for (j = 0; j < RW_MAX_DHCP_SERVER; j++) {
                    if (g_srv_socks[j].fd < 0) {
                        int fd = dhcp_srv_socket(osnames[i]);
                        if (fd >= 0) {
                            g_srv_socks[j].fd = fd;
                            rw_strlcpy(g_srv_socks[j].osname, osnames[i],
                                       sizeof(g_srv_socks[j].osname));
                            found = j;
                            rw_log(0, "dhcp", "server listening on %s",
                                   osnames[i]);
                        }
                        break;
                    }
                }
            }
            if (found >= 0) {
                used[found] = 1;
                map[nfds] = found;
                pfds[nfds].fd = g_srv_socks[found].fd;
                pfds[nfds].events = POLLIN;
                nfds++;
            }
        }
        for (j = 0; j < RW_MAX_DHCP_SERVER; j++) {
            if (g_srv_socks[j].fd >= 0 && !used[j]) {
                close(g_srv_socks[j].fd);
                g_srv_socks[j].fd = -1;
                g_srv_socks[j].osname[0] = '\0';
            }
        }
        if (nfds == 0) {
            sleep(1);
            continue;
        }
        if (poll(pfds, (nfds_t)nfds, 1000) <= 0)
            continue;
        for (i = 0; i < nfds; i++) {
            struct dhcp_msg req;
            ssize_t r;
            int s;
            uint32_t server_ip;
            int prefix;

            if (!(pfds[i].revents & POLLIN))
                continue;
            r = recv(pfds[i].fd, &req, sizeof(req), 0);
            if (r < 240)
                continue;
            for (s = 0; s < n; s++) {
                if (!strcmp(g_srv_socks[map[i]].osname, osnames[s]))
                    break;
            }
            if (s >= n)
                continue;
            if (net_iface_ipv4(osnames[s], &server_ip, &prefix) != 0)
                continue;
            dhcp_handle_server(pfds[i].fd, &srvs[s], osnames[s], server_ip,
                               prefix, &req, (int)r);
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* DHCP relay                                                          */
/* ------------------------------------------------------------------ */

typedef struct {
    int cfd; /* client-facing socket bound to <iface>:67 */
    int sfd; /* server-facing socket bound to <giaddr>:67 */
    char key[256];
} relay_sock;

typedef struct {
    char name[64];
    char osname[64];
    char server_str[32];
    struct in_addr server_be;
    uint32_t giaddr; /* host order */
    char key[256];
} relay_rt;

static relay_sock g_relay_socks[RW_MAX_DHCP_RELAY];

static int relay_open_sockets(const relay_rt *rc, int *cfd_out, int *sfd_out)
{
    struct sockaddr_in addr;
    int cfd, sfd, one = 1;

    cfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (cfd < 0)
        return -1;
    setsockopt(cfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(cfd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    if (net_socket_bind_device(cfd, rc->osname) != 0) {
        close(cfd);
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(DHCP_SERVER_PORT);
    if (bind(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(cfd);
        return -1;
    }

    sfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sfd < 0) {
        close(cfd);
        return -1;
    }
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(sfd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(rc->giaddr);
    addr.sin_port = htons(DHCP_SERVER_PORT);
    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sfd);
        close(cfd);
        return -1;
    }
    *cfd_out = cfd;
    *sfd_out = sfd;
    return 0;
}

static void *dhcp_relay_thread(void *arg)
{
    (void)arg;
    for (;;) {
        relay_rt rts[RW_MAX_DHCP_RELAY];
        int n = 0, i, j;
        int used[RW_MAX_DHCP_RELAY] = { 0 };
        struct pollfd pfds[RW_MAX_DHCP_RELAY * 2];
        int pslot[RW_MAX_DHCP_RELAY * 2];
        int pkind[RW_MAX_DHCP_RELAY * 2];
        int prt[RW_MAX_DHCP_RELAY * 2];
        int nfds = 0;

        config_lock();
        if (license_has_feature("dhcp-server")) {
            for (i = 0; i < g_cfg.ndhcp_relays && n < RW_MAX_DHCP_RELAY; i++) {
                rw_dhcp_relay *r = &g_cfg.dhcp_relays[i];
                rw_iface *ifp;
                uint32_t la = 0;

                if (r->disabled)
                    continue;
                ifp = config_find_if(r->interface);
                if (ifp == NULL)
                    continue;
                memset(&rts[n], 0, sizeof(rts[n]));
                rw_strlcpy(rts[n].name, r->name, sizeof(rts[n].name));
                rw_strlcpy(rts[n].osname, ifp->osname, sizeof(rts[n].osname));
                rw_strlcpy(rts[n].server_str, r->dhcp_server,
                           sizeof(rts[n].server_str));
                if (inet_pton(AF_INET, r->dhcp_server, &rts[n].server_be) != 1)
                    continue;
                if (r->local_address[0] &&
                    rw_parse_ipv4(r->local_address, &la) == 0)
                    rts[n].giaddr = la;
                n++;
            }
        }
        config_unlock();

        /* Resolve giaddr from the relay interface when no local-address is set. */
        for (i = 0; i < n; ) {
            uint32_t ip;
            int prefix;
            char gi[32], key[256];

            if (rts[i].giaddr == 0) {
                if (net_iface_ipv4(rts[i].osname, &ip, &prefix) != 0) {
                    memmove(&rts[i], &rts[i + 1],
                            sizeof(rts[i]) * (size_t)(n - i - 1));
                    n--;
                    continue;
                }
                rts[i].giaddr = ip;
            }
            fmt_ip(rts[i].giaddr, gi, sizeof(gi));
            snprintf(key, sizeof(key), "%s|%s|%s", rts[i].osname, gi,
                     rts[i].server_str);
            rw_strlcpy(rts[i].key, key, sizeof(rts[i].key));
            i++;
        }

        for (i = 0; i < n; i++) {
            int found = -1;

            for (j = 0; j < RW_MAX_DHCP_RELAY; j++) {
                if (g_relay_socks[j].cfd >= 0 &&
                    !strcmp(g_relay_socks[j].key, rts[i].key)) {
                    found = j;
                    break;
                }
            }
            if (found < 0) {
                for (j = 0; j < RW_MAX_DHCP_RELAY; j++) {
                    if (g_relay_socks[j].cfd < 0) {
                        int cfd, sfd;
                        if (relay_open_sockets(&rts[i], &cfd, &sfd) == 0) {
                            g_relay_socks[j].cfd = cfd;
                            g_relay_socks[j].sfd = sfd;
                            rw_strlcpy(g_relay_socks[j].key, rts[i].key,
                                       sizeof(g_relay_socks[j].key));
                            found = j;
                            rw_log(0, "dhcp",
                                   "relay %s listening on %s -> %s",
                                   rts[i].name, rts[i].osname,
                                   rts[i].server_str);
                        }
                        break;
                    }
                }
            }
            if (found >= 0) {
                used[found] = 1;
                pslot[nfds] = found;
                prt[nfds] = i;
                pkind[nfds] = 0;
                pfds[nfds].fd = g_relay_socks[found].cfd;
                pfds[nfds].events = POLLIN;
                nfds++;
                pslot[nfds] = found;
                prt[nfds] = i;
                pkind[nfds] = 1;
                pfds[nfds].fd = g_relay_socks[found].sfd;
                pfds[nfds].events = POLLIN;
                nfds++;
            }
        }
        for (j = 0; j < RW_MAX_DHCP_RELAY; j++) {
            if (g_relay_socks[j].cfd >= 0 && !used[j]) {
                close(g_relay_socks[j].cfd);
                close(g_relay_socks[j].sfd);
                g_relay_socks[j].cfd = -1;
                g_relay_socks[j].sfd = -1;
                g_relay_socks[j].key[0] = '\0';
            }
        }
        if (nfds == 0) {
            sleep(1);
            continue;
        }
        if (poll(pfds, (nfds_t)nfds, 1000) <= 0)
            continue;
        for (i = 0; i < nfds; i++) {
            relay_rt *rc;
            relay_sock *rs;
            struct dhcp_msg msg;
            struct sockaddr_in from, dst;
            socklen_t fl;
            ssize_t r;

            if (!(pfds[i].revents & POLLIN))
                continue;
            rc = &rts[prt[i]];
            rs = &g_relay_socks[pslot[i]];
            for (;;) {
                fl = sizeof(from);
                r = recvfrom(pfds[i].fd, &msg, sizeof(msg), MSG_DONTWAIT,
                             (struct sockaddr *)&from, &fl);
                if (r < 240)
                    break;
                memset(&dst, 0, sizeof(dst));
                dst.sin_family = AF_INET;
                if (pkind[i] == 0) {
                    if (msg.op != 1 || msg.giaddr != 0)
                        continue;
                    msg.giaddr = htonl(rc->giaddr);
                    if (msg.hops < 16)
                        msg.hops++;
                    dst.sin_port = htons(DHCP_SERVER_PORT);
                    dst.sin_addr = rc->server_be;
                    sendto(rs->sfd, &msg, (size_t)r, 0,
                           (struct sockaddr *)&dst, sizeof(dst));
                } else {
                    if (msg.op != 2)
                        continue;
                    if (ntohl(msg.giaddr) != rc->giaddr)
                        continue;
                    dst.sin_port = htons(DHCP_CLIENT_PORT);
                    if ((ntohs(msg.flags) & 0x8000) || msg.ciaddr == 0)
                        dst.sin_addr.s_addr = htonl(INADDR_BROADCAST);
                    else
                        dst.sin_addr.s_addr = msg.ciaddr;
                    sendto(rs->cfd, &msg, (size_t)r, 0,
                           (struct sockaddr *)&dst, sizeof(dst));
                }
            }
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* DHCP client                                                         */
/* ------------------------------------------------------------------ */

typedef struct {
    uint32_t yiaddr;
    uint32_t mask;
    uint32_t gateway;
    uint32_t dns[RW_MAX_DNS_SERVERS];
    int ndns;
    uint32_t server;
    int lease_time;
} client_offer;

static int dhcp_client_socket(const char *osname)
{
    struct sockaddr_in addr;
    int fd;
    int one = 1;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    if (net_socket_bind_device(fd, osname) != 0) {
        close(fd);
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(DHCP_CLIENT_PORT);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int dhcp_client_send(int fd, const char *osname, uint32_t xid,
                            uint8_t type, uint32_t requested, uint32_t server,
                            const char *hostname)
{
    struct dhcp_msg m;
    struct sockaddr_in dst;
    unsigned char mac[6];
    int n = 0;
    uint8_t params[] = { 1, 3, 6, 15, 28, 51, 58, 59 };

    if (net_iface_mac(osname, mac) != 0)
        return -1;
    memset(&m, 0, sizeof(m));
    m.op = 1;
    m.htype = 1;
    m.hlen = 6;
    m.xid = xid;
    m.flags = htons(0x8000);
    memcpy(m.chaddr, mac, 6);
    m.cookie = htonl(DHCP_MAGIC);
    n = opt_put_u8(m.options, n, 53, type);
    n = opt_put_bytes(m.options, n, 55, params, sizeof(params));
    if (hostname && hostname[0])
        n = opt_put_bytes(m.options, n, 12, hostname,
                          (uint8_t)strlen(hostname));
    if (requested)
        n = opt_put_u32(m.options, n, 50, requested);
    if (server)
        n = opt_put_u32(m.options, n, 54, server);
    m.options[n++] = 255;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(DHCP_SERVER_PORT);
    dst.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    return sendto(fd, &m, sizeof(m), 0, (struct sockaddr *)&dst,
                  sizeof(dst)) < 0 ? -1 : 0;
}

static int dhcp_client_wait(int fd, uint32_t xid, uint8_t want,
                            client_offer *offer)
{
    time_t deadline = time(NULL) + 4;

    while (time(NULL) < deadline) {
        struct pollfd pfd;
        struct dhcp_msg rep;
        ssize_t r;
        int l = 0;
        const uint8_t *p;
        uint8_t type;

        pfd.fd = fd;
        pfd.events = POLLIN;
        if (poll(&pfd, 1, 500) <= 0)
            continue;
        r = recv(fd, &rep, sizeof(rep), 0);
        if (r < 240 || rep.op != 2 || rep.xid != xid)
            continue;
        type = dhcp_msg_type(&rep, (int)r);
        if (type == 6) {
            return -1;
        }
        if (type != want)
            continue;
        memset(offer, 0, sizeof(*offer));
        offer->yiaddr = ntohl(rep.yiaddr);
        offer->mask = 0xffffff00u;
        p = dhcp_opt(&rep, (int)r, 1, &l);
        if (p != NULL && l == 4)
            offer->mask = ntohl(*(const uint32_t *)p);
        p = dhcp_opt(&rep, (int)r, 3, &l);
        if (p != NULL && l >= 4)
            offer->gateway = ntohl(*(const uint32_t *)p);
        p = dhcp_opt(&rep, (int)r, 54, &l);
        if (p != NULL && l == 4)
            offer->server = ntohl(*(const uint32_t *)p);
        else
            offer->server = ntohl(rep.siaddr);
        p = dhcp_opt(&rep, (int)r, 51, &l);
        if (p != NULL && l == 4)
            offer->lease_time = (int)ntohl(*(const uint32_t *)p);
        else
            offer->lease_time = 3600;
        if (offer->lease_time < 60)
            offer->lease_time = 60;
        p = dhcp_opt(&rep, (int)r, 6, &l);
        if (p != NULL) {
            int i;
            for (i = 0; i + 4 <= l && offer->ndns < RW_MAX_DNS_SERVERS; i += 4) {
                offer->dns[offer->ndns++] =
                    ((uint32_t)p[i] << 24) | ((uint32_t)p[i + 1] << 16) |
                    ((uint32_t)p[i + 2] << 8) | p[i + 3];
            }
        }
        if (offer->yiaddr == 0)
            return -1;
        return 0;
    }
    return -1;
}

static int dhcp_client_acquire(const char *osname, const char *hostname,
                               client_offer *offer)
{
    int fd;
    uint32_t xid;
    int ok;

    fd = dhcp_client_socket(osname);
    if (fd < 0)
        return -1;
    if (rw_random_bytes(&xid, sizeof(xid)) != 0)
        xid = (uint32_t)time(NULL) ^ (uint32_t)getpid();
    if (dhcp_client_send(fd, osname, xid, 1, 0, 0, hostname) != 0) {
        close(fd);
        return -1;
    }
    if (dhcp_client_wait(fd, xid, 2, offer) != 0) {
        close(fd);
        return -1;
    }
    if (dhcp_client_send(fd, osname, xid, 3, offer->yiaddr, offer->server,
                         hostname) != 0) {
        close(fd);
        return -1;
    }
    ok = dhcp_client_wait(fd, xid, 5, offer);
    close(fd);
    return ok;
}

static void client_remove_dynamic(const char *iface)
{
    int i;

    for (i = g_cfg.naddrs - 1; i >= 0; i--) {
        if (g_cfg.addrs[i].dynamic &&
            !strcmp(g_cfg.addrs[i].iface, iface)) {
            memmove(&g_cfg.addrs[i], &g_cfg.addrs[i + 1],
                    sizeof(g_cfg.addrs[0]) * (size_t)(g_cfg.naddrs - i - 1));
            g_cfg.naddrs--;
        }
    }
    for (i = g_cfg.nroutes - 1; i >= 0; i--) {
        if (g_cfg.routes[i].dynamic &&
            !strcmp(g_cfg.routes[i].owner, iface)) {
            memmove(&g_cfg.routes[i], &g_cfg.routes[i + 1],
                    sizeof(g_cfg.routes[0]) * (size_t)(g_cfg.nroutes - i - 1));
            g_cfg.nroutes--;
        }
    }
}

static void dhcp_client_apply(rw_dhcp_client *c, const char *osname,
                              const client_offer *offer)
{
    char cidr[64], gw[32], dns[256] = "";
    char err[128];
    int prefix = rw_mask_to_prefix(offer->mask);
    int i;

    if (prefix < 0)
        prefix = 24;
    fmt_ip(offer->yiaddr, cidr, sizeof(cidr));
    {
        size_t l = strlen(cidr);
        snprintf(cidr + l, sizeof(cidr) - l, "/%d", prefix);
    }
    fmt_ip(offer->gateway, gw, sizeof(gw));
    for (i = 0; i < offer->ndns; i++) {
        char tmp[32];
        fmt_ip(offer->dns[i], tmp, sizeof(tmp));
        if (i)
            strncat(dns, ",", sizeof(dns) - strlen(dns) - 1);
        strncat(dns, tmp, sizeof(dns) - strlen(dns) - 1);
    }

    if (c->address[0])
        net_ip_del(osname, c->address, err, sizeof(err));
    client_remove_dynamic(c->interface);
    if (net_ip_add(osname, cidr, err, sizeof(err)) != 0)
        rw_log(2, "dhcp", "client cannot add %s: %s", cidr, err);
    if (g_cfg.naddrs < RW_MAX_ADDR) {
        rw_addr *a = &g_cfg.addrs[g_cfg.naddrs++];
        memset(a, 0, sizeof(*a));
        rw_strlcpy(a->iface, c->interface, sizeof(a->iface));
        rw_strlcpy(a->address, cidr, sizeof(a->address));
        rw_strlcpy(a->owner, c->interface, sizeof(a->owner));
        a->dynamic = 1;
    }
    if (c->add_default_route && offer->gateway != 0 &&
        g_cfg.nroutes < RW_MAX_ROUTE) {
        rw_route *r = &g_cfg.routes[g_cfg.nroutes++];
        memset(r, 0, sizeof(*r));
        rw_strlcpy(r->dst, "0.0.0.0/0", sizeof(r->dst));
        rw_strlcpy(r->gateway, gw, sizeof(r->gateway));
        rw_strlcpy(r->owner, c->interface, sizeof(r->owner));
        rw_strlcpy(r->iface, c->interface, sizeof(r->iface));
        r->dynamic = 1;
        r->distance = 1;
        r->reachable = 1;
    }
    config_apply_routes();
    if (c->use_peer_dns) {
        g_cfg.dns.ndynamic = offer->ndns;
        for (i = 0; i < offer->ndns; i++)
            fmt_ip(offer->dns[i], g_cfg.dns.dynamic_servers[i],
                   sizeof(g_cfg.dns.dynamic_servers[i]));
    }
    services_dns_write_resolv_conf();
    rw_strlcpy(c->address, cidr, sizeof(c->address));
    rw_strlcpy(c->gateway, gw, sizeof(c->gateway));
    rw_strlcpy(c->dns, dns, sizeof(c->dns));
    rw_strlcpy(c->status, "bound", sizeof(c->status));
    c->lease_time = offer->lease_time;
    c->expires = time(NULL) + offer->lease_time;
    c->has_lease = 1;
    rw_log(0, "dhcp", "client %s bound %s via %s", c->interface, cidr, gw);
}

static void *dhcp_client_thread(void *arg)
{
    (void)arg;
    for (;;) {
        rw_dhcp_client clients[RW_MAX_DHCP_CLIENT];
        char osnames[RW_MAX_DHCP_CLIENT][64];
        int n = 0, i;

        config_lock();
        for (i = 0; i < g_cfg.ndhcp_clients && n < RW_MAX_DHCP_CLIENT; i++) {
            rw_iface *ifp;
            ifp = config_find_if(g_cfg.dhcp_clients[i].interface);
            if (ifp == NULL)
                continue;
            clients[n] = g_cfg.dhcp_clients[i];
            rw_strlcpy(osnames[n], ifp->osname, sizeof(osnames[n]));
            n++;
        }
        config_unlock();

        for (i = 0; i < n; i++) {
            rw_dhcp_client *live = NULL;
            int j;
            int idx = -1;

            config_lock();
            for (j = 0; j < g_cfg.ndhcp_clients; j++) {
                if (!strcmp(g_cfg.dhcp_clients[j].interface,
                            clients[i].interface)) {
                    live = &g_cfg.dhcp_clients[j];
                    idx = j;
                    break;
                }
            }
            if (live == NULL) {
                config_unlock();
                continue;
            }
            if (live->disabled) {
                config_unlock();
                services_dhcp_client_stop(clients[i].interface);
                config_lock();
                if (idx < g_cfg.ndhcp_clients &&
                    !strcmp(g_cfg.dhcp_clients[idx].interface,
                            clients[i].interface)) {
                    live = &g_cfg.dhcp_clients[idx];
                    rw_strlcpy(live->status, "disabled", sizeof(live->status));
                }
                config_unlock();
                continue;
            }
            if (live->has_lease && time(NULL) < live->expires &&
                time(NULL) < live->expires - live->lease_time / 2) {
                config_unlock();
                continue;
            }
            config_unlock();

            {
                client_offer offer;
                char host[64];

                rw_strlcpy(host, g_cfg.identity, sizeof(host));
                if (dhcp_client_acquire(osnames[i], host, &offer) == 0) {
                    config_lock();
                    for (j = 0; j < g_cfg.ndhcp_clients; j++) {
                        if (!strcmp(g_cfg.dhcp_clients[j].interface,
                                    clients[i].interface)) {
                            live = &g_cfg.dhcp_clients[j];
                            break;
                        }
                    }
                    if (live != NULL)
                        dhcp_client_apply(live, osnames[i], &offer);
                    config_unlock();
                } else {
                    config_lock();
                    for (j = 0; j < g_cfg.ndhcp_clients; j++) {
                        if (!strcmp(g_cfg.dhcp_clients[j].interface,
                                    clients[i].interface)) {
                            live = &g_cfg.dhcp_clients[j];
                            break;
                        }
                    }
                    if (live != NULL && !live->has_lease)
                        rw_strlcpy(live->status, "searching",
                                   sizeof(live->status));
                    config_unlock();
                }
            }
        }
        sleep(2);
    }
    return NULL;
}

void services_dhcp_client_stop(const char *iface)
{
    int i;

    config_lock();
    for (i = 0; i < g_cfg.ndhcp_clients; i++) {
        if (!strcmp(g_cfg.dhcp_clients[i].interface, iface)) {
            rw_dhcp_client *c = &g_cfg.dhcp_clients[i];
            if (c->has_lease) {
                char osname[64], err[128];
                rw_iface *ifp = config_find_if(c->interface);
                if (ifp != NULL) {
                    rw_strlcpy(osname, ifp->osname, sizeof(osname));
                    if (c->address[0])
                        net_ip_del(osname, c->address, err, sizeof(err));
                }
                client_remove_dynamic(c->interface);
                config_apply_routes();
                c->has_lease = 0;
            }
            break;
        }
    }
    config_unlock();
}

/* ------------------------------------------------------------------ */
/* NTP client                                                          */
/* ------------------------------------------------------------------ */

static uint64_t ntp_unix_time(const unsigned char *p)
{
    uint32_t secs = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                    ((uint32_t)p[2] << 8) | (uint32_t)p[3];

    if (secs <= 2208988800u)
        return 0;
    return (uint64_t)(secs - 2208988800u);
}

static int ntp_query_server(const char *server, uint64_t *when, int *stratum)
{
    struct sockaddr_storage dst;
    socklen_t dlen;
    struct timeval tv;
    struct in_addr v4;
    struct in6_addr v6;
    unsigned char req[48], resp[48];
    ssize_t n;
    int fd, family;

    memset(req, 0, sizeof(req));
    req[0] = 0x1b; /* LI=0, VN=3, mode=3 (client) */
    memset(&dst, 0, sizeof(dst));
    if (inet_pton(AF_INET, server, &v4) == 1) {
        struct sockaddr_in *sa = (struct sockaddr_in *)&dst;
        sa->sin_family = AF_INET;
        sa->sin_port = htons(123);
        sa->sin_addr = v4;
        dlen = sizeof(*sa);
        family = AF_INET;
    } else if (inet_pton(AF_INET6, server, &v6) == 1) {
        struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&dst;
        sa6->sin6_family = AF_INET6;
        sa6->sin6_port = htons(123);
        sa6->sin6_addr = v6;
        dlen = sizeof(*sa6);
        family = AF_INET6;
    } else {
        return -1;
    }
    fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (sendto(fd, req, sizeof(req), 0, (struct sockaddr *)&dst, dlen) < 0) {
        close(fd);
        return -1;
    }
    n = recv(fd, resp, sizeof(resp), 0);
    close(fd);
    if (n < 48 || (resp[0] & 0x07) != 4)
        return -1;
    if (resp[1] == 0 || resp[1] > 15)
        return -1;
    *stratum = resp[1];
    *when = ntp_unix_time(resp + 40);
    if (*when < 1000000000ull)
        return -1;
    return 0;
}

static void ntp_set_state(int synced, const char *status, int stratum,
                          const char *server, time_t last)
{
    config_lock();
    g_cfg.ntp.synced = synced;
    g_cfg.ntp.stratum = stratum;
    rw_strlcpy(g_cfg.ntp.status, status, sizeof(g_cfg.ntp.status));
    if (server != NULL)
        rw_strlcpy(g_cfg.ntp.server_used, server,
                   sizeof(g_cfg.ntp.server_used));
    if (last > 0)
        g_cfg.ntp.last_sync = last;
    config_unlock();
}

static void *ntp_thread(void *arg)
{
    int wait = 0;

    (void)arg;
    for (;;) {
        int enabled, nservers, i, ok = 0;
        char servers[RW_MAX_DNS_SERVERS][64];
        char status[16];
        uint64_t when = 0;
        int stratum = 0;

        config_lock();
        enabled = g_cfg.ntp.enabled;
        nservers = g_cfg.ntp.nservers;
        if (nservers < 0)
            nservers = 0;
        if (nservers > RW_MAX_DNS_SERVERS)
            nservers = RW_MAX_DNS_SERVERS;
        for (i = 0; i < nservers; i++)
            rw_strlcpy(servers[i], g_cfg.ntp.servers[i], sizeof(servers[i]));
        rw_strlcpy(status, g_cfg.ntp.status, sizeof(status));
        config_unlock();

        if (!enabled) {
            if (strcmp(status, "disabled"))
                ntp_set_state(0, "disabled", 0, "", 0);
            sleep(1);
            continue;
        }
        if (nservers == 0) {
            if (strcmp(status, "syncing"))
                ntp_set_state(0, "syncing", 0, "", 0);
            sleep(1);
            continue;
        }
        if (wait > 0) {
            wait--;
            sleep(1);
            continue;
        }
        for (i = 0; i < nservers; i++) {
            if (ntp_query_server(servers[i], &when, &stratum) == 0) {
                struct timeval tv;
                tv.tv_sec = (time_t)when;
                tv.tv_usec = 0;
                if (settimeofday(&tv, NULL) != 0) {
                    rw_log(2, "ntp", "cannot set clock from %s: %s",
                           servers[i], strerror(errno));
                    ntp_set_state(0, "error", 0, servers[i], 0);
                } else {
                    rw_log(0, "ntp", "synchronized to %s (stratum %d)",
                           servers[i], stratum);
                    ntp_set_state(1, "synced", stratum, servers[i],
                                  (time_t)when);
                    ok = 1;
                }
                break;
            }
        }
        if (!ok) {
            ntp_set_state(0, "error", 0, NULL, 0);
            wait = 1;
        } else {
            wait = 30;
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* NTP server (/system ntp server)                                     */
/* ------------------------------------------------------------------ */

#define NTP_SERVER_PORT 123

static void ntp_put_ts(unsigned char *p, time_t sec, long nsec)
{
    uint64_t s = (uint64_t)sec + 2208988800ull;
    uint32_t f = (uint32_t)(((uint64_t)nsec << 32) / 1000000000ull);

    p[0] = (unsigned char)(s >> 24);
    p[1] = (unsigned char)(s >> 16);
    p[2] = (unsigned char)(s >> 8);
    p[3] = (unsigned char)s;
    p[4] = (unsigned char)(f >> 24);
    p[5] = (unsigned char)(f >> 16);
    p[6] = (unsigned char)(f >> 8);
    p[7] = (unsigned char)f;
}

/* Builds a 48-byte NTP server reply for a client (mode 3) request. Returns
 * the reply length, or 0 when the packet is not a client request. */
static int ntp_serve_reply(const unsigned char *req, int reqlen,
                           unsigned char *resp, int respn)
{
    int version, synced, cstratum, stratum;
    time_t now, ref;
    long nsec = 0;
    unsigned char refid[4] = { 'L', 'O', 'C', 'L' };
    char refname[64] = "";
    struct timespec ts;
    struct in_addr a4;
    struct in6_addr a6;

    if (reqlen < 48 || respn < 48)
        return 0;
    if ((req[0] & 0x07) != 3)
        return 0;
    version = (req[0] >> 3) & 0x07;
    if (version < 1 || version > 4)
        version = 4;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        now = ts.tv_sec;
        nsec = ts.tv_nsec;
    } else {
        now = time(NULL);
    }
    config_lock();
    synced = g_cfg.ntp.synced && g_cfg.ntp.stratum > 0;
    cstratum = g_cfg.ntp.stratum;
    ref = g_cfg.ntp.last_sync > 0 ? g_cfg.ntp.last_sync : now;
    rw_strlcpy(refname, g_cfg.ntp.server_used, sizeof(refname));
    config_unlock();
    if (synced) {
        stratum = cstratum >= 15 ? 15 : cstratum + 1;
        if (inet_pton(AF_INET, refname, &a4) == 1) {
            memcpy(refid, &a4, 4);
        } else if (inet_pton(AF_INET6, refname, &a6) == 1) {
            memcpy(refid, a6.s6_addr, 4);
        } else if (refname[0] != '\0') {
            memset(refid, 0, sizeof(refid));
            memcpy(refid, refname, strlen(refname) < 4 ? strlen(refname) : 4);
        }
    } else {
        stratum = 3;
        ref = now;
    }
    memset(resp, 0, 48);
    resp[0] = (unsigned char)((version << 3) | 4); /* LI=0, mode=4 (server) */
    resp[1] = (unsigned char)stratum;
    resp[2] = req[2];
    resp[3] = 0xec; /* precision -20 */
    /* root delay 0, root dispersion 0x00000100 (1/256 s) */
    resp[11] = 0x01;
    memcpy(resp + 12, refid, 4);
    ntp_put_ts(resp + 16, ref, 0);
    memcpy(resp + 24, req + 40, 8); /* originate = client transmit timestamp */
    ntp_put_ts(resp + 32, now, nsec);
    ntp_put_ts(resp + 40, now, nsec);
    return 48;
}

static int ntp_server_bind4(void)
{
    struct sockaddr_in sa;
    int fd, one = 1;

    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(NTP_SERVER_PORT);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int ntp_server_bind6(void)
{
    struct sockaddr_in6 sa;
    int fd, one = 1;

    fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_addr = in6addr_any;
    sa.sin6_port = htons(NTP_SERVER_PORT);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void *ntp_server_thread(void *arg)
{
    int fd = -1, fd6 = -1, was_active = 0, logged_err = 0;

    (void)arg;
    for (;;) {
        int enabled;

        config_lock();
        enabled = g_cfg.ntp.server_enabled;
        config_unlock();
        if (!enabled) {
            if (fd >= 0 || fd6 >= 0 || was_active) {
                if (fd >= 0)
                    close(fd);
                if (fd6 >= 0)
                    close(fd6);
                fd = fd6 = -1;
                if (was_active) {
                    rw_log(0, "ntp", "server stopped");
                    config_lock();
                    g_cfg.ntp.server_active = 0;
                    config_unlock();
                }
                was_active = 0;
            }
            logged_err = 0;
            usleep(300000);
            continue;
        }
        if (fd < 0) {
            fd = ntp_server_bind4();
            if (fd < 0) {
                if (!logged_err)
                    rw_log(2, "ntp", "cannot bind UDP 123: %s", strerror(errno));
                logged_err = 1;
                usleep(500000);
                continue;
            }
        }
        if (fd6 < 0)
            fd6 = ntp_server_bind6();
        if (!was_active) {
            rw_log(0, "ntp", "server listening on UDP port 123");
            was_active = 1;
            logged_err = 0;
            config_lock();
            g_cfg.ntp.server_active = 1;
            config_unlock();
        }
        {
            struct pollfd pfds[2];
            int nfds = 0, i;

            pfds[nfds].fd = fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
            if (fd6 >= 0) {
                pfds[nfds].fd = fd6;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            if (poll(pfds, (nfds_t)nfds, 500) <= 0)
                continue;
            for (i = 0; i < nfds; i++) {
                unsigned char req[512], resp[512];
                struct sockaddr_storage from;
                socklen_t flen = sizeof(from);
                ssize_t n;
                int rlen;

                if (!(pfds[i].revents & POLLIN))
                    continue;
                n = recvfrom(pfds[i].fd, req, sizeof(req), 0,
                             (struct sockaddr *)&from, &flen);
                if (n <= 0)
                    continue;
                rlen = ntp_serve_reply(req, (int)n, resp, (int)sizeof(resp));
                if (rlen <= 0)
                    continue;
                if (sendto(pfds[i].fd, resp, (size_t)rlen, 0,
                           (struct sockaddr *)&from, flen) > 0) {
                    config_lock();
                    g_cfg.ntp.server_requests++;
                    config_unlock();
                }
            }
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* IPv6 Router Advertisement (SLAAC)                                   */
/* ------------------------------------------------------------------ */

/* Takes a delegated prefix ("2001:db8:100::/56") and returns the /64 that
 * contains it ("2001:db8:100::/64") so it can be advertised on a LAN. */
static void carve_prefix64(const char *prefix, char *out, size_t outn)
{
    char tmp[96];
    char *slash;
    struct in6_addr a;
    char txt[64];

    out[0] = '\0';
    if (prefix == NULL || prefix[0] == '\0')
        return;
    rw_strlcpy(tmp, prefix, sizeof(tmp));
    slash = strchr(tmp, '/');
    if (slash != NULL)
        *slash = '\0';
    if (inet_pton(AF_INET6, tmp, &a) != 1)
        return;
    memset(&a.s6_addr[8], 0, 8);
    if (inet_ntop(AF_INET6, &a, txt, sizeof(txt)) == NULL)
        return;
    snprintf(out, outn, "%s/64", txt);
}

static void *ra_thread(void *arg)
{
    (void)arg;
    for (;;) {
        rw_ipv6_nd list[RW_MAX_IPV6_ND];
        char prefixes[RW_MAX_IPV6_ND][96];
        char osnames[RW_MAX_IPV6_ND][64];
        int n = 0, i;
        time_t now = time(NULL);

        config_lock();
        for (i = 0; i < g_cfg.nipv6_nd && n < RW_MAX_IPV6_ND; i++) {
            rw_ipv6_nd *d = &g_cfg.ipv6_nd[i];
            rw_iface *ifp;

            if (d->disabled)
                continue;
            if (d->next_ra > 0 && d->next_ra > now)
                continue;
            ifp = config_find_if(d->iface);
            if (ifp == NULL || ifp->disabled || !net_if_present(ifp->osname))
                continue;
            list[n] = *d;
            rw_strlcpy(osnames[n], ifp->osname, sizeof(osnames[n]));
            prefixes[n][0] = '\0';
            if (d->prefix[0] != '\0') {
                rw_strlcpy(prefixes[n], d->prefix, sizeof(prefixes[n]));
            } else {
                int k;
                for (k = 0; k < g_cfg.ndhcp6_clients; k++) {
                    rw_dhcp6_client *c = &g_cfg.dhcp6_clients[k];
                    if (c->disabled || !c->has_lease || c->prefix[0] == '\0')
                        continue;
                    if (strcmp(c->prefix_iface, d->iface) != 0)
                        continue;
                    carve_prefix64(c->prefix, prefixes[n], sizeof(prefixes[n]));
                    break;
                }
            }
            n++;
        }
        config_unlock();

        for (i = 0; i < n; i++) {
            rw_ra_params p;
            char err[128];
            int ok;

            memset(&p, 0, sizeof(p));
            rw_strlcpy(p.iface, osnames[i], sizeof(p.iface));
            rw_strlcpy(p.prefix, prefixes[i], sizeof(p.prefix));
            p.prefix_len = 64;
            p.ra_lifetime = list[i].ra_lifetime;
            p.hop_limit = list[i].hop_limit;
            p.mtu = list[i].mtu;
            p.managed = list[i].managed;
            p.other = list[i].other;
            p.reachable_time = list[i].reachable_time;
            p.retrans_time = list[i].retrans_time;
            p.valid_lifetime = list[i].valid_lifetime;
            p.preferred_lifetime = list[i].preferred_lifetime;
            p.autonomous = list[i].autonomous;
            p.on_link = list[i].on_link;
            rw_strlcpy(p.preference, list[i].preference, sizeof(p.preference));
            rw_strlcpy(p.rdnss, list[i].dns_server, sizeof(p.rdnss));
            rw_strlcpy(p.dnssl, list[i].dns_domain, sizeof(p.dnssl));
            /* RFC 8106 suggests 3 * MaxRtrAdvInterval (capped at 2 hours). */
            p.dns_lifetime = list[i].ra_interval > 0 ?
                list[i].ra_interval * 3 : 90;
            if (p.dns_lifetime > 7200)
                p.dns_lifetime = 7200;
            ok = net_ra_send(&p, err, sizeof(err)) == 0;

            config_lock();
            {
                int k;
                for (k = 0; k < g_cfg.nipv6_nd; k++) {
                    rw_ipv6_nd *d = &g_cfg.ipv6_nd[k];
                    if (strcmp(d->iface, list[i].iface) != 0)
                        continue;
                    if (!strcmp(d->prefix, list[i].prefix)) {
                        time_t t = time(NULL);
                        d->next_ra = t + (d->ra_interval > 0 ? d->ra_interval : 30);
                        d->last_sent = t;
                        if (ok) {
                            d->sent++;
                            if (!d->last_ok)
                                rw_log(0, "ipv6", "nd sending router advertisements on %s", d->iface);
                        } else if (d->last_ok || d->sent == 0) {
                            rw_log(1, "ipv6", "nd cannot send RA on %s: %s",
                                   d->iface, err);
                        }
                        d->last_ok = ok;
                    }
                }
            }
            config_unlock();
        }
        usleep(250000);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* DHCPv6 client (IA_NA + IA_PD)                                       */
/* ------------------------------------------------------------------ */

#define DHCP6_SERVER_PORT 547
#define DHCP6_CLIENT_PORT 546
#define DHCP6_SOLICIT 1
#define DHCP6_ADVERTISE 2
#define DHCP6_REQUEST 3
#define DHCP6_REPLY 7
#define DHCP6_OPT_CLIENTID 1
#define DHCP6_OPT_SERVERID 2
#define DHCP6_OPT_IA_NA 3
#define DHCP6_OPT_IAADDR 5
#define DHCP6_OPT_ORO 6
#define DHCP6_OPT_ELAPSED 8
#define DHCP6_OPT_STATUS 13
#define DHCP6_OPT_RAPID 14
#define DHCP6_OPT_DNS 23
#define DHCP6_OPT_IA_PD 25
#define DHCP6_OPT_IAPREFIX 26

typedef struct {
    int has_addr;
    char address[64];
    int has_prefix;
    char prefix[64];
    int prefix_len;
    char dns[256];
    unsigned char server_id[256];
    int server_id_len;
    uint32_t valid;
    uint32_t preferred;
    int rapid;
    int status;
} dhcp6_result;

static double svc_now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static int dh6_put(unsigned char *buf, int len, int max, uint16_t code,
                   const unsigned char *data, int dlen)
{
    if (len + 4 + dlen > max)
        return -1;
    buf[len] = (unsigned char)(code >> 8);
    buf[len + 1] = (unsigned char)(code & 0xff);
    buf[len + 2] = (unsigned char)(dlen >> 8);
    buf[len + 3] = (unsigned char)(dlen & 0xff);
    if (dlen > 0 && data != NULL)
        memcpy(buf + len + 4, data, (size_t)dlen);
    return len + 4 + dlen;
}

static void put32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)(v & 0xff);
}

static uint32_t get32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Builds IA_NA (code 3) or IA_PD (code 25). When addr16 is non-NULL the
 * offered address/prefix is echoed back (Request message). */
static int dh6_put_ia(unsigned char *buf, int len, int max, uint16_t code,
                      uint32_t iaid, const unsigned char *addr16,
                      unsigned payload_len, uint32_t preferred,
                      uint32_t valid)
{
    unsigned char sub[64];
    int sublen = 0;
    unsigned char data[64];
    int dlen = 12;

    memset(data, 0, sizeof(data));
    put32(data, iaid);
    if (addr16 != NULL) {
        if (code == DHCP6_OPT_IA_PD) {
            unsigned char pd[25];
            memset(pd, 0, sizeof(pd));
            put32(pd, preferred);
            put32(pd + 4, valid);
            pd[8] = (unsigned char)payload_len;
            memcpy(pd + 9, addr16, 16);
            sublen = dh6_put(sub, 0, (int)sizeof(sub), DHCP6_OPT_IAPREFIX, pd,
                             (int)sizeof(pd));
        } else {
            unsigned char ia[24];
            memset(ia, 0, sizeof(ia));
            memcpy(ia, addr16, 16);
            put32(ia + 16, preferred);
            put32(ia + 20, valid);
            sublen = dh6_put(sub, 0, (int)sizeof(sub), DHCP6_OPT_IAADDR, ia,
                             (int)sizeof(ia));
        }
        if (sublen > 0) {
            memcpy(data + dlen, sub, (size_t)sublen);
            dlen += sublen;
        }
    }
    return dh6_put(buf, len, max, code, data, dlen);
}

static int dh6_parse(const unsigned char *buf, int n, uint32_t xid,
                     const unsigned char *cid, int cidlen, int *mtype,
                     dhcp6_result *r)
{
    int off = 4;
    int client_ok = 0;

    memset(r, 0, sizeof(*r));
    if (n < 4)
        return -1;
    if (buf[0] != DHCP6_ADVERTISE && buf[0] != DHCP6_REPLY)
        return -1;
    if ((((uint32_t)buf[1] << 16) | ((uint32_t)buf[2] << 8) | buf[3]) != xid)
        return -1;
    *mtype = buf[0];
    while (off + 4 <= n) {
        uint16_t code = (uint16_t)((buf[off] << 8) | buf[off + 1]);
        uint16_t olen = (uint16_t)((buf[off + 2] << 8) | buf[off + 3]);
        const unsigned char *d = buf + off + 4;
        int p;

        if (off + 4 + (int)olen > n)
            break;
        if (code == DHCP6_OPT_CLIENTID) {
            if (olen == cidlen && !memcmp(d, cid, (size_t)cidlen))
                client_ok = 1;
        } else if (code == DHCP6_OPT_SERVERID) {
            int l = olen > (int)sizeof(r->server_id) ? (int)sizeof(r->server_id) : olen;
            memcpy(r->server_id, d, (size_t)l);
            r->server_id_len = l;
        } else if (code == DHCP6_OPT_RAPID) {
            r->rapid = 1;
        } else if (code == DHCP6_OPT_STATUS && olen >= 2) {
            r->status = (int)((d[0] << 8) | d[1]);
        } else if (code == DHCP6_OPT_DNS) {
            int l = olen - (olen % 16);
            for (p = 0; p + 16 <= l; p += 16) {
                char txt[64];
                if (inet_ntop(AF_INET6, d + p, txt, sizeof(txt)) == NULL)
                    continue;
                if (r->dns[0])
                    strncat(r->dns, ",", sizeof(r->dns) - strlen(r->dns) - 1);
                strncat(r->dns, txt, sizeof(r->dns) - strlen(r->dns) - 1);
            }
        } else if (code == DHCP6_OPT_IA_NA) {
            int so = 12;
            while (so + 4 <= (int)olen) {
                uint16_t sc = (uint16_t)((d[so] << 8) | d[so + 1]);
                uint16_t sl = (uint16_t)((d[so + 2] << 8) | d[so + 3]);
                const unsigned char *sd = d + so + 4;
                if (so + 4 + (int)sl > (int)olen)
                    break;
                if (sc == DHCP6_OPT_IAADDR && sl >= 24) {
                    char txt[64];
                    if (inet_ntop(AF_INET6, sd, txt, sizeof(txt)) != NULL) {
                        rw_strlcpy(r->address, txt, sizeof(r->address));
                        r->has_addr = 1;
                        r->preferred = get32(sd + 16);
                        r->valid = get32(sd + 20);
                    }
                } else if (sc == DHCP6_OPT_STATUS && sl >= 2) {
                    r->status = (int)((sd[0] << 8) | sd[1]);
                }
                so += 4 + sl;
            }
        } else if (code == DHCP6_OPT_IA_PD) {
            int so = 12;
            while (so + 4 <= (int)olen) {
                uint16_t sc = (uint16_t)((d[so] << 8) | d[so + 1]);
                uint16_t sl = (uint16_t)((d[so + 2] << 8) | d[so + 3]);
                const unsigned char *sd = d + so + 4;
                if (so + 4 + (int)sl > (int)olen)
                    break;
                if (sc == DHCP6_OPT_IAPREFIX && sl >= 25) {
                    char txt[64];
                    unsigned plen = sd[8];
                    if (plen > 128)
                        plen = 128;
                    if (inet_ntop(AF_INET6, sd + 9, txt, sizeof(txt)) != NULL) {
                        snprintf(r->prefix, sizeof(r->prefix), "%.45s/%u", txt, plen);
                        r->prefix_len = (int)plen;
                        r->has_prefix = 1;
                        r->preferred = get32(sd);
                        r->valid = get32(sd + 4);
                    }
                }
                so += 4 + sl;
            }
        }
        off += 4 + (int)olen;
    }
    if (!client_ok || r->server_id_len <= 0)
        return -1;
    return 0;
}

static int dh6_build(unsigned char *buf, int max, int msgtype, uint32_t xid,
                     const unsigned char *cid, int cidlen,
                     const unsigned char *sid, int sidlen, int want_addr,
                     int want_prefix, const dhcp6_result *echo, int rapid)
{
    unsigned char oro[4];
    unsigned char zero[4] = { 0, 0, 0, 0 };
    unsigned char addr16[16], prefix16[16];
    int len = 4;
    const unsigned char *na = NULL, *pd = NULL;
    int pdlen = 64;
    uint32_t pre = 3600, val = 7200;
    int na_ai = want_addr ? 1 : 2;
    int pd_ai = want_prefix ? 3 : 4;

    if (max < 16)
        return -1;
    buf[0] = (unsigned char)msgtype;
    buf[1] = (unsigned char)((xid >> 16) & 0xff);
    buf[2] = (unsigned char)((xid >> 8) & 0xff);
    buf[3] = (unsigned char)(xid & 0xff);
    len = dh6_put(buf, len, max, DHCP6_OPT_CLIENTID, cid, cidlen);
    if (len < 0)
        return -1;
    if (sid != NULL && sidlen > 0) {
        len = dh6_put(buf, len, max, DHCP6_OPT_SERVERID, sid, sidlen);
        if (len < 0)
            return -1;
    }
    len = dh6_put(buf, len, max, DHCP6_OPT_ELAPSED, zero, 2);
    if (len < 0)
        return -1;
    if (echo != NULL && echo->has_addr) {
        char tmp[64];
        rw_strlcpy(tmp, echo->address, sizeof(tmp));
        if (inet_pton(AF_INET6, tmp, addr16) == 1) {
            na = addr16;
            pre = echo->preferred;
            val = echo->valid;
        }
    }
    if (echo != NULL && echo->has_prefix) {
        char tmp[96];
        char *slash;
        rw_strlcpy(tmp, echo->prefix, sizeof(tmp));
        slash = strchr(tmp, '/');
        if (slash != NULL) {
            *slash = '\0';
            pdlen = atoi(slash + 1);
        }
        if (inet_pton(AF_INET6, tmp, prefix16) == 1) {
            pd = prefix16;
            pre = echo->preferred;
            val = echo->valid;
        }
    }
    if (want_addr) {
        len = dh6_put_ia(buf, len, max, DHCP6_OPT_IA_NA, (uint32_t)na_ai, na,
                         128, pre, val);
        if (len < 0)
            return -1;
    }
    if (want_prefix) {
        len = dh6_put_ia(buf, len, max, DHCP6_OPT_IA_PD, (uint32_t)pd_ai, pd,
                         (unsigned)(pdlen < 0 ? 0 : pdlen), pre, val);
        if (len < 0)
            return -1;
    }
    oro[0] = 0;
    oro[1] = DHCP6_OPT_DNS;
    oro[2] = 0;
    oro[3] = 0;
    len = dh6_put(buf, len, max, DHCP6_OPT_ORO, oro, 2);
    if (len < 0)
        return -1;
    if (rapid) {
        len = dh6_put(buf, len, max, DHCP6_OPT_RAPID, NULL, 0);
        if (len < 0)
            return -1;
    }
    return len;
}

/* Sends a DHCPv6 message to ff02::1:2 and waits for Advertise/Reply matching
 * our transaction. Returns the message type (2 or 7) or -1. */
static int dh6_exchange(int fd, unsigned idx, const unsigned char *msg,
                        int mlen, uint32_t xid, const unsigned char *cid,
                        int cidlen, int want_type, dhcp6_result *r)
{
    struct sockaddr_in6 dst;
    int attempt;

    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    dst.sin6_port = htons(DHCP6_SERVER_PORT);
    inet_pton(AF_INET6, "ff02::1:2", &dst.sin6_addr);
    dst.sin6_scope_id = idx;
    for (attempt = 0; attempt < 3; attempt++) {
        double deadline;

        if (sendto(fd, msg, (size_t)mlen, 0, (struct sockaddr *)&dst,
                   sizeof(dst)) < 0)
            return -1;
        deadline = svc_now_ms() + 900.0;
        for (;;) {
            struct pollfd pfd;
            double remain = deadline - svc_now_ms();
            unsigned char rb[1500];
            int n, mt = 0;
            struct sockaddr_in6 from;
            socklen_t flen = sizeof(from);

            if (remain <= 0)
                break;
            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            n = poll(&pfd, 1, (int)remain);
            if (n <= 0) {
                if (n < 0 && errno == EINTR)
                    continue;
                break;
            }
            n = (int)recvfrom(fd, rb, sizeof(rb), 0,
                              (struct sockaddr *)&from, &flen);
            if (n <= 0)
                continue;
            if (dh6_parse(rb, n, xid, cid, cidlen, &mt, r) != 0)
                continue;
            if (want_type != 0 && mt != want_type)
                continue;
            return mt;
        }
    }
    return -1;
}

static int dhcp6_acquire(const char *osname, int want_addr, int want_prefix,
                         dhcp6_result *out)
{
    unsigned char cid[16], buf[1024];
    unsigned char mac[6];
    int cidlen = 10, fd, idx, len, mt;
    uint32_t xid;
    static unsigned counter;
    dhcp6_result offer, reply;
    int one = 1;

    memset(out, 0, sizeof(*out));
    if (net_iface_mac(osname, mac) != 0)
        return -1;
    /* DUID-LL: type 3, hardware type 1 (Ethernet), MAC. */
    cid[0] = 0; cid[1] = 3;
    cid[2] = 0; cid[3] = 1;
    memcpy(cid + 4, mac, 6);
    idx = (int)if_nametoindex(osname);
    if (idx == 0)
        return -1;
    fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, osname,
               (socklen_t)strlen(osname) + 1);
    setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &idx, sizeof(idx));
    {
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin6_family = AF_INET6;
        sa.sin6_addr = in6addr_any;
        sa.sin6_port = htons(DHCP6_CLIENT_PORT);
        if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
            close(fd);
            return -1;
        }
    }
    counter++;
    xid = (((uint32_t)time(NULL) & 0xffffff) ^ (counter << 12) ^
           ((uint32_t)getpid() << 4) ^ (uint32_t)(svc_now_ms() * 1000.0)) & 0xffffff;

    len = dh6_build(buf, sizeof(buf), DHCP6_SOLICIT, xid, cid, cidlen, NULL, 0,
                    want_addr, want_prefix, NULL, 1);
    if (len < 0) {
        close(fd);
        return -1;
    }
    memset(&offer, 0, sizeof(offer));
    mt = dh6_exchange(fd, (unsigned)idx, buf, len, xid, cid, cidlen, 0, &offer);
    if (mt == DHCP6_REPLY) {
        *out = offer;
        close(fd);
        return 0;
    }
    if (mt == DHCP6_ADVERTISE) {
        len = dh6_build(buf, sizeof(buf), DHCP6_REQUEST, xid, cid, cidlen,
                        offer.server_id, offer.server_id_len, want_addr,
                        want_prefix, &offer, 0);
        if (len < 0) {
            close(fd);
            return -1;
        }
        memset(&reply, 0, sizeof(reply));
        mt = dh6_exchange(fd, (unsigned)idx, buf, len, xid, cid, cidlen,
                          DHCP6_REPLY, &reply);
        if (mt != DHCP6_REPLY) {
            close(fd);
            return -1;
        }
        *out = reply;
        close(fd);
        return 0;
    }
    close(fd);
    return -1;
}

static int dhcp6_request_flag(const char *req, char which)
{
    if (req == NULL || req[0] == '\0')
        return 1;
    if (!strcmp(req, "none"))
        return 0;
    if (strstr(req, "address,prefix") != NULL ||
        strstr(req, "prefix,address") != NULL)
        return 1;
    if (which == 'a')
        return strstr(req, "address") != NULL;
    return strstr(req, "prefix") != NULL;
}

/* Removes the dynamic IPv6 config entries owned by the DHCPv6 client for
 * "iface" (owner "dhcp6:<iface>"). Caller must hold config_lock. Returns 1 if
 * something was removed. */
static int dhcp6_drop_owner_locked(const char *iface)
{
    char owner[96];
    int i, removed = 0;

    snprintf(owner, sizeof(owner), "dhcp6:%s", iface);
    for (i = 0; i < g_cfg.nipv6_addrs;) {
        rw_ipv6_addr *a = &g_cfg.ipv6_addrs[i];
        if (a->dynamic && !strcmp(a->owner, owner)) {
            memmove(&g_cfg.ipv6_addrs[i], &g_cfg.ipv6_addrs[i + 1],
                    sizeof(g_cfg.ipv6_addrs[0]) *
                    (size_t)(g_cfg.nipv6_addrs - i - 1));
            g_cfg.nipv6_addrs--;
            removed = 1;
            continue;
        }
        i++;
    }
    return removed;
}

static int dhcp6_apply_locked(rw_dhcp6_client *c, const char *res_addr,
                              const char *res_prefix, int res_plen,
                              const char *res_dns, uint32_t valid)
{
    char owner[96];
    int had_lease = c->has_lease;
    time_t now = time(NULL);
    time_t lease = valid > 60 ? (time_t)valid : 3600;

    snprintf(owner, sizeof(owner), "dhcp6:%s", c->interface);
    dhcp6_drop_owner_locked(c->interface);
    c->address[0] = '\0';
    c->prefix[0] = '\0';
    c->prefix_len = 0;
    c->dns[0] = '\0';
    if (res_addr != NULL && res_addr[0] && g_cfg.nipv6_addrs < RW_MAX_IPV6_ADDR) {
        rw_ipv6_addr *a = &g_cfg.ipv6_addrs[g_cfg.nipv6_addrs++];
        memset(a, 0, sizeof(*a));
        snprintf(a->address, sizeof(a->address), "%.45s/128", res_addr);
        rw_strlcpy(a->iface, c->interface, sizeof(a->iface));
        a->dynamic = 1;
        rw_strlcpy(a->owner, owner, sizeof(a->owner));
        rw_strlcpy(c->address, a->address, sizeof(c->address));
    }
    if (res_prefix != NULL && res_prefix[0]) {
        rw_strlcpy(c->prefix, res_prefix, sizeof(c->prefix));
        c->prefix_len = res_plen;
        if (c->prefix_iface[0] && g_cfg.nipv6_addrs < RW_MAX_IPV6_ADDR) {
            char tmp[96];
            char *slash;
            struct in6_addr pa, lan;
            char txt[64];

            rw_strlcpy(tmp, res_prefix, sizeof(tmp));
            slash = strchr(tmp, '/');
            if (slash != NULL)
                *slash = '\0';
            if (inet_pton(AF_INET6, tmp, &pa) == 1) {
                memset(&lan, 0, sizeof(lan));
                memcpy(&lan, &pa, 8);
                lan.s6_addr[15] = 1;
                if (inet_ntop(AF_INET6, &lan, txt, sizeof(txt)) != NULL) {
                    rw_ipv6_addr *a = &g_cfg.ipv6_addrs[g_cfg.nipv6_addrs++];
                    memset(a, 0, sizeof(*a));
                    snprintf(a->address, sizeof(a->address), "%.45s/64", txt);
                    rw_strlcpy(a->iface, c->prefix_iface, sizeof(a->iface));
                    a->dynamic = 1;
                    rw_strlcpy(a->owner, owner, sizeof(a->owner));
                }
            }
        }
    }
    if (res_dns != NULL && res_dns[0] && had_lease == 0) {
        /* Use peer DNS only when no static DNS servers are configured. */
        if (g_cfg.dns.nservers == 0) {
            rw_strlcpy(c->dns, res_dns, sizeof(c->dns));
            g_cfg.dns.ndynamic = 0;
            {
                char tmp[256];
                char *tok, *save = NULL;
                rw_strlcpy(tmp, res_dns, sizeof(tmp));
                for (tok = strtok_r(tmp, ",", &save);
                     tok != NULL && g_cfg.dns.ndynamic < RW_MAX_DNS_SERVERS;
                     tok = strtok_r(NULL, ",", &save)) {
                    rw_strlcpy(g_cfg.dns.dynamic_servers[g_cfg.dns.ndynamic++],
                               tok, sizeof(g_cfg.dns.dynamic_servers[0]));
                }
            }
        } else {
            rw_strlcpy(c->dns, res_dns, sizeof(c->dns));
        }
    }
    c->has_lease = 1;
    c->acquired = now;
    c->expires = now + lease;
    rw_strlcpy(c->status, "bound", sizeof(c->status));
    rw_log(0, "dhcp6", "client %s bound%s%s%s%s%s",
           c->interface,
           c->address[0] ? " address " : "", c->address[0] ? c->address : "",
           c->prefix[0] ? " prefix " : "", c->prefix[0] ? c->prefix : "",
           "");
    return 1;
}

static void dhcp6_gc(void)
{
    int active[RW_MAX_DHCP6_CLIENT];
    int i, changed = 0;

    config_lock();
    for (i = 0; i < g_cfg.ndhcp6_clients; i++)
        active[i] = !g_cfg.dhcp6_clients[i].disabled;
    for (i = 0; i < g_cfg.nipv6_addrs;) {
        rw_ipv6_addr *a = &g_cfg.ipv6_addrs[i];
        if (a->dynamic && !strncmp(a->owner, "dhcp6:", 6)) {
            const char *iface = a->owner + 6;
            int j, keep = 0;
            for (j = 0; j < g_cfg.ndhcp6_clients; j++) {
                if (active[j] && !strcmp(g_cfg.dhcp6_clients[j].interface, iface)) {
                    keep = 1;
                    break;
                }
            }
            if (!keep) {
                memmove(&g_cfg.ipv6_addrs[i], &g_cfg.ipv6_addrs[i + 1],
                        sizeof(g_cfg.ipv6_addrs[0]) *
                        (size_t)(g_cfg.nipv6_addrs - i - 1));
                g_cfg.nipv6_addrs--;
                changed = 1;
                continue;
            }
        }
        i++;
    }
    for (i = 0; i < g_cfg.ndhcp6_clients; i++) {
        rw_dhcp6_client *c = &g_cfg.dhcp6_clients[i];
        if (c->disabled) {
            if (c->has_lease || c->address[0] || c->prefix[0]) {
                c->has_lease = 0;
                c->address[0] = '\0';
                c->prefix[0] = '\0';
                c->prefix_len = 0;
                changed = 1;
            }
            rw_strlcpy(c->status, "disabled", sizeof(c->status));
        }
    }
    config_unlock();
    if (changed)
        config_apply_ipv6();
}

static void *dhcp6_client_thread(void *arg)
{
    (void)arg;
    for (;;) {
        rw_dhcp6_client clients[RW_MAX_DHCP6_CLIENT];
        char osnames[RW_MAX_DHCP6_CLIENT][64];
        int n = 0, i, j;
        time_t now = time(NULL);

        dhcp6_gc();
        config_lock();
        for (i = 0; i < g_cfg.ndhcp6_clients && n < RW_MAX_DHCP6_CLIENT; i++) {
            rw_dhcp6_client *c = &g_cfg.dhcp6_clients[i];
            rw_iface *ifp;
            if (c->disabled)
                continue;
            ifp = config_find_if(c->interface);
            if (ifp == NULL)
                continue;
            if (c->has_lease && c->expires > now + 60)
                continue;
            clients[n] = *c;
            rw_strlcpy(osnames[n], ifp->osname, sizeof(osnames[n]));
            n++;
        }
        config_unlock();

        for (i = 0; i < n; i++) {
            dhcp6_result res;
            int want_addr = dhcp6_request_flag(clients[i].request, 'a');
            int want_prefix = dhcp6_request_flag(clients[i].request, 'p');
            int ok;

            ok = dhcp6_acquire(osnames[i], want_addr, want_prefix, &res) == 0;
            config_lock();
            for (j = 0; j < g_cfg.ndhcp6_clients; j++) {
                rw_dhcp6_client *live = &g_cfg.dhcp6_clients[j];
                if (strcmp(live->interface, clients[i].interface) != 0)
                    continue;
                if (live->disabled)
                    break;
                if (ok && (res.has_addr || res.has_prefix)) {
                    int have_prefix = want_prefix && res.has_prefix;
                    dhcp6_apply_locked(live, want_addr && res.has_addr ? res.address : NULL,
                                       have_prefix ? res.prefix : NULL,
                                       res.prefix_len, res.dns, res.valid);
                } else if (!live->has_lease) {
                    rw_strlcpy(live->status, "searching", sizeof(live->status));
                }
                break;
            }
            config_unlock();
            if (ok)
                config_apply_ipv6();
        }
        sleep(1);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* DHCPv6 server (IA_NA stateful + stateless Information-Request)      */
/* ------------------------------------------------------------------ */

#define RW_V6_LEASE_MAX 128
#define DHCP6_CONFIRM 4
#define DHCP6_RENEW 5
#define DHCP6_REBIND 6
#define DHCP6_RELEASE 8
#define DHCP6_DECLINE 9
#define DHCP6_INFO_REQUEST 11
#define DHCP6_OPT_FQDN 39

#define DHCP6_STATUS_SUCCESS 0
#define DHCP6_STATUS_UNSPECFAIL 1
#define DHCP6_STATUS_NOADDRS 2
#define DHCP6_STATUS_NOBINDING 3
#define DHCP6_STATUS_NOTONLINK 4

typedef struct {
    int used;
    unsigned char duid[130];
    int duid_len;
    uint32_t iaid;
    unsigned char addr[16];
    char iface[64];  /* configuration interface name */
    char osname[64];
    char hostname[64];
    time_t bound;
    time_t expires;
} svc_v6_lease;

typedef struct {
    int fd;
    char osname[64];
} dh6_sock;

static svc_v6_lease g_v6_leases[RW_V6_LEASE_MAX];
static dh6_sock g_v6srv_socks[RW_MAX_DHCP6_SERVER];

static void d6_duid_hex(const unsigned char *duid, int len, char *out, size_t outn)
{
    static const char hex[] = "0123456789abcdef";
    int i;
    size_t pos = 0;

    if (outn == 0)
        return;
    out[0] = '\0';
    for (i = 0; i < len && pos + 2 < outn; i++) {
        out[pos++] = hex[duid[i] >> 4];
        out[pos++] = hex[duid[i] & 0x0f];
    }
    out[pos] = '\0';
}

#define V6_LEASE_STATE_FILE "routerwr-dhcp6-leases.state"
#define V6_LEASE_LINE_MAX 720

/* Persist bound DHCPv6 leases to disk. Caller must hold config_lock. */
static void v6_leases_save_locked(void)
{
    size_t size = RW_V6_LEASE_MAX * V6_LEASE_LINE_MAX + 128;
    char path[512], *buf;
    size_t off = 0;
    int i;
    time_t now = time(NULL);

    buf = malloc(size);
    if (buf == NULL)
        return;
    off += (size_t)snprintf(buf + off, size - off,
                            "# RouterWR DHCPv6 leases v1\n");
    for (i = 0; i < RW_V6_LEASE_MAX; i++) {
        svc_v6_lease *l = &g_v6_leases[i];
        char duid[2 * 130 + 1], addr[64];

        if (!l->used || l->expires <= now)
            continue;
        d6_duid_hex(l->duid, l->duid_len, duid, sizeof(duid));
        if (inet_ntop(AF_INET6, l->addr, addr, sizeof(addr)) == NULL)
            continue;
        if (size - off < V6_LEASE_LINE_MAX)
            break;
        off += (size_t)snprintf(buf + off, size - off,
                                "lease iface=%s osname=%s duid=%s iaid=%u "
                                "address=%s hostname=%s bound=%ld expires=%ld\n",
                                l->iface, l->osname, duid, l->iaid, addr,
                                l->hostname[0] ? l->hostname : "-",
                                (long)l->bound, (long)l->expires);
    }
    state_file_path(V6_LEASE_STATE_FILE, path, sizeof(path));
    if (rw_write_file_atomic(path, buf) != 0)
        rw_log(1, "dhcp6", "cannot persist leases: %s", strerror(errno));
    free(buf);
}

/* Restores persisted DHCPv6 leases at startup. Expired or malformed entries
 * are ignored; the DHCPv6 server thread later drops leases whose server or
 * prefix no longer exists. Caller must hold config_lock. */
static void v6_leases_load_locked(void)
{
    size_t size = RW_V6_LEASE_MAX * V6_LEASE_LINE_MAX + 256;
    char path[512], *buf, *line, *save = NULL;
    time_t now = time(NULL);
    int r, n = 0, bad = 0;

    state_file_path(V6_LEASE_STATE_FILE, path, sizeof(path));
    buf = malloc(size);
    if (buf == NULL)
        return;
    r = rw_read_file(path, buf, size);
    if (r <= 0) {
        free(buf);
        return;
    }
    for (line = strtok_r(buf, "\n", &save); line != NULL;
         line = strtok_r(NULL, "\n", &save)) {
        char tmp[V6_LEASE_LINE_MAX];
        char *tok, *tsave = NULL;
        char *iface = NULL, *osname = NULL, *duid_s = NULL, *addr_s = NULL;
        char *host = NULL;
        unsigned char duid[130], addr[16];
        uint32_t iaid = 0;
        long bound = 0, expires = -1;
        int dlen, slot, ok = 1;
        svc_v6_lease *l;

        if (line[0] == '#' || line[0] == '\0')
            continue;
        if (strncmp(line, "lease ", 6) != 0 || strlen(line) >= sizeof(tmp)) {
            bad++;
            continue;
        }
        rw_strlcpy(tmp, line + 6, sizeof(tmp));
        for (tok = strtok_r(tmp, " ", &tsave); tok != NULL;
             tok = strtok_r(NULL, " ", &tsave)) {
            char *eq = strchr(tok, '=');
            if (eq == NULL)
                continue;
            *eq++ = '\0';
            if (!strcmp(tok, "iface")) iface = eq;
            else if (!strcmp(tok, "osname")) osname = eq;
            else if (!strcmp(tok, "duid")) duid_s = eq;
            else if (!strcmp(tok, "address")) addr_s = eq;
            else if (!strcmp(tok, "hostname")) host = eq;
            else if (!strcmp(tok, "iaid")) {
                if (parse_u32_strict(eq, &iaid) != 0) ok = 0;
            } else if (!strcmp(tok, "bound")) {
                if (parse_long_strict(eq, &bound) != 0 || bound < 0) ok = 0;
            } else if (!strcmp(tok, "expires")) {
                if (parse_long_strict(eq, &expires) != 0) ok = 0;
            }
        }
        dlen = hex_decode(duid_s, duid, sizeof(duid));
        if (!ok || iface == NULL || iface[0] == '\0' || strlen(iface) >= 64 ||
            osname == NULL || osname[0] == '\0' || strlen(osname) >= 64 ||
            dlen <= 0 || addr_s == NULL ||
            inet_pton(AF_INET6, addr_s, addr) != 1 ||
            expires <= (long)now) {
            bad++;
            continue;
        }
        for (slot = 0; slot < RW_V6_LEASE_MAX; slot++) {
            if (!g_v6_leases[slot].used)
                break;
        }
        if (slot >= RW_V6_LEASE_MAX)
            break;
        l = &g_v6_leases[slot];
        memset(l, 0, sizeof(*l));
        l->used = 1;
        memcpy(l->duid, duid, (size_t)dlen);
        l->duid_len = dlen;
        l->iaid = iaid;
        memcpy(l->addr, addr, 16);
        rw_strlcpy(l->iface, iface, sizeof(l->iface));
        rw_strlcpy(l->osname, osname, sizeof(l->osname));
        if (host != NULL && strcmp(host, "-") != 0)
            rw_strlcpy(l->hostname, host, sizeof(l->hostname));
        l->bound = (time_t)bound;
        l->expires = (time_t)expires;
        n++;
    }
    free(buf);
    if (n > 0)
        rw_log(0, "dhcp6", "restored %d persisted lease(s) from %s", n, path);
    if (bad > 0)
        rw_log(1, "dhcp6", "ignored %d invalid lease state line(s)", bad);
}

int services_dhcp6_leases(rw_dhcp6_lease *out, int max)
{
    time_t now = time(NULL);
    int i, n = 0;

    if (out == NULL || max <= 0)
        return 0;
    config_lock();
    for (i = 0; i < RW_V6_LEASE_MAX && n < max; i++) {
        svc_v6_lease *l = &g_v6_leases[i];
        if (!l->used || l->expires <= now)
            continue;
        memset(&out[n], 0, sizeof(out[n]));
        inet_ntop(AF_INET6, l->addr, out[n].address, sizeof(out[n].address));
        d6_duid_hex(l->duid, l->duid_len, out[n].duid, sizeof(out[n].duid));
        out[n].iaid = l->iaid;
        rw_strlcpy(out[n].iface, l->iface, sizeof(out[n].iface));
        rw_strlcpy(out[n].hostname, l->hostname, sizeof(out[n].hostname));
        out[n].expires = (long long)(l->expires - now);
        n++;
    }
    config_unlock();
    return n;
}

int services_dhcp6_server_lease_count(const char *iface)
{
    time_t now = time(NULL);
    int i, c = 0;

    if (iface == NULL)
        return 0;
    config_lock();
    for (i = 0; i < RW_V6_LEASE_MAX; i++) {
        svc_v6_lease *l = &g_v6_leases[i];
        if (l->used && l->expires > now && !strcmp(l->iface, iface))
            c++;
    }
    config_unlock();
    return c;
}

static const unsigned char *d6_find(const unsigned char *buf, int len,
                                    uint16_t code, int *olen)
{
    int off = 0;

    while (off + 4 <= len) {
        uint16_t c = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1]);
        int l = ((int)buf[off + 2] << 8) | buf[off + 3];
        if (off + 4 + l > len)
            break;
        if (c == code) {
            if (olen != NULL)
                *olen = l;
            return buf + off + 4;
        }
        off += 4 + l;
    }
    return NULL;
}

static int d6_put_status(unsigned char *buf, int len, int max, uint16_t code)
{
    unsigned char st[2];

    st[0] = (unsigned char)(code >> 8);
    st[1] = (unsigned char)(code & 0xff);
    return dh6_put(buf, len, max, DHCP6_OPT_STATUS, st, 2);
}

static int d6_put_iana(unsigned char *buf, int len, int max, uint32_t iaid,
                       const unsigned char *addr, uint32_t pref, uint32_t valid,
                       int status)
{
    unsigned char ia[12];
    int data_off;

    if (len + 4 + 12 > max)
        return -1;
    put32(ia, iaid);
    put32(ia + 4, valid / 2);
    put32(ia + 8, (valid / 5) * 4);
    len = dh6_put(buf, len, max, DHCP6_OPT_IA_NA, ia, 12);
    if (len < 0)
        return -1;
    data_off = len;
    if (addr != NULL) {
        unsigned char a[24];
        memcpy(a, addr, 16);
        put32(a + 16, pref);
        put32(a + 20, valid);
        len = dh6_put(buf, len, max, DHCP6_OPT_IAADDR, a, 24);
        if (len < 0)
            return -1;
    }
    if (status >= 0) {
        len = d6_put_status(buf, len, max, (uint16_t)status);
        if (len < 0)
            return -1;
    }
    /* Fill in the IA_NA option length: the 12 fixed bytes plus all nested
     * options. data_off is 16 bytes after the option start. */
    {
        int vlen = len - data_off + 12;
        buf[data_off - 14] = (unsigned char)(vlen >> 8);
        buf[data_off - 13] = (unsigned char)(vlen & 0xff);
    }
    return len;
}

static int d6_put_dns(unsigned char *buf, int len, int max, const char *list)
{
    unsigned char addrs[256];
    int n = 0;
    char tmp[256];
    char *save = NULL;
    char *tok;

    if (list == NULL || list[0] == '\0')
        return len;
    rw_strlcpy(tmp, list, sizeof(tmp));
    for (tok = strtok_r(tmp, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        struct in6_addr a;
        char *p = tok;
        while (*p == ' ' || *p == '\t')
            p++;
        rw_trim(p);
        if (n >= 16)
            break;
        if (*p != '\0' && inet_pton(AF_INET6, p, &a) == 1) {
            memcpy(addrs + n * 16, &a, 16);
            n++;
        }
    }
    if (n == 0)
        return len;
    return dh6_put(buf, len, max, DHCP6_OPT_DNS, addrs, n * 16);
}

static uint32_t d6_hash(const unsigned char *p, int n)
{
    uint32_t h = 2166136261u;
    int i;

    for (i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static uint64_t d6_host64(const struct in6_addr *a)
{
    uint64_t v = 0;
    int i;

    for (i = 8; i < 16; i++)
        v = (v << 8) | a->s6_addr[i];
    return v;
}

static void d6_set_host64(struct in6_addr *a, uint64_t v)
{
    int i;

    for (i = 15; i >= 8; i--) {
        a->s6_addr[i] = (unsigned char)(v & 0xff);
        v >>= 8;
    }
}

/* Lease helpers. Caller must hold config_lock. */
static int d6_lease_find_locked(const unsigned char *duid, int duid_len,
                                uint32_t iaid, const char *iface)
{
    int i;

    for (i = 0; i < RW_V6_LEASE_MAX; i++) {
        svc_v6_lease *l = &g_v6_leases[i];
        if (l->used && l->duid_len == duid_len &&
            !memcmp(l->duid, duid, (size_t)duid_len) && l->iaid == iaid &&
            !strcmp(l->iface, iface))
            return i;
    }
    return -1;
}

static int d6_addr_in_use_locked(const unsigned char *addr, int skip)
{
    int i;

    for (i = 0; i < RW_V6_LEASE_MAX; i++) {
        svc_v6_lease *l = &g_v6_leases[i];
        if (i == skip || !l->used || l->expires <= time(NULL))
            continue;
        if (!memcmp(l->addr, addr, 16))
            return 1;
    }
    return 0;
}

typedef struct {
    rw_dhcp6_server cfg;
    char osname[64];
    struct in6_addr prefix;
    int plen;
    struct in6_addr start;
    struct in6_addr end;
    unsigned char duid[10];
    int slot; /* socket table index for poll mapping, -1 = none */
} dh6_srv;

static int d6_split_cidr(const char *cidr, struct in6_addr *addr, int *plen)
{
    char tmp[128];
    char *slash;
    long p = 64;

    if (cidr == NULL || cidr[0] == '\0' || strlen(cidr) >= sizeof(tmp))
        return -1;
    rw_strlcpy(tmp, cidr, sizeof(tmp));
    slash = strchr(tmp, '/');
    if (slash != NULL) {
        *slash = '\0';
        p = strtol(slash + 1, NULL, 10);
        if (p < 0 || p > 128)
            return -1;
    }
    if (inet_pton(AF_INET6, tmp, addr) != 1)
        return -1;
    *plen = (int)p;
    return 0;
}

static int d6_srv_prepare(dh6_srv *rt, const rw_dhcp6_server *cfg)
{
    char tmp[160];
    char *dash;
    struct in6_addr a, b;

    memset(rt, 0, sizeof(*rt));
    rt->cfg = *cfg;
    if (d6_split_cidr(cfg->prefix, &a, &rt->plen) != 0 || rt->plen != 64)
        return -1;
    rt->prefix = a;
    memset(&rt->prefix.s6_addr[8], 0, 8);
    rt->start = rt->prefix;
    rt->end = rt->prefix;
    if (cfg->range[0] == '\0') {
        rt->start.s6_addr[14] = 0x10;
        rt->start.s6_addr[15] = 0x00;
        rt->end.s6_addr[14] = 0xff;
        rt->end.s6_addr[15] = 0xff;
    } else {
        if (strlen(cfg->range) >= sizeof(tmp))
            return -1;
        rw_strlcpy(tmp, cfg->range, sizeof(tmp));
        dash = strchr(tmp, '-');
        if (dash == NULL)
            return -1;
        *dash = '\0';
        if (inet_pton(AF_INET6, tmp, &a) != 1 ||
            inet_pton(AF_INET6, dash + 1, &b) != 1)
            return -1;
        if (memcmp(a.s6_addr, rt->prefix.s6_addr, 8) != 0) {
            if (memcmp(a.s6_addr, &in6addr_any.s6_addr[0], 8) != 0)
                return -1;
            memcpy(a.s6_addr, rt->prefix.s6_addr, 8);
        }
        if (memcmp(b.s6_addr, rt->prefix.s6_addr, 8) != 0) {
            if (memcmp(b.s6_addr, &in6addr_any.s6_addr[0], 8) != 0)
                return -1;
            memcpy(b.s6_addr, rt->prefix.s6_addr, 8);
        }
        if (memcmp(a.s6_addr, b.s6_addr, 16) > 0)
            return -1;
        rt->start = a;
        rt->end = b;
    }
    return 0;
}

/* Finds or allocates an IA_NA address. Returns 0 and fills out on success;
 * 1 with *err_status = NotOnLink when the requested address is off-link;
 * 2 with *err_status = NoAddrsAvail when the pool is exhausted. When commit
 * is 0 (Advertise without rapid commit) a candidate is computed but no lease
 * is stored unless the client already owns one. Caller holds config_lock. */
static int d6_alloc_locked(const dh6_srv *rt, const unsigned char *duid,
                           int duid_len, uint32_t iaid, const char *hostname,
                           const struct in6_addr *requested, int commit,
                           struct in6_addr *out)
{
    time_t now = time(NULL);
    int idx = d6_lease_find_locked(duid, duid_len, iaid, rt->cfg.interface);
    uint64_t start = d6_host64(&rt->start);
    uint64_t end = d6_host64(&rt->end);
    uint64_t count, i, first;
    int have = 0;

    if (idx >= 0 && g_v6_leases[idx].expires > now) {
        memcpy(out->s6_addr, g_v6_leases[idx].addr, 16);
        have = 1;
    }
    if (!have && requested != NULL) {
        uint64_t h;
        if (memcmp(requested->s6_addr, rt->prefix.s6_addr, 8) != 0)
            return 1;
        h = d6_host64(requested);
        if (h < start || h > end)
            return 1;
        if (!d6_addr_in_use_locked(requested->s6_addr, idx)) {
            memcpy(out->s6_addr, requested->s6_addr, 16);
            have = 1;
        }
    }
    if (!have) {
        uint64_t limit;
        if (end < start)
            return 2;
        count = end - start + 1;
        {
            unsigned char ia[4];
            uint32_t h = d6_hash(duid, duid_len);
            put32(ia, iaid);
            h ^= d6_hash(ia, 4);
            h *= 16777619u;
            first = (uint64_t)h % count;
        }
        limit = count < 65536 ? count : 65536;
        for (i = 0; i < limit; i++) {
            struct in6_addr c = rt->prefix;
            d6_set_host64(&c, start + ((first + i) % count));
            if (d6_addr_in_use_locked(c.s6_addr, idx))
                continue;
            memcpy(out->s6_addr, c.s6_addr, 16);
            have = 1;
            break;
        }
    }
    if (!have)
        return 2;
    if (!commit && idx < 0)
        return 0;
    if (idx < 0) {
        for (i = 0; i < RW_V6_LEASE_MAX; i++) {
            if (!g_v6_leases[i].used) {
                idx = (int)i;
                break;
            }
        }
        if (idx < 0) {
            time_t oldest = now + 1;
            for (i = 0; i < RW_V6_LEASE_MAX; i++) {
                if (g_v6_leases[i].expires <= oldest) {
                    oldest = g_v6_leases[i].expires;
                    idx = (int)i;
                }
            }
        }
        if (idx < 0)
            return 2;
        memset(&g_v6_leases[idx], 0, sizeof(g_v6_leases[idx]));
        g_v6_leases[idx].used = 1;
        g_v6_leases[idx].duid_len = duid_len;
        memcpy(g_v6_leases[idx].duid, duid, (size_t)duid_len);
        g_v6_leases[idx].iaid = iaid;
        rw_strlcpy(g_v6_leases[idx].iface, rt->cfg.interface,
                   sizeof(g_v6_leases[idx].iface));
        rw_strlcpy(g_v6_leases[idx].osname, rt->osname,
                   sizeof(g_v6_leases[idx].osname));
    }
    memcpy(g_v6_leases[idx].addr, out->s6_addr, 16);
    if (hostname != NULL && hostname[0] != '\0')
        rw_strlcpy(g_v6_leases[idx].hostname, hostname,
                   sizeof(g_v6_leases[idx].hostname));
    g_v6_leases[idx].bound = now;
    g_v6_leases[idx].expires = now +
        (rt->cfg.lease_time > 0 ? rt->cfg.lease_time : 3600);
    return 0;
}

static void d6_lease_remove_locked(const unsigned char *duid, int duid_len,
                                   uint32_t iaid, const char *iface)
{
    int idx = d6_lease_find_locked(duid, duid_len, iaid, iface);

    if (idx >= 0)
        memset(&g_v6_leases[idx], 0, sizeof(g_v6_leases[idx]));
}

static void d6_decode_fqdn(const unsigned char *wire, int len, char *out,
                           size_t outn)
{
    int off = 0;
    size_t pos = 0;

    if (outn == 0)
        return;
    out[0] = '\0';
    while (off < len) {
        int lab = wire[off++];
        int i;
        if (lab == 0)
            break;
        if (lab > 63 || off + lab > len)
            break;
        if (pos > 0 && pos + 1 < outn)
            out[pos++] = '.';
        for (i = 0; i < lab && pos + 1 < outn; i++) {
            unsigned char c = wire[off + i];
            if (!(isalnum(c) || c == '-' || c == '_'))
                c = '-';
            out[pos++] = (char)c;
        }
        off += lab;
    }
    out[pos] = '\0';
}

static void dhcp6_srv_handle(int fd, const dh6_srv *rt,
                             const unsigned char *msg, int mlen,
                             const struct sockaddr_in6 *from)
{
    unsigned char out[1200];
    const unsigned char *opts, *cid, *sid, *iana, *fqdn;
    int optlen, cidlen = 0, sidlen = 0, ianalen = 0, fqdnlen = 0;
    int mtype, olen, reply_type, lease_time, pref, valid;
    int forbid_sid, need_sid;
    uint32_t xid, iaid = 0;
    const unsigned char *reqp = NULL;
    struct in6_addr req;
    char hostname[64] = "";
    time_t now = time(NULL);
    int leases_dirty = 0;

    if (mlen < 4)
        return;
    mtype = msg[0];
    if (mtype != DHCP6_SOLICIT && mtype != DHCP6_REQUEST &&
        mtype != DHCP6_RENEW && mtype != DHCP6_REBIND &&
        mtype != DHCP6_CONFIRM && mtype != DHCP6_RELEASE &&
        mtype != DHCP6_DECLINE && mtype != DHCP6_INFO_REQUEST)
        return;
    if (rt->cfg.stateless && mtype != DHCP6_INFO_REQUEST)
        return;
    opts = msg + 4;
    optlen = mlen - 4;
    cid = d6_find(opts, optlen, DHCP6_OPT_CLIENTID, &cidlen);
    sid = d6_find(opts, optlen, DHCP6_OPT_SERVERID, &sidlen);
    if (cid != NULL && (cidlen <= 0 || cidlen > 130))
        return;
    if (mtype != DHCP6_INFO_REQUEST && cid == NULL)
        return;
    forbid_sid = (mtype == DHCP6_SOLICIT || mtype == DHCP6_REBIND ||
                  mtype == DHCP6_CONFIRM);
    need_sid = (mtype == DHCP6_REQUEST || mtype == DHCP6_RENEW ||
                mtype == DHCP6_RELEASE || mtype == DHCP6_DECLINE);
    if (forbid_sid) {
        if (sid != NULL)
            return;
    } else if (need_sid) {
        if (sid == NULL || sidlen != 10 || memcmp(sid, rt->duid, 10) != 0)
            return;
    } else if (mtype == DHCP6_INFO_REQUEST) {
        /* RFC 8415: Information-request must not carry a Server Identifier. */
        if (sid != NULL)
            return;
    } else if (sid != NULL &&
               (sidlen != 10 || memcmp(sid, rt->duid, 10) != 0)) {
        return;
    }

    reply_type = (mtype == DHCP6_SOLICIT) ? DHCP6_ADVERTISE : DHCP6_REPLY;
    xid = ((uint32_t)msg[1] << 16) | ((uint32_t)msg[2] << 8) | msg[3];
    (void)xid;
    out[0] = (unsigned char)reply_type;
    out[1] = msg[1];
    out[2] = msg[2];
    out[3] = msg[3];
    olen = 4;
    olen = dh6_put(out, olen, (int)sizeof(out), DHCP6_OPT_SERVERID,
                   rt->duid, 10);
    if (olen < 0)
        return;
    if (cid != NULL) {
        olen = dh6_put(out, olen, (int)sizeof(out), DHCP6_OPT_CLIENTID,
                       cid, cidlen);
        if (olen < 0)
            return;
    }
    olen = d6_put_dns(out, olen, (int)sizeof(out), rt->cfg.dns_server);
    if (olen < 0)
        return;

    lease_time = rt->cfg.lease_time > 0 ? rt->cfg.lease_time : 3600;
    pref = rt->cfg.preferred_lifetime > 0 ? rt->cfg.preferred_lifetime :
           (lease_time / 5) * 4;
    valid = lease_time;

    iana = d6_find(opts, optlen, DHCP6_OPT_IA_NA, &ianalen);
    if (iana != NULL && ianalen >= 12) {
        const unsigned char *iaaddr;
        int iaaddrlen = 0;
        iaid = get32(iana);
        iaaddr = d6_find(iana + 12, ianalen - 12, 5 /* IAADDR */, &iaaddrlen);
        if (iaaddr != NULL && iaaddrlen >= 24) {
            memcpy(req.s6_addr, iaaddr, 16);
            reqp = req.s6_addr;
        }
    } else {
        iana = NULL;
    }
    fqdn = d6_find(opts, optlen, DHCP6_OPT_FQDN, &fqdnlen);
    if (fqdn != NULL && fqdnlen > 1)
        d6_decode_fqdn(fqdn + 1, fqdnlen - 1, hostname, sizeof(hostname));

    config_lock();
    if (mtype == DHCP6_SOLICIT) {
        int rapid = rt->cfg.rapid_commit &&
                    d6_find(opts, optlen, DHCP6_OPT_RAPID, NULL) != NULL;
        if (rapid)
            reply_type = DHCP6_REPLY;
        if (!rt->cfg.stateless && iana != NULL) {
            struct in6_addr chosen;
            int rc = d6_alloc_locked(rt, cid, cidlen, iaid, hostname, NULL,
                                     rapid, &chosen);
            if (rc != 0)
                olen = d6_put_iana(out, olen, (int)sizeof(out), iaid, NULL,
                                   0, 0, DHCP6_STATUS_NOADDRS);
            else {
                leases_dirty = 1;
                if (rapid)
                    olen = dh6_put(out, olen, (int)sizeof(out),
                                   DHCP6_OPT_RAPID, NULL, 0);
                if (olen >= 0)
                    olen = d6_put_iana(out, olen, (int)sizeof(out), iaid,
                                       chosen.s6_addr, (uint32_t)pref,
                                       (uint32_t)valid, -1);
            }
        } else if (rapid) {
            olen = dh6_put(out, olen, (int)sizeof(out), DHCP6_OPT_RAPID,
                           NULL, 0);
        }
    } else if (mtype == DHCP6_REQUEST) {
        if (!rt->cfg.stateless && iana != NULL) {
            struct in6_addr chosen;
            int rc = d6_alloc_locked(rt, cid, cidlen, iaid, hostname,
                                     reqp != NULL ? &req : NULL, 1, &chosen);
            if (rc == 1)
                olen = d6_put_iana(out, olen, (int)sizeof(out), iaid, NULL,
                                   0, 0, DHCP6_STATUS_NOTONLINK);
            else if (rc != 0)
                olen = d6_put_iana(out, olen, (int)sizeof(out), iaid, NULL,
                                   0, 0, DHCP6_STATUS_NOADDRS);
            else {
                leases_dirty = 1;
                olen = d6_put_iana(out, olen, (int)sizeof(out), iaid,
                                   chosen.s6_addr, (uint32_t)pref,
                                   (uint32_t)valid, -1);
            }
        }
    } else if (mtype == DHCP6_RENEW || mtype == DHCP6_REBIND) {
        if (iana != NULL) {
            int idx = d6_lease_find_locked(cid, cidlen, iaid,
                                           rt->cfg.interface);
            if (idx < 0 || g_v6_leases[idx].expires <= now) {
                olen = d6_put_iana(out, olen, (int)sizeof(out), iaid, NULL,
                                   0, 0, DHCP6_STATUS_NOBINDING);
            } else {
                struct in6_addr a;
                memcpy(a.s6_addr, g_v6_leases[idx].addr, 16);
                if (hostname[0] != '\0')
                    rw_strlcpy(g_v6_leases[idx].hostname, hostname,
                               sizeof(g_v6_leases[idx].hostname));
                g_v6_leases[idx].bound = now;
                g_v6_leases[idx].expires = now + lease_time;
                leases_dirty = 1;
                olen = d6_put_iana(out, olen, (int)sizeof(out), iaid,
                                   a.s6_addr, (uint32_t)pref,
                                   (uint32_t)valid, -1);
            }
        }
    } else if (mtype == DHCP6_CONFIRM) {
        if (iana != NULL) {
            int ok = 0;
            if (reqp != NULL &&
                !memcmp(req.s6_addr, rt->prefix.s6_addr, 8)) {
                uint64_t h = d6_host64(&req);
                if (h >= d6_host64(&rt->start) && h <= d6_host64(&rt->end))
                    ok = 1;
            }
            olen = d6_put_iana(out, olen, (int)sizeof(out), iaid, NULL,
                               0, 0, ok ? DHCP6_STATUS_SUCCESS :
                               DHCP6_STATUS_NOTONLINK);
        }
    } else if (mtype == DHCP6_RELEASE || mtype == DHCP6_DECLINE) {
        if (iana != NULL &&
            d6_lease_find_locked(cid, cidlen, iaid,
                                 rt->cfg.interface) >= 0) {
            d6_lease_remove_locked(cid, cidlen, iaid, rt->cfg.interface);
            leases_dirty = 1;
        }
        olen = d6_put_status(out, olen, (int)sizeof(out),
                             DHCP6_STATUS_SUCCESS);
    } else { /* INFORMATION-REQUEST */
        if (rt->cfg.stateless && iana != NULL) {
            olen = d6_put_iana(out, olen, (int)sizeof(out), iaid, NULL, 0, 0,
                               DHCP6_STATUS_NOADDRS);
            if (olen < 0)
                olen = -1;
        }
        if (olen >= 0)
            olen = d6_put_status(out, olen, (int)sizeof(out),
                                 DHCP6_STATUS_SUCCESS);
    }
    if (leases_dirty)
        v6_leases_save_locked();
    config_unlock();
    if (olen < 0)
        return;
    out[0] = (unsigned char)reply_type;
    (void)sendto(fd, out, (size_t)olen, 0, (const struct sockaddr *)from,
                 sizeof(*from));
}

static int dhcp6_srv_socket(const char *osname)
{
    struct sockaddr_in6 sa;
    struct ipv6_mreq mreq;
    int fd, one = 1;
    unsigned int idx = if_nametoindex(osname);

    if (idx == 0)
        return -1;
    fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    if (net_socket_bind_device(fd, osname) != 0) {
        close(fd);
        return -1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_addr = in6addr_any;
    sa.sin6_port = htons(DHCP6_SERVER_PORT);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    memset(&mreq, 0, sizeof(mreq));
    inet_pton(AF_INET6, "ff02::1:2", &mreq.ipv6mr_multiaddr);
    mreq.ipv6mr_interface = idx;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq,
                   sizeof(mreq)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void *dhcp6_server_thread(void *arg)
{
    (void)arg;
    for (;;) {
        dh6_srv srvs[RW_MAX_DHCP6_SERVER];
        int n = 0, i, j;
        int used[RW_MAX_DHCP6_SERVER] = { 0 };
        struct pollfd pfds[RW_MAX_DHCP6_SERVER];
        int nfds = 0;

        config_lock();
        for (i = 0; i < g_cfg.ndhcp6_servers && n < RW_MAX_DHCP6_SERVER; i++) {
            rw_dhcp6_server *cfg = &g_cfg.dhcp6_servers[i];
            rw_iface *ifp;
            unsigned char mac[6];

            if (!license_has_feature("dhcp-server"))
                break;
            if (cfg->disabled)
                continue;
            ifp = config_find_if(cfg->interface);
            if (ifp == NULL || ifp->disabled || !net_if_present(ifp->osname))
                continue;
            if (d6_srv_prepare(&srvs[n], cfg) != 0)
                continue;
            rw_strlcpy(srvs[n].osname, ifp->osname, sizeof(srvs[n].osname));
            memset(mac, 0, sizeof(mac));
            if (net_iface_mac(ifp->osname, mac) != 0)
                memset(mac, 0, sizeof(mac));
            /* DUID-LL: type 3, hardware type 1 (Ethernet), MAC. */
            srvs[n].duid[0] = 0;
            srvs[n].duid[1] = 3;
            srvs[n].duid[2] = 0;
            srvs[n].duid[3] = 1;
            memcpy(srvs[n].duid + 4, mac, 6);
            n++;
        }
        config_unlock();

        for (i = 0; i < n; i++) {
            int found = -1;
            srvs[i].slot = -1;
            for (j = 0; j < RW_MAX_DHCP6_SERVER; j++) {
                if (g_v6srv_socks[j].fd >= 0 &&
                    !strcmp(g_v6srv_socks[j].osname, srvs[i].osname)) {
                    found = j;
                    break;
                }
            }
            if (found < 0) {
                for (j = 0; j < RW_MAX_DHCP6_SERVER; j++) {
                    if (g_v6srv_socks[j].fd < 0) {
                        int fd = dhcp6_srv_socket(srvs[i].osname);
                        if (fd >= 0) {
                            g_v6srv_socks[j].fd = fd;
                            rw_strlcpy(g_v6srv_socks[j].osname,
                                       srvs[i].osname,
                                       sizeof(g_v6srv_socks[j].osname));
                            found = j;
                            rw_log(0, "dhcp6", "server listening on %s",
                                   srvs[i].osname);
                        }
                        break;
                    }
                }
            }
            if (found >= 0) {
                used[found] = 1;
                pfds[nfds].fd = g_v6srv_socks[found].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
                /* Remember which socket slot this server uses. */
                srvs[i].slot = found;
            }
        }
        for (j = 0; j < RW_MAX_DHCP6_SERVER; j++) {
            if (g_v6srv_socks[j].fd >= 0 && !used[j]) {
                close(g_v6srv_socks[j].fd);
                g_v6srv_socks[j].fd = -1;
                g_v6srv_socks[j].osname[0] = '\0';
            }
        }
        /* Drop expired leases and leases whose server was removed. */
        {
            int removed = 0;

            config_lock();
            for (j = 0; j < RW_V6_LEASE_MAX; j++) {
                time_t now = time(NULL);
                svc_v6_lease *l = &g_v6_leases[j];
                if (!l->used)
                    continue;
                if (l->expires <= now) {
                    memset(l, 0, sizeof(*l));
                    removed = 1;
                    continue;
                }
                {
                    int alive = 0;
                    for (i = 0; i < n; i++) {
                        if (!strcmp(srvs[i].cfg.interface, l->iface)) {
                            alive = (!srvs[i].cfg.stateless &&
                                     l->osname[0] &&
                                     !memcmp(l->addr, srvs[i].prefix.s6_addr, 8));
                            break;
                        }
                    }
                    if (!alive) {
                        memset(l, 0, sizeof(*l));
                        removed = 1;
                    }
                }
            }
            if (removed)
                v6_leases_save_locked();
            config_unlock();
        }

        if (nfds == 0) {
            sleep(1);
            continue;
        }
        if (poll(pfds, (nfds_t)nfds, 1000) <= 0)
            continue;
        for (i = 0; i < nfds; i++) {
            unsigned char buf[1500];
            struct sockaddr_in6 from;
            socklen_t fromlen;
            ssize_t r;
            int si;

            if (!(pfds[i].revents & POLLIN))
                continue;
            /* Map the poll slot back to the server snapshot. */
            si = -1;
            for (j = 0; j < n; j++) {
                if (srvs[j].slot >= 0 && srvs[j].slot < RW_MAX_DHCP6_SERVER &&
                    g_v6srv_socks[srvs[j].slot].fd == pfds[i].fd) {
                    si = j;
                    break;
                }
            }
            if (si < 0)
                continue;
            fromlen = sizeof(from);
            r = recvfrom(pfds[i].fd, buf, sizeof(buf), 0,
                         (struct sockaddr *)&from, &fromlen);
            if (r <= 0)
                continue;
            dhcp6_srv_handle(pfds[i].fd, &srvs[si], buf, (int)r, &from);
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Start                                                               */
/* ------------------------------------------------------------------ */
/* ------------------------------------------------------------------ */
/* Start                                                               */
/* ------------------------------------------------------------------ */

static void *route_monitor_thread(void *arg)
{
    (void)arg;
    for (;;) {
        config_route_health_tick();
        usleep(500000);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Scheduler                                                           */
/* ------------------------------------------------------------------ */

/* Runs /system scheduler entries every second. Due entries are copied out
 * under config_lock and executed without holding it (the event commands take
 * the lock themselves). */
static void *scheduler_thread(void *arg)
{
    (void)arg;
    for (;;) {
        char events[RW_MAX_SCHED][256];
        char names[RW_MAX_SCHED][32];
        int ndue = 0, i, dirty = 0;
        time_t now = time(NULL);

        config_lock();
        for (i = 0; i < g_cfg.nsched; i++) {
            rw_sched *s = &g_cfg.sched[i];
            if (s->disabled || s->interval <= 0)
                continue;
            if (s->next_run <= 0) {
                s->next_run = now + s->interval;
                dirty = 1;
                continue;
            }
            if (now < s->next_run)
                continue;
            if (ndue < RW_MAX_SCHED) {
                rw_strlcpy(names[ndue], s->name, sizeof(names[ndue]));
                rw_strlcpy(events[ndue], s->on_event, sizeof(events[ndue]));
                ndue++;
            }
            s->last_run = now;
            s->runs++;
            s->next_run = now + s->interval;
            dirty = 1;
        }
        if (dirty)
            (void)config_save();
        config_unlock();

        for (i = 0; i < ndue; i++) {
            rw_log(0, "scheduler", "running %s: %s", names[i], events[i]);
            if (cli_exec_line_quiet(events[i]) != 0)
                rw_log(1, "scheduler", "%s failed: %s", names[i], events[i]);
        }
        sleep(1);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Netwatch (host monitoring)                                          */
/* ------------------------------------------------------------------ */

/* Probes /tool netwatch hosts when due. The ICMP probe runs outside
 * config_lock; up-script/down-script run through cli_exec_line_quiet()
 * without holding it (the event takes cli_lock itself). */
static void *netwatch_thread(void *arg)
{
    (void)arg;
    for (;;) {
        int i, k, ntodo = 0;
        char hosts[RW_MAX_NETWATCH][64];
        time_t now = time(NULL);

        config_lock();
        for (i = 0; i < g_cfg.nnetwatch && ntodo < RW_MAX_NETWATCH; i++) {
            rw_netwatch *w = &g_cfg.netwatch[i];
            if (w->disabled || w->host[0] == '\0')
                continue;
            if (w->last_check > 0 && now - w->last_check < w->interval)
                continue;
            rw_strlcpy(hosts[ntodo], w->host, sizeof(hosts[ntodo]));
            ntodo++;
        }
        config_unlock();

        for (k = 0; k < ntodo; k++) {
            int up = net_probe_host(hosts[k], 1000) == 0;
            int new_status = up ? 1 : 2;
            char script[256] = "";
            int changed = 0;
            time_t when = time(NULL);

            config_lock();
            for (i = 0; i < g_cfg.nnetwatch; i++) {
                rw_netwatch *w = &g_cfg.netwatch[i];
                if (strcmp(w->host, hosts[k]) != 0)
                    continue;
                w->checks++;
                if (up)
                    w->up_count++;
                else
                    w->down_count++;
                w->last_check = when;
                if (w->status != new_status) {
                    w->status = new_status;
                    w->since = when;
                    changed = 1;
                    if (up && w->up_script[0] != '\0')
                        rw_strlcpy(script, w->up_script, sizeof(script));
                    else if (!up && w->down_script[0] != '\0')
                        rw_strlcpy(script, w->down_script, sizeof(script));
                }
                break;
            }
            config_unlock();
            if (changed) {
                rw_log(up ? 0 : 1, "netwatch", "%s %s", hosts[k],
                       up ? "up" : "down");
                if (script[0] != '\0') {
                    rw_log(0, "netwatch", "running %s-script for %s: %s",
                           up ? "up" : "down", hosts[k], script);
                    if (cli_exec_line_quiet(script) != 0)
                        rw_log(2, "netwatch", "%s-script failed for %s",
                               up ? "up" : "down", hosts[k]);
                }
            }
        }
        sleep(1);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* SNMP agent (SNMPv2c, read-only)                                     */
/* ------------------------------------------------------------------ */

static void *snmp_thread(void *arg)
{
    int fd = -1;
    int bound_port = 0;
    unsigned char req[2048];
    unsigned char resp[4096];

    (void)arg;
    for (;;) {
        int enabled, port;
        struct sockaddr_in sa;
        struct timeval tv;

        config_lock();
        enabled = g_cfg.snmp.enabled;
        port = g_cfg.snmp.port;
        config_unlock();

        if (!enabled || port <= 0) {
            if (fd >= 0) {
                close(fd);
                fd = -1;
                bound_port = 0;
            }
            usleep(300000);
            continue;
        }
        if (fd >= 0 && bound_port != port) {
            close(fd);
            fd = -1;
            bound_port = 0;
        }
        if (fd < 0) {
            fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (fd < 0) {
                usleep(500000);
                continue;
            }
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_ANY);
            sa.sin_port = htons((uint16_t)port);
            if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
                close(fd);
                fd = -1;
                usleep(500000);
                continue;
            }
            tv.tv_sec = 0;
            tv.tv_usec = 500000;
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            bound_port = port;
            rw_log(0, "snmp", "agent listening on UDP port %d", port);
        }
        {
            struct sockaddr_in from;
            socklen_t flen = sizeof(from);
            ssize_t n = recvfrom(fd, req, sizeof(req), 0,
                                 (struct sockaddr *)&from, &flen);
            size_t rlen = 0;

            if (n > 0 &&
                snmp_handle_packet(req, (size_t)n, resp, sizeof(resp), &rlen) == 1 &&
                rlen > 0 && rlen <= sizeof(resp))
                (void)sendto(fd, resp, rlen, 0, (struct sockaddr *)&from, flen);
        }
    }
    return NULL;
}

/* Persists the DNS cache when it changed (at most once per second). */
static void *state_persist_thread(void *arg)
{
    (void)arg;
    for (;;) {
        sleep(1);
        dns_cache_persist_tick();
    }
    return NULL;
}

static int g_started;

void services_start(void)
{
    pthread_t t;

    if (g_started)
        return;
    g_started = 1;
    /* Restore persisted dynamic state before the service threads start. */
    config_lock();
    v6_leases_load_locked();
    config_unlock();
    dns_cache_load();
    for (int i = 0; i < RW_MAX_DHCP_SERVER; i++)
        g_srv_socks[i].fd = -1;
    for (int i = 0; i < RW_MAX_DHCP6_SERVER; i++)
        g_v6srv_socks[i].fd = -1;
    for (int i = 0; i < RW_MAX_DHCP_RELAY; i++) {
        g_relay_socks[i].cfd = -1;
        g_relay_socks[i].sfd = -1;
    }
    if (pthread_create(&t, NULL, dhcp_server_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, dhcp_relay_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, dhcp_client_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, dhcp6_client_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, dhcp6_server_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, ra_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, dns_udp_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, dns_tcp_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, dns_udp6_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, dns_tcp6_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, ntp_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, ntp_server_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, route_monitor_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, scheduler_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, netwatch_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, snmp_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, state_persist_thread, NULL) == 0)
        pthread_detach(t);
    ssh_start();
    wg_thread_start();
    rw_log(0, "services", "DHCP, DNS, NTP, route monitor, scheduler, netwatch, SNMP, state persistence, SSH and WireGuard services started");
}
