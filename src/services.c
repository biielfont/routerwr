#define _GNU_SOURCE
#include "services.h"
#include "board.h"
#include "config.h"
#include "license.h"
#include "net.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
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
static pthread_mutex_t g_cache_lock = PTHREAD_MUTEX_INITIALIZER;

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
            return;
        }
    }
    for (i = 0; i < RW_MAX_DNS_CACHE; i++) {
        if (g_cache[i].used) {
            g_cache[i].used = 0;
            g_cache_used--;
            return;
        }
    }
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

static int dns_udp_query(const char *server, const unsigned char *query,
                         int qlen, unsigned char *resp, int respn)
{
    struct sockaddr_in dst;
    struct timeval tv;
    int fd;
    ssize_t n;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(DNS_PORT);
    if (inet_pton(AF_INET, server, &dst.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    if (sendto(fd, query, (size_t)qlen, 0,
               (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(fd);
        return -1;
    }
    n = recv(fd, resp, (size_t)respn, 0);
    close(fd);
    if (n < 12)
        return -1;
    return (int)n;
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

/* Answer an A/ANY query from /ip dns static. Returns the response length,
 * 0 when there is no static entry for the name, or -1 on error. */
static int dns_static_answer(const unsigned char *query, int qlen,
                             const char *name, uint16_t qtype, uint16_t qclass,
                             int qend, unsigned char *out, int outn)
{
    uint32_t ips[8];
    uint32_t ttls[8];
    int i, matches = 0, found_name = 0, total;

    if (qclass != 1 && qclass != 255)
        return 0;
    config_lock();
    for (i = 0; i < g_cfg.ndns_static; i++) {
        rw_dns_static *d = &g_cfg.dns_static[i];
        uint32_t ip;

        if (d->disabled)
            continue;
        if (!dns_name_matches(d->name, name))
            continue;
        found_name = 1;
        if ((qtype == 1 || qtype == 255) && matches < 8 &&
            rw_parse_ipv4(d->address, &ip) == 0) {
            ips[matches] = ip;
            ttls[matches] = d->ttl > 0 ? (uint32_t)d->ttl : 3600;
            matches++;
        }
    }
    config_unlock();
    if (!found_name)
        return 0;
    if (qlen < 12 || qend > qlen || qend > outn)
        return -1;
    memcpy(out, query, (size_t)qend);
    out[2] = (unsigned char)(0x80 | (query[2] & 0x01)); /* QR=1, copy RD */
    out[3] = 0x80; /* RA=1, rcode NOERROR */
    out[4] = 0;
    out[5] = 1;
    out[6] = (unsigned char)(matches >> 8);
    out[7] = (unsigned char)(matches & 0xff);
    out[8] = out[9] = out[10] = out[11] = 0;
    total = qend;
    for (i = 0; i < matches; i++) {
        if (total + 16 > outn)
            return -1;
        out[total++] = 0xc0;
        out[total++] = 0x0c;
        out[total++] = 0x00;
        out[total++] = 0x01; /* A */
        out[total++] = 0x00;
        out[total++] = 0x01; /* IN */
        out[total++] = (unsigned char)(ttls[i] >> 24);
        out[total++] = (unsigned char)(ttls[i] >> 16);
        out[total++] = (unsigned char)(ttls[i] >> 8);
        out[total++] = (unsigned char)ttls[i];
        out[total++] = 0;
        out[total++] = 4;
        out[total++] = (unsigned char)(ips[i] >> 24);
        out[total++] = (unsigned char)(ips[i] >> 16);
        out[total++] = (unsigned char)(ips[i] >> 8);
        out[total++] = (unsigned char)ips[i];
    }
    return total;
}

static int dns_process(const unsigned char *query, int qlen,
                       unsigned char *out, int outn)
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

static void *dns_udp_thread(void *arg)
{
    struct sockaddr_in addr;
    int fd;

    (void)arg;
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        rw_log(2, "dns", "cannot create UDP socket: %s", strerror(errno));
        return NULL;
    }
    {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(DNS_PORT);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        rw_log(2, "dns", "cannot bind UDP 53: %s", strerror(errno));
        close(fd);
        return NULL;
    }
    rw_log(0, "dns", "UDP server listening on port 53");
    for (;;) {
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        unsigned char query[DNS_MAX_PACKET], resp[DNS_MAX_PACKET];
        ssize_t n;
        int rn;

        n = recvfrom(fd, query, sizeof(query), 0,
                     (struct sockaddr *)&from, &flen);
        if (n <= 0)
            continue;
        rn = dns_process(query, (int)n, resp, sizeof(resp));
        if (rn > 0)
            sendto(fd, resp, (size_t)rn, 0,
                   (struct sockaddr *)&from, flen);
    }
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

static void *dns_tcp_thread(void *arg)
{
    struct sockaddr_in addr;
    int fd;

    (void)arg;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return NULL;
    {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(DNS_PORT);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 4) != 0) {
        rw_log(2, "dns", "cannot bind TCP 53: %s", strerror(errno));
        close(fd);
        return NULL;
    }
    rw_log(0, "dns", "TCP server listening on port 53");
    for (;;) {
        int c = accept(fd, NULL, NULL);
        struct timeval tv;
        unsigned char hdr[2], query[DNS_MAX_PACKET], resp[DNS_MAX_PACKET];
        int qlen, rn;

        if (c < 0)
            continue;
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
        rn = dns_process(query, qlen, resp, sizeof(resp));
        if (rn > 0) {
            hdr[0] = (unsigned char)(rn >> 8);
            hdr[1] = (unsigned char)(rn & 0xff);
            if (tcp_write_full(c, hdr, 2) == 0)
                tcp_write_full(c, resp, (size_t)rn);
        }
        close(c);
    }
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

static int dhcp_send_reply(int fd, const struct dhcp_msg *req, int reqlen,
                           uint8_t type, uint32_t yiaddr, uint32_t server,
                           uint32_t mask, uint32_t gateway, const char *dns_list,
                           const char *domain, const char *ntp_list,
                           int lease_time, const char *hostname)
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
                            dns_buf, domain_buf, ntp_buf, lease_time, hostname);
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
                            dns_buf, domain_buf, ntp_buf, lease_time, hostname);
            return;
        }
        dhcp_send_reply(fd, req, reqlen, 5, ip, server_ip, mask, gateway,
                        dns_buf, domain_buf, ntp_buf, lease_time, hostname);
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
    struct sockaddr_in dst;
    struct timeval tv;
    unsigned char req[48], resp[48];
    ssize_t n;
    int fd;

    memset(req, 0, sizeof(req));
    req[0] = 0x1b; /* LI=0, VN=3, mode=3 (client) */
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(123);
    if (inet_pton(AF_INET, server, &dst.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    if (sendto(fd, req, sizeof(req), 0, (struct sockaddr *)&dst,
               sizeof(dst)) < 0) {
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

static int g_started;

void services_start(void)
{
    pthread_t t;

    if (g_started)
        return;
    g_started = 1;
    for (int i = 0; i < RW_MAX_DHCP_SERVER; i++)
        g_srv_socks[i].fd = -1;
    if (pthread_create(&t, NULL, dhcp_server_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, dhcp_client_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, dns_udp_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, dns_tcp_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, ntp_thread, NULL) == 0)
        pthread_detach(t);
    if (pthread_create(&t, NULL, route_monitor_thread, NULL) == 0)
        pthread_detach(t);
    rw_log(0, "services", "DHCP, DNS, NTP and route monitor services started");
}
