#define _GNU_SOURCE
#include "web.h"
#include "board.h"
#include "config.h"
#include "cli.h"
#include "license.h"
#include "net.h"
#include "services.h"
#include "update.h"
#include "util.h"
#include "web_assets.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define WEB_PORT 80
#define WEB_REQ_MAX 16384
#define WEB_BODY_MAX 4096
#define WEB_SESSIONS 16
#define WEB_SESSION_TTL 3600
#define WEB_LOGIN_MAX_FAILS 5
#define WEB_LOGIN_LOCK_SECS 60

/* Login throttling state. The web server handles one connection at a time,
 * so plain statics are enough. */
static int g_login_fails;
static time_t g_login_lock_until;

typedef struct {
    int used;
    char token[33];
    char user[32];
    time_t expires;
} web_session;

static web_session g_sessions[WEB_SESSIONS];
static pthread_mutex_t g_session_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    char *p;
    size_t len;
    size_t cap;
} jbuf;

static int jbuf_add(jbuf *b, const char *data, size_t n)
{
    char *np;
    size_t need = b->len + n + 1;

    if (need > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (cap < need)
            cap *= 2;
        np = realloc(b->p, cap);
        if (np == NULL)
            return -1;
        b->p = np;
        b->cap = cap;
    }
    memcpy(b->p + b->len, data, n);
    b->len += n;
    b->p[b->len] = '\0';
    return 0;
}

static void jlit(jbuf *b, const char *s)
{
    jbuf_add(b, s, strlen(s));
}

static int jbuf_printf(jbuf *b, const char *fmt, ...)
{
    va_list ap;
    char tmp[512];
    int n;

    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0)
        return -1;
    if ((size_t)n >= sizeof(tmp))
        return jbuf_add(b, tmp, sizeof(tmp) - 1);
    return jbuf_add(b, tmp, (size_t)n);
}

static int json_str(jbuf *b, const char *s)
{
    const unsigned char *p = (const unsigned char *)(s ? s : "");

    if (jbuf_add(b, "\"", 1) != 0)
        return -1;
    while (*p) {
        char esc[8];
        if (*p == '"' || *p == '\\') {
            esc[0] = '\\';
            esc[1] = (char)*p;
            esc[2] = '\0';
            if (jbuf_add(b, esc, 2) != 0)
                return -1;
        } else if (*p < 0x20) {
            snprintf(esc, sizeof(esc), "\\u%04x", *p);
            if (jbuf_add(b, esc, 6) != 0)
                return -1;
        } else {
            if (jbuf_add(b, (const char *)p, 1) != 0)
                return -1;
        }
        p++;
    }
    return jbuf_add(b, "\"", 1);
}

static int json_key(jbuf *b, const char *key)
{
    if (jbuf_add(b, "\"", 1) != 0)
        return -1;
    if (jbuf_add(b, key, strlen(key)) != 0)
        return -1;
    return jbuf_add(b, "\":", 2);
}

static void web_ipv4(uint32_t ip, char *out, size_t n)
{
    snprintf(out, n, "%u.%u.%u.%u", (ip >> 24) & 0xff, (ip >> 16) & 0xff,
             (ip >> 8) & 0xff, ip & 0xff);
}

static void send_all(int fd, const void *buf, size_t n)
{
    const char *p = buf;
    size_t done = 0;

    while (done < n) {
        ssize_t r = send(fd, p + done, n - done, MSG_NOSIGNAL);
        if (r <= 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        done += (size_t)r;
    }
}

static void send_response(int fd, int code, const char *reason,
                          const char *ctype, const char *extra,
                          const void *body, size_t body_len)
{
    char hdr[2048];
    int n;

    n = snprintf(hdr, sizeof(hdr),
                 "HTTP/1.1 %d %s\r\n"
                 "Server: RouterWR\r\n"
                 "Content-Type: %s\r\n"
                 "Content-Length: %zu\r\n"
                 "Connection: close\r\n"
                 "X-Content-Type-Options: nosniff\r\n"
                 "X-Frame-Options: DENY\r\n"
                 "Referrer-Policy: no-referrer\r\n"
                 "Permissions-Policy: camera=(), microphone=(), geolocation=()\r\n"
                 "Content-Security-Policy: default-src 'self'; img-src 'self' data:; "
                 "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                 "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                 "form-action 'self'\r\n"
                 "%s"
                 "\r\n",
                 code, reason, ctype, body_len, extra ? extra : "");
    if (n < 0)
        return;
    send_all(fd, hdr, (size_t)n);
    if (body != NULL && body_len > 0)
        send_all(fd, body, body_len);
}

static void send_text(int fd, int code, const char *reason, const char *ctype,
                      const char *body, const char *extra)
{
    send_response(fd, code, reason, ctype, extra, body, strlen(body));
}

static void send_redirect(int fd, const char *location, const char *cookie)
{
    char extra[640];

    snprintf(extra, sizeof(extra), "Location: %s\r\n%s", location,
             cookie ? cookie : "");
    send_response(fd, 302, "Found", "text/plain", extra, "", 0);
}

/* Compares an authority (host or host:port) with the Host header, ignoring
 * case and treating an explicit ":80" as the default HTTP port. */
static int authority_matches(const char *a, size_t alen, const char *host)
{
    size_t hlen = strlen(host);

    if (alen >= 3 && !strncasecmp(a + alen - 3, ":80", 3))
        alen -= 3;
    if (hlen >= 3 && !strncasecmp(host + hlen - 3, ":80", 3))
        hlen -= 3;
    return alen == hlen && !strncasecmp(a, host, hlen);
}

/* True when the POST comes from this same origin. Returns 1 for same-origin
 * (or no Origin/Referer at all, e.g. non-browser clients), 0 for cross-origin. */
static int post_is_same_origin(const char *host, const char *origin,
                               const char *referer, const char *sec_fetch_site)
{
    const char *src = origin[0] ? origin : referer;
    const char *auth;
    size_t alen;

    if (!origin[0] && !referer[0])
        return 1;
    /* Modern browsers flag same-origin requests explicitly; a reverse proxy or
     * preview gateway may rewrite Host while the browser still knows the page
     * and the request share an origin. Cross-site requests carry "cross-site"
     * or "same-site" and can never claim "same-origin". */
    if (sec_fetch_site[0] && !strncasecmp(sec_fetch_site, "same-origin", 11) &&
        (sec_fetch_site[11] == '\0' || sec_fetch_site[11] == ',' || sec_fetch_site[11] == ' '))
        return 1;
    if (host[0] == '\0' || strncasecmp(src, "http://", 7) != 0)
        return 0;
    auth = src + 7;
    alen = strcspn(auth, "/?#");
    return authority_matches(auth, alen, host);
}

static void send_json_error(int fd, int code, const char *message)
{
    jbuf b = { 0 };
    char extra[] = "Cache-Control: no-store\r\n";

    if (json_key(&b, "ok") < 0 ||
        jbuf_printf(&b, "false,") < 0 ||
        json_key(&b, "error") < 0 ||
        json_str(&b, message) < 0) {
        free(b.p);
        send_text(fd, 500, "Internal Server Error", "application/json",
                  "{\"ok\":false}", extra);
        return;
    }
    send_response(fd, code,
                  code == 401 ? "Unauthorized" :
                  code == 403 ? "Forbidden" :
                  code == 404 ? "Not Found" :
                  code == 429 ? "Too Many Requests" :
                  code == 500 ? "Internal Server Error" : "Bad Request",
                  "application/json", extra, b.p, b.len);
    free(b.p);
}

static void url_decode(char *s)
{
    char *r = s;
    char *p = s;

    while (*p) {
        if (*p == '+') {
            *r++ = ' ';
            p++;
        } else if (*p == '%' && p[1] != '\0' && p[2] != '\0' &&
                   isxdigit((unsigned char)p[1]) &&
                   isxdigit((unsigned char)p[2])) {
            int hi = isdigit((unsigned char)p[1]) ? p[1] - '0'
                                                   : (tolower((unsigned char)p[1]) - 'a' + 10);
            int lo = isdigit((unsigned char)p[2]) ? p[2] - '0'
                                                   : (tolower((unsigned char)p[2]) - 'a' + 10);
            *r++ = (char)((hi << 4) | lo);
            p += 3;
        } else {
            *r++ = *p++;
        }
    }
    *r = '\0';
}

static int form_get(const char *body, const char *name, char *out, size_t outn)
{
    const char *p = body;
    size_t nlen = strlen(name);

    while (p != NULL && *p) {
        const char *end = strchr(p, '&');
        const char *eq = strchr(p, '=');
        size_t part = end ? (size_t)(end - p) : strlen(p);
        size_t klen = eq && (size_t)(eq - p) <= part ? (size_t)(eq - p) : part;

        if (klen == nlen && !strncmp(p, name, nlen)) {
            size_t vlen = 0;
            if (eq != NULL && (size_t)(eq - p) < part)
                vlen = part - klen - 1;
            if (vlen >= outn)
                vlen = outn - 1;
            if (vlen)
                memcpy(out, eq + 1, vlen);
            out[vlen] = '\0';
            url_decode(out);
            return 1;
        }
        p = end ? end + 1 : NULL;
    }
    return 0;
}

static int cookie_get(const char *cookie, const char *name, char *out, size_t outn)
{
    size_t nlen = strlen(name);

    while (cookie != NULL && *cookie) {
        const char *end;
        size_t len;

        while (*cookie == ' ' || *cookie == ';')
            cookie++;
        end = strchr(cookie, ';');
        len = end ? (size_t)(end - cookie) : strlen(cookie);
        if (len > nlen && !strncmp(cookie, name, nlen) &&
            cookie[nlen] == '=') {
            size_t vlen = len - nlen - 1;
            if (vlen >= outn)
                vlen = outn - 1;
            memcpy(out, cookie + nlen + 1, vlen);
            out[vlen] = '\0';
            return 1;
        }
        cookie = end ? end + 1 : NULL;
    }
    return 0;
}

static void new_token(char out[33])
{
    static const char hex[] = "0123456789abcdef";
    unsigned char rnd[16];
    int i;

    if (rw_random_bytes(rnd, sizeof(rnd)) != 0) {
        uint32_t x = (uint32_t)time(NULL) ^ (uint32_t)getpid();
        for (i = 0; i < (int)sizeof(rnd); i++) {
            x = x * 1103515245u + 12345u;
            rnd[i] = (unsigned char)(x >> 16);
        }
    }
    for (i = 0; i < (int)sizeof(rnd); i++) {
        out[i * 2] = hex[rnd[i] >> 4];
        out[i * 2 + 1] = hex[rnd[i] & 0x0f];
    }
    out[32] = '\0';
}

static int session_new(const char *user, char token[33])
{
    time_t now = time(NULL);
    int i;

    new_token(token);
    pthread_mutex_lock(&g_session_lock);
    for (i = 0; i < WEB_SESSIONS; i++) {
        if (!g_sessions[i].used || g_sessions[i].expires <= now) {
            g_sessions[i].used = 1;
            rw_strlcpy(g_sessions[i].token, token, sizeof(g_sessions[i].token));
            rw_strlcpy(g_sessions[i].user, user, sizeof(g_sessions[i].user));
            g_sessions[i].expires = now + WEB_SESSION_TTL;
            pthread_mutex_unlock(&g_session_lock);
            return 1;
        }
    }
    pthread_mutex_unlock(&g_session_lock);
    return 0;
}

static int session_check(const char *token, char *user, size_t usern)
{
    time_t now = time(NULL);
    int i;
    int ok = 0;

    pthread_mutex_lock(&g_session_lock);
    for (i = 0; i < WEB_SESSIONS; i++) {
        if (g_sessions[i].used && !strcmp(g_sessions[i].token, token) &&
            g_sessions[i].expires > now) {
            rw_strlcpy(user, g_sessions[i].user, usern);
            g_sessions[i].expires = now + WEB_SESSION_TTL;
            ok = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_session_lock);
    return ok;
}

static void session_drop(const char *token)
{
    int i;

    pthread_mutex_lock(&g_session_lock);
    for (i = 0; i < WEB_SESSIONS; i++) {
        if (g_sessions[i].used && !strcmp(g_sessions[i].token, token)) {
            g_sessions[i].used = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_session_lock);
}

static void state_interfaces(jbuf *b)
{
    int i;
    int first = 1;

    jlit(b, "\"interfaces\":[");
    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        rw_ifstat st;
        int present = net_if_stat(ifp->osname, &st) == 0;
        if (!first)
            jbuf_add(b, ",", 1);
        first = 0;
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "name"); json_str(b, ifp->name); jbuf_add(b, ",", 1);
        json_key(b, "defaultName"); json_str(b, ifp->default_name); jbuf_add(b, ",", 1);
        json_key(b, "type"); json_str(b, config_if_type_name(ifp->type)); jbuf_add(b, ",", 1);
        json_key(b, "osname"); json_str(b, ifp->osname); jbuf_add(b, ",", 1);
        json_key(b, "parent"); json_str(b, ifp->parent); jbuf_add(b, ",", 1);
        json_key(b, "vlanId"); jbuf_printf(b, "%d", ifp->vlan_id); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, ifp->disabled ? "true" : "false", ifp->disabled ? 4 : 5); jbuf_add(b, ",", 1);
        json_key(b, "present"); jbuf_add(b, present ? "true" : "false", present ? 4 : 5); jbuf_add(b, ",", 1);
        json_key(b, "up"); jbuf_add(b, present && st.up ? "true" : "false", present && st.up ? 4 : 5); jbuf_add(b, ",", 1);
        json_key(b, "mac"); json_str(b, present ? st.mac : ""); jbuf_add(b, ",", 1);
        json_key(b, "mtu"); jbuf_printf(b, "%d", present ? st.mtu : ifp->mtu); jbuf_add(b, ",", 1);
        json_key(b, "rxBytes"); jbuf_printf(b, "%llu", present ? (unsigned long long)st.rx_bytes : 0ULL); jbuf_add(b, ",", 1);
        json_key(b, "txBytes"); jbuf_printf(b, "%llu", present ? (unsigned long long)st.tx_bytes : 0ULL); jbuf_add(b, ",", 1);
        json_key(b, "speed"); jbuf_printf(b, "%d", present ? st.speed : 0); jbuf_add(b, ",", 1);
        json_key(b, "duplex"); jbuf_printf(b, "%d", present ? st.duplex : 0); jbuf_add(b, ",", 1);
        json_key(b, "operstate"); json_str(b, present ? st.operstate : "");
        jbuf_add(b, "}", 1);
    }
    jbuf_add(b, "],", 2);
}

static void state_addresses(jbuf *b)
{
    int i;

    jbuf_add(b, "\"addresses\":[", 13);
    for (i = 0; i < g_cfg.naddrs; i++) {
        rw_addr *a = &g_cfg.addrs[i];
        if (i)
            jbuf_add(b, ",", 1);
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "iface"); json_str(b, a->iface); jbuf_add(b, ",", 1);
        json_key(b, "address"); json_str(b, a->address); jbuf_add(b, ",", 1);
        json_key(b, "dynamic"); jbuf_add(b, a->dynamic ? "true" : "false", a->dynamic ? 4 : 5); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, a->disabled ? "true" : "false", a->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jbuf_add(b, "],", 2);
}

static void state_routes(jbuf *b)
{
    int i;

    jbuf_add(b, "\"routes\":[", 10);
    for (i = 0; i < g_cfg.nroutes; i++) {
        rw_route *r = &g_cfg.routes[i];
        if (i)
            jbuf_add(b, ",", 1);
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "dst"); json_str(b, r->dst); jbuf_add(b, ",", 1);
        json_key(b, "gateway"); json_str(b, r->gateway); jbuf_add(b, ",", 1);
        json_key(b, "iface"); json_str(b, r->iface); jbuf_add(b, ",", 1);
        json_key(b, "distance"); jbuf_printf(b, "%d", r->distance); jbuf_add(b, ",", 1);
        json_key(b, "checkGateway"); json_str(b, r->check_gateway); jbuf_add(b, ",", 1);
        json_key(b, "blackhole"); jbuf_add(b, r->blackhole ? "true" : "false", r->blackhole ? 4 : 5); jbuf_add(b, ",", 1);
        json_key(b, "active"); jbuf_add(b, r->active ? "true" : "false", r->active ? 4 : 5); jbuf_add(b, ",", 1);
        json_key(b, "reachable"); jbuf_add(b, r->reachable ? "true" : "false", r->reachable ? 4 : 5); jbuf_add(b, ",", 1);
        json_key(b, "comment"); json_str(b, r->comment); jbuf_add(b, ",", 1);
        json_key(b, "dynamic"); jbuf_add(b, r->dynamic ? "true" : "false", r->dynamic ? 4 : 5); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, r->disabled ? "true" : "false", r->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jbuf_add(b, "],", 2);
}

static void state_ipv6(jbuf *b)
{
    int i;
    jbuf_add(b, "\"ipv6Addrs\":[", 13);
    for (i = 0; i < g_cfg.nipv6_addrs; i++) {
        rw_ipv6_addr *a = &g_cfg.ipv6_addrs[i];
        if (i)
            jbuf_add(b, ",", 1);
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "address"); json_str(b, a->address); jbuf_add(b, ",", 1);
        json_key(b, "iface"); json_str(b, a->iface); jbuf_add(b, ",", 1);
        json_key(b, "slaac"); jbuf_add(b, a->slaac ? "true" : "false", a->slaac ? 4 : 5); jbuf_add(b, ",", 1);
        json_key(b, "comment"); json_str(b, a->comment); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, a->disabled ? "true" : "false", a->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jbuf_add(b, "],", 2);

    jbuf_add(b, "\"ipv6Routes\":[", 14);
    for (i = 0; i < g_cfg.nipv6_routes; i++) {
        rw_ipv6_route *r = &g_cfg.ipv6_routes[i];
        if (i)
            jbuf_add(b, ",", 1);
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "dst"); json_str(b, r->dst); jbuf_add(b, ",", 1);
        json_key(b, "gateway"); json_str(b, r->gateway); jbuf_add(b, ",", 1);
        json_key(b, "iface"); json_str(b, r->iface); jbuf_add(b, ",", 1);
        json_key(b, "distance"); jbuf_printf(b, "%d", r->distance); jbuf_add(b, ",", 1);
        json_key(b, "comment"); json_str(b, r->comment); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, r->disabled ? "true" : "false", r->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jbuf_add(b, "],", 2);
}

static void state_dhcp(jbuf *b)
{
    int i;

    jbuf_add(b, "\"dhcpServers\":[", 15);
    for (i = 0; i < g_cfg.ndhcp_servers; i++) {
        rw_dhcp_server *s = &g_cfg.dhcp_servers[i];
        if (i)
            jbuf_add(b, ",", 1);
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "interface"); json_str(b, s->interface); jbuf_add(b, ",", 1);
        json_key(b, "pool"); json_str(b, s->pool); jbuf_add(b, ",", 1);
        json_key(b, "gateway"); json_str(b, s->gateway); jbuf_add(b, ",", 1);
        json_key(b, "dns"); json_str(b, s->dns_server); jbuf_add(b, ",", 1);
        json_key(b, "leaseTime"); jbuf_printf(b, "%d", s->lease_time); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, s->disabled ? "true" : "false", s->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jbuf_add(b, "],", 2);

    jbuf_add(b, "\"dhcpNetworks\":[", 16);
    for (i = 0; i < g_cfg.ndhcp_networks; i++) {
        rw_dhcp_network *n = &g_cfg.dhcp_networks[i];
        if (i)
            jbuf_add(b, ",", 1);
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "address"); json_str(b, n->address); jbuf_add(b, ",", 1);
        json_key(b, "gateway"); json_str(b, n->gateway); jbuf_add(b, ",", 1);
        json_key(b, "dns"); json_str(b, n->dns_server); jbuf_add(b, ",", 1);
        json_key(b, "domain"); json_str(b, n->domain); jbuf_add(b, ",", 1);
        json_key(b, "ntp"); json_str(b, n->ntp_server); jbuf_add(b, ",", 1);
        json_key(b, "comment"); json_str(b, n->comment); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, n->disabled ? "true" : "false", n->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jbuf_add(b, "],", 2);

    jbuf_add(b, "\"dhcpClients\":[", 15);
    for (i = 0; i < g_cfg.ndhcp_clients; i++) {
        rw_dhcp_client *c = &g_cfg.dhcp_clients[i];
        if (i)
            jbuf_add(b, ",", 1);
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "interface"); json_str(b, c->interface); jbuf_add(b, ",", 1);
        json_key(b, "status"); json_str(b, c->status); jbuf_add(b, ",", 1);
        json_key(b, "address"); json_str(b, c->address); jbuf_add(b, ",", 1);
        json_key(b, "gateway"); json_str(b, c->gateway); jbuf_add(b, ",", 1);
        json_key(b, "dns"); json_str(b, c->dns); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, c->disabled ? "true" : "false", c->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jbuf_add(b, "],", 2);

    jbuf_add(b, "\"leases\":[", 10);
    for (i = 0; i < g_cfg.nleases; i++) {
        rw_lease *l = &g_cfg.leases[i];
        char ip[32], mac[32];
        if (!l->used)
            continue;
        if (b->len > 0 && b->p[b->len - 1] != '[')
            jbuf_add(b, ",", 1);
        web_ipv4(l->address, ip, sizeof(ip));
        rw_format_mac(l->mac, mac, sizeof(mac));
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "address"); json_str(b, ip); jbuf_add(b, ",", 1);
        json_key(b, "mac"); json_str(b, mac); jbuf_add(b, ",", 1);
        json_key(b, "hostname"); json_str(b, l->hostname); jbuf_add(b, ",", 1);
        json_key(b, "expires"); jbuf_printf(b, "%lld", (long long)l->expires); jbuf_add(b, ",", 1);
        json_key(b, "status"); json_str(b, l->expires == 0 ? "static" :
                                        (l->expires <= time(NULL) ? "expired" : "bound"));
        jbuf_add(b, "}", 1);
    }
    jbuf_add(b, "],", 2);
}

static void state_dns(jbuf *b)
{
    int i;

    jbuf_add(b, "\"dns\":{", 7);
    json_key(b, "enabled"); jbuf_add(b, g_cfg.dns.enabled ? "true" : "false", g_cfg.dns.enabled ? 4 : 5); jbuf_add(b, ",", 1);
    json_key(b, "allowRemote"); jbuf_add(b, g_cfg.dns.allow_remote ? "true" : "false", g_cfg.dns.allow_remote ? 4 : 5); jbuf_add(b, ",", 1);
    json_key(b, "servers"); jbuf_add(b, "[", 1);
    for (i = 0; i < g_cfg.dns.nservers; i++) {
        if (i) jbuf_add(b, ",", 1);
        json_str(b, g_cfg.dns.servers[i]);
    }
    jbuf_add(b, "],", 2);
    json_key(b, "dynamicServers"); jbuf_add(b, "[", 1);
    for (i = 0; i < g_cfg.dns.ndynamic; i++) {
        if (i) jbuf_add(b, ",", 1);
        json_str(b, g_cfg.dns.dynamic_servers[i]);
    }
    jbuf_add(b, "],", 2);
    json_key(b, "cacheSize"); jbuf_printf(b, "%d", g_cfg.dns.cache_size); jbuf_add(b, ",", 1);
    json_key(b, "cacheUsed"); jbuf_printf(b, "%d", services_dns_cache_count());
    jbuf_add(b, "},", 2);
}

static void state_addr_lists(jbuf *b)
{
    int i;

    jlit(b, "\"addrLists\":[");
    for (i = 0; i < g_cfg.naddr_list; i++) {
        rw_addr_list_entry *e = &g_cfg.addr_list[i];
        if (i)
            jbuf_add(b, ",", 1);
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "list"); json_str(b, e->list); jbuf_add(b, ",", 1);
        json_key(b, "address"); json_str(b, e->address); jbuf_add(b, ",", 1);
        json_key(b, "comment"); json_str(b, e->comment); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, e->disabled ? "true" : "false", e->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jlit(b, "],");
}

static void state_firewall(jbuf *b)
{
    int i;

    jbuf_add(b, "\"firewall\":[", 12);
    for (i = 0; i < g_cfg.nfilters; i++) {
        rw_filter *f = &g_cfg.filters[i];
        if (i)
            jbuf_add(b, ",", 1);
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "chain"); json_str(b, f->chain); jbuf_add(b, ",", 1);
        json_key(b, "action"); json_str(b, f->action); jbuf_add(b, ",", 1);
        json_key(b, "src"); json_str(b, f->src); jbuf_add(b, ",", 1);
        json_key(b, "dst"); json_str(b, f->dst); jbuf_add(b, ",", 1);
        json_key(b, "srcList"); json_str(b, f->src_list); jbuf_add(b, ",", 1);
        json_key(b, "dstList"); json_str(b, f->dst_list); jbuf_add(b, ",", 1);
        json_key(b, "proto"); json_str(b, f->proto); jbuf_add(b, ",", 1);
        json_key(b, "dstPort"); json_str(b, f->dst_port); jbuf_add(b, ",", 1);
        json_key(b, "inIf"); json_str(b, f->in_if); jbuf_add(b, ",", 1);
        json_key(b, "outIf"); json_str(b, f->out_if); jbuf_add(b, ",", 1);
        json_key(b, "connState"); json_str(b, f->conn_state); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, f->disabled ? "true" : "false", f->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jbuf_add(b, "],", 2);
}

static void state_bridge_ports(jbuf *b)
{
    int i, first = 1;

    jlit(b, "\"bridgePorts\":[");
    for (i = 0; i < g_cfg.nbports; i++) {
        rw_bport *p = &g_cfg.bports[i];
        if (!first)
            jbuf_add(b, ",", 1);
        first = 0;
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "bridge"); json_str(b, p->bridge); jbuf_add(b, ",", 1);
        json_key(b, "iface"); json_str(b, p->iface); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, p->disabled ? "true" : "false", p->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jlit(b, "],");
}

static void state_nat(jbuf *b)
{
    int i, first = 1;

    jlit(b, "\"nat\":[");
    for (i = 0; i < g_cfg.nnats; i++) {
        rw_nat *r = &g_cfg.nats[i];
        if (!first)
            jbuf_add(b, ",", 1);
        first = 0;
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "chain"); json_str(b, r->chain); jbuf_add(b, ",", 1);
        json_key(b, "action"); json_str(b, r->action); jbuf_add(b, ",", 1);
        json_key(b, "src"); json_str(b, r->src); jbuf_add(b, ",", 1);
        json_key(b, "dst"); json_str(b, r->dst); jbuf_add(b, ",", 1);
        json_key(b, "srcList"); json_str(b, r->src_list); jbuf_add(b, ",", 1);
        json_key(b, "dstList"); json_str(b, r->dst_list); jbuf_add(b, ",", 1);
        json_key(b, "proto"); json_str(b, r->proto); jbuf_add(b, ",", 1);
        json_key(b, "dstPort"); json_str(b, r->dst_port); jbuf_add(b, ",", 1);
        json_key(b, "inIf"); json_str(b, r->in_if); jbuf_add(b, ",", 1);
        json_key(b, "outIf"); json_str(b, r->out_if); jbuf_add(b, ",", 1);
        json_key(b, "toAddr"); json_str(b, r->to_addr); jbuf_add(b, ",", 1);
        json_key(b, "toPort"); json_str(b, r->to_port); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, r->disabled ? "true" : "false", r->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jlit(b, "],");
}

static void state_pools(jbuf *b)
{
    int i, first = 1;

    jlit(b, "\"pools\":[");
    for (i = 0; i < g_cfg.npools; i++) {
        rw_pool *p = &g_cfg.pools[i];
        if (!first)
            jbuf_add(b, ",", 1);
        first = 0;
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "name"); json_str(b, p->name); jbuf_add(b, ",", 1);
        json_key(b, "ranges"); json_str(b, p->ranges); jbuf_add(b, ",", 1);
        json_key(b, "comment"); json_str(b, p->comment); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, p->disabled ? "true" : "false", p->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jlit(b, "],");
}

static void state_dns_static(jbuf *b)
{
    int i, first = 1;

    jlit(b, "\"dnsStatic\":[");
    for (i = 0; i < g_cfg.ndns_static; i++) {
        rw_dns_static *d = &g_cfg.dns_static[i];
        if (!first)
            jbuf_add(b, ",", 1);
        first = 0;
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "name"); json_str(b, d->name); jbuf_add(b, ",", 1);
        json_key(b, "address"); json_str(b, d->address); jbuf_add(b, ",", 1);
        json_key(b, "ttl"); jbuf_printf(b, "%d", d->ttl); jbuf_add(b, ",", 1);
        json_key(b, "comment"); json_str(b, d->comment); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, d->disabled ? "true" : "false", d->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jlit(b, "],");
}

static void state_ntp(jbuf *b)
{
    rw_ntp *n = &g_cfg.ntp;
    char last[40] = "";
    int i;

    if (n->last_sync > 0) {
        struct tm tmv;
        localtime_r(&n->last_sync, &tmv);
        strftime(last, sizeof(last), "%Y-%m-%d %H:%M:%S", &tmv);
    }
    jlit(b, "\"ntp\":{");
    json_key(b, "enabled"); jbuf_add(b, n->enabled ? "true" : "false", n->enabled ? 4 : 5); jbuf_add(b, ",", 1);
    json_key(b, "servers"); jbuf_add(b, "[", 1);
    for (i = 0; i < n->nservers; i++) {
        if (i) jbuf_add(b, ",", 1);
        json_str(b, n->servers[i]);
    }
    jbuf_add(b, "],", 2);
    json_key(b, "status"); json_str(b, n->status); jbuf_add(b, ",", 1);
    json_key(b, "synced"); jbuf_add(b, n->synced ? "true" : "false", n->synced ? 4 : 5); jbuf_add(b, ",", 1);
    json_key(b, "server"); json_str(b, n->server_used); jbuf_add(b, ",", 1);
    json_key(b, "stratum"); jbuf_printf(b, "%d", n->stratum); jbuf_add(b, ",", 1);
    json_key(b, "lastSync"); json_str(b, last);
    jlit(b, "},");
}

static void state_users(jbuf *b)
{
    int i, first = 1;

    jlit(b, "\"users\":[");
    for (i = 0; i < g_cfg.nusers; i++) {
        rw_user *u = &g_cfg.users[i];
        if (!first)
            jbuf_add(b, ",", 1);
        first = 0;
        jbuf_add(b, "{", 1);
        json_key(b, "i"); jbuf_printf(b, "%d", i); jbuf_add(b, ",", 1);
        json_key(b, "name"); json_str(b, u->name); jbuf_add(b, ",", 1);
        json_key(b, "group"); json_str(b, u->group); jbuf_add(b, ",", 1);
        json_key(b, "disabled"); jbuf_add(b, u->disabled ? "true" : "false", u->disabled ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jlit(b, "],");
}

static const char *web_iface_name(const char *osname)
{
    int i;

    for (i = 0; i < g_cfg.nifs; i++) {
        if (!strcmp(g_cfg.ifs[i].osname, osname))
            return g_cfg.ifs[i].name;
    }
    return osname;
}

static void state_arp(jbuf *b)
{
    rw_arp_entry arp[RW_MAX_ARP];
    int i, n = net_arp_list(arp, RW_MAX_ARP);

    jlit(b, "\"arp\":[");
    for (i = 0; i < n; i++) {
        if (i)
            jbuf_add(b, ",", 1);
        jbuf_add(b, "{", 1);
        json_key(b, "ip"); json_str(b, arp[i].ip); jbuf_add(b, ",", 1);
        json_key(b, "mac"); json_str(b, arp[i].mac); jbuf_add(b, ",", 1);
        json_key(b, "device"); json_str(b, web_iface_name(arp[i].device)); jbuf_add(b, ",", 1);
        json_key(b, "flags"); jbuf_printf(b, "%d", arp[i].flags); jbuf_add(b, ",", 1);
        json_key(b, "complete"); jbuf_add(b, (arp[i].flags & 2) ? "true" : "false", (arp[i].flags & 2) ? 4 : 5);
        jbuf_add(b, "}", 1);
    }
    jlit(b, "],");
}

static void state_dns_cache(jbuf *b)
{
    rw_dns_cache_entry cache[RW_DNS_CACHE_MAX];
    int i, n = services_dns_cache_snapshot(cache, RW_DNS_CACHE_MAX);

    jlit(b, "\"dnsCache\":[");
    for (i = 0; i < n; i++) {
        if (i)
            jbuf_add(b, ",", 1);
        jbuf_add(b, "{", 1);
        json_key(b, "name"); json_str(b, cache[i].name); jbuf_add(b, ",", 1);
        json_key(b, "type"); json_str(b, cache[i].type); jbuf_add(b, ",", 1);
        json_key(b, "ttl"); jbuf_printf(b, "%d", cache[i].ttl); jbuf_add(b, ",", 1);
        json_key(b, "data"); json_str(b, cache[i].data);
        jbuf_add(b, "}", 1);
    }
    jlit(b, "],");
}

static void state_logs(jbuf *b)
{
    int i, n = rw_log_count();
    int start = n > 200 ? n - 200 : 0;

    jlit(b, "\"logs\":[");
    for (i = start; i < n; i++) {
        char line[256];
        if (i > start)
            jbuf_add(b, ",", 1);
        if (rw_log_get(i, line, sizeof(line)) == 0)
            json_str(b, line);
        else
            jbuf_add(b, "\"\"", 2);
    }
    jlit(b, "],");
}

static void state_resources(jbuf *b)
{
    uint64_t total = rw_meminfo_value("MemTotal:");
    uint64_t freeb = rw_meminfo_value("MemAvailable:");
    uint64_t disk_total = 0, disk_free = 0;
    struct statvfs vfs;
    struct tm tmv;
    time_t now = time(NULL);
    char cpu[96], date[32] = "-", clock[32] = "-", tz[64] = "-";
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    int load;

    if (freeb == 0)
        freeb = rw_meminfo_value("MemFree:");
    if (ncpu <= 0)
        ncpu = 1;
    rw_cpu_model(cpu, sizeof(cpu));
    load = rw_cpu_load_percent(ncpu);
    if (statvfs("/", &vfs) == 0) {
        disk_total = (uint64_t)vfs.f_blocks * vfs.f_frsize;
        disk_free = (uint64_t)vfs.f_bavail * vfs.f_frsize;
    }
    if (localtime_r(&now, &tmv) != NULL) {
        strftime(date, sizeof(date), "%Y-%m-%d", &tmv);
        strftime(clock, sizeof(clock), "%H:%M:%S", &tmv);
        rw_strlcpy(tz, tzname[0] ? tzname[0] : "UTC", sizeof(tz));
    }
    jlit(b, "\"resources\":{");
    json_key(b, "cpu"); json_str(b, cpu); jbuf_add(b, ",", 1);
    json_key(b, "cpuCount"); jbuf_printf(b, "%d", ncpu); jbuf_add(b, ",", 1);
    json_key(b, "cpuLoad"); jbuf_printf(b, "%d", load); jbuf_add(b, ",", 1);
    json_key(b, "memTotal"); jbuf_printf(b, "%llu", (unsigned long long)total); jbuf_add(b, ",", 1);
    json_key(b, "memFree"); jbuf_printf(b, "%llu", (unsigned long long)freeb); jbuf_add(b, ",", 1);
    json_key(b, "diskTotal"); jbuf_printf(b, "%llu", (unsigned long long)disk_total); jbuf_add(b, ",", 1);
    json_key(b, "diskFree"); jbuf_printf(b, "%llu", (unsigned long long)disk_free); jbuf_add(b, ",", 1);
    json_key(b, "date"); json_str(b, date); jbuf_add(b, ",", 1);
    json_key(b, "clock"); json_str(b, clock); jbuf_add(b, ",", 1);
    json_key(b, "timezone"); json_str(b, tz); jbuf_add(b, ",", 1);
    json_key(b, "serial"); json_str(b, g_board.serial); jbuf_add(b, ",", 1);
    json_key(b, "arch"); json_str(b, g_board.arch); jbuf_add(b, ",", 1);
    json_key(b, "uptime"); jbuf_printf(b, "%llu", (unsigned long long)rw_uptime_sec());
    jlit(b, "},");
}

static void state_license(jbuf *b)
{
    char issued[32] = "-", expires[32] = "never";
    time_t t;
    struct tm tmv;
    char feats[128];
    char *save = NULL;
    char *tok;
    int first = 1;
    const char *eff;
    long long trialRemaining;
    rw_license lic;

    license_snapshot(&lic);
    if (lic.issued > 0) {
        t = (time_t)lic.issued;
        if (localtime_r(&t, &tmv) != NULL)
            strftime(issued, sizeof(issued), "%Y-%m-%d", &tmv);
    }
    if (lic.expires > 0) {
        t = (time_t)lic.expires;
        if (localtime_r(&t, &tmv) != NULL)
            strftime(expires, sizeof(expires), "%Y-%m-%d", &tmv);
    }
    eff = license_effective_level();
    trialRemaining = (long long)license_trial_remaining();
    jlit(b, "\"license\":{");
    json_key(b, "status"); json_str(b, lic.status); jbuf_add(b, ",", 1);
    json_key(b, "valid");
    jbuf_add(b, lic.valid ? "true" : "false", lic.valid ? 4 : 5);
    jbuf_add(b, ",", 1);
    json_key(b, "access");
    json_str(b, lic.access[0] ? lic.access : "locked");
    jbuf_add(b, ",", 1);
    json_key(b, "effectiveLevel"); json_str(b, eff);
    jbuf_add(b, ",", 1);
    json_key(b, "trialRemaining");
    jbuf_printf(b, "%lld", trialRemaining);
    jbuf_add(b, ",", 1);
    json_key(b, "id"); json_str(b, lic.id); jbuf_add(b, ",", 1);
    json_key(b, "holder"); json_str(b, lic.holder); jbuf_add(b, ",", 1);
    json_key(b, "level"); json_str(b, lic.level); jbuf_add(b, ",", 1);
    json_key(b, "licensedHw"); json_str(b, lic.hw); jbuf_add(b, ",", 1);
    json_key(b, "hwid"); json_str(b, g_hwid); jbuf_add(b, ",", 1);
    json_key(b, "issued"); json_str(b, issued); jbuf_add(b, ",", 1);
    json_key(b, "expires"); json_str(b, expires); jbuf_add(b, ",", 1);
    json_key(b, "error"); json_str(b, lic.error); jbuf_add(b, ",", 1);
    json_key(b, "key"); json_str(b, lic.key); jbuf_add(b, ",", 1);
    json_key(b, "features");
    jbuf_add(b, "[", 1);
    license_display_features(feats, sizeof(feats));
    for (tok = strtok_r(feats, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        if (!first)
            jbuf_add(b, ",", 1);
        first = 0;
        json_str(b, tok);
    }
    jbuf_add(b, "]", 1);
    jlit(b, "},");
}

static void state_update(jbuf *b)
{
    char status[64];

    update_status_text(status, sizeof(status));
    jlit(b, "\"update\":{");
    json_key(b, "current"); json_str(b, RW_VERSION); jbuf_add(b, ",", 1);
    json_key(b, "latest"); json_str(b, g_update.latest); jbuf_add(b, ",", 1);
    json_key(b, "name"); json_str(b, g_update.name); jbuf_add(b, ",", 1);
    json_key(b, "available");
    jbuf_add(b, g_update.available ? "true" : "false",
             g_update.available ? 4 : 5);
    jbuf_add(b, ",", 1);
    json_key(b, "checked");
    jbuf_add(b, g_update.checked ? "true" : "false", g_update.checked ? 4 : 5);
    jbuf_add(b, ",", 1);
    json_key(b, "status"); json_str(b, status); jbuf_add(b, ",", 1);
    json_key(b, "lastCheck"); json_str(b, g_update.last_check_str); jbuf_add(b, ",", 1);
    json_key(b, "releaseUrl"); json_str(b, g_update.release_url); jbuf_add(b, ",", 1);
    json_key(b, "notes"); json_str(b, g_update.notes); jbuf_add(b, ",", 1);
    json_key(b, "asset"); json_str(b, g_update.binary_name); jbuf_add(b, ",", 1);
    json_key(b, "downloadUrl"); json_str(b, g_update.binary_url); jbuf_add(b, ",", 1);
    json_key(b, "sha256Url"); json_str(b, g_update.sha256_url); jbuf_add(b, ",", 1);
    json_key(b, "error"); json_str(b, g_update.error); jbuf_add(b, ",", 1);
    json_key(b, "staged");
    jbuf_add(b, g_update.staged ? "true" : "false", g_update.staged ? 4 : 5);
    jbuf_add(b, ",", 1);
    json_key(b, "stagedVersion"); json_str(b, g_update.staged_version); jbuf_add(b, ",", 1);
    json_key(b, "stagedSha256"); json_str(b, g_update.staged_sha256); jbuf_add(b, ",", 1);
    json_key(b, "stagedFile"); json_str(b, g_update.staged_file); jbuf_add(b, ",", 1);
    json_key(b, "stagedStatus"); json_str(b, g_update.staged_status); jbuf_add(b, ",", 1);
    json_key(b, "canInstall");
    jbuf_add(b, g_update.available ? "true" : "false",
             g_update.available ? 4 : 5);
    jbuf_add(b, ",", 1);
    /* Updates are free for everyone: kept for UI compatibility. */
    json_key(b, "licenseOk");
    jbuf_add(b, "true", 4);
    jbuf_add(b, ",", 1);
    json_key(b, "updatesFree");
    jbuf_add(b, "true", 4);
    jlit(b, "},");
}

static int state_json(jbuf *b, const char *user)
{
    config_lock();
    jbuf_add(b, "{", 1);
    json_key(b, "identity"); json_str(b, g_cfg.identity); jbuf_add(b, ",", 1);
    json_key(b, "user"); json_str(b, user ? user : ""); jbuf_add(b, ",", 1);
    json_key(b, "defaultPassword");
    jbuf_add(b, config_has_default_password() ? "true" : "false",
             config_has_default_password() ? 4 : 5);
    jbuf_add(b, ",", 1);
    json_key(b, "board"); json_str(b, g_board.model); jbuf_add(b, ",", 1);
    json_key(b, "version"); json_str(b, RW_VERSION); jbuf_add(b, ",", 1);
    json_key(b, "uptime"); jbuf_printf(b, "%llu", (unsigned long long)rw_uptime_sec()); jbuf_add(b, ",", 1);
    state_interfaces(b);
    state_addresses(b);
    state_routes(b);
    state_ipv6(b);
    state_dhcp(b);
    state_pools(b);
    state_dns(b);
    state_dns_cache(b);
    state_dns_static(b);
    state_ntp(b);
    state_addr_lists(b);
    state_firewall(b);
    state_nat(b);
    state_bridge_ports(b);
    state_arp(b);
    state_users(b);
    state_logs(b);
    state_resources(b);
    state_license(b);
    state_update(b);
    jbuf_add(b, "\"ok\":true}", 10);
    config_unlock();
    return 0;
}

static void handle_state(int fd, const char *user)
{
    jbuf b = { 0 };
    char extra[] = "Cache-Control: no-store\r\n";

    if (state_json(&b, user) != 0) {
        free(b.p);
        send_json_error(fd, 500, "out of memory");
        return;
    }
    send_response(fd, 200, "OK", "application/json", extra, b.p, b.len);
    free(b.p);
}

static void handle_exec(int fd, const char *body, const char *user)
{
    char cmd[WEB_BODY_MAX];
    jbuf b = { 0 };
    int rc, capfd = -1, saved = -1;
    char *out = NULL;
    char extra[] = "Cache-Control: no-store\r\n";
    rw_user *u;

    config_lock();
    u = config_find_user(user);
    if (u == NULL || u->disabled || !strcmp(u->group, "read")) {
        config_unlock();
        send_json_error(fd, 403, "read-only user cannot execute commands");
        return;
    }
    config_unlock();
    if (!form_get(body, "cmd", cmd, sizeof(cmd)) || cmd[0] == '\0') {
        send_json_error(fd, 400, "missing cmd");
        return;
    }
    if (strchr(cmd, '\r') != NULL || strchr(cmd, '\n') != NULL) {
        send_json_error(fd, 400, "invalid cmd");
        return;
    }
    capfd = (int)syscall(SYS_memfd_create, "rw-exec", 0);
    if (capfd >= 0) {
        fflush(stdout);
        saved = dup(STDOUT_FILENO);
        if (saved < 0 || dup2(capfd, STDOUT_FILENO) < 0) {
            if (saved >= 0)
                close(saved);
            close(capfd);
            capfd = -1;
            saved = -1;
        }
    }
    rc = cli_exec_line(cmd);
    if (capfd >= 0) {
        off_t sz;
        fflush(stdout);
        if (saved >= 0) {
            dup2(saved, STDOUT_FILENO);
            close(saved);
        }
        sz = lseek(capfd, 0, SEEK_END);
        if (sz > 0) {
            if (sz > 32768)
                sz = 32768;
            lseek(capfd, 0, SEEK_SET);
            out = malloc((size_t)sz + 1);
            if (out != NULL) {
                ssize_t r = read(capfd, out, (size_t)sz);
                if (r > 0)
                    out[r] = '\0';
                else {
                    free(out);
                    out = NULL;
                }
            }
        }
        close(capfd);
    }
    jbuf_add(&b, "{\"ok\":", 6);
    jbuf_add(&b, rc == 0 ? "true" : "false", rc == 0 ? 4 : 5);
    jbuf_add(&b, ",\"output\":", 10);
    json_str(&b, out ? out : "");
    jbuf_add(&b, "}", 1);
    free(out);
    send_response(fd, 200, "OK", "application/json", extra, b.p, b.len);
    free(b.p);
}

static void handle_export(int fd)
{
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);

    if (f == NULL) {
        send_json_error(fd, 500, "cannot export");
        return;
    }
    config_lock();
    config_export(f);
    config_unlock();
    fclose(f);
    if (buf == NULL) {
        send_json_error(fd, 500, "cannot export");
        return;
    }
    send_response(fd, 200, "OK", "text/plain; charset=utf-8",
                  "Cache-Control: no-store\r\n", buf, len);
    free(buf);
}

static void login_log_name(const char *in, char *out, size_t outn)
{
    size_t i = 0;

    for (; in[i] != '\0' && i + 1 < outn; i++) {
        unsigned char c = (unsigned char)in[i];
        out[i] = (c >= 0x20 && c < 0x7f && c != '"' && c != '\\') ? (char)c : '?';
    }
    out[i] = '\0';
}

static void handle_login(int fd, const char *body)
{
    char user[64], pass[128], safe[65], token[33], cookie[256];
    time_t now = time(NULL);
    int ok;

    if (g_login_lock_until > now) {
        char extra[64];
        snprintf(extra, sizeof(extra), "Retry-After: %ld\r\nCache-Control: no-store\r\n",
                 (long)(g_login_lock_until - now));
        send_text(fd, 429, "Too Many Requests", "text/plain",
                  "too many failed attempts; try again later\n", extra);
        return;
    }
    if (!form_get(body, "username", user, sizeof(user)) ||
        !form_get(body, "password", pass, sizeof(pass))) {
        send_redirect(fd, "/login?error=1", NULL);
        return;
    }
    config_lock();
    ok = config_check_password(user, pass);
    config_unlock();
    if (!ok) {
        login_log_name(user, safe, sizeof(safe));
        g_login_fails++;
        if (g_login_fails >= WEB_LOGIN_MAX_FAILS) {
            g_login_fails = 0;
            g_login_lock_until = now + WEB_LOGIN_LOCK_SECS;
            rw_log(1, "web", "too many failed logins for user %s; locked for %d seconds",
                   safe, WEB_LOGIN_LOCK_SECS);
        } else {
            rw_log(1, "web", "failed login from web for user %s", safe);
        }
        send_redirect(fd, "/login?error=1", NULL);
        return;
    }
    g_login_fails = 0;
    g_login_lock_until = 0;
    if (!session_new(user, token)) {
        send_text(fd, 503, "Service Unavailable", "text/plain",
                  "too many sessions\n", NULL);
        return;
    }
    snprintf(cookie, sizeof(cookie),
             "Set-Cookie: rw_sid=%s; Path=/; HttpOnly; SameSite=Lax\r\n",
             token);
    send_redirect(fd, "/", cookie);
}

static int auth_request(const char *cookie, char *user, size_t usern)
{
    char token[128];

    if (!cookie_get(cookie, "rw_sid", token, sizeof(token)))
        return 0;
    return session_check(token, user, usern);
}

static void web_handle(int fd)
{
    char req[WEB_REQ_MAX];
    size_t len = 0;
    char *hdr_end;
    char *body;
    char method[8] = "", rawpath[512] = "", path[512] = "";
    char cookie[512] = "";
    char host[256] = "", origin[512] = "", referer[512] = "";
    char sec_fetch_site[32] = "";
    char user[32] = "";
    int content_length = 0;
    char *p;
    ssize_t r;
    int authed;

    while (len < sizeof(req) - 1) {
        r = recv(fd, req + len, sizeof(req) - 1 - len, 0);
        if (r <= 0)
            break;
        len += (size_t)r;
        req[len] = '\0';
        if (strstr(req, "\r\n\r\n") != NULL)
            break;
    }
    if (len == 0)
        return;
    req[len] = '\0';
    hdr_end = strstr(req, "\r\n\r\n");
    if (hdr_end == NULL) {
        send_text(fd, 400, "Bad Request", "text/plain", "bad request\n", NULL);
        return;
    }
    *hdr_end = '\0';
    body = hdr_end + 4;
    if (sscanf(req, "%7s %511s", method, rawpath) != 2) {
        send_text(fd, 400, "Bad Request", "text/plain", "bad request\n", NULL);
        return;
    }
    rw_strlcpy(path, rawpath, sizeof(path));
    p = strchr(path, '?');
    if (p)
        *p = '\0';
    for (p = req; (p = strstr(p, "\r\n")) != NULL; p += 2) {
        char *h = p + 2;
        char *end;
        size_t vlen;
        if (!strncasecmp(h, "Cookie:", 7)) {
            h += 7;
            while (*h == ' ' || *h == '\t')
                h++;
            end = h;
            while (*end && *end != '\r' && *end != '\n')
                end++;
            vlen = (size_t)(end - h);
            if (vlen >= sizeof(cookie))
                vlen = sizeof(cookie) - 1;
            memcpy(cookie, h, vlen);
            cookie[vlen] = '\0';
        } else if (!strncasecmp(h, "Content-Length:", 15)) {
            content_length = atoi(h + 15);
        } else if (!strncasecmp(h, "Host:", 5)) {
            h += 5;
            while (*h == ' ' || *h == '\t')
                h++;
            end = h;
            while (*end && *end != '\r' && *end != '\n')
                end++;
            vlen = (size_t)(end - h);
            if (vlen >= sizeof(host))
                vlen = sizeof(host) - 1;
            memcpy(host, h, vlen);
            host[vlen] = '\0';
        } else if (!strncasecmp(h, "Origin:", 7)) {
            h += 7;
            while (*h == ' ' || *h == '\t')
                h++;
            end = h;
            while (*end && *end != '\r' && *end != '\n')
                end++;
            vlen = (size_t)(end - h);
            if (vlen >= sizeof(origin))
                vlen = sizeof(origin) - 1;
            memcpy(origin, h, vlen);
            origin[vlen] = '\0';
        } else if (!strncasecmp(h, "Referer:", 8)) {
            h += 8;
            while (*h == ' ' || *h == '\t')
                h++;
            end = h;
            while (*end && *end != '\r' && *end != '\n')
                end++;
            vlen = (size_t)(end - h);
            if (vlen >= sizeof(referer))
                vlen = sizeof(referer) - 1;
            memcpy(referer, h, vlen);
            referer[vlen] = '\0';
        } else if (!strncasecmp(h, "Sec-Fetch-Site:", 15)) {
            h += 15;
            while (*h == ' ' || *h == '\t')
                h++;
            end = h;
            while (*end && *end != '\r' && *end != '\n')
                end++;
            vlen = (size_t)(end - h);
            if (vlen >= sizeof(sec_fetch_site))
                vlen = sizeof(sec_fetch_site) - 1;
            memcpy(sec_fetch_site, h, vlen);
            sec_fetch_site[vlen] = '\0';
        }
    }
    if (!strcmp(method, "POST") &&
        !post_is_same_origin(host, origin, referer, sec_fetch_site)) {
        /* Browsers send Origin (or Referer) on cross-site POSTs. Reject
         * anything that does not point at this router. */
        rw_log(1, "web", "cross-origin POST rejected (origin/referer does not match host)");
        send_json_error(fd, 403, "cross-origin request rejected");
        return;
    }
    if (content_length < 0 || content_length > WEB_BODY_MAX) {
        send_text(fd, 413, "Payload Too Large", "text/plain", "too large\n", NULL);
        return;
    }
    while ((size_t)(body - req) + (size_t)content_length > len) {
        r = recv(fd, req + len, sizeof(req) - 1 - len, 0);
        if (r <= 0)
            break;
        len += (size_t)r;
        req[len] = '\0';
    }
    if ((size_t)(body - req) + (size_t)content_length > len) {
        send_text(fd, 400, "Bad Request", "text/plain", "short body\n", NULL);
        return;
    }
    body[content_length] = '\0';
    authed = auth_request(cookie, user, sizeof(user));

    if (!strcmp(method, "GET") && (!strcmp(path, "/app.css") ||
                                   !strcmp(path, "/app.js"))) {
        const char *asset = !strcmp(path, "/app.css") ? rw_web_css() : rw_web_js();
        const char *ctype = !strcmp(path, "/app.css") ?
                            "text/css; charset=utf-8" :
                            "application/javascript; charset=utf-8";
        send_text(fd, 200, "OK", ctype, asset, "Cache-Control: max-age=60\r\n");
        return;
    }
    if (!strcmp(method, "GET") && !strcmp(path, "/login")) {
        send_text(fd, 200, "OK", "text/html; charset=utf-8",
                  rw_web_login_html(), "Cache-Control: no-store\r\n");
        return;
    }
    if (!strcmp(method, "GET") && !strcmp(path, "/logout")) {
        char token[128];
        if (cookie_get(cookie, "rw_sid", token, sizeof(token)))
            session_drop(token);
        send_redirect(fd, "/login",
                      "Set-Cookie: rw_sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax\r\n");
        return;
    }
    if (!strcmp(method, "POST") && !strcmp(path, "/login")) {
        handle_login(fd, body);
        return;
    }
    if (!authed) {
        if (!strcmp(path, "/")) {
            send_redirect(fd, "/login", NULL);
        } else {
            send_json_error(fd, 401, "not logged in");
        }
        return;
    }
    if (!strcmp(method, "GET") && !strcmp(path, "/")) {
        send_text(fd, 200, "OK", "text/html; charset=utf-8",
                  rw_web_index_html(), "Cache-Control: no-store\r\n");
        return;
    }
    if (!strcmp(method, "GET") && !strcmp(path, "/api/state")) {
        handle_state(fd, user);
        return;
    }
    if (!strcmp(method, "POST") && !strcmp(path, "/api/exec")) {
        handle_exec(fd, body, user);
        return;
    }
    if (!strcmp(method, "GET") && !strcmp(path, "/api/export")) {
        handle_export(fd);
        return;
    }
    send_text(fd, 404, "Not Found", "text/plain", "not found\n", NULL);
}

static void *web_thread(void *arg)
{
    struct sockaddr_in addr;
    int fd;
    int one = 1;

    (void)arg;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        rw_log(2, "web", "cannot create socket: %s", strerror(errno));
        return NULL;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(WEB_PORT);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 8) != 0) {
        rw_log(2, "web", "cannot listen on TCP 80: %s", strerror(errno));
        close(fd);
        return NULL;
    }
    rw_log(0, "web", "management UI listening on TCP 80");
    for (;;) {
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        int c = accept(fd, (struct sockaddr *)&from, &flen);
        struct timeval tv = { 5, 0 };
        if (c < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        web_handle(c);
        close(c);
    }
    close(fd);
    return NULL;
}

void web_start(void)
{
    pthread_t t;

    if (pthread_create(&t, NULL, web_thread, NULL) == 0)
        pthread_detach(t);
    else
        rw_log(2, "web", "cannot start web thread");
}
