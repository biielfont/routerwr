#define _GNU_SOURCE
#include "wg.h"
#include "config.h"
#include "crypto.h"
#include "net.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define WG_REKEY_AFTER 120000ULL
#define WG_REJECT_AFTER 180000ULL
#define WG_RETRY 5000ULL
#define WG_KEEPALIVE_PASSIVE 10000ULL
#define WG_INIT_RATE 10ULL
#define WG_MAX_DEV 16
#define WG_MAX_PEER 32
#define WG_MAX_CIDR 16

static const uint8_t wg_construction[] =
    "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const uint8_t wg_identifier[] =
    "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const uint8_t wg_label_mac1[] = "mac1----";

static uint64_t wg_now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void put32le(uint8_t *p, size_t off, uint32_t v)
{
    p += off;
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

static uint32_t get32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put64le(uint8_t *p, uint64_t v)
{
    int i;

    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)((v >> (8 * i)) & 0xff);
}

static uint64_t get64le(const uint8_t *p)
{
    uint64_t v = 0;
    int i;

    for (i = 7; i >= 0; i--)
        v = (v << 8) | p[i];
    return v;
}

static void blake2s_keyed(uint8_t *out, size_t outlen, const uint8_t *key,
                          size_t keylen, const uint8_t *in, size_t inlen)
{
    rw_blake2s_ctx c;

    rw_blake2s_init(&c, outlen, key, keylen);
    if (inlen > 0)
        rw_blake2s_update(&c, in, inlen);
    rw_blake2s_final(&c, out);
}

/* ------------------------------------------------------------------ */
/* Key helpers                                                         */
/* ------------------------------------------------------------------ */

int wg_key_valid(const char *b64)
{
    uint8_t raw[40];

    if (b64 == NULL || strlen(b64) != 44)
        return 0;
    if (rw_b64_decode(b64, 44, raw, sizeof(raw)) != 32)
        return 0;
    return 1;
}

int wg_key_derive_public(const char *priv_b64, char pub_b64[64])
{
    uint8_t priv[32], pub[32];

    if (!wg_key_valid(priv_b64))
        return -1;
    if (rw_b64_decode(priv_b64, strlen(priv_b64), priv, sizeof(priv)) != 32)
        return -1;
    rw_x25519_base(pub, priv);
    if (rw_b64_encode(pub, 32, pub_b64, 64) < 0)
        return -1;
    return 0;
}

int wg_key_generate(char out[64])
{
    uint8_t raw[32];

    if (rw_random_bytes(raw, sizeof(raw)) != 0)
        return -1;
    if (rw_b64_encode(raw, sizeof(raw), out, 64) < 0)
        return -1;
    return 0;
}

static int wg_decode_key(const char *b64, uint8_t out[32])
{
    if (!wg_key_valid(b64))
        return -1;
    if (rw_b64_decode(b64, 44, out, 32) != 32)
        return -1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Allowed-address parsing                                             */
/* ------------------------------------------------------------------ */

typedef struct {
    int family; /* AF_INET or AF_INET6 */
    uint8_t addr[16];
    int prefix;
} wg_cidr;

static int wg_parse_cidr(const char *s, wg_cidr *c)
{
    char tmp[128];
    char *slash;
    int defpref;
    size_t n = strlen(s);

    if (n == 0 || n >= sizeof(tmp))
        return -1;
    memcpy(tmp, s, n + 1);
    slash = strchr(tmp, '/');
    memset(c, 0, sizeof(*c));
    if (slash != NULL) {
        char *end = NULL;
        long v;
        *slash = '\0';
        errno = 0;
        v = strtol(slash + 1, &end, 10);
        if (errno != 0 || end == slash + 1 || *end != '\0')
            return -1;
        c->prefix = (int)v;
    } else {
        c->prefix = -1;
    }
    if (inet_pton(AF_INET, tmp, c->addr) == 1) {
        c->family = AF_INET;
        defpref = 32;
    } else if (inet_pton(AF_INET6, tmp, c->addr) == 1) {
        c->family = AF_INET6;
        defpref = 128;
    } else {
        return -1;
    }
    if (c->prefix < 0)
        c->prefix = defpref;
    if (c->prefix > defpref)
        return -1;
    return 0;
}

int wg_allowed_valid(const char *csv)
{
    char tmp[512];
    char *save = NULL;
    char *tok;
    int count = 0;

    if (csv == NULL || csv[0] == '\0')
        return 1;
    if (strlen(csv) >= sizeof(tmp))
        return 0;
    rw_strlcpy(tmp, csv, sizeof(tmp));
    for (tok = strtok_r(tmp, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        wg_cidr c;
        rw_trim(tok);
        if (tok[0] == '\0')
            continue;
        if (wg_parse_cidr(tok, &c) != 0)
            return 0;
        if (++count > WG_MAX_CIDR)
            return 0;
    }
    return 1;
}

int wg_endpoint_valid(const char *addr, int port)
{
    uint8_t raw[16];

    if (port < 0 || port > 65535)
        return 0;
    if (addr == NULL || addr[0] == '\0')
        return port == 0;
    if (port == 0)
        return 0;
    return inet_pton(AF_INET, addr, raw) == 1 ||
           inet_pton(AF_INET6, addr, raw) == 1;
}

/* ------------------------------------------------------------------ */
/* Noise helpers                                                       */
/* ------------------------------------------------------------------ */

static void mix_hash(uint8_t h[32], const uint8_t *data, size_t len)
{
    rw_blake2s_ctx c;

    rw_blake2s_init(&c, 32, NULL, 0);
    rw_blake2s_update(&c, h, 32);
    if (len > 0)
        rw_blake2s_update(&c, data, len);
    rw_blake2s_final(&c, h);
}

static void mix_key(uint8_t ck[32], const uint8_t *data, size_t len)
{
    uint8_t prk[32];
    uint8_t one = 1;

    rw_hmac_blake2s(ck, 32, data, len, prk);
    rw_hmac_blake2s(prk, 32, &one, 1, ck);
}

static void kdf2(uint8_t *out1, uint8_t *out2, const uint8_t ck_in[32],
                 const uint8_t *input, size_t inlen)
{
    uint8_t prk[32], t0[32], t1[32], buf[33];
    uint8_t dummy = 0;

    rw_hmac_blake2s(ck_in, 32, input ? input : &dummy, inlen, prk);
    buf[0] = 1;
    rw_hmac_blake2s(prk, 32, buf, 1, t0);
    memcpy(buf, t0, 32);
    buf[32] = 2;
    rw_hmac_blake2s(prk, 32, buf, 33, t1);
    if (out1)
        memcpy(out1, t0, 32);
    if (out2)
        memcpy(out2, t1, 32);
}

static void kdf3(uint8_t out1[32], uint8_t out2[32], uint8_t out3[32],
                 const uint8_t ck_in[32], const uint8_t *input, size_t inlen)
{
    uint8_t prk[32], t0[32], t1[32], t2[32], buf[33];
    uint8_t dummy = 0;

    rw_hmac_blake2s(ck_in, 32, input ? input : &dummy, inlen, prk);
    buf[0] = 1;
    rw_hmac_blake2s(prk, 32, buf, 1, t0);
    memcpy(buf, t0, 32);
    buf[32] = 2;
    rw_hmac_blake2s(prk, 32, buf, 33, t1);
    memcpy(buf, t1, 32);
    buf[32] = 3;
    rw_hmac_blake2s(prk, 32, buf, 33, t2);
    memcpy(out1, t0, 32);
    memcpy(out2, t1, 32);
    memcpy(out3, t2, 32);
}

static void tai64n_now(uint8_t out[12])
{
    struct timespec ts;
    uint64_t sec;
    uint32_t ns;
    int i;

    clock_gettime(CLOCK_REALTIME, &ts);
    sec = 0x400000000000000aULL + (uint64_t)ts.tv_sec;
    ns = (uint32_t)ts.tv_nsec;
    for (i = 0; i < 8; i++)
        out[i] = (uint8_t)((sec >> (56 - 8 * i)) & 0xff);
    for (i = 0; i < 4; i++)
        out[8 + i] = (uint8_t)((ns >> (24 - 8 * i)) & 0xff);
}

static void wg_mac1(const uint8_t peer_pub[32], const uint8_t *msg,
                    size_t msglen, uint8_t out[16])
{
    rw_blake2s_ctx c;
    uint8_t key[32];

    rw_blake2s_init(&c, 32, NULL, 0);
    rw_blake2s_update(&c, wg_label_mac1, 8);
    rw_blake2s_update(&c, peer_pub, 32);
    rw_blake2s_final(&c, key);
    blake2s_keyed(out, 16, key, 32, msg, msglen);
}

/* ------------------------------------------------------------------ */
/* Replay protection                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    int init;
    uint64_t last;
    uint64_t bm;
} wg_replay;

static int wg_replay_check(wg_replay *r, uint64_t counter)
{
    uint64_t d;

    if (!r->init) {
        r->init = 1;
        r->last = counter;
        r->bm = 1;
        return 1;
    }
    if (counter > r->last) {
        d = counter - r->last;
        r->bm = d >= 64 ? 1 : ((r->bm << d) | 1);
        r->last = counter;
        return 1;
    }
    d = r->last - counter;
    if (d >= 64)
        return 0;
    if (r->bm & (1ULL << d))
        return 0;
    r->bm |= 1ULL << d;
    return 1;
}

/* ------------------------------------------------------------------ */
/* Runtime structures                                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    int valid;
    int is_initiator;
    uint8_t send_key[32];
    uint8_t recv_key[32];
    uint32_t local_index;
    uint32_t remote_index;
    uint64_t created_ms;
    uint64_t send_nonce;
    wg_replay replay;
} wg_keypair;

typedef struct {
    uint8_t pub[32];
    int enabled;
    int keepalive;
    int has_psk;
    uint8_t psk[32];
    wg_cidr allowed[WG_MAX_CIDR];
    int nallowed;
    int has_endpoint;
    struct sockaddr_storage ep;
    socklen_t eplen;
    int has_ts;
    uint8_t last_ts[12];
    uint64_t last_init_attempt_ms;
    int hs_active;
    uint8_t hs_epriv[32];
    uint8_t hs_hash[32];
    uint8_t hs_ck[32];
    uint32_t hs_local_index;
    uint64_t hs_sent_ms;
    wg_keypair cur;
    wg_keypair prev;
    uint64_t last_sent_ms;
    uint64_t last_recv_ms;
    uint64_t last_handshake;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
} wg_peer_state;

typedef struct {
    char name[64];
    int active;
    int tun_fd;
    int udp4_fd;
    int udp6_fd;
    int listen_port;
    int mtu;
    uint8_t priv[32];
    uint8_t pub[32];
    uint8_t initial_chain[32];
    uint8_t initial_hash[32];
    uint64_t last_init_consume_ms;
    int npeers;
    wg_peer_state peers[WG_MAX_PEER];
    char last_log[200];
    uint64_t last_log_ms;
} wg_dev;

typedef struct {
    char name[64];
    int disabled;
    int listen_port;
    int mtu;
    uint8_t priv[32];
    rw_wg_peer peers[WG_MAX_PEER];
    int npeers;
} wg_if_snap;

static wg_dev g_devs[WG_MAX_DEV];
static int g_ndevs;
static int g_wg_started;
static pthread_mutex_t g_wg_start_mu = PTHREAD_MUTEX_INITIALIZER;

static void wg_log_at(wg_dev *d, int level, const char *fmt, ...)
{
    char msg[200];
    va_list ap;
    uint64_t now = wg_now_ms();

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (d != NULL && strcmp(msg, d->last_log) == 0 &&
        now - d->last_log_ms < 30000)
        return;
    if (d != NULL) {
        rw_strlcpy(d->last_log, msg, sizeof(d->last_log));
        d->last_log_ms = now;
    }
    rw_log(level, "wireguard", "%s", msg);
}

static void sockaddr_text(const struct sockaddr *sa, socklen_t len,
                          char *out, size_t n)
{
    char ip[INET6_ADDRSTRLEN];
    int port = 0;

    if (n == 0)
        return;
    out[0] = '\0';
    if (sa == NULL || len < (socklen_t)sizeof(struct sockaddr))
        return;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s = (const struct sockaddr_in *)sa;
        inet_ntop(AF_INET, &s->sin_addr, ip, sizeof(ip));
        port = ntohs(s->sin_port);
        snprintf(out, n, "%s:%d", ip, port);
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)sa;
        inet_ntop(AF_INET6, &s->sin6_addr, ip, sizeof(ip));
        port = ntohs(s->sin6_port);
        snprintf(out, n, "[%s]:%d", ip, port);
    }
}

static int sockaddr_parse(const char *addr, int port,
                          struct sockaddr_storage *out, socklen_t *outlen)
{
    struct addrinfo hints, *res = NULL;
    char portstr[16];
    int rc;

    memset(&hints, 0, sizeof(hints));
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_family = AF_UNSPEC;
    snprintf(portstr, sizeof(portstr), "%d", port);
    rc = getaddrinfo(addr, portstr, &hints, &res);
    if (rc != 0 || res == NULL)
        return -1;
    if (res->ai_family != AF_INET && res->ai_family != AF_INET6) {
        freeaddrinfo(res);
        return -1;
    }
    memcpy(out, res->ai_addr, res->ai_addrlen);
    *outlen = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

static int sockaddr_equal(const struct sockaddr_storage *a, socklen_t alen,
                          const struct sockaddr_storage *b, socklen_t blen)
{
    if (alen != blen || a->ss_family != b->ss_family)
        return 0;
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)b;
        return x->sin_port == y->sin_port &&
               x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
        return x->sin6_port == y->sin6_port &&
               memcmp(&x->sin6_addr, &y->sin6_addr, 16) == 0;
    }
    return 0;
}

static int wg_send_raw(wg_dev *d, const uint8_t *buf, size_t len,
                       const struct sockaddr_storage *ep, socklen_t eplen)
{
    int fd;

    if (ep == NULL || eplen == 0)
        return -1;
    fd = ep->ss_family == AF_INET6 ? d->udp6_fd : d->udp4_fd;
    if (fd < 0)
        return -1;
    return sendto(fd, buf, len, 0, (const struct sockaddr *)ep, eplen) ==
                   (ssize_t)len
               ? 0
               : -1;
}

static uint32_t wg_new_index(wg_dev *d, wg_peer_state *self)
{
    uint32_t v;
    int i;

    for (;;) {
        rw_random_bytes(&v, sizeof(v));
        if (v == 0)
            continue;
        for (i = 0; i < d->npeers; i++) {
            wg_peer_state *s = &d->peers[i];
            if (s == self)
                continue;
            if ((s->cur.valid && s->cur.local_index == v) ||
                (s->prev.valid && s->prev.local_index == v) ||
                (s->hs_active && s->hs_local_index == v))
                break;
        }
        if (i == d->npeers)
            return v;
    }
}

static void wg_install_keypair(wg_peer_state *p, int initiator,
                               const uint8_t send_key[32],
                               const uint8_t recv_key[32],
                               uint32_t local_index, uint32_t remote_index)
{
    wg_keypair *kp;
    uint64_t now = wg_now_ms();

    p->prev = p->cur;
    kp = &p->cur;
    memset(kp, 0, sizeof(*kp));
    kp->valid = 1;
    kp->is_initiator = initiator;
    memcpy(kp->send_key, send_key, 32);
    memcpy(kp->recv_key, recv_key, 32);
    kp->local_index = local_index;
    kp->remote_index = remote_index;
    kp->created_ms = now;
    kp->send_nonce = 0;
    p->last_sent_ms = now;
    p->last_recv_ms = now;
    p->last_handshake = (uint64_t)time(NULL);
}

/* ------------------------------------------------------------------ */
/* Handshake                                                           */
/* ------------------------------------------------------------------ */

static int wg_initiate(wg_dev *d, wg_peer_state *p)
{
    uint8_t msg[148];
    uint8_t ck[32], h[32], epriv[32], epub[32], key[32], dh[32], ts[12];
    uint8_t zero12[12];
    uint32_t idx;
    uint64_t now = wg_now_ms();

    if (!p->has_endpoint || !p->enabled)
        return -1;
    if (p->last_init_attempt_ms != 0 &&
        now - p->last_init_attempt_ms < WG_RETRY)
        return -1;
    memset(msg, 0, sizeof(msg));
    memset(zero12, 0, sizeof(zero12));
    rw_random_bytes(epriv, 32);
    rw_x25519_base(epub, epriv);
    idx = wg_new_index(d, p);
    put32le(msg, 0, 1);
    put32le(msg, 4, idx);
    memcpy(msg + 8, epub, 32);

    memcpy(h, d->initial_hash, 32);
    memcpy(ck, d->initial_chain, 32);
    mix_hash(h, p->pub, 32);
    mix_hash(h, epub, 32);
    mix_key(ck, epub, 32);
    if (rw_x25519(dh, epriv, p->pub) != 0)
        return -1;
    kdf2(ck, key, ck, dh, 32);
    rw_chacha20_poly1305_encrypt(key, zero12, h, 32, d->pub, 32, msg + 40,
                                 msg + 72);
    mix_hash(h, msg + 40, 48);
    if (rw_x25519(dh, d->priv, p->pub) != 0)
        return -1;
    kdf2(ck, key, ck, dh, 32);
    tai64n_now(ts);
    rw_chacha20_poly1305_encrypt(key, zero12, h, 32, ts, 12, msg + 88,
                                 msg + 100);
    mix_hash(h, msg + 88, 28);
    wg_mac1(p->pub, msg, 116, msg + 116);
    memset(msg + 132, 0, 16);

    memcpy(p->hs_epriv, epriv, 32);
    memcpy(p->hs_hash, h, 32);
    memcpy(p->hs_ck, ck, 32);
    p->hs_local_index = idx;
    p->hs_active = 1;
    p->hs_sent_ms = now;
    p->last_init_attempt_ms = now;
    if (wg_send_raw(d, msg, sizeof(msg), &p->ep, p->eplen) != 0) {
        char ep[80];

        sockaddr_text((struct sockaddr *)&p->ep, p->eplen, ep, sizeof(ep));
        wg_log_at(d, 2, "wg %s: cannot send handshake initiation to %s: %s",
                  d->name, ep, strerror(errno));
        return -1;
    }
    rw_log(1, "wireguard", "wg %s: handshake initiation sent", d->name);
    return 0;
}

/* Consume a type 1 initiation and send the type 2 response. */
static void wg_handle_init(wg_dev *d, const uint8_t *msg, size_t len,
                           const struct sockaddr_storage *src, socklen_t srclen,
                           uint64_t now)
{
    uint8_t ck[32], h[32], key[32], dh[32], zero12[12], psk[32];
    uint8_t remote_eph[32], remote_static[32], ts[12];
    uint8_t mac1[16], resp[92];
    uint8_t epriv[32], epub[32], tau[32];
    uint8_t send_key[32], recv_key[32], dummy = 0;
    uint32_t remote_index, local_index;
    wg_peer_state *p = NULL;
    int i, found = -1;

    if (len != 148)
        return;
    wg_mac1(d->pub, msg, 116, mac1);
    if (!rw_ct_equal(mac1, msg + 116, 16)) {
        wg_log_at(d, 2, "wg %s: invalid MAC1 in handshake initiation", d->name);
        return;
    }
    if (d->last_init_consume_ms != 0 &&
        now - d->last_init_consume_ms < WG_INIT_RATE)
        return;
    d->last_init_consume_ms = now;

    memset(zero12, 0, sizeof(zero12));
    memcpy(h, d->initial_hash, 32);
    memcpy(ck, d->initial_chain, 32);
    mix_hash(h, d->pub, 32);
    memcpy(remote_eph, msg + 8, 32);
    mix_hash(h, remote_eph, 32);
    mix_key(ck, remote_eph, 32);
    if (rw_x25519(dh, d->priv, remote_eph) != 0)
        return;
    kdf2(ck, key, ck, dh, 32);
    if (!rw_chacha20_poly1305_decrypt(key, zero12, h, 32, msg + 40, 32,
                                      msg + 72, remote_static)) {
        wg_log_at(d, 2, "wg %s: cannot decrypt handshake static", d->name);
        return;
    }
    for (i = 0; i < 32; i++) {
        if (remote_static[i] != 0)
            break;
    }
    if (i == 32)
        return;
    mix_hash(h, msg + 40, 48);
    for (i = 0; i < d->npeers; i++) {
        if (d->peers[i].enabled &&
            memcmp(d->peers[i].pub, remote_static, 32) == 0) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        wg_log_at(d, 1, "wg %s: handshake from unknown peer", d->name);
        return;
    }
    p = &d->peers[found];
    if (rw_x25519(dh, d->priv, remote_static) != 0)
        return;
    kdf2(ck, key, ck, dh, 32);
    if (!rw_chacha20_poly1305_decrypt(key, zero12, h, 32, msg + 88, 12,
                                      msg + 100, ts)) {
        wg_log_at(d, 2, "wg %s: cannot decrypt handshake timestamp", d->name);
        return;
    }
    mix_hash(h, msg + 88, 28);
    if (p->has_ts && memcmp(ts, p->last_ts, 12) <= 0) {
        wg_log_at(d, 1, "wg %s: replayed handshake timestamp", d->name);
        return;
    }
    memcpy(p->last_ts, ts, 12);
    p->has_ts = 1;
    remote_index = get32le(msg + 4);

    /* Build response. */
    memset(resp, 0, sizeof(resp));
    rw_random_bytes(epriv, 32);
    rw_x25519_base(epub, epriv);
    local_index = wg_new_index(d, p);
    put32le(resp, 0, 2);
    put32le(resp, 4, local_index);
    put32le(resp, 8, remote_index);
    memcpy(resp + 12, epub, 32);
    mix_hash(h, epub, 32);
    mix_key(ck, epub, 32);
    if (rw_x25519(dh, epriv, remote_eph) != 0)
        return;
    mix_key(ck, dh, 32);
    if (rw_x25519(dh, epriv, remote_static) != 0)
        return;
    mix_key(ck, dh, 32);
    if (p->has_psk)
        memcpy(psk, p->psk, 32);
    else
        memset(psk, 0, 32);
    kdf3(ck, tau, key, ck, psk, 32);
    mix_hash(h, tau, 32);
    rw_chacha20_poly1305_encrypt(key, zero12, h, 32, &dummy, 0, resp + 44,
                                 resp + 44);
    mix_hash(h, resp + 44, 16);
    wg_mac1(remote_static, resp, 60, resp + 60);
    memset(resp + 76, 0, 16);

    /* Responder transport keys: out1 = recv, out2 = send. */
    kdf2(recv_key, send_key, ck, NULL, 0);
    wg_install_keypair(p, 0, send_key, recv_key, local_index, remote_index);
    if (src != NULL) {
        p->ep = *src;
        p->eplen = srclen;
        p->has_endpoint = 1;
    }
    wg_send_raw(d, resp, sizeof(resp), src, srclen);
    wg_log_at(d, 1, "wg %s: handshake response sent", d->name);
}

static void wg_handle_response(wg_dev *d, const uint8_t *msg, size_t len,
                               const struct sockaddr_storage *src,
                               socklen_t srclen)
{
    uint32_t receiver, remote_index;
    wg_peer_state *p = NULL;
    uint8_t h[32], ck[32], key[32], tau[32], dh[32], psk[32], zero12[12];
    uint8_t mac1[16], send_key[32], recv_key[32], dummy = 0;
    int i;

    if (len != 92)
        return;
    receiver = get32le(msg + 8);
    for (i = 0; i < d->npeers; i++) {
        if (d->peers[i].enabled && d->peers[i].hs_active &&
            d->peers[i].hs_local_index == receiver) {
            p = &d->peers[i];
            break;
        }
    }
    if (p == NULL)
        return;
    /* A response is addressed to us, so MAC1 is keyed with our static key. */
    wg_mac1(d->pub, msg, 60, mac1);
    if (!rw_ct_equal(mac1, msg + 60, 16)) {
        wg_log_at(d, 2, "wg %s: invalid MAC1 in handshake response", d->name);
        return;
    }
    memset(zero12, 0, sizeof(zero12));
    memcpy(h, p->hs_hash, 32);
    memcpy(ck, p->hs_ck, 32);
    mix_hash(h, msg + 12, 32);
    mix_key(ck, msg + 12, 32);
    if (rw_x25519(dh, p->hs_epriv, msg + 12) != 0)
        return;
    mix_key(ck, dh, 32);
    if (rw_x25519(dh, d->priv, msg + 12) != 0)
        return;
    mix_key(ck, dh, 32);
    if (p->has_psk)
        memcpy(psk, p->psk, 32);
    else
        memset(psk, 0, 32);
    kdf3(ck, tau, key, ck, psk, 32);
    mix_hash(h, tau, 32);
    if (!rw_chacha20_poly1305_decrypt(key, zero12, h, 32, msg + 44, 0,
                                      msg + 44, &dummy))
        return;
    p->hs_active = 0;
    remote_index = get32le(msg + 4);
    /* Initiator transport keys: out1 = send, out2 = recv. */
    kdf2(send_key, recv_key, ck, NULL, 0);
    wg_install_keypair(p, 1, send_key, recv_key, p->hs_local_index,
                       remote_index);
    if (src != NULL) {
        p->ep = *src;
        p->eplen = srclen;
        p->has_endpoint = 1;
    }
    wg_log_at(d, 1, "wg %s: handshake completed", d->name);
}

static int wg_keypair_alive(const wg_keypair *kp, uint64_t now)
{
    if (!kp->valid)
        return 0;
    if (now > kp->created_ms && now - kp->created_ms > WG_REJECT_AFTER)
        return 0;
    return 1;
}

static void wg_handle_transport(wg_dev *d, const uint8_t *msg, size_t len,
                                const struct sockaddr_storage *src,
                                socklen_t srclen, uint64_t now)
{
    uint32_t recv_idx;
    uint64_t counter;
    size_t ctlen;
    wg_peer_state *p = NULL;
    wg_keypair *kp = NULL;
    uint8_t nonce[12];
    static uint8_t pt[65536];
    int i;

    if (len < 32)
        return;
    recv_idx = get32le(msg + 4);
    counter = get64le(msg + 8);
    for (i = 0; i < d->npeers && kp == NULL; i++) {
        wg_peer_state *s = &d->peers[i];
        if (!s->enabled)
            continue;
        if (s->cur.valid && s->cur.local_index == recv_idx) {
            p = s;
            kp = &s->cur;
        } else if (s->prev.valid && s->prev.local_index == recv_idx) {
            p = s;
            kp = &s->prev;
        }
    }
    if (kp == NULL || !wg_keypair_alive(kp, now))
        return;
    if (!wg_replay_check(&kp->replay, counter))
        return;
    ctlen = len - 32;
    memset(nonce, 0, 12);
    memcpy(nonce + 4, msg + 8, 8);
    if (!rw_chacha20_poly1305_decrypt(kp->recv_key, nonce, NULL, 0, msg + 16,
                                      ctlen, msg + 16 + ctlen, pt))
        return;
    if (src != NULL &&
        (!p->has_endpoint || !sockaddr_equal(&p->ep, p->eplen, src, srclen))) {
        p->ep = *src;
        p->eplen = srclen;
        p->has_endpoint = 1;
    }
    p->last_recv_ms = now;
    p->rx_bytes += ctlen;
    if (ctlen > 0 && d->tun_fd >= 0) {
        ssize_t w = write(d->tun_fd, pt, ctlen);
        (void)w;
    }
}

static void wg_send_data(wg_dev *d, wg_peer_state *p, const uint8_t *pkt,
                         size_t len, uint64_t now)
{
    wg_keypair *kp = wg_keypair_alive(&p->cur, now) ? &p->cur : NULL;
    uint8_t *buf;
    uint8_t nonce[12];
    uint64_t ctr;

    if (kp == NULL || !p->has_endpoint) {
        if (p->has_endpoint && p->enabled && !p->hs_active)
            wg_initiate(d, p);
        return;
    }
    if (len + 32 > 65535)
        return;
    buf = malloc(16 + len + 16);
    if (buf == NULL)
        return;
    put32le(buf, 0, 4);
    put32le(buf, 4, kp->remote_index);
    ctr = kp->send_nonce++;
    put64le(buf + 8, ctr);
    memset(nonce, 0, 12);
    memcpy(nonce + 4, buf + 8, 8);
    rw_chacha20_poly1305_encrypt(kp->send_key, nonce, NULL, 0, pkt, len,
                                 buf + 16, buf + 16 + len);
    wg_send_raw(d, buf, 16 + len + 16, &p->ep, p->eplen);
    free(buf);
    p->last_sent_ms = now;
    p->tx_bytes += len;
}

static void wg_send_keepalive(wg_dev *d, wg_peer_state *p, uint64_t now)
{
    wg_keypair *kp = wg_keypair_alive(&p->cur, now) ? &p->cur : NULL;
    uint8_t buf[32];
    uint8_t nonce[12];
    uint64_t ctr;

    if (kp == NULL || !p->has_endpoint)
        return;
    put32le(buf, 0, 4);
    put32le(buf, 4, kp->remote_index);
    ctr = kp->send_nonce++;
    put64le(buf + 8, ctr);
    memset(nonce, 0, 12);
    memcpy(nonce + 4, buf + 8, 8);
    rw_chacha20_poly1305_encrypt(kp->send_key, nonce, NULL, 0, nonce, 0,
                                 buf + 16, buf + 16);
    wg_send_raw(d, buf, 32, &p->ep, p->eplen);
    p->last_sent_ms = now;
}

static int wg_cidr_match(const wg_cidr *c, const uint8_t *dst)
{
    int bytes = c->prefix / 8;
    int bits = c->prefix % 8;

    if (bytes > 0 && memcmp(c->addr, dst, (size_t)bytes) != 0)
        return 0;
    if (bits != 0) {
        uint8_t mask = (uint8_t)(0xff << (8 - bits));
        if ((c->addr[bytes] & mask) != (dst[bytes] & mask))
            return 0;
    }
    return 1;
}

static void wg_tun_in(wg_dev *d, const uint8_t *pkt, size_t len, uint64_t now)
{
    int ver;
    const uint8_t *dst;
    int family;
    wg_peer_state *best = NULL;
    int best_pref = -1;
    int i, j;

    if (len < 20)
        return;
    ver = pkt[0] >> 4;
    if (ver == 4) {
        family = AF_INET;
        dst = pkt + 16;
    } else if (ver == 6 && len >= 40) {
        family = AF_INET6;
        dst = pkt + 24;
    } else {
        return;
    }
    for (i = 0; i < d->npeers; i++) {
        wg_peer_state *p = &d->peers[i];
        if (!p->enabled)
            continue;
        for (j = 0; j < p->nallowed; j++) {
            wg_cidr *c = &p->allowed[j];
            if (c->family != family)
                continue;
            if (c->prefix > best_pref && wg_cidr_match(c, dst)) {
                best_pref = c->prefix;
                best = p;
            }
        }
    }
    if (best == NULL)
        return;
    wg_send_data(d, best, pkt, len, now);
}

static void wg_handle_udp(wg_dev *d, const uint8_t *buf, size_t len,
                          const struct sockaddr_storage *src, socklen_t srclen)
{
    uint64_t now = wg_now_ms();
    uint32_t type;

    if (len < 4)
        return;
    type = get32le(buf);
    switch (type) {
    case 1:
        wg_handle_init(d, buf, len, src, srclen, now);
        break;
    case 2:
        wg_handle_response(d, buf, len, src, srclen);
        break;
    case 3:
        /* Cookie reply: we do not send MAC2, ignore. */
        break;
    case 4:
        wg_handle_transport(d, buf, len, src, srclen, now);
        break;
    default:
        break;
    }
}

static void wg_timers(wg_dev *d, uint64_t now)
{
    int i;

    for (i = 0; i < d->npeers; i++) {
        wg_peer_state *p = &d->peers[i];
        int need_hs = 0;

        if (!p->enabled)
            continue;
        if (p->cur.valid && now > p->cur.created_ms &&
            now - p->cur.created_ms > WG_REJECT_AFTER)
            p->cur.valid = 0;
        if (p->prev.valid && now > p->prev.created_ms &&
            now - p->prev.created_ms > WG_REJECT_AFTER)
            p->prev.valid = 0;
        if (!p->cur.valid && p->has_endpoint)
            need_hs = 1;
        else if (p->cur.valid && p->cur.is_initiator &&
                 now - p->cur.created_ms > WG_REKEY_AFTER)
            need_hs = 1;
        if (p->hs_active && now - p->hs_sent_ms > WG_RETRY)
            p->hs_active = 0;
        if (need_hs && !p->hs_active)
            wg_initiate(d, p);
        if (wg_keypair_alive(&p->cur, now) && p->has_endpoint) {
            if (p->keepalive > 0 &&
                now - p->last_sent_ms >= (uint64_t)p->keepalive * 1000ULL)
                wg_send_keepalive(d, p, now);
            else if (p->last_recv_ms > p->last_sent_ms &&
                     now - p->last_sent_ms >= WG_KEEPALIVE_PASSIVE)
                wg_send_keepalive(d, p, now);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Device lifecycle                                                    */
/* ------------------------------------------------------------------ */

static int wg_open_tun(const char *name)
{
    int fd;
    struct ifreq ifr;

    fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    if (fd < 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    rw_strlcpy(ifr.ifr_name, name, IFNAMSIZ);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int wg_bind_udp(int family, int port)
{
    int fd, one = 1;

    fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    if (family == AF_INET) {
        struct sockaddr_in sa;

        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
        sa.sin_port = htons((uint16_t)port);
        if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
            close(fd);
            return -1;
        }
    } else {
        struct sockaddr_in6 sa;
        int v6only = 1;

        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        memset(&sa, 0, sizeof(sa));
        sa.sin6_family = AF_INET6;
        sa.sin6_addr = in6addr_any;
        sa.sin6_port = htons((uint16_t)port);
        if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

/* Apply the static IPv4/IPv6 addresses configured for this interface once
 * the TUN device exists (at boot, config_bringup/config_apply_ipv6 run
 * before the WireGuard thread creates the device). */
static void wg_apply_iface_addrs(const char *name)
{
    char err[128];
    int i;

    config_lock();
    for (i = 0; i < g_cfg.naddrs; i++) {
        rw_addr *a = &g_cfg.addrs[i];

        if (a->disabled || a->dynamic || strcmp(a->iface, name) != 0)
            continue;
        if (net_ip_add(name, a->address, err, sizeof(err)) != 0)
            rw_log(2, "wireguard", "wg %s: cannot add %s: %s", name,
                   a->address, err);
    }
    for (i = 0; i < g_cfg.nipv6_addrs; i++) {
        rw_ipv6_addr *a = &g_cfg.ipv6_addrs[i];

        if (a->disabled || a->dynamic || strcmp(a->iface, name) != 0)
            continue;
        if (net_ip6_add(name, a->address, err, sizeof(err)) != 0)
            rw_log(2, "wireguard", "wg %s: cannot add %s: %s", name,
                   a->address, err);
    }
    config_unlock();
}

static void wg_dev_close(wg_dev *d)
{
    if (d->tun_fd >= 0)
        close(d->tun_fd);
    if (d->udp4_fd >= 0)
        close(d->udp4_fd);
    if (d->udp6_fd >= 0)
        close(d->udp6_fd);
    d->tun_fd = -1;
    d->udp4_fd = -1;
    d->udp6_fd = -1;
    d->active = 0;
}

static int wg_dev_open(wg_dev *d, const wg_if_snap *s)
{
    wg_dev tmp;

    memset(&tmp, 0, sizeof(tmp));
    tmp.tun_fd = tmp.udp4_fd = tmp.udp6_fd = -1;
    rw_strlcpy(tmp.name, s->name, sizeof(tmp.name));
    memcpy(tmp.priv, s->priv, 32);
    rw_x25519_base(tmp.pub, tmp.priv);
    tmp.listen_port = s->listen_port > 0 ? s->listen_port : RW_WG_LISTEN_PORT;
    tmp.mtu = s->mtu > 0 ? s->mtu : RW_WG_MTU;
    blake2s_keyed(tmp.initial_chain, 32, NULL, 0, wg_construction,
                  sizeof(wg_construction) - 1);
    {
        rw_blake2s_ctx c;

        rw_blake2s_init(&c, 32, NULL, 0);
        rw_blake2s_update(&c, tmp.initial_chain, 32);
        rw_blake2s_update(&c, wg_identifier, sizeof(wg_identifier) - 1);
        rw_blake2s_final(&c, tmp.initial_hash);
    }
    if (!rw_hw_allowed()) {
        *d = tmp;
        return 0;
    }
    tmp.tun_fd = wg_open_tun(s->name);
    if (tmp.tun_fd < 0) {
        wg_log_at(&tmp, 2, "wg %s: cannot create TUN interface: %s", s->name,
                  strerror(errno));
        *d = tmp;
        return -1;
    }
    tmp.udp4_fd = wg_bind_udp(AF_INET, tmp.listen_port);
    tmp.udp6_fd = wg_bind_udp(AF_INET6, tmp.listen_port);
    if (tmp.udp4_fd < 0 && tmp.udp6_fd < 0) {
        wg_log_at(&tmp, 2, "wg %s: cannot listen on UDP port %d: %s", s->name,
                  tmp.listen_port, strerror(errno));
        close(tmp.tun_fd);
        tmp.tun_fd = -1;
        *d = tmp;
        return -1;
    }
    tmp.active = 1;
    *d = tmp;
    if (tmp.mtu > 0)
        net_if_set_mtu(s->name, tmp.mtu);
    net_if_up(s->name);
    wg_apply_iface_addrs(s->name);
    rw_log(1, "wireguard", "wg %s: listening on UDP port %d, mtu %d", s->name,
           tmp.listen_port, tmp.mtu);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Config synchronization                                              */
/* ------------------------------------------------------------------ */

static int wg_snap_config(wg_if_snap *out, int max)
{
    int n = 0;
    int i, j;

    config_lock();
    for (i = 0; i < g_cfg.nifs && n < max; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        wg_if_snap *s;

        if (ifp->type != RW_IF_WIREGUARD || ifp->disabled)
            continue;
        s = &out[n];
        memset(s, 0, sizeof(*s));
        rw_strlcpy(s->name, ifp->name, sizeof(s->name));
        s->disabled = ifp->disabled;
        s->listen_port = ifp->listen_port > 0 ? ifp->listen_port
                                              : RW_WG_LISTEN_PORT;
        s->mtu = ifp->mtu > 0 ? ifp->mtu : RW_WG_MTU;
        if (wg_decode_key(ifp->private_key, s->priv) != 0)
            continue;
        for (j = 0; j < g_cfg.nwg_peers && s->npeers < WG_MAX_PEER; j++) {
            if (strcmp(g_cfg.wg_peers[j].interface, ifp->name) != 0)
                continue;
            s->peers[s->npeers++] = g_cfg.wg_peers[j];
        }
        n++;
    }
    config_unlock();
    return n;
}

static int wg_peer_allowed_parse(const char *csv, wg_cidr *out, int max)
{
    char tmp[512];
    char *save = NULL;
    char *tok;
    int n = 0;

    if (csv == NULL || csv[0] == '\0')
        return 0;
    rw_strlcpy(tmp, csv, sizeof(tmp));
    for (tok = strtok_r(tmp, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        wg_cidr c;

        rw_trim(tok);
        if (tok[0] == '\0')
            continue;
        if (wg_parse_cidr(tok, &c) != 0)
            continue;
        if (n < max)
            out[n++] = c;
    }
    return n;
}

static const char *wg_cidr_text(const wg_cidr *c, char *out, size_t n)
{
    char ip[INET6_ADDRSTRLEN];

    if (c->family == AF_INET)
        inet_ntop(AF_INET, c->addr, ip, sizeof(ip));
    else
        inet_ntop(AF_INET6, c->addr, ip, sizeof(ip));
    snprintf(out, n, "%s/%d", ip, c->prefix);
    return out;
}

static void wg_apply_routes(wg_dev *d, wg_peer_state *p, int add)
{
    int i;

    if (!rw_hw_allowed())
        return;
    for (i = 0; i < p->nallowed; i++) {
        char dst[80], err[128];

        wg_cidr_text(&p->allowed[i], dst, sizeof(dst));
        if (p->allowed[i].family == AF_INET) {
            if (add)
                net_route_add(dst, NULL, d->name, 0, 0, err, sizeof(err));
            else
                net_route_del(dst, NULL, d->name, 0, 0, err, sizeof(err));
        } else {
            if (add)
                net_route6_add(dst, NULL, d->name, 0, 0, err, sizeof(err));
            else
                net_route6_del(dst, NULL, d->name, 0, 0, err, sizeof(err));
        }
    }
}

static int wg_cidr_equal(const wg_cidr *a, const wg_cidr *b)
{
    return a->family == b->family && a->prefix == b->prefix &&
           memcmp(a->addr, b->addr, 16) == 0;
}

static int wg_allowed_equal(const wg_peer_state *a, const wg_peer_state *b)
{
    int i;

    if (a->nallowed != b->nallowed)
        return 0;
    for (i = 0; i < a->nallowed; i++) {
        if (!wg_cidr_equal(&a->allowed[i], &b->allowed[i]))
            return 0;
    }
    return 1;
}

static int wg_peers_sync(wg_dev *d, const wg_if_snap *s)
{
    wg_peer_state old[WG_MAX_PEER];
    int oldn = d->npeers;
    int used[WG_MAX_PEER];
    wg_peer_state next[WG_MAX_PEER];
    int nnext = 0;
    int i, j;

    memcpy(old, d->peers, sizeof(old));
    memset(used, 0, sizeof(used));
    memset(next, 0, sizeof(next));
    for (i = 0; i < s->npeers && nnext < WG_MAX_PEER; i++) {
        const rw_wg_peer *cp = &s->peers[i];
        uint8_t pub[32];
        wg_peer_state *np = &next[nnext];
        int match = -1;

        if (wg_decode_key(cp->public_key, pub) != 0)
            continue;
        memset(np, 0, sizeof(*np));
        memcpy(np->pub, pub, 32);
        np->enabled = !cp->disabled;
        np->keepalive = cp->persistent_keepalive;
        if (cp->preshared_key[0] != '\0' &&
            wg_decode_key(cp->preshared_key, np->psk) == 0)
            np->has_psk = 1;
        np->nallowed = wg_peer_allowed_parse(cp->allowed_address, np->allowed,
                                             WG_MAX_CIDR);
        if (cp->endpoint_address[0] != '\0' && cp->endpoint_port > 0) {
            if (sockaddr_parse(cp->endpoint_address, cp->endpoint_port,
                               &np->ep, &np->eplen) == 0)
                np->has_endpoint = 1;
        }
        for (j = 0; j < oldn; j++) {
            if (!used[j] && memcmp(old[j].pub, pub, 32) == 0) {
                match = j;
                break;
            }
        }
        if (match >= 0) {
            wg_peer_state *op = &old[match];

            used[match] = 1;
            /* Preserve runtime session state when keys match. */
            if (np->has_psk == op->has_psk &&
                (!np->has_psk || memcmp(np->psk, op->psk, 32) == 0)) {
                np->has_ts = op->has_ts;
                memcpy(np->last_ts, op->last_ts, 12);
                np->hs_active = op->hs_active;
                memcpy(np->hs_epriv, op->hs_epriv, 32);
                memcpy(np->hs_hash, op->hs_hash, 32);
                memcpy(np->hs_ck, op->hs_ck, 32);
                np->hs_local_index = op->hs_local_index;
                np->hs_sent_ms = op->hs_sent_ms;
                np->last_init_attempt_ms = op->last_init_attempt_ms;
                np->cur = op->cur;
                np->prev = op->prev;
                np->last_sent_ms = op->last_sent_ms;
                np->last_recv_ms = op->last_recv_ms;
                np->last_handshake = op->last_handshake;
                np->rx_bytes = op->rx_bytes;
                np->tx_bytes = op->tx_bytes;
                if (!np->has_endpoint && op->has_endpoint) {
                    np->ep = op->ep;
                    np->eplen = op->eplen;
                    np->has_endpoint = 1;
                }
            }
        }
        nnext++;
        if (match >= 0) {
            const wg_peer_state *op = &old[match];
            int same_allowed = wg_allowed_equal(np, op);

            if (op->enabled && (!np->enabled || !same_allowed))
                wg_apply_routes(d, (wg_peer_state *)op, 0);
            if (np->enabled && (!op->enabled || !same_allowed))
                wg_apply_routes(d, np, 1);
        } else if (np->enabled) {
            wg_apply_routes(d, np, 1);
        }
    }
    /* Drop routes of peers that disappeared. */
    for (j = 0; j < oldn; j++) {
        if (!used[j] && old[j].enabled)
            wg_apply_routes(d, &old[j], 0);
    }
    memcpy(d->peers, next, sizeof(next));
    d->npeers = nnext;
    return 0;
}

static void wg_publish(void)
{
    int i, j;

    config_lock();
    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        wg_dev *d = NULL;

        if (ifp->type != RW_IF_WIREGUARD)
            continue;
        for (j = 0; j < g_ndevs; j++) {
            if (strcmp(g_devs[j].name, ifp->name) == 0) {
                d = &g_devs[j];
                break;
            }
        }
        if (d == NULL || !d->active) {
            ifp->wg_active = 0;
            if (ifp->wg_public[0] == '\0' &&
                wg_key_derive_public(ifp->private_key, ifp->wg_public) != 0)
                ifp->wg_public[0] = '\0';
            continue;
        }
        ifp->wg_active = 1;
        if (rw_b64_encode(d->pub, 32, ifp->wg_public, sizeof(ifp->wg_public)) <
            0)
            ifp->wg_public[0] = '\0';
    }
    for (i = 0; i < g_cfg.nwg_peers; i++) {
        rw_wg_peer *cp = &g_cfg.wg_peers[i];
        uint8_t pub[32];
        wg_dev *d = NULL;

        cp->last_handshake = 0;
        cp->rx_bytes = 0;
        cp->tx_bytes = 0;
        cp->current_endpoint[0] = '\0';
        for (j = 0; j < g_ndevs; j++) {
            if (strcmp(g_devs[j].name, cp->interface) == 0) {
                d = &g_devs[j];
                break;
            }
        }
        if (d == NULL || !d->active || wg_decode_key(cp->public_key, pub) != 0)
            continue;
        for (j = 0; j < d->npeers; j++) {
            wg_peer_state *p = &d->peers[j];

            if (memcmp(p->pub, pub, 32) != 0)
                continue;
            cp->last_handshake = p->last_handshake;
            cp->rx_bytes = p->rx_bytes;
            cp->tx_bytes = p->tx_bytes;
            if (p->has_endpoint)
                sockaddr_text((struct sockaddr *)&p->ep, p->eplen,
                              cp->current_endpoint,
                              sizeof(cp->current_endpoint));
            break;
        }
    }
    config_unlock();
}

static void wg_sync(void)
{
    wg_if_snap snaps[WG_MAX_DEV];
    int nsnaps, i, j;
    int keep[WG_MAX_DEV];
    wg_dev next[WG_MAX_DEV];
    int nnext = 0;

    nsnaps = wg_snap_config(snaps, WG_MAX_DEV);
    memset(keep, 0, sizeof(keep));
    for (i = 0; i < nsnaps; i++) {
        wg_dev *cur = NULL;
        int recreate = 1;

        for (j = 0; j < g_ndevs; j++) {
            wg_dev *d = &g_devs[j];

            if (strcmp(d->name, snaps[i].name) != 0)
                continue;
            keep[j] = 1;
            if (d->active && d->listen_port == snaps[i].listen_port &&
                d->mtu == snaps[i].mtu &&
                memcmp(d->priv, snaps[i].priv, 32) == 0) {
                recreate = 0;
                cur = d;
            }
            break;
        }
        if (recreate) {
            wg_dev nd;

            if (cur != NULL)
                wg_dev_close(cur);
            wg_dev_open(&nd, &snaps[i]);
            nd.npeers = 0;
            next[nnext++] = nd;
        } else {
            next[nnext++] = *cur;
        }
        wg_peers_sync(&next[nnext - 1], &snaps[i]);
    }
    /* Devices removed or disabled. */
    for (j = 0; j < g_ndevs; j++) {
        if (!keep[j])
            wg_dev_close(&g_devs[j]);
    }
    memcpy(g_devs, next, sizeof(next[0]) * (size_t)nnext);
    g_ndevs = nnext;
}

/* ------------------------------------------------------------------ */
/* Thread                                                              */
/* ------------------------------------------------------------------ */

static void *wg_thread(void *arg)
{
    (void)arg;
    for (;;) {
        struct pollfd pfds[WG_MAX_DEV * 3];
        int map_dev[WG_MAX_DEV * 3];
        int map_kind[WG_MAX_DEV * 3];
        int nfds = 0;
        int i;
        uint64_t now;

        wg_sync();
        for (i = 0; i < g_ndevs; i++) {
            wg_dev *d = &g_devs[i];

            if (!d->active)
                continue;
            if (d->tun_fd >= 0) {
                pfds[nfds].fd = d->tun_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                map_dev[nfds] = i;
                map_kind[nfds] = 0;
                nfds++;
            }
            if (d->udp4_fd >= 0) {
                pfds[nfds].fd = d->udp4_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                map_dev[nfds] = i;
                map_kind[nfds] = 1;
                nfds++;
            }
            if (d->udp6_fd >= 0) {
                pfds[nfds].fd = d->udp6_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                map_dev[nfds] = i;
                map_kind[nfds] = 2;
                nfds++;
            }
        }
        if (nfds > 0)
            poll(pfds, (nfds_t)nfds, 20);
        else
            poll(NULL, 0, 50);
        now = wg_now_ms();
        for (i = 0; i < nfds; i++) {
            wg_dev *d;
            ssize_t n;

            if (!(pfds[i].revents & POLLIN))
                continue;
            d = &g_devs[map_dev[i]];
            if (map_kind[i] == 0) {
                static uint8_t pkt[65536];

                for (;;) {
                    n = read(d->tun_fd, pkt, sizeof(pkt));
                    if (n <= 0)
                        break;
                    wg_tun_in(d, pkt, (size_t)n, wg_now_ms());
                }
            } else {
                static uint8_t buf[65536];
                struct sockaddr_storage src;
                socklen_t srclen = sizeof(src);

                for (;;) {
                    srclen = sizeof(src);
                    n = recvfrom(pfds[i].fd, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&src, &srclen);
                    if (n <= 0)
                        break;
                    wg_handle_udp(d, buf, (size_t)n, &src, srclen);
                }
            }
        }
        /* Re-read the clock: event handlers may have installed a keypair
         * after the timestamp taken before poll(). */
        now = wg_now_ms();
        for (i = 0; i < g_ndevs; i++) {
            if (g_devs[i].active)
                wg_timers(&g_devs[i], now);
        }
        wg_publish();
    }
    return NULL;
}

void wg_thread_start(void)
{
    pthread_t t;

    pthread_mutex_lock(&g_wg_start_mu);
    if (!g_wg_started) {
        g_wg_started = 1;
        if (pthread_create(&t, NULL, wg_thread, NULL) == 0)
            pthread_detach(t);
        else
            g_wg_started = 0;
    }
    pthread_mutex_unlock(&g_wg_start_mu);
}
