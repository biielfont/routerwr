/* RouterWR SSH server (SSH-2.0).
 *
 * Self-contained implementation with no external libraries:
 *   kex:        curve25519-sha256 (and curve25519-sha256@libssh.org)
 *   host key:   ecdsa-sha2-nistp256 (persistent key in etc/routerwr-ssh-host.key)
 *   cipher:     aes128-ctr (continuous keystream)
 *   mac:        hmac-sha2-256 (encrypt-and-MAC, MAC over plaintext packet)
 *   auth:       password + publickey (ssh-ed25519, ecdsa-sha2-nistp256,
 *               rsa-sha2-256)
 *   channels:   session (pty-req, env, shell, exec, window-change)
 *
 * The shell and exec commands reuse the RouterWR CLI (cli_term_*), so users,
 * groups, read-only restrictions and the license/trial rules are the same as
 * on the console, the web terminal and /api/exec.
 */
#define _GNU_SOURCE
#include "ssh.h"
#include "board.h"
#include "cli.h"
#include "config.h"
#include "crypto.h"
#include "rsa.h"
#include "sha256.h"
#include "util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#define SSH_MAX_CONNS 8
#define SSH_HANDSHAKE_TIMEOUT 60
#define SSH_AUTH_MAX_TRIES 8
#define SSH_OUT_CHUNK 30000
#define SSH_EXEC_MAX 32768

#define SSH_SERVER_VERSION "SSH-2.0-RouterWR_" RW_VERSION

/* ------------------------------------------------------------------ */
/* Growable byte buffer (SSH wire encoding)                           */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t *p;
    size_t len;
    size_t cap;
    int err;
} sbuf;

static void sb_reserve(sbuf *b, size_t extra)
{
    size_t need, cap;
    uint8_t *np;

    if (b->err)
        return;
    need = b->len + extra;
    if (need <= b->cap)
        return;
    cap = b->cap ? b->cap : 256;
    while (cap < need)
        cap *= 2;
    np = realloc(b->p, cap);
    if (np == NULL) {
        b->err = 1;
        return;
    }
    b->p = np;
    b->cap = cap;
}

static void sb_put(sbuf *b, const void *data, size_t n)
{
    sb_reserve(b, n);
    if (b->err)
        return;
    if (n > 0)
        memcpy(b->p + b->len, data, n);
    b->len += n;
}

static void sb_u8(sbuf *b, uint8_t v)
{
    sb_put(b, &v, 1);
}

static void sb_u32(sbuf *b, uint32_t v)
{
    uint8_t x[4];

    x[0] = (uint8_t)(v >> 24);
    x[1] = (uint8_t)(v >> 16);
    x[2] = (uint8_t)(v >> 8);
    x[3] = (uint8_t)v;
    sb_put(b, x, 4);
}

static void sb_str(sbuf *b, const void *data, size_t n)
{
    sb_u32(b, (uint32_t)n);
    sb_put(b, data, n);
}

static void sb_cstr(sbuf *b, const char *s)
{
    sb_str(b, s, strlen(s));
}

/* Big-endian unsigned bytes as an SSH mpint (RFC 4251). */
static void sb_mpint(sbuf *b, const uint8_t *be, size_t n)
{
    size_t pad;

    while (n > 0 && be[0] == 0) {
        be++;
        n--;
    }
    if (n == 0) {
        sb_u32(b, 0);
        return;
    }
    pad = (be[0] & 0x80) ? 1 : 0;
    sb_u32(b, (uint32_t)(n + pad));
    if (pad)
        sb_u8(b, 0);
    sb_put(b, be, n);
}

/* Read cursor over a received payload. */
typedef struct {
    const uint8_t *p;
    size_t len;
    size_t pos;
} srd;

static int sr_u8(srd *r, uint8_t *v)
{
    if (r->pos + 1 > r->len)
        return -1;
    *v = r->p[r->pos++];
    return 0;
}

static int sr_u32(srd *r, uint32_t *v)
{
    if (r->pos + 4 > r->len)
        return -1;
    *v = ((uint32_t)r->p[r->pos] << 24) |
         ((uint32_t)r->p[r->pos + 1] << 16) |
         ((uint32_t)r->p[r->pos + 2] << 8) |
         (uint32_t)r->p[r->pos + 3];
    r->pos += 4;
    return 0;
}

static int sr_str(srd *r, const uint8_t **d, uint32_t *n)
{
    uint32_t l;

    if (sr_u32(r, &l) != 0)
        return -1;
    if (l > r->len - r->pos)
        return -1;
    *d = r->p + r->pos;
    *n = l;
    r->pos += l;
    return 0;
}

/* Reads an SSH mpint holding a 256-bit unsigned value into 32 BE bytes. */
static int sr_mpint32(srd *r, uint8_t out[32])
{
    const uint8_t *d;
    uint32_t n;

    if (sr_str(r, &d, &n) != 0)
        return -1;
    if (n > 0 && d[0] == 0) {
        d++;
        n--;
    }
    if (n == 0 || n > 32)
        return -1;
    memset(out, 0, 32);
    memcpy(out + 32 - n, d, n);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Crypto helpers                                                     */
/* ------------------------------------------------------------------ */

static void sha256_buf(const void *data, size_t len, uint8_t out[32])
{
    rw_sha256_ctx c;

    rw_sha256_init(&c);
    rw_sha256_update(&c, data, len);
    rw_sha256_final(&c, out);
}

/* Check whether a comma separated name-list contains name. */
static int namelist_has(const char *list, size_t listlen, const char *name)
{
    size_t nlen = strlen(name);
    const char *p = list;
    const char *end = list + listlen;

    while (p < end) {
        const char *comma = memchr(p, ',', (size_t)(end - p));
        const char *item_end = comma ? comma : end;

        if ((size_t)(item_end - p) == nlen && memcmp(p, name, nlen) == 0)
            return 1;
        p = comma ? comma + 1 : end;
    }
    return 0;
}

/* CTR stream state (keystream is continuous across packets, RFC 4344). */
typedef struct {
    rw_aes_key k;
    uint8_t ctr[16];
    uint8_t ks[16];
    size_t pos;
} ssh_ctr;

static void ctr_init(ssh_ctr *s, const uint8_t key[16], const uint8_t iv[16])
{
    rw_aes128_init(&s->k, key);
    memcpy(s->ctr, iv, 16);
    s->pos = 16;
}

static void ctr_xor(ssh_ctr *s, uint8_t *buf, size_t len)
{
    size_t i = 0;

    while (i < len) {
        size_t n, j;

        if (s->pos == 16) {
            rw_aes128_encrypt_block(&s->k, s->ctr, s->ks);
            for (j = 16; j > 0; j--) {
                if (++s->ctr[j - 1] != 0)
                    break;
            }
            s->pos = 0;
        }
        n = 16 - s->pos;
        if (n > len - i)
            n = len - i;
        for (j = 0; j < n; j++)
            buf[i + j] ^= s->ks[s->pos + j];
        s->pos += n;
        i += n;
    }
}

/* ------------------------------------------------------------------ */
/* Transport layer                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
    int fd;
    uint8_t session_id[32];
    int have_session_id;

    int out_enc, in_enc;
    int out_mac, in_mac;
    ssh_ctr out_ctr;
    ssh_ctr in_ctr;
    uint8_t out_mkey[32];
    uint8_t in_mkey[32];
    uint32_t seq_out;
    uint32_t seq_in;
} ssh_conn;

static int write_all(int fd, const void *buf, size_t n)
{
    const uint8_t *p = buf;
    size_t done = 0;

    while (done < n) {
        ssize_t r = send(fd, p + done, n - done, MSG_NOSIGNAL);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        done += (size_t)r;
    }
    return 0;
}

static int read_exact(int fd, void *buf, size_t n)
{
    uint8_t *p = buf;
    size_t done = 0;

    while (done < n) {
        ssize_t r = recv(fd, p + done, n - done, 0);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        done += (size_t)r;
    }
    return 0;
}

/* payload is type byte + data. Returns 0 on success. */
static int ssh_send_pkt(ssh_conn *c, const uint8_t *payload, size_t plen)
{
    uint8_t *pkt;
    size_t pad, pktlen, total;
    uint8_t mac[32];
    int rc;

    if (plen > 35000)
        return -1;
    pad = 16 - ((5 + plen) % 16);
    if (pad < 4)
        pad += 16;
    pktlen = 1 + plen + pad;
    total = 4 + pktlen;
    pkt = malloc(total);
    if (pkt == NULL)
        return -1;
    pkt[0] = (uint8_t)(pktlen >> 24);
    pkt[1] = (uint8_t)(pktlen >> 16);
    pkt[2] = (uint8_t)(pktlen >> 8);
    pkt[3] = (uint8_t)pktlen;
    pkt[4] = (uint8_t)pad;
    memcpy(pkt + 5, payload, plen);
    if (rw_random_bytes(pkt + 5 + plen, pad) != 0) {
        free(pkt);
        return -1;
    }
    if (c->out_mac) {
        uint8_t seqb[4];
        uint8_t *mb = malloc(4 + total);

        if (mb == NULL) {
            free(pkt);
            return -1;
        }
        seqb[0] = (uint8_t)(c->seq_out >> 24);
        seqb[1] = (uint8_t)(c->seq_out >> 16);
        seqb[2] = (uint8_t)(c->seq_out >> 8);
        seqb[3] = (uint8_t)c->seq_out;
        memcpy(mb, seqb, 4);
        memcpy(mb + 4, pkt, total);
        /* MAC over seq || unencrypted packet (encrypt-and-MAC). */
        rw_hmac_sha256(c->out_mkey, 32, mb, 4 + total, mac);
        free(mb);
    }
    if (c->out_enc)
        ctr_xor(&c->out_ctr, pkt, total);
    rc = write_all(c->fd, pkt, total);
    if (rc == 0 && c->out_mac)
        rc = write_all(c->fd, mac, 32);
    free(pkt);
    c->seq_out++;
    return rc;
}

/* Receives one packet. *payload is malloc'd (caller frees) and includes the
 * message type byte. Returns 0 on success, -1 on error/EOF. */
static int ssh_recv_pkt(ssh_conn *c, uint8_t **payload, size_t *plen)
{
    uint8_t hdr[4], *pkt = NULL, mac[32], mac2[32];
    uint32_t pktlen;
    size_t pad, datalen;
    int rc = -1;

    if (read_exact(c->fd, hdr, 4) != 0)
        return -1;
    if (c->in_enc)
        ctr_xor(&c->in_ctr, hdr, 4);
    pktlen = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
             ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
    if (pktlen < 5 || pktlen > 65536)
        return -1;
    pkt = malloc(4 + pktlen);
    if (pkt == NULL)
        return -1;
    memcpy(pkt, hdr, 4);
    if (read_exact(c->fd, pkt + 4, pktlen) != 0)
        goto out;
    if (c->in_enc)
        ctr_xor(&c->in_ctr, pkt + 4, pktlen);
    if (c->in_mac) {
        uint8_t seqb[4];
        uint8_t *mb;

        if (read_exact(c->fd, mac, 32) != 0)
            goto out;
        mb = malloc(4 + 4 + pktlen);
        if (mb == NULL)
            goto out;
        seqb[0] = (uint8_t)(c->seq_in >> 24);
        seqb[1] = (uint8_t)(c->seq_in >> 16);
        seqb[2] = (uint8_t)(c->seq_in >> 8);
        seqb[3] = (uint8_t)c->seq_in;
        memcpy(mb, seqb, 4);
        memcpy(mb + 4, pkt, 4 + pktlen);
        rw_hmac_sha256(c->in_mkey, 32, mb, 4 + 4 + pktlen, mac2);
        free(mb);
        if (!rw_ct_equal(mac, mac2, 32))
            goto out;
    }
    pad = pkt[4];
    if (pad >= pktlen - 1)
        goto out;
    datalen = pktlen - 1 - pad;
    if (datalen < 1)
        goto out;
    memmove(pkt, pkt + 5, datalen);
    *payload = pkt;
    *plen = datalen;
    pkt = NULL;
    rc = 0;
out:
    c->seq_in++;
    free(pkt);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Host key (ECDSA P-256, persistent)                                 */
/* ------------------------------------------------------------------ */

static pthread_mutex_t g_host_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_host_ok;
static uint8_t g_host_priv[32];
static uint8_t g_host_pub[64];

static int hex32_parse(const char *s, uint8_t out[32])
{
    int i;

    for (i = 0; i < 32; i++) {
        unsigned v;

        if (!isxdigit((unsigned char)s[0]) || !isxdigit((unsigned char)s[1]))
            return -1;
        if (sscanf(s, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
        s += 2;
    }
    return 0;
}

static int ssh_hostkey_ensure(void)
{
    char path[512], hex[128];
    uint8_t priv[32], pub[64];

    pthread_mutex_lock(&g_host_mu);
    if (g_host_ok) {
        pthread_mutex_unlock(&g_host_mu);
        return 0;
    }
    rw_path("etc/routerwr-ssh-host.key", path, sizeof(path));
    if (rw_read_file(path, hex, sizeof(hex)) >= 64 &&
        hex32_parse(hex, priv) == 0 && rw_p256_pubkey(priv, pub) != 0) {
        memcpy(g_host_priv, priv, 32);
        memcpy(g_host_pub, pub, 64);
        g_host_ok = 1;
    } else {
        static const char hx[] = "0123456789abcdef";
        char out[80];
        int i;

        if (!rw_p256_keygen(g_host_priv, g_host_pub)) {
            pthread_mutex_unlock(&g_host_mu);
            return -1;
        }
        for (i = 0; i < 32; i++) {
            out[i * 2] = hx[g_host_priv[i] >> 4];
            out[i * 2 + 1] = hx[g_host_priv[i] & 0x0f];
        }
        out[64] = '\n';
        out[65] = '\0';
        (void)rw_write_file_atomic(path, out);
        chmod(path, 0600);
        g_host_ok = 1;
    }
    pthread_mutex_unlock(&g_host_mu);
    config_lock();
    g_cfg.ssh.host_key_ready = 1;
    config_unlock();
    return 0;
}

static void hostkey_blob(sbuf *b)
{
    uint8_t q[65];

    q[0] = 0x04;
    memcpy(q + 1, g_host_pub, 64);
    sb_cstr(b, "ecdsa-sha2-nistp256");
    sb_cstr(b, "nistp256");
    sb_str(b, q, 65);
}

/* ------------------------------------------------------------------ */
/* Key derivation                                                     */
/* ------------------------------------------------------------------ */

static void ssh_derive(const uint8_t *kmp, size_t kmplen, const uint8_t H[32],
                       char letter, const uint8_t sid[32], uint8_t out[32])
{
    rw_sha256_ctx c;

    rw_sha256_init(&c);
    rw_sha256_update(&c, kmp, kmplen);
    rw_sha256_update(&c, H, 32);
    rw_sha256_update(&c, &letter, 1);
    rw_sha256_update(&c, sid, 32);
    rw_sha256_final(&c, out);
}

/* ------------------------------------------------------------------ */
/* Connection state                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    ssh_conn c;
    char user[32];
    char peer[64];          /* client IP, for logs */
    char client_version[256]; /* V_C, for the exchange hash */
    int authed;
    uint32_t client_chan;
    int chan_open;
    int exit_status;
} ssh_session;

static int ssh_send_simple(ssh_session *s, uint8_t type)
{
    return ssh_send_pkt(&s->c, &type, 1);
}

static int ssh_send_disconnect(ssh_session *s, uint32_t reason, const char *msg)
{
    sbuf b = { 0 };
    int rc;

    sb_u8(&b, 1);
    sb_u32(&b, reason);
    sb_cstr(&b, msg);
    sb_cstr(&b, "");
    rc = b.err ? -1 : ssh_send_pkt(&s->c, b.p, b.len);
    free(b.p);
    return rc;
}

static int ssh_kex(ssh_session *s, const uint8_t *client_init, size_t clen);

/* Services incoming transport messages while a command is producing output
 * (the client may start a rekey at any time). Returns 0 to keep going. */
static int ssh_pump_incoming(ssh_session *s)
{
    for (;;) {
        struct pollfd pfd;
        uint8_t *pkt = NULL;
        size_t plen = 0;
        uint8_t type;
        int pr;

        pfd.fd = s->c.fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, 0);
        if (pr <= 0)
            return 0;
        if (pfd.revents & (POLLERR | POLLNVAL))
            return -1;
        if (!(pfd.revents & POLLIN))
            return (pfd.revents & POLLHUP) ? -1 : 0;
        if (ssh_recv_pkt(&s->c, &pkt, &plen) != 0)
            return -1;
        type = pkt[0];
        if (type == 20) {
            int rc = ssh_kex(s, pkt, plen);

            free(pkt);
            if (rc != 0)
                return -1;
            continue;
        }
        if (type == 1) {
            free(pkt);
            return -1;
        }
        if (type == 80) { /* GLOBAL_REQUEST */
            srd r = { pkt, plen, 1 };
            const uint8_t *rn;
            uint32_t rnlen;
            uint8_t want;

            if (sr_str(&r, &rn, &rnlen) == 0 && sr_u8(&r, &want) == 0 && want)
                (void)ssh_send_simple(s, 82);
        }
        /* Other messages (channel close, ignore, debug...) are left for the
         * main loop or are irrelevant to the command being executed. */
        free(pkt);
    }
}

/* pump=1 services incoming transport messages between chunks (used for exec
 * output, where the client may rekey mid-stream). The interactive shell must
 * use pump=0: its input packets are handled by its own receive loop. */
static int ssh_chan_data(ssh_session *s, const void *data, size_t len, int pump)
{
    const uint8_t *p = data;

    while (len > 0) {
        size_t chunk = len > SSH_OUT_CHUNK ? SSH_OUT_CHUNK : len;
        sbuf b = { 0 };
        int rc;

        sb_u8(&b, 94);
        sb_u32(&b, s->client_chan);
        sb_str(&b, p, chunk);
        rc = b.err ? -1 : ssh_send_pkt(&s->c, b.p, b.len);
        free(b.p);
        if (rc != 0)
            return -1;
        p += chunk;
        len -= chunk;
        if (pump && ssh_pump_incoming(s) != 0)
            return -1;
    }
    if (pump && ssh_pump_incoming(s) != 0)
        return -1;
    return 0;
}

static int ssh_chan_request(ssh_session *s, const char *type, int want_reply,
                            const uint8_t *extra, size_t extralen)
{
    sbuf b = { 0 };
    int rc;

    sb_u8(&b, 98);
    sb_u32(&b, s->client_chan);
    sb_cstr(&b, type);
    sb_u8(&b, (uint8_t)(want_reply ? 1 : 0));
    if (extralen > 0)
        sb_put(&b, extra, extralen);
    rc = b.err ? -1 : ssh_send_pkt(&s->c, b.p, b.len);
    free(b.p);
    return rc;
}

/* Sends exit-status (if any), EOF and CLOSE for the current channel. */
static int ssh_chan_finish(ssh_session *s)
{
    if (s->exit_status >= 0) {
        uint8_t ex[4];

        ex[0] = (uint8_t)((uint32_t)s->exit_status >> 24);
        ex[1] = (uint8_t)((uint32_t)s->exit_status >> 16);
        ex[2] = (uint8_t)((uint32_t)s->exit_status >> 8);
        ex[3] = (uint8_t)s->exit_status;
        if (ssh_chan_request(s, "exit-status", 0, ex, 4) != 0)
            return -1;
    }
    {
        sbuf b = { 0 };
        int rc;

        sb_u8(&b, 96); /* CHANNEL_EOF */
        sb_u32(&b, s->client_chan);
        rc = b.err ? -1 : ssh_send_pkt(&s->c, b.p, b.len);
        free(b.p);
        if (rc != 0)
            return -1;
    }
    {
        sbuf b = { 0 };
        int rc;

        sb_u8(&b, 97); /* CHANNEL_CLOSE */
        sb_u32(&b, s->client_chan);
        rc = b.err ? -1 : ssh_send_pkt(&s->c, b.p, b.len);
        free(b.p);
        if (rc != 0)
            return -1;
    }
    s->chan_open = 0;
    s->exit_status = -1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Key exchange (also handles rekey)                                  */
/* ------------------------------------------------------------------ */

/* client_init is the client's SSH_MSG_KEXINIT payload (starts with 20). */
static int ssh_kex(ssh_session *s, const uint8_t *client_init, size_t clen)
{
    ssh_conn *c = &s->c;
    srd r;
    uint8_t ktype;
    const uint8_t *lists[10];
    uint32_t llen[10];
    int i, ok;
    uint8_t cookie[16];
    sbuf our = { 0 };
    uint8_t *reply = NULL;
    size_t rlen = 0;
    int rc = -1;
    uint8_t eph_priv[32], q_s[32], q_c[32], shared[32];
    uint8_t H[32];
    sbuf k_s = { 0 }, kmp = { 0 }, hbuf = { 0 }, sig = { 0 };
    uint8_t sig_der[80], raw[64];
    size_t siglen = 0;
    uint8_t a_iv[32], b_iv[32];
    uint8_t c_key[32], d_key[32];
    uint8_t e_mac[32], f_mac[32];
    int first_kex_wrong = 0;

    int initial = !c->have_session_id;

    /* Parse client KEXINIT. */
    r.p = client_init;
    r.len = clen;
    r.pos = 0;
    if (sr_u8(&r, &ktype) != 0 || ktype != 20)
        return -1;
    if (r.pos + 16 > r.len)
        return -1;
    r.pos += 16; /* cookie */
    for (i = 0; i < 10; i++) {
        if (sr_str(&r, &lists[i], &llen[i]) != 0)
            return -1;
    }
    /* kex[0], hostkey[1], enc c2s[2], enc s2c[3], mac c2s[4], mac s2c[5],
     * comp c2s[6], comp s2c[7] */
    ok = (namelist_has((const char *)lists[0], llen[0], "curve25519-sha256") ||
          namelist_has((const char *)lists[0], llen[0],
                       "curve25519-sha256@libssh.org")) &&
         namelist_has((const char *)lists[1], llen[1], "ecdsa-sha2-nistp256") &&
         namelist_has((const char *)lists[2], llen[2], "aes128-ctr") &&
         namelist_has((const char *)lists[3], llen[3], "aes128-ctr") &&
         namelist_has((const char *)lists[4], llen[4], "hmac-sha2-256") &&
         namelist_has((const char *)lists[5], llen[5], "hmac-sha2-256") &&
         namelist_has((const char *)lists[6], llen[6], "none") &&
         namelist_has((const char *)lists[7], llen[7], "none");
    if (!ok) {
        ssh_send_disconnect(s, 3, "no matching algorithm");
        return -1;
    }
    /* If the client followed with a guessed first KEX packet, honour it. */
    if (r.pos < r.len) {
        uint8_t follows = r.p[r.pos];
        const uint8_t *first_kex;
        uint32_t first_len;

        first_kex = lists[0];
        first_len = 0;
        while (first_len < llen[0] && first_kex[first_len] != ',')
            first_len++;
        if (follows) {
            if (!((first_len == 19 &&
                   memcmp(first_kex, "curve25519-sha256", 19) == 0) ||
                  (first_len == 32 &&
                   memcmp(first_kex, "curve25519-sha256@libssh.org", 32) == 0)))
                first_kex_wrong = 1;
        }
    }

    /* Build and send our KEXINIT. */
    if (rw_random_bytes(cookie, 16) != 0)
        goto done;
    sb_u8(&our, 20);
    sb_put(&our, cookie, 16);
    sb_cstr(&our, "curve25519-sha256,curve25519-sha256@libssh.org");
    sb_cstr(&our, "ecdsa-sha2-nistp256");
    sb_cstr(&our, "aes128-ctr");
    sb_cstr(&our, "aes128-ctr");
    sb_cstr(&our, "hmac-sha2-256");
    sb_cstr(&our, "hmac-sha2-256");
    sb_cstr(&our, "none");
    sb_cstr(&our, "none");
    sb_cstr(&our, "");
    sb_cstr(&our, "");
    sb_u8(&our, 0);  /* first_kex_packet_follows */
    sb_u32(&our, 0); /* reserved */
    if (our.err || ssh_send_pkt(c, our.p, our.len) != 0)
        goto done;

    /* Receive SSH_MSG_KEX_ECDH_INIT (30). */
    for (;;) {
        uint8_t type;

        free(reply);
        reply = NULL;
        if (ssh_recv_pkt(c, &reply, &rlen) != 0)
            goto done;
        type = reply[0];
        if (type == 30) {
            if (first_kex_wrong) {
                first_kex_wrong = 0;
                continue;
            }
            break;
        }
        if (type == 2 || type == 3 || type == 4)
            continue;
        if (type == 1)
            goto done;
        /* Unexpected message during KEX. */
        goto done;
    }
    {
        srd kr = { reply, rlen, 1 };
        const uint8_t *qc;
        uint32_t qclen;

        if (sr_str(&kr, &qc, &qclen) != 0 || qclen != 32)
            goto done;
        memcpy(q_c, qc, 32);
    }

    /* X25519. */
    if (rw_random_bytes(eph_priv, 32) != 0 ||
        rw_x25519_base(q_s, eph_priv) != 0 ||
        rw_x25519(shared, eph_priv, q_c) != 0) {
        ssh_send_disconnect(s, 3, "key exchange failed");
        goto done;
    }
    {
        static const uint8_t zero[32];
        uint8_t diff = 0;
        size_t k;

        for (k = 0; k < 32; k++)
            diff |= (uint8_t)(shared[k] ^ zero[k]);
        if (diff == 0) {
            ssh_send_disconnect(s, 3, "invalid client key");
            goto done;
        }
    }

    /* Exchange hash H = SHA256(V_C, V_S, I_C, I_S, K_S, e, f, K). */
    hostkey_blob(&k_s);
    sb_mpint(&kmp, shared, 32);
    sb_cstr(&hbuf, s->client_version);
    sb_cstr(&hbuf, SSH_SERVER_VERSION);
    sb_str(&hbuf, client_init, clen);
    sb_str(&hbuf, our.p, our.len);
    sb_str(&hbuf, k_s.p, k_s.len);
    sb_str(&hbuf, q_c, 32);
    sb_str(&hbuf, q_s, 32);
    sb_put(&hbuf, kmp.p, kmp.len);
    if (hbuf.err)
        goto done;
    sha256_buf(hbuf.p, hbuf.len, H);

    /* Sign H with the host key. RFC 5656: ECDSA signs SHA-256(data), and data
     * here is the exchange hash H itself. */
    {
        uint8_t hdig[32];

        sha256_buf(H, 32, hdig);
        if (!rw_p256_ecdsa_sign_hash(g_host_priv, hdig, sig_der, &siglen) ||
            !rw_ecdsa_der_to_raw(sig_der, siglen, raw, raw + 32)) {
            ssh_send_disconnect(s, 3, "host key signature failed");
            goto done;
        }
    }
    /* Signature blob: string "ecdsa-sha2-nistp256", string (mpint r || mpint s). */
    {
        sbuf rs = { 0 };

        sb_mpint(&rs, raw, 32);
        sb_mpint(&rs, raw + 32, 32);
        sb_cstr(&sig, "ecdsa-sha2-nistp256");
        sb_str(&sig, rs.p, rs.len);
        free(rs.p);
    }

    /* SSH_MSG_KEX_ECDH_REPLY (31). */
    {
        sbuf rep = { 0 };

        sb_u8(&rep, 31);
        sb_str(&rep, k_s.p, k_s.len);
        sb_str(&rep, q_s, 32);
        sb_str(&rep, sig.p, sig.len);
        if (rep.err || ssh_send_pkt(c, rep.p, rep.len) != 0) {
            free(rep.p);
            goto done;
        }
        free(rep.p);
    }

    /* NEWKEYS. */
    if (ssh_send_simple(s, 21) != 0)
        goto done;
    if (!c->have_session_id) {
        memcpy(c->session_id, H, 32);
        c->have_session_id = 1;
    }
    ssh_derive(kmp.p, kmp.len, H, 'A', c->session_id, a_iv);
    ssh_derive(kmp.p, kmp.len, H, 'B', c->session_id, b_iv);
    ssh_derive(kmp.p, kmp.len, H, 'C', c->session_id, c_key);
    ssh_derive(kmp.p, kmp.len, H, 'D', c->session_id, d_key);
    ssh_derive(kmp.p, kmp.len, H, 'E', c->session_id, e_mac);
    ssh_derive(kmp.p, kmp.len, H, 'F', c->session_id, f_mac);
    ctr_init(&c->out_ctr, d_key, b_iv);
    memcpy(c->out_mkey, f_mac, 32);
    c->out_enc = 1;
    c->out_mac = 1;

    for (;;) {
        uint8_t type;

        free(reply);
        reply = NULL;
        if (ssh_recv_pkt(c, &reply, &rlen) != 0)
            goto done;
        type = reply[0];
        if (type == 21)
            break;
        if (type == 2 || type == 3 || type == 4)
            continue;
        goto done;
    }
    ctr_init(&c->in_ctr, c_key, a_iv);
    memcpy(c->in_mkey, e_mac, 32);
    c->in_enc = 1;
    c->in_mac = 1;

    /* EXT_INFO with server-sig-algs when the client advertised ext-info-c. */
    if (initial && namelist_has((const char *)lists[0], llen[0], "ext-info-c")) {
        sbuf ex = { 0 };

        sb_u8(&ex, 7);
        sb_u32(&ex, 1);
        sb_cstr(&ex, "server-sig-algs");
        sb_cstr(&ex, "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-256");
        if (!ex.err)
            (void)ssh_send_pkt(c, ex.p, ex.len);
        free(ex.p);
    }
    rc = 0;
done:
    free(our.p);
    free(reply);
    free(k_s.p);
    free(kmp.p);
    free(hbuf.p);
    free(sig.p);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Authentication                                                     */
/* ------------------------------------------------------------------ */

static int ssh_password_ok(const char *user, const char *pass)
{
    int ok = 0;

    if (pass == NULL || pass[0] == '\0')
        return 0;
    config_lock();
    {
        rw_user *u = config_find_user(user);

        if (u != NULL && !u->disabled)
            ok = config_check_password(user, pass);
    }
    config_unlock();
    return ok;
}

static int rsa_family(const char *t)
{
    return !strcmp(t, "ssh-rsa") || !strcmp(t, "rsa-sha2-256") ||
           !strcmp(t, "rsa-sha2-512");
}

/* Does the stored key list authorize this user + public key blob? */
static int ssh_authorized_key(const char *user, const uint8_t *blob,
                              size_t bloblen, char *entry_type,
                              size_t entry_type_n)
{
    int found = 0, i;

    if (bloblen == 0 || bloblen > 1024)
        return 0;
    /* Type of the blob (first string). */
    {
        srd r = { blob, bloblen, 0 };
        const uint8_t *td;
        uint32_t tn;

        if (sr_str(&r, &td, &tn) != 0 || tn == 0 || tn >= 32)
            return 0;
        config_lock();
        for (i = 0; i < g_cfg.ssh.nkeys && !found; i++) {
            rw_ssh_key *k = &g_cfg.ssh.keys[i];
            uint8_t kb[1024];
            int kn;

            if (k->disabled || strcmp(k->user, user) != 0)
                continue;
            if (strlen(k->type) == tn && memcmp(k->type, td, tn) == 0) {
                /* exact type match */
            } else if (rsa_family(k->type) && tn == 7 &&
                       memcmp(td, "ssh-rsa", 7) == 0) {
                /* rsa-sha2-* entries match an ssh-rsa blob */
            } else {
                continue;
            }
            kn = rw_b64_decode(k->key, strlen(k->key), kb, sizeof(kb));
            if (kn > 0 && (size_t)kn == bloblen &&
                memcmp(kb, blob, bloblen) == 0) {
                found = 1;
                if (entry_type != NULL && entry_type_n > 0)
                    rw_strlcpy(entry_type, k->type, entry_type_n);
            }
        }
        config_unlock();
    }
    return found;
}

static int ssh_verify_sig(const uint8_t *blob, size_t bloblen,
                          const uint8_t *sigblob, size_t sigbloblen,
                          const uint8_t *data, size_t datalen)
{
    srd kr = { blob, bloblen, 0 };
    const uint8_t *kd;
    uint32_t kn;
    int ret = 0;

    if (sr_str(&kr, &kd, &kn) != 0)
        return 0;
    if (kn == 11 && memcmp(kd, "ssh-ed25519", 11) == 0) {
        const uint8_t *pub, *sd;
        uint32_t publen, sdlen;
        srd sr = { sigblob, sigbloblen, 0 };
        uint8_t sig[64];
        const uint8_t *st;
        uint32_t stn;

        if (sr_str(&kr, &pub, &publen) != 0 || publen != 32)
            return 0;
        if (sr_str(&sr, &st, &stn) != 0 || stn != 11 ||
            memcmp(st, "ssh-ed25519", 11) != 0)
            return 0;
        if (sr_str(&sr, &sd, &sdlen) != 0 || sdlen != 64)
            return 0;
        memcpy(sig, sd, 64);
        return rw_ed25519_verify(pub, data, datalen, sig);
    }
    if (kn == 19 && memcmp(kd, "ecdsa-sha2-nistp256", 19) == 0) {
        const uint8_t *curve, *q, *sd;
        uint32_t clen, qlen, sdlen;
        srd sr = { sigblob, sigbloblen, 0 };
        const uint8_t *st;
        uint32_t stn;
        uint8_t hash[32], rr[32], ss[32];
        srd rr_rd;

        if (sr_str(&kr, &curve, &clen) != 0 || clen != 8 ||
            memcmp(curve, "nistp256", 8) != 0)
            return 0;
        if (sr_str(&kr, &q, &qlen) != 0 || qlen != 65 || q[0] != 0x04)
            return 0;
        if (sr_str(&sr, &st, &stn) != 0 || stn != 19 ||
            memcmp(st, "ecdsa-sha2-nistp256", 19) != 0)
            return 0;
        if (sr_str(&sr, &sd, &sdlen) != 0)
            return 0;
        rr_rd.p = sd;
        rr_rd.len = sdlen;
        rr_rd.pos = 0;
        if (sr_mpint32(&rr_rd, rr) != 0 || sr_mpint32(&rr_rd, ss) != 0)
            return 0;
        sha256_buf(data, datalen, hash);
        return rw_p256_ecdsa_verify_raw(q + 1, hash, rr, ss);
    }
    if (kn == 7 && memcmp(kd, "ssh-rsa", 7) == 0) {
        const uint8_t *e_be, *n_be, *sd;
        uint32_t elen, nlen, sdlen;
        srd sr = { sigblob, sigbloblen, 0 };
        const uint8_t *st;
        uint32_t stn;
        unsigned long e = 0;
        size_t i;

        if (sr_str(&kr, &e_be, &elen) != 0 || elen == 0 || elen > 8)
            return 0;
        for (i = 0; i < elen; i++)
            e = (e << 8) | e_be[i];
        if (e < 3)
            return 0;
        if (sr_str(&kr, &n_be, &nlen) != 0 || nlen < 256 || nlen > 512)
            return 0;
        while (nlen > 0 && n_be[0] == 0) {
            n_be++;
            nlen--;
        }
        if (sr_str(&sr, &st, &stn) != 0 || stn != 12 ||
            memcmp(st, "rsa-sha2-256", 12) != 0)
            return 0;
        if (sr_str(&sr, &sd, &sdlen) != 0 || sdlen != nlen)
            return 0;
        if (rw_rsa_verify_sha256(n_be, (int)nlen, e, data, datalen, sd, sdlen))
            ret = 1;
        return ret;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Shell and exec                                                     */
/* ------------------------------------------------------------------ */

static void ssh_run_exec(ssh_session *s, const char *cmd)
{
    int capfd = -1, saved = -1, rc, status = 1;
    char *out = NULL;
    int read_only = 0;

    config_lock();
    {
        rw_user *u = config_find_user(s->user);

        if (u == NULL || u->disabled || !strcmp(u->group, "read"))
            read_only = 1;
    }
    config_unlock();
    if (read_only) {
        const char *msg = "permission denied: read-only user\r\n";
        (void)ssh_chan_data(s, msg, strlen(msg), 1);
        s->exit_status = 1;
        (void)ssh_chan_finish(s);
        return;
    }

    cli_io_lock();
    capfd = (int)syscall(SYS_memfd_create, "rw-ssh-exec", 0);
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
            if (sz > (off_t)SSH_EXEC_MAX)
                sz = (off_t)SSH_EXEC_MAX;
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
    cli_io_unlock();
    status = rc == 0 ? 0 : 1;
    if (out != NULL && out[0] != '\0')
        (void)ssh_chan_data(s, out, strlen(out), 1);
    free(out);
    s->exit_status = status;
    (void)ssh_chan_finish(s);
}

/* Sends a CHANNEL_REQUEST reply (99 success / 100 failure). */
static int ssh_chan_reply(ssh_session *s, int success)
{
    uint8_t msg[5];

    msg[0] = success ? 99 : 100;
    msg[1] = (uint8_t)(s->client_chan >> 24);
    msg[2] = (uint8_t)(s->client_chan >> 16);
    msg[3] = (uint8_t)(s->client_chan >> 8);
    msg[4] = (uint8_t)s->client_chan;
    return ssh_send_pkt(&s->c, msg, 5);
}

static void ssh_run_shell(ssh_session *s)
{
    cli_term_t *term;
    char *out = NULL;
    size_t out_len = 0;
    int closed = 0;

    term = cli_term_create(s->user, 0, 1);
    if (term == NULL) {
        const char *msg = "cannot open terminal\r\n";
        (void)ssh_chan_data(s, msg, strlen(msg), 0);
        s->exit_status = 1;
        (void)ssh_chan_finish(s);
        return;
    }
    cli_io_lock();
    cli_term_open(term, &out, &out_len);
    closed = cli_term_is_closed(term);
    cli_io_unlock();
    if (out != NULL && out_len > 0)
        (void)ssh_chan_data(s, out, out_len, 0);
    free(out);
    out = NULL;

    while (!closed) {
        uint8_t *pkt = NULL;
        size_t plen = 0;
        uint8_t type;

        if (ssh_recv_pkt(&s->c, &pkt, &plen) != 0)
            break;
        type = pkt[0];
        if (type == 20) { /* KEXINIT (rekey while the shell is open) */
            int krc = ssh_kex(s, pkt, plen);

            free(pkt);
            if (krc != 0)
                break;
            continue;
        }
        if (type == 94) { /* CHANNEL_DATA */
            srd r = { pkt, plen, 1 };
            uint32_t recip, dlen;
            const uint8_t *d;
            char *in;
            int did_exec = 0;

            if (sr_u32(&r, &recip) != 0 || sr_str(&r, &d, &dlen) != 0) {
                free(pkt);
                break;
            }
            in = malloc(dlen + 1);
            if (in == NULL) {
                free(pkt);
                break;
            }
            memcpy(in, d, dlen);
            in[dlen] = '\0';
            out = NULL;
            out_len = 0;
            cli_io_lock();
            cli_term_feed(term, in, dlen, &out, &out_len, &did_exec);
            closed = cli_term_is_closed(term);
            cli_io_unlock();
            free(in);
            free(pkt);
            if (out != NULL && out_len > 0)
                (void)ssh_chan_data(s, out, out_len, 0);
            free(out);
            out = NULL;
        } else if (type == 96 || type == 97 || type == 1) {
            free(pkt);
            break;
        } else if (type == 98) { /* CHANNEL_REQUEST */
            srd r = { pkt, plen, 1 };
            uint32_t recip;
            const uint8_t *rt;
            uint32_t rtlen;
            uint8_t want;

            if (sr_u32(&r, &recip) == 0 && sr_str(&r, &rt, &rtlen) == 0 &&
                sr_u8(&r, &want) == 0 && want) {
                int ok = (rtlen == 13 &&
                          memcmp(rt, "window-change", 13) == 0);
                (void)ssh_chan_reply(s, ok);
            }
            free(pkt);
        } else if (type == 80) { /* GLOBAL_REQUEST */
            srd r = { pkt, plen, 1 };
            const uint8_t *rn;
            uint32_t rnlen;
            uint8_t want;

            if (sr_str(&r, &rn, &rnlen) == 0 && sr_u8(&r, &want) == 0 &&
                want)
                (void)ssh_send_simple(s, 82);
            free(pkt);
        } else {
            free(pkt);
        }
    }
    cli_term_destroy(term);
    if (s->chan_open) {
        s->exit_status = 0;
        (void)ssh_chan_finish(s);
    }
}

/* ------------------------------------------------------------------ */
/* Channel / service handling after key exchange                      */
/* ------------------------------------------------------------------ */

/* Handles channel-open for "session". Returns 0 if opened. */
static int ssh_handle_open(ssh_session *s, const uint8_t *pkt, size_t plen)
{
    srd r = { pkt, plen, 1 };
    const uint8_t *ctype;
    uint32_t clen, sender, window, maxpkt;
    sbuf b = { 0 };
    int rc;

    if (sr_str(&r, &ctype, &clen) != 0 || sr_u32(&r, &sender) != 0 ||
        sr_u32(&r, &window) != 0 || sr_u32(&r, &maxpkt) != 0)
        return -1;
    if (clen != 7 || memcmp(ctype, "session", 7) != 0) {
        sb_u8(&b, 92);
        sb_u32(&b, sender);
        sb_u32(&b, 3); /* SSH_OPEN_UNKNOWN_CHANNEL_TYPE */
        sb_cstr(&b, "only session channels are supported");
        sb_cstr(&b, "");
        if (!b.err)
            (void)ssh_send_pkt(&s->c, b.p, b.len);
        free(b.p);
        return -1;
    }
    s->client_chan = sender;
    s->chan_open = 1;
    s->exit_status = -1;
    sb_u8(&b, 91);
    sb_u32(&b, sender); /* recipient: client's channel id */
    sb_u32(&b, 0);      /* our channel id */
    sb_u32(&b, 2 * 1024 * 1024);
    sb_u32(&b, 32768);
    rc = b.err ? -1 : ssh_send_pkt(&s->c, b.p, b.len);
    free(b.p);
    return rc;
}

static void ssh_connection(ssh_session *s)
{
    uint8_t *pkt = NULL;
    size_t plen = 0;
    int auth_failures = 0;

    /* Version exchange. */
    if (write_all(s->c.fd, SSH_SERVER_VERSION "\r\n",
                  strlen(SSH_SERVER_VERSION) + 2) != 0)
        return;
    {
        char line[256];
        size_t len = 0;
        int lines = 0, got = 0;

        while (!got && lines < 50) {
            uint8_t ch;
            ssize_t r = recv(s->c.fd, &ch, 1, 0);

            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
                return;
            if (ch == '\n') {
                line[len] = '\0';
                if (len > 0 && line[len - 1] == '\r')
                    line[len - 1] = '\0';
                if (strncmp(line, "SSH-", 4) == 0) {
                    got = 1;
                    break;
                }
                len = 0;
                lines++;
            } else if (len + 1 < sizeof(line)) {
                line[len++] = (char)ch;
            } else {
                return;
            }
        }
        if (!got || line[0] == '\0')
            return;
        rw_strlcpy(s->client_version, line, sizeof(s->client_version));
    }

    for (;;) {
        uint8_t type;

        free(pkt);
        pkt = NULL;
        if (ssh_recv_pkt(&s->c, &pkt, &plen) != 0)
            break;
        type = pkt[0];
        if (type == 1) /* DISCONNECT */
            break;
        if (type == 2 || type == 4 || type == 7 || type == 93 || type == 95)
            continue;
        if (type == 3) /* UNIMPLEMENTED */
            continue;
        if (type == 20) { /* KEXINIT (initial or rekey) */
            if (!s->c.have_session_id && !s->authed && plen > 0) {
                /* initial key exchange */
            }
            if (ssh_kex(s, pkt, plen) != 0)
                break;
            continue;
        }
        if (type == 5) { /* SERVICE_REQUEST */
            srd r = { pkt, plen, 1 };
            const uint8_t *svc;
            uint32_t slen;

            if (sr_str(&r, &svc, &slen) == 0 && slen == 12 &&
                memcmp(svc, "ssh-userauth", 12) == 0) {
                sbuf b = { 0 };
                sb_u8(&b, 6);
                sb_cstr(&b, "ssh-userauth");
                if (b.err || ssh_send_pkt(&s->c, b.p, b.len) != 0) {
                    free(b.p);
                    break;
                }
                free(b.p);
            } else {
                uint8_t d = 3;
                (void)ssh_send_pkt(&s->c, &d, 1);
            }
            continue;
        }
        if (type == 50) { /* USERAUTH_REQUEST */
            srd r = { pkt, plen, 1 };
            const uint8_t *user, *svc, *method;
            uint32_t ulen, slen, mlen;
            char ustr[64], mstr[32];
            int ok = 0, m_ok = 0;

            if (s->authed)
                continue;
            if (sr_str(&r, &user, &ulen) != 0 || ulen == 0 ||
                ulen >= sizeof(ustr) ||
                sr_str(&r, &svc, &slen) != 0 || slen != 14 ||
                memcmp(svc, "ssh-connection", 14) != 0 ||
                sr_str(&r, &method, &mlen) != 0 || mlen >= sizeof(mstr)) {
                if (ssh_send_disconnect(s, 2, "malformed userauth") != 0)
                    break;
                break;
            }
            memcpy(ustr, user, ulen);
            ustr[ulen] = '\0';
            memcpy(mstr, method, mlen);
            mstr[mlen] = '\0';

            if (!strcmp(mstr, "none")) {
                m_ok = 0; /* nothing to check */
            } else if (!strcmp(mstr, "password")) {
                uint8_t change = 0;
                const uint8_t *pw;
                uint32_t pwlen;
                int allow = 0;

                config_lock();
                allow = g_cfg.ssh.password_auth;
                config_unlock();
                if (allow && sr_u8(&r, &change) == 0 && change == 0 &&
                    sr_str(&r, &pw, &pwlen) == 0 && pwlen < 128) {
                    char pws[128];

                    memcpy(pws, pw, pwlen);
                    pws[pwlen] = '\0';
                    ok = ssh_password_ok(ustr, pws);
                }
                m_ok = 1;
            } else if (!strcmp(mstr, "publickey")) {
                uint8_t has_sig = 0;
                const uint8_t *alg, *blob, *sigblob;
                uint32_t alglen, bloblen, siglen;
                int allow = 0;

                config_lock();
                allow = g_cfg.ssh.public_key_auth;
                config_unlock();
                if (allow && sr_u8(&r, &has_sig) == 0 &&
                    sr_str(&r, &alg, &alglen) == 0 && alglen < 32 &&
                    sr_str(&r, &blob, &bloblen) == 0) {
                    m_ok = 1;
                    if (ssh_authorized_key(ustr, blob, bloblen, NULL, 0)) {
                        if (!has_sig) {
                            /* Probe: answer PK_OK with the algorithm the
                             * client asked for. */
                            sbuf b = { 0 };
                            sb_u8(&b, 60);
                            sb_str(&b, alg, alglen);
                            sb_str(&b, blob, bloblen);
                            if (!b.err)
                                (void)ssh_send_pkt(&s->c, b.p, b.len);
                            free(b.p);
                            /* PK_OK is the complete reply to the probe. */
                            continue;
                        }
                        if (sr_str(&r, &sigblob, &siglen) == 0) {
                            sbuf sd = { 0 };

                            sb_str(&sd, s->c.session_id, 32);
                            sb_u8(&sd, 50);
                            sb_str(&sd, user, ulen);
                            sb_str(&sd, svc, slen);
                            sb_cstr(&sd, "publickey");
                            sb_u8(&sd, 1);
                            sb_str(&sd, alg, alglen);
                            sb_str(&sd, blob, bloblen);
                            if (sd.err)
                                ok = 0;
                            else
                                ok = ssh_verify_sig(blob, bloblen, sigblob,
                                                    siglen, sd.p, sd.len);
                            free(sd.p);
                        }
                    }
                }
                m_ok = 1;
            } else {
                m_ok = 0;
            }
            if (ok) {
                struct timeval zero = { 0, 0 };

                rw_strlcpy(s->user, ustr, sizeof(s->user));
                s->authed = 1;
                /* The handshake timeout no longer applies once authenticated. */
                setsockopt(s->c.fd, SOL_SOCKET, SO_RCVTIMEO, &zero,
                           sizeof(zero));
                if (ssh_send_simple(s, 52) != 0)
                    break;
                rw_log(0, "ssh", "user %s logged in from %s", s->user,
                       s->peer);
                continue;
            }
            if (m_ok) {
                auth_failures++;
                if (auth_failures > SSH_AUTH_MAX_TRIES) {
                    (void)ssh_send_disconnect(s, 2,
                                              "too many authentication failures");
                    rw_log(1, "ssh", "authentication failed for user %s from %s: too many attempts",
                           ustr, s->peer);
                    break;
                }
            }
            {
                sbuf b = { 0 };
                char methods[64] = "";
                int pa, pk;

                config_lock();
                pa = g_cfg.ssh.password_auth;
                pk = g_cfg.ssh.public_key_auth;
                config_unlock();
                if (pk)
                    rw_strlcpy(methods, "publickey", sizeof(methods));
                if (pa) {
                    if (methods[0] != '\0')
                        rw_strlcpy(methods + strlen(methods), ",password",
                                   sizeof(methods) - strlen(methods));
                    else
                        rw_strlcpy(methods, "password", sizeof(methods));
                }
                sb_u8(&b, 51);
                sb_cstr(&b, methods);
                sb_u8(&b, 0);
                if (b.err || ssh_send_pkt(&s->c, b.p, b.len) != 0) {
                    free(b.p);
                    break;
                }
                free(b.p);
            }
            continue;
        }
        if (!s->authed) {
            if (ssh_send_disconnect(s, 2, "authentication required") != 0)
                break;
            break;
        }
        if (type == 90) { /* CHANNEL_OPEN */
            if (ssh_handle_open(s, pkt, plen) != 0) {
                /* channel refused; keep the connection for another open */
            }
            continue;
        }
        if (type == 98) { /* CHANNEL_REQUEST */
            srd r = { pkt, plen, 1 };
            uint32_t recip;
            const uint8_t *rt;
            uint32_t rtlen;
            uint8_t want;

            if (sr_u32(&r, &recip) != 0 || sr_str(&r, &rt, &rtlen) != 0 ||
                sr_u8(&r, &want) != 0)
                continue;
            if (rtlen == 5 && memcmp(rt, "shell", 5) == 0) {
                if (want && ssh_chan_reply(s, 1) != 0)
                    break;
                ssh_run_shell(s);
                continue;
            }
            if (rtlen == 4 && memcmp(rt, "exec", 4) == 0) {
                const uint8_t *cmd;
                uint32_t clen;
                char cmdstr[2048];

                if (sr_str(&r, &cmd, &clen) != 0 || clen >= sizeof(cmdstr)) {
                    if (want)
                        (void)ssh_chan_reply(s, 0);
                    continue;
                }
                memcpy(cmdstr, cmd, clen);
                cmdstr[clen] = '\0';
                if (want && ssh_chan_reply(s, 1) != 0)
                    break;
                ssh_run_exec(s, cmdstr);
                continue;
            }
            if ((rtlen == 7 && memcmp(rt, "pty-req", 7) == 0) ||
                (rtlen == 3 && memcmp(rt, "env", 3) == 0) ||
                (rtlen == 13 && memcmp(rt, "window-change", 13) == 0)) {
                if (want && ssh_chan_reply(s, 1) != 0)
                    break;
                continue;
            }
            if (want && ssh_chan_reply(s, 0) != 0)
                break;
            continue;
        }
        if (type == 96) { /* CHANNEL_EOF */
            if (s->chan_open)
                (void)ssh_chan_finish(s);
            continue;
        }
        if (type == 97) { /* CHANNEL_CLOSE */
            s->chan_open = 0;
            {
                uint8_t cl[5];

                cl[0] = 97;
                cl[1] = (uint8_t)(s->client_chan >> 24);
                cl[2] = (uint8_t)(s->client_chan >> 16);
                cl[3] = (uint8_t)(s->client_chan >> 8);
                cl[4] = (uint8_t)s->client_chan;
                (void)ssh_send_pkt(&s->c, cl, 5);
            }
            continue;
        }
        if (type == 80) { /* GLOBAL_REQUEST */
            srd r = { pkt, plen, 1 };
            const uint8_t *rn;
            uint32_t rnlen;
            uint8_t want;

            if (sr_str(&r, &rn, &rnlen) == 0 && sr_u8(&r, &want) == 0 && want)
                (void)ssh_send_simple(s, 82);
            continue;
        }
        if (type == 93) /* WINDOW_ADJUST */
            continue;
        /* Unknown message: ignore (or send UNIMPLEMENTED with seq). */
        {
            sbuf b = { 0 };

            sb_u8(&b, 3);
            sb_u32(&b, s->c.seq_in - 1);
            if (!b.err)
                (void)ssh_send_pkt(&s->c, b.p, b.len);
            free(b.p);
        }
    }
    free(pkt);
}

/* ------------------------------------------------------------------ */
/* Per-connection thread                                              */
/* ------------------------------------------------------------------ */

static int g_ssh_active_conns;
static pthread_mutex_t g_ssh_conn_mu = PTHREAD_MUTEX_INITIALIZER;

static void *ssh_client_thread(void *arg)
{
    ssh_session *s = arg;
    struct timeval tv = { SSH_HANDSHAKE_TIMEOUT, 0 };
    struct sockaddr_storage addr;
    socklen_t alen = sizeof(addr);
    struct timeval zero = { 0, 0 };

    setsockopt(s->c.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s->c.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (getpeername(s->c.fd, (struct sockaddr *)&addr, &alen) == 0) {
        char ip[64] = "";

        if (addr.ss_family == AF_INET) {
            struct sockaddr_in *a4 = (struct sockaddr_in *)&addr;
            inet_ntop(AF_INET, &a4->sin_addr, ip, sizeof(ip));
            snprintf(s->peer, sizeof(s->peer), "%s", ip);
        } else if (addr.ss_family == AF_INET6) {
            struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&addr;
            inet_ntop(AF_INET6, &a6->sin6_addr, ip, sizeof(ip));
            snprintf(s->peer, sizeof(s->peer), "[%s]", ip);
        }
    }
    ssh_connection(s);
    setsockopt(s->c.fd, SOL_SOCKET, SO_RCVTIMEO, &zero, sizeof(zero));
    shutdown(s->c.fd, SHUT_RDWR);
    close(s->c.fd);
    free(s);
    pthread_mutex_lock(&g_ssh_conn_mu);
    g_ssh_active_conns--;
    pthread_mutex_unlock(&g_ssh_conn_mu);
    return NULL;
}

static void ssh_handle_conn(int lfd)
{
    int fd = accept(lfd, NULL, NULL);
    ssh_session *s;
    pthread_t th;

    if (fd < 0)
        return;
    pthread_mutex_lock(&g_ssh_conn_mu);
    if (g_ssh_active_conns >= SSH_MAX_CONNS) {
        pthread_mutex_unlock(&g_ssh_conn_mu);
        close(fd);
        return;
    }
    g_ssh_active_conns++;
    pthread_mutex_unlock(&g_ssh_conn_mu);
    s = calloc(1, sizeof(*s));
    if (s == NULL) {
        close(fd);
        goto dec;
    }
    s->c.fd = fd;
    s->exit_status = -1;
    if (pthread_create(&th, NULL, ssh_client_thread, s) == 0) {
        pthread_detach(th);
        return;
    }
    close(fd);
    free(s);
dec:
    pthread_mutex_lock(&g_ssh_conn_mu);
    g_ssh_active_conns--;
    pthread_mutex_unlock(&g_ssh_conn_mu);
}

static int ssh_listen(int port)
{
    struct sockaddr_in addr;
    int fd, one = 1;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void *ssh_thread(void *arg)
{
    int fd = -1, bound_port = 0, failed_port = 0;

    (void)arg;
    for (;;) {
        int want, port;

        config_lock();
        want = g_cfg.ssh.enabled;
        port = g_cfg.ssh.port;
        config_unlock();
        if (!want || port < 1 || port > 65535) {
            if (fd >= 0) {
                close(fd);
                fd = -1;
                bound_port = 0;
                config_lock();
                g_cfg.ssh.active = 0;
                config_unlock();
                rw_log(0, "ssh", "SSH server stopped");
            }
            failed_port = 0;
            usleep(250000);
            continue;
        }
        if (fd < 0 || port != bound_port) {
            if (fd >= 0) {
                close(fd);
                fd = -1;
                bound_port = 0;
                config_lock();
                g_cfg.ssh.active = 0;
                config_unlock();
            }
            if (ssh_hostkey_ensure() != 0) {
                rw_log(2, "ssh", "cannot load or generate the SSH host key");
                usleep(1000000);
                continue;
            }
            fd = ssh_listen(port);
            if (fd < 0) {
                if (failed_port != port) {
                    rw_log(2, "ssh", "cannot listen on TCP %d: %s", port,
                           strerror(errno));
                    failed_port = port;
                }
                usleep(1000000);
                continue;
            }
            failed_port = 0;
            bound_port = port;
            config_lock();
            g_cfg.ssh.active = 1;
            config_unlock();
            rw_log(0, "ssh", "SSH server listening on TCP %d", port);
        }
        {
            struct pollfd pfd;

            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            if (poll(&pfd, 1, 300) > 0 && (pfd.revents & POLLIN))
                ssh_handle_conn(fd);
        }
    }
    return NULL;
}

void ssh_start(void)
{
    pthread_t t;

    if (pthread_create(&t, NULL, ssh_thread, NULL) == 0)
        pthread_detach(t);
    else
        rw_log(2, "ssh", "cannot start SSH thread");
}
