#include "snmp.h"

#include "board.h"
#include "config.h"
#include "net.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SNMP_MAX_OID 16
#define SNMP_MAX_IFS 64
#define SNMP_MAX_VARBINDS 32

typedef struct {
    int len;
    unsigned int sub[SNMP_MAX_OID];
} snmp_oid;

typedef struct {
    const unsigned char *p;
    size_t len;
    size_t pos;
} reader;

typedef struct {
    unsigned char *p;
    size_t cap;
    size_t len;
    int err;
} writer;

/* ------------------------------------------------------------------ */
/* BER decoding                                                        */
/* ------------------------------------------------------------------ */

static int rd_tlv(reader *r, unsigned char *tag, const unsigned char **val,
                  size_t *vlen)
{
    size_t l = 0;
    int n;

    if (r->pos + 2 > r->len)
        return -1;
    *tag = r->p[r->pos++];
    {
        unsigned char b = r->p[r->pos++];
        if (b & 0x80) {
            n = b & 0x7f;
            if (n == 0 || n > 3 || r->pos + (size_t)n > r->len)
                return -1;
            while (n-- > 0)
                l = (l << 8) | r->p[r->pos++];
        } else {
            l = b;
        }
    }
    if (l > r->len - r->pos)
        return -1;
    *val = r->p + r->pos;
    *vlen = l;
    r->pos += l;
    return 0;
}

/* Returns 1 if the TLV is available, 0 at end of buffer, -1 on error. */
static int rd_opt(reader *r, unsigned char *tag, const unsigned char **val,
                  size_t *vlen)
{
    if (r->pos >= r->len)
        return 0;
    return rd_tlv(r, tag, val, vlen) == 0 ? 1 : -1;
}

static long rd_int(const unsigned char *v, size_t n)
{
    long out = 0;
    size_t i;

    if (n == 0 || n > 5)
        return 0;
    if (v[0] & 0x80)
        out = -1;
    for (i = 0; i < n; i++)
        out = (out << 8) | v[i];
    return out;
}

static int rd_oid(const unsigned char *v, size_t n, snmp_oid *out)
{
    size_t i = 0;
    unsigned long sub = 0;
    int first = 1;

    memset(out, 0, sizeof(*out));
    if (n == 0 || v[0] == 0x80)
        return -1;
    while (i < n) {
        int bits = 0;
        sub = 0;
        do {
            if (i >= n || bits > 28)
                return -1;
            sub = (sub << 7) | (unsigned long)(v[i] & 0x7f);
            bits += 7;
        } while (v[i++] & 0x80);
        if (first) {
            unsigned long a, b;
            if (sub < 40) {
                a = 0;
                b = sub;
            } else if (sub < 80) {
                a = 1;
                b = sub - 40;
            } else {
                a = 2;
                b = sub - 80;
            }
            if (out->len + 2 > SNMP_MAX_OID)
                return -1;
            out->sub[out->len++] = (unsigned int)a;
            out->sub[out->len++] = (unsigned int)b;
            first = 0;
        } else {
            if (out->len >= SNMP_MAX_OID)
                return -1;
            out->sub[out->len++] = (unsigned int)sub;
        }
    }
    return out->len >= 2 ? 0 : -1;
}

static int oid_cmp(const snmp_oid *a, const snmp_oid *b)
{
    int i, n = a->len < b->len ? a->len : b->len;

    for (i = 0; i < n; i++) {
        if (a->sub[i] != b->sub[i])
            return a->sub[i] < b->sub[i] ? -1 : 1;
    }
    if (a->len == b->len)
        return 0;
    return a->len < b->len ? -1 : 1;
}

/* ------------------------------------------------------------------ */
/* BER encoding                                                        */
/* ------------------------------------------------------------------ */

static void w_byte(writer *w, unsigned char b)
{
    if (w->err || w->len >= w->cap) {
        w->err = 1;
        return;
    }
    w->p[w->len++] = b;
}

static void w_mem(writer *w, const void *d, size_t n)
{
    if (w->err || n > w->cap - w->len) {
        w->err = 1;
        return;
    }
    memcpy(w->p + w->len, d, n);
    w->len += n;
}

static void w_len(writer *w, size_t n)
{
    if (n < 0x80) {
        w_byte(w, (unsigned char)n);
    } else if (n <= 0xff) {
        w_byte(w, 0x81);
        w_byte(w, (unsigned char)n);
    } else {
        w_byte(w, 0x82);
        w_byte(w, (unsigned char)(n >> 8));
        w_byte(w, (unsigned char)(n & 0xff));
    }
}

static void w_tlv(writer *w, unsigned char tag, const unsigned char *v, size_t n)
{
    w_byte(w, tag);
    w_len(w, n);
    if (n > 0)
        w_mem(w, v, n);
}

static void w_int(writer *w, long v)
{
    unsigned char b[8];
    int n = 0;

    if (v >= 0) {
        unsigned long u = (unsigned long)v;
        do {
            b[7 - n++] = (unsigned char)(u & 0xff);
            u >>= 8;
        } while (u > 0 && n < 8);
        if (b[8 - n] & 0x80)
            b[7 - n++] = 0;
    } else {
        long s = v;
        do {
            b[7 - n++] = (unsigned char)(s & 0xff);
            s >>= 8;
        } while (s < -1 && n < 8);
        if (!(b[8 - n] & 0x80))
            b[7 - n++] = 0xff;
    }
    w_tlv(w, 0x02, &b[8 - n], (size_t)n);
}

static void w_uint(writer *w, unsigned char tag, unsigned long v)
{
    unsigned char b[8];
    int n = 0;

    do {
        b[7 - n++] = (unsigned char)(v & 0xff);
        v >>= 8;
    } while (v > 0 && n < 8);
    if (b[8 - n] & 0x80)
        b[7 - n++] = 0;
    w_tlv(w, tag, &b[8 - n], (size_t)n);
}

static void w_oid(writer *w, const snmp_oid *o)
{
    unsigned char b[128];
    size_t n = 0;
    int i;

    if (o->len < 2) {
        w->err = 1;
        return;
    }
    {
        unsigned long first = (unsigned long)o->sub[0] * 40 + o->sub[1];
        unsigned char tmp[8];
        int tn = 0;
        do {
            tmp[tn++] = (unsigned char)(first & 0x7f);
            first >>= 7;
        } while (first > 0);
        while (tn-- > 0) {
            if (n < sizeof(b))
                b[n++] = tmp[tn] | (tn > 0 ? 0x80 : 0);
        }
    }
    for (i = 2; i < o->len; i++) {
        unsigned long sub = o->sub[i];
        unsigned char tmp[8];
        int tn = 0;
        do {
            tmp[tn++] = (unsigned char)(sub & 0x7f);
            sub >>= 7;
        } while (sub > 0);
        while (tn-- > 0) {
            if (n < sizeof(b))
                b[n++] = tmp[tn] | (tn > 0 ? 0x80 : 0);
        }
    }
    w_tlv(w, 0x06, b, n);
}

/* ------------------------------------------------------------------ */
/* MIB snapshot                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    char descr[128];
    char identity[64];
    char contact[128];
    char location[128];
    unsigned long uptime; /* hundredths of a second */
    int nifs;
    struct {
        char descr[64];
        int loopback;
        int present;
        int up;
        int admin;
        int mtu;
        unsigned long speed;
        int has_mac;
        unsigned char mac[6];
        unsigned long in_octets;
        unsigned long out_octets;
    } ifs[SNMP_MAX_IFS];
} snmp_mib;

#define SNMP_COLS 10
static const int snmp_cols[SNMP_COLS] = { 1, 2, 3, 4, 5, 6, 7, 8, 10, 16 };

static unsigned long snmp_uptime(void)
{
    static int init;
    static struct timespec start;

    if (!init) {
        if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
            start.tv_sec = time(NULL);
            start.tv_nsec = 0;
        }
        init = 1;
    }
    {
        struct timespec now;
        long long hundredths;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            now.tv_sec = time(NULL);
            now.tv_nsec = 0;
        }
        hundredths = (long long)(now.tv_sec - start.tv_sec) * 100 +
                     (now.tv_nsec - start.tv_nsec) / 10000000;
        if (hundredths < 0)
            hundredths = 0;
        return (unsigned long)(hundredths & 0xffffffffLL);
    }
}

static void mib_snapshot(snmp_mib *m)
{
    char names[SNMP_MAX_IFS][64];
    char osnames[SNMP_MAX_IFS][64];
    int n = 0, i;

    memset(m, 0, sizeof(*m));
    config_lock();
    snprintf(m->descr, sizeof(m->descr), "%s %s (%s)", RW_NAME, RW_VERSION,
             g_board.model[0] ? g_board.model : "router");
    rw_strlcpy(m->identity, g_cfg.identity, sizeof(m->identity));
    rw_strlcpy(m->contact, g_cfg.snmp.contact, sizeof(m->contact));
    rw_strlcpy(m->location, g_cfg.snmp.location, sizeof(m->location));
    for (i = 0; i < g_cfg.nifs && n < SNMP_MAX_IFS; i++) {
        if (g_cfg.ifs[i].type != RW_IF_ETHER && g_cfg.ifs[i].type != RW_IF_BRIDGE &&
            g_cfg.ifs[i].type != RW_IF_VLAN && g_cfg.ifs[i].type != RW_IF_LOOPBACK)
            continue;
        rw_strlcpy(names[n], g_cfg.ifs[i].name, sizeof(names[n]));
        rw_strlcpy(osnames[n], g_cfg.ifs[i].osname, sizeof(osnames[n]));
        m->ifs[n].admin = g_cfg.ifs[i].disabled ? 2 : 1;
        m->ifs[n].loopback = g_cfg.ifs[i].type == RW_IF_LOOPBACK;
        n++;
    }
    config_unlock();

    m->uptime = snmp_uptime();
    m->nifs = n;
    for (i = 0; i < n; i++) {
        rw_ifstat st;
        rw_strlcpy(m->ifs[i].descr, names[i], sizeof(m->ifs[i].descr));
        memset(&st, 0, sizeof(st));
        if (net_if_stat(osnames[i], &st) == 0) {
            int k;
            m->ifs[i].present = st.present;
            m->ifs[i].up = (st.up && !strcmp(st.operstate, "up")) || st.up;
            m->ifs[i].mtu = st.mtu;
            if (m->ifs[i].mtu <= 0)
                m->ifs[i].mtu = 1500;
            m->ifs[i].speed = st.speed > 0 ? (unsigned long)st.speed * 1000000UL
                                           : 10000000UL;
            if (strlen(st.mac) == 17) {
                for (k = 0; k < 6; k++) {
                    unsigned int b = 0;
                    sscanf(st.mac + k * 3, "%2x", &b);
                    m->ifs[i].mac[k] = (unsigned char)b;
                }
                m->ifs[i].has_mac = 1;
            }
            m->ifs[i].in_octets = (unsigned long)(st.rx_bytes & 0xffffffffULL);
            m->ifs[i].out_octets = (unsigned long)(st.tx_bytes & 0xffffffffULL);
        } else {
            m->ifs[i].present = 0;
            m->ifs[i].up = 0;
            m->ifs[i].mtu = 1500;
            m->ifs[i].speed = 0;
        }
    }
}

static void oid_system(snmp_oid *o, int last, int idx)
{
    static const unsigned int pfx[] = { 1, 3, 6, 1, 2, 1, 1 };

    memcpy(o->sub, pfx, sizeof(pfx));
    o->sub[7] = (unsigned int)last;
    o->sub[8] = (unsigned int)idx;
    o->len = 9;
}

static int mib_count(const snmp_mib *m)
{
    return 7 + m->nifs * SNMP_COLS;
}

/* Builds the k-th OID (0-based, lexicographic order). */
static int mib_oid(const snmp_mib *m, int k, snmp_oid *o)
{
    static const unsigned int pfx[] = { 1, 3, 6, 1, 2, 1, 2 };
    int t;

    memset(o, 0, sizeof(*o));
    if (k < 0 || k >= mib_count(m))
        return -1;
    if (k < 6) {
        /* 1.3.6.1.2.1.1.1.0, .1.2.0, .1.3.0, .1.4.0, .1.5.0, .1.6.0 */
        oid_system(o, 1, 0);
        o->sub[7] = (unsigned int)k + 1;
        return 0;
    }
    if (k == 6) {
        memcpy(o->sub, pfx, sizeof(pfx));
        o->sub[7] = 1;
        o->sub[8] = 0;
        o->len = 9;
        return 0;
    }
    t = k - 7;
    /* 1.3.6.1.2.1.2.2.1.<column>.<ifIndex> */
    memcpy(o->sub, pfx, sizeof(pfx));
    o->sub[7] = 2;
    o->sub[8] = 1;
    o->sub[9] = (unsigned int)snmp_cols[t / m->nifs];
    o->sub[10] = (unsigned int)(t % m->nifs) + 1;
    o->len = 11;
    return 0;
}

/* Writes the value for entry k. */
static void mib_value(writer *w, const snmp_mib *m, int k)
{
    if (k < 6) {
        switch (k) {
        case 0:
            w_tlv(w, 0x04, (const unsigned char *)m->descr, strlen(m->descr));
            break;
        case 1: {
            snmp_oid sysobj = { 6, { 1, 3, 6, 1, 4, 1 } };
            w_oid(w, &sysobj);
            break;
        }
        case 2:
            w_uint(w, 0x43, m->uptime);
            break;
        case 3:
            w_tlv(w, 0x04, (const unsigned char *)m->contact, strlen(m->contact));
            break;
        case 4:
            w_tlv(w, 0x04, (const unsigned char *)m->identity,
                  strlen(m->identity));
            break;
        default:
            w_tlv(w, 0x04, (const unsigned char *)m->location,
                  strlen(m->location));
            break;
        }
        return;
    }
    if (k == 6) {
        w_int(w, m->nifs);
        return;
    }
    {
        int t = k - 7;
        int col = snmp_cols[t / m->nifs];
        int i = t % m->nifs;

        switch (col) {
        case 1:
            w_int(w, i + 1);
            break;
        case 2:
            w_tlv(w, 0x04, (const unsigned char *)m->ifs[i].descr,
                  strlen(m->ifs[i].descr));
            break;
        case 3:
            w_int(w, m->ifs[i].loopback ? 24 : 6);
            break;
        case 4:
            w_int(w, m->ifs[i].mtu);
            break;
        case 5:
            w_uint(w, 0x42, m->ifs[i].speed);
            break;
        case 6:
            if (m->ifs[i].has_mac)
                w_tlv(w, 0x04, m->ifs[i].mac, 6);
            else
                w_tlv(w, 0x04, NULL, 0);
            break;
        case 7:
            w_int(w, m->ifs[i].admin);
            break;
        case 8:
            w_int(w, (m->ifs[i].present && m->ifs[i].up) ? 1 : 2);
            break;
        case 10:
            w_uint(w, 0x41, m->ifs[i].in_octets);
            break;
        default:
            w_uint(w, 0x41, m->ifs[i].out_octets);
            break;
        }
    }
}

static int mib_find(const snmp_mib *m, const snmp_oid *o)
{
    int k, n = mib_count(m);

    for (k = 0; k < n; k++) {
        snmp_oid cur;
        mib_oid(m, k, &cur);
        if (oid_cmp(&cur, o) == 0)
            return k;
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* Response varbind builder                                            */
/* ------------------------------------------------------------------ */

#define VB_MAX 768

typedef struct {
    unsigned char b[VB_MAX];
    size_t len; /* > VB_MAX marks overflow */
} vb_one;

static void vb_start(vb_one *one, const snmp_oid *o)
{
    writer w = { one->b, VB_MAX, 0, 0 };

    w_oid(&w, o);
    one->len = w.err ? VB_MAX + 1 : w.len;
}

static void vb_value(vb_one *one, const snmp_mib *m, int k)
{
    writer w;

    if (one->len > VB_MAX)
        return;
    w.p = one->b + one->len;
    w.cap = VB_MAX - one->len;
    w.len = 0;
    w.err = 0;
    mib_value(&w, m, k);
    one->len = w.err ? VB_MAX + 1 : one->len + w.len;
}

static void vb_null(vb_one *one, unsigned char tag)
{
    writer w;

    if (one->len > VB_MAX)
        return;
    w.p = one->b + one->len;
    w.cap = VB_MAX - one->len;
    w.len = 0;
    w.err = 0;
    w_tlv(&w, tag, NULL, 0);
    one->len = w.err ? VB_MAX + 1 : one->len + w.len;
}

static void vb_push(writer *list, const vb_one *one)
{
    if (one->len > VB_MAX) {
        list->err = 1;
        return;
    }
    w_tlv(list, 0x30, one->b, one->len);
}

/* ------------------------------------------------------------------ */
/* Request handling                                                    */
/* ------------------------------------------------------------------ */

int snmp_handle_packet(const unsigned char *req, size_t reqlen,
                       unsigned char *resp, size_t cap, size_t *resplen)
{
    reader top = { req, reqlen, 0 };
    unsigned char tag;
    const unsigned char *val;
    size_t vlen;
    reader msg, pdu, vbs;
    long version, reqid = 0, err_status = 0, err_index = 0;
    char community[64];
    const char *expected;
    int is_set, pdu_type;
    snmp_oid req_oids[SNMP_MAX_VARBINDS];
    int nreq = 0, i;
    snmp_mib *mib;
    unsigned char vb[3584];
    writer vbw = { vb, sizeof(vb), 0, 0 };
    unsigned char body[3800], pdubuf[3900], msg4[4000];
    writer bw = { body, sizeof(body), 0, 0 };
    writer pw = { pdubuf, sizeof(pdubuf), 0, 0 };
    writer mw = { msg4, sizeof(msg4), 0, 0 };
    writer out = { resp, cap, 0, 0 };

    if (rd_tlv(&top, &tag, &val, &vlen) != 0 || tag != 0x30)
        return 0;
    msg.p = val;
    msg.len = vlen;
    msg.pos = 0;

    if (rd_tlv(&msg, &tag, &val, &vlen) != 0 || tag != 0x02)
        return 0;
    version = rd_int(val, vlen);
    if (version != 1)
        return 0;
    if (rd_tlv(&msg, &tag, &val, &vlen) != 0 || tag != 0x04 || vlen >= sizeof(community))
        return 0;
    memcpy(community, val, vlen);
    community[vlen] = '\0';

    config_lock();
    expected = g_cfg.snmp.community;
    if (expected == NULL || strcmp(expected, community) != 0) {
        config_unlock();
        return 0;
    }
    config_unlock();

    if (rd_tlv(&msg, &tag, &val, &vlen) != 0)
        return 0;
    pdu_type = tag;
    if (pdu_type != 0xa0 && pdu_type != 0xa1 && pdu_type != 0xa3 &&
        pdu_type != 0xa5)
        return 0;
    pdu.p = val;
    pdu.len = vlen;
    pdu.pos = 0;
    if (rd_tlv(&pdu, &tag, &val, &vlen) != 0 || tag != 0x02)
        return 0;
    reqid = rd_int(val, vlen);
    if (rd_tlv(&pdu, &tag, &val, &vlen) != 0 || tag != 0x02)
        return 0;
    err_status = rd_int(val, vlen);
    if (rd_tlv(&pdu, &tag, &val, &vlen) != 0 || tag != 0x02)
        return 0;
    err_index = rd_int(val, vlen);
    if (rd_tlv(&pdu, &tag, &val, &vlen) != 0 || tag != 0x30)
        return 0;
    vbs.p = val;
    vbs.len = vlen;
    vbs.pos = 0;

    for (;;) {
        unsigned char vtag;
        const unsigned char *vbval;
        size_t vbvlen;
        reader one;
        int r = rd_opt(&vbs, &vtag, &vbval, &vbvlen);
        if (r <= 0)
            break;
        if (vtag != 0x30)
            return 0;
        one.p = vbval;
        one.len = vbvlen;
        one.pos = 0;
        if (rd_tlv(&one, &vtag, &vbval, &vbvlen) != 0 || vtag != 0x06)
            return 0;
        if (nreq >= SNMP_MAX_VARBINDS)
            break;
        if (rd_oid(vbval, vbvlen, &req_oids[nreq]) == 0)
            nreq++;
    }

    if (nreq == 0)
        return 0;

    is_set = pdu_type == 0xa3;

    mib = (snmp_mib *)malloc(sizeof(*mib));
    if (mib == NULL)
        return 0;
    mib_snapshot(mib);

    if (is_set) {
        /* Read-only agent: report notWritable for the first varbind. */
        err_status = 17;
        err_index = 1;
        for (i = 0; i < nreq; i++) {
            vb_one one;
            vb_start(&one, &req_oids[i]);
            vb_null(&one, 0x05);
            vb_push(&vbw, &one);
        }
    } else if (pdu_type == 0xa0) {
        for (i = 0; i < nreq; i++) {
            vb_one one;
            int k = mib_find(mib, &req_oids[i]);
            vb_start(&one, &req_oids[i]);
            if (k >= 0)
                vb_value(&one, mib, k);
            else
                vb_null(&one, 0x80); /* noSuchObject */
            vb_push(&vbw, &one);
        }
    } else if (pdu_type == 0xa1) {
        for (i = 0; i < nreq; i++) {
            vb_one one;
            int k, n = mib_count(mib), found = -1;
            for (k = 0; k < n; k++) {
                snmp_oid cur;
                mib_oid(mib, k, &cur);
                if (oid_cmp(&cur, &req_oids[i]) > 0) {
                    found = k;
                    break;
                }
            }
            if (found >= 0) {
                snmp_oid cur;
                mib_oid(mib, found, &cur);
                vb_start(&one, &cur);
                vb_value(&one, mib, found);
            } else {
                vb_start(&one, &req_oids[i]);
                vb_null(&one, 0x82); /* endOfMibView */
            }
            vb_push(&vbw, &one);
        }
    } else {
        /* GETBULK: non-repeaters then up to max-repetitions per repeater. */
        int nonrep = (int)err_status;
        int maxrep = (int)err_index;
        int r, j;
        if (nonrep < 0)
            nonrep = 0;
        if (nonrep > nreq)
            nonrep = nreq;
        if (maxrep < 0)
            maxrep = 0;
        if (maxrep > 64)
            maxrep = 64;
        for (i = 0; i < nonrep; i++) {
            vb_one one;
            int k, n = mib_count(mib), found = -1;
            for (k = 0; k < n; k++) {
                snmp_oid cur;
                mib_oid(mib, k, &cur);
                if (oid_cmp(&cur, &req_oids[i]) > 0) {
                    found = k;
                    break;
                }
            }
            if (found >= 0) {
                snmp_oid cur;
                mib_oid(mib, found, &cur);
                vb_start(&one, &cur);
                vb_value(&one, mib, found);
            } else {
                vb_start(&one, &req_oids[i]);
                vb_null(&one, 0x82);
            }
            vb_push(&vbw, &one);
        }
        for (i = nonrep; i < nreq; i++) {
            snmp_oid cur = req_oids[i];
            for (r = 0; r < maxrep; r++) {
                vb_one one;
                int k, n = mib_count(mib), found = -1;
                for (k = 0; k < n; k++) {
                    snmp_oid cand;
                    mib_oid(mib, k, &cand);
                    if (oid_cmp(&cand, &cur) > 0) {
                        found = k;
                        break;
                    }
                }
                if (found >= 0) {
                    mib_oid(mib, found, &cur);
                    vb_start(&one, &cur);
                    vb_value(&one, mib, found);
                    vb_push(&vbw, &one);
                } else {
                    int rep;
                    for (rep = r; rep < maxrep; rep++) {
                        vb_start(&one, &cur);
                        vb_null(&one, 0x82);
                        vb_push(&vbw, &one);
                    }
                    (void)j;
                    break;
                }
            }
        }
    }
    free(mib);

    if (vbw.err)
        return 0;

    w_int(&bw, reqid);
    w_int(&bw, err_status);
    w_int(&bw, err_index);
    w_tlv(&bw, 0x30, vb, vbw.len);
    if (bw.err)
        return 0;
    w_tlv(&pw, 0xa2, body, bw.len);
    if (pw.err)
        return 0;
    w_int(&mw, 1);
    w_tlv(&mw, 0x04, (const unsigned char *)community, strlen(community));
    w_mem(&mw, pdubuf, pw.len);
    if (mw.err)
        return 0;
    w_tlv(&out, 0x30, msg4, mw.len);
    if (out.err)
        return 0;

    *resplen = out.len;
    return 1;
}
