#define _GNU_SOURCE
#include "cli_internal.h"
#include "cli.h"
#include "board.h"
#include "license.h"
#include "net.h"
#include "services.h"
#include "tls.h"
#include "update.h"
#include "util.h"
#include "wg.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/reboot.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static void print_web(void);
static void print_web_cert(void);
static void print_ssh(void);
static void print_ssh_keys(void);
static int regen_web_cert(Args *a);
static int add_ssh_key(Args *a);

static int is_valid_name(const char *s, size_t maxlen)
{
    size_t i;

    if (s == NULL || s[0] == '\0' || strlen(s) > maxlen)
        return 0;
    for (i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isalnum(c) && c != '_' && c != '-' && c != '.')
            return 0;
    }
    return 1;
}

static int is_ipv4(const char *s)
{
    struct in_addr a;

    return s != NULL && inet_pton(AF_INET, s, &a) == 1;
}

static int is_valid_host(const char *s)
{
    size_t i, len;

    if (s == NULL)
        return 0;
    len = strlen(s);
    if (len == 0 || len >= 64)
        return 0;
    if (is_ipv4(s))
        return 1;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isalnum(c) && c != '-' && c != '.')
            return 0;
    }
    if (s[0] == '.' || s[0] == '-' || s[len - 1] == '.' || s[len - 1] == '-')
        return 0;
    return strstr(s, "..") == NULL;
}

static int is_cidr(const char *s)
{
    char tmp[64];
    char *slash;
    struct in_addr a;
    long p;

    if (s == NULL || strlen(s) >= sizeof(tmp))
        return 0;
    rw_strlcpy(tmp, s, sizeof(tmp));
    slash = strchr(tmp, '/');
    if (slash != NULL) {
        *slash = '\0';
        p = strtol(slash + 1, NULL, 10);
        if (p < 0 || p > 32)
            return 0;
    }
    return inet_pton(AF_INET, tmp, &a) == 1;
}

static int network_of(const char *cidr, char *out, size_t n)
{
    char tmp[64];
    char *slash;
    struct in_addr a;
    uint32_t host, mask, net;
    int prefix = 32;
    char ip[32];

    if (cidr == NULL || strlen(cidr) >= sizeof(tmp))
        return -1;
    rw_strlcpy(tmp, cidr, sizeof(tmp));
    slash = strchr(tmp, '/');
    if (slash != NULL) {
        *slash = '\0';
        prefix = atoi(slash + 1);
        if (prefix < 0 || prefix > 32)
            return -1;
    }
    if (inet_pton(AF_INET, tmp, &a) != 1)
        return -1;
    host = ntohl(a.s_addr);
    mask = prefix == 0 ? 0 : (0xffffffffu << (32 - prefix));
    net = htonl(host & mask);
    a.s_addr = net;
    if (inet_ntop(AF_INET, &a, ip, sizeof(ip)) == NULL)
        return -1;
    snprintf(out, n, "%s/%d", ip, prefix);
    return 0;
}

static int is_ipv6_cidr(const char *s)
{
    char tmp[128];
    char *slash, *end;
    struct in6_addr a;
    long p = 128;

    if (s == NULL || s[0] == '\0' || strlen(s) >= sizeof(tmp))
        return 0;
    rw_strlcpy(tmp, s, sizeof(tmp));
    slash = strchr(tmp, '/');
    if (slash != NULL) {
        *slash = '\0';
        if (slash[1] == '\0')
            return 0;
        p = strtol(slash + 1, &end, 10);
        if (*end != '\0' || p < 0 || p > 128)
            return 0;
    }
    return inet_pton(AF_INET6, tmp, &a) == 1;
}

static int is_ipv6_addr(const char *s)
{
    struct in6_addr a;

    return s != NULL && s[0] != '\0' && strchr(s, '/') == NULL &&
           inet_pton(AF_INET6, s, &a) == 1;
}

static int valid_domain_name(const char *s)
{
    size_t len, lab = 0;
    size_t i;

    if (s == NULL || s[0] == '\0')
        return 0;
    len = strlen(s);
    if (len > 253 || s[0] == '.' || s[len - 1] == '.')
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '.') {
            if (lab == 0 || lab > 63)
                return 0;
            lab = 0;
        } else if (isalnum(c) || c == '-' || c == '_') {
            lab++;
        } else {
            return 0;
        }
    }
    return lab > 0 && lab <= 63;
}

static int bool_value(Args *a, const char *key, int def, int *ok)
{
    const char *v = arg_get(a, key);
    int b;

    *ok = 1;
    if (v == NULL)
        return def;
    if (rw_parse_bool(v, &b) != 0) {
        cli_fail("bad value for argument %s: %s", key, v);
        *ok = 0;
        return def;
    }
    return b;
}

static int int_value(Args *a, const char *key, int def, int min, int max, int *ok)
{
    const char *v = arg_get(a, key);
    char *end = NULL;
    long n;

    *ok = 1;
    if (v == NULL)
        return def;
    errno = 0;
    n = strtol(v, &end, 10);
    if (errno != 0 || end == v || *end != '\0' || n < min || n > max) {
        cli_fail("bad value for argument %s: %s", key, v);
        *ok = 0;
        return def;
    }
    return (int)n;
}

static const char *if_type_label(rw_if_type t)
{
    return config_if_type_name(t);
}

static int iface_is_bridge_port(const char *name)
{
    int i;

    for (i = 0; i < g_cfg.nbports; i++) {
        if (!strcmp(g_cfg.bports[i].iface, name))
            return 1;
    }
    return 0;
}

static void fmt_speed(int mbps, char *out, size_t n)
{
    if (mbps >= 1000)
        snprintf(out, n, "%dGbps", mbps / 1000);
    else if (mbps > 0)
        snprintf(out, n, "%dMbps", mbps);
    else
        rw_strlcpy(out, "-", n);
}

static int g_print_detail = 0;
static int g_print_where = 0;
static int g_where_substr = 0;
static char g_where_key[64];
static char g_where_val[128];

static int detail_match(const char *detail)
{
    const char *p = detail;
    const char *found = NULL;
    size_t klen = strlen(g_where_key);

    if (!g_print_where)
        return 1;
    if (klen == 0)
        return 1;
    while ((p = strstr(p, g_where_key)) != NULL) {
        int boundary = (p == detail) || (p[-1] == ' ');
        char next = p[klen];
        if (boundary && (next == '=' || next == '~')) {
            found = p + klen + 1;
            break;
        }
        p += klen;
    }
    if (found == NULL)
        return 0;
    if (*found == '"') {
        const char *end = strchr(found + 1, '"');
        size_t n;
        if (end == NULL)
            return 0;
        n = (size_t)(end - (found + 1));
        if (g_where_substr) {
            char tmp[256];
            if (n >= sizeof(tmp))
                n = sizeof(tmp) - 1;
            memcpy(tmp, found + 1, n);
            tmp[n] = '\0';
            return strstr(tmp, g_where_val) != NULL;
        }
        return n == strlen(g_where_val) &&
               strncasecmp(found + 1, g_where_val, n) == 0;
    } else {
        char tmp[128];
        size_t n = 0;
        while (found[n] && found[n] != ' ' && n < sizeof(tmp) - 1) {
            tmp[n] = found[n];
            n++;
        }
        tmp[n] = '\0';
        if (g_where_substr)
            return strstr(tmp, g_where_val) != NULL;
        return strcasecmp(tmp, g_where_val) == 0;
    }
}

static void parse_print_args(Args *a)
{
    int i;
    int saw_where = 0;

    g_print_detail = 0;
    g_print_where = 0;
    g_where_substr = 0;
    g_where_key[0] = '\0';
    g_where_val[0] = '\0';
    for (i = 0; i < a->npos; i++) {
        if (!strcmp(a->pos[i], "detail"))
            g_print_detail = 1;
        else if (!strcmp(a->pos[i], "brief"))
            g_print_detail = 0;
        else if (!strcmp(a->pos[i], "where"))
            saw_where = 1;
    }
    if (a->nkv > 0) {
        const char *key = a->kv[0].key;
        if (key[0])
            rw_strlcpy(g_where_key, key, sizeof(g_where_key));
        rw_strlcpy(g_where_val, a->kv[0].val, sizeof(g_where_val));
        g_print_where = 1;
    } else if (saw_where) {
        for (i = 0; i < a->npos; i++) {
            char *eq = strchr(a->pos[i], '=');
            char *tilde = strchr(a->pos[i], '~');
            if (eq == NULL && tilde == NULL)
                continue;
            {
                char *sep = eq != NULL ? eq : tilde;
                size_t n = (size_t)(sep - a->pos[i]);
                if (n >= sizeof(g_where_key))
                    n = sizeof(g_where_key) - 1;
                memcpy(g_where_key, a->pos[i], n);
                g_where_key[n] = '\0';
                if (tilde != NULL) {
                    g_where_substr = 1;
                    rw_strlcpy(g_where_val, tilde + 1, sizeof(g_where_val));
                } else {
                    rw_strlcpy(g_where_val, eq + 1, sizeof(g_where_val));
                }
                g_print_where = 1;
                break;
            }
        }
    }
    for (i = 0; g_where_key[i]; i++)
        g_where_key[i] = (char)tolower((unsigned char)g_where_key[i]);
}

static void print_iface_table(int only_type)
{
    int i;
    int any = 0;

    printf("Flags: X - disabled, R - running, S - slave, I - invalid\n");
    if (!g_print_detail) {
        printf("Columns: NAME, TYPE, ACTUAL-MTU, MAC-ADDRESS\n");
        printf("%-8s %-12s %-9s %-10s %s\n", "#", "NAME", "TYPE",
               "ACTUAL-MTU", "MAC-ADDRESS");
    }
    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        rw_ifstat st;
        char flags[4] = "   ";
        int present;
        int mtu;

        if (only_type >= 0 && (int)ifp->type != only_type)
            continue;
        any = 1;
        memset(&st, 0, sizeof(st));
        present = (net_if_stat(ifp->osname, &st) == 0);
        if (ifp->disabled)
            flags[0] = 'X';
        else if (present && st.up && strcmp(st.operstate, "down") != 0)
            flags[1] = 'R';
        if (iface_is_bridge_port(ifp->name) && ifp->type != RW_IF_BRIDGE)
            flags[2] = 'S';
        if (!present)
            flags[0] = flags[0] == 'X' ? 'X' : 'I';
        mtu = st.mtu > 0 ? st.mtu : (ifp->mtu > 0 ? ifp->mtu : 1500);
        {
            char det[512];
            snprintf(det, sizeof(det),
                     "name=\"%s\" default-name=\"%s\" type=\"%s\" actual-mtu=%d mac-address=\"%s\" running=%s disabled=%s",
                     ifp->name, ifp->default_name, if_type_label(ifp->type), mtu,
                     present ? st.mac : "",
                     (present && st.up && strcmp(st.operstate, "down") != 0 && !ifp->disabled) ? "yes" : "no",
                     ifp->disabled ? "yes" : "no");
            if (!detail_match(det))
                continue;
            if (g_print_detail) {
                printf("%-3d %-3s %s\n", i, flags, det);
                continue;
            }
        }
        printf("%-3d %-3s %-12s %-9s %-10d %s\n", i, flags, ifp->name,
               if_type_label(ifp->type), mtu,
               present ? st.mac : "");
        (void)any;
    }
}

static void print_ethernet_table(void)
{
    int i;

    printf("Flags: X - disabled, R - running\n");
    if (!g_print_detail) {
        printf("Columns: NAME, MTU, MAC-ADDRESS, SPEED, FULL-DUPLEX\n");
        printf("%-8s %-12s %-6s %-19s %-8s %s\n", "#", "NAME", "MTU",
               "MAC-ADDRESS", "SPEED", "FULL-DUPLEX");
    }
    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        rw_ifstat st;
        char speed[24];
        char flags[4] = "   ";
        char det[512];
        int present;
        if (ifp->type != RW_IF_ETHER)
            continue;
        memset(&st, 0, sizeof(st));
        present = (net_if_stat(ifp->osname, &st) == 0);
        if (!present) {
            int pmtu = ifp->mtu > 0 ? ifp->mtu : 1500;
            snprintf(det, sizeof(det),
                     "name=\"%s\" mtu=%d mac-address=\"\" speed=\"-\" full-duplex=no disabled=%s",
                     ifp->name, pmtu, ifp->disabled ? "yes" : "no");
            if (!detail_match(det))
                continue;
            if (g_print_detail)
                printf("%-3d I   %s\n", i, det);
            else
                printf("%-3d I   %-12s %-6d %-19s %-8s %s\n", i, ifp->name,
                       pmtu, "", "-", "-");
            continue;
        }
        if (ifp->disabled)
            flags[0] = 'X';
        else if (st.up && strcmp(st.operstate, "down") != 0)
            flags[1] = 'R';
        fmt_speed(st.speed, speed, sizeof(speed));
        snprintf(det, sizeof(det),
                 "name=\"%s\" mtu=%d mac-address=\"%s\" speed=\"%s\" full-duplex=%s disabled=%s",
                 ifp->name, st.mtu, st.mac, speed, st.duplex ? "yes" : "no",
                 ifp->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail)
            printf("%-3d %-3s %s\n", i, flags, det);
        else
            printf("%-3d %-3s %-12s %-6d %-19s %-8s %s\n", i, flags, ifp->name,
                   st.mtu, st.mac, speed, st.duplex ? "yes" : "no");
    }
}

static void print_bridge_table(void)
{
    int i;

    printf("Flags: X - disabled, R - running\n");
    printf("Columns: NAME, MTU, MAC-ADDRESS\n");
    printf("%-8s %-12s %-6s %s\n", "#", "NAME", "MTU", "MAC-ADDRESS");
    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        rw_ifstat st;
        char flags[4] = "   ";
        if (ifp->type != RW_IF_BRIDGE)
            continue;
        memset(&st, 0, sizeof(st));
        if (net_if_stat(ifp->osname, &st) == 0) {
            if (ifp->disabled)
                flags[0] = 'X';
            else if (st.up)
                flags[1] = 'R';
            printf("%-3d %-3s %-12s %-6d %s\n", i, flags, ifp->name,
                   st.mtu, st.mac);
        } else {
            printf("%-3d I   %-12s %-6d %s\n", i, ifp->name,
                   ifp->mtu > 0 ? ifp->mtu : 1500, "");
        }
    }
}

static void print_bport_table(void)
{
    int i;

    printf("Flags: X - disabled, I - invalid\n");
    printf("Columns: INTERFACE, BRIDGE, HW, PVID\n");
    printf("%-8s %-12s %-12s %-5s %s\n", "#", "INTERFACE", "BRIDGE",
           "HW", "PVID");
    for (i = 0; i < g_cfg.nbports; i++) {
        rw_bport *p = &g_cfg.bports[i];
        char flags[4] = "   ";
        int ok = config_find_if(p->bridge) != NULL &&
                 config_find_if(p->iface) != NULL;
        if (p->disabled)
            flags[0] = 'X';
        if (!ok)
            flags[1] = 'I';
        printf("%-3d %-3s %-12s %-12s %-5s %d\n", i, flags, p->iface,
               p->bridge, "no", 1);
    }
}

static void print_vlan_table(void)
{
    int i;

    printf("Flags: X - disabled, R - running\n");
    printf("Columns: NAME, MTU, MAC-ADDRESS, VLAN-ID, INTERFACE\n");
    printf("%-8s %-12s %-6s %-19s %-7s %s\n", "#", "NAME", "MTU",
           "MAC-ADDRESS", "VLAN-ID", "INTERFACE");
    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        rw_ifstat st;
        char flags[4] = "   ";
        if (ifp->type != RW_IF_VLAN)
            continue;
        memset(&st, 0, sizeof(st));
        if (net_if_stat(ifp->osname, &st) == 0) {
            if (ifp->disabled)
                flags[0] = 'X';
            else if (st.up)
                flags[1] = 'R';
            printf("%-3d %-3s %-12s %-6d %-19s %-7d %s\n", i, flags,
                   ifp->name, st.mtu, st.mac, ifp->vlan_id, ifp->parent);
        } else {
            printf("%-3d I   %-12s %-6d %-19s %-7d %s\n", i, ifp->name,
                   ifp->mtu > 0 ? ifp->mtu : 1500, "", ifp->vlan_id,
                   ifp->parent);
        }
    }
}

static void fmt_ago(uint64_t then, char *out, size_t n)
{
    uint64_t now = (uint64_t)time(NULL);
    uint64_t d;

    if (then == 0 || then > now) {
        rw_strlcpy(out, "never", n);
        return;
    }
    d = now - then;
    if (d < 60)
        snprintf(out, n, "%llus ago", (unsigned long long)d);
    else if (d < 3600)
        snprintf(out, n, "%llum%llus ago", (unsigned long long)(d / 60),
                 (unsigned long long)(d % 60));
    else
        snprintf(out, n, "%lluh%llum ago", (unsigned long long)(d / 3600),
                 (unsigned long long)((d % 3600) / 60));
}

static void print_wireguard_table(void)
{
    int i;

    if (!g_print_detail) {
        printf("Flags: X - disabled, I - invalid, R - running\n");
        printf("Columns: NAME, LISTEN-PORT, MTU, PUBLIC-KEY\n");
        printf("%-8s %-12s %-11s %-5s %s\n", "#", "NAME", "LISTEN-PORT",
               "MTU", "PUBLIC-KEY");
    }
    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        char flags[4] = "   ";
        char pub[64] = "";

        if (ifp->type != RW_IF_WIREGUARD)
            continue;
        if (ifp->disabled)
            flags[0] = 'X';
        if (!wg_key_valid(ifp->private_key))
            flags[1] = 'I';
        if (ifp->wg_active)
            flags[2] = 'R';
        if (pub[0] == '\0' &&
            (ifp->wg_public[0] != '\0' ||
             wg_key_derive_public(ifp->private_key, pub) == 0)) {
            if (ifp->wg_public[0] != '\0')
                rw_strlcpy(pub, ifp->wg_public, sizeof(pub));
        }
        {
            char det[768];
            snprintf(det, sizeof(det),
                     "name=\"%s\" listen-port=%d private-key=\"%s\" "
                     "public-key=\"%s\" mtu=%d disabled=%s running=%s",
                     ifp->name,
                     ifp->listen_port > 0 ? ifp->listen_port
                                          : RW_WG_LISTEN_PORT,
                     ifp->private_key, pub,
                     ifp->mtu > 0 ? ifp->mtu : RW_WG_MTU,
                     ifp->disabled ? "yes" : "no",
                     ifp->wg_active ? "yes" : "no");
            if (!detail_match(det))
                continue;
            if (g_print_detail) {
                printf("%-3d %-3s %s", i, flags, det);
                if (ifp->comment[0] != '\0')
                    printf(" comment=\"%s\"", ifp->comment);
                printf("\n");
                continue;
            }
        }
        printf("%-3d %-3s %-12s %-11d %-5d %s\n", i, flags, ifp->name,
               ifp->listen_port > 0 ? ifp->listen_port : RW_WG_LISTEN_PORT,
               ifp->mtu > 0 ? ifp->mtu : RW_WG_MTU, pub);
    }
}

static void print_wireguard_peer_table(void)
{
    int i;

    if (!g_print_detail) {
        printf("Flags: X - disabled\n");
        printf("Columns: INTERFACE, PUBLIC-KEY, ALLOWED-ADDRESS, ENDPOINT, "
               "LAST-HANDSHAKE, RX, TX\n");
        printf("%-8s %-10s %-44s %-20s %-36s %-14s %-10s %s\n", "#",
               "INTERFACE", "PUBLIC-KEY", "ALLOWED-ADDRESS", "ENDPOINT",
               "LAST-HANDSHAKE", "RX", "TX");
    }
    for (i = 0; i < g_cfg.nwg_peers; i++) {
        rw_wg_peer *p = &g_cfg.wg_peers[i];
        char flags[4] = "   ";
        char ago[32];
        char ep[80] = "";

        if (p->disabled)
            flags[0] = 'X';
        if (p->current_endpoint[0] != '\0')
            rw_strlcpy(ep, p->current_endpoint, sizeof(ep));
        else if (p->endpoint_address[0] != '\0')
            snprintf(ep, sizeof(ep), "%s:%d", p->endpoint_address,
                     p->endpoint_port);
        fmt_ago(p->last_handshake, ago, sizeof(ago));
        {
            char det[1024];
            snprintf(det, sizeof(det),
                     "interface=\"%s\" public-key=\"%s\" "
                     "preshared-key=\"%s\" allowed-address=\"%s\" "
                     "endpoint-address=\"%s\" endpoint-port=%d "
                     "persistent-keepalive=%ds disabled=%s "
                     "last-handshake=\"%s\" rx=%llu tx=%llu",
                     p->interface, p->public_key,
                     p->preshared_key[0] ? p->preshared_key : "",
                     p->allowed_address,
                     p->endpoint_address[0] ? p->endpoint_address
                                            : (p->current_endpoint[0] ? ep : ""),
                     p->endpoint_port,
                     p->persistent_keepalive,
                     p->disabled ? "yes" : "no", ago,
                     (unsigned long long)p->rx_bytes,
                     (unsigned long long)p->tx_bytes);
            if (!detail_match(det))
                continue;
            if (g_print_detail) {
                printf("%-3d %-3s %s", i, flags, det);
                if (p->comment[0] != '\0')
                    printf(" comment=\"%s\"", p->comment);
                printf("\n");
                continue;
            }
        }
        printf("%-3d %-3s %-10s %-44s %-20s %-36s %-14s %-10llu %llu\n", i,
               flags, p->interface, p->public_key, p->allowed_address, ep, ago,
               (unsigned long long)p->rx_bytes,
               (unsigned long long)p->tx_bytes);
    }
}

static int wg_parse_keepalive(const char *s, int *out)
{
    int sec;

    *out = 0;
    if (s == NULL || s[0] == '\0')
        return 0;
    if (!strcmp(s, "off") || !strcmp(s, "no") || !strcmp(s, "none")) {
        *out = 0;
        return 0;
    }
    if (rw_parse_duration(s, &sec) != 0)
        return -1;
    if (sec < 0 || sec > 65535)
        return -1;
    *out = sec;
    return 0;
}

static int wg_peer_validate_common(Args *a, rw_wg_peer *tmp, int have_ep_addr,
                                   int have_ep_port)
{
    const char *allowed = arg_get(a, "allowed-address");
    const char *ep_addr = arg_get(a, "endpoint-address");
    const char *ep_port = arg_get(a, "endpoint-port");
    const char *ka = arg_get(a, "persistent-keepalive");
    const char *comment = arg_get(a, "comment");

    if (allowed != NULL) {
        if (!wg_allowed_valid(allowed)) {
            cli_fail("bad allowed-address: %s", allowed);
            return -1;
        }
        rw_strlcpy(tmp->allowed_address, allowed,
                   sizeof(tmp->allowed_address));
    }
    if (have_ep_addr || have_ep_port) {
        const char *addr = ep_addr ? ep_addr : "";
        int port = tmp->endpoint_port;
        int ok;

        if (ep_port != NULL) {
            port = int_value(a, "endpoint-port", 0, 0, 65535, &ok);
            if (!ok)
                return -1;
        }
        if (addr[0] != '\0') {
            if (!wg_endpoint_valid(addr, port)) {
                cli_fail("endpoint-address and endpoint-port must be a valid "
                         "IP address and port (1-65535)");
                return -1;
            }
        } else if (port != 0) {
            cli_fail("endpoint-port requires endpoint-address");
            return -1;
        }
        rw_strlcpy(tmp->endpoint_address, addr, sizeof(tmp->endpoint_address));
        tmp->endpoint_port = addr[0] != '\0' ? port : 0;
    }
    if (ka != NULL) {
        int sec;
        if (wg_parse_keepalive(ka, &sec) != 0) {
            cli_fail("bad persistent-keepalive: %s", ka);
            return -1;
        }
        tmp->persistent_keepalive = sec;
    }
    if (comment != NULL)
        rw_strlcpy(tmp->comment, comment, sizeof(tmp->comment));
    return 0;
}

static int add_wireguard(Args *a)
{
    const char *name = arg_get(a, "name");
    const char *pk = arg_get(a, "private-key");
    const char *comment = arg_get(a, "comment");
    char gen[64];
    rw_iface *ifp;
    int ok, disabled, port, mtu;

    if (name == NULL || !is_valid_name(name, 15)) {
        cli_fail("name is required and must have 1-15 characters");
        return -1;
    }
    if (config_find_if(name) != NULL) {
        cli_fail("interface %s already exists", name);
        return -1;
    }
    port = int_value(a, "listen-port", RW_WG_LISTEN_PORT, 1, 65535, &ok);
    if (!ok)
        return -1;
    mtu = int_value(a, "mtu", RW_WG_MTU, 576, 9000, &ok);
    if (!ok)
        return -1;
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (pk != NULL && pk[0] != '\0') {
        if (!wg_key_valid(pk)) {
            cli_fail("private-key must be a valid 32-byte base64 key");
            return -1;
        }
    } else {
        if (wg_key_generate(gen) != 0) {
            cli_fail("cannot generate a private key");
            return -1;
        }
        pk = gen;
    }
    ifp = config_add_if(name, RW_IF_WIREGUARD);
    if (ifp == NULL) {
        cli_fail("too many interfaces");
        return -1;
    }
    rw_strlcpy(ifp->osname, name, sizeof(ifp->osname));
    ifp->type = RW_IF_WIREGUARD;
    ifp->mtu = mtu;
    ifp->listen_port = port;
    ifp->disabled = disabled;
    ifp->present = 0;
    rw_strlcpy(ifp->private_key, pk, sizeof(ifp->private_key));
    rw_strlcpy(ifp->comment, comment ? comment : "", sizeof(ifp->comment));
    wg_key_derive_public(pk, ifp->wg_public);
    ifp->wg_active = 0;
    maybe_save();
    return 0;
}

static int set_wireguard(Args *a)
{
    int nums[RW_MAX_IF];
    int n = parse_item_numbers(a, nums, RW_MAX_IF);
    const char *name = arg_get(a, "name");
    const char *pk = arg_get(a, "private-key");
    const char *comment = arg_get(a, "comment");
    const char *port_s = arg_get(a, "listen-port");
    const char *mtu_s = arg_get(a, "mtu");
    const char *dis_s = arg_get(a, "disabled");
    int i;

    if (n <= 0) {
        cli_fail("no interface specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_iface *ifp;

        if (nums[i] < 0 || nums[i] >= g_cfg.nifs) {
            cli_fail("no such interface %d", nums[i]);
            return -1;
        }
        ifp = &g_cfg.ifs[nums[i]];
        if (ifp->type != RW_IF_WIREGUARD) {
            cli_fail("interface %d is not a WireGuard interface", nums[i]);
            return -1;
        }
        if (name != NULL && strcmp(name, ifp->name) != 0) {
            cli_fail("cannot rename a WireGuard interface; remove and re-add");
            return -1;
        }
    }
    /* Validate everything before touching any interface. */
    if (pk != NULL && pk[0] != '\0' && !wg_key_valid(pk)) {
        cli_fail("private-key must be a valid 32-byte base64 key");
        return -1;
    }
    if (port_s != NULL) {
        int ok;
        int port = int_value(a, "listen-port", 0, 1, 65535, &ok);
        if (!ok)
            return -1;
        (void)port;
    }
    if (mtu_s != NULL) {
        int ok;
        int mtu = int_value(a, "mtu", 0, 576, 9000, &ok);
        if (!ok)
            return -1;
        (void)mtu;
    }
    if (dis_s != NULL) {
        int ok;
        (void)bool_value(a, "disabled", 0, &ok);
        if (!ok)
            return -1;
    }
    for (i = 0; i < n; i++) {
        rw_iface *ifp = &g_cfg.ifs[nums[i]];
        int ok;

        if (port_s != NULL)
            ifp->listen_port = int_value(a, "listen-port", 0, 1, 65535, &ok);
        if (mtu_s != NULL)
            ifp->mtu = int_value(a, "mtu", 0, 576, 9000, &ok);
        if (dis_s != NULL)
            ifp->disabled = bool_value(a, "disabled", 0, &ok);
        if (pk != NULL && pk[0] != '\0') {
            rw_strlcpy(ifp->private_key, pk, sizeof(ifp->private_key));
            wg_key_derive_public(pk, ifp->wg_public);
            ifp->wg_active = 0;
        }
        if (comment != NULL)
            rw_strlcpy(ifp->comment, comment, sizeof(ifp->comment));
    }
    maybe_save();
    return 0;
}

static int add_wireguard_peer(Args *a)
{
    const char *iface = arg_get(a, "interface");
    const char *pub = arg_get(a, "public-key");
    const char *psk = arg_get(a, "preshared-key");
    const char *ep_addr = arg_get(a, "endpoint-address");
    const char *ep_port = arg_get(a, "endpoint-port");
    rw_wg_peer tmp;
    rw_iface *ifp;
    int ok, disabled, i;

    if (iface == NULL || iface[0] == '\0') {
        cli_fail("interface is required");
        return -1;
    }
    ifp = config_find_if(iface);
    if (ifp == NULL || ifp->type != RW_IF_WIREGUARD) {
        cli_fail("wireguard interface %s does not exist", iface);
        return -1;
    }
    if (pub == NULL || !wg_key_valid(pub)) {
        cli_fail("public-key is required and must be a valid 32-byte base64 "
                 "key");
        return -1;
    }
    if (g_cfg.nwg_peers >= RW_MAX_WG_PEER) {
        cli_fail("too many WireGuard peers");
        return -1;
    }
    for (i = 0; i < g_cfg.nwg_peers; i++) {
        if (!strcmp(g_cfg.wg_peers[i].interface, iface) &&
            !strcmp(g_cfg.wg_peers[i].public_key, pub)) {
            cli_fail("peer %s already exists on %s", pub, iface);
            return -1;
        }
    }
    memset(&tmp, 0, sizeof(tmp));
    rw_strlcpy(tmp.interface, iface, sizeof(tmp.interface));
    rw_strlcpy(tmp.public_key, pub, sizeof(tmp.public_key));
    if (psk != NULL && psk[0] != '\0') {
        if (!wg_key_valid(psk)) {
            cli_fail("preshared-key must be a valid 32-byte base64 key");
            return -1;
        }
        rw_strlcpy(tmp.preshared_key, psk, sizeof(tmp.preshared_key));
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    tmp.disabled = disabled;
    if (wg_peer_validate_common(a, &tmp, ep_addr != NULL, ep_port != NULL) != 0)
        return -1;
    g_cfg.wg_peers[g_cfg.nwg_peers++] = tmp;
    maybe_save();
    return 0;
}

static int set_wireguard_peer(Args *a)
{
    int nums[RW_MAX_WG_PEER];
    int n = parse_item_numbers(a, nums, RW_MAX_WG_PEER);
    const char *iface = arg_get(a, "interface");
    const char *pub = arg_get(a, "public-key");
    const char *psk = arg_get(a, "preshared-key");
    const char *ep_addr = arg_get(a, "endpoint-address");
    const char *ep_port = arg_get(a, "endpoint-port");
    const char *comment = arg_get(a, "comment");
    const char *dis_s = arg_get(a, "disabled");
    int i, j;

    if (n <= 0) {
        cli_fail("no peer specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        if (nums[i] < 0 || nums[i] >= g_cfg.nwg_peers) {
            cli_fail("no such WireGuard peer %d", nums[i]);
            return -1;
        }
    }
    if (iface != NULL) {
        rw_iface *ifp = config_find_if(iface);
        if (ifp == NULL || ifp->type != RW_IF_WIREGUARD) {
            cli_fail("wireguard interface %s does not exist", iface);
            return -1;
        }
    }
    if (pub != NULL && !wg_key_valid(pub)) {
        cli_fail("public-key must be a valid 32-byte base64 key");
        return -1;
    }
    if (psk != NULL && psk[0] != '\0' && !wg_key_valid(psk)) {
        cli_fail("preshared-key must be a valid 32-byte base64 key");
        return -1;
    }
    if (dis_s != NULL) {
        int ok;
        (void)bool_value(a, "disabled", 0, &ok);
        if (!ok)
            return -1;
    }
    for (i = 0; i < n; i++) {
        rw_wg_peer *p = &g_cfg.wg_peers[nums[i]];
        rw_wg_peer tmp = *p;
        int ok;

        if (iface != NULL)
            rw_strlcpy(tmp.interface, iface, sizeof(tmp.interface));
        if (pub != NULL)
            rw_strlcpy(tmp.public_key, pub, sizeof(tmp.public_key));
        if (psk != NULL) {
            if (psk[0] == '\0')
                tmp.preshared_key[0] = '\0';
            else
                rw_strlcpy(tmp.preshared_key, psk, sizeof(tmp.preshared_key));
        }
        if (dis_s != NULL)
            tmp.disabled = bool_value(a, "disabled", 0, &ok);
        if (wg_peer_validate_common(a, &tmp, ep_addr != NULL,
                                   ep_port != NULL) != 0)
            return -1;
        if (comment != NULL)
            rw_strlcpy(tmp.comment, comment, sizeof(tmp.comment));
        for (j = 0; j < g_cfg.nwg_peers; j++) {
            if (j == nums[i])
                continue;
            if (!strcmp(g_cfg.wg_peers[j].interface, tmp.interface) &&
                !strcmp(g_cfg.wg_peers[j].public_key, tmp.public_key)) {
                cli_fail("peer %s already exists on %s", tmp.public_key,
                         tmp.interface);
                return -1;
            }
        }
        *p = tmp;
        p->last_handshake = 0;
        p->rx_bytes = 0;
        p->tx_bytes = 0;
        p->current_endpoint[0] = '\0';
    }
    maybe_save();
    return 0;
}

static void print_addr_table(void)
{
    int i;

    printf("Flags: X - disabled, I - invalid, D - dynamic\n");
    if (!g_print_detail) {
        printf("Columns: ADDRESS, NETWORK, INTERFACE\n");
        printf("%-8s %-20s %-20s %s\n", "#", "ADDRESS", "NETWORK",
               "INTERFACE");
    }
    for (i = 0; i < g_cfg.naddrs; i++) {
        rw_addr *a = &g_cfg.addrs[i];
        char flags[4] = "   ";
        char net[64] = "-";
        rw_iface *ifp = config_find_if(a->iface);
        if (a->disabled)
            flags[0] = 'X';
        if (ifp == NULL || !net_if_present(ifp->osname))
            flags[1] = 'I';
        if (a->dynamic)
            flags[2] = 'D';
        network_of(a->address, net, sizeof(net));
        {
            char det[384];
            snprintf(det, sizeof(det),
                     "address=\"%s\" network=\"%s\" interface=\"%s\" dynamic=%s disabled=%s",
                     a->address, net, a->iface,
                     a->dynamic ? "yes" : "no",
                     a->disabled ? "yes" : "no");
            if (!detail_match(det))
                continue;
            if (g_print_detail) {
                printf("%-3d %-3s %s\n", i, flags, det);
                continue;
            }
        }
        printf("%-3d %-3s %-20s %-20s %s\n", i, flags, a->address, net,
               a->iface);
    }
}

static void print_route_table(void)
{
    int i;
    char seen[RW_MAX_ADDR][64];
    int nseen = 0;

    printf("Flags: X - disabled, A - active, I - inactive, C - connect, S - static, D - dynamic, B - blackhole\n");
    if (!g_print_detail) {
        printf("Columns: DST-ADDRESS, GATEWAY, DISTANCE, CHECK-GATEWAY, INTERFACE\n");
        printf("%-3s %-3s %-20s %-20s %-8s %-14s %s\n", "#", "", "DST-ADDRESS",
               "GATEWAY", "DISTANCE", "CHECK-GATEWAY", "INTERFACE");
    }
    for (i = 0; i < g_cfg.naddrs; i++) {
        rw_addr *a = &g_cfg.addrs[i];
        char net[64];
        int j;
        int dup = 0;
        if (a->disabled)
            continue;
        if (network_of(a->address, net, sizeof(net)) != 0)
            continue;
        for (j = 0; j < nseen; j++) {
            if (!strcmp(seen[j], net)) {
                dup = 1;
                break;
            }
        }
        if (dup)
            continue;
        if (nseen < RW_MAX_ADDR)
            rw_strlcpy(seen[nseen++], net, sizeof(seen[0]));
        {
            char det[384];
            snprintf(det, sizeof(det),
                     "dst-address=\"%s\" gateway=\"%s\" distance=0 dynamic=%s disabled=no static=no interface=\"%s\"",
                     net, a->iface, a->dynamic ? "yes" : "no", a->iface);
            if (!detail_match(det))
                continue;
            if (g_print_detail) {
                printf("%-3d %-3s %s\n", i, a->dynamic ? "CAD" : "CA", det);
                continue;
            }
        }
        printf("%-3d %-3s %-20s %-20s %-8d %-14s %s\n", i,
               a->dynamic ? "CAD" : "CA", net, a->iface, 0, "", "");
    }
    for (i = 0; i < g_cfg.nroutes; i++) {
        rw_route *r = &g_cfg.routes[i];
        char flags[4] = "   ";
        char det[640];
        int dist = r->distance > 0 ? r->distance : 1;
        const char *cg = !strcmp(r->check_gateway, "ping") ? "ping" : "";

        if (r->disabled)
            flags[0] = 'X';
        else if (r->active)
            flags[0] = 'A';
        else
            flags[0] = 'I';
        flags[1] = r->dynamic ? 'D' : 'S';
        if (r->blackhole)
            flags[2] = 'B';
        snprintf(det, sizeof(det),
                 "dst-address=\"%s\" gateway=\"%s\" distance=%d dynamic=%s disabled=%s static=%s check-gateway=\"%s\" interface=\"%s\" blackhole=%s active=%s reachable=%s comment=\"%s\"",
                 r->dst, r->gateway, dist, r->dynamic ? "yes" : "no",
                 r->disabled ? "yes" : "no", r->dynamic ? "no" : "yes",
                 cg, r->iface, r->blackhole ? "yes" : "no",
                 r->active ? "yes" : "no", r->reachable ? "yes" : "no",
                 r->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", g_cfg.naddrs + i, flags, det);
            continue;
        }
        printf("%-3d %-3s %-20s %-20s %-8d %-14s %s\n", g_cfg.naddrs + i,
               flags, r->dst,
               r->blackhole ? "blackhole" : r->gateway, dist, cg, r->iface);
    }
}

static void print_ipv6_addr_table(void)
{
    int i;

    printf("Flags: X - disabled, I - invalid, D - dynamic\n");
    if (!g_print_detail) {
        printf("Columns: ADDRESS, INTERFACE, SLAAC\n");
        printf("%-3s %-3s %-42s %-14s %-6s %s\n", "#", "", "ADDRESS",
               "INTERFACE", "SLAAC", "COMMENT");
    }
    for (i = 0; i < g_cfg.nipv6_addrs; i++) {
        rw_ipv6_addr *a = &g_cfg.ipv6_addrs[i];
        char flags[4] = "   ";
        char det[384];
        rw_iface *ifp = config_find_if(a->iface);

        if (a->disabled)
            flags[0] = 'X';
        else if (ifp == NULL || !net_if_present(ifp->osname))
            flags[1] = 'I';
        if (a->dynamic)
            flags[2] = 'D';
        snprintf(det, sizeof(det),
                 "address=\"%s\" interface=\"%s\" slaac=%s dynamic=%s disabled=%s comment=\"%s\"",
                 a->address, a->iface, a->slaac ? "yes" : "no",
                 a->dynamic ? "yes" : "no", a->disabled ? "yes" : "no",
                 a->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, flags, det);
            continue;
        }
        printf("%-3d %-3s %-42s %-14s %-6s %s\n", i, flags, a->address,
               a->iface, a->slaac ? "yes" : "no", a->comment);
    }
}

static void print_ipv6_route_table(void)
{
    int i;

    printf("Flags: X - disabled, A - active, I - inactive, S - static, D - dynamic\n");
    if (!g_print_detail) {
        printf("%-3s %-3s %-32s %-32s %-8s %-12s %s\n", "#", "",
               "DST-ADDRESS", "GATEWAY", "DISTANCE", "INTERFACE", "COMMENT");
    }
    for (i = 0; i < g_cfg.nipv6_routes; i++) {
        rw_ipv6_route *r = &g_cfg.ipv6_routes[i];
        char flags[4] = "   ";
        char det[448];

        if (r->disabled)
            flags[0] = 'X';
        else if (r->active)
            flags[0] = 'A';
        else
            flags[0] = 'I';
        flags[1] = r->dynamic ? 'D' : 'S';
        snprintf(det, sizeof(det),
                 "dst-address=\"%s\" gateway=\"%s\" interface=\"%s\" distance=%d check-gateway=\"%s\" dynamic=%s disabled=%s active=%s reachable=%s comment=\"%s\"",
                 r->dst, r->gateway, r->iface,
                 r->distance > 0 ? r->distance : 1,
                 !strcmp(r->check_gateway, "ping") ? "ping" : "",
                 r->dynamic ? "yes" : "no", r->disabled ? "yes" : "no",
                 r->active ? "yes" : "no", r->reachable ? "yes" : "no",
                 r->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, flags, det);
            continue;
        }
        printf("%-3d %-3s %-32s %-32s %-8d %-12s %s\n", i, flags, r->dst,
               r->gateway, r->distance > 0 ? r->distance : 1, r->iface,
               r->comment);
    }
}

static void print_ipv6_neighbor_table(void)
{
    rw_ndp_entry list[RW_MAX_NDP];
    int n = net_ndp_list(list, RW_MAX_NDP);
    int i;

    if (!g_print_detail)
        printf("%-3s %-42s %-18s %-12s %s\n", "#", "ADDRESS",
               "MAC-ADDRESS", "STATE", "INTERFACE");
    for (i = 0; i < n; i++) {
        char det[512];
        snprintf(det, sizeof(det),
                 "address=\"%.63s\" mac-address=\"%.31s\" state=\"%.15s\" interface=\"%.31s\"",
                 list[i].address, list[i].mac, list[i].state, list[i].iface);
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %s\n", i, det);
            continue;
        }
        printf("%-3d %-42s %-18s %-12s %s\n", i, list[i].address,
               list[i].mac, list[i].state, list[i].iface);
    }
}

static void print_ipv6_filter_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: CHAIN, ACTION, SRC-ADDRESS, DST-ADDRESS, PROTOCOL, DST-PORT, IN-INTERFACE, OUT-INTERFACE, CONNECTION-STATE\n");
        printf("%-3s %-3s %-8s %-8s %-26s %-26s %-8s %-9s %-12s %-14s %-14s %s\n",
               "#", "", "CHAIN", "ACTION", "SRC-ADDRESS", "DST-ADDRESS",
               "PROTOCOL", "DST-PORT", "IN-INTERFACE", "OUT-INTERFACE",
               "CONNECTION-STATE", "COMMENT");
    }
    for (i = 0; i < g_cfg.nipv6_filters; i++) {
        rw_filter *r = &g_cfg.ipv6_filters[i];
        char det[768];
        snprintf(det, sizeof(det),
                 "chain=\"%s\" action=\"%s\" protocol=\"%s\" src-address=\"%s\" dst-address=\"%s\" dst-port=\"%s\" in-interface=\"%s\" out-interface=\"%s\" connection-state=\"%s\" disabled=%s comment=\"%s\"",
                 r->chain, r->action, r->proto, r->src, r->dst, r->dst_port,
                 r->in_if, r->out_if, r->conn_state,
                 r->disabled ? "yes" : "no", r->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, r->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-8s %-8s %-26s %-26s %-8s %-9s %-12s %-14s %-14s %s\n",
               i, r->disabled ? "X" : " ", r->chain, r->action, r->src,
               r->dst, r->proto, r->dst_port, r->in_if, r->out_if,
               r->conn_state, r->comment);
    }
}

static void print_ipv6_nd_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: INTERFACE, PREFIX, RA-INTERVAL, RA-LIFETIME, HOP-LIMIT, MTU, MANAGED, OTHER, RDNSS, DNSSL, PREFERENCE, SENT, COMMENT\n");
        printf("%-3s %-3s %-10s %-24s %-11s %-11s %-4s %-5s %-3s %-3s %-24s %-16s %-10s %-6s %s\n",
               "#", "", "INTERFACE", "PREFIX", "RA-INTERVAL", "RA-LIFETIME",
               "HOP", "MTU", "M", "O", "RDNSS", "DNSSL", "PREFERENCE", "SENT",
               "COMMENT");
    }
    for (i = 0; i < g_cfg.nipv6_nd; i++) {
        rw_ipv6_nd *d = &g_cfg.ipv6_nd[i];
        char det[896];
        snprintf(det, sizeof(det),
                 "interface=\"%s\" prefix=\"%s\" ra-interval=%d ra-lifetime=%d hop-limit=%d mtu=%d managed-address-configuration=%s other-configuration=%s reachable-time=%d retransmit-time=%d prefix-valid-lifetime=%d prefix-preferred-lifetime=%d autonomous=%s on-link=%s ra-preference=%s dns-server=\"%s\" dns-domain=\"%s\" disabled=%s sent=%lu comment=\"%s\"",
                 d->iface, d->prefix, d->ra_interval, d->ra_lifetime,
                 d->hop_limit, d->mtu, d->managed ? "yes" : "no",
                 d->other ? "yes" : "no", d->reachable_time, d->retrans_time,
                 d->valid_lifetime, d->preferred_lifetime,
                 d->autonomous ? "yes" : "no", d->on_link ? "yes" : "no",
                 d->preference, d->dns_server, d->dns_domain,
                 d->disabled ? "yes" : "no", d->sent, d->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, d->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-10s %-24s %-11d %-11d %-4d %-5d %-3s %-3s %-24s %-16s %-10s %-6lu %s\n",
               i, d->disabled ? "X" : " ", d->iface,
               d->prefix[0] ? d->prefix : "(dhcp-pd)", d->ra_interval,
               d->ra_lifetime, d->hop_limit, d->mtu,
               d->managed ? "yes" : "no", d->other ? "yes" : "no",
               d->dns_server, d->dns_domain,
               d->preference, d->sent, d->comment);
    }
}

static void print_ipv6_dhcp_client_table(void)
{
    int i;
    time_t now = time(NULL);

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: INTERFACE, REQUEST, PREFIX-INTERFACE, STATUS, ADDRESS, PREFIX, EXPIRES, COMMENT\n");
        printf("%-3s %-3s %-10s %-14s %-12s %-10s %-40s %-22s %-8s %s\n",
               "#", "", "INTERFACE", "REQUEST", "PREFIX-IF", "STATUS",
               "ADDRESS", "PREFIX", "EXPIRES", "COMMENT");
    }
    for (i = 0; i < g_cfg.ndhcp6_clients; i++) {
        rw_dhcp6_client *c = &g_cfg.dhcp6_clients[i];
        char det[768];
        char expires[32] = "";
        const char *status = c->status[0] ? c->status :
                             (c->disabled ? "disabled" : "searching");

        if (!c->disabled && c->has_lease && c->expires > now)
            snprintf(expires, sizeof(expires), "%lds", (long)(c->expires - now));
        snprintf(det, sizeof(det),
                 "interface=\"%s\" request=%s prefix-interface=\"%s\" status=%s address=\"%s\" prefix=\"%s\" disabled=%s comment=\"%s\"",
                 c->interface, c->request, c->prefix_iface, status,
                 c->address, c->prefix, c->disabled ? "yes" : "no", c->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, c->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-10s %-14s %-12s %-10s %-40s %-22s %-8s %s\n",
               i, c->disabled ? "X" : " ", c->interface, c->request,
               c->prefix_iface, status,
               c->address[0] ? c->address : "(none)",
               c->prefix[0] ? c->prefix : "(none)", expires, c->comment);
    }
}

static void print_ipv6_dhcp_server_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: INTERFACE, PREFIX, RANGE, LEASE-TIME, PREFERRED, RAPID, STATELESS, LEASES, COMMENT\n");
        printf("%-3s %-3s %-10s %-24s %-24s %-10s %-9s %-5s %-9s %-6s %s\n",
               "#", "", "INTERFACE", "PREFIX", "RANGE", "LEASE-TIME",
               "PREFERRED", "RAPID", "STATELESS", "LEASES", "COMMENT");
    }
    for (i = 0; i < g_cfg.ndhcp6_servers; i++) {
        rw_dhcp6_server *s = &g_cfg.dhcp6_servers[i];
        char det[1024];
        int pref = s->preferred_lifetime > 0 ? s->preferred_lifetime :
                   (s->lease_time * 4) / 5;

        snprintf(det, sizeof(det),
                 "interface=\"%s\" prefix=\"%s\" range=\"%s\" dns-server=\"%s\" lease-time=%ds preferred-lifetime=%ds rapid-commit=%s stateless=%s leases=%d disabled=%s comment=\"%s\"",
                 s->interface, s->prefix, s->range, s->dns_server,
                 s->lease_time, pref,
                 s->rapid_commit ? "yes" : "no",
                 s->stateless ? "yes" : "no",
                 services_dhcp6_server_lease_count(s->interface),
                 s->disabled ? "yes" : "no", s->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, s->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-10s %-24s %-24s %-10ds %-9ds %-5s %-9s %-6d %s\n",
               i, s->disabled ? "X" : " ", s->interface, s->prefix,
               s->range[0] ? s->range : "(default)",
               s->lease_time, pref,
               s->rapid_commit ? "yes" : "no",
               s->stateless ? "yes" : "no",
               services_dhcp6_server_lease_count(s->interface), s->comment);
    }
}

static void print_ipv6_dhcp_server_lease_table(void)
{
    rw_dhcp6_lease leases[128];
    int n = services_dhcp6_leases(leases, 128);
    int i;

    if (!g_print_detail) {
        printf("Columns: ADDRESS, DUID, IAID, INTERFACE, HOSTNAME, EXPIRES\n");
        printf("%-3s %-40s %-36s %-10s %-10s %-20s %-8s\n",
               "#", "ADDRESS", "DUID", "IAID", "INTERFACE", "HOSTNAME",
               "EXPIRES");
    }
    for (i = 0; i < n; i++) {
        rw_dhcp6_lease *l = &leases[i];
        char det[768];
        snprintf(det, sizeof(det),
                 "address=\"%.63s\" duid=\"%.255s\" iaid=%u interface=\"%.63s\" hostname=\"%.63s\" expires=%llds",
                 l->address, l->duid, l->iaid, l->iface, l->hostname,
                 l->expires);
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %s\n", i, det);
            continue;
        }
        printf("%-3d %-40s %-36s %-10u %-10s %-20s %-8llds\n",
               i, l->address, l->duid, l->iaid, l->iface,
               l->hostname[0] ? l->hostname : "", l->expires);
    }
}

static void print_ipv6_nat_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: CHAIN, ACTION, SRC-ADDRESS, DST-ADDRESS, PROTOCOL, DST-PORT, IN-INTERFACE, OUT-INTERFACE, TO-ADDRESSES, COMMENT\n");
        printf("%-3s %-8s %-8s %-26s %-26s %-8s %-9s %-10s %-10s %-30s %s\n",
               "#", "CHAIN", "ACTION", "SRC-ADDRESS", "DST-ADDRESS",
               "PROTOCOL", "DST-PORT", "IN-IF", "OUT-IF", "TO-ADDRESSES",
               "COMMENT");
    }
    for (i = 0; i < g_cfg.nipv6_nats; i++) {
        rw_nat *r = &g_cfg.ipv6_nats[i];
        char det[640];
        snprintf(det, sizeof(det),
                 "chain=\"%s\" action=\"%s\" src-address=\"%s\" dst-address=\"%s\" protocol=\"%s\" dst-port=\"%s\" in-interface=\"%s\" out-interface=\"%s\" to-addresses=\"%s\" disabled=%s comment=\"%s\"",
                 r->chain, r->action, r->src, r->dst, r->proto, r->dst_port,
                 r->in_if, r->out_if, r->to_addr,
                 r->disabled ? "yes" : "no", r->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, r->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-8s %-8s %-26s %-26s %-8s %-9s %-10s %-10s %-30s %s\n",
               i, r->disabled ? "X" : " ", r->chain, r->action, r->src,
               r->dst, r->proto, r->dst_port, r->in_if, r->out_if,
               r->to_addr, r->comment);
    }
}

static void print_arp_table(void)
{
    if (net_arp_print(stdout) != 0)
        printf("cannot read ARP table: %s\n", strerror(errno));
}

static void print_filter_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: CHAIN, ACTION, SRC-ADDRESS, DST-ADDRESS, SRC-ADDRESS-LIST, DST-ADDRESS-LIST, PROTOCOL, DST-PORT, IN-INTERFACE, OUT-INTERFACE, CONNECTION-STATE\n");
        printf("%-3s %-8s %-8s %-18s %-18s %-16s %-16s %-8s %-8s %-12s %-14s %s\n", "#",
               "CHAIN", "ACTION", "SRC-ADDRESS", "DST-ADDRESS",
               "SRC-ADDRESS-LIST", "DST-ADDRESS-LIST", "PROTOCOL", "DST-PORT",
               "IN-INTERFACE", "OUT-INTERFACE", "CONNECTION-STATE");
    }
    for (i = 0; i < g_cfg.nfilters; i++) {
        rw_filter *r = &g_cfg.filters[i];
        char det[768];
        snprintf(det, sizeof(det),
                 "chain=\"%s\" action=\"%s\" protocol=\"%s\" src-address=\"%s\" dst-address=\"%s\" src-address-list=\"%s\" dst-address-list=\"%s\" dst-port=\"%s\" in-interface=\"%s\" out-interface=\"%s\" connection-state=\"%s\" disabled=%s",
                 r->chain, r->action, r->proto, r->src, r->dst,
                 r->src_list, r->dst_list, r->dst_port, r->in_if, r->out_if,
                 r->conn_state, r->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, r->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-8s %-8s %-18s %-18s %-16s %-16s %-8s %-8s %-12s %-14s %s\n", i,
               r->disabled ? "X" : " ", r->chain, r->action, r->src, r->dst,
               r->src_list, r->dst_list, r->proto, r->dst_port, r->in_if,
               r->out_if, r->conn_state);
    }
}

static void print_addr_list_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: LIST, ADDRESS, COMMENT\n");
        printf("%-3s %-20s %-20s %s\n", "#", "LIST", "ADDRESS", "COMMENT");
    }
    for (i = 0; i < g_cfg.naddr_list; i++) {
        rw_addr_list_entry *e = &g_cfg.addr_list[i];
        char det[384];
        snprintf(det, sizeof(det),
                 "list=\"%s\" address=\"%s\" comment=\"%s\" disabled=%s",
                 e->list, e->address, e->comment, e->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, e->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-20s %-20s %s\n", i, e->disabled ? "X" : " ",
               e->list, e->address, e->comment);
    }
}

static void print_nat_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: CHAIN, ACTION, SRC-ADDRESS, DST-ADDRESS, SRC-ADDRESS-LIST, DST-ADDRESS-LIST, PROTOCOL, DST-PORT, IN-INTERFACE, OUT-INTERFACE, TO-ADDRESSES, TO-PORTS\n");
        printf("%-3s %-8s %-8s %-18s %-18s %-16s %-16s %-8s %-8s %-12s %-12s %-16s %s\n",
               "#", "CHAIN", "ACTION", "SRC-ADDRESS", "DST-ADDRESS",
               "SRC-ADDRESS-LIST", "DST-ADDRESS-LIST", "PROTOCOL", "DST-PORT",
               "IN-INTERFACE", "OUT-INTERFACE", "TO-ADDRESSES", "TO-PORTS");
    }
    for (i = 0; i < g_cfg.nnats; i++) {
        rw_nat *r = &g_cfg.nats[i];
        char det[768];
        snprintf(det, sizeof(det),
                 "chain=\"%s\" action=\"%s\" src-address=\"%s\" dst-address=\"%s\" src-address-list=\"%s\" dst-address-list=\"%s\" protocol=\"%s\" dst-port=\"%s\" in-interface=\"%s\" out-interface=\"%s\" to-addresses=\"%s\" to-ports=\"%s\" disabled=%s",
                 r->chain, r->action, r->src, r->dst, r->src_list, r->dst_list,
                 r->proto, r->dst_port, r->in_if, r->out_if, r->to_addr,
                 r->to_port, r->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, r->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-8s %-8s %-18s %-18s %-16s %-16s %-8s %-8s %-12s %-12s %-16s %s\n",
               i, r->disabled ? "X" : " ", r->chain, r->action, r->src, r->dst,
               r->src_list, r->dst_list, r->proto, r->dst_port, r->in_if,
               r->out_if, r->to_addr, r->to_port);
    }
}

static void print_user_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: NAME, GROUP\n");
        printf("%-8s %-20s %s\n", "#", "NAME", "GROUP");
    }
    for (i = 0; i < g_cfg.nusers; i++) {
        rw_user *u = &g_cfg.users[i];
        char det[256];
        snprintf(det, sizeof(det), "name=\"%s\" group=\"%s\" disabled=%s",
                 u->name, u->group, u->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, u->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-20s %s\n", i, u->disabled ? "X" : " ",
               u->name, u->group);
    }
}

void print_resource(void)
{
    char up[64], mem[32], cpu[96], arch[32];
    uint64_t total, freeb;
    struct statvfs vfs;
    uint64_t disk_total = 0, disk_free = 0;
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    int load;

    rw_fmt_duration(rw_uptime_sec(), up, sizeof(up));
    total = rw_meminfo_value("MemTotal:");
    freeb = rw_meminfo_value("MemAvailable:");
    if (freeb == 0)
        freeb = rw_meminfo_value("MemFree:");
    rw_cpu_model(cpu, sizeof(cpu));
    load = rw_cpu_load_percent(ncpu);
    if (ncpu <= 0)
        ncpu = 1;
    if (statvfs("/", &vfs) == 0) {
        disk_total = (uint64_t)vfs.f_blocks * vfs.f_frsize;
        disk_free = (uint64_t)vfs.f_bavail * vfs.f_frsize;
    }
    rw_strlcpy(arch, g_board.arch[0] ? g_board.arch : "unknown", sizeof(arch));
    printf("uptime: %s\n", up);
    printf("version: %s\n", RW_VERSION);
    printf("build-time: %s\n", RW_BUILD_DATE);
    printf("factory-software: %s\n", RW_VERSION);
    {
        rw_license lic;

        license_snapshot(&lic);
        printf("license: %s\n", lic.status);
        printf("license-level: %s\n", lic.level[0] ? lic.level : "-");
    }
    printf("software-id: %s\n", g_hwid);
    rw_fmt_bytes(freeb, mem, sizeof(mem));
    printf("free-memory: %s\n", mem);
    rw_fmt_bytes(total, mem, sizeof(mem));
    printf("total-memory: %s\n", mem);
    printf("cpu: %s\n", cpu);
    printf("cpu-count: %d\n", ncpu);
    printf("cpu-load: %d%%\n", load);
    rw_fmt_bytes(disk_free, mem, sizeof(mem));
    printf("free-hdd-space: %s\n", mem);
    rw_fmt_bytes(disk_total, mem, sizeof(mem));
    printf("total-hdd-space: %s\n", mem);
    printf("architecture-name: %s\n", arch);
    printf("board-name: %s\n", g_board.model);
    printf("platform: %s\n", RW_NAME);
    printf("upgrade: https://github.com/biielfont/routerwr/releases\n");
}

static void print_date_or_never(int64_t when, char *out, size_t n)
{
    time_t t;
    struct tm tmv;

    if (when <= 0) {
        rw_strlcpy(out, "never", n);
        return;
    }
    t = (time_t)when;
    if (localtime_r(&t, &tmv) != NULL)
        strftime(out, n, "%Y-%m-%d", &tmv);
    else
        rw_strlcpy(out, "-", n);
}

void print_license(void)
{
    char issued[32], expires[32], feats[160];
    const char *level;
    rw_license lic;

    license_snapshot(&lic);
    print_date_or_never(lic.issued, issued, sizeof(issued));
    print_date_or_never(lic.expires, expires, sizeof(expires));
    license_display_features(feats, sizeof(feats));
    level = license_effective_level();
    printf("status: %s\n", lic.status);
    printf("software-id: %s\n", g_hwid);
    printf("access: %s\n", lic.access[0] ? lic.access : "-");
    printf("license-id: %s\n", lic.id[0] ? lic.id : "-");
    printf("holder: %s\n", lic.holder[0] ? lic.holder : "-");
    printf("level: %s\n", lic.level[0] ? lic.level : "-");
    printf("effective-level: %s\n", level);
    printf("features: %s\n", feats[0] ? feats : "-");
    printf("licensed-hardware: %s\n", lic.hw[0] ? lic.hw : "-");
    printf("issued: %s\n", lic.issued > 0 ? issued : "-");
    printf("expires: %s\n", expires);
    if (!strcmp(lic.access, "trial")) {
        printf("trial-remaining: %lld\n",
               (long long)license_trial_remaining());
        printf("trial-ends-unix: %lld\n", (long long)lic.trial_end);
    }
    if (lic.error[0] != '\0')
        printf("error: %s\n", lic.error);
    if (g_print_detail)
        printf("key: %s\n", lic.key[0] ? lic.key : "-");
}

void print_update(void)
{
    char status[64];

    update_status_text(status, sizeof(status));
    printf("channel: stable\n");
    printf("installed-version: %s\n", RW_VERSION);
    printf("latest-version: %s\n",
           g_update.latest[0] ? g_update.latest : "-");
    printf("status: %s\n", status);
    printf("upgradable: %s\n", g_update.available ? "yes" : "no");
    printf("staged-update: %s\n", g_update.staged ? "yes" : "no");
    if (g_update.error[0] != '\0')
        printf("error: %s\n", g_update.error);
    if (g_update.staged) {
        printf("staged-version: %s\n", g_update.staged_version);
        if (g_print_detail) {
            printf("staged-file: %s\n", g_update.staged_file);
            printf("staged-sha256: %s\n", g_update.staged_sha256);
            printf("staged-status: %s\n", g_update.staged_status);
        }
    }
    if (g_print_detail) {
        printf("last-check: %s\n", g_update.last_check_str[0] ?
               g_update.last_check_str : "never");
        printf("release-url: %s\n", g_update.release_url[0] ?
               g_update.release_url : "-");
        printf("download-url: %s\n", g_update.binary_url[0] ?
               g_update.binary_url : "-");
        printf("sha256-url: %s\n", g_update.sha256_url[0] ?
               g_update.sha256_url : "-");
        printf("signature-url: %s\n", g_update.sha256_sig_url[0] ?
               g_update.sha256_sig_url : "-");
        printf("signed-manifest: %s\n",
               g_update.sha256_sig_url[0] ? "yes" : "no");
        printf("updates: free\n");
        if (g_update.notes[0] != '\0')
            printf("notes:\n%s\n", g_update.notes);
    }
}

static void print_identity(void)
{
    printf("name: %s\n", g_cfg.identity);
}

static void print_clock(void)
{
    time_t now = time(NULL);
    struct tm tmv;
    char date[32], clock[32];
    long off;
    char sign;
    int oh, om;

    localtime_r(&now, &tmv);
    strftime(date, sizeof(date), "%Y-%m-%d", &tmv);
    strftime(clock, sizeof(clock), "%H:%M:%S", &tmv);
    off = tmv.tm_gmtoff;
    sign = off < 0 ? '-' : '+';
    if (off < 0)
        off = -off;
    oh = (int)(off / 3600);
    om = (int)((off % 3600) / 60);
    printf("date: %s\n", date);
    printf("time: %s\n", clock);
    printf("time-zone-name: %s\n", tzname[0] ? tzname[0] : "UTC");
    printf("gmt-offset: %c%02d:%02d\n", sign, oh, om);
}

static void print_routerboard(void)
{
    printf("model: %s\n", g_board.model);
    printf("serial-number: %s\n", g_board.serial);
    printf("firmware-type: %s\n", RW_NAME);
    printf("factory-firmware: %s\n", RW_VERSION);
    printf("current-firmware: %s\n", RW_VERSION);
    printf("upgrade-firmware: %s\n", RW_VERSION);
}

/* ------------------------------------------------------------------ */
/* Logging rules and actions                                           */
/* ------------------------------------------------------------------ */

static int log_action_index(const char *name)
{
    int i;

    if (name == NULL)
        return -1;
    for (i = 0; i < g_cfg.nlog_actions; i++) {
        if (!strcmp(g_cfg.log_actions[i].name, name))
            return i;
    }
    return -1;
}

static void print_logging(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: TOPICS, ACTION, PREFIX\n");
        printf("%-3s %-3s %-24s %-10s %s\n", "#", "", "TOPICS", "ACTION",
               "PREFIX");
    }
    for (i = 0; i < g_cfg.nlog_rules; i++) {
        rw_log_rule *r = &g_cfg.log_rules[i];
        char det[384];
        snprintf(det, sizeof(det),
                 "topics=\"%s\" action=\"%s\" prefix=\"%s\" disabled=%s comment=\"%s\"",
                 r->topics, r->action, r->prefix,
                 r->disabled ? "yes" : "no", r->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail)
            printf("%-3d %-3s %s\n", i, r->disabled ? "X" : "", det);
        else
            printf("%-3d %-3s %-24s %-10s %s\n", i, r->disabled ? "X" : "",
                   r->topics, r->action, r->prefix);
    }
}

static void print_log_actions(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: NAME, TARGET, REMOTE-ADDRESS, SYSLOG-FACILITY\n");
        printf("%-3s %-3s %-12s %-8s %-22s %s\n", "#", "", "NAME", "TARGET",
               "REMOTE-ADDRESS", "SYSLOG-FACILITY");
    }
    for (i = 0; i < g_cfg.nlog_actions; i++) {
        rw_log_action *a = &g_cfg.log_actions[i];
        char addr[80] = "";
        char det[512];
        int is_remote = a->target == 2;
        if (is_remote && a->server[0] != '\0')
            snprintf(addr, sizeof(addr), "%s:%d", a->server,
                     a->port > 0 ? a->port : 514);
        snprintf(det, sizeof(det),
                 "name=\"%s\" target=%s remote-address=\"%s\" syslog-facility=\"%s\" disabled=%s comment=\"%s\"",
                 a->name, config_log_target_name(a->target), addr,
                 config_syslog_facility_name(a->facility),
                 a->disabled ? "yes" : "no", a->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail)
            printf("%-3d %-3s %s\n", i, a->disabled ? "X" : "", det);
        else
            printf("%-3d %-3s %-12s %-8s %-22s %s\n", i,
                   a->disabled ? "X" : "", a->name,
                   config_log_target_name(a->target), addr,
                   is_remote ? config_syslog_facility_name(a->facility) : "");
    }
}

static int parse_log_target(const char *s)
{
    if (s == NULL)
        return -1;
    if (!strcmp(s, "memory"))
        return 0;
    if (!strcmp(s, "disk"))
        return 1;
    if (!strcmp(s, "remote"))
        return 2;
    return -1;
}

static int parse_syslog_facility(const char *s)
{
    if (s == NULL)
        return -1;
    if (!strcmp(s, "kern"))
        return 0;
    if (!strcmp(s, "user"))
        return 1;
    if (!strcmp(s, "daemon"))
        return 3;
    if (!strncmp(s, "local", 5) && s[5] >= '0' && s[5] <= '7' && s[6] == '\0')
        return 16 + (s[5] - '0');
    return -1;
}

/* "IP" or "IP:port" */
static int parse_remote_addr(const char *s, char *host, size_t hostn, int *port)
{
    char buf[80];
    char *colon;
    struct in_addr a;

    if (s == NULL || s[0] == '\0' || strlen(s) >= sizeof(buf))
        return -1;
    rw_strlcpy(buf, s, sizeof(buf));
    colon = strchr(buf, ':');
    if (colon != NULL) {
        *colon = '\0';
        *port = atoi(colon + 1);
        if (*port <= 0 || *port > 65535)
            return -1;
    }
    if (inet_pton(AF_INET, buf, &a) != 1)
        return -1;
    rw_strlcpy(host, buf, hostn);
    return 0;
}

static int add_log_action(Args *a)
{
    const char *name = arg_get(a, "name");
    const char *target = arg_get(a, "target");
    const char *raddr = arg_get(a, "remote-address");
    const char *fac = arg_get(a, "syslog-facility");
    const char *comment = arg_get(a, "comment");
    int dis, ok, t, idx;
    rw_log_action tmp;

    if (name == NULL || !is_valid_name(name, 31)) {
        cli_fail("name is required and must be a valid name");
        return -1;
    }
    t = target != NULL && target[0] != '\0' ? parse_log_target(target) : -1;
    if (t < 0) {
        cli_fail("target must be memory, disk or remote");
        return -1;
    }
    memset(&tmp, 0, sizeof(tmp));
    rw_strlcpy(tmp.name, name, sizeof(tmp.name));
    tmp.target = t;
    tmp.port = 514;
    tmp.facility = 16;
    if (raddr != NULL && raddr[0] != '\0') {
        if (parse_remote_addr(raddr, tmp.server, sizeof(tmp.server), &tmp.port) != 0) {
            cli_fail("bad remote-address: %s", raddr);
            return -1;
        }
    }
    if (fac != NULL && fac[0] != '\0') {
        int f = parse_syslog_facility(fac);
        if (f < 0) {
            cli_fail("bad syslog-facility: %s", fac);
            return -1;
        }
        tmp.facility = f;
    }
    dis = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    tmp.disabled = dis;
    if (t == 2 && !tmp.disabled && tmp.server[0] == '\0') {
        cli_fail("remote-address is required for an enabled remote action");
        return -1;
    }
    if (comment != NULL)
        rw_strlcpy(tmp.comment, comment, sizeof(tmp.comment));
    idx = log_action_index(name);
    if (idx >= 0) {
        g_cfg.log_actions[idx] = tmp;
    } else {
        if (g_cfg.nlog_actions >= RW_MAX_LOG_ACTIONS) {
            cli_fail("too many logging actions");
            return -1;
        }
        g_cfg.log_actions[g_cfg.nlog_actions++] = tmp;
    }
    config_log_sync();
    maybe_save();
    return 0;
}

static int set_log_action(Args *a)
{
    int nums[8];
    int n = parse_item_numbers(a, nums, 8), i;
    const char *name = arg_get(a, "name");
    const char *target = arg_get(a, "target");
    const char *raddr = arg_get(a, "remote-address");
    const char *fac = arg_get(a, "syslog-facility");
    const char *comment = arg_get(a, "comment");
    int dis_set = arg_has(a, "disabled");
    int dis = 0, ok = 1;

    if (dis_set)
        dis = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_log_action *act;
        char oldname[32];
        if (nums[i] < 0 || nums[i] >= g_cfg.nlog_actions) {
            cli_fail("no such logging action %d", nums[i]);
            return -1;
        }
        act = &g_cfg.log_actions[nums[i]];
        rw_strlcpy(oldname, act->name, sizeof(oldname));
        if (name != NULL) {
            int other;
            if (!is_valid_name(name, 31)) {
                cli_fail("bad name: %s", name);
                return -1;
            }
            other = log_action_index(name);
            if (other >= 0 && other != nums[i]) {
                cli_fail("logging action %s already exists", name);
                return -1;
            }
            rw_strlcpy(act->name, name, sizeof(act->name));
        }
        if (target != NULL) {
            int t = parse_log_target(target);
            if (t < 0) {
                cli_fail("target must be memory, disk or remote");
                return -1;
            }
            act->target = t;
            if (t == 2 && act->port <= 0)
                act->port = 514;
        }
        if (raddr != NULL) {
            if (raddr[0] == '\0') {
                act->server[0] = '\0';
            } else if (parse_remote_addr(raddr, act->server, sizeof(act->server),
                                         &act->port) != 0) {
                cli_fail("bad remote-address: %s", raddr);
                return -1;
            }
        }
        if (fac != NULL) {
            int f = parse_syslog_facility(fac);
            if (f < 0) {
                cli_fail("bad syslog-facility: %s", fac);
                return -1;
            }
            act->facility = f;
        }
        if (dis_set)
            act->disabled = dis;
        if (comment != NULL)
            rw_strlcpy(act->comment, comment, sizeof(act->comment));
        if (act->target == 2 && !act->disabled && act->server[0] == '\0') {
            cli_fail("remote-address is required for an enabled remote action");
            return -1;
        }
        if (strcmp(oldname, act->name) != 0) {
            int j;
            for (j = 0; j < g_cfg.nlog_rules; j++) {
                if (!strcmp(g_cfg.log_rules[j].action, oldname))
                    rw_strlcpy(g_cfg.log_rules[j].action, act->name,
                               sizeof(g_cfg.log_rules[j].action));
            }
        }
    }
    config_log_sync();
    maybe_save();
    return 0;
}

static int add_log_rule(Args *a)
{
    const char *topics = arg_get(a, "topics");
    const char *action = arg_get(a, "action");
    const char *prefix = arg_get(a, "prefix");
    const char *comment = arg_get(a, "comment");
    int dis, ok;
    rw_log_rule r;

    if (topics == NULL || topics[0] == '\0') {
        cli_fail("topics is required");
        return -1;
    }
    if (action == NULL || action[0] == '\0')
        action = "memory";
    if (log_action_index(action) < 0) {
        cli_fail("no such logging action: %s", action);
        return -1;
    }
    memset(&r, 0, sizeof(r));
    rw_strlcpy(r.topics, topics, sizeof(r.topics));
    rw_strlcpy(r.action, action, sizeof(r.action));
    if (prefix != NULL)
        rw_strlcpy(r.prefix, prefix, sizeof(r.prefix));
    dis = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    r.disabled = dis;
    if (comment != NULL)
        rw_strlcpy(r.comment, comment, sizeof(r.comment));
    if (g_cfg.nlog_rules >= RW_MAX_LOG_RULES) {
        cli_fail("too many logging rules");
        return -1;
    }
    g_cfg.log_rules[g_cfg.nlog_rules++] = r;
    config_log_sync();
    maybe_save();
    return 0;
}

static int set_log_rule(Args *a)
{
    int nums[8];
    int n = parse_item_numbers(a, nums, 8), i;
    const char *topics = arg_get(a, "topics");
    const char *action = arg_get(a, "action");
    const char *prefix = arg_get(a, "prefix");
    const char *comment = arg_get(a, "comment");

    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_log_rule *r;
        if (nums[i] < 0 || nums[i] >= g_cfg.nlog_rules) {
            cli_fail("no such logging rule %d", nums[i]);
            return -1;
        }
        r = &g_cfg.log_rules[nums[i]];
        if (topics != NULL) {
            if (topics[0] == '\0') {
                cli_fail("topics cannot be empty");
                return -1;
            }
            rw_strlcpy(r->topics, topics, sizeof(r->topics));
        }
        if (action != NULL) {
            if (log_action_index(action) < 0) {
                cli_fail("no such logging action: %s", action);
                return -1;
            }
            rw_strlcpy(r->action, action, sizeof(r->action));
        }
        if (prefix != NULL)
            rw_strlcpy(r->prefix, prefix, sizeof(r->prefix));
        if (arg_has(a, "disabled")) {
            int ok;
            r->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
        if (comment != NULL)
            rw_strlcpy(r->comment, comment, sizeof(r->comment));
    }
    config_log_sync();
    maybe_save();
    return 0;
}

/* ------------------------------------------------------------------ */
/* Scheduler                                                           */
/* ------------------------------------------------------------------ */

static int sched_index(const char *name)
{
    int i;

    if (name == NULL)
        return -1;
    for (i = 0; i < g_cfg.nsched; i++) {
        if (!strcmp(g_cfg.sched[i].name, name))
            return i;
    }
    return -1;
}

static void print_scheduler(void)
{
    int i;
    time_t now = time(NULL);

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: NAME, INTERVAL, NEXT-RUN, ON-EVENT\n");
        printf("%-3s %-3s %-16s %-10s %-10s %s\n", "#", "", "NAME", "INTERVAL",
               "NEXT-RUN", "ON-EVENT");
    }
    for (i = 0; i < g_cfg.nsched; i++) {
        rw_sched *s = &g_cfg.sched[i];
        char iv[32], nr[32] = "";
        char det[512];
        rw_fmt_duration((uint64_t)s->interval, iv, sizeof(iv));
        if (!s->disabled && s->next_run > 0)
            rw_fmt_duration(s->next_run > now ? (uint64_t)(s->next_run - now) : 0,
                            nr, sizeof(nr));
        snprintf(det, sizeof(det),
                 "name=\"%s\" interval=%s on-event=\"%s\" disabled=%s runs=%lu comment=\"%s\"",
                 s->name, iv, s->on_event, s->disabled ? "yes" : "no", s->runs,
                 s->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail)
            printf("%-3d %-3s %s\n", i, s->disabled ? "X" : "", det);
        else
            printf("%-3d %-3s %-16s %-10s %-10s %s\n", i,
                   s->disabled ? "X" : "", s->name, iv, nr, s->on_event);
    }
}

static int add_scheduler(Args *a)
{
    const char *name = arg_get(a, "name");
    const char *iv_s = arg_get(a, "interval");
    const char *on_event = arg_get(a, "on-event");
    const char *comment = arg_get(a, "comment");
    int interval = 60, dis, ok, idx;
    rw_sched tmp;

    if (name == NULL || !is_valid_name(name, 31)) {
        cli_fail("name is required and must be a valid name");
        return -1;
    }
    if (iv_s != NULL && iv_s[0] != '\0') {
        if (rw_parse_duration(iv_s, &interval) != 0 || interval < 1) {
            cli_fail("bad interval: %s", iv_s);
            return -1;
        }
    }
    if (interval > 30 * 86400) {
        cli_fail("interval is too large (maximum 30d)");
        return -1;
    }
    if (on_event == NULL || on_event[0] == '\0') {
        cli_fail("on-event is required");
        return -1;
    }
    if (strlen(on_event) >= 256) {
        cli_fail("on-event is too long");
        return -1;
    }
    dis = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    memset(&tmp, 0, sizeof(tmp));
    rw_strlcpy(tmp.name, name, sizeof(tmp.name));
    tmp.interval = interval;
    rw_strlcpy(tmp.on_event, on_event, sizeof(tmp.on_event));
    tmp.disabled = dis;
    if (comment != NULL)
        rw_strlcpy(tmp.comment, comment, sizeof(tmp.comment));
    tmp.next_run = time(NULL) + interval;
    idx = sched_index(name);
    if (idx >= 0) {
        tmp.runs = g_cfg.sched[idx].runs;
        tmp.last_run = g_cfg.sched[idx].last_run;
        g_cfg.sched[idx] = tmp;
    } else {
        if (g_cfg.nsched >= RW_MAX_SCHED) {
            cli_fail("too many scheduled tasks");
            return -1;
        }
        g_cfg.sched[g_cfg.nsched++] = tmp;
    }
    maybe_save();
    return 0;
}

static int set_scheduler(Args *a)
{
    int nums[8];
    int n = parse_item_numbers(a, nums, 8), i;
    const char *name = arg_get(a, "name");
    const char *iv_s = arg_get(a, "interval");
    const char *on_event = arg_get(a, "on-event");
    const char *comment = arg_get(a, "comment");

    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_sched *s;
        if (nums[i] < 0 || nums[i] >= g_cfg.nsched) {
            cli_fail("no such scheduled task %d", nums[i]);
            return -1;
        }
        s = &g_cfg.sched[nums[i]];
        if (name != NULL) {
            int other;
            if (!is_valid_name(name, 31)) {
                cli_fail("bad name: %s", name);
                return -1;
            }
            other = sched_index(name);
            if (other >= 0 && other != nums[i]) {
                cli_fail("scheduled task %s already exists", name);
                return -1;
            }
            rw_strlcpy(s->name, name, sizeof(s->name));
        }
        if (iv_s != NULL) {
            int iv = 0;
            if (rw_parse_duration(iv_s, &iv) != 0 || iv < 1 ||
                iv > 30 * 86400) {
                cli_fail("bad interval: %s", iv_s);
                return -1;
            }
            s->interval = iv;
        }
        if (on_event != NULL) {
            if (on_event[0] == '\0' || strlen(on_event) >= 256) {
                cli_fail("bad on-event");
                return -1;
            }
            rw_strlcpy(s->on_event, on_event, sizeof(s->on_event));
        }
        if (arg_has(a, "disabled")) {
            int ok;
            s->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
        if (comment != NULL)
            rw_strlcpy(s->comment, comment, sizeof(s->comment));
        s->next_run = time(NULL) + s->interval;
    }
    maybe_save();
    return 0;
}

/* ------------------------------------------------------------------ */
/* Netwatch (host monitoring)                                          */
/* ------------------------------------------------------------------ */

static int netwatch_index(const char *host)
{
    int i;

    for (i = 0; i < g_cfg.nnetwatch; i++) {
        if (!strcmp(g_cfg.netwatch[i].host, host))
            return i;
    }
    return -1;
}

static const char *netwatch_status_name(int st)
{
    return st == 1 ? "up" : st == 2 ? "down" : "unknown";
}

static void print_netwatch(void)
{
    int i;
    time_t now = time(NULL);

    printf("Flags: X - disabled, U - up, D - down\n");
    if (!g_print_detail) {
        printf("Columns: HOST, STATUS, INTERVAL, SINCE, CHECKS\n");
        printf("%-3s %-3s %-22s %-8s %-10s %-8s %s\n", "#", "", "HOST", "STATUS",
               "INTERVAL", "SINCE", "CHECKS");
    }
    for (i = 0; i < g_cfg.nnetwatch; i++) {
        rw_netwatch *n = &g_cfg.netwatch[i];
        char iv[32], since[32] = "";
        char det[768];
        const char *st = netwatch_status_name(n->status);
        const char *flag = n->disabled ? "X" :
                           n->status == 1 ? "U" : n->status == 2 ? "D" : "";

        rw_fmt_duration((uint64_t)n->interval, iv, sizeof(iv));
        if (!n->disabled && n->since > 0)
            rw_fmt_duration(n->since < now ? (uint64_t)(now - n->since) : 0,
                            since, sizeof(since));
        snprintf(det, sizeof(det),
                 "host=\"%s\" interval=%s status=%s since=%s checks=%lu up=%lu "
                 "down=%lu up-script=\"%s\" down-script=\"%s\" disabled=%s comment=\"%s\"",
                 n->host, iv, st, since, n->checks, n->up_count, n->down_count,
                 n->up_script, n->down_script, n->disabled ? "yes" : "no",
                 n->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail)
            printf("%-3d %-3s %s\n", i, flag, det);
        else
            printf("%-3d %-3s %-22s %-8s %-10s %-8s %lu\n", i, flag, n->host,
                   st, iv, since, n->checks);
    }
}

static int add_netwatch(Args *a)
{
    const char *host = arg_get(a, "host");
    const char *iv_s = arg_get(a, "interval");
    const char *up = arg_get(a, "up-script");
    const char *down = arg_get(a, "down-script");
    const char *comment = arg_get(a, "comment");
    int interval = 30, dis, ok, idx;
    rw_netwatch tmp;

    if (host == NULL && a->npos > 0)
        host = a->pos[0];
    if (!is_valid_host(host)) {
        cli_fail("host is required and must be an IP address or hostname");
        return -1;
    }
    if (iv_s != NULL && iv_s[0] != '\0') {
        if (rw_parse_duration(iv_s, &interval) != 0) {
            cli_fail("bad interval: %s", iv_s);
            return -1;
        }
        if (interval < 1 || interval > 86400) {
            cli_fail("interval is out of range (1s..1d)");
            return -1;
        }
    }
    if (up != NULL && strlen(up) >= 256) {
        cli_fail("up-script is too long");
        return -1;
    }
    if (down != NULL && strlen(down) >= 256) {
        cli_fail("down-script is too long");
        return -1;
    }
    dis = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    memset(&tmp, 0, sizeof(tmp));
    rw_strlcpy(tmp.host, host, sizeof(tmp.host));
    tmp.interval = interval;
    if (up != NULL)
        rw_strlcpy(tmp.up_script, up, sizeof(tmp.up_script));
    if (down != NULL)
        rw_strlcpy(tmp.down_script, down, sizeof(tmp.down_script));
    tmp.disabled = dis;
    if (comment != NULL)
        rw_strlcpy(tmp.comment, comment, sizeof(tmp.comment));
    idx = netwatch_index(host);
    if (idx >= 0) {
        tmp.status = g_cfg.netwatch[idx].status;
        tmp.since = g_cfg.netwatch[idx].since;
        tmp.last_check = g_cfg.netwatch[idx].last_check;
        tmp.checks = g_cfg.netwatch[idx].checks;
        tmp.up_count = g_cfg.netwatch[idx].up_count;
        tmp.down_count = g_cfg.netwatch[idx].down_count;
        g_cfg.netwatch[idx] = tmp;
    } else {
        if (g_cfg.nnetwatch >= RW_MAX_NETWATCH) {
            cli_fail("too many netwatch entries");
            return -1;
        }
        g_cfg.netwatch[g_cfg.nnetwatch++] = tmp;
    }
    maybe_save();
    return 0;
}

static int set_netwatch(Args *a)
{
    int nums[8];
    int n = parse_item_numbers(a, nums, 8), i;
    const char *host = arg_get(a, "host");
    const char *iv_s = arg_get(a, "interval");
    const char *up = arg_get(a, "up-script");
    const char *down = arg_get(a, "down-script");
    const char *comment = arg_get(a, "comment");

    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_netwatch *w;
        if (nums[i] < 0 || nums[i] >= g_cfg.nnetwatch) {
            cli_fail("no such netwatch entry %d", nums[i]);
            return -1;
        }
        w = &g_cfg.netwatch[nums[i]];
        if (host != NULL) {
            int other;
            if (!is_valid_host(host)) {
                cli_fail("bad host: %s", host);
                return -1;
            }
            other = netwatch_index(host);
            if (other >= 0 && other != nums[i]) {
                cli_fail("netwatch host %s already exists", host);
                return -1;
            }
            if (strcmp(w->host, host) != 0) {
                rw_strlcpy(w->host, host, sizeof(w->host));
                w->status = 0;
                w->since = 0;
                w->last_check = 0;
                w->checks = 0;
                w->up_count = 0;
                w->down_count = 0;
            }
        }
        if (iv_s != NULL) {
            int iv = 0;
            if (rw_parse_duration(iv_s, &iv) != 0) {
                cli_fail("bad interval: %s", iv_s);
                return -1;
            }
            if (iv < 1 || iv > 86400) {
                cli_fail("interval is out of range (1s..1d)");
                return -1;
            }
            w->interval = iv;
        }
        if (up != NULL) {
            if (strlen(up) >= sizeof(w->up_script)) {
                cli_fail("up-script is too long");
                return -1;
            }
            rw_strlcpy(w->up_script, up, sizeof(w->up_script));
        }
        if (down != NULL) {
            if (strlen(down) >= sizeof(w->down_script)) {
                cli_fail("down-script is too long");
                return -1;
            }
            rw_strlcpy(w->down_script, down, sizeof(w->down_script));
        }
        if (arg_has(a, "disabled")) {
            int ok;
            w->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
        if (comment != NULL)
            rw_strlcpy(w->comment, comment, sizeof(w->comment));
    }
    maybe_save();
    return 0;
}

/* ------------------------------------------------------------------ */
/* Backups                                                             */
/* ------------------------------------------------------------------ */

static void print_backups(void)
{
    rw_backup_info list[RW_MAX_BACKUPS];
    int n = config_list_backups(list, RW_MAX_BACKUPS), i;

    if (!g_print_detail) {
        printf("Columns: NAME, SIZE, CREATION-TIME\n");
        printf("%-3s %-16s %-10s %s\n", "#", "NAME", "SIZE", "CREATION-TIME");
    }
    for (i = 0; i < n; i++) {
        char when[32];
        struct tm tmv;
        char det[256];

        localtime_r(&list[i].mtime, &tmv);
        strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S", &tmv);
        snprintf(det, sizeof(det), "name=\"%.63s\" size=%ld creation-time=\"%s\"",
                 list[i].name, list[i].size, when);
        if (!detail_match(det))
            continue;
        if (g_print_detail)
            printf("%-3d %s\n", i, det);
        else
            printf("%-3d %-16s %-10ld %s\n", i, list[i].name, list[i].size,
                   when);
    }
}

static int backup_remove(Args *a)
{
    const char *name = arg_get(a, "name");
    char path[512];
    rw_backup_info list[RW_MAX_BACKUPS];
    int n, i;

    if (name == NULL || name[0] == '\0') {
        int nums[8];
        int k = parse_item_numbers(a, nums, 8);
        if (k != 1) {
            cli_fail("backup name is required");
            return -1;
        }
        n = config_list_backups(list, RW_MAX_BACKUPS);
        if (nums[0] < 0 || nums[0] >= n) {
            cli_fail("no such backup %d", nums[0]);
            return -1;
        }
        name = list[nums[0]].name;
    }
    if (!is_valid_name(name, 32)) {
        cli_fail("bad backup name");
        return -1;
    }
    if (config_backup_path(name, path, sizeof(path)) != 0) {
        cli_fail("bad backup name");
        return -1;
    }
    if (unlink(path) != 0) {
        cli_fail("cannot remove backup %s: %s", name, strerror(errno));
        return -1;
    }
    if (!g_cli_replaying)
        printf("backup %s removed\n", name);
    (void)i;
    return 0;
}

static void ip4str(uint32_t ip, char *out, size_t n)
{
    snprintf(out, n, "%u.%u.%u.%u", (ip >> 24) & 0xff, (ip >> 16) & 0xff,
             (ip >> 8) & 0xff, ip & 0xff);
}

static void fmt_remaining(time_t expires, char *out, size_t n)
{
    time_t now = time(NULL);

    if (expires <= now)
        rw_strlcpy(out, "expired", n);
    else
        rw_fmt_duration((uint64_t)(expires - now), out, n);
}

static void print_dhcp_server_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: INTERFACE, ADDRESS-POOL, LEASE-TIME\n");
        printf("%-3s %-3s %-12s %-32s %s\n", "#", "", "INTERFACE",
               "ADDRESS-POOL", "LEASE-TIME");
    }
    for (i = 0; i < g_cfg.ndhcp_servers; i++) {
        rw_dhcp_server *s = &g_cfg.dhcp_servers[i];
        char lt[32];
        char det[384];

        rw_fmt_duration((uint64_t)s->lease_time, lt, sizeof(lt));
        snprintf(det, sizeof(det),
                 "interface=\"%s\" address-pool=\"%s\" dhcp-option-set=\"%s\" lease-time=\"%s\" disabled=%s",
                 s->interface, s->pool, s->dhcp_option_set, lt,
                 s->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, s->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-12s %-32s %s\n", i,
               s->disabled ? "X" : " ", s->interface, s->pool, lt);
    }
}

static void print_dhcp_network_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: ADDRESS, GATEWAY, DNS-SERVER, DOMAIN, NTP-SERVER\n");
        printf("%-3s %-3s %-18s %-16s %-20s %-16s %s\n", "#", "", "ADDRESS",
               "GATEWAY", "DNS-SERVER", "DOMAIN", "NTP-SERVER");
    }
    for (i = 0; i < g_cfg.ndhcp_networks; i++) {
        rw_dhcp_network *n = &g_cfg.dhcp_networks[i];
        char det[640];

        snprintf(det, sizeof(det),
                 "address=\"%s\" gateway=\"%s\" dns-server=\"%s\" domain=\"%s\" ntp-server=\"%s\" dhcp-option-set=\"%s\" disabled=%s",
                 n->address, n->gateway, n->dns_server, n->domain,
                 n->ntp_server, n->dhcp_option_set,
                 n->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, n->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-18s %-16s %-20s %-16s %s\n", i,
               n->disabled ? "X" : " ", n->address,
               n->gateway[0] ? n->gateway : "-",
               n->dns_server[0] ? n->dns_server : "-",
               n->domain[0] ? n->domain : "-",
               n->ntp_server[0] ? n->ntp_server : "-");
    }
}

static void print_dhcp_option_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: NAME, CODE, VALUE\n");
        printf("%-3s %-3s %-16s %-5s %s\n", "#", "", "NAME", "CODE", "VALUE");
    }
    for (i = 0; i < g_cfg.ndhcp_options; i++) {
        rw_dhcp_option *o = &g_cfg.dhcp_options[i];
        char det[768];

        snprintf(det, sizeof(det),
                 "name=\"%s\" code=%d value=\"%s\" comment=\"%s\" disabled=%s",
                 o->name, o->code, o->value, o->comment,
                 o->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, o->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-16s %-5d %s\n", i,
               o->disabled ? "X" : " ", o->name, o->code, o->value);
    }
}

static void print_dhcp_option_set_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: NAME, OPTIONS\n");
        printf("%-3s %-3s %-16s %s\n", "#", "", "NAME", "OPTIONS");
    }
    for (i = 0; i < g_cfg.ndhcp_option_sets; i++) {
        rw_dhcp_option_set *os = &g_cfg.dhcp_option_sets[i];
        char det[512];

        snprintf(det, sizeof(det),
                 "name=\"%s\" options=\"%s\" comment=\"%s\" disabled=%s",
                 os->name, os->options, os->comment,
                 os->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, os->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-16s %s\n", i, os->disabled ? "X" : " ",
               os->name, os->options);
    }
}

static void print_dhcp_relay_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: NAME, INTERFACE, DHCP-SERVER, LOCAL-ADDRESS\n");
        printf("%-3s %-3s %-12s %-12s %-16s %s\n", "#", "", "NAME",
               "INTERFACE", "DHCP-SERVER", "LOCAL-ADDRESS");
    }
    for (i = 0; i < g_cfg.ndhcp_relays; i++) {
        rw_dhcp_relay *r = &g_cfg.dhcp_relays[i];
        char det[512];

        snprintf(det, sizeof(det),
                 "name=\"%s\" interface=\"%s\" dhcp-server=\"%s\" local-address=\"%s\" comment=\"%s\" disabled=%s",
                 r->name, r->interface, r->dhcp_server, r->local_address,
                 r->comment, r->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, r->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-12s %-12s %-16s %s\n", i,
               r->disabled ? "X" : " ", r->name, r->interface, r->dhcp_server,
               r->local_address[0] ? r->local_address : "-");
    }
}

static void print_dhcp_lease_table(void)
{
    int i;

    printf("Flags: S - static, D - dynamic, X - expired\n");
    if (!g_print_detail) {
        printf("Columns: ADDRESS, MAC-ADDRESS, HOSTNAME, STATUS, EXPIRES-AFTER\n");
        printf("%-3s %-3s %-16s %-19s %-20s %-10s %s\n", "#", "", "ADDRESS",
               "MAC-ADDRESS", "HOSTNAME", "STATUS", "EXPIRES-AFTER");
    }
    for (i = 0; i < g_cfg.nleases; i++) {
        rw_lease *l = &g_cfg.leases[i];
        char ip[32], mac[32], left[32];
        char det[512];
        int expired, is_static;
        const char *flag, *status;

        if (!l->used)
            continue;
        ip4str(l->address, ip, sizeof(ip));
        rw_format_mac(l->mac, mac, sizeof(mac));
        is_static = l->expires == 0;
        expired = !is_static && l->expires <= time(NULL);
        if (is_static)
            rw_strlcpy(left, "never", sizeof(left));
        else
            fmt_remaining(l->expires, left, sizeof(left));
        flag = is_static ? "S" : (expired ? "X" : "D");
        status = is_static ? "static" : (expired ? "expired" : "bound");
        snprintf(det, sizeof(det),
                 "address=\"%s\" mac-address=\"%s\" hostname=\"%s\" status=\"%s\" expires-after=\"%s\" dynamic=%s disabled=no",
                 ip, mac, l->hostname, status, left, is_static ? "no" : "yes");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, flag, det);
            continue;
        }
        printf("%-3d %-3s %-16s %-19s %-20s %-10s %s\n", i,
               flag, ip, mac, l->hostname[0] ? l->hostname : "-",
               status, left);
    }
}

static void print_dhcp_client_table(void)
{
    int i;

    printf("Flags: X - disabled, R - running, B - bound\n");
    printf("Columns: INTERFACE, STATUS, ADDRESS, GATEWAY, DNS-SERVER, EXPIRES-AFTER\n");
    printf("%-3s %-3s %-12s %-10s %-18s %-16s %-24s %s\n", "#", "",
           "INTERFACE", "STATUS", "ADDRESS", "GATEWAY", "DNS-SERVER",
           "EXPIRES-AFTER");
    for (i = 0; i < g_cfg.ndhcp_clients; i++) {
        rw_dhcp_client *c = &g_cfg.dhcp_clients[i];
        char flags[4] = "   ", left[32];
        const char *status;
        time_t now = time(NULL);

        if (c->disabled)
            flags[0] = 'X';
        else if (c->has_lease && c->expires > now)
            flags[1] = 'B';
        else
            flags[2] = 'R';
        if (c->has_lease && c->expires > now) {
            status = "bound";
            fmt_remaining(c->expires, left, sizeof(left));
        } else {
            status = c->disabled ? "disabled" : "searching";
            rw_strlcpy(left, "-", sizeof(left));
        }
        printf("%-3d %-3s %-12s %-10s %-18s %-16s %-24s %s\n", i, flags,
               c->interface, status, c->address[0] ? c->address : "-",
               c->gateway[0] ? c->gateway : "-", c->dns[0] ? c->dns : "-",
               left);
    }
}

static void print_dns(void)
{
    char servers[256] = "-";
    char dynamic[256] = "-";
    int i;

    for (i = 0; i < g_cfg.dns.nservers; i++) {
        if (i == 0)
            servers[0] = '\0';
        if (i)
            strncat(servers, ",", sizeof(servers) - strlen(servers) - 1);
        strncat(servers, g_cfg.dns.servers[i],
                sizeof(servers) - strlen(servers) - 1);
    }
    for (i = 0; i < g_cfg.dns.ndynamic; i++) {
        if (i == 0)
            dynamic[0] = '\0';
        if (i)
            strncat(dynamic, ",", sizeof(dynamic) - strlen(dynamic) - 1);
        strncat(dynamic, g_cfg.dns.dynamic_servers[i],
                sizeof(dynamic) - strlen(dynamic) - 1);
    }
    printf("enabled: %s\n", g_cfg.dns.enabled ? "yes" : "no");
    printf("allow-remote-requests: %s\n", g_cfg.dns.allow_remote ? "yes" : "no");
    printf("servers: %s\n", servers);
    printf("dynamic-servers: %s\n", dynamic);
    printf("cache-size: %d\n", g_cfg.dns.cache_size);
    printf("cache-used: %d\n", services_dns_cache_count());
}

static void print_pool_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: NAME, RANGES\n");
        printf("%-3s %-3s %-20s %s\n", "#", "", "NAME", "RANGES");
    }
    for (i = 0; i < g_cfg.npools; i++) {
        rw_pool *p = &g_cfg.pools[i];
        char det[384];
        snprintf(det, sizeof(det), "name=\"%s\" ranges=\"%s\" disabled=%s",
                 p->name, p->ranges, p->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, p->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-20s %s\n", i, p->disabled ? "X" : " ",
               p->name, p->ranges);
    }
}

static void print_dns_static_table(void)
{
    int i;

    printf("Flags: X - disabled\n");
    if (!g_print_detail) {
        printf("Columns: NAME, TYPE, ADDRESS, TTL\n");
        printf("%-3s %-3s %-30s %-6s %-18s %s\n", "#", "", "NAME", "TYPE",
               "ADDRESS", "TTL");
    }
    for (i = 0; i < g_cfg.ndns_static; i++) {
        rw_dns_static *d = &g_cfg.dns_static[i];
        const char *rt = d->type[0] ? d->type : "A";
        char det[448];
        snprintf(det, sizeof(det),
                 "name=\"%s\" type=\"%s\" address=\"%s\" ttl=%d disabled=%s comment=\"%s\"",
                 d->name, rt, d->address, d->ttl,
                 d->disabled ? "yes" : "no", d->comment);
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, d->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-30s %-6s %-30s %d\n", i, d->disabled ? "X" : " ",
               d->name, rt, d->address, d->ttl);
    }
}

static void print_ntp_client(void)
{
    char servers[256] = "-";
    char last[40] = "-";
    int i;
    rw_ntp *n = &g_cfg.ntp;

    for (i = 0; i < n->nservers; i++) {
        if (i == 0)
            servers[0] = '\0';
        if (i)
            strncat(servers, ",", sizeof(servers) - strlen(servers) - 1);
        strncat(servers, n->servers[i],
                sizeof(servers) - strlen(servers) - 1);
    }
    if (n->last_sync > 0) {
        struct tm tmv;
        localtime_r(&n->last_sync, &tmv);
        strftime(last, sizeof(last), "%Y-%m-%d %H:%M:%S", &tmv);
    }
    printf("enabled: %s\n", n->enabled ? "yes" : "no");
    printf("servers: %s\n", servers);
    printf("mode: unicast\n");
    printf("status: %s\n", n->status[0] ? n->status : (n->enabled ? "syncing" : "disabled"));
    printf("synced: %s\n", n->synced ? "yes" : "no");
    printf("server: %s\n", n->server_used[0] ? n->server_used : "-");
    printf("stratum: %d\n", n->stratum);
    printf("last-sync: %s\n", last);
}

static void print_ntp_server(void)
{
    rw_ntp *n = &g_cfg.ntp;
    int stratum = n->synced && n->stratum > 0 ?
                  (n->stratum >= 15 ? 15 : n->stratum + 1) : 3;

    printf("enabled: %s\n", n->server_enabled ? "yes" : "no");
    printf("status: %s\n", n->server_enabled ?
           (n->server_active ? "running" : "starting") : "stopped");
    printf("port: 123\n");
    printf("stratum: %d\n", n->server_enabled ? stratum : 0);
    printf("requests: %lu\n", n->server_requests);
}

static void print_snmp(void)
{
    rw_snmp *s = &g_cfg.snmp;

    printf("enabled: %s\n", s->enabled ? "yes" : "no");
    printf("port: %d\n", s->port);
    printf("community: %s\n", s->community[0] ? s->community : "-");
    printf("contact: %s\n", s->contact[0] ? s->contact : "-");
    printf("location: %s\n", s->location[0] ? s->location : "-");
}

int cmd_print(Menu *m, Args *a)
{
    parse_print_args(a);
    switch (m->id) {
    case M_ROOT:
        print_menu_help(m);
        printf("%s %s\n", RW_NAME, RW_VERSION);
        return 0;
    case M_INTERFACE:
        print_iface_table(-1);
        return 0;
    case M_IF_ETHERNET:
        print_ethernet_table();
        return 0;
    case M_IF_BRIDGE:
        print_bridge_table();
        return 0;
    case M_IF_BRIDGE_PORT:
        print_bport_table();
        return 0;
    case M_IF_VLAN:
        print_vlan_table();
        return 0;
    case M_IF_WIREGUARD:
        print_wireguard_table();
        return 0;
    case M_IF_WIREGUARD_PEER:
        print_wireguard_peer_table();
        return 0;
    case M_IP:
        print_addr_table();
        return 0;
    case M_IP_ADDRESS:
        print_addr_table();
        return 0;
    case M_IP_ROUTE:
        print_route_table();
        return 0;
    case M_IPV6:
    case M_IPV6_ADDRESS:
        print_ipv6_addr_table();
        return 0;
    case M_IPV6_ROUTE:
        print_ipv6_route_table();
        return 0;
    case M_IPV6_NEIGHBOR:
        print_ipv6_neighbor_table();
        return 0;
    case M_IPV6_FIREWALL:
    case M_IPV6_FW_FILTER:
        print_ipv6_filter_table();
        return 0;
    case M_IPV6_ND:
        print_ipv6_nd_table();
        return 0;
    case M_IPV6_DHCP_CLIENT:
        print_ipv6_dhcp_client_table();
        return 0;
    case M_IPV6_DHCP_SERVER:
        print_ipv6_dhcp_server_table();
        return 0;
    case M_IPV6_DHCP_SERVER_LEASE:
        print_ipv6_dhcp_server_lease_table();
        return 0;
    case M_IPV6_FW_NAT:
        print_ipv6_nat_table();
        return 0;
    case M_IP_POOL:
        print_pool_table();
        return 0;
    case M_IP_ARP:
        print_arp_table();
        return 0;
    case M_IP_FW_FILTER:
        print_filter_table();
        return 0;
    case M_IP_FW_NAT:
        print_nat_table();
        return 0;
    case M_IP_FW_ADDR_LIST:
        print_addr_list_table();
        return 0;
    case M_IP_DHCP_SERVER:
        print_dhcp_server_table();
        return 0;
    case M_IP_DHCP_SERVER_LEASE:
        print_dhcp_lease_table();
        return 0;
    case M_IP_DHCP_SERVER_NETWORK:
        print_dhcp_network_table();
        return 0;
    case M_IP_DHCP_SERVER_OPTION:
        print_dhcp_option_table();
        return 0;
    case M_IP_DHCP_SERVER_OPTION_SET:
        print_dhcp_option_set_table();
        return 0;
    case M_IP_DHCP_RELAY:
        print_dhcp_relay_table();
        return 0;
    case M_IP_DHCP_CLIENT:
        print_dhcp_client_table();
        return 0;
    case M_IP_DNS:
        print_dns();
        return 0;
    case M_IP_DNS_CACHE:
        services_dns_cache_print();
        return 0;
    case M_IP_DNS_STATIC:
        print_dns_static_table();
        return 0;
    case M_SYSTEM:
    case M_SYSTEM_RESOURCE:
        print_resource();
        return 0;
    case M_SYSTEM_IDENTITY:
        print_identity();
        return 0;
    case M_SYSTEM_CLOCK:
        print_clock();
        return 0;
    case M_SYSTEM_ROUTERBOARD:
        print_routerboard();
        return 0;
    case M_SYSTEM_LOGGING:
        print_logging();
        return 0;
    case M_SYSTEM_LOGGING_ACTION:
        print_log_actions();
        return 0;
    case M_SYSTEM_NTP_CLIENT:
        print_ntp_client();
        return 0;
    case M_SYSTEM_NTP_SERVER:
        print_ntp_server();
        return 0;
    case M_SYSTEM_BACKUP:
        print_backups();
        return 0;
    case M_SYSTEM_SCHEDULER:
        print_scheduler();
        return 0;
    case M_TOOL_NETWATCH:
        print_netwatch();
        return 0;
    case M_SNMP:
        print_snmp();
        return 0;
    case M_SYSTEM_WEB:
        print_web();
        return 0;
    case M_SYSTEM_WEB_CERT:
        print_web_cert();
        return 0;
    case M_SYSTEM_SSH:
        print_ssh();
        return 0;
    case M_SYSTEM_SSH_KEY:
        print_ssh_keys();
        return 0;
    case M_SYSTEM_LICENSE:
        print_license();
        return 0;
    case M_SYSTEM_PACKAGE:
    case M_SYSTEM_PACKAGE_UPDATE:
        print_update();
        return 0;
    case M_USER:
        print_user_table();
        return 0;
    case M_LOG:
        rw_log_print();
        return 0;
    default:
        print_menu_help(m);
        return 0;
    }
}

static int add_bridge(Args *a)
{
    const char *name = arg_get(a, "name");
    int ok, disabled;
    rw_iface *ifp;

    if (!license_has_feature("bridge")) {
        rw_license lic;

        license_snapshot(&lic);
        cli_fail("bridge requires a license with the bridge feature "
                 "(current access: %s, level: %s)",
                 lic.access, license_effective_level());
        return -1;
    }
    if (name == NULL || !is_valid_name(name, 15)) {
        cli_fail("name is required and must have 1-15 characters (a-z, 0-9, _-.)");
        return -1;
    }
    if (config_find_if(name) != NULL) {
        cli_fail("interface %s already exists", name);
        return -1;
    }
    if (net_bridge_create(name) != 0) {
        cli_fail("cannot create bridge %s: %s", name, strerror(errno));
        return -1;
    }
    ifp = config_add_if(name, RW_IF_BRIDGE);
    if (ifp == NULL) {
        net_bridge_delete(name);
        cli_fail("too many interfaces");
        return -1;
    }
    rw_strlcpy(ifp->osname, name, sizeof(ifp->osname));
    ifp->present = 1;
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok) {
        net_bridge_delete(name);
        config_del_if(ifp);
        return -1;
    }
    ifp->disabled = disabled;
    {
        int mtu = int_value(a, "mtu", 0, 68, 9000, &ok);
        if (!ok) {
            net_bridge_delete(name);
            config_del_if(ifp);
            return -1;
        }
        if (mtu > 0) {
            ifp->mtu = mtu;
            net_if_set_mtu(ifp->osname, mtu);
        }
    }
    if (disabled)
        net_if_down(ifp->osname);
    else
        net_if_up(ifp->osname);
    maybe_save();
    return 0;
}

static int add_bridge_port(Args *a)
{
    const char *bridge = arg_get(a, "bridge");
    const char *iface = arg_get(a, "interface");
    rw_iface *br, *ifp;
    int ok, disabled, i;

    if (!license_has_feature("bridge")) {
        rw_license lic;

        license_snapshot(&lic);
        cli_fail("bridge requires a license with the bridge feature "
                 "(current access: %s, level: %s)",
                 lic.access, license_effective_level());
        return -1;
    }
    if (bridge == NULL || iface == NULL) {
        cli_fail("bridge and interface are required");
        return -1;
    }
    br = config_find_if(bridge);
    ifp = config_find_if(iface);
    if (br == NULL || br->type != RW_IF_BRIDGE) {
        cli_fail("bridge %s does not exist", bridge);
        return -1;
    }
    if (ifp == NULL || !net_if_present(ifp->osname)) {
        cli_fail("interface %s does not exist", iface);
        return -1;
    }
    if (ifp == br) {
        cli_fail("cannot add a bridge to itself");
        return -1;
    }
    for (i = 0; i < g_cfg.nbports; i++) {
        if (!strcmp(g_cfg.bports[i].iface, iface)) {
            cli_fail("interface %s is already a bridge port", iface);
            return -1;
        }
    }
    if (g_cfg.nbports >= RW_MAX_BPORT) {
        cli_fail("too many bridge ports");
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (net_bridge_add_port(br->osname, ifp->osname) != 0) {
        cli_fail("cannot add %s to %s: %s", iface, bridge, strerror(errno));
        return -1;
    }
    memset(&g_cfg.bports[g_cfg.nbports], 0, sizeof(g_cfg.bports[0]));
    rw_strlcpy(g_cfg.bports[g_cfg.nbports].bridge, bridge,
               sizeof(g_cfg.bports[0].bridge));
    rw_strlcpy(g_cfg.bports[g_cfg.nbports].iface, iface,
               sizeof(g_cfg.bports[0].iface));
    g_cfg.bports[g_cfg.nbports].disabled = disabled;
    g_cfg.nbports++;
    if (disabled)
        net_if_down(ifp->osname);
    maybe_save();
    return 0;
}

static int add_vlan(Args *a)
{
    const char *name = arg_get(a, "name");
    const char *parent = arg_get(a, "interface");
    int ok, vid, disabled;
    rw_iface *ifp, *par;

    if (!license_has_feature("vlan")) {
        rw_license lic;

        license_snapshot(&lic);
        cli_fail("vlan requires a license with the vlan feature "
                 "(current access: %s, level: %s)",
                 lic.access, license_effective_level());
        return -1;
    }
    if (name == NULL || !is_valid_name(name, 15)) {
        cli_fail("name is required and must have 1-15 characters");
        return -1;
    }
    if (parent == NULL) {
        cli_fail("interface is required");
        return -1;
    }
    vid = int_value(a, "vlan-id", 0, 1, 4094, &ok);
    if (!ok || vid == 0) {
        cli_fail("vlan-id must be 1-4094");
        return -1;
    }
    if (config_find_if(name) != NULL) {
        cli_fail("interface %s already exists", name);
        return -1;
    }
    par = config_find_if(parent);
    if (par == NULL || !net_if_present(par->osname)) {
        cli_fail("parent interface %s does not exist", parent);
        return -1;
    }
    if (net_vlan_create(par->osname, vid, name) != 0) {
        cli_fail("cannot create VLAN %s: %s", name, strerror(errno));
        return -1;
    }
    ifp = config_add_if(name, RW_IF_VLAN);
    if (ifp == NULL) {
        net_vlan_delete(name);
        cli_fail("too many interfaces");
        return -1;
    }
    rw_strlcpy(ifp->osname, name, sizeof(ifp->osname));
    rw_strlcpy(ifp->parent, parent, sizeof(ifp->parent));
    ifp->vlan_id = vid;
    ifp->present = 1;
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok) {
        net_vlan_delete(name);
        config_del_if(ifp);
        return -1;
    }
    ifp->disabled = disabled;
    {
        int mtu = int_value(a, "mtu", 0, 68, 9000, &ok);
        if (!ok) {
            net_vlan_delete(name);
            config_del_if(ifp);
            return -1;
        }
        if (mtu > 0) {
            ifp->mtu = mtu;
            net_if_set_mtu(ifp->osname, mtu);
        }
    }
    if (disabled)
        net_if_down(ifp->osname);
    else
        net_if_up(ifp->osname);
    maybe_save();
    return 0;
}

static int add_address(Args *a)
{
    const char *address = arg_get(a, "address");
    const char *iface = arg_get(a, "interface");
    const char *comment = arg_get(a, "comment");
    rw_iface *ifp;
    int ok, disabled, i;
    char err[128];

    if (address == NULL || iface == NULL) {
        cli_fail("address and interface are required");
        return -1;
    }
    if (!is_cidr(address)) {
        cli_fail("bad address: %s", address);
        return -1;
    }
    ifp = config_find_if(iface);
    if (ifp == NULL) {
        cli_fail("interface %s does not exist", iface);
        return -1;
    }
    for (i = 0; i < g_cfg.naddrs; i++) {
        if (!strcmp(g_cfg.addrs[i].address, address) &&
            !strcmp(g_cfg.addrs[i].iface, iface)) {
            cli_fail("address %s already exists on %s", address, iface);
            return -1;
        }
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (g_cfg.naddrs >= RW_MAX_ADDR) {
        cli_fail("too many addresses");
        return -1;
    }
    if (!disabled) {
        if (net_ip_add(ifp->osname, address, err, sizeof(err)) != 0) {
            cli_fail("cannot add address: %s", err);
            return -1;
        }
    }
    memset(&g_cfg.addrs[g_cfg.naddrs], 0, sizeof(g_cfg.addrs[0]));
    rw_strlcpy(g_cfg.addrs[g_cfg.naddrs].address, address,
               sizeof(g_cfg.addrs[0].address));
    rw_strlcpy(g_cfg.addrs[g_cfg.naddrs].iface, iface,
               sizeof(g_cfg.addrs[0].iface));
    if (comment)
        rw_strlcpy(g_cfg.addrs[g_cfg.naddrs].comment, comment,
                   sizeof(g_cfg.addrs[0].comment));
    g_cfg.addrs[g_cfg.naddrs].disabled = disabled;
    g_cfg.naddrs++;
    maybe_save();
    return 0;
}

static int route_parse_check_gateway(const char *s, char out[16])
{
    if (s == NULL || s[0] == '\0' || !strcmp(s, "none")) {
        out[0] = '\0';
        return 0;
    }
    if (!strcmp(s, "ping")) {
        rw_strlcpy(out, "ping", 16);
        return 0;
    }
    return -1;
}

static int route_validate(const rw_route *r)
{
    if (!is_cidr(r->dst)) {
        cli_fail("bad dst-address: %s", r->dst);
        return -1;
    }
    if (r->distance < 1 || r->distance > 255) {
        cli_fail("bad distance: %d (use 1-255)", r->distance);
        return -1;
    }
    if (r->blackhole) {
        if (r->gateway[0]) {
            cli_fail("blackhole route does not take gateway");
            return -1;
        }
        if (r->iface[0]) {
            cli_fail("blackhole route does not take interface");
            return -1;
        }
        if (!strcmp(r->check_gateway, "ping")) {
            cli_fail("blackhole route does not support check-gateway=ping");
            return -1;
        }
        return 0;
    }
    if (!r->gateway[0]) {
        cli_fail("gateway is required");
        return -1;
    }
    if (is_ipv4(r->gateway)) {
        if (r->iface[0] && config_find_if(r->iface) == NULL) {
            cli_fail("interface %s does not exist", r->iface);
            return -1;
        }
    } else {
        if (config_find_if(r->gateway) == NULL) {
            cli_fail("bad gateway: %s", r->gateway);
            return -1;
        }
        if (r->iface[0]) {
            cli_fail("gateway must be an IPv4 address when interface is set");
            return -1;
        }
        if (!strcmp(r->check_gateway, "ping")) {
            cli_fail("check-gateway=ping needs an IPv4 gateway");
            return -1;
        }
    }
    return 0;
}

static int route_fill_from_args(const rw_route *old, Args *a, rw_route *out)
{
    const char *v;
    int ok;

    *out = *old;
    if ((v = arg_get(a, "dst-address")) != NULL)
        rw_strlcpy(out->dst, v, sizeof(out->dst));
    if ((v = arg_get(a, "gateway")) != NULL)
        rw_strlcpy(out->gateway, v, sizeof(out->gateway));
    if ((v = arg_get(a, "interface")) != NULL)
        rw_strlcpy(out->iface, v, sizeof(out->iface));
    if (arg_get(a, "distance") != NULL) {
        out->distance = int_value(a, "distance", 1, 1, 255, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "check-gateway")) != NULL) {
        if (route_parse_check_gateway(v, out->check_gateway) != 0) {
            cli_fail("bad check-gateway: %s (use ping or none)", v);
            return -1;
        }
    }
    if (arg_get(a, "blackhole") != NULL) {
        out->blackhole = bool_value(a, "blackhole", 0, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "disabled") != NULL) {
        out->disabled = bool_value(a, "disabled", 0, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "comment")) != NULL)
        rw_strlcpy(out->comment, v, sizeof(out->comment));
    return route_validate(out);
}

static int add_route(Args *a)
{
    rw_route base, neu;

    memset(&base, 0, sizeof(base));
    base.distance = 1;
    base.reachable = 1;
    rw_strlcpy(base.dst, "0.0.0.0/0", sizeof(base.dst));
    if (route_fill_from_args(&base, a, &neu) != 0)
        return -1;
    if (g_cfg.nroutes >= RW_MAX_ROUTE) {
        cli_fail("too many routes");
        return -1;
    }
    neu.dynamic = 0;
    neu.owner[0] = '\0';
    neu.active = 0;
    neu.probe_fail = 0;
    neu.reachable = !strcmp(neu.check_gateway, "ping") ? 0 : 1;
    g_cfg.routes[g_cfg.nroutes] = neu;
    g_cfg.nroutes++;
    if (!g_cli_replaying && config_apply_routes() != 0) {
        g_cfg.nroutes--;
        config_apply_routes();
        cli_fail("cannot add route");
        return -1;
    }
    maybe_save();
    return 0;
}

static int valid_proto(const char *p)
{
    return p[0] == '\0' || !strcmp(p, "tcp") || !strcmp(p, "udp") ||
           !strcmp(p, "icmp") || !strcmp(p, "any");
}

static int valid_proto6(const char *p)
{
    return p[0] == '\0' || !strcmp(p, "tcp") || !strcmp(p, "udp") ||
           !strcmp(p, "icmpv6") || !strcmp(p, "any");
}

/* Normalize a comma separated connection-state list to lowercase, e.g.
 * "established,related". An empty input clears the list. Returns 0 on
 * success and -1 on an unknown or empty token. */
static int normalize_conn_state(const char *in, char *out, size_t outn)
{
    static const char *allowed[] = {
        "new", "established", "related", "invalid", "untracked", NULL
    };
    char buf[64], *tok, *save = NULL;
    size_t used = 0;

    if (outn == 0)
        return -1;
    out[0] = '\0';
    if (in == NULL || in[0] == '\0')
        return 0;
    if (strlen(in) >= sizeof(buf))
        return -1;
    rw_strlcpy(buf, in, sizeof(buf));
    for (tok = strtok_r(buf, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        char low[16];
        size_t i, len = strlen(tok);

        if (len == 0 || len >= sizeof(low))
            return -1;
        for (i = 0; i <= len; i++)
            low[i] = (char)tolower((unsigned char)tok[i]);
        for (i = 0; allowed[i] != NULL; i++) {
            if (!strcmp(low, allowed[i]))
                break;
        }
        if (allowed[i] == NULL)
            return -1;
        if (used + (used ? 1u : 0u) + len + 1 > outn)
            return -1;
        if (used > 0)
            out[used++] = ',';
        memcpy(out + used, low, len);
        used += len;
        out[used] = '\0';
    }
    return used > 0 ? 0 : -1;
}

static int parse_port_number(const char *s, long *out)
{
    long v = 0;

    if (s == NULL || s[0] == '\0')
        return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return -1;
        v = v * 10 + (*s - '0');
        if (v > 65535)
            return -1;
    }
    if (v < 1)
        return -1;
    *out = v;
    return 0;
}

static int valid_port_spec(const char *s)
{
    char tmp[16];
    char *dash;
    long a, b;

    if (s == NULL || strlen(s) >= sizeof(tmp))
        return 0;
    rw_strlcpy(tmp, s, sizeof(tmp));
    dash = strchr(tmp, '-');
    if (dash != NULL) {
        *dash = '\0';
        if (parse_port_number(tmp, &a) != 0 ||
            parse_port_number(dash + 1, &b) != 0 || a > b)
            return 0;
        return 1;
    }
    return parse_port_number(tmp, &a) == 0;
}

static int nat_rule_check(const rw_nat *r, char *err, size_t errn)
{
    if (strcmp(r->chain, "srcnat") && strcmp(r->chain, "dstnat")) {
        snprintf(err, errn, "bad chain: %s", r->chain);
        return -1;
    }
    if (strcmp(r->action, "masquerade") && strcmp(r->action, "src-nat") &&
        strcmp(r->action, "dst-nat")) {
        snprintf(err, errn, "bad action: %s", r->action);
        return -1;
    }
    if (!strcmp(r->action, "masquerade") && strcmp(r->chain, "srcnat")) {
        snprintf(err, errn, "masquerade needs chain=srcnat");
        return -1;
    }
    if (!strcmp(r->action, "src-nat") && strcmp(r->chain, "srcnat")) {
        snprintf(err, errn, "src-nat needs chain=srcnat");
        return -1;
    }
    if (!strcmp(r->action, "dst-nat") && strcmp(r->chain, "dstnat")) {
        snprintf(err, errn, "dst-nat needs chain=dstnat");
        return -1;
    }
    if (r->src[0] && !is_cidr(r->src)) {
        snprintf(err, errn, "bad src-address: %s", r->src);
        return -1;
    }
    if (r->dst[0] && !is_cidr(r->dst)) {
        snprintf(err, errn, "bad dst-address: %s", r->dst);
        return -1;
    }
    if (r->src_list[0] && !is_valid_name(r->src_list, 63)) {
        snprintf(err, errn, "bad src-address-list: %s", r->src_list);
        return -1;
    }
    if (r->dst_list[0] && !is_valid_name(r->dst_list, 63)) {
        snprintf(err, errn, "bad dst-address-list: %s", r->dst_list);
        return -1;
    }
    if (r->proto[0] && !valid_proto(r->proto)) {
        snprintf(err, errn, "bad protocol: %s", r->proto);
        return -1;
    }
    if (r->dst_port[0]) {
        if (strcmp(r->proto, "tcp") && strcmp(r->proto, "udp")) {
            snprintf(err, errn, "dst-port needs protocol=tcp or protocol=udp");
            return -1;
        }
        if (!valid_port_spec(r->dst_port)) {
            snprintf(err, errn, "bad dst-port: %s", r->dst_port);
            return -1;
        }
    }
    if (r->in_if[0] && config_find_if(r->in_if) == NULL) {
        snprintf(err, errn, "interface %s does not exist", r->in_if);
        return -1;
    }
    if (r->in_if[0] && strcmp(r->chain, "dstnat")) {
        snprintf(err, errn, "in-interface needs chain=dstnat");
        return -1;
    }
    if (r->out_if[0] && config_find_if(r->out_if) == NULL) {
        snprintf(err, errn, "interface %s does not exist", r->out_if);
        return -1;
    }
    if (r->out_if[0] && strcmp(r->chain, "srcnat")) {
        snprintf(err, errn, "out-interface needs chain=srcnat");
        return -1;
    }
    if (!strcmp(r->action, "masquerade")) {
        if (r->to_addr[0] || r->to_port[0]) {
            snprintf(err, errn, "masquerade does not take to-addresses or to-ports");
            return -1;
        }
    } else {
        if (!r->to_addr[0]) {
            snprintf(err, errn, "to-addresses is required for %s", r->action);
            return -1;
        }
        if (!is_ipv4(r->to_addr)) {
            snprintf(err, errn, "bad to-addresses: %s", r->to_addr);
            return -1;
        }
        if (!strcmp(r->action, "src-nat") && r->to_port[0]) {
            snprintf(err, errn, "to-ports is only valid for dst-nat");
            return -1;
        }
        if (r->to_port[0]) {
            if (strcmp(r->proto, "tcp") && strcmp(r->proto, "udp")) {
                snprintf(err, errn, "to-ports needs protocol=tcp or protocol=udp");
                return -1;
            }
            if (!r->dst_port[0]) {
                snprintf(err, errn, "to-ports needs dst-port");
                return -1;
            }
            if (!valid_port_spec(r->to_port)) {
                snprintf(err, errn, "bad to-ports: %s", r->to_port);
                return -1;
            }
        }
    }
    return 0;
}

static int add_filter(Args *a)
{
    const char *chain = arg_get(a, "chain");
    const char *action = arg_get(a, "action");
    const char *src = arg_get(a, "src-address");
    const char *dst = arg_get(a, "dst-address");
    const char *src_list = arg_get(a, "src-address-list");
    const char *dst_list = arg_get(a, "dst-address-list");
    const char *proto = arg_get(a, "protocol");
    const char *port = arg_get(a, "dst-port");
    const char *in_if = arg_get(a, "in-interface");
    const char *out_if = arg_get(a, "out-interface");
    const char *conn_state = arg_get(a, "connection-state");
    const char *comment = arg_get(a, "comment");
    char state_norm[64];
    int ok, disabled;

    if (chain == NULL || action == NULL) {
        cli_fail("chain and action are required");
        return -1;
    }
    if (strcmp(chain, "input") && strcmp(chain, "forward") && strcmp(chain, "output")) {
        cli_fail("bad chain: %s", chain);
        return -1;
    }
    if (strcmp(action, "accept") && strcmp(action, "drop") && strcmp(action, "reject")) {
        cli_fail("bad action: %s", action);
        return -1;
    }
    if (normalize_conn_state(conn_state, state_norm, sizeof(state_norm)) != 0) {
        cli_fail("bad connection-state: %s", conn_state ? conn_state : "");
        return -1;
    }
    if (src != NULL && src[0] && !is_cidr(src)) {
        cli_fail("bad src-address: %s", src);
        return -1;
    }
    if (dst != NULL && dst[0] && !is_cidr(dst)) {
        cli_fail("bad dst-address: %s", dst);
        return -1;
    }
    if (src_list != NULL && src_list[0] && !is_valid_name(src_list, 63)) {
        cli_fail("bad src-address-list: %s", src_list);
        return -1;
    }
    if (dst_list != NULL && dst_list[0] && !is_valid_name(dst_list, 63)) {
        cli_fail("bad dst-address-list: %s", dst_list);
        return -1;
    }
    if (proto != NULL && proto[0] && !valid_proto(proto)) {
        cli_fail("bad protocol: %s", proto);
        return -1;
    }
    if (port != NULL && port[0] && (!proto || (strcmp(proto, "tcp") && strcmp(proto, "udp")))) {
        cli_fail("dst-port needs protocol=tcp or protocol=udp");
        return -1;
    }
    if (in_if != NULL && in_if[0] && config_find_if(in_if) == NULL) {
        cli_fail("interface %s does not exist", in_if);
        return -1;
    }
    if (out_if != NULL && out_if[0] && config_find_if(out_if) == NULL) {
        cli_fail("interface %s does not exist", out_if);
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (g_cfg.nfilters >= RW_MAX_FILTER) {
        cli_fail("too many firewall rules");
        return -1;
    }
    memset(&g_cfg.filters[g_cfg.nfilters], 0, sizeof(g_cfg.filters[0]));
    {
        rw_filter *r = &g_cfg.filters[g_cfg.nfilters];
        rw_strlcpy(r->chain, chain, sizeof(r->chain));
        rw_strlcpy(r->action, action, sizeof(r->action));
        if (src) rw_strlcpy(r->src, src, sizeof(r->src));
        if (dst) rw_strlcpy(r->dst, dst, sizeof(r->dst));
        if (src_list) rw_strlcpy(r->src_list, src_list, sizeof(r->src_list));
        if (dst_list) rw_strlcpy(r->dst_list, dst_list, sizeof(r->dst_list));
        if (proto && strcmp(proto, "any")) rw_strlcpy(r->proto, proto, sizeof(r->proto));
        if (port) rw_strlcpy(r->dst_port, port, sizeof(r->dst_port));
        if (in_if) rw_strlcpy(r->in_if, in_if, sizeof(r->in_if));
        if (out_if) rw_strlcpy(r->out_if, out_if, sizeof(r->out_if));
        if (state_norm[0]) rw_strlcpy(r->conn_state, state_norm, sizeof(r->conn_state));
        if (comment) rw_strlcpy(r->comment, comment, sizeof(r->comment));
        r->disabled = disabled;
    }
    g_cfg.nfilters++;
    config_apply_firewall();
    maybe_save();
    return 0;
}

static int ipv6_route_valid(const rw_ipv6_route *r)
{
    if (!is_ipv6_cidr(r->dst)) {
        cli_fail("bad dst-address: %s", r->dst);
        return -1;
    }
    if (r->gateway[0] && !is_ipv6_addr(r->gateway)) {
        cli_fail("bad IPv6 gateway: %s", r->gateway);
        return -1;
    }
    if (!r->gateway[0] && !r->iface[0]) {
        cli_fail("gateway or interface is required");
        return -1;
    }
    if (r->iface[0] && config_find_if(r->iface) == NULL) {
        cli_fail("interface %s does not exist", r->iface);
        return -1;
    }
    if (r->distance < 1 || r->distance > 255) {
        cli_fail("distance is out of range (1..255)");
        return -1;
    }
    return 0;
}

static int add_ipv6_address(Args *a)
{
    const char *address = arg_get(a, "address");
    const char *iface = arg_get(a, "interface");
    const char *comment = arg_get(a, "comment");
    rw_iface *ifp;
    int ok, disabled, i, slaac;

    if (address == NULL || iface == NULL) {
        cli_fail("address and interface are required");
        return -1;
    }
    if (!is_ipv6_cidr(address)) {
        cli_fail("bad IPv6 address: %s", address);
        return -1;
    }
    ifp = config_find_if(iface);
    if (ifp == NULL) {
        cli_fail("interface %s does not exist", iface);
        return -1;
    }
    for (i = 0; i < g_cfg.nipv6_addrs; i++) {
        if (!strcmp(g_cfg.ipv6_addrs[i].address, address) &&
            !strcmp(g_cfg.ipv6_addrs[i].iface, iface)) {
            cli_fail("address %s already exists on %s", address, iface);
            return -1;
        }
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    slaac = bool_value(a, "slaac", 0, &ok);
    if (!ok)
        return -1;
    if (g_cfg.nipv6_addrs >= RW_MAX_IPV6_ADDR) {
        cli_fail("too many addresses");
        return -1;
    }
    memset(&g_cfg.ipv6_addrs[g_cfg.nipv6_addrs], 0,
           sizeof(g_cfg.ipv6_addrs[0]));
    rw_strlcpy(g_cfg.ipv6_addrs[g_cfg.nipv6_addrs].address, address,
               sizeof(g_cfg.ipv6_addrs[0].address));
    rw_strlcpy(g_cfg.ipv6_addrs[g_cfg.nipv6_addrs].iface, iface,
               sizeof(g_cfg.ipv6_addrs[0].iface));
    if (comment)
        rw_strlcpy(g_cfg.ipv6_addrs[g_cfg.nipv6_addrs].comment, comment,
                   sizeof(g_cfg.ipv6_addrs[0].comment));
    g_cfg.ipv6_addrs[g_cfg.nipv6_addrs].disabled = disabled;
    g_cfg.ipv6_addrs[g_cfg.nipv6_addrs].slaac = slaac;
    g_cfg.nipv6_addrs++;
    if (!g_cli_replaying && config_apply_ipv6() != 0) {
        g_cfg.nipv6_addrs--;
        config_apply_ipv6();
        cli_fail("cannot add IPv6 address: %s", address);
        return -1;
    }
    maybe_save();
    return 0;
}

static int add_ipv6_route(Args *a)
{
    const char *dst = arg_get(a, "dst-address");
    const char *gateway = arg_get(a, "gateway");
    const char *iface = arg_get(a, "interface");
    const char *comment = arg_get(a, "comment");
    const char *cg = arg_get(a, "check-gateway");
    rw_ipv6_route r;
    int ok, i;

    if (dst == NULL) {
        cli_fail("dst-address is required");
        return -1;
    }
    if (g_cfg.nipv6_routes >= RW_MAX_IPV6_ROUTE) {
        cli_fail("too many routes");
        return -1;
    }
    memset(&r, 0, sizeof(r));
    rw_strlcpy(r.dst, dst, sizeof(r.dst));
    if (gateway != NULL && strcmp(gateway, "::") != 0)
        rw_strlcpy(r.gateway, gateway, sizeof(r.gateway));
    if (iface != NULL)
        rw_strlcpy(r.iface, iface, sizeof(r.iface));
    if (comment != NULL)
        rw_strlcpy(r.comment, comment, sizeof(r.comment));
    r.distance = int_value(a, "distance", 1, 1, 255, &ok);
    if (!ok)
        return -1;
    r.disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (cg != NULL) {
        if (route_parse_check_gateway(cg, r.check_gateway) != 0) {
            cli_fail("bad check-gateway: %s (use ping or none)", cg);
            return -1;
        }
    }
    if (ipv6_route_valid(&r) != 0)
        return -1;
    if (!strcmp(r.check_gateway, "ping") && r.gateway[0] == '\0') {
        cli_fail("check-gateway=ping needs an IPv6 gateway");
        return -1;
    }
    for (i = 0; i < g_cfg.nipv6_routes; i++) {
        rw_ipv6_route *e = &g_cfg.ipv6_routes[i];
        if (!strcmp(e->dst, r.dst) && !strcmp(e->gateway, r.gateway) &&
            !strcmp(e->iface, r.iface) && e->distance == r.distance) {
            cli_fail("route %s via %s already exists", r.dst,
                     r.gateway[0] ? r.gateway : r.iface);
            return -1;
        }
    }
    r.reachable = !strcmp(r.check_gateway, "ping") ? 0 : 1;
    r.active = 0;
    g_cfg.ipv6_routes[g_cfg.nipv6_routes++] = r;
    if (!g_cli_replaying && config_apply_ipv6() != 0) {
        g_cfg.nipv6_routes--;
        config_apply_ipv6();
        cli_fail("cannot add IPv6 route: %s", r.dst);
        return -1;
    }
    maybe_save();
    return 0;
}

static int set_ipv6_addresses(Args *a)
{
    rw_ipv6_addr *snap;
    int nums[RW_MAX_IPV6_ADDR];
    int n = parse_item_numbers(a, nums, RW_MAX_IPV6_ADDR);
    int j, ok;

    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    snap = malloc(sizeof(g_cfg.ipv6_addrs));
    if (snap == NULL) {
        cli_fail("out of memory");
        return -1;
    }
    memcpy(snap, g_cfg.ipv6_addrs, sizeof(g_cfg.ipv6_addrs));
    for (j = 0; j < n; j++) {
        int idx = nums[j];
        const char *v;
        rw_ipv6_addr *ad;

        if (idx < 0 || idx >= g_cfg.nipv6_addrs) {
            memcpy(g_cfg.ipv6_addrs, snap, sizeof(g_cfg.ipv6_addrs));
            free(snap);
            cli_fail("no such address %d", idx);
            return -1;
        }
        ad = &g_cfg.ipv6_addrs[idx];
        if ((v = arg_get(a, "address")) != NULL) {
            if (!is_ipv6_cidr(v)) {
                memcpy(g_cfg.ipv6_addrs, snap, sizeof(g_cfg.ipv6_addrs));
                free(snap);
                cli_fail("bad IPv6 address: %s", v);
                return -1;
            }
            rw_strlcpy(ad->address, v, sizeof(ad->address));
        }
        if ((v = arg_get(a, "interface")) != NULL) {
            if (config_find_if(v) == NULL) {
                memcpy(g_cfg.ipv6_addrs, snap, sizeof(g_cfg.ipv6_addrs));
                free(snap);
                cli_fail("interface %s does not exist", v);
                return -1;
            }
            rw_strlcpy(ad->iface, v, sizeof(ad->iface));
        }
        if (arg_get(a, "disabled") != NULL) {
            ad->disabled = bool_value(a, "disabled", ad->disabled, &ok);
            if (!ok) {
                memcpy(g_cfg.ipv6_addrs, snap, sizeof(g_cfg.ipv6_addrs));
                free(snap);
                return -1;
            }
        }
        if (arg_get(a, "slaac") != NULL) {
            ad->slaac = bool_value(a, "slaac", ad->slaac, &ok);
            if (!ok) {
                memcpy(g_cfg.ipv6_addrs, snap, sizeof(g_cfg.ipv6_addrs));
                free(snap);
                return -1;
            }
        }
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(ad->comment, v, sizeof(ad->comment));
    }
    if (!g_cli_replaying && config_apply_ipv6() != 0) {
        memcpy(g_cfg.ipv6_addrs, snap, sizeof(g_cfg.ipv6_addrs));
        config_apply_ipv6();
        free(snap);
        cli_fail("cannot change IPv6 address");
        return -1;
    }
    free(snap);
    maybe_save();
    return 0;
}

static int set_ipv6_routes(Args *a)
{
    rw_ipv6_route *snap;
    int nums[RW_MAX_IPV6_ROUTE];
    int n = parse_item_numbers(a, nums, RW_MAX_IPV6_ROUTE);
    int j, ok;

    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    snap = malloc(sizeof(g_cfg.ipv6_routes));
    if (snap == NULL) {
        cli_fail("out of memory");
        return -1;
    }
    memcpy(snap, g_cfg.ipv6_routes, sizeof(g_cfg.ipv6_routes));
    for (j = 0; j < n; j++) {
        int idx = nums[j];
        const char *v;
        rw_ipv6_route *r;

        if (idx < 0 || idx >= g_cfg.nipv6_routes) {
            memcpy(g_cfg.ipv6_routes, snap, sizeof(g_cfg.ipv6_routes));
            free(snap);
            cli_fail("no such route %d", idx);
            return -1;
        }
        r = &g_cfg.ipv6_routes[idx];
        if ((v = arg_get(a, "dst-address")) != NULL)
            rw_strlcpy(r->dst, v, sizeof(r->dst));
        if ((v = arg_get(a, "gateway")) != NULL)
            rw_strlcpy(r->gateway, strcmp(v, "::") ? v : "", sizeof(r->gateway));
        if ((v = arg_get(a, "interface")) != NULL)
            rw_strlcpy(r->iface, v, sizeof(r->iface));
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(r->comment, v, sizeof(r->comment));
        if (arg_get(a, "distance") != NULL) {
            r->distance = int_value(a, "distance", r->distance, 1, 255, &ok);
            if (!ok) {
                memcpy(g_cfg.ipv6_routes, snap, sizeof(g_cfg.ipv6_routes));
                free(snap);
                return -1;
            }
        }
        if (arg_get(a, "disabled") != NULL) {
            r->disabled = bool_value(a, "disabled", r->disabled, &ok);
            if (!ok) {
                memcpy(g_cfg.ipv6_routes, snap, sizeof(g_cfg.ipv6_routes));
                free(snap);
                return -1;
            }
        }
        if ((v = arg_get(a, "check-gateway")) != NULL) {
            if (route_parse_check_gateway(v, r->check_gateway) != 0) {
                memcpy(g_cfg.ipv6_routes, snap, sizeof(g_cfg.ipv6_routes));
                free(snap);
                cli_fail("bad check-gateway: %s (use ping or none)", v);
                return -1;
            }
        }
        if (ipv6_route_valid(r) != 0 ||
            (!strcmp(r->check_gateway, "ping") && r->gateway[0] == '\0')) {
            if (!strcmp(r->check_gateway, "ping") && r->gateway[0] == '\0')
                cli_fail("check-gateway=ping needs an IPv6 gateway");
            memcpy(g_cfg.ipv6_routes, snap, sizeof(g_cfg.ipv6_routes));
            free(snap);
            return -1;
        }
        r->active = 0;
        r->probe_fail = 0;
        r->reachable = !strcmp(r->check_gateway, "ping") ? 0 : 1;
    }
    if (!g_cli_replaying && config_apply_ipv6() != 0) {
        memcpy(g_cfg.ipv6_routes, snap, sizeof(g_cfg.ipv6_routes));
        config_apply_ipv6();
        free(snap);
        cli_fail("cannot change IPv6 route");
        return -1;
    }
    free(snap);
    maybe_save();
    return 0;
}

static int add_ipv6_filter(Args *a)
{
    const char *chain = arg_get(a, "chain");
    const char *action = arg_get(a, "action");
    const char *src = arg_get(a, "src-address");
    const char *dst = arg_get(a, "dst-address");
    const char *proto = arg_get(a, "protocol");
    const char *port = arg_get(a, "dst-port");
    const char *in_if = arg_get(a, "in-interface");
    const char *out_if = arg_get(a, "out-interface");
    const char *conn_state = arg_get(a, "connection-state");
    const char *comment = arg_get(a, "comment");
    char state_norm[64];
    int ok, disabled;

    if (chain == NULL || action == NULL) {
        cli_fail("chain and action are required");
        return -1;
    }
    if (strcmp(chain, "input") && strcmp(chain, "forward") && strcmp(chain, "output")) {
        cli_fail("bad chain: %s", chain);
        return -1;
    }
    if (strcmp(action, "accept") && strcmp(action, "drop") && strcmp(action, "reject")) {
        cli_fail("bad action: %s", action);
        return -1;
    }
    if (normalize_conn_state(conn_state, state_norm, sizeof(state_norm)) != 0) {
        cli_fail("bad connection-state: %s", conn_state ? conn_state : "");
        return -1;
    }
    if (src != NULL && src[0] && !is_ipv6_cidr(src)) {
        cli_fail("bad IPv6 src-address: %s", src);
        return -1;
    }
    if (dst != NULL && dst[0] && !is_ipv6_cidr(dst)) {
        cli_fail("bad IPv6 dst-address: %s", dst);
        return -1;
    }
    if (proto != NULL && proto[0] && !valid_proto6(proto)) {
        cli_fail("bad protocol: %s", proto);
        return -1;
    }
    if (port != NULL && port[0] &&
        (!proto || (strcmp(proto, "tcp") && strcmp(proto, "udp")))) {
        cli_fail("dst-port needs protocol=tcp or protocol=udp");
        return -1;
    }
    if (in_if != NULL && in_if[0] && config_find_if(in_if) == NULL) {
        cli_fail("interface %s does not exist", in_if);
        return -1;
    }
    if (out_if != NULL && out_if[0] && config_find_if(out_if) == NULL) {
        cli_fail("interface %s does not exist", out_if);
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (g_cfg.nipv6_filters >= RW_MAX_IPV6_FILTER) {
        cli_fail("too many IPv6 firewall rules");
        return -1;
    }
    memset(&g_cfg.ipv6_filters[g_cfg.nipv6_filters], 0,
           sizeof(g_cfg.ipv6_filters[0]));
    {
        rw_filter *r = &g_cfg.ipv6_filters[g_cfg.nipv6_filters];
        rw_strlcpy(r->chain, chain, sizeof(r->chain));
        rw_strlcpy(r->action, action, sizeof(r->action));
        if (src) rw_strlcpy(r->src, src, sizeof(r->src));
        if (dst) rw_strlcpy(r->dst, dst, sizeof(r->dst));
        if (proto && strcmp(proto, "any"))
            rw_strlcpy(r->proto, proto, sizeof(r->proto));
        if (port) rw_strlcpy(r->dst_port, port, sizeof(r->dst_port));
        if (in_if) rw_strlcpy(r->in_if, in_if, sizeof(r->in_if));
        if (out_if) rw_strlcpy(r->out_if, out_if, sizeof(r->out_if));
        if (state_norm[0]) rw_strlcpy(r->conn_state, state_norm, sizeof(r->conn_state));
        if (comment) rw_strlcpy(r->comment, comment, sizeof(r->comment));
        r->disabled = disabled;
    }
    g_cfg.nipv6_filters++;
    config_apply_ipv6_firewall();
    maybe_save();
    return 0;
}

static int set_ipv6_filters(Args *a)
{
    int nums[RW_MAX_IPV6_FILTER];
    int n = parse_item_numbers(a, nums, RW_MAX_IPV6_FILTER);
    int i, ok;

    if (n <= 0) {
        cli_fail("no rule specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_filter *r;
        const char *v;

        if (nums[i] < 0 || nums[i] >= g_cfg.nipv6_filters) {
            cli_fail("no such rule %d", nums[i]);
            return -1;
        }
        r = &g_cfg.ipv6_filters[nums[i]];
        if ((v = arg_get(a, "chain")) != NULL) {
            if (strcmp(v, "input") && strcmp(v, "forward") && strcmp(v, "output")) {
                cli_fail("bad chain: %s", v);
                return -1;
            }
            rw_strlcpy(r->chain, v, sizeof(r->chain));
        }
        if ((v = arg_get(a, "action")) != NULL) {
            if (strcmp(v, "accept") && strcmp(v, "drop") && strcmp(v, "reject")) {
                cli_fail("bad action: %s", v);
                return -1;
            }
            rw_strlcpy(r->action, v, sizeof(r->action));
        }
        if ((v = arg_get(a, "src-address")) != NULL) {
            if (v[0] && !is_ipv6_cidr(v)) {
                cli_fail("bad IPv6 src-address: %s", v);
                return -1;
            }
            rw_strlcpy(r->src, v, sizeof(r->src));
        }
        if ((v = arg_get(a, "dst-address")) != NULL) {
            if (v[0] && !is_ipv6_cidr(v)) {
                cli_fail("bad IPv6 dst-address: %s", v);
                return -1;
            }
            rw_strlcpy(r->dst, v, sizeof(r->dst));
        }
        if ((v = arg_get(a, "protocol")) != NULL) {
            if (v[0] && !valid_proto6(v)) {
                cli_fail("bad protocol: %s", v);
                return -1;
            }
            rw_strlcpy(r->proto, strcmp(v, "any") ? v : "", sizeof(r->proto));
        }
        if ((v = arg_get(a, "dst-port")) != NULL) {
            if (v[0] && strcmp(r->proto, "tcp") && strcmp(r->proto, "udp")) {
                cli_fail("dst-port needs protocol=tcp or protocol=udp");
                return -1;
            }
            rw_strlcpy(r->dst_port, v, sizeof(r->dst_port));
        }
        if ((v = arg_get(a, "in-interface")) != NULL) {
            if (v[0] && config_find_if(v) == NULL) {
                cli_fail("interface %s does not exist", v);
                return -1;
            }
            rw_strlcpy(r->in_if, v, sizeof(r->in_if));
        }
        if ((v = arg_get(a, "out-interface")) != NULL) {
            if (v[0] && config_find_if(v) == NULL) {
                cli_fail("interface %s does not exist", v);
                return -1;
            }
            rw_strlcpy(r->out_if, v, sizeof(r->out_if));
        }
        if ((v = arg_get(a, "connection-state")) != NULL) {
            char norm[64];
            if (normalize_conn_state(v, norm, sizeof(norm)) != 0) {
                cli_fail("bad connection-state: %s", v);
                return -1;
            }
            rw_strlcpy(r->conn_state, norm, sizeof(r->conn_state));
        }
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(r->comment, v, sizeof(r->comment));
        if (arg_get(a, "disabled") != NULL) {
            r->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
    }
    config_apply_ipv6_firewall();
    maybe_save();
    return 0;
}

static int nd_valid(const rw_ipv6_nd *d)
{
    if (d->iface[0] == '\0') {
        cli_fail("interface is required");
        return -1;
    }
    if (config_find_if(d->iface) == NULL) {
        cli_fail("interface %s does not exist", d->iface);
        return -1;
    }
    if (d->prefix[0] && !is_ipv6_cidr(d->prefix)) {
        cli_fail("bad IPv6 prefix: %s", d->prefix);
        return -1;
    }
    if (d->ra_interval < 3 || d->ra_interval > 1800) {
        cli_fail("ra-interval is out of range (3..1800)");
        return -1;
    }
    if (d->ra_lifetime < 0 || d->ra_lifetime > 9000) {
        cli_fail("ra-lifetime is out of range (0..9000)");
        return -1;
    }
    if (d->hop_limit < 1 || d->hop_limit > 255) {
        cli_fail("hop-limit is out of range (1..255)");
        return -1;
    }
    if (d->mtu != 0 && (d->mtu < 1280 || d->mtu > 65535)) {
        cli_fail("mtu is out of range (1280..65535, 0 = not advertised)");
        return -1;
    }
    if (d->reachable_time < 0 || d->retrans_time < 0) {
        cli_fail("reachable-time and retransmit-time must be >= 0");
        return -1;
    }
    if (d->valid_lifetime < 0 || d->preferred_lifetime < 0 ||
        d->preferred_lifetime > d->valid_lifetime) {
        cli_fail("prefix-preferred-lifetime must not exceed prefix-valid-lifetime");
        return -1;
    }
    if (strcmp(d->preference, "low") && strcmp(d->preference, "medium") &&
        strcmp(d->preference, "high")) {
        cli_fail("bad ra-preference: %s (use low, medium or high)", d->preference);
        return -1;
    }
    if (d->dns_server[0] && !is_ipv6_addr(d->dns_server)) {
        cli_fail("bad dns-server: %s (RDNSS needs an IPv6 address)", d->dns_server);
        return -1;
    }
    if (d->dns_domain[0] && !valid_domain_name(d->dns_domain)) {
        cli_fail("bad dns-domain: %s", d->dns_domain);
        return -1;
    }
    return 0;
}

static int nd_read_args(Args *a, rw_ipv6_nd *d)
{
    const char *v;
    int ok;

    if ((v = arg_get(a, "interface")) != NULL)
        rw_strlcpy(d->iface, v, sizeof(d->iface));
    if ((v = arg_get(a, "prefix")) != NULL)
        rw_strlcpy(d->prefix, strcmp(v, "::") != 0 ? v : "", sizeof(d->prefix));
    if (arg_get(a, "ra-interval") != NULL) {
        d->ra_interval = int_value(a, "ra-interval", d->ra_interval, 3, 1800, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "ra-lifetime") != NULL) {
        d->ra_lifetime = int_value(a, "ra-lifetime", d->ra_lifetime, 0, 9000, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "hop-limit") != NULL) {
        d->hop_limit = int_value(a, "hop-limit", d->hop_limit, 1, 255, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "mtu") != NULL) {
        d->mtu = int_value(a, "mtu", d->mtu, 0, 65535, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "managed-address-configuration") != NULL) {
        d->managed = bool_value(a, "managed-address-configuration", d->managed, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "other-configuration") != NULL) {
        d->other = bool_value(a, "other-configuration", d->other, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "reachable-time") != NULL) {
        d->reachable_time = int_value(a, "reachable-time", d->reachable_time, 0, 3600000, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "retransmit-time") != NULL) {
        d->retrans_time = int_value(a, "retransmit-time", d->retrans_time, 0, 3600000, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "prefix-valid-lifetime") != NULL) {
        d->valid_lifetime = int_value(a, "prefix-valid-lifetime", d->valid_lifetime, 0, 2147483647, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "prefix-preferred-lifetime") != NULL) {
        d->preferred_lifetime = int_value(a, "prefix-preferred-lifetime", d->preferred_lifetime, 0, 2147483647, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "autonomous") != NULL) {
        d->autonomous = bool_value(a, "autonomous", d->autonomous, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "on-link") != NULL) {
        d->on_link = bool_value(a, "on-link", d->on_link, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "ra-preference")) != NULL) {
        if (strcmp(v, "low") && strcmp(v, "medium") && strcmp(v, "high")) {
            cli_fail("bad ra-preference: %s (use low, medium or high)", v);
            return -1;
        }
        rw_strlcpy(d->preference, v, sizeof(d->preference));
    }
    if ((v = arg_get(a, "dns-server")) != NULL)
        rw_strlcpy(d->dns_server,
                   !strcmp(v, "none") || !strcmp(v, "::") ? "" : v,
                   sizeof(d->dns_server));
    if ((v = arg_get(a, "dns-domain")) != NULL) {
        char dom[128];
        size_t n;
        rw_strlcpy(dom, v, sizeof(dom));
        while (dom[0] == '.')
            memmove(dom, dom + 1, strlen(dom));
        n = strlen(dom);
        while (n > 0 && dom[n - 1] == '.')
            dom[--n] = '\0';
        rw_strlcpy(d->dns_domain, !strcmp(dom, "none") ? "" : dom,
                   sizeof(d->dns_domain));
    }
    if (arg_get(a, "disabled") != NULL) {
        d->disabled = bool_value(a, "disabled", d->disabled, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "comment")) != NULL)
        rw_strlcpy(d->comment, v, sizeof(d->comment));
    return 0;
}

static int add_ipv6_nd(Args *a)
{
    rw_ipv6_nd d;
    int i;

    if (arg_get(a, "interface") == NULL) {
        cli_fail("interface is required");
        return -1;
    }
    if (g_cfg.nipv6_nd >= RW_MAX_IPV6_ND) {
        cli_fail("too many IPv6 ND entries");
        return -1;
    }
    memset(&d, 0, sizeof(d));
    d.ra_interval = 30;
    d.ra_lifetime = 1800;
    d.hop_limit = 64;
    d.valid_lifetime = 2592000;
    d.preferred_lifetime = 604800;
    d.autonomous = 1;
    d.on_link = 1;
    rw_strlcpy(d.preference, "medium", sizeof(d.preference));
    if (nd_read_args(a, &d) != 0 || nd_valid(&d) != 0)
        return -1;
    for (i = 0; i < g_cfg.nipv6_nd; i++) {
        if (!strcmp(g_cfg.ipv6_nd[i].iface, d.iface) &&
            !strcmp(g_cfg.ipv6_nd[i].prefix, d.prefix)) {
            cli_fail("IPv6 ND entry for %s already exists", d.iface);
            return -1;
        }
    }
    g_cfg.ipv6_nd[g_cfg.nipv6_nd++] = d;
    maybe_save();
    return 0;
}

static int set_ipv6_nds(Args *a)
{
    rw_ipv6_nd *snap;
    int nums[RW_MAX_IPV6_ND];
    int n = parse_item_numbers(a, nums, RW_MAX_IPV6_ND);
    int j;

    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    snap = malloc(sizeof(g_cfg.ipv6_nd));
    if (snap == NULL) {
        cli_fail("out of memory");
        return -1;
    }
    memcpy(snap, g_cfg.ipv6_nd, sizeof(g_cfg.ipv6_nd));
    for (j = 0; j < n; j++) {
        int idx = nums[j];
        rw_ipv6_nd *d;

        if (idx < 0 || idx >= g_cfg.nipv6_nd) {
            memcpy(g_cfg.ipv6_nd, snap, sizeof(g_cfg.ipv6_nd));
            free(snap);
            cli_fail("no such IPv6 ND entry %d", idx);
            return -1;
        }
        d = &g_cfg.ipv6_nd[idx];
        if (nd_read_args(a, d) != 0 || nd_valid(d) != 0) {
            memcpy(g_cfg.ipv6_nd, snap, sizeof(g_cfg.ipv6_nd));
            free(snap);
            return -1;
        }
        d->next_ra = 0;
        d->sent = 0;
        d->last_ok = 0;
    }
    free(snap);
    maybe_save();
    return 0;
}

static int request_normalize(const char *in, char out[32])
{
    char tmp[64], *tok, *save = NULL;
    int a = 0, p = 0;

    if (in == NULL || in[0] == '\0') {
        rw_strlcpy(out, "address,prefix", 32);
        return 0;
    }
    if (!strcmp(in, "none")) {
        rw_strlcpy(out, "none", 32);
        return 0;
    }
    rw_strlcpy(tmp, in, sizeof(tmp));
    for (tok = strtok_r(tmp, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        while (*tok == ' ')
            tok++;
        if (!strcmp(tok, "address"))
            a = 1;
        else if (!strcmp(tok, "prefix"))
            p = 1;
        else
            return -1;
    }
    if (!a && !p)
        return -1;
    if (a && p)
        rw_strlcpy(out, "address,prefix", 32);
    else if (a)
        rw_strlcpy(out, "address", 32);
    else
        rw_strlcpy(out, "prefix", 32);
    return 0;
}

static int dhcp6_client_valid(const rw_dhcp6_client *c)
{
    if (c->interface[0] == '\0') {
        cli_fail("interface is required");
        return -1;
    }
    if (config_find_if(c->interface) == NULL) {
        cli_fail("interface %s does not exist", c->interface);
        return -1;
    }
    if (c->prefix_iface[0] && config_find_if(c->prefix_iface) == NULL) {
        cli_fail("prefix-interface %s does not exist", c->prefix_iface);
        return -1;
    }
    {
        char norm[32];
        if (request_normalize(c->request, norm) != 0) {
            cli_fail("bad request: %s (use address, prefix or address,prefix)", c->request);
            return -1;
        }
    }
    return 0;
}

static int dhcp6_client_read_args(Args *a, rw_dhcp6_client *c)
{
    const char *v;
    int ok;

    if ((v = arg_get(a, "interface")) != NULL)
        rw_strlcpy(c->interface, v, sizeof(c->interface));
    if ((v = arg_get(a, "request")) != NULL) {
        char norm[32];
        if (request_normalize(v, norm) != 0) {
            cli_fail("bad request: %s (use address, prefix or address,prefix)", v);
            return -1;
        }
        rw_strlcpy(c->request, norm, sizeof(c->request));
    }
    if ((v = arg_get(a, "prefix-interface")) != NULL)
        rw_strlcpy(c->prefix_iface, strcmp(v, "none") ? v : "", sizeof(c->prefix_iface));
    if (arg_get(a, "disabled") != NULL) {
        c->disabled = bool_value(a, "disabled", c->disabled, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "comment")) != NULL)
        rw_strlcpy(c->comment, v, sizeof(c->comment));
    return 0;
}

static int add_ipv6_dhcp_client(Args *a)
{
    rw_dhcp6_client c;
    int i;

    if (arg_get(a, "interface") == NULL) {
        cli_fail("interface is required");
        return -1;
    }
    if (g_cfg.ndhcp6_clients >= RW_MAX_DHCP6_CLIENT) {
        cli_fail("too many DHCPv6 clients");
        return -1;
    }
    memset(&c, 0, sizeof(c));
    rw_strlcpy(c.request, "address,prefix", sizeof(c.request));
    if (dhcp6_client_read_args(a, &c) != 0 || dhcp6_client_valid(&c) != 0)
        return -1;
    for (i = 0; i < g_cfg.ndhcp6_clients; i++) {
        if (!strcmp(g_cfg.dhcp6_clients[i].interface, c.interface)) {
            cli_fail("DHCPv6 client on %s already exists", c.interface);
            return -1;
        }
    }
    if (c.disabled)
        rw_strlcpy(c.status, "disabled", sizeof(c.status));
    else if (c.request[0] && strcmp(c.request, "none") != 0)
        rw_strlcpy(c.status, "searching", sizeof(c.status));
    g_cfg.dhcp6_clients[g_cfg.ndhcp6_clients++] = c;
    maybe_save();
    return 0;
}

static int set_ipv6_dhcp_clients(Args *a)
{
    rw_dhcp6_client *snap;
    int nums[RW_MAX_DHCP6_CLIENT];
    int n = parse_item_numbers(a, nums, RW_MAX_DHCP6_CLIENT);
    int j;

    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    snap = malloc(sizeof(g_cfg.dhcp6_clients));
    if (snap == NULL) {
        cli_fail("out of memory");
        return -1;
    }
    memcpy(snap, g_cfg.dhcp6_clients, sizeof(g_cfg.dhcp6_clients));
    for (j = 0; j < n; j++) {
        int idx = nums[j];
        rw_dhcp6_client *c;

        if (idx < 0 || idx >= g_cfg.ndhcp6_clients) {
            memcpy(g_cfg.dhcp6_clients, snap, sizeof(g_cfg.dhcp6_clients));
            free(snap);
            cli_fail("no such DHCPv6 client %d", idx);
            return -1;
        }
        c = &g_cfg.dhcp6_clients[idx];
        if (dhcp6_client_read_args(a, c) != 0 || dhcp6_client_valid(c) != 0) {
            memcpy(g_cfg.dhcp6_clients, snap, sizeof(g_cfg.dhcp6_clients));
            free(snap);
            return -1;
        }
        /* Re-acquire on the next poll and drop the old lease bindings; the
         * services thread reconciles kernel addresses. */
        c->has_lease = 0;
        c->expires = 0;
        if (c->disabled) {
            char owner[96];
            int k, w = 0;
            rw_strlcpy(c->status, "disabled", sizeof(c->status));
            c->address[0] = '\0';
            c->prefix[0] = '\0';
            snprintf(owner, sizeof(owner), "dhcp6:%s", c->interface);
            for (k = 0; k < g_cfg.nipv6_addrs;) {
                rw_ipv6_addr *ad = &g_cfg.ipv6_addrs[k];
                if (ad->dynamic && !strcmp(ad->owner, owner)) {
                    memmove(&g_cfg.ipv6_addrs[k], &g_cfg.ipv6_addrs[k + 1],
                            sizeof(g_cfg.ipv6_addrs[0]) *
                            (size_t)(g_cfg.nipv6_addrs - k - 1));
                    g_cfg.nipv6_addrs--;
                    w = 1;
                    continue;
                }
                k++;
            }
            if (w && !g_cli_replaying)
                config_apply_ipv6();
        } else {
            rw_strlcpy(c->status, "searching", sizeof(c->status));
        }
    }
    free(snap);
    maybe_save();
    return 0;
}

static int v6_split_cidr(const char *cidr, struct in6_addr *addr, int *plen)
{
    char tmp[128];
    char *slash;
    char *end;
    long p = 64;

    if (cidr == NULL || cidr[0] == '\0' || strlen(cidr) >= sizeof(tmp))
        return -1;
    rw_strlcpy(tmp, cidr, sizeof(tmp));
    slash = strchr(tmp, '/');
    if (slash != NULL) {
        *slash = '\0';
        if (slash[1] == '\0')
            return -1;
        p = strtol(slash + 1, &end, 10);
        if (*end != '\0' || p < 0 || p > 128)
            return -1;
    }
    if (inet_pton(AF_INET6, tmp, addr) != 1)
        return -1;
    *plen = (int)p;
    return 0;
}

static void v6_mask64(struct in6_addr *a)
{
    memset(&a->s6_addr[8], 0, 8);
}

static int v6_valid_dns_list(const char *list)
{
    char tmp[256];
    char *save = NULL;
    char *tok;

    if (list == NULL || list[0] == '\0')
        return 1;
    if (strlen(list) >= sizeof(tmp))
        return 0;
    rw_strlcpy(tmp, list, sizeof(tmp));
    for (tok = strtok_r(tmp, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        char *p = tok;
        while (*p == ' ' || *p == '\t')
            p++;
        rw_trim(p);
        if (*p == '\0' || !is_ipv6_addr(p))
            return 0;
    }
    return 1;
}

/* Validates range "start-end" against prefix::/64. start and end may be
 * written as "::1000" (host part only) or as full addresses. */
static int v6_range_parse(const char *prefix, const char *range,
                          struct in6_addr *start, struct in6_addr *end)
{
    char tmp[160];
    char *dash;
    struct in6_addr net, a, b;
    int plen;

    if (v6_split_cidr(prefix, &net, &plen) != 0 || plen != 64)
        return -1;
    v6_mask64(&net);
    if (range == NULL || range[0] == '\0') {
        a = net;
        b = net;
        a.s6_addr[14] = 0x10;
        a.s6_addr[15] = 0x00;
        b.s6_addr[14] = 0xff;
        b.s6_addr[15] = 0xff;
        *start = a;
        *end = b;
        return 0;
    }
    if (strlen(range) >= sizeof(tmp))
        return -1;
    rw_strlcpy(tmp, range, sizeof(tmp));
    dash = strchr(tmp, '-');
    if (dash == NULL)
        return -1;
    *dash = '\0';
    if (inet_pton(AF_INET6, tmp, &a) != 1 ||
        inet_pton(AF_INET6, dash + 1, &b) != 1)
        return -1;
    /* "::1000" style means host bits only inside the /64. */
    if (memcmp(a.s6_addr, net.s6_addr, 8) != 0) {
        if (memcmp(a.s6_addr, &in6addr_any, 8) != 0)
            return -1;
        memcpy(a.s6_addr, net.s6_addr, 8);
    }
    if (memcmp(b.s6_addr, net.s6_addr, 8) != 0) {
        if (memcmp(b.s6_addr, &in6addr_any, 8) != 0)
            return -1;
        memcpy(b.s6_addr, net.s6_addr, 8);
    }
    if (memcmp(a.s6_addr, b.s6_addr, 16) > 0)
        return -1;
    /* Reject the subnet-router anycast address (all host bits zero). */
    if (memcmp(&a.s6_addr[8], &in6addr_any.s6_addr[8], 8) == 0)
        return -1;
    *start = a;
    *end = b;
    return 0;
}

static int dhcp6_server_valid(const rw_dhcp6_server *s)
{
    struct in6_addr net, a, b;
    int plen;

    if (s->interface[0] == '\0') {
        cli_fail("interface is required");
        return -1;
    }
    if (config_find_if(s->interface) == NULL) {
        cli_fail("interface %s does not exist", s->interface);
        return -1;
    }
    if (v6_split_cidr(s->prefix, &net, &plen) != 0 || plen != 64) {
        cli_fail("prefix is required and must be /64 (e.g. 2001:db8:1::/64)");
        return -1;
    }
    if (v6_range_parse(s->prefix, s->range, &a, &b) != 0) {
        cli_fail("bad range: %s (use ::1000-::2000 inside the /64 prefix)",
                 s->range);
        return -1;
    }
    if (!v6_valid_dns_list(s->dns_server)) {
        cli_fail("bad dns-server: %s (comma separated IPv6 addresses)",
                 s->dns_server);
        return -1;
    }
    if (s->lease_time < 60 || s->lease_time > 604800) {
        cli_fail("lease-time must be 60s..7d");
        return -1;
    }
    if (s->preferred_lifetime < 0 ||
        (s->preferred_lifetime > 0 && s->preferred_lifetime > s->lease_time)) {
        cli_fail("preferred-lifetime must be 0 (automatic) or <= lease-time");
        return -1;
    }
    return 0;
}

static int dhcp6_server_read_args(Args *a, rw_dhcp6_server *s)
{
    const char *v;
    int ok, secs;

    if ((v = arg_get(a, "interface")) != NULL)
        rw_strlcpy(s->interface, v, sizeof(s->interface));
    if ((v = arg_get(a, "prefix")) != NULL)
        rw_strlcpy(s->prefix, v, sizeof(s->prefix));
    if ((v = arg_get(a, "range")) != NULL)
        rw_strlcpy(s->range, !strcmp(v, "none") ? "" : v, sizeof(s->range));
    if ((v = arg_get(a, "dns-server")) != NULL)
        rw_strlcpy(s->dns_server, !strcmp(v, "none") ? "" : v,
                   sizeof(s->dns_server));
    if ((v = arg_get(a, "lease-time")) != NULL) {
        if (rw_parse_duration(v, &secs) != 0) {
            cli_fail("bad lease-time: %s", v);
            return -1;
        }
        s->lease_time = secs;
    }
    if ((v = arg_get(a, "preferred-lifetime")) != NULL) {
        if (rw_parse_duration(v, &secs) != 0) {
            cli_fail("bad preferred-lifetime: %s", v);
            return -1;
        }
        s->preferred_lifetime = secs;
    }
    if (arg_get(a, "rapid-commit") != NULL) {
        s->rapid_commit = bool_value(a, "rapid-commit", s->rapid_commit, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "stateless") != NULL) {
        s->stateless = bool_value(a, "stateless", s->stateless, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "disabled") != NULL) {
        s->disabled = bool_value(a, "disabled", s->disabled, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "comment")) != NULL)
        rw_strlcpy(s->comment, v, sizeof(s->comment));
    return 0;
}

static int add_ipv6_dhcp_server(Args *a)
{
    rw_dhcp6_server s;
    int i;

    if (arg_get(a, "interface") == NULL) {
        cli_fail("interface is required");
        return -1;
    }
    if (g_cfg.ndhcp6_servers >= RW_MAX_DHCP6_SERVER) {
        cli_fail("too many DHCPv6 servers");
        return -1;
    }
    memset(&s, 0, sizeof(s));
    s.lease_time = 3600;
    if (dhcp6_server_read_args(a, &s) != 0 || dhcp6_server_valid(&s) != 0)
        return -1;
    for (i = 0; i < g_cfg.ndhcp6_servers; i++) {
        if (!strcmp(g_cfg.dhcp6_servers[i].interface, s.interface)) {
            cli_fail("a DHCPv6 server already uses %s", s.interface);
            return -1;
        }
    }
    g_cfg.dhcp6_servers[g_cfg.ndhcp6_servers++] = s;
    maybe_save();
    return 0;
}

static int set_ipv6_dhcp_servers(Args *a)
{
    rw_dhcp6_server *snap;
    int nums[RW_MAX_DHCP6_SERVER];
    int n = parse_item_numbers(a, nums, RW_MAX_DHCP6_SERVER);
    int j;

    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    snap = malloc(sizeof(g_cfg.dhcp6_servers));
    if (snap == NULL) {
        cli_fail("out of memory");
        return -1;
    }
    memcpy(snap, g_cfg.dhcp6_servers, sizeof(g_cfg.dhcp6_servers));
    for (j = 0; j < n; j++) {
        int idx = nums[j];
        rw_dhcp6_server *s;

        if (idx < 0 || idx >= g_cfg.ndhcp6_servers) {
            memcpy(g_cfg.dhcp6_servers, snap, sizeof(g_cfg.dhcp6_servers));
            free(snap);
            cli_fail("no such DHCPv6 server %d", idx);
            return -1;
        }
        s = &g_cfg.dhcp6_servers[idx];
        if (dhcp6_server_read_args(a, s) != 0 || dhcp6_server_valid(s) != 0) {
            memcpy(g_cfg.dhcp6_servers, snap, sizeof(g_cfg.dhcp6_servers));
            free(snap);
            return -1;
        }
    }
    free(snap);
    maybe_save();
    return 0;
}

static int nat6_rule_check(const rw_nat *r, char *err, size_t errn)
{
    if (strcmp(r->chain, "srcnat") && strcmp(r->chain, "dstnat")) {
        snprintf(err, errn, "bad chain: %s", r->chain);
        return -1;
    }
    if (strcmp(r->action, "masquerade") && strcmp(r->action, "src-nat") &&
        strcmp(r->action, "dst-nat")) {
        snprintf(err, errn, "bad action: %s", r->action);
        return -1;
    }
    if (!strcmp(r->action, "masquerade") && strcmp(r->chain, "srcnat")) {
        snprintf(err, errn, "masquerade needs chain=srcnat");
        return -1;
    }
    if (!strcmp(r->action, "src-nat") && strcmp(r->chain, "srcnat")) {
        snprintf(err, errn, "src-nat needs chain=srcnat");
        return -1;
    }
    if (!strcmp(r->action, "dst-nat") && strcmp(r->chain, "dstnat")) {
        snprintf(err, errn, "dst-nat needs chain=dstnat");
        return -1;
    }
    if (r->src[0] && !is_ipv6_cidr(r->src)) {
        snprintf(err, errn, "bad IPv6 src-address: %s", r->src);
        return -1;
    }
    if (r->dst[0] && !is_ipv6_cidr(r->dst)) {
        snprintf(err, errn, "bad IPv6 dst-address: %s", r->dst);
        return -1;
    }
    if (r->proto[0] && !valid_proto6(r->proto)) {
        snprintf(err, errn, "bad protocol: %s", r->proto);
        return -1;
    }
    if (r->dst_port[0]) {
        if (strcmp(r->proto, "tcp") && strcmp(r->proto, "udp")) {
            snprintf(err, errn, "dst-port needs protocol=tcp or protocol=udp");
            return -1;
        }
        if (!valid_port_spec(r->dst_port)) {
            snprintf(err, errn, "bad dst-port: %s", r->dst_port);
            return -1;
        }
    }
    if (r->in_if[0] && config_find_if(r->in_if) == NULL) {
        snprintf(err, errn, "interface %s does not exist", r->in_if);
        return -1;
    }
    if (r->in_if[0] && strcmp(r->chain, "dstnat")) {
        snprintf(err, errn, "in-interface needs chain=dstnat");
        return -1;
    }
    if (r->out_if[0] && config_find_if(r->out_if) == NULL) {
        snprintf(err, errn, "interface %s does not exist", r->out_if);
        return -1;
    }
    if (r->out_if[0] && strcmp(r->chain, "srcnat")) {
        snprintf(err, errn, "out-interface needs chain=srcnat");
        return -1;
    }
    if (r->to_port[0]) {
        snprintf(err, errn, "to-ports is not supported for IPv6 NAT");
        return -1;
    }
    if (strcmp(r->action, "masquerade") != 0) {
        if (r->to_addr[0] == '\0' || !is_ipv6_addr(r->to_addr)) {
            snprintf(err, errn, "to-addresses must be an IPv6 address");
            return -1;
        }
    } else if (r->to_addr[0]) {
        snprintf(err, errn, "masquerade does not use to-addresses");
        return -1;
    }
    return 0;
}

static int nat6_read_args(Args *a, rw_nat *r)
{
    const char *v;
    int ok;

    if ((v = arg_get(a, "chain")) != NULL)
        rw_strlcpy(r->chain, v, sizeof(r->chain));
    if ((v = arg_get(a, "action")) != NULL)
        rw_strlcpy(r->action, v, sizeof(r->action));
    if ((v = arg_get(a, "src-address")) != NULL)
        rw_strlcpy(r->src, strcmp(v, "::") ? v : "", sizeof(r->src));
    if ((v = arg_get(a, "dst-address")) != NULL)
        rw_strlcpy(r->dst, strcmp(v, "::") ? v : "", sizeof(r->dst));
    if ((v = arg_get(a, "protocol")) != NULL)
        rw_strlcpy(r->proto, strcmp(v, "any") ? v : "", sizeof(r->proto));
    if ((v = arg_get(a, "dst-port")) != NULL)
        rw_strlcpy(r->dst_port, v, sizeof(r->dst_port));
    if ((v = arg_get(a, "in-interface")) != NULL)
        rw_strlcpy(r->in_if, v, sizeof(r->in_if));
    if ((v = arg_get(a, "out-interface")) != NULL)
        rw_strlcpy(r->out_if, v, sizeof(r->out_if));
    if ((v = arg_get(a, "to-addresses")) != NULL)
        rw_strlcpy(r->to_addr, v, sizeof(r->to_addr));
    if ((v = arg_get(a, "to-ports")) != NULL)
        rw_strlcpy(r->to_port, v, sizeof(r->to_port));
    if ((v = arg_get(a, "comment")) != NULL)
        rw_strlcpy(r->comment, v, sizeof(r->comment));
    if (arg_get(a, "disabled") != NULL) {
        r->disabled = bool_value(a, "disabled", r->disabled, &ok);
        if (!ok)
            return -1;
    }
    return 0;
}

static int add_ipv6_nat(Args *a)
{
    rw_nat r;
    char err[160];
    int ok;

    if (arg_get(a, "chain") == NULL || arg_get(a, "action") == NULL) {
        cli_fail("chain and action are required");
        return -1;
    }
    if (g_cfg.nipv6_nats >= RW_MAX_IPV6_NAT) {
        cli_fail("too many NAT66 rules");
        return -1;
    }
    memset(&r, 0, sizeof(r));
    r.disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (nat6_read_args(a, &r) != 0)
        return -1;
    if (nat6_rule_check(&r, err, sizeof(err)) != 0) {
        cli_fail("%s", err);
        return -1;
    }
    g_cfg.ipv6_nats[g_cfg.nipv6_nats++] = r;
    config_apply_ipv6_firewall();
    maybe_save();
    return 0;
}

static int set_ipv6_nats(Args *a)
{
    rw_nat *snap;
    int nums[RW_MAX_IPV6_NAT];
    int n = parse_item_numbers(a, nums, RW_MAX_IPV6_NAT);
    int j;

    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    snap = malloc(sizeof(g_cfg.ipv6_nats));
    if (snap == NULL) {
        cli_fail("out of memory");
        return -1;
    }
    memcpy(snap, g_cfg.ipv6_nats, sizeof(g_cfg.ipv6_nats));
    for (j = 0; j < n; j++) {
        int idx = nums[j];
        rw_nat *r;
        char err[160];

        if (idx < 0 || idx >= g_cfg.nipv6_nats) {
            memcpy(g_cfg.ipv6_nats, snap, sizeof(g_cfg.ipv6_nats));
            free(snap);
            cli_fail("no such NAT66 rule %d", idx);
            return -1;
        }
        r = &g_cfg.ipv6_nats[idx];
        if (nat6_read_args(a, r) != 0) {
            memcpy(g_cfg.ipv6_nats, snap, sizeof(g_cfg.ipv6_nats));
            free(snap);
            return -1;
        }
        if (nat6_rule_check(r, err, sizeof(err)) != 0) {
            memcpy(g_cfg.ipv6_nats, snap, sizeof(g_cfg.ipv6_nats));
            free(snap);
            cli_fail("%s", err);
            return -1;
        }
    }
    free(snap);
    config_apply_ipv6_firewall();
    maybe_save();
    return 0;
}

static int add_addr_list(Args *a)
{
    const char *list = arg_get(a, "list");
    const char *address = arg_get(a, "address");
    const char *comment = arg_get(a, "comment");
    int ok, disabled, i;

    if (list == NULL || !is_valid_name(list, 63)) {
        cli_fail("list is required (1-63 chars: a-z, 0-9, _-.)");
        return -1;
    }
    if (address == NULL || !is_cidr(address)) {
        cli_fail("address is required and must be an IPv4 address or prefix");
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    for (i = 0; i < g_cfg.naddr_list; i++) {
        if (!strcmp(g_cfg.addr_list[i].list, list) &&
            !strcmp(g_cfg.addr_list[i].address, address)) {
            cli_fail("address-list entry %s -> %s already exists", list, address);
            return -1;
        }
    }
    if (g_cfg.naddr_list >= RW_MAX_ADDR_LIST) {
        cli_fail("too many address-list entries");
        return -1;
    }
    memset(&g_cfg.addr_list[g_cfg.naddr_list], 0,
           sizeof(g_cfg.addr_list[0]));
    rw_strlcpy(g_cfg.addr_list[g_cfg.naddr_list].list, list,
               sizeof(g_cfg.addr_list[0].list));
    rw_strlcpy(g_cfg.addr_list[g_cfg.naddr_list].address, address,
               sizeof(g_cfg.addr_list[0].address));
    if (comment)
        rw_strlcpy(g_cfg.addr_list[g_cfg.naddr_list].comment, comment,
                   sizeof(g_cfg.addr_list[0].comment));
    g_cfg.addr_list[g_cfg.naddr_list].disabled = disabled;
    g_cfg.naddr_list++;
    config_apply_firewall();
    maybe_save();
    return 0;
}

static int add_nat(Args *a)
{
    const char *chain = arg_get(a, "chain");
    const char *action = arg_get(a, "action");
    const char *src = arg_get(a, "src-address");
    const char *dst = arg_get(a, "dst-address");
    const char *src_list = arg_get(a, "src-address-list");
    const char *dst_list = arg_get(a, "dst-address-list");
    const char *proto = arg_get(a, "protocol");
    const char *dst_port = arg_get(a, "dst-port");
    const char *in_if = arg_get(a, "in-interface");
    const char *out_if = arg_get(a, "out-interface");
    const char *to = arg_get(a, "to-addresses");
    const char *to_port = arg_get(a, "to-ports");
    const char *comment = arg_get(a, "comment");
    char err[160];
    rw_nat tmp;
    int ok, disabled;

    if (chain == NULL || action == NULL) {
        cli_fail("chain and action are required");
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (g_cfg.nnats >= RW_MAX_NAT) {
        cli_fail("too many NAT rules");
        return -1;
    }
    memset(&tmp, 0, sizeof(tmp));
    rw_strlcpy(tmp.chain, chain, sizeof(tmp.chain));
    rw_strlcpy(tmp.action, action, sizeof(tmp.action));
    if (src) rw_strlcpy(tmp.src, src, sizeof(tmp.src));
    if (dst) rw_strlcpy(tmp.dst, dst, sizeof(tmp.dst));
    if (src_list) rw_strlcpy(tmp.src_list, src_list, sizeof(tmp.src_list));
    if (dst_list) rw_strlcpy(tmp.dst_list, dst_list, sizeof(tmp.dst_list));
    if (proto && strcmp(proto, "any")) rw_strlcpy(tmp.proto, proto, sizeof(tmp.proto));
    if (dst_port) rw_strlcpy(tmp.dst_port, dst_port, sizeof(tmp.dst_port));
    if (in_if) rw_strlcpy(tmp.in_if, in_if, sizeof(tmp.in_if));
    if (out_if) rw_strlcpy(tmp.out_if, out_if, sizeof(tmp.out_if));
    if (to) rw_strlcpy(tmp.to_addr, to, sizeof(tmp.to_addr));
    if (to_port) rw_strlcpy(tmp.to_port, to_port, sizeof(tmp.to_port));
    if (comment) rw_strlcpy(tmp.comment, comment, sizeof(tmp.comment));
    tmp.disabled = disabled;
    if (nat_rule_check(&tmp, err, sizeof(err)) != 0) {
        cli_fail("%s", err);
        return -1;
    }
    g_cfg.nats[g_cfg.nnats] = tmp;
    g_cfg.nnats++;
    config_apply_firewall();
    maybe_save();
    return 0;
}

static int add_user(Args *a)
{
    const char *name = arg_get(a, "name");
    const char *pass = arg_get(a, "password");
    const char *group = arg_get(a, "group");
    const char *hash = arg_get(a, "password-hash");
    int ok, disabled;
    rw_user *u;

    if (name == NULL || !is_valid_name(name, 31)) {
        cli_fail("name is required (max 31 characters)");
        return -1;
    }
    if (group != NULL && strcmp(group, "full") && strcmp(group, "read") && strcmp(group, "write")) {
        cli_fail("bad group: %s", group);
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (config_add_user(name, pass, group ? group : "full", hash) != 0) {
        cli_fail("user %s already exists", name);
        return -1;
    }
    u = config_find_user(name);
    if (u != NULL)
        u->disabled = disabled;
    maybe_save();
    return 0;
}

static int parse_dns_list(const char *s, char out[][64], int *n)
{
    const char *p = s;
    int count = 0;

    if (s == NULL || s[0] == '\0') {
        *n = 0;
        return 0;
    }
    while (*p) {
        const char *start;
        size_t len;

        while (*p == ',' || isspace((unsigned char)*p))
            p++;
        if (*p == '\0')
            break;
        start = p;
        while (*p && *p != ',' && !isspace((unsigned char)*p))
            p++;
        len = (size_t)(p - start);
        if (len == 0 || len >= 64 || count >= RW_MAX_DNS_SERVERS) {
            cli_fail("invalid DNS server list");
            return -1;
        }
        memcpy(out[count], start, len);
        out[count][len] = '\0';
        {
            struct in_addr v4;
            struct in6_addr v6;
            if (inet_pton(AF_INET, out[count], &v4) != 1 &&
                inet_pton(AF_INET6, out[count], &v6) != 1) {
                cli_fail("bad DNS server: %s", out[count]);
                return -1;
            }
        }
        count++;
    }
    *n = count;
    return 0;
}

static int dhcp_option_find(const char *name)
{
    int i;

    for (i = 0; i < g_cfg.ndhcp_options; i++) {
        if (!strcmp(g_cfg.dhcp_options[i].name, name))
            return i;
    }
    return -1;
}

static int dhcp_option_set_find(const char *name)
{
    int i;

    for (i = 0; i < g_cfg.ndhcp_option_sets; i++) {
        if (!strcmp(g_cfg.dhcp_option_sets[i].name, name))
            return i;
    }
    return -1;
}

static int dhcp_relay_find(const char *name)
{
    int i;

    for (i = 0; i < g_cfg.ndhcp_relays; i++) {
        if (!strcmp(g_cfg.dhcp_relays[i].name, name))
            return i;
    }
    return -1;
}

/* A DHCP option value is literal text (1..255 bytes) or 0x-prefixed hex
 * bytes (1..255 bytes). */
static int dhcp_option_value_ok(const char *v)
{
    size_t len, i;

    if (v == NULL || v[0] == '\0')
        return 0;
    len = strlen(v);
    if (v[0] == '0' && (v[1] == 'x' || v[1] == 'X')) {
        size_t hex = len - 2;
        if (hex < 2 || hex % 2 != 0 || hex / 2 > 255)
            return 0;
        for (i = 2; i < len; i++) {
            if (!isxdigit((unsigned char)v[i]))
                return 0;
        }
        return 1;
    }
    return len <= 255;
}

static int name_in_csv(const char *list, const char *name)
{
    size_t nlen = strlen(name);

    while (list != NULL && *list) {
        const char *comma = strchr(list, ',');
        size_t len = comma ? (size_t)(comma - list) : strlen(list);
        while (len > 0 && isspace((unsigned char)*list)) {
            list++;
            len--;
        }
        while (len > 0 && isspace((unsigned char)list[len - 1]))
            len--;
        if (len == nlen && strncmp(list, name, nlen) == 0)
            return 1;
        list = comma ? comma + 1 : NULL;
    }
    return 0;
}

static void dhcp_list_replace(char *list, size_t cap, const char *oldn,
                              const char *newn)
{
    char tmp[256], out[256];
    char *p, *save = NULL;
    size_t used = 0;

    rw_strlcpy(tmp, list, sizeof(tmp));
    out[0] = '\0';
    for (p = strtok_r(tmp, ",", &save); p != NULL;
         p = strtok_r(NULL, ",", &save)) {
        const char *use;
        rw_trim(p);
        if (!p[0])
            continue;
        use = !strcmp(p, oldn) ? newn : p;
        if (used + strlen(use) + 2 > sizeof(out))
            break;
        if (used)
            out[used++] = ',';
        strcpy(out + used, use);
        used += strlen(use);
    }
    rw_strlcpy(list, out, cap);
}

/* Validate and normalize a comma-separated option name list. */
static int dhcp_option_list_build(const char *s, char *out, size_t outn)
{
    char tmp[256];
    char *p, *save = NULL;
    size_t used = 0;

    if (s == NULL || strlen(s) >= sizeof(tmp)) {
        cli_fail("bad options list");
        return -1;
    }
    rw_strlcpy(tmp, s, sizeof(tmp));
    out[0] = '\0';
    for (p = strtok_r(tmp, ",", &save); p != NULL;
         p = strtok_r(NULL, ",", &save)) {
        rw_trim(p);
        if (p[0] == '\0') {
            cli_fail("empty option name in options list");
            return -1;
        }
        if (!is_valid_name(p, 63)) {
            cli_fail("bad option name: %s", p);
            return -1;
        }
        if (dhcp_option_find(p) < 0) {
            cli_fail("no such DHCP option: %s", p);
            return -1;
        }
        if (used + strlen(p) + 2 > outn) {
            cli_fail("options list is too long");
            return -1;
        }
        if (used)
            out[used++] = ',';
        strcpy(out + used, p);
        used += strlen(p);
    }
    if (used == 0) {
        cli_fail("options is required");
        return -1;
    }
    return 0;
}

static int dhcp_option_set_ref_ok(const char *name)
{
    if (name == NULL || name[0] == '\0')
        return 1;
    if (dhcp_option_set_find(name) < 0) {
        cli_fail("no such DHCP option set: %s", name);
        return 0;
    }
    return 1;
}

static int add_dhcp_option(Args *a)
{
    const char *name = arg_get(a, "name");
    const char *code_s = arg_get(a, "code");
    const char *value = arg_get(a, "value");
    const char *comment = arg_get(a, "comment");
    char *end = NULL;
    long code;
    int ok, disabled;
    rw_dhcp_option *o;

    if (!is_valid_name(name, 63)) {
        cli_fail("valid name is required (letters, digits, _ - .)");
        return -1;
    }
    if (dhcp_option_find(name) >= 0) {
        cli_fail("DHCP option %s already exists", name);
        return -1;
    }
    if (code_s == NULL || code_s[0] == '\0') {
        cli_fail("code is required");
        return -1;
    }
    code = strtol(code_s, &end, 10);
    if (end == code_s || *end != '\0' || code < 1 || code > 254) {
        cli_fail("code must be an integer 1..254");
        return -1;
    }
    if (value == NULL || value[0] == '\0') {
        cli_fail("value is required");
        return -1;
    }
    if (!dhcp_option_value_ok(value)) {
        cli_fail("bad value: use literal text (max 255) or 0x-prefixed hex bytes");
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (g_cfg.ndhcp_options >= RW_MAX_DHCP_OPTION) {
        cli_fail("too many DHCP options");
        return -1;
    }
    o = &g_cfg.dhcp_options[g_cfg.ndhcp_options++];
    memset(o, 0, sizeof(*o));
    rw_strlcpy(o->name, name, sizeof(o->name));
    o->code = (int)code;
    rw_strlcpy(o->value, value, sizeof(o->value));
    if (comment)
        rw_strlcpy(o->comment, comment, sizeof(o->comment));
    o->disabled = disabled;
    maybe_save();
    return 0;
}

static int add_dhcp_option_set(Args *a)
{
    const char *name = arg_get(a, "name");
    const char *options = arg_get(a, "options");
    const char *comment = arg_get(a, "comment");
    char norm[256];
    int ok, disabled;
    rw_dhcp_option_set *os;

    if (!is_valid_name(name, 63)) {
        cli_fail("valid name is required (letters, digits, _ - .)");
        return -1;
    }
    if (dhcp_option_set_find(name) >= 0) {
        cli_fail("DHCP option set %s already exists", name);
        return -1;
    }
    if (options == NULL) {
        cli_fail("options is required");
        return -1;
    }
    if (options[0] == '\0') {
        norm[0] = '\0';
    } else if (dhcp_option_list_build(options, norm, sizeof(norm)) != 0) {
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (g_cfg.ndhcp_option_sets >= RW_MAX_DHCP_OPTION_SET) {
        cli_fail("too many DHCP option sets");
        return -1;
    }
    os = &g_cfg.dhcp_option_sets[g_cfg.ndhcp_option_sets++];
    memset(os, 0, sizeof(*os));
    rw_strlcpy(os->name, name, sizeof(os->name));
    rw_strlcpy(os->options, norm, sizeof(os->options));
    if (comment)
        rw_strlcpy(os->comment, comment, sizeof(os->comment));
    os->disabled = disabled;
    maybe_save();
    return 0;
}

static int add_dhcp_relay(Args *a)
{
    const char *name = arg_get(a, "name");
    const char *iface = arg_get(a, "interface");
    const char *server = arg_get(a, "dhcp-server");
    const char *local = arg_get(a, "local-address");
    const char *comment = arg_get(a, "comment");
    int ok, disabled;
    rw_dhcp_relay *r;

    if (!is_valid_name(name, 63)) {
        cli_fail("valid name is required (letters, digits, _ - .)");
        return -1;
    }
    if (dhcp_relay_find(name) >= 0) {
        cli_fail("DHCP relay %s already exists", name);
        return -1;
    }
    if (iface == NULL || iface[0] == '\0') {
        cli_fail("interface is required");
        return -1;
    }
    if (config_find_if(iface) == NULL) {
        cli_fail("interface %s does not exist", iface);
        return -1;
    }
    if (server == NULL || !is_ipv4(server)) {
        cli_fail("dhcp-server must be an IPv4 address");
        return -1;
    }
    if (local != NULL && local[0] && !is_ipv4(local)) {
        cli_fail("bad local-address: %s", local);
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (g_cfg.ndhcp_relays >= RW_MAX_DHCP_RELAY) {
        cli_fail("too many DHCP relays");
        return -1;
    }
    r = &g_cfg.dhcp_relays[g_cfg.ndhcp_relays++];
    memset(r, 0, sizeof(*r));
    rw_strlcpy(r->name, name, sizeof(r->name));
    rw_strlcpy(r->interface, iface, sizeof(r->interface));
    rw_strlcpy(r->dhcp_server, server, sizeof(r->dhcp_server));
    if (local)
        rw_strlcpy(r->local_address, local, sizeof(r->local_address));
    if (comment)
        rw_strlcpy(r->comment, comment, sizeof(r->comment));
    r->disabled = disabled;
    maybe_save();
    return 0;
}

static int add_dhcp_server(Args *a)
{
    const char *iface = arg_get(a, "interface");
    const char *pool = arg_get(a, "pool");
    if (pool == NULL || pool[0] == '\0')
        pool = arg_get(a, "address-pool");
    const char *gateway = arg_get(a, "gateway");
    const char *dns = arg_get(a, "dns-server");
    const char *optset = arg_get(a, "dhcp-option-set");
    const char *lt_s = arg_get(a, "lease-time");
    uint32_t start, end;
    int ok, disabled, lease_time = 3600, i;

    if (pool == NULL)
        pool = arg_get(a, "address-pool");
    if (iface == NULL || iface[0] == '\0' || pool == NULL) {
        cli_fail("interface and pool are required");
        return -1;
    }
    if (!dhcp_option_set_ref_ok(optset))
        return -1;
    if (config_find_if(iface) == NULL) {
        cli_fail("interface %s does not exist", iface);
        return -1;
    }
    for (i = 0; i < g_cfg.ndhcp_servers; i++) {
        if (!strcmp(g_cfg.dhcp_servers[i].interface, iface)) {
            cli_fail("a DHCP server already uses %s", iface);
            return -1;
        }
    }
    if (config_resolve_pool(pool, &start, &end) != 0 ||
        end - start + 1 > 1024) {
        cli_fail("pool must be a start-end range, a pool name or at most 1024 addresses");
        return -1;
    }
    if (gateway != NULL && gateway[0] && !is_ipv4(gateway)) {
        cli_fail("bad gateway: %s", gateway);
        return -1;
    }
    if (dns != NULL && dns[0] && !is_ipv4(dns)) {
        cli_fail("bad dns-server: %s", dns);
        return -1;
    }
    if (lt_s != NULL && rw_parse_duration(lt_s, &lease_time) != 0) {
        cli_fail("bad lease-time: %s", lt_s);
        return -1;
    }
    if (lease_time < 60 || lease_time > 604800) {
        cli_fail("lease-time must be 60s..7d");
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (g_cfg.ndhcp_servers >= RW_MAX_DHCP_SERVER) {
        cli_fail("too many DHCP servers");
        return -1;
    }
    memset(&g_cfg.dhcp_servers[g_cfg.ndhcp_servers], 0,
           sizeof(g_cfg.dhcp_servers[0]));
    rw_strlcpy(g_cfg.dhcp_servers[g_cfg.ndhcp_servers].interface, iface,
               sizeof(g_cfg.dhcp_servers[0].interface));
    rw_strlcpy(g_cfg.dhcp_servers[g_cfg.ndhcp_servers].pool, pool,
               sizeof(g_cfg.dhcp_servers[0].pool));
    if (gateway)
        rw_strlcpy(g_cfg.dhcp_servers[g_cfg.ndhcp_servers].gateway, gateway,
                   sizeof(g_cfg.dhcp_servers[0].gateway));
    if (dns)
        rw_strlcpy(g_cfg.dhcp_servers[g_cfg.ndhcp_servers].dns_server, dns,
                   sizeof(g_cfg.dhcp_servers[0].dns_server));
    if (optset)
        rw_strlcpy(g_cfg.dhcp_servers[g_cfg.ndhcp_servers].dhcp_option_set, optset,
                   sizeof(g_cfg.dhcp_servers[0].dhcp_option_set));
    g_cfg.dhcp_servers[g_cfg.ndhcp_servers].lease_time = lease_time;
    g_cfg.dhcp_servers[g_cfg.ndhcp_servers].disabled = disabled;
    g_cfg.ndhcp_servers++;
    maybe_save();
    return 0;
}

static int add_dhcp_network(Args *a)
{
    const char *address = arg_get(a, "address");
    const char *gateway = arg_get(a, "gateway");
    const char *dns = arg_get(a, "dns-server");
    const char *domain = arg_get(a, "domain");
    const char *ntp = arg_get(a, "ntp-server");
    const char *optset = arg_get(a, "dhcp-option-set");
    const char *comment = arg_get(a, "comment");
    int ok, disabled;
    rw_dhcp_network *net;

    if (address == NULL || !is_cidr(address)) {
        cli_fail("address is required (CIDR)");
        return -1;
    }
    if (!dhcp_option_set_ref_ok(optset))
        return -1;
    if (config_find_dhcp_network(address) != NULL) {
        cli_fail("DHCP network %s already exists", address);
        return -1;
    }
    if (gateway != NULL && gateway[0] && !is_ipv4(gateway)) {
        cli_fail("bad gateway: %s", gateway);
        return -1;
    }
    if (dns != NULL && dns[0]) {
        char list[RW_MAX_DNS_SERVERS][64];
        int n;
        if (parse_dns_list(dns, list, &n) != 0)
            return -1;
    }
    if (domain != NULL && strlen(domain) >= 64) {
        cli_fail("domain is too long");
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (g_cfg.ndhcp_networks >= RW_MAX_DHCP_NETWORK) {
        cli_fail("too many DHCP networks");
        return -1;
    }
    net = &g_cfg.dhcp_networks[g_cfg.ndhcp_networks++];
    memset(net, 0, sizeof(*net));
    rw_strlcpy(net->address, address, sizeof(net->address));
    if (gateway)
        rw_strlcpy(net->gateway, gateway, sizeof(net->gateway));
    if (dns)
        rw_strlcpy(net->dns_server, dns, sizeof(net->dns_server));
    if (domain)
        rw_strlcpy(net->domain, domain, sizeof(net->domain));
    if (ntp)
        rw_strlcpy(net->ntp_server, ntp, sizeof(net->ntp_server));
    if (optset)
        rw_strlcpy(net->dhcp_option_set, optset, sizeof(net->dhcp_option_set));
    if (comment)
        rw_strlcpy(net->comment, comment, sizeof(net->comment));
    net->disabled = disabled;
    maybe_save();
    return 0;
}

static int add_dhcp_client(Args *a)
{
    const char *iface = arg_get(a, "interface");
    int ok, disabled, adr, upd, i;

    if (iface == NULL || iface[0] == '\0') {
        cli_fail("interface is required");
        return -1;
    }
    if (config_find_if(iface) == NULL) {
        cli_fail("interface %s does not exist", iface);
        return -1;
    }
    for (i = 0; i < g_cfg.ndhcp_clients; i++) {
        if (!strcmp(g_cfg.dhcp_clients[i].interface, iface)) {
            cli_fail("a DHCP client already uses %s", iface);
            return -1;
        }
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    adr = bool_value(a, "add-default-route", 1, &ok);
    if (!ok)
        return -1;
    upd = bool_value(a, "use-peer-dns", 1, &ok);
    if (!ok)
        return -1;
    if (g_cfg.ndhcp_clients >= RW_MAX_DHCP_CLIENT) {
        cli_fail("too many DHCP clients");
        return -1;
    }
    memset(&g_cfg.dhcp_clients[g_cfg.ndhcp_clients], 0,
           sizeof(g_cfg.dhcp_clients[0]));
    rw_strlcpy(g_cfg.dhcp_clients[g_cfg.ndhcp_clients].interface, iface,
               sizeof(g_cfg.dhcp_clients[0].interface));
    rw_strlcpy(g_cfg.dhcp_clients[g_cfg.ndhcp_clients].status,
               disabled ? "disabled" : "searching",
               sizeof(g_cfg.dhcp_clients[0].status));
    g_cfg.dhcp_clients[g_cfg.ndhcp_clients].disabled = disabled;
    g_cfg.dhcp_clients[g_cfg.ndhcp_clients].add_default_route = adr;
    g_cfg.dhcp_clients[g_cfg.ndhcp_clients].use_peer_dns = upd;
    g_cfg.ndhcp_clients++;
    maybe_save();
    return 0;
}

static int add_lease(Args *a)
{
    const char *addr_s = arg_get(a, "address");
    const char *mac_s = arg_get(a, "mac-address");
    const char *host = arg_get(a, "hostname");

    if (mac_s == NULL)
        mac_s = arg_get(a, "mac");
    const char *exp_s = arg_get(a, "expires");
    uint32_t addr;
    unsigned char mac[6];
    time_t expires;
    int i;

    if (addr_s == NULL || mac_s == NULL) {
        cli_fail("address and mac-address are required");
        return -1;
    }
    if (rw_parse_ipv4(addr_s, &addr) != 0) {
        cli_fail("bad address: %s", addr_s);
        return -1;
    }
    if (rw_parse_mac(mac_s, mac) != 0) {
        cli_fail("bad mac: %s", mac_s);
        return -1;
    }
    /* A lease added by hand is a static reservation: it never expires unless
     * expires=<unix time> is given explicitly (0 also means never). */
    expires = 0;
    if (exp_s != NULL && exp_s[0]) {
        char *end = NULL;
        long v;
        errno = 0;
        v = strtol(exp_s, &end, 10);
        if (errno != 0 || end == exp_s || *end != '\0' || v < 0) {
            cli_fail("bad expires value");
            return -1;
        }
        expires = (time_t)v;
    }
    if (expires != 0 && expires <= time(NULL))
        return 0;
    for (i = 0; i < g_cfg.nleases; i++) {
        if (g_cfg.leases[i].used && !memcmp(g_cfg.leases[i].mac, mac, 6)) {
            g_cfg.leases[i].address = addr;
            g_cfg.leases[i].expires = expires;
            if (host)
                rw_strlcpy(g_cfg.leases[i].hostname, host,
                           sizeof(g_cfg.leases[i].hostname));
            maybe_save();
            return 0;
        }
    }
    for (i = 0; i < g_cfg.nleases; i++) {
        if (g_cfg.leases[i].used && g_cfg.leases[i].address == addr) {
            cli_fail("lease address %s is already used", addr_s);
            return -1;
        }
    }
    if (g_cfg.nleases >= RW_MAX_LEASE) {
        cli_fail("too many leases");
        return -1;
    }
    memset(&g_cfg.leases[g_cfg.nleases], 0, sizeof(g_cfg.leases[0]));
    g_cfg.leases[g_cfg.nleases].address = addr;
    memcpy(g_cfg.leases[g_cfg.nleases].mac, mac, 6);
    g_cfg.leases[g_cfg.nleases].expires = expires;
    if (host)
        rw_strlcpy(g_cfg.leases[g_cfg.nleases].hostname, host,
                   sizeof(g_cfg.leases[0].hostname));
    g_cfg.leases[g_cfg.nleases].used = 1;
    g_cfg.nleases++;
    maybe_save();
    return 0;
}

static int add_pool(Args *a)
{
    const char *name = arg_get(a, "name");
    const char *ranges = arg_get(a, "ranges");
    const char *comment = arg_get(a, "comment");
    uint32_t start, end;
    int ok, disabled;

    if (name == NULL || !is_valid_name(name, 63)) {
        cli_fail("name is required (max 63 characters)");
        return -1;
    }
    if (config_find_pool(name) != NULL) {
        cli_fail("pool %s already exists", name);
        return -1;
    }
    if (ranges == NULL || ranges[0] == '\0') {
        cli_fail("ranges is required (start-end)");
        return -1;
    }
    if (rw_parse_pool(ranges, &start, &end) != 0 || end - start + 1 > 1024) {
        cli_fail("ranges must be start-end and at most 1024 addresses");
        return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    if (g_cfg.npools >= RW_MAX_POOL) {
        cli_fail("too many pools");
        return -1;
    }
    memset(&g_cfg.pools[g_cfg.npools], 0, sizeof(g_cfg.pools[0]));
    rw_strlcpy(g_cfg.pools[g_cfg.npools].name, name,
               sizeof(g_cfg.pools[0].name));
    rw_strlcpy(g_cfg.pools[g_cfg.npools].ranges, ranges,
               sizeof(g_cfg.pools[0].ranges));
    if (comment)
        rw_strlcpy(g_cfg.pools[g_cfg.npools].comment, comment,
                   sizeof(g_cfg.pools[0].comment));
    g_cfg.pools[g_cfg.npools].disabled = disabled;
    g_cfg.npools++;
    maybe_save();
    return 0;
}

static int valid_dns_name(const char *s)
{
    size_t i;

    if (s == NULL || s[0] == '\0' || strlen(s) > 127)
        return 0;
    for (i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (isalnum(c) || c == '-' || c == '_' || c == '.')
            continue;
        if (c == '*' && i == 0 && s[1] == '.')
            continue;
        return 0;
    }
    return 1;
}

/* Normalise an /ip dns static record type to its upper-case name. Returns 0
 * on success, -1 for an unsupported type. */
static int dns_record_type(const char *s, char *out, size_t outn)
{
    static const char *types[] = { "A", "AAAA", "CNAME", "NS", "MX", "TXT",
                                   "PTR", "SRV" };
    size_t i;

    if (s == NULL || s[0] == '\0') {
        rw_strlcpy(out, "A", outn);
        return 0;
    }
    if (strlen(s) >= outn)
        return -1;
    for (i = 0; s[i]; i++)
        out[i] = (char)toupper((unsigned char)s[i]);
    out[i] = '\0';
    for (i = 0; i < sizeof(types) / sizeof(types[0]); i++)
        if (!strcmp(out, types[i]))
            return 0;
    return -1;
}

/* Checks the value (address=) for the given record type. */
static int dns_record_value_ok(const char *rtype, const char *value)
{
    uint32_t ip;
    struct in6_addr v6;

    if (value == NULL)
        return 0;
    if (!strcmp(rtype, "A"))
        return rw_parse_ipv4(value, &ip) == 0;
    if (value[0] == '\0')
        return 0;
    if (!strcmp(rtype, "AAAA"))
        return inet_pton(AF_INET6, value, &v6) == 1;
    if (!strcmp(rtype, "CNAME") || !strcmp(rtype, "NS") ||
        !strcmp(rtype, "PTR"))
        return value[0] != '*' && valid_dns_name(value);
    if (!strcmp(rtype, "SRV")) {
        char target[128];
        unsigned int pri, weight, port;
        char extra;

        if (sscanf(value, "%u %u %u %127s %c", &pri, &weight, &port, target,
                   &extra) != 4)
            return 0;
        if (pri > 65535 || weight > 65535 || port > 65535)
            return 0;
        return target[0] != '*' && valid_dns_name(target);
    }
    if (!strcmp(rtype, "MX")) {
        const char *sp = strchr(value, ' ');
        char num[8];
        size_t n, k;

        if (sp == NULL || sp == value)
            return 0;
        n = (size_t)(sp - value);
        if (n >= sizeof(num))
            return 0;
        memcpy(num, value, n);
        num[n] = '\0';
        for (k = 0; k < n; k++)
            if (!isdigit((unsigned char)num[k]))
                return 0;
        if (atoi(num) > 65535)
            return 0;
        return valid_dns_name(sp + 1);
    }
    if (!strcmp(rtype, "TXT"))
        return strlen(value) < 128;
    return 0;
}

static int add_dns_static(Args *a)
{
    const char *name = arg_get(a, "name");
    const char *address = arg_get(a, "address");
    const char *comment = arg_get(a, "comment");
    const char *type = arg_get(a, "type");
    int ok, disabled, ttl, i;
    char rtype[8];

    if (!valid_dns_name(name)) {
        cli_fail("name is required and must be a valid host name");
        return -1;
    }
    if (dns_record_type(type, rtype, sizeof(rtype)) != 0) {
        cli_fail("unsupported DNS record type: %s (use A, AAAA, CNAME, NS, MX, TXT, PTR or SRV)",
                 type ? type : "");
        return -1;
    }
    if (!dns_record_value_ok(rtype, address)) {
        if (!strcmp(rtype, "A"))
            cli_fail("address is required and must be an IPv4 address");
        else if (!strcmp(rtype, "AAAA"))
            cli_fail("address is required and must be an IPv6 address");
        else if (!strcmp(rtype, "CNAME") || !strcmp(rtype, "NS") ||
                 !strcmp(rtype, "PTR"))
            cli_fail("address is required and must be a valid host name");
        else if (!strcmp(rtype, "MX"))
            cli_fail("address must be \"<preference> <host>\" (for example \"10 mail.example.com\")");
        else if (!strcmp(rtype, "SRV"))
            cli_fail("address must be \"<priority> <weight> <port> <target>\" (for example \"10 20 443 host.example.com\")");
        else
            cli_fail("address is required for TXT record (up to 127 characters)");
        return -1;
    }
    ttl = int_value(a, "ttl", 3600, 1, 604800, &ok);
    if (!ok)
        return -1;
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    for (i = 0; i < g_cfg.ndns_static; i++) {
        const char *it = g_cfg.dns_static[i].type[0] ? g_cfg.dns_static[i].type : "A";
        if (!strcasecmp(g_cfg.dns_static[i].name, name) &&
            !strcmp(it, rtype) &&
            !strcmp(g_cfg.dns_static[i].address, address)) {
            cli_fail("static DNS record %s %s -> %s already exists", name, rtype, address);
            return -1;
        }
    }
    if (g_cfg.ndns_static >= RW_MAX_DNS_STATIC) {
        cli_fail("too many static DNS records");
        return -1;
    }
    memset(&g_cfg.dns_static[g_cfg.ndns_static], 0,
           sizeof(g_cfg.dns_static[0]));
    rw_strlcpy(g_cfg.dns_static[g_cfg.ndns_static].name, name,
               sizeof(g_cfg.dns_static[0].name));
    rw_strlcpy(g_cfg.dns_static[g_cfg.ndns_static].address, address,
               sizeof(g_cfg.dns_static[0].address));
    rw_strlcpy(g_cfg.dns_static[g_cfg.ndns_static].type, rtype,
               sizeof(g_cfg.dns_static[0].type));
    if (comment)
        rw_strlcpy(g_cfg.dns_static[g_cfg.ndns_static].comment, comment,
                   sizeof(g_cfg.dns_static[0].comment));
    g_cfg.dns_static[g_cfg.ndns_static].ttl = ttl;
    g_cfg.dns_static[g_cfg.ndns_static].disabled = disabled;
    g_cfg.ndns_static++;
    maybe_save();
    return 0;
}

int cmd_add(Menu *m, Args *a)
{
    switch (m->id) {
    case M_IP_POOL: return add_pool(a);
    case M_IP_DNS_STATIC: return add_dns_static(a);    case M_IF_BRIDGE: return add_bridge(a);
    case M_IF_BRIDGE_PORT: return add_bridge_port(a);
    case M_IF_VLAN: return add_vlan(a);
    case M_IF_WIREGUARD: return add_wireguard(a);
    case M_IF_WIREGUARD_PEER: return add_wireguard_peer(a);
    case M_IP_ADDRESS: return add_address(a);
    case M_IP_ROUTE: return add_route(a);
    case M_IPV6_ADDRESS: return add_ipv6_address(a);
    case M_IPV6_ROUTE: return add_ipv6_route(a);
    case M_IPV6_FW_FILTER: return add_ipv6_filter(a);
    case M_IPV6_ND: return add_ipv6_nd(a);
    case M_IPV6_DHCP_CLIENT: return add_ipv6_dhcp_client(a);
    case M_IPV6_DHCP_SERVER: return add_ipv6_dhcp_server(a);
    case M_IPV6_FW_NAT: return add_ipv6_nat(a);
    case M_IP_FW_FILTER: return add_filter(a);
    case M_IP_FW_NAT: return add_nat(a);
    case M_IP_FW_ADDR_LIST: return add_addr_list(a);
    case M_IP_DHCP_SERVER: return add_dhcp_server(a);
    case M_IP_DHCP_SERVER_LEASE: return add_lease(a);
    case M_IP_DHCP_SERVER_NETWORK: return add_dhcp_network(a);
    case M_IP_DHCP_SERVER_OPTION: return add_dhcp_option(a);
    case M_IP_DHCP_SERVER_OPTION_SET: return add_dhcp_option_set(a);
    case M_IP_DHCP_RELAY: return add_dhcp_relay(a);
    case M_IP_DHCP_CLIENT: return add_dhcp_client(a);
    case M_USER: return add_user(a);
    case M_SYSTEM_LOGGING: return add_log_rule(a);
    case M_SYSTEM_LOGGING_ACTION: return add_log_action(a);
    case M_SYSTEM_SCHEDULER: return add_scheduler(a);
    case M_TOOL_NETWATCH: return add_netwatch(a);
    case M_SYSTEM_WEB_CERT: return regen_web_cert(a);
    case M_SYSTEM_SSH_KEY: return add_ssh_key(a);
    default:
        cli_fail("add is not available in this menu");
        return -1;
    }
}

static void rename_refs(const char *oldname, const char *newname)
{
    int i;

    for (i = 0; i < g_cfg.nbports; i++) {
        if (!strcmp(g_cfg.bports[i].bridge, oldname))
            rw_strlcpy(g_cfg.bports[i].bridge, newname, sizeof(g_cfg.bports[i].bridge));
        if (!strcmp(g_cfg.bports[i].iface, oldname))
            rw_strlcpy(g_cfg.bports[i].iface, newname, sizeof(g_cfg.bports[i].iface));
    }
    for (i = 0; i < g_cfg.naddrs; i++) {
        if (!strcmp(g_cfg.addrs[i].iface, oldname))
            rw_strlcpy(g_cfg.addrs[i].iface, newname, sizeof(g_cfg.addrs[i].iface));
    }
    for (i = 0; i < g_cfg.nifs; i++) {
        if (!strcmp(g_cfg.ifs[i].parent, oldname))
            rw_strlcpy(g_cfg.ifs[i].parent, newname, sizeof(g_cfg.ifs[i].parent));
    }
    for (i = 0; i < g_cfg.nfilters; i++) {
        if (!strcmp(g_cfg.filters[i].in_if, oldname))
            rw_strlcpy(g_cfg.filters[i].in_if, newname, sizeof(g_cfg.filters[i].in_if));
        if (!strcmp(g_cfg.filters[i].out_if, oldname))
            rw_strlcpy(g_cfg.filters[i].out_if, newname, sizeof(g_cfg.filters[i].out_if));
    }
    for (i = 0; i < g_cfg.nnats; i++) {
        if (!strcmp(g_cfg.nats[i].out_if, oldname))
            rw_strlcpy(g_cfg.nats[i].out_if, newname, sizeof(g_cfg.nats[i].out_if));
    }
    for (i = 0; i < g_cfg.nroutes; i++) {
        if (!strcmp(g_cfg.routes[i].gateway, oldname))
            rw_strlcpy(g_cfg.routes[i].gateway, newname, sizeof(g_cfg.routes[i].gateway));
        if (!strcmp(g_cfg.routes[i].iface, oldname))
            rw_strlcpy(g_cfg.routes[i].iface, newname, sizeof(g_cfg.routes[i].iface));
    }
    for (i = 0; i < g_cfg.ndhcp_servers; i++) {
        if (!strcmp(g_cfg.dhcp_servers[i].interface, oldname))
            rw_strlcpy(g_cfg.dhcp_servers[i].interface, newname,
                       sizeof(g_cfg.dhcp_servers[i].interface));
    }
    for (i = 0; i < g_cfg.ndhcp_clients; i++) {
        if (!strcmp(g_cfg.dhcp_clients[i].interface, oldname))
            rw_strlcpy(g_cfg.dhcp_clients[i].interface, newname,
                       sizeof(g_cfg.dhcp_clients[i].interface));
    }
}

static int set_interfaces(Menu *m, Args *a)
{
    int nums[RW_MAX_IF];
    int n = parse_item_numbers(a, nums, RW_MAX_IF);
    const char *name = arg_get(a, "name");
    const char *mtu_s = arg_get(a, "mtu");
    const char *dis_s = arg_get(a, "disabled");
    int i;

    if (n <= 0) {
        cli_fail("no interface specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_iface *ifp;
        if (nums[i] < 0 || nums[i] >= g_cfg.nifs) {
            cli_fail("no such interface %d", nums[i]);
            return -1;
        }
        ifp = &g_cfg.ifs[nums[i]];
        if (m->id == M_IF_ETHERNET && ifp->type != RW_IF_ETHER)
            continue;
        if (m->id == M_IF_BRIDGE && ifp->type != RW_IF_BRIDGE)
            continue;
        if (m->id == M_IF_VLAN && ifp->type != RW_IF_VLAN)
            continue;
        if (name != NULL && strcmp(name, ifp->name) != 0) {
            if (config_find_if(name) != NULL) {
                cli_fail("interface %s already exists", name);
                return -1;
            }
            if (!is_valid_name(name, 63)) {
                cli_fail("bad interface name: %s", name);
                return -1;
            }
            if (ifp->type == RW_IF_BRIDGE || ifp->type == RW_IF_VLAN) {
                if (strlen(name) > 15) {
                    cli_fail("bridge/VLAN names are limited to 15 characters on Linux");
                    return -1;
                }
                net_if_down(ifp->osname);
                if (net_if_rename(ifp->osname, name) != 0) {
                    cli_fail("cannot rename %s: %s", ifp->name, strerror(errno));
                    net_if_up(ifp->osname);
                    return -1;
                }
                rw_strlcpy(ifp->osname, name, sizeof(ifp->osname));
                if (!ifp->disabled)
                    net_if_up(ifp->osname);
            }
            rename_refs(ifp->name, name);
            rw_strlcpy(ifp->name, name, sizeof(ifp->name));
        }
        if (mtu_s != NULL) {
            int ok;
            int mtu = int_value(a, "mtu", 0, 68, 9000, &ok);
            if (!ok)
                return -1;
            ifp->mtu = mtu;
            if (net_if_present(ifp->osname) && net_if_set_mtu(ifp->osname, mtu) != 0) {
                cli_fail("cannot set MTU on %s: %s", ifp->name, strerror(errno));
                return -1;
            }
        }
        if (dis_s != NULL) {
            int ok;
            int disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
            ifp->disabled = disabled;
            if (net_if_present(ifp->osname)) {
                if (disabled)
                    net_if_down(ifp->osname);
                else
                    net_if_up(ifp->osname);
            }
        }
    }
    maybe_save();
    return 0;
}

static int set_bridge_ports(Args *a)
{
    int nums[RW_MAX_BPORT];
    int n = parse_item_numbers(a, nums, RW_MAX_BPORT);
    int ok, i;
    const char *dis_s = arg_get(a, "disabled");

    if (n <= 0) {
        cli_fail("no bridge port specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_bport *p;
        rw_iface *ifp;
        if (nums[i] < 0 || nums[i] >= g_cfg.nbports) {
            cli_fail("no such bridge port %d", nums[i]);
            return -1;
        }
        p = &g_cfg.bports[nums[i]];
        if (dis_s != NULL) {
            p->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
            ifp = config_find_if(p->iface);
            if (ifp && net_if_present(ifp->osname)) {
                if (p->disabled)
                    net_if_down(ifp->osname);
                else
                    net_if_up(ifp->osname);
            }
        }
    }
    maybe_save();
    return 0;
}

static void addr_apply(rw_addr *a)
{
    rw_iface *ifp = config_find_if(a->iface);
    char err[128];

    if (ifp == NULL || a->disabled)
        return;
    if (net_ip_add(ifp->osname, a->address, err, sizeof(err)) != 0)
        rw_log(2, "ip", "cannot add %s on %s: %s", a->address, a->iface, err);
}

static void addr_unapply(rw_addr *a)
{
    rw_iface *ifp = config_find_if(a->iface);
    char err[128];

    if (ifp == NULL || a->disabled)
        return;
    if (net_ip_del(ifp->osname, a->address, err, sizeof(err)) != 0)
        rw_log(1, "ip", "cannot remove %s on %s: %s", a->address, a->iface, err);
}

static int set_addresses(Args *a)
{
    int nums[RW_MAX_ADDR];
    int n = parse_item_numbers(a, nums, RW_MAX_ADDR);
    int i, ok;

    if (n <= 0) {
        cli_fail("no address specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_addr *oldp, old;
        rw_addr neu;
        rw_iface *ifp;
        char err[128];

        if (nums[i] < 0 || nums[i] >= g_cfg.naddrs) {
            cli_fail("no such address %d", nums[i]);
            return -1;
        }
        oldp = &g_cfg.addrs[nums[i]];
        old = *oldp;
        neu = old;
        if (arg_get(a, "address") != NULL) {
            rw_strlcpy(neu.address, arg_get(a, "address"), sizeof(neu.address));
            if (!is_cidr(neu.address)) {
                cli_fail("bad address: %s", neu.address);
                return -1;
            }
        }
        if (arg_get(a, "interface") != NULL) {
            rw_strlcpy(neu.iface, arg_get(a, "interface"), sizeof(neu.iface));
            if (config_find_if(neu.iface) == NULL) {
                cli_fail("interface %s does not exist", neu.iface);
                return -1;
            }
        }
        if (arg_get(a, "disabled") != NULL) {
            neu.disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
        if (arg_get(a, "comment") != NULL)
            rw_strlcpy(neu.comment, arg_get(a, "comment"), sizeof(neu.comment));
        if (old.disabled == 0)
            addr_unapply(&old);
        *oldp = neu;
        if (!neu.disabled) {
            ifp = config_find_if(neu.iface);
            if (ifp == NULL || net_ip_add(ifp->osname, neu.address, err, sizeof(err)) != 0) {
                *oldp = old;
                if (!old.disabled)
                    addr_apply(&old);
                cli_fail("cannot change address: %s", ifp ? err : "no interface");
                return -1;
            }
        }
    }
    maybe_save();
    return 0;
}

static int set_routes(Args *a)
{
    int nums[RW_MAX_ROUTE];
    int n = parse_item_numbers(a, nums, RW_MAX_ROUTE);
    int i;
    rw_route *snap;

    if (n <= 0) {
        cli_fail("no route specified");
        return -1;
    }
    snap = malloc(sizeof(g_cfg.routes));
    if (snap == NULL) {
        cli_fail("out of memory");
        return -1;
    }
    memcpy(snap, g_cfg.routes, sizeof(g_cfg.routes));
    for (i = 0; i < n; i++) {
        rw_route *oldp, old, neu;

        if (nums[i] < 0 || nums[i] >= g_cfg.nroutes) {
            memcpy(g_cfg.routes, snap, sizeof(g_cfg.routes));
            free(snap);
            cli_fail("no such route %d", nums[i]);
            return -1;
        }
        oldp = &g_cfg.routes[nums[i]];
        old = *oldp;
        if (route_fill_from_args(&old, a, &neu) != 0) {
            memcpy(g_cfg.routes, snap, sizeof(g_cfg.routes));
            free(snap);
            return -1;
        }
        if (strcmp(old.gateway, neu.gateway) ||
            strcmp(old.iface, neu.iface) ||
            old.blackhole != neu.blackhole ||
            strcmp(old.check_gateway, neu.check_gateway) ||
            old.disabled != neu.disabled) {
            neu.probe_fail = 0;
            neu.reachable = !strcmp(neu.check_gateway, "ping") ? 0 : 1;
        }
        neu.active = 0;
        *oldp = neu;
    }
    if (!g_cli_replaying && config_apply_routes() != 0) {
        memcpy(g_cfg.routes, snap, sizeof(g_cfg.routes));
        config_apply_routes();
        free(snap);
        cli_fail("cannot change route");
        return -1;
    }
    free(snap);
    maybe_save();
    return 0;
}

static int set_filters(Args *a)
{
    int nums[RW_MAX_FILTER];
    int n = parse_item_numbers(a, nums, RW_MAX_FILTER);
    int i, ok;

    if (n <= 0) {
        cli_fail("no rule specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_filter *r;
        const char *v;
        if (nums[i] < 0 || nums[i] >= g_cfg.nfilters) {
            cli_fail("no such rule %d", nums[i]);
            return -1;
        }
        r = &g_cfg.filters[nums[i]];
        if ((v = arg_get(a, "chain")) != NULL) {
            if (strcmp(v, "input") && strcmp(v, "forward") && strcmp(v, "output")) {
                cli_fail("bad chain: %s", v);
                return -1;
            }
            rw_strlcpy(r->chain, v, sizeof(r->chain));
        }
        if ((v = arg_get(a, "action")) != NULL) {
            if (strcmp(v, "accept") && strcmp(v, "drop") && strcmp(v, "reject")) {
                cli_fail("bad action: %s", v);
                return -1;
            }
            rw_strlcpy(r->action, v, sizeof(r->action));
        }
        if ((v = arg_get(a, "src-address")) != NULL)
            rw_strlcpy(r->src, v, sizeof(r->src));
        if ((v = arg_get(a, "dst-address")) != NULL)
            rw_strlcpy(r->dst, v, sizeof(r->dst));
        if ((v = arg_get(a, "src-address-list")) != NULL) {
            if (v[0] && !is_valid_name(v, 63)) {
                cli_fail("bad src-address-list: %s", v);
                return -1;
            }
            rw_strlcpy(r->src_list, v, sizeof(r->src_list));
        }
        if ((v = arg_get(a, "dst-address-list")) != NULL) {
            if (v[0] && !is_valid_name(v, 63)) {
                cli_fail("bad dst-address-list: %s", v);
                return -1;
            }
            rw_strlcpy(r->dst_list, v, sizeof(r->dst_list));
        }
        if ((v = arg_get(a, "protocol")) != NULL)
            rw_strlcpy(r->proto, strcmp(v, "any") ? v : "", sizeof(r->proto));
        if ((v = arg_get(a, "dst-port")) != NULL)
            rw_strlcpy(r->dst_port, v, sizeof(r->dst_port));
        if ((v = arg_get(a, "in-interface")) != NULL)
            rw_strlcpy(r->in_if, v, sizeof(r->in_if));
        if ((v = arg_get(a, "out-interface")) != NULL)
            rw_strlcpy(r->out_if, v, sizeof(r->out_if));
        if ((v = arg_get(a, "connection-state")) != NULL) {
            char norm[64];
            if (normalize_conn_state(v, norm, sizeof(norm)) != 0) {
                cli_fail("bad connection-state: %s", v);
                return -1;
            }
            rw_strlcpy(r->conn_state, norm, sizeof(r->conn_state));
        }
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(r->comment, v, sizeof(r->comment));
        if (arg_get(a, "disabled") != NULL) {
            r->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
    }
    config_apply_firewall();
    maybe_save();
    return 0;
}

static int set_nats(Args *a)
{
    int nums[RW_MAX_NAT];
    int n = parse_item_numbers(a, nums, RW_MAX_NAT);
    int i, ok;

    if (n <= 0) {
        cli_fail("no rule specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_nat tmp;
        const char *v;
        char err[160];
        if (nums[i] < 0 || nums[i] >= g_cfg.nnats) {
            cli_fail("no such rule %d", nums[i]);
            return -1;
        }
        tmp = g_cfg.nats[nums[i]];
        if ((v = arg_get(a, "chain")) != NULL)
            rw_strlcpy(tmp.chain, v, sizeof(tmp.chain));
        if ((v = arg_get(a, "action")) != NULL)
            rw_strlcpy(tmp.action, v, sizeof(tmp.action));
        if ((v = arg_get(a, "src-address")) != NULL)
            rw_strlcpy(tmp.src, v, sizeof(tmp.src));
        if ((v = arg_get(a, "dst-address")) != NULL)
            rw_strlcpy(tmp.dst, v, sizeof(tmp.dst));
        if ((v = arg_get(a, "src-address-list")) != NULL)
            rw_strlcpy(tmp.src_list, v, sizeof(tmp.src_list));
        if ((v = arg_get(a, "dst-address-list")) != NULL)
            rw_strlcpy(tmp.dst_list, v, sizeof(tmp.dst_list));
        if ((v = arg_get(a, "protocol")) != NULL)
            rw_strlcpy(tmp.proto, strcmp(v, "any") ? v : "", sizeof(tmp.proto));
        if ((v = arg_get(a, "dst-port")) != NULL)
            rw_strlcpy(tmp.dst_port, v, sizeof(tmp.dst_port));
        if ((v = arg_get(a, "in-interface")) != NULL)
            rw_strlcpy(tmp.in_if, v, sizeof(tmp.in_if));
        if ((v = arg_get(a, "out-interface")) != NULL)
            rw_strlcpy(tmp.out_if, v, sizeof(tmp.out_if));
        if ((v = arg_get(a, "to-addresses")) != NULL)
            rw_strlcpy(tmp.to_addr, v, sizeof(tmp.to_addr));
        if ((v = arg_get(a, "to-ports")) != NULL)
            rw_strlcpy(tmp.to_port, v, sizeof(tmp.to_port));
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(tmp.comment, v, sizeof(tmp.comment));
        if (arg_get(a, "disabled") != NULL) {
            tmp.disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
        if (nat_rule_check(&tmp, err, sizeof(err)) != 0) {
            cli_fail("%s", err);
            return -1;
        }
        g_cfg.nats[nums[i]] = tmp;
    }
    config_apply_firewall();
    maybe_save();
    return 0;
}

static int set_addr_list(Args *a)
{
    int nums[RW_MAX_ADDR_LIST];
    int n = parse_item_numbers(a, nums, RW_MAX_ADDR_LIST);
    int i, ok;
    const char *v;

    if (n <= 0) {
        cli_fail("no entry specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_addr_list_entry *e;
        if (nums[i] < 0 || nums[i] >= g_cfg.naddr_list) {
            cli_fail("no such address-list entry %d", nums[i]);
            return -1;
        }
        e = &g_cfg.addr_list[nums[i]];
        if ((v = arg_get(a, "list")) != NULL) {
            if (!is_valid_name(v, 63)) {
                cli_fail("bad list: %s", v);
                return -1;
            }
            rw_strlcpy(e->list, v, sizeof(e->list));
        }
        if ((v = arg_get(a, "address")) != NULL) {
            if (!is_cidr(v)) {
                cli_fail("bad address: %s", v);
                return -1;
            }
            rw_strlcpy(e->address, v, sizeof(e->address));
        }
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(e->comment, v, sizeof(e->comment));
        if (arg_get(a, "disabled") != NULL) {
            e->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
    }
    config_apply_firewall();
    maybe_save();
    return 0;
}

static int enabled_full_users(void)
{
    int i, n = 0;
    for (i = 0; i < g_cfg.nusers; i++) {
        if (!g_cfg.users[i].disabled && !strcmp(g_cfg.users[i].group, "full"))
            n++;
    }
    return n;
}

static int set_users(Args *a)
{
    int nums[RW_MAX_USER];
    int n = parse_item_numbers(a, nums, RW_MAX_USER);
    int i, ok;
    const char *v;

    if (n <= 0) {
        cli_fail("no user specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_user *u;
        if (nums[i] < 0 || nums[i] >= g_cfg.nusers) {
            cli_fail("no such user %d", nums[i]);
            return -1;
        }
        u = &g_cfg.users[nums[i]];
        if ((v = arg_get(a, "name")) != NULL) {
            if (!is_valid_name(v, 31)) {
                cli_fail("bad user name: %s", v);
                return -1;
            }
            if (strcmp(v, u->name) && config_find_user(v) != NULL) {
                cli_fail("user %s already exists", v);
                return -1;
            }
            rw_strlcpy(u->name, v, sizeof(u->name));
        }
        if ((v = arg_get(a, "group")) != NULL) {
            if (strcmp(v, "full") && strcmp(v, "read") && strcmp(v, "write")) {
                cli_fail("bad group: %s", v);
                return -1;
            }
            rw_strlcpy(u->group, v, sizeof(u->group));
        }
        if ((v = arg_get(a, "password")) != NULL)
            config_set_password(u, v);
        if ((v = arg_get(a, "password-hash")) != NULL) {
            const char *dollar = strchr(v, '$');
            if (dollar && strlen(dollar + 1) == 64 && (size_t)(dollar - v) < sizeof(u->salt)) {
                size_t k = (size_t)(dollar - v);
                memcpy(u->salt, v, k);
                u->salt[k] = '\0';
                rw_strlcpy(u->hash, dollar + 1, sizeof(u->hash));
            }
        }
        if (arg_get(a, "disabled") != NULL) {
            int was = u->disabled;
            u->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
            if (!was && u->disabled && enabled_full_users() == 0) {
                u->disabled = 0;
                cli_fail("cannot disable the last full user");
                return -1;
            }
        }
    }
    maybe_save();
    return 0;
}

static int set_dhcp_option(Args *a)
{
    int nums[RW_MAX_DHCP_OPTION];
    int n = parse_item_numbers(a, nums, RW_MAX_DHCP_OPTION);
    int i, ok;

    if (n <= 0) {
        cli_fail("no DHCP option specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_dhcp_option *o;
        const char *v;
        char oldname[64];

        if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_options) {
            cli_fail("no such DHCP option %d", nums[i]);
            return -1;
        }
        o = &g_cfg.dhcp_options[nums[i]];
        rw_strlcpy(oldname, o->name, sizeof(oldname));
        if ((v = arg_get(a, "name")) != NULL) {
            int j;
            if (!is_valid_name(v, 63)) {
                cli_fail("bad option name: %s", v);
                return -1;
            }
            for (j = 0; j < g_cfg.ndhcp_options; j++) {
                if (j != nums[i] && !strcmp(g_cfg.dhcp_options[j].name, v)) {
                    cli_fail("DHCP option %s already exists", v);
                    return -1;
                }
            }
        }
        if ((v = arg_get(a, "code")) != NULL) {
            char *end = NULL;
            long code = strtol(v, &end, 10);
            if (end == v || *end != '\0' || code < 1 || code > 254) {
                cli_fail("code must be an integer 1..254");
                return -1;
            }
            o->code = (int)code;
        }
        if ((v = arg_get(a, "value")) != NULL) {
            if (v[0] == '\0' || !dhcp_option_value_ok(v)) {
                cli_fail("bad value: use literal text (max 255) or 0x-prefixed hex bytes");
                return -1;
            }
            rw_strlcpy(o->value, v, sizeof(o->value));
        }
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(o->comment, v, sizeof(o->comment));
        if (arg_get(a, "disabled") != NULL) {
            o->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
        v = arg_get(a, "name");
        if (v != NULL && strcmp(v, oldname) != 0) {
            int j;
            for (j = 0; j < g_cfg.ndhcp_option_sets; j++)
                dhcp_list_replace(g_cfg.dhcp_option_sets[j].options,
                                  sizeof(g_cfg.dhcp_option_sets[j].options),
                                  oldname, v);
            rw_strlcpy(o->name, v, sizeof(o->name));
        }
    }
    maybe_save();
    return 0;
}

static int set_dhcp_option_set(Args *a)
{
    int nums[RW_MAX_DHCP_OPTION_SET];
    int n = parse_item_numbers(a, nums, RW_MAX_DHCP_OPTION_SET);
    int i, ok;

    if (n <= 0) {
        cli_fail("no DHCP option set specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_dhcp_option_set *os;
        const char *v;
        char oldname[64], norm[256];
        int has_new_name = 0;

        if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_option_sets) {
            cli_fail("no such DHCP option set %d", nums[i]);
            return -1;
        }
        os = &g_cfg.dhcp_option_sets[nums[i]];
        rw_strlcpy(oldname, os->name, sizeof(oldname));
        if ((v = arg_get(a, "name")) != NULL) {
            int j;
            if (!is_valid_name(v, 63)) {
                cli_fail("bad option set name: %s", v);
                return -1;
            }
            for (j = 0; j < g_cfg.ndhcp_option_sets; j++) {
                if (j != nums[i] && !strcmp(g_cfg.dhcp_option_sets[j].name, v)) {
                    cli_fail("DHCP option set %s already exists", v);
                    return -1;
                }
            }
            has_new_name = 1;
        }
        if ((v = arg_get(a, "options")) != NULL) {
            if (v[0] == '\0') {
                norm[0] = '\0';
            } else if (dhcp_option_list_build(v, norm, sizeof(norm)) != 0) {
                return -1;
            }
            rw_strlcpy(os->options, norm, sizeof(os->options));
        }
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(os->comment, v, sizeof(os->comment));
        if (arg_get(a, "disabled") != NULL) {
            os->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
        v = arg_get(a, "name");
        if (has_new_name && strcmp(v, oldname) != 0) {
            int j;
            for (j = 0; j < g_cfg.ndhcp_servers; j++) {
                if (!strcmp(g_cfg.dhcp_servers[j].dhcp_option_set, oldname))
                    rw_strlcpy(g_cfg.dhcp_servers[j].dhcp_option_set, v,
                               sizeof(g_cfg.dhcp_servers[j].dhcp_option_set));
            }
            for (j = 0; j < g_cfg.ndhcp_networks; j++) {
                if (!strcmp(g_cfg.dhcp_networks[j].dhcp_option_set, oldname))
                    rw_strlcpy(g_cfg.dhcp_networks[j].dhcp_option_set, v,
                               sizeof(g_cfg.dhcp_networks[j].dhcp_option_set));
            }
            rw_strlcpy(os->name, v, sizeof(os->name));
        }
    }
    maybe_save();
    return 0;
}

static int set_dhcp_relay(Args *a)
{
    int nums[RW_MAX_DHCP_RELAY];
    int n = parse_item_numbers(a, nums, RW_MAX_DHCP_RELAY);
    int i, ok;

    if (n <= 0) {
        cli_fail("no DHCP relay specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_dhcp_relay *r;
        const char *v;

        if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_relays) {
            cli_fail("no such DHCP relay %d", nums[i]);
            return -1;
        }
        r = &g_cfg.dhcp_relays[nums[i]];
        if ((v = arg_get(a, "name")) != NULL) {
            int j;
            if (!is_valid_name(v, 63)) {
                cli_fail("bad relay name: %s", v);
                return -1;
            }
            for (j = 0; j < g_cfg.ndhcp_relays; j++) {
                if (j != nums[i] && !strcmp(g_cfg.dhcp_relays[j].name, v)) {
                    cli_fail("DHCP relay %s already exists", v);
                    return -1;
                }
            }
            rw_strlcpy(r->name, v, sizeof(r->name));
        }
        if ((v = arg_get(a, "interface")) != NULL) {
            if (config_find_if(v) == NULL) {
                cli_fail("interface %s does not exist", v);
                return -1;
            }
            rw_strlcpy(r->interface, v, sizeof(r->interface));
        }
        if ((v = arg_get(a, "dhcp-server")) != NULL) {
            if (!is_ipv4(v)) {
                cli_fail("dhcp-server must be an IPv4 address");
                return -1;
            }
            rw_strlcpy(r->dhcp_server, v, sizeof(r->dhcp_server));
        }
        if ((v = arg_get(a, "local-address")) != NULL) {
            if (v[0] && !is_ipv4(v)) {
                cli_fail("bad local-address: %s", v);
                return -1;
            }
            rw_strlcpy(r->local_address, v, sizeof(r->local_address));
        }
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(r->comment, v, sizeof(r->comment));
        if (arg_get(a, "disabled") != NULL) {
            r->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
    }
    maybe_save();
    return 0;
}

static int set_dhcp_network(Args *a)
{
    int nums[RW_MAX_DHCP_NETWORK];
    int n = parse_item_numbers(a, nums, RW_MAX_DHCP_NETWORK);
    int i, ok;

    if (n <= 0) {
        cli_fail("no DHCP network specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_dhcp_network *net;
        const char *v;

        if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_networks) {
            cli_fail("no such DHCP network %d", nums[i]);
            return -1;
        }
        net = &g_cfg.dhcp_networks[nums[i]];
        if ((v = arg_get(a, "address")) != NULL) {
            int j;
            if (!is_cidr(v)) {
                cli_fail("bad address: %s", v);
                return -1;
            }
            for (j = 0; j < g_cfg.ndhcp_networks; j++) {
                if (j != nums[i] && !strcmp(g_cfg.dhcp_networks[j].address, v)) {
                    cli_fail("DHCP network %s already exists", v);
                    return -1;
                }
            }
            rw_strlcpy(net->address, v, sizeof(net->address));
        }
        if ((v = arg_get(a, "gateway")) != NULL) {
            if (v[0] && !is_ipv4(v)) {
                cli_fail("bad gateway: %s", v);
                return -1;
            }
            rw_strlcpy(net->gateway, v, sizeof(net->gateway));
        }
        if ((v = arg_get(a, "dns-server")) != NULL) {
            char list[RW_MAX_DNS_SERVERS][64];
            int dn;
            if (v[0] && parse_dns_list(v, list, &dn) != 0)
                return -1;
            rw_strlcpy(net->dns_server, v, sizeof(net->dns_server));
        }
        if ((v = arg_get(a, "domain")) != NULL)
            rw_strlcpy(net->domain, v, sizeof(net->domain));
        if ((v = arg_get(a, "ntp-server")) != NULL)
            rw_strlcpy(net->ntp_server, v, sizeof(net->ntp_server));
        if ((v = arg_get(a, "dhcp-option-set")) != NULL) {
            if (!dhcp_option_set_ref_ok(v))
                return -1;
            rw_strlcpy(net->dhcp_option_set, v, sizeof(net->dhcp_option_set));
        }
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(net->comment, v, sizeof(net->comment));
        if (arg_get(a, "disabled") != NULL) {
            net->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
    }
    maybe_save();
    return 0;
}

static int set_dhcp_servers(Args *a)
{
    int nums[RW_MAX_DHCP_SERVER];
    int n = parse_item_numbers(a, nums, RW_MAX_DHCP_SERVER);
    int i, ok;

    if (n <= 0) {
        cli_fail("no DHCP server specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_dhcp_server *s;
        const char *v;
        uint32_t start, end;

        if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_servers) {
            cli_fail("no such DHCP server %d", nums[i]);
            return -1;
        }
        s = &g_cfg.dhcp_servers[nums[i]];
        if ((v = arg_get(a, "interface")) != NULL) {
            int j;
            if (config_find_if(v) == NULL) {
                cli_fail("interface %s does not exist", v);
                return -1;
            }
            for (j = 0; j < g_cfg.ndhcp_servers; j++) {
                if (j != nums[i] && !strcmp(g_cfg.dhcp_servers[j].interface, v)) {
                    cli_fail("a DHCP server already uses %s", v);
                    return -1;
                }
            }
            rw_strlcpy(s->interface, v, sizeof(s->interface));
        }
        if ((v = arg_get(a, "pool")) != NULL || arg_get(a, "address-pool") != NULL) {
            if (v == NULL)
                v = arg_get(a, "address-pool");
            if (config_resolve_pool(v, &start, &end) != 0 ||
                end - start + 1 > 1024) {
                cli_fail("pool must be a start-end range, a pool name or at most 1024 addresses");
                return -1;
            }
            rw_strlcpy(s->pool, v, sizeof(s->pool));
        }
        if ((v = arg_get(a, "gateway")) != NULL) {
            if (v[0] && !is_ipv4(v)) {
                cli_fail("bad gateway: %s", v);
                return -1;
            }
            rw_strlcpy(s->gateway, v, sizeof(s->gateway));
        }
        if ((v = arg_get(a, "dns-server")) != NULL) {
            if (v[0] && !is_ipv4(v)) {
                cli_fail("bad dns-server: %s", v);
                return -1;
            }
            rw_strlcpy(s->dns_server, v, sizeof(s->dns_server));
        }
        if ((v = arg_get(a, "lease-time")) != NULL) {
            int lt;
            if (rw_parse_duration(v, &lt) != 0 || lt < 60 || lt > 604800) {
                cli_fail("lease-time must be 60s..7d");
                return -1;
            }
            s->lease_time = lt;
        }
        if ((v = arg_get(a, "dhcp-option-set")) != NULL) {
            if (!dhcp_option_set_ref_ok(v))
                return -1;
            rw_strlcpy(s->dhcp_option_set, v, sizeof(s->dhcp_option_set));
        }
        if (arg_get(a, "disabled") != NULL) {
            s->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
    }
    maybe_save();
    return 0;
}

static int set_dhcp_clients(Args *a)
{
    int nums[RW_MAX_DHCP_CLIENT];
    int n = parse_item_numbers(a, nums, RW_MAX_DHCP_CLIENT);
    int i, ok;

    if (n <= 0) {
        cli_fail("no DHCP client specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_dhcp_client *c;
        const char *v;

        if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_clients) {
            cli_fail("no such DHCP client %d", nums[i]);
            return -1;
        }
        c = &g_cfg.dhcp_clients[nums[i]];
        if ((v = arg_get(a, "interface")) != NULL) {
            int j;
            if (config_find_if(v) == NULL) {
                cli_fail("interface %s does not exist", v);
                return -1;
            }
            for (j = 0; j < g_cfg.ndhcp_clients; j++) {
                if (j != nums[i] && !strcmp(g_cfg.dhcp_clients[j].interface, v)) {
                    cli_fail("a DHCP client already uses %s", v);
                    return -1;
                }
            }
            rw_strlcpy(c->interface, v, sizeof(c->interface));
        }
        if (arg_get(a, "add-default-route") != NULL) {
            c->add_default_route = bool_value(a, "add-default-route", 1, &ok);
            if (!ok)
                return -1;
        }
        if (arg_get(a, "use-peer-dns") != NULL) {
            c->use_peer_dns = bool_value(a, "use-peer-dns", 1, &ok);
            if (!ok)
                return -1;
        }
        if (arg_get(a, "disabled") != NULL) {
            c->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
            if (c->disabled)
                rw_strlcpy(c->status, "disabled", sizeof(c->status));
        }
    }
    maybe_save();
    return 0;
}

static int set_dns(Args *a)
{
    const char *v;
    int ok;

    if ((v = arg_get(a, "servers")) != NULL) {
        char list[RW_MAX_DNS_SERVERS][64];
        int n;
        if (parse_dns_list(v, list, &n) != 0)
            return -1;
        memset(g_cfg.dns.servers, 0, sizeof(g_cfg.dns.servers));
        g_cfg.dns.nservers = n;
        if (n)
            memcpy(g_cfg.dns.servers, list, sizeof(list[0]) * (size_t)n);
    }
    if (arg_get(a, "allow-remote-requests") != NULL) {
        g_cfg.dns.allow_remote = bool_value(a, "allow-remote-requests", 1, &ok);
        if (!ok)
            return -1;
    }
    if (arg_get(a, "enabled") != NULL) {
        g_cfg.dns.enabled = bool_value(a, "enabled", 1, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "cache-size")) != NULL) {
        char *end = NULL;
        long n;
        errno = 0;
        n = strtol(v, &end, 10);
        if (errno != 0 || end == v || *end != '\0' || n < 8 || n > RW_MAX_DNS_CACHE) {
            cli_fail("cache-size must be 8..%d", RW_MAX_DNS_CACHE);
            return -1;
        }
        g_cfg.dns.cache_size = (int)n;
    }
    services_dns_write_resolv_conf();
    maybe_save();
    return 0;
}

static int set_pool(Args *a)
{
    int nums[RW_MAX_POOL];
    int n = parse_item_numbers(a, nums, RW_MAX_POOL);
    int i, ok;
    const char *v;

    if (n <= 0) {
        cli_fail("no pool specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_pool *p;
        uint32_t start, end;

        if (nums[i] < 0 || nums[i] >= g_cfg.npools) {
            cli_fail("no such pool %d", nums[i]);
            return -1;
        }
        p = &g_cfg.pools[nums[i]];
        if ((v = arg_get(a, "name")) != NULL) {
            int j;
            if (!is_valid_name(v, 63)) {
                cli_fail("bad pool name");
                return -1;
            }
            for (j = 0; j < g_cfg.npools; j++) {
                if (j != nums[i] && !strcmp(g_cfg.pools[j].name, v)) {
                    cli_fail("pool %s already exists", v);
                    return -1;
                }
            }
            rw_strlcpy(p->name, v, sizeof(p->name));
        }
        if ((v = arg_get(a, "ranges")) != NULL) {
            if (rw_parse_pool(v, &start, &end) != 0 || end - start + 1 > 1024) {
                cli_fail("ranges must be start-end and at most 1024 addresses");
                return -1;
            }
            rw_strlcpy(p->ranges, v, sizeof(p->ranges));
        }
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(p->comment, v, sizeof(p->comment));
        if (arg_get(a, "disabled") != NULL) {
            p->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
    }
    maybe_save();
    return 0;
}

static int set_dns_static(Args *a)
{
    int nums[RW_MAX_DNS_STATIC];
    int n = parse_item_numbers(a, nums, RW_MAX_DNS_STATIC);
    int i, ok;
    const char *v;

    if (n <= 0) {
        cli_fail("no static DNS record specified");
        return -1;
    }
    for (i = 0; i < n; i++) {
        rw_dns_static *d;

        if (nums[i] < 0 || nums[i] >= g_cfg.ndns_static) {
            cli_fail("no such static DNS record %d", nums[i]);
            return -1;
        }
        d = &g_cfg.dns_static[nums[i]];
        if ((v = arg_get(a, "name")) != NULL) {
            if (!valid_dns_name(v)) {
                cli_fail("bad DNS name");
                return -1;
            }
            rw_strlcpy(d->name, v, sizeof(d->name));
        }
        {
            const char *newtype = arg_get(a, "type");
            const char *newaddr = arg_get(a, "address");

            if (newtype != NULL || newaddr != NULL) {
                char rt[8];
                char tmpaddr[sizeof(d->address)];

                if (newtype != NULL) {
                    if (dns_record_type(newtype, rt, sizeof(rt)) != 0) {
                        cli_fail("unsupported DNS record type: %s (use A, AAAA, CNAME, NS, MX, TXT, PTR or SRV)",
                                 newtype);
                        return -1;
                    }
                } else {
                    rw_strlcpy(rt, d->type[0] ? d->type : "A", sizeof(rt));
                }
                if (newaddr != NULL)
                    rw_strlcpy(tmpaddr, newaddr, sizeof(tmpaddr));
                else
                    rw_strlcpy(tmpaddr, d->address, sizeof(tmpaddr));
                if (!dns_record_value_ok(rt, tmpaddr)) {
                    cli_fail("bad address for %s record: %s", rt,
                             tmpaddr[0] ? tmpaddr : "(empty)");
                    return -1;
                }
                rw_strlcpy(d->type, rt, sizeof(d->type));
                rw_strlcpy(d->address, tmpaddr, sizeof(d->address));
            }
        }
        if ((v = arg_get(a, "ttl")) != NULL) {
            d->ttl = int_value(a, "ttl", 3600, 1, 604800, &ok);
            if (!ok)
                return -1;
        }
        if ((v = arg_get(a, "comment")) != NULL)
            rw_strlcpy(d->comment, v, sizeof(d->comment));
        if (arg_get(a, "disabled") != NULL) {
            d->disabled = bool_value(a, "disabled", 0, &ok);
            if (!ok)
                return -1;
        }
    }
    maybe_save();
    return 0;
}

static int set_ntp_client(Args *a)
{
    rw_ntp *n = &g_cfg.ntp;
    const char *v;
    int ok, changed = 0;

    if ((v = arg_get(a, "servers")) != NULL) {
        char list[RW_MAX_DNS_SERVERS][64];
        int count;
        if (parse_dns_list(v, list, &count) != 0)
            return -1;
        memset(n->servers, 0, sizeof(n->servers));
        n->nservers = count;
        if (count)
            memcpy(n->servers, list, sizeof(list[0]) * (size_t)count);
        changed = 1;
    }
    if (arg_get(a, "enabled") != NULL) {
        n->enabled = bool_value(a, "enabled", 0, &ok);
        if (!ok)
            return -1;
        changed = 1;
    }
    if (changed) {
        n->synced = 0;
        n->stratum = 0;
        n->server_used[0] = '\0';
        rw_strlcpy(n->status, n->enabled ? "syncing" : "disabled",
                   sizeof(n->status));
    }
    maybe_save();
    return 0;
}

static int set_ntp_server(Args *a)
{
    rw_ntp *n = &g_cfg.ntp;
    int ok;

    if (arg_get(a, "enabled") != NULL) {
        int en = bool_value(a, "enabled", 0, &ok);
        if (!ok)
            return -1;
        n->server_enabled = en;
    }
    maybe_save();
    return 0;
}

static int set_snmp(Args *a)
{
    rw_snmp *s = &g_cfg.snmp;
    rw_snmp tmp = *s;
    const char *v;
    int ok;

    if ((v = arg_get(a, "enabled")) != NULL) {
        tmp.enabled = bool_value(a, "enabled", 0, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "port")) != NULL) {
        tmp.port = int_value(a, "port", 161, 1, 65535, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "community")) != NULL) {
        if (v[0] == '\0' || strlen(v) >= sizeof(tmp.community) ||
            strchr(v, ' ') != NULL) {
            cli_fail("bad community: %s", v);
            return -1;
        }
        rw_strlcpy(tmp.community, v, sizeof(tmp.community));
    }
    if ((v = arg_get(a, "contact")) != NULL) {
        if (strlen(v) >= sizeof(tmp.contact)) {
            cli_fail("contact is too long");
            return -1;
        }
        rw_strlcpy(tmp.contact, v, sizeof(tmp.contact));
    }
    if ((v = arg_get(a, "location")) != NULL) {
        if (strlen(v) >= sizeof(tmp.location)) {
            cli_fail("location is too long");
            return -1;
        }
        rw_strlcpy(tmp.location, v, sizeof(tmp.location));
    }
    *s = tmp;
    maybe_save();
    return 0;
}

/* ---- /system web and /system ssh ---------------------------------- */

static void print_web(void)
{
    rw_web *w = &g_cfg.web;
    char ttl[32];

    rw_fmt_duration((uint64_t)(w->session_timeout > 0 ? w->session_timeout : 0),
                    ttl, sizeof(ttl));
    printf("https-enabled: %s\n", w->https_enabled ? "yes" : "no");
    printf("https-port: %d\n", w->https_port);
    printf("redirect-http: %s\n", w->redirect_http ? "yes" : "no");
    printf("session-timeout: %s\n", w->session_timeout > 0 ? ttl : "never");
}

static void print_web_cert(void)
{
    rw_cert_info ci;

    memset(&ci, 0, sizeof(ci));
    if (tls_cert_info(&ci) != 0 || !ci.present) {
        printf("certificate: not available\n");
        return;
    }
    printf("subject: %s\n", ci.subject);
    printf("serial: %s\n", ci.serial);
    printf("not-before: %s\n", ci.not_before);
    printf("not-after: %s\n", ci.not_after);
    printf("fingerprint: %s\n", ci.fingerprint);
    printf("key-alg: %s (%d bits)\n", ci.key_alg, ci.key_bits);
}

static int set_web(Args *a)
{
    rw_web tmp = g_cfg.web;
    const char *v;
    int ok;

    if ((v = arg_get(a, "https-enabled")) != NULL) {
        tmp.https_enabled = bool_value(a, "https-enabled", 0, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "https-port")) != NULL) {
        tmp.https_port = int_value(a, "https-port", 443, 1, 65535, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "redirect-http")) != NULL) {
        tmp.redirect_http = bool_value(a, "redirect-http", 0, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "session-timeout")) != NULL) {
        int sec;
        if (!strcmp(v, "never") || !strcmp(v, "none") || !strcmp(v, "0")) {
            sec = 0;
        } else if (rw_parse_duration(v, &sec) != 0) {
            cli_fail("bad session-timeout: %s", v);
            return -1;
        }
        if (sec < 0 || sec > 315360000) {
            cli_fail("session-timeout is out of range");
            return -1;
        }
        tmp.session_timeout = sec;
    }
    g_cfg.web = tmp;
    maybe_save();
    return 0;
}

static int regen_web_cert(Args *a)
{
    rw_cert_info ci;

    (void)a;
    if (tls_cert_regenerate() != 0) {
        cli_fail("cannot generate the TLS certificate");
        return -1;
    }
    memset(&ci, 0, sizeof(ci));
    if (tls_cert_info(&ci) == 0 && ci.present)
        printf("certificate regenerated: %s\n", ci.fingerprint);
    else
        printf("certificate regenerated\n");
    return 0;
}

/* Key type of an SSH public key blob (first wire string). */
static int ssh_blob_type(const uint8_t *blob, int n, char *type, size_t typen)
{
    uint32_t l;

    if (n < 4)
        return 0;
    l = ((uint32_t)blob[0] << 24) | ((uint32_t)blob[1] << 16) |
        ((uint32_t)blob[2] << 8) | blob[3];
    if (l == 0 || l >= typen || (int)(4 + l) > n)
        return 0;
    memcpy(type, blob + 4, l);
    type[l] = '\0';
    return 1;
}

static int ssh_blob_type_supported(const char *t)
{
    return !strcmp(t, "ssh-ed25519") || !strcmp(t, "ecdsa-sha2-nistp256") ||
           !strcmp(t, "ssh-rsa");
}

static int ssh_b64_type(const char *b64, char *type, size_t typen)
{
    uint8_t blob[1024];
    int n;

    if (b64 == NULL || b64[0] == '\0' || strlen(b64) >= 1024)
        return 0;
    n = rw_b64_decode(b64, strlen(b64), blob, sizeof(blob));
    if (n <= 0)
        return 0;
    return ssh_blob_type(blob, n, type, typen);
}

static void print_ssh(void)
{
    rw_ssh *s = &g_cfg.ssh;

    printf("enabled: %s\n", s->enabled ? "yes" : "no");
    printf("port: %d\n", s->port);
    printf("password-auth: %s\n", s->password_auth ? "yes" : "no");
    printf("public-key-auth: %s\n", s->public_key_auth ? "yes" : "no");
    printf("active: %s\n", s->active ? "yes" : "no");
    printf("host-key-ready: %s\n", s->host_key_ready ? "yes" : "no");
}

static void print_ssh_keys(void)
{
    int i;

    printf("Flags: D - disabled\n");
    printf("%-3s %-10s %-5s %-22s %-24s %s\n", "#", "USER", "FLAGS",
           "TYPE", "KEY", "COMMENT");
    for (i = 0; i < g_cfg.ssh.nkeys; i++) {
        rw_ssh_key *k = &g_cfg.ssh.keys[i];
        char key[32];

        rw_strlcpy(key, k->key, 21);
        if (strlen(k->key) > 20)
            rw_strlcpy(key + strlen(key), "...", sizeof(key) - strlen(key));
        printf("%-3d %-10s %-5s %-22s %-24s %s\n", i, k->user,
               k->disabled ? "D" : "", k->type, key,
               k->comment[0] ? k->comment : "");
    }
}

static int set_ssh(Args *a)
{
    rw_ssh tmp = g_cfg.ssh;
    const char *v;
    int ok;

    if ((v = arg_get(a, "enabled")) != NULL) {
        tmp.enabled = bool_value(a, "enabled", 0, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "port")) != NULL) {
        tmp.port = int_value(a, "port", 22, 1, 65535, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "password-auth")) != NULL) {
        tmp.password_auth = bool_value(a, "password-auth", 0, &ok);
        if (!ok)
            return -1;
    }
    if ((v = arg_get(a, "public-key-auth")) != NULL) {
        tmp.public_key_auth = bool_value(a, "public-key-auth", 0, &ok);
        if (!ok)
            return -1;
    }
    g_cfg.ssh.enabled = tmp.enabled;
    g_cfg.ssh.port = tmp.port;
    g_cfg.ssh.password_auth = tmp.password_auth;
    g_cfg.ssh.public_key_auth = tmp.public_key_auth;
    maybe_save();
    return 0;
}

static int add_ssh_key(Args *a)
{
    const char *user = arg_get(a, "user");
    const char *key = arg_get(a, "key");
    const char *type = arg_get(a, "type");
    const char *comment = arg_get(a, "comment");
    char tmp[1400], b64[1024], blobtype[32];
    rw_ssh_key *k;
    int ok, disabled = 0, i;

    if (user == NULL || user[0] == '\0') {
        cli_fail("user is required");
        return -1;
    }
    if (config_find_user(user) == NULL) {
        cli_fail("no such user: %s", user);
        return -1;
    }
    if (key == NULL || key[0] == '\0') {
        cli_fail("key is required");
        return -1;
    }
    if (strlen(key) >= sizeof(tmp)) {
        cli_fail("key is too long");
        return -1;
    }
    rw_strlcpy(tmp, key, sizeof(tmp));
    /* Accept either a bare base64 blob or "type base64 [comment]". */
    {
        char *sp = strpbrk(tmp, " \t");

        if (sp != NULL) {
            char *rest;

            *sp++ = '\0';
            while (*sp == ' ' || *sp == '\t')
                sp++;
            if (type == NULL || type[0] == '\0')
                type = tmp;
            rest = strpbrk(sp, " \t");
            if (rest != NULL) {
                *rest++ = '\0';
                while (*rest == ' ' || *rest == '\t')
                    rest++;
                if ((comment == NULL || comment[0] == '\0') &&
                    rest[0] != '\0')
                    comment = rest;
            }
            rw_strlcpy(b64, sp, sizeof(b64));
        } else {
            rw_strlcpy(b64, key, sizeof(b64));
        }
    }
    if (!ssh_b64_type(b64, blobtype, sizeof(blobtype))) {
        cli_fail("malformed public key");
        return -1;
    }
    if (!ssh_blob_type_supported(blobtype)) {
        cli_fail("unsupported key type: %s", blobtype);
        return -1;
    }
    if (type != NULL && type[0] != '\0') {
        int rsa_ok = (!strcmp(type, "rsa-sha2-256") ||
                      !strcmp(type, "rsa-sha2-512")) &&
                     !strcmp(blobtype, "ssh-rsa");

        if (strcmp(type, blobtype) != 0 && !rsa_ok) {
            cli_fail("key type %s does not match the key", type);
            return -1;
        }
    }
    for (i = 0; i < g_cfg.ssh.nkeys; i++) {
        if (!strcmp(g_cfg.ssh.keys[i].user, user) &&
            !strcmp(g_cfg.ssh.keys[i].key, b64)) {
            cli_fail("key already exists");
            return -1;
        }
    }
    if (g_cfg.ssh.nkeys >= RW_MAX_SSH_KEY) {
        cli_fail("too many SSH keys (max %d)", RW_MAX_SSH_KEY);
        return -1;
    }
    if (arg_has(a, "disabled")) {
        disabled = bool_value(a, "disabled", 0, &ok);
        if (!ok)
            return -1;
    }
    k = &g_cfg.ssh.keys[g_cfg.ssh.nkeys];
    memset(k, 0, sizeof(*k));
    rw_strlcpy(k->user, user, sizeof(k->user));
    rw_strlcpy(k->type, blobtype, sizeof(k->type));
    rw_strlcpy(k->key, b64, sizeof(k->key));
    if (comment != NULL)
        rw_strlcpy(k->comment, comment, sizeof(k->comment));
    k->disabled = disabled;
    g_cfg.ssh.nkeys++;
    maybe_save();
    return 0;
}

static int set_ssh_key(Args *a)
{
    int nums[4];
    int n = parse_item_numbers(a, nums, 4);
    rw_ssh_key *k;
    const char *v;
    int ok;

    if (n != 1) {
        cli_fail("exactly one SSH key must be specified");
        return -1;
    }
    if (nums[0] < 0 || nums[0] >= g_cfg.ssh.nkeys) {
        cli_fail("no such SSH key %d", nums[0]);
        return -1;
    }
    k = &g_cfg.ssh.keys[nums[0]];
    if ((v = arg_get(a, "user")) != NULL) {
        if (config_find_user(v) == NULL) {
            cli_fail("no such user: %s", v);
            return -1;
        }
        rw_strlcpy(k->user, v, sizeof(k->user));
    }
    if ((v = arg_get(a, "comment")) != NULL) {
        if (strlen(v) >= sizeof(k->comment)) {
            cli_fail("comment is too long");
            return -1;
        }
        rw_strlcpy(k->comment, v, sizeof(k->comment));
    }
    if ((v = arg_get(a, "disabled")) != NULL) {
        k->disabled = bool_value(a, "disabled", 0, &ok);
        if (!ok)
            return -1;
    }
    maybe_save();
    return 0;
}

int cmd_set(Menu *m, Args *a)
{
    switch (m->id) {
    case M_INTERFACE:
    case M_IF_ETHERNET:
    case M_IF_BRIDGE:
    case M_IF_VLAN:
        return set_interfaces(m, a);
    case M_IF_WIREGUARD:
        return set_wireguard(a);
    case M_IF_WIREGUARD_PEER:
        return set_wireguard_peer(a);
    case M_IF_BRIDGE_PORT:
        return set_bridge_ports(a);
    case M_IP_ADDRESS:
        return set_addresses(a);
    case M_IP_ROUTE:
        return set_routes(a);
    case M_IPV6_ADDRESS:
        return set_ipv6_addresses(a);
    case M_IPV6_ROUTE:
        return set_ipv6_routes(a);
    case M_IPV6_FW_FILTER:
        return set_ipv6_filters(a);
    case M_IPV6_ND:
        return set_ipv6_nds(a);
    case M_IPV6_DHCP_CLIENT:
        return set_ipv6_dhcp_clients(a);
    case M_IPV6_DHCP_SERVER:
        return set_ipv6_dhcp_servers(a);
    case M_IPV6_FW_NAT:
        return set_ipv6_nats(a);
    case M_IP_POOL:
        return set_pool(a);
    case M_IP_FW_FILTER:
        return set_filters(a);
    case M_IP_FW_NAT:
        return set_nats(a);
    case M_IP_FW_ADDR_LIST:
        return set_addr_list(a);
    case M_IP_DHCP_SERVER:
        return set_dhcp_servers(a);
    case M_IP_DHCP_SERVER_NETWORK:
        return set_dhcp_network(a);
    case M_IP_DHCP_SERVER_OPTION:
        return set_dhcp_option(a);
    case M_IP_DHCP_SERVER_OPTION_SET:
        return set_dhcp_option_set(a);
    case M_IP_DHCP_RELAY:
        return set_dhcp_relay(a);
    case M_IP_DHCP_CLIENT:
        return set_dhcp_clients(a);
    case M_IP_DNS:
        return set_dns(a);
    case M_IP_DNS_STATIC:
        return set_dns_static(a);
    case M_SYSTEM_NTP_CLIENT:
        return set_ntp_client(a);
    case M_SYSTEM_NTP_SERVER:
        return set_ntp_server(a);
    case M_SYSTEM_LOGGING:
        return set_log_rule(a);
    case M_SYSTEM_LOGGING_ACTION:
        return set_log_action(a);
    case M_SYSTEM_SCHEDULER:
        return set_scheduler(a);
    case M_TOOL_NETWATCH:
        return set_netwatch(a);
    case M_SNMP:
        return set_snmp(a);
    case M_SYSTEM_WEB:
        return set_web(a);
    case M_SYSTEM_WEB_CERT:
        return regen_web_cert(a);
    case M_SYSTEM_SSH:
        return set_ssh(a);
    case M_SYSTEM_SSH_KEY:
        return set_ssh_key(a);
    case M_USER:
        return set_users(a);
    case M_SYSTEM_IDENTITY: {
        const char *name = arg_get(a, "name");
        if (name == NULL || name[0] == '\0' || strlen(name) > 63) {
            cli_fail("name is required");
            return -1;
        }
        rw_strlcpy(g_cfg.identity, name, sizeof(g_cfg.identity));
        if (sethostname(g_cfg.identity, strlen(g_cfg.identity)) != 0) {
            /* best effort: the configured identity is still saved */
        }
        maybe_save();
        return 0;
    }
    case M_SYSTEM_CLOCK: {
        const char *ts = arg_get(a, "time");
        const char *ds = arg_get(a, "date");
        time_t now = time(NULL);
        struct tm tmv;
        struct timeval tv;
        char combined[64];
        char curdate[32], curtime[32];

        localtime_r(&now, &tmv);
        strftime(curdate, sizeof(curdate), "%Y-%m-%d", &tmv);
        strftime(curtime, sizeof(curtime), "%H:%M:%S", &tmv);
        snprintf(combined, sizeof(combined), "%s %s",
                 ds ? ds : curdate, ts ? ts : curtime);
        memset(&tmv, 0, sizeof(tmv));
        if (strptime(combined, "%Y-%m-%d %H:%M:%S", &tmv) == NULL) {
            cli_fail("bad date/time");
            return -1;
        }
        tmv.tm_isdst = -1;
        now = mktime(&tmv);
        tv.tv_sec = now;
        tv.tv_usec = 0;
        if (settimeofday(&tv, NULL) != 0) {
            cli_fail("cannot set clock: %s", strerror(errno));
            return -1;
        }
        return 0;
    }
    default:
        cli_fail("set is not available in this menu");
        return -1;
    }
}

int cmd_move(Menu *m, Args *a)
{
    int nums[8];
    int n = parse_item_numbers(a, nums, 8);
    const char *dest = arg_get(a, "destination");
    int to;
    int from;

    if (m->id != M_IP_FW_FILTER && m->id != M_IPV6_FW_FILTER &&
        m->id != M_IP_FW_NAT && m->id != M_IPV6_FW_NAT) {
        cli_fail("move is not available in this menu");
        return -1;
    }
    if (n != 1) {
        cli_fail("move needs one item");
        return -1;
    }
    if (dest == NULL || dest[0] == '\0') {
        cli_fail("missing destination");
        return -1;
    }
    from = nums[0];
    to = atoi(dest);
    if (m->id == M_IP_FW_FILTER) {
        rw_filter tmp;
        int i;
        if (from < 0 || from >= g_cfg.nfilters || to < 0 || to >= g_cfg.nfilters) {
            cli_fail("no such firewall rule");
            return -1;
        }
        if (from == to)
            return 0;
        tmp = g_cfg.filters[from];
        if (from < to)
            for (i = from; i < to; i++)
                g_cfg.filters[i] = g_cfg.filters[i + 1];
        else
            for (i = from; i > to; i--)
                g_cfg.filters[i] = g_cfg.filters[i - 1];
        g_cfg.filters[to] = tmp;
        config_apply_firewall();
    } else if (m->id == M_IPV6_FW_FILTER) {
        rw_filter tmp;
        int i;
        if (from < 0 || from >= g_cfg.nipv6_filters ||
            to < 0 || to >= g_cfg.nipv6_filters) {
            cli_fail("no such firewall rule");
            return -1;
        }
        if (from == to)
            return 0;
        tmp = g_cfg.ipv6_filters[from];
        if (from < to)
            for (i = from; i < to; i++)
                g_cfg.ipv6_filters[i] = g_cfg.ipv6_filters[i + 1];
        else
            for (i = from; i > to; i--)
                g_cfg.ipv6_filters[i] = g_cfg.ipv6_filters[i - 1];
        g_cfg.ipv6_filters[to] = tmp;
        config_apply_ipv6_firewall();
    } else if (m->id == M_IPV6_FW_NAT) {
        rw_nat tmp;
        int i;
        if (from < 0 || from >= g_cfg.nipv6_nats ||
            to < 0 || to >= g_cfg.nipv6_nats) {
            cli_fail("no such NAT66 rule");
            return -1;
        }
        if (from == to)
            return 0;
        tmp = g_cfg.ipv6_nats[from];
        if (from < to)
            for (i = from; i < to; i++)
                g_cfg.ipv6_nats[i] = g_cfg.ipv6_nats[i + 1];
        else
            for (i = from; i > to; i--)
                g_cfg.ipv6_nats[i] = g_cfg.ipv6_nats[i - 1];
        g_cfg.ipv6_nats[to] = tmp;
        config_apply_ipv6_firewall();
    } else {
        rw_nat tmp;
        int i;
        if (from < 0 || from >= g_cfg.nnats || to < 0 || to >= g_cfg.nnats) {
            cli_fail("no such NAT rule");
            return -1;
        }
        if (from == to)
            return 0;
        tmp = g_cfg.nats[from];
        if (from < to)
            for (i = from; i < to; i++)
                g_cfg.nats[i] = g_cfg.nats[i + 1];
        else
            for (i = from; i > to; i--)
                g_cfg.nats[i] = g_cfg.nats[i - 1];
        g_cfg.nats[to] = tmp;
        config_apply_firewall();
    }
    maybe_save();
    return 0;
}

int cmd_remove(Menu *m, Args *a)
{
    int nums[128];
    int n;
    int i;

    if (m->id == M_SYSTEM_LICENSE) {
        if (license_remove() != 0) {
            cli_fail("cannot remove license");
            return -1;
        }
        printf("license removed\n");
        return 0;
    }
    if (m->id == M_SYSTEM_BACKUP)
        return backup_remove(a);
    n = parse_item_numbers(a, nums, 128);
    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    if (m->id == M_INTERFACE || m->id == M_IF_ETHERNET ||
        m->id == M_IF_BRIDGE || m->id == M_IF_VLAN ||
        m->id == M_IF_WIREGUARD) {
        for (i = n - 1; i >= 0; i--) {
            rw_iface *ifp;
            if (nums[i] < 0 || nums[i] >= g_cfg.nifs) {
                cli_fail("no such interface %d", nums[i]);
                return -1;
            }
            ifp = &g_cfg.ifs[nums[i]];
            if (ifp->type == RW_IF_ETHER) {
                cli_fail("physical interfaces cannot be removed");
                return -1;
            }
            if (ifp->type == RW_IF_LOOPBACK) {
                cli_fail("loopback cannot be removed");
                return -1;
            }
            if (ifp->type == RW_IF_BRIDGE)
                net_bridge_delete(ifp->osname);
            else if (ifp->type == RW_IF_VLAN)
                net_vlan_delete(ifp->osname);
            config_del_if(ifp);
        }
        config_apply_firewall();
        maybe_save();
        return 0;
    }
    if (m->id == M_IF_WIREGUARD_PEER) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nwg_peers) {
                cli_fail("no such WireGuard peer %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.wg_peers[nums[i]], &g_cfg.wg_peers[nums[i] + 1],
                    sizeof(g_cfg.wg_peers[0]) *
                        (size_t)(g_cfg.nwg_peers - nums[i] - 1));
            g_cfg.nwg_peers--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IF_BRIDGE_PORT) {
        for (i = n - 1; i >= 0; i--) {
            rw_bport *p;
            rw_iface *br, *ifp;
            if (nums[i] < 0 || nums[i] >= g_cfg.nbports) {
                cli_fail("no such bridge port %d", nums[i]);
                return -1;
            }
            p = &g_cfg.bports[nums[i]];
            br = config_find_if(p->bridge);
            ifp = config_find_if(p->iface);
            if (br && ifp)
                net_bridge_del_port(br->osname, ifp->osname);
            memmove(&g_cfg.bports[nums[i]], &g_cfg.bports[nums[i] + 1],
                    sizeof(g_cfg.bports[0]) * (size_t)(g_cfg.nbports - nums[i] - 1));
            g_cfg.nbports--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_ADDRESS) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.naddrs) {
                cli_fail("no such address %d", nums[i]);
                return -1;
            }
            addr_unapply(&g_cfg.addrs[nums[i]]);
            memmove(&g_cfg.addrs[nums[i]], &g_cfg.addrs[nums[i] + 1],
                    sizeof(g_cfg.addrs[0]) * (size_t)(g_cfg.naddrs - nums[i] - 1));
            g_cfg.naddrs--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_ROUTE) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nroutes) {
                cli_fail("no such route %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.routes[nums[i]], &g_cfg.routes[nums[i] + 1],
                    sizeof(g_cfg.routes[0]) * (size_t)(g_cfg.nroutes - nums[i] - 1));
            g_cfg.nroutes--;
        }
        if (!g_cli_replaying)
            config_apply_routes();
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_ADDRESS) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nipv6_addrs) {
                cli_fail("no such address %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.ipv6_addrs[nums[i]], &g_cfg.ipv6_addrs[nums[i] + 1],
                    sizeof(g_cfg.ipv6_addrs[0]) * (size_t)(g_cfg.nipv6_addrs - nums[i] - 1));
            g_cfg.nipv6_addrs--;
        }
        if (!g_cli_replaying)
            config_apply_ipv6();
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_ROUTE) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nipv6_routes) {
                cli_fail("no such route %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.ipv6_routes[nums[i]], &g_cfg.ipv6_routes[nums[i] + 1],
                    sizeof(g_cfg.ipv6_routes[0]) * (size_t)(g_cfg.nipv6_routes - nums[i] - 1));
            g_cfg.nipv6_routes--;
        }
        if (!g_cli_replaying)
            config_apply_ipv6();
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_FW_FILTER) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nipv6_filters) {
                cli_fail("no such rule %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.ipv6_filters[nums[i]], &g_cfg.ipv6_filters[nums[i] + 1],
                    sizeof(g_cfg.ipv6_filters[0]) * (size_t)(g_cfg.nipv6_filters - nums[i] - 1));
            g_cfg.nipv6_filters--;
        }
        config_apply_ipv6_firewall();
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_ND) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nipv6_nd) {
                cli_fail("no such IPv6 ND entry %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.ipv6_nd[nums[i]], &g_cfg.ipv6_nd[nums[i] + 1],
                    sizeof(g_cfg.ipv6_nd[0]) * (size_t)(g_cfg.nipv6_nd - nums[i] - 1));
            g_cfg.nipv6_nd--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_DHCP_CLIENT) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp6_clients) {
                cli_fail("no such DHCPv6 client %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.dhcp6_clients[nums[i]], &g_cfg.dhcp6_clients[nums[i] + 1],
                    sizeof(g_cfg.dhcp6_clients[0]) *
                    (size_t)(g_cfg.ndhcp6_clients - nums[i] - 1));
            g_cfg.ndhcp6_clients--;
        }
        /* Stale dynamic addresses are reconciled by dhcp6_gc in the
         * services thread and by config_apply_ipv6 at runtime. */
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_DHCP_SERVER) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp6_servers) {
                cli_fail("no such DHCPv6 server %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.dhcp6_servers[nums[i]],
                    &g_cfg.dhcp6_servers[nums[i] + 1],
                    sizeof(g_cfg.dhcp6_servers[0]) *
                    (size_t)(g_cfg.ndhcp6_servers - nums[i] - 1));
            g_cfg.ndhcp6_servers--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_FW_NAT) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nipv6_nats) {
                cli_fail("no such NAT66 rule %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.ipv6_nats[nums[i]], &g_cfg.ipv6_nats[nums[i] + 1],
                    sizeof(g_cfg.ipv6_nats[0]) *
                    (size_t)(g_cfg.nipv6_nats - nums[i] - 1));
            g_cfg.nipv6_nats--;
        }
        config_apply_ipv6_firewall();
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_FW_FILTER) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nfilters) {
                cli_fail("no such rule %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.filters[nums[i]], &g_cfg.filters[nums[i] + 1],
                    sizeof(g_cfg.filters[0]) * (size_t)(g_cfg.nfilters - nums[i] - 1));
            g_cfg.nfilters--;
        }
        config_apply_firewall();
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_FW_NAT) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nnats) {
                cli_fail("no such rule %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.nats[nums[i]], &g_cfg.nats[nums[i] + 1],
                    sizeof(g_cfg.nats[0]) * (size_t)(g_cfg.nnats - nums[i] - 1));
            g_cfg.nnats--;
        }
        config_apply_firewall();
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_FW_ADDR_LIST) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.naddr_list) {
                cli_fail("no such address-list entry %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.addr_list[nums[i]], &g_cfg.addr_list[nums[i] + 1],
                    sizeof(g_cfg.addr_list[0]) *
                    (size_t)(g_cfg.naddr_list - nums[i] - 1));
            g_cfg.naddr_list--;
        }
        config_apply_firewall();
        maybe_save();
        return 0;
    }
    if (m->id == M_USER) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nusers) {
                cli_fail("no such user %d", nums[i]);
                return -1;
            }
            if (enabled_full_users() <= 1 && !g_cfg.users[nums[i]].disabled &&
                !strcmp(g_cfg.users[nums[i]].group, "full")) {
                cli_fail("cannot remove the last full user");
                return -1;
            }
            config_del_user(&g_cfg.users[nums[i]]);
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_SERVER) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_servers) {
                cli_fail("no such DHCP server %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.dhcp_servers[nums[i]],
                    &g_cfg.dhcp_servers[nums[i] + 1],
                    sizeof(g_cfg.dhcp_servers[0]) *
                    (size_t)(g_cfg.ndhcp_servers - nums[i] - 1));
            g_cfg.ndhcp_servers--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_SERVER_NETWORK) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_networks) {
                cli_fail("no such DHCP network %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.dhcp_networks[nums[i]],
                    &g_cfg.dhcp_networks[nums[i] + 1],
                    sizeof(g_cfg.dhcp_networks[0]) *
                    (size_t)(g_cfg.ndhcp_networks - nums[i] - 1));
            g_cfg.ndhcp_networks--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_SERVER_OPTION) {
        for (i = n - 1; i >= 0; i--) {
            int j;
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_options) {
                cli_fail("no such DHCP option %d", nums[i]);
                return -1;
            }
            for (j = 0; j < g_cfg.ndhcp_option_sets; j++) {
                if (name_in_csv(g_cfg.dhcp_option_sets[j].options,
                                g_cfg.dhcp_options[nums[i]].name)) {
                    cli_fail("DHCP option %s is used by option set %s",
                             g_cfg.dhcp_options[nums[i]].name,
                             g_cfg.dhcp_option_sets[j].name);
                    return -1;
                }
            }
            memmove(&g_cfg.dhcp_options[nums[i]],
                    &g_cfg.dhcp_options[nums[i] + 1],
                    sizeof(g_cfg.dhcp_options[0]) *
                    (size_t)(g_cfg.ndhcp_options - nums[i] - 1));
            g_cfg.ndhcp_options--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_SERVER_OPTION_SET) {
        for (i = n - 1; i >= 0; i--) {
            int j;
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_option_sets) {
                cli_fail("no such DHCP option set %d", nums[i]);
                return -1;
            }
            for (j = 0; j < g_cfg.ndhcp_servers; j++) {
                if (!strcmp(g_cfg.dhcp_servers[j].dhcp_option_set,
                            g_cfg.dhcp_option_sets[nums[i]].name)) {
                    cli_fail("DHCP option set %s is used by DHCP server on %s",
                             g_cfg.dhcp_option_sets[nums[i]].name,
                             g_cfg.dhcp_servers[j].interface);
                    return -1;
                }
            }
            for (j = 0; j < g_cfg.ndhcp_networks; j++) {
                if (!strcmp(g_cfg.dhcp_networks[j].dhcp_option_set,
                            g_cfg.dhcp_option_sets[nums[i]].name)) {
                    cli_fail("DHCP option set %s is used by DHCP network %s",
                             g_cfg.dhcp_option_sets[nums[i]].name,
                             g_cfg.dhcp_networks[j].address);
                    return -1;
                }
            }
            memmove(&g_cfg.dhcp_option_sets[nums[i]],
                    &g_cfg.dhcp_option_sets[nums[i] + 1],
                    sizeof(g_cfg.dhcp_option_sets[0]) *
                    (size_t)(g_cfg.ndhcp_option_sets - nums[i] - 1));
            g_cfg.ndhcp_option_sets--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_RELAY) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_relays) {
                cli_fail("no such DHCP relay %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.dhcp_relays[nums[i]],
                    &g_cfg.dhcp_relays[nums[i] + 1],
                    sizeof(g_cfg.dhcp_relays[0]) *
                    (size_t)(g_cfg.ndhcp_relays - nums[i] - 1));
            g_cfg.ndhcp_relays--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_CLIENT) {
        for (i = n - 1; i >= 0; i--) {
            rw_dhcp_client *c;
            rw_iface *ifp;
            int j;
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_clients) {
                cli_fail("no such DHCP client %d", nums[i]);
                return -1;
            }
            c = &g_cfg.dhcp_clients[nums[i]];
            ifp = config_find_if(c->interface);
            if (c->has_lease && ifp != NULL) {
                char err[128];
                if (c->address[0])
                    net_ip_del(ifp->osname, c->address, err, sizeof(err));
            }
            for (j = g_cfg.naddrs - 1; j >= 0; j--) {
                if (g_cfg.addrs[j].dynamic &&
                    !strcmp(g_cfg.addrs[j].iface, c->interface)) {
                    memmove(&g_cfg.addrs[j], &g_cfg.addrs[j + 1],
                            sizeof(g_cfg.addrs[0]) *
                            (size_t)(g_cfg.naddrs - j - 1));
                    g_cfg.naddrs--;
                }
            }
            for (j = g_cfg.nroutes - 1; j >= 0; j--) {
                if (g_cfg.routes[j].dynamic &&
                    !strcmp(g_cfg.routes[j].owner, c->interface)) {
                    memmove(&g_cfg.routes[j], &g_cfg.routes[j + 1],
                            sizeof(g_cfg.routes[0]) *
                            (size_t)(g_cfg.nroutes - j - 1));
                    g_cfg.nroutes--;
                }
            }
            if (!g_cli_replaying)
                config_apply_routes();
            memmove(&g_cfg.dhcp_clients[nums[i]],
                    &g_cfg.dhcp_clients[nums[i] + 1],
                    sizeof(g_cfg.dhcp_clients[0]) *
                    (size_t)(g_cfg.ndhcp_clients - nums[i] - 1));
            g_cfg.ndhcp_clients--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_SERVER_LEASE) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nleases) {
                cli_fail("no such lease %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.leases[nums[i]], &g_cfg.leases[nums[i] + 1],
                    sizeof(g_cfg.leases[0]) *
                    (size_t)(g_cfg.nleases - nums[i] - 1));
            g_cfg.nleases--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_POOL) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.npools) {
                cli_fail("no such pool %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.pools[nums[i]], &g_cfg.pools[nums[i] + 1],
                    sizeof(g_cfg.pools[0]) *
                    (size_t)(g_cfg.npools - nums[i] - 1));
            g_cfg.npools--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DNS_STATIC) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndns_static) {
                cli_fail("no such static DNS record %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.dns_static[nums[i]],
                    &g_cfg.dns_static[nums[i] + 1],
                    sizeof(g_cfg.dns_static[0]) *
                    (size_t)(g_cfg.ndns_static - nums[i] - 1));
            g_cfg.ndns_static--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_SYSTEM_LOGGING) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nlog_rules) {
                cli_fail("no such logging rule %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.log_rules[nums[i]], &g_cfg.log_rules[nums[i] + 1],
                    sizeof(g_cfg.log_rules[0]) *
                    (size_t)(g_cfg.nlog_rules - nums[i] - 1));
            g_cfg.nlog_rules--;
        }
        config_log_sync();
        maybe_save();
        return 0;
    }
    if (m->id == M_SYSTEM_LOGGING_ACTION) {
        for (i = n - 1; i >= 0; i--) {
            int j;
            if (nums[i] < 0 || nums[i] >= g_cfg.nlog_actions) {
                cli_fail("no such logging action %d", nums[i]);
                return -1;
            }
            for (j = 0; j < g_cfg.nlog_rules; j++) {
                if (!strcmp(g_cfg.log_rules[j].action,
                            g_cfg.log_actions[nums[i]].name)) {
                    cli_fail("logging action %s is used by a rule",
                             g_cfg.log_actions[nums[i]].name);
                    return -1;
                }
            }
            memmove(&g_cfg.log_actions[nums[i]],
                    &g_cfg.log_actions[nums[i] + 1],
                    sizeof(g_cfg.log_actions[0]) *
                    (size_t)(g_cfg.nlog_actions - nums[i] - 1));
            g_cfg.nlog_actions--;
        }
        config_log_sync();
        maybe_save();
        return 0;
    }
    if (m->id == M_SYSTEM_SCHEDULER) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nsched) {
                cli_fail("no such scheduled task %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.sched[nums[i]], &g_cfg.sched[nums[i] + 1],
                    sizeof(g_cfg.sched[0]) *
                    (size_t)(g_cfg.nsched - nums[i] - 1));
            g_cfg.nsched--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_TOOL_NETWATCH) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nnetwatch) {
                cli_fail("no such netwatch entry %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.netwatch[nums[i]], &g_cfg.netwatch[nums[i] + 1],
                    sizeof(g_cfg.netwatch[0]) *
                    (size_t)(g_cfg.nnetwatch - nums[i] - 1));
            g_cfg.nnetwatch--;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_SYSTEM_SSH_KEY) {
        for (i = n - 1; i >= 0; i--) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ssh.nkeys) {
                cli_fail("no such SSH key %d", nums[i]);
                return -1;
            }
            memmove(&g_cfg.ssh.keys[nums[i]], &g_cfg.ssh.keys[nums[i] + 1],
                    sizeof(g_cfg.ssh.keys[0]) *
                    (size_t)(g_cfg.ssh.nkeys - nums[i] - 1));
            g_cfg.ssh.nkeys--;
        }
        maybe_save();
        return 0;
    }
    cli_fail("remove is not available in this menu");
    return -1;
}

int cmd_toggle(Menu *m, Args *a, int enable)
{
    int nums[128];
    int n = parse_item_numbers(a, nums, 128);
    int i;

    if (m->id == M_IP_DNS) {
        g_cfg.dns.enabled = enable;
        maybe_save();
        return 0;
    }
    if (m->id == M_SYSTEM_NTP_SERVER) {
        g_cfg.ntp.server_enabled = enable;
        maybe_save();
        return 0;
    }
    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    if (m->id == M_SYSTEM_SSH_KEY) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ssh.nkeys) {
                cli_fail("no such SSH key %d", nums[i]);
                return -1;
            }
            g_cfg.ssh.keys[nums[i]].disabled = !enable;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_INTERFACE || m->id == M_IF_ETHERNET ||
        m->id == M_IF_BRIDGE || m->id == M_IF_VLAN ||
        m->id == M_IF_WIREGUARD) {
        for (i = 0; i < n; i++) {
            rw_iface *ifp;
            if (nums[i] < 0 || nums[i] >= g_cfg.nifs) {
                cli_fail("no such interface %d", nums[i]);
                return -1;
            }
            ifp = &g_cfg.ifs[nums[i]];
            ifp->disabled = !enable;
            if (net_if_present(ifp->osname)) {
                if (enable)
                    net_if_up(ifp->osname);
                else
                    net_if_down(ifp->osname);
            }
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IF_WIREGUARD_PEER) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nwg_peers) {
                cli_fail("no such WireGuard peer %d", nums[i]);
                return -1;
            }
            g_cfg.wg_peers[nums[i]].disabled = !enable;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IF_BRIDGE_PORT) {
        for (i = 0; i < n; i++) {
            rw_bport *p;
            rw_iface *ifp;
            if (nums[i] < 0 || nums[i] >= g_cfg.nbports) {
                cli_fail("no such bridge port %d", nums[i]);
                return -1;
            }
            p = &g_cfg.bports[nums[i]];
            p->disabled = !enable;
            ifp = config_find_if(p->iface);
            if (ifp && net_if_present(ifp->osname)) {
                if (enable)
                    net_if_up(ifp->osname);
                else
                    net_if_down(ifp->osname);
            }
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_ADDRESS) {
        for (i = 0; i < n; i++) {
            rw_addr *ap;
            if (nums[i] < 0 || nums[i] >= g_cfg.naddrs) {
                cli_fail("no such address %d", nums[i]);
                return -1;
            }
            ap = &g_cfg.addrs[nums[i]];
            if (ap->disabled == enable) {
                ap->disabled = !enable;
                if (!enable)
                    addr_unapply(ap);
                else
                    addr_apply(ap);
            }
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_ROUTE) {
        for (i = 0; i < n; i++) {
            rw_route *rp;
            if (nums[i] < 0 || nums[i] >= g_cfg.nroutes) {
                cli_fail("no such route %d", nums[i]);
                return -1;
            }
            rp = &g_cfg.routes[nums[i]];
            if (rp->disabled == enable) {
                rp->disabled = !enable;
                rp->probe_fail = 0;
                rp->reachable = !strcmp(rp->check_gateway, "ping") ? 0 : 1;
                rp->active = 0;
            }
        }
        if (!g_cli_replaying)
            config_apply_routes();
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_ADDRESS) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nipv6_addrs) {
                cli_fail("no such address %d", nums[i]);
                return -1;
            }
            g_cfg.ipv6_addrs[nums[i]].disabled = !enable;
        }
        if (!g_cli_replaying)
            config_apply_ipv6();
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_ROUTE) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nipv6_routes) {
                cli_fail("no such route %d", nums[i]);
                return -1;
            }
            g_cfg.ipv6_routes[nums[i]].disabled = !enable;
            g_cfg.ipv6_routes[nums[i]].probe_fail = 0;
            g_cfg.ipv6_routes[nums[i]].reachable =
                !strcmp(g_cfg.ipv6_routes[nums[i]].check_gateway, "ping") ? 0 : 1;
        }
        if (!g_cli_replaying)
            config_apply_ipv6();
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_FW_FILTER) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nipv6_filters) {
                cli_fail("no such rule %d", nums[i]);
                return -1;
            }
            g_cfg.ipv6_filters[nums[i]].disabled = !enable;
        }
        config_apply_ipv6_firewall();
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_ND) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nipv6_nd) {
                cli_fail("no such IPv6 ND entry %d", nums[i]);
                return -1;
            }
            g_cfg.ipv6_nd[nums[i]].disabled = !enable;
            g_cfg.ipv6_nd[nums[i]].next_ra = 0;
            g_cfg.ipv6_nd[nums[i]].last_ok = 0;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_DHCP_CLIENT) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp6_clients) {
                cli_fail("no such DHCPv6 client %d", nums[i]);
                return -1;
            }
            g_cfg.dhcp6_clients[nums[i]].disabled = !enable;
            g_cfg.dhcp6_clients[nums[i]].has_lease = 0;
            g_cfg.dhcp6_clients[nums[i]].expires = 0;
            rw_strlcpy(g_cfg.dhcp6_clients[nums[i]].status,
                       enable ? "searching" : "disabled",
                       sizeof(g_cfg.dhcp6_clients[nums[i]].status));
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_DHCP_SERVER) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp6_servers) {
                cli_fail("no such DHCPv6 server %d", nums[i]);
                return -1;
            }
            g_cfg.dhcp6_servers[nums[i]].disabled = !enable;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IPV6_FW_NAT) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nipv6_nats) {
                cli_fail("no such NAT66 rule %d", nums[i]);
                return -1;
            }
            g_cfg.ipv6_nats[nums[i]].disabled = !enable;
        }
        config_apply_ipv6_firewall();
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_FW_FILTER) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nfilters) {
                cli_fail("no such rule %d", nums[i]);
                return -1;
            }
            g_cfg.filters[nums[i]].disabled = !enable;
        }
        config_apply_firewall();
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_FW_NAT) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nnats) {
                cli_fail("no such rule %d", nums[i]);
                return -1;
            }
            g_cfg.nats[nums[i]].disabled = !enable;
        }
        config_apply_firewall();
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_FW_ADDR_LIST) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.naddr_list) {
                cli_fail("no such address-list entry %d", nums[i]);
                return -1;
            }
            g_cfg.addr_list[nums[i]].disabled = !enable;
        }
        config_apply_firewall();
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_SERVER) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_servers) {
                cli_fail("no such DHCP server %d", nums[i]);
                return -1;
            }
            g_cfg.dhcp_servers[nums[i]].disabled = !enable;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_SERVER_NETWORK) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_networks) {
                cli_fail("no such DHCP network %d", nums[i]);
                return -1;
            }
            g_cfg.dhcp_networks[nums[i]].disabled = !enable;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_SERVER_OPTION) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_options) {
                cli_fail("no such DHCP option %d", nums[i]);
                return -1;
            }
            g_cfg.dhcp_options[nums[i]].disabled = !enable;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_SERVER_OPTION_SET) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_option_sets) {
                cli_fail("no such DHCP option set %d", nums[i]);
                return -1;
            }
            g_cfg.dhcp_option_sets[nums[i]].disabled = !enable;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_RELAY) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_relays) {
                cli_fail("no such DHCP relay %d", nums[i]);
                return -1;
            }
            g_cfg.dhcp_relays[nums[i]].disabled = !enable;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DHCP_CLIENT) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndhcp_clients) {
                cli_fail("no such DHCP client %d", nums[i]);
                return -1;
            }
            g_cfg.dhcp_clients[nums[i]].disabled = !enable;
            if (!enable)
                rw_strlcpy(g_cfg.dhcp_clients[nums[i]].status, "disabled",
                           sizeof(g_cfg.dhcp_clients[nums[i]].status));
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_USER) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nusers) {
                cli_fail("no such user %d", nums[i]);
                return -1;
            }
            if (!enable && !g_cfg.users[nums[i]].disabled &&
                !strcmp(g_cfg.users[nums[i]].group, "full") &&
                enabled_full_users() <= 1) {
                cli_fail("cannot disable the last full user");
                return -1;
            }
            g_cfg.users[nums[i]].disabled = !enable;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_POOL) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.npools) {
                cli_fail("no such pool %d", nums[i]);
                return -1;
            }
            g_cfg.pools[nums[i]].disabled = !enable;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_IP_DNS_STATIC) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.ndns_static) {
                cli_fail("no such static DNS record %d", nums[i]);
                return -1;
            }
            g_cfg.dns_static[nums[i]].disabled = !enable;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_SYSTEM_LOGGING) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nlog_rules) {
                cli_fail("no such logging rule %d", nums[i]);
                return -1;
            }
            g_cfg.log_rules[nums[i]].disabled = !enable;
        }
        config_log_sync();
        maybe_save();
        return 0;
    }
    if (m->id == M_SYSTEM_LOGGING_ACTION) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nlog_actions) {
                cli_fail("no such logging action %d", nums[i]);
                return -1;
            }
            g_cfg.log_actions[nums[i]].disabled = !enable;
        }
        config_log_sync();
        maybe_save();
        return 0;
    }
    if (m->id == M_SYSTEM_SCHEDULER) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nsched) {
                cli_fail("no such scheduled task %d", nums[i]);
                return -1;
            }
            g_cfg.sched[nums[i]].disabled = !enable;
            if (enable)
                g_cfg.sched[nums[i]].next_run = time(NULL) + g_cfg.sched[nums[i]].interval;
        }
        maybe_save();
        return 0;
    }
    if (m->id == M_TOOL_NETWATCH) {
        for (i = 0; i < n; i++) {
            if (nums[i] < 0 || nums[i] >= g_cfg.nnetwatch) {
                cli_fail("no such netwatch entry %d", nums[i]);
                return -1;
            }
            g_cfg.netwatch[nums[i]].disabled = !enable;
            if (enable)
                g_cfg.netwatch[nums[i]].last_check = 0;
        }
        maybe_save();
        return 0;
    }
    cli_fail("enable/disable is not available in this menu");
    return -1;
}

int cmd_monitor(Menu *m, Args *a)
{
    int nums[RW_MAX_IF];
    int n;
    int i;

    if (m->id != M_INTERFACE && m->id != M_IF_ETHERNET &&
        m->id != M_IF_BRIDGE && m->id != M_IF_VLAN) {
        cli_fail("monitor is not available in this menu");
        return -1;
    }
    n = parse_item_numbers(a, nums, RW_MAX_IF);
    if (n <= 0) {
        n = g_cfg.nifs;
        for (i = 0; i < n; i++)
            nums[i] = i;
    }
    for (i = 0; i < n; i++) {
        rw_iface *ifp;
        rw_ifstat st;
        char speed[24];
        if (nums[i] < 0 || nums[i] >= g_cfg.nifs) {
            cli_fail("no such interface %d", nums[i]);
            return -1;
        }
        ifp = &g_cfg.ifs[nums[i]];
        if (m->id == M_IF_ETHERNET && ifp->type != RW_IF_ETHER)
            continue;
        if (m->id == M_IF_BRIDGE && ifp->type != RW_IF_BRIDGE)
            continue;
        if (m->id == M_IF_VLAN && ifp->type != RW_IF_VLAN)
            continue;
        memset(&st, 0, sizeof(st));
        if (net_if_stat(ifp->osname, &st) != 0) {
            printf("name: %s\nstatus: no-link\n\n", ifp->name);
            continue;
        }
        fmt_speed(st.speed, speed, sizeof(speed));
        printf("name: %s\n", ifp->name);
        printf("status: %s\n", ifp->disabled ? "disabled" :
               (st.up && strcmp(st.operstate, "down") != 0 ? "link-ok" : "no-link"));
        printf("mac-address: %s\n", st.mac);
        printf("mtu: %d\n", st.mtu);
        printf("rate: %s\n", speed);
        printf("full-duplex: %s\n", st.duplex ? "yes" : "no");
        printf("rx-byte: %llu\n", (unsigned long long)st.rx_bytes);
        printf("tx-byte: %llu\n", (unsigned long long)st.tx_bytes);
        printf("\n");
    }
    return 0;
}

int cmd_export(Menu *m, Args *a)
{
    const char *file = arg_get(a, "file");
    (void)m;
    if (file != NULL && file[0] != '\0') {
        FILE *f = fopen(file, "w");
        if (f == NULL) {
            cli_fail("cannot open %s: %s", file, strerror(errno));
            return -1;
        }
        config_export(f);
        fclose(f);
        if (!g_cli_replaying)
            printf("exported to %s\n", file);
    } else {
        config_export(stdout);
    }
    return 0;
}

int cmd_import(Menu *m, Args *a)
{
    const char *file = arg_get(a, "file");
    FILE *f;
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int errors = 0;
    int count = 0;

    if (m->id == M_SYSTEM_LICENSE) {
        const char *key = arg_get(a, "key");
        const char *name = arg_get(a, "file-name");
        char buf[RW_LICENSE_MAX];
        char err[160];

        if (name == NULL || name[0] == '\0')
            name = file;
        if (key != NULL && key[0] != '\0') {
            rw_strlcpy(buf, key, sizeof(buf));
        } else if (name != NULL && name[0] != '\0') {
            if (rw_read_file(name, buf, sizeof(buf)) < 0) {
                cli_fail("cannot open %s: %s", name, strerror(errno));
                return -1;
            }
        } else if (a->npos > 0) {
            rw_strlcpy(buf, a->pos[0], sizeof(buf));
        } else {
            cli_fail("key or file is required");
            return -1;
        }
        if (license_install(buf, err, sizeof(err)) != 0) {
            cli_fail("%s", err);
            return -1;
        }
        if (!g_cli_replaying) {
            rw_license lic;

            license_snapshot(&lic);
            printf("imported license: id=%s level=%s features=%s\n",
                   lic.id, lic.level, lic.features);
        }
        return 0;
    }
    if (file == NULL || file[0] == '\0') {
        cli_fail("file is required");
        return -1;
    }
    f = fopen(file, "r");
    if (f == NULL) {
        cli_fail("cannot open %s: %s", file, strerror(errno));
        return -1;
    }
    while ((n = getline(&line, &cap, f)) >= 0) {
        rw_trim(line);
        if (line[0] == '\0' || line[0] == '#')
            continue;
        count++;
        if (cli_exec_line(line) != 0)
            errors++;
    }
    free(line);
    fclose(f);
    maybe_save();
    if (!g_cli_replaying)
        printf("imported %d command(s), %d error(s)\n", count, errors);
    return errors ? -1 : 0;
}

int cmd_ping(Menu *m, Args *a)
{
    const char *addr = arg_get(a, "address");
    int ok;
    int count;
    int timeout;

    (void)m;
    if (addr == NULL && a->npos > 0)
        addr = a->pos[0];
    if (addr == NULL) {
        cli_fail("address is required");
        return -1;
    }
    count = int_value(a, "count", 4, 1, 1000, &ok);
    if (!ok)
        return -1;
    timeout = int_value(a, "timeout", 1000, 100, 60000, &ok);
    if (!ok)
        return -1;
    return net_ping(addr, count, timeout) > 0 ? 0 : -1;
}

int cmd_tool_action(Menu *m, const char *cmd, Args *a)
{
    if (!strcmp(cmd, "traceroute")) {
        const char *addr = arg_get(a, "address");
        int ok, hops, probes, timeout;

        if (addr == NULL && a->npos > 0)
            addr = a->pos[0];
        if (addr == NULL) {
            cli_fail("address is required");
            return -1;
        }
        hops = int_value(a, "hop-limit", 30, 1, 64, &ok);
        if (!ok)
            return -1;
        probes = int_value(a, "count", 3, 1, 10, &ok);
        if (!ok)
            return -1;
        timeout = int_value(a, "timeout", 1000, 100, 10000, &ok);
        if (!ok)
            return -1;
        {
            int rc = net_traceroute(addr, hops, probes, timeout);
            if (rc == -2) {
                cli_fail("invalid address: %s", addr);
                return -1;
            }
            if (rc < 0) {
                cli_fail("traceroute failed");
                return -1;
            }
        }
        return 0;
    }
    if (!strcmp(cmd, "dns-lookup")) {
        const char *name = arg_get(a, "name");
        const char *type = arg_get(a, "type");
        const char *server = arg_get(a, "server");
        char err[160];
        int n;

        if (name == NULL && a->npos > 0)
            name = a->pos[0];
        if (name == NULL) {
            cli_fail("name is required");
            return -1;
        }
        n = services_dns_lookup(name, type ? type : "A", server, err, sizeof(err));
        if (n < 0) {
            cli_fail("%s", err);
            return -1;
        }
        return 0;
    }
    if (!strcmp(cmd, "wol")) {
        const char *mac = arg_get(a, "mac");
        const char *iface = arg_get(a, "interface");
        const char *addr = arg_get(a, "address");

        if (mac == NULL && a->npos > 0)
            mac = a->pos[0];
        if (mac == NULL) {
            cli_fail("mac is required");
            return -1;
        }
        if (iface != NULL && iface[0] != '\0') {
            rw_iface *ifp;
            int rc;

            config_lock();
            ifp = config_find_if(iface);
            if (ifp == NULL) {
                config_unlock();
                cli_fail("interface %s not found", iface);
                return -1;
            }
            rc = net_wol(mac, ifp->osname, addr);
            config_unlock();
            if (rc == -2) {
                cli_fail("bad mac address: %s", mac);
                return -1;
            }
            if (rc == -3) {
                cli_fail("bad address: %s", addr);
                return -1;
            }
            if (rc < 0) {
                cli_fail("wake-on-lan failed");
                return -1;
            }
            return 0;
        }
        {
            int rc = net_wol(mac, NULL, addr);
            if (rc == -2) {
                cli_fail("bad mac address: %s", mac);
                return -1;
            }
            if (rc == -3) {
                cli_fail("bad address: %s", addr);
                return -1;
            }
            if (rc < 0) {
                cli_fail("wake-on-lan failed");
                return -1;
            }
        }
        return 0;
    }
    (void)m;
    cli_fail("unknown tool command");
    return -1;
}

int cmd_log_action(Menu *m, const char *cmd, Args *a)
{
    (void)m;
    if (!strcmp(cmd, "info")) {
        const char *msg = arg_get(a, "message");
        if (msg == NULL)
            msg = a->npos > 0 ? a->pos[0] : "";
        rw_log(0, "script", "%s", msg);
        return 0;
    }
    cli_fail("unknown log command");
    return -1;
}

int cmd_update_action(Menu *m, const char *cmd, Args *a)
{
    char err[192];

    (void)a;
    if (m->id != M_SYSTEM_PACKAGE_UPDATE) {
        cli_fail("%s is only available in /system package update", cmd);
        return -1;
    }
    if (!strcmp(cmd, "check-for-updates")) {
        if (update_check(err, sizeof(err)) != 0) {
            cli_fail("%s", err);
            return -1;
        }
        print_update();
        return 0;
    }
    if (!strcmp(cmd, "install")) {
        if (update_install(err, sizeof(err)) != 0) {
            cli_fail("%s", err);
            return -1;
        }
        print_update();
        return 0;
    }
    cli_fail("unknown package command");
    return -1;
}

int cmd_system_action(Menu *m, const char *cmd, Args *a)
{
    if (!strcmp(cmd, "reboot") || !strcmp(cmd, "shutdown")) {
        if (m->id != M_SYSTEM) {
            cli_fail("%s is only available in /system", cmd);
            return -1;
        }
        if (getpid() != 1) {
            cli_fail("%s is only available when RouterWR runs as init", cmd);
            return -1;
        }
        sync();
        if (!strcmp(cmd, "reboot"))
            reboot(RB_AUTOBOOT);
        else
            reboot(RB_POWER_OFF);
        cli_fail("reboot failed: %s", strerror(errno));
        return -1;
    }
    if (!strcmp(cmd, "reset-configuration")) {
        char path[512];
        rw_strlcpy(path, board_config_path(), sizeof(path));
        unlink(path);
        printf("configuration removed; reboot to apply defaults\n");
        return 0;
    }
    if (!strcmp(cmd, "save")) {
        const char *name = arg_get(a, "name");
        char path[512];
        char dir[512];
        FILE *f;
        char *slash;
        if (name == NULL || name[0] == '\0')
            name = "backup";
        if (!is_valid_name(name, 32) ||
            config_backup_path(name, path, sizeof(path)) != 0) {
            cli_fail("bad backup name");
            return -1;
        }
        rw_strlcpy(dir, path, sizeof(dir));
        slash = strrchr(dir, '/');
        if (slash != NULL) {
            *slash = '\0';
            if (dir[0] != '\0')
                rw_mkdir_p(dir, 0755);
        }
        f = fopen(path, "w");
        if (f == NULL) {
            cli_fail("cannot write backup: %s", strerror(errno));
            return -1;
        }
        config_export(f);
        if (fflush(f) != 0) {
            int e = errno;
            fclose(f);
            cli_fail("cannot write backup: %s", strerror(e));
            return -1;
        }
        fsync(fileno(f));
        fclose(f);
        rw_log(0, "backup", "saved backup %s", name);
        if (!g_cli_replaying)
            printf("backup saved to %s\n", path);
        return 0;
    }
    if (!strcmp(cmd, "load")) {
        const char *name = arg_get(a, "name");
        char path[512];
        int k;
        if (name == NULL && a->npos > 0)
            name = a->pos[0];
        if (name == NULL || name[0] == '\0') {
            cli_fail("backup name is required");
            return -1;
        }
        if (!is_valid_name(name, 32) ||
            config_backup_path(name, path, sizeof(path)) != 0) {
            cli_fail("bad backup name");
            return -1;
        }
        if (!rw_file_exists(path)) {
            cli_fail("no such backup: %s", name);
            return -1;
        }
        /* At runtime the old configuration is still live in the kernel, so
         * tear down the objects the replay would collide with (addresses,
         * bridge ports, bridges, VLANs) before rebuilding from the backup. */
        if (getpid() == 1 || rw_service_mode) {
            for (k = 0; k < g_cfg.naddrs; k++)
                addr_unapply(&g_cfg.addrs[k]);
            for (k = 0; k < g_cfg.nbports; k++) {
                rw_iface *br = config_find_if(g_cfg.bports[k].bridge);
                rw_iface *ifp = config_find_if(g_cfg.bports[k].iface);
                if (br != NULL && ifp != NULL)
                    net_bridge_del_port(br->osname, ifp->osname);
            }
            for (k = g_cfg.nifs - 1; k >= 0; k--) {
                rw_iface *ifp = &g_cfg.ifs[k];
                if (ifp->type == RW_IF_VLAN)
                    net_vlan_delete(ifp->osname);
                else if (ifp->type == RW_IF_BRIDGE)
                    net_bridge_delete(ifp->osname);
            }
        }
        if (config_load_file(path) != 0) {
            cli_fail("backup %s restored with rejected lines; see /log print", name);
            return -1;
        }
        maybe_save();
        /* Push the restored configuration to the kernel and services. Only
         * when running as init: host-side tool runs must not touch the
         * machine's interfaces or /etc/resolv.conf. */
        if (getpid() == 1 || rw_service_mode) {
            config_apply_firewall();
            config_bringup();
            config_apply_routes();
            services_dns_write_resolv_conf();
            license_enforce();
        }
        rw_log(0, "backup", "restored backup %s", name);
        if (!g_cli_replaying)
            printf("backup %s restored\n", name);
        return 0;
    }
    return -1;
}
