#define _GNU_SOURCE
#include "cli_internal.h"
#include "cli.h"
#include "board.h"
#include "license.h"
#include "net.h"
#include "services.h"
#include "update.h"
#include "util.h"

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
    printf("%-3s %-3s %-40s %-16s %s\n", "#", "", "ADDRESS", "INTERFACE", "COMMENT");
    for (i = 0; i < g_cfg.nipv6_addrs; i++) {
        rw_ipv6_addr *a = &g_cfg.ipv6_addrs[i];
        char flags[4] = "   ";
        if (a->disabled)
            flags[0] = 'X';
        else
            flags[0] = 'A';
        if (a->dynamic)
            flags[1] = 'D';
        if (a->slaac)
            flags[2] = 'S';
        printf("%-3d %-3s %-40s %-16s %s\n", i, flags, a->address,
               a->iface, a->comment);
    }
}

static void print_ipv6_route_table(void)
{
    int i;
    printf("Flags: X - disabled, A - active, I - inactive, S - static, D - dynamic\n");
    printf("%-3s %-3s %-40s %-40s %-8s %s\n", "#", "", "DST-ADDRESS", "GATEWAY", "DISTANCE", "INTERFACE");
    for (i = 0; i < g_cfg.nipv6_routes; i++) {
        rw_ipv6_route *r = &g_cfg.ipv6_routes[i];
        char flags[4] = "   ";
        if (r->disabled)
            flags[0] = 'X';
        else if (r->active)
            flags[0] = 'A';
        else
            flags[0] = 'I';
        flags[1] = r->dynamic ? 'D' : 'S';
        printf("%-3d %-3s %-40s %-40s %-8d %s\n", i, flags, r->dst,
               r->gateway, r->distance > 0 ? r->distance : 1, r->iface);
    }
}

static void print_ipv6_neighbor_table(void)
{
    int i;
    printf("%-3s %-40s %-18s %-12s %s\n", "#", "ADDRESS", "MAC-ADDRESS", "STATE", "INTERFACE");
    for (i = 0; i < g_cfg.nipv6_neighbors; i++) {
        rw_ipv6_neighbor *n = &g_cfg.ipv6_neighbors[i];
        printf("%-3d %-40s %02x:%02x:%02x:%02x:%02x:%02x %-12s %s\n", i,
               n->address, n->mac[0], n->mac[1], n->mac[2],
               n->mac[3], n->mac[4], n->mac[5], n->state, n->iface);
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
    printf("license: %s\n", g_license.status);
    printf("license-level: %s\n", g_license.level[0] ? g_license.level : "-");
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

    print_date_or_never(g_license.issued, issued, sizeof(issued));
    print_date_or_never(g_license.expires, expires, sizeof(expires));
    license_display_features(feats, sizeof(feats));
    printf("status: %s\n", g_license.status);
    printf("software-id: %s\n", g_hwid);
    printf("access: %s\n", g_license.access[0] ? g_license.access : "-");
    printf("license-id: %s\n", g_license.id[0] ? g_license.id : "-");
    printf("holder: %s\n", g_license.holder[0] ? g_license.holder : "-");
    printf("level: %s\n", g_license.level[0] ? g_license.level : "-");
    printf("effective-level: %s\n", license_effective_level());
    printf("features: %s\n", feats[0] ? feats : "-");
    printf("licensed-hardware: %s\n", g_license.hw[0] ? g_license.hw : "-");
    printf("issued: %s\n", g_license.issued > 0 ? issued : "-");
    printf("expires: %s\n", expires);
    if (license_trial()) {
        printf("trial-remaining: %lld\n",
               (long long)license_trial_remaining());
        printf("trial-ends-unix: %lld\n", (long long)g_license.trial_end);
    }
    if (g_license.error[0] != '\0')
        printf("error: %s\n", g_license.error);
    if (g_print_detail)
        printf("key: %s\n", g_license.key[0] ? g_license.key : "-");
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

static void print_logging(void)
{
    printf("Columns: TOPICS, ACTION, PREFIX\n");
    printf("%-3s %-12s %-10s %s\n", "#", "TOPICS", "ACTION", "PREFIX");
    printf("%-3d %-12s %-10s %s\n", 0, "info,error", "memory", "");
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
                 "interface=\"%s\" address-pool=\"%s\" lease-time=\"%s\" disabled=%s",
                 s->interface, s->pool, lt, s->disabled ? "yes" : "no");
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
                 "address=\"%s\" gateway=\"%s\" dns-server=\"%s\" domain=\"%s\" ntp-server=\"%s\" disabled=%s",
                 n->address, n->gateway, n->dns_server, n->domain,
                 n->ntp_server, n->disabled ? "yes" : "no");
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
        char det[384];
        snprintf(det, sizeof(det),
                 "name=\"%s\" type=\"A\" address=\"%s\" ttl=%d disabled=%s",
                 d->name, d->address, d->ttl, d->disabled ? "yes" : "no");
        if (!detail_match(det))
            continue;
        if (g_print_detail) {
            printf("%-3d %-3s %s\n", i, d->disabled ? "X" : " ", det);
            continue;
        }
        printf("%-3d %-3s %-30s %-6s %-18s %d\n", i, d->disabled ? "X" : " ",
               d->name, "A", d->address, d->ttl);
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
    case M_IP:
        print_addr_table();
        return 0;
    case M_IP_ADDRESS:
        print_addr_table();
        return 0;
    case M_IP_ROUTE:
        print_route_table();
        return 0;
    case M_IPV6_ADDRESS:
        print_ipv6_addr_table();
        return 0;
    case M_IPV6_ROUTE:
        print_ipv6_route_table();
        return 0;
    case M_IPV6_NEIGHBOR:
        print_ipv6_neighbor_table();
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
    case M_SYSTEM_NTP_CLIENT:
        print_ntp_client();
        return 0;
    case M_SYSTEM_BACKUP:
        printf("backup commands: save name=<name>  load name=<name>\n");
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
        cli_fail("bridge requires a license with the bridge feature "
                 "(current access: %s, level: %s)",
                 g_license.access, license_effective_level());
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
        cli_fail("bridge requires a license with the bridge feature "
                 "(current access: %s, level: %s)",
                 g_license.access, license_effective_level());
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
        cli_fail("vlan requires a license with the vlan feature "
                 "(current access: %s, level: %s)",
                 g_license.access, license_effective_level());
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

static int add_ipv6_address(Args *a)
{
    const char *address = arg_get(a, "address");
    const char *iface = arg_get(a, "interface");
    const char *comment = arg_get(a, "comment");
    rw_iface *ifp;
    int ok, disabled, i, slaac = 0;

    if (address == NULL || iface == NULL) {
        cli_fail("address and interface are required");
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
    if (arg_has(a, "slaac")) {
        const char *v = arg_get(a, "slaac");
        if (v && !strcmp(v, "yes"))
            slaac = 1;
    }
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
    maybe_save();
    return 0;
}

static int add_ipv6_route(Args *a)
{
    const char *dst = arg_get(a, "dst-address");
    const char *gateway = arg_get(a, "gateway");
    const char *iface = arg_get(a, "interface");
    const char *comment = arg_get(a, "comment");
    int distance = 1, disabled = 0, ok;

    if (dst == NULL) {
        cli_fail("dst-address is required");
        return -1;
    }
    if (g_cfg.nipv6_routes >= RW_MAX_IPV6_ROUTE) {
        cli_fail("too many routes");
        return -1;
    }
    if (iface == NULL)
        iface = "";
    if (gateway == NULL)
        gateway = "";
    if (arg_has(a, "distance")) {
        distance = int_value(a, "distance", 1, 1, 255, &ok);
        if (!ok)
            return -1;
    }
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    memset(&g_cfg.ipv6_routes[g_cfg.nipv6_routes], 0,
           sizeof(g_cfg.ipv6_routes[0]));
    rw_strlcpy(g_cfg.ipv6_routes[g_cfg.nipv6_routes].dst, dst,
               sizeof(g_cfg.ipv6_routes[0].dst));
    rw_strlcpy(g_cfg.ipv6_routes[g_cfg.nipv6_routes].gateway, gateway,
               sizeof(g_cfg.ipv6_routes[0].gateway));
    rw_strlcpy(g_cfg.ipv6_routes[g_cfg.nipv6_routes].iface, iface,
               sizeof(g_cfg.ipv6_routes[0].iface));
    if (comment)
        rw_strlcpy(g_cfg.ipv6_routes[g_cfg.nipv6_routes].comment, comment,
                   sizeof(g_cfg.ipv6_routes[0].comment));
    g_cfg.ipv6_routes[g_cfg.nipv6_routes].distance = distance;
    g_cfg.ipv6_routes[g_cfg.nipv6_routes].disabled = disabled;
    g_cfg.ipv6_routes[g_cfg.nipv6_routes].reachable = 1;
    g_cfg.ipv6_routes[g_cfg.nipv6_routes].active = !disabled;
    g_cfg.nipv6_routes++;
    maybe_save();
    return 0;
}

static int set_ipv6_addresses(Args *a)
{
    int nums[128];
    int n = parse_item_numbers(a, nums, 128);
    int j;
    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    for (j = 0; j < n; j++) {
        int idx = nums[j];
        const char *address, *iface, *comment;
        int ok;
        if (idx < 0 || idx >= g_cfg.nipv6_addrs) {
            cli_fail("no such address %d", idx);
            return -1;
        }
        address = arg_get(a, "address");
        iface = arg_get(a, "interface");
        comment = arg_get(a, "comment");
        if (address)
            rw_strlcpy(g_cfg.ipv6_addrs[idx].address, address,
                       sizeof(g_cfg.ipv6_addrs[idx].address));
        if (iface)
            rw_strlcpy(g_cfg.ipv6_addrs[idx].iface, iface,
                       sizeof(g_cfg.ipv6_addrs[idx].iface));
        if (comment)
            rw_strlcpy(g_cfg.ipv6_addrs[idx].comment, comment,
                       sizeof(g_cfg.ipv6_addrs[idx].comment));
        if (arg_has(a, "disabled")) {
            int d = bool_value(a, "disabled", g_cfg.ipv6_addrs[idx].disabled, &ok);
            if (!ok) return -1;
            g_cfg.ipv6_addrs[idx].disabled = d;
        }
    }
    maybe_save();
    return 0;
}

static int set_ipv6_routes(Args *a)
{
    int nums[128];
    int n = parse_item_numbers(a, nums, 128);
    int j;
    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    for (j = 0; j < n; j++) {
        int idx = nums[j];
        const char *dst, *gateway, *iface, *comment;
        int ok;
        if (idx < 0 || idx >= g_cfg.nipv6_routes) {
            cli_fail("no such route %d", idx);
            return -1;
        }
        dst = arg_get(a, "dst-address");
        gateway = arg_get(a, "gateway");
        iface = arg_get(a, "interface");
        comment = arg_get(a, "comment");
        if (dst)
            rw_strlcpy(g_cfg.ipv6_routes[idx].dst, dst,
                       sizeof(g_cfg.ipv6_routes[idx].dst));
        if (gateway)
            rw_strlcpy(g_cfg.ipv6_routes[idx].gateway, gateway,
                       sizeof(g_cfg.ipv6_routes[idx].gateway));
        if (iface)
            rw_strlcpy(g_cfg.ipv6_routes[idx].iface, iface,
                       sizeof(g_cfg.ipv6_routes[idx].iface));
        if (comment)
            rw_strlcpy(g_cfg.ipv6_routes[idx].comment, comment,
                       sizeof(g_cfg.ipv6_routes[idx].comment));
        if (arg_has(a, "distance")) {
            int d = int_value(a, "distance", g_cfg.ipv6_routes[idx].distance, 1, 255, &ok);
            if (!ok) return -1;
            g_cfg.ipv6_routes[idx].distance = d;
        }
        if (arg_has(a, "disabled")) {
            int d = bool_value(a, "disabled", g_cfg.ipv6_routes[idx].disabled, &ok);
            if (!ok) return -1;
            g_cfg.ipv6_routes[idx].disabled = d;
        }
    }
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
        if (!is_ipv4(out[count])) {
            cli_fail("bad DNS server: %s", out[count]);
            return -1;
        }
        count++;
    }
    *n = count;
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
    const char *lt_s = arg_get(a, "lease-time");
    uint32_t start, end;
    int ok, disabled, lease_time = 3600, i;

    if (pool == NULL)
        pool = arg_get(a, "address-pool");
    if (iface == NULL || iface[0] == '\0' || pool == NULL) {
        cli_fail("interface and pool are required");
        return -1;
    }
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
    const char *comment = arg_get(a, "comment");
    int ok, disabled;
    rw_dhcp_network *net;

    if (address == NULL || !is_cidr(address)) {
        cli_fail("address is required (CIDR)");
        return -1;
    }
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

static int add_dns_static(Args *a)
{
    const char *name = arg_get(a, "name");
    const char *address = arg_get(a, "address");
    const char *comment = arg_get(a, "comment");
    const char *type = arg_get(a, "type");
    uint32_t ip;
    int ok, disabled, ttl, i;
    char rtype[8];

    if (!valid_dns_name(name)) {
        cli_fail("name is required and must be a valid host name");
        return -1;
    }
    if (type == NULL || type[0] == '\0')
        rw_strlcpy(rtype, "A", sizeof(rtype));
    else
        rw_strlcpy(rtype, type, sizeof(rtype));
    if (!strcmp(rtype, "A")) {
        if (address == NULL || rw_parse_ipv4(address, &ip) != 0) {
            cli_fail("address is required and must be an IPv4 address");
            return -1;
        }
    } else if (!strcmp(rtype, "AAAA")) {
        if (address == NULL || address[0] == '\0') {
            cli_fail("address is required for AAAA record");
            return -1;
        }
    } else {
        cli_fail("unsupported DNS record type: %s", rtype);
        return -1;
    }
    ttl = int_value(a, "ttl", 3600, 1, 604800, &ok);
    if (!ok)
        return -1;
    disabled = bool_value(a, "disabled", 0, &ok);
    if (!ok)
        return -1;
    for (i = 0; i < g_cfg.ndns_static; i++) {
        if (!strcasecmp(g_cfg.dns_static[i].name, name) &&
            !strcmp(g_cfg.dns_static[i].address, address)) {
            cli_fail("static DNS record %s -> %s already exists", name, address);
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
    case M_IP_ADDRESS: return add_address(a);
    case M_IP_ROUTE: return add_route(a);
    case M_IPV6_ADDRESS: return add_ipv6_address(a);
    case M_IPV6_ROUTE: return add_ipv6_route(a);
    case M_IP_FW_FILTER: return add_filter(a);
    case M_IP_FW_NAT: return add_nat(a);
    case M_IP_FW_ADDR_LIST: return add_addr_list(a);
    case M_IP_DHCP_SERVER: return add_dhcp_server(a);
    case M_IP_DHCP_SERVER_LEASE: return add_lease(a);
    case M_IP_DHCP_SERVER_NETWORK: return add_dhcp_network(a);
    case M_IP_DHCP_CLIENT: return add_dhcp_client(a);
    case M_USER: return add_user(a);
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
        uint32_t ip;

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
        if ((v = arg_get(a, "address")) != NULL) {
            if (rw_parse_ipv4(v, &ip) != 0) {
                cli_fail("bad address: %s", v);
                return -1;
            }
            rw_strlcpy(d->address, v, sizeof(d->address));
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

int cmd_set(Menu *m, Args *a)
{
    switch (m->id) {
    case M_INTERFACE:
    case M_IF_ETHERNET:
    case M_IF_BRIDGE:
    case M_IF_VLAN:
        return set_interfaces(m, a);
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
    case M_IP_DHCP_CLIENT:
        return set_dhcp_clients(a);
    case M_IP_DNS:
        return set_dns(a);
    case M_IP_DNS_STATIC:
        return set_dns_static(a);
    case M_SYSTEM_NTP_CLIENT:
        return set_ntp_client(a);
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

    if (m->id != M_IP_FW_FILTER && m->id != M_IP_FW_NAT) {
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
    n = parse_item_numbers(a, nums, 128);
    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    if (m->id == M_INTERFACE || m->id == M_IF_ETHERNET ||
        m->id == M_IF_BRIDGE || m->id == M_IF_VLAN) {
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
    if (n <= 0) {
        cli_fail("no item specified");
        return -1;
    }
    if (m->id == M_INTERFACE || m->id == M_IF_ETHERNET ||
        m->id == M_IF_BRIDGE || m->id == M_IF_VLAN) {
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
        }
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
        if (!g_cli_replaying)
            printf("imported license: id=%s level=%s features=%s\n",
                   g_license.id, g_license.level, g_license.features);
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

int cmd_license_revoke(Menu *m, Args *a)
{
    const char *key = arg_get(a, "key");
    const char *file = arg_get(a, "file");
    const char *name = arg_get(a, "file-name");
    char buf[RW_LICENSE_MAX];
    char err[160];

    if (m->id != M_SYSTEM_LICENSE) {
        cli_fail("revoke is only available in /system license");
        return -1;
    }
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
    if (license_apply_revocation(buf, err, sizeof(err)) != 0) {
        cli_fail("%s", err);
        return -1;
    }
    if (!g_cli_replaying)
        printf("revocation applied: access=%s status=%s\n",
               g_license.access, g_license.status);
    return 0;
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
        if (name == NULL || name[0] == '\0')
            name = "backup";
        if (!is_valid_name(name, 32)) {
            cli_fail("bad backup name");
            return -1;
        }
        snprintf(path, sizeof(path), "etc/routerwr-%s.conf", name);
        {
            char full[512];
            rw_path(path, full, sizeof(full));
            rw_strlcpy(dir, full, sizeof(dir));
            char *slash = strrchr(dir, '/');
            if (slash) {
                *slash = '\0';
                if (dir[0])
                    rw_mkdir_p(dir, 0755);
            }
            f = fopen(full, "w");
            if (f == NULL) {
                cli_fail("cannot write backup: %s", strerror(errno));
                return -1;
            }
            config_export(f);
            fclose(f);
            if (!g_cli_replaying)
                printf("backup saved to %s\n", full);
        }
        return 0;
    }
    if (!strcmp(cmd, "load")) {
        cli_fail("backup load is not implemented yet; use /import file=...");
        return -1;
    }
    return -1;
}
