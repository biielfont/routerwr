#define _GNU_SOURCE
#include "config.h"
#include "board.h"
#include "cli.h"
#include "license.h"
#include "net.h"
#include "sha256.h"
#include "util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

rw_config g_cfg;
/* Recursive: /import calls the normal CLI dispatcher while it is itself
 * running under the configuration lock. */
pthread_mutex_t g_cfg_mutex = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;

void config_lock(void)
{
    pthread_mutex_lock(&g_cfg_mutex);
}

void config_unlock(void)
{
    pthread_mutex_unlock(&g_cfg_mutex);
}

const char *config_if_type_name(rw_if_type type)
{
    switch (type) {
    case RW_IF_ETHER: return "ether";
    case RW_IF_BRIDGE: return "bridge";
    case RW_IF_VLAN: return "vlan";
    case RW_IF_LOOPBACK: return "loopback";
    }
    return "ether";
}

rw_iface *config_find_if(const char *name)
{
    int i;

    if (name == NULL)
        return NULL;
    for (i = 0; i < g_cfg.nifs; i++) {
        if (!strcmp(g_cfg.ifs[i].name, name))
            return &g_cfg.ifs[i];
    }
    return NULL;
}

rw_iface *config_find_if_os(const char *osname)
{
    int i;

    if (osname == NULL)
        return NULL;
    for (i = 0; i < g_cfg.nifs; i++) {
        if (!strcmp(g_cfg.ifs[i].osname, osname))
            return &g_cfg.ifs[i];
    }
    return NULL;
}

rw_iface *config_add_if(const char *name, rw_if_type type)
{
    rw_iface *ifp;

    if (name == NULL || name[0] == '\0')
        return NULL;
    ifp = config_find_if(name);
    if (ifp != NULL)
        return ifp;
    if (g_cfg.nifs >= RW_MAX_IF)
        return NULL;
    ifp = &g_cfg.ifs[g_cfg.nifs++];
    memset(ifp, 0, sizeof(*ifp));
    rw_strlcpy(ifp->name, name, sizeof(ifp->name));
    rw_strlcpy(ifp->osname, name, sizeof(ifp->osname));
    ifp->type = type;
    ifp->mtu = 0;
    ifp->present = net_if_present(ifp->osname);
    return ifp;
}

const char *config_if_osname(const char *name)
{
    rw_iface *ifp = config_find_if(name);

    if (ifp != NULL)
        return ifp->osname;
    return name;
}

static void cleanup_iface_refs(const char *name)
{
    int i, j;

    for (i = 0; i < g_cfg.nbports; ) {
        if (!strcmp(g_cfg.bports[i].bridge, name) ||
            !strcmp(g_cfg.bports[i].iface, name)) {
            for (j = i; j + 1 < g_cfg.nbports; j++)
                g_cfg.bports[j] = g_cfg.bports[j + 1];
            g_cfg.nbports--;
        } else {
            i++;
        }
    }
    for (i = 0; i < g_cfg.naddrs; ) {
        if (!strcmp(g_cfg.addrs[i].iface, name)) {
            for (j = i; j + 1 < g_cfg.naddrs; j++)
                g_cfg.addrs[j] = g_cfg.addrs[j + 1];
            g_cfg.naddrs--;
        } else {
            i++;
        }
    }
    for (i = 0; i < g_cfg.nfilters; ) {
        if (!strcmp(g_cfg.filters[i].in_if, name) ||
            !strcmp(g_cfg.filters[i].out_if, name)) {
            for (j = i; j + 1 < g_cfg.nfilters; j++)
                g_cfg.filters[j] = g_cfg.filters[j + 1];
            g_cfg.nfilters--;
        } else {
            i++;
        }
    }
    for (i = 0; i < g_cfg.nnats; ) {
        if (!strcmp(g_cfg.nats[i].out_if, name)) {
            for (j = i; j + 1 < g_cfg.nnats; j++)
                g_cfg.nats[j] = g_cfg.nats[j + 1];
            g_cfg.nnats--;
        } else {
            i++;
        }
    }
    for (i = 0; i < g_cfg.ndhcp_servers; ) {
        if (!strcmp(g_cfg.dhcp_servers[i].interface, name)) {
            for (j = i; j + 1 < g_cfg.ndhcp_servers; j++)
                g_cfg.dhcp_servers[j] = g_cfg.dhcp_servers[j + 1];
            g_cfg.ndhcp_servers--;
        } else {
            i++;
        }
    }
    for (i = 0; i < g_cfg.ndhcp_clients; ) {
        if (!strcmp(g_cfg.dhcp_clients[i].interface, name)) {
            for (j = i; j + 1 < g_cfg.ndhcp_clients; j++)
                g_cfg.dhcp_clients[j] = g_cfg.dhcp_clients[j + 1];
            g_cfg.ndhcp_clients--;
        } else {
            i++;
        }
    }
}

void config_del_if(rw_iface *ifp)
{
    int idx;

    if (ifp == NULL)
        return;
    idx = (int)(ifp - g_cfg.ifs);
    if (idx < 0 || idx >= g_cfg.nifs)
        return;
    cleanup_iface_refs(ifp->name);
    memmove(&g_cfg.ifs[idx], &g_cfg.ifs[idx + 1],
            sizeof(g_cfg.ifs[0]) * (size_t)(g_cfg.nifs - idx - 1));
    g_cfg.nifs--;
}

rw_dhcp_network *config_find_dhcp_network(const char *address)
{
    int i;

    if (address == NULL)
        return NULL;
    for (i = 0; i < g_cfg.ndhcp_networks; i++) {
        if (!strcmp(g_cfg.dhcp_networks[i].address, address))
            return &g_cfg.dhcp_networks[i];
    }
    return NULL;
}

rw_pool *config_find_pool(const char *name)
{
    int i;

    if (name == NULL)
        return NULL;
    for (i = 0; i < g_cfg.npools; i++) {
        if (!strcmp(g_cfg.pools[i].name, name))
            return &g_cfg.pools[i];
    }
    return NULL;
}

int config_resolve_pool(const char *s, uint32_t *start, uint32_t *end)
{
    rw_pool *p;

    if (s == NULL || s[0] == '\0')
        return -1;
    if (rw_parse_pool(s, start, end) == 0)
        return 0;
    p = config_find_pool(s);
    if (p == NULL || p->disabled)
        return -1;
    return rw_parse_pool(p->ranges, start, end);
}

rw_user *config_find_user(const char *name)
{
    int i;

    if (name == NULL)
        return NULL;
    for (i = 0; i < g_cfg.nusers; i++) {
        if (!strcmp(g_cfg.users[i].name, name))
            return &g_cfg.users[i];
    }
    return NULL;
}

/* Password hashes: current format uses salt "p2" + 12 hex chars and an
 * iterated SHA-256 chain (RW_KDF_ITER rounds). Legacy configurations store a
 * 16-hex salt with a single SHA-256 round; they still verify and are upgraded
 * the next time the password is set. */
#define RW_KDF_ITER 2000
#define RW_SALT_NEW_LEN 14

static int salt_is_current(const char *salt)
{
    size_t i;

    if (strlen(salt) != RW_SALT_NEW_LEN || salt[0] != 'p' || salt[1] != '2')
        return 0;
    for (i = 2; i < RW_SALT_NEW_LEN; i++) {
        if (!isxdigit((unsigned char)salt[i]))
            return 0;
    }
    return 1;
}

static void hash_password(const char *salt, const char *password, char out[65])
{
    char buf[256];
    char prev[65];
    int i;

    snprintf(buf, sizeof(buf), "%s%s", salt, password ? password : "");
    rw_sha256_hex(buf, strlen(buf), prev);
    if (!salt_is_current(salt)) {
        memcpy(out, prev, 65);
        return;
    }
    for (i = 1; i < RW_KDF_ITER; i++) {
        snprintf(buf, sizeof(buf), "%s%s", prev, salt);
        rw_sha256_hex(buf, strlen(buf), prev);
    }
    memcpy(out, prev, 65);
}

int config_set_password(rw_user *u, const char *password)
{
    unsigned char rnd[6];
    static const char hex[] = "0123456789abcdef";
    int i;

    if (u == NULL)
        return -1;
    if (password == NULL || password[0] == '\0') {
        u->hash[0] = '\0';
        u->salt[0] = '\0';
        return 0;
    }
    if (rw_random_bytes(rnd, sizeof(rnd)) != 0) {
        for (i = 0; i < (int)sizeof(rnd); i++)
            rnd[i] = (unsigned char)(rand() & 0xff);
    }
    u->salt[0] = 'p';
    u->salt[1] = '2';
    for (i = 0; i < (int)sizeof(rnd); i++) {
        u->salt[2 + i * 2] = hex[rnd[i] >> 4];
        u->salt[2 + i * 2 + 1] = hex[rnd[i] & 0x0f];
    }
    u->salt[2 + sizeof(rnd) * 2] = '\0';
    hash_password(u->salt, password, u->hash);
    return 0;
}

int config_add_user(const char *name, const char *password, const char *group,
                    const char *hashspec)
{
    rw_user *u;

    if (name == NULL || name[0] == '\0')
        return -1;
    if (config_find_user(name) != NULL)
        return -1;
    if (g_cfg.nusers >= RW_MAX_USER)
        return -1;
    u = &g_cfg.users[g_cfg.nusers++];
    memset(u, 0, sizeof(*u));
    rw_strlcpy(u->name, name, sizeof(u->name));
    rw_strlcpy(u->group, group && group[0] ? group : "full", sizeof(u->group));
    if (hashspec != NULL && hashspec[0] != '\0') {
        const char *dollar = strchr(hashspec, '$');
        if (dollar != NULL && (size_t)(dollar - hashspec) < sizeof(u->salt) &&
            strlen(dollar + 1) == 64) {
            size_t n = (size_t)(dollar - hashspec);
            memcpy(u->salt, hashspec, n);
            u->salt[n] = '\0';
            rw_strlcpy(u->hash, dollar + 1, sizeof(u->hash));
        }
    } else if (password != NULL && password[0] != '\0') {
        config_set_password(u, password);
    }
    return 0;
}

int config_del_user(rw_user *u)
{
    int idx;

    if (u == NULL)
        return -1;
    idx = (int)(u - g_cfg.users);
    if (idx < 0 || idx >= g_cfg.nusers)
        return -1;
    memmove(&g_cfg.users[idx], &g_cfg.users[idx + 1],
            sizeof(g_cfg.users[0]) * (size_t)(g_cfg.nusers - idx - 1));
    g_cfg.nusers--;
    return 0;
}

int config_check_password(const char *name, const char *password)
{
    rw_user *u = config_find_user(name);
    char hash[65];
    unsigned char diff = 0;
    size_t i;

    if (u == NULL || u->disabled)
        return 0;
    if (u->hash[0] == '\0')
        return password == NULL || password[0] == '\0';
    hash_password(u->salt, password, hash);
    for (i = 0; i < 64; i++)
        diff |= (unsigned char)(hash[i] ^ u->hash[i]);
    return diff == 0;
}

int config_has_default_password(void)
{
    int i;

    for (i = 0; i < g_cfg.nusers; i++) {
        rw_user *u = &g_cfg.users[i];
        if (!u->disabled && !strcmp(u->group, "full") && u->hash[0] == '\0')
            return 1;
    }
    return 0;
}

static void reset_keep_physical(void)
{
    int i;

    g_cfg.nusers = 0;
    g_cfg.nbports = 0;
    g_cfg.naddrs = 0;
    g_cfg.nroutes = 0;
    g_cfg.nfilters = 0;
    g_cfg.nnats = 0;
    g_cfg.naddr_list = 0;
    g_cfg.ndhcp_servers = 0;
    g_cfg.ndhcp_networks = 0;
    g_cfg.ndhcp_clients = 0;
    g_cfg.nleases = 0;
    g_cfg.npools = 0;
    g_cfg.ndns_static = 0;
    memset(&g_cfg.ntp, 0, sizeof(g_cfg.ntp));
    rw_strlcpy(g_cfg.ntp.status, "disabled", sizeof(g_cfg.ntp.status));
    memset(&g_cfg.dns, 0, sizeof(g_cfg.dns));
    g_cfg.dns.enabled = 1;
    g_cfg.dns.allow_remote = 1;
    g_cfg.dns.cache_size = RW_MAX_DNS_CACHE;
    g_cfg.firewall_enabled = 1;
    g_cfg.nat_enabled = 1;

    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        if (ifp->type == RW_IF_BRIDGE || ifp->type == RW_IF_VLAN) {
            memmove(&g_cfg.ifs[i], &g_cfg.ifs[i + 1],
                    sizeof(g_cfg.ifs[0]) * (size_t)(g_cfg.nifs - i - 1));
            g_cfg.nifs--;
            i--;
            continue;
        }
        rw_strlcpy(ifp->name, ifp->default_name[0] ? ifp->default_name : ifp->name,
                   sizeof(ifp->name));
        ifp->disabled = 0;
        ifp->mtu = 0;
        ifp->present = net_if_present(ifp->osname);
    }
}

void config_init_defaults(void)
{
    int i;

    memset(&g_cfg, 0, sizeof(g_cfg));
    rw_strlcpy(g_cfg.identity, RW_NAME, sizeof(g_cfg.identity));
    g_cfg.firewall_enabled = 1;
    g_cfg.nat_enabled = 1;
    g_cfg.dns.enabled = 1;
    g_cfg.dns.allow_remote = 1;
    g_cfg.dns.cache_size = RW_MAX_DNS_CACHE;
    rw_strlcpy(g_cfg.ntp.status, "disabled", sizeof(g_cfg.ntp.status));

    for (i = 0; i < g_board.port_count; i++) {
        char logical[16];
        rw_iface *ifp;
        rw_strlcpy(logical, g_board.ports[i].logical, sizeof(logical));
        ifp = config_add_if(logical, RW_IF_ETHER);
        if (ifp != NULL) {
            rw_strlcpy(ifp->default_name, logical, sizeof(ifp->default_name));
            rw_strlcpy(ifp->osname, g_board.ports[i].osname, sizeof(ifp->osname));
            ifp->present = net_if_present(ifp->osname);
        }
    }
    {
        rw_iface *lo = config_add_if("loopback", RW_IF_LOOPBACK);
        if (lo != NULL) {
            rw_strlcpy(lo->osname, "lo", sizeof(lo->osname));
            lo->present = net_if_present("lo");
        }
    }
    config_add_user("admin", "", "full", NULL);
}

static int has_firewall_backend(char *path, size_t n)
{
    static const char *candidates[] = {
        "/bin/iptables", "/sbin/iptables", "/usr/bin/iptables",
        "/usr/sbin/iptables", "/bin/iptables-legacy", "/sbin/iptables-legacy",
        NULL
    };
    int i;

    for (i = 0; candidates[i] != NULL; i++) {
        if (access(candidates[i], X_OK) == 0) {
            rw_strlcpy(path, candidates[i], n);
            return 1;
        }
    }
    return 0;
}

static int run_iptables(const char *path, char *const args[])
{
    char *argv[32];
    char out[512];
    int i, n = 0;
    int ret;

    argv[n++] = (char *)path;
    for (i = 0; args[i] != NULL && n < 30; i++)
        argv[n++] = args[i];
    argv[n] = NULL;
    ret = rw_run(argv, out, sizeof(out));
    return ret;
}

#define FW_LIST_EXPAND 32

static uint32_t fw_cidr_mask(int prefix)
{
    return prefix == 0 ? 0u : (0xffffffffu << (32 - prefix));
}

static int fw_cidr_parse(const char *s, uint32_t *net, int *prefix)
{
    char tmp[64];
    char *slash;
    struct in_addr a;
    long p = 32;

    if (s == NULL || s[0] == '\0' || strlen(s) >= sizeof(tmp))
        return -1;
    rw_strlcpy(tmp, s, sizeof(tmp));
    slash = strchr(tmp, '/');
    if (slash != NULL) {
        *slash = '\0';
        p = strtol(slash + 1, NULL, 10);
        if (p < 0 || p > 32)
            return -1;
    }
    if (inet_pton(AF_INET, tmp, &a) != 1)
        return -1;
    *prefix = (int)p;
    *net = ntohl(a.s_addr) & fw_cidr_mask(*prefix);
    return 0;
}

static int fw_cidr_contains(uint32_t anet, int ap, uint32_t bnet, int bp)
{
    return ap <= bp && (bnet & fw_cidr_mask(ap)) == anet;
}

/* Returns 0 when there is no condition; otherwise appends the matching
 * addresses to out and returns how many were added (0 for an empty list). */
static int fw_side_values(const char *direct, const char *list,
                          char out[][64], int max, int *truncated)
{
    int has_direct = direct != NULL && direct[0] != '\0';
    int has_list = list != NULL && list[0] != '\0';
    int i, n = 0;

    if (!has_direct && !has_list)
        return 0;
    if (!has_list) {
        rw_strlcpy(out[0], direct, 64);
        return 1;
    }
    for (i = 0; i < g_cfg.naddr_list; i++) {
        rw_addr_list_entry *e = &g_cfg.addr_list[i];
        char value[64];

        if (e->disabled || strcmp(e->list, list) != 0)
            continue;
        if (has_direct) {
            uint32_t an, bn;
            int ap, bp;
            if (fw_cidr_parse(direct, &an, &ap) != 0 ||
                fw_cidr_parse(e->address, &bn, &bp) != 0)
                continue;
            if (fw_cidr_contains(an, ap, bn, bp))
                rw_strlcpy(value, e->address, sizeof(value));
            else if (fw_cidr_contains(bn, bp, an, ap))
                rw_strlcpy(value, direct, sizeof(value));
            else
                continue;
        } else {
            rw_strlcpy(value, e->address, sizeof(value));
        }
        if (n < max)
            rw_strlcpy(out[n++], value, 64);
        else if (truncated != NULL)
            *truncated = 1;
    }
    return n;
}

void config_apply_firewall(void)
{
    static int warned = 0;
    static int nat_active = 0;
    static int nat_warned = 0;
    char path[128];
    int i;
    int failed = 0;
    int allow_fw, allow_nat;

    if (getpid() != 1 && getenv("ROUTERWR_FW") == NULL)
        return;
    /* Firewall and NAT are licensed features. Without them the chains are
     * flushed and left at ACCEPT, so removing a license or a trial expiry
     * takes effect on the running router too. */
    allow_fw = license_has_feature("firewall");
    allow_nat = license_has_feature("nat");
    if (!has_firewall_backend(path, sizeof(path))) {
        if (!warned) {
            rw_log(1, "firewall",
                   "no iptables backend found; rules are stored but not enforced");
            warned = 1;
        }
        return;
    }

    {
        char *a1[] = { "-t", "filter", "-F", NULL };
        char *a2[] = { "-t", "filter", "-P", "INPUT", "ACCEPT", NULL };
        char *a3[] = { "-t", "filter", "-P", "FORWARD", "ACCEPT", NULL };
        char *a4[] = { "-t", "filter", "-P", "OUTPUT", "ACCEPT", NULL };
        if (run_iptables(path, a1) || run_iptables(path, a2) ||
            run_iptables(path, a3) || run_iptables(path, a4))
            failed = 1;
    }

    for (i = 0; i < g_cfg.nfilters && !failed && allow_fw; i++) {
        rw_filter *r = &g_cfg.filters[i];
        char srcs[FW_LIST_EXPAND][64], dsts[FW_LIST_EXPAND][64];
        int nsrc, ndst, src_active, dst_active, trunc = 0;
        int si, di;
        char chain[16];
        char st_upper[64];

        if (r->disabled)
            continue;
        src_active = r->src[0] != '\0' || r->src_list[0] != '\0';
        dst_active = r->dst[0] != '\0' || r->dst_list[0] != '\0';
        nsrc = fw_side_values(r->src, r->src_list, srcs, FW_LIST_EXPAND, &trunc);
        ndst = fw_side_values(r->dst, r->dst_list, dsts, FW_LIST_EXPAND, &trunc);
        if ((src_active && nsrc == 0) || (dst_active && ndst == 0))
            continue;
        if (!src_active) { srcs[0][0] = '\0'; nsrc = 1; }
        if (!dst_active) { dsts[0][0] = '\0'; ndst = 1; }
        if (trunc)
            rw_log(1, "firewall",
                   "address list has more than %d entries; extra entries ignored",
                   FW_LIST_EXPAND);
        for (si = 0; r->conn_state[si] && si + 1 < (int)sizeof(st_upper); si++)
            st_upper[si] = (char)toupper((unsigned char)r->conn_state[si]);
        st_upper[si] = '\0';
        if (!strcmp(r->chain, "input"))
            rw_strlcpy(chain, "INPUT", sizeof(chain));
        else if (!strcmp(r->chain, "output"))
            rw_strlcpy(chain, "OUTPUT", sizeof(chain));
        else
            rw_strlcpy(chain, "FORWARD", sizeof(chain));
        for (si = 0; si < nsrc && !failed; si++) {
            for (di = 0; di < ndst && !failed; di++) {
                char *args[32];
                int n = 0;
                const char *os;
                args[n++] = "-t";
                args[n++] = "filter";
                args[n++] = "-A";
                args[n++] = chain;
                if (srcs[si][0]) { args[n++] = "-s"; args[n++] = srcs[si]; }
                if (dsts[di][0]) { args[n++] = "-d"; args[n++] = dsts[di]; }
                if (r->proto[0]) { args[n++] = "-p"; args[n++] = r->proto; }
                if (r->dst_port[0] &&
                    (!strcmp(r->proto, "tcp") || !strcmp(r->proto, "udp"))) {
                    args[n++] = "--dport";
                    args[n++] = r->dst_port;
                }
                if (st_upper[0]) {
                    args[n++] = "-m";
                    args[n++] = "state";
                    args[n++] = "--state";
                    args[n++] = st_upper;
                }
                os = r->in_if[0] ? config_if_osname(r->in_if) : NULL;
                if (os && os[0]) { args[n++] = "-i"; args[n++] = (char *)os; }
                os = r->out_if[0] ? config_if_osname(r->out_if) : NULL;
                if (os && os[0]) { args[n++] = "-o"; args[n++] = (char *)os; }
                args[n++] = "-j";
                if (!strcmp(r->action, "drop"))
                    args[n++] = "DROP";
                else if (!strcmp(r->action, "reject"))
                    args[n++] = "REJECT";
                else
                    args[n++] = "ACCEPT";
                args[n] = NULL;
                if (run_iptables(path, args))
                    failed = 1;
            }
        }
    }

    if ((allow_nat && g_cfg.nnats > 0) || nat_active) {
        char *flush_nat[] = { "-t", "nat", "-F", NULL };
        int nat_failed = 0;

        if (run_iptables(path, flush_nat)) {
            if (!nat_warned) {
                rw_log(1, "firewall",
                       "NAT table unavailable; NAT rules are stored but not applied");
                nat_warned = 1;
            }
            nat_active = 0;
        } else {
            nat_active = 1;
            nat_warned = 0;
            for (i = 0; i < g_cfg.nnats && !nat_failed && allow_nat; i++) {
                rw_nat *r = &g_cfg.nats[i];
                char srcs[FW_LIST_EXPAND][64], dsts[FW_LIST_EXPAND][64];
                int nsrc, ndst, src_active, dst_active, trunc = 0;
                int si, di;
                const char *chain;

                if (r->disabled)
                    continue;
                chain = strcmp(r->chain, "dstnat") == 0 ? "PREROUTING" : "POSTROUTING";
                src_active = r->src[0] != '\0' || r->src_list[0] != '\0';
                dst_active = r->dst[0] != '\0' || r->dst_list[0] != '\0';
                nsrc = fw_side_values(r->src, r->src_list, srcs, FW_LIST_EXPAND, &trunc);
                ndst = fw_side_values(r->dst, r->dst_list, dsts, FW_LIST_EXPAND, &trunc);
                if ((src_active && nsrc == 0) || (dst_active && ndst == 0))
                    continue;
                if (!src_active) { srcs[0][0] = '\0'; nsrc = 1; }
                if (!dst_active) { dsts[0][0] = '\0'; ndst = 1; }
                if (trunc)
                    rw_log(1, "firewall",
                           "NAT address list has more than %d entries; extra entries ignored",
                           FW_LIST_EXPAND);
                for (si = 0; si < nsrc && !nat_failed; si++) {
                    for (di = 0; di < ndst && !nat_failed; di++) {
                        char *args[28];
                        char target[128];
                        int n = 0;
                        const char *os;
                        args[n++] = "-t";
                        args[n++] = "nat";
                        args[n++] = "-A";
                        args[n++] = (char *)chain;
                        if (srcs[si][0]) { args[n++] = "-s"; args[n++] = srcs[si]; }
                        if (dsts[di][0]) { args[n++] = "-d"; args[n++] = dsts[di]; }
                        if (r->proto[0]) { args[n++] = "-p"; args[n++] = r->proto; }
                        if (r->dst_port[0] &&
                            (!strcmp(r->proto, "tcp") || !strcmp(r->proto, "udp"))) {
                            args[n++] = "--dport";
                            args[n++] = r->dst_port;
                        }
                        if (!strcmp(chain, "PREROUTING")) {
                            os = r->in_if[0] ? config_if_osname(r->in_if) : NULL;
                            if (os && os[0]) { args[n++] = "-i"; args[n++] = (char *)os; }
                        } else {
                            os = r->out_if[0] ? config_if_osname(r->out_if) : NULL;
                            if (os && os[0]) { args[n++] = "-o"; args[n++] = (char *)os; }
                        }
                        args[n++] = "-j";
                        if (!strcmp(r->action, "masquerade")) {
                            args[n++] = "MASQUERADE";
                        } else if (!strcmp(r->action, "src-nat")) {
                            args[n++] = "SNAT";
                            args[n++] = "--to-source";
                            args[n++] = r->to_addr;
                        } else {
                            args[n++] = "DNAT";
                            args[n++] = "--to-destination";
                            if (r->to_port[0])
                                snprintf(target, sizeof(target), "%s:%s",
                                         r->to_addr, r->to_port);
                            else
                                rw_strlcpy(target, r->to_addr, sizeof(target));
                            args[n++] = target;
                        }
                        args[n] = NULL;
                        if (run_iptables(path, args))
                            nat_failed = 1;
                    }
                }
            }
            if (nat_failed)
                rw_log(2, "firewall", "backend rejected one or more NAT rules");
        }
    }

    if (failed)
        rw_log(2, "firewall", "backend rejected one or more rules");
}

static void export_kv(FILE *f, const char *key, const char *value)
{
    if (value == NULL || value[0] == '\0')
        return;
    fprintf(f, " %s=\"", key);
    for (; *value; value++) {
        if (*value == '"' || *value == '\\')
            fputc('\\', f);
        fputc(*value, f);
    }
    fputc('"', f);
}

static void export_comment(FILE *f, const char *comment)
{
    if (comment != NULL && comment[0] != '\0')
        export_kv(f, "comment", comment);
}

void config_export(FILE *out)
{
    int i;
    char when[64];

    rw_fmt_date_time(when, sizeof(when));
    fprintf(out, "# %s by %s %s\n", when, RW_NAME, RW_VERSION);
    fprintf(out, "# Portable RouterWR configuration\n");
    fprintf(out, "/system identity set name=\"%s\"\n", g_cfg.identity);

    for (i = 0; i < g_cfg.nusers; i++) {
        rw_user *u = &g_cfg.users[i];
        fprintf(out, "/user add name=\"%s\" group=\"%s\"", u->name, u->group);
        if (u->hash[0] != '\0')
            fprintf(out, " password-hash=\"%s$%s\"", u->salt, u->hash);
        if (u->disabled)
            fprintf(out, " disabled=yes");
        fprintf(out, "\n");
    }

    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        if (ifp->type == RW_IF_BRIDGE) {
            fprintf(out, "/interface bridge add name=\"%s\"", ifp->name);
            if (ifp->disabled)
                fprintf(out, " disabled=yes");
            fprintf(out, "\n");
        }
    }
    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        if (ifp->type == RW_IF_VLAN) {
            fprintf(out, "/interface vlan add name=\"%s\" interface=\"%s\" vlan-id=%d",
                    ifp->name, ifp->parent, ifp->vlan_id);
            if (ifp->disabled)
                fprintf(out, " disabled=yes");
            fprintf(out, "\n");
        }
    }
    for (i = 0; i < g_cfg.nbports; i++) {
        rw_bport *p = &g_cfg.bports[i];
        fprintf(out, "/interface bridge port add bridge=\"%s\" interface=\"%s\"",
                p->bridge, p->iface);
        if (p->disabled)
            fprintf(out, " disabled=yes");
        fprintf(out, "\n");
    }
    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        int need = 0;
        if (ifp->type != RW_IF_ETHER)
            continue;
        if (strcmp(ifp->name, ifp->default_name) != 0)
            need = 1;
        if (ifp->disabled)
            need = 1;
        if (ifp->mtu > 0 && ifp->mtu != 1500)
            need = 1;
        if (!need)
            continue;
        fprintf(out, "/interface ethernet set [find default-name=\"%s\"]",
                ifp->default_name);
        if (strcmp(ifp->name, ifp->default_name) != 0)
            fprintf(out, " name=\"%s\"", ifp->name);
        if (ifp->mtu > 0 && ifp->mtu != 1500)
            fprintf(out, " mtu=%d", ifp->mtu);
        if (ifp->disabled)
            fprintf(out, " disabled=yes");
        fprintf(out, "\n");
    }

    for (i = 0; i < g_cfg.naddrs; i++) {
        rw_addr *a = &g_cfg.addrs[i];
        if (a->dynamic)
            continue;
        fprintf(out, "/ip address add address=\"%s\" interface=\"%s\"",
                a->address, a->iface);
        if (a->disabled)
            fprintf(out, " disabled=yes");
        export_comment(out, a->comment);
        fprintf(out, "\n");
    }
    for (i = 0; i < g_cfg.nroutes; i++) {
        rw_route *r = &g_cfg.routes[i];
        if (r->dynamic)
            continue;
        fprintf(out, "/ip route add dst-address=\"%s\"", r->dst);
        if (r->blackhole) {
            fprintf(out, " blackhole=yes");
        } else {
            export_kv(out, "gateway", r->gateway);
            export_kv(out, "interface", r->iface);
        }
        if (r->distance > 0 && r->distance != 1)
            fprintf(out, " distance=%d", r->distance);
        if (!strcmp(r->check_gateway, "ping"))
            fprintf(out, " check-gateway=ping");
        if (r->disabled)
            fprintf(out, " disabled=yes");
        export_comment(out, r->comment);
        fprintf(out, "\n");
    }

    /* IPv6 addresses */
    for (i = 0; i < g_cfg.nipv6_addrs; i++) {
        rw_ipv6_addr *a = &g_cfg.ipv6_addrs[i];
        if (a->dynamic)
            continue;
        fprintf(out, "/ipv6 address add address=\"%s\" interface=\"%s\"",
                a->address, a->iface);
        if (a->disabled)
            fprintf(out, " disabled=yes");
        if (a->slaac)
            fprintf(out, " slaac=yes");
        export_comment(out, a->comment);
        fprintf(out, "\n");
    }
    /* IPv6 routes */
    for (i = 0; i < g_cfg.nipv6_routes; i++) {
        rw_ipv6_route *r = &g_cfg.ipv6_routes[i];
        if (r->dynamic)
            continue;
        fprintf(out, "/ipv6 route add dst-address=\"%s\"", r->dst);
        if (r->gateway[0] != '\0')
            fprintf(out, " gateway=\"%s\"", r->gateway);
        if (r->iface[0] != '\0')
            fprintf(out, " interface=\"%s\"", r->iface);
        if (r->distance > 0 && r->distance != 1)
            fprintf(out, " distance=%d", r->distance);
        if (r->disabled)
            fprintf(out, " disabled=yes");
        export_comment(out, r->comment);
        fprintf(out, "\n");
    }

    for (i = 0; i < g_cfg.naddr_list; i++) {
        rw_addr_list_entry *e = &g_cfg.addr_list[i];
        fprintf(out, "/ip firewall address-list add list=\"%s\" address=\"%s\"",
                e->list, e->address);
        if (e->disabled)
            fprintf(out, " disabled=yes");
        export_comment(out, e->comment);
        fprintf(out, "\n");
    }
    for (i = 0; i < g_cfg.nfilters; i++) {
        rw_filter *r = &g_cfg.filters[i];
        fprintf(out, "/ip firewall filter add chain=\"%s\" action=\"%s\"",
                r->chain, r->action);
        export_kv(out, "src-address", r->src);
        export_kv(out, "dst-address", r->dst);
        export_kv(out, "src-address-list", r->src_list);
        export_kv(out, "dst-address-list", r->dst_list);
        export_kv(out, "protocol", r->proto);
        export_kv(out, "dst-port", r->dst_port);
        export_kv(out, "in-interface", r->in_if);
        export_kv(out, "out-interface", r->out_if);
        export_kv(out, "connection-state", r->conn_state);
        if (r->disabled)
            fprintf(out, " disabled=yes");
        export_comment(out, r->comment);
        fprintf(out, "\n");
    }
    for (i = 0; i < g_cfg.nnats; i++) {
        rw_nat *r = &g_cfg.nats[i];
        fprintf(out, "/ip firewall nat add chain=\"%s\" action=\"%s\"",
                r->chain, r->action);
        export_kv(out, "src-address", r->src);
        export_kv(out, "dst-address", r->dst);
        export_kv(out, "src-address-list", r->src_list);
        export_kv(out, "dst-address-list", r->dst_list);
        export_kv(out, "protocol", r->proto);
        export_kv(out, "dst-port", r->dst_port);
        export_kv(out, "in-interface", r->in_if);
        export_kv(out, "out-interface", r->out_if);
        export_kv(out, "to-addresses", r->to_addr);
        export_kv(out, "to-ports", r->to_port);
        if (r->disabled)
            fprintf(out, " disabled=yes");
        export_comment(out, r->comment);
        fprintf(out, "\n");
    }

    for (i = 0; i < g_cfg.npools; i++) {
        rw_pool *p = &g_cfg.pools[i];
        fprintf(out, "/ip pool add name=\"%s\" ranges=\"%s\"", p->name, p->ranges);
        if (p->disabled)
            fprintf(out, " disabled=yes");
        export_comment(out, p->comment);
        fprintf(out, "\n");
    }
    for (i = 0; i < g_cfg.ndhcp_servers; i++) {
        rw_dhcp_server *s = &g_cfg.dhcp_servers[i];
        fprintf(out, "/ip dhcp-server add interface=\"%s\" pool=\"%s\"",
                s->interface, s->pool);
        export_kv(out, "gateway", s->gateway);
        export_kv(out, "dns-server", s->dns_server);
        fprintf(out, " lease-time=%d", s->lease_time);
        if (s->disabled)
            fprintf(out, " disabled=yes");
        fprintf(out, "\n");
    }
    for (i = 0; i < g_cfg.ndhcp_networks; i++) {
        rw_dhcp_network *n = &g_cfg.dhcp_networks[i];
        fprintf(out, "/ip dhcp-server network add address=\"%s\"", n->address);
        export_kv(out, "gateway", n->gateway);
        export_kv(out, "dns-server", n->dns_server);
        export_kv(out, "domain", n->domain);
        export_kv(out, "ntp-server", n->ntp_server);
        if (n->disabled)
            fprintf(out, " disabled=yes");
        export_comment(out, n->comment);
        fprintf(out, "\n");
    }
    for (i = 0; i < g_cfg.nleases; i++) {
        rw_lease *l = &g_cfg.leases[i];
        char mac[32];
        if (!l->used || (l->expires != 0 && l->expires <= time(NULL)))
            continue;
        rw_format_mac(l->mac, mac, sizeof(mac));
        fprintf(out, "/ip dhcp-server lease add address=\"%u.%u.%u.%u\" mac-address=\"%s\"",
                (l->address >> 24) & 0xff, (l->address >> 16) & 0xff,
                (l->address >> 8) & 0xff, l->address & 0xff, mac);
        export_kv(out, "hostname", l->hostname);
        if (l->expires != 0)
            fprintf(out, " expires=%ld", (long)l->expires);
        fprintf(out, "\n");
    }
    for (i = 0; i < g_cfg.ndhcp_clients; i++) {
        rw_dhcp_client *c = &g_cfg.dhcp_clients[i];
        fprintf(out, "/ip dhcp-client add interface=\"%s\" add-default-route=%s use-peer-dns=%s",
                c->interface, c->add_default_route ? "yes" : "no",
                c->use_peer_dns ? "yes" : "no");
        if (c->disabled)
            fprintf(out, " disabled=yes");
        fprintf(out, "\n");
    }
    {
        char servers[256] = "";
        int j;
        for (j = 0; j < g_cfg.dns.nservers; j++) {
            if (j)
                rw_strlcpy(servers + strlen(servers), ",",
                           sizeof(servers) - strlen(servers));
            rw_strlcpy(servers + strlen(servers), g_cfg.dns.servers[j],
                       sizeof(servers) - strlen(servers));
        }
        fprintf(out, "/ip dns set enabled=%s allow-remote-requests=%s cache-size=%d",
                g_cfg.dns.enabled ? "yes" : "no",
                g_cfg.dns.allow_remote ? "yes" : "no", g_cfg.dns.cache_size);
        export_kv(out, "servers", servers);
        fprintf(out, "\n");
    }
    for (i = 0; i < g_cfg.ndns_static; i++) {
        rw_dns_static *d = &g_cfg.dns_static[i];
        fprintf(out, "/ip dns static add name=\"%s\" address=\"%s\"",
                d->name, d->address);
        if (d->type[0] != '\0' && strcmp(d->type, "A") != 0)
            fprintf(out, " type=%s", d->type);
        if (d->ttl > 0 && d->ttl != 3600)
            fprintf(out, " ttl=%d", d->ttl);
        if (d->disabled)
            fprintf(out, " disabled=yes");
        export_comment(out, d->comment);
        fprintf(out, "\n");
    }
    if (g_cfg.ntp.enabled || g_cfg.ntp.nservers > 0) {
        char servers[256] = "";
        int j;
        for (j = 0; j < g_cfg.ntp.nservers; j++) {
            if (j)
                rw_strlcpy(servers + strlen(servers), ",",
                           sizeof(servers) - strlen(servers));
            rw_strlcpy(servers + strlen(servers), g_cfg.ntp.servers[j],
                       sizeof(servers) - strlen(servers));
        }
        fprintf(out, "/system ntp client set enabled=%s",
                g_cfg.ntp.enabled ? "yes" : "no");
        export_kv(out, "servers", servers);
        fprintf(out, "\n");
    }
}

int config_save(void)
{
    char path[512];
    char tmp[560];
    char dir[512];
    char *slash;
    FILE *f;
    int fd;

    rw_strlcpy(path, board_config_path(), sizeof(path));
    rw_strlcpy(dir, path, sizeof(dir));
    slash = strrchr(dir, '/');
    if (slash != NULL) {
        *slash = '\0';
        if (dir[0] != '\0')
            rw_mkdir_p(dir, 0755);
    }
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    f = fopen(tmp, "w");
    if (f == NULL)
        return -1;
    config_export(f);
    if (fflush(f) != 0) {
        fclose(f);
        unlink(tmp);
        return -1;
    }
    fd = fileno(f);
    fsync(fd);
    fclose(f);
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int config_load(void)
{
    char path[512];
    FILE *f;
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int errors = 0;
    int lineno = 0;

    rw_strlcpy(path, board_config_path(), sizeof(path));
    f = fopen(path, "r");
    if (f == NULL)
        return 0;

    reset_keep_physical();
    cli_replay_begin();
    while ((n = getline(&line, &cap, f)) >= 0) {
        rw_trim(line);
        lineno++;
        if (line[0] == '\0' || line[0] == '#')
            continue;
        if (cli_replay_line(line) != 0) {
            rw_log(1, "config", "line %d rejected: %s", lineno, line);
            errors++;
        }
    }
    cli_replay_end();
    free(line);
    fclose(f);
    if (errors)
        rw_log(1, "config", "%d configuration line(s) rejected", errors);
    return errors ? -1 : 0;
}

void config_bringup(void)
{
    int i;

    net_if_up("lo");
    for (i = 0; i < g_cfg.nifs; i++) {
        rw_iface *ifp = &g_cfg.ifs[i];
        if (ifp->type == RW_IF_LOOPBACK)
            continue;
        if (!net_if_present(ifp->osname))
            continue;
        if (ifp->disabled)
            net_if_down(ifp->osname);
        else
            net_if_up(ifp->osname);
        if (ifp->mtu > 0)
            net_if_set_mtu(ifp->osname, ifp->mtu);
    }
}

/* ------------------------------------------------------------------ */
/* Kernel IPv4 route manager                                           */
/* ------------------------------------------------------------------ */

typedef struct {
    char dst[64];
    char gw[64];
    char oif[64];
    int metric;
    int blackhole;
} rw_route_key;

static rw_route_key g_route_applied[RW_MAX_ROUTE];
static int g_route_applied_n;

static int route_is_ipv4(const char *s)
{
    struct in_addr a;

    return s != NULL && inet_pton(AF_INET, s, &a) == 1;
}

/* Resolve the Linux interface for a route: explicit interface wins, then a
 * gateway named after an interface, then the connected subnet containing the
 * IPv4 gateway. Returns -1 when it cannot be resolved. */
static int route_iface_osname(const rw_route *r, char *out, size_t n)
{
    rw_iface *ifp;
    struct in_addr gwa;
    uint32_t gw;
    int i;

    if (out == NULL || n == 0)
        return -1;
    out[0] = '\0';
    if (r->iface[0]) {
        ifp = config_find_if(r->iface);
        if (ifp == NULL)
            return -1;
        rw_strlcpy(out, ifp->osname, n);
        return 0;
    }
    if (!r->gateway[0])
        return -1;
    if (!route_is_ipv4(r->gateway)) {
        ifp = config_find_if(r->gateway);
        if (ifp == NULL)
            return -1;
        rw_strlcpy(out, ifp->osname, n);
        return 0;
    }
    inet_pton(AF_INET, r->gateway, &gwa);
    gw = ntohl(gwa.s_addr);
    for (i = 0; i < g_cfg.naddrs; i++) {
        rw_addr *a = &g_cfg.addrs[i];
        uint32_t net;
        int prefix;

        if (a->disabled)
            continue;
        if (fw_cidr_parse(a->address, &net, &prefix) != 0)
            continue;
        if ((gw & fw_cidr_mask(prefix)) != net)
            continue;
        ifp = config_find_if(a->iface);
        if (ifp == NULL)
            continue;
        rw_strlcpy(out, ifp->osname, n);
        return 0;
    }
    return -1;
}

static int route_key_equal(const rw_route_key *a, const rw_route_key *b)
{
    return a->metric == b->metric && a->blackhole == b->blackhole &&
           !strcmp(a->dst, b->dst) && !strcmp(a->gw, b->gw) &&
           !strcmp(a->oif, b->oif);
}

int config_apply_routes(void)
{
    struct {
        rw_route_key key;
        int idx;
    } want[RW_MAX_ROUTE];
    int nwant = 0;
    int i, a, w;
    int errors = 0;

    config_lock();
    if (getpid() != 1 && getenv("ROUTERWR_ROUTES") == NULL) {
        config_unlock();
        return 0;
    }
    for (i = 0; i < g_cfg.nroutes; i++)
        g_cfg.routes[i].active = 0;

    for (i = 0; i < g_cfg.nroutes; i++) {
        rw_route *r = &g_cfg.routes[i];
        rw_route_key k;
        char osname[64];
        rw_iface *oifp;

        if (r->disabled)
            continue;
        if (r->dynamic) {
            r->reachable = 1;
        } else if (!strcmp(r->check_gateway, "ping") && !r->reachable) {
            continue;
        }
        memset(&k, 0, sizeof(k));
        rw_strlcpy(k.dst, r->dst, sizeof(k.dst));
        k.metric = r->distance > 0 ? r->distance : 1;
        k.blackhole = r->blackhole ? 1 : 0;
        if (r->blackhole) {
            if (!strcmp(r->check_gateway, "ping"))
                continue;
        } else {
            if (!r->gateway[0])
                continue;
            if (route_is_ipv4(r->gateway)) {
                rw_strlcpy(k.gw, r->gateway, sizeof(k.gw));
            } else if (!r->iface[0]) {
                /* Legacy gateway=<interface> form. */
                rw_iface *gif = config_find_if(r->gateway);
                if (gif == NULL)
                    continue;
            }
            if (route_iface_osname(r, osname, sizeof(osname)) == 0) {
                oifp = config_find_if_os(osname);
                if (oifp != NULL && oifp->disabled)
                    continue;
                if (!net_if_is_up(osname))
                    continue;
                rw_strlcpy(k.oif, osname, sizeof(k.oif));
            } else if (r->iface[0] || !route_is_ipv4(r->gateway)) {
                continue;
            }
            if (!k.gw[0] && !k.oif[0])
                continue;
        }
        if (nwant < RW_MAX_ROUTE) {
            want[nwant].key = k;
            want[nwant].idx = i;
            nwant++;
        }
    }

    /* Remove old routes that are no longer in the desired set. */
    a = 0;
    while (a < g_route_applied_n) {
        int found = 0;
        char err[128];

        for (w = 0; w < nwant; w++) {
            if (route_key_equal(&g_route_applied[a], &want[w].key)) {
                found = 1;
                break;
            }
        }
        if (!found) {
            if (net_route_del(g_route_applied[a].dst, g_route_applied[a].gw,
                              g_route_applied[a].oif, g_route_applied[a].metric,
                              g_route_applied[a].blackhole, err, sizeof(err)) == 0) {
                memmove(&g_route_applied[a], &g_route_applied[a + 1],
                        sizeof(g_route_applied[0]) *
                        (size_t)(g_route_applied_n - a - 1));
                g_route_applied_n--;
                continue;
            }
            rw_log(2, "route", "cannot remove route %s: %s",
                   g_route_applied[a].dst, err);
            errors++;
        }
        a++;
    }

    /* Add/refresh wanted routes with CREATE|REPLACE. The kernel drops routes
     * whose gateway sits in a subnet when that address is removed, so the
     * applied-route cache cannot be trusted to mean "still present": always
     * (re-)issue the request for every wanted route (REPLACE is idempotent). */
    for (w = 0; w < nwant; w++) {
        int found = 0;
        char err[128];

        for (a = 0; a < g_route_applied_n; a++) {
            if (route_key_equal(&g_route_applied[a], &want[w].key)) {
                found = 1;
                break;
            }
        }
        if (net_route_add(want[w].key.dst, want[w].key.gw,
                          want[w].key.oif, want[w].key.metric,
                          want[w].key.blackhole, err, sizeof(err)) == 0) {
            if (!found && g_route_applied_n < RW_MAX_ROUTE)
                g_route_applied[g_route_applied_n++] = want[w].key;
        } else {
            rw_log(2, "route", "cannot add route %s via %s: %s",
                   want[w].key.dst,
                   want[w].key.gw[0] ? want[w].key.gw :
                   (want[w].key.oif[0] ? want[w].key.oif : "blackhole"),
                   err);
            errors++;
        }
    }

    for (w = 0; w < nwant; w++) {
        for (a = 0; a < g_route_applied_n; a++) {
            if (route_key_equal(&g_route_applied[a], &want[w].key)) {
                g_cfg.routes[want[w].idx].active = 1;
                break;
            }
        }
    }
    config_unlock();
    return errors ? -1 : 0;
}

void config_route_health_tick(void)
{
    struct {
        int idx;
        char dst[64];
        char gateway[64];
        char osname[64];
        int can_ping;
    } probes[RW_MAX_ROUTE];
    int nprobes = 0;
    int i, p;
    int multiwan = license_has_feature("multiwan");

    config_lock();
    for (i = 0; i < g_cfg.nroutes; i++) {
        rw_route *r = &g_cfg.routes[i];
        char osname[64];
        int ok_iface = 0;

        if (r->disabled || r->dynamic || r->blackhole)
            continue;
        if (strcmp(r->check_gateway, "ping") != 0)
            continue;
        if (!multiwan) {
            /* Without the multiwan feature (free/basic/locked) check-gateway
             * routes are treated as always reachable: no probing/failover. */
            if (!r->reachable) {
                r->reachable = 1;
                r->probe_fail = 0;
            }
            continue;
        }
        if (!route_is_ipv4(r->gateway))
            continue;
        if (nprobes >= RW_MAX_ROUTE)
            break;
        probes[nprobes].idx = i;
        rw_strlcpy(probes[nprobes].dst, r->dst, sizeof(probes[nprobes].dst));
        rw_strlcpy(probes[nprobes].gateway, r->gateway,
                   sizeof(probes[nprobes].gateway));
        probes[nprobes].osname[0] = '\0';
        if (route_iface_osname(r, osname, sizeof(osname)) == 0) {
            rw_iface *ifp = config_find_if_os(osname);
            if (ifp != NULL && !ifp->disabled && net_if_is_up(osname)) {
                rw_strlcpy(probes[nprobes].osname, osname,
                           sizeof(probes[nprobes].osname));
                ok_iface = 1;
            }
        }
        probes[nprobes].can_ping = ok_iface;
        nprobes++;
    }
    config_unlock();

    for (p = 0; p < nprobes; p++) {
        int reachable = 0;

        if (probes[p].can_ping &&
            net_ping_gateway(probes[p].osname, probes[p].gateway, 600) == 0)
            reachable = 1;

        config_lock();
        i = probes[p].idx;
        if (i >= 0 && i < g_cfg.nroutes) {
            rw_route *r = &g_cfg.routes[i];
            if (!r->disabled && !r->dynamic && !r->blackhole &&
                !strcmp(r->check_gateway, "ping") &&
                !strcmp(r->dst, probes[p].dst) &&
                !strcmp(r->gateway, probes[p].gateway)) {
                if (reachable) {
                    if (!r->reachable) {
                        r->reachable = 1;
                        rw_log(0, "route", "gateway %s reachable%s%s%s",
                               r->gateway, r->comment[0] ? " (" : "",
                               r->comment[0] ? r->comment : "",
                               r->comment[0] ? ")" : "");
                    }
                    r->probe_fail = 0;
                } else {
                    if (r->probe_fail < 1000)
                        r->probe_fail++;
                    if (r->reachable && r->probe_fail >= 2) {
                        r->reachable = 0;
                        rw_log(1, "route", "gateway %s unreachable%s%s%s",
                               r->gateway, r->comment[0] ? " (" : "",
                               r->comment[0] ? r->comment : "",
                               r->comment[0] ? ")" : "");
                    }
                }
            }
        }
        config_unlock();
    }
    config_apply_routes();
}

