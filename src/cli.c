#define _GNU_SOURCE
#include "board.h"
#include "cli.h"
#include "cli_internal.h"
#include "config.h"
#include "license.h"
#include "services.h"
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <termios.h>
#include <unistd.h>

Menu g_menus[M_COUNT] = {
    [M_ROOT] = { M_ROOT, "", -1 },
    [M_INTERFACE] = { M_INTERFACE, "interface", M_ROOT },
    [M_IF_ETHERNET] = { M_IF_ETHERNET, "ethernet", M_INTERFACE },
    [M_IF_BRIDGE] = { M_IF_BRIDGE, "bridge", M_INTERFACE },
    [M_IF_BRIDGE_PORT] = { M_IF_BRIDGE_PORT, "port", M_IF_BRIDGE },
    [M_IF_VLAN] = { M_IF_VLAN, "vlan", M_INTERFACE },
    [M_IF_WIREGUARD] = { M_IF_WIREGUARD, "wireguard", M_INTERFACE },
    [M_IF_WIREGUARD_PEER] = { M_IF_WIREGUARD_PEER, "peers", M_IF_WIREGUARD },
    [M_IP] = { M_IP, "ip", M_ROOT },
    [M_IP_ADDRESS] = { M_IP_ADDRESS, "address", M_IP },
    [M_IP_ROUTE] = { M_IP_ROUTE, "route", M_IP },
    [M_IP_POOL] = { M_IP_POOL, "pool", M_IP },
    [M_IP_ARP] = { M_IP_ARP, "arp", M_IP },
    [M_IP_FIREWALL] = { M_IP_FIREWALL, "firewall", M_IP },
    [M_IP_FW_FILTER] = { M_IP_FW_FILTER, "filter", M_IP_FIREWALL },
    [M_IP_FW_NAT] = { M_IP_FW_NAT, "nat", M_IP_FIREWALL },
    [M_IP_FW_ADDR_LIST] = { M_IP_FW_ADDR_LIST, "address-list", M_IP_FIREWALL },
    [M_IP_DHCP_SERVER] = { M_IP_DHCP_SERVER, "dhcp-server", M_IP },
    [M_IP_DHCP_SERVER_LEASE] = { M_IP_DHCP_SERVER_LEASE, "lease", M_IP_DHCP_SERVER },
    [M_IP_DHCP_SERVER_NETWORK] = { M_IP_DHCP_SERVER_NETWORK, "network", M_IP_DHCP_SERVER },
    [M_IP_DHCP_SERVER_OPTION] = { M_IP_DHCP_SERVER_OPTION, "option", M_IP_DHCP_SERVER },
    [M_IP_DHCP_SERVER_OPTION_SET] = { M_IP_DHCP_SERVER_OPTION_SET, "option sets",
                                      M_IP_DHCP_SERVER },
    [M_IP_DHCP_RELAY] = { M_IP_DHCP_RELAY, "dhcp-relay", M_IP },
    [M_IP_DHCP_CLIENT] = { M_IP_DHCP_CLIENT, "dhcp-client", M_IP },
    [M_IP_DNS] = { M_IP_DNS, "dns", M_IP },
    [M_IP_DNS_CACHE] = { M_IP_DNS_CACHE, "cache", M_IP_DNS },
    [M_IP_DNS_STATIC] = { M_IP_DNS_STATIC, "static", M_IP_DNS },
    [M_SYSTEM] = { M_SYSTEM, "system", M_ROOT },
    [M_SYSTEM_IDENTITY] = { M_SYSTEM_IDENTITY, "identity", M_SYSTEM },
    [M_SYSTEM_RESOURCE] = { M_SYSTEM_RESOURCE, "resource", M_SYSTEM },
    [M_SYSTEM_CLOCK] = { M_SYSTEM_CLOCK, "clock", M_SYSTEM },
    [M_SYSTEM_ROUTERBOARD] = { M_SYSTEM_ROUTERBOARD, "routerboard", M_SYSTEM },
    [M_SYSTEM_LOGGING] = { M_SYSTEM_LOGGING, "logging", M_SYSTEM },
    [M_SYSTEM_LOGGING_ACTION] = { M_SYSTEM_LOGGING_ACTION, "action", M_SYSTEM_LOGGING },
    [M_SYSTEM_NTP] = { M_SYSTEM_NTP, "ntp", M_SYSTEM },
    [M_SYSTEM_NTP_CLIENT] = { M_SYSTEM_NTP_CLIENT, "client", M_SYSTEM_NTP },
    [M_SYSTEM_NTP_SERVER] = { M_SYSTEM_NTP_SERVER, "server", M_SYSTEM_NTP },
    [M_SYSTEM_BACKUP] = { M_SYSTEM_BACKUP, "backup", M_SYSTEM },
    [M_SYSTEM_SCHEDULER] = { M_SYSTEM_SCHEDULER, "scheduler", M_SYSTEM },
    [M_SYSTEM_LICENSE] = { M_SYSTEM_LICENSE, "license", M_SYSTEM },
    [M_SYSTEM_WEB] = { M_SYSTEM_WEB, "web", M_SYSTEM },
    [M_SYSTEM_WEB_CERT] = { M_SYSTEM_WEB_CERT, "certificate", M_SYSTEM_WEB },
    [M_SYSTEM_SSH] = { M_SYSTEM_SSH, "ssh", M_SYSTEM },
    [M_SYSTEM_SSH_KEY] = { M_SYSTEM_SSH_KEY, "key", M_SYSTEM_SSH },
    [M_SYSTEM_PACKAGE] = { M_SYSTEM_PACKAGE, "package", M_SYSTEM },
    [M_SYSTEM_PACKAGE_UPDATE] = { M_SYSTEM_PACKAGE_UPDATE, "update", M_SYSTEM_PACKAGE },
    [M_USER] = { M_USER, "user", M_ROOT },
    [M_LOG] = { M_LOG, "log", M_ROOT },
    [M_IPV6] = { M_IPV6, "ipv6", M_ROOT },
    [M_IPV6_ADDRESS] = { M_IPV6_ADDRESS, "address", M_IPV6 },
    [M_IPV6_ROUTE] = { M_IPV6_ROUTE, "route", M_IPV6 },
    [M_IPV6_NEIGHBOR] = { M_IPV6_NEIGHBOR, "neighbor", M_IPV6 },
    [M_IPV6_FIREWALL] = { M_IPV6_FIREWALL, "firewall", M_IPV6 },
    [M_IPV6_FW_FILTER] = { M_IPV6_FW_FILTER, "filter", M_IPV6_FIREWALL },
    [M_IPV6_FW_NAT] = { M_IPV6_FW_NAT, "nat", M_IPV6_FIREWALL },
    [M_IPV6_ND] = { M_IPV6_ND, "nd", M_IPV6 },
    [M_IPV6_DHCP_CLIENT] = { M_IPV6_DHCP_CLIENT, "dhcp-client", M_IPV6 },
    [M_IPV6_DHCP_SERVER] = { M_IPV6_DHCP_SERVER, "dhcp-server", M_IPV6 },
    [M_IPV6_DHCP_SERVER_LEASE] = { M_IPV6_DHCP_SERVER_LEASE, "lease",
                                   M_IPV6_DHCP_SERVER },
    [M_TOOL] = { M_TOOL, "tool", M_ROOT },
    [M_TOOL_NETWATCH] = { M_TOOL_NETWATCH, "netwatch", M_TOOL },
    [M_SNMP] = { M_SNMP, "snmp", M_ROOT },
};

static int g_quit = 0;
static struct termios g_saved_tio;
static int g_tio_saved = 0;
static Menu *g_current = &g_menus[M_ROOT];
static pthread_mutex_t g_cli_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int g_cli_lock_depth = 0;
int g_cli_replaying = 0;
static char g_cli_group[16] = "";

static void cli_lock(void)
{
    if (g_cli_lock_depth++ == 0)
        pthread_mutex_lock(&g_cli_mu);
}

static void cli_unlock(void)
{
    if (--g_cli_lock_depth == 0)
        pthread_mutex_unlock(&g_cli_mu);
}

static const char *command_names[] = {
    "print", "add", "set", "remove", "move", "enable", "disable", "monitor",
    "export", "import", "ping", "quit", "help", "reboot", "shutdown",
    "reset-configuration", "save", "load", "info", "check-for-updates",
    "install", "traceroute", "dns-lookup", "wol", NULL
};

void cli_replay_begin(void)
{
    g_cli_replaying = 1;
}

void cli_replay_end(void)
{
    g_cli_replaying = 0;
}

void cli_fail(const char *fmt, ...)
{
    char buf[512];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (g_cli_replaying)
        rw_log(1, "config", "%s", buf);
    else {
        printf("failure: %s\n", buf);
        fflush(stdout);
    }
}

void maybe_save(void)
{
    if (g_cli_replaying)
        return;
    if (config_save() != 0)
        rw_log(2, "config", "cannot save configuration: %s", strerror(errno));
}

const char *arg_get(Args *a, const char *key)
{
    int i;
    char lower[64];
    size_t n;

    if (a == NULL || key == NULL)
        return NULL;
    rw_strlcpy(lower, key, sizeof(lower));
    for (n = 0; lower[n]; n++)
        lower[n] = (char)tolower((unsigned char)lower[n]);
    for (i = 0; i < a->nkv; i++) {
        if (!strcmp(a->kv[i].key, lower))
            return a->kv[i].val;
    }
    return NULL;
}

int arg_has(Args *a, const char *key)
{
    return arg_get(a, key) != NULL;
}

int parse_item_numbers(Args *a, int *out, int max)
{
    int n = 0;
    int i;

    for (i = 0; i < a->npos; i++) {
        char tmp[128];
        char *p;
        rw_strlcpy(tmp, a->pos[i], sizeof(tmp));
        p = tmp;
        while (*p) {
            char *comma = strchr(p, ',');
            char *dash;
            int lo, hi;
            if (comma)
                *comma = '\0';
            dash = strchr(p, '-');
            if (dash) {
                *dash = '\0';
                lo = atoi(p);
                hi = atoi(dash + 1);
            } else {
                lo = hi = atoi(p);
            }
            if (lo < 0 || hi < lo || hi > 4096)
                return -1;
            for (; lo <= hi && n < max; lo++)
                out[n++] = lo;
            if (comma == NULL)
                break;
            p = comma + 1;
        }
    }
    return n;
}

static int tokenize(char *s, char *tok[], int max)
{
    int n = 0;
    char *p = s;

    while (*p) {
        char *out;
        int oi = 0;
        int inq = 0;
        int bracket = 0;

        while (*p && isspace((unsigned char)*p))
            p++;
        if (*p == '\0')
            break;
        if (n >= max)
            break;
        out = tok[n];
        while (*p) {
            if (!inq && bracket == 0 && isspace((unsigned char)*p))
                break;
            if (*p == '"') {
                inq = !inq;
                p++;
                continue;
            }
            if (*p == '\\' && p[1] != '\0') {
                if (oi < RW_CLI_ARG_MAX - 1)
                    out[oi++] = p[1];
                p += 2;
                continue;
            }
            if (!inq) {
                if (*p == '[')
                    bracket++;
                else if (*p == ']' && bracket > 0)
                    bracket--;
            }
            if (oi < RW_CLI_ARG_MAX - 1)
                out[oi++] = *p;
            p++;
        }
        out[oi] = '\0';
        if (oi > 0)
            n++;
    }
    return n;
}

static void parse_args(char *tok[], int start, int nt, Args *a)
{
    int i;

    memset(a, 0, sizeof(*a));
    for (i = start; i < nt; i++) {
        char *eq = strchr(tok[i], '=');
        if (eq != NULL && eq != tok[i] && a->nkv < 32) {
            size_t n;
            size_t klen = (size_t)(eq - tok[i]);
            if (klen >= sizeof(a->kv[a->nkv].key))
                klen = sizeof(a->kv[a->nkv].key) - 1;
            memcpy(a->kv[a->nkv].key, tok[i], klen);
            a->kv[a->nkv].key[klen] = '\0';
            for (n = 0; a->kv[a->nkv].key[n]; n++)
                a->kv[a->nkv].key[n] =
                    (char)tolower((unsigned char)a->kv[a->nkv].key[n]);
            rw_strlcpy(a->kv[a->nkv].val, eq + 1,
                       sizeof(a->kv[a->nkv].val));
            a->nkv++;
        } else if (a->npos < 8) {
            rw_strlcpy(a->pos[a->npos], tok[i], sizeof(a->pos[0]));
            a->npos++;
        }
    }
}

static Menu *menu_child(Menu *m, const char *name)
{
    Menu *found = NULL;
    size_t len;
    int i;

    if (m == NULL || name == NULL)
        return NULL;
    for (i = 0; i < M_COUNT; i++) {
        if (g_menus[i].parent != m->id)
            continue;
        if (!strcmp(g_menus[i].name, name))
            return &g_menus[i];
    }
    len = strlen(name);
    if (len == 0)
        return NULL;
    for (i = 0; i < M_COUNT; i++) {
        if (g_menus[i].parent != m->id)
            continue;
        if (strncmp(g_menus[i].name, name, len) == 0) {
            if (found != NULL)
                return NULL;
            found = &g_menus[i];
        }
    }
    return found;
}

static const char *match_command(const char *name, char *resolved, size_t n)
{
    const char *found = NULL;
    size_t len = strlen(name);
    int i;

    for (i = 0; command_names[i] != NULL; i++) {
        if (!strcmp(command_names[i], name)) {
            rw_strlcpy(resolved, command_names[i], n);
            return resolved;
        }
    }
    if (len == 0)
        return NULL;
    for (i = 0; command_names[i] != NULL; i++) {
        if (strncmp(command_names[i], name, len) == 0) {
            if (found != NULL)
                return NULL;
            found = command_names[i];
        }
    }
    if (found != NULL)
        rw_strlcpy(resolved, found, n);
    return found ? resolved : NULL;
}

static void menu_path(Menu *m, char *out, size_t n)
{
    char parent[256];

    out[0] = '\0';
    if (m == NULL || m->id == M_ROOT)
        return;
    if (m->parent >= 0) {
        menu_path(&g_menus[m->parent], parent, sizeof(parent));
        snprintf(out, n, "%s/%s", parent, m->name);
    } else {
        snprintf(out, n, "/%s", m->name);
    }
}

static void build_prompt_menu(const char *user, Menu *cur, char *out, size_t n)
{
    char path[256];

    menu_path(cur, path, sizeof(path));
    if (path[0] == '\0')
        snprintf(out, n, "[%s@%s] > ", user, g_cfg.identity);
    else
        snprintf(out, n, "[%s@%s] %s> ", user, g_cfg.identity, path);
}

void print_menu_help(Menu *m)
{
    char path[256];
    int i;
    int first = 1;

    menu_path(m, path, sizeof(path));
    printf("Menu: %s\n", path[0] ? path : "/");
    printf("Commands: print add set remove move enable disable monitor export import ping quit\n");
    first = 1;
    for (i = 0; i < M_COUNT; i++) {
        if (g_menus[i].parent != m->id)
            continue;
        if (first) {
            printf("Submenus: ");
            first = 0;
        } else {
            printf(", ");
        }
        printf("%s", g_menus[i].name);
    }
    if (!first)
        printf("\n");
}

static int resolve_find(Menu *m, const char *expr)
{
    char key[64] = "";
    char val[128] = "";
    const char *p = expr;
    int i;

    while (*p && isspace((unsigned char)*p))
        p++;
    if (rw_starts(p, "find"))
        p += 4;
    while (*p && isspace((unsigned char)*p))
        p++;
    {
        const char *eq = strchr(p, '=');
        size_t n;
        if (eq == NULL)
            return -1;
        n = (size_t)(eq - p);
        if (n >= sizeof(key))
            n = sizeof(key) - 1;
        memcpy(key, p, n);
        key[n] = '\0';
        while (n > 0 && isspace((unsigned char)key[n - 1]))
            key[--n] = '\0';
        rw_strlcpy(val, eq + 1, sizeof(val));
        rw_trim(val);
    }

    if (m->id == M_INTERFACE || m->id == M_IF_ETHERNET ||
        m->id == M_IF_BRIDGE || m->id == M_IF_VLAN ||
        m->id == M_IF_WIREGUARD || m->id == M_IF_BRIDGE_PORT) {
        for (i = 0; i < g_cfg.nifs; i++) {
            rw_iface *ifp = &g_cfg.ifs[i];
            if ((!strcmp(key, "name") && !strcmp(ifp->name, val)) ||
                (!strcmp(key, "default-name") && !strcmp(ifp->default_name, val)))
                return i;
        }
    } else if (m->id == M_IF_WIREGUARD_PEER) {
        for (i = 0; i < g_cfg.nwg_peers; i++) {
            rw_wg_peer *p = &g_cfg.wg_peers[i];
            if ((!strcmp(key, "interface") && !strcmp(p->interface, val)) ||
                (!strcmp(key, "public-key") && !strcmp(p->public_key, val)) ||
                (!strcmp(key, "endpoint-address") &&
                 !strcmp(p->endpoint_address, val)))
                return i;
        }
    } else if (m->id == M_IP_ADDRESS) {
        for (i = 0; i < g_cfg.naddrs; i++) {
            if ((!strcmp(key, "address") && !strcmp(g_cfg.addrs[i].address, val)) ||
                (!strcmp(key, "interface") && !strcmp(g_cfg.addrs[i].iface, val)))
                return i;
        }
    } else if (m->id == M_IP_ROUTE) {
        for (i = 0; i < g_cfg.nroutes; i++) {
            if (!strcmp(key, "dst-address") && !strcmp(g_cfg.routes[i].dst, val))
                return i;
        }
    } else if (m->id == M_USER) {
        for (i = 0; i < g_cfg.nusers; i++) {
            if (!strcmp(key, "name") && !strcmp(g_cfg.users[i].name, val))
                return i;
        }
    } else if (m->id == M_IP_DHCP_SERVER) {
        for (i = 0; i < g_cfg.ndhcp_servers; i++) {
            if (!strcmp(key, "interface") &&
                !strcmp(g_cfg.dhcp_servers[i].interface, val))
                return i;
        }
    } else if (m->id == M_IP_DHCP_CLIENT) {
        for (i = 0; i < g_cfg.ndhcp_clients; i++) {
            if (!strcmp(key, "interface") &&
                !strcmp(g_cfg.dhcp_clients[i].interface, val))
                return i;
        }
    } else if (m->id == M_IPV6_DHCP_CLIENT) {
        for (i = 0; i < g_cfg.ndhcp6_clients; i++) {
            if (!strcmp(key, "interface") &&
                !strcmp(g_cfg.dhcp6_clients[i].interface, val))
                return i;
        }
    } else if (m->id == M_IPV6_DHCP_SERVER) {
        for (i = 0; i < g_cfg.ndhcp6_servers; i++) {
            if (!strcmp(key, "interface") &&
                !strcmp(g_cfg.dhcp6_servers[i].interface, val))
                return i;
        }
    } else if (m->id == M_IPV6_DHCP_SERVER_LEASE) {
        rw_dhcp6_lease lv[128];
        int n = services_dhcp6_leases(lv, 128);
        for (i = 0; i < n; i++) {
            if (!strcmp(key, "address") && !strcmp(lv[i].address, val))
                return i;
        }
    } else if (m->id == M_IPV6_ND) {
        for (i = 0; i < g_cfg.nipv6_nd; i++) {
            if (!strcmp(key, "interface") &&
                !strcmp(g_cfg.ipv6_nd[i].iface, val))
                return i;
        }
    } else if (m->id == M_IP_POOL) {
        for (i = 0; i < g_cfg.npools; i++) {
            if (!strcmp(key, "name") && !strcmp(g_cfg.pools[i].name, val))
                return i;
        }
    } else if (m->id == M_IP_DNS_STATIC) {
        for (i = 0; i < g_cfg.ndns_static; i++) {
            if (!strcmp(key, "name") && !strcmp(g_cfg.dns_static[i].name, val))
                return i;
        }
    } else if (m->id == M_IP_DHCP_SERVER_NETWORK) {
        for (i = 0; i < g_cfg.ndhcp_networks; i++) {
            if (!strcmp(key, "address") &&
                !strcmp(g_cfg.dhcp_networks[i].address, val))
                return i;
        }
    } else if (m->id == M_IP_DHCP_SERVER_OPTION) {
        for (i = 0; i < g_cfg.ndhcp_options; i++) {
            if (!strcmp(key, "name") && !strcmp(g_cfg.dhcp_options[i].name, val))
                return i;
        }
    } else if (m->id == M_IP_DHCP_SERVER_OPTION_SET) {
        for (i = 0; i < g_cfg.ndhcp_option_sets; i++) {
            if (!strcmp(key, "name") &&
                !strcmp(g_cfg.dhcp_option_sets[i].name, val))
                return i;
        }
    } else if (m->id == M_IP_DHCP_RELAY) {
        for (i = 0; i < g_cfg.ndhcp_relays; i++) {
            if (!strcmp(key, "name") && !strcmp(g_cfg.dhcp_relays[i].name, val))
                return i;
        }
    } else if (m->id == M_TOOL_NETWATCH) {
        for (i = 0; i < g_cfg.nnetwatch; i++) {
            if (!strcmp(key, "host") && !strcmp(g_cfg.netwatch[i].host, val))
                return i;
        }
    } else if (m->id == M_SYSTEM_SSH_KEY) {
        for (i = 0; i < g_cfg.ssh.nkeys; i++) {
            rw_ssh_key *k = &g_cfg.ssh.keys[i];
            if ((!strcmp(key, "user") && !strcmp(k->user, val)) ||
                (!strcmp(key, "key") && !strcmp(k->key, val)) ||
                (!strcmp(key, "comment") && !strcmp(k->comment, val)))
                return i;
        }
    } else if (m->id == M_IP_DHCP_SERVER_LEASE) {
        for (i = 0; i < g_cfg.nleases; i++) {
            char ip[32];
            snprintf(ip, sizeof(ip), "%u.%u.%u.%u",
                     (g_cfg.leases[i].address >> 24) & 0xff,
                     (g_cfg.leases[i].address >> 16) & 0xff,
                     (g_cfg.leases[i].address >> 8) & 0xff,
                     g_cfg.leases[i].address & 0xff);
            if (!strcmp(key, "address") && !strcmp(ip, val))
                return i;
        }
    }
    return -1;
}

static void substitute_brackets(Menu *m, char *tok)
{
    size_t len = strlen(tok);
    char *end;
    int idx;

    if (len < 3 || tok[0] != '[' || tok[len - 1] != ']')
        return;
    tok[len - 1] = '\0';
    end = tok + 1;
    idx = resolve_find(m, end);
    if (idx >= 0)
        snprintf(tok, 256, "%d", idx);
    else
        tok[len - 1] = ']';
}

static int read_only_allows(const char *cmd)
{
    return !strcmp(cmd, "print") || !strcmp(cmd, "monitor") ||
           !strcmp(cmd, "export") || !strcmp(cmd, "ping") ||
           !strcmp(cmd, "traceroute") || !strcmp(cmd, "dns-lookup") ||
           !strcmp(cmd, "wol") || !strcmp(cmd, "info") ||
           !strcmp(cmd, "help") || !strcmp(cmd, "quit");
}

static int dispatch_unlocked(Menu *m, const char *cmd, Args *a)
{
    if (!strcmp(g_cli_group, "read") && !read_only_allows(cmd)) {
        cli_fail("permission denied: read-only user");
        return -1;
    }
    if (!strcmp(cmd, "print"))
        return cmd_print(m, a);
    if (!strcmp(cmd, "add"))
        return cmd_add(m, a);
    if (!strcmp(cmd, "set"))
        return cmd_set(m, a);
    if (!strcmp(cmd, "remove"))
        return cmd_remove(m, a);
    if (!strcmp(cmd, "move"))
        return cmd_move(m, a);
    if (!strcmp(cmd, "enable"))
        return cmd_toggle(m, a, 1);
    if (!strcmp(cmd, "disable"))
        return cmd_toggle(m, a, 0);
    if (!strcmp(cmd, "monitor"))
        return cmd_monitor(m, a);
    if (!strcmp(cmd, "export"))
        return cmd_export(m, a);
    if (!strcmp(cmd, "import"))
        return cmd_import(m, a);
    if (!strcmp(cmd, "ping"))
        return cmd_ping(m, a);
    if (!strcmp(cmd, "traceroute") || !strcmp(cmd, "dns-lookup") ||
        !strcmp(cmd, "wol"))
        return cmd_tool_action(m, cmd, a);
    if (!strcmp(cmd, "reboot") || !strcmp(cmd, "shutdown") ||
        !strcmp(cmd, "reset-configuration") || !strcmp(cmd, "save") ||
        !strcmp(cmd, "load"))
        return cmd_system_action(m, cmd, a);
    if (!strcmp(cmd, "check-for-updates") || !strcmp(cmd, "install"))
        return cmd_update_action(m, cmd, a);
    if (!strcmp(cmd, "info"))
        return cmd_log_action(m, cmd, a);
    if (!strcmp(cmd, "help")) {
        print_menu_help(m);
        return 0;
    }
    if (!strcmp(cmd, "quit")) {
        g_quit = 1;
        return 0;
    }
    cli_fail("bad command name %s", cmd);
    return -1;
}

static int dispatch(Menu *m, const char *cmd, Args *a)
{
    int rc;

    /* Network diagnostics can take seconds (ping/traceroute timeouts, DNS
     * waits). They never modify the configuration, so run them without the
     * global configuration lock: the web UI, other sessions and the state
     * poll keep answering while they run. They take the configuration lock
     * themselves only for the brief lookups they need. */
    if (!strcmp(cmd, "ping") || !strcmp(cmd, "traceroute") ||
        !strcmp(cmd, "dns-lookup") || !strcmp(cmd, "wol"))
        return dispatch_unlocked(m, cmd, a);
    config_lock();
    rc = dispatch_unlocked(m, cmd, a);
    config_unlock();
    return rc;
}

/* A license key can be pasted straight into the terminal (or sent to
 * /api/exec): "RW1.<payload>.<signature>", optionally wrapped in quotes and
 * with stray whitespace. Normalize it (drop whitespace and quotes) and report
 * whether it has the shape of a key. */
static int pasted_license_key(const char *text, char *out, size_t outn)
{
    size_t i, j = 0, dots = 0;

    if (text == NULL || outn == 0)
        return 0;
    for (i = 0; text[i] != '\0'; i++) {
        unsigned char c = (unsigned char)text[i];
        if (isspace(c) || c == '"')
            continue;
        if (j + 1 >= outn)
            return 0;
        out[j++] = (char)c;
    }
    out[j] = '\0';
    if (j < 8 || strncmp(out, "RW1.", 4) != 0)
        return 0;
    for (i = 4; out[i] != '\0'; i++) {
        unsigned char c = (unsigned char)out[i];
        if (c == '.') {
            dots++;
        } else if (!(isalnum(c) || c == '_' || c == '-')) {
            return 0;
        }
    }
    return dots == 1;
}

static int exec_pasted_license(const char *key)
{
    char err[160];
    rw_license lic;

    if (!strcmp(g_cli_group, "read")) {
        cli_fail("permission denied: read-only user");
        return -1;
    }
    if (license_install(key, err, sizeof(err)) != 0) {
        cli_fail("%s", err);
        return -1;
    }
    if (!g_cli_replaying) {
        license_snapshot(&lic);
        printf("imported license: id=%s level=%s features=%s\n",
               lic.id, lic.level, lic.features);
    }
    return 0;
}

/* "option sets" is a two-word menu under /ip dhcp-server. Merge it into a
 * single path token so absolute paths, exports and imports can spell it
 * naturally. */
static int merge_two_word_menus(char **tok, int nt)
{
    int i, j;

    for (i = 0; i + 1 < nt; i++) {
        if (!strcmp(tok[i], "option") && !strcmp(tok[i + 1], "sets")) {
            tok[i] = (char *)"option sets";
            for (j = i + 1; j + 1 < nt; j++)
                tok[j] = tok[j + 1];
            nt--;
        }
    }
    return nt;
}

static int exec_line_internal(const char *line, int interactive)
{
    char buf[2048];
    char *tok[32];
    char tokbuf[32][RW_CLI_ARG_MAX];
    char cmdname[64];
    const char *cmd;
    Menu *m = interactive ? g_current : &g_menus[M_ROOT];
    int nt, ti = 0, i;

    rw_strlcpy(buf, line, sizeof(buf));
    rw_trim(buf);
    if (buf[0] == '\0')
        return 0;
    {
        char key[RW_LICENSE_MAX];
        if (pasted_license_key(buf, key, sizeof(key)))
            return exec_pasted_license(key);
    }
    for (i = 0; i < 32; i++)
        tok[i] = tokbuf[i];
    nt = tokenize(buf, tok, 32);
    if (nt == 0)
        return 0;
    nt = merge_two_word_menus(tok, nt);

    if (!strcmp(tok[0], "/")) {
        m = &g_menus[M_ROOT];
        ti = 1;
    } else if (!strcmp(tok[0], "..")) {
        if (m->parent >= 0)
            m = &g_menus[m->parent];
        ti = 1;
    } else if (tok[0][0] == '/') {
        char *word = tok[0] + 1;
        char *slash = strchr(word, '/');
        Menu *child;
        if (slash != NULL)
            *slash = '\0';
        child = menu_child(&g_menus[M_ROOT], word);
        if (child != NULL) {
            m = child;
            ti = 1;
            if (slash != NULL) {
                char *rest = slash + 1;
                while (rest != NULL && *rest) {
                    char *next = strchr(rest, '/');
                    if (next)
                        *next = '\0';
                    child = menu_child(m, rest);
                    if (child == NULL)
                        break;
                    m = child;
                    rest = next ? next + 1 : NULL;
                }
            }
        } else {
            cmd = match_command(word, cmdname, sizeof(cmdname));
            if (cmd == NULL) {
                cli_fail("bad command name %s", word);
                return -1;
            }
            {
                Args a;
                for (i = 1; i < nt; i++)
                    substitute_brackets(&g_menus[M_ROOT], tok[i]);
                parse_args(tok, 1, nt, &a);
                if (interactive)
                    g_current = m;
                return dispatch(&g_menus[M_ROOT], cmd, &a);
            }
        }
    } else {
        Menu *child = menu_child(m, tok[0]);
        if (child != NULL) {
            m = child;
            ti = 1;
        }
    }

    while (ti < nt) {
        Menu *child = menu_child(m, tok[ti]);
        if (child == NULL)
            break;
        m = child;
        ti++;
    }
    if (interactive)
        g_current = m;
    if (ti >= nt)
        return 0;
    if (!strcmp(tok[ti], "?")) {
        print_menu_help(m);
        return 0;
    }
    cmd = match_command(tok[ti], cmdname, sizeof(cmdname));
    if (cmd == NULL) {
        cli_fail("bad command name %s", tok[ti]);
        return -1;
    }
    {
        Args a;
        for (i = ti + 1; i < nt; i++)
            substitute_brackets(m, tok[i]);
        parse_args(tok, ti + 1, nt, &a);
        return dispatch(m, cmd, &a);
    }
}

int cli_exec_line(const char *line)
{
    int rc;

    cli_lock();
    rc = exec_line_internal(line, 0);
    cli_unlock();
    return rc;
}

/* Runs a command line with stdout sent to /dev/null. Used by the scheduler
 * thread so background events cannot corrupt a web/serial capture. */
int cli_exec_line_quiet(const char *line)
{
    int saved, devnull, rc;

    cli_lock();
    fflush(stdout);
    saved = dup(STDOUT_FILENO);
    devnull = open("/dev/null", O_WRONLY);
    if (saved >= 0 && devnull >= 0)
        (void)dup2(devnull, STDOUT_FILENO);
    rc = exec_line_internal(line, 0);
    fflush(stdout);
    if (saved >= 0)
        (void)dup2(saved, STDOUT_FILENO);
    if (devnull >= 0)
        close(devnull);
    if (saved >= 0)
        close(saved);
    cli_unlock();
    return rc;
}

void cli_io_lock(void)
{
    cli_lock();
}

void cli_io_unlock(void)
{
    cli_unlock();
}

int cli_replay_line(const char *line)
{
    return exec_line_internal(line, 0);
}

/* ------------------------------------------------------------------ */
/* Terminal handling                                                   */
/* ------------------------------------------------------------------ */

static void term_save(void)
{
    if (!g_tio_saved && tcgetattr(0, &g_saved_tio) == 0)
        g_tio_saved = 1;
}

static void term_cooked(void)
{
    if (g_tio_saved)
        tcsetattr(0, TCSANOW, &g_saved_tio);
}

static void term_raw(void)
{
    struct termios tio;

    term_save();
    if (tcgetattr(0, &tio) != 0)
        return;
    cfmakeraw(&tio);
    tio.c_cc[VMIN] = 1;
    tio.c_cc[VTIME] = 0;
    tcsetattr(0, TCSANOW, &tio);
}

static void term_echo(int on)
{
    struct termios tio;

    if (tcgetattr(0, &tio) != 0)
        return;
    if (on)
        tio.c_lflag |= ECHO;
    else
        tio.c_lflag &= ~ECHO;
    tcsetattr(0, TCSANOW, &tio);
}

struct cli_term {
    char user[64];
    char group[16];
    Menu *current;
    char line[1024];
    int len;
    int cursor;
    int prompt_len;
    char history[32][1024];
    int hist_count;
    int hist_pos;
    int esc_state;
    char esc_param[16];
    int esc_plen;
    int last_tab;
    int quit;
    int ansi;
    int capture_stdout;
};

typedef struct {
    char *p;
    size_t len;
    size_t cap;
} tbuf;

static void tb_add(tbuf *b, const char *s, size_t n)
{
    if (n == 0)
        return;
    if (b->len + n + 1 > b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 512;
        char *np;
        while (ncap < b->len + n + 1)
            ncap *= 2;
        np = realloc(b->p, ncap);
        if (np == NULL)
            return;
        b->p = np;
        b->cap = ncap;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static void tb_str(tbuf *b, const char *s)
{
    tb_add(b, s, strlen(s));
}

static void tb_crlf_add(tbuf *b, const char *s, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (s[i] == '\n') {
            if (i == 0 || s[i - 1] != '\r')
                tb_add(b, "\r\n", 2);
            else
                tb_add(b, "\n", 1);
        } else {
            tb_add(b, &s[i], 1);
        }
    }
}

static void tb_emit_output_ansi(tbuf *b, const char *s, size_t n, int ansi)
{
    size_t i = 0;

    if (!ansi) {
        tb_crlf_add(b, s, n);
        return;
    }
    while (i < n) {
        size_t start = i;
        size_t len;
        while (i < n && s[i] != '\n')
            i++;
        len = i - start;
        if (len > 0 && s[start + len - 1] == '\r')
            len--;
        {
            const char *ln = s + start;
            if ((len >= 8 && strncmp(ln, "failure:", 8) == 0) ||
                (len >= 16 && strncmp(ln, "bad command name", 16) == 0) ||
                (len >= 6 && strncmp(ln, "error:", 6) == 0)) {
                tb_str(b, "\033[31m");
                tb_add(b, ln, len);
                tb_str(b, "\033[0m");
            } else if ((len >= 6 && strncmp(ln, "Flags:", 6) == 0) ||
                       (len >= 8 && strncmp(ln, "Columns:", 8) == 0)) {
                tb_str(b, "\033[90m");
                tb_add(b, ln, len);
                tb_str(b, "\033[0m");
            } else if (len >= 2 && ln[0] == '#' && ln[1] == ' ') {
                tb_str(b, "\033[1;34m");
                tb_add(b, ln, len);
                tb_str(b, "\033[0m");
            } else {
                const char *colon = NULL;
                size_t k;
                for (k = 0; k + 1 < len && k < 24; k++) {
                    if (ln[k] == ':' && ln[k + 1] == ' ') {
                        colon = ln + k;
                        break;
                    }
                    if (!(isalnum((unsigned char)ln[k]) || ln[k] == '-' || ln[k] == '_'))
                        break;
                }
                if (colon != NULL && colon > ln) {
                    size_t klen = (size_t)(colon - ln);
                    int pad = 22 - (int)klen;
                    while (pad-- > 0)
                        tb_add(b, " ", 1);
                    tb_str(b, "\033[36m");
                    tb_add(b, ln, klen + 1);
                    tb_str(b, "\033[0m");
                    tb_add(b, colon + 1, len - (klen + 1));
                } else {
                    tb_add(b, ln, len);
                }
            }
        }
        if (i < n && s[i] == '\n') {
            tb_add(b, "\r\n", 2);
            i++;
        }
    }
}

static void term_emit_prompt(tbuf *b, cli_term_t *t)
{
    char prompt[256];

    config_lock();
    build_prompt_menu(t->user, t->current, prompt, sizeof(prompt));
    config_unlock();
    t->prompt_len = (int)strlen(prompt);
    tb_str(b, prompt);
}

static void term_emit_highlighted(tbuf *b, Menu *base, const char *line, int ansi)
{
    Menu *m = base;
    int seen_cmd = 0;
    int first_tok = 1;
    const char *p = line;

    if (!ansi) {
        tb_str(b, line);
        return;
    }
    while (*p) {
        if (isspace((unsigned char)*p)) {
            const char *s = p;
            while (*p && isspace((unsigned char)*p))
                p++;
            tb_add(b, s, (size_t)(p - s));
            continue;
        }
        {
            const char *s = p;
            int inq = 0;
            char tok[256];
            size_t tlen;
            while (*p && (inq || !isspace((unsigned char)*p))) {
                if (*p == '"')
                    inq = !inq;
                p++;
            }
            tlen = (size_t)(p - s);
            if (tlen >= sizeof(tok))
                tlen = sizeof(tok) - 1;
            memcpy(tok, s, tlen);
            tok[tlen] = '\0';

            if (!seen_cmd) {
                char resolved[64];
                if (!strcmp(tok, "/")) {
                    m = &g_menus[M_ROOT];
                    tb_str(b, "\033[35m");
                    tb_add(b, s, (size_t)(p - s));
                    tb_str(b, "\033[0m");
                } else if (!strcmp(tok, "..")) {
                    if (m->parent >= 0)
                        m = &g_menus[m->parent];
                    tb_str(b, "\033[35m");
                    tb_add(b, s, (size_t)(p - s));
                    tb_str(b, "\033[0m");
                } else {
                    const char *word = tok;
                    Menu *tm = m;
                    int rooted = 0;
                    if (first_tok && tok[0] == '/') {
                        rooted = 1;
                        tm = &g_menus[M_ROOT];
                        word = tok + 1;
                    }
                    if (rooted && strchr(word, '/') != NULL) {
                        char copy[256];
                        char *seg, *save = NULL;
                        int ok = 1;
                        rw_strlcpy(copy, word, sizeof(copy));
                        for (seg = strtok_r(copy, "/", &save); seg != NULL;
                             seg = strtok_r(NULL, "/", &save)) {
                            Menu *ch = menu_child(tm, seg);
                            if (ch == NULL) {
                                ok = 0;
                                break;
                            }
                            tm = ch;
                        }
                        if (ok) {
                            m = tm;
                            tb_str(b, "\033[35m");
                            tb_add(b, s, (size_t)(p - s));
                            tb_str(b, "\033[0m");
                        } else {
                            tb_str(b, "\033[31m");
                            tb_add(b, s, (size_t)(p - s));
                            tb_str(b, "\033[0m");
                        }
                    } else if (word[0] != '\0' && menu_child(tm, word) != NULL) {
                        m = menu_child(tm, word);
                        tb_str(b, "\033[35m");
                        tb_add(b, s, (size_t)(p - s));
                        tb_str(b, "\033[0m");
                    } else if (!strcmp(word, "clear") ||
                               match_command(word, resolved, sizeof(resolved)) != NULL) {
                        seen_cmd = 1;
                        tb_str(b, "\033[34m");
                        tb_add(b, s, (size_t)(p - s));
                        tb_str(b, "\033[0m");
                    } else if (strchr(tok, '=') != NULL) {
                        const char *eq = strchr(s, '=');
                        seen_cmd = 1;
                        tb_str(b, "\033[32m");
                        tb_add(b, s, (size_t)(eq - s));
                        tb_str(b, "\033[90m=\033[0m");
                        tb_add(b, eq + 1, (size_t)(p - (eq + 1)));
                    } else if (strncmp(tok, "RW1.", 4) == 0) {
                        tb_str(b, "\033[32m");
                        tb_add(b, s, (size_t)(p - s));
                        tb_str(b, "\033[0m");
                    } else {
                        tb_str(b, "\033[31m");
                        tb_add(b, s, (size_t)(p - s));
                        tb_str(b, "\033[0m");
                    }
                }
                first_tok = 0;
            } else {
                const char *eq = memchr(s, '=', (size_t)(p - s));
                if (eq != NULL) {
                    tb_str(b, "\033[32m");
                    tb_add(b, s, (size_t)(eq - s));
                    tb_str(b, "\033[90m=\033[0m");
                    if (eq + 1 < p && eq[1] == '"') {
                        tb_str(b, "\033[33m");
                        tb_add(b, eq + 1, (size_t)(p - (eq + 1)));
                        tb_str(b, "\033[0m");
                    } else {
                        tb_add(b, eq + 1, (size_t)(p - (eq + 1)));
                    }
                } else if (!strcmp(tok, "detail") || !strcmp(tok, "where")) {
                    tb_str(b, "\033[34m");
                    tb_add(b, s, (size_t)(p - s));
                    tb_str(b, "\033[0m");
                } else if (tok[0] == '"') {
                    tb_str(b, "\033[33m");
                    tb_add(b, s, (size_t)(p - s));
                    tb_str(b, "\033[0m");
                } else {
                    tb_add(b, s, (size_t)(p - s));
                }
            }
        }
    }
}

static void term_redraw_line(tbuf *b, cli_term_t *t)
{
    char seq[32];
    int tail;

    if (t->prompt_len > 0) {
        snprintf(seq, sizeof(seq), "\r\033[%dC", t->prompt_len);
        tb_str(b, seq);
    } else {
        tb_str(b, "\r");
    }
    term_emit_highlighted(b, t->current, t->line, t->ansi);
    tb_str(b, "\033[K");
    tail = t->len - t->cursor;
    if (tail > 0) {
        snprintf(seq, sizeof(seq), "\033[%dD", tail);
        tb_str(b, seq);
    }
}

static void term_redraw(tbuf *b, cli_term_t *t)
{
    char seq[32];
    int tail;

    tb_str(b, "\r");
    term_emit_prompt(b, t);
    term_emit_highlighted(b, t->current, t->line, t->ansi);
    tb_str(b, "\033[K");
    tail = t->len - t->cursor;
    if (tail > 0) {
        snprintf(seq, sizeof(seq), "\033[%dD", tail);
        tb_str(b, seq);
    }
}

typedef struct {
    char text[64];
    const char *desc;
    int kind; /* 0 = menu, 1 = cmd, 2 = param, 3 = value */
} term_cand;

static const char *term_menu_desc(int id)
{
    switch (id) {
    case M_INTERFACE: return "Interface configuration";
    case M_IF_ETHERNET: return "Ethernet interfaces";
    case M_IF_BRIDGE: return "Bridge interfaces";
    case M_IF_BRIDGE_PORT: return "Bridge ports";
    case M_IF_VLAN: return "VLAN interfaces";
    case M_IF_WIREGUARD: return "WireGuard interfaces";
    case M_IF_WIREGUARD_PEER: return "WireGuard peers";
    case M_IP: return "IP configuration";
    case M_IP_ADDRESS: return "IP addresses";
    case M_IP_ROUTE: return "Routing table";
    case M_IP_POOL: return "IP address pools";
    case M_IP_ARP: return "ARP table";
    case M_IP_FIREWALL: return "Firewall and NAT";
    case M_IP_FW_FILTER: return "Packet filter rules";
    case M_IP_FW_NAT: return "Network Address Translation";
    case M_IP_FW_ADDR_LIST: return "Firewall address lists";
    case M_IP_DHCP_SERVER: return "DHCP server";
    case M_IP_DHCP_SERVER_LEASE: return "DHCP server leases";
    case M_IP_DHCP_SERVER_NETWORK: return "DHCP server networks";
    case M_IP_DHCP_SERVER_OPTION: return "DHCP server options";
    case M_IP_DHCP_SERVER_OPTION_SET: return "DHCP server option sets";
    case M_IP_DHCP_RELAY: return "DHCP relay";
    case M_IP_DHCP_CLIENT: return "DHCP client";
    case M_IP_DNS: return "DNS client and server";
    case M_IP_DNS_CACHE: return "DNS cache";
    case M_IP_DNS_STATIC: return "Static DNS entries";
    case M_SYSTEM: return "System settings";
    case M_SYSTEM_IDENTITY: return "System identity";
    case M_SYSTEM_RESOURCE: return "System resources";
    case M_SYSTEM_CLOCK: return "System clock";
    case M_SYSTEM_ROUTERBOARD: return "Board information";
    case M_SYSTEM_LOGGING: return "Logging configuration";
    case M_SYSTEM_LOGGING_ACTION: return "Logging actions";
    case M_SYSTEM_NTP: return "NTP configuration";
    case M_SYSTEM_NTP_CLIENT: return "NTP client";
    case M_SYSTEM_NTP_SERVER: return "NTP server";
    case M_SYSTEM_BACKUP: return "Configuration backup and restore";
    case M_SYSTEM_SCHEDULER: return "Scheduled tasks";
    case M_SYSTEM_LICENSE: return "Software license";
    case M_SYSTEM_WEB: return "Management web server (HTTP/HTTPS)";
    case M_SYSTEM_WEB_CERT: return "HTTPS certificate";
    case M_SYSTEM_SSH: return "SSH server";
    case M_SYSTEM_SSH_KEY: return "Authorized SSH public keys";
    case M_SYSTEM_PACKAGE: return "Software packages";
    case M_SYSTEM_PACKAGE_UPDATE: return "System software updates";
    case M_USER: return "Router users";
    case M_LOG: return "System log";
    case M_IPV6: return "IPv6 configuration";
    case M_IPV6_FIREWALL: return "IPv6 firewall";
    case M_IPV6_FW_FILTER: return "IPv6 packet filter rules";
    case M_IPV6_FW_NAT: return "IPv6 network address translation (NAT66)";
    case M_IPV6_ND: return "IPv6 Neighbor Discovery (Router Advertisement / SLAAC)";
    case M_IPV6_DHCP_CLIENT: return "DHCPv6 client (address and prefix delegation)";
    case M_IPV6_DHCP_SERVER: return "DHCPv6 server (stateful addresses and stateless DNS)";
    case M_IPV6_DHCP_SERVER_LEASE: return "DHCPv6 server leases";
    case M_TOOL: return "Network diagnostic tools";
    case M_TOOL_NETWATCH: return "Host monitoring (netwatch)";
    case M_SNMP: return "SNMP agent";
    default: return "Submenu";
    }
}

static const char *term_cmd_desc(const char *cmd)
{
    if (!strcmp(cmd, "print")) return "Print values of item properties";
    if (!strcmp(cmd, "add")) return "Create a new item";
    if (!strcmp(cmd, "set")) return "Change item properties";
    if (!strcmp(cmd, "remove")) return "Remove item";
    if (!strcmp(cmd, "move")) return "Change item order";
    if (!strcmp(cmd, "enable")) return "Enable items";
    if (!strcmp(cmd, "disable")) return "Disable items";
    if (!strcmp(cmd, "monitor")) return "Monitor interface traffic";
    if (!strcmp(cmd, "export")) return "Print or save an export script";
    if (!strcmp(cmd, "import")) return "Run commands from a file";
    if (!strcmp(cmd, "ping")) return "Send ICMP Echo requests";
    if (!strcmp(cmd, "traceroute")) return "Trace the network path to a host";
    if (!strcmp(cmd, "dns-lookup")) return "Resolve a DNS name";
    if (!strcmp(cmd, "wol")) return "Send a Wake-on-LAN magic packet";
    if (!strcmp(cmd, "save")) return "Save a configuration backup";
    if (!strcmp(cmd, "load")) return "Restore a configuration backup";
    if (!strcmp(cmd, "check-for-updates")) return "Check for newer RouterWR releases";
    if (!strcmp(cmd, "install")) return "Download and stage update";
    if (!strcmp(cmd, "clear")) return "Clear terminal screen";
    if (!strcmp(cmd, "quit")) return "Close console session";
    return "Command";
}

static void term_add_cand(term_cand *cands, int *nc, int max_cands,
                          const char *text, const char *desc, int kind)
{
    int i;
    if (*nc >= max_cands)
        return;
    for (i = 0; i < *nc; i++) {
        if (!strcmp(cands[i].text, text))
            return;
    }
    rw_strlcpy(cands[*nc].text, text, sizeof(cands[*nc].text));
    cands[*nc].desc = desc;
    cands[*nc].kind = kind;
    (*nc)++;
}

static int term_param_used(char **toks, int nt, const char *param)
{
    int i;
    size_t plen = strlen(param);

    for (i = 0; i < nt; i++) {
        if (strncmp(toks[i], param, plen) == 0)
            return 1;
    }
    return 0;
}

static void term_collect_values(Menu *m, const char *key, const char *val_pfx,
                                term_cand *cands, int *nc, int max_cands)
{
    const char *vals[12];
    int nvals = 0, i;
    char full[64];

    if (!strcmp(key, "interface") || !strcmp(key, "in-interface") ||
        !strcmp(key, "out-interface")) {
        config_lock();
        for (i = 0; i < g_cfg.nifs && *nc < max_cands; i++) {
            if (g_cfg.ifs[i].name[0] == '\0')
                continue;
            if (strncmp(g_cfg.ifs[i].name, val_pfx, strlen(val_pfx)) == 0) {
                snprintf(full, sizeof(full), "%s=%s", key, g_cfg.ifs[i].name);
                term_add_cand(cands, nc, max_cands, full, "Interface", 3);
            }
        }
        config_unlock();
        return;
    }
    if (!strcmp(key, "disabled") || !strcmp(key, "enabled") ||
        !strcmp(key, "blackhole") || !strcmp(key, "allow-remote-requests") ||
        !strcmp(key, "use-peer-dns") || !strcmp(key, "add-default-route") ||
        !strcmp(key, "https-enabled") || !strcmp(key, "redirect-http") ||
        !strcmp(key, "password-auth") || !strcmp(key, "public-key-auth")) {
        vals[nvals++] = "yes";
        vals[nvals++] = "no";
    } else if (!strcmp(key, "chain")) {
        if (m->id == M_IP_FW_NAT) {
            vals[nvals++] = "srcnat";
            vals[nvals++] = "dstnat";
        } else {
            vals[nvals++] = "input";
            vals[nvals++] = "forward";
            vals[nvals++] = "output";
        }
    } else if (!strcmp(key, "action")) {
        if (m->id == M_SYSTEM_LOGGING) {
            config_lock();
            for (i = 0; i < g_cfg.nlog_actions && *nc < max_cands; i++) {
                if (strncmp(g_cfg.log_actions[i].name, val_pfx, strlen(val_pfx)) == 0) {
                    snprintf(full, sizeof(full), "%s=%s", key, g_cfg.log_actions[i].name);
                    term_add_cand(cands, nc, max_cands, full, "Logging action", 3);
                }
            }
            config_unlock();
            return;
        }
        if (m->id == M_IP_FW_NAT) {
            vals[nvals++] = "masquerade";
            vals[nvals++] = "src-nat";
            vals[nvals++] = "dst-nat";
        } else {
            vals[nvals++] = "accept";
            vals[nvals++] = "drop";
            vals[nvals++] = "reject";
        }
    } else if (!strcmp(key, "target")) {
        vals[nvals++] = "memory";
        vals[nvals++] = "disk";
        vals[nvals++] = "remote";
    } else if (!strcmp(key, "syslog-facility")) {
        vals[nvals++] = "local0";
        vals[nvals++] = "local1";
        vals[nvals++] = "local7";
        vals[nvals++] = "user";
    } else if (!strcmp(key, "protocol")) {
        vals[nvals++] = "tcp";
        vals[nvals++] = "udp";
        vals[nvals++] = "icmp";
    } else if (!strcmp(key, "check-gateway")) {
        vals[nvals++] = "ping";
        vals[nvals++] = "none";
    } else if (!strcmp(key, "connection-state")) {
        vals[nvals++] = "new";
        vals[nvals++] = "established";
        vals[nvals++] = "related";
        vals[nvals++] = "invalid";
        vals[nvals++] = "untracked";
    } else if (!strcmp(key, "group")) {
        vals[nvals++] = "full";
        vals[nvals++] = "write";
        vals[nvals++] = "read";
    } else if (!strcmp(key, "type") && m->id == M_SYSTEM_SSH_KEY) {
        vals[nvals++] = "ssh-ed25519";
        vals[nvals++] = "ecdsa-sha2-nistp256";
        vals[nvals++] = "ssh-rsa";
    } else if (!strcmp(key, "type") && m->id == M_IP_DNS_STATIC) {
        vals[nvals++] = "A";
        vals[nvals++] = "AAAA";
        vals[nvals++] = "CNAME";
        vals[nvals++] = "NS";
        vals[nvals++] = "MX";
        vals[nvals++] = "TXT";
        vals[nvals++] = "PTR";
        vals[nvals++] = "SRV";
    }
    for (i = 0; i < nvals; i++) {
        if (strncmp(vals[i], val_pfx, strlen(val_pfx)) == 0) {
            snprintf(full, sizeof(full), "%s=%s", key, vals[i]);
            term_add_cand(cands, nc, max_cands, full, "Value", 3);
        }
    }
}

static void term_collect_params(Menu *m, const char *cmd, char **toks, int nt,
                                const char *pfx, term_cand *cands, int *nc,
                                int max_cands)
{
    const char *eq = strchr(pfx, '=');
    const char *params[20];
    int np = 0, i;

    if (eq != NULL) {
        char key[48];
        size_t klen = (size_t)(eq - pfx);
        if (klen >= sizeof(key))
            klen = sizeof(key) - 1;
        memcpy(key, pfx, klen);
        key[klen] = '\0';
        term_collect_values(m, key, eq + 1, cands, nc, max_cands);
        return;
    }

    if (!strcmp(cmd, "print")) {
        params[np++] = "detail";
        params[np++] = "where";
    } else if (!strcmp(cmd, "ping")) {
        params[np++] = "address=";
        params[np++] = "count=";
        params[np++] = "interval=";
    } else if (!strcmp(cmd, "traceroute")) {
        params[np++] = "address=";
        params[np++] = "hop-limit=";
        params[np++] = "count=";
        params[np++] = "timeout=";
    } else if (!strcmp(cmd, "dns-lookup")) {
        params[np++] = "name=";
        params[np++] = "type=";
        params[np++] = "server=";
    } else if (!strcmp(cmd, "wol")) {
        params[np++] = "mac=";
        params[np++] = "interface=";
        params[np++] = "address=";
    } else if (!strcmp(cmd, "import") && m->id == M_SYSTEM_LICENSE) {
        params[np++] = "key=";
        params[np++] = "file=";
    } else if (!strcmp(cmd, "import") || !strcmp(cmd, "export")) {
        params[np++] = "file=";
    } else if (!strcmp(cmd, "add") || !strcmp(cmd, "set")) {
        switch (m->id) {
        case M_IP_ADDRESS:
            params[np++] = "address="; params[np++] = "interface=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IP_ROUTE:
            params[np++] = "dst-address="; params[np++] = "gateway=";
            params[np++] = "interface="; params[np++] = "distance=";
            params[np++] = "check-gateway="; params[np++] = "blackhole=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IP_FW_FILTER:
            params[np++] = "chain="; params[np++] = "action=";
            params[np++] = "protocol="; params[np++] = "src-address=";
            params[np++] = "dst-address="; params[np++] = "src-port=";
            params[np++] = "dst-port="; params[np++] = "in-interface=";
            params[np++] = "out-interface="; params[np++] = "connection-state=";
            params[np++] = "src-address-list="; params[np++] = "dst-address-list=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IP_FW_NAT:
            params[np++] = "chain="; params[np++] = "action=";
            params[np++] = "protocol="; params[np++] = "src-address=";
            params[np++] = "dst-address="; params[np++] = "dst-port=";
            params[np++] = "in-interface="; params[np++] = "out-interface=";
            params[np++] = "to-addresses="; params[np++] = "to-ports=";
            params[np++] = "src-address-list="; params[np++] = "dst-address-list=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IPV6_ADDRESS:
            params[np++] = "address="; params[np++] = "interface=";
            params[np++] = "slaac="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_IPV6_ROUTE:
            params[np++] = "dst-address="; params[np++] = "gateway=";
            params[np++] = "interface="; params[np++] = "distance=";
            params[np++] = "check-gateway="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_IPV6_FW_FILTER:
            params[np++] = "chain="; params[np++] = "action=";
            params[np++] = "protocol="; params[np++] = "src-address=";
            params[np++] = "dst-address="; params[np++] = "dst-port=";
            params[np++] = "in-interface="; params[np++] = "out-interface=";
            params[np++] = "connection-state="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_IPV6_FW_NAT:
            params[np++] = "chain="; params[np++] = "action=";
            params[np++] = "protocol="; params[np++] = "src-address=";
            params[np++] = "dst-address="; params[np++] = "dst-port=";
            params[np++] = "in-interface="; params[np++] = "out-interface=";
            params[np++] = "to-addresses="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_IPV6_ND:
            params[np++] = "interface="; params[np++] = "prefix=";
            params[np++] = "ra-interval="; params[np++] = "ra-lifetime=";
            params[np++] = "hop-limit="; params[np++] = "mtu=";
            params[np++] = "managed-address-configuration=";
            params[np++] = "other-configuration="; params[np++] = "reachable-time=";
            params[np++] = "retransmit-time="; params[np++] = "prefix-valid-lifetime=";
            params[np++] = "prefix-preferred-lifetime="; params[np++] = "autonomous=";
            params[np++] = "on-link="; params[np++] = "ra-preference=";
            params[np++] = "dns-server="; params[np++] = "dns-domain=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IPV6_DHCP_CLIENT:
            params[np++] = "interface="; params[np++] = "request=";
            params[np++] = "prefix-interface="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_IPV6_DHCP_SERVER:
            params[np++] = "interface="; params[np++] = "prefix=";
            params[np++] = "range="; params[np++] = "dns-server=";
            params[np++] = "lease-time="; params[np++] = "preferred-lifetime=";
            params[np++] = "rapid-commit="; params[np++] = "stateless=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IP_FW_ADDR_LIST:
            params[np++] = "list="; params[np++] = "address=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IP_POOL:
            params[np++] = "name="; params[np++] = "ranges=";
            params[np++] = "comment=";
            break;
        case M_IP_DHCP_SERVER:
            params[np++] = "name="; params[np++] = "interface=";
            params[np++] = "address-pool="; params[np++] = "lease-time=";
            params[np++] = "gateway="; params[np++] = "dns-server=";
            params[np++] = "dhcp-option-set="; params[np++] = "disabled=";
            break;
        case M_IP_DHCP_SERVER_NETWORK:
            params[np++] = "address="; params[np++] = "gateway=";
            params[np++] = "dns-server="; params[np++] = "domain=";
            params[np++] = "ntp-server="; params[np++] = "dhcp-option-set=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IP_DHCP_SERVER_OPTION:
            params[np++] = "name="; params[np++] = "code=";
            params[np++] = "value="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_IP_DHCP_SERVER_OPTION_SET:
            params[np++] = "name="; params[np++] = "options=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IP_DHCP_RELAY:
            params[np++] = "name="; params[np++] = "interface=";
            params[np++] = "dhcp-server="; params[np++] = "local-address=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IP_DHCP_SERVER_LEASE:
            params[np++] = "address="; params[np++] = "mac-address=";
            params[np++] = "hostname="; params[np++] = "expires=";
            params[np++] = "comment=";
            break;
        case M_IP_DHCP_CLIENT:
            params[np++] = "interface="; params[np++] = "use-peer-dns=";
            params[np++] = "add-default-route="; params[np++] = "disabled=";
            break;
        case M_IP_DNS:
            params[np++] = "servers="; params[np++] = "allow-remote-requests=";
            break;
        case M_IP_DNS_STATIC:
            params[np++] = "name="; params[np++] = "type=";
            params[np++] = "address="; params[np++] = "ttl=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IF_BRIDGE:
            params[np++] = "name="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_IF_BRIDGE_PORT:
            params[np++] = "bridge="; params[np++] = "interface=";
            params[np++] = "disabled=";
            break;
        case M_IF_VLAN:
            params[np++] = "name="; params[np++] = "interface=";
            params[np++] = "vlan-id="; params[np++] = "disabled=";
            break;
        case M_IF_WIREGUARD:
            params[np++] = "name="; params[np++] = "listen-port=";
            params[np++] = "private-key="; params[np++] = "mtu=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_IF_WIREGUARD_PEER:
            params[np++] = "interface="; params[np++] = "public-key=";
            params[np++] = "preshared-key="; params[np++] = "allowed-address=";
            params[np++] = "endpoint-address="; params[np++] = "endpoint-port=";
            params[np++] = "persistent-keepalive="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_IF_ETHERNET:
        case M_INTERFACE:
            params[np++] = "mtu="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_SYSTEM_IDENTITY:
            params[np++] = "name=";
            break;
        case M_SYSTEM_NTP_CLIENT:
            params[np++] = "enabled="; params[np++] = "servers=";
            break;
        case M_SYSTEM_NTP_SERVER:
            params[np++] = "enabled=";
            break;
        case M_SYSTEM_LOGGING:
            params[np++] = "topics="; params[np++] = "action=";
            params[np++] = "prefix="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_SYSTEM_LOGGING_ACTION:
            params[np++] = "name="; params[np++] = "target=";
            params[np++] = "remote-address="; params[np++] = "syslog-facility=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_SYSTEM_SCHEDULER:
            params[np++] = "name="; params[np++] = "interval=";
            params[np++] = "on-event="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_SYSTEM_BACKUP:
            params[np++] = "name=";
            break;
        case M_TOOL_NETWATCH:
            params[np++] = "host="; params[np++] = "interval=";
            params[np++] = "up-script="; params[np++] = "down-script=";
            params[np++] = "comment="; params[np++] = "disabled=";
            break;
        case M_SNMP:
            params[np++] = "enabled="; params[np++] = "port=";
            params[np++] = "community="; params[np++] = "contact=";
            params[np++] = "location=";
            break;
        case M_SYSTEM_WEB:
            params[np++] = "https-enabled="; params[np++] = "https-port=";
            params[np++] = "redirect-http="; params[np++] = "session-timeout=";
            break;
        case M_SYSTEM_SSH:
            params[np++] = "enabled="; params[np++] = "port=";
            params[np++] = "password-auth="; params[np++] = "public-key-auth=";
            break;
        case M_SYSTEM_SSH_KEY:
            params[np++] = "user="; params[np++] = "type=";
            params[np++] = "key="; params[np++] = "comment=";
            params[np++] = "disabled=";
            break;
        case M_USER:
            params[np++] = "name="; params[np++] = "password=";
            params[np++] = "group="; params[np++] = "disabled=";
            break;
        default:
            break;
        }
    }
    for (i = 0; i < np; i++) {
        if (term_param_used(toks, nt, params[i]))
            continue;
        if (strncmp(params[i], pfx, strlen(pfx)) == 0) {
            int k = (params[i][strlen(params[i]) - 1] == '=') ? 2 : 1;
            term_add_cand(cands, nc, max_cands, params[i],
                          k == 2 ? "Property" : "Modifier", k);
        }
    }
}

static int term_collect_candidates(cli_term_t *t, char *prefix_out, size_t prefix_cap,
                                   term_cand *cands, int max_cands)
{
    char copy[1024];
    char *toks[32];
    int nt = 0;
    int trailing_space = 0;
    Menu *m = t->current;
    int i, nc = 0;
    int seen_cmd = 0;
    char cmd_resolved[64] = "";
    const char *pfx = "";
    char lead[128] = "";

    rw_strlcpy(copy, t->line, sizeof(copy));
    if (t->len > 0 && isspace((unsigned char)t->line[t->len - 1]))
        trailing_space = 1;
    {
        char *p = copy;
        while (*p && nt < 32) {
            while (*p && isspace((unsigned char)*p))
                p++;
            if (!*p)
                break;
            toks[nt++] = p;
            while (*p && !isspace((unsigned char)*p))
                p++;
            if (*p)
                *p++ = '\0';
        }
        nt = merge_two_word_menus(toks, nt);
    }
    if (!trailing_space && nt > 0) {
        pfx = toks[nt - 1];
        nt--;
    }
    for (i = 0; i < nt; i++) {
        char resolved[64];
        if (!strcmp(toks[i], "/")) {
            m = &g_menus[M_ROOT];
        } else if (!strcmp(toks[i], "..")) {
            if (m->parent >= 0)
                m = &g_menus[m->parent];
        } else if (i == 0 && toks[i][0] == '/') {
            char tmp[256];
            char *seg, *save = NULL;
            Menu *tm = &g_menus[M_ROOT];
            int ok = 1;
            rw_strlcpy(tmp, toks[i] + 1, sizeof(tmp));
            for (seg = strtok_r(tmp, "/", &save); seg != NULL;
                 seg = strtok_r(NULL, "/", &save)) {
                Menu *ch = menu_child(tm, seg);
                if (ch != NULL) {
                    tm = ch;
                } else if (match_command(seg, resolved, sizeof(resolved)) != NULL) {
                    seen_cmd = 1;
                    rw_strlcpy(cmd_resolved, resolved, sizeof(cmd_resolved));
                    break;
                } else {
                    ok = 0;
                    break;
                }
            }
            if (ok)
                m = tm;
        } else if (!seen_cmd) {
            Menu *ch = menu_child(m, toks[i]);
            if (ch != NULL) {
                m = ch;
            } else if (match_command(toks[i], resolved, sizeof(resolved)) != NULL) {
                seen_cmd = 1;
                rw_strlcpy(cmd_resolved, resolved, sizeof(cmd_resolved));
            }
        }
    }
    rw_strlcpy(prefix_out, pfx, prefix_cap);
    if (seen_cmd) {
        term_collect_params(m, cmd_resolved, toks, nt, pfx, cands, &nc, max_cands);
        return nc;
    }
    if (nt == 0 && pfx[0] == '/') {
        const char *last_slash = strrchr(pfx, '/');
        if (last_slash == pfx) {
            m = &g_menus[M_ROOT];
            rw_strlcpy(lead, "/", sizeof(lead));
            pfx++;
        } else if (last_slash != NULL) {
            char pathbuf[128];
            size_t plen = (size_t)(last_slash - pfx);
            char *seg, *save = NULL;
            Menu *tm = &g_menus[M_ROOT];
            if (plen >= sizeof(pathbuf))
                plen = sizeof(pathbuf) - 1;
            memcpy(pathbuf, pfx, plen);
            pathbuf[plen] = '\0';
            for (seg = strtok_r(pathbuf + 1, "/", &save); seg != NULL;
                 seg = strtok_r(NULL, "/", &save)) {
                Menu *ch = menu_child(tm, seg);
                if (ch == NULL)
                    return 0;
                tm = ch;
            }
            m = tm;
            snprintf(lead, sizeof(lead), "%.*s/", (int)plen, pfx);
            pfx = last_slash + 1;
        }
    }
    for (i = 0; i < M_COUNT && nc < max_cands; i++) {
        if (g_menus[i].parent != m->id)
            continue;
        if (strncmp(g_menus[i].name, pfx, strlen(pfx)) == 0) {
            char full[64];
            snprintf(full, sizeof(full), "%s%s", lead, g_menus[i].name);
            term_add_cand(cands, &nc, max_cands, full, term_menu_desc(g_menus[i].id), 0);
        }
    }
    for (i = 0; command_names[i] != NULL && nc < max_cands; i++) {
        if (strncmp(command_names[i], pfx, strlen(pfx)) == 0) {
            char full[64];
            snprintf(full, sizeof(full), "%s%s", lead, command_names[i]);
            term_add_cand(cands, &nc, max_cands, full, term_cmd_desc(command_names[i]), 1);
        }
    }
    if (lead[0] == '\0' && strncmp("clear", pfx, strlen(pfx)) == 0)
        term_add_cand(cands, &nc, max_cands, "clear", term_cmd_desc("clear"), 1);
    if (lead[0] == '\0' && m->parent >= 0 && strncmp("..", pfx, strlen(pfx)) == 0)
        term_add_cand(cands, &nc, max_cands, "..", "Go up one menu level", 0);
    return nc;
}

static const char *term_cand_color(int kind)
{
    if (kind == 0) return "\033[35m";
    if (kind == 1) return "\033[34m";
    if (kind == 2) return "\033[32m";
    return "\033[30m";
}

static void term_emit_cands(tbuf *b, cli_term_t *t, const term_cand *cands, int nc, int detailed)
{
    int i;

    tb_str(b, "\r\n");
    if (nc == 0) {
        if (detailed)
            tb_str(b, "  no help available for this position\r\n");
        return;
    }
    if (detailed) {
        for (i = 0; i < nc; i++) {
            int pad = 20 - (int)strlen(cands[i].text);
            if (pad < 2)
                pad = 2;
            tb_str(b, "  ");
            if (t->ansi)
                tb_str(b, term_cand_color(cands[i].kind));
            tb_str(b, cands[i].text);
            if (t->ansi)
                tb_str(b, "\033[0m");
            while (pad-- > 0)
                tb_add(b, " ", 1);
            if (t->ansi)
                tb_str(b, "\033[90m-- ");
            else
                tb_str(b, "-- ");
            tb_str(b, cands[i].desc ? cands[i].desc : "");
            if (t->ansi)
                tb_str(b, "\033[0m");
            tb_str(b, "\r\n");
        }
        return;
    }
    for (i = 0; i < nc; i++) {
        int pad = 20 - (int)strlen(cands[i].text);
        if (pad < 2)
            pad = 2;
        if (t->ansi)
            tb_str(b, term_cand_color(cands[i].kind));
        tb_str(b, cands[i].text);
        if (t->ansi)
            tb_str(b, "\033[0m");
        if ((i + 1) % 4 == 0 || i + 1 == nc) {
            tb_str(b, "\r\n");
        } else {
            while (pad-- > 0)
                tb_add(b, " ", 1);
        }
    }
}

static void wr_all(const char *s, size_t n)
{
    while (n > 0) {
        ssize_t w = write(STDOUT_FILENO, s, n);
        if (w <= 0)
            break;
        s += w;
        n -= (size_t)w;
    }
}

static void term_exec_line(tbuf *b, cli_term_t *t, const char *line)
{
    int capfd = -1, saved = -1;

    if (!strcmp(line, "clear")) {
        tb_str(b, "\033[2J\033[H");
        return;
    }
    cli_lock();
    g_current = t->current;
    g_quit = 0;
    rw_strlcpy(g_cli_group, t->group, sizeof(g_cli_group));
    if (t->capture_stdout) {
        capfd = (int)syscall(SYS_memfd_create, "rw-term", 0);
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
    }
    (void)exec_line_internal(line, 1);
    if (capfd >= 0) {
        off_t sz;
        fflush(stdout);
        if (saved >= 0) {
            dup2(saved, STDOUT_FILENO);
            close(saved);
        }
        sz = lseek(capfd, 0, SEEK_END);
        if (sz > 0) {
            char *tmp;
            if (sz > 32768)
                sz = 32768;
            lseek(capfd, 0, SEEK_SET);
            tmp = malloc((size_t)sz);
            if (tmp != NULL) {
                ssize_t r = read(capfd, tmp, (size_t)sz);
                if (r > 0)
                    tb_emit_output_ansi(b, tmp, (size_t)r, t->ansi);
                free(tmp);
            }
        }
        close(capfd);
    } else {
        fflush(stdout);
    }
    t->current = g_current;
    if (g_quit)
        t->quit = 1;
    g_cli_group[0] = '\0';
    cli_unlock();
}

static void term_handle_csi(tbuf *b, cli_term_t *t, char final)
{
    if (final == 'A') {
        if (t->hist_count > 0) {
            if (t->hist_pos > 0)
                t->hist_pos--;
            rw_strlcpy(t->line, t->history[t->hist_pos], sizeof(t->line));
            t->len = (int)strlen(t->line);
            t->cursor = t->len;
            term_redraw_line(b, t);
        }
    } else if (final == 'B') {
        if (t->hist_count > 0 && t->hist_pos < t->hist_count - 1) {
            t->hist_pos++;
            rw_strlcpy(t->line, t->history[t->hist_pos], sizeof(t->line));
        } else {
            t->hist_pos = t->hist_count;
            t->line[0] = '\0';
        }
        t->len = (int)strlen(t->line);
        t->cursor = t->len;
        term_redraw_line(b, t);
    } else if (final == 'C') {
        if (t->cursor < t->len) {
            t->cursor++;
            tb_str(b, "\033[C");
        }
    } else if (final == 'D') {
        if (t->cursor > 0) {
            t->cursor--;
            tb_str(b, "\033[D");
        }
    } else if (final == 'H') {
        if (t->cursor > 0) {
            t->cursor = 0;
            term_redraw_line(b, t);
        }
    } else if (final == 'F') {
        if (t->cursor < t->len) {
            t->cursor = t->len;
            term_redraw_line(b, t);
        }
    } else if (final == '~' && !strcmp(t->esc_param, "3")) {
        if (t->cursor < t->len) {
            memmove(t->line + t->cursor, t->line + t->cursor + 1,
                    (size_t)(t->len - t->cursor));
            t->len--;
            t->line[t->len] = '\0';
            term_redraw_line(b, t);
        }
    }
}

cli_term_t *cli_term_create(const char *user, int ansi, int capture_stdout)
{
    cli_term_t *t = calloc(1, sizeof(*t));
    rw_user *u;

    if (t == NULL)
        return NULL;
    rw_strlcpy(t->user, user && user[0] ? user : "admin", sizeof(t->user));
    config_lock();
    u = config_find_user(t->user);
    rw_strlcpy(t->group, u ? u->group : "", sizeof(t->group));
    config_unlock();
    t->current = &g_menus[M_ROOT];
    t->ansi = ansi ? 1 : 0;
    t->capture_stdout = capture_stdout ? 1 : 0;
    return t;
}

void cli_term_destroy(cli_term_t *t)
{
    free(t);
}

int cli_term_is_closed(const cli_term_t *t)
{
    return t == NULL || t->quit;
}

int cli_term_open(cli_term_t *t, char **out, size_t *out_len)
{
    tbuf b = { 0 };
    char left[96];
    char line[256];
    const char *url = "https://github.com/biielfont/routerwr";
    int pad;
    rw_license lic;

    if (t == NULL)
        return -1;
    tb_str(&b,
           "\r\n"
           "  RRRRRR                      TTTTTTTT                  WWW      WWW  RRRRRR  \r\n"
           "  RRR  RRR                    TTTTTTTT                  WWW      WWW  RRR  RRR\r\n"
           "  RRRRRR    OOOOOO   UUU  UUU   TTT    EEEEEE  RRRRRR   WWW  WW  WWW  RRRRRR  \r\n"
           "  RRR RRR  OOO  OOO  UUU  UUU   TTT    EEE     RRR  RRR WWW WWWW WWW  RRR RRR \r\n"
           "  RRR  RRR OOO  OOO  UUU  UUU   TTT    EEEEE   RRR      WWWWWWWWWWWW  RRR  RRR\r\n"
           "  RRR  RRR  OOOOOO    UUUUUU    TTT    EEEEEE  RRR       WWW    WWW   RRR  RRR\r\n"
           "\r\n");
    snprintf(left, sizeof(left), "  RouterWR %s (%s)", RW_VERSION, g_board.model);
    pad = 78 - (int)strlen(left) - (int)strlen(url);
    if (pad < 2)
        pad = 2;
    snprintf(line, sizeof(line), "%s%*s%s\r\n\r\n", left, pad, "", url);
    tb_str(&b, line);
    tb_str(&b, "Press F1 or ? for help\r\n\r\n");

    license_snapshot(&lic);
    if (!strcmp(lic.access, "trial")) {
        int64_t rem = license_trial_remaining();
        int hrs = (int)(rem / 3600);
        int mins = (int)((rem % 3600) / 60);
        if (t->ansi)
            tb_str(&b, "\033[31m");
        tb_str(&b, "RouterWR has no software key.\r\n");
        if (t->ansi)
            tb_str(&b, "\033[0m");
        snprintf(line, sizeof(line),
                 "You have %dh%02dm to configure the router and install a license key,\r\n"
                 "otherwise the router will lock after the 24h trial expires.\r\n"
                 "Paste your license key (RW1...) right here to install it, or use WebFig.\r\n\r\n",
                 hrs, mins);
        tb_str(&b, line);
    } else if (!strcmp(lic.access, "locked")) {
        if (t->ansi)
            tb_str(&b, "\033[31m");
        tb_str(&b, "RouterWR trial period has expired (router is locked).\r\n");
        if (t->ansi)
            tb_str(&b, "\033[0m");
        tb_str(&b, "Paste your license key (RW1...) right here to install it, or use WebFig.\r\n\r\n");
    }

    term_emit_prompt(&b, t);
    *out = b.p ? b.p : strdup("");
    *out_len = b.len;
    return 0;
}

int cli_term_feed(cli_term_t *t, const char *in, size_t in_len,
                  char **out, size_t *out_len, int *did_exec)
{
    tbuf b = { 0 };
    size_t i;

    if (did_exec)
        *did_exec = 0;
    if (t == NULL)
        return -1;
    /* Pasting a license key into an empty prompt installs it immediately, no
     * command and no Enter needed. The serial console feeds one byte at a time
     * and falls back to the per-line check in exec_line_internal(). */
    if (in_len >= 8 && t->len == 0 && t->esc_state == 0) {
        char key[RW_LICENSE_MAX];
        if (pasted_license_key(in, key, sizeof(key))) {
            rw_strlcpy(t->line, key, sizeof(t->line));
            t->len = (int)strlen(t->line);
            t->cursor = t->len;
            term_redraw_line(&b, t);
            tb_str(&b, "\r\n");
            t->len = 0;
            t->cursor = 0;
            t->line[0] = '\0';
            term_exec_line(&b, t, key);
            if (did_exec)
                *did_exec = 1;
            if (!t->quit)
                term_emit_prompt(&b, t);
            *out = b.p ? b.p : strdup("");
            *out_len = b.len;
            return 0;
        }
    }
    for (i = 0; i < in_len && !t->quit; i++) {
        unsigned char c = (unsigned char)in[i];
        if (t->esc_state == 1) {
            if (c == '[') {
                t->esc_state = 2;
                t->esc_plen = 0;
                t->esc_param[0] = '\0';
            } else {
                t->esc_state = 0;
            }
            continue;
        }
        if (t->esc_state == 2) {
            if ((c >= '0' && c <= '9') || c == ';') {
                if (t->esc_plen + 1 < (int)sizeof(t->esc_param)) {
                    t->esc_param[t->esc_plen++] = (char)c;
                    t->esc_param[t->esc_plen] = '\0';
                }
                continue;
            }
            t->esc_state = 0;
            t->last_tab = 0;
            term_handle_csi(&b, t, (char)c);
            continue;
        }
        if (c == 0x1b) {
            t->esc_state = 1;
            continue;
        }
        if (c == '\r' || c == '\n') {
            char cmdcopy[1024];
            t->last_tab = 0;
            tb_str(&b, "\r\n");
            t->line[t->len] = '\0';
            rw_strlcpy(cmdcopy, t->line, sizeof(cmdcopy));
            if (t->len > 0) {
                char hkey[RW_LICENSE_MAX];
                /* Keep license keys out of the command history. */
                if (!pasted_license_key(cmdcopy, hkey, sizeof(hkey))) {
                    if (t->hist_count < 32) {
                        rw_strlcpy(t->history[t->hist_count], t->line, sizeof(t->history[0]));
                        t->hist_count++;
                    } else {
                        memmove(t->history[0], t->history[1], sizeof(t->history[0]) * 31);
                        rw_strlcpy(t->history[31], t->line, sizeof(t->history[0]));
                    }
                    t->hist_pos = t->hist_count;
                }
            }
            t->len = 0;
            t->cursor = 0;
            t->line[0] = '\0';
            if (cmdcopy[0] != '\0') {
                if (!t->capture_stdout && b.len > 0) {
                    wr_all(b.p, b.len);
                    b.len = 0;
                    b.p[0] = '\0';
                }
                term_exec_line(&b, t, cmdcopy);
                if (did_exec)
                    *did_exec = 1;
            }
            if (!t->quit)
                term_emit_prompt(&b, t);
            continue;
        }
        if (c == 0x03) {
            t->last_tab = 0;
            if (t->ansi)
                tb_str(&b, "\033[31m^C\033[0m\r\n");
            else
                tb_str(&b, "^C\r\n");
            t->len = 0;
            t->cursor = 0;
            t->line[0] = '\0';
            term_emit_prompt(&b, t);
            continue;
        }
        if (c == 0x0c) {
            t->last_tab = 0;
            tb_str(&b, "\033[2J\033[H");
            term_redraw(&b, t);
            continue;
        }
        if (c == 0x04) {
            if (t->len == 0) {
                t->quit = 1;
                tb_str(&b, "\r\n");
            }
            continue;
        }
        if (c == '\t') {
            char pfx[64];
            term_cand cands[64];
            int nc = term_collect_candidates(t, pfx, sizeof(pfx), cands, 64);
            if (nc == 1) {
                const char *rest = cands[0].text + strlen(pfx);
                size_t rlen = strlen(rest);
                int add_space = (cands[0].text[0] == '\0' ||
                                 cands[0].text[strlen(cands[0].text) - 1] != '=');
                if (t->len + (int)rlen + 2 < (int)sizeof(t->line)) {
                    memcpy(t->line + t->len, rest, rlen);
                    t->len += (int)rlen;
                    if (add_space)
                        t->line[t->len++] = ' ';
                    t->line[t->len] = '\0';
                    t->cursor = t->len;
                    t->last_tab = 0;
                    term_redraw_line(&b, t);
                }
            } else if (nc > 1) {
                char lcp[64];
                int k;
                rw_strlcpy(lcp, cands[0].text, sizeof(lcp));
                for (k = 1; k < nc; k++) {
                    size_t j = 0;
                    while (lcp[j] && cands[k].text[j] == lcp[j])
                        j++;
                    lcp[j] = '\0';
                }
                if (strlen(lcp) > strlen(pfx)) {
                    const char *rest = lcp + strlen(pfx);
                    size_t rlen = strlen(rest);
                    if (t->len + (int)rlen + 1 < (int)sizeof(t->line)) {
                        memcpy(t->line + t->len, rest, rlen);
                        t->len += (int)rlen;
                        t->line[t->len] = '\0';
                        t->cursor = t->len;
                        t->last_tab = 0;
                        term_redraw_line(&b, t);
                    }
                } else {
                    term_emit_cands(&b, t, cands, nc, 0);
                    term_redraw(&b, t);
                    t->last_tab = 0;
                }
            }
            continue;
        }
        if (c == '?') {
            int qcnt = 0, k;
            for (k = 0; k < t->len; k++) {
                if (t->line[k] == '"')
                    qcnt++;
            }
            if (qcnt % 2 == 0) {
                char pfx[64];
                term_cand cands[64];
                int nc = term_collect_candidates(t, pfx, sizeof(pfx), cands, 64);
                t->last_tab = 0;
                term_emit_cands(&b, t, cands, nc, 1);
                term_redraw(&b, t);
                continue;
            }
        }
        if (c == 0x7f || c == 0x08) {
            t->last_tab = 0;
            if (t->cursor > 0) {
                memmove(t->line + t->cursor - 1, t->line + t->cursor,
                        (size_t)(t->len - t->cursor));
                t->cursor--;
                t->len--;
                t->line[t->len] = '\0';
                term_redraw_line(&b, t);
            }
            continue;
        }
        if (c < 0x20 || c >= 0x7f)
            continue;
        t->last_tab = 0;
        if (t->len + 1 >= (int)sizeof(t->line))
            continue;
        if (t->cursor == t->len) {
            t->line[t->len++] = (char)c;
            t->line[t->len] = '\0';
            t->cursor++;
        } else {
            memmove(t->line + t->cursor + 1, t->line + t->cursor,
                    (size_t)(t->len - t->cursor));
            t->line[t->cursor] = (char)c;
            t->len++;
            t->cursor++;
            t->line[t->len] = '\0';
        }
        term_redraw_line(&b, t);
    }
    *out = b.p ? b.p : strdup("");
    *out_len = b.len;
    return 0;
}

int cli_login(char *user, unsigned int userlen)
{
    char pass[128];

    term_cooked();
    for (;;) {
        user[0] = '\0';
        printf("%s Login: ", RW_NAME);
        fflush(stdout);
        if (fgets(user, (int)userlen, stdin) == NULL)
            return 0;
        user[strcspn(user, "\r\n")] = '\0';
        if (user[0] == '\0') {
            /* An empty login is never treated as "admin"; ask again. */
            printf("Login failed, incorrect username or password\n");
            continue;
        }
        printf("Password: ");
        fflush(stdout);
        term_echo(0);
        if (fgets(pass, sizeof(pass), stdin) == NULL) {
            term_echo(1);
            printf("\n");
            return 0;
        }
        term_echo(1);
        pass[strcspn(pass, "\r\n")] = '\0';
        printf("\n");
        if (config_check_password(user, pass)) {
            rw_log(0, "system", "user %s logged in", user);
            return 1;
        }
        printf("Login failed, incorrect username or password\n");
    }
}

int cli_run(const char *user)
{
    cli_term_t *t;
    char *out = NULL;
    size_t out_len = 0;

    t = cli_term_create(user, 1, 0);
    if (t == NULL)
        return -1;
    term_raw();
    if (cli_term_open(t, &out, &out_len) == 0 && out != NULL) {
        wr_all(out, out_len);
        free(out);
    }
    while (!cli_term_is_closed(t)) {
        char c;
        ssize_t r = read(STDIN_FILENO, &c, 1);
        if (r <= 0)
            break;
        out = NULL;
        out_len = 0;
        if (cli_term_feed(t, &c, 1, &out, &out_len, NULL) == 0 && out != NULL) {
            wr_all(out, out_len);
            free(out);
        }
    }
    cli_term_destroy(t);
    term_cooked();
    return 0;
}
