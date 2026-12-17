#define _GNU_SOURCE
#include "cli.h"
#include "cli_internal.h"
#include "config.h"
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>

Menu g_menus[M_COUNT] = {
    [M_ROOT] = { M_ROOT, "", -1 },
    [M_INTERFACE] = { M_INTERFACE, "interface", M_ROOT },
    [M_IF_ETHERNET] = { M_IF_ETHERNET, "ethernet", M_INTERFACE },
    [M_IF_BRIDGE] = { M_IF_BRIDGE, "bridge", M_INTERFACE },
    [M_IF_BRIDGE_PORT] = { M_IF_BRIDGE_PORT, "port", M_IF_BRIDGE },
    [M_IF_VLAN] = { M_IF_VLAN, "vlan", M_INTERFACE },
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
    [M_SYSTEM_NTP] = { M_SYSTEM_NTP, "ntp", M_SYSTEM },
    [M_SYSTEM_NTP_CLIENT] = { M_SYSTEM_NTP_CLIENT, "client", M_SYSTEM_NTP },
    [M_SYSTEM_BACKUP] = { M_SYSTEM_BACKUP, "backup", M_SYSTEM },
    [M_SYSTEM_LICENSE] = { M_SYSTEM_LICENSE, "license", M_SYSTEM },
    [M_SYSTEM_PACKAGE] = { M_SYSTEM_PACKAGE, "package", M_SYSTEM },
    [M_SYSTEM_PACKAGE_UPDATE] = { M_SYSTEM_PACKAGE_UPDATE, "update", M_SYSTEM_PACKAGE },
    [M_USER] = { M_USER, "user", M_ROOT },
    [M_LOG] = { M_LOG, "log", M_ROOT },
    [M_IPV6] = { M_IPV6, "ipv6", M_ROOT },
    [M_IPV6_ADDRESS] = { M_IPV6_ADDRESS, "address", M_IPV6 },
    [M_IPV6_ROUTE] = { M_IPV6_ROUTE, "route", M_IPV6 },
    [M_IPV6_NEIGHBOR] = { M_IPV6_NEIGHBOR, "neighbor", M_IPV6 },
};

static int g_quit = 0;
static struct termios g_saved_tio;
static int g_tio_saved = 0;
static char g_history[32][1024];
static int g_hist_count = 0;
static int g_hist_pos = 0;
static Menu *g_current = &g_menus[M_ROOT];
int g_cli_replaying = 0;
static char g_cli_group[16] = "";

static const char *command_names[] = {
    "print", "add", "set", "remove", "move", "enable", "disable", "monitor",
    "export", "import", "ping", "quit", "help", "reboot", "shutdown",
    "reset-configuration", "save", "load", "info", "check-for-updates",
    "install", "revoke", NULL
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

static void build_prompt(const char *user, char *out, size_t n)
{
    char path[256];

    menu_path(g_current, path, sizeof(path));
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
        m->id == M_IF_BRIDGE_PORT) {
        for (i = 0; i < g_cfg.nifs; i++) {
            rw_iface *ifp = &g_cfg.ifs[i];
            if ((!strcmp(key, "name") && !strcmp(ifp->name, val)) ||
                (!strcmp(key, "default-name") && !strcmp(ifp->default_name, val)))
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
           !strcmp(cmd, "info") || !strcmp(cmd, "help") ||
           !strcmp(cmd, "quit");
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
    if (!strcmp(cmd, "revoke"))
        return cmd_license_revoke(m, a);
    if (!strcmp(cmd, "ping"))
        return cmd_ping(m, a);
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

    config_lock();
    rc = dispatch_unlocked(m, cmd, a);
    config_unlock();
    return rc;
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
    for (i = 0; i < 32; i++)
        tok[i] = tokbuf[i];
    nt = tokenize(buf, tok, 32);
    if (nt == 0)
        return 0;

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
    return exec_line_internal(line, 0);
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

static void wr(const char *s)
{
    ssize_t n = write(1, s, strlen(s));
    (void)n;
}

static void redraw(const char *prompt, const char *buf, int cursor)
{
    char seq[64];
    int tail;

    wr("\r");
    wr(prompt);
    wr(buf);
    wr("\033[K");
    tail = (int)strlen(buf) - cursor;
    if (tail > 0) {
        snprintf(seq, sizeof(seq), "\033[%dD", tail);
        wr(seq);
    }
}

static int read_escape(char *buf, int *len, int cap, const char *prompt, int *cursor)
{
    char seq[2];

    if (read(0, &seq[0], 1) != 1)
        return 0;
    if (seq[0] != '[')
        return 0;
    if (read(0, &seq[1], 1) != 1)
        return 0;
    if (seq[1] == 'A') {
        if (g_hist_count > 0) {
            if (g_hist_pos > 0)
                g_hist_pos--;
            rw_strlcpy(buf, g_history[g_hist_pos], cap);
            *len = (int)strlen(buf);
            *cursor = *len;
            redraw(prompt, buf, *cursor);
        }
    } else if (seq[1] == 'B') {
        if (g_hist_count > 0 && g_hist_pos < g_hist_count - 1) {
            g_hist_pos++;
            rw_strlcpy(buf, g_history[g_hist_pos], cap);
        } else if (g_hist_pos >= g_hist_count) {
            buf[0] = '\0';
        }
        *len = (int)strlen(buf);
        *cursor = *len;
        redraw(prompt, buf, *cursor);
    } else if (seq[1] == 'C') {
        if (*cursor < *len) {
            (*cursor)++;
            wr("\033[C");
        }
    } else if (seq[1] == 'D') {
        if (*cursor > 0) {
            (*cursor)--;
            wr("\033[D");
        }
    }
    return 0;
}

static int read_line_raw(const char *prompt, char *buf, int cap)
{
    int len = 0, cursor = 0;

    buf[0] = '\0';
    wr(prompt);
    for (;;) {
        char c;
        ssize_t r = read(0, &c, 1);
        if (r <= 0)
            return -1;
        if (c == '\r' || c == '\n') {
            wr("\r\n");
            buf[len] = '\0';
            if (len > 0) {
                if (g_hist_count < 32) {
                    rw_strlcpy(g_history[g_hist_count], buf, sizeof(g_history[0]));
                    g_hist_count++;
                } else {
                    memmove(g_history[0], g_history[1],
                            sizeof(g_history[0]) * 31);
                    rw_strlcpy(g_history[31], buf, sizeof(g_history[0]));
                }
                g_hist_pos = g_hist_count;
            }
            return len;
        }
        if (c == 0x03) {
            wr("^C\r\n");
            buf[0] = '\0';
            return 0;
        }
        if (c == 0x04) {
            if (len == 0)
                return -1;
            continue;
        }
        if (c == 0x1b) {
            read_escape(buf, &len, cap, prompt, &cursor);
            continue;
        }
        if (c == 0x7f || c == 0x08) {
            if (cursor > 0) {
                memmove(buf + cursor - 1, buf + cursor, (size_t)(len - cursor));
                cursor--;
                len--;
                buf[len] = '\0';
                redraw(prompt, buf, cursor);
            }
            continue;
        }
        if (c < 0x20 || c == 0x7f)
            continue;
        if (len + 1 >= cap)
            continue;
        if (cursor == len) {
            buf[len++] = c;
            buf[len] = '\0';
            cursor++;
            {
                char s[2] = { c, 0 };
                wr(s);
            }
        } else {
            memmove(buf + cursor + 1, buf + cursor, (size_t)(len - cursor));
            buf[cursor] = c;
            len++;
            cursor++;
            buf[len] = '\0';
            redraw(prompt, buf, cursor);
        }
    }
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
        if (user[0] == '\0')
            rw_strlcpy(user, "admin", userlen);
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
    char prompt[256];
    char line[1024];
    rw_user *u;

    term_raw();
    g_quit = 0;
    g_current = &g_menus[M_ROOT];
    config_lock();
    u = config_find_user(user);
    rw_strlcpy(g_cli_group, u ? u->group : "", sizeof(g_cli_group));
    config_unlock();
    for (;;) {
        int n;
        build_prompt(user, prompt, sizeof(prompt));
        n = read_line_raw(prompt, line, sizeof(line));
        if (n < 0)
            break;
        if (n == 0)
            continue;
        if (exec_line_internal(line, 1) != 0) {
            /* The handler already printed the reason. */
        }
        if (g_quit)
            break;
    }
    g_cli_group[0] = '\0';
    term_cooked();
    return 0;
}
