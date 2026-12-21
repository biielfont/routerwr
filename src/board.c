#define _GNU_SOURCE
#include "board.h"
#include "util.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>

rw_board g_board;

const char *rw_root(void)
{
#ifdef RW_LICENSE_TEST_KEY
    const char *r = getenv("ROUTERWR_ROOT");

    return r ? r : "";
#else
    return "";
#endif
}

void rw_path(const char *rel, char *out, size_t n)
{
    const char *root = rw_root();

    if (rel == NULL)
        rel = "";
    if (root[0] == '\0') {
        /* No sandbox root: resolved paths must be absolute, never relative to
         * the current directory (the config, log and trial files live at
         * /etc and /var/log regardless of where the binary was started). */
        if (rel[0] == '/')
            rw_strlcpy(out, rel, n);
        else
            snprintf(out, n, "/%s", rel);
    } else if (rel[0] == '/')
        snprintf(out, n, "%s%s", root, rel);
    else
        snprintf(out, n, "%s/%s", root, rel);
}

const char *board_if_osname(const char *logical)
{
    int i;

    for (i = 0; i < g_board.port_count; i++) {
        if (!strcmp(g_board.ports[i].logical, logical))
            return g_board.ports[i].osname;
    }
    return NULL;
}

const char *board_if_default_name(int index)
{
    if (index < 0 || index >= g_board.port_count)
        return NULL;
    return g_board.ports[index].logical;
}

int board_if_index_by_osname(const char *osname)
{
    int i;

    for (i = 0; i < g_board.port_count; i++) {
        if (!strcmp(g_board.ports[i].osname, osname))
            return i;
    }
    return -1;
}

static void board_add_port(const char *logical, const char *osname)
{
    int i;

    if (g_board.port_count >= RW_BOARD_MAX_PORTS)
        return;
    for (i = 0; i < g_board.port_count; i++) {
        if (!strcmp(g_board.ports[i].logical, logical))
            return;
    }
    rw_strlcpy(g_board.ports[g_board.port_count].logical, logical,
               sizeof(g_board.ports[0].logical));
    rw_strlcpy(g_board.ports[g_board.port_count].osname, osname,
               sizeof(g_board.ports[0].osname));
    g_board.port_count++;
}

static int iface_is_physical(const char *name)
{
    char path[512];
    struct stat st;

    if (!strcmp(name, "lo"))
        return 0;
    if (rw_starts(name, "br") || rw_starts(name, "vlan") ||
        rw_starts(name, "tap") || rw_starts(name, "tun") ||
        rw_starts(name, "docker") || rw_starts(name, "veth") ||
        rw_starts(name, "virbr") || rw_starts(name, "wlan") ||
        rw_starts(name, "sit") || rw_starts(name, "gre"))
        return 0;
    snprintf(path, sizeof(path), "/sys/class/net/%s/device", name);
    if (stat(path, &st) == 0)
        return 1;
    snprintf(path, sizeof(path), "/sys/class/net/%s/type", name);
    {
        char buf[16];
        if (rw_read_file(path, buf, sizeof(buf)) > 0 && atoi(buf) == 1)
            return 1;
    }
    return 0;
}

static void board_scan_generic(void)
{
    DIR *d;
    struct dirent *de;
    char names[RW_BOARD_MAX_PORTS][16];
    int n = 0;
    int i, j;

    d = opendir("/sys/class/net");
    if (d == NULL)
        return;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        if (!iface_is_physical(de->d_name))
            continue;
        if (n >= RW_BOARD_MAX_PORTS)
            break;
        rw_strlcpy(names[n], de->d_name, sizeof(names[n]));
        n++;
    }
    closedir(d);

    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            if (strcmp(names[i], names[j]) > 0) {
                char tmp[16];
                rw_strlcpy(tmp, names[i], sizeof(tmp));
                rw_strlcpy(names[i], names[j], sizeof(names[i]));
                rw_strlcpy(names[j], tmp, sizeof(names[j]));
            }
        }
    }
    for (i = 0; i < n; i++) {
        char logical[16];
        snprintf(logical, sizeof(logical), "ether%d", i + 1);
        board_add_port(logical, names[i]);
    }
}

static void board_read_serial(char *out, size_t n)
{
    char buf[64];
    int got, i;

    got = rw_read_file("/proc/device-tree/serial-number", buf, sizeof(buf));
    if (got <= 0)
        got = rw_read_file("/sys/firmware/devicetree/base/serial-number", buf,
                           sizeof(buf));
    if (got <= 0)
        return;
    for (i = 0; i < got && buf[i] != '\0'; i++)
        ;
    while (i > 0 && isspace((unsigned char)buf[i - 1]))
        i--;
    if (i <= 0)
        return;
    if ((size_t)i >= n)
        i = (int)n - 1;
    memcpy(out, buf, (size_t)i);
    out[i] = '\0';
}

void board_detect(void)
{
    char model[256] = "";
    char compat[512] = "";
    struct utsname u;

    memset(&g_board, 0, sizeof(g_board));
    rw_strlcpy(g_board.serial, "unknown", sizeof(g_board.serial));
    rw_strlcpy(g_board.storage, "/etc/routerwr", sizeof(g_board.storage));
    rw_strlcpy(g_board.model, "Generic Linux", sizeof(g_board.model));
    rw_strlcpy(g_board.name, "generic", sizeof(g_board.name));
    rw_strlcpy(g_board.id, "generic", sizeof(g_board.id));

    rw_read_file("/proc/device-tree/model", model, sizeof(model));
    if (model[0] == '\0')
        rw_read_file("/sys/firmware/devicetree/base/model", model, sizeof(model));
    rw_read_file("/proc/device-tree/compatible", compat, sizeof(compat));
    board_read_serial(g_board.serial, sizeof(g_board.serial));

    if (uname(&u) == 0) {
        rw_strlcpy(g_board.arch, u.machine, sizeof(g_board.arch));
    } else {
        rw_strlcpy(g_board.arch, "unknown", sizeof(g_board.arch));
    }

    if (strstr(model, "ED500") || strstr(model, "Genexis") ||
        strstr(compat, "ed500") || strstr(compat, "xrx500") ||
        strstr(compat, "grx500")) {
        rw_strlcpy(g_board.id, "ed500", sizeof(g_board.id));
        rw_strlcpy(g_board.name, "ed500", sizeof(g_board.name));
        rw_strlcpy(g_board.model, "Genexis Pure ED500 (GRX350)", sizeof(g_board.model));
        rw_strlcpy(g_board.storage, "/flash/rw/routerwr", sizeof(g_board.storage));
        board_add_port("ether1", "lan1");
        board_add_port("ether2", "lan2");
        board_add_port("ether3", "lan3");
        board_add_port("ether4", "lan4");
    } else if (strstr(model, "Malta") || strstr(compat, "mti,malta")) {
        rw_strlcpy(g_board.id, "malta", sizeof(g_board.id));
        rw_strlcpy(g_board.name, "qemu-malta", sizeof(g_board.name));
        rw_strlcpy(g_board.model, "MIPS Malta (QEMU)", sizeof(g_board.model));
        rw_strlcpy(g_board.storage, "/etc/routerwr", sizeof(g_board.storage));
        board_add_port("ether1", "eth0");
        board_add_port("ether2", "eth1");
        if (rw_file_exists("/sys/class/net/eth2"))
            board_add_port("ether3", "eth2");
    } else {
        if (model[0] != '\0')
            rw_strlcpy(g_board.model, model, sizeof(g_board.model));
        board_scan_generic();
    }

    if (g_board.port_count == 0) {
        /* QEMU Malta without a DT model, or a minimal kernel. */
        if (rw_file_exists("/sys/class/net/eth0")) {
            rw_strlcpy(g_board.id, "malta", sizeof(g_board.id));
            rw_strlcpy(g_board.name, "qemu-malta", sizeof(g_board.name));
            rw_strlcpy(g_board.model, "MIPS Malta (QEMU)", sizeof(g_board.model));
            board_add_port("ether1", "eth0");
            if (rw_file_exists("/sys/class/net/eth1"))
                board_add_port("ether2", "eth1");
            if (rw_file_exists("/sys/class/net/eth2"))
                board_add_port("ether3", "eth2");
        }
    }
}

const char *board_config_path(void)
{
    static char path[512];

    if (!strcmp(g_board.id, "ed500") && rw_file_exists("/flash/rw")) {
        rw_strlcpy(path, "/flash/rw/routerwr/routerwr.conf", sizeof(path));
        return path;
    }
    rw_path("etc/routerwr.conf", path, sizeof(path));
    return path;
}
