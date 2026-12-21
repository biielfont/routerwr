#include "config.h"
#include "board.h"
#include "net.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

rw_config g_cfg;
rw_board g_board;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
void config_lock(void) { pthread_mutex_lock(&mu); }
void config_unlock(void) { pthread_mutex_unlock(&mu); }
int net_if_stat(const char *name, rw_ifstat *st)
{
    if (!strcmp(name, "eth0") || !strcmp(name, "eth1")) {
        memset(st, 0, sizeof(*st));
        st->present = 1;
        st->up = 1;
        rw_strlcpy(st->operstate, "up", sizeof(st->operstate));
        st->mtu = 1500;
        st->speed = 1000;
        rw_strlcpy(st->mac, !strcmp(name, "eth0") ? "aa:bb:cc:dd:ee:01"
                                                  : "aa:bb:cc:dd:ee:02",
                   sizeof(st->mac));
        st->rx_bytes = 12345;
        st->tx_bytes = 67890;
        return 0;
    }
    return -1;
}

#include "../src/snmp.c"

int main(int argc, char **argv)
{
    unsigned char req[2048], resp[4096];
    size_t n = 0, rl = 0, i;
    int rc;

    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg.snmp.enabled = 1;
    g_cfg.snmp.port = 161;
    strcpy(g_cfg.snmp.community, "public");
    strcpy(g_cfg.identity, "RouterWR");
    strcpy(g_cfg.snmp.contact, "ops@example.com");
    strcpy(g_cfg.snmp.location, "lab");
    g_cfg.nifs = 2;
    g_cfg.ifs[0].type = RW_IF_ETHER;
    strcpy(g_cfg.ifs[0].name, "ether1");
    strcpy(g_cfg.ifs[0].osname, "eth0");
    g_cfg.ifs[1].type = RW_IF_ETHER;
    strcpy(g_cfg.ifs[1].name, "ether2");
    strcpy(g_cfg.ifs[1].osname, "eth1");
    g_cfg.ifs[1].disabled = 1;

    if (argc < 2)
        return 2;
    for (i = 0; argv[1][i] && argv[1][i + 1] && n < sizeof(req); i += 2) {
        char b[3] = { argv[1][i], argv[1][i + 1], 0 };
        req[n++] = (unsigned char)strtoul(b, NULL, 16);
    }
    rc = snmp_handle_packet(req, n, resp, sizeof(resp), &rl);
    if (rc != 1) {
        printf("NONE\n");
        return 0;
    }
    for (i = 0; i < rl; i++)
        printf("%02x", resp[i]);
    printf("\n");
    return 0;
}
