#ifndef RW_CLI_INTERNAL_H
#define RW_CLI_INTERNAL_H

#include "config.h"

#define RW_CLI_ARG_MAX 1024

typedef struct {
    int npos;
    char pos[8][RW_CLI_ARG_MAX];
    int nkv;
    struct {
        char key[64];
        char val[RW_CLI_ARG_MAX];
    } kv[32];
} Args;

enum {
    M_ROOT = 0,
    M_INTERFACE,
    M_IF_ETHERNET,
    M_IF_BRIDGE,
    M_IF_BRIDGE_PORT,
    M_IF_VLAN,
    M_IF_WIREGUARD,
    M_IF_WIREGUARD_PEER,
    M_IP,
    M_IP_ADDRESS,
    M_IP_ROUTE,
    M_IP_POOL,
    M_IP_ARP,
    M_IP_FIREWALL,
    M_IP_FW_FILTER,
    M_IP_FW_NAT,
    M_IP_FW_ADDR_LIST,
    M_IP_DHCP_SERVER,
    M_IP_DHCP_SERVER_LEASE,
    M_IP_DHCP_SERVER_NETWORK,
    M_IP_DHCP_SERVER_OPTION,
    M_IP_DHCP_SERVER_OPTION_SET,
    M_IP_DHCP_RELAY,
    M_IP_DHCP_CLIENT,
    M_IP_DNS,
    M_IP_DNS_CACHE,
    M_IP_DNS_STATIC,
    M_SYSTEM,
    M_SYSTEM_IDENTITY,
    M_SYSTEM_RESOURCE,
    M_SYSTEM_CLOCK,
    M_SYSTEM_ROUTERBOARD,
    M_SYSTEM_LOGGING,
    M_SYSTEM_LOGGING_ACTION,
    M_SYSTEM_NTP,
    M_SYSTEM_NTP_CLIENT,
    M_SYSTEM_NTP_SERVER,
    M_SYSTEM_BACKUP,
    M_SYSTEM_SCHEDULER,
    M_SYSTEM_LICENSE,
    M_SYSTEM_WEB,
    M_SYSTEM_WEB_CERT,
    M_SYSTEM_SSH,
    M_SYSTEM_SSH_KEY,
    M_SYSTEM_PACKAGE,
    M_SYSTEM_PACKAGE_UPDATE,
    M_USER,
    M_LOG,
    M_IPV6,
    M_IPV6_ADDRESS,
    M_IPV6_ROUTE,
    M_IPV6_NEIGHBOR,
    M_IPV6_FIREWALL,
    M_IPV6_FW_FILTER,
    M_IPV6_FW_NAT,
    M_IPV6_ND,
    M_IPV6_DHCP_CLIENT,
    M_IPV6_DHCP_SERVER,
    M_IPV6_DHCP_SERVER_LEASE,
    M_TOOL,
    M_TOOL_NETWATCH,
    M_SNMP,
    M_COUNT
};

typedef struct {
    int id;
    const char *name;
    int parent;
} Menu;

extern Menu g_menus[M_COUNT];
extern int g_cli_replaying;

const char *arg_get(Args *a, const char *key);
int arg_has(Args *a, const char *key);
int parse_item_numbers(Args *a, int *out, int max);
void maybe_save(void);
void cli_fail(const char *fmt, ...);

int cmd_print(Menu *m, Args *a);
int cmd_add(Menu *m, Args *a);
int cmd_set(Menu *m, Args *a);
int cmd_remove(Menu *m, Args *a);
int cmd_move(Menu *m, Args *a);
int cmd_toggle(Menu *m, Args *a, int enable);
int cmd_monitor(Menu *m, Args *a);
int cmd_export(Menu *m, Args *a);
int cmd_import(Menu *m, Args *a);
int cmd_ping(Menu *m, Args *a);
int cmd_tool_action(Menu *m, const char *cmd, Args *a);
int cmd_system_action(Menu *m, const char *cmd, Args *a);
int cmd_update_action(Menu *m, const char *cmd, Args *a);
int cmd_log_action(Menu *m, const char *cmd, Args *a);
void print_resource(void);
void print_license(void);
void print_update(void);
void print_menu_help(Menu *m);

#endif
