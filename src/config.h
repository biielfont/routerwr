#ifndef RW_CONFIG_H
#define RW_CONFIG_H

#include "util.h"

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define RW_MAX_IF 64
#define RW_MAX_BPORT 64
#define RW_MAX_ADDR 128
#define RW_MAX_ROUTE 128
#define RW_MAX_FILTER 128
#define RW_MAX_NAT 64
#define RW_MAX_ADDR_LIST 256
#define RW_MAX_USER 16
#define RW_MAX_DHCP_SERVER 8
#define RW_MAX_DHCP_NETWORK 16
#define RW_MAX_DHCP_CLIENT 8
#define RW_MAX_DHCP_OPTION 32
#define RW_MAX_DHCP_OPTION_SET 16
#define RW_MAX_DHCP_RELAY 8
#define RW_MAX_LEASE 128
#define RW_MAX_DNS_SERVERS 4
#define RW_MAX_DNS_CACHE 128
#define RW_MAX_POOL 16
#define RW_MAX_DNS_STATIC 64
#define RW_MAX_IPV6_ADDR 128
#define RW_MAX_IPV6_ROUTE 128
#define RW_MAX_IPV6_NEIGHBOR 256
#define RW_MAX_IPV6_FILTER 64
#define RW_MAX_IPV6_ND 16
#define RW_MAX_DHCP6_CLIENT 8
#define RW_MAX_DHCP6_SERVER 8
#define RW_MAX_IPV6_NAT 32
#define RW_MAX_SCHED 16
#define RW_MAX_BACKUPS 32
#define RW_MAX_NETWATCH 16
#define RW_MAX_SSH_KEY 16
#define RW_MAX_WG_PEER 32
#define RW_WG_LISTEN_PORT 13231
#define RW_WG_MTU 1420
#define RW_WEB_SESSION_TTL 3600
#define RW_WEB_HTTPS_PORT 443
#define RW_SSH_PORT 22

typedef enum {
    RW_IF_ETHER = 0,
    RW_IF_BRIDGE,
    RW_IF_VLAN,
    RW_IF_LOOPBACK,
    RW_IF_WIREGUARD
} rw_if_type;

typedef struct {
    char name[64];
    char default_name[64];
    char osname[64];
    rw_if_type type;
    int disabled;
    int mtu;
    int vlan_id;
    char parent[64];
    int present;
    /* WireGuard interface settings (type RW_IF_WIREGUARD). */
    int listen_port;
    char private_key[64];
    char comment[128];
    /* Runtime state. Not written by /export. */
    char wg_public[64];
    int wg_active;
} rw_iface;

typedef struct {
    char interface[64];
    char public_key[64];
    char preshared_key[64];
    char allowed_address[512];
    char endpoint_address[64];
    int endpoint_port;
    int persistent_keepalive;
    int disabled;
    char comment[128];
    /* Runtime state. Not written by /export. */
    uint64_t last_handshake;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    char current_endpoint[80];
} rw_wg_peer;

typedef struct {
    char bridge[64];
    char iface[64];
    int disabled;
} rw_bport;

typedef struct {
    char iface[64];
    char address[64];
    int disabled;
    int dynamic;
    char owner[32];
    char comment[128];
} rw_addr;

typedef struct {
    char dst[64];
    char gateway[64];
    char iface[64];
    char check_gateway[16];
    int blackhole;
    int distance;
    int disabled;
    int dynamic;
    char owner[32];
    char comment[128];
    /* Runtime state. Not written by /export. */
    int reachable;
    int active;
    int probe_fail;
} rw_route;

typedef struct {
    char iface[64];
    char address[64]; /* IPv6 address with optional /prefix */
    int prefix_len;
    int disabled;
    int dynamic;
    int slaac; /* SLAAC flag */
    char owner[64]; /* runtime: which client added a dynamic entry */
    char comment[128];
} rw_ipv6_addr;

typedef struct {
    char dst[64]; /* IPv6 destination with prefix */
    char gateway[64]; /* IPv6 gateway */
    char iface[64];
    char check_gateway[16]; /* none | ping */
    int distance;
    int disabled;
    int dynamic;
    char comment[128];
    /* Runtime state. Not written by /export. */
    int reachable;
    int active;
    int probe_fail;
} rw_ipv6_route;

typedef struct {
    char iface[64];
    char prefix[64]; /* IPv6 prefix, empty = use the bound DHCPv6-PD prefix */
    int ra_interval; /* seconds */
    int ra_lifetime; /* seconds */
    int hop_limit;
    int mtu; /* 0 = not advertised */
    int managed; /* M flag */
    int other; /* O flag */
    int reachable_time; /* ms */
    int retrans_time; /* ms */
    int valid_lifetime;
    int preferred_lifetime;
    int autonomous; /* A flag */
    int on_link; /* L flag */
    char preference[8]; /* low | medium | high */
    char dns_server[64]; /* RDNSS address advertised in the RA (RFC 8106) */
    char dns_domain[128]; /* DNSSL suffix advertised in the RA */
    int disabled;
    char comment[128];
    /* Runtime state. Not written by /export. */
    time_t next_ra;
    unsigned long sent;
    time_t last_sent;
    int last_ok;
} rw_ipv6_nd;

typedef struct {
    char interface[64];
    char request[32]; /* address, prefix or address,prefix */
    char prefix_iface[64]; /* optional interface for prefix::1/64 */
    int disabled;
    char comment[128];
    /* Runtime state. Not written by /export. */
    char status[16]; /* disabled, searching, bound */
    char address[64]; /* IA_NA address/128 */
    char prefix[64]; /* delegated prefix */
    int prefix_len;
    char dns[256];
    time_t acquired;
    time_t expires;
    int has_lease;
} rw_dhcp6_client;

typedef struct {
    char interface[64];
    char prefix[64];       /* on-link prefix, e.g. 2001:db8:1::/64 */
    char range[128];       /* optional host range ::1000-::2000 */
    char dns_server[256];  /* DNS servers (comma separated) */
    int lease_time;        /* preferred/valid lifetime base, seconds */
    int preferred_lifetime; /* 0 = automatic (80% of lease-time) */
    int rapid_commit;      /* answer Solicit with Reply + Rapid Commit */
    int stateless;         /* only answer Information-Request */
    int disabled;
    char comment[128];
} rw_dhcp6_server;

typedef struct {
    char iface[64];
    char address[64]; /* IPv6 neighbor address */
    unsigned char mac[6];
    char state[16]; /* incomplete, reachable, stale, delay, probe */
    time_t last_seen;
} rw_ipv6_neighbor;

typedef struct {
    char chain[16];
    char action[16];
    char src[64];
    char dst[64];
    char proto[16];
    char dst_port[16];
    char src_list[64];
    char dst_list[64];
    char in_if[64];
    char out_if[64];
    char conn_state[64]; /* new,established,related,invalid,untracked */
    int disabled;
    char comment[128];
} rw_filter;

typedef struct {
    char chain[16];
    char action[16];
    char src[64];
    char dst[64];
    char src_list[64];
    char dst_list[64];
    char proto[16];
    char dst_port[16];
    char in_if[64];
    char out_if[64];
    char to_addr[64];
    char to_port[16];
    int disabled;
    char comment[128];
} rw_nat;

typedef struct {
    char list[64];
    char address[64];
    int disabled;
    char comment[128];
} rw_addr_list_entry;

typedef struct {
    char name[32];
    char hash[65];
    char salt[17];
    char group[16];
    int disabled;
} rw_user;

typedef struct {
    char interface[64];
    char pool[64];
    char gateway[64];
    char dns_server[64];
    char dhcp_option_set[256];
    int lease_time;
    int disabled;
} rw_dhcp_server;

typedef struct {
    char address[64];
    char gateway[64];
    char dns_server[128];
    char domain[64];
    char ntp_server[64];
    char dhcp_option_set[256];
    int disabled;
    char comment[128];
} rw_dhcp_network;

/* /ip dhcp-server option: custom DHCP option (code 1..254).
 * value is either literal text or 0x-prefixed hex bytes. */
typedef struct {
    char name[64];
    int code;
    char value[520];
    int disabled;
    char comment[128];
} rw_dhcp_option;

/* /ip dhcp-server option sets: comma-separated option names. */
typedef struct {
    char name[64];
    char options[256];
    int disabled;
    char comment[128];
} rw_dhcp_option_set;

/* /ip dhcp-relay: forwarding agent between clients and a DHCP server. */
typedef struct {
    char name[64];
    char interface[64];
    char dhcp_server[64];
    char local_address[64];
    int disabled;
    char comment[128];
} rw_dhcp_relay;

typedef struct {
    char interface[64];
    int disabled;
    int add_default_route;
    int use_peer_dns;
    /* Runtime state. Not written by /export. */
    char osname[64];
    char status[16];
    char address[64];
    char gateway[64];
    char dns[256];
    int lease_time;
    time_t expires;
    int has_lease;
} rw_dhcp_client;

typedef struct {
    uint32_t address; /* host byte order */
    unsigned char mac[6];
    char hostname[64];
    time_t expires;
    int used;
} rw_lease;

typedef struct {
    int enabled;
    int allow_remote;
    int cache_size;
    char servers[RW_MAX_DNS_SERVERS][64];
    int nservers;
    char dynamic_servers[RW_MAX_DNS_SERVERS][64];
    int ndynamic;
} rw_dns;

typedef struct {
    char name[64];
    char ranges[128];
    int disabled;
    char comment[128];
} rw_pool;

typedef struct {
    char name[128];
    char address[128];
    char type[8]; /* A, AAAA, CNAME, MX, NS, TXT, PTR, SRV */
    int ttl;
    int disabled;
    char comment[128];
} rw_dns_static;

typedef struct {
    int enabled;
    char servers[RW_MAX_DNS_SERVERS][64];
    int nservers;
    int server_enabled; /* /system ntp server */
    /* Runtime state. Not written by /export. */
    int synced;
    int stratum;
    int server_active;
    unsigned long server_requests;
    time_t last_sync;
    char status[16];
    char server_used[64];
} rw_ntp;

typedef struct {
    char name[32];
    int interval; /* seconds */
    char on_event[256];
    int disabled;
    char comment[128];
    /* Runtime state. Not written by /export. */
    time_t last_run;
    time_t next_run;
    unsigned long runs;
} rw_sched;

typedef struct {
    char name[64];
    long size;
    time_t mtime;
} rw_backup_info;

typedef struct {
    char host[64];
    int interval; /* seconds between probes */
    char up_script[256];
    char down_script[256];
    int disabled;
    char comment[128];
    /* Runtime state. Not written by /export. */
    int status; /* 0 unknown, 1 up, 2 down */
    time_t since;
    time_t last_check;
    unsigned long checks;
    unsigned long up_count;
    unsigned long down_count;
} rw_netwatch;

typedef struct {
    int enabled;
    int port;
    char community[64]; /* read-only community */
    char contact[128];
    char location[128];
} rw_snmp;

typedef struct {
    char user[32];
    char type[32]; /* ssh-ed25519, ecdsa-sha2-nistp256, ssh-rsa, rsa-sha2-256/512 */
    char key[1024]; /* base64 public key blob (no options) */
    char comment[128];
    int disabled;
} rw_ssh_key;

typedef struct {
    int https_enabled;
    int https_port;
    int redirect_http;
    int session_timeout; /* seconds; 0 = no expiry */
} rw_web;

typedef struct {
    int enabled;
    int port;
    int password_auth;
    int public_key_auth;
    rw_ssh_key keys[RW_MAX_SSH_KEY];
    int nkeys;
    /* Runtime state. Not written by /export. */
    int active;
    int host_key_ready;
} rw_ssh;

typedef struct {
    char identity[64];
    rw_user users[RW_MAX_USER];
    int nusers;
    rw_iface ifs[RW_MAX_IF];
    int nifs;
    rw_bport bports[RW_MAX_BPORT];
    int nbports;
    rw_wg_peer wg_peers[RW_MAX_WG_PEER];
    int nwg_peers;
    rw_addr addrs[RW_MAX_ADDR];
    int naddrs;
    rw_route routes[RW_MAX_ROUTE];
    int nroutes;
    rw_filter filters[RW_MAX_FILTER];
    int nfilters;
    rw_nat nats[RW_MAX_NAT];
    int nnats;
    rw_addr_list_entry addr_list[RW_MAX_ADDR_LIST];
    int naddr_list;
    rw_dhcp_server dhcp_servers[RW_MAX_DHCP_SERVER];
    int ndhcp_servers;
    rw_dhcp_network dhcp_networks[RW_MAX_DHCP_NETWORK];
    int ndhcp_networks;
    rw_dhcp_option dhcp_options[RW_MAX_DHCP_OPTION];
    int ndhcp_options;
    rw_dhcp_option_set dhcp_option_sets[RW_MAX_DHCP_OPTION_SET];
    int ndhcp_option_sets;
    rw_dhcp_relay dhcp_relays[RW_MAX_DHCP_RELAY];
    int ndhcp_relays;
    rw_dhcp_client dhcp_clients[RW_MAX_DHCP_CLIENT];
    int ndhcp_clients;
    rw_lease leases[RW_MAX_LEASE];
    int nleases;
    rw_dns dns;
    rw_pool pools[RW_MAX_POOL];
    int npools;
    rw_dns_static dns_static[RW_MAX_DNS_STATIC];
    int ndns_static;
    rw_ipv6_addr ipv6_addrs[RW_MAX_IPV6_ADDR];
    int nipv6_addrs;
    rw_ipv6_route ipv6_routes[RW_MAX_IPV6_ROUTE];
    int nipv6_routes;
    rw_ipv6_neighbor ipv6_neighbors[RW_MAX_IPV6_NEIGHBOR];
    int nipv6_neighbors;
    rw_filter ipv6_filters[RW_MAX_IPV6_FILTER];
    int nipv6_filters;
    rw_nat ipv6_nats[RW_MAX_IPV6_NAT];
    int nipv6_nats;
    rw_ipv6_nd ipv6_nd[RW_MAX_IPV6_ND];
    int nipv6_nd;
    rw_dhcp6_client dhcp6_clients[RW_MAX_DHCP6_CLIENT];
    int ndhcp6_clients;
    rw_dhcp6_server dhcp6_servers[RW_MAX_DHCP6_SERVER];
    int ndhcp6_servers;
    rw_ntp ntp;
    rw_log_action log_actions[RW_MAX_LOG_ACTIONS];
    int nlog_actions;
    rw_log_rule log_rules[RW_MAX_LOG_RULES];
    int nlog_rules;
    rw_sched sched[RW_MAX_SCHED];
    int nsched;
    rw_netwatch netwatch[RW_MAX_NETWATCH];
    int nnetwatch;
    rw_snmp snmp;
    rw_web web;
    rw_ssh ssh;
    int firewall_enabled;
    int nat_enabled;
} rw_config;

extern rw_config g_cfg;
extern pthread_mutex_t g_cfg_mutex;

void config_lock(void);
void config_unlock(void);

void config_init_defaults(void);
int config_load(void);
int config_load_file(const char *path);
int config_save(void);
void config_export(FILE *out);
void config_bringup(void);

/* Logging actions/rules are owned by g_cfg but applied by util.c's logger. */
void config_log_defaults(void);
void config_log_sync(void);
const char *config_log_target_name(int target);
const char *config_syslog_facility_name(int facility);

/* Backups live next to the running configuration:
 *   <config dir>/routerwr-<name>.conf */
int config_backup_path(const char *name, char *out, size_t n);
int config_list_backups(rw_backup_info *out, int max);

rw_iface *config_find_if(const char *name);
rw_iface *config_find_if_os(const char *osname);
rw_iface *config_add_if(const char *name, rw_if_type type);
void config_del_if(rw_iface *ifp);
const char *config_if_osname(const char *name);

rw_pool *config_find_pool(const char *name);
int config_resolve_pool(const char *s, uint32_t *start, uint32_t *end);
rw_dhcp_network *config_find_dhcp_network(const char *address);

rw_user *config_find_user(const char *name);
int config_add_user(const char *name, const char *password, const char *group,
                    const char *hashspec);
int config_del_user(rw_user *u);
int config_set_password(rw_user *u, const char *password);
int config_check_password(const char *name, const char *password);
int config_has_default_password(void);

void config_apply_firewall(void);
void config_apply_ipv6_firewall(void);
int config_apply_routes(void);
int config_apply_ipv6(void);
/* Runtime cleanup for dynamic IPv6 entries owned by "owner" (e.g. the DHCPv6
 * client) and kernel reconciliation. */
void config_remove_ipv6_owner(const char *owner);
void config_route_health_tick(void);
const char *config_if_type_name(rw_if_type type);

#endif
