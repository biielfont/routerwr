#ifndef RW_CONFIG_H
#define RW_CONFIG_H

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
#define RW_MAX_LEASE 128
#define RW_MAX_DNS_SERVERS 4
#define RW_MAX_DNS_CACHE 128
#define RW_MAX_POOL 16
#define RW_MAX_DNS_STATIC 64
#define RW_MAX_IPV6_ADDR 128
#define RW_MAX_IPV6_ROUTE 128
#define RW_MAX_IPV6_NEIGHBOR 256

typedef enum {
    RW_IF_ETHER = 0,
    RW_IF_BRIDGE,
    RW_IF_VLAN,
    RW_IF_LOOPBACK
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
} rw_iface;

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
    char comment[128];
} rw_ipv6_addr;

typedef struct {
    char dst[64]; /* IPv6 destination with prefix */
    char gateway[64]; /* IPv6 gateway */
    char iface[64];
    int distance;
    int disabled;
    int dynamic;
    char comment[128];
    /* Runtime state */
    int reachable;
    int active;
} rw_ipv6_route;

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
    int lease_time;
    int disabled;
} rw_dhcp_server;

typedef struct {
    char address[64];
    char gateway[64];
    char dns_server[128];
    char domain[64];
    char ntp_server[64];
    int disabled;
    char comment[128];
} rw_dhcp_network;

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
    char address[64];
    char type[8]; /* A, AAAA, CNAME, etc. */
    int ttl;
    int disabled;
    char comment[128];
} rw_dns_static;

typedef struct {
    int enabled;
    char servers[RW_MAX_DNS_SERVERS][64];
    int nservers;
    /* Runtime state. Not written by /export. */
    int synced;
    int stratum;
    time_t last_sync;
    char status[16];
    char server_used[64];
} rw_ntp;

typedef struct {
    char identity[64];
    rw_user users[RW_MAX_USER];
    int nusers;
    rw_iface ifs[RW_MAX_IF];
    int nifs;
    rw_bport bports[RW_MAX_BPORT];
    int nbports;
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
    rw_ntp ntp;
    int firewall_enabled;
    int nat_enabled;
} rw_config;

extern rw_config g_cfg;
extern pthread_mutex_t g_cfg_mutex;

void config_lock(void);
void config_unlock(void);

void config_init_defaults(void);
int config_load(void);
int config_save(void);
void config_export(FILE *out);
void config_bringup(void);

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
int config_apply_routes(void);
void config_route_health_tick(void);
const char *config_if_type_name(rw_if_type type);

#endif
