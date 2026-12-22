#ifndef RW_NET_H
#define RW_NET_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    char name[64];
    char osname[64];
    char mac[32];
    int present;
    int up;
    int mtu;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    int speed;
    int duplex;
    char operstate[32];
} rw_ifstat;

int net_open(void);
void net_close(void);

int net_if_present(const char *osname);
int net_iface_ipv4(const char *osname, uint32_t *ip, int *prefix);
int net_iface_mac(const char *osname, unsigned char mac[6]);
int net_socket_bind_device(int fd, const char *osname);
int net_arp_print(FILE *out);

#define RW_MAX_ARP 64
typedef struct {
    char ip[32];
    char mac[32];
    char device[32];
    int flags;
} rw_arp_entry;
int net_arp_list(rw_arp_entry *out, int max);

int net_if_up(const char *osname);
int net_if_down(const char *osname);
int net_if_set_mtu(const char *osname, int mtu);
int net_if_rename(const char *oldname, const char *newname);
int net_if_stat(const char *osname, rw_ifstat *st);
int net_if_counters(const char *osname, int *present, int *up,
                    uint64_t *rx_bytes, uint64_t *tx_bytes);

int net_if_is_up(const char *osname);

int net_bridge_create(const char *name);
int net_bridge_delete(const char *name);
int net_bridge_add_port(const char *bridge, const char *ifname);
int net_bridge_del_port(const char *bridge, const char *ifname);

int net_vlan_create(const char *parent, int vid, const char *name);
int net_vlan_delete(const char *name);

int net_ip_add(const char *ifname, const char *cidr, char *err, size_t errn);
int net_ip_del(const char *ifname, const char *cidr, char *err, size_t errn);
int net_route_add(const char *dst, const char *gateway, const char *iface,
                  int metric, int blackhole, char *err, size_t errn);
int net_route_del(const char *dst, const char *gateway, const char *iface,
                  int metric, int blackhole, char *err, size_t errn);
int net_ip6_add(const char *ifname, const char *cidr, char *err, size_t errn);
int net_ip6_del(const char *ifname, const char *cidr, char *err, size_t errn);
int net_route6_add(const char *dst, const char *gateway, const char *iface,
                   int metric, int blackhole, char *err, size_t errn);
int net_route6_del(const char *dst, const char *gateway, const char *iface,
                   int metric, int blackhole, char *err, size_t errn);
int net_ipv6_forward_set(int enabled);
int net_ipv6_accept_ra_set(int enabled);

#define RW_MAX_NDP 64
typedef struct {
    char address[64];
    char mac[32];
    char iface[32];
    char state[16];
} rw_ndp_entry;
int net_ndp_list(rw_ndp_entry *out, int max);

#define RW_MAX_IPV6_LIVE 64
typedef struct {
    char address[64];
    char iface[32];
    int prefix;
} rw_ipv6_live;
int net_ipv6_addr_list(rw_ipv6_live *out, int max);

#define RW_MAX_IPV6_ROUTE_LIVE 128
typedef struct {
    char dst[64];     /* canonical "addr/prefix" or "::/0" */
    char gateway[64]; /* empty when no gateway */
    char iface[32];   /* Linux interface name, empty if none */
    int metric;
    int proto;        /* rtm_protocol, RTPROT_STATIC == 4 */
} rw_ipv6_route_live;
int net_route6_list(rw_ipv6_route_live *out, int max);
int net_ping_gateway(const char *ifname, const char *gateway, int timeout_ms);
int net_ping_gateway6(const char *ifname, const char *gateway, int timeout_ms);
int net_neigh_add(const char *ifname, const char *ip,
                  const unsigned char mac[6], char *err, size_t errn);

/* Router Advertisement (ICMPv6 type 134) parameters. */
typedef struct {
    char iface[64];        /* Linux interface name */
    char prefix[64];       /* IPv6 prefix text (empty = no Prefix Information) */
    int prefix_len;
    int ra_lifetime;       /* seconds, 0..9000 */
    int hop_limit;         /* 0..255 */
    int mtu;               /* 0 = do not advertise an MTU option */
    int managed;           /* M flag */
    int other;             /* O flag */
    int reachable_time;    /* ms, 0 = unspecified */
    int retrans_time;      /* ms, 0 = unspecified */
    int valid_lifetime;    /* seconds for the advertised prefix */
    int preferred_lifetime;
    int autonomous;        /* A flag */
    int on_link;           /* L flag */
    char preference[8];    /* low | medium | high */
    char rdnss[64];        /* RDNSS address (empty = no option) */
    char dnssl[128];       /* DNSSL domain suffix (empty = no option) */
    int dns_lifetime;      /* RDNSS/DNSSL lifetime, seconds */
} rw_ra_params;
int net_ra_send(const rw_ra_params *p, char *err, size_t errn);

int net_ping(const char *host, int count, int timeout_ms);
int net_ping6(const char *host, int count, int timeout_ms);
int net_probe_host(const char *host, int timeout_ms);
int net_traceroute(const char *host, int hop_limit, int probes, int timeout_ms);
int net_wol(const char *mac, const char *ifname, const char *address);
int net_ip_forward_enable(void);
int net_ip_forward_set(int enabled);
void net_module_init(void);

#endif
