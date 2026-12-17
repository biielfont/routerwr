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
int net_ping_gateway(const char *ifname, const char *gateway, int timeout_ms);
int net_neigh_add(const char *ifname, const char *ip,
                  const unsigned char mac[6], char *err, size_t errn);

int net_ping(const char *host, int count, int timeout_ms);
int net_ip_forward_enable(void);
int net_ip_forward_set(int enabled);
void net_module_init(void);

#endif
