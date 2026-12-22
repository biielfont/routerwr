#ifndef RW_SERVICES_H
#define RW_SERVICES_H

#include <stddef.h>

void services_start(void);
void services_dns_cache_print(void);
#define RW_DNS_CACHE_MAX 128
typedef struct {
    char name[256];
    char type[8];
    char data[128];
    int ttl;
} rw_dns_cache_entry;

int services_dns_lookup(const char *name, const char *type_name,
                        const char *server, char *err, size_t errn);
int services_dns_cache_count(void);
int services_dns_cache_snapshot(rw_dns_cache_entry *out, int max);
void services_dhcp_client_stop(const char *iface);
/* DHCPv6 server leases (in-memory runtime state). */
typedef struct {
    char address[64];
    char duid[280];
    unsigned int iaid;
    char iface[64];
    char hostname[64];
    long long expires;
} rw_dhcp6_lease;

int services_dhcp6_leases(rw_dhcp6_lease *out, int max);
int services_dhcp6_server_lease_count(const char *iface);
/* Regenerate /etc/resolv.conf from the configured DNS servers (static servers
 * first, then DHCP-provided ones) so tools like BusyBox wget can resolve
 * names. Respects ROUTERWR_ROOT in test builds. */
void services_dns_write_resolv_conf(void);

#endif
