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
/* Regenerate /etc/resolv.conf from the configured DNS servers (static servers
 * first, then DHCP-provided ones) so tools like BusyBox wget can resolve
 * names. Respects ROUTERWR_ROOT in test builds. */
void services_dns_write_resolv_conf(void);

#endif
