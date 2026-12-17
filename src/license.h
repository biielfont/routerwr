#ifndef RW_LICENSE_H
#define RW_LICENSE_H

#include <stddef.h>
#include <stdint.h>

#define RW_LICENSE_MAX 1024
/* An unlicensed router works with every feature for 24 hours after first
 * boot; after that it is locked until a license is imported. */
#define RW_TRIAL_SECONDS 86400

typedef struct {
    int present;        /* license file exists */
    int valid;          /* signature, hardware and expiry checks passed */
    int signature_ok;
    int hw_ok;
    int expired;
    char status[32];    /* valid, missing, malformed, invalid-signature,
                           hardware-mismatch, expired, revoked, unreadable */
    char error[128];
    char id[64];
    char holder[128];
    char hw[32];
    char level[16];
    char features[128]; /* effective features granted by the license */
    int64_t issued;
    int64_t expires;
    char key[RW_LICENSE_MAX];
    char access[16];    /* trial, licensed, locked */
    int64_t trial_start;
    int64_t trial_end;
} rw_license;

extern rw_license g_license;
extern char g_hwid[17];

void license_init(void);
void license_hwid(char *out, size_t n);
int license_load(void);
int license_install(const char *text, char *err, size_t errn);
int license_remove(void);
/* Feature gates. Levels: free has no optional feature; basic adds DHCP
 * server, DNS server, firewall and NAT; pro adds bridge, VLAN and multi-WAN.
 * During the 24h trial (or while a trial is running) every feature is on. */
int license_has_feature(const char *feature);
int license_locked(void);
int license_trial(void);
int64_t license_trial_remaining(void);
const char *license_effective_level(void);
void license_display_features(char *out, size_t n);
void license_enforce(void);
void license_monitor_start(void);
/* Append a license id to the persistent revocation list (called only for
 * entries from a signed update manifest or a signed revocation token).
 * Returns 1 if added, 0 if already present/invalid and -1 on write error. */
int license_add_revoked(const char *id);
/* Revoke every license issued at or before the given unix time. Returns 1 if
 * the cutoff was raised, 0 if not newer, -1 on write error. */
int license_add_revoked_before(int64_t when);
/* Apply an offline signed revocation token: RW-REV1.<b64 payload>.<b64 sig>,
 * payload "v=1;before=<unix>" and/or "id=<license-id>". Returns 0 on ok. */
int license_apply_revocation(const char *text, char *err, size_t errn);
const char *license_path(void);

#endif
