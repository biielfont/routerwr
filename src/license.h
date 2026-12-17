#ifndef RW_LICENSE_H
#define RW_LICENSE_H

#include <stddef.h>
#include <stdint.h>

#define RW_LICENSE_MAX 1024

typedef struct {
    int present;        /* license file exists */
    int valid;          /* signature, hardware and expiry checks passed */
    int signature_ok;
    int hw_ok;
    int expired;
    char status[32];    /* valid, missing, malformed, invalid-signature,
                           hardware-mismatch, expired, unreadable */
    char error[128];
    char id[64];
    char holder[128];
    char hw[32];
    char level[16];
    char features[128];
    int64_t issued;
    int64_t expires;
    char key[RW_LICENSE_MAX];
} rw_license;

extern rw_license g_license;
extern char g_hwid[17];

void license_init(void);
void license_hwid(char *out, size_t n);
int license_load(void);
int license_install(const char *text, char *err, size_t errn);
int license_remove(void);
int license_has_feature(const char *feature);
int license_update_allowed(void);
/* Append a license id to the persistent revocation list (called only for
 * entries from a signed update manifest). Returns 1 if added, 0 if already
 * present/invalid and -1 on write error. */
int license_add_revoked(const char *id);
const char *license_path(void);

#endif
