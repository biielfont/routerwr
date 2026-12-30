#ifndef RW_UPDATE_H
#define RW_UPDATE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    char current[32];        /* running RouterWR version */
    char latest[32];         /* latest version seen in the release feed */
    char name[128];          /* release name */
    char release_url[384];
    char notes[2048];
    char binary_name[64];
    char binary_url[384];
    char sha256_url[384];
    char sha256_sig_url[384]; /* detached signature of SHA256SUMS */
    char sha256[65];         /* checksum of the published .rw asset */
    char asset_sha256[65];   /* checksum of the staged .rw package */
    int available;           /* latest is newer than current */
    int checked;             /* at least one successful check this boot */
    int64_t last_check;
    char last_check_str[32];
    char error[192];
    int staged;              /* a verified update is staged on storage */
    char staged_version[32];
    char staged_sha256[65];
    char staged_asset[64];   /* architecture asset name from the manifest */
    char staged_file[384];
    char staged_status[16];  /* installed (pending apply) or active */
} rw_update;

extern rw_update g_update;

void update_init(void);
const char *update_url(void);
const char *update_asset_name(void);
void update_status_text(char *out, size_t n);
int update_check(char *err, size_t errn);
int update_install(char *err, size_t errn);
int update_is_newer(const char *a, const char *b);
void update_boot_apply(void);

#endif
