#ifndef RW_UTIL_H
#define RW_UTIL_H

#include <stddef.h>
#include <stdint.h>

#define RW_VERSION "0.13.2"
#define RW_NAME "RouterWR"
#define RW_BUILD_DATE "2026-12-17"

void rw_strlcpy(char *dst, const char *src, size_t n);
char *rw_strdup(const char *s);
void rw_trim(char *s);
int rw_starts(const char *s, const char *prefix);
int rw_parse_bool(const char *s, int *out);
int rw_parse_ipv4(const char *s, uint32_t *out);
int rw_parse_mac(const char *s, unsigned char mac[6]);
void rw_format_mac(const unsigned char mac[6], char *out, size_t n);
int rw_parse_duration(const char *s, int *seconds);
int rw_parse_pool(const char *s, uint32_t *start, uint32_t *end);
uint32_t rw_prefix_to_mask(int prefix);
int rw_mask_to_prefix(uint32_t mask);
const char *rw_basename(const char *p);

int rw_read_file(const char *path, char *buf, size_t n);
int rw_write_file(const char *path, const char *data);
int rw_write_file_atomic(const char *path, const char *data);
int rw_mkdir_p(const char *path, int mode);
int rw_file_exists(const char *path);
int rw_random_bytes(void *buf, size_t n);
uint32_t rw_crc32(const void *data, size_t len);
int rw_run(char *const argv[], char *out, size_t outn);

void rw_log_init(const char *path);
void rw_log_set_console(int on);
void rw_log(int level, const char *topic, const char *fmt, ...);
void rw_log_print(void);
int rw_log_count(void);
const char *rw_log_line(int i);
int rw_log_get(int i, char *out, size_t n);
void rw_log_flush(void);

int rw_hw_allowed(void);
uint64_t rw_uptime_sec(void);
uint64_t rw_meminfo_value(const char *key);
void rw_cpu_model(char *out, size_t n);
int rw_cpu_load_percent(int ncpu);
void rw_fmt_duration(uint64_t sec, char *out, size_t n);
void rw_fmt_bytes(uint64_t bytes, char *out, size_t n);
void rw_fmt_time(char *out, size_t n, int with_date);
void rw_fmt_date_time(char *out, size_t n);

#endif
