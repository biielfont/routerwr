#ifndef RW_SHA256_H
#define RW_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} rw_sha256_ctx;

void rw_sha256_init(rw_sha256_ctx *ctx);
void rw_sha256_update(rw_sha256_ctx *ctx, const void *data, size_t len);
void rw_sha256_final(rw_sha256_ctx *ctx, uint8_t out[32]);
void rw_sha256_hex(const void *data, size_t len, char out[65]);

#endif
