/* RouterWR self-contained cryptography (see crypto.h).
 * Written for portability and auditability: fixed-width integer arithmetic
 * only, no external libraries and no architecture-specific extensions. */
#include "crypto.h"
#include "sha256.h"
#include "util.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* SHA-512                                                             */
/* ------------------------------------------------------------------ */

static const uint64_t sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL,
    0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL,
    0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, 0x2de92c6f592b0275ULL,
    0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL,
    0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL,
    0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL,
    0x92722c851482353bULL, 0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL,
    0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL,
    0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL,
    0xc67178f2e372532bULL, 0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL,
    0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static uint64_t ror64(uint64_t x, int n)
{
    return (x >> n) | (x << (64 - n));
}

static void sha512_block(rw_sha512_ctx *ctx, const uint8_t *p)
{
    uint64_t w[80], a, b, c, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint64_t)p[i * 8] << 56) | ((uint64_t)p[i * 8 + 1] << 48) |
               ((uint64_t)p[i * 8 + 2] << 40) | ((uint64_t)p[i * 8 + 3] << 32) |
               ((uint64_t)p[i * 8 + 4] << 24) | ((uint64_t)p[i * 8 + 5] << 16) |
               ((uint64_t)p[i * 8 + 6] << 8) | (uint64_t)p[i * 8 + 7];
    }
    for (i = 16; i < 80; i++) {
        uint64_t s0 = ror64(w[i - 15], 1) ^ ror64(w[i - 15], 8) ^
                      (w[i - 15] >> 7);
        uint64_t s1 = ror64(w[i - 2], 19) ^ ror64(w[i - 2], 61) ^
                      (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2];
    d = ctx->state[3]; e = ctx->state[4]; f = ctx->state[5];
    g = ctx->state[6]; h = ctx->state[7];
    for (i = 0; i < 80; i++) {
        uint64_t S1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + sha512_k[i] + w[i];
        uint64_t S0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c;
    ctx->state[3] += d; ctx->state[4] += e; ctx->state[5] += f;
    ctx->state[6] += g; ctx->state[7] += h;
}

void rw_sha512_init(rw_sha512_ctx *ctx)
{
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };

    memcpy(ctx->state, iv, sizeof(iv));
    ctx->len_lo = 0;
    ctx->len_hi = 0;
    ctx->buflen = 0;
}

void rw_sha512_update(rw_sha512_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *p = data;
    uint64_t add = (uint64_t)len;
    uint64_t old = ctx->len_lo;

    ctx->len_lo += add;
    if (ctx->len_lo < old)
        ctx->len_hi++;
    if (ctx->buflen > 0) {
        size_t take = 128 - ctx->buflen;

        if (take > len)
            take = len;
        memcpy(ctx->buf + ctx->buflen, p, take);
        ctx->buflen += take;
        p += take;
        len -= take;
        if (ctx->buflen == 128) {
            sha512_block(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
    while (len >= 128) {
        sha512_block(ctx, p);
        p += 128;
        len -= 128;
    }
    if (len > 0) {
        memcpy(ctx->buf, p, len);
        ctx->buflen = len;
    }
}

void rw_sha512_final(rw_sha512_ctx *ctx, uint8_t out[64])
{
    uint64_t bit_lo = ctx->len_lo << 3;
    uint64_t bit_hi = (ctx->len_hi << 3) | (ctx->len_lo >> 61);
    size_t i;

    ctx->buf[ctx->buflen++] = 0x80;
    if (ctx->buflen > 112) {
        memset(ctx->buf + ctx->buflen, 0, 128 - ctx->buflen);
        sha512_block(ctx, ctx->buf);
        ctx->buflen = 0;
    }
    memset(ctx->buf + ctx->buflen, 0, 112 - ctx->buflen);
    for (i = 0; i < 8; i++) {
        ctx->buf[112 + i] = (uint8_t)(bit_hi >> (56 - 8 * i));
        ctx->buf[120 + i] = (uint8_t)(bit_lo >> (56 - 8 * i));
    }
    sha512_block(ctx, ctx->buf);
    for (i = 0; i < 8; i++) {
        out[i * 8] = (uint8_t)(ctx->state[i] >> 56);
        out[i * 8 + 1] = (uint8_t)(ctx->state[i] >> 48);
        out[i * 8 + 2] = (uint8_t)(ctx->state[i] >> 40);
        out[i * 8 + 3] = (uint8_t)(ctx->state[i] >> 32);
        out[i * 8 + 4] = (uint8_t)(ctx->state[i] >> 24);
        out[i * 8 + 5] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 8 + 6] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 8 + 7] = (uint8_t)ctx->state[i];
    }
}

/* ------------------------------------------------------------------ */
/* HMAC-SHA256 / HKDF / constant-time compare                          */
/* ------------------------------------------------------------------ */

void rw_hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *data,
                    size_t len, uint8_t out[32])
{
    uint8_t k[64], pad[64], inner[32];
    rw_sha256_ctx c;
    size_t i;

    memset(k, 0, sizeof(k));
    if (keylen > 64) {
        rw_sha256_init(&c);
        rw_sha256_update(&c, key, keylen);
        rw_sha256_final(&c, k);
    } else if (keylen > 0) {
        memcpy(k, key, keylen);
    }
    for (i = 0; i < 64; i++)
        pad[i] = (uint8_t)(k[i] ^ 0x36);
    rw_sha256_init(&c);
    rw_sha256_update(&c, pad, 64);
    rw_sha256_update(&c, data, len);
    rw_sha256_final(&c, inner);
    for (i = 0; i < 64; i++)
        pad[i] = (uint8_t)(k[i] ^ 0x5c);
    rw_sha256_init(&c);
    rw_sha256_update(&c, pad, 64);
    rw_sha256_update(&c, inner, 32);
    rw_sha256_final(&c, out);
}

void rw_hkdf_extract(const uint8_t *salt, size_t saltlen, const uint8_t *ikm,
                     size_t ikmlen, uint8_t prk[32])
{
    uint8_t zero[32];

    if (salt == NULL || saltlen == 0) {
        memset(zero, 0, sizeof(zero));
        rw_hmac_sha256(zero, sizeof(zero), ikm, ikmlen, prk);
    } else {
        rw_hmac_sha256(salt, saltlen, ikm, ikmlen, prk);
    }
}

void rw_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t infolen,
                    uint8_t *out, size_t outlen)
{
    uint8_t t[32], blk[256];
    size_t done = 0, tlen = 0;
    uint8_t counter = 1;

    while (done < outlen && tlen + infolen + 1 <= sizeof(blk)) {
        size_t n, blen = tlen + infolen + 1;

        memcpy(blk, t, tlen);
        memcpy(blk + tlen, info, infolen);
        blk[tlen + infolen] = counter;
        rw_hmac_sha256(prk, 32, blk, blen, t);
        tlen = 32;
        n = outlen - done;
        if (n > 32)
            n = 32;
        memcpy(out + done, t, n);
        done += n;
        counter++;
    }
}

int rw_ct_equal(const void *a, const void *b, size_t n)
{
    const uint8_t *x = a, *y = b;
    uint8_t d = 0;
    size_t i;

    for (i = 0; i < n; i++)
        d |= (uint8_t)(x[i] ^ y[i]);
    return d == 0;
}

/* ------------------------------------------------------------------ */
/* AES-128                                                             */
/* ------------------------------------------------------------------ */

static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static uint8_t aes_xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
}

static uint32_t aes_subword(uint32_t w)
{
    return ((uint32_t)aes_sbox[(w >> 24) & 0xff] << 24) |
           ((uint32_t)aes_sbox[(w >> 16) & 0xff] << 16) |
           ((uint32_t)aes_sbox[(w >> 8) & 0xff] << 8) |
           (uint32_t)aes_sbox[w & 0xff];
}

void rw_aes128_init(rw_aes_key *k, const uint8_t key[16])
{
    static const uint32_t rcon[10] = {
        0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
        0x20000000, 0x40000000, 0x80000000, 0x1b000000, 0x36000000
    };
    int i;

    for (i = 0; i < 4; i++) {
        k->rk[i] = ((uint32_t)key[i * 4] << 24) |
                   ((uint32_t)key[i * 4 + 1] << 16) |
                   ((uint32_t)key[i * 4 + 2] << 8) | key[i * 4 + 3];
    }
    for (i = 4; i < 44; i++) {
        uint32_t t = k->rk[i - 1];

        if (i % 4 == 0) {
            t = (t << 8) | (t >> 24);
            t = aes_subword(t) ^ rcon[i / 4 - 1];
        }
        k->rk[i] = k->rk[i - 4] ^ t;
    }
}

static void aes_add_round_key(uint8_t s[16], const rw_aes_key *k, int round)
{
    int c;

    for (c = 0; c < 4; c++) {
        uint32_t w = k->rk[round * 4 + c];

        s[c * 4] ^= (uint8_t)(w >> 24);
        s[c * 4 + 1] ^= (uint8_t)(w >> 16);
        s[c * 4 + 2] ^= (uint8_t)(w >> 8);
        s[c * 4 + 3] ^= (uint8_t)w;
    }
}

void rw_aes128_encrypt_block(const rw_aes_key *k, const uint8_t in[16],
                             uint8_t out[16])
{
    uint8_t s[16], t[16];
    int r, i, row, col;

    memcpy(s, in, 16);
    aes_add_round_key(s, k, 0);
    for (r = 1; r <= 10; r++) {
        for (i = 0; i < 16; i++)
            s[i] = aes_sbox[s[i]];
        /* ShiftRows: state index = column*4 + row */
        for (row = 0; row < 4; row++)
            for (col = 0; col < 4; col++)
                t[col * 4 + row] = s[((col + row) % 4) * 4 + row];
        memcpy(s, t, 16);
        if (r != 10) {
            for (col = 0; col < 4; col++) {
                uint8_t a0 = s[col * 4], a1 = s[col * 4 + 1];
                uint8_t a2 = s[col * 4 + 2], a3 = s[col * 4 + 3];
                uint8_t x = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);

                s[col * 4] = (uint8_t)(a0 ^ x ^ aes_xtime((uint8_t)(a0 ^ a1)));
                s[col * 4 + 1] = (uint8_t)(a1 ^ x ^ aes_xtime((uint8_t)(a1 ^ a2)));
                s[col * 4 + 2] = (uint8_t)(a2 ^ x ^ aes_xtime((uint8_t)(a2 ^ a3)));
                s[col * 4 + 3] = (uint8_t)(a3 ^ x ^ aes_xtime((uint8_t)(a3 ^ a0)));
            }
        }
        aes_add_round_key(s, k, r);
    }
    memcpy(out, s, 16);
}

static void aes_ctr_block(const rw_aes_key *k, uint8_t ctr[16],
                          const uint8_t *in, uint8_t *out, size_t n)
{
    uint8_t ks[16];
    size_t i;

    while (n > 0) {
        size_t take = n > 16 ? 16 : n;

        rw_aes128_encrypt_block(k, ctr, ks);
        for (i = 0; i < take; i++)
            out[i] = (uint8_t)(in[i] ^ ks[i]);
        in += take;
        out += take;
        n -= take;
        for (int k = 15; k >= 0; k--) {
            if (++ctr[k] != 0)
                break;
        }
    }
}

void rw_aes128_ctr_xor(const uint8_t key[16], const uint8_t iv[16],
                       const uint8_t *in, uint8_t *out, size_t len)
{
    rw_aes_key k;
    uint8_t ctr[16];

    rw_aes128_init(&k, key);
    memcpy(ctr, iv, 16);
    aes_ctr_block(&k, ctr, in, out, len);
}

/* GCM uses the counter block J0 for the tag mask and inc32(J0) for data. */
static void ghash_mul(uint8_t out[16], const uint8_t x[16], const uint8_t y[16])
{
    uint8_t z[16], v[16];
    int i, j;
    uint8_t lsb;

    memset(z, 0, 16);
    memcpy(v, y, 16);
    for (i = 0; i < 128; i++) {
        if (x[i / 8] & (uint8_t)(0x80 >> (i % 8))) {
            for (j = 0; j < 16; j++)
                z[j] ^= v[j];
        }
        lsb = v[15] & 1;
        for (j = 15; j > 0; j--)
            v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
        v[0] >>= 1;
        if (lsb)
            v[0] ^= 0xe1;
    }
    memcpy(out, z, 16);
}

static void ghash_update(uint8_t y[16], const uint8_t h[16],
                         const uint8_t *data, size_t len)
{
    size_t i = 0;

    while (i < len) {
        uint8_t blk[16];
        size_t take = len - i > 16 ? 16 : len - i;
        int j;

        memset(blk, 0, 16);
        memcpy(blk, data + i, take);
        for (j = 0; j < 16; j++)
            y[j] ^= blk[j];
        ghash_mul(y, y, h);
        i += take;
    }
}

static void gcm_tag(const rw_aes_key *k, const uint8_t iv[12],
                    const uint8_t *aad, size_t aadlen, const uint8_t *ct,
                    size_t ctlen, uint8_t tag[16])
{
    uint8_t h[16], y[16], j0[16], lenblk[16], ks[16];
    uint64_t abits = (uint64_t)aadlen * 8, cbits = (uint64_t)ctlen * 8;
    int i;

    memset(h, 0, 16);
    rw_aes128_encrypt_block(k, h, h);
    memset(y, 0, 16);
    ghash_update(y, h, aad, aadlen);
    ghash_update(y, h, ct, ctlen);
    for (i = 0; i < 8; i++) {
        lenblk[i] = (uint8_t)(abits >> (56 - 8 * i));
        lenblk[8 + i] = (uint8_t)(cbits >> (56 - 8 * i));
    }
    for (i = 0; i < 16; i++)
        y[i] ^= lenblk[i];
    ghash_mul(y, y, h);
    memcpy(j0, iv, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    rw_aes128_encrypt_block(k, j0, ks);
    for (i = 0; i < 16; i++)
        tag[i] = (uint8_t)(y[i] ^ ks[i]);
}

static void gcm_ctr(const rw_aes_key *k, const uint8_t iv[12],
                    const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t ctr[16];

    memcpy(ctr, iv, 12);
    ctr[12] = 0; ctr[13] = 0; ctr[14] = 0; ctr[15] = 2;
    aes_ctr_block(k, ctr, in, out, len);
}

void rw_aes128_gcm_encrypt(const uint8_t key[16], const uint8_t iv[12],
                           const uint8_t *aad, size_t aadlen,
                           const uint8_t *pt, size_t ptlen, uint8_t *ct,
                           uint8_t tag[16])
{
    rw_aes_key k;

    rw_aes128_init(&k, key);
    gcm_ctr(&k, iv, pt, ct, ptlen);
    gcm_tag(&k, iv, aad, aadlen, ct, ptlen, tag);
}

int rw_aes128_gcm_decrypt(const uint8_t key[16], const uint8_t iv[12],
                          const uint8_t *aad, size_t aadlen,
                          const uint8_t *ct, size_t ctlen,
                          const uint8_t tag[16], uint8_t *pt)
{
    rw_aes_key k;
    uint8_t want[16];

    rw_aes128_init(&k, key);
    gcm_tag(&k, iv, aad, aadlen, ct, ctlen, want);
    if (!rw_ct_equal(want, tag, 16))
        return 0;
    gcm_ctr(&k, iv, ct, pt, ctlen);
    return 1;
}

/* ------------------------------------------------------------------ */
/* 256-bit modular arithmetic and NIST P-256                           */
/* ------------------------------------------------------------------ */

typedef struct {
    uint32_t v[8]; /* little-endian 32-bit limbs */
} fe;

static const fe P256_P = {{
    0xffffffffU, 0xffffffffU, 0xffffffffU, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000001U, 0xffffffffU
}};
static const fe P256_B = {{
    0x27d2604bU, 0x3bce3c3eU, 0xcc53b0f6U, 0x651d06b0U,
    0x769886bcU, 0xb3ebbd55U, 0xaa3a93e7U, 0x5ac635d8U
}};
static const fe P256_N = {{
    0xfc632551U, 0xf3b9cac2U, 0xa7179e84U, 0xbce6faadU,
    0xffffffffU, 0xffffffffU, 0x00000000U, 0xffffffffU
}};
static const fe P256_PM2 = {{
    0xfffffffdU, 0xffffffffU, 0xffffffffU, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000001U, 0xffffffffU
}};
static const fe P256_NM2 = {{
    0xfc63254fU, 0xf3b9cac2U, 0xa7179e84U, 0xbce6faadU,
    0xffffffffU, 0xffffffffU, 0x00000000U, 0xffffffffU
}};
static const fe P256_GX = {{
    0xd898c296U, 0xf4a13945U, 0x2deb33a0U, 0x77037d81U,
    0x63a440f2U, 0xf8bce6e5U, 0xe12c4247U, 0x6b17d1f2U
}};
static const fe P256_GY = {{
    0x37bf51f5U, 0xcbb64068U, 0x6b315eceU, 0x2bce3357U,
    0x7c0f9e16U, 0x8ee7eb4aU, 0xfe1a7f9bU, 0x4fe342e2U
}};

static void fe_zero(fe *r)
{
    memset(r, 0, sizeof(*r));
}

static int fe_is_zero(const fe *a)
{
    uint32_t x = 0;
    int i;

    for (i = 0; i < 8; i++)
        x |= a->v[i];
    return x == 0;
}

static int fe_cmp(const fe *a, const fe *b)
{
    int i;

    for (i = 7; i >= 0; i--) {
        if (a->v[i] != b->v[i])
            return a->v[i] > b->v[i] ? 1 : -1;
    }
    return 0;
}

static void fe_from_be(fe *r, const uint8_t in[32])
{
    int i;

    for (i = 0; i < 8; i++) {
        const uint8_t *p = in + 28 - 4 * i;

        r->v[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                  ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    }
}

static void fe_to_be(uint8_t out[32], const fe *a)
{
    int i;

    for (i = 0; i < 8; i++) {
        uint8_t *p = out + 28 - 4 * i;

        p[0] = (uint8_t)(a->v[i] >> 24);
        p[1] = (uint8_t)(a->v[i] >> 16);
        p[2] = (uint8_t)(a->v[i] >> 8);
        p[3] = (uint8_t)a->v[i];
    }
}

static void fe_sub_raw(fe *r, const fe *m)
{
    uint64_t borrow = 0;
    int i;

    for (i = 0; i < 8; i++) {
        uint64_t d = (uint64_t)r->v[i] - m->v[i] - borrow;

        r->v[i] = (uint32_t)d;
        borrow = (d >> 63) & 1;
    }
}

static void fe_add(fe *r, const fe *a, const fe *b, const fe *m)
{
    uint64_t carry = 0;
    int i;

    for (i = 0; i < 8; i++) {
        uint64_t s = (uint64_t)a->v[i] + b->v[i] + carry;

        r->v[i] = (uint32_t)s;
        carry = s >> 32;
    }
    if (carry || fe_cmp(r, m) >= 0)
        fe_sub_raw(r, m);
}

static void fe_sub(fe *r, const fe *a, const fe *b, const fe *m)
{
    uint64_t borrow = 0;
    uint64_t carry = 0;
    int i;

    for (i = 0; i < 8; i++) {
        uint64_t d = (uint64_t)a->v[i] - b->v[i] - borrow;

        r->v[i] = (uint32_t)d;
        borrow = (d >> 63) & 1;
    }
    if (borrow) {
        for (i = 0; i < 8; i++) {
            uint64_t s = (uint64_t)r->v[i] + m->v[i] + carry;

            r->v[i] = (uint32_t)s;
            carry = s >> 32;
        }
    }
}

static void fe_reduce_512(fe *r, const uint32_t t[16], const fe *m)
{
    int bit, i;

    memset(r, 0, sizeof(*r));
    for (bit = 511; bit >= 0; bit--) {
        uint32_t carry = (t[bit >> 5] >> (bit & 31)) & 1U;
        int over;

        for (i = 0; i < 8; i++) {
            uint32_t next = r->v[i] >> 31;

            r->v[i] = (r->v[i] << 1) | carry;
            carry = next;
        }
        over = carry != 0 || fe_cmp(r, m) >= 0;
        if (over)
            fe_sub_raw(r, m);
    }
}

static void fe_mul(fe *r, const fe *a, const fe *b, const fe *m)
{
    uint32_t t[16];
    int i, j;

    memset(t, 0, sizeof(t));
    for (i = 0; i < 8; i++) {
        uint64_t carry = 0;
        int k;

        for (j = 0; j < 8; j++) {
            uint64_t cur = (uint64_t)t[i + j] +
                           (uint64_t)a->v[i] * b->v[j] + carry;

            t[i + j] = (uint32_t)cur;
            carry = cur >> 32;
        }
        for (k = i + 8; carry && k < 16; k++) {
            uint64_t cur = (uint64_t)t[k] + carry;

            t[k] = (uint32_t)cur;
            carry = cur >> 32;
        }
    }
    fe_reduce_512(r, t, m);
}

static void fe_pow(fe *r, const fe *a, const fe *exp, const fe *m)
{
    fe acc, base;
    int bit;

    fe_zero(&acc);
    acc.v[0] = 1;
    base = *a;
    for (bit = 255; bit >= 0; bit--) {
        fe_mul(&acc, &acc, &acc, m);
        if ((exp->v[bit >> 5] >> (bit & 31)) & 1U)
            fe_mul(&acc, &acc, &base, m);
    }
    *r = acc;
}

static void fe_reduce_hash(fe *r, const uint8_t h[32], const fe *m)
{
    fe_from_be(r, h);
    if (fe_cmp(r, m) >= 0)
        fe_sub_raw(r, m);
}

static int scalar_ok(const fe *d)
{
    return !fe_is_zero(d) && fe_cmp(d, &P256_N) < 0;
}

static void fmul(fe *r, const fe *a, const fe *b)
{
    fe_mul(r, a, b, &P256_P);
}

static void fadd(fe *r, const fe *a, const fe *b)
{
    fe_add(r, a, b, &P256_P);
}

static void fsub(fe *r, const fe *a, const fe *b)
{
    fe_sub(r, a, b, &P256_P);
}

static void fsmall(fe *r, const fe *a, uint32_t k)
{
    fe kk;

    fe_zero(&kk);
    kk.v[0] = k;
    fmul(r, a, &kk);
}

typedef struct {
    fe x, y, z;
    int inf;
} jpoint;

static void point_inf(jpoint *p)
{
    fe_zero(&p->x);
    fe_zero(&p->y);
    fe_zero(&p->z);
    p->inf = 1;
}

static void point_double(jpoint *r, const jpoint *p)
{
    fe delta, gamma, beta, alpha, t1, t2, x3, y3, z3;

    if (p->inf || fe_is_zero(&p->y) || fe_is_zero(&p->z)) {
        point_inf(r);
        return;
    }
    fmul(&delta, &p->z, &p->z);       /* Z1^2 */
    fmul(&gamma, &p->y, &p->y);       /* Y1^2 */
    fmul(&beta, &p->x, &gamma);       /* X1*Y1^2 */
    fsub(&t1, &p->x, &delta);
    fadd(&t2, &p->x, &delta);
    fmul(&alpha, &t1, &t2);
    fsmall(&alpha, &alpha, 3);        /* 3*(X1-Z1^2)*(X1+Z1^2) */
    /* X3 = alpha^2 - 8*beta */
    fmul(&x3, &alpha, &alpha);
    fsmall(&t1, &beta, 8);
    fsub(&x3, &x3, &t1);
    /* Z3 = (Y1+Z1)^2 - gamma - delta */
    fadd(&t1, &p->y, &p->z);
    fmul(&z3, &t1, &t1);
    fsub(&z3, &z3, &gamma);
    fsub(&z3, &z3, &delta);
    /* Y3 = alpha*(4*beta - X3) - 8*gamma^2 */
    fsmall(&t1, &beta, 4);
    fsub(&t1, &t1, &x3);
    fmul(&t1, &alpha, &t1);
    fmul(&t2, &gamma, &gamma);
    fsmall(&t2, &t2, 8);
    fsub(&y3, &t1, &t2);
    if (fe_is_zero(&z3)) {
        point_inf(r);
        return;
    }
    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = 0;
}

static void point_add(jpoint *r, const jpoint *p, const jpoint *q)
{
    fe z1z1, z2z2, u1, u2, s1, s2, h, rr, hh, hhh, v, t, x3, y3, z3;

    if (p->inf) {
        *r = *q;
        return;
    }
    if (q->inf) {
        *r = *p;
        return;
    }
    fmul(&z1z1, &p->z, &p->z);
    fmul(&z2z2, &q->z, &q->z);
    fmul(&u1, &p->x, &z2z2);
    fmul(&u2, &q->x, &z1z1);
    fmul(&t, &q->z, &z2z2);
    fmul(&s1, &p->y, &t);
    fmul(&t, &p->z, &z1z1);
    fmul(&s2, &q->y, &t);
    fsub(&h, &u2, &u1);
    fsub(&rr, &s2, &s1);
    if (fe_is_zero(&h)) {
        if (fe_is_zero(&rr))
            point_double(r, p);
        else
            point_inf(r);
        return;
    }
    fmul(&hh, &h, &h);
    fmul(&hhh, &h, &hh);
    fmul(&v, &u1, &hh);
    /* X3 = R^2 - H^3 - 2*V */
    fmul(&x3, &rr, &rr);
    fsub(&x3, &x3, &hhh);
    fadd(&t, &v, &v);
    fsub(&x3, &x3, &t);
    /* Y3 = R*(V - X3) - S1*H^3 */
    fsub(&t, &v, &x3);
    fmul(&y3, &rr, &t);
    fmul(&t, &s1, &hhh);
    fsub(&y3, &y3, &t);
    /* Z3 = H*Z1*Z2 */
    fmul(&z3, &p->z, &q->z);
    fmul(&z3, &z3, &h);
    if (fe_is_zero(&z3)) {
        point_inf(r);
        return;
    }
    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = 0;
}

static void point_mul(jpoint *r, const jpoint *p, const fe *s)
{
    jpoint acc, base;
    int bit;

    point_inf(&acc);
    base = *p;
    for (bit = 255; bit >= 0; bit--) {
        point_double(&acc, &acc);
        if ((s->v[bit >> 5] >> (bit & 31)) & 1U)
            point_add(&acc, &acc, &base);
    }
    *r = acc;
}

static void point_generator(jpoint *g)
{
    g->x = P256_GX;
    g->y = P256_GY;
    fe_zero(&g->z);
    g->z.v[0] = 1;
    g->inf = 0;
}

static int point_to_affine(fe *x, fe *y, const jpoint *p)
{
    fe zi, zi2, zi3;

    if (p->inf || fe_is_zero(&p->z))
        return 0;
    fe_pow(&zi, &p->z, &P256_PM2, &P256_P);
    fmul(&zi2, &zi, &zi);
    fmul(&zi3, &zi2, &zi);
    fmul(x, &p->x, &zi2);
    if (y != NULL)
        fmul(y, &p->y, &zi3);
    return 1;
}

static int p256_pub_from_fe(const fe *d, fe *qx, fe *qy)
{
    jpoint g, q;

    if (!scalar_ok(d))
        return 0;
    point_generator(&g);
    point_mul(&q, &g, d);
    if (!point_to_affine(qx, qy, &q))
        return 0;
    return 1;
}

int rw_p256_pubkey(const uint8_t priv[32], uint8_t pub[64])
{
    fe d, qx, qy;

    fe_from_be(&d, priv);
    if (!p256_pub_from_fe(&d, &qx, &qy))
        return 0;
    fe_to_be(pub, &qx);
    fe_to_be(pub + 32, &qy);
    return 1;
}

int rw_p256_keygen(uint8_t priv[32], uint8_t pub[64])
{
    uint8_t b[32];
    fe d;
    int tries;

    for (tries = 0; tries < 64; tries++) {
        rw_random(b, sizeof(b));
        fe_from_be(&d, b);
        if (!scalar_ok(&d))
            continue;
        if (p256_pub_from_fe(&d, &(fe){0}, &(fe){0}) == 0)
            continue;
        fe_to_be(priv, &d);
        return rw_p256_pubkey(priv, pub);
    }
    return 0;
}

/* Raw ECDSA signature: r_be and s_be are 32-byte big-endian scalars. */
static int ecdsa_sign_raw(const fe *d, const uint8_t hash[32], uint8_t r_be[32],
                          uint8_t s_be[32])
{
    fe z, r, s, k, kinv, tmp, qx, qy, kz, kzi, x;
    jpoint kg, g;
    uint8_t kb[32];
    int tries;

    fe_reduce_hash(&z, hash, &P256_N);
    point_generator(&g);
    for (tries = 0; tries < 64; tries++) {
        rw_random(kb, sizeof(kb));
        fe_from_be(&k, kb);
        if (!scalar_ok(&k))
            continue;
        point_mul(&kg, &g, &k);
        if (kg.inf || fe_is_zero(&kg.z))
            continue;
        /* affine x = X / Z^2 (only x is needed) */
        fe_pow(&kzi, &kg.z, &P256_PM2, &P256_P);
        fmul(&kz, &kzi, &kzi);
        fmul(&x, &kg.x, &kz);
        if (fe_cmp(&x, &P256_N) >= 0)
            fe_sub_raw(&x, &P256_N);
        r = x;
        if (fe_is_zero(&r))
            continue;
        /* s = k^-1 * (z + r*d) mod n */
        fe_mul(&tmp, &r, d, &P256_N);
        fe_add(&tmp, &z, &tmp, &P256_N);
        fe_pow(&kinv, &k, &P256_NM2, &P256_N);
        fe_mul(&s, &kinv, &tmp, &P256_N);
        if (fe_is_zero(&s))
            continue;
        fe_to_be(r_be, &r);
        fe_to_be(s_be, &s);
        (void)qx;
        (void)qy;
        return 1;
    }
    return 0;
}

static int ecdsa_verify_raw_fe(const fe *qx, const fe *qy, const fe *r,
                               const fe *s, const uint8_t hash[32])
{
    fe z, w, u1, u2, v, x, y, lhs, rhs, t, w2, x3;
    jpoint q, g, a, b, sum;

    if (fe_is_zero(r) || fe_cmp(r, &P256_N) >= 0)
        return 0;
    if (fe_is_zero(s) || fe_cmp(s, &P256_N) >= 0)
        return 0;
    /* Check the public key is on the curve y^2 = x^3 - 3x + b over F_p. */
    if (fe_cmp(qx, &P256_P) >= 0 || fe_cmp(qy, &P256_P) >= 0)
        return 0;
    fmul(&lhs, qy, qy);
    fmul(&w2, qx, qx);
    fmul(&x3, &w2, qx);
    fsmall(&t, qx, 3);
    fsub(&rhs, &x3, &t);
    fadd(&rhs, &rhs, &P256_B);
    if (fe_cmp(&lhs, &rhs) != 0)
        return 0;
    fe_reduce_hash(&z, hash, &P256_N);
    fe_pow(&w, s, &P256_NM2, &P256_N);
    fe_mul(&u1, &z, &w, &P256_N);
    fe_mul(&u2, r, &w, &P256_N);
    point_generator(&g);
    /* Q in affine coordinates: Z = 1. */
    q.x = *qx;
    q.y = *qy;
    fe_zero(&q.z);
    q.z.v[0] = 1;
    q.inf = 0;
    point_mul(&a, &g, &u1);
    point_mul(&b, &q, &u2);
    point_add(&sum, &a, &b);
    if (sum.inf || fe_is_zero(&sum.z))
        return 0;
    if (!point_to_affine(&x, &y, &sum))
        return 0;
    v = x;
    if (fe_cmp(&v, &P256_N) >= 0)
        fe_sub_raw(&v, &P256_N);
    return fe_cmp(&v, r) == 0;
}

int rw_p256_ecdsa_sign_hash(const uint8_t priv[32], const uint8_t hash[32],
                            uint8_t sig_der[80], size_t *siglen)
{
    fe d;
    uint8_t r[32], s[32];

    fe_from_be(&d, priv);
    if (!scalar_ok(&d))
        return 0;
    if (!ecdsa_sign_raw(&d, hash, r, s))
        return 0;
    return rw_ecdsa_raw_to_der(r, s, sig_der, siglen);
}

int rw_p256_ecdsa_sign(const uint8_t priv[32], const uint8_t *msg,
                       size_t msglen, uint8_t sig_der[80], size_t *siglen)
{
    uint8_t h[32];
    rw_sha256_ctx c;

    rw_sha256_init(&c);
    rw_sha256_update(&c, msg, msglen);
    rw_sha256_final(&c, h);
    return rw_p256_ecdsa_sign_hash(priv, h, sig_der, siglen);
}

int rw_p256_ecdsa_verify_raw(const uint8_t pub[64], const uint8_t hash[32],
                             const uint8_t r_be[32], const uint8_t s_be[32])
{
    fe qx, qy, r, s;

    fe_from_be(&qx, pub);
    fe_from_be(&qy, pub + 32);
    fe_from_be(&r, r_be);
    fe_from_be(&s, s_be);
    return ecdsa_verify_raw_fe(&qx, &qy, &r, &s, hash);
}

int rw_p256_ecdsa_verify_hash(const uint8_t pub[64], const uint8_t hash[32],
                              const uint8_t *sig_der, size_t siglen)
{
    uint8_t r[32], s[32];

    if (!rw_ecdsa_der_to_raw(sig_der, siglen, r, s))
        return 0;
    return rw_p256_ecdsa_verify_raw(pub, hash, r, s);
}

int rw_p256_ecdsa_verify(const uint8_t pub[64], const uint8_t *msg,
                         size_t msglen, const uint8_t *sig_der, size_t siglen)
{
    uint8_t h[32];
    rw_sha256_ctx c;

    rw_sha256_init(&c);
    rw_sha256_update(&c, msg, msglen);
    rw_sha256_final(&c, h);
    return rw_p256_ecdsa_verify_hash(pub, h, sig_der, siglen);
}

static int der_int_to_raw(const uint8_t *p, size_t len, uint8_t out[32])
{
    if (len == 0 || len > 33)
        return 0;
    if (len > 1 && p[0] == 0) {
        if (!(p[1] & 0x80))
            return 0;
        p++;
        len--;
    } else if (p[0] & 0x80) {
        return 0; /* negative */
    }
    if (len > 32)
        return 0;
    memset(out, 0, 32);
    memcpy(out + 32 - len, p, len);
    return 1;
}

int rw_ecdsa_der_to_raw(const uint8_t *der, size_t derlen, uint8_t r[32],
                        uint8_t s[32])
{
    size_t pos = 0, len, rl, sl;

    if (derlen < 8 || der[0] != 0x30)
        return 0;
    pos = 1;
    if (der[pos] & 0x80) {
        size_t nb = der[pos] & 0x7f, i;
        size_t l = 0;

        if (nb == 0 || nb > 2 || pos + 1 + nb > derlen)
            return 0;
        for (i = 0; i < nb; i++)
            l = (l << 8) | der[pos + 1 + i];
        pos += 1 + nb;
        len = l;
    } else {
        len = der[pos++];
    }
    if (pos + len != derlen)
        return 0;
    if (pos + 2 > derlen || der[pos] != 0x02)
        return 0;
    rl = der[pos + 1];
    pos += 2;
    if (pos + rl + 2 > derlen || der[pos + rl] != 0x02)
        return 0;
    sl = der[pos + rl + 1];
    if (pos + rl + 2 + sl != derlen)
        return 0;
    if (!der_int_to_raw(der + pos, rl, r))
        return 0;
    if (!der_int_to_raw(der + pos + rl + 2, sl, s))
        return 0;
    return 1;
}

int rw_ecdsa_raw_to_der(const uint8_t r[32], const uint8_t s[32],
                        uint8_t der[80], size_t *derlen)
{
    uint8_t rb[33], sb[33], body[72];
    size_t rl = 32, sl = 32, bl = 0;

    while (rl > 1 && r[32 - rl] == 0)
        rl--;
    while (sl > 1 && s[32 - sl] == 0)
        sl--;
    if (r[32 - rl] & 0x80) {
        rb[0] = 0;
        memcpy(rb + 1, r + 32 - rl, rl);
        rl++;
    } else {
        memcpy(rb, r + 32 - rl, rl);
    }
    if (s[32 - sl] & 0x80) {
        sb[0] = 0;
        memcpy(sb + 1, s + 32 - sl, sl);
        sl++;
    } else {
        memcpy(sb, s + 32 - sl, sl);
    }
    body[bl++] = 0x02;
    body[bl++] = (uint8_t)rl;
    memcpy(body + bl, rb, rl);
    bl += rl;
    body[bl++] = 0x02;
    body[bl++] = (uint8_t)sl;
    memcpy(body + bl, sb, sl);
    bl += sl;
    if (bl + 2 > 80)
        return 0;
    der[0] = 0x30;
    der[1] = (uint8_t)bl;
    memcpy(der + 2, body, bl);
    *derlen = bl + 2;
    return 1;
}

/* ------------------------------------------------------------------ */
/* Curve25519 (X25519) and Ed25519                                     */
/* ------------------------------------------------------------------ */

typedef int64_t gf[16];

static const gf gf0 = {0};
static const gf gf1 = {1};
static const gf gf121665 = {0xDB41, 1};
static const gf gfD = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
static const gf gfD2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static const gf gfX = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const gf gfY = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
static const gf gfI = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

static void gf_set(gf r, const gf a)
{
    int i;

    for (i = 0; i < 16; i++)
        r[i] = a[i];
}

static void gf_carry(gf o)
{
    int i;

    for (i = 0; i < 16; i++) {
        int64_t c;

        o[i] += (int64_t)1 << 16;
        c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536;
    }
}

static void gf_sel(gf p, gf q, int b)
{
    int64_t c = ~(int64_t)(b - 1);
    int i;

    for (i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);

        p[i] ^= t;
        q[i] ^= t;
    }
}

static void gf_pack(uint8_t *o, const gf n)
{
    gf m, t;
    int i, j, b;

    for (i = 0; i < 16; i++)
        t[i] = n[i];
    gf_carry(t);
    gf_carry(t);
    gf_carry(t);
    for (j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        gf_sel(t, m, 1 - b);
    }
    for (i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static int gf_neq(const gf a, const gf b)
{
    uint8_t c[32], d[32];

    gf_pack(c, a);
    gf_pack(d, b);
    return !rw_ct_equal(c, d, 32);
}

static int gf_par(const gf a)
{
    uint8_t d[32];

    gf_pack(d, a);
    return d[0] & 1;
}

static void gf_unpack(gf o, const uint8_t *n)
{
    int i;

    for (i = 0; i < 16; i++)
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void gf_add(gf o, const gf a, const gf b)
{
    int i;

    for (i = 0; i < 16; i++)
        o[i] = a[i] + b[i];
}

static void gf_sub(gf o, const gf a, const gf b)
{
    int i;

    for (i = 0; i < 16; i++)
        o[i] = a[i] - b[i];
}

static void gf_mul(gf o, const gf a, const gf b)
{
    int64_t t[31];
    int i, j;

    for (i = 0; i < 31; i++)
        t[i] = 0;
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; i++)
        o[i] = t[i];
    gf_carry(o);
    gf_carry(o);
}

static void gf_sq(gf o, const gf a)
{
    gf_mul(o, a, a);
}

static void gf_inv(gf o, const gf i)
{
    gf c;
    int a;

    for (a = 0; a < 16; a++)
        c[a] = i[a];
    for (a = 253; a >= 0; a--) {
        gf_sq(c, c);
        if (a != 2 && a != 4)
            gf_mul(c, c, i);
    }
    for (a = 0; a < 16; a++)
        o[a] = c[a];
}

static void gf_pow2523(gf o, const gf i)
{
    gf c;
    int a;

    for (a = 0; a < 16; a++)
        c[a] = i[a];
    for (a = 250; a >= 0; a--) {
        gf_sq(c, c);
        if (a != 1)
            gf_mul(c, c, i);
    }
    for (a = 0; a < 16; a++)
        o[a] = c[a];
}

int rw_x25519(uint8_t out[32], const uint8_t scalar[32],
              const uint8_t point[32])
{
    uint8_t z[32];
    int64_t x[80];
    gf a, b, c, d, e, f;
    int i;
    int64_t r;

    for (i = 0; i < 31; i++)
        z[i] = scalar[i];
    z[31] = (uint8_t)((scalar[31] & 127) | 64);
    z[0] &= 248;
    gf_unpack(x, point);
    for (i = 0; i < 16; i++) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;
    for (i = 254; i >= 0; --i) {
        r = (z[i >> 3] >> (i & 7)) & 1;
        gf_sel(a, b, (int)r);
        gf_sel(c, d, (int)r);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_add(c, b, d);
        gf_sub(b, b, d);
        gf_sq(d, e);
        gf_sq(f, a);
        gf_mul(a, c, a);
        gf_mul(c, b, e);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_sq(b, a);
        gf_sub(c, d, f);
        gf_mul(a, c, gf121665);
        gf_add(a, a, d);
        gf_mul(c, c, a);
        gf_mul(a, d, f);
        gf_mul(d, b, x);
        gf_sq(b, e);
        gf_sel(a, b, (int)r);
        gf_sel(c, d, (int)r);
    }
    for (i = 0; i < 16; i++) {
        x[i + 16] = a[i];
        x[i + 32] = c[i];
        x[i + 48] = b[i];
        x[i + 64] = d[i];
    }
    gf_inv(x + 32, x + 32);
    gf_mul(x + 16, x + 16, x + 32);
    gf_pack(out, x + 16);
    return 0;
}

int rw_x25519_base(uint8_t out[32], const uint8_t scalar[32])
{
    uint8_t base[32];

    memset(base, 0, sizeof(base));
    base[0] = 9;
    return rw_x25519(out, scalar, base);
}

/* Extended Edwards coordinates p[0..3] = X, Y, Z, T. */
static void ed_add(gf p[4], gf q[4])
{
    gf a, b, c, d, t, e, f, g, h;

    gf_sub(a, p[1], p[0]);
    gf_sub(t, q[1], q[0]);
    gf_mul(a, a, t);
    gf_add(b, p[0], p[1]);
    gf_add(t, q[0], q[1]);
    gf_mul(b, b, t);
    gf_mul(c, p[3], q[3]);
    gf_mul(c, c, gfD2);
    gf_mul(d, p[2], q[2]);
    gf_add(d, d, d);
    gf_sub(e, b, a);
    gf_sub(f, d, c);
    gf_add(g, d, c);
    gf_add(h, b, a);
    gf_mul(p[0], e, f);
    gf_mul(p[1], h, g);
    gf_mul(p[2], g, f);
    gf_mul(p[3], e, h);
}

static void ed_cswap(gf p[4], gf q[4], uint8_t b)
{
    int i;

    for (i = 0; i < 4; i++)
        gf_sel(p[i], q[i], b);
}

static void ed_pack(uint8_t *r, gf p[4])
{
    gf tx, ty, zi;

    gf_inv(zi, p[2]);
    gf_mul(tx, p[0], zi);
    gf_mul(ty, p[1], zi);
    gf_pack(r, ty);
    r[31] ^= (uint8_t)(gf_par(tx) << 7);
}

static void ed_scalarmult(gf p[4], gf q[4], const uint8_t *s)
{
    int i;

    gf_set(p[0], gf0);
    gf_set(p[1], gf1);
    gf_set(p[2], gf1);
    gf_set(p[3], gf0);
    for (i = 255; i >= 0; --i) {
        uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1);

        ed_cswap(p, q, b);
        ed_add(q, p);
        ed_add(p, p);
        ed_cswap(p, q, b);
    }
}

static void ed_scalarbase(gf p[4], const uint8_t *s)
{
    gf q[4];

    gf_set(q[0], gfX);
    gf_set(q[1], gfY);
    gf_set(q[2], gf1);
    gf_mul(q[3], gfX, gfY);
    ed_scalarmult(p, q, s);
}

/* Group order L = 2^252 + 27742317777372353535851937790883648493. */
static const fe ED_L = {{
    0x5cf5d3edU, 0x5812631aU, 0xa2f79cd6U, 0x14def9deU,
    0x00000000U, 0x00000000U, 0x00000000U, 0x10000000U
}};

/* 2^256 mod L, for reducing a 512-bit hash. */
static const fe ED_2P256_MOD_L = {{
    0x8d98951dU, 0xd6ec3174U, 0x737dcf70U, 0xc6ef5bf4U,
    0xfffffffeU, 0xffffffffU, 0xffffffffU, 0x0fffffffU
}};

static void ed_scalar_load(fe *r, const uint8_t in[32])
{
    int i;

    for (i = 0; i < 8; i++) {
        r->v[i] = (uint32_t)in[4 * i] | ((uint32_t)in[4 * i + 1] << 8) |
                  ((uint32_t)in[4 * i + 2] << 16) |
                  ((uint32_t)in[4 * i + 3] << 24);
    }
    while (fe_cmp(r, &ED_L) >= 0)
        fe_sub_raw(r, &ED_L);
}

static void ed_scalar_store(uint8_t out[32], const fe *a)
{
    int i;

    for (i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)a->v[i];
        out[4 * i + 1] = (uint8_t)(a->v[i] >> 8);
        out[4 * i + 2] = (uint8_t)(a->v[i] >> 16);
        out[4 * i + 3] = (uint8_t)(a->v[i] >> 24);
    }
}

static void ed_scalar_reduce512(fe *r, const uint8_t h[64])
{
    fe lo, hi, tmp;

    ed_scalar_load(&lo, h);
    ed_scalar_load(&hi, h + 32);
    fe_mul(&tmp, &hi, &ED_2P256_MOD_L, &ED_L);
    fe_add(&tmp, &tmp, &lo, &ED_L);
    *r = tmp;
}

int rw_ed25519_pubkey(const uint8_t seed[32], uint8_t pub[32])
{
    uint8_t d[64];
    gf p[4];
    rw_sha512_ctx c;

    rw_sha512_init(&c);
    rw_sha512_update(&c, seed, 32);
    rw_sha512_final(&c, d);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;
    ed_scalarbase(p, d);
    ed_pack(pub, p);
    return 1;
}

int rw_ed25519_sign(const uint8_t seed[32], const uint8_t *msg, size_t msglen,
                    uint8_t sig[64])
{
    uint8_t d[64], h[64], r[64];
    uint8_t *buf = NULL;
    gf p[4];
    fe ri, hi, di, prod, si;
    rw_sha512_ctx c;

    rw_sha512_init(&c);
    rw_sha512_update(&c, seed, 32);
    rw_sha512_final(&c, d);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;

    buf = malloc(msglen + 64);
    if (buf == NULL)
        return 0;
    memcpy(buf + 64, msg, msglen);
    memcpy(buf + 32, d + 32, 32);
    rw_sha512_init(&c);
    rw_sha512_update(&c, buf + 32, msglen + 32);
    rw_sha512_final(&c, r);
    ed_scalar_reduce512(&ri, r);
    ed_scalar_store(r, &ri);
    ed_scalarbase(p, r);
    ed_pack(sig, p);

    {
        uint8_t pk[32];

        ed_scalarbase(p, d);
        ed_pack(pk, p);
        memcpy(buf, sig, 32);        /* R */
        memcpy(buf + 32, pk, 32);    /* A */
    }
    rw_sha512_init(&c);
    rw_sha512_update(&c, buf, msglen + 64);
    rw_sha512_final(&c, h);
    ed_scalar_reduce512(&hi, h);
    ed_scalar_load(&di, d);
    fe_mul(&prod, &hi, &di, &ED_L);
    fe_add(&si, &prod, &ri, &ED_L);
    ed_scalar_store(sig + 32, &si);
    free(buf);
    return 1;
}

static int ed_unpackneg(gf r[4], const uint8_t p[32])
{
    gf t, chk, num, den, den2, den4, den6;

    gf_set(r[2], gf1);
    gf_unpack(r[1], p);
    gf_sq(num, r[1]);
    gf_mul(den, num, gfD);
    gf_sub(num, num, r[2]);
    gf_add(den, r[2], den);

    gf_sq(den2, den);
    gf_sq(den4, den2);
    gf_mul(den6, den4, den2);
    gf_mul(t, den6, num);
    gf_mul(t, t, den);

    gf_pow2523(t, t);
    gf_mul(t, t, num);
    gf_mul(t, t, den);
    gf_mul(t, t, den);
    gf_mul(r[0], t, den);

    gf_sq(chk, r[0]);
    gf_mul(chk, chk, den);
    if (gf_neq(chk, num))
        gf_mul(r[0], r[0], gfI);

    gf_sq(chk, r[0]);
    gf_mul(chk, chk, den);
    if (gf_neq(chk, num))
        return -1;

    if (gf_par(r[0]) == (p[31] >> 7))
        gf_sub(r[0], gf0, r[0]);

    gf_mul(r[3], r[0], r[1]);
    return 0;
}

int rw_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t msglen,
                      const uint8_t sig[64])
{
    gf p[4], q[4];
    uint8_t t[32], h[64], hred[32];
    uint8_t *buf;
    fe hi;
    rw_sha512_ctx c;

    if (ed_unpackneg(q, pub))
        return 0;
    buf = malloc(msglen + 64);
    if (buf == NULL)
        return 0;
    memcpy(buf, sig, 32);
    memcpy(buf + 32, pub, 32);
    memcpy(buf + 64, msg, msglen);
    rw_sha512_init(&c);
    rw_sha512_update(&c, buf, msglen + 64);
    rw_sha512_final(&c, h);
    ed_scalar_reduce512(&hi, h);
    ed_scalar_store(hred, &hi);
    ed_scalarmult(p, q, hred);
    ed_scalarbase(q, sig + 32);
    ed_add(p, q);
    ed_pack(t, p);
    free(buf);
    return rw_ct_equal(sig, t, 32);
}

void rw_random(void *buf, size_t n)
{
    if (rw_random_bytes(buf, n) != 0) {
        /* Fatal for TLS/SSH: never fall back to predictable bytes. */
        abort();
    }
}

/* ------------------------------------------------------------------ */
/* ChaCha20-Poly1305, BLAKE2s, HMAC-BLAKE2s, SipHash-2-4 (WireGuard)   */
/* ------------------------------------------------------------------ */

static uint32_t ld32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void st32le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint64_t ld64le(const uint8_t *p)
{
    return (uint64_t)ld32le(p) | ((uint64_t)ld32le(p + 4) << 32);
}

static void st64le(uint8_t *p, uint64_t v)
{
    st32le(p, (uint32_t)v);
    st32le(p + 4, (uint32_t)(v >> 32));
}

static uint32_t lrot32(uint32_t x, int n)
{
    return (x << n) | (x >> (32 - n));
}

static uint64_t lrot64_32(uint64_t x, int n)
{
    return (x << n) | (x >> (64 - n));
}

static uint32_t rrot32(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

/* ---- ChaCha20 ---- */

#define CHACHA_QR(a, b, c, d)                                               \
    do {                                                                    \
        a += b; d ^= a; d = lrot32(d, 16);                                  \
        c += d; b ^= c; b = lrot32(b, 12);                                  \
        a += b; d ^= a; d = lrot32(d, 8);                                   \
        c += d; b ^= c; b = lrot32(b, 7);                                   \
    } while (0)

static void chacha20_block(const uint8_t key[32], const uint8_t nonce[12],
                           uint32_t counter, uint8_t out[64])
{
    uint32_t st[16], x[16];
    int i;

    st[0] = 0x61707865u;
    st[1] = 0x3320646eu;
    st[2] = 0x79622d32u;
    st[3] = 0x6b206574u;
    for (i = 0; i < 8; i++)
        st[4 + i] = ld32le(key + 4 * i);
    st[12] = counter;
    st[13] = ld32le(nonce);
    st[14] = ld32le(nonce + 4);
    st[15] = ld32le(nonce + 8);
    memcpy(x, st, sizeof(x));
    for (i = 0; i < 10; i++) {
        CHACHA_QR(x[0], x[4], x[8], x[12]);
        CHACHA_QR(x[1], x[5], x[9], x[13]);
        CHACHA_QR(x[2], x[6], x[10], x[14]);
        CHACHA_QR(x[3], x[7], x[11], x[15]);
        CHACHA_QR(x[0], x[5], x[10], x[15]);
        CHACHA_QR(x[1], x[6], x[11], x[12]);
        CHACHA_QR(x[2], x[7], x[8], x[13]);
        CHACHA_QR(x[3], x[4], x[9], x[14]);
    }
    for (i = 0; i < 16; i++)
        st32le(out + 4 * i, x[i] + st[i]);
}

static void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                         uint32_t counter, const uint8_t *in, uint8_t *out,
                         size_t len)
{
    uint8_t block[64];
    size_t off = 0;

    while (off < len) {
        size_t n = len - off, i;
        if (n > 64)
            n = 64;
        chacha20_block(key, nonce, counter++, block);
        for (i = 0; i < n; i++)
            out[off + i] = (uint8_t)(in[off + i] ^ block[i]);
        off += n;
    }
}

/* ---- Poly1305 (5 x 26-bit limbs, portable 32-bit arithmetic) ---- */

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t buf[16];
    size_t leftover;
} rw_poly1305_ctx;

static void poly1305_init(rw_poly1305_ctx *ctx, const uint8_t key[32])
{
    ctx->r[0] = ld32le(key + 0) & 0x3ffffffu;
    ctx->r[1] = (ld32le(key + 3) >> 2) & 0x3ffff03u;
    ctx->r[2] = (ld32le(key + 6) >> 4) & 0x3ffc0ffu;
    ctx->r[3] = (ld32le(key + 9) >> 6) & 0x3f03fffu;
    ctx->r[4] = (ld32le(key + 12) >> 8) & 0x00fffffu;
    memset(ctx->h, 0, sizeof(ctx->h));
    ctx->pad[0] = ld32le(key + 16);
    ctx->pad[1] = ld32le(key + 20);
    ctx->pad[2] = ld32le(key + 24);
    ctx->pad[3] = ld32le(key + 28);
    ctx->leftover = 0;
}

static void poly1305_blocks(rw_poly1305_ctx *ctx, const uint8_t *m,
                            size_t bytes, uint32_t hibit)
{
    uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2],
             r3 = ctx->r[3], r4 = ctx->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2],
             h3 = ctx->h[3], h4 = ctx->h[4];

    while (bytes >= 16) {
        uint64_t d0, d1, d2, d3, d4;
        uint32_t c;

        h0 += ld32le(m + 0) & 0x3ffffffu;
        h1 += (ld32le(m + 3) >> 2) & 0x3ffffffu;
        h2 += (ld32le(m + 6) >> 4) & 0x3ffffffu;
        h3 += (ld32le(m + 9) >> 6) & 0x3ffffffu;
        h4 += (ld32le(m + 12) >> 8) | hibit;

        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 +
             (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 +
             (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
             (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
             (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
             (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        c = (uint32_t)(d0 >> 26);
        h0 = (uint32_t)d0 & 0x3ffffffu;
        d1 += c;
        c = (uint32_t)(d1 >> 26);
        h1 = (uint32_t)d1 & 0x3ffffffu;
        d2 += c;
        c = (uint32_t)(d2 >> 26);
        h2 = (uint32_t)d2 & 0x3ffffffu;
        d3 += c;
        c = (uint32_t)(d3 >> 26);
        h3 = (uint32_t)d3 & 0x3ffffffu;
        d4 += c;
        c = (uint32_t)(d4 >> 26);
        h4 = (uint32_t)d4 & 0x3ffffffu;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffffu;
        h1 += c;
        m += 16;
        bytes -= 16;
    }
    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
    ctx->h[3] = h3;
    ctx->h[4] = h4;
}

static void poly1305_update(rw_poly1305_ctx *ctx, const uint8_t *m,
                            size_t bytes)
{
    if (ctx->leftover) {
        size_t want = 16 - ctx->leftover;
        if (want > bytes)
            want = bytes;
        memcpy(ctx->buf + ctx->leftover, m, want);
        bytes -= want;
        m += want;
        ctx->leftover += want;
        if (ctx->leftover < 16)
            return;
        poly1305_blocks(ctx, ctx->buf, 16, (uint32_t)1 << 24);
        ctx->leftover = 0;
    }
    if (bytes >= 16) {
        size_t want = bytes & ~(size_t)15;
        poly1305_blocks(ctx, m, want, (uint32_t)1 << 24);
        m += want;
        bytes -= want;
    }
    if (bytes) {
        memcpy(ctx->buf, m, bytes);
        ctx->leftover = bytes;
    }
}

static void poly1305_finish(rw_poly1305_ctx *ctx, uint8_t mac[16])
{
    uint32_t h0, h1, h2, h3, h4, g0, g1, g2, g3, g4, c, mask;
    uint64_t f;

    if (ctx->leftover) {
        size_t i = ctx->leftover;
        ctx->buf[i++] = 1;
        for (; i < 16; i++)
            ctx->buf[i] = 0;
        poly1305_blocks(ctx, ctx->buf, 16, 0);
    }
    h0 = ctx->h[0];
    h1 = ctx->h[1];
    h2 = ctx->h[2];
    h3 = ctx->h[3];
    h4 = ctx->h[4];

    c = h1 >> 26;
    h1 &= 0x3ffffffu;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ffffffu;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ffffffu;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ffffffu;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ffffffu;
    h1 += c;

    g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x3ffffffu;
    g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x3ffffffu;
    g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x3ffffffu;
    g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x3ffffffu;
    g4 = h4 + c - (1u << 26);

    mask = (g4 >> 31) - 1;
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0 | (h1 << 26));
    h1 = ((h1 >> 6) | (h2 << 20));
    h2 = ((h2 >> 12) | (h3 << 14));
    h3 = ((h3 >> 18) | (h4 << 8));

    f = (uint64_t)h0 + ctx->pad[0];
    h0 = (uint32_t)f;
    f = (uint64_t)h1 + ctx->pad[1] + (f >> 32);
    h1 = (uint32_t)f;
    f = (uint64_t)h2 + ctx->pad[2] + (f >> 32);
    h2 = (uint32_t)f;
    f = (uint64_t)h3 + ctx->pad[3] + (f >> 32);
    h3 = (uint32_t)f;

    st32le(mac + 0, h0);
    st32le(mac + 4, h1);
    st32le(mac + 8, h2);
    st32le(mac + 12, h3);
}

void rw_chacha20_poly1305_encrypt(const uint8_t key[32],
                                  const uint8_t nonce[12],
                                  const uint8_t *aad, size_t aadlen,
                                  const uint8_t *pt, size_t ptlen,
                                  uint8_t *ct, uint8_t tag[16])
{
    static const uint8_t zeros[16];
    uint8_t block0[64], lens[16];
    rw_poly1305_ctx p;

    chacha20_block(key, nonce, 0, block0);
    if (ptlen)
        chacha20_xor(key, nonce, 1, pt, ct, ptlen);
    poly1305_init(&p, block0);
    poly1305_update(&p, aad, aadlen);
    if (aadlen & 15)
        poly1305_update(&p, zeros, 16 - (aadlen & 15));
    poly1305_update(&p, ct, ptlen);
    if (ptlen & 15)
        poly1305_update(&p, zeros, 16 - (ptlen & 15));
    st64le(lens, (uint64_t)aadlen);
    st64le(lens + 8, (uint64_t)ptlen);
    poly1305_update(&p, lens, 16);
    poly1305_finish(&p, tag);
}

int rw_chacha20_poly1305_decrypt(const uint8_t key[32],
                                 const uint8_t nonce[12],
                                 const uint8_t *aad, size_t aadlen,
                                 const uint8_t *ct, size_t ctlen,
                                 const uint8_t tag[16], uint8_t *pt)
{
    static const uint8_t zeros[16];
    uint8_t block0[64], lens[16], want[16];
    rw_poly1305_ctx p;

    chacha20_block(key, nonce, 0, block0);
    poly1305_init(&p, block0);
    poly1305_update(&p, aad, aadlen);
    if (aadlen & 15)
        poly1305_update(&p, zeros, 16 - (aadlen & 15));
    poly1305_update(&p, ct, ctlen);
    if (ctlen & 15)
        poly1305_update(&p, zeros, 16 - (ctlen & 15));
    st64le(lens, (uint64_t)aadlen);
    st64le(lens + 8, (uint64_t)ctlen);
    poly1305_update(&p, lens, 16);
    poly1305_finish(&p, want);
    if (!rw_ct_equal(want, tag, 16))
        return 0;
    if (ctlen)
        chacha20_xor(key, nonce, 1, ct, pt, ctlen);
    return 1;
}

/* ---- BLAKE2s (RFC 7693) ---- */

static const uint32_t blake2s_iv[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

static const uint8_t blake2s_sigma[10][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}
};

#define B2S_G(v, a, b, c, d, x, y)                                          \
    do {                                                                    \
        v[a] = v[a] + v[b] + x;                                             \
        v[d] = rrot32(v[d] ^ v[a], 16);                                     \
        v[c] = v[c] + v[d];                                                 \
        v[b] = rrot32(v[b] ^ v[c], 12);                                     \
        v[a] = v[a] + v[b] + y;                                             \
        v[d] = rrot32(v[d] ^ v[a], 8);                                      \
        v[c] = v[c] + v[d];                                                 \
        v[b] = rrot32(v[b] ^ v[c], 7);                                      \
    } while (0)

static void blake2s_compress(rw_blake2s_ctx *ctx, const uint8_t *block,
                             int last)
{
    uint32_t m[16], v[16];
    int i;

    for (i = 0; i < 16; i++)
        m[i] = ld32le(block + 4 * i);
    for (i = 0; i < 8; i++) {
        v[i] = ctx->h[i];
        v[i + 8] = blake2s_iv[i];
    }
    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    if (last)
        v[14] = ~v[14];
    for (i = 0; i < 10; i++) {
        const uint8_t *s = blake2s_sigma[i];
        B2S_G(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        B2S_G(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        B2S_G(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        B2S_G(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        B2S_G(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        B2S_G(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        B2S_G(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        B2S_G(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (i = 0; i < 8; i++)
        ctx->h[i] ^= v[i] ^ v[i + 8];
}

void rw_blake2s_init(rw_blake2s_ctx *ctx, size_t outlen, const uint8_t *key,
                     size_t keylen)
{
    int i;

    if (outlen == 0 || outlen > 32)
        outlen = 32;
    for (i = 0; i < 8; i++)
        ctx->h[i] = blake2s_iv[i];
    ctx->h[0] ^= 0x01010000u ^ ((uint32_t)keylen << 8) ^ (uint32_t)outlen;
    ctx->t[0] = 0;
    ctx->t[1] = 0;
    ctx->buflen = 0;
    ctx->outlen = outlen;
    if (keylen > 0) {
        uint8_t kb[64];
        memset(kb, 0, sizeof(kb));
        memcpy(kb, key, keylen);
        rw_blake2s_update(ctx, kb, sizeof(kb));
    }
}

void rw_blake2s_update(rw_blake2s_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *in = data;

    while (len > 0) {
        size_t take;
        if (ctx->buflen == 64) {
            ctx->t[0] += 64;
            if (ctx->t[0] < 64)
                ctx->t[1]++;
            blake2s_compress(ctx, ctx->buf, 0);
            ctx->buflen = 0;
        }
        take = 64 - ctx->buflen;
        if (take > len)
            take = len;
        memcpy(ctx->buf + ctx->buflen, in, take);
        ctx->buflen += take;
        in += take;
        len -= take;
    }
}

void rw_blake2s_final(rw_blake2s_ctx *ctx, uint8_t *out)
{
    size_t i;

    ctx->t[0] += (uint32_t)ctx->buflen;
    if (ctx->t[0] < (uint32_t)ctx->buflen)
        ctx->t[1]++;
    memset(ctx->buf + ctx->buflen, 0, 64 - ctx->buflen);
    blake2s_compress(ctx, ctx->buf, 1);
    for (i = 0; i < ctx->outlen && i < 32; i++)
        out[i] = (uint8_t)(ctx->h[i / 4] >> (8 * (i % 4)));
}

void rw_hmac_blake2s(const uint8_t *key, size_t keylen, const uint8_t *data,
                     size_t len, uint8_t out[32])
{
    uint8_t k[64], ipad[64], opad[64], inner[32];
    rw_blake2s_ctx c;
    size_t i;

    memset(k, 0, sizeof(k));
    if (keylen > 64) {
        rw_blake2s_init(&c, 32, NULL, 0);
        rw_blake2s_update(&c, key, keylen);
        rw_blake2s_final(&c, k);
        keylen = 32;
    } else {
        memcpy(k, key, keylen);
    }
    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    rw_blake2s_init(&c, 32, NULL, 0);
    rw_blake2s_update(&c, ipad, 64);
    rw_blake2s_update(&c, data, len);
    rw_blake2s_final(&c, inner);
    rw_blake2s_init(&c, 32, NULL, 0);
    rw_blake2s_update(&c, opad, 64);
    rw_blake2s_update(&c, inner, 32);
    rw_blake2s_final(&c, out);
}

/* ---- SipHash-2-4 ---- */

#define SIPROUND                                                            \
    do {                                                                    \
        v0 += v1; v1 = lrot64_32(v1, 13); v1 ^= v0; v0 = lrot64_32(v0, 32); \
        v2 += v3; v3 = lrot64_32(v3, 16); v3 ^= v2;                         \
        v0 += v3; v3 = lrot64_32(v3, 21); v3 ^= v0;                         \
        v2 += v1; v1 = lrot64_32(v1, 17); v1 ^= v2; v2 = lrot64_32(v2, 32); \
    } while (0)

void rw_siphash24(const uint8_t key[16], const uint8_t *in, size_t len,
                  uint8_t out[8])
{
    uint64_t k0 = ld64le(key), k1 = ld64le(key + 8);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    uint64_t b = ((uint64_t)len) << 56;
    const uint8_t *end = in + (len & ~(size_t)7);

    while (in != end) {
        uint64_t m = ld64le(in);
        v3 ^= m;
        SIPROUND;
        SIPROUND;
        v0 ^= m;
        in += 8;
    }
    switch (len & 7) {
    case 7: b |= (uint64_t)in[6] << 48; /* fall through */
    case 6: b |= (uint64_t)in[5] << 40; /* fall through */
    case 5: b |= (uint64_t)in[4] << 32; /* fall through */
    case 4: b |= (uint64_t)in[3] << 24; /* fall through */
    case 3: b |= (uint64_t)in[2] << 16; /* fall through */
    case 2: b |= (uint64_t)in[1] << 8;  /* fall through */
    case 1: b |= (uint64_t)in[0];       /* fall through */
    default: break;
    }
    v3 ^= b;
    SIPROUND;
    SIPROUND;
    v0 ^= b;
    v2 ^= 0xff;
    SIPROUND;
    SIPROUND;
    SIPROUND;
    SIPROUND;
    st64le(out, v0 ^ v1 ^ v2 ^ v3);
}

/* END_PART4 */
