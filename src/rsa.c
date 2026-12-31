/* RouterWR RSA PKCS#1 v1.5 SHA-256 verification (2048 to 4096 bit keys).
 *
 * Pure C big-integer arithmetic (128 32-bit limbs) so licenses, update
 * manifests and SSH public keys can be verified on the router without
 * OpenSSL or any other external library. Only the public operation
 * (s^e mod n) is implemented.
 */
#include "rsa.h"
#include "sha256.h"

#include <stdint.h>
#include <string.h>

#define BN_LIMBS 128 /* up to 4096 bits, 32-bit limbs */

static int bn_cmp(const uint32_t *a, const uint32_t *b, int n)
{
    int i;

    for (i = n - 1; i >= 0; i--) {
        if (a[i] != b[i])
            return a[i] > b[i] ? 1 : -1;
    }
    return 0;
}

static void bn_mul(uint32_t *out, const uint32_t *a, const uint32_t *b, int n)
{
    int i, j;

    memset(out, 0, sizeof(uint32_t) * (size_t)(2 * n));
    for (i = 0; i < n; i++) {
        uint64_t carry = 0;

        for (j = 0; j < n; j++) {
            uint64_t cur = (uint64_t)out[i + j] + (uint64_t)a[i] * b[j] + carry;

            out[i + j] = (uint32_t)cur;
            carry = cur >> 32;
        }
        out[i + n] = (uint32_t)carry;
    }
}

/* r = x mod m, where x has xlen limbs and 0 <= x < 2^(32*n), m has n limbs
 * with m < 2^(32*n). Uses shift-and-subtract so it is easy to audit. */
static void bn_mod(uint32_t *r, const uint32_t *x, int xlen, const uint32_t *m,
                   int n)
{
    int bit;

    memset(r, 0, sizeof(uint32_t) * (size_t)n);
    for (bit = xlen * 32 - 1; bit >= 0; bit--) {
        uint32_t carry = (x[bit / 32] >> (bit % 32)) & 1U;
        uint32_t overflow = 0;
        int i;

        for (i = 0; i < n; i++) {
            uint32_t next = r[i] >> 31;

            r[i] = (r[i] << 1) | carry;
            carry = next;
        }
        overflow = carry;
        if (overflow || bn_cmp(r, m, n) >= 0) {
            uint32_t borrow = 0;

            for (i = 0; i < n; i++) {
                uint64_t sub = (uint64_t)m[i] + borrow;

                borrow = ((uint64_t)r[i] < sub) ? 1U : 0U;
                r[i] = (uint32_t)((uint64_t)r[i] - sub);
            }
        }
    }
}

static void bn_powmod(uint32_t *res, const uint32_t *base_in, uint32_t e,
                      const uint32_t *m, int n)
{
    uint32_t base[BN_LIMBS];
    uint32_t prod[BN_LIMBS * 2];
    uint32_t tmp[BN_LIMBS];

    memcpy(base, base_in, sizeof(uint32_t) * (size_t)n);
    memset(res, 0, sizeof(uint32_t) * (size_t)n);
    res[0] = 1;
    while (e > 0) {
        if (e & 1U) {
            bn_mul(prod, res, base, n);
            bn_mod(tmp, prod, 2 * n, m, n);
            memcpy(res, tmp, sizeof(uint32_t) * (size_t)n);
        }
        e >>= 1;
        if (e > 0) {
            bn_mul(prod, base, base, n);
            bn_mod(tmp, prod, 2 * n, m, n);
            memcpy(base, tmp, sizeof(uint32_t) * (size_t)n);
        }
    }
}

static void bn_from_be(uint32_t *out, int n, const unsigned char *in, int len)
{
    int i;

    memset(out, 0, sizeof(uint32_t) * (size_t)n);
    for (i = 0; i < len; i++) {
        unsigned char b = in[len - 1 - i];

        out[i / 4] |= (uint32_t)b << (8 * (i % 4));
    }
}

static void bn_to_be(unsigned char *out, int len, const uint32_t *in, int n)
{
    int i;

    for (i = 0; i < len; i++) {
        uint32_t v = i / 4 < n ? in[i / 4] : 0;

        out[len - 1 - i] = (unsigned char)((v >> (8 * (i % 4))) & 0xff);
    }
}

int rw_rsa_verify_sha256(const unsigned char *n_be, int k, unsigned long e,
                         const unsigned char *msg, size_t msglen,
                         const unsigned char *sig, size_t siglen)
{
    static const unsigned char digest_info[] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };
    uint32_t mod[BN_LIMBS], s[BN_LIMBS], m[BN_LIMBS];
    unsigned char em[512];
    unsigned char expected[512];
    unsigned char digest[32];
    size_t ps_len;
    int n;

    if (k < 11 + (int)sizeof(digest_info) + 32 + 2 || k > (int)sizeof(em) ||
        (int)siglen != k || k > BN_LIMBS * 4)
        return 0;
    n = (k + 3) / 4;
    bn_from_be(mod, n, n_be, k);
    if (mod[n - 1] == 0)
        return 0;
    bn_from_be(s, n, sig, k);
    if (bn_cmp(s, mod, n) >= 0)
        return 0;
    bn_powmod(m, s, (uint32_t)e, mod, n);
    bn_to_be(em, k, m, n);

    {
        rw_sha256_ctx ctx;

        rw_sha256_init(&ctx);
        rw_sha256_update(&ctx, msg, msglen);
        rw_sha256_final(&ctx, digest);
    }
    if ((size_t)k < sizeof(digest_info) + sizeof(digest) + 11)
        return 0;
    ps_len = (size_t)k - 3 - sizeof(digest_info) - sizeof(digest);
    expected[0] = 0x00;
    expected[1] = 0x01;
    memset(expected + 2, 0xff, ps_len);
    expected[2 + ps_len] = 0x00;
    memcpy(expected + 3 + ps_len, digest_info, sizeof(digest_info));
    memcpy(expected + 3 + ps_len + sizeof(digest_info), digest, sizeof(digest));
    {
        unsigned char diff = 0;
        size_t i;

        for (i = 0; i < (size_t)k; i++)
            diff |= (unsigned char)(em[i] ^ expected[i]);
        return diff == 0;
    }
}

int rw_hex_decode(const char *hex, unsigned char *out, size_t outn)
{
    size_t len, i;

    if (hex == NULL)
        return -1;
    len = strlen(hex);
    if (len == 0 || (len % 2) != 0 || len / 2 > outn)
        return -1;
    for (i = 0; i < len / 2; i++) {
        unsigned char c0 = (unsigned char)hex[i * 2];
        unsigned char c1 = (unsigned char)hex[i * 2 + 1];
        unsigned hi, lo;

        if (c0 >= '0' && c0 <= '9')
            hi = (unsigned)(c0 - '0');
        else if (c0 >= 'a' && c0 <= 'f')
            hi = (unsigned)(c0 - 'a' + 10);
        else if (c0 >= 'A' && c0 <= 'F')
            hi = (unsigned)(c0 - 'A' + 10);
        else
            return -1;
        if (c1 >= '0' && c1 <= '9')
            lo = (unsigned)(c1 - '0');
        else if (c1 >= 'a' && c1 <= 'f')
            lo = (unsigned)(c1 - 'a' + 10);
        else if (c1 >= 'A' && c1 <= 'F')
            lo = (unsigned)(c1 - 'A' + 10);
        else
            return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return (int)(len / 2);
}
