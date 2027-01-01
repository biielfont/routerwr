/* Known-answer tests for the WireGuard crypto additions
 * (ChaCha20-Poly1305, BLAKE2s, HMAC-BLAKE2s, SipHash-2-4, X25519).
 * Build: cc -Isrc tests/crypto_selftest.c src/crypto.c -o crypto_selftest */
#include "crypto.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int rw_random_bytes(void *buf, size_t n)
{
    int fd = open("/dev/urandom", O_RDONLY);
    ssize_t r;
    if (fd < 0)
        return -1;
    r = read(fd, buf, n);
    close(fd);
    return r == (ssize_t)n ? 0 : -1;
}

static int g_fail;

static void hexout(const uint8_t *b, size_t n, char *out)
{
    static const char *h = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[2 * i] = h[b[i] >> 4];
        out[2 * i + 1] = h[b[i] & 15];
    }
    out[2 * n] = '\0';
}

static int fromhex(const char *s, uint8_t *out, size_t max)
{
    size_t n = strlen(s) / 2, i;
    if (n > max)
        return -1;
    for (i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    return (int)n;
}

static void check(const char *name, const uint8_t *got, size_t n,
                  const char *wanthex)
{
    uint8_t want[256];
    char gothex[513];
    int wn = fromhex(wanthex, want, sizeof(want));
    hexout(got, n, gothex);
    if (wn != (int)n || memcmp(got, want, n) != 0) {
        printf("FAIL %s\n  got  %s\n  want %s\n", name, gothex, wanthex);
        g_fail++;
    } else {
        printf("PASS %s\n", name);
    }
}

int main(void)
{
    /* BLAKE2s-256("abc") */
    {
        uint8_t o[32];
        rw_blake2s_ctx c;
        rw_blake2s_init(&c, 32, NULL, 0);
        rw_blake2s_update(&c, "abc", 3);
        rw_blake2s_final(&c, o);
        check("blake2s abc", o, 32,
              "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
    }
    /* BLAKE2s streaming in odd chunks: 200 bytes of 0xa5 */
    {
        uint8_t in[200], o1[32], o2[32];
        rw_blake2s_ctx c;
        size_t i;
        memset(in, 0xa5, sizeof(in));
        rw_blake2s_init(&c, 32, NULL, 0);
        rw_blake2s_update(&c, in, sizeof(in));
        rw_blake2s_final(&c, o1);
        rw_blake2s_init(&c, 32, NULL, 0);
        for (i = 0; i < sizeof(in); i += 7)
            rw_blake2s_update(&c, in + i, sizeof(in) - i < 7 ? sizeof(in) - i : 7);
        rw_blake2s_final(&c, o2);
        if (memcmp(o1, o2, 32) != 0) {
            printf("FAIL blake2s streaming mismatch\n");
            g_fail++;
        } else {
            printf("PASS blake2s streaming\n");
        }
    }
    /* HMAC-BLAKE2s with 32-byte key and "abc" (computed with Python hmac) */
    {
        uint8_t key[32], o[32];
        int i;
        for (i = 0; i < 32; i++)
            key[i] = (uint8_t)(i * 7 + 1);
        rw_hmac_blake2s(key, 32, (const uint8_t *)"abc", 3, o);
        check("hmac-blake2s key32", o, 32,
              "cc3967b446ba61f07c2e356cff395ec502091ee7b58f8eeb7bcf347a2a57ea28");
    }
    /* Keyed BLAKE2s (key 00..1f, "abc") */
    {
        uint8_t key[32], o[32];
        int i;
        rw_blake2s_ctx c;
        for (i = 0; i < 32; i++)
            key[i] = (uint8_t)i;
        rw_blake2s_init(&c, 32, key, 32);
        rw_blake2s_update(&c, "abc", 3);
        rw_blake2s_final(&c, o);
        check("blake2s keyed", o, 32,
              "a281f725754969a702f6fe36fc591b7def866e4b70173ece402fc01c064d6b65");
    }

    /* RFC 8439 2.8.2 AEAD vector */
    {
        uint8_t key[32], nonce[12], aad[12], pt[256], ct[256], tag[16], out[256];
        const char *pts =
            "Ladies and Gentlemen of the class of '99: If I could offer you "
            "only one tip for the future, sunscreen would be it.";
        size_t ptlen = strlen(pts);
        fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key, 32);
        fromhex("070000004041424344454647", nonce, 12);
        fromhex("50515253c0c1c2c3c4c5c6c7", aad, 12);
        memcpy(pt, pts, ptlen);
        rw_chacha20_poly1305_encrypt(key, nonce, aad, 12, pt, ptlen, ct, tag);
        check("chacha20-poly1305 ct", ct, ptlen,
              "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
              "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
              "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
              "3ff4def08e4b7a9de576d26586cec64b6116");
        check("chacha20-poly1305 tag", tag, 16, "1ae10b594f09e26a7e902ecbd0600691");
        if (!rw_chacha20_poly1305_decrypt(key, nonce, aad, 12, ct, ptlen, tag, out) ||
            memcmp(out, pt, ptlen) != 0) {
            printf("FAIL chacha20-poly1305 decrypt\n");
            g_fail++;
        } else {
            printf("PASS chacha20-poly1305 decrypt\n");
        }
        tag[0] ^= 1;
        if (rw_chacha20_poly1305_decrypt(key, nonce, aad, 12, ct, ptlen, tag, out)) {
            printf("FAIL chacha20-poly1305 bad tag accepted\n");
            g_fail++;
        } else {
            printf("PASS chacha20-poly1305 bad tag rejected\n");
        }
    }

    /* SipHash-2-4 official vectors (key 00..0f) */
    {
        uint8_t key[16], in[16], o[8], want[8];
        int i;
        fromhex("000102030405060708090a0b0c0d0e0f", key, 16);
        for (i = 0; i < 16; i++)
            in[i] = (uint8_t)i;
        /* Official values 0x726fdb47dd0e0e31 / 0xa129ca6149be45e5 written
         * little-endian (as WireGuard stores the 64-bit MAC on the wire). */
        (void)want;
        rw_siphash24(key, in, 0, o);
        check("siphash24 len0", o, 8, "310e0edd47db6f72");
        rw_siphash24(key, in, 15, o);
        check("siphash24 len15", o, 8, "e545be4961ca29a1");
    }

    /* X25519 RFC 7748 6.1 */
    {
        uint8_t scalar[32], point[32], out[32];
        fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", scalar, 32);
        fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", point, 32);
        rw_x25519(out, scalar, point);
        check("x25519 rfc7748", out, 32,
              "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    }

    printf("%s (%d failed)\n", g_fail ? "FAILED" : "ALL OK", g_fail);
    return g_fail ? 1 : 0;
}
