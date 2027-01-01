#ifndef RW_CRYPTO_H
#define RW_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* Self-contained cryptography for RouterWR HTTPS (TLS 1.3) and SSH.
 * Portable C11: no external libraries, no __int128, no CPU-specific code. */

/* SHA-512 */
typedef struct {
    uint64_t state[8];
    uint64_t len_lo, len_hi;
    uint8_t buf[128];
    size_t buflen;
} rw_sha512_ctx;

void rw_sha512_init(rw_sha512_ctx *ctx);
void rw_sha512_update(rw_sha512_ctx *ctx, const void *data, size_t len);
void rw_sha512_final(rw_sha512_ctx *ctx, uint8_t out[64]);

/* HMAC-SHA256, HKDF-SHA256, constant-time compare */
void rw_hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *data,
                    size_t len, uint8_t out[32]);
void rw_hkdf_extract(const uint8_t *salt, size_t saltlen, const uint8_t *ikm,
                     size_t ikmlen, uint8_t prk[32]);
void rw_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t infolen,
                    uint8_t *out, size_t outlen);
int rw_ct_equal(const void *a, const void *b, size_t n);

/* AES-128, CTR and GCM */
typedef struct {
    uint32_t rk[44];
} rw_aes_key;

void rw_aes128_init(rw_aes_key *k, const uint8_t key[16]);
void rw_aes128_encrypt_block(const rw_aes_key *k, const uint8_t in[16],
                             uint8_t out[16]);
void rw_aes128_ctr_xor(const uint8_t key[16], const uint8_t iv[16],
                       const uint8_t *in, uint8_t *out, size_t len);
void rw_aes128_gcm_encrypt(const uint8_t key[16], const uint8_t iv[12],
                           const uint8_t *aad, size_t aadlen,
                           const uint8_t *pt, size_t ptlen, uint8_t *ct,
                           uint8_t tag[16]);
int rw_aes128_gcm_decrypt(const uint8_t key[16], const uint8_t iv[12],
                          const uint8_t *aad, size_t aadlen,
                          const uint8_t *ct, size_t ctlen,
                          const uint8_t tag[16], uint8_t *pt);

/* NIST P-256 (secp256r1) and ECDSA with SHA-256. Coordinates are 32-byte
 * big-endian values; public keys are X||Y (64 bytes). */
int rw_p256_pubkey(const uint8_t priv[32], uint8_t pub[64]);
int rw_p256_keygen(uint8_t priv[32], uint8_t pub[64]);
int rw_p256_ecdsa_sign_hash(const uint8_t priv[32], const uint8_t hash[32],
                            uint8_t sig_der[80], size_t *siglen);
int rw_p256_ecdsa_sign(const uint8_t priv[32], const uint8_t *msg,
                       size_t msglen, uint8_t sig_der[80], size_t *siglen);
int rw_p256_ecdsa_verify_raw(const uint8_t pub[64], const uint8_t hash[32],
                             const uint8_t r_be[32], const uint8_t s_be[32]);
int rw_p256_ecdsa_verify_hash(const uint8_t pub[64], const uint8_t hash[32],
                              const uint8_t *sig_der, size_t siglen);
int rw_p256_ecdsa_verify(const uint8_t pub[64], const uint8_t *msg,
                         size_t msglen, const uint8_t *sig_der, size_t siglen);
int rw_ecdsa_der_to_raw(const uint8_t *der, size_t derlen, uint8_t r[32],
                        uint8_t s[32]);
int rw_ecdsa_raw_to_der(const uint8_t r[32], const uint8_t s[32],
                        uint8_t der[80], size_t *derlen);

/* X25519 and Ed25519 */
int rw_x25519(uint8_t out[32], const uint8_t scalar[32],
              const uint8_t point[32]);
int rw_x25519_base(uint8_t out[32], const uint8_t scalar[32]);
int rw_ed25519_pubkey(const uint8_t seed[32], uint8_t pub[32]);
int rw_ed25519_sign(const uint8_t seed[32], const uint8_t *msg, size_t msglen,
                    uint8_t sig[64]);
int rw_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t msglen,
                      const uint8_t sig[64]);

void rw_random(void *buf, size_t n);

/* BLAKE2s (RFC 7693), keyed or unkeyed, output 1..32 bytes */
typedef struct {
    uint32_t h[8];
    uint32_t t[2];
    uint8_t buf[64];
    size_t buflen;
    size_t outlen;
} rw_blake2s_ctx;

void rw_blake2s_init(rw_blake2s_ctx *ctx, size_t outlen, const uint8_t *key,
                     size_t keylen);
void rw_blake2s_update(rw_blake2s_ctx *ctx, const void *data, size_t len);
void rw_blake2s_final(rw_blake2s_ctx *ctx, uint8_t *out);
void rw_hmac_blake2s(const uint8_t *key, size_t keylen, const uint8_t *data,
                     size_t len, uint8_t out[32]);

/* ChaCha20-Poly1305 AEAD (RFC 8439), key 32 B, nonce 12 B, tag 16 B */
void rw_chacha20_poly1305_encrypt(const uint8_t key[32],
                                  const uint8_t nonce[12],
                                  const uint8_t *aad, size_t aadlen,
                                  const uint8_t *pt, size_t ptlen,
                                  uint8_t *ct, uint8_t tag[16]);
int rw_chacha20_poly1305_decrypt(const uint8_t key[32],
                                 const uint8_t nonce[12],
                                 const uint8_t *aad, size_t aadlen,
                                 const uint8_t *ct, size_t ctlen,
                                 const uint8_t tag[16], uint8_t *pt);

/* SipHash-2-4 (WireGuard cookie MAC2) */
void rw_siphash24(const uint8_t key[16], const uint8_t *in, size_t len,
                  uint8_t out[8]);

#endif
