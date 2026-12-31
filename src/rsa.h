#ifndef RW_RSA_H
#define RW_RSA_H

#include <stddef.h>

/* Verify an RSA PKCS#1 v1.5 SHA-256 signature.
 * n_be is the big-endian modulus (k bytes, 2048 to 4096 bit keys), e the public
 * exponent, msg/msglen the signed bytes and sig/siglen the signature.
 * Returns 1 when valid, 0 otherwise. */
int rw_rsa_verify_sha256(const unsigned char *n_be, int k, unsigned long e,
                         const unsigned char *msg, size_t msglen,
                         const unsigned char *sig, size_t siglen);

/* Decode a hexadecimal string (no whitespace) into out. Returns the number
 * of bytes written, or -1 on odd length, invalid characters or overflow. */
int rw_hex_decode(const char *hex, unsigned char *out, size_t outn);

#endif
