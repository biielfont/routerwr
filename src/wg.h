#ifndef RW_WG_H
#define RW_WG_H

#include <stdint.h>
#include <stddef.h>

/* WireGuard (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) implementation for
 * RouterWR. Portable C11 on top of src/crypto.c. */

void wg_thread_start(void);

/* Validation / key helpers shared by the CLI. */
int wg_key_valid(const char *b64);         /* 32-byte base64 key */
int wg_key_derive_public(const char *priv_b64, char pub_b64[64]);
int wg_key_generate(char out[64]);
int wg_allowed_valid(const char *csv);     /* comma-separated CIDR v4/v6 */
int wg_endpoint_valid(const char *addr, int port);

#endif
