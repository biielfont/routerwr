#ifndef RW_TLS_H
#define RW_TLS_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct rw_tls rw_tls;

/* Certificate metadata for CLI and web. */
typedef struct {
    int present;
    char subject[96];
    char serial[64];
    char not_before[32];
    char not_after[32];
    char fingerprint[96]; /* SHA-256 hex */
    char key_alg[32];
    int key_bits;
} rw_cert_info;

/* Load the certificate/key pair from the config directory, generating a new
 * self-signed ECDSA P-256 pair when missing. Returns 0 on success. */
int tls_cert_ensure(void);
/* Generate a fresh key and self-signed certificate and persist them. */
int tls_cert_regenerate(void);
int tls_cert_info(rw_cert_info *out);
/* PEM text of the certificate and (unencrypted) private key. Returns length
 * or negative on error. */
int tls_cert_pem(char *out, size_t n);
int tls_key_pem(char *out, size_t n);

/* TLS 1.3 server side of an accepted TCP connection. Returns NULL when the
 * handshake fails (the caller still owns and must close fd). */
rw_tls *rw_tls_accept(int fd);
/* Application data I/O. rw_tls_read returns 0 on clean close, -1 on error. */
ssize_t rw_tls_read(rw_tls *t, void *buf, size_t n);
ssize_t rw_tls_write(rw_tls *t, const void *buf, size_t n);
/* Send close_notify and release the state. */
void rw_tls_close(rw_tls *t);
const char *rw_tls_sni(const rw_tls *t);
const char *rw_tls_version(const rw_tls *t);

#endif
