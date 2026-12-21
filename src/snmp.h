#ifndef RW_SNMP_H
#define RW_SNMP_H

#include <stddef.h>

/* Handles one SNMPv2c datagram (read-only agent). Returns 1 when a response
 * was written to resp/resplen, 0 when the datagram must be ignored (bad
 * community, unsupported version, malformed). */
int snmp_handle_packet(const unsigned char *req, size_t reqlen,
                       unsigned char *resp, size_t cap, size_t *resplen);

#endif
