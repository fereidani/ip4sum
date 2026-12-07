/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Khashayar Fereidani */

#ifndef IP4SUM_CHECKSUM_H
#define IP4SUM_CHECKSUM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Incremental checksum state.
 *
 * Data may be split between ip4sum_checksum_update() calls at any byte
 * boundary, including odd ones: the result is the same as feeding the
 * concatenated bytes in a single call.
 *
 * Limitation: the result is exact as long as no more than 262,144 bytes
 * (256 KiB) are fed between ip4sum_checksum_new()/ip4sum_checksum_reset()
 * and ip4sum_checksum_finalize().  This is four times the largest possible
 * IPv4 datagram (65,535 bytes), which is the intended use of this library.
 * Past that limit the final fold may drop a carry and return a wrong
 * checksum; this is an accepted trade-off and is not detected.
 */
typedef struct {
    uint64_t acc; /* running sum in native byte order */
    int odd;      /* non-zero when an odd number of bytes has been fed */
} ip4sum_checksum;

/* Initialize a new checksum calculator. */
static inline ip4sum_checksum ip4sum_checksum_new(void) {
    ip4sum_checksum c;
    c.acc = 0;
    c.odd = 0;
    return c;
}

/* Feed a byte slice into the running checksum.  len may be odd, and an
   odd-length slice may be followed by more data. */
void ip4sum_checksum_update(ip4sum_checksum *c, const unsigned char *data,
                            size_t len);

/* Finalize and return the 16-bit one's-complement checksum
   in network byte order. */
uint16_t ip4sum_checksum_finalize(ip4sum_checksum c);

/* Reset the calculator to its initial state. */
static inline void ip4sum_checksum_reset(ip4sum_checksum *c) {
    c->acc = 0;
    c->odd = 0;
}

/* One-shot: compute the Internet checksum of a byte slice.  Exact for up to
   262,144 bytes; see the limitation described on ip4sum_checksum. */
uint16_t ip4sum_checksum_oneshot(const unsigned char *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* IP4SUM_CHECKSUM_H */
