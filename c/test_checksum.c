/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Khashayar Fereidani */

#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "checksum.h"

/* -- Reference checksum computed byte-by-byte in network order -- */

static uint16_t reference_checksum(const unsigned char *data, size_t len) {
    /* 64-bit so that the large-input tests cannot overflow the reference. */
    uint64_t sum = 0;
    size_t i = 0;
    while (i + 1 < len) {
        sum += ((uint64_t)data[i] << 8) | (uint64_t)data[i + 1];
        i += 2;
    }
    if (i < len) {
        sum += (uint64_t)data[i] << 8;
    }
    while (sum >> 16) {
        sum = (sum >> 16) + (sum & 0xffffu);
    }
    return (uint16_t)~sum;
}

/* -- Helpers -- */

static void fill_deterministic(unsigned char *buf, size_t len,
                               unsigned char seed) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (unsigned char)((i * 31u + seed) & 0xFFu);
    }
}

/* ========================================================================= */
/* Basic correctness                                                         */
/* ========================================================================= */

static void test_empty(void) {
    assert(ip4sum_checksum_oneshot((const unsigned char *)"", 0)
           == reference_checksum((const unsigned char *)"", 0));
}

static void test_single_byte(void) {
    const unsigned char data[] = {0x45};
    assert(ip4sum_checksum_oneshot(data, sizeof(data))
           == reference_checksum(data, sizeof(data)));
}

static void test_two_bytes(void) {
    const unsigned char data[] = {0x45, 0x00};
    assert(ip4sum_checksum_oneshot(data, sizeof(data))
           == reference_checksum(data, sizeof(data)));
}

static void test_three_bytes(void) {
    const unsigned char data[] = {0x45, 0x00, 0xAB};
    assert(ip4sum_checksum_oneshot(data, sizeof(data))
           == reference_checksum(data, sizeof(data)));
}

static void test_four_bytes(void) {
    const unsigned char data[] = {0x45, 0x00, 0x00, 0x30};
    assert(ip4sum_checksum_oneshot(data, sizeof(data))
           == reference_checksum(data, sizeof(data)));
}

static void test_five_bytes(void) {
    const unsigned char data[] = {0x45, 0x00, 0x00, 0x30, 0xFF};
    assert(ip4sum_checksum_oneshot(data, sizeof(data))
           == reference_checksum(data, sizeof(data)));
}

/* ========================================================================= */
/* Known-good IPv4 headers                                                   */
/* ========================================================================= */

static void test_ipv4_header_1(void) {
    const unsigned char data[20] = {
        0x45, 0x00, 0x00, 0x30, 0x00, 0x00, 0x40, 0x00,
        0x40, 0x01, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01,
        0x0A, 0x00, 0x00, 0x02
    };
    unsigned char verified[20];
    memcpy(verified, data, 20);
    uint16_t csum = ip4sum_checksum_oneshot(data, 20);
    verified[10] = (unsigned char)(csum >> 8);
    verified[11] = (unsigned char)(csum & 0xFF);
    assert(ip4sum_checksum_oneshot(verified, 20) == 0);
}

static void test_ipv4_header_2(void) {
    const unsigned char data[20] = {
        0x45, 0x00, 0x00, 0x3C, 0x1C, 0x46, 0x40, 0x00,
        0x40, 0x06, 0x00, 0x00, 0xAC, 0x10, 0x0A, 0x63,
        0xAC, 0x10, 0x0A, 0x0C
    };
    unsigned char verified[20];
    memcpy(verified, data, 20);
    uint16_t csum = ip4sum_checksum_oneshot(data, 20);
    verified[10] = (unsigned char)(csum >> 8);
    verified[11] = (unsigned char)(csum & 0xFF);
    assert(ip4sum_checksum_oneshot(verified, 20) == 0);
}

/* ========================================================================= */
/* Incremental matches one-shot                                              */
/* ========================================================================= */

static void test_incremental_two_parts(void) {
    const unsigned char data[20] = {
        0x45, 0x00, 0x00, 0x30, 0x00, 0x00, 0x40, 0x00,
        0x40, 0x01, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01,
        0x0A, 0x00, 0x00, 0x02
    };
    uint16_t csum_oneshot = ip4sum_checksum_oneshot(data, 20);

    ip4sum_checksum c = ip4sum_checksum_new();
    ip4sum_checksum_update(&c, data, 10);
    ip4sum_checksum_update(&c, data + 10, 10);
    uint16_t csum_inc = ip4sum_checksum_finalize(c);

    assert(csum_oneshot == csum_inc);
}

static void test_incremental_three_parts(void) {
    const unsigned char data[20] = {
        0x45, 0x00, 0x00, 0x3C, 0x1C, 0x46, 0x40, 0x00,
        0x40, 0x06, 0x00, 0x00, 0xAC, 0x10, 0x0A, 0x63,
        0xAC, 0x10, 0x0A, 0x0C
    };
    uint16_t csum_oneshot = ip4sum_checksum_oneshot(data, 20);

    ip4sum_checksum c = ip4sum_checksum_new();
    ip4sum_checksum_update(&c, data, 4);
    ip4sum_checksum_update(&c, data + 4, 12);
    ip4sum_checksum_update(&c, data + 16, 4);
    uint16_t csum_inc = ip4sum_checksum_finalize(c);

    assert(csum_oneshot == csum_inc);
}

static void test_incremental_with_zeroed_checksum(void) {
    const unsigned char data[20] = {
        0x45, 0x00, 0x00, 0x30, 0x00, 0x00, 0x40, 0x00,
        0x40, 0x01, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01,
        0x0A, 0x00, 0x00, 0x02
    };
    uint16_t csum_oneshot = ip4sum_checksum_oneshot(data, 20);

    const unsigned char zero[2] = {0, 0};
    ip4sum_checksum c = ip4sum_checksum_new();
    ip4sum_checksum_update(&c, data, 10);
    ip4sum_checksum_update(&c, zero, 2);
    ip4sum_checksum_update(&c, data + 12, 8);
    uint16_t csum_inc = ip4sum_checksum_finalize(c);

    assert(csum_oneshot == csum_inc);
}

/* ========================================================================= */
/* Reset                                                                     */
/* ========================================================================= */

static void test_reset(void) {
    const unsigned char data[20] = {
        0x45, 0x00, 0x00, 0x30, 0x00, 0x00, 0x40, 0x00,
        0x40, 0x01, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01,
        0x0A, 0x00, 0x00, 0x02
    };
    uint16_t expected = ip4sum_checksum_oneshot(data, 20);

    ip4sum_checksum c = ip4sum_checksum_new();
    const unsigned char junk[] = {0xFF, 0xFF, 0xFF, 0xFF};
    ip4sum_checksum_update(&c, junk, sizeof(junk));
    ip4sum_checksum_reset(&c);
    ip4sum_checksum_update(&c, data, 20);
    assert(ip4sum_checksum_finalize(c) == expected);
}

/* ========================================================================= */
/* Boundary sizes                                                            */
/* ========================================================================= */

static void test_sizes_0_to_256(void) {
    unsigned char buf[256];
    fill_deterministic(buf, sizeof(buf), 0);
    for (size_t len = 0; len <= 256; len++) {
        uint16_t got = ip4sum_checksum_oneshot(buf, len);
        uint16_t want = reference_checksum(buf, len);
        assert(got == want);
    }
}

static void test_size_63_64_65(void) {
    unsigned char buf[256];
    memset(buf, 0xAB, sizeof(buf));
    const size_t lens[] = {63, 64, 65};
    for (size_t i = 0; i < 3; i++) {
        size_t len = lens[i];
        assert(ip4sum_checksum_oneshot(buf, len)
               == reference_checksum(buf, len));
    }
}

static void test_size_127_128_129(void) {
    unsigned char buf[256];
    memset(buf, 0xCD, sizeof(buf));
    const size_t lens[] = {127, 128, 129};
    for (size_t i = 0; i < 3; i++) {
        size_t len = lens[i];
        assert(ip4sum_checksum_oneshot(buf, len)
               == reference_checksum(buf, len));
    }
}

/* ========================================================================= */
/* Fold unit tests                                                           */
/* ========================================================================= */

static void test_fold_zero(void) {
    ip4sum_checksum c = ip4sum_checksum_new();
    assert(ip4sum_checksum_finalize(c) == 0xFFFF);
}

static void test_fold_known_value(void) {
    const unsigned char data[] = {0xFF, 0xFF};
    assert(ip4sum_checksum_oneshot(data, sizeof(data)) == 0);
}

/* ========================================================================= */
/* Verification property: inserting checksum yields zero                     */
/* ========================================================================= */

static void test_verification_property(void) {
    unsigned char buf[60];
    for (size_t i = 0; i < sizeof(buf); i++) {
        buf[i] = (unsigned char)((i * 7u + 0x5Au) & 0xFFu);
    }
    buf[10] = 0;
    buf[11] = 0;
    uint16_t csum = ip4sum_checksum_oneshot(buf, 60);
    buf[10] = (unsigned char)(csum >> 8);
    buf[11] = (unsigned char)(csum & 0xFF);
    assert(ip4sum_checksum_oneshot(buf, 60) == 0);
}

/* ========================================================================= */
/* Larger buffers                                                            */
/* ========================================================================= */

static void test_1500_bytes(void) {
    unsigned char buf[1500];
    for (size_t i = 0; i < sizeof(buf); i++) {
        buf[i] = (unsigned char)((i + 0x37u) & 0xFFu);
    }
    assert(ip4sum_checksum_oneshot(buf, 1500)
           == reference_checksum(buf, 1500));
}

static void test_odd_length_large(void) {
    unsigned char buf[1501];
    for (size_t i = 0; i < sizeof(buf); i++) {
        buf[i] = (unsigned char)((i * 13u) & 0xFFu);
    }
    assert(ip4sum_checksum_oneshot(buf, 1501)
           == reference_checksum(buf, 1501));
}

/* ========================================================================= */
/* TCP-style pseudo-header + header                                          */
/* ========================================================================= */

static void test_tcp_checksum_incremental(void) {
    const unsigned char pseudo[12] = {
        192, 168, 1, 1, 192, 168, 1, 2, 0, 0, 0, 6
    };
    const unsigned char tcp_length[2] = {0x00, 0x14};
    const unsigned char tcp_hdr[20] = {
        0x00, 0x50, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };

    unsigned char combined[34];
    memcpy(combined, pseudo, 12);
    memcpy(combined + 12, tcp_length, 2);
    memcpy(combined + 14, tcp_hdr, 20);
    uint16_t csum_oneshot = ip4sum_checksum_oneshot(combined, 34);

    ip4sum_checksum c = ip4sum_checksum_new();
    ip4sum_checksum_update(&c, pseudo, 12);
    ip4sum_checksum_update(&c, tcp_length, 2);
    ip4sum_checksum_update(&c, tcp_hdr, 20);
    uint16_t csum_inc = ip4sum_checksum_finalize(c);

    assert(csum_oneshot == csum_inc);
}

/* ========================================================================= */
/* Regression: odd trailing byte (wrong on big-endian targets)               */
/*                                                                           */
/* Literal expected values, so they do not depend on the reference.  The bug */
/* only showed on big-endian targets; build and run the tests there too.     */
/* ========================================================================= */

static void test_odd_length_known_values(void) {
    /* 0x1234 + 0x5600 = 0x6834, ~0x6834 = 0x97CB */
    const unsigned char a[] = {0x12, 0x34, 0x56};
    assert(ip4sum_checksum_oneshot(a, sizeof(a)) == 0x97CB);
    /* 0xAB00, ~0xAB00 = 0x54FF */
    const unsigned char b[] = {0xAB};
    assert(ip4sum_checksum_oneshot(b, sizeof(b)) == 0x54FF);
    /* 0x1234 + 0x5678 + 0x9A00 = 0x102AC -> 0x02AD, ~0x02AD = 0xFD52 */
    const unsigned char d[] = {0x12, 0x34, 0x56, 0x78, 0x9A};
    assert(ip4sum_checksum_oneshot(d, sizeof(d)) == 0xFD52);
    /* 0x0102 + 0x0304 + 0x0506 + 0x0700 = 0x100C, ~0x100C = 0xEFF3 */
    const unsigned char e[] = {1, 2, 3, 4, 5, 6, 7};
    assert(ip4sum_checksum_oneshot(e, sizeof(e)) == 0xEFF3);
}

/* ========================================================================= */
/* Regression: odd-length chunks in incremental updates                      */
/* ========================================================================= */

/* Feed data split at cut points a <= b and return the checksum. */
static uint16_t checksum_split(const unsigned char *data, size_t len,
                               size_t a, size_t b) {
    ip4sum_checksum c = ip4sum_checksum_new();
    ip4sum_checksum_update(&c, data, a);
    ip4sum_checksum_update(&c, data + a, b - a);
    ip4sum_checksum_update(&c, data + b, len - b);
    return ip4sum_checksum_finalize(c);
}

/* Feed data in chunks of step bytes and return the checksum. */
static uint16_t checksum_chunked(const unsigned char *data, size_t len,
                                 size_t step) {
    ip4sum_checksum c = ip4sum_checksum_new();
    for (size_t i = 0; i < len; i += step) {
        size_t n = len - i < step ? len - i : step;
        ip4sum_checksum_update(&c, data + i, n);
    }
    return ip4sum_checksum_finalize(c);
}

static void test_incremental_odd_chunk_known_value(void) {
    /* Stream 01 02 03: 0x0102 + 0x0300 = 0x0402, ~0x0402 = 0xFBFD */
    const unsigned char one[] = {1}, two_three[] = {2, 3};
    ip4sum_checksum c = ip4sum_checksum_new();
    ip4sum_checksum_update(&c, one, 1);
    ip4sum_checksum_update(&c, two_three, 2);
    assert(ip4sum_checksum_finalize(c) == 0xFBFD);

    /* 0x0102 + 0x0304 + 0x0506 + 0x0708 = 0x1014, ~0x1014 = 0xEFEB */
    const unsigned char head[] = {1, 2, 3}, tail[] = {4, 5, 6, 7, 8};
    c = ip4sum_checksum_new();
    ip4sum_checksum_update(&c, head, 3);
    ip4sum_checksum_update(&c, tail, 5);
    assert(ip4sum_checksum_finalize(c) == 0xEFEB);
}

static void test_incremental_every_split_point(void) {
    /* 201 bytes puts short and long chunks on both sides of a cut. */
    unsigned char buf[201];
    fill_deterministic(buf, sizeof(buf), 0x11);
    uint16_t want = reference_checksum(buf, sizeof(buf));
    assert(ip4sum_checksum_oneshot(buf, sizeof(buf)) == want);
    for (size_t cut = 0; cut <= sizeof(buf); cut++) {
        assert(checksum_split(buf, sizeof(buf), cut, cut) == want);
    }
}

static void test_incremental_every_pair_of_split_points(void) {
    unsigned char buf[41];
    fill_deterministic(buf, sizeof(buf), 0xC3);
    uint16_t want = reference_checksum(buf, sizeof(buf));
    for (size_t a = 0; a <= sizeof(buf); a++) {
        for (size_t b = a; b <= sizeof(buf); b++) {
            assert(checksum_split(buf, sizeof(buf), a, b) == want);
        }
    }
}

static void test_incremental_odd_chunk_sizes(void) {
    unsigned char buf[1501];
    fill_deterministic(buf, sizeof(buf), 0x05);
    uint16_t want = reference_checksum(buf, sizeof(buf));
    const size_t steps[] = {1, 3, 5, 7, 63, 65, 127, 129, 333};
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        assert(checksum_chunked(buf, sizeof(buf), steps[i]) == want);
    }
}

static void test_incremental_all_ones_odd_split(void) {
    /* Sums that reduce to 0xFFFF must survive the swap at an odd offset. */
    unsigned char buf[64];
    memset(buf, 0xFF, sizeof(buf));
    for (size_t cut = 0; cut <= sizeof(buf); cut++) {
        assert(checksum_split(buf, sizeof(buf), cut, cut) == 0);
    }
}

static void test_reset_clears_odd_offset(void) {
    const unsigned char data[] = {0x45, 0x00, 0x00, 0x30, 0x12};
    const unsigned char junk[] = {0xAA, 0xBB, 0xCC};
    ip4sum_checksum c = ip4sum_checksum_new();
    ip4sum_checksum_update(&c, junk, sizeof(junk)); /* odd offset */
    ip4sum_checksum_reset(&c);
    ip4sum_checksum_update(&c, data, sizeof(data));
    assert(ip4sum_checksum_finalize(c)
           == reference_checksum(data, sizeof(data)));
}

/* ========================================================================= */
/* Documented size limit: exact up to 256 KiB of total input                 */
/* ========================================================================= */

#define IP4SUM_TEST_MAX_LEN 262144u

static unsigned char big[IP4SUM_TEST_MAX_LEN];

static void test_max_ipv4_datagram(void) {
    /* 12-byte pseudo-header + the largest IPv4 datagram, all 0xFF: the
     * values that maximise the accumulator. */
    const size_t len = 12 + 65535;
    memset(big, 0xFF, sizeof(big));
    uint16_t want = reference_checksum(big, len);
    assert(ip4sum_checksum_oneshot(big, len) == want);
    /* 21 bytes after the pseudo-header: the rest starts at an odd offset */
    assert(checksum_split(big, len, 12, 33) == want);
}

static void test_documented_limit_is_exact(void) {
    memset(big, 0xFF, sizeof(big));
    assert(ip4sum_checksum_oneshot(big, sizeof(big)) == 0);
    assert(ip4sum_checksum_oneshot(big, sizeof(big) - 1) == 0x00FF);
    /* Odd-sized chunks, so most updates start mid-word. */
    assert(checksum_chunked(big, sizeof(big), 1) == 0);
    assert(checksum_chunked(big, sizeof(big), 1499) == 0);
    assert(checksum_chunked(big, sizeof(big), 65535) == 0);

    /* A non-uniform buffer of the same size. */
    for (size_t i = 0; i < sizeof(big); i++) {
        big[i] ^= (unsigned char)((i * 37u) & 0xFFu);
    }
    uint16_t want = reference_checksum(big, sizeof(big));
    assert(ip4sum_checksum_oneshot(big, sizeof(big)) == want);
    assert(checksum_chunked(big, sizeof(big), 777) == want);
}

/* ========================================================================= */
/* main                                                                      */
/* ========================================================================= */

int main(void) {
    int pass = 0;

    /* basic correctness */
    test_empty();                          pass++;
    test_single_byte();                    pass++;
    test_two_bytes();                      pass++;
    test_three_bytes();                    pass++;
    test_four_bytes();                     pass++;
    test_five_bytes();                     pass++;

    /* known-good ipv4 headers */
    test_ipv4_header_1();                  pass++;
    test_ipv4_header_2();                  pass++;

    /* incremental */
    test_incremental_two_parts();          pass++;
    test_incremental_three_parts();        pass++;
    test_incremental_with_zeroed_checksum(); pass++;

    /* reset */
    test_reset();                          pass++;

    /* boundary sizes */
    test_sizes_0_to_256();                 pass++;
    test_size_63_64_65();                  pass++;
    test_size_127_128_129();               pass++;

    /* fold */
    test_fold_zero();                      pass++;
    test_fold_known_value();               pass++;

    /* verification property */
    test_verification_property();          pass++;

    /* larger buffers */
    test_1500_bytes();                     pass++;
    test_odd_length_large();               pass++;

    /* tcp pseudo-header */
    test_tcp_checksum_incremental();       pass++;

    /* regression: odd trailing byte */
    test_odd_length_known_values();        pass++;

    /* regression: odd-length chunks */
    test_incremental_odd_chunk_known_value(); pass++;
    test_incremental_every_split_point();  pass++;
    test_incremental_every_pair_of_split_points(); pass++;
    test_incremental_odd_chunk_sizes();    pass++;
    test_incremental_all_ones_odd_split(); pass++;
    test_reset_clears_odd_offset();        pass++;

    /* documented size limit */
    test_max_ipv4_datagram();              pass++;
    test_documented_limit_is_exact();      pass++;

    printf("All %d tests passed.\n", pass);
    return 0;
}
