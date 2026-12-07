// SPDX-License-Identifier: MIT | Copyright (c) 2026 Khashayar Fereidani

//! Test suite for ip4sum.

use crate::{Checksum, checksum};

// -- Helper: reference checksum computed byte-by-byte in network order --

fn reference_checksum(data: &[u8]) -> u16 {
    // u64 so that the large-input tests cannot overflow the reference.
    let mut sum: u64 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        let word = ((data[i] as u64) << 8) | (data[i + 1] as u64);
        sum += word;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u64) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    !(sum as u16)
}

// =========================================================================
// Basic correctness
// =========================================================================

#[test]
fn test_empty() {
    assert_eq!(checksum(&[]), reference_checksum(&[]));
}

#[test]
fn test_single_byte() {
    assert_eq!(checksum(&[0x45]), reference_checksum(&[0x45]));
}

#[test]
fn test_two_bytes() {
    assert_eq!(checksum(&[0x45, 0x00]), reference_checksum(&[0x45, 0x00]));
}

#[test]
fn test_three_bytes() {
    assert_eq!(
        checksum(&[0x45, 0x00, 0xab]),
        reference_checksum(&[0x45, 0x00, 0xab])
    );
}

#[test]
fn test_four_bytes() {
    assert_eq!(
        checksum(&[0x45, 0x00, 0x00, 0x30]),
        reference_checksum(&[0x45, 0x00, 0x00, 0x30])
    );
}

#[test]
fn test_five_bytes() {
    assert_eq!(
        checksum(&[0x45, 0x00, 0x00, 0x30, 0xff]),
        reference_checksum(&[0x45, 0x00, 0x00, 0x30, 0xff])
    );
}

// =========================================================================
// Known-good IPv4 headers
// =========================================================================

#[test]
fn test_ipv4_header_1() {
    // Version/IHL=0x45, TOS=0, total_len=48, id=0, flags=0x4000, ttl=64,
    // proto=ICMP, checksum=0, src=10.0.0.1, dst=10.0.0.2
    let data: [u8; 20] = [
        0x45, 0x00, 0x00, 0x30, 0x00, 0x00, 0x40, 0x00, 0x40, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x00,
        0x01, 0x0a, 0x00, 0x00, 0x02,
    ];
    let csum = checksum(&data);
    let mut verified = data;
    verified[10] = csum.to_be_bytes()[0];
    verified[11] = csum.to_be_bytes()[1];
    assert_eq!(checksum(&verified), 0);
}

#[test]
fn test_ipv4_header_2() {
    let data: [u8; 20] = [
        0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xac, 0x10, 0x0a,
        0x63, 0xac, 0x10, 0x0a, 0x0c,
    ];
    let csum = checksum(&data);
    let mut verified = data;
    verified[10] = csum.to_be_bytes()[0];
    verified[11] = csum.to_be_bytes()[1];
    assert_eq!(checksum(&verified), 0);
}

// =========================================================================
// Checksum struct matches one-shot
// =========================================================================

#[test]
fn test_incremental_two_parts() {
    let data: [u8; 20] = [
        0x45, 0x00, 0x00, 0x30, 0x00, 0x00, 0x40, 0x00, 0x40, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x00,
        0x01, 0x0a, 0x00, 0x00, 0x02,
    ];

    let csum_oneshot = checksum(&data);

    let mut hasher = Checksum::new();
    hasher.update(&data[..10]);
    hasher.update(&data[10..]);
    let csum_inc = hasher.finalize();

    assert_eq!(csum_oneshot, csum_inc);
}

#[test]
fn test_incremental_three_parts() {
    let data: [u8; 20] = [
        0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xac, 0x10, 0x0a,
        0x63, 0xac, 0x10, 0x0a, 0x0c,
    ];

    let csum_oneshot = checksum(&data);

    let mut hasher = Checksum::new();
    hasher.update(&data[..4]);
    hasher.update(&data[4..16]);
    hasher.update(&data[16..]);
    let csum_inc = hasher.finalize();

    assert_eq!(csum_oneshot, csum_inc);
}

#[test]
fn test_incremental_with_zeroed_checksum_field() {
    let data: [u8; 20] = [
        0x45, 0x00, 0x00, 0x30, 0x00, 0x00, 0x40, 0x00, 0x40, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x00,
        0x01, 0x0a, 0x00, 0x00, 0x02,
    ];

    let csum_oneshot = checksum(&data);

    let mut hasher = Checksum::new();
    hasher.update(&data[..10]);
    hasher.update(&[0, 0]);
    hasher.update(&data[12..]);
    let csum_inc = hasher.finalize();

    assert_eq!(csum_oneshot, csum_inc);
}

#[test]
fn test_reset() {
    let data: [u8; 20] = [
        0x45, 0x00, 0x00, 0x30, 0x00, 0x00, 0x40, 0x00, 0x40, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x00,
        0x01, 0x0a, 0x00, 0x00, 0x02,
    ];

    let expected = checksum(&data);

    let mut hasher = Checksum::new();
    hasher.update(&[0xFF, 0xFF, 0xFF, 0xFF]);
    hasher.reset();
    hasher.update(&data);
    assert_eq!(hasher.finalize(), expected);
}

#[test]
fn test_default_trait() {
    let mut a = Checksum::default();
    let mut b = Checksum::new();
    a.update(&[0x01, 0x02]);
    b.update(&[0x01, 0x02]);
    assert_eq!(a.finalize(), b.finalize());
}

#[test]
fn test_clone() {
    let mut original = Checksum::new();
    original.update(&[0x45, 0x00, 0x00, 0x30]);
    let cloned = original.clone();
    assert_eq!(original.finalize(), cloned.finalize());
}

// =========================================================================
// Boundary sizes (exercise the tiered loop structure)
// =========================================================================

#[test]
fn test_sizes_0_to_256() {
    let mut buf = [0u8; 256];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31);
    }
    for len in 0..=256 {
        assert_eq!(
            checksum(&buf[..len]),
            reference_checksum(&buf[..len]),
            "mismatch at len={len}"
        );
    }
}

#[test]
fn test_size_63_64_65() {
    let buf = [0xABu8; 256];
    for &len in &[63, 64, 65] {
        assert_eq!(
            checksum(&buf[..len]),
            reference_checksum(&buf[..len]),
            "mismatch at len={len}"
        );
    }
}

#[test]
fn test_size_127_128_129() {
    let buf = [0xCDu8; 256];
    for &len in &[127, 128, 129] {
        assert_eq!(
            checksum(&buf[..len]),
            reference_checksum(&buf[..len]),
            "mismatch at len={len}"
        );
    }
}

// =========================================================================
// TCP-style pseudo-header + header checksum
// =========================================================================

#[test]
fn test_tcp_checksum_incremental() {
    let pseudo: [u8; 12] = [192, 168, 1, 1, 192, 168, 1, 2, 0, 0, 0, 6];
    let tcp_length: [u8; 2] = [0x00, 0x14];
    let tcp_hdr: [u8; 20] = [
        0x00, 0x50, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let mut combined = [0u8; 34];
    combined[..12].copy_from_slice(&pseudo);
    combined[12..14].copy_from_slice(&tcp_length);
    combined[14..].copy_from_slice(&tcp_hdr);
    let csum_oneshot = checksum(&combined);

    let mut hasher = Checksum::new();
    hasher.update(&pseudo);
    hasher.update(&tcp_length);
    hasher.update(&tcp_hdr);
    let csum_inc = hasher.finalize();

    assert_eq!(csum_oneshot, csum_inc);
}

// =========================================================================
// Fold unit tests
// =========================================================================

#[test]
fn test_fold_zero() {
    let hasher = Checksum::new();
    assert_eq!(hasher.finalize(), 0xFFFF);
}

#[test]
fn test_fold_known_value() {
    assert_eq!(checksum(&[0xFF, 0xFF]), 0);
}

// =========================================================================
// Verification property: inserting computed checksum yields zero
// =========================================================================

#[test]
fn test_verification_property() {
    let mut buf = [0u8; 60];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(0x5A);
    }
    buf[10] = 0;
    buf[11] = 0;
    let csum = checksum(&buf);
    buf[10] = csum.to_be_bytes()[0];
    buf[11] = csum.to_be_bytes()[1];
    assert_eq!(checksum(&buf), 0);
}

// =========================================================================
// Larger buffers
// =========================================================================

#[test]
fn test_1500_bytes() {
    let mut buf = [0u8; 1500];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_add(0x37);
    }
    assert_eq!(checksum(&buf), reference_checksum(&buf));
}

#[test]
fn test_odd_length_large() {
    let mut buf = [0u8; 1501];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13);
    }
    assert_eq!(checksum(&buf), reference_checksum(&buf));
}

// =========================================================================
// Regression: odd trailing byte (wrong on big-endian targets)
//
// These use literal expected values so they do not depend on the reference
// implementation. The bug only showed on big-endian targets; run them there
// with e.g. `cargo +nightly miri test --target s390x-unknown-linux-gnu`.
// =========================================================================

#[test]
fn test_odd_length_known_values() {
    // 0x1234 + 0x5600 = 0x6834, !0x6834 = 0x97CB
    assert_eq!(checksum(&[0x12, 0x34, 0x56]), 0x97CB);
    // 0xAB00, !0xAB00 = 0x54FF
    assert_eq!(checksum(&[0xAB]), 0x54FF);
    // 0x1234 + 0x5678 + 0x9A00 = 0x102AC -> 0x02AD, !0x02AD = 0xFD52
    assert_eq!(checksum(&[0x12, 0x34, 0x56, 0x78, 0x9A]), 0xFD52);
    // 0x0102 + 0x0304 + 0x0506 + 0x0700 = 0x100C, !0x100C = 0xEFF3
    assert_eq!(checksum(&[1, 2, 3, 4, 5, 6, 7]), 0xEFF3);
}

// =========================================================================
// Regression: odd-length chunks in incremental updates
// =========================================================================

/// Feed `data` split at the given cut points and return the checksum.
fn checksum_split(data: &[u8], cuts: &[usize]) -> u16 {
    let mut hasher = Checksum::new();
    let mut start = 0;
    for &cut in cuts {
        hasher.update(&data[start..cut]);
        start = cut;
    }
    hasher.update(&data[start..]);
    hasher.finalize()
}

fn patterned<const N: usize>(mul: u8, add: u8) -> [u8; N] {
    let mut buf = [0u8; N];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(mul).wrapping_add(add);
    }
    buf
}

#[test]
fn test_incremental_odd_chunk_known_value() {
    // Stream 01 02 03: 0x0102 + 0x0300 = 0x0402, !0x0402 = 0xFBFD
    let mut hasher = Checksum::new();
    hasher.update(&[1]);
    hasher.update(&[2, 3]);
    assert_eq!(hasher.finalize(), 0xFBFD);

    let mut hasher = Checksum::new();
    hasher.update(&[1, 2, 3]);
    hasher.update(&[4, 5, 6, 7, 8]);
    // 0x0102 + 0x0304 + 0x0506 + 0x0708 = 0x1014, !0x1014 = 0xEFEB
    assert_eq!(hasher.finalize(), 0xEFEB);
}

#[test]
fn test_incremental_every_split_point() {
    // 201 bytes crosses the 4, 64 and 128 byte tiers on both sides of a cut.
    let buf: [u8; 201] = patterned(31, 0x11);
    let want = reference_checksum(&buf);
    assert_eq!(checksum(&buf), want);
    for cut in 0..=buf.len() {
        assert_eq!(checksum_split(&buf, &[cut]), want, "cut={cut}");
    }
}

#[test]
fn test_incremental_every_pair_of_split_points() {
    let buf: [u8; 41] = patterned(73, 0xC3);
    let want = reference_checksum(&buf);
    for a in 0..=buf.len() {
        for b in a..=buf.len() {
            assert_eq!(checksum_split(&buf, &[a, b]), want, "cuts={a},{b}");
        }
    }
}

#[test]
fn test_incremental_byte_at_a_time() {
    let buf: [u8; 133] = patterned(167, 0x7F);
    let mut hasher = Checksum::new();
    for b in &buf {
        hasher.update(core::slice::from_ref(b));
    }
    assert_eq!(hasher.finalize(), reference_checksum(&buf));
}

#[test]
fn test_incremental_odd_chunk_sizes() {
    let buf: [u8; 1501] = patterned(13, 0x05);
    let want = reference_checksum(&buf);
    for &step in &[1usize, 3, 5, 7, 63, 65, 127, 129, 333] {
        let mut hasher = Checksum::new();
        for chunk in buf.chunks(step) {
            hasher.update(chunk);
        }
        assert_eq!(hasher.finalize(), want, "step={step}");
    }
}

#[test]
fn test_incremental_empty_update_keeps_alignment() {
    let buf: [u8; 9] = patterned(29, 0xE1);
    let mut hasher = Checksum::new();
    hasher.update(&[]);
    hasher.update(&buf[..3]);
    hasher.update(&[]);
    hasher.update(&buf[3..]);
    hasher.update(&[]);
    assert_eq!(hasher.finalize(), reference_checksum(&buf));
}

#[test]
fn test_incremental_all_ones_odd_split() {
    // Sums that reduce to 0xFFFF must survive the swap at an odd offset.
    let buf = [0xFFu8; 64];
    for cut in 0..=buf.len() {
        assert_eq!(checksum_split(&buf, &[cut]), 0, "cut={cut}");
    }
}

#[test]
fn test_reset_clears_odd_offset() {
    let data = [0x45u8, 0x00, 0x00, 0x30, 0x12];
    let mut hasher = Checksum::new();
    hasher.update(&[0xAA, 0xBB, 0xCC]); // leaves the stream at an odd offset
    hasher.reset();
    hasher.update(&data);
    assert_eq!(hasher.finalize(), reference_checksum(&data));
}

#[test]
fn test_clone_keeps_odd_offset() {
    let buf: [u8; 11] = patterned(91, 0x3D);
    let mut hasher = Checksum::new();
    hasher.update(&buf[..5]);
    let mut copy = hasher.clone();
    copy.update(&buf[5..]);
    assert_eq!(copy.finalize(), reference_checksum(&buf));
}

// =========================================================================
// Documented size limit: exact up to 256 KiB of total input
// =========================================================================

/// Largest total input for which the checksum is documented to be exact.
const MAX_LEN: usize = 262_144;

/// All-0xFF data maximises the accumulator, the worst case for the fold.
static ONES: [u8; MAX_LEN] = [0xFF; MAX_LEN];

#[test]
fn test_max_ipv4_datagram() {
    // 12-byte pseudo-header + the largest IPv4 datagram.
    let data = &ONES[..12 + 65_535];
    assert_eq!(checksum(data), reference_checksum(data));

    let mut hasher = Checksum::new();
    hasher.update(&data[..12]);
    hasher.update(&data[12..33]); // 21 bytes: later chunks start at an odd offset
    hasher.update(&data[33..]);
    assert_eq!(hasher.finalize(), reference_checksum(data));
}

#[test]
fn test_documented_limit_is_exact() {
    assert_eq!(checksum(&ONES), 0);
    assert_eq!(checksum(&ONES[..MAX_LEN - 1]), 0x00FF);

    // Same bytes fed in odd-sized chunks, so most updates start mid-word.
    for &step in &[1usize, 1499, 65_535] {
        let mut hasher = Checksum::new();
        for chunk in ONES.chunks(step) {
            hasher.update(chunk);
        }
        assert_eq!(hasher.finalize(), 0, "step={step}");
    }

    // A non-uniform buffer of the same size.
    let mut buf = ONES.to_vec();
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= (i as u8).wrapping_mul(37);
    }
    let want = reference_checksum(&buf);
    assert_eq!(checksum(&buf), want);
    let mut hasher = Checksum::new();
    for chunk in buf.chunks(777) {
        hasher.update(chunk);
    }
    assert_eq!(hasher.finalize(), want);
}
