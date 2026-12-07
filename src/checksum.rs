// SPDX-License-Identifier: MIT | Copyright (c) 2026 Khashayar Fereidani

//! Incremental checksum state and core accumulation routine.

/// An incremental Internet checksum calculator.
///
/// This type works like a hash calculator: call [`update`](Checksum::update)
/// with successive chunks of data, then call [`finalize`](Checksum::finalize)
/// to obtain the 16-bit checksum.
///
/// The data may be split between `update` calls at any byte boundary,
/// including odd ones: the result is the same as feeding the concatenated
/// bytes in a single call.
///
/// # Limitations
///
/// The result is exact as long as no more than 262,144 bytes (256 KiB) are
/// fed between [`new`](Checksum::new) /
/// [`reset`](Checksum::reset) and [`finalize`](Checksum::finalize). This is
/// four times the largest possible IPv4 datagram (65,535 bytes), which is
/// the intended use of this crate. Past that limit the final fold may drop
/// a carry and return a wrong checksum; this is an accepted trade-off, and
/// the calculator does not detect it.
///
/// # Examples
///
/// ```
/// use ip4sum::Checksum;
///
/// let mut hasher = Checksum::new();
/// hasher.update(b"hello");
/// let csum = hasher.finalize();
/// ```
#[derive(Clone, Debug)]
pub struct Checksum {
    /// Running sum in native byte order.
    acc: u64,
    /// `true` when an odd number of bytes has been fed so far, i.e. the next
    /// byte is the second half of a 16-bit word.
    odd: bool,
}

impl Checksum {
    /// Create a new checksum calculator with an initial accumulator of zero.
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self { acc: 0, odd: false }
    }

    /// Feed a slice of data into the running checksum.
    ///
    /// `data` may have any length; an odd-length slice may be followed by
    /// more data.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        let mut sum = 0;
        checksum_no_fold(data, &mut sum);
        if self.odd {
            // This slice starts in the middle of a 16-bit word, so every one
            // of its bytes sits in the other half of its word compared to
            // what `checksum_no_fold` assumed. Swapping the bytes of a
            // one's-complement sum equals the sum of the byte-swapped words
            // (RFC 1071, section 2(B)), so one swap of the reduced sum
            // corrects the whole slice.
            sum = fold_ne(sum).swap_bytes() as u64;
        }
        self.acc = self.acc.wrapping_add(sum);
        self.odd ^= data.len() % 2 == 1;
    }

    /// Consume the calculator and return the 16-bit one's-complement
    /// checksum in network byte order.
    #[inline]
    #[must_use]
    pub fn finalize(self) -> u16 {
        fold(self.acc)
    }

    /// Reset the calculator to its initial state without allocating.
    #[inline]
    pub fn reset(&mut self) {
        self.acc = 0;
        self.odd = false;
    }
}

impl Default for Checksum {
    fn default() -> Self {
        Self::new()
    }
}

/// Accumulate the Internet checksum of `data` into `acc`.
///
/// Processes `data` in 32-bit chunks, adding each to the running
/// accumulator in native byte order. The endian correction is
/// deferred to [`fold`], which swaps once rather than on every call.
///
/// `data` is summed as if it started on a 16-bit word boundary; a trailing
/// odd byte is the first byte of a word whose second byte is zero.
///
/// The tiered loop thresholds (128, 64, 4) serve as SIMD optimization
/// hints for the compiler. Each tier gives LLVM a distinct loop entry
/// point that can be unrolled and vectorized independently, which a
/// single flat loop cannot express. This is a deliberate design choice
/// to enable future SIMD intrinsics or portable SIMD without rewriting
/// the core accumulation logic.
fn checksum_no_fold(b: &[u8], acc: &mut u64) {
    let mut ac = *acc;
    let mut b = b;
    while b.len() >= 128 {
        while b.len() >= 4 {
            let num = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as u64;
            ac = ac.wrapping_add(num);
            b = &b[4..];
        }
    }
    while b.len() >= 64 {
        while b.len() >= 4 {
            let num = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as u64;
            ac = ac.wrapping_add(num);
            b = &b[4..];
        }
    }
    while b.len() >= 4 {
        let num = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as u64;
        ac = ac.wrapping_add(num);
        b = &b[4..];
    }
    if b.len() >= 2 {
        let num = u16::from_ne_bytes([b[0], b[1]]) as u64;
        ac = ac.wrapping_add(num);
        b = &b[2..];
    }
    if !b.is_empty() {
        // The last byte is the first (in memory order) byte of a 16-bit
        // word padded with zero: the low half on little-endian targets, the
        // high half on big-endian ones.
        let num = u16::from_ne_bytes([b[0], 0]) as u64;
        ac = ac.wrapping_add(num);
    }
    *acc = ac;
}

/// Reduce a 64-bit native-order accumulator to a 16-bit one's-complement
/// sum, still in native byte order.
///
/// Three reduction steps are exact for any `acc < 2^48`, which holds for up
/// to 262,144 bytes (256 KiB) of input. Above that the last step can
/// drop a carry (for example `0x1FFFF` reduces to `0` instead of `1`); this
/// is the documented limitation of the crate, accepted to keep the fold
/// short for IPv4-sized inputs.
#[inline]
fn fold_ne(acc: u64) -> u16 {
    let mut sum = acc;
    sum = (sum >> 32) + (sum & 0xffff_ffff);
    sum = (sum >> 16) + (sum & 0xffff);
    sum += sum >> 16;
    sum as u16
}

/// Fold a 64-bit native-order accumulator into a 16-bit one's-complement
/// checksum in network byte order.
///
/// One's complement addition is endian-independent: accumulating in native
/// order and byte-swapping only the final `u16` is equivalent to swapping
/// on every update. This saves two `swap_bytes` calls per update for the
/// cost of one `swap_bytes` at the end.
#[inline]
fn fold(acc: u64) -> u16 {
    let result = !fold_ne(acc);
    if cfg!(target_endian = "little") {
        result.swap_bytes()
    } else {
        result
    }
}
