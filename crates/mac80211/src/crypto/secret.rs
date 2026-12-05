// SPDX-License-Identifier: GPL-2.0-only
//! Shared comparison and explicit cleanup for native key material.

use core::{
    hint::black_box,
    sync::atomic::{Ordering, compiler_fence},
};

/// Compare complete, equal-length byte strings. Length is public; no
/// data-dependent short circuit is intended within a matching extent.
///
/// The compiler barrier inhibits reduction to an early-exit comparison.
/// Audit optimized machine code for the qualified compiler/target. This
/// is not a guarantee against microarchitectural side channels.
#[must_use = "reject mismatched secret material or integrity tags"]
#[inline(never)]
pub fn equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let (left_words, left_tail) = left.as_chunks::<8>();
    let (right_words, right_tail) = right.as_chunks::<8>();
    let mut difference = 0u64;
    for (a, b) in left_words.iter().zip(right_words) {
        difference = black_box(difference | (u64::from_ne_bytes(*a) ^ u64::from_ne_bytes(*b)));
    }
    for (a, b) in left_tail.iter().zip(right_tail) {
        difference = black_box(difference | u64::from(a ^ b));
    }
    let matched = difference == 0;
    erase(core::slice::from_mut(&mut difference));
    matched
}

/// Compare exactly the negotiated public BIP tag width. A full CMAC or
/// GMAC calculation is 16 bytes; only CMAC-128 transmits the 8-byte prefix.
/// Truncated or oversized received fields are never accepted.
#[must_use = "authenticate exactly the negotiated transmitted tag"]
pub fn bip_tag(expected: &[u8; 16], received: &[u8], width: usize) -> bool {
    matches!(width, 8 | 16) && received.len() == width && equal(&expected[..width], received)
}

/// Clear initialized integer state and keep the stores observable through
/// a compiler barrier. This is safe Rust; qualify the generated stores
/// for each compiler. It cannot guarantee erasure of register spills.
pub fn erase<T: Copy + Default>(words: &mut [T]) {
    words.fill(T::default());
    let _ = black_box(words);
    compiler_fence(Ordering::SeqCst);
}

/// An explicitly consumed temporary byte array, erased on every exit.
pub struct Bytes<const N: usize>(pub [u8; N]);

impl<const N: usize> Drop for Bytes<N> {
    fn drop(&mut self) {
        erase(&mut self.0);
    }
}
