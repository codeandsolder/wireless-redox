// SPDX-License-Identifier: GPL-2.0-only
//! Shared robust order statistics with bounded kernel stack usage.

use super::{Error, Result};

// The generic core unstable quicksort's smallsort scratch is proportional
// to the element size and recursive quicksort adds more stack. On the
// actual ARM64 Kbuild this exceeded 3.7 KiB for burst records.
// Insertion sort for small arrays and iterative heapsort otherwise use
// only one element-sized swap and O(1) call depth, O(n log n) worst-case.
pub(super) fn sort_by_key<T, K: Ord>(work: &mut [T], key: impl Fn(&T) -> K) {
    if work.len() <= 16 {
        for end in 1..work.len() {
            let mut index = end;
            while index > 0 && key(&work[index - 1]) > key(&work[index]) {
                work.swap(index - 1, index);
                index -= 1;
            }
        }
        return;
    }
    for root in (0..work.len() / 2).rev() {
        sift(work, root, &key);
    }
    for end in (1..work.len()).rev() {
        work.swap(0, end);
        sift(&mut work[..end], 0, &key);
    }
}

fn sift<T, K: Ord>(heap: &mut [T], mut root: usize, key: &impl Fn(&T) -> K) {
    while root < heap.len() / 2 {
        // Only internal nodes are visited, so neither child computation
        // nor the following indexed accesses can overflow.
        let left = 2 * root + 1;
        let right = left + 1;
        let child = if right < heap.len() && key(&heap[left]) < key(&heap[right]) {
            right
        } else {
            left
        };
        if key(&heap[root]) >= key(&heap[child]) {
            return;
        }
        heap.swap(root, child);
        root = child;
    }
}

pub(super) fn central<T: Copy, S>(
    values: &[S],
    field: impl Fn(&S) -> T,
    midpoint: impl Fn(T, T) -> T,
) -> Result<T> {
    let high = field(
        values
            .get(values.len() / 2)
            .ok_or(Error::InsufficientEvidence)?,
    );
    if values.len().is_multiple_of(2) {
        let low = field(
            values
                .get(values.len() / 2 - 1)
                .ok_or(Error::InsufficientEvidence)?,
        );
        Ok(midpoint(low, high))
    } else {
        Ok(high)
    }
}

// Shared exact median/MAD primitive. The input is left sorted by absolute
// deviation, so both characterization and runtime gates consume a prefix.
pub(super) fn median_mad<S>(
    work: &mut [S],
    value: impl Fn(&S) -> i64 + Copy,
    deviation: impl Fn(&S) -> u64 + Copy,
    set_deviation: impl Fn(&mut S, u64),
) -> Result<(i64, u64)> {
    sort_by_key(work, value);
    let center = central(work, value, i64::midpoint)?;
    for item in work.iter_mut() {
        let distance = value(item).abs_diff(center);
        set_deviation(item, distance);
    }
    sort_by_key(work, deviation);
    Ok((center, central(work, deviation, u64::midpoint)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_sort_matches_original_and_preserves_every_element() {
        let mut random = 0x4f52_2700_u32;
        for len in 0..=257 {
            let mut original = [(0_u32, 0_usize); 257];
            for (index, item) in original[..len].iter_mut().enumerate() {
                random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *item = ((random >> 8) % 17, index);
            }
            let mut native = original;
            sort_by_key(&mut native[..len], |item| *item);
            original[..len].sort_unstable();
            assert_eq!(native, original);

            // Equal keys need not have the same ordering, but every
            // original element must survive and keys must be ordered.
            native[..len].reverse();
            sort_by_key(&mut native[..len], |item| item.0);
            assert!(native[..len].windows(2).all(|pair| pair[0].0 <= pair[1].0));
            native[..len].sort_unstable();
            assert_eq!(native, original);
        }
    }
}
