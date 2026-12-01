// SPDX-License-Identifier: GPL-2.0-only
//! Checked, allocation-free logical packet spans over discontiguous owners.
//!
//! A span is a bounded range in an immutable sequence of byte slices.
//! Subspans and prefix reads never expose padding or bytes beyond the
//! original logical packet. Only requested small headers are copied.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    LengthOverflow,
    OutOfBounds,
}

/// An immutable logical packet range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Span<'a> {
    slices: &'a [&'a [u8]],
    offset: usize,
    length: usize,
}

impl<'a> Span<'a> {
    /// # Errors
    /// The sum of slice lengths must fit the address space.
    pub fn new(slices: &'a [&'a [u8]]) -> Result<Self, Error> {
        let length = slices.iter().try_fold(0usize, |length, slice| {
            length.checked_add(slice.len()).ok_or(Error::LengthOverflow)
        })?;
        Ok(Self {
            slices,
            offset: 0,
            length,
        })
    }

    #[must_use = "bound all logical packet reads"]
    pub const fn len(self) -> usize {
        self.length
    }

    #[must_use = "distinguish empty payload from a truncated header"]
    pub const fn is_empty(self) -> bool {
        self.length == 0
    }

    /// # Errors
    /// Rejects any range outside this span, including integer overflow.
    pub const fn range(self, offset: usize, length: usize) -> Result<Self, Error> {
        if offset > self.length || length > self.length - offset {
            return Err(Error::OutOfBounds);
        }
        Ok(Self {
            slices: self.slices,
            offset: self.offset + offset,
            length,
        })
    }

    /// # Errors
    /// Requires a complete prefix.
    pub fn read<const N: usize>(self, offset: usize) -> Result<[u8; N], Error> {
        let span = self.range(offset, N)?;
        let mut output = [0; N];
        let mut remaining = output.as_mut_slice();
        for bytes in span.chunks() {
            let (destination, tail) = remaining.split_at_mut(bytes.len());
            destination.copy_from_slice(bytes);
            remaining = tail;
        }
        Ok(output)
    }

    #[must_use = "transfer each borrowed slice without copying its payload"]
    pub const fn chunks(self) -> Chunks<'a> {
        Chunks {
            slices: self.slices,
            skip: self.offset,
            remaining: self.length,
        }
    }
}

/// Nonempty slices of a previously checked span.
#[derive(Clone, Debug)]
pub struct Chunks<'a> {
    slices: &'a [&'a [u8]],
    skip: usize,
    remaining: usize,
}

impl<'a> Iterator for Chunks<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        while let Some((slice, rest)) = self.slices.split_first() {
            self.slices = rest;
            if self.skip >= slice.len() {
                self.skip -= slice.len();
                continue;
            }
            let start = self.skip;
            self.skip = 0;
            let length = self.remaining.min(slice.len() - start);
            self.remaining -= length;
            return Some(&slice[start..start + length]);
        }
        None
    }
}

impl core::iter::FusedIterator for Chunks<'_> {}
