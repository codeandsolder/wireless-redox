// SPDX-License-Identifier: GPL-2.0-only
//! Checked, allocation-free logical packet spans over discontiguous owners.
//!
//! A span contains a clipped first slice and the remaining backing slices.
//! Advancing a subspan drops already traversed slices, so repeated parsing
//! of an aggregate never scans its entire prefix again.

/// Failure to construct or access a logical byte span.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Combined segment length exceeds the representable extent.
    LengthOverflow,
    /// Requested byte range is outside the logical span.
    OutOfBounds,
}

/// An immutable logical packet range, contiguous or scattered.
#[derive(Clone, Copy)]
pub struct Span<'a> {
    head: &'a [u8],
    tail: &'a [&'a [u8]],
    length: usize,
}

impl core::fmt::Debug for Span<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Span")
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Span<'_> {
    fn eq(&self, other: &Self) -> bool {
        if self.length != other.length {
            return false;
        }
        if let (Some(left), Some(right)) = (self.contiguous(), other.contiguous()) {
            return left == right;
        }
        let mut left = self.chunks();
        let mut right = other.chunks();
        let mut a = left.next().unwrap_or_default();
        let mut b = right.next().unwrap_or_default();
        loop {
            if a.is_empty() {
                a = left.next().unwrap_or_default();
            }
            if b.is_empty() {
                b = right.next().unwrap_or_default();
            }
            let count = a.len().min(b.len());
            if count == 0 {
                return a.is_empty() && b.is_empty();
            }
            if a[..count] != b[..count] {
                return false;
            }
            a = &a[count..];
            b = &b[count..];
        }
    }
}

impl Eq for Span<'_> {}

impl<'a> Span<'a> {
    /// Represent a contiguous packet without allocating a slice table.
    #[must_use = "borrow the original contiguous packet"]
    pub const fn linear(bytes: &'a [u8]) -> Self {
        Self {
            head: bytes,
            tail: &[],
            length: bytes.len(),
        }
    }

    /// # Errors
    /// The sum of slice lengths must fit the address space.
    pub fn new(slices: &'a [&'a [u8]]) -> Result<Self, Error> {
        let length = slices.iter().try_fold(0usize, |length, slice| {
            length.checked_add(slice.len()).ok_or(Error::LengthOverflow)
        })?;
        let (head, tail) = slices
            .split_first()
            .map_or((&[][..], &[][..]), |(head, tail)| (*head, tail));
        Self { head, tail, length }.range(0, length)
    }

    /// Logical byte length across all retained segments.
    #[must_use = "bound all logical packet reads"]
    pub const fn len(self) -> usize {
        self.length
    }

    /// Whether the logical span contains no bytes.
    #[must_use = "distinguish empty payload from a truncated header"]
    pub const fn is_empty(self) -> bool {
        self.length == 0
    }

    /// Access a contiguous range directly when its backing permits it.
    #[must_use = "use the contiguous fast path without copying"]
    pub const fn contiguous(self) -> Option<&'a [u8]> {
        if self.head.len() == self.length {
            Some(self.head)
        } else {
            None
        }
    }

    /// # Errors
    /// Rejects any range outside this span, including integer overflow.
    pub fn range(self, mut offset: usize, length: usize) -> Result<Self, Error> {
        if offset > self.length || length > self.length - offset {
            return Err(Error::OutOfBounds);
        }
        if length == 0 {
            return Ok(Self::linear(&[]));
        }
        let mut head = self.head;
        let mut tail = self.tail;
        while offset >= head.len() {
            offset -= head.len();
            let (next, rest) = tail.split_first().ok_or(Error::OutOfBounds)?;
            head = next;
            tail = rest;
        }
        let head = &head[offset..offset + length.min(head.len() - offset)];
        if head.len() == length {
            return Ok(Self::linear(head));
        }
        Ok(Self { head, tail, length })
    }

    /// # Errors
    /// Requires the offset to lie within this span.
    pub fn suffix(self, offset: usize) -> Result<Self, Error> {
        self.range(
            offset,
            self.length.checked_sub(offset).ok_or(Error::OutOfBounds)?,
        )
    }

    /// # Errors
    /// Requires a complete prefix.
    pub fn read<const N: usize>(self, offset: usize) -> Result<[u8; N], Error> {
        let span = self.range(offset, N)?;
        if let Some(bytes) = span.contiguous() {
            return bytes.try_into().map_err(|_| Error::OutOfBounds);
        }
        let mut output = [0; N];
        let mut remaining = output.as_mut_slice();
        for bytes in span.chunks() {
            let (destination, tail) = remaining.split_at_mut(bytes.len());
            destination.copy_from_slice(bytes);
            remaining = tail;
        }
        Ok(output)
    }

    /// Iterate over the borrowed chunks covering this span.
    #[must_use = "transfer each borrowed slice without copying its payload"]
    pub const fn chunks(self) -> Chunks<'a> {
        Chunks {
            head: self.head,
            tail: self.tail,
            remaining: self.length,
        }
    }
}

/// Nonempty slices of a previously checked span.
#[derive(Clone, Debug)]
pub struct Chunks<'a> {
    head: &'a [u8],
    tail: &'a [&'a [u8]],
    remaining: usize,
}

impl<'a> Iterator for Chunks<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        while self.head.is_empty() {
            let (head, tail) = self.tail.split_first()?;
            self.head = head;
            self.tail = tail;
        }
        let length = self.remaining.min(self.head.len());
        let bytes = &self.head[..length];
        self.head = &[];
        self.remaining -= length;
        Some(bytes)
    }
}

impl core::iter::FusedIterator for Chunks<'_> {}
