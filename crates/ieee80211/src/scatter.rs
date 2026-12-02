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

    /// Build a span using caller-provided slice-table storage.
    ///
    /// Empty chunks consume no storage. The packet data is never copied.
    ///
    /// # Errors
    /// Too many chunks for the scratch table or combined extent overflow.
    pub fn from_chunks<'data: 'a>(
        chunks: impl IntoIterator<Item = &'data [u8]>,
        scratch: &'a mut [&'data [u8]],
    ) -> Result<Self, Error> {
        let mut count = 0;
        for chunk in chunks.into_iter().filter(|chunk| !chunk.is_empty()) {
            *scratch.get_mut(count).ok_or(Error::OutOfBounds)? = chunk;
            count += 1;
        }
        Self::new(&scratch[..count])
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

/// Sequential cursor over an iterator of borrowed packet fragments.
/// Unlike a random-access span, no slice table is required. After a failed
/// read or skip, discard the cursor rather than resuming parsing.
#[derive(Clone, Debug)]
pub struct Cursor<'a, I> {
    fragments: I,
    current: &'a [u8],
    offset: usize,
}

impl<'a, I: Iterator<Item = &'a [u8]>> Cursor<'a, I> {
    /// Start at the first fragment, with an empty current slice.
    #[must_use = "retain the cursor to consume the packet"]
    pub const fn new(fragments: I) -> Self {
        Self {
            fragments,
            current: &[],
            offset: 0,
        }
    }

    /// Number of successfully traversed bytes.
    #[must_use = "locate fields in the original packet"]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Read a fixed-size field, including across fragment boundaries.
    ///
    /// # Errors
    /// The complete field does not fit.
    pub fn read<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut bytes = [0; N];
        if let Some((head, tail)) = self.current.split_first_chunk::<N>() {
            self.current = tail;
            self.offset = self.offset.checked_add(N).ok_or(Error::OutOfBounds)?;
            return Ok(*head);
        }
        self.read_into(&mut bytes)?;
        Ok(bytes)
    }

    /// Copy an arbitrarily sized field across fragment boundaries.
    ///
    /// # Errors
    /// The complete destination does not fit the remaining packet.
    pub fn read_into(&mut self, mut rest: &mut [u8]) -> Result<(), Error> {
        let offset = self
            .offset
            .checked_add(rest.len())
            .ok_or(Error::OutOfBounds)?;
        while !rest.is_empty() {
            if self.current.is_empty() {
                self.current = self.fragments.next().ok_or(Error::OutOfBounds)?;
                continue;
            }
            let n = rest.len().min(self.current.len());
            let (src, tail) = self.current.split_at(n);
            self.current = tail;
            let (dst, tail) = rest.split_at_mut(n);
            dst.copy_from_slice(src);
            rest = tail;
        }
        self.offset = offset;
        Ok(())
    }

    /// Read one little-endian 32-bit word.
    ///
    /// # Errors
    /// The complete word does not fit.
    pub fn word(&mut self) -> Result<u32, Error> {
        self.read().map(u32::from_le_bytes)
    }

    /// Read a fixed array of little-endian words.
    ///
    /// # Errors
    /// The complete array does not fit.
    pub fn words<const N: usize>(&mut self) -> Result<[u32; N], Error> {
        let mut words = [0; N];
        for word in &mut words {
            *word = self.word()?;
        }
        Ok(words)
    }

    /// Advance without copying any payload.
    ///
    /// # Errors
    /// The requested extent does not fit.
    pub fn skip(&mut self, mut count: usize) -> Result<(), Error> {
        self.offset = self.offset.checked_add(count).ok_or(Error::OutOfBounds)?;
        while count > 0 {
            if self.current.is_empty() {
                self.current = self.fragments.next().ok_or(Error::OutOfBounds)?;
                continue;
            }
            let n = count.min(self.current.len());
            self.current = &self.current[n..];
            count -= n;
        }
        Ok(())
    }

    /// Consume the cursor and iterate the remaining borrowed byte ranges.
    #[must_use = "retain the original packet fragments without copying"]
    pub fn into_chunks(self) -> impl Iterator<Item = &'a [u8]> {
        core::iter::once(self.current)
            .chain(self.fragments)
            .filter(|chunk| !chunk.is_empty())
    }

    /// Count all remaining bytes, consuming the cursor.
    ///
    /// # Errors
    /// The combined extent overflows.
    pub fn remaining(mut self) -> Result<usize, Error> {
        self.fragments
            .try_fold(self.current.len(), |sum, fragment| {
                sum.checked_add(fragment.len()).ok_or(Error::LengthOverflow)
            })
    }
}
