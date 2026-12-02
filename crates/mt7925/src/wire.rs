// SPDX-License-Identifier: GPL-2.0-only
//! Internal checked cursor over synchronized DMA fragments.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Truncated;

/// Sequential cursor over the original synchronized fragments.
#[derive(Clone, Debug)]
pub(super) struct Cursor<'a, I> {
    fragments: I,
    current: &'a [u8],
    pub(super) offset: usize,
}

impl<'a, I: Iterator<Item = &'a [u8]>> Cursor<'a, I> {
    pub(super) const fn new(fragments: I) -> Self {
        Self {
            fragments,
            current: &[],
            offset: 0,
        }
    }

    pub(super) fn read<const N: usize>(&mut self) -> Result<[u8; N], Truncated> {
        let mut bytes = [0; N];
        if let Some((head, tail)) = self.current.split_first_chunk::<N>() {
            self.current = tail;
            self.offset = self.offset.checked_add(N).ok_or(Truncated)?;
            return Ok(*head);
        }
        let mut rest = bytes.as_mut_slice();
        while !rest.is_empty() {
            if self.current.is_empty() {
                self.current = self.fragments.next().ok_or(Truncated)?;
                continue;
            }
            let n = rest.len().min(self.current.len());
            let (src, tail) = self.current.split_at(n);
            self.current = tail;
            let (dst, tail) = rest.split_at_mut(n);
            dst.copy_from_slice(src);
            rest = tail;
        }
        self.offset = self.offset.checked_add(N).ok_or(Truncated)?;
        Ok(bytes)
    }

    pub(super) fn word(&mut self) -> Result<u32, Truncated> {
        self.read().map(u32::from_le_bytes)
    }

    pub(super) fn words<const N: usize>(&mut self) -> Result<[u32; N], Truncated> {
        let mut words = [0; N];
        for word in &mut words {
            *word = self.word()?;
        }
        Ok(words)
    }

    pub(super) fn skip(&mut self, mut count: usize) -> Result<(), Truncated> {
        self.offset = self.offset.checked_add(count).ok_or(Truncated)?;
        while count > 0 {
            if self.current.is_empty() {
                self.current = self.fragments.next().ok_or(Truncated)?;
                continue;
            }
            let n = count.min(self.current.len());
            self.current = &self.current[n..];
            count -= n;
        }
        Ok(())
    }

    pub(super) fn remaining(mut self) -> Result<usize, Truncated> {
        self.fragments
            .try_fold(self.current.len(), |sum, fragment| {
                sum.checked_add(fragment.len()).ok_or(Truncated)
            })
    }
}
