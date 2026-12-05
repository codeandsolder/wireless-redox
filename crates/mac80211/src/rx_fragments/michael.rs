// SPDX-License-Identifier: GPL-2.0-only
// Derived from Linux net/wireless/michael-mic.c.
// Copyright 2002-2003, Instant802 Networks, Inc.
//! Streaming Michael MIC over the MSDU, not its individual MPDUs.

use wireless_ieee80211::frame::Addresses;

/// State is intentionally not exposed through Debug (it contains key material).
pub(super) struct Michael {
    left: u32,
    right: u32,
    partial: [u8; 4],
    used: usize,
}

impl Michael {
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "borrow key material rather than copying the secret"
    )]
    pub(super) const fn new(key: &[u8; 8]) -> Self {
        let (words, _) = key.as_chunks::<4>();
        Self {
            left: u32::from_le_bytes(words[0]),
            right: u32::from_le_bytes(words[1]),
            partial: [0; 4],
            used: 0,
        }
    }

    pub(super) fn start(&mut self, addresses: Addresses, priority: u8) {
        self.update(&addresses.destination);
        self.update(&addresses.source);
        self.update(&[priority, 0, 0, 0]);
    }

    const fn block(&mut self, word: u32) {
        self.left ^= word;
        self.right ^= self.left.rotate_left(17);
        self.left = self.left.wrapping_add(self.right);
        self.right ^= ((self.left & 0xff00_ff00) >> 8) | ((self.left & 0x00ff_00ff) << 8);
        self.left = self.left.wrapping_add(self.right);
        self.right ^= self.left.rotate_left(3);
        self.left = self.left.wrapping_add(self.right);
        self.right ^= self.left.rotate_right(2);
        self.left = self.left.wrapping_add(self.right);
    }

    pub(super) fn update(&mut self, mut bytes: &[u8]) {
        if self.used != 0 {
            let count = (4 - self.used).min(bytes.len());
            self.partial[self.used..self.used + count].copy_from_slice(&bytes[..count]);
            self.used += count;
            bytes = &bytes[count..];
            if self.used != 4 {
                return;
            }
            self.block(u32::from_le_bytes(self.partial));
            self.used = 0;
        }
        let (words, tail) = bytes.as_chunks::<4>();
        for word in words {
            self.block(u32::from_le_bytes(*word));
        }
        self.partial = [0; 4];
        self.partial[..tail.len()].copy_from_slice(tail);
        self.used = tail.len();
    }

    pub(super) fn finish(&mut self) -> [u8; 8] {
        self.partial[self.used] = 0x5a;
        self.block(u32::from_le_bytes(self.partial));
        self.block(0);
        let mut result = [0; 8];
        result[..4].copy_from_slice(&self.left.to_le_bytes());
        result[4..].copy_from_slice(&self.right.to_le_bytes());
        result
    }
}

impl Drop for Michael {
    fn drop(&mut self) {
        use crate::crypto::secret::erase;
        erase(core::slice::from_mut(&mut self.left));
        erase(core::slice::from_mut(&mut self.right));
        erase(&mut self.partial);
    }
}
