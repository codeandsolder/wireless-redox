// SPDX-License-Identifier: GPL-2.0-only
//! Wave7 factory ART identity and physical radio journal key encoding.

/// Immutable factory board record, validated before deriving either key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct FactoryIdentity([u8; 12]);

impl FactoryIdentity {
    pub(crate) fn from_factory_record(bytes: [u8; 12]) -> Option<Self> {
        fn valid(mac: &[u8]) -> bool {
            mac[0].trailing_zeros() >= 2 && mac.iter().any(|byte| *byte != 0)
        }

        let (first, second) = bytes.split_at(6);
        if !valid(first) || !valid(second) || first == second {
            return None;
        }
        Some(Self(bytes))
    }

    /// Stable key for the integrated physical radio.
    pub(crate) fn ipq5332_key(self) -> [u8; 16] {
        self.key(0)
    }

    /// Stable key for the hybrid physical radio, irrespective of 5/6 GHz
    /// front-end selection. This is not a firmware PDEV or link index.
    pub(crate) fn qcn6432_key(self) -> [u8; 16] {
        self.key(1)
    }

    fn key(self, slot: u8) -> [u8; 16] {
        let mut key = [b'W', b'7', 1, slot, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        key[4..].copy_from_slice(&self.0);
        key
    }
}
