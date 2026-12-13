// SPDX-License-Identifier: GPL-2.0-only
//! Common CCMP/GCMP extended-IV wire layout.

/// Failure to decode or construct a cipher IV.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Eight IV bytes are not available.
    Truncated,
    /// Extended-IV bit is missing.
    MissingExtendedIv,
    /// Key index does not fit its two-bit field.
    KeyIndex,
}

/// Packet number and key index in a CCMP/GCMP extended IV.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtendedIv {
    pn: [u8; 6],
    key: u8,
}

impl ExtendedIv {
    /// Construct from PN bytes in ascending significance (PN0 through PN5).
    ///
    /// # Errors
    /// Key index exceeds the two-bit field.
    pub const fn new(pn: [u8; 6], key: u8) -> Result<Self, Error> {
        if key > 3 {
            Err(Error::KeyIndex)
        } else {
            Ok(Self { pn, key })
        }
    }

    /// Decode the common eight-byte layout.
    ///
    /// # Errors
    /// Truncated IV or missing extended-IV flag.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let [pn0, pn1, _, flags, pn2, pn3, pn4, pn5] =
            *bytes.first_chunk::<8>().ok_or(Error::Truncated)?;
        if flags & 0x20 == 0 {
            return Err(Error::MissingExtendedIv);
        }
        Ok(Self {
            pn: [pn0, pn1, pn2, pn3, pn4, pn5],
            key: flags >> 6,
        })
    }

    /// Encode the IV with reserved bits cleared.
    #[must_use = "restore the original packet-number wire representation"]
    pub const fn to_wire(self) -> [u8; 8] {
        let [pn0, pn1, pn2, pn3, pn4, pn5] = self.pn;
        [pn0, pn1, 0, 0x20 | (self.key << 6), pn2, pn3, pn4, pn5]
    }

    /// Original 48-bit packet number.
    #[must_use = "retain authenticated packet-number metadata"]
    pub const fn packet_number(self) -> u64 {
        let [pn0, pn1, pn2, pn3, pn4, pn5] = self.pn;
        u64::from_le_bytes([pn0, pn1, pn2, pn3, pn4, pn5, 0, 0])
    }

    /// Original key index.
    #[must_use = "resolve the correct receive key"]
    pub const fn key(self) -> u8 {
        self.key
    }
}

pub mod rsn;
