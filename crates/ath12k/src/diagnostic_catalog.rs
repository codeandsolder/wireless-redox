// SPDX-License-Identifier: GPL-2.0-only
//! Digest-qualified diagnostic namespaces shared by target decoders.

use crate::ce_hw::Chip;

/// Failure to establish the original diagnostic namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unknown image, mismatched chip or noncanonical digest.
    UnknownImage,
    /// The identifier namespace does not match the known image.
    UnknownIdentifier,
}

/// Diagnostic identifier namespace of an independently qualified capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Identifier {
    /// Dictionary-validated stock firmware log identifier.
    DictionaryId(u32),
    /// Embedded descriptor ordinal (not a proven live firmware log ID).
    EmbeddedOrdinal(u32),
}

/// Exact known firmware diagnostic catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    chip: Chip,
    release: Release,
}

/// Exact recognized firmware release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Release {
    /// Original Acer stock image.
    Stock,
    /// WBE 1.4 image; embedded ordinals are not dictionary IDs.
    Wbe,
}

const STOCK_IPQ5332: [u8; 32] = [
    0xb8, 0xe7, 0x0d, 0x08, 0xd1, 0x34, 0xf6, 0x78, 0xc4, 0x04, 0x77, 0x06, 0xeb, 0x34, 0x71, 0x53,
    0x4f, 0x09, 0x9b, 0x29, 0x11, 0x24, 0x1a, 0xdc, 0xf3, 0x3e, 0xfb, 0x68, 0x77, 0x1d, 0xf8, 0xe2,
];
const STOCK_QCN6432: [u8; 32] = [
    0xfd, 0x96, 0x2c, 0xd0, 0x77, 0xde, 0x82, 0x8d, 0x79, 0xfe, 0x84, 0x1c, 0x1b, 0x3e, 0x2a, 0x72,
    0xb8, 0xd8, 0xda, 0xdd, 0xdc, 0xf4, 0x47, 0x73, 0xfb, 0xb0, 0x91, 0x5c, 0x19, 0xd4, 0x7c, 0xf4,
];
const WBE_IPQ5332: [u8; 32] = [
    0xe6, 0x39, 0x3d, 0x20, 0x1a, 0xb0, 0x84, 0xf1, 0x1b, 0xb8, 0x91, 0xef, 0xe5, 0x58, 0xe6, 0x43,
    0x1d, 0x50, 0xbd, 0xc2, 0x59, 0xb9, 0xe8, 0xc1, 0xb2, 0x2e, 0x54, 0x32, 0x3c, 0x0f, 0x1f, 0x3c,
];
const WBE_QCN6432: [u8; 32] = [
    0x50, 0x48, 0xf6, 0x44, 0xf4, 0xc8, 0xa7, 0xaa, 0xe0, 0xff, 0x24, 0xab, 0x36, 0x2c, 0xeb, 0x86,
    0xed, 0xe2, 0xcd, 0x9f, 0xd1, 0x2a, 0x81, 0x3c, 0xb6, 0xeb, 0xbb, 0xb4, 0x54, 0x0d, 0x0f, 0xd1,
];

impl Profile {
    /// Select a catalog using an independently measured exact SHA-256 digest.
    /// The binary digest is the original output of the loaded-image measurement,
    /// not an image name or firmware version string.
    ///
    /// # Errors
    /// Unknown image or mismatched chip.
    pub const fn from_sha256(chip: Chip, digest: [u8; 32]) -> Result<Self, Error> {
        let release = match (chip, digest) {
            (Chip::Ipq5332, STOCK_IPQ5332) | (Chip::Qcn6432, STOCK_QCN6432) => Release::Stock,
            (Chip::Ipq5332, WBE_IPQ5332) | (Chip::Qcn6432, WBE_QCN6432) => Release::Wbe,
            _ => return Err(Error::UnknownImage),
        };
        Ok(Self { chip, release })
    }

    /// Select a catalog from a canonical lowercase hexadecimal capture digest.
    ///
    /// # Errors
    /// Unknown image, mismatched chip or noncanonical digest.
    pub fn from_digest(chip: Chip, digest: &str) -> Result<Self, Error> {
        const fn digit(byte: u8) -> Result<u8, Error> {
            match byte {
                b'0'..=b'9' => Ok(byte - b'0'),
                b'a'..=b'f' => Ok(byte - b'a' + 10),
                _ => Err(Error::UnknownImage),
            }
        }
        let source: &[u8; 64] = digest
            .as_bytes()
            .try_into()
            .map_err(|_| Error::UnknownImage)?;
        let mut bytes = [0; 32];
        for (pair, result) in source.as_chunks::<2>().0.iter().zip(&mut bytes) {
            *result = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Self::from_sha256(chip, bytes)
    }

    /// Physical chip belonging to the catalog.
    #[must_use = "bind diagnostic records to their physical chip"]
    pub const fn chip(self) -> Chip {
        self.chip
    }

    /// Firmware release selected by the exact digest.
    #[must_use = "use the exact release to select the record layout"]
    pub const fn release(self) -> Release {
        self.release
    }

    /// Validate the identifier namespace and return its number.
    ///
    /// # Errors
    /// The namespace does not match the identified release.
    pub const fn number(self, identifier: Identifier) -> Result<u32, Error> {
        match (self.release, identifier) {
            (Release::Stock, Identifier::DictionaryId(id))
            | (Release::Wbe, Identifier::EmbeddedOrdinal(id)) => Ok(id),
            _ => Err(Error::UnknownIdentifier),
        }
    }
}
