// SPDX-License-Identifier: GPL-2.0-only
//! Digest-qualified diagnostic namespaces shared by target decoders.

use crate::{ce_hw::Chip, transport::BootIdentity};

/// Original stock firmware diagnostic event and dictionary framing.
pub mod wire;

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

/// Original firmware-loader receipt.
///
/// Digests describe the exact MDT object
/// and the concatenated file-backed loadable extents in program-header order.
/// The latter is the original segment digest when exactly one segment loads.
/// A provider must obtain this receipt from the original successful boot;
/// re-reading a firmware filename cannot establish loaded-image provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoadedImage {
    /// Original physical boot retained by the successful load owner.
    pub boot: BootIdentity,
    /// Original physical chip that loaded the image.
    pub chip: Chip,
    /// Number of original loadable segments, including zero-fill-only ones.
    pub loadable_segments: u32,
    /// Sum of original file-backed lengths, excluding zero-fill tails.
    pub file_bytes: u64,
    /// Exact outer MDT object's SHA-256, retaining the original load geometry.
    pub metadata_digest: [u8; 32],
    /// SHA-256 of copied file extents, in program-header order.
    pub payload_digest: [u8; 32],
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

const STOCK_IPQ5332_MDT: [u8; 32] = [
    0xb0, 0xa8, 0x19, 0x30, 0x84, 0x3b, 0xe4, 0x47, 0x38, 0xf3, 0x2b, 0xe1, 0xff, 0xa6, 0x53, 0xbe,
    0x9c, 0x49, 0x9e, 0xe7, 0x46, 0xc9, 0x91, 0xea, 0xc2, 0xc8, 0x2c, 0x60, 0xbf, 0x4c, 0x78, 0x72,
];
const STOCK_QCN6432_MDT: [u8; 32] = [
    0x57, 0xb8, 0xb1, 0x7a, 0x92, 0xaa, 0xd2, 0xc8, 0x3b, 0x74, 0x7f, 0x19, 0x1f, 0xa1, 0x73, 0x45,
    0x48, 0x02, 0xb2, 0x94, 0x43, 0xbd, 0x6e, 0xc2, 0x9b, 0xb5, 0x9c, 0xec, 0xef, 0x3d, 0xc7, 0xe4,
];
const WBE_IPQ5332_MDT: [u8; 32] = [
    0xe1, 0xb5, 0x1d, 0x63, 0x6d, 0x3b, 0xec, 0x8e, 0x4e, 0x78, 0xb4, 0xf2, 0xcf, 0x28, 0x73, 0x9c,
    0x0a, 0x7c, 0x07, 0xc6, 0x0d, 0xff, 0x11, 0xa3, 0x82, 0xa1, 0x55, 0x20, 0xe5, 0xea, 0xac, 0x23,
];
const WBE_QCN6432_MDT: [u8; 32] = [
    0x33, 0xb2, 0x24, 0xad, 0x08, 0x21, 0xca, 0x4b, 0x23, 0x58, 0x1d, 0x08, 0x0e, 0x80, 0x01, 0x24,
    0xfa, 0x33, 0x5d, 0xf5, 0xa8, 0x14, 0x67, 0x3c, 0xdf, 0x2a, 0xdc, 0xc3, 0x47, 0xa6, 0x32, 0xf1,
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

    /// Select the known single-segment DSP diagnostic namespace from an
    /// original loader receipt. The payload must be exactly the known
    /// segment, rather than a concatenation with the same digest.
    /// Require the known original MDT too: identical payload bytes at
    /// different load geometry do not qualify the original image. This
    /// does not identify the shared root firmware or the board data.
    ///
    /// # Errors
    /// Unknown image, mismatched chip or unsupported loaded extent geometry.
    pub fn from_loaded_image(
        boot: BootIdentity,
        chip: Chip,
        image: &LoadedImage,
    ) -> Result<Self, Error> {
        if image.boot != boot || image.chip != chip || image.loadable_segments != 1 {
            return Err(Error::UnknownImage);
        }
        let profile = Self::from_sha256(chip, image.payload_digest)?;
        let (expected, metadata) = match (profile.chip, profile.release) {
            (Chip::Ipq5332, Release::Stock) => (0x56_8f10, STOCK_IPQ5332_MDT),
            (Chip::Qcn6432, Release::Stock) => (0x5e_9250, STOCK_QCN6432_MDT),
            (Chip::Ipq5332, Release::Wbe) => (0x57_e520, WBE_IPQ5332_MDT),
            (Chip::Qcn6432, Release::Wbe) => (0x5f_d7f0, WBE_QCN6432_MDT),
        };
        if image.file_bytes != expected || image.metadata_digest != metadata {
            return Err(Error::UnknownImage);
        }
        Ok(profile)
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
