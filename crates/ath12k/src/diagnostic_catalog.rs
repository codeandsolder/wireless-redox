// SPDX-License-Identifier: GPL-2.0-only
//! Digest-qualified diagnostic namespaces shared by target decoders.

use crate::ce_hw::Chip;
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

impl Profile {
    /// Select a catalog using an independently measured exact SHA-256 digest.
    ///
    /// # Errors
    /// Unknown image, mismatched chip or noncanonical digest.
    pub fn from_digest(chip: Chip, digest: &str) -> Result<Self, Error> {
        let release = match (chip, digest) {
            (Chip::Ipq5332, "b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2")
            | (Chip::Qcn6432, "fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4") => {
                Release::Stock
            }
            (Chip::Ipq5332, "e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c")
            | (Chip::Qcn6432, "5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1") => {
                Release::Wbe
            }
            _ => return Err(Error::UnknownImage),
        };
        Ok(Self { chip, release })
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
