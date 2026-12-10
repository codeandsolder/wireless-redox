// SPDX-License-Identifier: GPL-2.0-only
//! Recovered Wave 7 HALPHY crystal dump command and normalized log records.
//!
//! The diagnostic emits separate register-derived and RAM BDF values. It
//! does not echo the host token, report the actual PHY identity, or return
//! success of either getter. In particular, zero-initialized outputs can
//! be logged. A decoded record is not a verified physical observation.

use core::num::NonZeroU64;
use wireless_mac80211::telemetry::Stamp;

use super::{Codes, Scope};
use crate::{
    ce_hw::Chip,
    diagnostic_catalog::{Identifier, Profile, Release},
    transport::{Radio, VifTarget},
};

/// A malformed or misattributed diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The catalog or VIF does not belong to the supplied owner.
    Scope,
    /// The firmware dispatcher narrows the VDEV identifier to eight bits.
    VdevRange,
    /// Identifier does not belong to this exact diagnostic catalog.
    Identifier,
    /// The descriptor requires exactly three normalized words.
    ArgumentCount,
    /// The register report names a different dump selector.
    Selector,
    /// A reported capacitor value exceeds the producer's representation.
    CodeRange,
    /// The magnitude cannot represent the producer's signed i16 value.
    PpmRange,
}

/// Static request encoding for the recovered read-only crystal dump.
///
/// Not a publication authorization. A live adapter must establish that
/// the exact image supports the command, that the target VIF is admitted,
/// and that the image's PHY-zero singleton belongs to the intended radio.
/// There is no arbitrary diagnostic selector, register address, or write
/// argument. The diagnostic token is not echoed by these log producers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DumpRequest {
    scope: Scope,
    profile: Profile,
    target: VifTarget,
    token: u32,
}

impl DumpRequest {
    /// Bind an offline command vector to an independently established
    /// PHY-zero scope and original VIF incarnation.
    ///
    /// # Errors
    /// Mismatched catalog chip or radio, or unrepresentable VDEV ID.
    pub fn new(
        scope: Scope,
        profile: Profile,
        target: VifTarget,
        token: u32,
    ) -> Result<Self, Error> {
        if scope.chip != profile.chip() || scope.radio != target.radio {
            return Err(Error::Scope);
        }
        if u8::try_from(target.vdev).is_err() {
            return Err(Error::VdevRange);
        }
        Ok(Self {
            scope,
            profile,
            target,
            token,
        })
    }

    /// The intended PHY-zero scope, not an echoed firmware PHY identity.
    #[must_use = "retain the original request scope"]
    pub const fn scope(self) -> Scope {
        self.scope
    }

    /// Exact image selected by the owner.
    #[must_use = "retain the original diagnostic namespace"]
    pub const fn profile(self) -> Profile {
        self.profile
    }

    /// Original VIF identity, including host incarnation.
    #[must_use = "validate the original VIF before any live publication"]
    pub const fn target(self) -> VifTarget {
        self.target
    }

    /// Host diagnostic token; not a response-correlation receipt.
    #[must_use = "retain the original token without inferring an echo"]
    pub const fn token(self) -> u32 {
        self.token
    }

    /// WMI header and two TLVs, without HTC framing.
    ///
    /// The stock host encoder uses command 0x1f003, fixed tag 0x147,
    /// array tag 0x10, module 67 and three words. The four target images
    /// dispatch module 67 / HALPHY subcommand 1 / PHY 0 / dump 4 to
    /// the crystal readback and RAM BDF diagnostic.
    #[must_use = "inspect the exact recovered command vector"]
    pub fn encode(self) -> [u8; 40] {
        let words = [
            0x1f003,
            0x0147_0010,
            self.target.vdev,
            67,
            3,
            self.token,
            0x0010_000c,
            1,
            0,
            4,
        ];
        let mut bytes = [0; 40];
        for (dst, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *dst = word.to_le_bytes();
        }
        bytes
    }
}

/// Independently established origin of a normalized log capture.
/// The log itself does not identify a VDEV, PHY or host request token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Origin {
    /// Boot-qualified receiving physical radio.
    pub radio: Radio,
    /// Independently established target image's physical chip.
    pub chip: Chip,
    /// Unique incarnation of the capture stream.
    pub collector: NonZeroU64,
    /// Original observation timestamp in the capture clock domain.
    pub stamp: Stamp,
}

/// Reported capacitor values, not verified getter success or frequency.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Record {
    /// Register-derived codes logged by the firmware dump handler.
    /// No raw register word or successful read receipt is supplied.
    RegisterDump(Codes),
    /// Runtime board data. This is not a persistent-calibration receipt.
    FirmwareBdf {
        /// Full u16 input/output fields as returned by the BDF getter.
        codes: Codes,
        /// Signed value printed as PPM by firmware. No physical
        /// frequency or clock-rate interpretation is established.
        reported_ppm: i16,
    },
}

/// A decoded diagnostic, retaining its exact catalog and capture origin.
/// This is intentionally not an oscillator tracker Observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    /// Digest-qualified descriptor catalog.
    pub profile: Profile,
    /// Original identifier and namespace.
    pub identifier: Identifier,
    /// Original capture provenance.
    pub origin: Origin,
    /// Decoded diagnostic fields.
    pub record: Record,
}

fn register_codes(chip: Chip, input: u32, output: u32) -> Result<Codes, Error> {
    let output_max = match chip {
        Chip::Ipq5332 => 511,
        Chip::Qcn6432 => 1023,
    };
    if input > 1023 || output > output_max {
        return Err(Error::CodeRange);
    }
    board_codes(input, output)
}

fn board_codes(input: u32, output: u32) -> Result<Codes, Error> {
    Ok(Codes {
        input: u16::try_from(input).map_err(|_| Error::CodeRange)?,
        output: u16::try_from(output).map_err(|_| Error::CodeRange)?,
    })
}

impl Report {
    /// Decode three independently normalized argument words.
    ///
    /// Stock identifiers are dictionary IDs; WBE identifiers are embedded
    /// ordinals and are not assumed to be live log IDs. Positive and
    /// negative BDF descriptors carry unsigned magnitude, not a signed
    /// third wire word. Both getter paths can emit zero-initialized fields.
    ///
    /// # Errors
    /// Wrong chip or namespace, unknown descriptor, malformed argument
    /// count, selector, capacitor field, or signed magnitude.
    pub fn decode(
        profile: Profile,
        identifier: Identifier,
        origin: Origin,
        words: &[u32],
    ) -> Result<Self, Error> {
        if origin.chip != profile.chip() {
            return Err(Error::Scope);
        }
        let id = profile.number(identifier).map_err(|_| Error::Identifier)?;
        let base = match (profile.chip(), profile.release()) {
            (Chip::Ipq5332, Release::Stock) => 7581,
            (Chip::Qcn6432, Release::Stock) => 7842,
            (Chip::Ipq5332, Release::Wbe) => 7075,
            (Chip::Qcn6432, Release::Wbe) => 7329,
        };
        let kind = id
            .checked_sub(base)
            .filter(|n| *n <= 2)
            .ok_or(Error::Identifier)?;
        let &[first, second, third] = words else {
            return Err(Error::ArgumentCount);
        };
        let record = if kind == 0 {
            if first != 4 {
                return Err(Error::Selector);
            }
            Record::RegisterDump(register_codes(profile.chip(), second, third)?)
        } else {
            let signed = if kind == 1 {
                i16::try_from(third).map_err(|_| Error::PpmRange)?
            } else {
                if !(1..=32768).contains(&third) {
                    return Err(Error::PpmRange);
                }
                i16::try_from(-i64::from(third)).map_err(|_| Error::PpmRange)?
            };
            Record::FirmwareBdf {
                codes: board_codes(first, second)?,
                reported_ppm: signed,
            }
        };
        Ok(Self {
            profile,
            identifier,
            origin,
            record,
        })
    }
}
