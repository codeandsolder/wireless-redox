// SPDX-License-Identifier: GPL-2.0-only
//! Original TX-monitor status windows, without an inferred DMA extent.
//!
//! The two generated hardware descriptions call `END_OFFSET` an inclusive
//! dword index. The reference host compares it directly with byte-pointer
//! differences. Keep the two interpretations explicit; neither a plausible
//! TLV nor an untouched seeded suffix establishes a qualified profile.

use super::{
    Completion, Destination, Record, Tlv,
    owner::{self, BUFFER_BYTES, Claims},
};
use crate::monitor::Buffer;

/// Diagnostic fill value for every original window, including recycled ones.
pub const DIAGNOSTIC_SEED: u8 = 0xa5;

/// Interpretation selected by the caller's physical qualification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unit {
    /// Inclusive byte offset.
    Byte,
    /// Inclusive 32-bit word offset.
    Dword,
}

impl Unit {
    const fn bytes(self) -> usize {
        match self {
            Self::Byte => 1,
            Self::Dword => 4,
        }
    }
}

/// A status-window qualification or framing failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A loss descriptor carries no DMA buffer.
    Loss,
    /// The original synchronized mapping has the wrong fixed extent.
    Mapping,
    /// The selected interpretation exceeds the original mapped window.
    Extent {
        /// Explicitly selected interpretation.
        unit: Unit,
        /// Original twelve-bit descriptor offset.
        raw: u16,
    },
}

/// Original synchronized buffer and destination descriptor.
///
/// The complete initialized mapping is visible for diagnostics, including its seeded
/// suffix. Bytes in this view are not claimed to be a valid TLV stream.
#[derive(Clone, Copy, Debug)]
pub struct Raw<'a> {
    descriptor: Destination,
    bytes: &'a [u8; BUFFER_BYTES as usize],
    end_offset: u16,
}

impl<'a> Raw<'a> {
    /// Associate the actual returned descriptor and synchronized original
    /// fixed-sized buffer. The adapter must have retired its full cookie
    /// and synchronized its original mapping before calling this.
    ///
    /// # Errors
    /// Drop descriptors and incorrectly sized mappings have no raw view.
    pub fn new(descriptor: Destination, bytes: &'a [u8]) -> Result<Self, Error> {
        let Completion::Buffer { end_offset, .. } = descriptor.completion() else {
            return Err(Error::Loss);
        };
        Ok(Self {
            descriptor,
            bytes: bytes.try_into().map_err(|_| Error::Mapping)?,
            end_offset,
        })
    }

    /// Retain the complete original descriptor including debug bits.
    #[must_use = "preserve raw descriptor and original window together"]
    pub const fn descriptor(self) -> Destination {
        self.descriptor
    }

    /// The entire initialized mapping, not a purported valid payload.
    #[must_use = "preserve the complete raw DMA observation"]
    pub const fn bytes(self) -> &'a [u8; BUFFER_BYTES as usize] {
        self.bytes
    }

    /// Lower bound on the modified byte extent, relative to the original
    /// uniform seed. Bytes written with the seed value are indistinguishable
    /// from untouched bytes; this does not prove a DMA boundary.
    #[must_use = "compare against candidates without selecting a profile"]
    pub fn modified_lower_bound(self, seed: u8) -> usize {
        self.bytes
            .iter()
            .rposition(|byte| *byte != seed)
            .map_or(0, |index| index + 1)
    }

    /// Evaluate only the chosen interpretation. Do not select a unit by
    /// whichever candidate happens to fit or parse.
    ///
    /// # Errors
    /// The candidate extent cannot fit the synchronized original mapping.
    pub fn extent(self, unit: Unit) -> Result<Extent<'a>, Error> {
        let bytes = (usize::from(self.end_offset) + 1) * unit.bytes();
        Ok(Extent {
            descriptor: self.descriptor,
            bytes: self.bytes.get(..bytes).ok_or(Error::Extent {
                unit,
                raw: self.end_offset,
            })?,
            unit,
        })
    }
}

/// Original descriptor and bounded bytes under an explicitly selected
/// interpretation. Only the caller's external qualification establishes
/// whether this interpretation describes real hardware.
#[derive(Clone, Copy, Debug)]
pub struct Extent<'a> {
    descriptor: Destination,
    bytes: &'a [u8],
    unit: Unit,
}

impl<'a> Extent<'a> {
    /// Exact original descriptor, including the terminal/loss semantics.
    #[must_use = "retain the original window identity and reason"]
    pub const fn descriptor(self) -> Destination {
        self.descriptor
    }

    /// Bounded byte extent under this interpretation.
    #[must_use = "inspect only the chosen bounded extent"]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }

    /// Explicit interpretation used to bound these bytes.
    #[must_use = "record the interpretation with the evidence"]
    pub const fn unit(self) -> Unit {
        self.unit
    }

    /// Iterate only within this bounded extent. A malformed record is
    /// reported, not padded or silently truncated. A framing error ends
    /// iteration; a known-tag length error retains the next proven boundary.
    #[must_use = "handle all complete records and every framing error"]
    pub const fn records(self) -> Records<'a> {
        Records {
            remaining: self.bytes,
        }
    }
}

/// Finite record iterator over one bounded status extent.
///
/// A split error consumes no imaginary record; an independently framed decode error
/// still permits accounting for later correctly framed packet references.
#[derive(Debug)]
pub struct Records<'a> {
    remaining: &'a [u8],
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<Record<'a>, super::Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        match Tlv::split(self.remaining) {
            Ok((tlv, remaining)) => {
                self.remaining = remaining;
                Some(tlv.decode())
            }
            Err(error) => {
                self.remaining = &[];
                Some(Err(error))
            }
        }
    }
}

impl core::iter::FusedIterator for Records<'_> {}

/// Capture mode is selected before posting the original buffer cohort.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Preserve raw seeded observations without inferring their extent.
    /// No packet reference is interpreted and unresolved owners require
    /// the physical fence. The adapter does not refill after polling begins.
    Diagnostic,
    /// Interpret a physically qualified extent convention.
    Qualified(Unit),
}

/// Original status observation. Only a framed extent has passed the
/// selected unit's complete record and metadata-only checks.
#[derive(Clone, Copy, Debug)]
pub enum Observation<'a> {
    /// Backpressure loss with no DMA buffer owner.
    Loss(Destination),
    /// Diagnostic-only original mapping, including initialized suffix.
    Raw(Raw<'a>),
    /// Bounded and framed original status, not a calibrated RF measurement.
    Framed(Extent<'a>),
}

/// Failure to validate one status window and account for embedded owners.
#[derive(Debug, Eq, PartialEq)]
pub enum InspectError<E> {
    /// Original descriptor extent is invalid for the chosen unit.
    Extent(Error),
    /// Known record length or framing failed.
    Record(super::Error),
    /// Embedded packet reference could not retire its original owner.
    Reference(owner::Error),
    /// Adapter could not synchronize a returned packet mapping.
    Retire(E),
    /// Packet reference was accounted for but contradicted the filter.
    UnexpectedPacket,
}

/// Validate every framed record before admitting a metadata-only window.
///
/// Retire independently framed embedded packet references even after an
/// earlier record error. A broken framing boundary is not guessed. The
/// original buffer inventory retains all unresolved owners for the fence.
/// A valid embedded reference is still a capture fault.
///
/// # Errors
/// Invalid extent, record, unexpected reference or adapter failure; no
/// metadata-only evidence is returned after any such failure.
pub fn inspect<'a, T, E>(
    raw: Raw<'a>,
    unit: Unit,
    claims: &mut Claims<'_, T>,
    mut retire: impl FnMut(Buffer<T>) -> Result<(), E>,
) -> Result<Extent<'a>, InspectError<E>> {
    let extent = raw.extent(unit).map_err(InspectError::Extent)?;
    let mut first = None;
    for record in extent.records() {
        let error = match record {
            Err(error) => InspectError::Record(error),
            Ok(Record::Packet(reference)) => match claims.packet(reference) {
                Ok(buffer) => match retire(buffer) {
                    Ok(()) => InspectError::UnexpectedPacket,
                    Err(error) => InspectError::Retire(error),
                },
                Err(error) => InspectError::Reference(error),
            },
            Ok(_) => continue,
        };
        if first.is_none() {
            first = Some(error);
        }
    }
    first.map_or(Ok(extent), Err)
}

/// Bounded, self-identifying diagnostic capture records.
pub mod capture;
