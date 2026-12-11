// SPDX-License-Identifier: GPL-2.0-only
//! Self-identifying raw evidence, with no inferred status extent.

use super::{Observation, Raw};
use crate::{
    transport::{BootIdentity, TxMonitorPublication},
    tx_monitor::{Completion, Destination, Filter, owner::BUFFER_BYTES},
};
use core::num::NonZeroU64;

/// Versioned diagnostic header: magic, boot, publication sequence, host
/// observation time, record index, raw payload length and descriptor.
pub const HEADER_BYTES: usize = 64;
/// Maximum encoded record length, including the original complete mapping.
pub const RECORD_BYTES: usize = HEADER_BYTES + BUFFER_BYTES as usize;
const MAGIC: [u8; 8] = *b"WTXM001\0";

/// Invalid or incomplete diagnostic evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A frame must belong to the exact power-evidence publication and boot.
    Publication,
    /// Only raw and genuine loss observations are accepted.
    Observation,
    /// Output/input extent is too short.
    Extent,
    /// Invalid capture magic, header or descriptor/payload correspondence.
    Header,
    /// A record changed boot/publication, skipped an index or reversed host time.
    Sequence,
}

/// Host observation metadata. The timestamp is the CPU observation time,
/// not a hardware transmission or firmware filter-application timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stamp {
    /// Physical boot.
    pub boot: BootIdentity,
    /// Exact CE power-filter publication sequence.
    pub publication: NonZeroU64,
    /// Monotonic host clock in nanoseconds.
    pub host_ns: u64,
    /// Zero-based index within this diagnostic capture.
    pub index: u32,
}

/// Encode exactly one original observation.
///
/// A rejected record leaves the output unchanged. Loss records have no
/// payload. Raw records preserve
/// every byte of the original synchronized mapping, including the seed.
///
/// # Errors
/// Wrong publication/boot, framed observation or insufficient space.
pub fn write(
    output: &mut [u8],
    boot: BootIdentity,
    publication: TxMonitorPublication,
    host_ns: u64,
    index: u32,
    observation: Observation<'_>,
) -> Result<usize, Error> {
    if publication.ticket.boot() != boot || publication.filter != Filter::PowerEvidence {
        return Err(Error::Publication);
    }
    let (descriptor, payload) = match observation {
        Observation::Loss(descriptor)
            if matches!(descriptor.completion(), Completion::Drop { .. }) =>
        {
            (descriptor, &[][..])
        }
        Observation::Raw(raw) => (raw.descriptor(), &raw.bytes()[..]),
        _ => return Err(Error::Observation),
    };
    let bytes = u32::try_from(payload.len()).map_err(|_| Error::Extent)?;
    let length = HEADER_BYTES + payload.len();
    let output = output.get_mut(..length).ok_or(Error::Extent)?;
    output[..8].copy_from_slice(&MAGIC);
    output[8..16].copy_from_slice(&boot.device.get().to_le_bytes());
    output[16..24].copy_from_slice(&boot.generation.get().to_le_bytes());
    output[24..32].copy_from_slice(&publication.ticket.sequence().to_le_bytes());
    output[32..40].copy_from_slice(&host_ns.to_le_bytes());
    output[40..44].copy_from_slice(&index.to_le_bytes());
    output[44..48].copy_from_slice(&bytes.to_le_bytes());
    output[48..64].copy_from_slice(&descriptor.raw());
    output[HEADER_BYTES..].copy_from_slice(payload);
    Ok(length)
}

/// One complete borrowed diagnostic record. This proves record framing,
/// not firmware application of the corresponding filter or RF measurement.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    /// Original host observation metadata.
    pub stamp: Stamp,
    /// Complete original descriptor and, for raw data, synchronized bytes.
    pub observation: Observation<'a>,
}

fn word(bytes: &[u8]) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        bytes.try_into().map_err(|_| Error::Header)?,
    ))
}
fn nonzero(bytes: &[u8]) -> Result<NonZeroU64, Error> {
    NonZeroU64::new(word(bytes)?).ok_or(Error::Header)
}
fn dword(bytes: &[u8]) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes.try_into().map_err(|_| Error::Header)?,
    ))
}

impl<'a> Record<'a> {
    /// Split one complete versioned record and the untouched remainder.
    ///
    /// # Errors
    /// Truncated or inconsistent record; no guessed extent or resync.
    pub fn split(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let header = bytes.get(..HEADER_BYTES).ok_or(Error::Extent)?;
        if header[..8] != MAGIC {
            return Err(Error::Header);
        }
        let stamp = Stamp {
            boot: BootIdentity {
                device: nonzero(&header[8..16])?,
                generation: nonzero(&header[16..24])?,
            },
            publication: nonzero(&header[24..32])?,
            host_ns: word(&header[32..40])?,
            index: dword(&header[40..44])?,
        };
        let length = dword(&header[44..48])?;
        let descriptor = Destination::new(header[48..64].try_into().map_err(|_| Error::Header)?);
        if length != 0 && length != u32::from(BUFFER_BYTES) {
            return Err(Error::Header);
        }
        let (payload, remaining) = bytes[HEADER_BYTES..]
            .split_at_checked(length as usize)
            .ok_or(Error::Extent)?;
        let observation = if length == 0 {
            if !matches!(descriptor.completion(), Completion::Drop { .. }) {
                return Err(Error::Header);
            }
            Observation::Loss(descriptor)
        } else {
            Observation::Raw(Raw::new(descriptor, payload).map_err(|_| Error::Header)?)
        };
        Ok((Self { stamp, observation }, remaining))
    }
}

/// Validate an entire finite capture's original boot, publication, order
/// and host observation chronology without inferring any DMA extent.
#[derive(Debug)]
pub struct Stream<'a> {
    remaining: &'a [u8],
    previous: Option<Stamp>,
}

impl<'a> Stream<'a> {
    /// Start a single original per-boot capture.
    #[must_use = "consume all records and check every error"]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            remaining: bytes,
            previous: None,
        }
    }

    fn accepts(&self, stamp: Stamp) -> bool {
        self.previous.map_or(stamp.index == 0, |previous| {
            previous.boot == stamp.boot
                && previous.publication == stamp.publication
                && previous.index.checked_add(1) == Some(stamp.index)
                && previous.host_ns <= stamp.host_ns
        })
    }
}

impl<'a> Iterator for Stream<'a> {
    type Item = Result<Record<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        let error = match Record::split(self.remaining) {
            Ok((record, remaining)) if self.accepts(record.stamp) => {
                self.previous = Some(record.stamp);
                self.remaining = remaining;
                return Some(Ok(record));
            }
            Ok(_) => Error::Sequence,
            Err(error) => error,
        };
        self.remaining = &[];
        Some(Err(error))
    }
}

impl core::iter::FusedIterator for Stream<'_> {}
