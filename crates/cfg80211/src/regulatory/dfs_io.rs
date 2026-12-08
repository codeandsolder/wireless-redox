// SPDX-License-Identifier: GPL-2.0-only
//! Framed privileged DFS journal transport. Neither endpoint infers RF credit.

use super::{ClockBounds, Error};
use core::num::NonZeroU64;

/// Maximum journal size, larger than the entire physical Wi-Fi channel inventory.
pub const MAX_JOURNAL: usize = 65_536;
/// Maximum complete transport frame.
pub const MAX_FRAME: usize = MAX_JOURNAL + 40;

/// Permanent physical radio storage key, independent of the boot incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RadioKey(pub [u8; 16]);

/// Request operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Operation {
    /// Read the journal.
    Load = 1,
    /// Atomically replace and synchronize the journal.
    Save = 2,
    /// Obtain qualified clock evidence.
    Clock = 3,
}

/// Request from the kernel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request<'a> {
    /// Unique transaction in the broker's lifetime.
    pub id: NonZeroU64,
    /// Operation.
    pub op: Operation,
    /// Stable hardware key (zero for Clock).
    pub key: RadioKey,
    /// Journal bytes for Save only.
    pub journal: &'a [u8],
}

/// Durable operation outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Status {
    /// Operation completed; Save is durable.
    Ok = 0,
    /// Journal does not exist.
    Missing = 1,
    /// Journal invalid or wrong installation.
    Invalid = 2,
    /// Storage operation failed.
    Io = 3,
}

/// Qualified UTC interval sampled at a monotonic timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockSample {
    /// `CLOCK_MONOTONIC` milliseconds.
    pub monotonic_ms: u64,
    /// UTC interval at that instant.
    pub bounds: ClockBounds,
}

impl ClockSample {
    /// Translate a recent sample to the owner's monotonic time.
    /// Include clock-rate and millisecond-rounding uncertainty.
    #[must_use = "do not substitute an unqualified clock sample"]
    pub fn at(self, now: u64) -> Option<ClockBounds> {
        let delta = now.checked_sub(self.monotonic_ms)?;
        // A sample is not a continuous clock-quality guarantee. Requery rather
        // than extrapolate indefinitely (e.g. over a suspend or clock step).
        if delta > 5_000 {
            return None;
        }
        let margin = delta.div_ceil(1_000).checked_add(2)?;
        let (lo, hi) = self.bounds.bounds();
        ClockBounds::new(
            lo.checked_add(delta)?.saturating_sub(margin),
            hi.checked_add(delta)?.checked_add(margin)?,
        )
    }
}

/// Response to the matching transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Response<'a> {
    /// Transaction identity.
    pub id: NonZeroU64,
    /// Storage status.
    pub status: Status,
    /// Optional clock sample, independent of storage success.
    pub clock: Option<ClockSample>,
    /// Journal on successful Load only.
    pub journal: &'a [u8],
}

fn id(bytes: &[u8]) -> Result<NonZeroU64, Error> {
    NonZeroU64::new(number(bytes)?).ok_or(Error::Evidence)
}
fn number(bytes: &[u8]) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        bytes.try_into().map_err(|_| Error::Evidence)?,
    ))
}
fn frame<'a>(out: &'a mut [u8], header: usize, payload: &[u8]) -> Result<&'a mut [u8], Error> {
    if payload.len() > MAX_JOURNAL {
        return Err(Error::Capacity);
    }
    let out = out
        .get_mut(..header + payload.len())
        .ok_or(Error::Capacity)?;
    out[..header].fill(0);
    out[header..].copy_from_slice(payload);
    Ok(out)
}

impl<'a> Request<'a> {
    fn valid(self) -> bool {
        (self.key.0 == [0; 16]) == (self.op == Operation::Clock)
            && self.journal.is_empty() == (self.op != Operation::Save)
            && self.journal.len() <= MAX_JOURNAL
    }

    /// Encode a complete request.
    /// # Errors
    /// Invalid request or inadequate storage.
    pub fn encode(self, out: &mut [u8]) -> Result<usize, Error> {
        if !self.valid() {
            return Err(Error::Evidence);
        }
        let out = frame(out, 32, self.journal)?;
        out[..8].copy_from_slice(&self.id.get().to_le_bytes());
        out[8] = self.op as u8;
        out[16..32].copy_from_slice(&self.key.0);
        Ok(out.len())
    }

    /// Decode exactly one request.
    /// # Errors
    /// Invalid frame.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < 32 || bytes[9..16] != [0; 7] {
            return Err(Error::Evidence);
        }
        let request = Self {
            id: id(&bytes[..8])?,
            op: match bytes[8] {
                1 => Operation::Load,
                2 => Operation::Save,
                3 => Operation::Clock,
                _ => return Err(Error::Evidence),
            },
            key: RadioKey(bytes[16..32].try_into().map_err(|_| Error::Evidence)?),
            journal: &bytes[32..],
        };
        if !request.valid() {
            return Err(Error::Evidence);
        }
        Ok(request)
    }
}

impl<'a> Response<'a> {
    /// Encode a complete response.
    /// # Errors
    /// Inadequate storage or unexpected journal on failure.
    pub fn encode(self, out: &mut [u8]) -> Result<usize, Error> {
        if self.status != Status::Ok && !self.journal.is_empty() {
            return Err(Error::Evidence);
        }
        let out = frame(out, 40, self.journal)?;
        out[..8].copy_from_slice(&self.id.get().to_le_bytes());
        out[8] = self.status as u8;
        if let Some(clock) = self.clock {
            let (lo, hi) = clock.bounds.bounds();
            out[16..24].copy_from_slice(&clock.monotonic_ms.to_le_bytes());
            out[24..32].copy_from_slice(&lo.to_le_bytes());
            out[32..40].copy_from_slice(&hi.to_le_bytes());
        }
        Ok(out.len())
    }

    /// Decode exactly one response.
    /// # Errors
    /// Invalid frame or oversized journal.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        if !(40..=MAX_FRAME).contains(&bytes.len()) || bytes[9..16] != [0; 7] {
            return Err(Error::Evidence);
        }
        let status = match bytes[8] {
            0 => Status::Ok,
            1 => Status::Missing,
            2 => Status::Invalid,
            3 => Status::Io,
            _ => return Err(Error::Evidence),
        };
        let clock = if bytes[16..40] == [0; 24] {
            None
        } else {
            Some(ClockSample {
                monotonic_ms: number(&bytes[16..24])?,
                bounds: ClockBounds::new(number(&bytes[24..32])?, number(&bytes[32..40])?)
                    .ok_or(Error::Evidence)?,
            })
        };
        let journal = &bytes[40..];
        if status != Status::Ok && !journal.is_empty() {
            return Err(Error::Evidence);
        }
        Ok(Self {
            id: id(&bytes[..8])?,
            status,
            clock,
            journal,
        })
    }
}
