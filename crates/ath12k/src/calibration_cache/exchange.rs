// SPDX-License-Identifier: GPL-2.0-only
//! Read-only calibration statistics request and correlated response assembly.
//!
//! The serialized original HTC owner supplies boot-qualified context, a
//! never-reused cookie for each published request, and bounded storage.
//! This module does not publish a command, return transport credit, or
//! establish physical support for a producer format.

pub mod owner;

use core::num::NonZeroU64;

use super::{Context, latency, word};
use crate::diagnostic_catalog::Profile;

/// HTT host-to-target extended statistics command.
pub const REQUEST_ID: u8 = 0x10;
/// HTT target-to-host extended statistics confirmation.
pub const RESPONSE_ID: u8 = 0x1c;
/// Size of the command, including both cookie words.
pub const REQUEST_BYTES: usize = 32;
/// Size of the confirmation header, before its payload.
pub const RESPONSE_HEADER_BYTES: usize = 16;

/// Transport/correlation failure, independent of calibration results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Firmware profile and physical chip disagree.
    WrongChip,
    /// Physical pdev cannot be selected by the request bitmask.
    Pdev,
    /// Missing header or inconsistent declared payload extent.
    Length,
    /// Not an extended statistics response.
    Message,
    /// A matching cookie returned a different statistics selector.
    Selector,
    /// Boot-qualified RF or calibration context changed.
    Context,
    /// Arrival cannot be ordered in the original host clock.
    Clock,
    /// Caller-provided bounded response storage is exhausted.
    Capacity,
    /// Firmware returned a terminal partial result.
    Partial,
    /// Firmware reported that statistics could not be delivered.
    FirmwareFailure,
    /// Firmware reported an invalid/disabled statistics type.
    Unsupported,
    /// Unknown response status.
    Status(u8),
    /// Terminal exchange cannot admit another matching response.
    Terminal,
    /// Response has not yet reached its terminal segment.
    Incomplete,
    /// Original capture or request ownership was lost.
    Invalidated,
    /// Malformed TLV stream.
    TlvLength,
    /// Complete response did not contain the requested calibration TLV.
    MissingReport,
    /// Multiple candidate calibration reports are ambiguous.
    DuplicateReport,
    /// Calibration report disagrees with exact producer format.
    Report(latency::Error),
}

/// Original extended statistics confirmation, borrowed from the HTC frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fragment<'a> {
    /// Original opaque cookie.
    pub cookie: u64,
    /// Original statistics selector.
    pub selector: u8,
    /// Original three-bit status.
    pub status: u8,
    /// Last segment indication.
    pub done: bool,
    /// Exact declared payload, including any incomplete TLV.
    pub payload: &'a [u8],
    /// Original first header word, including reserved bits.
    pub info0: u32,
    /// Original status/length header word.
    pub info1: u32,
}

impl<'a> Fragment<'a> {
    /// Parse an exact-length HTC payload, not a CE buffer capacity.
    ///
    /// # Errors
    /// Rejects a wrong message ID or inconsistent message extent.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let (header, payload) = bytes
            .split_at_checked(RESPONSE_HEADER_BYTES)
            .ok_or(Error::Length)?;
        let info0 = word(header, 0);
        if info0.to_le_bytes()[0] != RESPONSE_ID {
            return Err(Error::Message);
        }
        let info1 = word(header, 12);
        if payload.len() != (info1 >> 16) as usize {
            return Err(Error::Length);
        }
        Ok(Self {
            cookie: u64::from(word(header, 4)) | (u64::from(word(header, 8)) << 32),
            selector: info1.to_le_bytes()[0],
            status: ((info1 >> 8) & 7) as u8,
            done: info1 & (1 << 11) != 0,
            payload,
            info0,
            info1,
        })
    }
}

/// One calibration request bound to the original physical radio and capture
/// context. The caller must allocate a non-repeating cookie for its boot.
#[derive(Debug)]
pub struct Request {
    profile: Profile,
    context: Context,
    cookie: NonZeroU64,
    mask: u8,
}

impl Request {
    /// Construct a type-52 request with zero configuration parameters.
    ///
    /// # Errors
    /// Requires a matching exact profile and a physical pdev in 1..=7.
    pub fn new(profile: Profile, context: Context, cookie: NonZeroU64) -> Result<Self, Error> {
        if profile.chip() != context.chip {
            return Err(Error::WrongChip);
        }
        let pdev = context.radio.firmware_pdev;
        if !(1..=7).contains(&pdev) {
            return Err(Error::Pdev);
        }
        Ok(Self {
            profile,
            context,
            cookie,
            mask: 1 << pdev,
        })
    }

    /// Encode the read-only request; caller retains publication ownership.
    #[must_use = "publish only through the original HTC owner"]
    pub fn encode(&self) -> [u8; REQUEST_BYTES] {
        let mut bytes = [0; REQUEST_BYTES];
        bytes[..4].copy_from_slice(&[REQUEST_ID, self.mask, latency::STATS_TYPE, 0]);
        bytes[24..].copy_from_slice(&self.cookie.get().to_le_bytes());
        bytes
    }

    /// Begin observing the published request with caller-owned storage.
    /// No kernel-stack-sized buffer is allocated by this exchange.
    pub const fn collect<S: AsRef<[u8]> + AsMut<[u8]>>(self, storage: S) -> Collector<S> {
        let context = self.context;
        Collector {
            request: self,
            storage,
            used: 0,
            context,
            state: State::Pending,
        }
    }
}

/// Result of admitting an original response fragment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Different boot/radio or cookie; no change to the exchange.
    Unrelated,
    /// Matching response still ongoing.
    Pending,
    /// Matching successful response finished; validate its TLVs separately.
    Complete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Pending,
    Complete,
    Failed(Error),
}

/// A single bounded response exchange. Serialized by the original owner.
/// A failed or complete exchange cannot be reused for another publication.
#[derive(Debug)]
pub struct Collector<S> {
    request: Request,
    storage: S,
    used: usize,
    context: Context,
    state: State,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Collector<S> {
    /// Admit an original HTC frame with its observed context.
    ///
    /// An unrelated message, radio or cookie cannot corrupt this request.
    /// A matching malformed response, or an unclassifiable truncated
    /// extended-stats header from the original radio, poisons the exchange.
    /// Nonterminal segments can split TLV headers and bodies at arbitrary
    /// byte boundaries.
    ///
    /// # Errors
    /// Returns the matching response's failure or a terminal-state error.
    pub fn accept(&mut self, context: Context, bytes: &[u8]) -> Result<Progress, Error> {
        if context.radio != self.request.context.radio
            || bytes.first().is_some_and(|id| *id != RESPONSE_ID)
        {
            return Ok(Progress::Unrelated);
        }
        let Some(header) = bytes.first_chunk::<12>() else {
            if self.state != State::Pending {
                return Err(Error::Terminal);
            }
            self.state = State::Failed(Error::Length);
            return Err(Error::Length);
        };
        let cookie = u64::from(word(header, 4)) | (u64::from(word(header, 8)) << 32);
        if cookie != self.request.cookie.get() {
            return Ok(Progress::Unrelated);
        }
        if self.state != State::Pending {
            return Err(Error::Terminal);
        }
        let result =
            Fragment::parse(bytes).and_then(|fragment| self.accept_matching(context, fragment));
        if let Err(error) = result {
            self.state = State::Failed(error);
        }
        result
    }

    /// Invalidate the exchange on timeout, capture loss, transport reset,
    /// or any loss of original request/response ownership. No partial data
    /// can subsequently be promoted into a report.
    pub const fn invalidate(&mut self) {
        self.state = State::Failed(Error::Invalidated);
    }

    fn accept_matching(
        &mut self,
        context: Context,
        fragment: Fragment<'_>,
    ) -> Result<Progress, Error> {
        if fragment.selector != latency::STATS_TYPE {
            return Err(Error::Selector);
        }
        if (Context {
            stamp: self.context.stamp,
            ..context
        }) != self.context
        {
            return Err(Error::Context);
        }
        let advance = context.stamp.ticks.wrapping_sub(self.context.stamp.ticks);
        if context.stamp.clock != self.context.stamp.clock || advance >= 1_u64 << 63 {
            return Err(Error::Clock);
        }
        match fragment.status {
            0 => (),
            1 if !fragment.done => (),
            1 => return Err(Error::Partial),
            2 => return Err(Error::FirmwareFailure),
            3 => return Err(Error::Unsupported),
            status => return Err(Error::Status(status)),
        }
        let end = self
            .used
            .checked_add(fragment.payload.len())
            .ok_or(Error::Capacity)?;
        self.storage
            .as_mut()
            .get_mut(self.used..end)
            .ok_or(Error::Capacity)?
            .copy_from_slice(fragment.payload);
        self.used = end;
        self.context = context;
        if fragment.done {
            self.state = State::Complete;
            Ok(Progress::Complete)
        } else {
            Ok(Progress::Pending)
        }
    }

    /// Recover the caller's original allocation, ending this exchange.
    #[must_use = "retain the original reusable response storage"]
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Original concatenated payload of a successfully terminated exchange.
    /// Unknown TLVs remain accessible; this is not a raw transport capture.
    ///
    /// # Errors
    /// No payload is exposed as complete before successful termination.
    pub fn payload(&self) -> Result<&[u8], Error> {
        match self.state {
            State::Pending => Err(Error::Incomplete),
            State::Failed(error) => Err(error),
            State::Complete => self
                .storage
                .as_ref()
                .get(..self.used)
                .ok_or(Error::Capacity),
        }
    }

    /// Validate the complete TLV stream and return its unique latency report.
    ///
    /// # Errors
    /// Rejects incomplete, malformed, missing or duplicate reports.
    pub fn report(&self) -> Result<latency::Report<'_>, Error> {
        let mut bytes = self.payload()?;
        let mut report = None;
        while !bytes.is_empty() {
            let header = bytes.first_chunk::<4>().ok_or(Error::TlvLength)?;
            let info = u32::from_le_bytes(*header);
            let len = ((info >> 12) & 0xfff) as usize + 4;
            let (tlv, rest) = bytes.split_at_checked(len).ok_or(Error::TlvLength)?;
            if info & 0xfff == u32::from(latency::STATS_TAG) {
                if report.is_some() {
                    return Err(Error::DuplicateReport);
                }
                report = Some(
                    latency::Report::decode(self.request.profile, self.context, tlv)
                        .map_err(Error::Report)?,
                );
            }
            bytes = rest;
        }
        report.ok_or(Error::MissingReport)
    }
}
