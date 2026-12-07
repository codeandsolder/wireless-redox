// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire layout derived from ath12k/wmi.h and wmi.c.
//! Firmware scan commands and one correlated scan lifetime per radio.
//!
//! The caller serializes the lane and publishes the prepared command only
//! after reserving transport capacity. A timeout is not terminal evidence:
//! the lane remains occupied until firmware completes or the boot is reset.

use crate::{
    transport::{Radio, VifTarget},
    wmi::{self, Message, MessageId, Tag},
};
use core::num::NonZeroU32;

const START: Tag = Tag(77);
const STOP: Tag = Tag(78);
const EVENT: Tag = Tag(36);
const PREFIX: u32 = 0xa000;
const LIMIT: u32 = 1 << 24;
const FIXED_COMMAND_BYTES: usize = 164;

/// Scan command preparation, correlation or lifecycle failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Another scan operation already owns this radio's lane.
    Busy,
    /// Request or event belongs to another radio.
    WrongRadio,
    /// Event or ticket does not match the active scan identity.
    WrongScan,
    /// Requested operation is invalid in the current scan phase.
    WrongState,
    /// Echoed scan and requestor identifier space cannot advance without reuse.
    Exhausted,
    /// Scan request exceeds supported wire geometry or contains invalid parameters.
    InvalidRequest,
    /// Caller-provided output cannot hold the complete encoded scan command.
    ShortOutput,
    /// Event identifier does not identify the expected scan event.
    WrongMessage,
    /// Scan event kind or fixed record is malformed.
    InvalidEvent,
    /// Underlying WMI message or TLV validation failure.
    Wire(wmi::Error),
}

impl From<wmi::Error> for Error {
    fn from(error: wmi::Error) -> Self {
        Self::Wire(error)
    }
}

/// Both echoed firmware identifiers identify an operation within a boot.
/// Neither low twelve-bit identifier is assumed unique on its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    target: VifTarget,
    serial: u32,
}

impl Identity {
    /// Original live virtual-device incarnation associated with the scan.
    #[must_use = "retain the original VIF incarnation"]
    pub const fn target(self) -> VifTarget {
        self.target
    }

    /// Firmware scan identifier derived from the low serial bits.
    #[must_use = "encode and correlate the scan ID"]
    pub const fn scan_id(self) -> u32 {
        PREFIX | (self.serial & 0xfff)
    }

    /// Firmware requestor identifier derived from the high serial bits.
    #[must_use = "encode and correlate the requestor ID"]
    pub const fn requestor(self) -> u32 {
        PREFIX | (self.serial >> 12)
    }

    /// Encode a stop-one command, never an unscoped stop-all.
    #[must_use = "submit the stop command to the original radio"]
    pub fn stop(self) -> [u8; 28] {
        let mut out = [0; 28];
        write_words(
            &mut out,
            &[
                MessageId::STOP_SCAN.get(),
                tlv_word(STOP, 20),
                self.requestor(),
                self.scan_id(),
                0,
                self.target.vdev,
                self.target.radio.firmware_pdev,
            ],
        );
        out
    }
}

/// Firmware scan scheduling priority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Priority {
    /// Lowest scan scheduling priority.
    VeryLow,
    /// Low scan scheduling priority.
    Low,
    /// Medium scan scheduling priority.
    Medium,
    /// High scan scheduling priority.
    High,
    /// Highest scan scheduling priority.
    VeryHigh,
}

/// Firmware scan dwell, rest and probe timing parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dwell {
    /// Default active channel dwell time.
    pub active: u32,
    /// Default passive channel dwell time.
    pub passive: u32,
    /// Active dwell override for the 2.4 GHz band.
    pub active_2g: u32,
    /// Active dwell override for the 6 GHz band.
    pub active_6g: u32,
    /// Passive dwell override for the 6 GHz band.
    pub passive_6g: u32,
    /// Minimum rest time between scan excursions.
    pub min_rest: u32,
    /// Maximum rest time between scan excursions.
    pub max_rest: u32,
    /// Repeat-probe interval.
    pub repeat_probe: u32,
    /// Spacing between probe transmissions.
    pub probe_spacing: u32,
    /// Idle timing parameter.
    pub idle: u32,
    /// Maximum complete scan duration.
    pub max_scan: u32,
    /// Delay before transmitting a probe.
    pub probe_delay: u32,
    /// Scan burst-duration parameter.
    pub burst: u32,
}

impl Default for Dwell {
    fn default() -> Self {
        Self {
            active: 50,
            passive: 150,
            active_2g: 0,
            active_6g: 70,
            passive_6g: 70,
            min_rest: 50,
            max_rest: 500,
            repeat_probe: 0,
            probe_spacing: 0,
            idle: 0,
            max_scan: 20_000,
            probe_delay: 5,
            burst: 0,
        }
    }
}

/// Firmware channel hint using a short SSID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShortHint {
    /// Qualified channel frequency and firmware flags.
    pub frequency_flags: u32,
    /// Short SSID value.
    pub ssid: u32,
}

/// Firmware channel hint using a BSSID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BssidHint {
    /// Qualified channel frequency and firmware flags.
    pub frequency_flags: u32,
    /// BSSID associated with the hint.
    pub address: [u8; 6],
}

/// Borrowed scan plan. Channel words are already regulatory-qualified by
/// the caller, including any firmware channel flags.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Requested firmware scheduling priority.
    pub priority: Priority,
    /// Selected dwell and probe timing parameters.
    pub dwell: Dwell,
    /// Raw firmware scan policy flags.
    pub flags: u32,
    /// Requested probe count.
    pub probes: u32,
    /// Borrowed regulatory-qualified channel words.
    pub channels: &'a [u32],
    /// Borrowed SSIDs to probe.
    pub ssids: &'a [&'a [u8]],
    /// Borrowed target BSSID addresses.
    pub bssids: &'a [[u8; 6]],
    /// Borrowed probe request information elements.
    pub ies: &'a [u8],
    /// Borrowed short-SSID channel hints.
    pub short_hints: &'a [ShortHint],
    /// Borrowed BSSID channel hints.
    pub bssid_hints: &'a [BssidHint],
}

const fn tlv_word(tag: Tag, bytes: u32) -> u32 {
    (tag.0 as u32) << 16 | bytes
}

fn write_words(output: &mut [u8], words: &[u32]) {
    for (dst, word) in output.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
}

struct Writer<'a> {
    tail: &'a mut [u8],
}

impl Writer<'_> {
    fn array(&mut self, tag: Tag, len: usize) -> Result<&mut [u8], Error> {
        let bytes = u32::from(u16::try_from(len).map_err(|_| Error::InvalidRequest)?);
        let (record, rest) = core::mem::take(&mut self.tail).split_at_mut(4 + len);
        self.tail = rest;
        record[..4].copy_from_slice(&tlv_word(tag, bytes).to_le_bytes());
        Ok(&mut record[4..])
    }
}

impl Request<'_> {
    /// Encode the fixed command and every array TLV transactionally.
    /// Unlike the C implementation, priority is written explicitly,
    /// oversized IEs are rejected rather than silently omitted, and BSSID
    /// hints are copied from the caller into the command.
    ///
    /// # Errors
    /// Invalid extent, firmware flags, or insufficient output/transport space.
    pub fn encode(
        self,
        identity: Identity,
        output: &mut [u8],
        transport_limit: usize,
    ) -> Result<usize, Error> {
        if self.channels.is_empty()
            || self.channels.len() > 0x3fff
            || self.ssids.len() > 10
            || self.ssids.iter().any(|ssid| ssid.len() > 32)
            || self.bssids.is_empty()
            || self.bssids.len() > 10
            || self.ies.len() > 512
            || self.short_hints.len() > 10
            || self.bssid_hints.len() > 10
            || self.flags & !0x00ef_efff != 0
            || (self.flags >> 21) > 4
            || self.dwell.min_rest > self.dwell.max_rest
            || self.dwell.max_scan == 0
        {
            return Err(Error::InvalidRequest);
        }
        let ie_len = self.ies.len().next_multiple_of(4);
        let len = FIXED_COMMAND_BYTES
            + 16
            + self.channels.len() * 4
            + self.ssids.len() * 36
            + self.bssids.len() * 8
            + ie_len
            + if self.short_hints.is_empty() {
                0
            } else {
                4 + self.short_hints.len() * 8
            }
            + if self.bssid_hints.is_empty() {
                0
            } else {
                4 + self.bssid_hints.len() * 12
            };
        if len > transport_limit || output.len() < len {
            return Err(Error::ShortOutput);
        }
        let out = &mut output[..len];
        out.fill(0);
        self.fixed(identity, out)?;
        let mut writer = Writer {
            tail: &mut out[FIXED_COMMAND_BYTES..],
        };
        write_words(
            writer.array(Tag::ARRAY_U32, self.channels.len() * 4)?,
            self.channels,
        );
        for (dst, ssid) in writer
            .array(Tag::ARRAY_FIXED_STRUCT, self.ssids.len() * 36)?
            .as_chunks_mut::<36>()
            .0
            .iter_mut()
            .zip(self.ssids)
        {
            dst[..4].copy_from_slice(
                &u32::try_from(ssid.len())
                    .map_err(|_| Error::InvalidRequest)?
                    .to_le_bytes(),
            );
            dst[4..4 + ssid.len()].copy_from_slice(ssid);
        }
        for (dst, addr) in writer
            .array(Tag::ARRAY_FIXED_STRUCT, self.bssids.len() * 8)?
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(self.bssids)
        {
            dst[..6].copy_from_slice(addr);
        }
        writer.array(Tag::ARRAY_BYTE, ie_len)?[..self.ies.len()].copy_from_slice(self.ies);
        if !self.short_hints.is_empty() {
            for (dst, hint) in writer
                .array(Tag::ARRAY_FIXED_STRUCT, self.short_hints.len() * 8)?
                .as_chunks_mut::<8>()
                .0
                .iter_mut()
                .zip(self.short_hints)
            {
                write_words(dst, &[hint.frequency_flags, hint.ssid]);
            }
        }
        if !self.bssid_hints.is_empty() {
            for (dst, hint) in writer
                .array(Tag::ARRAY_FIXED_STRUCT, self.bssid_hints.len() * 12)?
                .as_chunks_mut::<12>()
                .0
                .iter_mut()
                .zip(self.bssid_hints)
            {
                dst[..4].copy_from_slice(&hint.frequency_flags.to_le_bytes());
                dst[4..10].copy_from_slice(&hint.address);
            }
        }
        Ok(len)
    }

    fn fixed(self, identity: Identity, output: &mut [u8]) -> Result<(), Error> {
        let d = self.dwell;
        write_words(
            output,
            &[
                MessageId::SCAN.get(),
                tlv_word(START, 156),
                identity.scan_id(),
                identity.requestor(),
                identity.target.vdev,
                self.priority as u32,
                0x7ff,
                d.active,
                d.passive,
                d.min_rest,
                d.max_rest,
                d.repeat_probe,
                d.probe_spacing,
                d.idle,
                d.max_scan,
                d.probe_delay,
                self.flags,
                d.burst,
                u32::try_from(self.channels.len()).map_err(|_| Error::InvalidRequest)?,
                u32::try_from(self.bssids.len()).map_err(|_| Error::InvalidRequest)?,
                u32::try_from(self.ssids.len()).map_err(|_| Error::InvalidRequest)?,
                u32::try_from(self.ies.len()).map_err(|_| Error::InvalidRequest)?,
                self.probes,
            ],
        );
        write_words(
            &mut output[148..],
            &[d.active_2g, d.active_6g, d.passive_6g],
        );
        Ok(())
    }
}

/// Decoded firmware scan lifecycle notification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Scan execution started.
    Started,
    /// Scan execution reached terminal completion.
    Completed,
    /// Returned to the BSS channel.
    BssChannel,
    /// Entered a foreign scan channel.
    ForeignChannel,
    /// Scan dequeued by firmware.
    Dequeued,
    /// Scan preempted by firmware.
    Preempted,
    /// Firmware reported scan start failure.
    StartFailed,
    /// Scan execution restarted.
    Restarted,
    /// Exited a foreign scan channel.
    ForeignExit,
    /// Scan suspended.
    Suspended,
    /// Scan resumed.
    Resumed,
}

/// Parsed fixed firmware scan event record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event {
    /// Decoded scan lifecycle event kind.
    pub kind: Kind,
    /// Raw firmware scan reason.
    pub reason: u32,
    /// Reported channel frequency.
    pub frequency: u32,
    /// Echoed scan requestor identifier.
    pub requestor: u32,
    /// Echoed scan identifier.
    pub scan_id: u32,
    /// Echoed firmware virtual-device identifier.
    pub vdev: u32,
    /// Firmware event timestamp value.
    pub tsf: u32,
}

impl Event {
    /// # Errors
    /// Wrong event ID, unknown kind, duplicate or invalid fixed record.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let message = Message::parse(bytes)?;
        if message.header.id != MessageId::SCAN {
            return Err(Error::WrongMessage);
        }
        let mut fixed = message.tlvs.iter().filter(|tlv| tlv.tag == EVENT);
        let record = fixed.next().ok_or(Error::InvalidEvent)?;
        if record.value.len() != 28 || fixed.next().is_some() {
            return Err(Error::InvalidEvent);
        }
        let mut words = record.words()?;
        let kind = match words.next() {
            Some(1) => Kind::Started,
            Some(2) => Kind::Completed,
            Some(4) => Kind::BssChannel,
            Some(8) => Kind::ForeignChannel,
            Some(16) => Kind::Dequeued,
            Some(32) => Kind::Preempted,
            Some(64) => Kind::StartFailed,
            Some(128) => Kind::Restarted,
            Some(256) => Kind::ForeignExit,
            Some(512) => Kind::Suspended,
            Some(1024) => Kind::Resumed,
            _ => return Err(Error::InvalidEvent),
        };
        Ok(Self {
            kind,
            reason: words.next().ok_or(Error::InvalidEvent)?,
            frequency: words.next().ok_or(Error::InvalidEvent)?,
            requestor: words.next().ok_or(Error::InvalidEvent)?,
            scan_id: words.next().ok_or(Error::InvalidEvent)?,
            vdev: words.next().ok_or(Error::InvalidEvent)?,
            tsf: words.next().ok_or(Error::InvalidEvent)?,
        })
    }
}

/// Active host scan ownership phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Operation reserved but command not yet published.
    Prepared,
    /// Start command published, awaiting firmware start.
    Starting,
    /// Firmware has started the scan.
    Running,
    /// Stop requested, awaiting terminal firmware evidence.
    Stopping,
    /// Firmware reported scan suspension.
    Suspended,
}

/// Correlated host scan notification after applying a firmware event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Update {
    /// Scan start accepted.
    Started,
    /// Scan channel changed, with a frequency when known.
    Channel(Option<NonZeroU32>),
    /// Nonterminal scan progress notification.
    Progress,
    /// Terminal scan outcome for the exact original operation.
    Finished {
        /// Whether firmware reported successful completion.
        success: bool,
        /// Raw terminal firmware reason.
        reason: u32,
    },
}

/// Correlated firmware notice carrying the exact original scan, even for
/// nonterminal progress events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    /// Original scan identity, including host VIF incarnation.
    pub identity: Identity,
    /// Original correlated firmware outcome.
    pub update: Update,
}

/// Serialized scan owner for one physical radio boot.
#[derive(Debug)]
pub struct Lane {
    radio: Radio,
    next: u32,
    active: Option<(Identity, State)>,
}

impl Lane {
    /// Construct the empty scan lane for the exact original radio.
    #[must_use = "retain one scan lane for the entire radio boot"]
    pub const fn new(radio: Radio) -> Self {
        Self {
            radio,
            next: 0,
            active: None,
        }
    }

    /// # Errors
    /// Busy lane, mismatched radio or exhausted correlation space.
    pub fn reserve(&mut self, target: VifTarget) -> Result<Identity, Error> {
        if target.radio != self.radio {
            return Err(Error::WrongRadio);
        }
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        if self.next >= LIMIT {
            return Err(Error::Exhausted);
        }
        let identity = Identity {
            target,
            serial: self.next,
        };
        self.next += 1;
        self.active = Some((identity, State::Prepared));
        Ok(identity)
    }

    /// Exact active scan and committed firmware phase.
    #[must_use = "retain the original scan owner until terminal firmware evidence"]
    pub const fn active(&self) -> Option<(Identity, State)> {
        self.active
    }

    fn state_mut(&mut self, id: Identity) -> Result<&mut State, Error> {
        match &mut self.active {
            Some((active, state)) if *active == id => Ok(state),
            _ => Err(Error::WrongScan),
        }
    }

    pub(crate) fn validate_start(&self, id: Identity) -> Result<(), Error> {
        match self.active {
            Some((active, State::Prepared)) if active == id => Ok(()),
            Some((active, _)) if active == id => Err(Error::WrongState),
            _ => Err(Error::WrongScan),
        }
    }

    /// Mark only at publication of the HTC command.
    /// # Errors
    /// Wrong scan or already published.
    pub fn publish(&mut self, id: Identity) -> Result<(), Error> {
        self.validate_start(id)?;
        self.commit_start(id);
        Ok(())
    }

    pub(crate) const fn commit_start(&mut self, id: Identity) {
        self.active = Some((id, State::Starting));
    }

    /// Cancel only an unpublished request.
    /// # Errors
    /// Wrong scan or already published.
    pub fn cancel(&mut self, id: Identity) -> Result<(), Error> {
        if *self.state_mut(id)? != State::Prepared {
            return Err(Error::WrongState);
        }
        self.commit_cancel();
        Ok(())
    }

    pub(crate) const fn commit_cancel(&mut self) {
        self.active = None;
    }

    pub(crate) fn validate_stop(&self, id: Identity) -> Result<(), Error> {
        match self.active {
            Some((active, State::Starting | State::Running | State::Suspended)) if active == id => {
                Ok(())
            }
            Some((active, _)) if active == id => Err(Error::WrongState),
            _ => Err(Error::WrongScan),
        }
    }

    /// Encode a stop request without changing the committed scan phase.
    /// # Errors
    /// Wrong scan, not yet published or already stopping.
    pub fn prepare_stop(&self, id: Identity) -> Result<[u8; 28], Error> {
        self.validate_stop(id)?;
        Ok(id.stop())
    }

    /// Retain the active identity after actual stop-command publication.
    /// # Errors
    /// Wrong scan or invalid stop phase.
    pub fn publish_stop(&mut self, id: Identity) -> Result<(), Error> {
        self.validate_stop(id)?;
        self.commit_stop(id);
        Ok(())
    }

    pub(crate) const fn commit_stop(&mut self, id: Identity) {
        self.active = Some((id, State::Stopping));
    }

    /// Accept only events echoed by the original radio/boot and request IDs.
    /// # Errors
    /// Stale, unrelated or out-of-state event.
    pub fn event(&mut self, radio: Radio, event: Event) -> Result<Receipt, Error> {
        if radio != self.radio {
            return Err(Error::WrongRadio);
        }
        let (id, state) = self.active.ok_or(Error::WrongScan)?;
        if event.scan_id != id.scan_id()
            || event.requestor != id.requestor()
            || event.vdev != id.target.vdev
        {
            return Err(Error::WrongScan);
        }
        if state == State::Prepared {
            return Err(Error::WrongState);
        }
        let update = match event.kind {
            Kind::Completed | Kind::Dequeued | Kind::StartFailed => {
                self.active = None;
                Ok(Update::Finished {
                    success: event.kind == Kind::Completed
                        && event.reason == 0
                        && state != State::Stopping,
                    reason: event.reason,
                })
            }
            Kind::Started if state == State::Starting => {
                self.active = Some((id, State::Running));
                Ok(Update::Started)
            }
            Kind::Restarted | Kind::Resumed if state == State::Suspended => {
                self.active = Some((id, State::Running));
                Ok(Update::Progress)
            }
            Kind::Suspended | Kind::Preempted if state == State::Running => {
                self.active = Some((id, State::Suspended));
                Ok(Update::Progress)
            }
            Kind::ForeignChannel if state == State::Running => Ok(Update::Channel(Some(
                NonZeroU32::new(event.frequency).ok_or(Error::InvalidEvent)?,
            ))),
            Kind::BssChannel | Kind::ForeignExit if state == State::Running => {
                Ok(Update::Channel(None))
            }
            _ => Err(Error::WrongState),
        }?;
        Ok(Receipt {
            identity: id,
            update,
        })
    }
}
