// SPDX-License-Identifier: GPL-2.0-only
// Wire layout derived from ath12k/wmi.c and wmi.h:
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Key programming wire format and ownership of untagged firmware replies.
//!
//! Serialize each radio's key command lane. A timed-out published command
//! poisons the lane until hardware and event delivery have been quiesced.
//! A successful WMI reply is not itself proof of REO configuration or
//! successful programming of every link of an MLD.

use crate::{
    transport::{BootIdentity, Radio},
    wmi::{self, Header, Message, MessageId, Tag},
};
use core::{fmt, num::NonZeroU64};
use wireless_mac80211::{
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, BipAlgorithm, Operation, Outcome, Scope},
};

/// Maximum encoded WMI key command, excluding the HTC header.
pub const MAX_COMMAND_BYTES: usize = 144;

/// Firmware key target class controlling index bounds and flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Pairwise key associated with a link peer.
    Pairwise,
    /// Group or group-integrity key associated with a virtual device.
    Group,
}

impl Kind {
    const fn wire(self) -> u32 {
        match self {
            Self::Pairwise => 0,
            Self::Group => 1,
        }
    }
}

/// Exact firmware destination of a key programming operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    /// Firmware virtual-device identifier.
    pub vdev: u32,
    /// Peer MAC address associated with this command.
    pub peer: [u8; 6],
    /// Key index within its pairwise or group domain.
    pub index: u8,
    /// Pairwise or group key class.
    pub kind: Kind,
}

impl Target {
    const fn valid(self) -> bool {
        match self.kind {
            Kind::Pairwise => self.index < 2,
            Kind::Group => self.index < 8,
        }
    }
}

/// Supported cipher class for firmware key programming.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cipher {
    /// Data confidentiality and integrity cipher.
    Data(Algorithm),
    /// Broadcast integrity protection cipher.
    Bip(BipAlgorithm),
}

impl Cipher {
    const fn wire(self) -> u32 {
        match self {
            Self::Data(Algorithm::Tkip) => 2,
            Self::Data(Algorithm::Ccmp128 | Algorithm::Ccmp256) => 4,
            Self::Bip(BipAlgorithm::Cmac128 | BipAlgorithm::Cmac256) => 7,
            Self::Data(Algorithm::Gcmp128 | Algorithm::Gcmp256) => 9,
            Self::Bip(BipAlgorithm::Gmac128 | BipAlgorithm::Gmac256) => 10,
        }
    }

    const fn key_bytes(self) -> usize {
        match self {
            Self::Data(algorithm) => algorithm.key_bytes(),
            Self::Bip(algorithm) => algorithm.key_bytes(),
        }
    }
}

/// Key programming action borrowing any required key material.
pub enum Action<'a> {
    /// Install the specified key and optional initial receive counter.
    Install {
        /// Firmware cipher and key-length selection.
        cipher: Cipher,
        /// Borrowed key bytes, deliberately excluded from debug output.
        material: &'a [u8],
        /// Optional initial receive packet number.
        receive_counter: Option<PacketNumber>,
    },
    /// Remove the specified key without publishing key material.
    Remove,
}

impl fmt::Debug for Action<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Remove => formatter.write_str("Remove"),
            Self::Install {
                cipher,
                receive_counter,
                ..
            } => formatter
                .debug_struct("Install")
                .field("cipher", cipher)
                .field("receive_counter", receive_counter)
                .finish_non_exhaustive(),
        }
    }
}

/// Prepared firmware key programming command.
#[derive(Debug)]
pub struct Command<'a> {
    /// Exact target to program or remove.
    pub target: Target,
    /// Requested key programming operation.
    pub action: Action<'a>,
}

/// Firmware key wire or command-lane ownership failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Key target or index is outside its permitted domain.
    InvalidTarget,
    /// Key material or receive-counter combination is invalid.
    InvalidMaterial,
    /// Caller-provided output cannot hold the full encoded command.
    ShortBuffer,
    /// Underlying WMI message or TLV validation failure.
    Wire(wmi::Error),
    /// Event identifier does not identify a key programming completion.
    WrongMessage,
    /// Required key completion record is absent.
    MissingCompletion,
    /// More than one key completion record is present.
    DuplicateCompletion,
    /// Key completion record contains invalid fields.
    InvalidCompletion,
    /// Response or ticket belongs to a different physical boot.
    WrongBoot,
    /// Another key operation already owns this radio's lane.
    Busy,
    /// Lane cannot accept commands until quiesced recovery.
    Poisoned,
    /// Ticket, target or operation does not match the outstanding command.
    WrongOperation,
    /// Host operation serial cannot advance without reuse.
    Exhausted,
}

impl From<wmi::Error> for Error {
    fn from(error: wmi::Error) -> Self {
        Self::Wire(error)
    }
}

impl Command<'_> {
    /// Encode the WMI header and install-key/byte-array TLVs into caller-owned
    /// command storage. No partial write on a validation error.
    /// # Errors
    /// Rejects unsupported index/cipher combinations, key length and short storage.
    pub fn write(&self, dst: &mut [u8]) -> Result<usize, Error> {
        if !self.target.valid() {
            return Err(Error::InvalidTarget);
        }
        let (cipher, material, counter, mic) = match &self.action {
            Action::Remove => (0, &[][..], 0, 0u32),
            Action::Install {
                cipher,
                material,
                receive_counter,
            } => {
                if matches!(cipher, Cipher::Data(_)) != (self.target.index < 4) {
                    return Err(Error::InvalidTarget);
                }
                if material.len() != cipher.key_bytes() {
                    return Err(Error::InvalidMaterial);
                }
                (
                    cipher.wire(),
                    *material,
                    receive_counter.map_or(0, PacketNumber::get),
                    if *cipher == Cipher::Data(Algorithm::Tkip) {
                        8
                    } else {
                        0
                    },
                )
            }
        };
        let length = 112 + material.len();
        let out = dst.get_mut(..length).ok_or(Error::ShortBuffer)?;
        out.fill(0);
        out[..4].copy_from_slice(
            &Header {
                id: MessageId::INSTALL_KEY,
                upper: 0,
            }
            .to_wire(),
        );
        out[4..8].copy_from_slice(&(0x64 | (u32::from(Tag::INSTALL_KEY.0) << 16)).to_le_bytes());
        out[8..12].copy_from_slice(&self.target.vdev.to_le_bytes());
        out[12..18].copy_from_slice(&self.target.peer);
        out[20..24].copy_from_slice(&u32::from(self.target.index).to_le_bytes());
        out[24..28].copy_from_slice(&self.target.kind.wire().to_le_bytes());
        out[28..32].copy_from_slice(&cipher.to_le_bytes());
        out[32..40].copy_from_slice(&counter.to_le_bytes());
        let key_len = u32::try_from(material.len()).map_err(|_| Error::InvalidMaterial)?;
        out[88..92].copy_from_slice(&key_len.to_le_bytes());
        out[92..96].copy_from_slice(&mic.to_le_bytes());
        out[96..100].copy_from_slice(&mic.to_le_bytes());
        out[108..112]
            .copy_from_slice(&(key_len | (u32::from(Tag::ARRAY_BYTE.0) << 16)).to_le_bytes());
        out[112..].copy_from_slice(material);
        Ok(length)
    }
}

/// Parsed firmware key programming completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    /// Firmware target echoed by the completion.
    pub target: Target,
    /// Raw firmware operation status.
    pub status: u32,
}

impl Completion {
    /// Decode exactly one install-key completion TLV; unrelated TLVs are ignored.
    /// # Errors
    /// Rejects missing, duplicate, malformed and misidentified completion records.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let message = Message::parse(bytes)?;
        if message.header.id != MessageId::INSTALL_KEY_COMPLETE {
            return Err(Error::WrongMessage);
        }
        let mut records = message
            .tlvs
            .iter()
            .filter(|tlv| tlv.tag == Tag::INSTALL_KEY_COMPLETE);
        let value = records.next().ok_or(Error::MissingCompletion)?.value;
        if records.next().is_some() {
            return Err(Error::DuplicateCompletion);
        }
        let [
            v0,
            v1,
            v2,
            v3,
            a0,
            a1,
            a2,
            a3,
            a4,
            a5,
            _,
            _,
            i0,
            i1,
            i2,
            i3,
            f0,
            f1,
            f2,
            f3,
            s0,
            s1,
            s2,
            s3,
        ] = *value.first_chunk::<24>().ok_or(Error::InvalidCompletion)?;
        let target = Target {
            vdev: u32::from_le_bytes([v0, v1, v2, v3]),
            peer: [a0, a1, a2, a3, a4, a5],
            index: u8::try_from(u32::from_le_bytes([i0, i1, i2, i3]))
                .map_err(|_| Error::InvalidCompletion)?,
            kind: match u32::from_le_bytes([f0, f1, f2, f3]) {
                0 => Kind::Pairwise,
                1 => Kind::Group,
                _ => return Err(Error::InvalidCompletion),
            },
        };
        if !target.valid() {
            return Err(Error::InvalidCompletion);
        }
        Ok(Self {
            target,
            status: u32::from_le_bytes([s0, s1, s2, s3]),
        })
    }
}

/// Host-only command identity. Firmware echoes only the target fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    radio: Radio,
    serial: NonZeroU64,
    target: Target,
    operation: Operation,
}

impl Ticket {
    pub(crate) const fn serial(self) -> NonZeroU64 {
        self.serial
    }

    /// Original physical radio of this operation.
    #[must_use = "route the operation to its original radio"]
    pub const fn radio(self) -> Radio {
        self.radio
    }
    /// Exact shared MAC operation.
    #[must_use = "correlate the original MAC operation"]
    pub const fn operation(self) -> Operation {
        self.operation
    }
}

/// Evidence returned by the sole firmware key lane at retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    /// The command never reached firmware.
    Cancelled,
    /// Firmware supplied a terminal status for the exact published target.
    Completed(u32),
    /// Published operation timed out; its hardware state is ambiguous.
    TimedOut,
}

/// Retired exact host ticket; cannot be constructed from a raw firmware event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    ticket: Ticket,
    disposition: Disposition,
}

impl Receipt {
    /// Original host command, not just the echoed firmware key index.
    #[must_use = "retire the original pending step"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }
    /// Terminal evidence or prepublication cancellation.
    #[must_use = "distinguish cancellation from firmware visibility"]
    pub const fn disposition(self) -> Disposition {
        self.disposition
    }
    /// Shared MAC result, absent on a safe prepublication cancellation.
    #[must_use = "finish the original transaction with the actual outcome"]
    pub const fn outcome(self) -> Option<Outcome> {
        match self.disposition {
            Disposition::Cancelled => None,
            Disposition::Completed(0) => Some(Outcome::Accepted),
            Disposition::Completed(_) | Disposition::TimedOut => Some(Outcome::Unknown),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Idle,
    Reserved(Ticket),
    Published(Ticket),
    Poisoned,
}

/// Serialized per-radio owner of untagged firmware key responses.
#[derive(Debug)]
pub struct Lane {
    radio: Radio,
    serial: u64,
    state: State,
}

impl Lane {
    /// Construct once for a quiesced/new radio boot. Do not reconstruct
    /// a lane while firmware replies from its old lifetime can still arrive.
    #[must_use = "retain the radio command lane for the entire boot epoch"]
    pub const fn new(radio: Radio) -> Self {
        Self {
            radio,
            serial: 0,
            state: State::Idle,
        }
    }

    /// Exact firmware radio owning this command lane.
    #[must_use = "select the original physical radio"]
    pub const fn radio(&self) -> Radio {
        self.radio
    }

    /// Check the exact outstanding host ticket before consuming a reply.
    ///
    /// # Errors
    /// Rejects unrelated or unpublished commands.
    pub fn check_published(&self, ticket: Ticket) -> Result<(), Error> {
        if self.state != State::Published(ticket) {
            return Err(Error::WrongOperation);
        }
        Ok(())
    }

    /// Reserve before any command is visible to the device.
    /// # Errors
    /// Requires an idle lane and matching data key scope and index.
    pub fn reserve(&mut self, target: Target, operation: Operation) -> Result<Ticket, Error> {
        match self.state {
            State::Idle => (),
            State::Poisoned => return Err(Error::Poisoned),
            _ => return Err(Error::Busy),
        }
        let identity = operation.identity();
        if !target.valid()
            || target.index != identity.index
            || matches!(identity.scope, Scope::Pairwise { .. }) != (target.kind == Kind::Pairwise)
        {
            return Err(Error::InvalidTarget);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = serial.get();
        let ticket = Ticket {
            radio: self.radio,
            serial,
            target,
            operation,
        };
        self.state = State::Reserved(ticket);
        Ok(ticket)
    }

    /// Transition before publishing the DMA/HTC command.
    /// # Errors
    /// Rejects stale tickets and already published commands.
    pub fn publish(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.validate_reserved(ticket)?;
        self.commit_publish(ticket);
        Ok(())
    }

    pub(crate) fn reserved(&self, serial: NonZeroU64) -> Result<Ticket, Error> {
        match self.state {
            State::Reserved(ticket) if ticket.serial() == serial => Ok(ticket),
            _ => Err(Error::WrongOperation),
        }
    }

    pub(crate) fn validate_reserved(&self, ticket: Ticket) -> Result<(), Error> {
        if self.state != State::Reserved(ticket) {
            return Err(Error::WrongOperation);
        }
        Ok(())
    }

    pub(crate) const fn commit_publish(&mut self, ticket: Ticket) {
        self.state = State::Published(ticket);
    }

    /// Cancel only if firmware could not have observed the command.
    /// # Errors
    /// Rejects stale and published tickets.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<Receipt, Error> {
        self.validate_reserved(ticket)?;
        Ok(self.commit_cancel(ticket))
    }

    pub(crate) const fn commit_cancel(&mut self, ticket: Ticket) -> Receipt {
        self.state = State::Idle;
        Receipt {
            ticket,
            disposition: Disposition::Cancelled,
        }
    }

    /// Handle an ambiguous published command result. The old reply cannot
    /// be distinguished from a subsequent command to the same target.
    /// # Errors
    /// Rejects an unrelated ticket.
    pub fn timeout(&mut self, ticket: Ticket) -> Result<Receipt, Error> {
        if self.state != State::Published(ticket) {
            return Err(Error::WrongOperation);
        }
        self.state = State::Poisoned;
        Ok(Receipt {
            ticket,
            disposition: Disposition::TimedOut,
        })
    }

    /// Return the exact host operation only for a matching firmware reply.
    /// Nonzero firmware status does not establish that no partial programming
    /// occurred; require recovery rather than treating it as definitive rejection.
    /// # Errors
    /// Rejects stale boot, mismatching target, and unsolicited replies.
    pub fn complete(
        &mut self,
        boot: BootIdentity,
        completion: Completion,
    ) -> Result<Receipt, Error> {
        if boot != self.radio.boot {
            return Err(Error::WrongBoot);
        }
        let State::Published(ticket) = self.state else {
            return Err(Error::WrongOperation);
        };
        if completion.target != ticket.target {
            return Err(Error::WrongOperation);
        }
        self.state = if completion.status == 0 {
            State::Idle
        } else {
            State::Poisoned
        };
        Ok(Receipt {
            ticket,
            disposition: Disposition::Completed(completion.status),
        })
    }
}
