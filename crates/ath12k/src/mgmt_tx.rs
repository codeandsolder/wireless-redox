// SPDX-License-Identifier: GPL-2.0-only
// Wire layout from ath12k/wmi.h and wmi.c.
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Management transmission with distinct command and packet ownership.
//!
//! The WMI/HTC command buffer belongs to transport. Its consumption or
//! credit return says nothing about the independently DMA-mapped MPDU.
//! The latter remains owned by this radio's table until the terminal
//! firmware completion, or an actually quiesced device reset.

use crate::{
    transport::{BootIdentity, Radio, VifTarget},
    wmi::{self, Header, Message, MessageId, Tag},
};
use core::{mem::ManuallyDrop, num::NonZeroU64};
use wireless_ieee80211::{frame::Frame, management};

/// Maximum bounded management packet descriptors per radio.
pub const MAX_PENDING: usize = 512;
/// Maximum inline frame prefix transmitted with the WMI command.
pub const INLINE_BYTES: usize = 64;
/// Maximum encoded management transmission command size.
pub const COMMAND_BYTES: usize = 132;

/// Firmware management transmission link selection policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkSelection {
    /// Transmit through the explicitly selected live link.
    Explicit,
    /// The caller has qualified the MLO frame as link-agnostic for the
    /// active hardware profile and selected a live MLD VIF.
    Agnostic,
}

impl LinkSelection {
    /// Select agnostic transmission only when the hardware profile and MLD qualify it.
    #[must_use = "preserve the hardware-qualified MLO frame selection"]
    pub const fn select(mld: bool, mlo_station: bool, qualified: bool) -> Self {
        if mld && mlo_station && qualified {
            Self::Agnostic
        } else {
            Self::Explicit
        }
    }
}

/// Firmware management transmission frequency selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Frequency {
    /// Transmit on the current firmware channel.
    Current,
    /// Only a live ROC operation on a single-pdev device may request an
    /// explicit offchannel frequency in this WMI command.
    RemainOnChannel(core::num::NonZeroU32),
}

impl Frequency {
    /// Select an explicit frequency only for a qualified single-device ROC operation.
    #[must_use = "preserve firmware offchannel selection semantics"]
    pub const fn select(
        single_pdev: bool,
        offchannel: bool,
        roc: Option<core::num::NonZeroU32>,
    ) -> Self {
        match (single_pdev, offchannel, roc) {
            (true, true, Some(frequency)) => Self::RemainOnChannel(frequency),
            _ => Self::Current,
        }
    }

    const fn wire(self) -> u32 {
        match self {
            Self::Current => 0,
            Self::RemainOnChannel(value) => value.get(),
        }
    }
}

/// Validated original management packet DMA extent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    address: NonZeroU64,
    bytes: u32,
}

impl Mapping {
    /// The complete `DMA_TO_DEVICE` extent of the original frame, including
    /// any firmware crypto tailroom. The adapter owns the actual mapping.
    /// # Errors
    /// Empty or overflowing extent.
    pub const fn new(address: NonZeroU64, bytes: u32) -> Result<Self, Error> {
        if bytes == 0 || address.get().checked_add(bytes as u64 - 1).is_none() {
            return Err(Error::Extent);
        }
        Ok(Self { address, bytes })
    }

    /// Exact original device-visible mapping address.
    #[must_use = "unmap this exact address at terminal completion"]
    pub const fn address(self) -> NonZeroU64 {
        self.address
    }
    /// Full original mapped byte extent.
    #[must_use = "unmap this exact extent at terminal completion"]
    pub const fn bytes(self) -> u32 {
        self.bytes
    }
}

/// Management transmission preparation, publication or retirement failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid management frame or unsupported frame semantics.
    Frame,
    /// Invalid DMA extent or mismatch between mapped and encoded frame length.
    Extent,
    /// Caller-provided command buffer is too short.
    ShortOutput,
    /// Descriptor identifier or table geometry is outside its bounded domain.
    Descriptor,
    /// No vacant management packet descriptor is available.
    Exhausted,
    /// Host allocation serial cannot advance without reuse.
    SerialExhausted,
    /// Supplied descriptor storage is already occupied.
    OccupiedStorage,
    /// Command or completion belongs to another radio.
    WrongRadio,
    /// Reservation does not match the current original packet owner.
    WrongReservation,
    /// Required original packet DMA mapping is absent.
    NotMapped,
    /// Original packet already has a recorded mapping.
    AlreadyMapped,
    /// Completion does not identify a published packet owner.
    NotPublished,
    /// Event identifier does not identify management transmit completion.
    WrongMessage,
    /// Required completion record is absent.
    MissingCompletion,
    /// More than one completion record is present.
    DuplicateCompletion,
    /// Completion record lacks its mandatory prefix.
    ShortCompletion,
    /// Underlying WMI message or TLV validation failure.
    Wire(wmi::Error),
}

impl From<wmi::Error> for Error {
    fn from(error: wmi::Error) -> Self {
        Self::Wire(error)
    }
}

/// MAC/firmware routing and accounting are fixed before queue publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Intent {
    /// Original live virtual-device incarnation used for transmission.
    pub target: VifTarget,
    /// Qualified current-channel or remain-on-channel selection.
    pub frequency: Frequency,
    /// Explicit or hardware-qualified agnostic link selection.
    pub link: LinkSelection,
    /// Whether acknowledgment is not requested.
    pub no_ack: bool,
}

/// Metadata retained with the original packet owner, not the command skb.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    /// Original MAC routing and accounting intent.
    pub intent: Intent,
    /// Original packet DMA extent retained independently of the WMI command.
    pub mapping: Mapping,
}

impl Request {
    /// Encode the exact WMI header, fixed command and inline frame prefix.
    ///
    /// The prefix is not a second packet: the firmware owns the entire
    /// original DMA extent until its management completion.
    /// # Errors
    /// Invalid frame, mapping length, descriptor or output extent.
    pub fn encode(self, descriptor: u16, frame: &[u8], output: &mut [u8]) -> Result<usize, Error> {
        if usize::from(descriptor) >= MAX_PENDING {
            return Err(Error::Descriptor);
        }
        if frame.len() != usize::try_from(self.mapping.bytes).map_err(|_| Error::Extent)? {
            return Err(Error::Extent);
        }
        let parsed = Frame::parse(frame).map_err(|_| Error::Frame)?;
        let header = management::Header::parse(parsed).map_err(|_| Error::Frame)?;
        if !header.control.protected() {
            header.kind(parsed.body()).map_err(|_| Error::Frame)?;
        }
        let prefix = frame.len().min(INLINE_BYTES);
        let aligned = prefix.next_multiple_of(4);
        let extra = if self.intent.link == LinkSelection::Agnostic {
            24
        } else {
            0
        };
        let length = 44 + aligned + extra;
        let output = output.get_mut(..length).ok_or(Error::ShortOutput)?;
        output.fill(0);
        output[..4].copy_from_slice(
            &Header {
                id: MessageId::MGMT_TX,
                upper: 0,
            }
            .to_wire(),
        );
        let addr = self.mapping.address.get().to_le_bytes();
        let words = [
            (u32::from(Tag::MGMT_TX.0) << 16) | 32,
            self.intent.target.vdev,
            u32::from(descriptor),
            self.intent.frequency.wire(),
            u32::from_le_bytes([addr[0], addr[1], addr[2], addr[3]]),
            u32::from_le_bytes([addr[4], addr[5], addr[6], addr[7]]),
            self.mapping.bytes,
            u32::try_from(prefix).map_err(|_| Error::Extent)?,
            0,
            (u32::from(Tag::ARRAY_BYTE.0) << 16)
                | u32::try_from(aligned).map_err(|_| Error::Extent)?,
        ];
        for (out, value) in output[4..44].as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *out = value.to_le_bytes();
        }
        output[44..44 + prefix].copy_from_slice(&frame[..prefix]);
        if self.intent.link == LinkSelection::Agnostic {
            let words = [
                (u32::from(Tag::TX_SEND_PARAMS.0) << 16) | 8,
                0,
                0,
                (u32::from(Tag::ARRAY_STRUCT.0) << 16) | 8,
                (u32::from(Tag::MLO_TX_SEND_PARAMS.0) << 16) | 4,
                u32::MAX,
            ];
            for (out, value) in output[44 + aligned..]
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(words)
            {
                *out = value.to_le_bytes();
            }
        }
        Ok(length)
    }
}

/// The event carries only a bounded descriptor ID and pdev, not the
/// host allocation serial or VIF incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    /// Firmware descriptor identifier echoed by the completion.
    pub descriptor: u16,
    /// Raw firmware transmit completion status.
    pub status: u32,
    /// Firmware physical-device identifier.
    pub firmware_pdev: u32,
    /// PPDU identifier reported for this transmission.
    pub ppdu: u32,
    /// Reported signed acknowledgment signal strength.
    pub ack_rssi: i32,
}

impl Completion {
    /// # Errors
    /// Wrong event type, absent/duplicate fixed TLV or invalid descriptor.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let message = Message::parse(bytes)?;
        if message.header.id != MessageId::MGMT_TX_COMPLETE {
            return Err(Error::WrongMessage);
        }
        let mut fixed = None;
        for tlv in message.tlvs.iter() {
            if tlv.tag == Tag::MGMT_TX_COMPLETE && fixed.replace(tlv.value).is_some() {
                return Err(Error::DuplicateCompletion);
            }
        }
        let fixed = fixed
            .ok_or(Error::MissingCompletion)?
            .first_chunk::<20>()
            .ok_or(Error::ShortCompletion)?;
        let mut values = [0; 5];
        for (value, word) in values.iter_mut().zip(fixed.as_chunks::<4>().0) {
            *value = u32::from_le_bytes(*word);
        }
        let [descriptor, status, firmware_pdev, ppdu, rssi] = values;
        let descriptor = u16::try_from(descriptor).map_err(|_| Error::Descriptor)?;
        if usize::from(descriptor) >= MAX_PENDING {
            return Err(Error::Descriptor);
        }
        Ok(Self {
            descriptor,
            status,
            firmware_pdev,
            ppdu,
            ack_rssi: i32::from_le_bytes(rssi.to_le_bytes()),
        })
    }
}

/// Terminal management packet outcome reported to the original owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// Transmission acknowledged.
    Acked {
        /// Signed acknowledgment signal strength reported by firmware.
        rssi: i32,
    },
    /// Transmission completed without requesting an acknowledgment.
    NoAckTransmitted,
    /// Firmware reported transmission failure.
    Failed {
        /// Original firmware failure status.
        firmware_status: u32,
    },
    /// Prepared but unpublished transmission cancelled.
    Cancelled,
    /// Published owner retired after confirmed reset quiescence.
    Reset,
}

/// Host allocation identity of one management transmit packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Original live virtual-device incarnation.
    pub target: VifTarget,
    /// Bounded radio-local firmware descriptor identifier.
    pub descriptor: u16,
    /// Unique nonzero host allocation serial.
    pub serial: NonZeroU64,
}

/// Exclusive reservation for a prepared management packet owner.
#[derive(Debug)]
#[must_use = "publish or cancel the prepared management owner"]
pub struct Reservation(Identity);

impl Reservation {
    /// Exact original reserved packet allocation identity.
    #[must_use = "encode the exact reserved descriptor number"]
    pub const fn identity(&self) -> Identity {
        self.0
    }
}

/// Failure establishing the original packet DMA mapping.
#[derive(Debug, Eq, PartialEq)]
pub enum MapError<E> {
    /// Reservation or state validation failed before mapping.
    State(Error),
    /// Platform DMA mapping operation failed.
    Mapping(E),
}

/// Rejected reservation retaining the original packet owner.
#[derive(Debug)]
pub struct ReserveError<T> {
    /// Reason the reservation could not be established.
    pub reason: Error,
    /// Original unconsumed packet owner.
    pub owner: T,
}

/// Rejected reservation transition retaining the reservation.
#[derive(Debug)]
pub struct ReservationError {
    /// Reason the transition failed.
    pub reason: Error,
    /// Original unconsumed reservation.
    pub reservation: Reservation,
}

#[derive(Debug)]
struct Packet<T> {
    identity: Identity,
    intent: Intent,
    mapping: Option<Mapping>,
    owner: T,
}

#[derive(Debug)]
enum State<T> {
    Vacant,
    Prepared(Packet<T>),
    Published(ManuallyDrop<Packet<T>>),
}

/// A published DMA owner is deliberately not dropped by ordinary Rust
/// destruction. Only firmware completion or quiesced recovery can take it.
#[derive(Debug)]
pub struct Slot<T>(State<T>);

impl<T> Slot<T> {
    /// Initialize an empty management packet ownership slot.
    #[must_use = "initialize bounded radio-local descriptor storage"]
    pub const fn vacant() -> Self {
        Self(State::Vacant)
    }
}

/// Terminal retirement transferring original packet and mapping ownership.
#[derive(Debug)]
pub struct Retirement<T> {
    /// Exact original management packet allocation identity.
    pub identity: Identity,
    /// Original DMA mapping, when one was established.
    pub mapping: Option<Mapping>,
    /// Terminal outcome reported to the owner.
    pub status: Status,
    /// Original packet owner returned for unmap and status delivery.
    pub owner: T,
}

/// One table per live radio.
///
/// Host serials protect reservations; the wire
/// ID can be reused only after a real terminal event. Firmware's guarantee
/// of one terminal event per command must be qualified on Wave 7.
/// A flush timeout alone never retires any published DMA owner.
#[derive(Debug)]
pub struct Table<'a, T> {
    radio: Radio,
    slots: &'a mut [Slot<T>],
    cursor: usize,
    pending: usize,
    serial: u64,
}

impl<'a, T> Table<'a, T> {
    /// # Errors
    /// Empty, oversized or nonvacant storage.
    pub fn new(radio: Radio, slots: &'a mut [Slot<T>]) -> Result<Self, Error> {
        if slots.is_empty() || slots.len() > MAX_PENDING {
            return Err(Error::Descriptor);
        }
        if slots.iter().any(|slot| !matches!(slot.0, State::Vacant)) {
            return Err(Error::OccupiedStorage);
        }
        Ok(Self {
            radio,
            slots,
            cursor: 0,
            pending: 0,
            serial: 0,
        })
    }

    /// Number of prepared and published management packet owners.
    #[must_use = "account prepared and published packet owners before queue visibility"]
    pub const fn pending(&self) -> usize {
        self.pending
    }

    /// Install ownership and count the pending MPDU before making it
    /// visible to a worker. No DMA mapping is needed to queue the frame.
    /// # Errors
    /// Wrong radio, full table or exhausted host serial.
    pub fn reserve(&mut self, intent: Intent, owner: T) -> Result<Reservation, ReserveError<T>> {
        if intent.target.radio != self.radio {
            return Err(ReserveError {
                reason: Error::WrongRadio,
                owner,
            });
        }
        let Some(index) = (0..self.slots.len())
            .map(|offset| (self.cursor + offset) % self.slots.len())
            .find(|&index| matches!(self.slots[index].0, State::Vacant))
        else {
            return Err(ReserveError {
                reason: Error::Exhausted,
                owner,
            });
        };
        let Some(serial) = self.serial.checked_add(1).and_then(NonZeroU64::new) else {
            return Err(ReserveError {
                reason: Error::SerialExhausted,
                owner,
            });
        };
        let Ok(descriptor) = u16::try_from(index) else {
            return Err(ReserveError {
                reason: Error::Descriptor,
                owner,
            });
        };
        let identity = Identity {
            target: intent.target,
            descriptor,
            serial,
        };
        self.slots[index].0 = State::Prepared(Packet {
            identity,
            intent,
            mapping: None,
            owner,
        });
        self.pending += 1;
        self.serial = serial.get();
        self.cursor = (index + 1) % self.slots.len();
        Ok(Reservation(identity))
    }

    fn prepared(&self, reservation: &Reservation) -> Result<usize, Error> {
        if reservation.0.target.radio != self.radio {
            return Err(Error::WrongRadio);
        }
        let index = usize::from(reservation.0.descriptor);
        if !matches!(self.slots.get(index).map(|slot|&slot.0),Some(State::Prepared(packet)) if packet.identity==reservation.0)
        {
            return Err(Error::WrongReservation);
        }
        Ok(index)
    }

    /// Map the exact queued packet in worker context. The callback either
    /// returns a complete `DMA_TO_DEVICE` mapping or retains an unmapped
    /// owner. A failed mapping can be cancelled or retried.
    /// # Errors
    /// Stale reservation, repeated mapping or adapter failure.
    pub fn map<E>(
        &mut self,
        reservation: &Reservation,
        map: impl FnOnce(&mut T) -> Result<Mapping, E>,
    ) -> Result<(), MapError<E>> {
        let index = self.prepared(reservation).map_err(MapError::State)?;
        let State::Prepared(packet) = &mut self.slots[index].0 else {
            return Err(MapError::State(Error::WrongReservation));
        };
        if packet.mapping.is_some() {
            return Err(MapError::State(Error::AlreadyMapped));
        }
        packet.mapping = Some(map(&mut packet.owner).map_err(MapError::Mapping)?);
        Ok(())
    }

    /// Build the command from the retained original owner, preventing a
    /// descriptor's inline bytes from accidentally describing another skb.
    /// # Errors
    /// Stale reservation or invalid frame/output.
    pub fn encode(
        &self,
        reservation: &Reservation,
        bytes: impl FnOnce(&T) -> &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let index = self.prepared(reservation)?;
        let State::Prepared(packet) = &self.slots[index].0 else {
            return Err(Error::WrongReservation);
        };
        Request {
            intent: packet.intent,
            mapping: packet.mapping.ok_or(Error::NotMapped)?,
        }
        .encode(packet.identity.descriptor, bytes(&packet.owner), output)
    }

    /// Mark the owner published before making its HTC command visible.
    /// A failed subsequent doorbell cannot be treated as cancellation if
    /// hardware visibility is uncertain.
    /// # Errors
    /// Retains original reservation on mismatch.
    pub fn publish(&mut self, reservation: Reservation) -> Result<Identity, ReservationError> {
        let index = match self.prepared(&reservation) {
            Ok(index) => index,
            Err(reason) => {
                return Err(ReservationError {
                    reason,
                    reservation,
                });
            }
        };
        if !matches!(&self.slots[index].0, State::Prepared(packet) if packet.mapping.is_some()) {
            return Err(ReservationError {
                reason: Error::NotMapped,
                reservation,
            });
        }
        let state = core::mem::replace(&mut self.slots[index].0, State::Vacant);
        let State::Prepared(packet) = state else {
            return Err(ReservationError {
                reason: Error::WrongReservation,
                reservation,
            });
        };
        self.slots[index].0 = State::Published(ManuallyDrop::new(packet));
        Ok(reservation.0)
    }

    /// Cancel only an unpublished reservation, returning the exact owner.
    /// # Errors
    /// Stale reservation retains state.
    pub fn cancel(&mut self, reservation: Reservation) -> Result<Retirement<T>, ReservationError> {
        let index = match self.prepared(&reservation) {
            Ok(index) => index,
            Err(reason) => {
                return Err(ReservationError {
                    reason,
                    reservation,
                });
            }
        };
        let state = core::mem::replace(&mut self.slots[index].0, State::Vacant);
        let State::Prepared(packet) = state else {
            return Err(ReservationError {
                reason: Error::WrongReservation,
                reservation,
            });
        };
        self.pending -= 1;
        Ok(Retirement {
            identity: packet.identity,
            mapping: packet.mapping,
            status: Status::Cancelled,
            owner: packet.owner,
        })
    }

    /// Consume one terminal event, returning the original VIF incarnation
    /// and exact DMA extent. Retire/unmap and deliver MAC status outside
    /// the table lock. A removed VIF does not authorize early DMA release.
    /// # Errors
    /// Wrong radio/epoch, invalid ID or unpublished owner.
    pub fn complete(
        &mut self,
        boot: BootIdentity,
        completion: Completion,
    ) -> Result<Retirement<T>, Error> {
        if boot != self.radio.boot || completion.firmware_pdev != self.radio.firmware_pdev {
            return Err(Error::WrongRadio);
        }
        let slot = self
            .slots
            .get_mut(usize::from(completion.descriptor))
            .ok_or(Error::Descriptor)?;
        if !matches!(slot.0, State::Published(_)) {
            return Err(Error::NotPublished);
        }
        let State::Published(packet) = core::mem::replace(&mut slot.0, State::Vacant) else {
            return Err(Error::NotPublished);
        };
        let packet = ManuallyDrop::into_inner(packet);
        self.pending -= 1;
        let status = if completion.status != 0 {
            Status::Failed {
                firmware_status: completion.status,
            }
        } else if packet.intent.no_ack {
            Status::NoAckTransmitted
        } else {
            Status::Acked {
                rssi: completion.ack_rssi,
            }
        };
        Ok(Retirement {
            identity: packet.identity,
            mapping: packet.mapping,
            status,
            owner: packet.owner,
        })
    }

    /// After actual DMA and event quiescence, transfer all remaining
    /// owners. The caller must abandon this boot epoch before reusing IDs.
    /// This consumes the table so the same epoch cannot be reopened here.
    ///
    /// # Errors
    /// Returns the original table if the proof does not cover its device.
    pub fn drain_quiesced(
        self,
        proof: &crate::platform_lifecycle::Quiesced,
        mut retire: impl FnMut(Retirement<T>),
    ) -> Result<(), Self> {
        if !proof.contains(self.radio.boot) {
            return Err(self);
        }
        for slot in self.slots {
            let packet = match core::mem::replace(&mut slot.0, State::Vacant) {
                State::Vacant => continue,
                State::Prepared(packet) => packet,
                State::Published(packet) => ManuallyDrop::into_inner(packet),
            };
            retire(Retirement {
                identity: packet.identity,
                mapping: packet.mapping,
                status: Status::Reset,
                owner: packet.owner,
            });
        }
        Ok(())
    }
}
