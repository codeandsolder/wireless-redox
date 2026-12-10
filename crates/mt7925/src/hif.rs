// SPDX-License-Identifier: GPL-2.0-only
//! Host interface suspend/resume handshake, separate from DMA and bus ownership.

use crate::{
    board_policy::Digests,
    mcu::{Command, Operation},
    session::Epoch,
    tlv,
    transport::{self, EventFailure, Link, Publication, SessionTransport},
};

/// Unsolicited host-interface result event.
pub const EVENT: u8 = 3;
/// Unified host-interface control command.
pub const COMMAND: Command = Command::Unified {
    id: 7,
    operation: Operation::Set,
};

/// Physical host-interface selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Interface {
    /// SDIO interface.
    Sdio = 0,
    /// USB interface.
    Usb = 1,
    /// PCI Express interface.
    Pcie = 2,
}

/// Encode the interface control request, including the reserved bytes.
#[must_use = "publish the full HIF request"]
pub const fn request(interface: Interface, suspend: bool) -> [u8; 16] {
    [
        interface as u8,
        0,
        0,
        0,
        0,
        0,
        12,
        0,
        suspend as u8,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
}

/// Decoded basic event. Raw traffic codes are retained for diagnosis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Basic {
    /// Echoed command identifier.
    pub cid: u8,
    /// Firmware result code.
    pub status: u32,
    /// Firmware interface selector.
    pub interface: u8,
    /// TX traffic state.
    pub tx: u8,
    /// RX traffic state.
    pub rx: u8,
    /// Requested suspension state.
    pub suspended: bool,
}

/// Protocol or transition rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Truncated event prefix/basic record.
    Truncated,
    /// Invalid TLV stream.
    Tlv(tlv::Error),
    /// Missing or repeated basic record.
    BasicCount,
    /// Unrepresentable suspension flag.
    Flag,
    /// Different command or host interface.
    Identity,
    /// Nonzero firmware result.
    Status(u32),
    /// The reported state does not match the requested direction.
    Direction,
    /// HIF reports suspension but traffic is not idle.
    Traffic {
        /// TX traffic code.
        tx: u8,
        /// RX traffic code.
        rx: u8,
    },
    /// A different firmware epoch owns the command transport.
    Epoch,
    /// The state does not admit the requested transition.
    State,
}

/// Decode and validate the entire event before exposing any record.
///
/// # Errors
/// Invalid geometry, duplicate basic record or invalid flag.
pub fn decode(payload: &[u8]) -> Result<Basic, Error> {
    let mut input = payload.get(4..).ok_or(Error::Truncated)?;
    let mut basic = None;
    while !input.is_empty() {
        let (record, rest) = tlv::split(input).map_err(Error::Tlv)?;
        input = rest;
        if record.tag != 0 {
            continue;
        }
        if basic.is_some() {
            return Err(Error::BasicCount);
        }
        let body = record.body.first_chunk::<16>().ok_or(Error::Truncated)?;
        basic = Some(Basic {
            cid: body[0],
            status: u32::from_le_bytes([body[4], body[5], body[6], body[7]]),
            interface: body[8],
            tx: body[9],
            rx: body[10],
            suspended: match body[11] {
                0 => false,
                1 => true,
                _ => return Err(Error::Flag),
            },
        });
    }
    basic.ok_or(Error::BasicCount)
}

impl Basic {
    /// Qualify this event as the requested transition. Idle traffic is
    /// required only for suspension, not for successful resumption.
    ///
    /// # Errors
    /// Wrong command/interface/direction, failed result or non-idle traffic.
    pub const fn confirm(self, interface: Interface, suspended: bool) -> Result<(), Error> {
        if self.cid != 7 || self.interface != interface as u8 {
            return Err(Error::Identity);
        }
        if self.status != 0 {
            return Err(Error::Status(self.status));
        }
        if self.suspended != suspended {
            return Err(Error::Direction);
        }
        if suspended && (self.tx != 2 || self.rx != 2) {
            return Err(Error::Traffic {
                tx: self.tx,
                rx: self.rx,
            });
        }
        Ok(())
    }
}

/// Live `PCIe` HIF gate layout for the exact downloaded Wyse images.
///
/// This is a hardware-state observation, not a receive publication fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PcieGateLayout(());

/// Observed hardware and firmware HIF transition state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateObservation {
    /// All four selected PSE gate bits and the firmware flag agree.
    Confirmed,
    /// The transition is incomplete or changed during the sample.
    Pending,
    /// The live HIF dispatch or gate-owner selector is unqualified.
    LayoutMismatch,
    /// A register access returned the unavailable sentinel.
    Unavailable,
}

impl PcieGateLayout {
    /// Select the known layout from the actual uncompressed image digests.
    #[must_use = "do not observe an unqualified HIF layout"]
    pub fn qualify(digests: Digests) -> Option<Self> {
        (digests == Digests::WYSE).then_some(Self(()))
    }

    /// Check the live HIF handler and PSE gate before and after the firmware
    /// HIF flag. The `PCIe` handler sets bits 8, 9, 11 and 12 in 0x820c80b4
    /// when its alternate gate-owner selector is zero, and sets the flag
    /// at 0x022301a6 after publishing the suspend event. Resume clears
    /// both. The caller must retain exclusive HIF command ownership.
    ///
    /// # Errors
    /// A checked physical register read failed.
    pub fn observe<E>(
        self,
        suspended: bool,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<GateObservation, E> {
        let before = [read(0x0221_bf74)?, read(0x0221_bf78)?];
        let selector = read(0x0223_009c)?;
        let gate = read(0x820c_80b4)?;
        let flag = read(0x0223_01a4)?;
        let flag_after = read(0x0223_01a4)?;
        let gate_after = read(0x820c_80b4)?;
        let selector_after = read(0x0223_009c)?;
        let after = [read(0x0221_bf74)?, read(0x0221_bf78)?];
        if [
            before[0],
            before[1],
            selector,
            gate,
            flag,
            flag_after,
            gate_after,
            selector_after,
            after[0],
            after[1],
        ]
        .contains(&u32::MAX)
        {
            return Ok(GateObservation::Unavailable);
        }
        if before != [7, 0xe003_08c4]
            || after != before
            || selector.to_le_bytes()[0] != 0
            || selector_after.to_le_bytes()[0] != 0
        {
            return Ok(GateObservation::LayoutMismatch);
        }
        let expected_gate = if suspended { 0x1b00 } else { 0 };
        let expected_flag = u8::from(suspended);
        Ok(
            if gate & 0x1b00 == expected_gate
                && gate_after & 0x1b00 == expected_gate
                && flag.to_le_bytes()[2] == expected_flag
                && flag_after.to_le_bytes()[2] == expected_flag
            {
                GateObservation::Confirmed
            } else {
                GateObservation::Pending
            },
        )
    }
}

/// Last confirmed firmware HIF state, independent of DMA or PCI ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// HIF available after boot or acknowledged resume.
    Active,
    /// Firmware explicitly reported both traffic directions idle.
    Suspended,
    /// Ambiguous transaction; recover with a fenced new boot epoch.
    Faulted,
}

/// Failure of the exclusive HIF operation.
#[derive(Debug, Eq, PartialEq)]
pub enum Failure<E> {
    /// No transaction could be started.
    Admission(Error),
    /// Publication or event transaction failed.
    Transaction(EventFailure<E, Error>),
}

/// Owns the HIF state for exactly one firmware boot.
#[derive(Debug)]
pub struct Owner {
    epoch: Epoch,
    interface: Interface,
    state: State,
}

impl Owner {
    /// Initialize alongside the command and boot owners of the same epoch.
    #[must_use = "retain a single HIF owner across transitions"]
    pub const fn new(epoch: Epoch, interface: Interface) -> Self {
        Self {
            epoch,
            interface,
            state: State::Active,
        }
    }

    /// Firmware epoch owned by this handshake.
    #[must_use = "bind power policy to the original HIF owner"]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Last confirmed state.
    #[must_use = "gate ordinary commands on the confirmed HIF state"]
    pub const fn state(&self) -> State {
        self.state
    }

    /// Execute a HIF transition while exclusively owning the command path.
    /// The platform must close ordinary submissions and fence old HIF
    /// events before sequence reuse. The qualified firmware echoes the
    /// command sequence even though the result is marked unsolicited.
    /// HIF idle is not a host DMA or token fence.
    ///
    /// # Errors
    /// Invalid state or epoch, failed publication or unqualified event.
    /// Only known-unpublished failures leave the original state retryable.
    pub fn transition<L: Link>(
        &mut self,
        transport: &mut SessionTransport<'_, L>,
        suspend: bool,
    ) -> Result<(), Failure<L::Error>> {
        if self.epoch != transport.epoch() {
            return Err(Failure::Admission(Error::Epoch));
        }
        if !transport.is_idle()
            || self.state
                != if suspend {
                    State::Active
                } else {
                    State::Suspended
                }
        {
            return Err(Failure::Admission(Error::State));
        }
        let result = transport.send_and_wait_unified_mcu_event(
            COMMAND,
            &request(self.interface, suspend),
            EVENT,
            |event| decode(event.event().payload)?.confirm(self.interface, suspend),
        );
        match result {
            Ok(()) => {
                self.state = if suspend {
                    State::Suspended
                } else {
                    State::Active
                };
                Ok(())
            }
            Err(error) => {
                if !matches!(
                    error,
                    EventFailure::Transport(
                        transport::Error::Publication(Publication::Unpublished(_))
                            | transport::Error::ClockOverflow
                    )
                ) {
                    self.state = State::Faulted;
                }
                Err(Failure::Transaction(error))
            }
        }
    }
}
