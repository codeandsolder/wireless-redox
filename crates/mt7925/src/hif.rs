// SPDX-License-Identifier: GPL-2.0-only
//! Host interface suspend/resume handshake, separate from DMA and bus ownership.

use crate::{
    board_policy::Digests,
    firmware,
    mcu::{Command, Operation},
    mcu_rx::Origin,
    session::{Epoch, Ticket},
    tlv,
    transport::{self, EventFailure, Link, Publication, SessionTransport},
};

mod execution;
mod result_source;
mod task;
pub use execution::{ExecutionReturn, ExecutionTrace, TraceFailure, TraceProgress};
mod traffic;

/// Unsolicited host-interface result event.
pub const EVENT: u8 = 3;
const CID: u8 = 7;
const WOW_CID: u8 = 5;
const RX_FILTER_CID: u8 = 0x60;
pub(crate) const REQUEST_LEN: usize = 16;

/// Unified host-interface control command.
pub const COMMAND: Command = Command::Unified {
    id: CID,
    operation: Operation::Set,
};

pub(crate) const fn is_command(command: Command) -> bool {
    matches!(command, Command::Unified { id: CID, .. })
}

// These commands enable independent firmware RX producers. Native HIF
// owns neither wake packet retention nor programmable RX-generated TX.
pub(crate) const fn requires_rx_owner(command: Command) -> bool {
    matches!(
        command,
        Command::Unified {
            id: WOW_CID | RX_FILTER_CID,
            ..
        }
    )
}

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
pub const fn request(interface: Interface, suspend: bool) -> [u8; REQUEST_LEN] {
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
        if self.cid != CID || self.interface != interface as u8 {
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
pub struct PcieGateLayout(&'static [u32; GATE_REGISTERS.len()]);

/// Observed hardware and firmware HIF transition state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateObservation {
    /// The requested gate or transport-idle condition is observed.
    Confirmed,
    /// The transition is incomplete, changing, or MAC registers are asleep.
    Pending,
    /// The live HIF or SER dispatch is unqualified.
    LayoutMismatch,
    /// Firmware recovery invalidates this original runtime transition.
    Recovery,
    /// A register access returned the unavailable sentinel.
    Unavailable,
}

fn combine<const N: usize>(observations: [GateObservation; N]) -> GateObservation {
    for result in [
        GateObservation::Unavailable,
        GateObservation::LayoutMismatch,
        GateObservation::Recovery,
        GateObservation::Pending,
    ] {
        if observations.contains(&result) {
            return result;
        }
    }
    GateObservation::Confirmed
}

fn read_words<const N: usize, E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    addresses: [u32; N],
    reverse: bool,
) -> Result<[u32; N], E> {
    let mut words = [0; N];
    let entries = words.iter_mut().zip(addresses);
    if reverse {
        for (word, address) in entries.rev() {
            *word = read(address)?;
        }
    } else {
        for (word, address) in entries {
            *word = read(address)?;
        }
    }
    Ok(words)
}

fn timer_idle<E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<GateObservation, E> {
    Ok(match firmware::observe_timer_dispatch(read)? {
        firmware::TimerDispatch::Idle => GateObservation::Confirmed,
        firmware::TimerDispatch::Active => GateObservation::Pending,
        firmware::TimerDispatch::LayoutMismatch => GateObservation::LayoutMismatch,
        firmware::TimerDispatch::Unavailable => GateObservation::Unavailable,
    })
}

const HIF_HANDLER: [u32; 2] = [7, 0xe003_08c4];
// Live ARB operation table entries for the per-band HIF allow/inhibit
// handlers. Their effective enable bytes are derived from all reasons.
const ARB_HANDLERS: [u32; 2] = [0xe007_a81e, 0xe007_a8ee];
const ARB_DISABLE: u32 = (1 << 8) | (1 << 9);
const ARB_RESET_REQUEST: u32 = 1 << 2;
const GATE_REGISTERS: [u32; 15] = [
    0x0221_bf74,
    0x0221_bf78,
    firmware::RECOVERY_REGISTERS[0],
    firmware::RECOVERY_REGISTERS[1],
    firmware::RECOVERY_REGISTERS[2],
    firmware::RECOVERY_REGISTERS[3],
    0x0221_8aa8,
    0x0221_8aac,
    0x0225_fef4,
    0x0225_ff00,
    0x820e_3000,
    0x820e_3014,
    0x820f_3000,
    0x820f_3014,
    0x0223_01a4,
];

fn classify_identity(words: [u32; 6]) -> Option<GateObservation> {
    let [
        command,
        handler,
        ser_command,
        ser_handler,
        ser_state,
        ser_progress,
    ] = words;
    if words.contains(&u32::MAX) {
        return Some(GateObservation::Unavailable);
    }
    if let Some(fault) =
        firmware::classify_recovery([ser_command, ser_handler, ser_state, ser_progress])
    {
        return Some(match fault {
            firmware::RecoveryFault::LayoutMismatch => GateObservation::LayoutMismatch,
            firmware::RecoveryFault::Unavailable => GateObservation::Unavailable,
            firmware::RecoveryFault::Active => GateObservation::Recovery,
        });
    }
    ([command, handler] != HIF_HANDLER).then_some(GateObservation::LayoutMismatch)
}

#[derive(Clone, Copy)]
struct GateSample([u32; GATE_REGISTERS.len()]);

impl GateSample {
    fn observe(self, suspended: bool) -> GateObservation {
        let [
            command,
            handler,
            ser_command,
            ser_handler,
            ser_state,
            ser_progress,
            arb_allow,
            arb_inhibit,
            reasons,
            effective,
            arb0,
            reset0,
            arb1,
            reset1,
            flag,
        ] = self.0;
        if self.0.contains(&u32::MAX) {
            return GateObservation::Unavailable;
        }
        if let Some(fault) = classify_identity([
            command,
            handler,
            ser_command,
            ser_handler,
            ser_state,
            ser_progress,
        ]) {
            return fault;
        }
        let [band0, band1, ..] = reasons.to_le_bytes();
        let effective = effective.to_le_bytes();
        if [arb_allow, arb_inhibit] != ARB_HANDLERS
            || [band0, band1]
                .into_iter()
                .chain(effective)
                .any(|byte| byte > 1)
        {
            return GateObservation::LayoutMismatch;
        }
        let allowed = u8::from(!suspended);
        let expected_arb = if suspended { ARB_DISABLE } else { 0 };
        if [band0, band1] != [allowed; 2]
            || effective != [allowed; 4]
            || flag.to_le_bytes()[2] != u8::from(suspended)
            // Zero ARB base reads were observed before firmware woke the
            // MACs. They must not be interpreted as a resumed gate.
            || [arb0, arb1].into_iter().any(|arb| arb == 0 || arb & ARB_DISABLE != expected_arb)
            || (reset0 | reset1) & ARB_RESET_REQUEST != 0
        {
            return GateObservation::Pending;
        }
        GateObservation::Confirmed
    }
}

impl PcieGateLayout {
    /// Select the known layout from the actual uncompressed image digests.
    #[must_use = "do not observe an unqualified HIF layout"]
    pub fn qualify(digests: Digests) -> Option<Self> {
        (digests == Digests::WYSE).then_some(Self(&GATE_REGISTERS))
    }

    /// Check the live HIF and ARB handlers, both per-band HIF permission
    /// bytes, the four derived TX/RX permission bytes, and both physical
    /// MAC arbitration gates. The firmware HIF flag at 0x022301a6 changes
    /// after result publication. The original firmware must not be in
    /// system-error recovery and the ARB reset request must be clear.
    /// A zero ARB base read is not proof of either transition.
    /// The PSE queue-empty mask is transient, not gate ownership;
    /// actual queue occupancy is checked separately for transport drain.
    /// The caller retains exclusive HIF command ownership.
    ///
    /// This observes a hardware transition, not exclusion of all old
    /// WCID/BSS producers or their downstream event publication.
    ///
    /// # Errors
    /// A checked physical register read failed.
    pub fn observe<E>(
        self,
        suspended: bool,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<GateObservation, E> {
        let before = self.gate_sample(&mut read, false)?;
        let after = self.gate_sample(&mut read, true)?;
        Ok(combine([
            before.observe(suspended),
            after.observe(suspended),
        ]))
    }

    fn gate_sample<E>(
        self,
        read: &mut impl FnMut(u32) -> Result<u32, E>,
        reverse: bool,
    ) -> Result<GateSample, E> {
        let mut words = [0; GATE_REGISTERS.len()];
        let entries = words.iter_mut().zip(self.0.iter().copied());
        if reverse {
            for (slot, address) in entries.rev() {
                *slot = read(address)?;
            }
        } else {
            for (slot, address) in entries {
                *slot = read(address)?;
            }
        }
        Ok(GateSample(words))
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

/// Original accepted HIF transaction and receive admission.
///
/// This receipt identifies a result, not a firmware dispatcher return,
/// producer exclusion, or downstream transport fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    ticket: Ticket,
    origin: Origin,
    suspended: bool,
}

impl Completion {
    /// Original nonreused host ticket, including the wire sequence.
    #[must_use = "correlate the original transaction, not the next sequence"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }

    /// Original physical MCU receive admission of the accepted result.
    #[must_use = "retain the original event ingress identity"]
    pub const fn origin(self) -> Origin {
        self.origin
    }

    /// Direction confirmed by this exact transaction.
    #[must_use = "retain the original HIF direction"]
    pub const fn suspended(self) -> bool {
        self.suspended
    }
}

/// Owns the HIF state for exactly one firmware boot.
#[derive(Debug)]
pub struct Owner {
    epoch: Epoch,
    interface: Interface,
    state: State,
    completion: Option<Completion>,
}

impl Owner {
    /// Initialize alongside the command and boot owners of the same epoch.
    #[must_use = "retain a single HIF owner across transitions"]
    pub const fn new(epoch: Epoch, interface: Interface) -> Self {
        Self {
            epoch,
            interface,
            state: State::Active,
            completion: None,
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

    /// Last accepted original HIF result for the currently confirmed
    /// state. Boot-active state has no result. Definite nonpublication
    /// preserves the previous result; ambiguous failure invalidates it.
    #[must_use = "use the result only with the original epoch and direction"]
    pub const fn completion(&self) -> Option<Completion> {
        self.completion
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
        let result = transport.hif_basic(self.interface, suspend);
        match result {
            Ok((ticket, origin)) => {
                self.completion = Some(Completion {
                    ticket,
                    origin,
                    suspended: suspend,
                });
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
                    self.completion = None;
                }
                Err(Failure::Transaction(error))
            }
        }
    }
}
