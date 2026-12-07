// SPDX-License-Identifier: GPL-2.0-only
//! Qualcomm WMI TWT wire records and correlation to the shared TWT authority.
//!
//! Service advertisement and the documented wire ABI are not evidence of
//! working negotiation on a particular firmware. In particular, stock Wave 7
//! 067 PD1/PD2 nudge handlers only log and return. The frontend must qualify
//! actual operation support, event delivery and clock epochs before use.

use crate::{
    transport::{Radio, VifTarget},
    wmi::{self, Message, Services, Tag, Tlv, Tlvs},
};
use core::num::{NonZeroU16, NonZeroU32};
use wireless_mac80211::{
    telemetry::{Scope, Stamp},
    twt::{self, Action, Applied, Authority, Completion, Flow, Key, Pending, Slot},
};

/// Wire or transaction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid wire field or extent.
    Invalid,
    /// Insufficient output storage.
    Buffer,
    /// Malformed WMI message or TLV sequence.
    Wire(wmi::Error),
    /// Missing, duplicate or wrong event record.
    Event,
    /// Wrong radio, agreement, dialog or operation.
    Foreign,
    /// Another transaction owns this lane.
    Busy,
    /// Publication or completion is not in the required phase.
    State,
    /// An actual negotiated result is missing or inconsistent with the event.
    Evidence,
    /// Shared agreement rejected the operation.
    Shared(twt::Error),
}

impl From<wmi::Error> for Error {
    fn from(value: wmi::Error) -> Self {
        Self::Wire(value)
    }
}

/// Firmware service-ready advertisement, not a qualified shared feature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Service {
    /// STA TWT.
    Station = 152,
    /// AP TWT.
    Ap = 153,
    /// Legacy broadcast service.
    Broadcast = 199,
    /// Explicit broadcast requester.
    BroadcastRequester = 267,
    /// Explicit broadcast responder.
    BroadcastResponder = 268,
    /// Nudge; the stock firmware handler is not functional.
    Nudge = 269,
}

impl Service {
    /// Test the advertised bit without implying operation qualification.
    #[must_use]
    pub fn advertised(self, services: &Services) -> bool {
        services.contains(self as u16)
    }
}

/// WMI group 0x3e operations. Nudge command and event ordinals differ because
/// the event group also contains a session statistics event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Enable TWT on a physical device.
    Enable,
    /// Disable TWT on a physical device.
    Disable,
    /// Add/negotiate a dialog.
    Add,
    /// Delete a dialog.
    Delete,
    /// Suspend a dialog.
    Pause,
    /// Resume a dialog.
    Resume,
    /// Invite a station to a broadcast dialog.
    Invite,
    /// Remove a station from a broadcast dialog.
    Remove,
    /// Nudge a dialog (codec only on stock 067).
    Nudge,
}

impl Operation {
    const fn command(self) -> (u32, u16) {
        match self {
            Self::Enable => (0x3e001, 0x2d5),
            Self::Disable => (0x3e002, 0x2d6),
            Self::Add => (0x3e003, 0x2d7),
            Self::Delete => (0x3e004, 0x2d8),
            Self::Pause => (0x3e005, 0x2d9),
            Self::Resume => (0x3e006, 0x2da),
            Self::Invite => (0x3e007, 0x32b),
            Self::Remove => (0x3e008, 0x32c),
            Self::Nudge => (0x3e009, 0x3ac),
        }
    }

    const fn event(id: u32) -> Option<(Self, Tag)> {
        let (op, tag) = match id {
            0x3e001 => (Self::Enable, 0x2db),
            0x3e002 => (Self::Disable, 0x2dc),
            0x3e003 => (Self::Add, 0x2dd),
            0x3e004 => (Self::Delete, 0x2de),
            0x3e005 => (Self::Pause, 0x2df),
            0x3e006 => (Self::Resume, 0x2e0),
            0x3e007 => (Self::Invite, 0x32d),
            0x3e008 => (Self::Remove, 0x32e),
            0x3e00a => (Self::Nudge, 0x3ad),
            _ => return None,
        };
        Some((op, Tag(tag)))
    }
}

fn encode(op: Operation, words: &[u32], out: &mut [u8]) -> Result<usize, Error> {
    let (id, tag) = op.command();
    let len = u16::try_from(words.len() * 4).map_err(|_| Error::Invalid)?;
    let total = 8 + usize::from(len);
    let dst = out.get_mut(..total).ok_or(Error::Buffer)?;
    dst[..4].copy_from_slice(&id.to_le_bytes());
    dst[4..8].copy_from_slice(&(u32::from(tag) << 16 | u32::from(len)).to_le_bytes());
    for (slot, word) in dst[8..].as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *slot = word.to_le_bytes();
    }
    Ok(total)
}

/// Configuration for the vendor extended TWT enable ABI. All time units and
/// thresholds are explicit; no station resources are invented by the codec.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Enable {
    /// Station congestion timer in milliseconds.
    pub congestion_timer_ms: u32,
    /// Default service slot duration in microseconds.
    pub slot_us: NonZeroU32,
    /// Setup, teardown and critical occupied-airtime thresholds (percent).
    pub congestion: [u8; 3],
    /// Teardown and setup interference thresholds (percent).
    pub interference: [u8; 2],
    /// Station thresholds for setup and teardown.
    pub station_thresholds: [u32; 2],
    /// Number of slots reserved for multicast/broadcast delivery.
    pub multicast_slots: u32,
    /// Minimum number of free TWT slots.
    pub minimum_slots: u32,
    /// Maximum TWT station count, supplied by the actual resource owner.
    pub maximum_stations: u32,
    /// Mode check, add-slot and remove-slot intervals, in milliseconds.
    pub intervals_ms: [u32; 3],
    /// Raw documented WMI enable flags; split role and broadcast policy are
    /// qualified by the caller, not inferred from a service bit.
    pub flags: u32,
}

impl Enable {
    /// Encode the extended vendor enable command, including trailing flags.
    /// The caller must qualify the complete command length on its firmware.
    /// # Errors
    /// Invalid percent thresholds or insufficient storage.
    pub fn write(self, radio: Radio, out: &mut [u8]) -> Result<usize, Error> {
        if self
            .congestion
            .into_iter()
            .chain(self.interference)
            .any(|p| p > 100)
        {
            return Err(Error::Invalid);
        }
        let [setup, teardown, critical] = self.congestion.map(u32::from);
        let [interference_down, interference_up] = self.interference.map(u32::from);
        let [min_setup, min_teardown] = self.station_thresholds;
        let [check, add, remove] = self.intervals_ms;
        encode(
            Operation::Enable,
            &[
                radio.firmware_pdev,
                self.congestion_timer_ms,
                0,
                self.slot_us.get(),
                setup,
                teardown,
                critical,
                interference_down,
                interference_up,
                min_setup,
                min_teardown,
                self.multicast_slots,
                self.minimum_slots,
                self.maximum_stations,
                check,
                add,
                remove,
                self.flags,
            ],
            out,
        )
    }
}

/// Extended radio disable command. Its role/broadcast flag semantics differ
/// from enable; retain the exact caller-qualified disable flags and reason.
/// # Errors
/// Insufficient output storage.
pub fn disable(radio: Radio, flags: u32, reason: u32, out: &mut [u8]) -> Result<usize, Error> {
    encode(
        Operation::Disable,
        &[radio.firmware_pdev, flags, reason],
        out,
    )
}

/// Firmware dialog identity, separate from the IEEE individual/broadcast flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Address {
    vdev: u32,
    peer: [u8; 6],
    dialog: u8,
}

impl Address {
    /// Construct a single-dialog identity. All-dialog ID 255 cannot identify
    /// one shared agreement, and is intentionally not accepted here.
    /// # Errors
    /// Invalid VDEV, peer address or wildcard dialog identifier.
    pub const fn new(vdev: u32, peer: [u8; 6], dialog: u8) -> Result<Self, Error> {
        if vdev > 255
            || dialog == 255
            || u64::from_le_bytes([peer[0], peer[1], peer[2], peer[3], peer[4], peer[5], 0, 0]) == 0
        {
            return Err(Error::Invalid);
        }
        Ok(Self { vdev, peer, dialog })
    }

    /// Firmware-local VDEV number.
    #[must_use]
    pub const fn vdev(self) -> u32 {
        self.vdev
    }
    /// Original peer MAC bytes.
    #[must_use]
    pub const fn peer(self) -> [u8; 6] {
        self.peer
    }
    /// Original firmware dialog identifier, not the IEEE flow ID.
    #[must_use]
    pub const fn dialog(self) -> u8 {
        self.dialog
    }

    const fn words(self) -> [u32; 4] {
        let [first, second, third, fourth, fifth, sixth] = self.peer;
        [
            self.vdev,
            u32::from_le_bytes([first, second, third, fourth]),
            u32::from_le_bytes([fifth, sixth, 0, 0]),
            self.dialog as u32,
        ]
    }
}

/// IEEE wake interval represented exactly in the vendor WMI command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interval {
    micros: NonZeroU32,
    mantissa: NonZeroU16,
}

impl Interval {
    /// Validate the nonzero 16-bit mantissa and power-of-two multiplier
    /// without rounding an agreement interval.
    /// # Errors
    /// The interval cannot be represented by the supplied mantissa.
    pub const fn new(micros: NonZeroU32, mantissa: NonZeroU16) -> Result<Self, Error> {
        let m = mantissa.get() as u32;
        if !micros.get().is_multiple_of(m) || !(micros.get() / m).is_power_of_two() {
            return Err(Error::Invalid);
        }
        Ok(Self { micros, mantissa })
    }
}

/// TWT Information frame Next TWT subfield size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum NextTwtSize {
    /// 32-bit next target.
    Bits32 = 1,
    /// 48-bit next target.
    Bits48 = 2,
    /// 64-bit next target.
    Bits64 = 3,
}

/// Vendor add-dialog configuration. The documented modern record includes
/// tolerance and absolute TSF fields; it does not identify a clock epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Setup {
    /// Exact wake interval representation.
    pub interval: Interval,
    /// Wake duration in microseconds, in 256-us steps.
    pub duration_us: NonZeroU32,
    /// Relative delay from setup until the first service period.
    pub offset_us: u32,
    /// Raw documented TWT flags, including setup command and protection bit.
    /// Protection polarity is not inferred from this bit on stock firmware.
    pub flags: u32,
    /// Broadcast persistence in TBTTs (zero for individual).
    pub persistence: u32,
    /// Broadcast recommendation (zero for individual).
    pub recommendation: u32,
    /// Min/max wake interval tolerance, zero means unspecified.
    pub interval_tolerance: [u32; 2],
    /// Min/max wake duration tolerance, zero means unspecified.
    pub duration_tolerance: [u32; 2],
    /// Absolute service-period TSF; zero means unspecified on wire.
    pub start_tsf: u64,
    /// Announce timeout in microseconds.
    pub announce_timeout_us: u32,
    /// Link selection bitmap, qualified by the caller.
    pub link_bitmap: u32,
    /// Restricted TWT DL/UL TID bitmaps, qualified by the caller.
    pub restricted_tids: [u32; 2],
}

impl Setup {
    fn validate(self) -> Result<(), Error> {
        let duration = self.duration_us.get();
        let valid_range = |[min, max]: [u32; 2]| min == 0 || max == 0 || min <= max;
        if duration > 0xff00
            || !duration.is_multiple_of(256)
            || duration > self.interval.micros.get()
            || self.flags & 0xff > 7
            || !valid_range(self.interval_tolerance)
            || !valid_range(self.duration_tolerance)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// Single-dialog request. All extended layouts are from the pinned vendor
/// schema; dispatch on the actual device requires firmware qualification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    /// Add a dialog.
    Add(Setup),
    /// Delete a dialog, including broadcast persistence.
    Delete {
        /// Broadcast persistence.
        persistence: u32,
        /// Broadcast dialog indicator.
        broadcast: bool,
    },
    /// Pause a dialog.
    Pause,
    /// Resume after a relative offset.
    Resume {
        /// Relative resume delay in microseconds.
        offset_us: u32,
        /// TWT Information field representation.
        size: NextTwtSize,
    },
    /// Broadcast invite; restricted TWT TID bitmaps are explicit.
    Invite([u32; 2]),
    /// Broadcast removal; restricted TWT TID bitmaps are explicit.
    Remove([u32; 2]),
    /// Nudge after a suspension interval. Not operational on stock 067.
    Nudge {
        /// Suspension duration in milliseconds, not microseconds.
        suspend_ms: u32,
        /// Next TWT field representation.
        size: NextTwtSize,
        /// Signed service-period offset in microseconds.
        offset_us: i32,
    },
}

impl Request {
    /// Exact command/completion operation.
    #[must_use]
    pub const fn operation(self) -> Operation {
        match self {
            Self::Add(_) => Operation::Add,
            Self::Delete { .. } => Operation::Delete,
            Self::Pause => Operation::Pause,
            Self::Resume { .. } => Operation::Resume,
            Self::Invite(_) => Operation::Invite,
            Self::Remove(_) => Operation::Remove,
            Self::Nudge { .. } => Operation::Nudge,
        }
    }

    /// Encode a complete command into caller-owned storage without partial
    /// writes on failure. No implicit capability or lifecycle transition.
    /// # Errors
    /// Invalid setup or insufficient buffer extent.
    pub fn write(self, address: Address, out: &mut [u8]) -> Result<usize, Error> {
        let [vdev, lo, hi, dialog] = address.words();
        let op = self.operation();
        match self {
            Self::Add(s) => {
                s.validate()?;
                let [min_i, max_i] = s.interval_tolerance;
                let [min_d, max_d] = s.duration_tolerance;
                let [dl, ul] = s.restricted_tids;
                let [t0, t1, t2, t3, t4, t5, t6, t7] = s.start_tsf.to_le_bytes();
                encode(
                    op,
                    &[
                        vdev,
                        lo,
                        hi,
                        dialog,
                        s.interval.micros.get(),
                        u32::from(s.interval.mantissa.get()),
                        s.duration_us.get(),
                        s.offset_us,
                        s.flags,
                        s.persistence,
                        s.recommendation,
                        min_i,
                        max_i,
                        min_d,
                        max_d,
                        u32::from_le_bytes([t0, t1, t2, t3]),
                        u32::from_le_bytes([t4, t5, t6, t7]),
                        s.announce_timeout_us,
                        s.link_bitmap,
                        dl,
                        ul,
                    ],
                    out,
                )
            }
            Self::Delete {
                persistence,
                broadcast,
            } => encode(
                op,
                &[vdev, lo, hi, dialog, persistence, u32::from(broadcast)],
                out,
            ),
            Self::Pause => encode(op, &[vdev, lo, hi, dialog], out),
            Self::Resume { offset_us, size } => {
                encode(op, &[vdev, lo, hi, dialog, offset_us, size as u32], out)
            }
            Self::Invite([dl, ul]) | Self::Remove([dl, ul]) => {
                encode(op, &[vdev, lo, hi, dialog, dl, ul], out)
            }
            Self::Nudge {
                suspend_ms,
                size,
                offset_us,
            } => encode(
                op,
                &[
                    vdev,
                    lo,
                    hi,
                    dialog,
                    suspend_ms,
                    size as u32,
                    u32::from_le_bytes(offset_us.to_le_bytes()),
                ],
                out,
            ),
        }
    }
}

/// Additional negotiated TWT parameter record from the add-dialog event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    /// Raw firmware flags, including the peer's setup command.
    pub flags: u32,
    /// Wake duration in microseconds.
    pub duration_us: u32,
    /// Wake interval in microseconds.
    pub interval_us: u32,
    /// Relative service-period offset in microseconds.
    pub offset_us: u32,
    /// Full reported TSF, not a qualified clock epoch.
    pub start_tsf: u64,
}

fn parameters(tlv: Tlv<'_>) -> Result<Parameters, Error> {
    let (words, tail) = tlv.value.as_chunks::<4>();
    let &[flags, duration, interval, offset, lo, hi] = words else {
        return Err(Error::Event);
    };
    if tlv.tag != Tag(0x39c) || !tail.is_empty() {
        return Err(Error::Event);
    }
    Ok(Parameters {
        flags: u32::from_le_bytes(flags),
        duration_us: u32::from_le_bytes(duration),
        interval_us: u32::from_le_bytes(interval),
        offset_us: u32::from_le_bytes(offset),
        start_tsf: u64::from(u32::from_le_bytes(lo)) | (u64::from(u32::from_le_bytes(hi)) << 32),
    })
}

/// Exact event target, which alone cannot identify a host incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventTarget {
    /// Physical-device enable or disable result.
    Radio(u32),
    /// Single-dialog result.
    Dialog(Address),
}

/// Structurally validated WMI completion. An event does not itself establish
/// an actual service schedule or prove that a nonzero status had no effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event<'a> {
    operation: Operation,
    target: EventTarget,
    status: u32,
    next_tsf: Option<u64>,
    params: Option<Tlvs<'a>>,
}

impl<'a> Event<'a> {
    /// Decode the whole TLV message. Unknown unrelated extensions are ignored,
    /// but duplicate fixed records and ambiguous parameter arrays are rejected.
    /// # Errors
    /// Malformed or mismatched completion records.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let msg = Message::parse(bytes)?;
        let (operation, tag) = Operation::event(msg.header.id.get()).ok_or(Error::Event)?;
        let mut fixed = None;
        let mut params = None;
        for tlv in msg.tlvs.iter() {
            if tlv.tag == tag {
                if fixed.replace(tlv).is_some() {
                    return Err(Error::Event);
                }
            } else if operation == Operation::Add && tlv.tag == Tag::ARRAY_STRUCT {
                let array = tlv.nested()?;
                for record in array.iter() {
                    parameters(record)?;
                }
                if params.replace(array).is_some() {
                    return Err(Error::Event);
                }
            }
        }
        let value = fixed.ok_or(Error::Event)?.value;
        let (words, tail) = value.as_chunks::<4>();
        if !tail.is_empty() {
            return Err(Error::Event);
        }
        if matches!(operation, Operation::Enable | Operation::Disable) {
            let &[pdev, status] = words else {
                return Err(Error::Event);
            };
            return Ok(Self {
                operation,
                target: EventTarget::Radio(u32::from_le_bytes(pdev)),
                status: u32::from_le_bytes(status),
                next_tsf: None,
                params: None,
            });
        }
        let [vdev, lo, hi, dialog, status, rest @ ..] = words else {
            return Err(Error::Event);
        };
        let [fifth, sixth, _, _] = *hi;
        let [first, second, third, fourth] = *lo;
        let dialog = u8::try_from(u32::from_le_bytes(*dialog)).map_err(|_| Error::Event)?;
        let address = Address::new(
            u32::from_le_bytes(*vdev),
            [first, second, third, fourth, fifth, sixth],
            dialog,
        )?;
        let next_tsf = match (operation, rest) {
            (Operation::Nudge, [lo, hi]) => Some(
                u64::from(u32::from_le_bytes(*lo)) | (u64::from(u32::from_le_bytes(*hi)) << 32),
            ),
            (Operation::Nudge, _) => return Err(Error::Event),
            (_, []) => None,
            _ => return Err(Error::Event),
        };
        Ok(Self {
            operation,
            target: EventTarget::Dialog(address),
            status: u32::from_le_bytes(*status),
            next_tsf,
            params,
        })
    }
    /// Completion operation.
    #[must_use]
    pub const fn operation(self) -> Operation {
        self.operation
    }
    /// Exact echoed firmware target.
    #[must_use]
    pub const fn target(self) -> EventTarget {
        self.target
    }
    /// Original operation-specific status, including unknown values.
    #[must_use]
    pub const fn status(self) -> u32 {
        self.status
    }
    /// Nudge's reported target TSF, if present.
    #[must_use]
    pub const fn next_tsf(self) -> Option<u64> {
        self.next_tsf
    }
    /// All peer parameter records, in wire order, without choosing one
    /// candidate or assuming an IEEE flow ID.
    pub fn parameters(self) -> impl Iterator<Item = Parameters> + 'a {
        self.params
            .into_iter()
            .flat_map(Tlvs::iter)
            .filter_map(|tlv| parameters(tlv).ok())
    }
}

/// Exact frontend-qualified binding between the shared scope and physical
/// firmware target.
///
/// The scope's device/radio IDs belong to the shared
/// incarnation namespace; the frontend supplies their mapping to this radio.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    vif: VifTarget,
    scope: Scope,
    address: Address,
}

impl Binding {
    /// Adopt an exact interface/peer mapping.
    /// # Errors
    /// Mismatched VDEV number or interface incarnation.
    pub fn new(vif: VifTarget, scope: Scope, address: Address) -> Result<Self, Error> {
        if vif.vdev != address.vdev || scope.interface != Some(vif.incarnation) {
            return Err(Error::Foreign);
        }
        Ok(Self {
            vif,
            scope,
            address,
        })
    }

    /// Original physical VIF target and boot.
    #[must_use]
    pub const fn vif(self) -> VifTarget {
        self.vif
    }
    /// Original firmware dialog address.
    #[must_use]
    pub const fn address(self) -> Address {
        self.address
    }
}

/// Independently qualified result. An add or resume completion lacking
/// actual schedule/TSF information must not install a speculative schedule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    /// Completion alone suffices for confirmed pause or termination.
    EventOnly,
    /// Actual negotiated setup or resume/nudge result from the frontend.
    Applied(Applied),
    /// Independent proof of no effect (never inferred from a nonzero status).
    NoEffect,
    /// Actual outcome is still uncertain.
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Flight {
    binding: Binding,
    key: Key,
    pending: Pending,
    request: Request,
    published: bool,
}

/// A single serialized firmware dialog transaction lane, not another
/// agreement owner.
///
/// The shared authority owns all agreement state and time.
/// The frontend must guarantee exactly-once terminal event delivery for
/// successfully retired transactions; after an ambiguous failure, keep the
/// original flight until definitive completion or actual event/peer fencing.
#[derive(Debug)]
pub struct Lane {
    radio: Radio,
    flight: Option<Flight>,
}

impl Lane {
    /// Adopt a newly qualified radio/boot.
    #[must_use]
    pub const fn new(radio: Radio) -> Self {
        Self {
            radio,
            flight: None,
        }
    }

    /// Bind an actual pending shared authority operation to a single firmware
    /// request. The caller must qualify radio role, service and peer support.
    /// # Errors
    /// Foreign scope, stale/mismatched pending action, busy lane or invalid
    /// setup projection.
    pub fn reserve<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        authority: &Authority<S>,
        binding: Binding,
        pending: Pending,
        request: Request,
    ) -> Result<(), Error> {
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        if binding.vif.radio != self.radio {
            return Err(Error::Foreign);
        }
        let view = authority.view(pending.ticket.id()).ok_or(Error::Foreign)?;
        if view.key.scope() != binding.scope || view.pending != Some(pending) || pending.uncertain {
            return Err(Error::Foreign);
        }
        if view.agreement.owner != twt::Owner::Firmware {
            return Err(Error::Evidence);
        }
        let broadcast = matches!(view.key.flow(), Flow::Broadcast(_));
        match (pending.action, request) {
            (Action::Setup(agreement), Request::Add(setup)) => {
                setup.validate()?;
                if agreement.owner != twt::Owner::Firmware
                    || agreement.schedule.interval_us().get()
                        != u64::from(setup.interval.micros.get())
                    || agreement.schedule.duration_us().get() != u64::from(setup.duration_us.get())
                    || (setup.flags & 0x100 != 0) != broadcast
                    || (setup.flags & 0x200 != 0) != agreement.triggered
                    || (setup.flags & 0x400 != 0)
                        != (agreement.announcement == twt::Announcement::Unannounced)
                    || (setup.start_tsf != 0 && setup.start_tsf != agreement.schedule.start().ticks)
                {
                    return Err(Error::Evidence);
                }
            }
            (Action::Setup(agreement), Request::Invite(_))
                if broadcast && agreement.owner == twt::Owner::Firmware => {}
            (
                Action::Terminate,
                Request::Delete {
                    broadcast: requested,
                    ..
                },
            ) if broadcast == requested => {}
            (Action::Terminate, Request::Remove(_)) if broadcast => {}
            (Action::Pause, Request::Pause)
            | (Action::Resume(_), Request::Resume { .. })
            | (Action::Nudge(_), Request::Nudge { .. }) => {}
            _ => return Err(Error::Foreign),
        }
        self.flight = Some(Flight {
            binding,
            key: view.key,
            pending,
            request,
            published: false,
        });
        Ok(())
    }

    /// Encode the exact reserved request before publication.
    /// # Errors
    /// Wrong ticket, already published or insufficient buffer.
    pub fn write(&self, ticket: twt::Ticket, out: &mut [u8]) -> Result<usize, Error> {
        let flight = self
            .flight
            .as_ref()
            .filter(|f| f.pending.ticket == ticket)
            .ok_or(Error::Foreign)?;
        if flight.published {
            return Err(Error::State);
        }
        flight.request.write(flight.binding.address, out)
    }

    /// Mark actual publication (or uncertain send) of the exact request.
    /// # Errors
    /// Wrong ticket or already published.
    pub fn publish(&mut self, ticket: twt::Ticket) -> Result<(), Error> {
        let flight = self
            .flight
            .as_mut()
            .filter(|f| f.pending.ticket == ticket)
            .ok_or(Error::Foreign)?;
        if flight.published {
            return Err(Error::State);
        }
        flight.published = true;
        Ok(())
    }

    /// Cancel only an unpublished reservation, proving it had no effect.
    /// # Errors
    /// Wrong ticket, already published, or shared authority rejection.
    pub fn cancel<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        authority: &mut Authority<S>,
        ticket: twt::Ticket,
    ) -> Result<(), Error> {
        let flight = self
            .flight
            .filter(|f| f.pending.ticket == ticket)
            .ok_or(Error::Foreign)?;
        if flight.published {
            return Err(Error::State);
        }
        authority
            .complete(ticket, Completion::NoEffect)
            .map_err(Error::Shared)?;
        self.flight = None;
        Ok(())
    }

    /// Mark an uncertain outcome without releasing the untagged response lane.
    /// # Errors
    /// Wrong ticket or unpublished flight.
    pub fn uncertain<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &mut Authority<S>,
        ticket: twt::Ticket,
    ) -> Result<(), Error> {
        let flight = self
            .flight
            .filter(|f| f.pending.ticket == ticket)
            .ok_or(Error::Foreign)?;
        if !flight.published {
            return Err(Error::State);
        }
        authority
            .complete(ticket, Completion::Unknown)
            .map_err(Error::Shared)
    }

    /// Resolve a correlated actual event with independently qualified result.
    /// Nonzero status and missing setup/resume evidence retain uncertainty.
    /// # Errors
    /// Foreign, premature or inconsistent completion, or shared rejection.
    pub fn complete<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        authority: &mut Authority<S>,
        radio: Radio,
        event: Event<'_>,
        evidence: Evidence,
    ) -> Result<Completion, Error> {
        let flight = self.flight.ok_or(Error::State)?;
        if radio != self.radio
            || event.target != EventTarget::Dialog(flight.binding.address)
            || event.operation != flight.request.operation()
        {
            return Err(Error::Foreign);
        }
        if !flight.published {
            return Err(Error::State);
        }
        let outcome = resolve(&flight, event, evidence)?;
        authority
            .complete(flight.pending.ticket, outcome)
            .map_err(Error::Shared)?;
        if outcome != Completion::Unknown {
            self.flight = None;
        }
        Ok(outcome)
    }

    /// Retire the correlation after the original authority has fenced its
    /// agreement and the actual firmware/ingress producer is drained. Merely
    /// timing out or deleting a host object is not such a fence.
    /// # Errors
    /// Wrong ticket or agreement not retired by its original owner.
    pub fn fenced<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        authority: &Authority<S>,
        ticket: twt::Ticket,
    ) -> Result<(), Error> {
        let flight = self
            .flight
            .filter(|f| f.pending.ticket == ticket)
            .ok_or(Error::Foreign)?;
        if authority.view(flight.pending.ticket.id()).is_some() {
            return Err(Error::State);
        }
        self.flight = None;
        Ok(())
    }
}

fn resolve(flight: &Flight, event: Event<'_>, evidence: Evidence) -> Result<Completion, Error> {
    if event.status != 0 {
        return match evidence {
            Evidence::NoEffect => Ok(Completion::NoEffect),
            Evidence::Applied(_) => Err(Error::Evidence),
            _ => Ok(Completion::Unknown),
        };
    }
    match (flight.pending.action, evidence) {
        (_, Evidence::Unknown) => Ok(Completion::Unknown),
        (Action::Pause, Evidence::EventOnly) => Ok(Completion::Applied(Applied::Paused)),
        (Action::Terminate, Evidence::EventOnly) => Ok(Completion::Applied(Applied::Terminated)),
        (Action::Setup(_), Evidence::Applied(result @ Applied::Setup { flow, agreement })) => {
            if agreement.owner != twt::Owner::Firmware
                || matches!(flow, Flow::Broadcast(_))
                    != matches!(flight.key.flow(), Flow::Broadcast(_))
            {
                return Err(Error::Evidence);
            }
            // If the event includes a list of negotiated parameters, the
            // frontend's selected agreement must match an accepted record.
            let mut records = event.parameters().peekable();
            if records.peek().is_some()
                && !records.any(|p| {
                    p.flags & 0xff == 4
                        && u64::from(p.interval_us) == agreement.schedule.interval_us().get()
                        && u64::from(p.duration_us) == agreement.schedule.duration_us().get()
                        && p.start_tsf == agreement.schedule.start().ticks
                        && (p.flags & 0x100 != 0) == matches!(flow, Flow::Broadcast(_))
                        && (p.flags & 0x200 != 0) == agreement.triggered
                        && (p.flags & 0x400 != 0)
                            == (agreement.announcement == twt::Announcement::Unannounced)
                })
            {
                return Err(Error::Evidence);
            }
            Ok(Completion::Applied(result))
        }
        (Action::Resume(_), Evidence::Applied(result @ Applied::Resumed(_))) => {
            Ok(Completion::Applied(result))
        }
        (Action::Nudge(_), Evidence::Applied(result @ Applied::Nudged(Stamp { ticks, .. })))
            if event.next_tsf == Some(ticks) =>
        {
            Ok(Completion::Applied(result))
        }
        (Action::Setup(_) | Action::Resume(_) | Action::Nudge(_), Evidence::EventOnly) => {
            Ok(Completion::Unknown)
        }
        _ => Err(Error::Evidence),
    }
}
