// SPDX-License-Identifier: GPL-2.0-only
//! Stock Acer 067 Qualcomm WMI TWT dialog records.
//!
//! Dialog IDs are firmware handles, not IEEE flow IDs. The shared TWT
//! authority owns agreements, and the original peer and event owners must
//! fence recycled handles before reuse. Wire support is not RF qualification.

use crate::{
    peer::{Registry, Resolved},
    transport::{BootIdentity, Radio},
    wmi::{Message, Services, Tag, Tlv, Tlvs},
};
use wireless_mac80211::{
    telemetry::Scope,
    twt::{self, Action, Applied, Authority, Completion, Flow, Owner, Recurrence, Slot, Ticket},
};

pub mod owner;

/// Maximum complete WMI command, including both headers.
pub const MAX_BYTES: usize = 92;

/// Wire, ownership or negotiated-state error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed or unexpected record.
    Wire,
    /// Invalid or unrepresentable command parameter.
    Parameter,
    /// Destination cannot hold the entire record.
    Length,
    /// Missing advertised capability or independently qualified operation.
    Unsupported,
    /// Original peer, boot or agreement is no longer current.
    Stale,
    /// Command or result disagrees with the original operation.
    Action,
    /// No definitive matching result exists.
    Uncertain,
    /// Another original operation or unresolved selector is retained.
    Busy,
    /// The firmware dialog namespace has no unused handles.
    Capacity,
    /// Shared agreement authority rejected the result.
    Authority(twt::Error),
}

/// Firmware advertised TWT roles; these bits alone do not authorize use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Station requester.
    Requester,
    /// AP responder.
    Responder,
}

impl Role {
    /// Check the original boot's service bitmap.
    #[must_use = "advertised services must be checked before qualification"]
    pub fn advertised(self, services: &Services, broadcast: bool) -> bool {
        services.contains(match self {
            Self::Requester => 152,
            Self::Responder => 153,
        }) && (!broadcast || services.contains(199))
    }
}

/// Exact firmware dialog selector. This is not a peer lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dialog {
    /// Firmware VDEV.
    pub vdev: u32,
    /// Link peer address.
    pub peer: [u8; 6],
    /// Firmware dialog ID, excluding the wildcard 255.
    pub id: u8,
}

impl Dialog {
    fn validate(self) -> Result<(), Error> {
        if self.id == u8::MAX || self.peer == [0; 6] || self.peer[0] & 1 != 0 {
            return Err(Error::Parameter);
        }
        Ok(())
    }

    fn write(self, body: &mut [u8]) {
        word(body, 0, self.vdev);
        body[4..10].copy_from_slice(&self.peer);
        word(body, 12, u32::from(self.id));
    }
}

fn word(dst: &mut [u8], offset: usize, value: u32) {
    dst[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

const fn read(src: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        src[offset],
        src[offset + 1],
        src[offset + 2],
        src[offset + 3],
    ])
}

fn wide(src: &[u8], offset: usize) -> u64 {
    u64::from(read(src, offset)) | (u64::from(read(src, offset + 4)) << 32)
}

fn encode(id: u32, tag: u16, body: &[u8], dst: &mut [u8]) -> Result<usize, Error> {
    let len = body.len() + 8;
    if dst.len() < len {
        return Err(Error::Length);
    }
    word(dst, 0, id);
    Tlv {
        tag: Tag(tag),
        value: body,
    }
    .write(&mut dst[4..len])
    .map_err(|_| Error::Length)?;
    Ok(len)
}

/// Extended add-dialog parameters, in the stock host's wire units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Add {
    /// Wake interval in microseconds.
    pub interval_us: u32,
    /// IEEE mantissa; interval divided by it must be a power of two.
    pub mantissa: u16,
    /// Wake duration in microseconds, in 256-us units.
    pub duration_us: u32,
    /// Relative service-period offset in microseconds.
    pub offset_us: u32,
    /// Original negotiation flags (low byte is setup command).
    pub flags: u32,
    /// Broadcast persistence.
    pub persistence: u32,
    /// Broadcast recommendation (three bits).
    pub recommendation: u8,
    /// Minimum/maximum interval, minimum/maximum duration, in microseconds.
    /// Zero disables the corresponding tolerance.
    pub tolerance: [u32; 4],
    /// Absolute proposed TSF, zero if unused by the qualified command.
    pub tsf: u64,
    /// Announcement timeout and three stock-specific extension words.
    /// Extension semantics must be qualified by the caller.
    pub tail: [u32; 4],
}

impl Add {
    fn validate(self) -> Result<(), Error> {
        let mantissa = u32::from(self.mantissa);
        if mantissa == 0
            || !self.interval_us.is_multiple_of(mantissa)
            || !(self.interval_us / mantissa).is_power_of_two()
            || !(256..=65_280).contains(&self.duration_us)
            || !self.duration_us.is_multiple_of(256)
            || self.duration_us > self.interval_us
            || self.flags & 0xff > 7
            || self.recommendation > 7
            || self.persistence > 255
            || (self.flags & 0x100 != 0 && !self.interval_us.is_multiple_of(1024))
        {
            return Err(Error::Parameter);
        }
        for (min, max, value) in [
            (self.tolerance[0], self.tolerance[1], self.interval_us),
            (self.tolerance[2], self.tolerance[3], self.duration_us),
        ] {
            if (min != 0 && min > value) || (max != 0 && max < value) {
                return Err(Error::Parameter);
            }
        }
        Ok(())
    }
}

/// Resume/nudge next-TWT field width, encoded as the original size selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum NextTwt {
    /// 32-bit next TSF.
    Bits32 = 1,
    /// 48-bit next TSF.
    Bits48 = 2,
    /// 64-bit next TSF.
    Bits64 = 3,
}

/// WMI command operation, distinct from the asynchronous completion event ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Add dialog.
    Add,
    /// Delete dialog.
    Delete,
    /// Pause.
    Pause,
    /// Resume.
    Resume,
    /// Invite a peer to a broadcast schedule.
    Invite,
    /// Remove a peer from a broadcast schedule.
    Remove,
    /// Nudge an agreement.
    Nudge,
}

impl Operation {
    pub(super) const fn command(self) -> (u32, u16, usize) {
        match self {
            Self::Add => (0x3e003, 0x2d7, 84),
            Self::Delete => (0x3e004, 0x2d8, 24),
            Self::Pause => (0x3e005, 0x2d9, 16),
            Self::Resume => (0x3e006, 0x2da, 24),
            Self::Invite => (0x3e007, 0x32b, 24),
            Self::Remove => (0x3e008, 0x32c, 24),
            Self::Nudge => (0x3e009, 0x3ac, 28),
        }
    }

    const fn event(id: u32) -> Option<(Self, u16, usize)> {
        Some(match id {
            0x3e003 => (Self::Add, 0x2dd, 20),
            0x3e004 => (Self::Delete, 0x2de, 20),
            0x3e005 => (Self::Pause, 0x2df, 20),
            0x3e006 => (Self::Resume, 0x2e0, 20),
            0x3e007 => (Self::Invite, 0x32d, 20),
            0x3e008 => (Self::Remove, 0x32e, 20),
            0x3e00a => (Self::Nudge, 0x3ad, 28),
            _ => return None,
        })
    }
}

/// Complete peer command. Raw extension fields are deliberately not assigned
/// guessed meanings or silently omitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Negotiate a new agreement.
    Add(Add),
    /// Delete one dialog.
    Delete {
        /// Broadcast persistence; zero for individual TWT.
        persistence: u32,
        /// Broadcast agreement selector.
        broadcast: bool,
    },
    /// Suspend a dialog.
    Pause,
    /// Resume a dialog relative to firmware time.
    Resume {
        /// Service-period offset in microseconds.
        offset_us: u32,
        /// Next-TWT field width.
        size: NextTwt,
    },
    /// Invite to a broadcast agreement.
    Invite([u32; 2]),
    /// Remove from a broadcast agreement.
    Remove([u32; 2]),
    /// Nudge; the examined PD2 handler does not establish support.
    Nudge {
        /// Suspension duration in milliseconds, not microseconds.
        suspend_ms: u32,
        /// Next-TWT field width.
        size: NextTwt,
        /// Stock-specific extension word.
        extension: u32,
    },
}

impl Command {
    /// Identify the original operation.
    #[must_use = "correlate the correct operation completion"]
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

    /// Encode the exact stock WMI message, without modifying a short output.
    /// # Errors
    /// Invalid selector, parameter geometry or insufficient space.
    pub fn encode(self, dialog: Dialog, dst: &mut [u8]) -> Result<usize, Error> {
        dialog.validate()?;
        let (id, tag, len) = self.operation().command();
        let mut body = [0; 84];
        dialog.write(&mut body);
        match self {
            Self::Add(add) => {
                add.validate()?;
                for (offset, value) in [
                    (16, add.interval_us),
                    (20, u32::from(add.mantissa)),
                    (24, add.duration_us),
                    (28, add.offset_us),
                    (32, add.flags),
                    (36, add.persistence),
                    (40, u32::from(add.recommendation)),
                ] {
                    word(&mut body, offset, value);
                }
                for (i, value) in add.tolerance.into_iter().enumerate() {
                    word(&mut body, 44 + 4 * i, value);
                }
                body[60..68].copy_from_slice(&add.tsf.to_le_bytes());
                for (i, value) in add.tail.into_iter().enumerate() {
                    word(&mut body, 68 + 4 * i, value);
                }
            }
            Self::Delete {
                persistence,
                broadcast,
            } => {
                if persistence > 255 || (!broadcast && persistence != 0) {
                    return Err(Error::Parameter);
                }
                word(&mut body, 16, persistence);
                word(&mut body, 20, u32::from(broadcast));
            }
            Self::Pause => {}
            Self::Resume { offset_us, size } => {
                word(&mut body, 16, offset_us);
                word(&mut body, 20, size as u32);
            }
            Self::Invite(extra) | Self::Remove(extra) => {
                word(&mut body, 16, extra[0]);
                word(&mut body, 20, extra[1]);
            }
            Self::Nudge {
                suspend_ms,
                size,
                extension,
            } => {
                word(&mut body, 16, suspend_ms);
                word(&mut body, 20, size as u32);
                word(&mut body, 24, extension);
            }
        }
        encode(id, tag, &body[..len], dst)
    }
}

/// Radio enable policy in the original stock host configuration domain.
///
/// The bounds below are those of the Acer 067 host configuration metadata,
/// not a claim about all firmware-supported values. No default is assumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RadioPolicy {
    /// Station configuration timer in milliseconds.
    pub sta_config_timer_ms: u32,
    /// Multiple-BSS support.
    pub mbss_support: bool,
    /// Default slot size.
    pub default_slot_size: u32,
    /// Congestion threshold for setup (percent).
    pub congestion_setup: u32,
    /// Congestion threshold for teardown (percent).
    pub congestion_teardown: u32,
    /// Critical congestion threshold (percent).
    pub congestion_critical: u32,
    /// Interference threshold for teardown (percent).
    pub interference_teardown: u32,
    /// Interference threshold for setup (percent).
    pub interference_setup: u32,
    /// Minimum station count for setup.
    pub min_stations_setup: u32,
    /// Minimum station count for teardown.
    pub min_stations_teardown: u32,
    /// Number of broadcast/multicast slots.
    pub broadcast_multicast_slots: u32,
    /// Minimum number of TWT slots.
    pub min_twt_slots: u32,
    /// Maximum number of TWT stations.
    pub max_twt_stations: u32,
    /// Mode check interval.
    pub mode_check_interval: u32,
    /// Add station slot interval.
    pub add_station_slot_interval: u32,
    /// Remove station slot interval.
    pub remove_station_slot_interval: u32,
}

impl RadioPolicy {
    fn words(self) -> Result<[u32; 16], Error> {
        if [
            self.congestion_setup,
            self.congestion_teardown,
            self.congestion_critical,
            self.interference_teardown,
            self.interference_setup,
            self.broadcast_multicast_slots,
        ]
        .into_iter()
        .any(|value| value > 100)
            || self.min_stations_setup > 4096
            || self.min_stations_teardown > 4096
            || self.min_twt_slots > 1000
            || self.max_twt_stations > 1000
        {
            return Err(Error::Parameter);
        }
        Ok([
            self.sta_config_timer_ms,
            u32::from(self.mbss_support),
            self.default_slot_size,
            self.congestion_setup,
            self.congestion_teardown,
            self.congestion_critical,
            self.interference_teardown,
            self.interference_setup,
            self.min_stations_setup,
            self.min_stations_teardown,
            self.broadcast_multicast_slots,
            self.min_twt_slots,
            self.max_twt_stations,
            self.mode_check_interval,
            self.add_station_slot_interval,
            self.remove_station_slot_interval,
        ])
    }
}

/// Radio-wide command ABI emitted by the deployed Wave7 stock backports.
///
/// The exact stock ath12k.ko allocates 72 bytes including the enable TLV
/// header (68-byte body), and 8 bytes including the disable TLV header
/// (4-byte body). The older Acer vendor extension flags are not sent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RadioCommand {
    /// Enable with the original named sixteen policy words.
    Enable(RadioPolicy),
    /// Disable the acknowledged PDEV.
    Disable,
}

impl RadioCommand {
    /// Exact operation used to correlate the unsequenced result.
    #[must_use = "correlate the exact radio transition"]
    pub const fn enables(self) -> bool {
        matches!(self, Self::Enable(_))
    }

    /// Encode the deployed Wave7 fixed record.
    ///
    /// # Errors
    /// Invalid policy or insufficient output.
    pub fn encode(self, pdev: u32, dst: &mut [u8]) -> Result<usize, Error> {
        match self {
            Self::Enable(policy) => {
                let mut body = [0; 68];
                word(&mut body, 0, pdev);
                for (i, value) in policy.words()?.into_iter().enumerate() {
                    word(&mut body, 4 + 4 * i, value);
                }
                encode(0x3e001, 0x2d5, &body, dst)
            }
            Self::Disable => encode(0x3e002, 0x2d6, &pdev.to_le_bytes(), dst),
        }
    }
}

/// Extended radio commands from the original Acer 067 vendor host.
/// The deployed Wave7 backports use a different fixed extent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcerRadioCommand {
    /// Enable with the original sixteen policy words and qualified flags.
    Enable {
        /// Congestion, slot, threshold, station-count and timer policy.
        policy: RadioPolicy,
        /// Original radio feature flags.
        flags: u32,
    },
    /// Disable with the original flags and reason.
    Disable {
        /// Original radio feature flags.
        flags: u32,
        /// Original firmware reason code.
        reason: u32,
    },
}

impl AcerRadioCommand {
    /// Encode a radio-wide command for an already qualified PDEV.
    /// # Errors
    /// Policy is outside the stock configuration domain or destination is too short.
    pub fn encode(self, pdev: u32, dst: &mut [u8]) -> Result<usize, Error> {
        let mut body = [0; 72];
        word(&mut body, 0, pdev);
        match self {
            Self::Enable { policy, flags } => {
                for (i, value) in policy.words()?.into_iter().enumerate() {
                    word(&mut body, 4 + 4 * i, value);
                }
                word(&mut body, 68, flags);
                encode(0x3e001, 0x2d5, &body, dst)
            }
            Self::Disable { flags, reason } => {
                word(&mut body, 4, flags);
                word(&mut body, 8, reason);
                encode(0x3e002, 0x2d6, &body[..12], dst)
            }
        }
    }
}

fn fixed(
    message: Message<'_>,
    tag: u16,
    len: usize,
) -> Result<(&[u8], crate::wmi::Iter<'_>), Error> {
    let mut records = message.tlvs.iter();
    let record = records.next().ok_or(Error::Wire)?;
    if record.tag != Tag(tag) || record.value.len() != len {
        return Err(Error::Wire);
    }
    Ok((record.value, records))
}

fn dialog(body: &[u8]) -> Result<Dialog, Error> {
    let d = Dialog {
        vdev: read(body, 0),
        peer: body[4..10].try_into().map_err(|_| Error::Wire)?,
        id: u8::try_from(read(body, 12)).map_err(|_| Error::Wire)?,
    };
    d.validate().map_err(|_| Error::Wire)?;
    Ok(d)
}

/// One returned add-dialog parameter set. Flags are original firmware bits;
/// notably the protection bit must not be interpreted by guessing polarity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    /// Original response flags.
    pub flags: u32,
    /// Actual wake duration in microseconds.
    pub duration_us: u32,
    /// Actual wake interval in microseconds.
    pub interval_us: u32,
    /// Relative service-period offset.
    pub offset_us: u32,
    /// Full reported TSF.
    pub tsf: u64,
}

fn parameters(tlv: Tlv<'_>) -> Parameters {
    let b = tlv.value;
    Parameters {
        flags: read(b, 0),
        duration_us: read(b, 4),
        interval_us: read(b, 8),
        offset_us: read(b, 12),
        tsf: wide(b, 16),
    }
}

/// Definitive-event record, not a command ACK. The original status is not
/// interpreted as rollback evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event<'a> {
    /// Original event operation.
    pub operation: Operation,
    /// Original firmware selector.
    pub dialog: Dialog,
    /// Raw peer address padding.
    pub peer_padding: [u8; 2],
    /// Raw firmware status.
    pub status: u32,
    /// Returned full TSF for a nudge completion.
    pub tsf: Option<u64>,
    additional: Option<Tlvs<'a>>,
}

impl<'a> Event<'a> {
    /// Decode a complete event including every nested parameter record.
    /// # Errors
    /// Unexpected ID, tag, length, selector or nested array.
    pub fn parse(message: Message<'a>) -> Result<Self, Error> {
        let (operation, tag, len) = Operation::event(message.header.id.get()).ok_or(Error::Wire)?;
        let (body, mut rest) = fixed(message, tag, len)?;
        let additional = if let Some(record) = rest.next() {
            if operation != Operation::Add
                || record.tag != Tag::ARRAY_STRUCT
                || rest.next().is_some()
            {
                return Err(Error::Wire);
            }
            let nested = record.nested().map_err(|_| Error::Wire)?;
            if nested
                .iter()
                .any(|r| r.tag != Tag(0x39c) || r.value.len() != 24)
            {
                return Err(Error::Wire);
            }
            Some(nested)
        } else {
            None
        };
        Ok(Self {
            operation,
            dialog: dialog(body)?,
            peer_padding: [body[10], body[11]],
            status: read(body, 16),
            tsf: (operation == Operation::Nudge).then(|| wide(body, 20)),
            additional,
        })
    }

    /// Iterate all original returned parameter sets; a fixed-only event
    /// does not synthesize a proposed or accepted schedule.
    pub fn parameters(self) -> impl Iterator<Item = Parameters> + 'a {
        self.additional
            .into_iter()
            .flat_map(Tlvs::iter)
            .map(parameters)
    }
}

/// Command acknowledgment, distinct from actual agreement completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ack {
    /// Original selector.
    pub dialog: Dialog,
    /// Raw command ID.
    pub command: u32,
    /// Original status.
    pub status: u32,
}

impl Ack {
    /// Decode a command ACK without applying any agreement state.
    /// # Errors
    /// Incorrect event ID, fixed layout or extra records.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        if message.header.id.get() != 0x3e00c {
            return Err(Error::Wire);
        }
        let (body, mut rest) = fixed(message, 0x3ec, 24)?;
        if rest.next().is_some() {
            return Err(Error::Wire);
        }
        Ok(Self {
            dialog: dialog(body)?,
            command: read(body, 16),
            status: read(body, 20),
        })
    }
}

/// Radio enable/disable completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RadioEvent {
    /// True for enable completion, false for disable completion.
    pub enable: bool,
    /// Original PDEV.
    pub pdev: u32,
    /// Original status.
    pub status: u32,
}

impl RadioEvent {
    /// Parse the original radio result.
    /// # Errors
    /// Wrong event or malformed fixed record.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        let enable = match message.header.id.get() {
            0x3e001 => true,
            0x3e002 => false,
            _ => return Err(Error::Wire),
        };
        let (body, mut rest) = fixed(message, if enable { 0x2db } else { 0x2dc }, 8)?;
        if rest.next().is_some() {
            return Err(Error::Wire);
        }
        Ok(Self {
            enable,
            pdev: read(body, 0),
            status: read(body, 4),
        })
    }
}

/// An original VDEV notification, not agreement completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Notification {
    /// Firmware VDEV.
    pub vdev: u32,
    /// Original notification code.
    pub code: u32,
}

impl Notification {
    /// Parse the notification.
    /// # Errors
    /// Wrong ID or layout.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        if message.header.id.get() != 0x3e00b {
            return Err(Error::Wire);
        }
        let (body, mut rest) = fixed(message, 0x3bd, 8)?;
        if rest.next().is_some() {
            return Err(Error::Wire);
        }
        Ok(Self {
            vdev: read(body, 0),
            code: read(body, 4),
        })
    }
}

/// Whether the original WMI event ID belongs to the recovered TWT interface.
/// The unassigned 0x3e009 event is not assumed to be a known record.
#[must_use = "dispatch only known original TWT records"]
pub const fn is_event(id: crate::wmi::MessageId) -> bool {
    matches!(id.get(), 0x3e001..=0x3e008 | 0x3e00a..=0x3e00c)
}

/// Complete typed record from the original TWT event stream. A command ACK,
/// a radio-wide result, a notification and a dialog result are distinct.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Record<'a> {
    /// Radio-wide enable or disable result.
    Radio(RadioEvent),
    /// Dialog operation result including all returned parameter records.
    Dialog(Event<'a>),
    /// Command acceptance, not agreement completion.
    Ack(Ack),
    /// Unsequenced VDEV notification.
    Notification(Notification),
}

impl<'a> Record<'a> {
    /// Parse the entire event on its acknowledged physical radio.
    /// The caller must obtain the radio from the original WMI ingress,
    /// not from a recyclable VDEV or dialog selector.
    /// # Errors
    /// Malformed or unknown events and a radio-wide result with another PDEV.
    pub fn parse(radio: Radio, payload: &'a [u8]) -> Result<Self, Error> {
        let message = Message::parse(payload).map_err(|_| Error::Wire)?;
        match message.header.id.get() {
            0x3e001 | 0x3e002 => {
                let event = RadioEvent::parse(message)?;
                if event.pdev != radio.firmware_pdev {
                    return Err(Error::Stale);
                }
                Ok(Self::Radio(event))
            }
            0x3e003..=0x3e008 | 0x3e00a => Event::parse(message).map(Self::Dialog),
            0x3e00b => Notification::parse(message).map(Self::Notification),
            0x3e00c => Ack::parse(message).map(Self::Ack),
            _ => Err(Error::Wire),
        }
    }
}

/// Independently qualified interpretation of bit 11 in each direction.
///
/// Public header comments do not explain the examined firmware's rejection
/// of set bit 11. Do not derive protection from that comment alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Protection {
    /// True if set bit 11 means protected in the command.
    pub command_set: bool,
    /// True if set bit 11 means protected in the returned parameters.
    pub event_set: bool,
}

impl Protection {
    const fn matches(flags: u32, set: bool, protected: bool) -> bool {
        ((flags & 0x800 != 0) == set) == protected
    }
}

/// Exact association and qualified shared scope for a firmware dialog.
///
/// The adapter must supply the original scope mapping (including radio and
/// boot incarnations), and fence delayed events before reusing a handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    route: Resolved,
    peer_revision: u64,
    scope: Scope,
    role: Role,
    protection: Protection,
}

impl Binding {
    /// Bind the owner-supplied scope and qualified role/protection to the
    /// association that exists now. Retain this binding with that scope;
    /// do not refresh it in place after an association transition.
    /// # Errors
    /// The original association is absent, transitional or stale.
    pub fn new(
        registry: &Registry<'_>,
        route: Resolved,
        scope: Scope,
        role: Role,
        protection: Protection,
    ) -> Result<Self, Error> {
        Ok(Self {
            route,
            peer_revision: live_revision(route, registry)?,
            scope,
            role,
            protection,
        })
    }

    /// The original resolved peer and physical route.
    #[must_use = "retain the original association route"]
    pub const fn route(self) -> Resolved {
        self.route
    }

    /// Original qualified peer role.
    #[must_use = "qualify the actual peer role"]
    pub const fn role(self) -> Role {
        self.role
    }

    fn validate(self, registry: &Registry<'_>) -> Result<(), Error> {
        if live_revision(self.route, registry)? != self.peer_revision {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

/// An original authority operation prepared for the firmware transport.
/// Does not imply submission, ACK, installation, or service availability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prepared {
    binding: Binding,
    ticket: Ticket,
    dialog: Dialog,
    command: Command,
    broadcast: bool,
}

fn live_revision(route: Resolved, registry: &Registry<'_>) -> Result<u64, Error> {
    let current = registry.live_link(route.link).map_err(|_| Error::Stale)?;
    if current != route
        || !registry
            .associated(current.link)
            .map_err(|_| Error::Stale)?
    {
        return Err(Error::Stale);
    }
    registry.tx_revision(current.link).map_err(|_| Error::Stale)
}

impl Prepared {
    /// Prepare a command for an explicitly allocated firmware handle.
    /// The caller retains the original dialog namespace independently of
    /// the shared authority's recyclable storage index.
    /// # Errors
    /// Stale identity, invalid action, missing capability or bad parameters.
    pub fn new<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        authority: &Authority<S>,
        registry: &Registry<'_>,
        services: &Services,
        binding: Binding,
        ticket: Ticket,
        wire_id: u8,
        command: Command,
    ) -> Result<Self, Error> {
        binding.validate(registry)?;
        let view = authority.view(ticket.id()).ok_or(Error::Stale)?;
        let pending = view.pending.ok_or(Error::Action)?;
        if view.key.scope() != binding.scope
            || pending.ticket != ticket
            || pending.uncertain
            || ((view.closing || view.clock_lost) && pending.action != Action::Terminate)
        {
            return Err(Error::Stale);
        }
        let broadcast = matches!(view.key.flow(), Flow::Broadcast(_));
        if !binding.role.advertised(services, broadcast) || view.agreement.owner != Owner::Firmware
        {
            return Err(Error::Unsupported);
        }
        match (pending.action, command) {
            (Action::Setup(a), Command::Add(add)) => {
                add.validate()?;
                if a.schedule.recurrence() != Recurrence::Implicit
                    || add.tsf != a.schedule.start().ticks
                    || add.tsf == 0
                    || u64::from(add.interval_us) != a.schedule.interval_us().get()
                    || u64::from(add.duration_us) != a.schedule.duration_us().get()
                    || (add.flags & 0x100 != 0) != broadcast
                    || (add.flags & 0x200 != 0) != a.triggered
                    || (add.flags & 0x400 != 0)
                        != (a.announcement == twt::Announcement::Unannounced)
                    || !Protection::matches(add.flags, binding.protection.command_set, a.protected)
                    || add.flags & 0x800 != 0
                {
                    return Err(Error::Parameter);
                }
            }
            (Action::Pause, Command::Pause)
            | (Action::Resume(_), Command::Resume { .. })
            | (Action::Nudge(_), Command::Nudge { .. }) => {}
            (Action::Terminate, Command::Delete { broadcast: b, .. }) if b == broadcast => {}
            _ => return Err(Error::Action),
        }
        let dialog = Dialog {
            vdev: binding.route.spec.vif.vdev,
            peer: binding.route.spec.address,
            id: wire_id,
        };
        dialog.validate()?;
        Ok(Self {
            binding,
            ticket,
            dialog,
            command,
            broadcast,
        })
    }

    /// Encode the prepared operation.
    /// # Errors
    /// Invalid wire fields or short output.
    pub fn encode(self, dst: &mut [u8]) -> Result<usize, Error> {
        self.command.encode(self.dialog, dst)
    }

    /// Recheck the exact pending action and live route immediately before
    /// publishing under the existing owner serialization.
    /// # Errors
    /// An expired or replaced action, peer or agreement.
    pub fn validate<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &Authority<S>,
        registry: &Registry<'_>,
    ) -> Result<(), Error> {
        self.binding.validate(registry)?;
        let view = authority.view(self.ticket.id()).ok_or(Error::Stale)?;
        let pending = view.pending.ok_or(Error::Stale)?;
        if pending.ticket != self.ticket
            || pending.uncertain
            || view.key.scope() != self.binding.scope
            || ((view.closing || view.clock_lost) && pending.action != Action::Terminate)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Return the original firmware selector for the transport owner.
    #[must_use = "retain the original selector and ticket"]
    pub const fn dialog(self) -> Dialog {
        self.dialog
    }

    /// Complete only using the original routed event and separately qualified
    /// actual negotiation/clock evidence. A failed event stays uncertain
    /// unless independent evidence proves it made no change.
    /// The caller must fence stale events and establish that the event belongs
    /// to this exact operation, not merely match its recyclable wire ID.
    /// # Errors
    /// Stale route, wrong event or disagreement with actual result evidence.
    pub fn complete<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &mut Authority<S>,
        registry: &Registry<'_>,
        boot: BootIdentity,
        event: Event<'_>,
        outcome: Completion,
    ) -> Result<(), Error> {
        self.complete_fields(
            authority,
            registry,
            boot,
            event,
            event.parameters(),
            outcome,
        )
    }

    fn complete_fields<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &mut Authority<S>,
        registry: &Registry<'_>,
        boot: BootIdentity,
        event: Event<'_>,
        parameters: impl Iterator<Item = Parameters>,
        outcome: Completion,
    ) -> Result<(), Error> {
        self.binding.validate(registry)?;
        if boot != self.binding.route.boot
            || event.dialog != self.dialog
            || event.operation != self.command.operation()
        {
            return Err(Error::Stale);
        }
        let Completion::Applied(actual) = outcome else {
            return authority
                .complete(self.ticket, outcome)
                .map_err(Error::Authority);
        };
        if event.status != 0 {
            return Err(Error::Action);
        }
        match (event.operation, actual) {
            (Operation::Add, Applied::Setup { flow, agreement }) => {
                let mut records = parameters.peekable();
                let matches = |p: Parameters| {
                    p.flags & 0xff == 4
                        && (p.flags & 0x100 != 0) == matches!(flow, Flow::Broadcast(_))
                        && (p.flags & 0x200 != 0) == agreement.triggered
                        && (p.flags & 0x400 != 0)
                            == (agreement.announcement == twt::Announcement::Unannounced)
                        && u64::from(p.duration_us) == agreement.schedule.duration_us().get()
                        && u64::from(p.interval_us) == agreement.schedule.interval_us().get()
                        && p.tsf == agreement.schedule.start().ticks
                        && Protection::matches(
                            p.flags,
                            self.binding.protection.event_set,
                            agreement.protected,
                        )
                };
                if records.peek().is_some() && (!records.any(&matches) || records.any(matches)) {
                    return Err(Error::Uncertain);
                }
            }
            (Operation::Pause, Applied::Paused)
            | (Operation::Delete, Applied::Terminated)
            | (Operation::Resume, Applied::Resumed(_)) => {}
            (Operation::Nudge, Applied::Nudged(stamp)) if event.tsf == Some(stamp.ticks) => {}
            _ => return Err(Error::Action),
        }
        authority
            .complete(self.ticket, Completion::Applied(actual))
            .map_err(Error::Authority)
    }
}
