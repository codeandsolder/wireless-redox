// SPDX-License-Identifier: GPL-2.0-only
//! Transactional WMI virtual-device ownership.
//!
//! The device owner assigns unique firmware VDEV IDs across its radios and
//! serializes this lane with publication and event dispatch. Create/up/down
//! are ordered fire-and-forget commands, not firmware acknowledgements.
//! Start/restart/stop/delete must receive their matching terminal event.
//! A published timeout or failed start requires boot recovery; cancellation
//! is valid only before publication. No numeric VDEV ID is reusable until
//! ordered WMI ingress, DMA and dependent packet/peer owners are drained.

use crate::{
    transport::{BootIdentity, Radio, VifTarget},
    wmi_beacon,
    wmi_vdev::{
        self, Create, DataFormat, Event, Parameter, SetParam, Simple, Start, StartKind,
        StartProfile, Started, Up,
    },
};
use core::num::NonZeroU64;

/// Committed firmware virtual device lifecycle phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Host identity reserved without a published creation.
    Vacant,
    /// Firmware virtual device created, but not started.
    Created,
    /// Firmware virtual device started, but not up.
    Started,
    /// Firmware virtual device started and up.
    Up,
    /// Firmware virtual device stopped while its up state remains set.
    StoppedUp,
    /// Firmware deletion acknowledged.
    Deleted,
    /// Firmware reported failure or an outstanding command timed out.
    Faulted,
}

/// Virtual device ownership, command, or response failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Command or event targets another interface incarnation.
    WrongTarget,
    /// No free virtual device slot exists.
    Full,
    /// Requested virtual device capacity is incompatible with the inventory.
    InvalidCapacity,
    /// Command is incompatible with the committed lifecycle phase.
    WrongPhase,
    /// A transition is already outstanding.
    Busy,
    /// Monotonic interface or operation sequence space is exhausted.
    Exhausted,
    /// Ticket does not identify the outstanding transition.
    WrongTicket,
    /// The required command has not yet been published.
    NotPublished,
    /// Command publication has already been committed.
    AlreadyPublished,
    /// Firmware event does not match the expected response.
    WrongEvent,
    /// An AP must install its exact beacon before becoming operational.
    BeaconRequired,
    /// Beacon template encoding or binding failed.
    Beacon(wmi_beacon::Error),
    /// Firmware command encoding or event decoding failed.
    Wire(wmi_vdev::Error),
}

impl From<wmi_vdev::Error> for Error {
    fn from(error: wmi_vdev::Error) -> Self {
        Self::Wire(error)
    }
}

impl From<wmi_beacon::Error> for Error {
    fn from(error: wmi_beacon::Error) -> Self {
        Self::Beacon(error)
    }
}

/// Typed command for one virtual interface incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command<'a> {
    /// Create the reserved firmware virtual device.
    Create(Create),
    /// Start or restart the virtual device on a channel.
    Start(Start<'a>),
    /// Install or replace the firmware beacon template.
    Beacon(wmi_beacon::Template<'a>),
    /// Bring a started virtual device up.
    Up(Up),
    /// Set a typed parameter without changing the VDEV phase.
    SetParam(SetParam),
    /// Bring the virtual device down without deleting it.
    Down(VifTarget),
    /// Stop the virtual device.
    Stop(VifTarget),
    /// Delete the created virtual device.
    Delete(VifTarget),
}

/// Exact typed command discriminator retained in the original ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Create a firmware virtual device.
    Create,
    /// Start or restart the virtual device.
    Start,
    /// Install a beacon template.
    Beacon,
    /// Bring the device up.
    Up,
    /// Program a VDEV parameter.
    SetParam,
    /// Program the HE AP block-ack mode after `VDEV_UP`.
    HeBlockAck,
    /// Bring the device down.
    Down,
    /// Stop the device.
    Stop,
    /// Delete the device.
    Delete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Expected {
    None,
    Start { restart: bool },
    Stop,
    Delete,
}

impl Command<'_> {
    /// Operation corresponding to this exact typed command.
    #[must_use = "match the firmware ticket to the original typed command"]
    pub const fn operation(self) -> Operation {
        match self {
            Self::Create(_) => Operation::Create,
            Self::Start(_) => Operation::Start,
            Self::Beacon(_) => Operation::Beacon,
            Self::Up(_) => Operation::Up,
            Self::SetParam(SetParam {
                parameter: Parameter::HeBlockAck,
                ..
            }) => Operation::HeBlockAck,
            Self::SetParam(_) => Operation::SetParam,
            Self::Down(_) => Operation::Down,
            Self::Stop(_) => Operation::Stop,
            Self::Delete(_) => Operation::Delete,
        }
    }

    /// Exact VIF incarnation affected by this command.
    #[must_use = "serialize dependent packet owners on this VIF"]
    pub const fn target(self) -> VifTarget {
        match self {
            Self::Create(command) => command.target,
            Self::Start(command) => command.target,
            Self::Up(command) => command.target,
            Self::Beacon(command) => command.target,
            Self::SetParam(command) => command.target,
            Self::Down(target) | Self::Stop(target) | Self::Delete(target) => target,
        }
    }

    const fn transition(self, phase: Phase) -> Result<(Phase, Expected), Error> {
        match (self, phase) {
            (Self::Create(_), Phase::Vacant) => Ok((Phase::Created, Expected::None)),
            (
                Self::Start(Start {
                    kind: StartKind::Initial { .. },
                    ..
                }),
                Phase::Created,
            ) => Ok((Phase::Started, Expected::Start { restart: false })),
            (
                Self::Start(Start {
                    kind: StartKind::Restart,
                    ..
                }),
                Phase::Up,
            ) => Ok((phase, Expected::Start { restart: true })),
            (Self::SetParam(_), Phase::Created | Phase::Started | Phase::Up) => {
                Ok((phase, Expected::None))
            }
            (Self::Beacon(_), Phase::Started | Phase::Up) => Ok((phase, Expected::None)),
            (Self::Up(_), Phase::Started | Phase::Up) => Ok((Phase::Up, Expected::None)),
            (Self::Down(_), Phase::Up | Phase::Started) => Ok((Phase::Started, Expected::None)),
            (Self::Down(_), Phase::StoppedUp | Phase::Created) => {
                Ok((Phase::Created, Expected::None))
            }
            (Self::Stop(_), Phase::Started) => Ok((Phase::Created, Expected::Stop)),
            (Self::Stop(_), Phase::Up) => Ok((Phase::StoppedUp, Expected::Stop)),
            (Self::Delete(_), Phase::Created) => Ok((Phase::Deleted, Expected::Delete)),
            _ => Err(Error::WrongPhase),
        }
    }

    fn write(self, dst: &mut [u8]) -> Result<usize, Error> {
        fn copy(dst: &mut [u8], data: &[u8]) -> Result<usize, Error> {
            dst.get_mut(..data.len())
                .ok_or(wmi_vdev::Error::ShortOutput)?
                .copy_from_slice(data);
            Ok(data.len())
        }
        match self {
            Self::Create(command) => Ok(command.write(dst)?),
            Self::Start(command) => Ok(command.write(dst)?),
            Self::Up(command) => copy(dst, &command.encode()?),
            Self::Beacon(command) => Ok(command.write(dst)?),
            Self::SetParam(command) => copy(dst, &command.encode()),
            Self::Down(target) => copy(dst, &Simple::Down.encode(target)),
            Self::Stop(target) => copy(dst, &Simple::Stop.encode(target)),
            Self::Delete(target) => copy(dst, &Simple::Delete.encode(target)),
        }
    }
}

/// Exact operation identity for one virtual interface incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    target: VifTarget,
    serial: NonZeroU64,
    operation: Operation,
}

impl Ticket {
    /// Exact command that owns this ticket.
    #[must_use = "correlate publication with the correct operation"]
    pub const fn operation(self) -> Operation {
        self.operation
    }

    /// Interface incarnation associated with the operation.
    #[must_use = "route completion and cancellation to the original VIF incarnation"]
    pub const fn target(self) -> VifTarget {
        self.target
    }
}

/// Encoded command extent and its pending lifecycle ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prepared {
    /// Ticket to transfer to the publication owner.
    pub ticket: Ticket,
    /// Number of encoded command bytes.
    pub bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pending {
    operation: Operation,
    next: Phase,
    kind: Option<wmi_vdev::Kind>,
    multi_link_start: Option<bool>,
    parameter: Option<Parameter>,
    start: Option<StartProfile>,
    address: Option<[u8; 6]>,
    mld: Option<[u8; 6]>,
    bssid: Option<[u8; 6]>,
    timing: Option<(u32, u32)>,
    beacon: Option<bool>,
    expected: Expected,
    published: bool,
}

/// Terminal firmware response for a published transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    /// Firmware accepted a start or restart.
    Started(Started),
    /// Firmware rejected a start or restart.
    StartFailed(Started),
    /// Firmware acknowledged stopping the device.
    Stopped,
    /// Firmware acknowledged deleting the device.
    Deleted,
}

/// Last successfully published common VDEV parameter values.
/// Unknown values are not inferred from firmware defaults.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Parameters {
    tx: Option<DataFormat>,
    rx: Option<DataFormat>,
    nss: Option<core::num::NonZeroU8>,
    rts: Option<u32>,
    he_block_ack: bool,
}

impl Parameters {
    const fn new() -> Self {
        Self {
            tx: None,
            rx: None,
            nss: None,
            rts: None,
            he_block_ack: false,
        }
    }

    /// Whether this exact value has been published for this VDEV.
    #[must_use = "use the committed parameter values, not pending intent"]
    pub fn contains(self, parameter: Parameter) -> bool {
        match parameter {
            Parameter::TxEncap(value) => self.tx == Some(value),
            Parameter::RxDecap(value) => self.rx == Some(value),
            Parameter::SpatialStreams(value) => self.nss == Some(value),
            Parameter::RtsThreshold(value) => self.rts == Some(value),
            Parameter::HeBlockAck => self.he_block_ack,
        }
    }

    const fn publish(&mut self, parameter: Parameter) {
        match parameter {
            Parameter::TxEncap(value) => self.tx = Some(value),
            Parameter::RxDecap(value) => self.rx = Some(value),
            Parameter::SpatialStreams(value) => self.nss = Some(value),
            Parameter::RtsThreshold(value) => self.rts = Some(value),
            Parameter::HeBlockAck => self.he_block_ack = true,
        }
    }
}

/// Exact committed AP/STA data VDEV configuration. This is not a live RF
/// grant or a hardware key proof; revalidate before physical publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxConfig {
    target: VifTarget,
    kind: wmi_vdev::Kind,
    format: DataFormat,
    address: [u8; 6],
    mld: Option<[u8; 6]>,
    bssid: [u8; 6],
    revision: u64,
    radar_revision: u32,
}
impl TxConfig {
    // Stamp the transport's original ingress observation sequence. The
    // route equality check at TCL publication rejects a staged descriptor
    // even if the upper owner has since completed the radar handoff.
    pub(crate) const fn with_radar_revision(mut self, revision: u32) -> Self {
        self.radar_revision = revision;
        self
    }

    /// Original VDEV incarnation.
    #[must_use = "retain the original VDEV"]
    pub const fn target(self) -> VifTarget {
        self.target
    }

    /// Original published VDEV role.
    #[must_use = "select the original role's TCL bank"]
    pub const fn kind(self) -> wmi_vdev::Kind {
        self.kind
    }

    /// Local address from the original committed VDEV creation.
    #[must_use = "distinguish the AP self peer from a remote peer"]
    pub const fn address(self) -> [u8; 6] {
        self.address
    }

    /// Committed local MLD address, not the radio's link address.
    #[must_use = "join the original shared and firmware MLD"]
    pub const fn mld(self) -> Option<[u8; 6]> {
        self.mld
    }

    pub(crate) const fn revision(self) -> u64 {
        self.revision
    }

    /// Original BSSID from the committed UP operation.
    #[must_use = "verify the exact associated station BSS peer"]
    pub const fn bssid(self) -> [u8; 6] {
        self.bssid
    }

    /// Original published TX encapsulation.
    #[must_use = "select the actual programmed encapsulation"]
    pub const fn format(self) -> DataFormat {
        self.format
    }
}

/// One VIF incarnation. Construct a new lane only for a newly allocated
/// incarnation, not to reset a faulted or in-flight firmware VDEV.
#[derive(Debug)]
pub struct Lane {
    target: VifTarget,
    phase: Phase,
    kind: Option<wmi_vdev::Kind>,
    multi_link_started: bool,
    serial: u64,
    tx_revision: u64,
    parameters: Parameters,
    started: Option<StartProfile>,
    address: [u8; 6],
    mld: Option<[u8; 6]>,
    bssid: Option<[u8; 6]>,
    timing: Option<(u32, u32)>,
    beacon: bool,
    pending: Option<Pending>,
}

impl Lane {
    /// Construct a vacant lane for a newly reserved incarnation.
    #[must_use = "retain the owner through firmware deletion and ingress drain"]
    pub const fn new(target: VifTarget) -> Self {
        Self {
            target,
            phase: Phase::Vacant,
            kind: None,
            multi_link_started: false,
            serial: 0,
            tx_revision: 0,
            parameters: Parameters::new(),
            started: None,
            address: [0; 6],
            mld: None,
            bssid: None,
            timing: None,
            beacon: false,
            pending: None,
        }
    }

    /// Original interface incarnation owned by this lane.
    #[must_use = "route commands and dependent owners to this incarnation"]
    pub const fn target(&self) -> VifTarget {
        self.target
    }

    /// Current committed firmware phase.
    #[must_use = "inspect the committed phase"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Published common parameter values for this VDEV.
    #[must_use = "distinguish published parameters from reserved commands"]
    pub const fn parameters(&self) -> Parameters {
        self.parameters
    }

    /// Coherent committed configuration and exact pending response.
    #[must_use = "observe the original lane under transport serialization"]
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            target: self.target,
            state: State {
                phase: self.phase,
                busy: self.busy(),
            },
            kind: self.kind,
            address: self.address,
            mld: self.mld,
            bssid: self.bssid,
            parameters: self.parameters,
            awaiting: self
                .pending
                .filter(|pending| pending.published)
                .and_then(|_| self.pending_ticket()),
        }
    }

    /// Last acknowledged START/RESTART request while the VDEV is started.
    #[must_use = "do not infer the operating profile from an unpublished request"]
    pub const fn started(&self) -> Option<StartProfile> {
        self.started
    }

    /// Whether a command is reserved or awaiting its response.
    #[must_use = "do not admit dependent operations while a transition is pending"]
    pub const fn busy(&self) -> bool {
        self.pending.is_some()
    }

    /// Data bank selection is available only for an acknowledged, live
    /// AP/STA with explicitly published TX encapsulation.
    ///
    /// # Errors
    /// VDEV down, transitional, or unconfigured for data.
    pub fn tx_config(&self) -> Result<TxConfig, Error> {
        if self.busy() || self.phase != Phase::Up {
            return Err(Error::WrongPhase);
        }
        let kind = self
            .kind
            .filter(|kind| matches!(kind, wmi_vdev::Kind::Ap | wmi_vdev::Kind::Station))
            .ok_or(Error::WrongPhase)?;
        Ok(TxConfig {
            target: self.target,
            kind,
            format: self.parameters.tx.ok_or(Error::WrongPhase)?,
            address: self.address,
            mld: self.mld,
            bssid: self.bssid.ok_or(Error::WrongPhase)?,
            revision: self.tx_revision,
            radar_revision: 0,
        })
    }

    fn check_he_block_ack(&self, command: Command<'_>) -> Result<(), Error> {
        if command.operation() != Operation::HeBlockAck {
            return Ok(());
        }
        if self.phase == Phase::Up
            && self.kind == Some(wmi_vdev::Kind::Ap)
            && self.mld.is_none()
            && !self.multi_link_started
            && !self.parameters.he_block_ack
            && self
                .started
                .is_some_and(|profile| profile.channel.supports_native_he_block_ack())
        {
            Ok(())
        } else {
            Err(Error::WrongPhase)
        }
    }

    /// Encode a command and reserve its exact lifecycle transition.
    /// # Errors
    /// Wrong target/phase, pending command, exhausted serial or invalid wire data.
    pub fn prepare(&mut self, command: Command<'_>, dst: &mut [u8]) -> Result<Prepared, Error> {
        if command.target() != self.target {
            return Err(Error::WrongTarget);
        }
        if self.busy() {
            return Err(Error::Busy);
        }
        if let Command::Create(create) = command
            && self.kind.is_some_and(|kind| kind != create.kind)
        {
            return Err(Error::WrongPhase);
        }
        match command {
            Command::Beacon(template) => {
                if self.kind != Some(wmi_vdev::Kind::Ap)
                    || self.address != template.bssid()
                    || self.timing
                        != Some((
                            u32::from(template.interval()),
                            u32::from(template.period().get()),
                        ))
                {
                    return Err(Error::Beacon(wmi_beacon::Error::Template));
                }
            }
            Command::Up(up)
                if self.kind == Some(wmi_vdev::Kind::Ap)
                    && (!self.beacon
                        || up.bssid != self.address
                        || up.non_transmitting.is_some()
                        || up.aid != 0) =>
            {
                return Err(Error::BeaconRequired);
            }
            _ => {}
        }
        self.check_he_block_ack(command)?;
        let (next, expected) = command.transition(self.phase)?;
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let bytes = command.write(dst)?;
        self.serial = serial.get();
        let ticket = Ticket {
            target: self.target,
            serial,
            operation: command.operation(),
        };
        self.pending = Some(Pending {
            operation: ticket.operation,
            next,
            kind: match command {
                Command::Create(create) => Some(create.kind),
                _ => None,
            },
            multi_link_start: match command {
                Command::Start(Start {
                    kind: StartKind::Initial { multi_link, .. },
                    ..
                }) => Some(multi_link.is_some()),
                _ => None,
            },
            parameter: match command {
                Command::SetParam(command) => Some(command.parameter),
                _ => None,
            },
            start: match command {
                Command::Start(command) => Some(command.profile()),
                _ => None,
            },
            address: match command {
                Command::Create(create) => Some(create.address),
                _ => None,
            },
            mld: match command {
                Command::Create(create) => create.mld,
                _ => None,
            },
            bssid: match command {
                Command::Up(up) => Some(up.bssid),
                _ => None,
            },
            timing: match command {
                Command::Start(start) => Some((start.beacon_interval, start.dtim_period)),
                _ => None,
            },
            beacon: match command {
                Command::Beacon(_) => Some(true),
                Command::Down(_) => Some(false),
                _ => None,
            },
            expected,
            published: false,
        });
        Ok(Prepared { ticket, bytes })
    }

    fn pending_ticket(&self) -> Option<Ticket> {
        let pending = self.pending?;
        NonZeroU64::new(self.serial).map(|serial| Ticket {
            target: self.target,
            serial,
            operation: pending.operation,
        })
    }

    fn pending(&self, ticket: Ticket) -> Result<Pending, Error> {
        if self.pending_ticket() != Some(ticket) {
            return Err(Error::WrongTicket);
        }
        self.pending.ok_or(Error::WrongTicket)
    }

    fn unpublished(&self, ticket: Ticket) -> Result<Pending, Error> {
        let pending = self.pending(ticket)?;
        if pending.published {
            return Err(Error::AlreadyPublished);
        }
        Ok(pending)
    }

    fn advance(&mut self, mut pending: Pending, publish: bool) {
        self.pending = if !publish {
            None
        } else if pending.expected == Expected::None {
            self.phase = pending.next;
            if matches!(
                pending.operation,
                Operation::Create | Operation::Up | Operation::Down
            ) || matches!(pending.parameter, Some(Parameter::TxEncap(_)))
            {
                self.tx_revision = self.serial;
            }
            if let Some(kind) = pending.kind {
                self.kind = Some(kind);
            }
            if let Some(address) = pending.address {
                self.address = address;
                self.mld = pending.mld;
            }
            if let Some(bssid) = pending.bssid {
                self.bssid = Some(bssid);
            } else if pending.operation == Operation::Down {
                self.bssid = None;
                self.parameters.he_block_ack = false;
            }
            if let Some(beacon) = pending.beacon {
                self.beacon = beacon;
            }
            if let Some(parameter) = pending.parameter {
                self.parameters.publish(parameter);
            }
            None
        } else {
            pending.published = true;
            Some(pending)
        };
    }

    // Create the exact successor during preflight for individual retirement.
    fn retired(&self, ticket: Ticket, publish: bool) -> Result<Self, Error> {
        let pending = self.unpublished(ticket)?;
        let mut next = Self {
            target: self.target,
            phase: self.phase,
            kind: self.kind,
            multi_link_started: self.multi_link_started,
            serial: self.serial,
            tx_revision: self.tx_revision,
            parameters: self.parameters,
            started: self.started,
            address: self.address,
            mld: self.mld,
            bssid: self.bssid,
            timing: self.timing,
            beacon: self.beacon,
            pending: self.pending,
        };
        next.advance(pending, publish);
        Ok(next)
    }

    /// Commit only after transport ownership has been installed and before
    /// the device can deliver a response; publication and ingress are serialized.
    /// # Errors
    /// Stale ticket or repeated publication.
    pub fn publish(&mut self, ticket: Ticket) -> Result<(), Error> {
        *self = self.retired(ticket, true)?;
        Ok(())
    }

    /// Cancel only an unpublished reservation (e.g. unavailable HTC credits).
    /// # Errors
    /// Stale ticket or already published operation.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<(), Error> {
        *self = self.retired(ticket, false)?;
        Ok(())
    }

    /// Published operations without terminal evidence poison the incarnation.
    /// # Errors
    /// Stale ticket or command has not yet been published.
    pub fn timeout(&mut self, ticket: Ticket) -> Result<(), Error> {
        if !self.pending(ticket)?.published {
            return Err(Error::NotPublished);
        }
        self.pending = None;
        self.started = None;
        self.multi_link_started = false;
        self.parameters.he_block_ack = false;
        self.bssid = None;
        self.timing = None;
        self.beacon = false;
        self.phase = Phase::Faulted;
        Ok(())
    }

    /// Accept only the expected event for this boot and VDEV. Firmware does
    /// not echo the host incarnation; transport ordering is mandatory.
    /// # Errors
    /// Wrong boot/VDEV, unsolicited, premature or mismatched response.
    pub fn receive(&mut self, boot: BootIdentity, event: Event) -> Result<Completion, Error> {
        if boot != self.target.radio.boot {
            return Err(Error::WrongTarget);
        }
        let pending = self.pending.ok_or(Error::WrongEvent)?;
        if !pending.published {
            return Err(Error::NotPublished);
        }
        let (vdev, completion) = match (pending.expected, event) {
            (Expected::Start { restart }, Event::Started(started))
                if started.restart == restart =>
            {
                (
                    started.vdev,
                    if started.status == 0 {
                        Completion::Started(started)
                    } else {
                        Completion::StartFailed(started)
                    },
                )
            }
            (Expected::Stop, Event::Stopped(vdev)) => (vdev, Completion::Stopped),
            (Expected::Delete, Event::Deleted(vdev)) => (vdev, Completion::Deleted),
            _ => return Err(Error::WrongEvent),
        };
        if vdev != self.target.vdev {
            return Err(Error::WrongTarget);
        }
        self.tx_revision = self.serial;
        self.phase = if matches!(completion, Completion::StartFailed(_)) {
            Phase::Faulted
        } else {
            pending.next
        };
        self.started = match completion {
            Completion::Started(_) => pending.start,
            Completion::Stopped | Completion::Deleted | Completion::StartFailed(_) => None,
        };
        if self.started.is_none() {
            self.parameters.he_block_ack = false;
        }
        self.multi_link_started = match completion {
            Completion::Started(_) => pending.multi_link_start.unwrap_or(self.multi_link_started),
            _ => false,
        };
        self.timing = match completion {
            Completion::Started(_) => pending.timing,
            _ => None,
        };
        if !matches!(completion, Completion::Started(_)) {
            self.bssid = None;
        }
        self.beacon = false;
        self.pending = None;
        Ok(completion)
    }
}

/// Exact completion identity captured before the transition consumes it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    /// Identity of the completed operation.
    pub ticket: Ticket,
    /// Terminal firmware response.
    pub completion: Completion,
}

/// The committed firmware phase and pending transition are independent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct State {
    /// Committed firmware lifecycle phase.
    pub phase: Phase,
    /// Whether a transition is still outstanding.
    pub busy: bool,
}

/// Coherent observation of a single original firmware interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Exact incarnation.
    pub target: VifTarget,
    /// Committed phase and outstanding reservation.
    pub state: State,
    /// Committed or reserved monitor role.
    pub kind: Option<wmi_vdev::Kind>,
    /// Original published local address.
    pub address: [u8; 6],
    /// Original local MLD address from the published CREATE, if any.
    pub mld: Option<[u8; 6]>,
    /// Original BSSID from the last published UP, while retained.
    pub bssid: Option<[u8; 6]>,
    /// Original committed common parameters.
    pub parameters: Parameters,
    /// Published response owner, if any.
    pub awaiting: Option<Ticket>,
}

impl Snapshot {
    /// Only a published, idle CREATE owned by the off-air trial can
    /// address the WAL command. Do not select another interface by role.
    #[must_use = "check the original idle VDEV before attempting diagnostic recovery"]
    pub fn recovery_test_ready(&self, target: VifTarget) -> bool {
        self.target == target
            && self.state.phase == Phase::Created
            && !self.state.busy
            && self.kind == Some(wmi_vdev::Kind::Ap)
            && self.mld.is_none()
    }
}

// Both supported Wave 7 devices have one physical radio per boot, with
// 17 default or 9 reduced-profile VDEVs. IDs are local to the device.
pub(crate) const CAPACITY: usize = 17;

#[derive(Debug)]
pub(crate) struct Registry {
    slots: [Option<Lane>; CAPACITY],
    serial: u64,
}

#[derive(Default)]
pub(crate) struct Publications(u32);

pub(crate) struct Validated {
    index: usize,
    next: Lane,
}

impl Registry {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [const { None }; CAPACITY],
            serial: 0,
        }
    }

    pub(crate) fn allocate(&mut self, radio: Radio, limit: u32) -> Result<VifTarget, Error> {
        let limit = usize::try_from(limit).map_err(|_| Error::InvalidCapacity)?;
        let slots = self.slots.get_mut(..limit).ok_or(Error::InvalidCapacity)?;
        let (index, slot) = slots
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.is_none())
            .ok_or(Error::Full)?;
        let incarnation = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let vdev = u32::try_from(index).map_err(|_| Error::InvalidCapacity)?;
        let target = VifTarget {
            radio,
            vdev,
            incarnation,
        };
        *slot = Some(Lane::new(target));
        self.serial = incarnation.get();
        Ok(target)
    }

    fn monitor_reserved(&self, except: Option<VifTarget>) -> bool {
        self.slots.iter().flatten().any(|lane| {
            Some(lane.target) != except
                && (lane.kind == Some(wmi_vdev::Kind::Monitor)
                    || lane
                        .pending
                        .is_some_and(|pending| pending.kind == Some(wmi_vdev::Kind::Monitor)))
        })
    }

    pub(crate) fn allocate_monitor(
        &mut self,
        radio: Radio,
        limit: u32,
    ) -> Result<VifTarget, Error> {
        if self.monitor_reserved(None) {
            return Err(Error::Busy);
        }
        let target = self.allocate(radio, limit)?;
        self.lane_mut(target)?.kind = Some(wmi_vdev::Kind::Monitor);
        Ok(target)
    }

    fn index(vdev: u32) -> Result<usize, Error> {
        let index = usize::try_from(vdev).map_err(|_| Error::WrongTarget)?;
        if index >= CAPACITY {
            return Err(Error::WrongTarget);
        }
        Ok(index)
    }

    fn lane(&self, target: VifTarget) -> Result<&Lane, Error> {
        self.slots[Self::index(target.vdev)?]
            .as_ref()
            .filter(|lane| lane.target == target)
            .ok_or(Error::WrongTarget)
    }

    fn lane_mut(&mut self, target: VifTarget) -> Result<&mut Lane, Error> {
        self.slots[Self::index(target.vdev)?]
            .as_mut()
            .filter(|lane| lane.target == target)
            .ok_or(Error::WrongTarget)
    }

    pub(crate) fn state(&self, target: VifTarget) -> Result<State, Error> {
        let lane = self.lane(target)?;
        Ok(State {
            phase: lane.phase(),
            busy: lane.busy(),
        })
    }

    pub(crate) fn snapshot(&self, target: VifTarget) -> Result<Snapshot, Error> {
        Ok(self.lane(target)?.snapshot())
    }

    pub(crate) fn tx_config(&self, target: VifTarget) -> Result<TxConfig, Error> {
        self.lane(target)?.tx_config()
    }

    pub(crate) fn awaiting(&self, target: VifTarget) -> Result<Option<Ticket>, Error> {
        let lane = self.lane(target)?;
        Ok(lane
            .pending
            .filter(|pending| pending.published)
            .and_then(|_| lane.pending_ticket()))
    }

    pub(crate) fn started(&self, target: VifTarget) -> Result<Option<StartProfile>, Error> {
        Ok(self.lane(target)?.started())
    }

    pub(crate) fn monitor_state(
        &self,
        target: VifTarget,
    ) -> Result<(State, Option<Ticket>, Parameters, Option<StartProfile>), Error> {
        let lane = self.lane(target)?;
        if lane.kind != Some(wmi_vdev::Kind::Monitor) {
            return Err(Error::WrongPhase);
        }
        let awaiting = self.awaiting(target)?;
        Ok((
            self.state(target)?,
            awaiting,
            lane.parameters(),
            lane.started(),
        ))
    }

    // Validate the entire physical radio cohort against the live firmware
    // registry. A monitor or unsettled transition cannot share SR settings.
    pub(crate) fn spatial_reuse_cohort(
        &self,
        radio: Radio,
        cohort: &[crate::spatial_reuse_control::Binding],
    ) -> bool {
        let mut count = 0;
        for lane in self
            .slots
            .iter()
            .flatten()
            .filter(|lane| lane.target.radio == radio)
        {
            if lane.busy() || matches!(lane.phase(), Phase::Faulted | Phase::StoppedUp) {
                return false;
            }
            if matches!(lane.phase(), Phase::Started | Phase::Up) {
                if lane.kind == Some(wmi_vdev::Kind::Monitor)
                    || !cohort.iter().any(|binding| binding.target == lane.target)
                {
                    return false;
                }
                count += 1;
            }
        }
        count != 0 && count == cohort.len()
    }

    // No pending or started VDEV may cross a country/list replacement.
    pub(crate) fn regulatory_idle(&self) -> bool {
        self.slots.iter().flatten().all(|lane| {
            !lane.busy()
                && matches!(
                    lane.phase(),
                    Phase::Vacant | Phase::Created | Phase::Deleted
                )
        })
    }

    pub(crate) fn check_monitor(&self, target: VifTarget) -> Result<(), Error> {
        let lane = self.lane(target)?;
        if lane.busy() {
            return Err(Error::Busy);
        }
        if lane.phase() != Phase::Up || lane.kind != Some(wmi_vdev::Kind::Monitor) {
            return Err(Error::WrongPhase);
        }
        Ok(())
    }

    pub(crate) fn release_drained(&mut self, target: VifTarget) -> Result<(), Error> {
        let lane = self.lane(target)?;
        if lane.busy() {
            return Err(Error::Busy);
        }
        if !matches!(lane.phase(), Phase::Vacant | Phase::Deleted) {
            return Err(Error::WrongPhase);
        }
        self.slots[Self::index(target.vdev)?] = None;
        Ok(())
    }

    pub(crate) fn prepare(
        &mut self,
        command: Command<'_>,
        dst: &mut [u8],
    ) -> Result<Prepared, Error> {
        self.lane(command.target())?;
        if let Command::Create(create) = command
            && create.kind == wmi_vdev::Kind::Monitor
            && self.monitor_reserved(Some(create.target))
        {
            return Err(Error::Busy);
        }
        self.lane_mut(command.target())?.prepare(command, dst)
    }

    pub(crate) fn validate(&self, ticket: Ticket, publish: bool) -> Result<Validated, Error> {
        Ok(Validated {
            index: Self::index(ticket.target.vdev)?,
            next: self.lane(ticket.target)?.retired(ticket, publish)?,
        })
    }

    pub(crate) const fn commit(&mut self, validated: Validated) {
        self.slots[validated.index] = Some(validated.next);
    }

    pub(crate) fn validate_publication(
        &self,
        ticket: Ticket,
        batch: &mut Publications,
    ) -> Result<(), Error> {
        let bit = 1 << Self::index(ticket.target.vdev)?;
        if batch.0 & bit != 0 {
            return Err(Error::WrongTicket);
        }
        self.lane(ticket.target)?.unpublished(ticket)?;
        batch.0 |= bit;
        Ok(())
    }

    // All indicated slots were validated under the same exclusive transport
    // borrow. Only the CE owner can commit this batch after staging all
    // descriptors. Each pending operation exists and has not been published.
    pub(crate) fn commit_publications(&mut self, mut batch: Publications) {
        while batch.0 != 0 {
            let index = batch.0.trailing_zeros() as usize;
            batch.0 &= batch.0 - 1;
            if let Some(lane) = &mut self.slots[index]
                && let Some(pending) = lane.pending
            {
                lane.advance(pending, true);
            }
        }
    }

    pub(crate) fn cancel(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.lane_mut(ticket.target)?.cancel(ticket)
    }

    pub(crate) fn timeout(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.lane_mut(ticket.target)?.timeout(ticket)
    }

    pub(crate) fn broadcast_ttlm_target(
        &self,
        radio: Radio,
        vdev: u8,
    ) -> Result<(VifTarget, u64, [u8; 6], [u8; 6]), Error> {
        let lane = self.slots[Self::index(u32::from(vdev))?]
            .as_ref()
            .filter(|lane| lane.target.radio == radio)
            .ok_or(Error::WrongTarget)?;
        if lane.kind != Some(wmi_vdev::Kind::Ap)
            || lane.phase != Phase::Up
            || lane.mld.is_none()
            || !lane.multi_link_started
        {
            return Err(Error::WrongPhase);
        }
        Ok((
            lane.target,
            lane.tx_revision,
            lane.mld.ok_or(Error::WrongPhase)?,
            lane.bssid.ok_or(Error::WrongPhase)?,
        ))
    }

    pub(crate) fn beacon_observation(
        &self,
        radio: Radio,
        status: wmi_beacon::Status,
    ) -> Result<wmi_beacon::Observation, Error> {
        let lane = self.slots[Self::index(status.vdev)?]
            .as_ref()
            .filter(|lane| lane.target.radio == radio)
            .ok_or(Error::WrongTarget)?;
        if lane.kind != Some(wmi_vdev::Kind::Ap) || lane.phase != Phase::Up || !lane.beacon {
            return Err(Error::WrongPhase);
        }
        Ok(wmi_beacon::Observation {
            target: lane.target,
            raw: status.raw,
        })
    }

    pub(crate) fn receive(&mut self, boot: BootIdentity, event: Event) -> Result<Receipt, Error> {
        let vdev = match event {
            Event::Started(started) => started.vdev,
            Event::Stopped(vdev) | Event::Deleted(vdev) => vdev,
        };
        let lane = self.slots[Self::index(vdev)?]
            .as_mut()
            .ok_or(Error::WrongTarget)?;
        let ticket = lane.pending_ticket().ok_or(Error::WrongEvent)?;
        let completion = lane.receive(boot, event)?;
        Ok(Receipt { ticket, completion })
    }
}
