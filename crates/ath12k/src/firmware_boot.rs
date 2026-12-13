// SPDX-License-Identifier: GPL-2.0-only
//! Serialized firmware bootstrap and WLAN runtime control.
//!
//! The platform retains queued indication bytes until the current command
//! completes. A deferred indication is not consumed. DMA mappings and
//! firmware image storage must outlive the service until actual quiescence.

use core::num::{NonZeroU32, NonZeroU64};

use crate::{
    board_data, ce_hw, ce_profile,
    firmware_memory::{self, FixedLayout, Span},
    htc,
    qmi::{self, Datagram, FirmwareResult, MemoryGrant, MemoryRequest, MessageId, diagnostic},
    qmi_boot::{self, PhyResponse, Ready, RegistrationResponse},
    qmi_download::{self, BoardKind, File, Receipt, Transfer},
    qmi_group::{self, Group, Observation},
    qmi_host::HostCapabilities,
    qmi_session::{self, Identity, Session, Ticket},
    qmi_target::{self, DeviceResponse, Image, TargetResponse},
    qmi_wlan::{self, Mode, OperatingMode},
    transport,
};

/// Serialized command and indication phases of one firmware service incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Query target PHY and link capabilities.
    Phy,
    /// Register for firmware indications.
    Registration,
    /// Await the complete group observation and advertise host capabilities.
    Group,
    /// Transfer the platform INI file before memory negotiation.
    Ini,
    /// Await the firmware memory request indication.
    AwaitMemory,
    /// Validate and publish grants for the current memory request.
    MemoryRequested,
    /// Await the memory-ready indication after grant acknowledgment.
    AwaitMemoryReady,
    /// Request target capability and hardware identity information.
    Target,
    /// Request the hybrid device BAR geometry.
    DeviceInfo,
    /// Await mapping of the firmware-advertised BAR.
    MapBar,
    /// Transfer the regulatory database.
    Regdb,
    /// Transfer the selected board-data file.
    Board,
    /// Transfer calibration data or apply the configured optional policy.
    Calibration,
    /// Advertise the selected M3 image location or remote processor ownership.
    M3,
    /// Advertise an auxiliary image when required by policy.
    Auxiliary,
    /// Await firmware-ready after all required image operations.
    AwaitFirmwareReady,
    /// Await actual platform MSI allocation for the hybrid device.
    AwaitMsi,
    /// Firmware is ready for runtime logging configuration.
    Ready,
    /// Send the WLAN CE and service routing tables.
    Configuration,
    /// Request the selected WLAN operating mode.
    Mode,
    /// Await the initialized and started HIF witness.
    AwaitHif,
    /// WLAN mode and host interface have started.
    Running,
    /// Firmware acknowledged WLAN mode off; DMA fencing is independent.
    Stopped,
    /// Command execution became uncertain or a required operation failed.
    Faulted,
    /// The original firmware service incarnation was lost.
    Lost,
}

/// Correlated acknowledgement of WLAN OFF for one original service.
/// Retain it when closing the QMI lane. It is not a DMA fence or
/// a guarantee that the hardware is still powered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Off {
    origin: Identity,
    chip: ce_hw::Chip,
}

impl Off {
    /// Original acknowledged service and physical boot.
    #[must_use = "retain the original correlated service or program identity"]
    pub const fn identity(self) -> Identity {
        self.origin
    }

    /// Physical chip that acknowledged the request.
    #[must_use = "bind the operation to the actual physical chip"]
    pub const fn chip(self) -> ce_hw::Chip {
        self.chip
    }
}

/// Paired WLAN OFF admission on the two original firmware lanes.
/// Local readback is not proof of durable producer exclusion or DMA idle.
#[derive(Debug)]
pub struct PairedOff {
    origins: [Identity; 2],
    chips: [ce_hw::Chip; 2],
    attempted: [bool; 2],
    receipts: [Option<Off>; 2],
    complete: bool,
    started: bool,
}

/// Failure of the one-shot paired OFF operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairOffError<E> {
    /// Original readback or transport failed.
    Backend(E),
    /// A response belongs to a different firmware service or chip.
    Foreign,
    /// An incomplete or failed operation cannot be replayed.
    Faulted,
}

impl PairedOff {
    /// Bind the original two identities before any gate changes.
    #[must_use = "retain the original two identities through OFF"]
    pub const fn new(origins: [Identity; 2], chips: [ce_hw::Chip; 2]) -> Self {
        Self {
            origins,
            chips,
            attempted: [false; 2],
            receipts: [None; 2],
            complete: false,
            started: false,
        }
    }

    /// Retained acknowledgement inventory, including a partial OFF.
    #[must_use = "retain partial OFF acknowledgement evidence"]
    pub const fn receipts(&self) -> [Option<Off>; 2] {
        self.receipts
    }

    /// Whether a member's original OFF may have reached firmware.
    #[must_use = "account for uncertain OFF publication"]
    pub const fn attempted(&self) -> [bool; 2] {
        self.attempted
    }

    /// A completed pair, not a physical DMA-fence witness.
    #[must_use = "require both original OFF receipts"]
    pub fn completed(&self) -> Option<[Off; 2]> {
        self.complete.then_some(())?;
        Some([self.receipts[0]?, self.receipts[1]?])
    }

    /// Verify both live members before either OFF. Recheck the surviving
    /// live member after the first correlated OFF and reobserve host gates
    /// around irreversible operations. Never replay a failed pair.
    ///
    /// # Errors
    /// Any failed check or ambiguous OFF preserves the original receipts
    /// and permanently stops the sequence.
    pub fn stop<E>(
        &mut self,
        mut host_held: impl FnMut() -> Result<(), E>,
        mut live_held: impl FnMut(usize, Identity) -> Result<(), E>,
        mut off: impl FnMut(usize, Identity) -> Result<Off, E>,
    ) -> Result<[Off; 2], PairOffError<E>> {
        if let Some(receipts) = self.completed() {
            return Ok(receipts);
        }
        if self.started {
            return Err(PairOffError::Faulted);
        }
        self.started = true;
        if self.origins[0].boot == self.origins[1].boot {
            return Err(PairOffError::Foreign);
        }
        host_held().map_err(PairOffError::Backend)?;
        for (member, origin) in self.origins.into_iter().enumerate() {
            live_held(member, origin).map_err(PairOffError::Backend)?;
        }
        for (member, origin) in self.origins.into_iter().enumerate() {
            // The first OFF can itself change partner state.
            host_held().map_err(PairOffError::Backend)?;
            live_held(member, origin).map_err(PairOffError::Backend)?;
            self.attempted[member] = true;
            let receipt = off(member, origin).map_err(PairOffError::Backend)?;
            if receipt.identity() != origin || receipt.chip() != self.chips[member] {
                return Err(PairOffError::Foreign);
            }
            self.receipts[member] = Some(receipt);
            host_held().map_err(PairOffError::Backend)?;
        }
        self.complete = true;
        self.completed().ok_or(PairOffError::Faulted)
    }
}

/// Whether calibration data must be transferred before starting firmware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Calibration {
    /// No calibration transfer is required.
    None,
    /// Calibration may be absent or rejected without aborting bootstrap.
    Optional,
    /// Calibration transfer must succeed.
    Required,
}

/// Source of firmware memory grants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryMode {
    /// Allocate and retain dynamic memory for the exact request.
    Dynamic,
    /// Resolve grants using validated fixed physical reservations.
    Fixed,
}

/// Owner responsible for loading the M3 firmware image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum M3Loader {
    /// The remote processor owns M3 image loading.
    Remoteproc,
    /// The host driver loads and advertises the M3 image.
    Driver,
}

/// Independent platform requirements from the resolved hardware profile.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Platform {
    /// Required mapped BAR extent, if the chip uses hybrid register access.
    pub bar_size: Option<NonZeroU32>,
    /// Whether the pre-memory INI transfer is required.
    pub ini: bool,
    /// Whether the platform must allocate MSI resources before runtime setup.
    pub msi: bool,
}

impl Platform {
    /// Hybrid platform requirements for QCN6432.
    pub const QCN6432: Self = Self {
        bar_size: NonZeroU32::new(0x20_0000),
        ini: true,
        msi: true,
    };
}

/// Hardware-selected firmware boot and image policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Calibration transfer requirements.
    pub calibration: Calibration,
    /// Memory grant allocation policy.
    pub memory: MemoryMode,
    /// Whether an auxiliary image advertisement is required.
    pub auxiliary: bool,
    /// M3 image loading owner.
    pub m3: M3Loader,
    /// Physical chip profile driving platform requirements.
    pub chip: ce_hw::Chip,
}

impl Policy {
    /// Resolve platform requirements from the selected physical chip.
    #[must_use = "use the actual selected chip's platform requirements"]
    pub const fn platform(self) -> Platform {
        match self.chip {
            ce_hw::Chip::Ipq5332 => Platform {
                bar_size: None,
                ini: false,
                msi: false,
            },
            ce_hw::Chip::Qcn6432 => Platform::QCN6432,
        }
    }
}

/// Host capability settings supplied by the actual platform.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostSettings<'a> {
    /// Firmware memory-mode selector.
    pub memory_mode: u8,
    /// Firmware calibration-complete flag.
    pub calibration_done: u8,
    /// Whether the platform provides an internal sleep clock.
    pub internal_sleep_clock: bool,
    /// Optional host feature bitmap.
    pub features: Option<NonZeroU64>,
    /// Optional platform identification string as wire bytes.
    pub platform_name: Option<&'a [u8]>,
}

/// Firmware bootstrap or runtime command failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The requested operation is not allowed in the current phase.
    WrongPhase(Phase),
    /// Retain the indication until the prerequisite command completes.
    Deferred,
    /// A command or file transfer already owns the session.
    Busy,
    /// Memory token does not match the outstanding request and incarnation.
    WrongRequest,
    /// Grants differ from the validated memory request or policy.
    InvalidGrants,
    /// File source does not match the current phase or target identity.
    WrongFile,
    /// The original raw Wave 7 board or calibration failed structural validation.
    BoardData(board_data::Error),
    /// No qualified raw format parser exists for this board artifact.
    UnsupportedBoardFormat,
    /// Image selection does not match the configured loading policy.
    WrongImage,
    /// Mapped BAR does not match the advertised extent or service identity.
    WrongBar,
    /// Started HIF witness does not match this physical boot and chip.
    WrongHif,
    /// A diagnostic operation names another chip's register layout.
    WrongDiagnosticLayout,
    /// The transport ownership witness has already been consumed.
    TransportStarted,
    /// Service-to-pipe mapping is invalid.
    Route(qmi_wlan::RouteError),
    /// HTC transport initialization failed.
    Transport(transport::Error),
    /// Required physical discovery or registration information is absent.
    MissingDiscovery,
    /// Target capabilities have not been established.
    MissingTarget,
    /// QMI wire validation or encoding failed.
    Wire(qmi::Error),
    /// QMI session ownership or command correlation failed.
    Session(qmi_session::Error),
    /// Group capability negotiation failed.
    Group(qmi_group::Error),
    /// Firmware memory placement validation failed.
    Memory(firmware_memory::Error),
    /// Segmented firmware file transfer failed.
    Download(qmi_download::Error),
    /// Firmware rejected a required command.
    Rejected(FirmwareResult),
}

impl From<qmi::Error> for Error {
    fn from(error: qmi::Error) -> Self {
        Self::Wire(error)
    }
}
impl From<qmi_session::Error> for Error {
    fn from(error: qmi_session::Error) -> Self {
        Self::Session(error)
    }
}
impl From<qmi_group::Error> for Error {
    fn from(error: qmi_group::Error) -> Self {
        Self::Group(error)
    }
}
impl From<firmware_memory::Error> for Error {
    fn from(error: firmware_memory::Error) -> Self {
        Self::Memory(error)
    }
}
impl From<qmi_download::Error> for Error {
    fn from(error: qmi_download::Error) -> Self {
        Self::Download(error)
    }
}

/// The exact validated memory indication for this service and negotiation.
#[derive(Debug)]
pub struct MemoryToken<'a> {
    origin: Identity,
    serial: u32,
    request: MemoryRequest<'a>,
}

impl<'a> MemoryToken<'a> {
    /// Borrow the exact validated firmware memory request.
    #[must_use = "build the allocation plan from the exact firmware request"]
    pub const fn request(&self) -> MemoryRequest<'a> {
        self.request
    }
}

/// The adapter has established actual mapping/ownership before publication.
#[derive(Clone, Copy, Debug)]
pub enum Grants<'a> {
    /// Dynamic grants in the original firmware request order.
    Dynamic(&'a [MemoryGrant]),
    /// Grants derived from the exact validated fixed-memory layout.
    Fixed {
        /// Validated physical placement plan for this request.
        layout: FixedLayout<'a>,
        /// Firmware-visible grants matching the plan's supported entries.
        grants: &'a [MemoryGrant],
    },
    /// Request a new split-memory indication without publishing any grant.
    SplitRetry,
}

impl<'a> Grants<'a> {
    fn validate(
        self,
        mode: MemoryMode,
        request: MemoryRequest<'_>,
    ) -> Result<(&'a [MemoryGrant], bool), Error> {
        match (mode, self) {
            (MemoryMode::Dynamic, Self::SplitRetry) => Ok((&[], true)),
            (MemoryMode::Dynamic, Self::Dynamic(grants)) => {
                if usize::from(request.count()) != grants.len()
                    || !request.segments().zip(grants).all(|(segment, grant)| {
                        segment.kind == grant.kind
                            && segment.size == grant.size
                            && grant.address != 0
                            && grant.size != 0
                            && grant.address.checked_add(u64::from(grant.size)).is_some()
                    })
                {
                    return Err(Error::InvalidGrants);
                }
                Ok((grants, false))
            }
            (MemoryMode::Fixed, Self::Fixed { layout, grants }) => {
                if layout.request() != request || grants.is_empty() {
                    return Err(Error::InvalidGrants);
                }
                let mut actual = grants.iter();
                for entry in layout.entries() {
                    if let Some(expected) = entry?.grant()
                        && actual.next() != Some(&expected)
                    {
                        return Err(Error::InvalidGrants);
                    }
                }
                if actual.next().is_some() {
                    return Err(Error::InvalidGrants);
                }
                Ok((grants, false))
            }
            _ => Err(Error::InvalidGrants),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Pending {
    ticket: Ticket,
    split_retry: bool,
}

#[derive(Clone, Copy, Debug)]
struct TargetSelection {
    board: crate::firmware_files::BoardIdentity,
    eeprom: bool,
    cmem: Option<qmi_target::DeviceMemory>,
}

/// Result of the original calibration transaction. A successful transfer
/// is not proof of firmware application or physical calibration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CalibrationState {
    /// The board is acknowledged; calibration selection is not complete.
    Pending,
    /// The boot policy does not request calibration.
    NotRequested,
    /// Optional host calibration was absent.
    Missing,
    /// All original host calibration bytes were acknowledged.
    HostAcknowledged(Receipt),
    /// Firmware acknowledged the EEPROM request, not host bytes.
    EepromAcknowledged(Receipt),
    /// Firmware explicitly rejected the host artifact.
    HostRejected(Receipt),
    /// Firmware explicitly rejected the EEPROM request.
    EepromRejected(Receipt),
}

impl CalibrationState {
    const fn rejected_receipt(self) -> Option<Receipt> {
        match self {
            Self::HostRejected(receipt) | Self::EepromRejected(receipt) => Some(receipt),
            _ => None,
        }
    }
}

/// Read-only original board and calibration inputs for one service.
/// The artifact's stored calibration version is not a live firmware version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoardProvenance<'a, B> {
    /// Original physical boot and WLFW service incarnation.
    pub origin: Identity,
    /// Target identity used for the actual file selection.
    pub target: crate::firmware_files::BoardIdentity,
    /// Exact immutable original board and any attempted host calibration.
    pub profile: board_data::Profile<'a>,
    /// Original retained loader allocation and selection information.
    pub board_source: &'a B,
    /// Exact terminal acknowledgment of the original board transfer.
    pub board_receipt: Receipt,
    /// Original retained host calibration allocation, when attempted.
    pub calibration_source: Option<&'a B>,
    /// Correlated calibration transaction state.
    pub calibration: CalibrationState,
    /// Last original boot-bound query disposition. None means that the
    /// acknowledged WMI service inventory has not yet been observed.
    pub firmware_query: Option<crate::wmi_calibration::Snapshot>,
}

/// The sole QMI command owner for one boot.
///
/// File bytes are retained until the acknowledged transfer ends.
/// Original board and calibration bytes
/// survive for this boot's lifetime. No in-place boot reset or ID reuse.
#[derive(Debug)]
pub struct Boot<B> {
    session: Session,
    phase: Phase,
    policy: Policy,
    phy: Option<PhyResponse>,
    registration: Option<RegistrationResponse>,
    target: Option<TargetSelection>,
    bar: Option<Span>,
    memory_serial: u32,
    pending: Option<Pending>,
    diagnostic_reply: Option<(Ticket, diagnostic::Reply)>,
    transfer: Option<Transfer<B>>,
    board: Option<(B, Receipt)>,
    calibration: Option<B>,
    calibration_state: CalibrationState,
    firmware_query: Option<crate::wmi_calibration::Snapshot>,
    hif: Option<ce_hw::Ready>,
    transport_started: bool,
}

impl<B: AsRef<[u8]>> Boot<B> {
    /// Start a fresh command owner for the exact discovered service incarnation.
    #[must_use = "retain the boot owner for the service incarnation"]
    pub const fn new(origin: Identity, policy: Policy) -> Self {
        Self {
            session: Session::new(origin),
            phase: Phase::Phy,
            policy,
            phy: None,
            registration: None,
            target: None,
            bar: None,
            memory_serial: 0,
            pending: None,
            diagnostic_reply: None,
            transfer: None,
            board: None,
            calibration: None,
            calibration_state: match policy.calibration {
                Calibration::None => CalibrationState::NotRequested,
                Calibration::Optional | Calibration::Required => CalibrationState::Pending,
            },
            firmware_query: None,
            hif: None,
            transport_started: false,
        }
    }

    /// Exact socket and boot identity of this command owner.
    #[must_use = "reject transport from a different service incarnation"]
    pub const fn identity(&self) -> Identity {
        self.session.identity()
    }

    /// Hardware and memory policy selected for this boot.
    #[must_use = "match platform resources to the firmware boot policy"]
    pub const fn policy(&self) -> Policy {
        self.policy
    }

    /// Obtain the original OFF acknowledgement before closing the lane.
    /// A prepared, rejected, timed-out or lost command cannot issue it.
    #[must_use = "require the actual correlated OFF acknowledgement"]
    pub const fn off(&self) -> Option<Off> {
        if matches!(self.phase, Phase::Stopped) {
            Some(Off {
                origin: self.identity(),
                chip: self.policy.chip,
            })
        } else {
            None
        }
    }

    /// Whether a retained file still needs acknowledged segments.
    #[must_use = "continue the original immutable file transfer"]
    pub const fn file_active(&self) -> bool {
        self.transfer.is_some()
    }

    /// Board lookup identity from the accepted target response.
    #[must_use = "select files using the current correlated target"]
    pub const fn board_identity(&self) -> Option<crate::firmware_files::BoardIdentity> {
        match self.target {
            Some(target) => Some(target.board),
            None => None,
        }
    }

    /// Whether the current target requests EEPROM calibration.
    #[must_use = "do not substitute host calibration for an EEPROM request"]
    pub const fn reads_eeprom(&self) -> bool {
        matches!(self.target, Some(target) if target.eeprom)
    }

    /// Current serialized bootstrap or runtime phase.
    #[must_use = "drive the next command using the actual boot phase"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Explicit terminal result of a failed transfer still owned by this
    /// boot, with the original attempted host allocation (none for EEPROM).
    /// A malformed response or uncertain publication has no receipt.
    #[must_use = "distinguish a correlated rejection from an unknown outcome"]
    pub fn failed_file(&self) -> Option<(Receipt, Option<&B>)> {
        if self.phase != Phase::Faulted {
            return None;
        }
        self.transfer
            .as_ref()
            .and_then(Transfer::terminal_source)
            .or_else(|| {
                if self.policy.calibration == Calibration::Required {
                    self.calibration_state
                        .rejected_receipt()
                        .map(|receipt| (receipt, self.calibration.as_ref()))
                } else {
                    None
                }
            })
    }

    /// Explicit calibration command rejection retained for diagnostics.
    #[must_use = "retain the calibration rejection for diagnostics"]
    pub fn calibration_rejection(&self) -> Option<FirmwareResult> {
        self.calibration_state
            .rejected_receipt()
            .map(Receipt::result)
    }

    /// Borrow the exact original acknowledged board and terminal calibration
    /// attempt, together with the service identity. Never substitutes a
    /// reopened firmware file or claims a raw stored value was applied.
    ///
    /// # Errors
    /// An invalid original artifact or inconsistent pair is rejected.
    pub fn board_provenance(&self) -> Result<Option<BoardProvenance<'_, B>>, Error> {
        let Some((board_source, board_receipt)) = &self.board else {
            return Ok(None);
        };
        let board = board_data::Image::parse(board_source.as_ref()).map_err(Error::BoardData)?;
        let calibration = self
            .calibration
            .as_ref()
            .map(|bytes| board_data::Image::parse(bytes.as_ref()))
            .transpose()
            .map_err(Error::BoardData)?;
        let profile = board_data::Profile::new(self.policy.chip, board, calibration)
            .map_err(Error::BoardData)?;
        Ok(Some(BoardProvenance {
            origin: self.identity(),
            target: self.board_identity().ok_or(Error::MissingTarget)?,
            profile,
            board_source,
            board_receipt: *board_receipt,
            calibration_source: self.calibration.as_ref(),
            calibration: self.calibration_state,
            firmware_query: self.firmware_query,
        }))
    }

    /// Retain the exact optional query disposition from this running boot.
    ///
    /// Reports and absence states are minted by the original transport.
    /// Returns true only for the first observation or monotonic advance.
    /// # Errors
    /// Rejects a different firmware epoch, an inactive boot, stale state
    /// or an attempt to replace the original publication/report.
    pub fn observe_calibration_query(
        &mut self,
        snapshot: crate::wmi_calibration::Snapshot,
    ) -> Result<bool, Error> {
        self.require(Phase::Running)?;
        if !self.transport_started
            || self.running_identity().is_none()
            || snapshot.boot() != self.identity().boot
            || self
                .firmware_query
                .is_some_and(|previous| !snapshot.follows(previous))
        {
            return Err(Error::WrongRequest);
        }
        if self.firmware_query == Some(snapshot) {
            return Ok(false);
        }
        self.firmware_query = Some(snapshot);
        Ok(true)
    }

    /// The CMEM aperture comes from the current correlated target reply,
    /// not from a fixed physical address or a previous firmware epoch.
    ///
    /// # Errors
    /// Requires successful HIF/transport startup and valid firmware CMEM.
    pub fn cmem(&self) -> Result<crate::dp_hw::Cmem, crate::dp_hw::Error> {
        if self.phase != Phase::Running {
            return Err(crate::dp_hw::Error::WrongBoot);
        }
        let memory = self
            .target
            .and_then(|target| target.cmem)
            .ok_or(crate::dp_hw::Error::Cmem)?;
        crate::dp_hw::Cmem::new(self.session.identity().boot, memory)
    }

    fn require(&self, phase: Phase) -> Result<(), Error> {
        if self.phase != phase {
            return Err(Error::WrongPhase(self.phase));
        }
        Ok(())
    }

    fn reserve(
        &mut self,
        phase: Phase,
        message: MessageId,
        split_retry: bool,
        encode: impl FnOnce(u16) -> Result<usize, qmi::Error>,
    ) -> Result<(Ticket, usize), Error> {
        self.require(phase)?;
        if self.pending.is_some() || self.transfer.is_some() || self.diagnostic_reply.is_some() {
            return Err(Error::Busy);
        }
        let ticket = self.session.prepare(message)?;
        match encode(ticket.header().transaction) {
            Ok(length) => {
                self.pending = Some(Pending {
                    ticket,
                    split_retry,
                });
                Ok((ticket, length))
            }
            Err(error) => {
                self.session.cancel_prepared(ticket)?;
                Err(Error::Wire(error))
            }
        }
    }

    /// # Errors
    /// Requires the initial PHY query phase and a sufficient buffer.
    pub fn prepare_phy(&mut self, out: &mut [u8]) -> Result<(Ticket, usize), Error> {
        self.reserve(Phase::Phy, MessageId::PHY_CAPABILITY, false, |id| {
            qmi_boot::query_phy(id, out)
        })
    }

    /// # Errors
    /// Requires completion of the PHY query and a sufficient buffer.
    pub fn prepare_registration(&mut self, out: &mut [u8]) -> Result<(Ticket, usize), Error> {
        self.reserve(
            Phase::Registration,
            MessageId::INDICATION_REGISTER,
            false,
            |id| qmi_boot::register_indications(id, out),
        )
    }

    /// Record the correlated discovery results in the current group.
    ///
    /// # Errors
    /// Requires successful subscription and a matching collecting group.
    pub fn observe_group(&self, group: &mut Group) -> Result<Observation, Error> {
        self.require(Phase::Group)?;
        Ok(group.observe(
            self.session.identity(),
            self.phy.ok_or(Error::MissingDiscovery)?,
            self.registration.ok_or(Error::MissingDiscovery)?,
        )?)
    }

    /// Advertise only the sealed group's local topology.
    ///
    /// # Errors
    /// Requires the group barrier, current membership and sufficient output.
    pub fn prepare_host(
        &mut self,
        group: &Group,
        settings: HostSettings<'_>,
        out: &mut [u8],
    ) -> Result<(Ticket, usize), Error> {
        self.require(Phase::Group)?;
        let capabilities = HostCapabilities {
            memory_mode: settings.memory_mode,
            calibration_done: settings.calibration_done,
            host_loads_m3: self.policy.m3 == M3Loader::Driver,
            internal_sleep_clock: settings.internal_sleep_clock,
            features: settings.features,
            platform_name: settings.platform_name,
            mlo: group.mlo_member(self.session.identity())?,
        };
        self.reserve(Phase::Group, MessageId::HOST_CAPABILITY, false, |id| {
            capabilities.encode(id, out)
        })
    }

    /// Accept one validated memory request, retaining its exact wire data.
    ///
    /// # Errors
    /// A request arriving ahead of its initiating response is deferred;
    /// the adapter must retain and redeliver the unchanged datagram.
    pub fn memory_request<'b>(
        &mut self,
        origin: Identity,
        datagram: Datagram<'b>,
    ) -> Result<MemoryToken<'b>, Error> {
        let request = MemoryRequest::parse(self.session.indication(origin, datagram)?)?;
        if self.phase == Phase::Ini
            || self.session.pending_published()
                && (self.phase == Phase::Group
                    || self.pending.is_some_and(|pending| pending.split_retry))
        {
            return Err(Error::Deferred);
        }
        self.require(Phase::AwaitMemory)?;
        self.memory_serial = self
            .memory_serial
            .checked_add(1)
            .ok_or(Error::WrongRequest)?;
        self.phase = Phase::MemoryRequested;
        Ok(MemoryToken {
            origin,
            serial: self.memory_serial,
            request,
        })
    }

    /// Validate a memory token before acquiring or modifying platform memory.
    ///
    /// # Errors
    /// Rejects stale tokens, incorrect phases and outstanding commands.
    pub fn check_memory_request(&self, request: &MemoryToken<'_>) -> Result<(), Error> {
        self.require(Phase::MemoryRequested)?;
        if request.origin != self.session.identity() || request.serial != self.memory_serial {
            return Err(Error::WrongRequest);
        }
        if self.pending.is_some() || self.transfer.is_some() {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Respond only to the current allocation request and verified layout.
    ///
    /// # Errors
    /// Rejects stale requests, wrong memory policy or mismatched grants.
    pub fn prepare_memory(
        &mut self,
        request: &MemoryToken<'_>,
        grants: Grants<'_>,
        out: &mut [u8],
    ) -> Result<(Ticket, usize), Error> {
        self.check_memory_request(request)?;
        let (grants, split_retry) = grants.validate(self.policy.memory, request.request)?;
        self.reserve(
            Phase::MemoryRequested,
            MessageId::RESPOND_MEMORY,
            split_retry,
            |id| qmi::encode_memory_grants(id, grants, out),
        )
    }

    /// Consume a readiness indication after its preceding command completes.
    ///
    /// # Errors
    /// Early indications must be redelivered after the response. Wrong-stage
    /// or stale readiness cannot advance the boot.
    pub fn ready_indication(
        &mut self,
        origin: Identity,
        datagram: Datagram<'_>,
    ) -> Result<(), Error> {
        let ready = Ready::parse(self.session.indication(origin, datagram)?)?;
        let (expected, next) = match ready {
            Ready::Memory => (Phase::AwaitMemoryReady, Phase::Target),
            Ready::Firmware => (
                Phase::AwaitFirmwareReady,
                if self.policy.platform().msi {
                    Phase::AwaitMsi
                } else {
                    Phase::Ready
                },
            ),
        };
        let deferred = match ready {
            Ready::Memory => {
                self.phase == Phase::MemoryRequested && self.session.pending_published()
            }
            Ready::Firmware => matches!(
                self.phase,
                Phase::Target
                    | Phase::DeviceInfo
                    | Phase::MapBar
                    | Phase::Regdb
                    | Phase::Board
                    | Phase::Calibration
                    | Phase::M3
                    | Phase::Auxiliary
            ),
        };
        if deferred {
            return Err(Error::Deferred);
        }
        self.require(expected)?;
        self.phase = next;
        Ok(())
    }

    /// # Errors
    /// Requires the memory-ready indication and a sufficient buffer.
    pub fn prepare_target(&mut self, out: &mut [u8]) -> Result<(Ticket, usize), Error> {
        self.reserve(Phase::Target, MessageId::TARGET_CAPABILITY, false, |id| {
            qmi_target::query(id, out)
        })
    }

    /// # Errors
    /// Requires a profile requesting internal-PCI BAR information.
    pub fn prepare_device(&mut self, out: &mut [u8]) -> Result<(Ticket, usize), Error> {
        self.reserve(Phase::DeviceInfo, MessageId::DEVICE_INFO, false, |id| {
            qmi_target::query_device(id, out)
        })
    }

    /// Firmware-advertised BAR awaiting mapping in the current phase.
    #[must_use = "map the validated BAR and configure its static windows"]
    pub const fn pending_bar(&self) -> Option<Span> {
        if matches!(self.phase, Phase::MapBar) {
            self.bar
        } else {
            None
        }
    }

    /// Confirm actual BAR mapping and static-window setup by the adapter.
    ///
    /// # Errors
    /// Requires the exact current service and validated physical extent.
    pub fn confirm_bar(&mut self, origin: Identity, mapped: Span) -> Result<(), Error> {
        self.require(Phase::MapBar)?;
        if origin != self.session.identity() {
            return Err(Error::Session(qmi_session::Error::WrongService));
        }
        if self.bar != Some(mapped) {
            return Err(Error::WrongBar);
        }
        self.phase = Phase::Regdb;
        Ok(())
    }

    /// Confirm the QCN6432 platform MSI domain and messages are allocated.
    /// CE/DP registration and enablement remain subsequent HIF operations.
    ///
    /// # Errors
    /// Requires the current service and prior firmware-ready indication.
    pub fn confirm_msi(&mut self, origin: Identity) -> Result<(), Error> {
        self.require(Phase::AwaitMsi)?;
        if origin != self.session.identity() {
            return Err(Error::Session(qmi_session::Error::WrongService));
        }
        self.phase = Phase::Ready;
        Ok(())
    }

    fn file_matches(&self, file: &File<B>) -> Result<bool, Error> {
        if self.phase == Phase::Ini {
            return Ok(matches!(file, File::Ini(_)));
        }
        let selection = self.target.ok_or(Error::MissingTarget)?;
        Ok(match (self.phase, file) {
            (
                Phase::Regdb,
                File::Board {
                    board_id,
                    kind: BoardKind::Regdb,
                    ..
                },
            )
            | (
                Phase::Board,
                File::Board {
                    board_id,
                    kind: BoardKind::Binary | BoardKind::Elf,
                    ..
                },
            ) => *board_id == i32::from_ne_bytes(selection.board.board.to_ne_bytes()),
            (
                Phase::Calibration,
                File::Board {
                    board_id,
                    kind: BoardKind::Calibration,
                    ..
                },
            ) => {
                !selection.eeprom
                    && *board_id == i32::from_ne_bytes(selection.board.board.to_ne_bytes())
            }
            (Phase::Calibration, File::Eeprom { board_id }) => {
                selection.eeprom
                    && *board_id == i32::from_ne_bytes(selection.board.board.to_ne_bytes())
            }
            _ => false,
        })
    }

    /// Retain the selected immutable file for the whole acknowledged transfer.
    ///
    /// # Errors
    /// Requires the current file type and resolved board ID; EEPROM and
    /// host-provided calibration are mutually exclusive.
    pub fn start_file(&mut self, file: File<B>) -> Result<(), Error> {
        if self.pending.is_some() || self.transfer.is_some() {
            return Err(Error::Busy);
        }
        if !self.file_matches(&file)? {
            return Err(Error::WrongFile);
        }
        // A raw BDF is a complete image, not a byte prefix. Validate
        // before any command or DMA/firmware download can be published.
        match &file {
            File::Board {
                kind: BoardKind::Binary,
                bytes,
                ..
            } => {
                board_data::Image::parse(bytes.as_ref()).map_err(Error::BoardData)?;
            }
            File::Board {
                kind: BoardKind::Elf,
                ..
            } => {
                return Err(Error::UnsupportedBoardFormat);
            }
            File::Board {
                kind: BoardKind::Calibration,
                bytes,
                ..
            } => {
                let (board, _) = self.board.as_ref().ok_or(Error::WrongFile)?;
                let board = board_data::Image::parse(board.as_ref()).map_err(Error::BoardData)?;
                let calibration =
                    board_data::Image::parse(bytes.as_ref()).map_err(Error::BoardData)?;
                board_data::Profile::new(self.policy.chip, board, Some(calibration))
                    .map_err(Error::BoardData)?;
            }
            _ => (),
        }
        self.transfer = Some(Transfer::new(self.session.identity(), file)?);
        Ok(())
    }

    /// # Errors
    /// Requires an active file transfer and sufficient output.
    pub fn prepare_file(&mut self, out: &mut [u8]) -> Result<(Ticket, usize), Error> {
        Ok(self
            .transfer
            .as_mut()
            .ok_or(Error::WrongFile)?
            .prepare(&mut self.session, out)?)
    }

    /// Continue without a missing optional calibration file.
    ///
    /// # Errors
    /// Required calibration and any already-started transfer cannot be skipped.
    pub fn skip_calibration(&mut self) -> Result<(), Error> {
        self.require(Phase::Calibration)?;
        if self.policy.calibration != Calibration::Optional
            || self.transfer.is_some()
            || self.reads_eeprom()
        {
            return Err(Error::WrongFile);
        }
        self.calibration_state = CalibrationState::Missing;
        self.phase = Phase::M3;
        Ok(())
    }

    /// # Errors
    /// Requires the appropriate M3 or auxiliary phase and valid image extent.
    pub fn prepare_image(
        &mut self,
        image: Image,
        out: &mut [u8],
    ) -> Result<(Ticket, usize), Error> {
        let phase = match image {
            Image::RemoteprocM3 if self.policy.m3 == M3Loader::Remoteproc => Phase::M3,
            Image::DriverM3(_) if self.policy.m3 == M3Loader::Driver => Phase::M3,
            Image::RemoteprocM3 | Image::DriverM3(_) => return Err(Error::WrongImage),
            Image::Auxiliary(_) => Phase::Auxiliary,
        };
        if self.phase != phase {
            return Err(Error::WrongImage);
        }
        self.reserve(phase, image.message(), false, |id| image.encode(id, out))
    }

    /// Configure firmware logging after firmware and platform readiness.
    ///
    /// # Errors
    /// Requires the ready phase, an idle lane and sufficient output.
    pub fn prepare_logging(
        &mut self,
        enabled: bool,
        out: &mut [u8],
    ) -> Result<(Ticket, usize), Error> {
        self.reserve(Phase::Ready, MessageId::WLAN_INI, false, |id| {
            qmi_wlan::logging(id, enabled, out)
        })
    }

    /// Advertise the selected chip's firmware CE and service configuration.
    ///
    /// # Errors
    /// Requires acknowledged logging setup and sufficient output.
    pub fn prepare_configuration(&mut self, out: &mut [u8]) -> Result<(Ticket, usize), Error> {
        let configuration = ce_profile::configuration(self.policy.chip);
        self.reserve(Phase::Configuration, MessageId::WLAN_CONFIG, false, |id| {
            configuration.encode(id, out)
        })
    }

    /// # Errors
    /// Requires acknowledged WLAN configuration and an idle command lane.
    pub fn prepare_start(
        &mut self,
        mode: OperatingMode,
        out: &mut [u8],
    ) -> Result<(Ticket, usize), Error> {
        self.reserve(Phase::Mode, MessageId::WLAN_MODE, false, |id| {
            Mode::On(mode).encode(id, out)
        })
    }

    /// Confirm actual device-wide CE/HIF initialization after WLAN mode-on.
    ///
    /// # Errors
    /// Rejects stale service/boot identity, mismatched WLAN configuration,
    /// wrong hardware profile and any phase before mode acknowledgment.
    pub fn confirm_hif(&mut self, origin: Identity, ready: ce_hw::Ready) -> Result<(), Error> {
        self.require(Phase::AwaitHif)?;
        if self.session.identity() != origin {
            return Err(Error::Session(qmi_session::Error::WrongService));
        }
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        if ready.boot != origin.boot || ready.chip() != self.policy.chip {
            return Err(Error::WrongHif);
        }
        self.hif = Some(ready);
        self.phase = Phase::Running;
        Ok(())
    }

    /// Current runtime identity, only while the acknowledged WLAN mode is on.
    ///
    /// This authorizes starting HTC, not releasing any DMA mapping. The
    /// controller remains the sole owner of the existing QMI command lane.
    #[must_use = "bind runtime startup to the acknowledged service identity"]
    pub const fn running_identity(&self) -> Option<Identity> {
        if matches!(self.phase, Phase::Running) && self.pending.is_none() && self.hif.is_some() {
            Some(self.session.identity())
        } else {
            None
        }
    }

    /// Resolve service pipes from the acknowledged WLAN configuration.
    ///
    /// # Errors
    /// Requires the running service and a valid bidirectional route.
    pub fn service_pipes(
        &self,
        origin: Identity,
        service: htc::Service,
    ) -> Result<(u8, u8), Error> {
        if self
            .running_identity()
            .ok_or(Error::WrongPhase(self.phase))?
            != origin
        {
            return Err(Error::Session(qmi_session::Error::WrongService));
        }
        ce_profile::configuration(self.policy.chip)
            .route(service)
            .and_then(qmi_wlan::Route::paired)
            .map_err(Error::Route)
    }

    /// Initialize HTC using the exact acknowledged CE mapping and boot identity.
    ///
    /// # Errors
    /// Rejects stale callbacks, nonrunning firmware, invalid pipe or credit geometry.
    /// A rejected event stays in the input for later admission or explicit disposal.
    pub fn start_transport(
        &mut self,
        origin: Identity,
        ready: &mut Option<transport::ReadyEvent>,
        slot: &mut transport::TransportSlot,
    ) -> Result<(), Error> {
        self.service_pipes(origin, htc::Service::CONTROL)?;
        if self.transport_started {
            return Err(Error::TransportStarted);
        }
        let event = ready
            .as_ref()
            .ok_or(Error::Transport(transport::Error::InvalidReady))?;
        event
            .activate_into(
                origin.boot,
                self.policy.chip.wmi_endpoints(),
                ce_profile::configuration(self.policy.chip),
                slot,
            )
            .map_err(Error::Transport)?;
        *ready = None;
        self.transport_started = true;
        Ok(())
    }

    /// Reserve a diagnostic request while the original firmware is running.
    ///
    /// Wave7 diagnostics stop responding after WLAN OFF. Admission
    /// control is a separate hardware operation, not a phase transition.
    /// # Errors
    /// Requires the running original service, an idle lane and no unconsumed
    /// diagnostic response.
    pub fn prepare_diagnostic(
        &mut self,
        command: diagnostic::Command,
        out: &mut [u8],
    ) -> Result<(Ticket, usize), Error> {
        if let diagnostic::Command::Mlo(control) = command
            && !control.ring().valid_on(self.policy.chip)
        {
            return Err(Error::WrongDiagnosticLayout);
        }
        if let diagnostic::Command::MloFetch(control) = command {
            if !control.ring().valid_on(self.policy.chip) {
                return Err(Error::WrongDiagnosticLayout);
            }
            if control.origin() != self.identity() {
                return Err(Error::WrongRequest);
            }
        }
        self.reserve(Phase::Running, command.message(), false, |id| {
            command.encode(id, out)
        })
    }

    /// Consume the response of exactly the supplied diagnostic ticket.
    /// A stale ticket cannot consume a newer response.
    #[must_use = "retire exactly the original diagnostic response"]
    pub fn take_diagnostic_reply(&mut self, ticket: Ticket) -> Option<diagnostic::Reply> {
        if self.phase != Phase::Running || self.diagnostic_reply.as_ref()?.0 != ticket {
            return None;
        }
        self.diagnostic_reply.take().map(|(_, reply)| reply)
    }

    /// Request firmware shutdown without resetting the session identity.
    ///
    /// # Errors
    /// Requires acknowledged startup and an idle lane. An acknowledged OFF
    /// or service removal is not proof of DMA quiescence.
    pub fn prepare_stop(&mut self, out: &mut [u8]) -> Result<(Ticket, usize), Error> {
        if !matches!(self.phase, Phase::AwaitHif | Phase::Running) {
            return Err(Error::WrongPhase(self.phase));
        }
        self.reserve(self.phase, MessageId::WLAN_MODE, false, |id| {
            Mode::Off.encode(id, out)
        })
    }

    /// # Errors
    /// Requires the exact current prepared command or file segment.
    pub fn publish(&mut self, ticket: Ticket) -> Result<(), Error> {
        if let Some(transfer) = &self.transfer {
            transfer.publish(&mut self.session, ticket)?;
        } else {
            self.session.publish(ticket)?;
        }
        Ok(())
    }

    /// # Errors
    /// Cancellation is allowed only before publication.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<(), Error> {
        if let Some(transfer) = &mut self.transfer {
            transfer.cancel(&mut self.session, ticket)?;
        } else {
            self.session.cancel_prepared(ticket)?;
            self.pending = None;
        }
        Ok(())
    }

    /// # Errors
    /// Requires the exact current published operation.
    pub fn fault(&mut self, ticket: Ticket) -> Result<(), Error> {
        if let Some(transfer) = &mut self.transfer {
            transfer.fault(&mut self.session, ticket)?;
        } else {
            self.session.fault_published(ticket)?;
        }
        self.phase = Phase::Faulted;
        Ok(())
    }

    fn file_response(&mut self, origin: Identity, datagram: Datagram<'_>) -> Result<(), Error> {
        let transfer = self.transfer.as_mut().ok_or(Error::WrongFile)?;
        let response = transfer.response(&mut self.session, origin, datagram);
        match response {
            Ok(()) if transfer.status() == qmi_download::Status::Complete => {
                let (file, receipt) = self
                    .transfer
                    .take()
                    .and_then(Transfer::into_terminal)
                    .ok_or(Error::WrongFile)?;
                match file {
                    File::Board {
                        kind: BoardKind::Binary,
                        bytes,
                        ..
                    } => {
                        self.board = Some((bytes, receipt));
                    }
                    File::Board {
                        kind: BoardKind::Calibration,
                        bytes,
                        ..
                    } => {
                        self.calibration = Some(bytes);
                        self.calibration_state = CalibrationState::HostAcknowledged(receipt);
                    }
                    File::Eeprom { .. } => {
                        self.calibration_state = CalibrationState::EepromAcknowledged(receipt);
                    }
                    _ => (),
                }
                self.phase = match self.phase {
                    Phase::Ini => Phase::AwaitMemory,
                    Phase::Regdb => Phase::Board,
                    Phase::Board if self.policy.calibration != Calibration::None => {
                        Phase::Calibration
                    }
                    Phase::Board | Phase::Calibration => Phase::M3,
                    phase => return Err(Error::WrongPhase(phase)),
                };
            }
            Ok(()) => (),
            Err(qmi_download::Error::Rejected(result)) if self.phase == Phase::Calibration => {
                let (file, receipt) = self
                    .transfer
                    .take()
                    .and_then(Transfer::into_terminal)
                    .ok_or(Error::WrongFile)?;
                self.calibration_state = match file {
                    File::Board {
                        kind: BoardKind::Calibration,
                        bytes,
                        ..
                    } => {
                        self.calibration = Some(bytes);
                        CalibrationState::HostRejected(receipt)
                    }
                    File::Eeprom { .. } => CalibrationState::EepromRejected(receipt),
                    _ => return Err(Error::WrongFile),
                };
                if self.policy.calibration == Calibration::Optional {
                    self.phase = Phase::M3;
                } else {
                    self.phase = Phase::Faulted;
                    return Err(Error::Download(qmi_download::Error::Rejected(result)));
                }
            }
            Err(error) => {
                if transfer.status() == qmi_download::Status::Faulted {
                    self.phase = Phase::Faulted;
                }
                return Err(Error::Download(error));
            }
        }
        Ok(())
    }

    fn common_response(
        &mut self,
        origin: Identity,
        datagram: Datagram<'_>,
        pending: Pending,
    ) -> Result<(), Error> {
        let result = self.session.response(origin, datagram, |d| {
            FirmwareResult::response(d, pending.ticket.header().message)
        })?;
        self.pending = None;
        if result.result != 0 && !(pending.split_retry && result.error == 0) {
            self.phase = Phase::Faulted;
            return Err(Error::Rejected(result));
        }
        self.phase = match self.phase {
            Phase::Group if self.policy.platform().ini => Phase::Ini,
            Phase::Group => Phase::AwaitMemory,
            Phase::MemoryRequested if pending.split_retry => Phase::AwaitMemory,
            Phase::MemoryRequested => Phase::AwaitMemoryReady,
            Phase::M3 if self.policy.auxiliary => Phase::Auxiliary,
            Phase::M3 | Phase::Auxiliary => Phase::AwaitFirmwareReady,
            Phase::Ready => Phase::Configuration,
            Phase::Configuration => Phase::Mode,
            Phase::Mode => Phase::AwaitHif,
            Phase::AwaitHif | Phase::Running => Phase::Stopped,
            phase => return Err(Error::WrongPhase(phase)),
        };
        Ok(())
    }

    fn control_response<'b>(
        &mut self,
        origin: Identity,
        datagram: Datagram<'b>,
    ) -> Result<Option<TargetResponse<'b>>, Error> {
        let pending = self
            .pending
            .ok_or(Error::Session(qmi_session::Error::NoPending))?;
        if matches!(
            pending.ticket.header().message,
            MessageId::ATHDIAG_READ | MessageId::ATHDIAG_WRITE
        ) {
            self.require(Phase::Running)?;
            let reply = self
                .session
                .response(origin, datagram, diagnostic::Reply::response)?;
            self.pending = None;
            self.diagnostic_reply = Some((pending.ticket, reply));
            return Ok(None);
        }
        match self.phase {
            Phase::Phy => {
                self.phy = Some(
                    self.session
                        .response(origin, datagram, PhyResponse::parse)?,
                );
                self.phase = Phase::Registration;
            }
            Phase::Registration => {
                let response =
                    self.session
                        .response(origin, datagram, RegistrationResponse::parse)?;
                if response.result.result != 0 {
                    self.phase = Phase::Faulted;
                    return Err(Error::Rejected(response.result));
                }
                self.registration = Some(response);
                self.phase = Phase::Group;
            }
            Phase::Target => {
                let response = self
                    .session
                    .response(origin, datagram, TargetResponse::parse)?;
                if response.result.result != 0 {
                    self.phase = Phase::Faulted;
                    return Err(Error::Rejected(response.result));
                }
                self.target = Some(TargetSelection {
                    board: crate::firmware_files::BoardIdentity {
                        chip: response.chip.map_or(0, |chip| chip.id),
                        board: response.resolved_board_id(),
                    },
                    eeprom: response.reads_eeprom(),
                    cmem: response.device_memory.map(|regions| regions[0]),
                });
                self.phase = if self.policy.platform().bar_size.is_some() {
                    Phase::DeviceInfo
                } else {
                    Phase::Regdb
                };
                self.pending = None;
                return Ok(Some(response));
            }
            Phase::DeviceInfo => {
                let response = self
                    .session
                    .response(origin, datagram, DeviceResponse::parse)?;
                if response.result.result != 0 {
                    self.phase = Phase::Faulted;
                    return Err(Error::Rejected(response.result));
                }
                let expected = self.policy.platform().bar_size.ok_or(Error::WrongBar)?;
                let Ok(bar) = response.bar(expected) else {
                    self.phase = Phase::Faulted;
                    return Err(Error::WrongBar);
                };
                self.bar = Some(bar);
                self.phase = Phase::MapBar;
            }
            _ => self.common_response(origin, datagram, pending)?,
        }
        self.pending = None;
        Ok(None)
    }

    /// Process one correlated reply; a target reply retains its borrowed metadata.
    ///
    /// # Errors
    /// Rejects stale or malformed replies and faults on uncertain publication.
    /// A validated optional calibration rejection is recorded and tolerated.
    pub fn response<'b>(
        &mut self,
        origin: Identity,
        datagram: Datagram<'b>,
    ) -> Result<Option<TargetResponse<'b>>, Error> {
        if matches!(self.phase, Phase::Faulted | Phase::Lost) {
            return Err(Error::WrongPhase(self.phase));
        }
        let result = if self.transfer.is_some() {
            self.file_response(origin, datagram).map(|()| None)
        } else {
            self.control_response(origin, datagram)
        };
        if self.session.status() == qmi_session::Status::Faulted {
            self.phase = Phase::Faulted;
        }
        result
    }

    /// Invalidate this boot on service removal. The group owner must also
    /// invalidate the group barrier under the same platform serialization.
    ///
    /// # Errors
    /// A stale incarnation cannot invalidate this boot.
    pub fn service_lost(&mut self, origin: Identity) -> Result<(), Error> {
        self.session.service_lost(origin)?;
        self.phase = Phase::Lost;
        self.diagnostic_reply = None;
        Ok(())
    }
}

#[cfg(test)]
mod paired_off_tests {
    use super::*;
    use core::cell::Cell;

    fn origins() -> [Identity; 2] {
        [NonZeroU64::MIN, NonZeroU64::MIN.saturating_add(1)].map(|device| Identity {
            boot: transport::BootIdentity {
                device,
                generation: NonZeroU64::MIN,
            },
            endpoint: crate::qmi_session::Endpoint { node: 1, port: 3 },
            incarnation: NonZeroU64::MIN,
        })
    }

    const CHIPS: [ce_hw::Chip; 2] = [ce_hw::Chip::Ipq5332, ce_hw::Chip::Qcn6432];

    #[test]
    fn lost_partner_gate_before_first_off_prevents_either_off() {
        let origins = origins();
        let mut pair = PairedOff::new(origins, CHIPS);
        let issued = Cell::new(0);
        let result = pair.stop(
            || Ok(()),
            |member, _| {
                if member == 0 {
                    Ok(())
                } else {
                    Err("partner gate lost")
                }
            },
            |member, origin| {
                issued.set(issued.get() + 1);
                Ok(Off {
                    origin,
                    chip: CHIPS[member],
                })
            },
        );
        assert_eq!(result, Err(PairOffError::Backend("partner gate lost")));
        assert_eq!(issued.get(), 0);
        assert_eq!(pair.attempted(), [false; 2]);
        assert_eq!(pair.receipts(), [None; 2]);
        assert!(pair.completed().is_none());
        assert_eq!(
            pair.stop(|| Ok(()), |_, _| Ok(()), |_, _| Err("replayed")),
            Err(PairOffError::Faulted)
        );
    }

    #[test]
    fn first_off_can_invalidate_surviving_member_without_replaying() {
        let origins = origins();
        let mut pair = PairedOff::new(origins, CHIPS);
        let partner_open = Cell::new(false);
        let issued = Cell::new(0_u8);
        let result = pair.stop(
            || Ok(()),
            |member, _| {
                if member == 1 && partner_open.get() {
                    Err("PMAC reopened")
                } else {
                    Ok(())
                }
            },
            |member, origin| {
                issued.set(issued.get() | (1 << member));
                partner_open.set(true);
                Ok(Off {
                    origin,
                    chip: CHIPS[member],
                })
            },
        );
        assert_eq!(result, Err(PairOffError::Backend("PMAC reopened")));
        assert_eq!(issued.get(), 1);
        assert_eq!(pair.attempted(), [true, false]);
        assert_eq!(pair.receipts()[0].map(Off::identity), Some(origins[0]));
        assert_eq!(pair.receipts()[1], None);
        partner_open.set(false);
        assert_eq!(
            pair.stop(|| Ok(()), |_, _| Ok(()), |_, _| Err("replayed")),
            Err(PairOffError::Faulted)
        );
        assert!(pair.completed().is_none());
    }

    #[test]
    fn ambiguous_publication_or_foreign_receipt_cannot_start_partner() {
        let origins = origins();
        for foreign in [false, true] {
            let mut pair = PairedOff::new(origins, CHIPS);
            let result = pair.stop(
                || Ok(()),
                |_, _| Ok(()),
                |member, _| {
                    assert_eq!(member, 0);
                    if foreign {
                        Ok(Off {
                            origin: origins[1],
                            chip: CHIPS[1],
                        })
                    } else {
                        Err("lost reply")
                    }
                },
            );
            assert_eq!(
                result,
                Err(if foreign {
                    PairOffError::Foreign
                } else {
                    PairOffError::Backend("lost reply")
                })
            );
            assert_eq!(pair.attempted(), [true, false]);
            assert_eq!(pair.receipts(), [None; 2]);
            assert!(pair.completed().is_none());
        }
    }

    #[test]
    fn success_retains_original_pair_without_reissuing_off()
    -> Result<(), PairOffError<&'static str>> {
        let origins = origins();
        let mut pair = PairedOff::new(origins, CHIPS);
        let checked = Cell::new([false; 2]);
        let receipts = pair.stop(
            || Ok(()),
            |member, _| {
                let mut values = checked.get();
                values[member] = true;
                checked.set(values);
                Ok(())
            },
            |member, origin| {
                assert_eq!(checked.get(), [true; 2]);
                Ok(Off {
                    origin,
                    chip: CHIPS[member],
                })
            },
        )?;
        assert_eq!(receipts.map(Off::identity), origins);
        assert_eq!(pair.completed(), Some(receipts));
        assert_eq!(
            pair.stop(
                || Err("replayed"),
                |_, _| Err("replayed"),
                |_, _| Err("replayed")
            )?,
            receipts
        );
        Ok(())
    }
}
