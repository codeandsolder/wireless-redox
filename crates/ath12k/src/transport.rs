// SPDX-License-Identifier: GPL-2.0-only
//! Native HTC endpoint admission and TX credit ownership.
//!
//! The transport state is owned by one device boot epoch and serialized by
//! its caller. No lock is held by a prepared send token: the caller can map
//! DMA and publish a CE descriptor outside the transport lock. Publish
//! consumes credits, cancellation returns them. DMA completion alone never
//! returns HTC credits. A new boot identity requires actual device quiescence.

mod ap_power;
mod ppe_route;
mod tpc;
mod tx_monitor;
pub use ap_power::ApPowerStep;
pub use tpc::TpcSample;
pub use tx_monitor::{TxMonitorFrame, TxMonitorProgress, TxMonitorPublication, TxMonitorStep};

use crate::{
    broadcast_ttlm,
    clock_telemetry::{self, MloOffset, Origin, ReceivedOffset, ReceivedSnapshot},
    dp_lmac, dynamic_link,
    htc::{self, ConnectRequest, ConnectResponse, Endpoint, Header, Ready, Service, Trailer},
    htt, key_program, mgmt_tx, peer,
    qmi_wlan::{Configuration, Route, RouteError},
    regulatory, regulatory_policy,
    sawf::{self, class_owner as sawf_class, peer_owner as sawf_peer, queue_owner as sawf_queue},
    scan, smps_control as smps, spatial_reuse_control as sr_control, twt_dialog, ul_ofdma, vdev,
    wmi, wmi_calibration, wmi_dfs, wmi_echo, wmi_init, wmi_key, wmi_mgmt, wmi_peer, wmi_regulatory,
    wmi_startup, wmi_vdev, wsi_load,
};
use core::{
    num::{NonZeroU16, NonZeroU64},
    ops::DerefMut,
};
use twt_dialog::owner as twt_owner;
use wireless_ieee80211::channel::Band;
use wireless_mac80211::{
    rx_security::Keys,
    service_policy::{
        Authority as ServiceAuthority, Operation as ServiceOperation,
        OperationKind as ServiceOperationKind, Slot as ServiceSlot,
    },
    twt::{Authority as TwtAuthority, Completion as TwtCompletion, Slot as TwtSlot},
};

mod ap_removal;
mod link_query;
mod peer_link_priority;
pub mod temperature;

/// Identity supplied by the owning device lifecycle. Each device identifier
/// must be unique among live devices; generations must never be reused
/// while tokens from an older generation still exist.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct BootIdentity {
    /// Non-repeating identity of the physical device.
    pub device: NonZeroU64,
    /// Generation of the device boot.
    pub generation: NonZeroU64,
}

/// Physical radio within an acknowledged firmware boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Radio {
    /// Device and boot incarnation owning the radio.
    pub boot: BootIdentity,
    /// Firmware physical device identifier.
    pub firmware_pdev: u32,
}

/// Firmware virtual device qualified by its radio and host incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VifTarget {
    /// Physical radio owning the virtual interface.
    pub radio: Radio,
    /// Firmware-local virtual device identifier.
    pub vdev: u32,
    /// Host VIF incarnation, even when the firmware vdev number is reused.
    pub incarnation: NonZeroU64,
}

/// Transport validation, resource admission, or firmware lifecycle failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Initial HTC readiness information is invalid.
    InvalidReady,
    /// Virtual device lifecycle validation failed.
    Vdev(vdev::Error),
    /// Peer lifecycle validation failed.
    Peer(peer::Error),
    /// Original PPE port/peer route authorization was rejected.
    PpeRoute(crate::ppe_direct_switch::Error),
    /// Per-peer link policy admission or publication failed.
    PeerLinkPriority(crate::peer_link_priority::Error),
    /// Peer mapping observation has an invalid wire schema.
    PeerLinkObservation(crate::peer_link_priority::observation::Error),
    /// Dynamic link command ownership or wire validation failed.
    DynamicLink(dynamic_link::Error),
    /// Spatial-reuse publication or authorization was rejected.
    SpatialReuse(sr_control::Error),
    /// Original WSI topology publication was rejected.
    WsiLoad(wsi_load::Error),
    /// Original SMPS control authorization or ownership was rejected.
    Smps(smps::Error),
    /// Original AP broadcast mapping reservation or publication failed.
    BroadcastTtlm(broadcast_ttlm::Error),
    /// Experimental manual UL trigger ownership or authorization failed.
    UlOfdma(ul_ofdma::Error),
    /// The operation requires the shared group peer registry.
    PeerRegistryRequired,
    /// Dependent peer ownership prevents the requested interface operation.
    DependentPeers,
    /// Firmware WMI readiness decoding or validation failed.
    WmiReady(wmi_startup::Error),
    /// Primary WMI capability discovery or resource selection failed.
    WmiDiscovery(wmi_init::Error),
    /// Extended firmware regulatory event failed validation.
    Regulatory(wmi_regulatory::Error),
    /// Country transaction or scan-list ownership failed.
    RegulatoryState(regulatory::Error),
    /// Original hardware scan lifecycle or wire validation failed.
    Scan(scan::Error),
    /// Original key programming transaction failed.
    Key(key_program::Error),
    /// The original SoC-wide SAWF class transaction was rejected.
    SawfClass(sawf_class::Error),
    /// A relative SAWF latency transaction was rejected.
    SawfLatency(sawf_peer::Error),
    /// A peer-wide SAWF mapping transaction was rejected.
    SawfQueue(sawf_queue::Error),
    /// The original TWT event stream could not be validated.
    Twt(twt_dialog::Error),
    /// A firmware radar report could not be routed unambiguously.
    Radar(wmi_dfs::Error),
    /// A temperature event did not contain one complete temperature record.
    TemperatureRecord,
    /// Calibration-version response or correlation failed.
    CalibrationVersion(wmi_calibration::Error),
    /// Original hardware-link group setup or completion failed.
    MloSetup(crate::wmi_mlo_setup::Error),
    /// Original echo wire or reservation validation failed.
    Echo(wmi_echo::Error),
    /// Management RX event validation failed.
    ManagementRx(wmi_mgmt::Error),
    /// Management TX command or completion validation failed.
    ManagementTx(mgmt_tx::Error),
    /// WMI initialization has already established the radio.
    RadioAlreadyReady,
    /// The firmware has not acknowledged WMI initialization.
    RadioNotReady,
    /// The admitted AP profile has no representable 2.4 GHz power or chain settings.
    ApPower,
    /// Original discovery did not advertise the TSF/QTimer capture service.
    SnapshotUnsupported,
    /// HTT version negotiation has not completed.
    HttNotReady,
    /// Required firmware ring commands have not been published.
    LmacNotReady,
    /// A different monitor VDEV owns the published capture filter.
    MonitorOwned,
    /// A monitor filter request is already reserved for publication.
    MonitorBusy,
    /// Cookie table validation or initialization failed.
    CookieTables(crate::cookie_hw::Error),
    /// Firmware ring setup has already started.
    LmacAlreadyStarted,
    /// Original TX-monitor rings already bound in this boot.
    TxMonitorAlreadyStarted,
    /// Original TX-monitor inventory or setup is incomplete.
    TxMonitorNotReady,
    /// A TX-monitor command is already reserved.
    TxMonitorBusy,
    /// TX-monitor filter wire validation failed.
    TxMonitorWire(crate::tx_monitor::Error),
    /// The initialized radio plan does not match the acknowledged plan.
    WrongRadioPlan,
    /// The idle link descriptor inventory does not match the radio.
    WrongIdleList,
    /// The REO lookup inventory does not match the radio.
    WrongReoLookup,
    /// HTT version negotiation has already completed.
    HttAlreadyReady,
    /// The original firmware did not advertise UMAC recovery.
    UmacRecoveryUnsupported,
    /// Recovery setup belongs to a different physical member.
    UmacRecoveryWrongChip,
    /// A recovery mailbox has already been published for this firmware boot.
    UmacRecoveryAlreadyPublished,
    /// A start does not name this boot's published recovery mailbox.
    UmacRecoverySetupMismatch,
    /// A recovery start serial was already published or is stale.
    UmacRecoveryStartReplay,
    /// HTT version request or response validation failed.
    HttVersion(htt::Error),
    /// An HTT firmware event could not be decoded.
    HttEvent(htt::Error),
    /// HTT ring setup encoding or validation failed.
    HttSetup(htt::Error),
    /// The firmware HTT version is incompatible with this transport.
    UnsupportedHttVersion(htt::Version),
    /// The requested number of WMI services exceeds supported endpoints.
    InvalidWmiCount,
    /// The initial distribution of HTC credits overflowed.
    CreditAllocationOverflow,
    /// A service identifier or endpoint association is invalid.
    InvalidService,
    /// The requested service already has an endpoint binding.
    ServiceAlreadyBound,
    /// The firmware-assigned endpoint is already bound.
    EndpointAlreadyBound,
    /// The endpoint has no installed service binding.
    UnboundEndpoint,
    /// The payload exceeds the negotiated message size.
    MessageTooLong,
    /// The endpoint has insufficient credits for this frame.
    NoCredits {
        /// Credits required by the complete encoded transmission.
        required: u32,
        /// Credits currently available to this endpoint.
        available: u32,
    },
    /// A credit report or cancellation would overflow accounting.
    CreditOverflow,
    /// The operation or receive packet belongs to another device boot.
    WrongBoot,
    /// Reservation accounting or operation identity is inconsistent.
    InvalidReservation,
    /// The control lane is not in the required phase.
    ControlState,
    /// A mandatory service has not been connected.
    MissingService,
    /// The monotonic control operation sequence is exhausted.
    SerialExhausted,
    /// The firmware service-to-pipe route is invalid.
    Route(RouteError),
    /// The packet arrived on an unexpected copy-engine pipe.
    WrongPipe,
    /// The received or encoded frame length is inconsistent.
    FrameLength,
    /// HTC frame or control message decoding failed.
    Wire(htc::Error),
}

impl From<regulatory::Error> for Error {
    fn from(error: regulatory::Error) -> Self {
        Self::RegulatoryState(error)
    }
}
impl From<wmi_regulatory::Error> for Error {
    fn from(error: wmi_regulatory::Error) -> Self {
        Self::Regulatory(error)
    }
}

impl From<wmi_mgmt::Error> for Error {
    fn from(error: wmi_mgmt::Error) -> Self {
        Self::ManagementRx(error)
    }
}
impl From<mgmt_tx::Error> for Error {
    fn from(error: mgmt_tx::Error) -> Self {
        Self::ManagementTx(error)
    }
}

impl From<key_program::Error> for Error {
    fn from(error: key_program::Error) -> Self {
        Self::Key(error)
    }
}
impl From<wmi_key::Error> for Error {
    fn from(error: wmi_key::Error) -> Self {
        Self::Key(error.into())
    }
}

impl From<scan::Error> for Error {
    fn from(error: scan::Error) -> Self {
        Self::Scan(error)
    }
}

impl From<vdev::Error> for Error {
    fn from(error: vdev::Error) -> Self {
        Self::Vdev(error)
    }
}

impl From<peer::Error> for Error {
    fn from(error: peer::Error) -> Self {
        Self::Peer(error)
    }
}

impl From<htc::Error> for Error {
    fn from(error: htc::Error) -> Self {
        Self::Wire(error)
    }
}

/// The negotiated service and physical copy-engine pipe mapping. Mapping
/// must have succeeded before this connection is installed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Firmware service carried by the endpoint.
    pub service: Service,
    /// Maximum negotiated message payload length in bytes.
    pub max_message: u16,
    /// Physical copy-engine transmit pipe.
    pub tx_pipe: u8,
    /// Physical copy-engine receive pipe.
    pub rx_pipe: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct State {
    binding: Option<Binding>,
    available: u32,
    reserved: u32,
    sequence: u8,
}

const WMI_SERVICES: [Service; 3] = [Service::WMI, Service::WMI_MAC1, Service::WMI_MAC2];

/// Observable control-lane publication and response state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlPhase {
    /// Mandatory service connections are still being established.
    Connecting,
    /// A command is reserved but has not reached the firmware.
    Prepared,
    /// A published command is awaiting its response.
    Awaiting,
    /// Service traffic is admitted, subject to runtime initialization gates.
    Running,
    /// The original firmware acknowledged terminal HTC suspension.
    /// No new commands may publish; this is not a physical DMA fence.
    Suspended,
    /// Original MLO teardown acknowledged; only terminal suspension may follow.
    MloTornDown,
    /// Control traffic is permanently closed for this boot.
    Faulted,
}

/// Exact identity of one control operation in a device boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlTicket {
    boot: BootIdentity,
    serial: NonZeroU64,
}

impl ControlTicket {
    /// Original device boot, not a recyclable firmware ID.
    #[must_use = "correlate the original firmware boot"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Monotonic sequence within that boot.
    #[must_use = "retain the original ingress order"]
    pub const fn sequence(self) -> u64 {
        self.serial.get()
    }
}

/// Radio-wide TWT configuration, scoped to the original firmware boot.
///
/// The wire result has no command generation. A published enable/disable
/// selector cannot be reused until a producer fence is qualified. A boot
/// retirement provides that boundary; timeout alone does not.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TwtRadioPhase {
    /// No enable has been published in this boot.
    Inactive,
    /// Original command reserved, not yet visible to firmware.
    Prepared {
        /// Exact host publication identity.
        ticket: ControlTicket,
        /// Enable rather than disable.
        enable: bool,
    },
    /// Published and awaiting its original result.
    Awaiting {
        /// Exact published operation.
        ticket: ControlTicket,
        /// Enable rather than disable.
        enable: bool,
    },
    /// Timeout or nonzero result, with original operation retained.
    Uncertain {
        /// Exact unresolved operation.
        ticket: ControlTicket,
        /// Enable rather than disable.
        enable: bool,
    },
    /// A matching enable success was received.
    Enabled,
    /// A matching disable success was received. No selector reuse without
    /// fencing the original producer and delivery stream.
    Retired,
}

impl TwtRadioPhase {
    fn reserved(self, expected: ControlTicket) -> bool {
        matches!(self, Self::Prepared { ticket, .. } if ticket == expected)
    }

    const fn retire(self, published: bool) -> Self {
        match self {
            Self::Prepared { ticket, enable } => {
                if published {
                    Self::Awaiting { ticket, enable }
                } else if enable {
                    Self::Inactive
                } else {
                    Self::Enabled
                }
            }
            _ => self,
        }
    }

    const fn observe(self, event: twt_dialog::RadioEvent) -> Self {
        match self {
            Self::Awaiting { ticket, enable } | Self::Uncertain { ticket, enable }
                if enable == event.enable =>
            {
                if event.status != 0 {
                    Self::Uncertain { ticket, enable }
                } else if enable {
                    Self::Enabled
                } else {
                    Self::Retired
                }
            }
            _ => self,
        }
    }
}

/// Exact published monitor activation, not just a reusable VDEV ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaptureRoute {
    /// Live monitor interface at publication.
    pub target: VifTarget,
    /// Unique CE publication identity, even after reactivating the same VDEV.
    pub publication: ControlTicket,
}

/// Last published PPDU subscription intent on an exact original radio.
/// This is a CE publication receipt, not a firmware ACK or a guarantee
/// that all requested report types are produced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PpduSubscription {
    /// Original acknowledged radio.
    pub radio: Radio,
    /// Original requested 16-bit TLV mask; zero disables subscription.
    pub tags: u16,
    /// Exact CE publication identity.
    pub publication: ControlTicket,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operation {
    Connect {
        service: Service,
        pipes: (u8, u8),
    },
    Setup,
    WmiInit(wmi_init::Plan),
    MloSetup(crate::wmi_mlo_setup::Setup),
    MloReady(crate::wmi_mlo_setup::Ready),
    MloTeardown(crate::wmi_mlo_setup::Teardown),
    HttVersion {
        endpoint: Endpoint,
        metadata: htt::MetadataVersion,
    },
    UmacRecoverySetup(htt::umac_recovery::Setup),
    UmacRecoveryStart(htt::umac_recovery::Start),
    LmacSetup(dp_lmac::Step),
    PpduStats {
        radio: Radio,
        tags: u16,
    },
    DfsOffload,
    CalibrationVersion,
    PdevSuspend,
    MonitorFilter(dp_lmac::MonitorMode),
    TxMonitor(tx_monitor::Action),
    Country {
        host: regulatory::HostRevision,
        phy: u32,
        country: wmi_regulatory::Country,
    },
    ScanBatch {
        host: regulatory::HostRevision,
        program: ControlTicket,
        revision: regulatory::Revision,
        next: usize,
    },
    ScanStart {
        identity: scan::Identity,
        program: ControlTicket,
    },
    ScanStop(scan::Identity),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Command {
    ticket: ControlTicket,
    operation: Operation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Lane {
    Connecting,
    Prepared(Command),
    Awaiting(Command),
    Running,
    Suspended(ControlTicket),
    MloTornDown,
    Faulted,
}

/// Complete encoded control frame and its unique publication reservation.
///
/// The adapter maps these bytes, then transfers the reservation and mapped
/// packet together to CE. Cancellation is only valid before publication.
#[derive(Debug)]
pub struct CommandFrame<const N: usize, T = ControlTicket> {
    frame: [u8; N],
    reservation: Reservation,
    ticket: T,
}

/// Encoded HTC service connection or setup-complete command.
pub type ControlFrame = CommandFrame<20>;
/// Encoded WMI initialization command with HTC header.
pub type InitFrame = CommandFrame<{ wmi_init::INIT_BYTES + 8 }>;
/// Encoded HTT version negotiation request.
pub type HttVersionFrame = CommandFrame<16>;
/// Encoded original HTT PPDU subscription command.
pub type PpduStatsFrame = CommandFrame<12>;
/// Encoded one-time UMAC recovery mailbox setup, including the HTC header.
pub type UmacRecoveryFrame = CommandFrame<{ htt::umac_recovery::SETUP_BYTES + 8 }>;
/// Encoded firmware-initiated paired recovery start.
pub type UmacRecoveryStartFrame = CommandFrame<12>;
/// Encoded firmware ring setup command.
pub type LmacFrame = CommandFrame<{ dp_lmac::MAX_COMMAND_BYTES + 8 }>;
/// Original PDEV DFS offload enable command.
pub type DfsOffloadFrame = CommandFrame<20>;
/// Radio-wide TWT configuration and exact CE reservation.
pub type TwtRadioFrame = CommandFrame<84>;
/// Encoded original SoC-wide SAWF class create/disable command.
pub type SawfClassFrame = CommandFrame<{ sawf::CLASS_BYTES + 8 }, sawf_class::Ticket>;
/// Encoded original relative peer latency command.
pub type SawfLatencyFrame = CommandFrame<{ sawf::LATENCY_BYTES + 8 }, sawf_peer::Ticket>;
/// Encoded SAWF peer-wide HTT command.
pub type SawfQueueFrame = CommandFrame<16, sawf_queue::Ticket>;
/// Exact mapped dialog command and CE publication ticket.
pub type TwtDialogFrame = CommandFrame<{ twt_dialog::MAX_BYTES + 8 }>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TwtPrepared {
    ticket: ControlTicket,
    submission: twt_owner::Submission,
}

// Keep the exact original peer/VIF only while firmware may own an
// agreement. The operation tombstone outlives that physical ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TwtRoute {
    vif: VifTarget,
    link: peer::LinkId,
}

impl TwtRoute {
    const fn from_submission(submission: &twt_owner::Submission) -> Self {
        let route = submission.binding().route();
        Self {
            vif: route.spec.vif,
            link: route.link,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct TwtUse {
    used: u8,
    live: Option<TwtRoute>,
}

impl TwtUse {
    const EMPTY: Self = Self {
        used: 0,
        live: None,
    };
}

#[derive(Clone, Copy, Debug)]
struct TwtCommit {
    ticket: ControlTicket,
    handle: u8,
    mask: u8,
    epoch: NonZeroU64,
    route: TwtRoute,
}

/// Encoded optional `SoC` calibration-version query.
pub type CalibrationVersionFrame = CommandFrame<20>;
/// Country selection and its exact response reservation.
pub type CountryFrame = CommandFrame<28>;

/// One encoded WMI command in caller-owned scratch storage. No key material
/// is retained in this frame metadata.
#[derive(Debug)]
pub struct ScratchFrame<T> {
    reservation: Reservation,
    ticket: T,
    bytes: usize,
}
impl<T: Copy> ScratchFrame<T> {
    /// Original command ticket.
    #[must_use = "retain the original publication ticket"]
    pub const fn ticket(&self) -> T {
        self.ticket
    }
    /// Encoded WMI payload length in the original scratch storage.
    #[must_use = "map only the encoded extent"]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
    /// Transfer the exact HTC reservation to CE.
    #[must_use = "publish or cancel the scan-list reservation"]
    pub const fn into_reservation(self) -> Reservation {
        self.reservation
    }
}

/// Original manual trigger frame and its retained transaction identity.
pub type UlOfdmaFrame = CommandFrame<{ ul_ofdma::MAX_BYTES + 8 }, ul_ofdma::Ticket>;

/// Encoded spatial-reuse command and optional original update-stage identity.
pub type SpatialReuseFrame = CommandFrame<36, Option<sr_control::StageTicket>>;
/// Exact absolute WSI topology-load publication.
pub type WsiLoadFrame = CommandFrame<{ wsi_load::BYTES + 8 }, wsi_load::Ticket>;
/// Encoded WMI echo and its original boot-bound wire cookie.
pub type EchoFrame = CommandFrame<{ wmi_echo::COMMAND_BYTES + 8 }, wmi_echo::Ticket>;
/// Original firmware SMPS parameter command and controller ticket.
pub type SmpsPolicyFrame = CommandFrame<28>;
/// Original peer MIMO-PS projection and mapped HTC reservation.
pub type SmpsPeerFrame = CommandFrame<36>;
/// Encoded regulatory scan-list or hardware scan-start command.
pub type ScanFrame<T = ControlTicket> = ScratchFrame<T>;
/// Encoded key command; the caller must erase its original sensitive scratch.
pub type KeyFrame = ScratchFrame<wmi_key::Ticket>;
/// Encoded WMI management command retaining the independent MPDU identity.
pub type ManagementFrame = ScratchFrame<mgmt_tx::Identity>;

/// Encoded timing capture action and exact target, not a response ticket.
pub type ClockSnapshotFrame =
    CommandFrame<{ clock_telemetry::SNAPSHOT_COMMAND_BYTES + 8 }, VifTarget>;

/// Encoded virtual device lifecycle command.
pub type VdevFrame = CommandFrame<{ wmi_vdev::MAX_COMMAND_BYTES + 8 }, vdev::Ticket>;
/// Variable-length firmware beacon template with exact VDEV publication ticket.
pub type BeaconFrame = ScratchFrame<vdev::Ticket>;
/// Encoded peer creation, association, or deletion command.
pub type PeerFrame = ScratchFrame<peer::Ticket>;
/// Encoded original PPE peer-route command and its transport ticket.
pub type PpeRouteFrame = CommandFrame<{ crate::ppe_direct_switch::PEER_ROUTE_BYTES + 8 }>;

impl<const N: usize, T: Copy> CommandFrame<N, T> {
    /// Complete header and payload bytes to map for transmission.
    #[must_use = "map the complete encoded frame before transferring its reservation"]
    pub fn bytes(&self) -> &[u8] {
        &self.frame[..8 + usize::from(self.reservation.header.payload_len)]
    }

    /// Operation identity associated with this prepared frame.
    #[must_use = "correlate a response timeout to this exact operation"]
    pub const fn ticket(&self) -> T {
        self.ticket
    }

    /// Transfer the unique reservation to the publication owner.
    #[must_use = "publish the mapped frame or cancel this reservation"]
    pub const fn into_reservation(self) -> Reservation {
        self.reservation
    }
}

// Single-use authorization to advance the command lane at a successful
// CE publication, retained with the validated batch until its commit.
struct ValidatedCommand(Command);

#[derive(Default)]
pub(crate) struct Publication {
    credits: [u32; htc::ENDPOINT_COUNT as usize],
    command: Option<ValidatedCommand>,
    key: Option<wmi_key::Ticket>,
    echo: Option<wmi_echo::Ticket>,
    tpc: bool,
    vdevs: vdev::Publications,
    capture_invalidated: bool,
    twt_radio: Option<ControlTicket>,
    twt_dialog: Option<TwtCommit>,
    scope: Option<Scope>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SawfTicket {
    Class(sawf_class::Ticket),
    Latency(sawf_peer::Ticket),
    Queue(sawf_queue::Ticket),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LinkCommand {
    Query(NonZeroU64),
    Removal(dynamic_link::ap_removal::ApRemovalTicket),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Purpose {
    Service,
    Echo(wmi_echo::Ticket),
    Tpc,
    Startup(ControlTicket),
    Monitor(ControlTicket),
    TxMonitor(ControlTicket),
    Scan(ControlTicket),
    Key(NonZeroU64),
    Link(LinkCommand),
    Management(mgmt_tx::Identity),
    Vdev {
        ticket: vdev::Ticket,
        delete: bool,
        rf: bool,
        management_drain: bool,
    },
    Peer(peer::Ticket),
    PpeRoute(ControlTicket),
    PeerLinkPriority(ControlTicket),
    BroadcastTtlm {
        target: VifTarget,
        serial: NonZeroU64,
        vdev_revision: u64,
    },
    ClockSnapshot(VifTarget),
    ApSetup {
        target: VifTarget,
        program: NonZeroU64,
    },
    UlOfdma(NonZeroU64),
    TwtRadio(ControlTicket),
    TwtDialog(ControlTicket),
    Sawf(SawfTicket),
    WsiLoad(wsi_load::Ticket),
    SpatialReuse {
        vdev_revision: u64,
        rf: bool,
    },
    Smps(ControlTicket),
}

/// Exactly one borrowed publication authority may be active at a time.
/// The CE batch must contain only that original reservation. Completion
/// remains recorded until the enclosing authority has consumed its receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scope {
    Wsi(wsi_load::Ticket),
    PpeRoute(ControlTicket),
    PeerPriority(ControlTicket),
    Twt(ControlTicket),
    Sawf(SawfTicket),
    Smps(ControlTicket),
    Link {
        command: LinkCommand,
        revision: u64,
        epoch: Option<NonZeroU64>,
    },
}

impl Scope {
    const fn purpose(self) -> Purpose {
        match self {
            Self::Wsi(ticket) => Purpose::WsiLoad(ticket),
            Self::PpeRoute(ticket) => Purpose::PpeRoute(ticket),
            Self::PeerPriority(ticket) => Purpose::PeerLinkPriority(ticket),
            Self::Twt(ticket) => Purpose::TwtDialog(ticket),
            Self::Sawf(ticket) => Purpose::Sawf(ticket),
            Self::Smps(ticket) => Purpose::Smps(ticket),
            Self::Link { command, .. } => Purpose::Link(command),
        }
    }

    const fn required(purpose: Purpose) -> bool {
        matches!(
            purpose,
            Purpose::WsiLoad(_)
                | Purpose::PpeRoute(_)
                | Purpose::PeerLinkPriority(_)
                | Purpose::TwtDialog(_)
                | Purpose::Sawf(_)
                | Purpose::Smps(_)
                | Purpose::Link(_)
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ScopedPublication {
    Armed(Scope),
    Committed(Scope),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SmpsKind {
    Policy(smps::Ticket),
    Peer {
        original: peer::Resolved,
        revision: u64,
        selection: wireless_mac80211::smps::Selection,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SmpsPrepared {
    ticket: ControlTicket,
    target: VifTarget,
    vdev_revision: u64,
    kind: SmpsKind,
}

/// A unique prepublication reservation, independent of packet/DMA ownership.
///
/// The caller keeps this token with the pending packet and must publish or
/// cancel exactly once. Discarding it is valid only after the entire boot
/// epoch has been quiesced and abandoned.
#[derive(Debug)]
#[must_use = "publish or cancel the prepared transmission"]
pub struct Reservation {
    boot: BootIdentity,
    header: Header,
    credits: u32,
    purpose: Purpose,
    radar_revision: u32,
}

impl Reservation {
    /// Header to encode before DMA mapping.
    #[must_use = "encode this header in the DMA-owned packet before publication"]
    pub const fn header(&self) -> Header {
        self.header
    }

    /// Number of HTC credits reserved by this transmission.
    #[must_use = "the credit count describes the pending firmware resource use"]
    pub const fn credits(&self) -> u32 {
        self.credits
    }

    /// VIF whose original management DMA owners must retire before publication.
    #[must_use = "validate dependent packet owners at the CE doorbell"]
    pub const fn management_drain_target(&self) -> Option<VifTarget> {
        match self.purpose {
            Purpose::Vdev {
                ticket,
                management_drain: true,
                ..
            } => Some(ticket.target()),
            _ => None,
        }
    }

    /// Exact class transaction retaining the global class owner.
    #[must_use = "cancel or publish with the original class owner"]
    pub const fn sawf_class_ticket(&self) -> Option<sawf_class::Ticket> {
        match self.purpose {
            Purpose::Sawf(SawfTicket::Class(ticket)) => Some(ticket),
            _ => None,
        }
    }

    /// Exact peer latency transaction retaining the original relative owner.
    #[must_use = "cancel or publish with the original relative owner"]
    pub const fn sawf_latency_ticket(&self) -> Option<sawf_peer::Ticket> {
        match self.purpose {
            Purpose::Sawf(SawfTicket::Latency(ticket)) => Some(ticket),
            _ => None,
        }
    }

    /// Exact peer-wide queue transaction retaining the original owner.
    #[must_use = "cancel or publish with the original queue owner"]
    pub const fn sawf_queue_ticket(&self) -> Option<sawf_queue::Ticket> {
        match self.purpose {
            Purpose::Sawf(SawfTicket::Queue(ticket)) => Some(ticket),

            _ => None,
        }
    }

    /// Exact WSI owner reservation carried by this original mapped command.
    #[must_use = "retire the original topology reservation with the transport"]
    pub const fn wsi_load_ticket(&self) -> Option<wsi_load::Ticket> {
        match self.purpose {
            Purpose::WsiLoad(ticket) => Some(ticket),
            _ => None,
        }
    }

    pub(crate) const fn broadcast_ttlm_ticket(&self) -> Option<ControlTicket> {
        match self.purpose {
            Purpose::BroadcastTtlm { serial, .. } => Some(ControlTicket {
                boot: self.boot,
                serial,
            }),
            _ => None,
        }
    }

    pub(crate) const fn management_identity(&self) -> Option<mgmt_tx::Identity> {
        match self.purpose {
            Purpose::Management(identity) => Some(identity),
            _ => None,
        }
    }

    pub(crate) const fn ul_ofdma_generation(&self) -> Option<NonZeroU64> {
        match self.purpose {
            Purpose::UlOfdma(generation) => Some(generation),
            _ => None,
        }
    }

    pub(crate) const fn peer_ticket(&self) -> Option<peer::Ticket> {
        match self.purpose {
            Purpose::Peer(ticket) => Some(ticket),
            _ => None,
        }
    }
}

/// Return the token to its caller when the retirement was rejected, so a
/// wrong device/epoch cannot destroy another device's reservation.
#[derive(Debug)]
pub struct RetirementError {
    /// Reason publication or cancellation was rejected.
    pub reason: Error,
    /// Original reservation returned intact to its owner.
    pub reservation: Reservation,
}

struct ValidatedRetirement {
    command: Option<Command>,
    key: Option<wmi_key::Ticket>,
    vdev: Option<vdev::Validated>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Retirement {
    Published,
    Cancelled,
}

impl Retirement {
    const fn from_publication(published: bool) -> Self {
        if published {
            Self::Published
        } else {
            Self::Cancelled
        }
    }
}

/// Original management RX data and ancillary records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagementRx<'a> {
    /// Exact firmware radio owning the original frame.
    pub radio: Radio,
    /// Metadata and borrowed MPDU extent.
    pub received: wmi_mgmt::Received<'a>,
    /// Validated AP countdown records at probe-request ingress. Invalid
    /// ancillary metadata is reported independently of MPDU delivery.
    pub removals: Result<Option<dynamic_link::group_probe::ProbeRecords<'a>>, dynamic_link::Error>,
    /// Transmit pipe to poll after dispatch.
    pub poll_tx_pipe: u8,
}

/// A validated receive event borrowed from the synchronized CE buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Inbound<'a> {
    /// Credit report consumed without a protocol payload.
    Credits,
    /// Validated non-service HTC control notification.
    Control(htc::Control<'a>),
    /// Successful service connection.
    Connected {
        /// Firmware-assigned endpoint.
        endpoint: Endpoint,
        /// Newly connected service.
        service: Service,
    },
    /// Payload on a negotiated service endpoint.
    Service {
        /// Endpoint on which the packet arrived.
        endpoint: Endpoint,
        /// Service owning the payload.
        service: Service,
        /// Payload borrowed from the synchronized receive buffer.
        payload: &'a [u8],
        /// Transmit pipe to poll for completion progress.
        poll_tx_pipe: u8,
    },
    /// Validated regulatory event on the original primary WMI service.
    Regulatory {
        /// Value-only event identity and firmware status.
        notice: wmi_regulatory::Notice,
        /// Complete validated payload containing the rule arrays.
        payload: &'a [u8],
        /// Transmit pipe to poll for completion progress.
        poll_tx_pipe: u8,
    },
    /// Echo event consumed by the original transport.
    Echo {
        /// Matching published receipt, absent for stale/unmatched replies.
        receipt: Option<wmi_echo::Receipt>,
        /// Transmit pipe to poll after consumption.
        poll_tx_pipe: u8,
    },
    /// Calibration-version report retained by the original transport.
    CalibrationVersion {
        /// Transmit pipe to poll after consumption.
        poll_tx_pipe: u8,
    },
    /// Unsequenced radar observation from the original acknowledged radio.
    Radar {
        /// Boot/PDEV-qualified observation.
        observation: wmi_dfs::Observation,
        /// Original ingress delivery receipt; RF publication remains gated
        /// until the upper owner processes every pending receipt.
        receipt: wmi_dfs::Receipt,
        /// Transmit pipe to poll after delivery.
        poll_tx_pipe: u8,
    },
    /// Exact firmware scan notification, including nonterminal progress.
    Scan {
        /// Original scan operation and correlated update.
        receipt: scan::Receipt,
        /// Transmit pipe to poll for completion progress.
        poll_tx_pipe: u8,
    },
    /// AP-wide removal observation stamped before deferred dispatch.
    ApRemovalCountdown {
        /// Original AP removal command and raw countdown.
        stamp: dynamic_link::ap_removal::ApRemovalStamp,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Stamped query report from the original serialized WMI ingress.
    LinkQueryReport {
        /// Exact query whose original report is retained by the transport.
        stamp: dynamic_link::ReportStamp,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Exact firmware key programming response.
    Key {
        /// Original key operation and terminal firmware status.
        receipt: wmi_key::Receipt,
        /// Transmit pipe to poll for completion progress.
        poll_tx_pipe: u8,
    },
    /// Validated management receive event. Still requires native MAC admission.
    ManagementRx(ManagementRx<'a>),
    /// Validated management TX completion, not yet retired from the MPDU table.
    ManagementTx {
        /// Exact firmware completion.
        completion: mgmt_tx::Completion,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Original AP broadcast mapping timer observation, not a command ACK.
    BroadcastTtlm {
        /// Exact original AP incarnation and decoded report.
        report: broadcast_ttlm::RoutedReport,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Original TWT event, validated on the acknowledged boot and WMI route.
    /// The original packet is retained for complete dialog parameter decoding;
    /// no current peer generation or agreement is inferred from its wire ID.
    Twt {
        /// Physical radio owning the original WMI stream.
        radio: Radio,
        /// Complete validated event bytes.
        payload: &'a [u8],
        /// Exact stamped original dialog observation, if representable
        /// in the independently recovered Wave7 result grammar.
        observation: Option<twt_owner::Observation>,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Unsequenced peer mapping telemetry, never a command receipt.
    PeerLinkObservation {
        /// Exact original acknowledged WMI radio.
        radio: Radio,
        /// Raw event identity, without inferred peer or VDEV generation.
        record: crate::peer_link_priority::observation::Record,
        /// Transmit pipe to poll after delivery.
        poll_tx_pipe: u8,
    },
    /// Unsequenced beacon transmission observation, not a lifecycle receipt.
    BeaconStatus {
        /// Status qualified by the current AP incarnation.
        observation: crate::wmi_beacon::Observation,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Matched virtual device lifecycle event.
    Vdev {
        /// Exact lifecycle completion and its operation identity.
        receipt: vdev::Receipt,
        /// Transmit pipe to poll after handling the event.
        poll_tx_pipe: u8,
    },
    /// Matched peer lifecycle notification.
    Peer {
        /// Validated peer operation receipt.
        receipt: peer::Receipt,
        /// Transmit pipe to poll, if the event used an HTC endpoint.
        poll_tx_pipe: Option<u8>,
    },
    /// Original SAWF queue report stamped at ingress before deferred work.
    SawfQueue {
        /// Boot- and receive-order-qualified report.
        observation: sawf_queue::Observation,
        /// Original transmit pipe to poll, if delivered through HTC.
        poll_tx_pipe: Option<u8>,
    },
    /// Dynamic queue geometry attached to the original mapped peer during
    /// ingress; no class or shared service acceptance is inferred.
    SawfDynamic {
        /// Original peer incarnation selected under the ingress lock.
        link: peer::LinkId,
        /// Parsed queue geometry.
        mapping: sawf::DynamicMap,
        /// Transmit pipe to poll, if delivered through HTC.
        poll_tx_pipe: Option<u8>,
    },
    /// Original timing report, independently bound to this transport's boot.
    /// A malformed report is local to telemetry, not a lifecycle fault.
    MloOffset {
        /// Raw timing evidence or its exact decoding error.
        report: Result<ReceivedOffset, clock_telemetry::Error>,
        /// Transmit pipe to poll when the notification used HTC.
        poll_tx_pipe: Option<u8>,
    },
    /// Original WMI snapshot, not a VDEV command receipt or a clock sample.
    ClockSnapshot {
        /// Raw snapshot evidence or its local decoding error.
        report: Result<ReceivedSnapshot, clock_telemetry::Error>,
        /// Transmit pipe to poll after delivery.
        poll_tx_pipe: u8,
    },
    /// Original PPDU indication on either HTT ingress path. Even malformed
    /// optional telemetry retains its original packet and independent
    /// transport credit disposition; it never completes a TX owner.
    Ppdu {
        /// Exact original message, including any transport suffix.
        bytes: &'a [u8],
        /// Checked report header or diagnostic framing failure.
        header: Result<crate::ppdu_telemetry::Header, crate::ppdu_telemetry::Error>,
        /// Transmit pipe to poll when delivered through HTC.
        poll_tx_pipe: Option<u8>,
    },
    /// Raw HTT payload on the data receive path.
    RawHtt(&'a [u8]),
    /// Frame consumed without further protocol dispatch.
    Discard,
}

/// A validated, not-yet-consumed firmware Ready event from the control CE.
///
/// Owns its decoded credit reports so the receive skb can be retired
/// before the boot controller completes the HIF startup handshake.
#[derive(Debug)]
pub struct ReadyEvent {
    boot: BootIdentity,
    pipe: u8,
    ready: Ready,
    credits: [u32; htc::ENDPOINT_COUNT as usize],
}

impl ReadyEvent {
    /// Decode the complete synchronized HTC control frame.
    ///
    /// # Errors
    /// Rejects malformed headers/trailers, noncontrol endpoints and
    /// control messages other than Ready.
    pub fn parse(boot: BootIdentity, pipe: u8, bytes: &[u8]) -> Result<Self, Error> {
        let frame = htc::Frame::parse(bytes)?;
        if frame.header.endpoint != Endpoint::CONTROL {
            return Err(Error::InvalidReady);
        }
        let htc::Control::Ready(ready) = htc::Control::parse(frame.payload)? else {
            return Err(Error::InvalidReady);
        };
        let mut credits = [0u32; htc::ENDPOINT_COUNT as usize];
        for report in frame.trailer.credits() {
            let count = &mut credits[usize::from(report.endpoint.get())];
            *count = count
                .checked_add(u32::from(report.count))
                .ok_or(Error::CreditOverflow)?;
        }
        Ok(Self {
            boot,
            pipe,
            ready,
            credits,
        })
    }

    /// Physical device and receive pipe that produced the ready event.
    #[must_use = "retain the original synchronized receive origin"]
    pub const fn origin(&self) -> crate::ce_owner::Identity {
        crate::ce_owner::Identity {
            boot: self.boot,
            pipe: self.pipe,
        }
    }

    /// Check the acknowledged boot and actual CE route before creating
    /// the transport, applying the Ready frame's credit trailer once.
    ///
    /// # Errors
    /// Rejects stale generations, wrong pipes and invalid credit geometry.
    pub(crate) fn activate_into(
        &self,
        boot: BootIdentity,
        wmi_count: u8,
        configuration: Configuration<'static>,
        slot: &mut TransportSlot,
    ) -> Result<(), Error> {
        if self.boot != boot {
            return Err(Error::WrongBoot);
        }
        let (_, rx) = configuration
            .route(Service::CONTROL)
            .and_then(Route::paired)
            .map_err(Error::Route)?;
        if rx != self.pipe {
            return Err(Error::WrongPipe);
        }
        let transport = slot.configure(boot, self.ready, wmi_count, configuration)?;
        // Every endpoint starts with zero available credits. Parsing has
        // already checked all trailer sums before the slot was activated.
        for (state, credits) in transport.endpoints.iter_mut().zip(self.credits) {
            state.available = credits;
        }
        Ok(())
    }
}

/// Firmware-acknowledged resource plan and physical-radio identity. This is
/// not yet an operational datapath: HTT version and rings follow INIT.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RadioReady {
    plan: wmi_init::Plan,
    mac: [u8; 6],
    total_peers: u32,
    dscp_tables: u32,
}

impl RadioReady {
    pub(crate) const fn native_he_block_ack_band(&self) -> Option<Band> {
        use crate::ce_hw::Chip;
        use wmi_init::Decap::NativeWifi;

        match (self.plan.chip(), self.plan.resources().decap()) {
            (Chip::Ipq5332, NativeWifi) => Some(Band::Ghz2),
            (Chip::Qcn6432, NativeWifi) => Some(Band::Ghz5),
            _ => None,
        }
    }

    /// Whether this radio and acknowledged AP profile support split Native Wi-Fi A-MSDUs.
    #[must_use = "only negotiate A-MSDU reception for the supported AP profile"]
    pub fn native_ap_amsdu(&self, started: &wmi_vdev::StartProfile) -> bool {
        self.native_he_block_ack_band() == Some(Band::Ghz2)
            && started.native_he_block_ack_band() == Some(Band::Ghz2)
    }

    /// Physical radio acknowledged by firmware.
    #[must_use = "bind radio operations to the acknowledged boot and pdev"]
    pub const fn radio(&self) -> Radio {
        Radio {
            boot: self.plan.boot,
            firmware_pdev: self.plan.radio().pdev() as u32,
        }
    }

    /// Resource plan acknowledged by the initialization response.
    #[must_use = "use the acknowledged resource plan"]
    pub const fn plan(&self) -> &wmi_init::Plan {
        &self.plan
    }

    /// Radio MAC address supplied by firmware.
    #[must_use = "register the firmware-provided MAC address"]
    pub const fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Total peer capacity reported by the firmware.
    #[must_use = "retain the firmware peer capacity report"]
    pub const fn total_peers(&self) -> u32 {
        self.total_peers
    }

    /// Number of DSCP mapping tables reported by firmware.
    #[must_use = "retain the firmware DSCP table capacity"]
    pub const fn dscp_tables(&self) -> u32 {
        self.dscp_tables
    }
}

/// Accepted HTT target version and the TCL metadata format selected in its
/// published request. Firmware ring configuration still follows this step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttVersion {
    boot: BootIdentity,
    version: htt::Version,
    metadata: htt::MetadataVersion,
}

impl HttVersion {
    /// Boot in which the version response was accepted.
    #[must_use = "correlate datapath setup to the current firmware epoch"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Accepted firmware HTT version.
    #[must_use = "inspect the accepted target version"]
    pub const fn version(self) -> htt::Version {
        self.version
    }

    /// Metadata format selected for transmit descriptors.
    #[must_use = "encode TCL descriptors with the negotiated metadata format"]
    pub const fn metadata(self) -> htt::MetadataVersion {
        self.metadata
    }
}

/// Fixed-size endpoint state, initialized from the HTC ready event.
#[derive(Debug)]
pub struct Transport {
    boot: BootIdentity,
    credit_size: NonZeroU16,
    wmi_count: u8,
    wmi_allocation: u8,
    endpoints: [State; htc::ENDPOINT_COUNT as usize],
    configuration: Configuration<'static>,
    lane: Lane,
    serial: u64,
    discovery: Option<wmi_init::Startup>,
    discovered_plan: Option<wmi_init::Plan>,
    radio_ready: Option<RadioReady>,
    htt_version: Option<HttVersion>,
    ppdu_subscription: Option<PpduSubscription>,

    mlo_setup: Option<crate::wmi_mlo_setup::Receipt>,
    mlo_ready: Option<crate::wmi_mlo_setup::Published>,
    mlo_teardown: Option<crate::wmi_mlo_setup::TeardownReceipt>,
    recovery_setup: Option<htt::umac_recovery::Setup>,
    recovery_start: Option<htt::umac_recovery::Start>,
    dfs_offload: Option<ControlTicket>,
    echo: wmi_echo::Lane,
    tpc: tpc::Sample,
    twt_radio: TwtRadioPhase,
    ppe_route_prepared: Option<ppe_route::Prepared>,
    twt_prepared: Option<TwtPrepared>,
    peer_priority: Option<peer_link_priority::Pending>,
    scope: Option<ScopedPublication>,
    twt_published: Option<twt_owner::Published>,
    sawf_dynamic: Option<sawf::dynamic_owner::Profile>,
    twt_epoch: Option<NonZeroU64>,
    smps_prepared: Option<SmpsPrepared>,
    twt_used: [TwtUse; twt_owner::HANDLES],
    radar_delivery: wmi_dfs::Delivery,
    calibration_query: Option<ControlTicket>,
    calibration_report: Option<wmi_calibration::Observation>,
    temperature: Option<temperature::Reading>,
    lmac: Option<dp_lmac::Program>,
    monitor_pending: Option<Command>,
    tx_monitor: Option<tx_monitor::Program>,
    tx_monitor_pending: Option<Command>,
    scan_pending: Option<Command>,
    vdevs: vdev::Registry,
    vdev_revision: u64,
    regulatory: regulatory::Owner,
    scan: Option<scan::Lane>,
    key_lane: Option<wmi_key::Lane>,
    key_peer: Option<peer::Resolved>,
    link_query: dynamic_link::QuerySlot,
    ap_removals: dynamic_link::ap_removal::ApRemovals,
    ul_ofdma: ul_ofdma::Transaction,
    ul_vdev_revision: u64,
    ul_program: Option<ControlTicket>,
}

/// Preallocated, one-shot storage for one device boot's HTC transport.
///
/// Inactive storage cannot expose its transport, and activating it never
/// constructs or copies the large regulatory and VDEV inventories.
#[derive(Debug)]
pub struct TransportSlot {
    active: bool,
    transport: Transport,
}

impl TransportSlot {
    /// Virgin storage suitable for static or heap initialization before boot.
    pub const EMPTY: Self = Self {
        active: false,
        transport: Transport {
            boot: BootIdentity {
                device: NonZeroU64::MIN,
                generation: NonZeroU64::MIN,
            },
            credit_size: NonZeroU16::MIN,
            wmi_count: 0,
            wmi_allocation: 0,
            endpoints: [State {
                binding: None,
                available: 0,
                reserved: 0,
                sequence: 0,
            }; htc::ENDPOINT_COUNT as usize],
            configuration: Configuration {
                target: &[],
                services: &[],
                shadow_v3: None,
            },
            lane: Lane::Connecting,
            serial: 0,
            discovery: None,
            discovered_plan: None,
            radio_ready: None,
            htt_version: None,
            ppdu_subscription: None,

            mlo_setup: None,
            mlo_ready: None,
            mlo_teardown: None,
            recovery_setup: None,
            recovery_start: None,
            dfs_offload: None,
            echo: wmi_echo::Lane::new(),
            tpc: tpc::Sample::Unused,
            twt_radio: TwtRadioPhase::Inactive,
            ppe_route_prepared: None,
            twt_prepared: None,
            peer_priority: None,
            scope: None,
            twt_published: None,
            sawf_dynamic: None,
            twt_epoch: None,
            smps_prepared: None,
            twt_used: [TwtUse::EMPTY; twt_owner::HANDLES],
            radar_delivery: wmi_dfs::Delivery::new(),
            calibration_query: None,
            calibration_report: None,
            temperature: None,
            lmac: None,
            monitor_pending: None,
            tx_monitor: None,
            tx_monitor_pending: None,
            scan_pending: None,
            vdevs: vdev::Registry::new(),
            vdev_revision: 0,
            scan: None,
            key_lane: None,
            key_peer: None,
            link_query: dynamic_link::QuerySlot::EMPTY,
            ap_removals: dynamic_link::ap_removal::ApRemovals::EMPTY,
            ul_ofdma: ul_ofdma::Transaction::EMPTY,
            ul_vdev_revision: 0,
            ul_program: None,
            regulatory: regulatory::Owner::new(BootIdentity {
                device: NonZeroU64::MIN,
                generation: NonZeroU64::MIN,
            }),
        },
    };

    /// Access the initialized transport only after successful activation.
    #[must_use = "inactive storage has no transport"]
    pub const fn get(&self) -> Option<&Transport> {
        if self.active {
            Some(&self.transport)
        } else {
            None
        }
    }

    /// Access the initialized transport for serialized mutation.
    pub const fn get_mut(&mut self) -> Option<&mut Transport> {
        if self.active {
            Some(&mut self.transport)
        } else {
            None
        }
    }

    /// Transfer the initialized transport out of its storage by value.
    /// Kernel callers should retain the slot instead to avoid stack copies.
    #[must_use = "retain the initialized transport owner"]
    pub fn into_transport(self) -> Option<Transport> {
        self.active.then_some(self.transport)
    }

    /// Initialize virgin storage once, after all input validation succeeds.
    ///
    /// # Errors
    /// Rejects an already active slot, invalid credit geometry, invalid
    /// WMI endpoint count or an invalid mandatory CE route.
    pub fn configure(
        &mut self,
        boot: BootIdentity,
        ready: Ready,
        wmi_count: u8,
        configuration: Configuration<'static>,
    ) -> Result<&mut Transport, Error> {
        if self.active {
            return Err(Error::ControlState);
        }
        let credit_size = NonZeroU16::new(ready.credit_size).ok_or(Error::InvalidReady)?;
        if ready.credits == 0 {
            return Err(Error::InvalidReady);
        }
        if !(1..=3).contains(&wmi_count) {
            return Err(Error::InvalidWmiCount);
        }
        // Exact ath12k policy: equal shares, remainder unassigned. Never
        // narrow a firmware credit count by truncating the on-wire field.
        let wmi_allocation = u8::try_from(ready.credits / u16::from(wmi_count))
            .map_err(|_| Error::CreditAllocationOverflow)?;
        let control_pipes = configuration
            .route(Service::CONTROL)
            .and_then(Route::paired)
            .map_err(Error::Route)?;
        // Validate every mandatory connection before accepting the Ready event.
        for service in core::iter::once(Service::HTT)
            .chain(WMI_SERVICES[..usize::from(wmi_count)].iter().copied())
        {
            configuration
                .route(service)
                .and_then(Route::paired)
                .map_err(Error::Route)?;
        }
        let transport = &mut self.transport;
        transport.boot = boot;
        transport.credit_size = credit_size;
        transport.wmi_count = wmi_count;
        transport.wmi_allocation = wmi_allocation;
        transport.configuration = configuration;
        transport.regulatory.bind_boot(boot);
        transport.endpoints[0].binding = Some(Binding {
            service: Service::CONTROL,
            max_message: 256,
            tx_pipe: control_pipes.0,
            rx_pipe: control_pipes.1,
        });
        self.active = true;
        Ok(transport)
    }
}

impl Transport {
    fn state(&self, endpoint: Endpoint) -> &State {
        &self.endpoints[usize::from(endpoint.get())]
    }

    fn state_mut(&mut self, endpoint: Endpoint) -> &mut State {
        &mut self.endpoints[usize::from(endpoint.get())]
    }

    const fn allocation(&self, service: Service) -> Result<u8, Error> {
        match service {
            Service::WMI => Ok(self.wmi_allocation),
            Service::WMI_MAC1 if self.wmi_count >= 2 => Ok(self.wmi_allocation),
            Service::WMI_MAC2 if self.wmi_count >= 3 => Ok(self.wmi_allocation),
            Service(0) | Service::CONTROL | Service::WMI_MAC1 | Service::WMI_MAC2 => {
                Err(Error::InvalidService)
            }
            _ => Ok(0),
        }
    }

    fn check_unbound_service(&self, service: Service) -> Result<u8, Error> {
        let allocation = self.allocation(service)?;
        if self.endpoints.iter().any(|state| {
            state
                .binding
                .is_some_and(|binding| binding.service == service)
        }) {
            return Err(Error::ServiceAlreadyBound);
        }
        Ok(allocation)
    }

    /// Current phase of the control publication lane.
    #[must_use = "observe the current control publication and response barrier"]
    pub const fn control_phase(&self) -> ControlPhase {
        match self.lane {
            Lane::Connecting => ControlPhase::Connecting,
            Lane::Prepared(_) => ControlPhase::Prepared,
            Lane::Awaiting(_) => ControlPhase::Awaiting,
            Lane::Running => ControlPhase::Running,
            Lane::Suspended(_) => ControlPhase::Suspended,
            Lane::MloTornDown => ControlPhase::MloTornDown,
            Lane::Faulted => ControlPhase::Faulted,
        }
    }

    /// Exact published control ticket, absent before publication or after
    /// its response. A scheduled timeout must recheck this under the lock.
    #[must_use = "do not fault a later command from a stale timeout"]
    pub const fn awaiting_control(&self) -> Option<ControlTicket> {
        match self.lane {
            Lane::Awaiting(command) => Some(command.ticket),
            _ => None,
        }
    }

    /// The reference starts HTT, then its configured WMI endpoints.
    #[must_use = "connect all required services before publishing setup-complete"]
    pub fn next_required_service(&self) -> Option<Service> {
        core::iter::once(Service::HTT)
            .chain(WMI_SERVICES[..usize::from(self.wmi_count)].iter().copied())
            .find(|service| {
                !self.endpoints.iter().any(|state| {
                    state
                        .binding
                        .is_some_and(|binding| binding.service == *service)
                })
            })
    }

    /// Prepare one serialized service connection using the acknowledged
    /// firmware routing table. The lane advances only at CE publication.
    ///
    /// # Errors
    /// Rejects overlapping commands, invalid services or absent routes.
    pub fn prepare_connect(&mut self, service: Service) -> Result<ControlFrame, Error> {
        let allocation = self.check_unbound_service(service)?;
        let pipes = self
            .configuration
            .route(service)
            .and_then(Route::paired)
            .map_err(Error::Route)?;
        let mut payload = [0; 8];
        ConnectRequest::for_service(service, allocation).write(&mut payload)?;
        self.prepare_control(Operation::Connect { service, pipes }, &payload)
    }

    /// Prepare the standard setup-complete-extended command.
    ///
    /// # Errors
    /// Requires every mandatory service to have acknowledged its connection.
    pub fn prepare_setup(&mut self) -> Result<ControlFrame, Error> {
        if self.next_required_service().is_some() {
            return Err(Error::MissingService);
        }
        self.prepare_control(Operation::Setup, &htc::SETUP_COMPLETE)
    }

    /// Derive the plan only from this transport's original primary WMI
    /// discovery, including capability events that preceded Setup Complete.
    /// # Errors
    /// Rejects missing or faulted discovery and unsupported resources.
    pub fn wmi_plan(
        &mut self,
        chip: crate::ce_hw::Chip,
        profile: wmi_init::MemoryProfile,
        decap: wmi_init::Decap,
    ) -> Result<Option<wmi_init::Plan>, Error> {
        if self.lane == Lane::Faulted {
            return Err(Error::ControlState);
        }
        let discovery = self.discovery.as_ref().ok_or(Error::MissingService)?;
        if discovery.phase() != wmi_startup::Phase::Complete {
            return Ok(None);
        }
        let plan = discovery
            .plan(chip, profile, decap)
            .map_err(Error::WmiDiscovery)?;
        if self
            .discovered_plan
            .is_some_and(|original| original != plan)
        {
            return Err(Error::WrongRadioPlan);
        }
        self.discovered_plan = Some(plan);
        Ok(Some(plan))
    }

    /// Prepare WMI INIT after capability discovery and physical datapath setup.
    /// The plan must be sealed by this boot's primary WMI discovery; the
    /// original idle list, REO lookup and published cookie table must match.
    ///
    /// # Errors
    /// Rejects stale plans, non-WMI endpoints, duplicate initialization,
    /// overlapping commands, and insufficient credits or message capacity.
    pub fn prepare_init<
        S: crate::rx_link::StateStorage,
        L: AsRef<[Option<crate::reo_lookup::Entry>]> + AsMut<[Option<crate::reo_lookup::Entry>]>,
    >(
        &mut self,
        hardware: &crate::dp_hw::Initialized,
        idle: &crate::dp_idle::Initialized<S>,
        lookup: &crate::reo_lookup::Owner<L>,
        cookies: &crate::cookie_hw::Programmed,
    ) -> Result<InitFrame, Error> {
        let plan = *hardware.init();
        if plan.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if !idle.matches(hardware) {
            return Err(Error::WrongIdleList);
        }
        if !lookup.matches(hardware) {
            return Err(Error::WrongReoLookup);
        }
        if self.radio_ready.is_some() {
            return Err(Error::RadioAlreadyReady);
        }
        if self.lane != Lane::Running {
            return Err(Error::ControlState);
        }
        if self.discovered_plan != Some(plan) {
            return Err(Error::WrongRadioPlan);
        }
        cookies
            .member(hardware.cmem(), plan.profile())
            .map_err(Error::CookieTables)?;
        let binding = self.binding(plan.endpoint).ok_or(Error::UnboundEndpoint)?;
        if binding.service != Service::WMI {
            return Err(Error::InvalidService);
        }
        self.prepare_command(Operation::WmiInit(plan), plan.endpoint, &plan.init.encode())
    }

    /// Acknowledged radio while the control lane is running.
    #[must_use = "runtime radio admission requires a successful Unified Ready"]
    pub const fn radio_ready(&self) -> Option<RadioReady> {
        match self.lane {
            Lane::Running => self.radio_ready,
            _ => None,
        }
    }

    /// Full PHY inventory from the same discovery that produced the
    /// acknowledged INIT plan. Never expose a pre-ready or faulted boot.
    #[must_use = "derive the frontend from the acknowledged original boot"]
    pub fn phy_capabilities(&self) -> Option<wmi_init::Capabilities> {
        let ready = self.radio_ready()?;
        let caps = self.discovery.as_ref()?.capabilities()?;
        (caps.boot == self.boot && caps.radio == ready.plan().radio()).then_some(caps)
    }

    /// Prepare the local hardware-group setup after INIT and HTT version.
    /// No receipt is created until actual CE publication and firmware reply.
    /// # Errors
    /// Foreign or already completed setup, occupied lane or unavailable credits.
    pub fn prepare_mlo_setup(
        &mut self,
        setup: crate::wmi_mlo_setup::Setup,
    ) -> Result<CommandFrame<48>, Error> {
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        if self.htt_version.is_none() {
            return Err(Error::HttNotReady);
        }
        if setup.radio() != ready.radio() {
            return Err(Error::MloSetup(crate::wmi_mlo_setup::Error::Foreign));
        }
        if self.mlo_setup.is_some() {
            return Err(Error::MloSetup(crate::wmi_mlo_setup::Error::State));
        }
        let mut payload = [0; 32];
        let length = setup.encode(&mut payload);
        self.prepare_command(
            Operation::MloSetup(setup),
            ready.plan().endpoint(),
            &payload[..length],
        )
    }

    /// Retain the successful original setup event.
    #[must_use = "correlate all physical setup completions before READY"]
    pub const fn mlo_setup(&self) -> Option<crate::wmi_mlo_setup::Receipt> {
        if matches!(self.lane, Lane::Running) {
            self.mlo_setup
        } else {
            None
        }
    }

    /// Prepare READY using the original group's all-member setup permit.
    /// # Errors
    /// Incomplete or foreign setup receipt, duplicate READY, or unavailable lane.
    pub fn prepare_mlo_ready(
        &mut self,
        permit: crate::wmi_mlo_setup::Ready,
    ) -> Result<CommandFrame<24>, Error> {
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        if self.mlo_setup != Some(permit.receipt()) || self.mlo_ready.is_some() {
            return Err(Error::MloSetup(crate::wmi_mlo_setup::Error::State));
        }
        self.prepare_command(
            Operation::MloReady(permit),
            ready.plan().endpoint(),
            &permit.encode(),
        )
    }

    /// Retain the original READY CE publication, not hardware completion.
    #[must_use = "gate frontend and datapath publication on the complete group"]
    pub const fn mlo_ready(&self) -> Option<crate::wmi_mlo_setup::Published> {
        if matches!(self.lane, Lane::Running) {
            self.mlo_ready
        } else {
            None
        }
    }

    /// Prepare the reference HTT version request after Unified Ready.
    /// Normal operation uses TCL metadata V2; factory test mode uses V1.
    ///
    /// # Errors
    /// Rejects requests before WMI initialization, missing HTT binding,
    /// duplicate version negotiation, and an occupied control lane.
    pub fn prepare_htt_version(
        &mut self,
        metadata: htt::MetadataVersion,
    ) -> Result<HttVersionFrame, Error> {
        if self.radio_ready.is_none() {
            return Err(Error::RadioNotReady);
        }
        if self.htt_version.is_some() {
            return Err(Error::HttAlreadyReady);
        }
        let endpoint = self
            .service_endpoint(Service::HTT)
            .ok_or(Error::MissingService)?;
        self.prepare_command(
            Operation::HttVersion { endpoint, metadata },
            endpoint,
            &metadata.request(),
        )
    }

    /// Resolve a negotiated endpoint without assuming a firmware endpoint ID.
    #[must_use = "route service messages through the negotiated endpoint"]
    pub fn service_endpoint(&self, service: Service) -> Option<Endpoint> {
        (0..htc::ENDPOINT_COUNT)
            .filter_map(Endpoint::new)
            .find(|endpoint| {
                self.binding(*endpoint)
                    .is_some_and(|binding| binding.service == service)
            })
    }

    /// Accepted HTT version while the control lane is running.
    #[must_use = "configure firmware rings only after HTT version negotiation"]
    pub const fn htt_version(&self) -> Option<HttVersion> {
        match self.lane {
            Lane::Running => self.htt_version,
            _ => None,
        }
    }

    /// Reserve the original firmware boot's one-time recovery mailbox setup.
    ///
    /// The caller must retain the initialized coherent mailbox and its
    /// notification resources before preparation, through any uncertain
    /// publication and until an independent physical DMA fence. This method
    /// does not arm a reset or establish firmware acceptance.
    ///
    /// # Errors
    /// Rejects wrong boot or chip, absent firmware service, incomplete HTT
    /// startup, duplicate publication, or an occupied control lane.
    pub fn prepare_umac_recovery_setup(
        &mut self,
        setup: htt::umac_recovery::Setup,
    ) -> Result<UmacRecoveryFrame, Error> {
        if setup.boot() != self.boot {
            return Err(Error::WrongBoot);
        }
        if self.recovery_setup.is_some() {
            return Err(Error::UmacRecoveryAlreadyPublished);
        }
        self.htt_version().ok_or(Error::HttNotReady)?;
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        if setup.route().chip() != ready.plan().chip() {
            return Err(Error::UmacRecoveryWrongChip);
        }
        if !self
            .phy_capabilities()
            .is_some_and(|caps| caps.services.contains(htt::umac_recovery::SERVICE))
        {
            return Err(Error::UmacRecoveryUnsupported);
        }
        let endpoint = self
            .service_endpoint(Service::HTT)
            .ok_or(Error::MissingService)?;
        self.prepare_command(
            Operation::UmacRecoverySetup(setup),
            endpoint,
            &setup.encode(),
        )
    }

    /// The setup whose frame reached CE publication, even after a fault.
    /// No response establishing firmware acceptance has been identified.
    #[must_use = "retain the original mailbox even after a transport fault"]
    pub const fn published_umac_recovery_setup(&self) -> Option<htt::umac_recovery::Setup> {
        self.recovery_setup
    }

    /// Prepare a single explicitly requested physical recovery test on the
    /// original off-air QCN6432 VDEV. The pair worker calls this only after both
    /// setup publications and while the original runtime gate is open.
    /// Only the diagnostic owner’s published CREATE is eligible.
    ///
    /// # Errors
    /// Original setup absent, wrong radio, or unavailable service credits.
    pub fn prepare_umac_recovery_test(
        &mut self,
        target: VifTarget,
    ) -> Result<Option<([u8; htt::umac_recovery::TEST_COMMAND_BYTES], Reservation)>, Error> {
        let Some(setup) = self.recovery_setup else {
            return Err(Error::UmacRecoverySetupMismatch);
        };
        if setup.route().chip() != crate::ce_hw::Chip::Qcn6432 {
            return Err(Error::UmacRecoveryWrongChip);
        }
        if self.lane != Lane::Running {
            return Ok(None);
        }
        let ready = self.runtime_radio()?;
        let snapshot = self.vdevs.snapshot(target)?;
        if !snapshot.recovery_test_ready(target) || snapshot.address != ready.mac() {
            return Err(vdev::Error::WrongPhase.into());
        }
        let payload = htt::umac_recovery::test_command(target.vdev);
        let reservation = self.reserve(ready.plan().endpoint(), payload.len())?;
        Ok(Some((payload, reservation)))
    }

    /// Reserve a start generated by the paired recovery owner from an
    /// original firmware initiation. It must name this exact published setup
    /// and a newer recovery serial. Raw HTT 0x22 remains forbidden.
    ///
    /// # Errors
    /// Rejects foreign or absent setup, duplicate/stale serial, or an
    /// unavailable HTT publication lane.
    pub fn prepare_umac_recovery_start(
        &mut self,
        start: htt::umac_recovery::Start,
    ) -> Result<UmacRecoveryStartFrame, Error> {
        if self.recovery_setup != Some(start.setup()) {
            return Err(Error::UmacRecoverySetupMismatch);
        }
        if self
            .recovery_start
            .is_some_and(|previous| previous.serial() >= start.serial())
        {
            return Err(Error::UmacRecoveryStartReplay);
        }
        self.htt_version().ok_or(Error::HttNotReady)?;
        let endpoint = self
            .service_endpoint(Service::HTT)
            .ok_or(Error::MissingService)?;
        self.prepare_command(
            Operation::UmacRecoveryStart(start),
            endpoint,
            &start.encode(),
        )
    }

    /// Last start whose original frame reached CE publication.
    #[must_use = "observe actual publication rather than a queued host request"]
    pub const fn published_umac_recovery_start(&self) -> Option<htt::umac_recovery::Start> {
        self.recovery_start
    }

    /// Bind the prepared coherent ring inventory to the acknowledged WMI
    /// and HTT startup. This never publishes a firmware command itself.
    ///
    /// # Errors
    /// Rejects stale or different radio plans, incomplete startup, and
    /// attempts to replace the ring set within the same boot, or a
    /// mismatched programmed cookie inventory.
    pub fn begin_lmac(
        &mut self,
        rings: &dp_lmac::Initialized,
        cookies: &crate::cookie_hw::Programmed,
    ) -> Result<(), Error> {
        self.begin_lmac_with_status(rings, cookies, dp_lmac::PhyStatus::Enabled)
    }

    /// Bind the original ring set with an explicit PHY status subscription.
    /// The initial filter is committed by the final LMAC publication.
    ///
    /// # Errors
    /// Same boot, radio, cookie and single-bind requirements as [`Self::begin_lmac`].
    pub fn begin_lmac_with_status(
        &mut self,
        rings: &dp_lmac::Initialized,
        cookies: &crate::cookie_hw::Programmed,
        phy_status: dp_lmac::PhyStatus,
    ) -> Result<(), Error> {
        if rings.init().boot() != self.boot {
            return Err(Error::WrongBoot);
        }
        let radio = self.radio_ready().ok_or(Error::RadioNotReady)?;
        if radio.plan() != rings.init() {
            return Err(Error::WrongRadioPlan);
        }
        self.htt_version().ok_or(Error::HttNotReady)?;
        if self.lmac.is_some() {
            return Err(Error::LmacAlreadyStarted);
        }
        cookies
            .member(rings.cmem(), rings.init().profile())
            .map_err(Error::CookieTables)?;
        self.lmac = Some(dp_lmac::Program::new(rings, phy_status));
        Ok(())
    }

    /// Prepare exactly the next original HTT ring setup or RX filter
    /// command. Firmware supplies no ACK for these messages. The CE
    /// publication transaction advances the step; cancellation does not.
    ///
    /// # Errors
    /// Requires the bound ring inventory and an idle command lane.
    pub fn prepare_lmac(&mut self) -> Result<Option<LmacFrame>, Error> {
        if self.lane != Lane::Running {
            return Err(Error::ControlState);
        }
        let program = self.lmac.as_ref().ok_or(Error::LmacNotReady)?;
        let step = program.step;
        if step == dp_lmac::Step::Complete {
            return Ok(None);
        }
        let mut payload = [0; dp_lmac::MAX_COMMAND_BYTES];
        let length = program.payload(&mut payload).map_err(Error::HttSetup)?;
        let endpoint = self
            .service_endpoint(Service::HTT)
            .ok_or(Error::MissingService)?;
        self.prepare_command(Operation::LmacSetup(step), endpoint, &payload[..length])
            .map(Some)
    }

    /// Publish or disable PPDU reports for the original initialized radio.
    /// Both Wave7 device profiles own one local MAC/PDEV index (zero).
    /// The H2T mask uses this index, not the WMI firmware PDEV number or
    /// the group-wide hardware-link ID. A zero tag mask explicitly
    /// disables the subscription. No response is expected.
    ///
    /// # Errors
    /// Incomplete runtime startup, wrong radio/boot, occupied command lane,
    /// missing negotiated HTT service or reservation failure.
    pub fn prepare_ppdu_stats(
        &mut self,
        radio: Radio,
        tags: u16,
    ) -> Result<Option<PpduStatsFrame>, Error> {
        let ready = self.runtime_radio()?;
        if ready.radio() != radio {
            return Err(Error::WrongRadioPlan);
        }
        if self
            .ppdu_subscription
            .is_some_and(|subscription| subscription.radio == radio && subscription.tags == tags)
        {
            return Ok(None);
        }
        // The two qualified physical profiles each use one host-local
        // PDEV. Keep the firmware PDEV from WMI for receiving reports.
        let payload = htt::ppdu_stats_request(1, false, tags).map_err(Error::HttSetup)?;
        let endpoint = self
            .service_endpoint(Service::HTT)
            .ok_or(Error::MissingService)?;
        self.prepare_command(Operation::PpduStats { radio, tags }, endpoint, &payload)
            .map(Some)
    }

    /// Last CE-published PPDU report intent. An unpublished replacement
    /// does not affect the previous receipt, and a fault closes it.
    #[must_use = "the receipt represents the last published subscription intent"]
    pub const fn ppdu_subscription(&self) -> Option<PpduSubscription> {
        if matches!(self.lane, Lane::Faulted) {
            None
        } else {
            self.ppdu_subscription
        }
    }

    /// Inspect original WBE telemetry under the current transport and group
    /// peer registry serialization. The caller selects the qualified WBE
    /// profile from firmware identity; this does not select a profile.
    ///
    /// The physical report selector is 1, MAC 0, on both observed Wave7
    /// members; peer routing uses host-local PDEV 0 independently of WMI.
    /// The result is a current mapping, not a historical ownership receipt.
    ///
    /// # Errors
    /// Closed/stale transport, inactive subscription, mismatched route,
    /// conflicting observations, or inconsistent current peer/VDEV mapping.
    pub fn inspect_wbe_ppdu_user(
        &self,
        boot: BootIdentity,
        report: crate::ppdu_telemetry::Report<'_>,
        wire: crate::ppdu_telemetry::PeerTid,
        peers: &peer::Registry<'_>,
    ) -> Result<
        Option<crate::ppdu_telemetry::local::CurrentUser>,
        crate::ppdu_telemetry::local::Error,
    > {
        use crate::ppdu_telemetry::local::{Error, LocalReport, Route};
        // A prepared control command temporarily occupies the lane, but
        // does not invalidate observations of the committed subscription.
        // The accessor below rejects a faulted boot.
        let ready = self.radio_ready.ok_or(Error::Unavailable)?;
        let radio = ready.radio();
        if radio.boot != boot {
            return Err(Error::Route);
        }
        let subscription = self.ppdu_subscription().ok_or(Error::Unavailable)?;
        if subscription.radio != radio || subscription.tags == 0 {
            return Err(Error::Unavailable);
        }
        let route = Route {
            radio,
            wire_pdev: 1,
            mac: 0,
            local_pdev: 0,
            hardware_link: u8::try_from(ready.plan().radio().hw_link())
                .map_err(|_| Error::Route)?,
        };
        let Some(local) = LocalReport::new(route, report)? else {
            return Ok(None);
        };
        let Some(user) = local.resolve(peers, wire)? else {
            return Ok(None);
        };
        self.vdev_state(user.mapping.spec.vif)
            .map_err(|_| Error::Identity)?;
        Ok(Some(user))
    }

    /// Prepare the stock PDEV DFS PHY-error offload enable after Unified
    /// Ready. This command has no explicit firmware response; only the
    /// original CE publication is recorded, never a qualified detector.
    /// # Errors
    /// Radio not ready or occupied control lane.
    pub fn prepare_dfs_offload(&mut self) -> Result<Option<DfsOffloadFrame>, Error> {
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        if self.dfs_offload.is_some() {
            return Ok(None);
        }
        self.prepare_command(
            Operation::DfsOffload,
            ready.plan().endpoint(),
            &wmi_dfs::enable(ready.radio()),
        )
        .map(Some)
    }

    /// Prepare at most one optional calibration-version query in this boot.
    /// The response has no transaction ID or PDEV, so never reissue after
    /// publication. A cancelled, unpublished reservation may be retried.
    /// An unavailable service or insufficient credits leaves the query unsent.
    ///
    /// # Errors
    /// Requires an acknowledged radio and a free control lane.
    pub fn prepare_calibration_version(
        &mut self,
    ) -> Result<Option<CalibrationVersionFrame>, Error> {
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        if self.calibration_query.is_some() || !self.calibration_supported() {
            return Ok(None);
        }
        match self.prepare_command(
            Operation::CalibrationVersion,
            ready.plan().endpoint(),
            &wmi_calibration::query(),
        ) {
            Err(Error::NoCredits { .. }) => Ok(None),
            result => result.map(Some),
        }
    }

    /// Primary WMI endpoint for terminal control only, after upper admission
    /// has closed. Does not expose a runtime-ready radio after teardown.
    #[must_use = "use only the retained terminal control endpoint"]
    pub fn terminal_endpoint(&self) -> Option<Endpoint> {
        if matches!(self.lane, Lane::Running | Lane::MloTornDown) {
            self.radio_ready.map(|ready| ready.plan().endpoint())
        } else {
            None
        }
    }

    fn terminal_idle(&self) -> Result<(), Error> {
        if self.endpoints.iter().any(|state| state.reserved != 0)
            || !self.vdevs.regulatory_idle()
            || self.scan_pending.is_some()
            || self.scan_state().is_some()
            || self.key_peer.is_some()
            || self.monitor_pending.is_some()
            || self.tx_monitor_pending.is_some()
            || self.scope.is_some()
        {
            return Err(Error::ControlState);
        }
        Ok(())
    }

    /// Reserve the original local MLO teardown after closing and joining
    /// all upper producers. Keep the original CE/WMI reply lane live.
    ///
    /// # Errors
    /// Requires an original READY publication and an idle control lane.
    pub fn prepare_mlo_teardown(&mut self) -> Result<CommandFrame<32>, Error> {
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        let command =
            crate::wmi_mlo_setup::Teardown::new(self.mlo_ready.ok_or(Error::ControlState)?);
        if command.radio() != ready.radio() || self.mlo_teardown.is_some() {
            return Err(Error::ControlState);
        }
        self.terminal_idle()?;
        self.prepare_command(
            Operation::MloTeardown(command),
            ready.plan().endpoint(),
            &command.encode(),
        )
    }

    /// The exact original teardown receipt still owns the terminal lane.
    #[must_use = "require the exact teardown receipt before terminal suspension"]
    pub fn mlo_teardown_acknowledged(&self, ticket: ControlTicket) -> bool {
        self.lane == Lane::MloTornDown
            && self
                .mlo_teardown
                .is_some_and(|receipt| receipt.ticket() == ticket)
    }

    /// Reserve terminal suspension of the original acknowledged PDEV.
    /// On a configured MLO radio, its teardown must first be acknowledged.
    /// The caller must have closed and joined upper producers. Neither
    /// acknowledgement is a physical DMA-fence witness.
    ///
    /// # Errors
    /// Requires idle host reservations, valid terminal state and credits.
    pub fn prepare_pdev_suspend(&mut self) -> Result<CommandFrame<24>, Error> {
        let endpoint = self.terminal_endpoint().ok_or(Error::RadioNotReady)?;
        let ready = self.radio_ready.ok_or(Error::RadioNotReady)?;
        if ready.radio().firmware_pdev != 1 {
            return Err(Error::WrongRadioPlan);
        }
        if self.mlo_ready.is_some() && self.lane != Lane::MloTornDown {
            return Err(Error::ControlState);
        }
        self.terminal_idle()?;
        let payload = crate::wmi_suspend::command(ready.radio());
        self.prepare_command(Operation::PdevSuspend, endpoint, &payload)
    }

    /// Terminal control owns the original receive lane. Ordinary service
    /// payloads cannot enter runtime consumers once retirement is prepared.
    #[must_use = "exclude ordinary runtime consumers during terminal control"]
    pub const fn terminal_control_active(&self) -> bool {
        matches!(
            self.lane,
            Lane::Prepared(Command {
                operation: Operation::PdevSuspend | Operation::MloTeardown(_),
                ..
            }) | Lane::Awaiting(Command {
                operation: Operation::PdevSuspend | Operation::MloTeardown(_),
                ..
            }) | Lane::MloTornDown
                | Lane::Suspended(_)
        )
    }

    /// Whether this exact original publication received an HTC suspend ACK
    /// and has not subsequently received an invalidating event.
    #[must_use = "require the exact still-valid suspend acknowledgement"]
    pub fn suspend_acknowledged(&self, ticket: ControlTicket) -> bool {
        self.lane == Lane::Suspended(ticket)
    }

    /// Reserve a read-only echo on the acknowledged primary WMI service.
    /// No RF grant, HTT negotiation or LMAC setup is needed.
    /// # Errors
    /// Missing ready radio, outstanding echo, exhausted cookies or credits.
    pub fn prepare_echo(&mut self) -> Result<EchoFrame, Error> {
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        let endpoint = ready.plan().endpoint();
        let ticket = self.echo.next(self.boot, endpoint).map_err(Error::Echo)?;
        let payload = wmi_echo::command(ticket.cookie());
        let mut reservation = self.reserve(endpoint, payload.len())?;
        reservation.purpose = Purpose::Echo(ticket);
        self.echo.prepare(ticket);
        let mut frame = [0; wmi_echo::COMMAND_BYTES + 8];
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        frame[8..].copy_from_slice(&payload);
        Ok(CommandFrame {
            frame,
            reservation,
            ticket,
        })
    }

    /// State of the exact echo ticket; no reply is synthesized at CE completion.
    #[must_use = "correlate the original firmware reply"]
    pub fn echo_state(&self, ticket: wmi_echo::Ticket) -> wmi_echo::State {
        self.echo.state(ticket)
    }

    /// Collect the original accepted reply and release the echo lane.
    /// No later request may overwrite an uncollected receipt.
    #[must_use = "retain the original firmware dispatch evidence"]
    pub fn take_echo_receipt(&mut self, ticket: wmi_echo::Ticket) -> Option<wmi_echo::Receipt> {
        self.echo.take_receipt(ticket)
    }

    /// Expire only the exact published read-only request. A late reply cannot
    /// complete a later request. The caller must handle any dependent
    /// operation's uncertainty separately.
    #[must_use = "a false result means this ticket was no longer pending"]
    pub fn echo_timeout_if_pending(&mut self, ticket: wmi_echo::Ticket) -> bool {
        self.echo.timeout_if_pending(ticket)
    }

    fn calibration_supported(&self) -> bool {
        self.discovery
            .as_ref()
            .is_some_and(|discovery| discovery.supports_service(wmi::CHECK_CAL_VERSION))
    }

    /// Observe the optional query without blocking unrelated WMI operations.
    /// No result is exposed before the original boot is acknowledged or
    /// after the control lane has faulted.
    #[must_use = "retain the original boot's report and availability"]
    pub fn calibration_version(&self) -> Option<wmi_calibration::Snapshot> {
        if self.radio_ready.is_none() || self.lane == Lane::Faulted {
            return None;
        }
        let state = self.calibration_report.map_or_else(
            || {
                self.calibration_query.map_or_else(
                    || {
                        if self.calibration_supported() {
                            wmi_calibration::State::NotSent
                        } else {
                            wmi_calibration::State::NotAdvertised
                        }
                    },
                    wmi_calibration::State::Awaiting,
                )
            },
            wmi_calibration::State::Reported,
        );
        Some(wmi_calibration::Snapshot::new(self.boot, state))
    }

    /// The original firmware offload command was published in this boot.
    /// Actual monitor activation and CAC still require separate evidence.
    #[must_use = "distinguish command publication from actual detector readiness"]
    pub const fn dfs_offload_publication(&self) -> Option<ControlTicket> {
        if matches!(self.lane, Lane::Faulted) {
            None
        } else {
            self.dfs_offload
        }
    }

    /// Next firmware ring setup step, unless the transport faulted.
    #[must_use = "observe the next unpublished firmware ring command"]
    pub fn lmac_step(&self) -> Option<dp_lmac::Step> {
        if self.lane == Lane::Faulted {
            return None;
        }
        self.lmac.as_ref().map(|program| program.step)
    }

    /// Whether all required ring commands have been published.
    #[must_use = "require all firmware ring commands to be published before runtime service admission"]
    pub fn lmac_published(&self) -> bool {
        self.lane == Lane::Running && self.lmac_step() == Some(dp_lmac::Step::Complete)
    }

    /// Last successfully published monitor intent in this boot.
    ///
    /// A pending request does not replace the committed state, and faulted
    /// transport never reports a usable mode. Publication is not a firmware ACK.
    #[must_use = "distinguish published from requested monitor configuration"]
    pub fn monitor_mode(&self) -> Option<dp_lmac::MonitorMode> {
        if self.lane == Lane::Faulted {
            return None;
        }
        self.lmac.as_ref().and_then(|program| program.monitor)
    }

    /// Snapshot a currently usable capture route. Pending changes and
    /// VDEV transitions temporarily close delivery admission. No firmware
    /// ACK or hardware flush is implied.
    #[must_use = "bind delivery to the exact live capture activation"]
    pub fn capture_route(&self) -> Option<CaptureRoute> {
        self.runtime_radio().ok()?;
        if self.monitor_pending.is_some() || !self.regulatory_programmed() {
            return None;
        }
        let dp_lmac::MonitorMode::Capture(target) = self.monitor_mode()? else {
            return None;
        };
        self.vdevs.check_monitor(target).ok()?;
        Some(CaptureRoute {
            target,
            publication: self.lmac.as_ref()?.monitor_publication?,
        })
    }

    /// Coherent monitor control snapshot for the exact allocated interface.
    ///
    /// # Errors
    /// Inactive transport, stale target or an existing non-monitor VDEV.
    pub fn monitor_snapshot(
        &self,
        target: VifTarget,
    ) -> Result<crate::monitor_control::Snapshot, Error> {
        let ready = self.runtime_radio()?;
        if ready.radio() != target.radio {
            return Err(Error::WrongRadioPlan);
        }
        let (vdev, awaiting, parameters, started) = self.vdevs.monitor_state(target)?;
        Ok(crate::monitor_control::Snapshot {
            target,
            vdev,
            mode: self.monitor_mode().ok_or(Error::LmacNotReady)?,
            filter_pending: self.monitor_pending.is_some(),
            data_format: ready.plan().resources().decap().into(),
            parameters,
            started,
            route: self.capture_route().filter(|route| route.target == target),
            awaiting,
        })
    }

    /// Restore PHY-only status only if the given VDEV still owns capture.
    /// The comparison and reservation occur in the same transport borrow.
    ///
    /// # Errors
    /// Another owner, inactive transport or an outstanding filter command.
    pub fn prepare_monitor_restore(
        &mut self,
        target: VifTarget,
    ) -> Result<Option<LmacFrame>, Error> {
        self.runtime_radio()?;
        if !self.capture_owner(target) {
            return Err(Error::MonitorOwned);
        }
        self.prepare_monitor(dp_lmac::MonitorMode::Status)
    }

    /// Prepare a runtime monitor destination filter on the original ring.
    /// Full capture requires an up, idle monitor VDEV from this exact boot.
    /// Restore status or disable explicitly before transferring capture
    /// ownership to another VDEV or deleting the current owner. No-op requests
    /// do not consume CE slots or credits.
    ///
    /// # Errors
    /// Incomplete startup, stale or non-monitor VDEV, occupied transport,
    /// another capture owner, or a filter encoding/reservation failure.
    pub fn prepare_monitor(
        &mut self,
        mode: dp_lmac::MonitorMode,
    ) -> Result<Option<LmacFrame>, Error> {
        self.runtime_radio()?;
        if self.monitor_pending.is_some() {
            return Err(Error::MonitorBusy);
        }
        let current = self.monitor_mode().ok_or(Error::LmacNotReady)?;
        self.validate_monitor(mode, current)?;
        if current == mode
            && (!matches!(mode, dp_lmac::MonitorMode::Capture(_))
                || self
                    .lmac
                    .as_ref()
                    .and_then(|program| program.monitor_publication)
                    .is_some())
        {
            return Ok(None);
        }
        let payload = self
            .lmac
            .as_ref()
            .ok_or(Error::LmacNotReady)?
            .monitor_payload(mode)
            .map_err(Error::HttSetup)?;
        let endpoint = self
            .service_endpoint(Service::HTT)
            .ok_or(Error::MissingService)?;
        self.prepare_command(Operation::MonitorFilter(mode), endpoint, &payload)
            .map(Some)
    }

    fn validate_monitor(
        &self,
        mode: dp_lmac::MonitorMode,
        current: dp_lmac::MonitorMode,
    ) -> Result<(), Error> {
        if matches!(mode, dp_lmac::MonitorMode::Capture(_)) && !self.rf_programmed() {
            return Err(regulatory::Error::NotProgrammed.into());
        }
        if let dp_lmac::MonitorMode::Capture(target) = mode {
            if self.ul_ofdma.owns_radio() {
                return Err(Error::UlOfdma(ul_ofdma::Error::Admission));
            }
            let ready = self.runtime_radio()?;
            if target.radio != ready.radio() {
                return Err(Error::WrongRadioPlan);
            }
            self.vdevs.check_monitor(target)?;
            if matches!(current, dp_lmac::MonitorMode::Capture(owner) if owner != target) {
                return Err(Error::MonitorOwned);
            }
        }
        Ok(())
    }

    fn capture_owner(&self, target: VifTarget) -> bool {
        self.monitor_mode() == Some(dp_lmac::MonitorMode::Capture(target))
    }

    const fn invalidate_capture(&mut self) {
        if let Some(program) = &mut self.lmac {
            program.monitor_publication = None;
        }
    }

    fn monitor_command(&self, ticket: ControlTicket) -> Result<Command, Error> {
        self.monitor_pending
            .filter(|pending| pending.ticket == ticket)
            .ok_or(Error::InvalidReservation)
    }

    fn runtime_radio_ref(&self) -> Result<&RadioReady, Error> {
        if !matches!(self.lane, Lane::Running) {
            return Err(Error::RadioNotReady);
        }
        let ready = self.radio_ready.as_ref().ok_or(Error::RadioNotReady)?;
        self.htt_version().ok_or(Error::HttNotReady)?;
        if !self.lmac_published() {
            return Err(Error::LmacNotReady);
        }
        Ok(ready)
    }

    fn runtime_radio(&self) -> Result<RadioReady, Error> {
        self.runtime_radio_ref().copied()
    }

    /// Original firmware rules for the selected PHY, not RF authorization.
    #[must_use = "intersect the original rule revision with host and board policy"]
    pub fn regulatory_rules(&self) -> Option<regulatory::Rules<'_>> {
        let ready = self.radio_ready()?;
        self.regulatory.rules(ready.plan().radio().phy())
    }

    /// Borrow the exact rule revision of a completely published program.
    #[must_use = "qualify a tuning only against its original published inventory"]
    pub fn programmed_rules<S>(
        &self,
        program: &regulatory::Program<S>,
    ) -> Option<regulatory::Rules<'_>> {
        let progress = self.regulatory.progress(program).ok()?;
        if progress.next != progress.total || !self.regulatory_programmed() {
            return None;
        }
        self.regulatory_rules()
    }

    /// Revalidate the exact originally published list and firmware rule
    /// identity, without borrowing its retained channel allocation.
    #[must_use = "do not publish a stale regulatory report or RF policy"]
    pub fn regulatory_current(&self, identity: regulatory::ProgramIdentity) -> bool {
        self.radio_ready()
            .is_some_and(|ready| ready.radio() == identity.radio)
            && self.regulatory.complete_program(identity.ticket)
            && self
                .regulatory_rules()
                .is_some_and(|rules| rules.revision == identity.revision)
    }

    /// Whether the current rule revision's complete list reached CE.
    #[must_use = "do not start RF owners before ordered list publication"]
    pub fn regulatory_programmed(&self) -> bool {
        self.radio_ready()
            .is_some_and(|ready| self.regulatory.programmed(ready.plan().radio().phy()))
    }

    /// True while the original regulatory owner has unprocessed radar
    /// observations. This gate closes under the same ingress serialization
    /// as CE/TCL publication, before dispatching the event to process context.
    #[must_use = "prevent RF publication during unresolved radar delivery"]
    pub const fn radar_pending(&self) -> bool {
        self.radar_delivery.pending()
    }

    /// Retire the exact delivered radar report after the original RF owner
    /// has revoked affected grants, stopped their producers and committed
    /// required durable exclusion. The caller must serialize this with
    /// shared RF admission. Neither this receipt nor a successful return
    /// certifies a physical DMA fence or establishes new CAC credit.
    ///
    /// # Errors
    /// Faulted epoch, foreign, duplicate or out-of-order receipt.
    pub fn complete_radar(&mut self, receipt: wmi_dfs::Receipt) -> Result<(), Error> {
        if self.lane == Lane::Faulted {
            return Err(Error::ControlState);
        }
        let radio = self.radio_ready.ok_or(Error::RadioNotReady)?.radio();
        self.radar_delivery
            .complete(radio, receipt)
            .map_err(Error::Radar)
    }

    /// Actual current scan program and absence of an unprocessed radar
    /// observation. Passive discovery can still inspect the retained domain.
    #[must_use = "require the actual current RF program and radar gate"]
    pub fn rf_programmed(&self) -> bool {
        !self.radar_pending() && self.regulatory_programmed()
    }

    fn regulatory_idle(&self) -> Result<RadioReady, Error> {
        let ready = self.runtime_radio()?;
        if !self.vdevs.regulatory_idle()
            || self.ul_ofdma.owns_radio()
            || self.scan_pending.is_some()
            || self.scan_state().is_some()
            || self.key_peer.is_some()
            || self.monitor_pending.is_some()
            || matches!(self.monitor_mode(), Some(dp_lmac::MonitorMode::Capture(_)))
        {
            return Err(regulatory::Error::Busy.into());
        }
        Ok(ready)
    }

    /// Revoke host admission immediately and issue a new policy revision.
    /// Previously published country requests still require their response;
    /// previously reserved scan/country commands cannot publish after this.
    /// The caller must stop and drain existing external RF users before
    /// preparing the new country or list transaction.
    /// # Errors
    /// Closed epoch or exhausted sequence.
    pub fn revoke_regulatory(
        &mut self,
        country: Option<wmi_regulatory::Country>,
    ) -> Result<regulatory::HostRevision, Error> {
        if self.lane == Lane::Faulted {
            return Err(Error::ControlState);
        }
        let host = regulatory::HostRevision {
            ticket: self.next_ticket()?,
            country,
        };
        self.regulatory.revoke_host(host);
        self.invalidate_capture();
        self.ul_ofdma.revoke_published();
        Ok(host)
    }

    /// Reserve a country update after every VDEV and monitor filter has
    /// stopped. IPQ5332 and QCN6432 use `INIT_COUNTRY`. An identical current
    /// country uses the retained rules instead of requesting an ambiguous
    /// repeated response.
    /// # Errors
    /// Incomplete startup, undrained owners, or failed credit reservation.
    pub fn prepare_country(
        &mut self,
        host: regulatory::HostRevision,
    ) -> Result<Option<CountryFrame>, Error> {
        let ready = self.regulatory_idle()?;
        if !self.regulatory.host_current(host) {
            return Err(regulatory::Error::Stale.into());
        }
        let Some(country) = host.country else {
            return Ok(None);
        };
        let phy = ready.plan().radio().phy();
        if self
            .regulatory
            .rules(phy)
            .is_some_and(|rules| rules.event.alpha2() == country.alpha2())
        {
            return Ok(None);
        }
        let payload = wmi_regulatory::initial_country(
            ready.radio(),
            wmi_regulatory::Selection::Alpha2(country),
        );
        let frame = self.prepare_command(
            Operation::Country { host, phy, country },
            ready.plan().endpoint(),
            &payload,
        )?;
        self.regulatory.revoke();
        Ok(Some(frame))
    }

    /// Query the exact country operation, including after its reply.
    #[must_use = "correlate a worker timeout or completion to the original country ticket"]
    pub fn country_state(&self, ticket: ControlTicket) -> regulatory::CountryState {
        use regulatory::CountryState;
        match self.lane {
            Lane::Faulted => CountryState::Unknown,
            Lane::Prepared(Command {
                ticket: expected,
                operation: Operation::Country { .. },
            }) if expected == ticket => CountryState::Prepared,
            Lane::Awaiting(Command {
                ticket: expected,
                operation: Operation::Country { .. },
            }) if expected == ticket => CountryState::Awaiting,
            _ if self.regulatory.country_accepted(ticket) => CountryState::Accepted,
            _ => CountryState::Unknown,
        }
    }

    /// Begin a fresh immutable list program for the exact rule revision.
    /// The caller must intersect all firmware, board and host restrictions
    /// and drain external RF owners before beginning. Superseding a partial
    /// sequence always restarts with a replacement, not an append.
    /// # Errors
    /// Stale rules, wrong radio, active owners or exhausted sequence.
    pub fn begin_scan_program<S: AsRef<[wmi_regulatory::ScanChannel]>>(
        &mut self,
        host: regulatory::HostRevision,
        revision: regulatory::Revision,
        policy: regulatory_policy::Policy,
        list: wmi_regulatory::ChannelList<S>,
    ) -> Result<regulatory::Program<S>, Error> {
        let ready = self.regulatory_idle()?;
        if !self.regulatory.host_current(host)
            || list.radio() != ready.radio()
            || self
                .regulatory
                .rules(ready.plan().radio().phy())
                .is_none_or(|rules| {
                    rules.revision != revision
                        || host
                            .country
                            .is_some_and(|country| rules.event.alpha2() != country.alpha2())
                })
        {
            return Err(regulatory::Error::Stale.into());
        }
        let rules = self
            .regulatory
            .rules(ready.plan().radio().phy())
            .ok_or(regulatory::Error::MissingRules)?;
        let upper_5g = self.phy_capabilities().is_some_and(|caps| {
            caps.services
                .contains(crate::radio_profile::UPPER_5G_SERVICE)
        });
        for &channel in list.channels() {
            let frequency = channel
                .channel
                .frequency_khz()
                .ok_or(regulatory::Error::ChannelPolicy)?
                / 1000;
            if ready
                .plan()
                .radio()
                .band(channel.channel.band)
                .is_none_or(|band| !band.contains(frequency))
                || !crate::radio_profile::channel_inventory(channel.channel.band)
                    .any(|physical| physical == channel.channel)
                || !crate::radio_profile::permits_region(
                    channel.channel.band,
                    upper_5g,
                    frequency,
                    20,
                    rules.event.linux_dfs_region(),
                )
                || policy.restrict_scan(rules.event, channel) != Some(channel)
            {
                return Err(regulatory::Error::ChannelPolicy.into());
            }
        }
        let ticket = self.next_ticket()?;
        Ok(self.regulatory.begin(revision, host, ticket, list))
    }

    /// Observe the exact immutable program's committed offset.
    /// # Errors
    /// Another program or rule revision superseded this token.
    pub fn scan_progress<S>(
        &self,
        program: &regulatory::Program<S>,
    ) -> Result<regulatory::Progress, Error> {
        if self.lane == Lane::Faulted {
            return Err(Error::ControlState);
        }
        Ok(self.regulatory.progress(program)?)
    }

    /// Encode a batch into caller-provided storage; CE owns offset advancement.
    /// # Errors
    /// Stale program, active owners, insufficient storage/credits or busy lane.
    pub fn prepare_scan_batch<S: AsRef<[wmi_regulatory::ScanChannel]>>(
        &mut self,
        program: &regulatory::Program<S>,
        output: &mut [u8],
    ) -> Result<Option<ScanFrame>, Error> {
        let ready = self.regulatory_idle()?;
        let progress = self.regulatory.progress(program)?;
        if progress.next == progress.total {
            return Ok(None);
        }
        let endpoint = ready.plan().endpoint();
        let binding = self.binding(endpoint).ok_or(Error::UnboundEndpoint)?;
        let available = self.available(endpoint);
        let budget = available
            .saturating_mul(u32::from(self.credit_size.get()))
            .saturating_sub(8);
        let pipe = crate::ce_profile::HOST
            .get(usize::from(binding.tx_pipe))
            .ok_or(Error::WrongPipe)?;
        let wire_limit = usize::from(binding.max_message).min(
            usize::try_from(pipe.max_bytes)
                .unwrap_or(usize::MAX)
                .saturating_sub(8),
        );
        if wire_limit < 52 {
            return Err(Error::MessageTooLong);
        }
        let limit = wire_limit.min(usize::try_from(budget).unwrap_or(usize::MAX));
        if limit < 52 {
            return Err(Error::NoCredits {
                required: 60_u32.div_ceil(u32::from(self.credit_size.get())),
                available,
            });
        }
        let batch = program.list.encode(progress.next, limit, output)?;
        let (ticket, reservation) = self.reserve_command(
            Operation::ScanBatch {
                host: program.host,
                program: program.ticket,
                revision: program.revision,
                next: batch.next,
            },
            endpoint,
            batch.bytes,
        )?;
        Ok(Some(ScanFrame {
            reservation,
            ticket,
            bytes: batch.bytes,
        }))
    }

    /// Exact hardware scan currently owning the radio, including preparation.
    #[must_use = "retain the original request until terminal firmware evidence"]
    pub fn scan_state(&self) -> Option<(scan::Identity, scan::State)> {
        self.scan.as_ref().and_then(scan::Lane::active)
    }

    fn check_scan_vif(&self, target: VifTarget) -> Result<(), Error> {
        if self.ul_ofdma.owns_radio() {
            return Err(Error::UlOfdma(ul_ofdma::Error::Admission));
        }
        let ready = self.runtime_radio()?;
        if target.radio != ready.radio() {
            return Err(scan::Error::WrongRadio.into());
        }
        let state = self.vdevs.state(target)?;
        if state.busy
            || !matches!(
                state.phase,
                vdev::Phase::Created
                    | vdev::Phase::Started
                    | vdev::Phase::Up
                    | vdev::Phase::StoppedUp
            )
        {
            return Err(vdev::Error::WrongPhase.into());
        }
        Ok(())
    }

    /// Prepare a hardware scan using the exact fully published channel program.
    /// The original firmware uses plain center frequencies in the scan list;
    /// no caller may introduce a channel outside the qualified inventory or
    /// request active DFS/off-channel transmission on passive channels.
    /// The scan identity and HTC credit reservation are one CE transaction.
    /// # Errors
    /// Stale channel program, foreign VIF, invalid request or unavailable transport.
    pub fn prepare_scan_start<S: AsRef<[wmi_regulatory::ScanChannel]>>(
        &mut self,
        target: VifTarget,
        program: &regulatory::Program<S>,
        request: scan::Request<'_>,
        output: &mut [u8],
    ) -> Result<ScanFrame<scan::Identity>, Error> {
        self.check_scan_vif(target)?;
        if self.lane != Lane::Running {
            return Err(Error::ControlState);
        }
        if self.radar_pending() || !self.regulatory.complete_program(program.ticket) {
            return Err(regulatory::Error::NotProgrammed.into());
        }
        for frequency in request
            .channels
            .iter()
            .copied()
            .chain(request.short_hints.iter().map(|hint| hint.frequency_flags))
            .chain(request.bssid_hints.iter().map(|hint| hint.frequency_flags))
        {
            let channel = program
                .channels()
                .iter()
                .find(|channel| {
                    channel
                        .channel
                        .frequency_khz()
                        .is_some_and(|khz| khz == frequency.saturating_mul(1000))
                })
                .ok_or(regulatory::Error::ChannelPolicy)?;
            // WMI_SCAN_FLAG_FORCE_ACTIVE_ON_DFS / OFFCHAN_MGMT_TX / OFFCHAN_DATA_TX.
            if (channel.passive || channel.radar) && request.flags & 0x6200 != 0 {
                return Err(regulatory::Error::ChannelPolicy.into());
            }
        }
        let endpoint = self.runtime_radio()?.plan().endpoint();
        let binding = self.binding(endpoint).ok_or(Error::UnboundEndpoint)?;
        let pipe = crate::ce_profile::HOST
            .get(usize::from(binding.tx_pipe))
            .ok_or(Error::WrongPipe)?;
        let limit = usize::from(binding.max_message).min(
            usize::try_from(pipe.max_bytes)
                .unwrap_or(usize::MAX)
                .saturating_sub(8),
        );
        let identity = self
            .scan
            .as_mut()
            .ok_or(Error::RadioNotReady)?
            .reserve(target)?;
        let result = (|| {
            let bytes = request.encode(identity, output, limit)?;
            let (_, reservation) = self.reserve_command(
                Operation::ScanStart {
                    identity,
                    program: program.ticket,
                },
                endpoint,
                bytes,
            )?;
            Ok(ScanFrame {
                reservation,
                ticket: identity,
                bytes,
            })
        })();
        if result.is_err() {
            self.scan
                .as_mut()
                .ok_or(Error::RadioNotReady)?
                .cancel(identity)?;
        }
        result
    }

    /// Prepare an exact stop-one request. An unpublished stop does not change
    /// the scan phase, and a terminal event may invalidate it before CE submission.
    /// # Errors
    /// Stale scan, wrong phase or unavailable transport.
    pub fn prepare_scan_stop(
        &mut self,
        identity: scan::Identity,
    ) -> Result<CommandFrame<36, scan::Identity>, Error> {
        let endpoint = self.runtime_radio()?.plan().endpoint();
        let payload = self
            .scan
            .as_ref()
            .ok_or(Error::RadioNotReady)?
            .prepare_stop(identity)?;
        let frame =
            self.prepare_command::<36>(Operation::ScanStop(identity), endpoint, &payload)?;
        Ok(CommandFrame {
            frame: frame.frame,
            reservation: frame.reservation,
            ticket: identity,
        })
    }

    /// Fault only the original published scan when its bounded stop/terminal
    /// wait expires. Timeout is not evidence that the hardware scan has stopped.
    /// # Errors
    /// Stale or unpublished scan, or already faulted transport.
    pub fn scan_timeout(&mut self, identity: scan::Identity) -> Result<(), Error> {
        if self.lane == Lane::Faulted {
            return Err(Error::ControlState);
        }
        match self.scan_state() {
            Some((active, scan::State::Prepared)) if active == identity => {
                Err(scan::Error::WrongState.into())
            }
            Some((active, _)) if active == identity => {
                self.lane = Lane::Faulted;
                Ok(())
            }
            _ => Err(scan::Error::WrongScan.into()),
        }
    }

    /// Allocate a firmware-local VDEV ID under the acknowledged resource
    /// profile. The host incarnation is monotonically unique in this boot.
    /// # Errors
    /// Incomplete radio startup, exhausted identifiers or full inventory.
    pub fn allocate_vdev(&mut self) -> Result<VifTarget, Error> {
        let ready = self.runtime_radio()?;
        Ok(self
            .vdevs
            .allocate(ready.radio(), ready.plan().resources().vdevs())?)
    }

    /// Reserve the radio's sole native monitor interface and its VDEV identity.
    /// The reservation survives a cancelled create and terminal deletion
    /// until dependent ownership has drained.
    ///
    /// # Errors
    /// Incomplete startup, existing monitor owner or exhausted VDEV inventory.
    pub fn allocate_monitor(&mut self) -> Result<VifTarget, Error> {
        let ready = self.runtime_radio()?;
        Ok(self
            .vdevs
            .allocate_monitor(ready.radio(), ready.plan().resources().vdevs())?)
    }

    /// Observe the exact incarnation, not merely a numeric firmware ID.
    /// # Errors
    /// Stale or unallocated target.
    pub fn vdev_state(&self, target: VifTarget) -> Result<vdev::State, Error> {
        Ok(self.vdevs.state(target)?)
    }

    /// Coherent committed VDEV creation and parameter state.
    ///
    /// # Errors
    /// Stale or unallocated target.
    pub fn vdev_snapshot(&self, target: VifTarget) -> Result<vdev::Snapshot, Error> {
        Ok(self.vdevs.snapshot(target)?)
    }

    /// Current firmware data configuration for this exact VDEV.
    /// The shared MAC and RF owners must also authorize the packet.
    ///
    /// # Errors
    /// Stale or unconfigured VDEV, inactive transport or regulatory policy.
    pub fn tx_config(&self, target: VifTarget) -> Result<vdev::TxConfig, Error> {
        self.check_management_vif(target)?;
        Ok(self
            .vdevs
            .tx_config(target)?
            .with_radar_revision(self.radar_delivery.revision()))
    }

    /// Exact published firmware response, not an unpublished reservation.
    ///
    /// # Errors
    /// Stale or unallocated VDEV.
    pub fn vdev_awaiting(&self, target: VifTarget) -> Result<Option<vdev::Ticket>, Error> {
        Ok(self.vdevs.awaiting(target)?)
    }

    /// The original acknowledged channel profile for this VDEV.
    ///
    /// # Errors
    /// Stale or unallocated VDEV.
    pub fn vdev_started(&self, target: VifTarget) -> Result<Option<wmi_vdev::StartProfile>, Error> {
        Ok(self.vdevs.started(target)?)
    }

    /// Return a vacant or firmware-deleted VDEV only after the caller has
    /// drained ordered ingress, dependent peer/packet owners and readers.
    /// AP removal additionally requires the original firmware countdown
    /// producer to be fenced before allowing the wire VDEV ID to be reused.
    /// # Errors
    /// Stale, nonterminal or occupied target.
    pub fn release_vdev_drained(
        &mut self,
        target: VifTarget,
        peers: &peer::Registry<'_>,
    ) -> Result<(), Error> {
        self.check_twt_vif_drain(target)?;
        Self::check_peer_drain(Some(peers), target)?;
        self.ap_removals
            .check_release(target)
            .map_err(Error::DynamicLink)?;
        self.vdevs.release_drained(target)?;
        self.ap_removals.release_drained(target);
        Ok(())
    }

    /// Reserve the exact VDEV transition and negotiated HTC credits in one
    /// transaction. Failed credit admission rolls back the VDEV reservation.
    /// # Errors
    /// Incomplete startup, stale target, illegal transition or insufficient
    /// credits/message capacity.
    pub fn prepare_vdev(
        &mut self,
        command: vdev::Command<'_>,
        peers: Option<&peer::Registry<'_>>,
    ) -> Result<VdevFrame, Error> {
        let mut frame = [0; wmi_vdev::MAX_COMMAND_BYTES + 8];
        let prepared = self.prepare_vdev_payload(command, peers, &mut frame[8..])?;
        frame[..8].copy_from_slice(&prepared.reservation.header.to_wire());
        Ok(CommandFrame {
            frame,
            reservation: prepared.reservation,
            ticket: prepared.ticket,
        })
    }

    /// Request an independent firmware TSF/QTimer observation for a live
    /// started interface. No RF operation, response cookie, or exclusive
    /// pending command lane is implied. A later event is not a completion.
    ///
    /// # Errors
    /// Unsupported service, stale target, incomplete radio startup, inactive
    /// or transitioning VDEV, or insufficient negotiated message/credits.
    pub fn prepare_clock_snapshot(
        &mut self,
        target: VifTarget,
    ) -> Result<ClockSnapshotFrame, Error> {
        let endpoint = self.check_snapshot_target(target)?;
        let payload = clock_telemetry::snapshot_request(target);
        let mut frame = [0; clock_telemetry::SNAPSHOT_COMMAND_BYTES + 8];
        frame[8..].copy_from_slice(&payload);
        let mut reservation = self.reserve(endpoint, payload.len())?;
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        reservation.purpose = Purpose::ClockSnapshot(target);
        Ok(CommandFrame {
            frame,
            reservation,
            ticket: target,
        })
    }

    fn check_snapshot_target(&self, target: VifTarget) -> Result<Endpoint, Error> {
        let ready = self.runtime_radio()?;
        if target.radio != ready.radio() {
            return Err(Error::WrongRadioPlan);
        }
        let state = self.vdevs.state(target)?;
        if state.busy || !matches!(state.phase, vdev::Phase::Started | vdev::Phase::Up) {
            return Err(Error::Vdev(vdev::Error::WrongPhase));
        }
        let caps = self.phy_capabilities().ok_or(Error::RadioNotReady)?;
        if !caps.services.contains(clock_telemetry::SNAPSHOT_SERVICE) {
            return Err(Error::SnapshotUnsupported);
        }
        Ok(ready.plan().endpoint())
    }

    /// Prepare a shared MAC beacon template using caller-owned encoding scratch.
    /// # Errors
    /// Invalid AP timing/identity, missing regulatory authorization, busy VDEV,
    /// short scratch or insufficient negotiated message/credit capacity.
    pub fn prepare_beacon(
        &mut self,
        template: crate::wmi_beacon::Template<'_>,
        scratch: &mut [u8],
    ) -> Result<BeaconFrame, Error> {
        self.prepare_vdev_payload(vdev::Command::Beacon(template), None, scratch)
    }

    fn check_native_he_block_ack(
        &self,
        ready: &RadioReady,
        target: VifTarget,
    ) -> Result<(), Error> {
        if target.radio != ready.radio() {
            return Err(Error::WrongRadioPlan);
        }
        let band = ready
            .native_he_block_ack_band()
            .ok_or(Error::WrongRadioPlan)?;
        let companion = if band == Band::Ghz5 {
            let startup = self.discovery.as_ref().ok_or(Error::WrongRadioPlan)?;
            Some(
                ap_power::PowerBand::Companion
                    .limits(ready.plan(), startup)
                    .ok_or(Error::WrongRadioPlan)?,
            )
        } else {
            None
        };
        let started = self.vdevs.started(target)?.ok_or(vdev::Error::WrongPhase)?;
        if started.native_he_block_ack_band() != Some(band) {
            return Err(vdev::Error::WrongPhase.into());
        }
        if companion.is_some_and(|limits| {
            !limits.contains(started.channel.primary_mhz)
                || limits.streams() != Some(started.streams)
        }) {
            return Err(Error::WrongRadioPlan);
        }
        Ok(())
    }

    fn prepare_vdev_payload(
        &mut self,
        command: vdev::Command<'_>,
        peers: Option<&peer::Registry<'_>>,
        scratch: &mut [u8],
    ) -> Result<BeaconFrame, Error> {
        let he_block_ack = command.operation() == vdev::Operation::HeBlockAck;
        let rf = matches!(
            command,
            vdev::Command::Start(_) | vdev::Command::Up(_) | vdev::Command::Beacon(_)
        ) || he_block_ack;
        let delete = matches!(command, vdev::Command::Delete(_));
        if rf && self.ap_removals.published(command.target()) {
            return Err(Error::DynamicLink(dynamic_link::Error::Busy));
        }
        if Self::twt_disrupts_vif(command.operation()) {
            self.check_twt_vif_drain(command.target())?;
        }
        if self
            .key_peer
            .is_some_and(|peer| peer.spec.vif == command.target())
        {
            return Err(wmi_key::Error::Busy.into());
        }
        if self.scan_state().is_some_and(|(identity, state)| {
            identity.target() == command.target()
                && (state == scan::State::Prepared
                    || !matches!(command, vdev::Command::SetParam(_)))
        }) {
            return Err(scan::Error::Busy.into());
        }
        if delete {
            if self.monitor_mode() == Some(dp_lmac::MonitorMode::Capture(command.target())) {
                return Err(Error::MonitorOwned);
            }
            Self::check_peer_drain(peers, command.target())?;
        }
        let ready = self.runtime_radio()?;
        if he_block_ack {
            self.check_native_he_block_ack(&ready, command.target())?;
        }
        if rf && !self.rf_programmed() {
            return Err(regulatory::Error::NotProgrammed.into());
        }
        let endpoint = ready.plan().endpoint();
        let binding = self.binding(endpoint).ok_or(Error::UnboundEndpoint)?;
        let pipe = crate::ce_profile::HOST
            .get(usize::from(binding.tx_pipe))
            .ok_or(Error::WrongPipe)?;
        let limit = usize::from(binding.max_message).min(
            usize::try_from(pipe.max_bytes)
                .unwrap_or(usize::MAX)
                .saturating_sub(8),
        );
        if let vdev::Command::Beacon(template) = command
            && template.bytes().map_err(vdev::Error::from)? > limit
        {
            return Err(Error::MessageTooLong);
        }
        let length = scratch.len().min(limit);
        let revision = self
            .vdev_revision
            .checked_add(1)
            .ok_or(Error::SerialExhausted)?;
        let prepared = self.vdevs.prepare(command, &mut scratch[..length])?;
        self.vdev_revision = revision;
        self.ul_ofdma.revoke_published();
        self.tpc.vdev_changing(command);
        let mut reservation = match self.reserve(endpoint, prepared.bytes) {
            Ok(reservation) => reservation,
            Err(error) => {
                self.vdevs.cancel(prepared.ticket)?;
                return Err(error);
            }
        };
        reservation.purpose = Purpose::Vdev {
            ticket: prepared.ticket,
            delete,
            rf,
            management_drain: matches!(
                command,
                vdev::Command::Start(_)
                    | vdev::Command::Down(_)
                    | vdev::Command::Stop(_)
                    | vdev::Command::Delete(_)
            ),
        };
        Ok(ScratchFrame {
            reservation,
            ticket: prepared.ticket,
            bytes: prepared.bytes,
        })
    }

    /// One radio-scoped original manual trigger owner. This is observation
    /// only; a Retired slot does not confer experimental scheduling rights.
    #[must_use = "the phase determines whether submission or retirement is allowed"]
    pub const fn ul_ofdma_phase(&self) -> ul_ofdma::Phase {
        self.ul_ofdma.phase()
    }

    fn ul_ofdma_route(&self, route: ul_ofdma::Route) -> Result<Endpoint, Error> {
        use wireless_ieee80211::phy::Bandwidth;
        if self.lane != Lane::Running
            || !self.rf_programmed()
            || self.monitor_pending.is_some()
            || matches!(self.monitor_mode(), Some(dp_lmac::MonitorMode::Capture(_)))
            || self.scan_pending.is_some()
            || self.scan_state().is_some()
        {
            return Err(Error::UlOfdma(ul_ofdma::Error::Admission));
        }
        let ready = self.runtime_radio()?;
        if ready.radio() != route.vif.radio {
            return Err(Error::WrongRadioPlan);
        }
        let vdev = self.vdevs.snapshot(route.vif)?;
        if vdev.state.busy
            || vdev.state.phase != vdev::Phase::Up
            || vdev.kind != Some(wmi_vdev::Kind::Ap)
        {
            return Err(Error::UlOfdma(ul_ofdma::Error::Admission));
        }
        let profile = self
            .vdevs
            .started(route.vif)?
            .ok_or(Error::UlOfdma(ul_ofdma::Error::Identity))?;
        let width = match profile.channel.mode {
            16 | 21 | 24 | 31 => Bandwidth::M20,
            17 | 22 | 25 | 32 => Bandwidth::M40,
            18 | 26 => Bandwidth::M80,
            20 | 28 => Bandwidth::M160,
            30 => Bandwidth::M320,
            _ => return Err(Error::UlOfdma(ul_ofdma::Error::Geometry)),
        };
        let blocks = width.subchannels();
        let first = profile
            .channel
            .center_mhz
            .checked_sub((blocks - 1) * 10)
            .ok_or(Error::UlOfdma(ul_ofdma::Error::Geometry))?;
        let offset = profile
            .channel
            .primary_mhz
            .checked_sub(first)
            .ok_or(Error::UlOfdma(ul_ofdma::Error::Geometry))?;
        let active_mask = (1_u32 << blocks) - 1;
        let punctured = !profile.punct_bitmap & active_mask;
        if width != route.channel.width
            || offset % 20 != 0
            || offset / 20 != route.channel.primary
            || punctured != u32::from(route.channel.punctured)
            || route.channel.validate().is_err()
        {
            return Err(Error::UlOfdma(ul_ofdma::Error::Geometry));
        }
        Ok(ready.plan().endpoint())
    }

    /// Prepare a manual trigger in its original boot-owned transaction slot.
    ///
    /// The experimental scheduler must retain exclusive RF, queue and peer
    /// authorization, and supply its current request again at the actual CE
    /// doorbell. The generic publication path cannot consume this reservation.
    /// No ordinary scheduler automatically calls this experimental interface.
    ///
    /// # Errors
    /// Unsupported capability, stale route, non-AP VDEV, lost admission,
    /// invalid geometry or retained unfenced owner; unavailable HTC credits.
    #[inline(never)]
    pub fn prepare_ul_ofdma(
        &mut self,
        request: ul_ofdma::Request<'_>,
        peers: &peer::Registry<'_>,
    ) -> Result<UlOfdmaFrame, Error> {
        let endpoint = self.ul_ofdma_route(request.route)?;
        let services = self
            .phy_capabilities()
            .ok_or(Error::RadioNotReady)?
            .services;
        let program = self
            .regulatory
            .programmed_ticket()
            .ok_or(Error::UlOfdma(ul_ofdma::Error::Admission))?;
        self.ul_ofdma
            .reserve(request, &services, peers)
            .map_err(Error::UlOfdma)?;
        let ticket = self.ul_ofdma.ticket().ok_or(Error::InvalidReservation)?;
        let mut frame = [0; ul_ofdma::MAX_BYTES + 8];
        let len = match self.ul_ofdma.arm(request, &services, peers) {
            Ok(bytes) => {
                frame[8..8 + bytes.len()].copy_from_slice(bytes);
                bytes.len()
            }
            Err(error) => {
                self.ul_ofdma.drain();
                return Err(Error::UlOfdma(error));
            }
        };
        let mut reservation = match self.reserve(endpoint, len) {
            Ok(reservation) => reservation,
            Err(error) => {
                // No reservation or descriptor was handed out.
                self.ul_ofdma.commit_not_sent();
                return Err(error);
            }
        };
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        reservation.purpose = Purpose::UlOfdma(ticket.generation());
        self.ul_vdev_revision = self.vdev_revision;
        self.ul_program = Some(program);
        Ok(CommandFrame {
            frame,
            reservation,
            ticket,
        })
    }

    fn twt_routes(&self) -> impl Iterator<Item = TwtRoute> + '_ {
        self.twt_used.iter().filter_map(|entry| entry.live).chain(
            self.twt_prepared
                .as_ref()
                .map(|pending| TwtRoute::from_submission(&pending.submission)),
        )
    }

    fn check_twt_vif_drain(&self, target: VifTarget) -> Result<(), Error> {
        if self.twt_routes().any(|route| route.vif == target) {
            return Err(Error::Twt(twt_dialog::Error::Busy));
        }
        Ok(())
    }

    fn check_twt_peer_drain(&self, link: peer::LinkId) -> Result<(), Error> {
        if self.twt_routes().any(|route| route.link == link) {
            return Err(Error::Twt(twt_dialog::Error::Busy));
        }
        Ok(())
    }

    const fn twt_disrupts_vif(operation: vdev::Operation) -> bool {
        matches!(
            operation,
            vdev::Operation::Start
                | vdev::Operation::Down
                | vdev::Operation::Stop
                | vdev::Operation::Delete
        )
    }

    /// Inspect the original radio-wide TWT state. A reported enable is
    /// not an installed agreement or authorization to perform RF work.
    #[must_use = "distinguish prepared, uncertain and confirmed radio state"]
    pub const fn twt_radio_phase(&self) -> TwtRadioPhase {
        self.twt_radio
    }

    /// Prepare a radio enable/disable using the original acknowledged
    /// WMI endpoint. Reserve the exact result selector before mapping.
    ///
    /// # Errors
    /// Unavailable runtime, missing advertised TWT roles, invalid policy,
    /// conflicting/retired selector, or insufficient credits.
    pub fn prepare_twt_radio(
        &mut self,
        command: twt_dialog::RadioCommand,
    ) -> Result<TwtRadioFrame, Error> {
        let ready = self.runtime_radio()?;
        let enable = command.enables();
        if !matches!(
            (self.twt_radio, enable),
            (TwtRadioPhase::Inactive, true) | (TwtRadioPhase::Enabled, false)
        ) {
            return Err(Error::Twt(twt_dialog::Error::Action));
        }
        if !enable
            && (self.twt_prepared.is_some()
                || self.twt_used.iter().any(|entry| entry.live.is_some()))
        {
            return Err(Error::Twt(twt_dialog::Error::Busy));
        }
        let caps = self.phy_capabilities().ok_or(Error::RadioNotReady)?;
        if enable
            && !twt_dialog::Role::Requester.advertised(&caps.services, false)
            && !twt_dialog::Role::Responder.advertised(&caps.services, false)
        {
            return Err(Error::Twt(twt_dialog::Error::Unsupported));
        }
        let mut frame = [0; 84];
        let bytes = command
            .encode(ready.radio().firmware_pdev, &mut frame[8..])
            .map_err(Error::Twt)?;
        let ticket = self.next_ticket()?;
        let mut reservation = self.reserve(ready.plan().endpoint(), bytes)?;
        reservation.purpose = Purpose::TwtRadio(ticket);
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        self.twt_radio = TwtRadioPhase::Prepared { ticket, enable };
        Ok(CommandFrame {
            frame,
            reservation,
            ticket,
        })
    }

    pub(crate) fn validate_ul_ofdma(
        &self,
        generation: NonZeroU64,
        request: ul_ofdma::Request<'_>,
        peers: &peer::Registry<'_>,
    ) -> Result<(), Error> {
        let ticket = self.ul_ofdma.ticket().ok_or(Error::InvalidReservation)?;
        if ticket.generation() != generation
            || self.ul_vdev_revision != self.vdev_revision
            || self.ul_program != self.regulatory.programmed_ticket()
        {
            return Err(Error::UlOfdma(ul_ofdma::Error::Identity));
        }
        self.ul_ofdma_route(request.route)?;
        let services = self
            .phy_capabilities()
            .ok_or(Error::RadioNotReady)?
            .services;
        self.ul_ofdma
            .revalidate_armed(generation, request, &services, peers)
            .map_err(Error::UlOfdma)
    }

    pub(crate) const fn commit_ul_ofdma(&mut self, stamp: wireless_mac80211::telemetry::Stamp) {
        self.ul_ofdma.commit_sent(stamp);
    }

    /// Current original ingress ticket, not permission to send another
    /// command. Capture it under the original receive serialization, before
    /// queueing any packet for a later consumer.
    #[must_use = "only the current published generation can be observed"]
    pub fn ul_ofdma_ticket(&self) -> Option<ul_ofdma::Ticket> {
        if matches!(
            self.ul_ofdma.phase(),
            ul_ofdma::Phase::Active | ul_ofdma::Phase::FeedbackEnded
        ) {
            self.ul_ofdma.ticket()
        } else {
            None
        }
    }

    /// Correlate an original validated WMI receive with the active trigger.
    ///
    /// The caller supplies the original captured ticket and timestamp,
    /// never a later current ticket for an already queued packet. Invoke
    /// after the normal receive path has consumed HTC trailer credits.
    ///
    /// # Errors
    /// Wrong original source, stale command or peer, invalid event, or expiry.
    #[inline(never)]
    pub fn observe_ul_ofdma(
        &mut self,
        ticket: ul_ofdma::Ticket,
        stamp: wireless_mac80211::telemetry::Stamp,
        event: Inbound<'_>,
        peers: &peer::Registry<'_>,
    ) -> Result<ul_ofdma::Event, Error> {
        if self.ul_ofdma_ticket() != Some(ticket) {
            return Err(Error::UlOfdma(ul_ofdma::Error::Identity));
        }
        let Inbound::Service {
            endpoint,
            service,
            payload,
            ..
        } = event
        else {
            return Err(Error::UlOfdma(ul_ofdma::Error::Wire));
        };
        let route = self.ul_ofdma.route_for(ticket).map_err(Error::UlOfdma)?;
        // A foreign endpoint is just a rejected report, not evidence that
        // the original radio's authorization was revoked.
        if self
            .binding(endpoint)
            .is_none_or(|binding| binding.service != service)
            || self
                .radio_ready()
                .is_none_or(|ready| ready.plan().endpoint() != endpoint)
        {
            return Err(Error::UlOfdma(ul_ofdma::Error::Identity));
        }
        if self.ul_ofdma_route(route) != Ok(endpoint)
            || self.ul_vdev_revision != self.vdev_revision
            || self.ul_program != self.regulatory.programmed_ticket()
        {
            self.ul_ofdma.revoke_published();
            return Err(Error::UlOfdma(ul_ofdma::Error::Identity));
        }
        let message =
            wmi::Message::parse(payload).map_err(|_| Error::UlOfdma(ul_ofdma::Error::Wire))?;
        let ingress = ul_ofdma::Ingress {
            route,
            generation: ticket.generation(),
            stamp,
        };
        match message.header.id {
            wmi::MessageId::UL_OFDMA_SU => self
                .ul_ofdma
                .feedback(
                    ingress,
                    ul_ofdma::Feedback::parse(message).map_err(Error::UlOfdma)?,
                    peers,
                )
                .map(ul_ofdma::Event::Feedback)
                .map_err(Error::UlOfdma),
            wmi::MessageId::UL_OFDMA_MU => self
                .ul_ofdma
                .rx(
                    ingress,
                    ul_ofdma::Rx::parse(message).map_err(Error::UlOfdma)?,
                    peers,
                )
                .map(ul_ofdma::Event::Rx)
                .map_err(Error::UlOfdma),
            _ => Err(Error::UlOfdma(ul_ofdma::Error::Wire)),
        }
    }

    /// Expire the original published transaction without inventing terminal
    /// feedback. Expiry preserves producer ownership.
    ///
    /// # Errors
    /// Wrong ticket, phase or clock.
    pub fn expire_ul_ofdma(
        &mut self,
        ticket: ul_ofdma::Ticket,
        stamp: wireless_mac80211::telemetry::Stamp,
    ) -> Result<bool, Error> {
        if self.ul_ofdma_ticket() != Some(ticket) {
            return Err(Error::UlOfdma(ul_ofdma::Error::Identity));
        }
        self.ul_ofdma.expire(stamp).map_err(Error::UlOfdma)
    }

    /// Stop observations without releasing an already published producer.
    /// An unpublished mapped command must use the normal cancellation path.
    ///
    /// # Errors
    /// Wrong original ticket or unpublished command.
    pub fn drain_ul_ofdma(&mut self, ticket: ul_ofdma::Ticket) -> Result<(), Error> {
        if self.ul_ofdma.ticket() != Some(ticket)
            || !matches!(
                self.ul_ofdma.phase(),
                ul_ofdma::Phase::Active | ul_ofdma::Phase::FeedbackEnded | ul_ofdma::Phase::Drain
            )
        {
            return Err(Error::UlOfdma(ul_ofdma::Error::Identity));
        }
        self.ul_ofdma.drain();
        Ok(())
    }

    /// Release the original slot after the actual external producer fence
    /// and all ordered ingress consumers have joined. Terminal feedback,
    /// descriptor completion or silence is not a fence.
    ///
    /// # Errors
    /// Wrong original ticket or phase.
    pub fn retire_ul_ofdma_fenced(&mut self, ticket: ul_ofdma::Ticket) -> Result<(), Error> {
        let route = self.ul_ofdma.route_for(ticket).map_err(Error::UlOfdma)?;
        self.ul_ofdma
            .fenced(route, ticket.generation())
            .map_err(Error::UlOfdma)
    }

    /// Mark an exact published radio operation uncertain without releasing
    /// its selector. A late matching success may still reconcile it.
    ///
    /// # Errors
    /// Unpublished, retired or foreign operation.
    pub fn twt_radio_timeout(&mut self, expected: ControlTicket) -> Result<(), Error> {
        match self.twt_radio {
            TwtRadioPhase::Awaiting { ticket, enable } if ticket == expected => {
                self.twt_radio = TwtRadioPhase::Uncertain { ticket, enable };
                Ok(())
            }
            _ => Err(Error::Twt(twt_dialog::Error::Stale)),
        }
    }

    fn check_twt_submission(
        &self,
        submission: &twt_owner::Submission,
        peers: &peer::Registry<'_>,
    ) -> Result<(), Error> {
        if self.twt_radio != TwtRadioPhase::Enabled {
            return Err(Error::Twt(twt_dialog::Error::Action));
        }
        let binding = submission.binding();
        let target = binding.route().spec.vif;
        self.check_management_vif(target)?;
        let vif = self.vdevs.snapshot(target)?;
        if vif.state.phase != vdev::Phase::Up
            || !matches!(
                (binding.role(), vif.kind),
                (twt_dialog::Role::Requester, Some(wmi_vdev::Kind::Station))
                    | (twt_dialog::Role::Responder, Some(wmi_vdev::Kind::Ap))
            )
            || matches!(self.monitor_mode(), Some(dp_lmac::MonitorMode::Capture(_)))
        {
            return Err(Error::Twt(twt_dialog::Error::Unsupported));
        }
        submission.validate_peer(peers).map_err(Error::Twt)?;
        let caps = self.phy_capabilities().ok_or(Error::RadioNotReady)?;
        submission
            .validate_services(&caps.services)
            .map_err(Error::Twt)?;
        let epoch = submission.ticket().id().epoch();
        if self.twt_epoch.is_some_and(|current| current != epoch) {
            return Err(Error::Twt(twt_dialog::Error::Stale));
        }
        let entry = self.twt_used[usize::from(submission.dialog().id)];
        let route = TwtRoute::from_submission(submission);
        if entry.used & submission.operation().mask() != 0
            || if submission.operation() == twt_dialog::Operation::Add {
                entry.live.is_some()
            } else {
                entry.live != Some(route)
            }
        {
            return Err(Error::Twt(twt_dialog::Error::Busy));
        }
        Ok(())
    }

    /// Reserve one mapped dialog command for the original shared action.
    /// Other published dialog operations remain independent; only the
    /// short prepublication transport reservation is serialized.
    ///
    /// # Errors
    /// Stale authority/peer, unavailable radio or VDEV, unpublished RF
    /// policy, reused selector, conflicting reservation or HTC credits.
    pub fn prepare_twt_dialog<S, A>(
        &mut self,
        dialogs: &twt_owner::Dialogs<S>,
        authority: &TwtAuthority<A>,
        peers: &peer::Registry<'_>,
        submission: &twt_owner::Submission,
    ) -> Result<TwtDialogFrame, Error>
    where
        S: AsRef<[twt_owner::DialogSlot]> + AsMut<[twt_owner::DialogSlot]>,
        A: AsRef<[TwtSlot]> + AsMut<[TwtSlot]>,
    {
        if self.twt_prepared.is_some() {
            return Err(Error::Twt(twt_dialog::Error::Busy));
        }
        let ready = self.runtime_radio()?;
        if dialogs.radio() != ready.radio() {
            return Err(Error::WrongRadioPlan);
        }
        dialogs
            .validate(authority, peers, submission)
            .map_err(Error::Twt)?;
        self.check_twt_submission(submission, peers)?;
        let mut frame = [0; twt_dialog::MAX_BYTES + 8];
        let bytes = submission.encode(&mut frame[8..]).map_err(Error::Twt)?;
        let ticket = self.next_ticket()?;
        let mut reservation = self.reserve(ready.plan().endpoint(), bytes)?;
        reservation.purpose = Purpose::TwtDialog(ticket);
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        self.twt_prepared = Some(TwtPrepared {
            ticket,
            submission: *submission,
        });
        Ok(CommandFrame {
            frame,
            reservation,
            ticket,
        })
    }

    /// Serialize the original shared authority and association through the
    /// actual CE submission. The closure must use the original CE owner;
    /// only its successful doorbell commit produces the publication token.
    /// Generic publication cannot consume this reservation outside this
    /// scope. A descriptor error leaves both owners available for retry.
    ///
    /// # Errors
    /// Missing, stale or already published reservation, stale association
    /// or shared authority, or revoked RF admission.
    pub fn publish_twt_dialog<S, A, R>(
        &mut self,
        dialogs: &mut twt_owner::Dialogs<S>,
        authority: &TwtAuthority<A>,
        peers: &mut peer::Registry<'_>,
        ticket: ControlTicket,
        submit: impl FnOnce(&mut Self, &mut peer::Registry<'_>) -> R,
    ) -> Result<R, Error>
    where
        S: AsRef<[twt_owner::DialogSlot]> + AsMut<[twt_owner::DialogSlot]>,
        A: AsRef<[TwtSlot]> + AsMut<[TwtSlot]>,
    {
        if self.scope.is_some() || self.twt_published.is_some() {
            return Err(Error::InvalidReservation);
        }
        let pending = self
            .twt_prepared
            .filter(|p| p.ticket == ticket)
            .ok_or(Error::InvalidReservation)?;
        let commit = dialogs
            .authorize(authority, peers, &pending.submission)
            .map_err(Error::Twt)?;
        self.check_twt_submission(&pending.submission, peers)?;
        self.scope = Some(ScopedPublication::Armed(Scope::Twt(ticket)));
        let result = submit(self, peers);
        self.scope = None;
        if let Some(published) = self.twt_published.take() {
            commit.published(published);
        }
        Ok(result)
    }

    /// Join the exact stamped original result with independently
    /// qualified negotiation, installation or no-effect evidence. ACKs,
    /// prepublication observations and retired selectors cannot complete
    /// a shared action. Only definitive agreement retirement releases
    /// the radio's retained-dialog bit, not the selector history.
    ///
    /// # Errors
    /// Foreign or stale namespace/operation, malformed or contradictory
    /// outcome, or stale peer/association.
    pub fn complete_twt_dialog<S, A>(
        &mut self,
        dialogs: &mut twt_owner::Dialogs<S>,
        authority: &mut TwtAuthority<A>,
        peers: &peer::Registry<'_>,
        observation: twt_owner::Observation,
        outcome: TwtCompletion,
    ) -> Result<(), Error>
    where
        S: AsRef<[twt_owner::DialogSlot]> + AsMut<[twt_owner::DialogSlot]>,
        A: AsRef<[TwtSlot]> + AsMut<[TwtSlot]>,
    {
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        if dialogs.radio() != ready.radio() || self.twt_epoch != Some(dialogs.epoch()) {
            return Err(Error::Twt(twt_dialog::Error::Stale));
        }
        let (handle, retained) = dialogs
            .complete(authority, peers, observation, outcome)
            .map_err(Error::Twt)?;
        if !retained {
            self.twt_used[usize::from(handle)].live = None;
        }
        Ok(())
    }

    /// Reserve a typed, live-authorized spatial reuse command.
    ///
    /// The caller retains the RF/power owners through CE publication; this
    /// layer independently checks the acknowledged boot and live VDEV cohort.
    /// No raw WMI send can substitute for the authorization token.
    /// # Errors
    /// Wrong boot/profile, stale or incomplete VDEV cohort, active monitor,
    /// revoked regulatory publication or unavailable HTC credits.
    pub fn prepare_spatial_reuse(
        &mut self,
        command: sr_control::AuthorizedCommand<'_>,
    ) -> Result<SpatialReuseFrame, Error> {
        let ready = self.runtime_radio()?;
        if ready.radio() != command.radio {
            return Err(Error::WrongRadioPlan);
        }
        let caps = self.phy_capabilities().ok_or(Error::RadioNotReady)?;
        command
            .profile
            .validate(&caps.services)
            .map_err(Error::SpatialReuse)?;
        if let Some(target) = command.target {
            let state = self.vdevs.state(target)?;
            if state.busy
                || matches!(
                    state.phase,
                    vdev::Phase::Vacant | vdev::Phase::Deleted | vdev::Phase::Faulted
                )
            {
                return Err(Error::Vdev(vdev::Error::WrongPhase));
            }
        }
        if command.rf
            && (!self.rf_programmed()
                || self.monitor_pending.is_some()
                || matches!(self.monitor_mode(), Some(dp_lmac::MonitorMode::Capture(_)))
                || !self
                    .vdevs
                    .spatial_reuse_cohort(command.radio, command.cohort))
        {
            return Err(Error::SpatialReuse(sr_control::Error::Identity));
        }
        let ticket = command.ticket();
        let rf = command.rf;
        let encoded = command.into_frame();
        let mut frame = [0; 36];
        let payload = encoded.as_bytes();
        frame[8..8 + payload.len()].copy_from_slice(payload);
        let mut reservation = self.reserve(ready.plan().endpoint(), payload.len())?;
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        reservation.purpose = Purpose::SpatialReuse {
            vdev_revision: self.vdev_revision,
            rf,
        };
        Ok(CommandFrame {
            frame,
            reservation,
            ticket,
        })
    }

    /// Reserve the original global SAWF class command and HTC credits
    /// together. A failed credit reservation cancels the class ticket.
    ///
    /// # Errors
    /// Wrong boot, inactive transport, incompatible class state or credits.
    pub fn prepare_sawf_class<S, C>(
        &mut self,
        owner: &mut sawf_class::Table<S, C>,
        class: sawf::ClassId,
    ) -> Result<Option<SawfClassFrame>, Error>
    where
        S: DerefMut<Target = [sawf_class::ClassSlot]>,
        C: DerefMut<Target = [sawf_class::ConsumerSlot]>,
    {
        if self.lane != Lane::Running || owner.boot() != self.boot {
            return Err(Error::ControlState);
        }
        let ready = self.runtime_radio()?;
        let endpoint = ready.plan().endpoint();
        let limit = usize::from(
            self.binding(endpoint)
                .ok_or(Error::UnboundEndpoint)?
                .max_message,
        );
        let mut frame = [0; sawf::CLASS_BYTES + 8];
        let Some(ticket) = owner
            .prepare(class, limit, &mut frame[8..])
            .map_err(Error::SawfClass)?
        else {
            return Ok(None);
        };
        let cancellation = owner.cancellation(ticket).map_err(Error::SawfClass)?;
        let bytes = match ticket.action() {
            sawf_class::Action::Create => sawf::CLASS_BYTES,
            sawf_class::Action::Disable => sawf::DISABLE_BYTES,
        };
        let mut reservation = match self.reserve(endpoint, bytes) {
            Ok(reservation) => reservation,
            Err(error) => {
                cancellation.cancel();
                return Err(error);
            }
        };
        reservation.purpose = Purpose::Sawf(SawfTicket::Class(ticket));
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        Ok(Some(CommandFrame {
            frame,
            reservation,
            ticket,
        }))
    }

    /// Keep the original class table exclusively authorized through the
    /// actual CE commit. Ring backpressure retains both original owners.
    ///
    /// # Errors
    /// Foreign or stale class owner, inactive transport or nested publication.
    pub fn publish_sawf_class<S, C, R>(
        &mut self,
        owner: &mut sawf_class::Table<S, C>,
        ticket: sawf_class::Ticket,
        submit: impl FnOnce(&mut Self) -> R,
    ) -> Result<R, Error>
    where
        S: DerefMut<Target = [sawf_class::ClassSlot]>,
        C: DerefMut<Target = [sawf_class::ConsumerSlot]>,
    {
        if self.lane != Lane::Running || ticket.boot() != self.boot || self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        self.runtime_radio()?;
        let commit = owner.authorize(ticket).map_err(Error::SawfClass)?;
        let ticket = SawfTicket::Class(ticket);
        self.scope = Some(ScopedPublication::Armed(Scope::Sawf(ticket)));
        let result = submit(self);
        if self.scope.take() == Some(ScopedPublication::Committed(Scope::Sawf(ticket))) {
            commit.commit();
        }
        Ok(result)
    }

    /// Reserve an original relative peer latency operation and its HTC
    /// credits together. No raw send is authorized for this command.
    ///
    /// # Errors
    /// Unqualified radio/association, stale shared operation or credits.
    pub fn prepare_sawf_latency<S, A>(
        &mut self,
        owner: &mut sawf_peer::Table<S>,
        authority: &ServiceAuthority<A>,
        peers: &mut peer::Registry<'_>,
        binding: sawf::Binding,
        operation: ServiceOperation,
    ) -> Result<SawfLatencyFrame, Error>
    where
        S: DerefMut<Target = [sawf_peer::LatencySlot]>,
        A: DerefMut<Target = [ServiceSlot]>,
    {
        if self.lane != Lane::Running || owner.boot() != self.boot {
            return Err(Error::ControlState);
        }
        let ready = self.runtime_radio()?;
        self.check_sawf_latency_vif(binding.route.spec.vif, operation)?;
        let endpoint = ready.plan().endpoint();
        let limit = usize::from(
            self.binding(endpoint)
                .ok_or(Error::UnboundEndpoint)?
                .max_message,
        );
        let mut frame = [0; sawf::LATENCY_BYTES + 8];
        let ticket = owner
            .prepare(authority, peers, binding, operation, limit, &mut frame[8..])
            .map_err(Error::SawfLatency)?;
        let cancellation = owner
            .cancellation(peers, ticket)
            .map_err(Error::SawfLatency)?;
        let mut reservation = match self.reserve(endpoint, sawf::LATENCY_BYTES) {
            Ok(reservation) => reservation,
            Err(error) => {
                cancellation.cancel();
                return Err(error);
            }
        };
        reservation.purpose = Purpose::Sawf(SawfTicket::Latency(ticket));
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        Ok(CommandFrame {
            frame,
            reservation,
            ticket,
        })
    }

    /// Retain the exact shared attempt, live peer and relative owner through
    /// actual CE publication. Credits and DMA completion do not prove an
    /// installed latency contribution.
    ///
    /// # Errors
    /// Foreign/stale owner, revoked original VIF or nested publication.
    pub fn publish_sawf_latency<S, A, R>(
        &mut self,
        owner: &mut sawf_peer::Table<S>,
        authority: &ServiceAuthority<A>,
        peers: &mut peer::Registry<'_>,
        ticket: sawf_peer::Ticket,
        submit: impl FnOnce(&mut Self, &mut peer::Registry<'_>) -> R,
    ) -> Result<R, Error>
    where
        S: DerefMut<Target = [sawf_peer::LatencySlot]>,
        A: DerefMut<Target = [ServiceSlot]>,
    {
        if self.lane != Lane::Running || ticket.boot() != self.boot || self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        self.runtime_radio()?;
        let (target, operation) = owner.target(ticket).map_err(Error::SawfLatency)?;
        self.check_sawf_latency_vif(target, operation)?;
        let commit = owner
            .authorize(authority, peers, ticket)
            .map_err(Error::SawfLatency)?;
        let ticket = SawfTicket::Latency(ticket);
        self.scope = Some(ScopedPublication::Armed(Scope::Sawf(ticket)));
        let result = submit(self, peers);
        if self.scope.take() == Some(ScopedPublication::Committed(Scope::Sawf(ticket))) {
            commit.commit();
        }
        Ok(result)
    }

    /// Prepare a peer-wide SAWF mapping or query on the negotiated HTT
    /// endpoint, not on the WMI endpoint used for class/latency commands.
    ///
    /// # Errors
    /// Unqualified boot, invalid peer, stale shared operation or transport.
    pub fn prepare_sawf_queue<S, A>(
        &mut self,
        owner: &mut sawf_queue::Table<S>,
        authority: &ServiceAuthority<A>,
        peers: &peer::Registry<'_>,
        binding: sawf::Binding,
    ) -> Result<SawfQueueFrame, Error>
    where
        S: DerefMut<Target = [sawf_queue::PeerSlot]>,
        A: DerefMut<Target = [ServiceSlot]>,
    {
        if self.lane != Lane::Running || owner.boot() != self.boot {
            return Err(Error::ControlState);
        }
        self.runtime_radio()?;
        self.check_peer_vif(binding.route.spec.vif)?;
        let endpoint = self
            .service_endpoint(Service::HTT)
            .ok_or(Error::MissingService)?;
        let limit = usize::from(
            self.binding(endpoint)
                .ok_or(Error::UnboundEndpoint)?
                .max_message,
        );
        let mut frame = [0; 16];
        let (ticket, length) = owner
            .prepare(authority, peers, binding, limit, &mut frame[8..])
            .map_err(Error::SawfQueue)?;
        let cancellation = owner.cancellation(ticket).map_err(Error::SawfQueue)?;
        let mut reservation = match self.reserve(endpoint, length) {
            Ok(reservation) => reservation,
            Err(error) => {
                cancellation.cancel();
                return Err(error);
            }
        };
        reservation.purpose = Purpose::Sawf(SawfTicket::Queue(ticket));
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        Ok(CommandFrame {
            frame,
            reservation,
            ticket,
        })
    }

    /// Keep the original peer-wide command owner serialized through the
    /// actual CE doorbell; record the ingress boundary of a query.
    ///
    /// # Errors
    /// Foreign/stale owner, invalidated peer or nested publication.
    pub fn publish_sawf_queue<S, A, R>(
        &mut self,
        owner: &mut sawf_queue::Table<S>,
        authority: &ServiceAuthority<A>,
        peers: &mut peer::Registry<'_>,
        ticket: sawf_queue::Ticket,
        submit: impl FnOnce(&mut Self, &mut peer::Registry<'_>) -> R,
    ) -> Result<R, Error>
    where
        S: DerefMut<Target = [sawf_queue::PeerSlot]>,
        A: DerefMut<Target = [ServiceSlot]>,
    {
        if self.lane != Lane::Running || ticket.boot() != self.boot || self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        self.runtime_radio()?;
        self.check_peer_vif(owner.target(ticket).map_err(Error::SawfQueue)?)?;
        let commit = owner
            .authorize(authority, peers, ticket)
            .map_err(Error::SawfQueue)?;
        let ticket = SawfTicket::Queue(ticket);
        self.scope = Some(ScopedPublication::Armed(Scope::Sawf(ticket)));
        let result = submit(self, peers);
        if self.scope.take() == Some(ScopedPublication::Committed(Scope::Sawf(ticket))) {
            commit.commit(self.serial);
        }
        Ok(result)
    }

    fn check_sawf_latency_vif(
        &self,
        target: VifTarget,
        operation: ServiceOperation,
    ) -> Result<(), Error> {
        if operation.kind() == ServiceOperationKind::Install {
            self.check_management_vif(target)
        } else {
            // RF revocation or a stopped VIF must not strand an installed
            // contribution. Subtraction is control accounting, not RF TX.
            self.check_peer_vif(target)
        }
    }

    /// Reserve the original radio's dirty WSI topology snapshot and HTC
    /// credits together. A failed transport reservation rolls back only the
    /// new unpublished topology ticket.
    ///
    /// # Errors
    /// Unready radio, absent service, stale owner or insufficient credits.
    pub fn prepare_wsi_load(
        &mut self,
        owner: &mut wsi_load::Owner,
    ) -> Result<Option<WsiLoadFrame>, Error> {
        let ready = self.runtime_radio()?;
        let caps = self.phy_capabilities().ok_or(Error::RadioNotReady)?;
        if !caps.services.contains(wsi_load::SERVICE) {
            return Err(Error::WsiLoad(wsi_load::Error::Unsupported));
        }
        let endpoint = ready.plan().endpoint();
        let max_message = self
            .binding(endpoint)
            .ok_or(Error::UnboundEndpoint)?
            .max_message;
        let mut frame = [0; wsi_load::BYTES + 8];
        let Some(ticket) = owner
            .prepare(ready.radio(), usize::from(max_message), &mut frame[8..])
            .map_err(Error::WsiLoad)?
        else {
            return Ok(None);
        };
        let mut reservation = match self.reserve(endpoint, wsi_load::BYTES) {
            Ok(reservation) => reservation,
            Err(error) => {
                owner
                    .finish(ticket, wsi_load::Outcome::NotSubmitted)
                    .map_err(Error::WsiLoad)?;
                return Err(error);
            }
        };
        reservation.purpose = Purpose::WsiLoad(ticket);
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        Ok(Some(CommandFrame {
            frame,
            reservation,
            ticket,
        }))
    }

    /// Hold the original topology authorization through the real CE
    /// transaction. Only the CE batch commit can advance submitted state;
    /// a failed descriptor write or a full ring retains both reservations.
    ///
    /// # Errors
    /// Foreign radio, stale topology or concurrent publication.
    pub fn publish_wsi_load<R>(
        &mut self,
        owner: &mut wsi_load::Owner,
        peers: &mut peer::Registry<'_>,
        topology: &[wsi_load::Peer],
        ticket: wsi_load::Ticket,
        submit: impl FnOnce(&mut Self, &mut peer::Registry<'_>) -> R,
    ) -> Result<R, Error> {
        if self.scope.is_some() || self.runtime_radio()?.radio() != ticket.radio {
            return Err(Error::InvalidReservation);
        }
        let publication = owner
            .publication(ticket, peers, topology)
            .map_err(Error::WsiLoad)?;
        self.scope = Some(ScopedPublication::Armed(Scope::Wsi(ticket)));
        let result = submit(self, peers);
        if self.scope.take() == Some(ScopedPublication::Committed(Scope::Wsi(ticket))) {
            publication.commit();
        }
        Ok(result)
    }

    fn check_smps_target(&self, target: VifTarget) -> Result<vdev::Snapshot, Error> {
        self.check_management_vif(target)?;
        let snapshot = self.vdevs.snapshot(target)?;
        if snapshot.state.phase != vdev::Phase::Up
            || self.monitor_pending.is_some()
            || matches!(self.monitor_mode(), Some(dp_lmac::MonitorMode::Capture(_)))
        {
            return Err(Error::Smps(smps::Error::Blocked));
        }
        Ok(snapshot)
    }

    /// Consume the original armed STA policy command and reserve its exact
    /// acknowledged WMI service. The original controller must retain its
    /// scope and ticket until actual publication or cancellation.
    /// # Errors
    /// Closed RF admission, wrong VDEV/boot, unsupported service or credits.
    pub fn prepare_smps_policy(
        &mut self,
        command: smps::Command,
    ) -> Result<SmpsPolicyFrame, Error> {
        if self.smps_prepared.is_some() || self.scope.is_some() {
            return Err(Error::Smps(smps::Error::Busy));
        }
        let (policy, payload) = command.into_parts();
        let target = policy.target();
        if self.check_smps_target(target)?.kind != Some(wmi_vdev::Kind::Station) {
            return Err(Error::Smps(smps::Error::Blocked));
        }
        let ready = self.runtime_radio()?;
        let caps = self.phy_capabilities().ok_or(Error::RadioNotReady)?;
        if !caps.services.contains(smps::SERVICE) {
            return Err(Error::Smps(smps::Error::Unsupported));
        }
        let ticket = self.next_ticket()?;
        let mut frame = [0; 28];
        frame[8..].copy_from_slice(&payload);
        let mut reservation = self.reserve(ready.plan().endpoint(), payload.len())?;
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        reservation.purpose = Purpose::Smps(ticket);
        self.smps_prepared = Some(SmpsPrepared {
            ticket,
            target,
            vdev_revision: self.vdev_revision,
            kind: SmpsKind::Policy(policy),
        });
        Ok(CommandFrame {
            frame,
            reservation,
            ticket,
        })
    }

    /// Reserve the original live peer's MIMO-PS projection. The caller
    /// retains shared MAC/RF serialization and revalidates the projection
    /// immediately before CE publication. CE independently checks the
    /// firmware peer and VDEV revisions, including reassociation.
    /// # Errors
    /// Stale projection, wrong VDEV role/address, closed RF or credits.
    pub fn prepare_smps_peer(
        &mut self,
        projection: &smps::PeerProjection,
        peers: &peer::Registry<'_>,
        authority: &wireless_mac80211::smps::Authority,
        ctx: wireless_mac80211::smps::Context,
        local_tx_nss: wireless_mac80211::smps::Streams,
    ) -> Result<SmpsPeerFrame, Error> {
        if self.smps_prepared.is_some() || self.scope.is_some() {
            return Err(Error::Smps(smps::Error::Busy));
        }
        projection
            .validate(peers, authority, ctx, local_tx_nss)
            .map_err(Error::Smps)?;
        let peer = projection.peer();
        let target = peer.spec.vif;
        let snapshot = self.check_smps_target(target)?;
        Self::check_smps_peer_authority(&snapshot, authority)?;
        let endpoint = self.runtime_radio()?.plan().endpoint();
        let ticket = self.next_ticket()?;
        let payload = projection.bytes();
        let mut frame = [0; 36];
        frame[8..].copy_from_slice(payload);
        let mut reservation = self.reserve(endpoint, payload.len())?;
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        reservation.purpose = Purpose::Smps(ticket);
        self.smps_prepared = Some(SmpsPrepared {
            ticket,
            target,
            vdev_revision: self.vdev_revision,
            kind: SmpsKind::Peer {
                original: peer,
                revision: projection.peer_revision(),
                selection: projection.selection(),
            },
        });
        Ok(CommandFrame {
            frame,
            reservation,
            ticket,
        })
    }

    fn check_smps_peer_authority(
        snapshot: &vdev::Snapshot,
        authority: &wireless_mac80211::smps::Authority,
    ) -> Result<(), Error> {
        let role = match authority.role() {
            wireless_mac80211::smps::Role::Station => wmi_vdev::Kind::Station,
            wireless_mac80211::smps::Role::Ap => wmi_vdev::Kind::Ap,
        };
        if snapshot.kind != Some(role) || snapshot.address != authority.addresses().local {
            return Err(Error::Smps(smps::Error::Identity));
        }
        Ok(())
    }

    fn check_smps_prepared(
        &self,
        pending: &SmpsPrepared,
        peers: Option<&peer::Registry<'_>>,
    ) -> Result<vdev::Snapshot, Error> {
        if pending.vdev_revision != self.vdev_revision {
            return Err(Error::Smps(smps::Error::Identity));
        }
        let snapshot = self.check_smps_target(pending.target)?;
        if let SmpsKind::Peer {
            original, revision, ..
        } = &pending.kind
        {
            let peers = peers.ok_or(Error::PeerRegistryRequired)?;
            if peers.live_link(original.link)? != *original
                || peers.tx_revision(original.link)? != *revision
            {
                return Err(Error::Smps(smps::Error::Identity));
            }
        }
        Ok(snapshot)
    }

    /// Hold the original controller or shared MAC authorization through
    /// actual single-command CE publication. The generic publication path
    /// cannot consume the prepared SMPS command outside this scope.
    /// A failed descriptor write leaves the command and authority intact.
    /// # Errors
    /// Stale or foreign authorization, closed admission or wrong reservation.
    pub fn publish_smps<R>(
        &mut self,
        ticket: ControlTicket,
        authorization: smps::Authorization<'_>,
        peers: Option<&mut peer::Registry<'_>>,
        submit: impl FnOnce(&mut Self, Option<&mut peer::Registry<'_>>) -> R,
    ) -> Result<R, Error> {
        if self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        let pending = self
            .smps_prepared
            .as_ref()
            .filter(|pending| pending.ticket == ticket)
            .ok_or(Error::InvalidReservation)?;
        let snapshot = self.check_smps_prepared(pending, peers.as_deref())?;
        let policy = match (&pending.kind, authorization) {
            (
                SmpsKind::Policy(original),
                smps::Authorization::Policy {
                    controller,
                    evidence,
                },
            ) => {
                controller
                    .validate_armed(*original, evidence)
                    .map_err(Error::Smps)?;
                Some((controller, *original))
            }
            (
                SmpsKind::Peer {
                    original,
                    selection,
                    ..
                },
                smps::Authorization::Peer {
                    authority,
                    context,
                    local_tx_nss,
                },
            ) => {
                Self::check_smps_peer_authority(&snapshot, authority)?;
                smps::validate_peer_selection(
                    original,
                    selection,
                    authority,
                    context,
                    local_tx_nss,
                )
                .map_err(Error::Smps)?;
                None
            }
            _ => return Err(Error::InvalidReservation),
        };
        self.scope = Some(ScopedPublication::Armed(Scope::Smps(ticket)));
        let result = submit(self, peers);
        let committed =
            self.scope.take() == Some(ScopedPublication::Committed(Scope::Smps(ticket)));
        // Only CE commit may clear the pending record in the scope;
        // cancellation and direct publication are rejected while armed.
        if committed && let Some((controller, original)) = policy {
            controller.commit_sent(original);
        }
        Ok(result)
    }

    fn check_peer_drain(
        peers: Option<&peer::Registry<'_>>,
        target: VifTarget,
    ) -> Result<(), Error> {
        let peers = peers.ok_or(Error::PeerRegistryRequired)?;
        peers.device_for_boot(target.radio.boot)?;
        if peers.has_vif(target) {
            return Err(Error::DependentPeers);
        }
        Ok(())
    }

    fn check_peer_vif(&self, target: VifTarget) -> Result<(), Error> {
        let ready = self.runtime_radio()?;
        if target.radio != ready.radio() {
            return Err(Error::WrongRadioPlan);
        }
        let state = self.vdevs.state(target)?;
        if state.busy
            || !matches!(
                state.phase,
                vdev::Phase::Created
                    | vdev::Phase::Started
                    | vdev::Phase::Up
                    | vdev::Phase::StoppedUp
            )
        {
            return Err(Error::Vdev(vdev::Error::WrongPhase));
        }
        Ok(())
    }

    /// Encode the command for the original independently mapped MPDU.
    /// The table reserves exactly one command per packet. Only the CE owner
    /// can publish it together with the original packet ownership.
    /// # Errors
    /// Stale VIF, closed RF authority, unsupported routing, invalid packet
    /// reservation or unavailable HTC credits.
    pub fn prepare_management<T, S: AsRef<[mgmt_tx::Slot<T>]> + AsMut<[mgmt_tx::Slot<T>]>>(
        &mut self,
        table: &mut mgmt_tx::Table<T, S>,
        packet: &mgmt_tx::Reservation,
        scratch: &mut [u8],
    ) -> Result<ManagementFrame, Error> {
        let intent = table.intent(packet)?;
        self.check_management_vif(intent.target)?;
        // ROC and link-agnostic routing must be coupled to actual live
        // hardware/MLD authority when those owners are installed.
        if intent.frequency != mgmt_tx::Frequency::Current
            || intent.link != mgmt_tx::LinkSelection::Explicit
        {
            return Err(mgmt_tx::Error::Routing.into());
        }
        let endpoint = self.runtime_radio()?.plan().endpoint();
        let bytes = table.encode(packet, scratch)?;
        let binding = self.binding(endpoint).ok_or(Error::UnboundEndpoint)?;
        let pipe = crate::ce_profile::HOST
            .get(usize::from(binding.tx_pipe))
            .ok_or(Error::WrongPipe)?;
        if bytes.saturating_add(8) > usize::try_from(pipe.max_bytes).unwrap_or(usize::MAX) {
            return Err(Error::MessageTooLong);
        }
        let mut reservation = self.reserve(endpoint, bytes)?;
        if let Err(error) = table.claim_command(packet) {
            self.cancel(reservation, None)
                .map_err(|failure| failure.reason)?;
            return Err(error.into());
        }
        let ticket = packet.identity();
        reservation.purpose = Purpose::Management(ticket);
        Ok(ManagementFrame {
            reservation,
            ticket,
            bytes,
        })
    }

    fn check_management_vif(&self, target: VifTarget) -> Result<(), Error> {
        if self.lane != Lane::Running {
            return Err(Error::ControlState);
        }
        if !self.rf_programmed() {
            return Err(regulatory::Error::NotProgrammed.into());
        }
        self.check_peer_vif(target)?;
        let state = self.vdevs.state(target)?;
        if !matches!(state.phase, vdev::Phase::Started | vdev::Phase::Up) {
            return Err(vdev::Error::WrongPhase.into());
        }
        Ok(())
    }

    /// Fence this boot only for the exact published MPDU. A timeout is
    /// not a DMA retirement; the table retains it until fenced recovery.
    /// # Errors
    /// Stale or unpublished MPDU, or closed transport.
    pub fn management_timeout<T, S: AsRef<[mgmt_tx::Slot<T>]> + AsMut<[mgmt_tx::Slot<T>]>>(
        &mut self,
        table: &mgmt_tx::Table<T, S>,
        identity: mgmt_tx::Identity,
    ) -> Result<(), Error> {
        if identity.target.radio.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if self.lane == Lane::Faulted {
            return Err(Error::ControlState);
        }
        table.check_published(identity)?;
        self.lane = Lane::Faulted;
        Ok(())
    }

    /// Prepare a command from the original claimed shared MAC key operation.
    /// The transaction records the exact reserved firmware ticket, and the
    /// only key lane is committed together with the CE doorbell and credits.
    /// The caller must erase the scratch extent after mapping or failure.
    /// # Errors
    /// Stale peer/VIF, key state, unavailable credits or insufficient scratch.
    pub fn prepare_key<K: AsRef<[u8]>>(
        &mut self,
        peers: &peer::Registry<'_>,
        transaction: &mut key_program::Transaction<
            impl key_program::Storage<Option<key_program::LinkStep>>,
            impl key_program::Storage<key_program::QueueStep>,
        >,
        keys: &Keys<K>,
        link: peer::LinkId,
        scratch: &mut [u8],
    ) -> Result<KeyFrame, Error> {
        let peer = transaction.waiting_peer(link)?;
        self.check_peer_vif(peer.spec.vif)?;
        if peers.live_link(link)? != peer {
            return Err(key_program::Error::Inventory.into());
        }
        if self.key_peer.is_some() {
            return Err(wmi_key::Error::Busy.into());
        }
        let endpoint = self.runtime_radio()?.plan().endpoint();
        let bytes = transaction.encode(keys, link, scratch)?;
        let binding = self.binding(endpoint).ok_or(Error::UnboundEndpoint)?;
        let pipe = crate::ce_profile::HOST
            .get(usize::from(binding.tx_pipe))
            .ok_or(Error::WrongPipe)?;
        if bytes.saturating_add(8) > usize::try_from(pipe.max_bytes).unwrap_or(usize::MAX) {
            return Err(Error::MessageTooLong);
        }
        let mut reservation = self.reserve(endpoint, bytes)?;
        let ticket = match self
            .key_lane
            .as_mut()
            .ok_or(Error::RadioNotReady)
            .and_then(|lane| transaction.reserve(link, lane).map_err(Error::from))
        {
            Ok(ticket) => ticket,
            Err(error) => {
                self.cancel(reservation, None)
                    .map_err(|failure| failure.reason)?;
                return Err(error);
            }
        };
        self.key_peer = Some(peer);
        reservation.purpose = Purpose::Key(ticket.serial());
        Ok(KeyFrame {
            reservation,
            ticket,
            bytes,
        })
    }

    /// Whether this exact key command remains published and unresolved.
    #[must_use = "do not fault a command already retired by firmware"]
    pub fn key_published(&self, ticket: wmi_key::Ticket) -> bool {
        self.key_lane
            .as_ref()
            .is_some_and(|lane| lane.check_published(ticket).is_ok())
    }

    /// Fault only the exact published key operation. The original MAC
    /// transaction consumes the returned ambiguous receipt before recovery.
    /// # Errors
    /// Stale, unpublished or closed key lane.
    pub fn key_timeout(&mut self, ticket: wmi_key::Ticket) -> Result<wmi_key::Receipt, Error> {
        if self.lane == Lane::Faulted {
            return Err(Error::ControlState);
        }
        let receipt = self
            .key_lane
            .as_mut()
            .ok_or(Error::RadioNotReady)?
            .timeout(ticket)?;
        self.lane = Lane::Faulted;
        Ok(receipt)
    }

    fn validate_key(
        &self,
        serial: NonZeroU64,
        peers: Option<&peer::Registry<'_>>,
        publish: bool,
    ) -> Result<wmi_key::Ticket, Error> {
        let ticket = self
            .key_lane
            .as_ref()
            .ok_or(Error::RadioNotReady)?
            .reserved(serial)?;
        if publish {
            let original = self.key_peer.ok_or(Error::InvalidReservation)?;
            self.check_peer_vif(original.spec.vif)?;
            let peers = peers.ok_or(Error::PeerRegistryRequired)?;
            if peers.live_link(original.link)? != original {
                return Err(key_program::Error::Inventory.into());
            }
        }
        Ok(ticket)
    }

    /// Join TWT ownership before acknowledging the original peer drain.
    /// The caller still owes all packet/key/queue joins and must close
    /// upper admission through the following delete transition.
    /// # Errors
    /// Foreign peer route or retained firmware agreement.
    pub fn check_peer_twt_drained(
        &self,
        peers: &peer::Registry<'_>,
        link: peer::LinkId,
        expected: VifTarget,
    ) -> Result<(), Error> {
        // A drain may be joining a stopped VDEV or revoked RF policy.
        // Match only the original route here; do not require new RF admission.
        let radio = self.radio_ready().ok_or(Error::RadioNotReady)?.radio();
        if expected.radio != radio || peers.target(link)?.vif != expected {
            return Err(Error::WrongRadioPlan);
        }
        self.check_twt_peer_drain(link)
    }

    /// Close the original physical peer only after its TWT transactions
    /// are resolved. Keep peer and transport serialization together so
    /// a concurrent TWT publication cannot strand its completion route.
    /// # Errors
    /// Foreign/invalid peer or still-owned TWT dialog.
    pub fn begin_peer_delete(
        &self,
        peers: &mut peer::Registry<'_>,
        link: peer::LinkId,
        expected: VifTarget,
    ) -> Result<(), Error> {
        self.check_peer_twt_drained(peers, link, expected)?;
        Ok(peers.begin_delete(link)?)
    }

    /// Reserve an exact group peer command together with device-local HTC
    /// credits. Self/BSS peer creation is valid on a created, not yet started VDEV.
    /// # Errors
    /// Wrong VIF incarnation/phase, peer state, or unavailable HTC credits.
    pub fn prepare_peer(
        &mut self,
        peers: &mut peer::Registry<'_>,
        command: peer::Command<'_>,
        scratch: &mut [u8],
    ) -> Result<PeerFrame, Error> {
        if self
            .key_peer
            .is_some_and(|peer| peer.link == command.link())
        {
            return Err(wmi_key::Error::Busy.into());
        }
        if !matches!(command, peer::Command::Create { .. }) {
            self.check_twt_peer_drain(command.link())?;
        }
        let target = peers.target(command.link())?.vif;
        self.check_peer_vif(target)?;
        let endpoint = self.runtime_radio()?.plan().endpoint();
        let binding = self.binding(endpoint).ok_or(Error::UnboundEndpoint)?;
        let pipe = crate::ce_profile::HOST
            .get(usize::from(binding.tx_pipe))
            .ok_or(Error::WrongPipe)?;
        let length = scratch.len().min(usize::from(binding.max_message)).min(
            usize::try_from(pipe.max_bytes)
                .unwrap_or(usize::MAX)
                .saturating_sub(8),
        );
        let prepared = peers.prepare(command, &mut scratch[..length])?;
        let ticket = prepared.ticket();
        let mut reservation = match self.reserve(endpoint, prepared.bytes()) {
            Ok(reservation) => reservation,
            Err(error) => {
                peers.cancel(ticket)?;
                return Err(error);
            }
        };
        reservation.purpose = Purpose::Peer(ticket);
        Ok(ScratchFrame {
            reservation,
            ticket,
            bytes: prepared.bytes(),
        })
    }

    fn validate_snapshot_publication(
        &self,
        target: VifTarget,
        endpoint: Endpoint,
    ) -> Result<(), Error> {
        if self.check_snapshot_target(target)? == endpoint {
            Ok(())
        } else {
            Err(Error::InvalidReservation)
        }
    }

    fn validate_radar_revision(&self, reservation: &Reservation) -> Result<(), Error> {
        if !self.radar_pending()
            && matches!(
                reservation.purpose,
                Purpose::Management(_)
                    | Purpose::TwtDialog(_)
                    | Purpose::UlOfdma(_)
                    | Purpose::BroadcastTtlm { .. }
                    | Purpose::Link(LinkCommand::Removal(_))
                    | Purpose::Vdev { rf: true, .. }
                    | Purpose::SpatialReuse { rf: true, .. }
                    | Purpose::ApSetup { .. }
            )
            && reservation.radar_revision != self.radar_delivery.revision()
        {
            return Err(regulatory::Error::Stale.into());
        }
        Ok(())
    }

    fn validate_smps_reservation(
        &self,
        ticket: ControlTicket,
        peers: Option<&peer::Registry<'_>>,
        publish: bool,
    ) -> Result<(), Error> {
        let pending = self
            .smps_prepared
            .as_ref()
            .filter(|pending| pending.ticket == ticket)
            .ok_or(Error::InvalidReservation)?;
        if publish {
            if self.scope != Some(ScopedPublication::Armed(Scope::Smps(ticket))) {
                return Err(Error::InvalidReservation);
            }
            self.check_smps_prepared(pending, peers)?;
        } else if self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        Ok(())
    }

    fn broadcast_ttlm_route(
        &self,
        target: VifTarget,
    ) -> Result<(Endpoint, broadcast_ttlm::RouteIdentity), Error> {
        let ready = self.runtime_radio()?;
        if ready.radio() != target.radio {
            return Err(Error::WrongRadioPlan);
        }
        let vdev = u8::try_from(target.vdev)
            .map_err(|_| Error::BroadcastTtlm(broadcast_ttlm::Error::Identity))?;
        let (original, revision, mld, bssid) =
            self.vdevs.broadcast_ttlm_target(ready.radio(), vdev)?;
        if original != target || self.vdevs.state(target)?.busy {
            return Err(Error::BroadcastTtlm(broadcast_ttlm::Error::Identity));
        }
        if !self.rf_programmed() {
            return Err(regulatory::Error::NotProgrammed.into());
        }
        let hardware = u8::try_from(ready.plan().radio().hw_link())
            .map_err(|_| Error::BroadcastTtlm(broadcast_ttlm::Error::Identity))?;
        Ok((
            ready.plan().endpoint(),
            broadcast_ttlm::RouteIdentity {
                vif: original,
                vdev_revision: revision,
                mld,
                bssid,
                hardware,
            },
        ))
    }

    /// Resolve the original live MLD AP from committed WMI and radio state.
    ///
    /// # Errors
    /// Invalid or stale AP identity, unacknowledged radio or revoked RF.
    pub fn broadcast_ttlm_identity(
        &self,
        target: VifTarget,
    ) -> Result<broadcast_ttlm::RouteIdentity, Error> {
        self.broadcast_ttlm_route(target).map(|(_, route)| route)
    }

    /// Arm one original AP route at the actual transport ingress sequence.
    /// The group AP owner must arm every original radio while retaining
    /// the fixed topology and original producer/ingress serialization.
    /// An ingress stamp is not a hardware event-stream fence.
    ///
    /// # Errors
    /// Invalid AP or stale, duplicate or unrepresentable reservation.
    pub fn arm_broadcast_ttlm(
        &mut self,
        slot: &mut broadcast_ttlm::Slot,
        ticket: broadcast_ttlm::Ticket,
        target: VifTarget,
    ) -> Result<(), Error> {
        let identity = self.broadcast_ttlm_identity(target)?;
        slot.arm_route(ticket, identity, self.next_ticket()?)
            .map_err(Error::BroadcastTtlm)
    }

    /// Sample the original acknowledged AP route and current ingress floor.
    /// Hold group ingress serialization across every partner sample and the
    /// source CE doorbell; this snapshot alone is not a firmware event fence.
    /// # Errors
    /// Stale or foreign AP, revoked radio or unarmed ingress sequence.
    pub fn broadcast_ttlm_floor(
        &self,
        target: VifTarget,
    ) -> Result<broadcast_ttlm::RouteFloor, Error> {
        Ok(broadcast_ttlm::RouteFloor {
            identity: self.broadcast_ttlm_identity(target)?,
            stamp: ControlTicket {
                boot: self.boot,
                serial: NonZeroU64::new(self.serial).ok_or(Error::ControlState)?,
            },
        })
    }

    /// Reserve the original AP mapping command on the acknowledged WMI route.
    /// The caller retains independent firmware-schema, clock, topology and
    /// RF admission evidence. The reservation cannot use generic publication.
    ///
    /// # Errors
    /// Invalid or duplicate slot, stale AP, revoked RF or insufficient credits.
    pub fn prepare_broadcast_ttlm(
        &mut self,
        slot: &mut broadcast_ttlm::Slot,
        ticket: broadcast_ttlm::Ticket,
        payload: &[u8],
        proof: &broadcast_ttlm::QualifiedBeacons<'_>,
    ) -> Result<Reservation, Error> {
        let (endpoint, revision) = self.broadcast_ttlm_route(ticket.target())?;
        slot.validate_transport_reservation(ticket, payload, revision, proof)
            .map_err(Error::BroadcastTtlm)?;
        let owner = self.next_ticket()?;
        let mut reservation = self.reserve(endpoint, payload.len())?;
        reservation.purpose = Purpose::BroadcastTtlm {
            target: ticket.target(),
            serial: owner.serial,
            vdev_revision: self.vdev_revision,
        };
        slot.reserve_transport(owner);
        Ok(reservation)
    }

    /// Cancel the exact unpublished mapping send, restoring its credits and
    /// releasing its slot reservation. This is not a firmware event fence.
    ///
    /// # Errors
    /// Wrong slot or transport; the original token is returned on failure.
    pub fn cancel_broadcast_ttlm(
        &mut self,
        slot: &mut broadcast_ttlm::Slot,
        reservation: Reservation,
    ) -> Result<(), RetirementError> {
        if !reservation
            .broadcast_ttlm_ticket()
            .is_some_and(|ticket| slot.owns_transport(ticket))
        {
            return Err(RetirementError {
                reason: Error::InvalidReservation,
                reservation,
            });
        }
        self.retire::<false>(reservation, None)?;
        slot.cancel_transport();
        Ok(())
    }

    fn validate_broadcast_ttlm_publication(
        &self,
        target: VifTarget,
        vdev_revision: u64,
        endpoint: Endpoint,
    ) -> Result<(), Error> {
        if vdev_revision != self.vdev_revision || self.broadcast_ttlm_route(target)?.0 != endpoint {
            return Err(Error::BroadcastTtlm(broadcast_ttlm::Error::Identity));
        }
        Ok(())
    }

    fn check_twt_publication_drain(&self, purpose: Purpose) -> Result<(), Error> {
        match purpose {
            Purpose::Vdev { ticket, .. } if Self::twt_disrupts_vif(ticket.operation()) => {
                self.check_twt_vif_drain(ticket.target())
            }
            Purpose::Peer(ticket) if ticket.operation() != peer::Operation::Create => {
                self.check_twt_peer_drain(ticket.link())
            }
            _ => Ok(()),
        }
    }

    fn validate_dependencies<const PUBLISH: bool>(
        &self,
        reservation: &Reservation,
        peers: Option<&peer::Registry<'_>>,
    ) -> Result<Option<wmi_key::Ticket>, Error> {
        if PUBLISH {
            self.check_twt_publication_drain(reservation.purpose)?;
            self.validate_radar_revision(reservation)?;
            self.validate_ap_setup_publication(reservation)?;
        }
        match reservation.purpose {
            Purpose::PpeRoute(ticket) => self
                .validate_ppe_route(ticket, peers, PUBLISH)
                .map(|()| None),
            Purpose::PeerLinkPriority(ticket) => {
                self.validate_peer_priority(ticket, peers, PUBLISH)?;
                Ok(None)
            }
            Purpose::BroadcastTtlm {
                target,
                vdev_revision,
                ..
            } if PUBLISH => self
                .validate_broadcast_ttlm_publication(
                    target,
                    vdev_revision,
                    reservation.header.endpoint,
                )
                .map(|()| None),
            Purpose::UlOfdma(generation) => self
                .ul_ofdma
                .check_armed(generation)
                .map(|()| None)
                .map_err(Error::UlOfdma),
            Purpose::Tpc => self
                .validate_tpc_publication(reservation, PUBLISH)
                .map(|()| None),
            Purpose::Echo(ticket) => {
                self.echo.validate(ticket).map_err(Error::Echo)?;
                Ok(None)
            }
            Purpose::TwtDialog(ticket) => self
                .validate_twt_dialog_reservation(ticket, peers, PUBLISH)
                .map(|()| None),
            Purpose::TwtRadio(ticket) => {
                if !self.twt_radio.reserved(ticket) {
                    return Err(Error::InvalidReservation);
                }
                if PUBLISH {
                    self.runtime_radio()?;
                }
                Ok(None)
            }
            Purpose::SpatialReuse { vdev_revision, rf } if PUBLISH => {
                if vdev_revision != self.vdev_revision
                    || (rf
                        && (!self.rf_programmed()
                            || self.monitor_pending.is_some()
                            || matches!(
                                self.monitor_mode(),
                                Some(dp_lmac::MonitorMode::Capture(_))
                            )))
                {
                    Err(Error::SpatialReuse(sr_control::Error::Identity))
                } else {
                    Ok(None)
                }
            }
            Purpose::ClockSnapshot(target) if PUBLISH => self
                .validate_snapshot_publication(target, reservation.header.endpoint)
                .map(|()| None),
            Purpose::Smps(ticket) => self
                .validate_smps_reservation(ticket, peers, PUBLISH)
                .map(|()| None),
            Purpose::Key(serial) => self.validate_key(serial, peers, PUBLISH).map(Some),
            Purpose::Link(command) => self.validate_link_command(command, PUBLISH).map(|()| None),
            Purpose::Management(identity) if PUBLISH => {
                self.check_management_vif(identity.target).map(|()| None)
            }
            Purpose::Vdev { ticket, .. }
                if PUBLISH
                    && self
                        .key_peer
                        .is_some_and(|peer| peer.spec.vif == ticket.target()) =>
            {
                Err(wmi_key::Error::Busy.into())
            }
            Purpose::Vdev {
                ticket, rf: true, ..
            } if PUBLISH && self.ap_removals.published(ticket.target()) => {
                Err(Error::DynamicLink(dynamic_link::Error::Busy))
            }
            Purpose::Vdev { rf: true, .. } if PUBLISH && !self.rf_programmed() => {
                Err(regulatory::Error::NotProgrammed.into())
            }
            Purpose::Vdev {
                ticket,
                delete: true,
                ..
            } if PUBLISH => Self::check_peer_drain(peers, ticket.target()).map(|()| None),
            Purpose::Peer(ticket) => self
                .validate_peer_reservation(ticket, peers, PUBLISH)
                .map(|()| None),
            _ => Ok(None),
        }
    }

    fn validate_twt_dialog_reservation(
        &self,
        ticket: ControlTicket,
        peers: Option<&peer::Registry<'_>>,
        publish: bool,
    ) -> Result<(), Error> {
        let pending = self
            .twt_prepared
            .filter(|p| p.ticket == ticket)
            .ok_or(Error::InvalidReservation)?;
        if publish {
            if self.scope != Some(ScopedPublication::Armed(Scope::Twt(ticket))) {
                return Err(Error::InvalidReservation);
            }
            self.check_twt_submission(
                &pending.submission,
                peers.ok_or(Error::PeerRegistryRequired)?,
            )?;
        }
        Ok(())
    }

    fn validate_peer_reservation(
        &self,
        ticket: peer::Ticket,
        peers: Option<&peer::Registry<'_>>,
        publish: bool,
    ) -> Result<(), Error> {
        let peers = peers.ok_or(Error::PeerRegistryRequired)?;
        if publish {
            if self.key_peer.is_some_and(|peer| peer.link == ticket.link()) {
                return Err(wmi_key::Error::Busy.into());
            }
            self.check_peer_vif(peers.target(ticket.link())?.vif)?;
            peers.validate_publication(ticket)?;
        } else {
            peers.validate_unpublished(ticket)?;
        }
        Ok(())
    }

    /// Fault this boot on an exact published VDEV response timeout. Old or
    /// unpublished tickets cannot close a newer operation or epoch.
    /// # Errors
    /// Stale ticket, closed transport or unpublished command.
    pub fn vdev_timeout(&mut self, ticket: vdev::Ticket) -> Result<(), Error> {
        if self.lane != Lane::Running {
            return Err(Error::ControlState);
        }
        self.vdevs.timeout(ticket)?;
        self.lane = Lane::Faulted;
        Ok(())
    }

    fn prepare_control(
        &mut self,
        operation: Operation,
        payload: &[u8],
    ) -> Result<ControlFrame, Error> {
        self.prepare_command(operation, Endpoint::CONTROL, payload)
    }

    fn prepare_command<const N: usize>(
        &mut self,
        operation: Operation,
        endpoint: Endpoint,
        payload: &[u8],
    ) -> Result<CommandFrame<N>, Error> {
        let mut frame = [0; N];
        frame[8..]
            .get_mut(..payload.len())
            .ok_or(Error::MessageTooLong)?
            .copy_from_slice(payload);
        let (ticket, reservation) = self.reserve_command(operation, endpoint, payload.len())?;
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        Ok(CommandFrame {
            frame,
            reservation,
            ticket,
        })
    }

    fn next_ticket(&mut self) -> Result<ControlTicket, Error> {
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::SerialExhausted)?;
        self.serial = serial.get();
        Ok(ControlTicket {
            boot: self.boot,
            serial,
        })
    }

    fn reserve_command(
        &mut self,
        operation: Operation,
        endpoint: Endpoint,
        length: usize,
    ) -> Result<(ControlTicket, Reservation), Error> {
        let expected = match operation {
            Operation::PdevSuspend if self.mlo_teardown.is_some() => Lane::MloTornDown,
            Operation::WmiInit(_)
            | Operation::MloSetup(_)
            | Operation::MloReady(_)
            | Operation::MloTeardown(_)
            | Operation::HttVersion { .. }
            | Operation::UmacRecoverySetup(_)
            | Operation::UmacRecoveryStart(_)
            | Operation::LmacSetup(_)
            | Operation::PpduStats { .. }
            | Operation::DfsOffload
            | Operation::CalibrationVersion
            | Operation::MonitorFilter(_)
            | Operation::TxMonitor(_)
            | Operation::Country { .. }
            | Operation::ScanBatch { .. }
            | Operation::ScanStart { .. }
            | Operation::ScanStop(_)
            | Operation::PdevSuspend => Lane::Running,
            _ => Lane::Connecting,
        };
        if self.lane != expected {
            return Err(Error::ControlState);
        }
        if let Operation::TxMonitor(action) = operation {
            if self.tx_monitor_pending.is_some() {
                return Err(Error::TxMonitorBusy);
            }
            self.validate_tx_monitor_action(action)?;
        }
        let scan = matches!(
            operation,
            Operation::ScanStart { .. } | Operation::ScanStop(_)
        );
        if scan && self.scan_pending.is_some() {
            return Err(scan::Error::Busy.into());
        }
        let ticket = self.next_ticket()?;
        let command = Command { ticket, operation };
        let mut reservation = self.reserve(endpoint, length)?;
        if matches!(operation, Operation::MonitorFilter(_)) {
            reservation.purpose = Purpose::Monitor(ticket);
            self.monitor_pending = Some(command);
        } else if matches!(operation, Operation::TxMonitor(_)) {
            reservation.purpose = Purpose::TxMonitor(ticket);
            self.tx_monitor_pending = Some(command);
        } else if scan {
            reservation.purpose = Purpose::Scan(ticket);
            self.scan_pending = Some(command);
        } else {
            reservation.purpose = Purpose::Startup(ticket);
            self.lane = Lane::Prepared(command);
        }
        Ok((ticket, reservation))
    }

    /// A response timeout faults only the exact published command. Since
    /// HTC has no wire transaction ID, never reuse the lane after timeout.
    ///
    /// # Errors
    /// Rejects stale tickets, prepared-only commands and other boot epochs.
    pub fn timeout(&mut self, ticket: ControlTicket) -> Result<(), Error> {
        if ticket.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if !matches!(self.lane, Lane::Awaiting(command) if command.ticket == ticket) {
            return Err(Error::ControlState);
        }
        self.lane = Lane::Faulted;
        Ok(())
    }

    fn response_binding(
        &self,
        response: ConnectResponse<'_>,
    ) -> Result<(Endpoint, Binding, u32), Error> {
        let Lane::Awaiting(Command {
            operation: Operation::Connect { service, pipes },
            ..
        }) = self.lane
        else {
            return Err(Error::ControlState);
        };
        let endpoint = response.accepted(service)?;
        if self.state(endpoint).binding.is_some() {
            return Err(Error::EndpointAlreadyBound);
        }
        let allocation = self.check_unbound_service(service)?;
        Ok((
            endpoint,
            Binding {
                service,
                max_message: response.max_message,
                tx_pipe: pipes.0,
                rx_pipe: pipes.1,
            },
            u32::from(allocation),
        ))
    }

    fn connect_response<'a>(
        &mut self,
        response: ConnectResponse<'a>,
        trailer: Trailer<'a>,
    ) -> Result<Inbound<'a>, Error> {
        let (endpoint, binding, available) =
            match self.response_binding(response).and_then(|binding| {
                self.apply_credits(trailer)?;
                Ok(binding)
            }) {
                Ok(binding) => binding,
                Err(error) => {
                    self.lane = Lane::Faulted;
                    return Err(error);
                }
            };
        *self.state_mut(endpoint) = State {
            binding: Some(binding),
            available,
            reserved: 0,
            sequence: 0,
        };
        if binding.service == Service::WMI {
            self.discovery = Some(wmi_init::Startup::new(self.boot, endpoint));
        }
        self.lane = Lane::Connecting;
        Ok(Inbound::Connected {
            endpoint,
            service: binding.service,
        })
    }

    /// Negotiated binding for the endpoint.
    #[must_use = "only a bound endpoint can transmit"]
    pub fn binding(&self, endpoint: Endpoint) -> Option<Binding> {
        self.state(endpoint).binding
    }

    /// Credits available for new transmissions on the endpoint.
    #[must_use = "the available count controls whether another frame can be prepared"]
    pub fn available(&self, endpoint: Endpoint) -> u32 {
        self.state(endpoint).available
    }

    /// Credits held by prepared but unpublished transmissions.
    #[must_use = "prepublication credits are still cancelable"]
    pub fn reserved(&self, endpoint: Endpoint) -> u32 {
        self.state(endpoint).reserved
    }

    /// Debit credits before preparing a descriptor. Credit cost includes
    /// the eight-byte HTC header. Sequence numbers advance even if the
    /// subsequently prepared frame must be cancelled, as in ath12k.
    ///
    /// # Errors
    /// Rejects unbound endpoints, oversized messages, insufficient credits,
    /// and attempts to bypass typed VDEV, peer or HTT ring ownership.
    pub fn prepare(&mut self, endpoint: Endpoint, payload: &[u8]) -> Result<Reservation, Error> {
        if self.lane != Lane::Running || endpoint == Endpoint::CONTROL {
            return Err(Error::ControlState);
        }
        let binding = self.binding(endpoint).ok_or(Error::UnboundEndpoint)?;
        if binding.service.credit_flow()
            && payload.first_chunk::<4>().is_some_and(|header| {
                let id = wmi::Header::from_wire(*header).id;
                id.get() == broadcast_ttlm::COMMAND
                    || wmi_vdev::is_command(id)
                    || wmi_peer::is_command(id)
                    || id.get() == crate::ppe_direct_switch::PEER_ROUTE_COMMAND
                    || wmi_regulatory::is_command(id)
                    || wmi_dfs::is_command(id)
                    || matches!(id.get(), dynamic_link::QUERY_CMD | dynamic_link::REMOVE_CMD)
                    || id.get() == clock_telemetry::SNAPSHOT_COMMAND_ID
                    || crate::ul_ofdma::is_command(id)
                    || matches!(id.get(), 0x3e001..=0x3e009)
                    || id.get() == wsi_load::COMMAND
                    || sr_control::owns_command(payload)
                    || ap_power::owns_command(id, payload)
                    || wmi_echo::owns(id)
                    || id == wmi::MessageId::REQUEST_HALPHY_CTRL_PATH_STATS
                    || matches!(id.get(), 0x49001 | 0x49002 | 0x47002)
                    // Peer parameter selectors must be individually typed;
                    // the target's nominal force-mode command is a stub.
                    || matches!(id.get(), 0x22001 | smps::PARAM)
                    || matches!(
                        id,
                        wmi::MessageId::CAL_VERSION_QUERY
                            | wmi::MessageId::GET_TEMPERATURE
                            | wmi::MessageId::MLO_SETUP
                            | wmi::MessageId::MLO_READY
                            | wmi::MessageId::MLO_TEARDOWN
                            | wmi::MessageId::PDEV_SUSPEND
                            | wmi::MessageId::PDEV_RESUME
                            | wmi::MessageId::SCAN
                            | wmi::MessageId::STOP_SCAN
                            | wmi::MessageId::INSTALL_KEY
                            | wmi::MessageId::MGMT_TX
                    )
            })
        {
            return Err(Error::ControlState);
        }
        if binding.service == Service::HTT && htt::owned_command(payload) {
            return Err(Error::ControlState);
        }
        self.reserve(endpoint, payload.len())
    }

    fn reserve(&mut self, endpoint: Endpoint, payload_len: usize) -> Result<Reservation, Error> {
        let boot = self.boot;
        let radar_revision = self.radar_delivery.revision();
        let size = u32::from(self.credit_size.get());
        let state = self.state_mut(endpoint);
        let binding = state.binding.ok_or(Error::UnboundEndpoint)?;
        if payload_len > usize::from(binding.max_message) {
            return Err(Error::MessageTooLong);
        }
        let flow = binding.service.credit_flow();
        let header = Header::tx(endpoint, payload_len, state.sequence, flow)?;
        let credits = if flow {
            (u32::from(header.payload_len) + 8).div_ceil(size)
        } else {
            0
        };
        if credits > state.available {
            return Err(Error::NoCredits {
                required: credits,
                available: state.available,
            });
        }
        state.available -= credits;
        // available + reserved stays constant on preparation/cancellation.
        state.reserved += credits;
        state.sequence = state.sequence.wrapping_add(1);
        Ok(Reservation {
            boot,
            header,
            credits,
            purpose: Purpose::Service,
            radar_revision,
        })
    }

    fn check_publication(&self, reservation: &Reservation) -> Result<Option<Command>, Error> {
        match (self.lane, reservation.purpose) {
            (Lane::Prepared(expected), Purpose::Startup(ticket)) if expected.ticket == ticket => {
                match expected.operation {
                    Operation::Country { host, .. } if !self.regulatory.host_current(host) => {
                        return Err(regulatory::Error::Stale.into());
                    }
                    Operation::ScanBatch {
                        host,
                        program,
                        revision,
                        next,
                    } if !self.regulatory.valid_batch(program, host, revision, next) => {
                        return Err(regulatory::Error::Stale.into());
                    }
                    _ => {}
                }
                Ok(Some(expected))
            }
            (Lane::Running, Purpose::Scan(ticket)) => {
                let command = self
                    .scan_pending
                    .filter(|pending| pending.ticket == ticket)
                    .ok_or(Error::InvalidReservation)?;
                match command.operation {
                    Operation::ScanStart { identity, program } => {
                        self.check_scan_vif(identity.target())?;
                        if self.radar_pending()
                            || reservation.radar_revision != self.radar_delivery.revision()
                            || !self.regulatory.complete_program(program)
                        {
                            return Err(regulatory::Error::Stale.into());
                        }
                        self.scan
                            .as_ref()
                            .ok_or(Error::RadioNotReady)?
                            .validate_start(identity)?;
                    }
                    Operation::ScanStop(identity) => self
                        .scan
                        .as_ref()
                        .ok_or(Error::RadioNotReady)?
                        .validate_stop(identity)?,
                    _ => return Err(Error::InvalidReservation),
                }
                Ok(Some(command))
            }
            (Lane::Running, Purpose::WsiLoad(ticket))
                if self.scope == Some(ScopedPublication::Armed(Scope::Wsi(ticket))) =>
            {
                Ok(None)
            }
            (Lane::Running, Purpose::TxMonitor(ticket)) => {
                let command = self.tx_monitor_command(ticket)?;
                let Operation::TxMonitor(action) = command.operation else {
                    return Err(Error::InvalidReservation);
                };
                self.validate_tx_monitor_action(action)?;
                Ok(Some(command))
            }
            (Lane::Running, Purpose::Monitor(ticket)) => {
                let command = self.monitor_command(ticket)?;
                let Operation::MonitorFilter(mode) = command.operation else {
                    return Err(Error::InvalidReservation);
                };
                self.validate_monitor(mode, self.monitor_mode().ok_or(Error::LmacNotReady)?)?;
                if matches!(mode, dp_lmac::MonitorMode::Capture(_))
                    && reservation.radar_revision != self.radar_delivery.revision()
                {
                    return Err(regulatory::Error::Stale.into());
                }
                Ok(Some(command))
            }
            (Lane::Running, Purpose::Sawf(ticket))
                if self.scope == Some(ScopedPublication::Armed(Scope::Sawf(ticket))) =>
            {
                Ok(None)
            }
            (
                Lane::Running,
                Purpose::Service
                | Purpose::Echo(_)
                | Purpose::Tpc
                | Purpose::Key(_)
                | Purpose::Link(_)
                | Purpose::Management(_)
                | Purpose::Vdev { .. }
                | Purpose::Peer(_)
                | Purpose::PpeRoute(_)
                | Purpose::PeerLinkPriority(_)
                | Purpose::BroadcastTtlm { .. }
                | Purpose::UlOfdma(_)
                | Purpose::TwtRadio(_)
                | Purpose::TwtDialog(_)
                | Purpose::SpatialReuse { .. }
                | Purpose::ClockSnapshot(_)
                | Purpose::ApSetup { .. }
                | Purpose::Smps(_),
            ) => Ok(None),
            _ => Err(Error::ControlState),
        }
    }

    fn publish_command(&mut self, command: Command) {
        self.lane = match command.operation {
            Operation::Connect { .. }
            | Operation::WmiInit(_)
            | Operation::MloSetup(_)
            | Operation::MloTeardown(_)
            | Operation::HttVersion { .. }
            | Operation::PdevSuspend => Lane::Awaiting(command),
            Operation::Country { .. } => {
                self.regulatory.invalidate();
                Lane::Awaiting(command)
            }
            Operation::ScanBatch {
                host,
                program,
                revision,
                next,
            } => {
                self.regulatory.publish(program, host, revision, next);
                Lane::Running
            }
            Operation::ScanStart { identity, .. } => {
                if let Some(scan) = &mut self.scan {
                    scan.commit_start(identity);
                }
                self.scan_pending = None;
                Lane::Running
            }
            Operation::ScanStop(identity) => {
                if let Some(scan) = &mut self.scan {
                    scan.commit_stop(identity);
                }
                self.scan_pending = None;
                Lane::Running
            }
            Operation::Setup => Lane::Running,
            Operation::UmacRecoverySetup(setup) => {
                self.recovery_setup = Some(setup);
                Lane::Running
            }
            Operation::UmacRecoveryStart(start) => {
                self.recovery_start = Some(start);
                Lane::Running
            }
            Operation::MloReady(permit) => {
                self.mlo_ready = Some(crate::wmi_mlo_setup::Published::new(permit, command.ticket));
                Lane::Running
            }
            Operation::CalibrationVersion => {
                self.calibration_query = Some(command.ticket);
                Lane::Running
            }
            Operation::DfsOffload => {
                self.dfs_offload = Some(command.ticket);
                Lane::Running
            }
            Operation::PpduStats { radio, tags } => {
                self.ppdu_subscription = Some(PpduSubscription {
                    radio,
                    tags,
                    publication: command.ticket,
                });
                Lane::Running
            }
            Operation::LmacSetup(step) => {
                if let Some(program) = &mut self.lmac {
                    program.step = step.next();
                    if matches!(step, dp_lmac::Step::MonitorStatusFilter) {
                        program.monitor = Some(program.phy_status.mode());
                    }
                }
                Lane::Running
            }
            Operation::TxMonitor(action) => {
                if let Some(program) = &mut self.tx_monitor {
                    program.commit(action, command.ticket);
                }
                self.tx_monitor_pending = None;
                Lane::Running
            }
            Operation::MonitorFilter(mode) => {
                if let Some(program) = &mut self.lmac {
                    program.monitor = Some(mode);
                    program.monitor_publication = Some(command.ticket);
                }
                self.monitor_pending = None;
                Lane::Running
            }
        };
    }

    fn retirement_command(
        &self,
        reservation: &Reservation,
        retirement: Retirement,
    ) -> Result<Option<Command>, Error> {
        match (retirement, self.lane, reservation.purpose) {
            (Retirement::Published, _, _) => self.check_publication(reservation),
            (Retirement::Cancelled, Lane::Prepared(command), Purpose::Startup(ticket))
                if command.ticket == ticket =>
            {
                Ok(Some(command))
            }
            (Retirement::Cancelled, _, Purpose::Scan(ticket)) => self
                .scan_pending
                .filter(|pending| pending.ticket == ticket)
                .map(Some)
                .ok_or(Error::InvalidReservation),
            (Retirement::Cancelled, _, Purpose::TxMonitor(ticket)) => {
                self.tx_monitor_command(ticket).map(Some)
            }
            (Retirement::Cancelled, _, Purpose::Monitor(ticket)) => {
                self.monitor_command(ticket).map(Some)
            }
            (Retirement::Cancelled, Lane::Faulted, _)
            | (
                Retirement::Cancelled,
                _,
                Purpose::Service
                | Purpose::Echo(_)
                | Purpose::Tpc
                | Purpose::Key(_)
                | Purpose::Link(_)
                | Purpose::Management(_)
                | Purpose::Vdev { .. }
                | Purpose::Peer(_)
                | Purpose::PpeRoute(_)
                | Purpose::PeerLinkPriority(_)
                | Purpose::BroadcastTtlm { .. }
                | Purpose::UlOfdma(_)
                | Purpose::TwtRadio(_)
                | Purpose::TwtDialog(_)
                | Purpose::Sawf(_)
                | Purpose::SpatialReuse { .. }
                | Purpose::WsiLoad(_)
                | Purpose::ClockSnapshot(_)
                | Purpose::ApSetup { .. }
                | Purpose::Smps(_),
            ) => Ok(None),
            _ => Err(Error::ControlState),
        }
    }

    // Validate every original dependency and credit before changing any
    // owner. Direct cancellation/publication returns the original token
    // on failure, just as the batch CE validation path does.
    fn validate_retirement<const PUBLISH: bool>(
        &self,
        reservation: &Reservation,
        peers: Option<&peer::Registry<'_>>,
    ) -> Result<ValidatedRetirement, Error> {
        if reservation.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        let command =
            self.retirement_command(reservation, Retirement::from_publication(PUBLISH))?;
        let key = self.validate_dependencies::<PUBLISH>(reservation, peers)?;
        let vdev = if let Purpose::Vdev { ticket, .. } = reservation.purpose {
            Some(self.vdevs.validate(ticket, PUBLISH)?)
        } else {
            None
        };
        let state = self.state(reservation.header.endpoint);
        if state.binding.is_none() || reservation.credits > state.reserved {
            return Err(Error::InvalidReservation);
        }
        Ok(ValidatedRetirement { command, key, vdev })
    }

    // Keep publication-only checks off the synchronous DMA rollback stack.
    // The same constant selects validation and commit for this token.
    fn retire<const PUBLISH: bool>(
        &mut self,
        reservation: Reservation,
        peers: Option<&mut peer::Registry<'_>>,
    ) -> Result<Option<wmi_key::Receipt>, RetirementError> {
        let ValidatedRetirement { command, key, vdev } =
            match self.validate_retirement::<PUBLISH>(&reservation, peers.as_deref()) {
                Ok(validated) => validated,
                Err(reason) => {
                    return Err(RetirementError {
                        reason,
                        reservation,
                    });
                }
            };
        let retirement = Retirement::from_publication(PUBLISH);
        let state = self.state_mut(reservation.header.endpoint);
        state.reserved -= reservation.credits;
        if retirement == Retirement::Cancelled {
            state.available += reservation.credits;
            if reservation.ul_ofdma_generation().is_some() {
                self.ul_ofdma.commit_not_sent();
            }
        }
        if let (Some(ticket), Some(peers)) = (reservation.peer_ticket(), peers) {
            peers.commit_prevalidated(ticket, retirement == Retirement::Published);
        }
        if let Some(vdev) = vdev {
            self.vdevs.commit(vdev);
            // Any published transition of the current capture owner
            // invalidates host delivery authority, even an acknowledged
            // channel restart returning to Up. Cancellation leaves it intact.
            if let (Retirement::Published, Purpose::Vdev { ticket, .. }) =
                (retirement, reservation.purpose)
                && self.capture_owner(ticket.target())
            {
                self.invalidate_capture();
            }
        }
        if matches!(reservation.purpose, Purpose::PeerLinkPriority(_)) {
            self.peer_priority = None;
        }
        if let Purpose::Echo(ticket) = reservation.purpose {
            self.echo
                .retire(ticket, retirement == Retirement::Published);
        }
        if reservation.purpose == Purpose::Tpc {
            self.tpc.retire(retirement == Retirement::Published);
        }
        if let Purpose::Link(command) = reservation.purpose {
            self.cancel_link_prevalidated(command);
        }
        if matches!(reservation.purpose, Purpose::PpeRoute(_)) {
            self.ppe_route_prepared = None;
        }
        if matches!(reservation.purpose, Purpose::TwtDialog(_)) {
            self.twt_prepared = None;
        }
        if matches!(reservation.purpose, Purpose::Smps(_)) {
            self.smps_prepared = None;
        }
        if matches!(reservation.purpose, Purpose::TwtRadio(_)) {
            self.twt_radio = self.twt_radio.retire(retirement == Retirement::Published);
        }
        self.retire_command(command, retirement);
        let receipt = key.and_then(|ticket| self.retire_key(ticket, retirement));
        Ok(receipt)
    }

    fn retire_key(
        &mut self,
        ticket: wmi_key::Ticket,
        retirement: Retirement,
    ) -> Option<wmi_key::Receipt> {
        let lane = self.key_lane.as_mut()?;
        match retirement {
            Retirement::Published => {
                lane.commit_publish(ticket);
                None
            }
            Retirement::Cancelled => {
                self.key_peer = None;
                Some(lane.commit_cancel(ticket))
            }
        }
    }

    fn retire_command(&mut self, command: Option<Command>, retirement: Retirement) {
        if let Some(command) = command {
            match retirement {
                Retirement::Published => self.publish_command(command),
                Retirement::Cancelled => match command.operation {
                    Operation::MonitorFilter(_) => self.monitor_pending = None,
                    Operation::TxMonitor(_) => self.tx_monitor_pending = None,
                    Operation::ScanStart { .. } => {
                        if let Some(scan) = &mut self.scan {
                            scan.commit_cancel();
                        }
                        self.scan_pending = None;
                    }
                    Operation::ScanStop(_) => self.scan_pending = None,
                    Operation::WmiInit(_)
                    | Operation::MloSetup(_)
                    | Operation::MloReady(_)
                    | Operation::MloTeardown(_)
                    | Operation::HttVersion { .. }
                    | Operation::UmacRecoverySetup(_)
                    | Operation::UmacRecoveryStart(_)
                    | Operation::LmacSetup(_)
                    | Operation::PpduStats { .. }
                    | Operation::DfsOffload
                    | Operation::CalibrationVersion
                    | Operation::Country { .. }
                    | Operation::ScanBatch { .. } => self.lane = Lane::Running,
                    Operation::PdevSuspend => {
                        self.lane = if self.mlo_teardown.is_some() {
                            Lane::MloTornDown
                        } else {
                            Lane::Running
                        };
                    }
                    Operation::Connect { .. } | Operation::Setup => self.lane = Lane::Connecting,
                },
            }
        }
    }

    fn validate_scoped_publication(
        &self,
        reservation: &Reservation,
        publication: &mut Publication,
    ) -> Result<(), Error> {
        match self.scope {
            None if !Scope::required(reservation.purpose) => Ok(()),
            Some(ScopedPublication::Armed(original))
                if original.purpose() == reservation.purpose && publication.scope.is_none() =>
            {
                publication.scope = Some(original);
                Ok(())
            }
            _ => Err(Error::InvalidReservation),
        }
    }

    fn record_twt_publication(
        &self,
        reservation: &Reservation,
        publication: &mut Publication,
    ) -> Result<(), Error> {
        if let Purpose::TwtDialog(ticket) = reservation.purpose {
            if publication.twt_dialog.is_some() {
                return Err(Error::InvalidReservation);
            }
            let pending = self
                .twt_prepared
                .filter(|p| p.ticket == ticket)
                .ok_or(Error::InvalidReservation)?;
            publication.twt_dialog = Some(TwtCommit {
                ticket,
                handle: pending.submission.dialog().id,
                mask: pending.submission.operation().mask(),
                epoch: pending.submission.ticket().id().epoch(),
                route: TwtRoute::from_submission(&pending.submission),
            });
        }
        Ok(())
    }

    pub(crate) fn validate_ce_publication(
        &self,
        boot: BootIdentity,
        pipe: u8,
        reservation: &Reservation,
        frame_bytes: u16,
        publication: &mut Publication,
        peers: Option<&peer::Registry<'_>>,
    ) -> Result<(), Error> {
        if self.boot != boot || reservation.boot != boot {
            return Err(Error::WrongBoot);
        }
        self.validate_scoped_publication(reservation, publication)?;
        let command = self.check_publication(reservation)?;
        if command.is_some() && publication.command.is_some() {
            return Err(Error::InvalidReservation);
        }
        let endpoint = reservation.header.endpoint;
        let state = self.state(endpoint);
        let binding = state.binding.ok_or(Error::InvalidReservation)?;
        if binding.tx_pipe != pipe {
            return Err(Error::WrongPipe);
        }
        if u32::from(frame_bytes) != u32::from(reservation.header.payload_len) + 8 {
            return Err(Error::FrameLength);
        }
        let next = publication.credits[usize::from(endpoint.get())]
            .checked_add(reservation.credits)
            .ok_or(Error::InvalidReservation)?;
        if next > state.reserved {
            return Err(Error::InvalidReservation);
        }
        if let Some(ticket) = self.validate_dependencies::<true>(reservation, peers)? {
            if publication.key.is_some() {
                return Err(Error::InvalidReservation);
            }
            publication.key = Some(ticket);
        }
        if let Purpose::Echo(ticket) = reservation.purpose {
            if publication.echo.is_some() {
                return Err(Error::InvalidReservation);
            }
            publication.echo = Some(ticket);
        }
        if reservation.purpose == Purpose::Tpc {
            if publication.tpc {
                return Err(Error::InvalidReservation);
            }
            publication.tpc = true;
        }
        self.record_twt_publication(reservation, publication)?;
        if let Purpose::TwtRadio(ticket) = reservation.purpose {
            if publication.twt_radio.is_some() {
                return Err(Error::InvalidReservation);
            }
            publication.twt_radio = Some(ticket);
        }
        if let Purpose::Vdev { ticket, .. } = reservation.purpose {
            self.vdevs
                .validate_publication(ticket, &mut publication.vdevs)?;
            publication.capture_invalidated |= self.capture_owner(ticket.target());
        }
        publication.credits[usize::from(endpoint.get())] = next;
        if let Some(command) = command {
            publication.command = Some(ValidatedCommand(command));
        }
        Ok(())
    }

    fn with_publication_scope<R>(
        &mut self,
        scope: Scope,
        submit: impl FnOnce(&mut Self) -> R,
    ) -> Result<R, Error> {
        if self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        self.scope = Some(ScopedPublication::Armed(scope));
        let result = submit(self);
        self.scope = None;
        Ok(result)
    }

    // Only the CE owner calls this after validating the entire batch with
    // exclusive access to this transport and successfully staging every
    // descriptor. No fallible operation remains before the doorbell.
    pub(crate) fn commit_ce_publications(&mut self, publication: Publication) {
        if let Some(scope) = publication.scope {
            self.scope = Some(ScopedPublication::Committed(scope));
            match scope {
                Scope::PpeRoute(_) => self.ppe_route_prepared = None,
                Scope::PeerPriority(_) => self.peer_priority = None,
                Scope::Smps(_) => self.smps_prepared = None,
                Scope::Twt(_) | Scope::Sawf(_) | Scope::Wsi(_) => (),
                Scope::Link { command, epoch, .. } => self.commit_link_prevalidated(command, epoch),
            }
        }
        for (state, credits) in self.endpoints.iter_mut().zip(publication.credits) {
            state.reserved -= credits;
        }
        self.vdevs.commit_publications(publication.vdevs);
        if let Some(dialog) = publication.twt_dialog {
            self.twt_prepared = None;
            let entry = &mut self.twt_used[usize::from(dialog.handle)];
            entry.used |= dialog.mask;
            entry.live = Some(dialog.route);
            self.twt_epoch = Some(dialog.epoch);
            self.twt_published = Some(twt_owner::Published {
                ticket: dialog.ticket,
                through: self.serial,
            });
        }
        if publication.twt_radio.is_some() {
            self.twt_radio = self.twt_radio.retire(true);
        }
        if publication.capture_invalidated {
            self.invalidate_capture();
        }
        if let Some(command) = publication.command {
            self.publish_command(command.0);
        }
        if let Some(ticket) = publication.echo {
            self.echo.retire(ticket, true);
        }
        if publication.tpc {
            self.tpc.retire(true);
        }
        if let Some(ticket) = publication.key {
            self.retire_key(ticket, Retirement::Published);
        }
    }

    /// Consume the reservation after successful CE publication. Do not
    /// return credits on DMA completion, because firmware owns them now.
    ///
    /// # Errors
    /// Returns the original token if its boot identity is wrong.
    pub fn published(
        &mut self,
        reservation: Reservation,
        peers: Option<&mut peer::Registry<'_>>,
    ) -> Result<(), RetirementError> {
        if self.scope.is_some()
            || reservation.management_identity().is_some()
            || matches!(
                reservation.purpose,
                Purpose::Link(_) | Purpose::PeerLinkPriority(_) | Purpose::PpeRoute(_)
            )
            || reservation.broadcast_ttlm_ticket().is_some()
            || reservation.ul_ofdma_generation().is_some()
            || matches!(
                reservation.purpose,
                Purpose::TwtDialog(_) | Purpose::Sawf(_) | Purpose::WsiLoad(_) | Purpose::Smps(_)
            )
        {
            return Err(RetirementError {
                reason: Error::InvalidReservation,
                reservation,
            });
        }
        self.retire::<true>(reservation, peers).map(|_| ())
    }

    /// Roll back an unpublished frame after DMA mapping or CE setup failure.
    ///
    /// # Errors
    /// Returns the original token if its boot identity is wrong.
    pub fn cancel(
        &mut self,
        reservation: Reservation,
        peers: Option<&mut peer::Registry<'_>>,
    ) -> Result<Option<wmi_key::Receipt>, RetirementError> {
        if matches!(reservation.purpose, Purpose::Sawf(_))
            || reservation.wsi_load_ticket().is_some()
            || reservation.broadcast_ttlm_ticket().is_some()
        {
            return Err(RetirementError {
                reason: Error::InvalidReservation,
                reservation,
            });
        }
        self.retire::<false>(reservation, peers)
    }

    /// Retire the exact original class and transport reservations together.
    /// Generic cancellation cannot consume one without the other.
    ///
    /// # Errors
    /// Wrong owner/boot, stale reservation or invalid transport accounting.
    pub fn cancel_sawf_class<S, C>(
        &mut self,
        owner: &mut sawf_class::Table<S, C>,
        reservation: Reservation,
    ) -> Result<(), RetirementError>
    where
        S: DerefMut<Target = [sawf_class::ClassSlot]>,
        C: DerefMut<Target = [sawf_class::ConsumerSlot]>,
    {
        let Some(ticket) = reservation.sawf_class_ticket() else {
            return Err(RetirementError {
                reason: Error::InvalidReservation,
                reservation,
            });
        };
        let cancellation = match owner.cancellation(ticket) {
            Ok(cancellation) => cancellation,
            Err(error) => {
                return Err(RetirementError {
                    reason: Error::SawfClass(error),
                    reservation,
                });
            }
        };
        self.retire::<false>(reservation, None)?;
        cancellation.cancel();
        Ok(())
    }

    /// Retire the exact original relative and HTC reservations together.
    ///
    /// # Errors
    /// Foreign owner/boot, stale reservation or invalid transport accounting.
    pub fn cancel_sawf_latency<S>(
        &mut self,
        owner: &mut sawf_peer::Table<S>,
        reservation: Reservation,
        peers: &mut peer::Registry<'_>,
    ) -> Result<(), RetirementError>
    where
        S: DerefMut<Target = [sawf_peer::LatencySlot]>,
    {
        let Some(ticket) = reservation.sawf_latency_ticket() else {
            return Err(RetirementError {
                reason: Error::InvalidReservation,
                reservation,
            });
        };
        let cancellation = match owner.cancellation(peers, ticket) {
            Ok(cancellation) => cancellation,
            Err(error) => {
                return Err(RetirementError {
                    reason: Error::SawfLatency(error),
                    reservation,
                });
            }
        };
        self.retire::<false>(reservation, None)?;
        cancellation.cancel();
        Ok(())
    }

    /// Retire the exact original peer-wide and HTC reservations together.
    ///
    /// # Errors
    /// Foreign owner/boot, stale reservation or invalid transport accounting.
    pub fn cancel_sawf_queue<S>(
        &mut self,
        owner: &mut sawf_queue::Table<S>,
        reservation: Reservation,
    ) -> Result<(), RetirementError>
    where
        S: DerefMut<Target = [sawf_queue::PeerSlot]>,
    {
        let Some(ticket) = reservation.sawf_queue_ticket() else {
            return Err(RetirementError {
                reason: Error::InvalidReservation,
                reservation,
            });
        };
        let cancellation = match owner.cancellation(ticket) {
            Ok(cancellation) => cancellation,
            Err(error) => {
                return Err(RetirementError {
                    reason: Error::SawfQueue(error),
                    reservation,
                });
            }
        };
        self.retire::<false>(reservation, None)?;
        cancellation.cancel();
        Ok(())
    }

    /// Install the independently qualified dynamic queue profile before
    /// any peer reservation on this boot. The profile is immutable for
    /// the original physical producer.
    ///
    /// # Errors
    /// Wrong boot, unsupported geometry/lifetime or existing peers.
    pub fn configure_sawf_dynamic(
        &mut self,
        peers: &peer::Registry<'_>,
        profile: sawf::dynamic_owner::Profile,
    ) -> Result<(), Error> {
        self.runtime_radio()?;
        if profile.qualification.boot != self.boot || !profile.supported() {
            return Err(Error::SawfQueue(sawf_queue::Error::Unsupported));
        }
        peers.device_for_boot(self.boot).map_err(Error::Peer)?;
        if self.sawf_dynamic == Some(profile) {
            return Ok(());
        }
        if self.sawf_dynamic.is_some() || peers.has_boot_links(self.boot) {
            return Err(Error::SawfQueue(sawf_queue::Error::Busy));
        }
        self.sawf_dynamic = Some(profile);
        Ok(())
    }

    /// Original immutable dynamic queue profile, if positively qualified.
    #[must_use = "use the same qualification for the allocation owner"]
    pub const fn sawf_dynamic_profile(&self) -> Option<sawf::dynamic_owner::Profile> {
        self.sawf_dynamic
    }

    fn record_sawf_dynamic<'a>(
        &self,
        peers: Option<&mut peer::Registry<'_>>,
        payload: &[u8],
        poll_tx_pipe: Option<u8>,
    ) -> Result<Inbound<'a>, Error> {
        self.runtime_radio()?;
        let profile = self.sawf_dynamic.ok_or(Error::ControlState)?;
        let mapping = sawf::DynamicMap::parse(profile.layout, payload)
            .map_err(|error| Error::SawfQueue(error.into()))?;
        let link = peers
            .ok_or(Error::PeerRegistryRequired)?
            .record_sawf_dynamic(self.boot, profile, mapping)
            .map_err(|error| Error::SawfQueue(error.into()))?;
        Ok(Inbound::SawfDynamic {
            link,
            mapping,
            poll_tx_pipe,
        })
    }

    fn sawf_queue_observation(&mut self, payload: &[u8]) -> Result<sawf_queue::Observation, Error> {
        self.runtime_radio()?;
        let report =
            sawf::Report::parse(payload).map_err(|error| Error::SawfQueue(error.into()))?;
        Ok(sawf_queue::Observation::new(self.next_ticket()?, report))
    }

    /// Retire the exact unpublished WSI ticket and its transport credits
    /// together, including after closure or a superseding topology revision.
    /// No generic cancellation can consume the transport reservation alone.
    ///
    /// # Errors
    /// Returns the original reservation if the owner, radio or boot is wrong,
    /// or if the transport credit accounting rejects cancellation.
    pub fn cancel_wsi_load(
        &mut self,
        owner: &mut wsi_load::Owner,
        reservation: Reservation,
    ) -> Result<(), RetirementError> {
        let Some(ticket) = reservation.wsi_load_ticket() else {
            return Err(RetirementError {
                reason: Error::InvalidReservation,
                reservation,
            });
        };
        let cancellation = match owner.cancellation(ticket) {
            Ok(cancellation) => cancellation,
            Err(error) => {
                return Err(RetirementError {
                    reason: Error::WsiLoad(error),
                    reservation,
                });
            }
        };
        self.retire::<false>(reservation, None)?;
        cancellation.cancel();
        Ok(())
    }

    /// Receive one CPU-synchronized CE packet from the current boot.
    ///
    /// # Errors
    /// Rejects stale origins, malformed frames, invalid control responses
    /// and invalid credit accounting. An ambiguous control response faults
    /// the lane before any new endpoint can be installed.
    pub fn receive<'a>(
        &mut self,
        boot: BootIdentity,
        pipe: u8,
        bytes: &'a [u8],
        peers: Option<&mut peer::Registry<'_>>,
    ) -> Result<Inbound<'a>, Error> {
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if self.lane == Lane::Faulted {
            return Err(Error::ControlState);
        }
        let profile = crate::ce_profile::HOST
            .get(usize::from(pipe))
            .ok_or(Error::WrongPipe)?;
        match profile.receive {
            crate::ce_profile::Receive::Htc => self.receive_htc(pipe, bytes, peers),
            crate::ce_profile::Receive::Htt => {
                if self.terminal_control_active() {
                    return Ok(Inbound::Discard);
                }
                if bytes.first() == Some(&0) {
                    self.accept_htt_version(None, bytes, None)?;
                }
                if let Some(event) = Self::htt_peer_event(bytes)? {
                    return self.accept_peer(peers, event, None);
                }
                if bytes.first() == Some(&0x2d) {
                    return Ok(Inbound::SawfQueue {
                        observation: self.sawf_queue_observation(bytes)?,
                        poll_tx_pipe: None,
                    });
                }
                if self.sawf_dynamic.is_some() && bytes.first() == Some(&0x2e) {
                    return self.record_sawf_dynamic(peers, bytes, None);
                }
                Ok(self
                    .timing_event(bytes, None)
                    .or_else(|| Self::ppdu_event(bytes, None))
                    .unwrap_or(Inbound::RawHtt(bytes)))
            }
            crate::ce_profile::Receive::None => Ok(Inbound::Discard),
        }
    }

    // A lost packet on the original control receive pipe could have
    // contained a suspend rejection or wakeup. Whether it was lost in
    // CE extent validation or HTC parsing, invalidate the same receipt.
    pub(crate) fn lost_receive(&mut self, boot: BootIdentity, pipe: u8) {
        if boot == self.boot
            && self.terminal_control_active()
            && (self
                .binding(Endpoint::CONTROL)
                .is_some_and(|binding| binding.rx_pipe == pipe)
                || (matches!(
                    self.lane,
                    Lane::Prepared(Command {
                        operation: Operation::MloTeardown(_),
                        ..
                    }) | Lane::Awaiting(Command {
                        operation: Operation::MloTeardown(_),
                        ..
                    }) | Lane::MloTornDown
                ) && self
                    .radio_ready
                    .and_then(|ready| self.binding(ready.plan().endpoint()))
                    .is_some_and(|binding| binding.rx_pipe == pipe)))
        {
            self.lane = Lane::Faulted;
        }
    }

    fn receive_htc<'a>(
        &mut self,
        pipe: u8,
        bytes: &'a [u8],
        peers: Option<&mut peer::Registry<'_>>,
    ) -> Result<Inbound<'a>, Error> {
        let frame = match htc::Frame::parse(bytes) {
            Ok(frame) => frame,
            Err(error) => {
                self.lost_receive(self.boot, pipe);
                return Err(error.into());
            }
        };
        let endpoint = frame.header.endpoint;
        let binding = self.binding(endpoint).ok_or(Error::UnboundEndpoint)?;
        if binding.rx_pipe != pipe {
            return Err(Error::WrongPipe);
        }
        if self.terminal_control_active() {
            let result = if frame.payload.is_empty() {
                self.apply_credits(frame.trailer).map(|()| Inbound::Credits)
            } else if endpoint == Endpoint::CONTROL {
                self.receive_control(frame.payload, frame.trailer)
            } else if WMI_SERVICES.contains(&binding.service)
                && frame.payload.len() < 4
                && matches!(
                    self.lane,
                    Lane::Prepared(Command {
                        operation: Operation::MloTeardown(_),
                        ..
                    }) | Lane::Awaiting(Command {
                        operation: Operation::MloTeardown(_),
                        ..
                    }) | Lane::MloTornDown
                )
            {
                Err(Error::MloSetup(crate::wmi_mlo_setup::Error::Wire))
            } else if WMI_SERVICES.contains(&binding.service)
                && frame.payload.first_chunk::<4>().is_some_and(|header| {
                    wmi::Header::from_wire(*header).id == wmi::MessageId::MLO_TEARDOWN_COMPLETE
                })
            {
                self.accept_mlo_teardown(endpoint, frame.payload, frame.trailer)
                    .map(|()| Inbound::Discard)
            } else {
                self.apply_credits(frame.trailer).map(|()| Inbound::Discard)
            };
            // A correctly routed but invalid notification or credit
            // report is ambiguous in the terminal control epoch.
            if result.is_err() {
                self.lane = Lane::Faulted;
            }
            return result;
        }
        if frame.payload.is_empty() {
            self.apply_credits(frame.trailer)?;
            return Ok(Inbound::Credits);
        }
        if endpoint == Endpoint::CONTROL {
            return self.receive_control(frame.payload, frame.trailer);
        }
        self.receive_service(binding, frame, peers)
    }

    fn receive_service<'a>(
        &mut self,
        binding: Binding,
        frame: htc::Frame<'a>,
        peers: Option<&mut peer::Registry<'_>>,
    ) -> Result<Inbound<'a>, Error> {
        let endpoint = frame.header.endpoint;
        let service = Inbound::Service {
            endpoint,
            service: binding.service,
            payload: frame.payload,
            poll_tx_pipe: binding.tx_pipe,
        };
        if binding.service == Service::HTT {
            return self.receive_htc_htt(endpoint, binding, frame, peers);
        } else if let Some(header) = frame.payload.first_chunk::<4>() {
            let id = wmi::Header::from_wire(*header).id;
            if WMI_SERVICES.contains(&binding.service) {
                match id {
                    id if wmi_startup::is_discovery(id) => {
                        self.accept_discovery(endpoint, frame.payload, frame.trailer)?;
                        return Ok(service);
                    }
                    wmi::MessageId::MLO_TEARDOWN_COMPLETE => {
                        self.accept_mlo_teardown(endpoint, frame.payload, frame.trailer)?;
                        return Ok(Inbound::Discard);
                    }
                    wmi::MessageId::MLO_SETUP_COMPLETE => {
                        self.accept_mlo_setup(endpoint, frame.payload, frame.trailer)?;
                        return Ok(service);
                    }
                    wmi::MessageId::READY => {
                        self.accept_wmi_ready(endpoint, frame.payload, frame.trailer)?;
                        return Ok(service);
                    }
                    wmi::MessageId::REG_CHAN_LIST_EXT => {
                        return self.accept_regulatory(binding, frame);
                    }
                    id if wmi_echo::owns(id) => {
                        return self.accept_echo(endpoint, binding, frame);
                    }
                    wmi::MessageId::HALPHY_CTRL_PATH_STATS => {
                        self.accept_tpc(frame)?;
                        return Ok(service);
                    }
                    wmi::MessageId::CAL_VERSION_REPORT => {
                        return self.accept_calibration_version(endpoint, binding, frame);
                    }
                    wmi::MessageId::TEMPERATURE => {
                        self.apply_credits(frame.trailer)?;
                        self.record_temperature(endpoint, frame.payload)?;
                        return Ok(service);
                    }
                    id if id.get() == clock_telemetry::SNAPSHOT_EVENT_ID => {
                        self.apply_credits(frame.trailer)?;
                        return Ok(self.snapshot_event(endpoint, binding, frame.payload));
                    }
                    wmi::MessageId::RADAR_DETECTED => {
                        return self.accept_radar(endpoint, binding, frame);
                    }
                    wmi::MessageId::SCAN => return self.accept_scan(endpoint, binding, frame),
                    wmi::MessageId::INSTALL_KEY_COMPLETE => {
                        return self.accept_key(endpoint, binding, frame);
                    }
                    id if id.get() == dynamic_link::REPORT_EVENT => {
                        return self.accept_link_query_report(endpoint, binding, frame);
                    }
                    id if id.get() == dynamic_link::COUNTDOWN_EVENT => {
                        return self.accept_ap_removal_countdown(endpoint, binding, frame);
                    }
                    id if id.get() == broadcast_ttlm::EVENT => {
                        return self.accept_broadcast_ttlm(endpoint, binding, frame);
                    }
                    id if twt_dialog::is_event(id) => {
                        return self.accept_twt(endpoint, binding, frame);
                    }
                    id if crate::peer_link_priority::observation::is_event(id) => {
                        return self.accept_peer_link_observation(endpoint, binding, frame);
                    }
                    wmi::MessageId::BEACON_TX_STATUS => {
                        return self.accept_beacon_status(endpoint, binding, frame);
                    }
                    wmi::MessageId::MGMT_RX | wmi::MessageId::MGMT_TX_COMPLETE => {
                        return self.accept_management(endpoint, binding, frame);
                    }
                    _ => {}
                }
            }
            if binding.service.credit_flow() && wmi_vdev::is_event(id) {
                self.apply_credits(frame.trailer)?;
                let receipt = self.accept_vdev(endpoint, frame.payload)?;
                return Ok(Inbound::Vdev {
                    receipt,
                    poll_tx_pipe: binding.tx_pipe,
                });
            }
            if WMI_SERVICES.contains(&binding.service) && wmi_peer::is_event(id) {
                return self.accept_wmi_peer(endpoint, binding, frame, peers);
            }
        }
        self.apply_credits(frame.trailer)?;
        Ok(service)
    }

    fn receive_htc_htt<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
        peers: Option<&mut peer::Registry<'_>>,
    ) -> Result<Inbound<'a>, Error> {
        let service = Inbound::Service {
            endpoint,
            service: binding.service,
            payload: frame.payload,
            poll_tx_pipe: binding.tx_pipe,
        };
        if frame.payload.first() == Some(&0) {
            self.accept_htt_version(Some(endpoint), frame.payload, Some(frame.trailer))?;
            return Ok(service);
        }
        if let Some(event) = self.timing_event(frame.payload, Some(binding.tx_pipe)) {
            self.apply_credits(frame.trailer)?;
            return Ok(event);
        }
        if let Some(event) = Self::htt_peer_event(frame.payload)? {
            self.apply_credits(frame.trailer)?;
            return self.accept_peer(peers, event, Some(binding.tx_pipe));
        }
        if frame.payload.first() == Some(&0x2d) {
            self.apply_credits(frame.trailer)?;
            return Ok(Inbound::SawfQueue {
                observation: self.sawf_queue_observation(frame.payload)?,
                poll_tx_pipe: Some(binding.tx_pipe),
            });
        }
        if self.sawf_dynamic.is_some() && frame.payload.first() == Some(&0x2e) {
            self.apply_credits(frame.trailer)?;
            return self.record_sawf_dynamic(peers, frame.payload, Some(binding.tx_pipe));
        }
        if let Some(report) = Self::ppdu_event(frame.payload, Some(binding.tx_pipe)) {
            self.apply_credits(frame.trailer)?;
            return Ok(report);
        }
        self.apply_credits(frame.trailer)?;
        Ok(service)
    }

    fn timing_event<'a>(&self, bytes: &'a [u8], poll_tx_pipe: Option<u8>) -> Option<Inbound<'a>> {
        if bytes.first() != Some(&clock_telemetry::MLO_OFFSET_ID) {
            return None;
        }
        Some(Inbound::MloOffset {
            report: MloOffset::parse(bytes)
                .map(|report| ReceivedOffset::new(self.timing_origin(None), report)),
            poll_tx_pipe,
        })
    }

    fn timing_origin(&self, wmi_endpoint: Option<Endpoint>) -> Origin {
        // Unsolicited observations can arrive during an unrelated command.
        // Control-lane reservations must not erase the acknowledged radio.
        // An event on a different WMI endpoint is only boot-bound.
        self.radio_ready
            .as_ref()
            .filter(|ready| wmi_endpoint.is_none_or(|endpoint| endpoint == ready.plan().endpoint()))
            .map_or(Origin::Boot(self.boot), |ready| {
                Origin::Radio(ready.radio())
            })
    }

    fn snapshot_event<'a>(
        &self,
        endpoint: Endpoint,
        binding: Binding,
        bytes: &'a [u8],
    ) -> Inbound<'a> {
        let origin = self.timing_origin(Some(endpoint));
        Inbound::ClockSnapshot {
            report: clock_telemetry::Snapshot::parse(bytes)
                .map(|snapshot| ReceivedSnapshot::new(origin, endpoint, snapshot)),
            poll_tx_pipe: binding.tx_pipe,
        }
    }

    fn accept_regulatory<'a>(
        &mut self,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        if binding.service != Service::WMI {
            return Err(Error::InvalidService);
        }
        let event = match wmi::Message::parse(frame.payload)
            .map_err(wmi_regulatory::Error::from)
            .and_then(wmi_regulatory::Event::parse)
        {
            Ok(event) => event,
            Err(error) => {
                if self.radio_ready.is_some() {
                    self.regulatory.invalidate();
                    self.lane = Lane::Faulted;
                }
                return Err(error.into());
            }
        };
        self.observe_regulatory(event)?;
        Ok(Inbound::Regulatory {
            notice: event.notice(),
            payload: frame.payload,
            poll_tx_pipe: binding.tx_pipe,
        })
    }

    fn observe_regulatory(&mut self, event: wmi_regulatory::Event<'_>) -> Result<(), Error> {
        let notice = event.notice();
        let selected = self
            .discovered_plan
            .map(|plan| plan.radio().phy())
            .or_else(|| {
                self.discovery
                    .as_ref()
                    .and_then(wmi_init::Startup::selected_phy)
            });
        match self.lane {
            Lane::Awaiting(Command {
                ticket,
                operation: Operation::Country { phy, country, .. },
            }) => {
                if notice.phy != phy || notice.alpha2 != country.alpha2() {
                    return self.regulatory_fault(regulatory::Error::Response);
                }
                if notice.status != 0 {
                    return self.regulatory_fault(regulatory::Error::Rejected(notice));
                }
                self.regulatory.accept_country(ticket);
                self.lane = Lane::Running;
            }
            Lane::Prepared(Command {
                operation: Operation::Country { .. },
                ..
            }) => {
                if self.regulatory.matches_event(event) {
                    return Ok(());
                }
                // A country response cannot complete a reserved command.
                return self.regulatory_fault(regulatory::Error::Response);
            }
            _ => {
                if selected.is_some_and(|phy| phy != notice.phy)
                    || notice.status != 0
                    || self.regulatory.matches_event(event)
                {
                    return Ok(());
                }
                if !self.vdevs.regulatory_idle()
                    || self
                        .scan_state()
                        .is_some_and(|(_, state)| state != scan::State::Prepared)
                    || self.key_peer.is_some()
                    || self.monitor_pending.is_some()
                    || matches!(self.monitor_mode(), Some(dp_lmac::MonitorMode::Capture(_)))
                {
                    // An unsolicited live replacement cannot safely preserve
                    // the old RF users. Request epoch recovery.
                    return self.regulatory_fault(regulatory::Error::Busy);
                }
            }
        }
        self.invalidate_capture();
        if let Err(error) = self.regulatory.observe(event) {
            return self.regulatory_fault(error);
        }
        Ok(())
    }

    fn regulatory_fault(&mut self, reason: regulatory::Error) -> Result<(), Error> {
        self.regulatory.invalidate();
        self.invalidate_capture();
        self.lane = Lane::Faulted;
        Err(reason.into())
    }

    fn receive_control<'a>(
        &mut self,
        payload: &'a [u8],
        trailer: Trailer<'a>,
    ) -> Result<Inbound<'a>, Error> {
        let control = match htc::Control::parse(payload) {
            Ok(control) => control,
            Err(error) => {
                if matches!(self.lane, Lane::Awaiting(_)) {
                    self.lane = Lane::Faulted;
                }
                return Err(error.into());
            }
        };
        match control {
            htc::Control::Ready(_) => {
                self.lane = Lane::Faulted;
                Err(Error::InvalidReady)
            }
            htc::Control::Connect(response) => self.connect_response(response, trailer),
            htc::Control::SuspendAck | htc::Control::SuspendNack => {
                // Both deployed targets send a four-byte HTC control message,
                // without a wire cookie. Only the original published suspend
                // can consume it. A premature or duplicate notification
                // makes subsequent correlation ambiguous.
                let Lane::Awaiting(Command {
                    ticket,
                    operation: Operation::PdevSuspend,
                }) = self.lane
                else {
                    self.lane = Lane::Faulted;
                    return Err(Error::ControlState);
                };
                if payload.len() != 4 {
                    self.lane = Lane::Faulted;
                    return Err(Error::ControlState);
                }
                if let Err(error) = self.apply_credits(trailer) {
                    self.lane = Lane::Faulted;
                    return Err(error);
                }
                self.lane = if control == htc::Control::SuspendAck {
                    Lane::Suspended(ticket)
                } else {
                    Lane::Faulted
                };
                Ok(Inbound::Control(control))
            }
            htc::Control::Wakeup if self.terminal_control_active() => {
                // No wake/resume transition is owned by terminal retirement.
                self.lane = Lane::Faulted;
                self.apply_credits(trailer)?;
                Ok(Inbound::Control(control))
            }
            _ => {
                self.apply_credits(trailer)?;
                Ok(Inbound::Control(control))
            }
        }
    }

    fn accept_discovery(
        &mut self,
        endpoint: Endpoint,
        payload: &[u8],
        trailer: Trailer<'_>,
    ) -> Result<(), Error> {
        let result = self.apply_credits(trailer).and_then(|()| {
            let discovery = self.discovery.as_mut().ok_or(Error::MissingService)?;
            let message = wmi::Message::parse(payload)
                .map_err(wmi_startup::Error::from)
                .map_err(wmi_init::Error::from)
                .map_err(Error::WmiDiscovery)?;
            discovery
                .receive(self.boot, endpoint, message)
                .map_err(Error::WmiDiscovery)?;
            if let Some(plan) = self.discovered_plan
                && discovery
                    .plan(plan.chip(), plan.profile(), plan.resources().decap())
                    .map_err(Error::WmiDiscovery)?
                    != plan
            {
                return Err(Error::WrongRadioPlan);
            }
            Ok(())
        });
        if result.is_err() {
            self.lane = Lane::Faulted;
        }
        result
    }

    fn ppdu_event(bytes: &[u8], poll_tx_pipe: Option<u8>) -> Option<Inbound<'_>> {
        htt::ppdu_indication(bytes).map(|report| Inbound::Ppdu {
            bytes,
            header: report.map(|framing| framing.header),
            poll_tx_pipe,
        })
    }

    fn htt_peer_event(bytes: &[u8]) -> Result<Option<peer::WireEvent>, Error> {
        if !matches!(bytes.first(), Some(3 | 4 | 0x1e | 0x1f | 0x29 | 0x2b)) {
            return Ok(None);
        }
        Ok(match htt::Event::parse(bytes).map_err(Error::HttEvent)? {
            htt::Event::LinkMap(map) => Some(peer::WireEvent::Map(map)),
            htt::Event::LinkUnmap { peer } => Some(peer::WireEvent::Unmap(peer)),
            htt::Event::MloMap(map) => Some(peer::WireEvent::MldMap(map)),
            _ => None,
        })
    }

    fn accept_peer<'a>(
        &mut self,
        peers: Option<&mut peer::Registry<'_>>,
        event: peer::WireEvent,
        poll_tx_pipe: Option<u8>,
    ) -> Result<Inbound<'a>, Error> {
        self.runtime_radio()?;
        let receipt = peers
            .ok_or(Error::PeerRegistryRequired)?
            .receive(self.boot, event)?;
        if matches!(receipt, peer::Receipt::Unmapped(unmap) if unmap.recovery_required) {
            self.lane = Lane::Faulted;
        }
        Ok(Inbound::Peer {
            receipt,
            poll_tx_pipe,
        })
    }

    /// Fence this boot only when an exact published peer operation timed out.
    /// # Errors
    /// Wrong producer, stale operation or closed transport.
    pub fn peer_timeout(
        &mut self,
        peers: &mut peer::Registry<'_>,
        ticket: peer::Ticket,
    ) -> Result<(), Error> {
        if self.lane != Lane::Running {
            return Err(Error::ControlState);
        }
        if peers.target(ticket.link())?.vif.radio.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        peers.timeout(ticket)?;
        self.lane = Lane::Faulted;
        Ok(())
    }

    fn accept_wmi_peer<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
        peers: Option<&mut peer::Registry<'_>>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        if endpoint != self.runtime_radio()?.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let message = wmi::Message::parse(frame.payload)
            .map_err(|_| peer::Error::Wire(wmi_peer::Error::InvalidEvent))?;
        let event = wmi_peer::Event::parse(message).map_err(peer::Error::from)?;
        self.accept_peer(peers, peer::WireEvent::Wmi(event), Some(binding.tx_pipe))
    }

    fn accept_echo<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        // An unrelated control command may be awaiting a response; retain
        // the acknowledged radio directly rather than requiring Running.
        let ready = self.radio_ready.ok_or(Error::RadioNotReady)?;
        if endpoint != ready.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let cookie = wmi_echo::reply(frame.payload).map_err(Error::Echo)?;
        Ok(Inbound::Echo {
            receipt: self.echo.observe(self.boot, endpoint, cookie),
            poll_tx_pipe: binding.tx_pipe,
        })
    }

    fn accept_calibration_version<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        let ready = self.radio_ready.ok_or(Error::RadioNotReady)?;
        if endpoint != ready.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let ticket = self
            .calibration_query
            .filter(|_| self.calibration_report.is_none())
            .ok_or(Error::CalibrationVersion(
                wmi_calibration::Error::Unexpected,
            ))?;
        let report =
            wmi_calibration::Report::parse(frame.payload).map_err(Error::CalibrationVersion)?;
        self.calibration_report =
            Some(wmi_calibration::Observation::new(self.boot, ticket, report));
        Ok(Inbound::CalibrationVersion {
            poll_tx_pipe: binding.tx_pipe,
        })
    }

    fn accept_radar<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        // Unlike a command receipt, radar can arrive during an unrelated
        // pending control transaction. Retain the acknowledged boot radio
        // directly, not the Running-only runtime admission accessor.
        let result = (|| {
            self.apply_credits(frame.trailer)?;
            let ready = self.radio_ready.ok_or(Error::RadioNotReady)?;
            if endpoint != ready.plan().endpoint() {
                return Err(Error::InvalidService);
            }
            let observation = wmi_dfs::Radar::parse(frame.payload)
                .and_then(|radar| radar.observe(ready.radio()))
                .map_err(Error::Radar)?;
            let receipt = self
                .radar_delivery
                .observe(observation.radio)
                .map_err(Error::Radar)?;
            // Revoke an already-published trigger immediately. Its original
            // producer still requires a fence; resolving the radar receipt
            // must not make an old trigger's feedback current again.
            self.ul_ofdma.revoke_published();
            Ok(Inbound::Radar {
                observation,
                receipt,
                poll_tx_pipe: binding.tx_pipe,
            })
        })();
        if result.is_err() && self.radio_ready.is_some() {
            // An ambiguous radar report must not leave the original
            // detector/TX epoch running. The upper recovery owner closes
            // physical producers and retains unresolved journal exposure.
            self.invalidate_capture();
            self.lane = Lane::Faulted;
        }
        result
    }

    fn accept_broadcast_ttlm<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        let ready = self.runtime_radio()?;
        if endpoint != ready.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let message = wmi::Message::parse(frame.payload)
            .map_err(|_| Error::BroadcastTtlm(broadcast_ttlm::Error::Wire))?;
        let report = broadcast_ttlm::Report::parse(message).map_err(Error::BroadcastTtlm)?;
        let (target, revision, _, _) = self
            .vdevs
            .broadcast_ttlm_target(ready.radio(), report.vdev)?;
        let stamp = self.next_ticket()?;
        Ok(Inbound::BroadcastTtlm {
            report: broadcast_ttlm::RoutedReport::new(target, report, stamp, revision),
            poll_tx_pipe: binding.tx_pipe,
        })
    }

    fn accept_twt<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        // WMI readiness, not unrelated HTT ring setup, establishes this
        // physical route. Observations do not authorize any RF operation.
        let ready = self.radio_ready.ok_or(Error::RadioNotReady)?;
        if endpoint != ready.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let radio = ready.radio();
        let record = twt_dialog::Record::parse(radio, frame.payload).map_err(Error::Twt)?;
        let observation = match record {
            twt_dialog::Record::Radio(event) => {
                self.twt_radio = self.twt_radio.observe(event);
                None
            }
            twt_dialog::Record::Ack(_) | twt_dialog::Record::Dialog(_) => {
                twt_owner::Observation::new(radio, self.next_ticket()?, record)
            }
            twt_dialog::Record::Notification(_) => None,
        };
        Ok(Inbound::Twt {
            radio,
            payload: frame.payload,
            observation,
            poll_tx_pipe: binding.tx_pipe,
        })
    }

    fn accept_peer_link_observation<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        let ready = self.radio_ready.ok_or(Error::RadioNotReady)?;
        if endpoint != ready.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let record = crate::peer_link_priority::observation::Record::parse(frame.payload)
            .map_err(Error::PeerLinkObservation)?;
        Ok(Inbound::PeerLinkObservation {
            radio: ready.radio(),
            record,
            poll_tx_pipe: binding.tx_pipe,
        })
    }

    fn accept_beacon_status<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        let ready = self.runtime_radio()?;
        if endpoint != ready.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let status = crate::wmi_beacon::Status::parse(frame.payload).map_err(vdev::Error::from)?;
        let observation = self.vdevs.beacon_observation(ready.radio(), status)?;
        Ok(Inbound::BeaconStatus {
            observation,
            poll_tx_pipe: binding.tx_pipe,
        })
    }

    fn accept_management<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        let ready = self.runtime_radio()?;
        if endpoint != ready.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let radio = ready.radio();
        let header = wmi::Header::from_wire(
            *frame
                .payload
                .first_chunk::<4>()
                .ok_or(wmi_mgmt::Error::InvalidExtent)?,
        );
        if header.id == wmi::MessageId::MGMT_RX {
            let received = wmi_mgmt::Received::parse(frame.payload)?;
            if received.metadata().pdev != radio.firmware_pdev {
                return Err(wmi_mgmt::Error::WrongRadio.into());
            }
            if received.metadata().status.fatal() {
                return Err(wmi_mgmt::Error::ReceiveStatus.into());
            }
            let removals =
                dynamic_link::group_probe::ProbeRecords::parse(&ready, &received, frame.payload);
            return Ok(Inbound::ManagementRx(ManagementRx {
                radio,
                received,
                removals,
                poll_tx_pipe: binding.tx_pipe,
            }));
        }
        let completion = mgmt_tx::Completion::parse(frame.payload)?;
        if completion.firmware_pdev != radio.firmware_pdev {
            return Err(mgmt_tx::Error::WrongRadio.into());
        }
        Ok(Inbound::ManagementTx {
            completion,
            poll_tx_pipe: binding.tx_pipe,
        })
    }

    fn accept_key<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        if endpoint != self.runtime_radio()?.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let completion = wmi_key::Completion::parse(frame.payload)?;
        let receipt = self
            .key_lane
            .as_mut()
            .ok_or(Error::RadioNotReady)?
            .complete(self.boot, completion)?;
        if completion.status == 0 {
            self.key_peer = None;
        } else {
            self.lane = Lane::Faulted;
        }
        Ok(Inbound::Key {
            receipt,
            poll_tx_pipe: binding.tx_pipe,
        })
    }

    fn accept_scan<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        let ready = self.runtime_radio()?;
        if endpoint != ready.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let event = scan::Event::parse(frame.payload)?;
        let receipt = self
            .scan
            .as_mut()
            .ok_or(Error::RadioNotReady)?
            .event(ready.radio(), event)?;
        Ok(Inbound::Scan {
            receipt,
            poll_tx_pipe: binding.tx_pipe,
        })
    }

    fn accept_vdev(&mut self, endpoint: Endpoint, payload: &[u8]) -> Result<vdev::Receipt, Error> {
        let ready = self.runtime_radio()?;
        if endpoint != ready.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let message = wmi::Message::parse(payload)
            .map_err(wmi_vdev::Error::from)
            .map_err(vdev::Error::from)?;
        let event = wmi_vdev::Event::parse(message).map_err(vdev::Error::from)?;
        let receipt = self.vdevs.receive(self.boot, event)?;
        if matches!(receipt.completion, vdev::Completion::StartFailed(_)) {
            self.lane = Lane::Faulted;
        }
        Ok(receipt)
    }

    fn accept_mlo_teardown(
        &mut self,
        endpoint: Endpoint,
        payload: &[u8],
        trailer: Trailer<'_>,
    ) -> Result<(), Error> {
        let result = (|| {
            let Lane::Awaiting(Command {
                operation: Operation::MloTeardown(command),
                ticket,
            }) = self.lane
            else {
                return Err(Error::ControlState);
            };
            let ready = self.radio_ready.ok_or(Error::RadioNotReady)?;
            if endpoint != ready.plan().endpoint() || command.radio() != ready.radio() {
                return Err(Error::InvalidService);
            }
            let receipt = crate::wmi_mlo_setup::TeardownReceipt::accept(command, ticket, payload)
                .map_err(Error::MloSetup)?;
            self.apply_credits(trailer)?;
            Ok(receipt)
        })();
        match result {
            Ok(receipt) => {
                self.mlo_teardown = Some(receipt);
                self.lane = Lane::MloTornDown;
                Ok(())
            }
            Err(error) => {
                self.lane = Lane::Faulted;
                Err(error)
            }
        }
    }

    fn accept_mlo_setup(
        &mut self,
        endpoint: Endpoint,
        payload: &[u8],
        trailer: Trailer<'_>,
    ) -> Result<(), Error> {
        let result = self.validate_mlo_setup(endpoint, payload, trailer);
        match result {
            Ok(receipt) => {
                self.mlo_setup = Some(receipt);
                self.lane = Lane::Running;
                Ok(())
            }
            Err(error) => {
                self.lane = Lane::Faulted;
                Err(error)
            }
        }
    }

    fn validate_mlo_setup(
        &mut self,
        endpoint: Endpoint,
        payload: &[u8],
        trailer: Trailer<'_>,
    ) -> Result<crate::wmi_mlo_setup::Receipt, Error> {
        let Lane::Awaiting(Command {
            operation: Operation::MloSetup(setup),
            ticket,
        }) = self.lane
        else {
            return Err(Error::ControlState);
        };
        let ready = self.radio_ready.ok_or(Error::RadioNotReady)?;
        if endpoint != ready.plan().endpoint() || setup.radio() != ready.radio() {
            return Err(Error::InvalidService);
        }
        let receipt = crate::wmi_mlo_setup::Receipt::accept(setup, ticket, payload)
            .map_err(Error::MloSetup)?;
        self.apply_credits(trailer)?;
        Ok(receipt)
    }

    fn accept_wmi_ready(
        &mut self,
        endpoint: Endpoint,
        payload: &[u8],
        trailer: Trailer<'_>,
    ) -> Result<(), Error> {
        let result = self.validate_wmi_ready(endpoint, payload, trailer);
        match result {
            Ok(ready) => {
                self.radio_ready = Some(ready);
                self.scan = Some(scan::Lane::new(ready.radio()));
                self.key_lane = Some(wmi_key::Lane::new(ready.radio()));
                self.link_query.bind_radio(ready.radio());
                self.lane = Lane::Running;
                Ok(())
            }
            Err(error) => {
                self.lane = Lane::Faulted;
                Err(error)
            }
        }
    }

    fn validate_wmi_ready(
        &mut self,
        endpoint: Endpoint,
        payload: &[u8],
        trailer: Trailer<'_>,
    ) -> Result<RadioReady, Error> {
        let Lane::Awaiting(Command {
            operation: Operation::WmiInit(plan),
            ..
        }) = self.lane
        else {
            return Err(Error::ControlState);
        };
        if endpoint != plan.endpoint {
            return Err(Error::InvalidService);
        }
        let message =
            wmi::Message::parse(payload).map_err(|error| Error::WmiReady(error.into()))?;
        let ready = wmi_startup::UnifiedReady::parse(message)
            .and_then(wmi_startup::UnifiedReady::accepted)
            .map_err(Error::WmiReady)?;
        self.apply_credits(trailer)?;
        Ok(RadioReady {
            plan,
            mac: ready.mac,
            total_peers: ready.total_peers,
            dscp_tables: ready.dscp_tables,
        })
    }

    fn accept_htt_version(
        &mut self,
        endpoint: Option<Endpoint>,
        payload: &[u8],
        trailer: Option<Trailer<'_>>,
    ) -> Result<(), Error> {
        let result = self.validate_htt_version(endpoint, payload, trailer);
        match result {
            Ok(version) => {
                self.htt_version = Some(version);
                self.lane = Lane::Running;
                Ok(())
            }
            Err(error) => {
                self.lane = Lane::Faulted;
                Err(error)
            }
        }
    }

    fn validate_htt_version(
        &mut self,
        endpoint: Option<Endpoint>,
        payload: &[u8],
        trailer: Option<Trailer<'_>>,
    ) -> Result<HttVersion, Error> {
        let Lane::Awaiting(Command {
            operation:
                Operation::HttVersion {
                    endpoint: expected,
                    metadata,
                },
            ..
        }) = self.lane
        else {
            return Err(Error::ControlState);
        };
        // Both the HTC HTT service and the profile's direct CE5 callback
        // feed the original target-to-host HTT message handler.
        if endpoint.is_some_and(|endpoint| endpoint != expected) {
            return Err(Error::InvalidService);
        }
        let htt::Event::Version(version) = htt::Event::parse(payload).map_err(Error::HttVersion)?
        else {
            return Err(Error::ControlState);
        };
        if !version.supported() {
            return Err(Error::UnsupportedHttVersion(version));
        }
        if let Some(trailer) = trailer {
            self.apply_credits(trailer)?;
        }
        Ok(HttVersion {
            boot: self.boot,
            version,
            metadata,
        })
    }

    /// Apply a fully validated firmware trailer transactionally. Reports
    /// can address any HTC endpoint, as in the original implementation.
    /// Only bound credit-controlled services consume credits. Binding a new
    /// endpoint installs its negotiated starting allocation.
    ///
    /// # Errors
    /// Rejects arithmetic overflow without mutating any endpoint. Reserve
    /// enough numeric headroom that later prepublication cancellation cannot
    /// overflow even if reports arrive while a frame is being prepared.
    pub fn apply_credits(&mut self, trailer: Trailer<'_>) -> Result<(), Error> {
        let mut available = self.endpoints.map(|state| state.available);
        for report in trailer.credits() {
            let index = usize::from(report.endpoint.get());
            let next = available[index]
                .checked_add(u32::from(report.count))
                .ok_or(Error::CreditOverflow)?;
            if next.checked_add(self.endpoints[index].reserved).is_none() {
                return Err(Error::CreditOverflow);
            }
            available[index] = next;
        }
        for (state, count) in self.endpoints.iter_mut().zip(available) {
            state.available = count;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_overflow_is_transactional() -> Result<(), Error> {
        let id = NonZeroU64::new(1).ok_or(Error::InvalidReady)?;
        let mut slot = TransportSlot::EMPTY;
        let transport = slot.configure(
            BootIdentity {
                device: id,
                generation: id,
            },
            Ready {
                credits: 128,
                credit_size: 512,
                max_endpoints: 9,
                extended: None,
            },
            1,
            crate::ce_profile::configuration(crate::ce_hw::Chip::Ipq5332),
        )?;
        let endpoint = Endpoint::new(1).ok_or(Error::UnboundEndpoint)?;
        // Set the numeric test's already-negotiated state directly.
        transport.lane = Lane::Running;
        transport.state_mut(endpoint).binding = Some(Binding {
            service: Service::WMI,
            max_message: 4096,
            tx_pipe: 3,
            rx_pipe: 2,
        });
        transport.state_mut(endpoint).available = u32::MAX;
        let token = transport.prepare(endpoint, &[0; 504])?;
        let report = [1, 8, 0, 0, 0, 1, 0, 0, 1, 1, 0, 0];
        assert_eq!(
            transport.apply_credits(Trailer::parse(&report)?),
            Err(Error::CreditOverflow)
        );
        assert_eq!(transport.available(Endpoint::CONTROL), 0);
        assert_eq!(transport.available(endpoint), u32::MAX - 1);
        assert_eq!(transport.reserved(endpoint), 1);
        transport
            .cancel(token, None)
            .map_err(|error| error.reason)?;
        assert_eq!(transport.available(endpoint), u32::MAX);
        Ok(())
    }
}
