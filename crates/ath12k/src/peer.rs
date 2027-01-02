// SPDX-License-Identifier: GPL-2.0-only
//! Host-owned station and link incarnations, indexed by firmware peer ID.
//!
//! Firmware map events acknowledge a previously registered create operation.
//! They cannot create a station, publish its data path, or replace a live ID.
//! Control events are serialized with RX admission. Before retiring a slot,
//! the adapter must drain ordered firmware events, DMA and deferred readers.
//! The wire unmap event has no generation: ordering and quiescence are required
//! before reuse, not inferred from a numeric ID.

use core::num::{NonZeroU16, NonZeroU64};

use crate::{
    htt::{MloPeerMap, PeerMap},
    platform_lifecycle::{DevicesDrained, Inventory, MAX_DEVICES, Quiesced, Restart},
    primary_migration::Binding as MigrationBinding,
    rx_route::Origin,
    rx_wire::{LinkMetadata, PeerMetadata},
    transport::{BootIdentity, VifTarget},
    wmi_assoc, wmi_peer,
};

/// Firmware flag distinguishing multi-link peer identifiers from link-local identifiers.
pub const MLD_BIT: u16 = 1 << 13;
/// Number of group-wide multi-link peer identifiers supported by the lookup table.
pub const MLD_COUNT: usize = 256;
pub(crate) const HARDWARE_LINKS: usize = 16;

/// Failure to validate peer identity, resources, state, or firmware ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Backing storage or physical device inventory has an incompatible layout.
    InvalidLayout,
    /// Address is not valid for the requested peer identity.
    InvalidAddress,
    /// Physical device index is absent or out of range.
    InvalidDevice,
    /// Link index does not identify a valid link.
    InvalidLink,
    /// Peer identifier is outside its allocated namespace.
    InvalidPeer,
    /// The requested identity or mapping already exists.
    Duplicate,
    /// No matching resource slot is available within the configured budget.
    Full,
    /// Monotonic identity or operation sequence space is exhausted.
    Exhausted,
    /// No live station matches the supplied identity.
    UnknownStation,
    /// No live link matches the supplied identity.
    UnknownLink,
    /// The operation is incompatible with the current lifecycle phase.
    WrongPhase,
    /// The physical device or boot generation does not match.
    WrongBoot,
    /// A firmware mapping contradicts the registered peer ownership.
    ConflictingMap,
    /// Required firmware peer mapping is not installed.
    MissingMap,
    /// An operation or dependent owner is still outstanding.
    Busy,
    /// Firmware descriptor metadata disagrees with the resolved link.
    MetadataMismatch,
    /// The completion does not match the outstanding operation.
    WrongOperation,
    /// Firmware peer command or event encoding failed.
    Wire(wmi_peer::Error),
    /// Firmware association command validation or encoding failed.
    Association(wmi_assoc::Error),
}

impl From<wmi_peer::Error> for Error {
    fn from(error: wmi_peer::Error) -> Self {
        Self::Wire(error)
    }
}

impl From<wmi_assoc::Error> for Error {
    fn from(error: wmi_assoc::Error) -> Self {
        Self::Association(error)
    }
}

/// Persist this source across registry reconstruction and firmware recovery.
/// Never recreate an incarnation while any dependent key or packet survives.
#[derive(Debug, Default)]
pub struct Generations(u64);

impl Generations {
    fn next(&mut self) -> Result<NonZeroU64, Error> {
        let next = self
            .0
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.0 = next.get();
        Ok(next)
    }
}

/// Stable station identity with a non-repeating generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StationId {
    slot: NonZeroU16,
    generation: NonZeroU64,
}

impl StationId {
    /// Incarnation of the station slot.
    #[must_use = "retain the station incarnation in shared MAC state"]
    pub const fn generation(self) -> NonZeroU64 {
        self.generation
    }
}

/// Stable link identity with a non-repeating generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkId {
    slot: NonZeroU16,
    generation: NonZeroU64,
}

impl LinkId {
    /// Incarnation of the link slot.
    #[must_use = "retain the link incarnation in per-link state"]
    pub const fn generation(self) -> NonZeroU64 {
        self.generation
    }
}

/// Station topology and ownership of the multi-link peer identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Independent single-link station.
    Single,
    /// Multi-link station with an explicit host-assigned identifier.
    HostMld(u16),
    /// Multi-link station whose identifier is assigned by firmware.
    FirmwareMld,
}

/// The original station and sole link allocated as one transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Single {
    station: StationId,
    link: LinkId,
}

impl Single {
    /// Original station identity.
    #[must_use = "retain through complete peer retirement"]
    pub const fn station(self) -> StationId {
        self.station
    }

    /// Original link identity.
    #[must_use = "qualify all packet and firmware owners by this identity"]
    pub const fn link(self) -> LinkId {
        self.link
    }
}

/// Committed lifecycle state of a firmware link peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Link identity is reserved but creation is not published.
    Reserved,
    /// Creation is published and awaits its firmware mapping.
    Creating,
    /// Firmware mapping exists, but data-path admission is not enabled.
    Mapped,
    /// Link is admitted for data-path resolution.
    Live,
    /// Deletion is prepared but not yet published.
    DeletePending,
    /// Deletion is published and awaits the required terminal events.
    Deleting,
    /// Firmware mapping has been removed.
    Unmapped,
    /// The operation failed and requires recovery or explicit retirement.
    Faulted,
}

/// Default receive routing published for this peer incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveRoute {
    /// No default receive route has been published by this owner.
    Unconfigured,
    /// Host REO hashing with SW1 as the fallback destination.
    HostHash,
}

/// Coherent peer state under the group registry lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Original committed admission phase.
    pub phase: Phase,
    /// Published routing, independent of queue and association readiness.
    pub default_routing: ReceiveRoute,
    /// Firmware association has completed.
    pub associated: bool,
    /// A prepared or published operation or station migration retains the lane.
    pub busy: bool,
    /// Exact published operation, if any.
    pub awaiting: Option<Ticket>,
    /// Both terminal deletion events, or never-published creation.
    pub retirable: bool,
}

/// Identity and routing information required to register a link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkSpec {
    /// Physical device index in the group inventory.
    pub device: u8,
    /// Physical radio identifier in firmware events.
    pub pdev: u8,
    /// Hardware link identifier used for descriptor routing.
    pub hardware_link: u8,
    /// Logical link index within the station.
    pub logical_link: u8,
    /// IEEE multi-link element link ID, independent of firmware logical index.
    pub ieee_link: u8,
    /// Virtual interface incarnation owning the link.
    pub vif: VifTarget,
    /// Link peer MAC address.
    pub address: [u8; 6],
}

#[derive(Clone, Copy, Debug)]
struct Station {
    id: StationId,
    address: [u8; 6],
    mode: Mode,
    mld: Option<u16>,
    links: [Option<NonZeroU16>; HARDWARE_LINKS],
    deleting: bool,
    primary: Option<LinkId>,
    migration: Option<Migration>,
}

/// The station owns a single migration admission gate. Only its original
/// generation can inspect the original fenced routes or release the gate.
#[derive(Clone, Copy, Debug)]
struct Migration {
    generation: NonZeroU64,
    destination: LinkId,
    ingress: MigrationBinding,
    ingress_armed: bool,
    events_held: u8,
    pending_events: [u32; MAX_DEVICES],
    ingress_fault: bool,
}

/// Exact participating hardware links and physical boot identities.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MigrationMembers {
    pub(crate) links: u16,
    pub(crate) boots: [Option<BootIdentity>; MAX_DEVICES],
}

/// Exclusive, prevalidated publication of the committed primary and gate.
pub(crate) struct MigrationFinish<'a> {
    station: &'a mut Station,
    primary: LinkId,
}

impl MigrationFinish<'_> {
    pub(crate) const fn commit(self) {
        self.station.primary = Some(self.primary);
        self.station.migration = None;
    }
}

#[derive(Clone, Copy, Debug)]
struct Link {
    id: LinkId,
    station: StationId,
    spec: LinkSpec,
    map: Option<PeerMap>,
    phase: Phase,
    deletion: DeletionCounts,
    default_routing: ReceiveRoute,
    associated: bool,
    sawf_latency: u8,
    sawf_queues: u8,
    sawf_dynamic: crate::sawf::DynamicQueues,
    serial: u64,
    pending: Option<Pending>,
}

impl Link {
    const fn target(self) -> wmi_peer::Target {
        wmi_peer::Target {
            vif: self.spec.vif,
            address: self.spec.address,
        }
    }

    fn prepare(
        &mut self,
        operation: Operation,
        bytes: usize,
        dependencies: AssociationDependencies,
    ) -> Result<Prepared, Error> {
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = serial.get();
        self.pending = Some(Pending {
            operation,
            published: false,
            dependencies,
            confirmed: false,
        });
        Ok(Prepared {
            ticket: Ticket {
                link: self.id,
                operation,
                serial,
            },
            bytes,
        })
    }

    const fn publish(&mut self, next: Phase) {
        self.phase = next;
        if let Some(pending) = &mut self.pending {
            if matches!(pending.operation, Operation::DefaultRouting) {
                // PEER_SET_PARAM has no reply. Subsequent peer commands
                // use the same ordered WMI endpoint.
                self.default_routing = ReceiveRoute::HostHash;
                self.pending = None;
            } else {
                pending.published = true;
            }
        }
    }

    fn pending(self, ticket: Ticket) -> Result<Pending, Error> {
        if self.id != ticket.link || self.serial != ticket.serial.get() {
            return Err(Error::WrongOperation);
        }
        self.pending
            .filter(|pending| pending.operation == ticket.operation)
            .ok_or(Error::WrongOperation)
    }
}

// A prepared terminal dependency retirement borrows the exact link mask
// until the owning SAWF transaction and transport reservation retire.
pub(crate) struct LatencyRelease<'a> {
    mask: &'a mut u8,
    bit: u8,
}
impl LatencyRelease<'_> {
    pub(crate) const fn commit(self) {
        *self.mask &= !self.bit;
    }
}

/// Create/delete occur once per incarnation; association may update repeatedly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Firmware peer creation.
    Create,
    /// Select the host receive route before REO queue installation.
    DefaultRouting,
    /// Firmware association parameters.
    Associate,
    /// Firmware peer deletion.
    Delete,
}

#[derive(Clone, Copy, Debug, Default)]
struct AssociationDependencies {
    wait_mld: bool,
    partners: u16,
}

#[derive(Clone, Copy, Debug)]
struct Pending {
    operation: Operation,
    published: bool,
    dependencies: AssociationDependencies,
    confirmed: bool,
}

/// Peer lifetime command for the group registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command<'a> {
    /// Create an already reserved link incarnation.
    Create {
        /// Exact link identity reserved for creation.
        link: LinkId,
        /// Firmware peer classification.
        kind: wmi_peer::Kind,
    },
    /// Enable host receive hashing on a mapped single-MAC peer.
    DefaultRouting(LinkId),
    /// Configure an existing link and wait for address-qualified confirmation.
    Associate {
        /// Link whose firmware association is being configured.
        link: LinkId,
        /// Borrowed association parameters to encode for this link.
        parameters: &'a wmi_assoc::Association<'a>,
    },
    /// Delete a link whose packet admission is fenced.
    Delete(LinkId),
}

impl Command<'_> {
    /// The exact link incarnation affected by this operation.
    #[must_use = "route the command through its owning VIF"]
    pub const fn link(self) -> LinkId {
        match self {
            Self::Create { link, .. }
            | Self::Associate { link, .. }
            | Self::DefaultRouting(link)
            | Self::Delete(link) => link,
        }
    }
}

/// Exact transition identity; timers and publication cannot name a replacement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    link: LinkId,
    operation: Operation,
    serial: NonZeroU64,
}

impl Ticket {
    /// Exact operation owning this reservation.
    #[must_use = "do not publish a superseded opening operation during close"]
    pub const fn operation(self) -> Operation {
        self.operation
    }

    /// Original link incarnation.
    #[must_use = "correlate completion and timeout with this incarnation"]
    pub const fn link(self) -> LinkId {
        self.link
    }
}

/// Encoded command and its owner. Map outside registry serialization; cancel
/// the exact reservation if mapping fails, or preflight before publication.
#[must_use = "publish or cancel the exact peer reservation"]
#[derive(Debug)]
pub struct Prepared {
    ticket: Ticket,
    bytes: usize,
}

impl Prepared {
    /// Ticket for the original transition.
    #[must_use = "retain for publication or timeout"]
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }
    /// Exact serialized WMI payload length (HTC header excluded).
    #[must_use = "map only the written bytes for publication"]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Infallible transition after publication preflight under the registry's
/// exclusive borrow. Dropping this witness leaves the reservation unchanged.
#[must_use = "commit only after descriptor staging succeeds, before the doorbell"]
#[derive(Debug)]
pub struct Publication<'a> {
    link: &'a mut Link,
    next: Phase,
}

impl Publication<'_> {
    /// Install firmware ownership before the descriptor doorbell. The caller
    /// must keep registry serialization through descriptor publication.
    pub const fn commit(self) {
        self.link.publish(self.next);
    }
}

/// Peer lifecycle notifications decoded from the validated producer's WMI or HTT pipe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireEvent {
    /// A link acquired a firmware-local peer ID.
    Map(PeerMap),
    /// A link lost its firmware-local peer ID.
    Unmap(u16),
    /// The firmware assigned or confirmed an MLD ID.
    MldMap(MloPeerMap),
    /// Address-qualified WMI response.
    Wmi(wmi_peer::Event),
}

/// Registry-resolved event, carrying exact host completion identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receipt {
    /// Link-map accepted for this incarnation.
    Mapped(LinkId),
    /// HTT unmap and whether recovery is required.
    Unmapped(Unmap),
    /// MLD-map accepted for this station, possibly completing association.
    MldMapped(MldReceipt),
    /// WMI deletion response accepted for this incarnation.
    Deleted(LinkId),
    /// WMI acknowledgement received; firmware MLD allocation is outstanding.
    AssociationPending(Ticket),
    /// All required association completion evidence has arrived.
    Associated(Ticket),
}

/// MLD map result; the second event may complete an association transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MldReceipt {
    /// MLD station incarnation.
    pub station: StationId,
    /// Association ticket, if WMI acknowledgement arrived first.
    pub association: Option<Ticket>,
}

/// HTT unmap result. Unexpected loss of a live peer is a recovery fault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unmap {
    /// Link incarnation whose mapping disappeared.
    pub link: LinkId,
    /// No normal deletion was published; require full boot recovery.
    pub recovery_required: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct DeletionCounts {
    deleted: u32,
    unmapped: u32,
}

impl DeletionCounts {
    fn record(&mut self, link: LinkId, receipt: Receipt) -> Result<(), Error> {
        let count = match receipt {
            Receipt::Deleted(id) if id == link => &mut self.deleted,
            Receipt::Unmapped(unmap) if unmap.link == link && !unmap.recovery_required => {
                &mut self.unmapped
            }
            _ => return Err(Error::WrongOperation),
        };
        *count = count.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(())
    }
}

/// Deletion notices delivered to one physical peer owner. Ingress can
/// advance the registry ahead of deferred dispatch, including duplicates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeletionReceipts {
    link: LinkId,
    counts: DeletionCounts,
}

impl DeletionReceipts {
    /// Begin tracking at reservation, before publishing the peer.
    #[must_use = "retain through delivery of the original peer's deletion notices"]
    pub fn new(link: LinkId) -> Self {
        Self {
            link,
            counts: DeletionCounts::default(),
        }
    }

    /// Record one delivered WMI delete or normal HTT unmap.
    ///
    /// # Errors
    /// Rejects other events, stale incarnations and counter overflow.
    pub fn record(&mut self, receipt: Receipt) -> Result<(), Error> {
        self.counts.record(self.link, receipt)
    }
}

/// Storage for one station identity and its lifecycle state.
#[derive(Clone, Copy, Debug, Default)]
pub struct StationSlot(Option<Station>);

/// Storage for one link identity and its firmware ownership.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinkSlot(Option<Link>);

/// The resolved identity is independent of the firmware number's lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resolved {
    /// Resolved station identity.
    pub station: StationId,
    /// Resolved link identity.
    pub link: LinkId,
    /// Registered routing and interface information.
    pub spec: LinkSpec,
    /// Physical device boot owning the resolved link.
    pub boot: BootIdentity,
    /// Firmware mapping used to resolve the peer identifier.
    pub peer: PeerMap,
    /// Group-wide multi-link identifier, if assigned.
    pub mld: Option<u16>,
}

/// Caller-provided fixed storage; direct lookup in both peer namespaces.
#[derive(Debug)]
pub struct Registry<'a> {
    generations: &'a mut Generations,
    boots: [Option<BootIdentity>; MAX_DEVICES],
    stride: usize,
    offsets: [usize; MAX_DEVICES],
    limits: [usize; MAX_DEVICES],
    stations: &'a mut [StationSlot],
    links: &'a mut [LinkSlot],
    by_link: &'a mut [Option<NonZeroU16>],
    by_mld: &'a mut [Option<NonZeroU16>],
}

/// Movable backing allocation, prepared outside protocol serialization.
#[derive(Debug)]
pub struct Storage<S, L, I> {
    stations: S,
    links: L,
    indices: I,
}

impl<S, L, I> Storage<S, L, I> {
    /// Package station, link and combined lookup buffers for installation.
    #[must_use = "install the allocation only into the authoritative group"]
    pub const fn new(stations: S, links: L, indices: I) -> Self {
        Self {
            stations,
            links,
            indices,
        }
    }
}

impl<S, L, I> Storage<S, L, I>
where
    S: AsMut<[StationSlot]> + AsRef<[StationSlot]>,
    L: AsMut<[LinkSlot]> + AsRef<[LinkSlot]>,
    I: AsMut<[Option<NonZeroU16>]> + AsRef<[Option<NonZeroU16>]>,
{
    fn fits(&self, capacity: Capacity) -> bool {
        (capacity.peers..=usize::from(u16::MAX)).contains(&self.stations.as_ref().len())
            && (capacity.peers..=usize::from(u16::MAX)).contains(&self.links.as_ref().len())
            && self.indices.as_ref().len() == capacity.lookup_entries()
    }

    fn empty(&self) -> bool {
        self.stations.as_ref().iter().all(|slot| slot.0.is_none())
            && self.links.as_ref().iter().all(|slot| slot.0.is_none())
            && self.indices.as_ref().iter().all(Option::is_none)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GroupPhase {
    Waiting,
    Active,
    Retired,
}

/// Persistent, allocation-independent group peer authority.
///
/// Controllers can register against the physical inventory before WMI INIT.
/// Peer storage is installed only after every member acknowledges its own
/// resource plan. All ingress and packet workers borrow the same registry;
/// the group retains incarnation numbering through fenced recovery, even
/// when the backing allocation is replaced.
#[derive(Debug)]
pub struct Group<S, L, I> {
    generations: Generations,
    inventory: Inventory,
    limits: [usize; MAX_DEVICES],
    offsets: [usize; MAX_DEVICES],
    storage: Option<Storage<S, L, I>>,
    phase: GroupPhase,
}

/// Validated per-device peer capacity and boot identity. The count is the
/// WMI INIT resource budget, not the size of the firmware peer-ID namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Member {
    boot: BootIdentity,
    peers: usize,
}

impl Member {
    /// Derive the peer budget from acknowledged WMI INIT. The firmware's
    /// total peer report may reduce, but cannot enlarge, the host allocation.
    /// # Errors
    /// Zero or inconsistent negotiated capacity.
    pub fn from_ready(ready: &crate::transport::RadioReady) -> Result<Self, Error> {
        let count = ready.plan().resources().peers().min(ready.total_peers());
        let peers = usize::try_from(count).map_err(|_| Error::InvalidLayout)?;
        if peers == 0 || peers > usize::from(crate::reo_lookup::PEERS) {
            return Err(Error::InvalidLayout);
        }
        Ok(Self {
            boot: ready.radio().boot,
            peers,
        })
    }

    /// Physical producer identity for the acknowledged resource plan.
    #[must_use = "match the same device boot in the group inventory"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }
}

/// Required backing storage for a group of initialized radios.
///
/// Link peer IDs are sparse, so lookup storage is sized to the actual programmed QREF
/// namespace, independently of the smaller number of allocatable peers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capacity {
    /// Maximum simultaneous station or firmware link-peer slots.
    pub peers: usize,
    /// Number of direct device-local peer-ID lookup entries.
    pub indices: usize,
}

impl Capacity {
    /// # Errors
    /// Empty or aliased group, or unrepresentable capacity.
    pub fn for_members(members: &[Option<Member>; MAX_DEVICES]) -> Result<Self, Error> {
        let boots = members.map(|member| member.map(Member::boot));
        let inventory = Inventory::new(&boots).map_err(|_| Error::InvalidLayout)?;
        let peers = members
            .iter()
            .flatten()
            .map(|member| member.peers)
            .sum::<usize>();
        if peers == 0 || peers > usize::from(u16::MAX) {
            return Err(Error::InvalidLayout);
        }
        let count = inventory.boots().iter().flatten().count();
        Ok(Self {
            peers,
            indices: count * usize::from(crate::reo_lookup::PEERS),
        })
    }
    /// Total lookup entries, including the group-wide MLD namespace.
    #[must_use = "allocate both device-local and MLD lookup slots"]
    pub const fn lookup_entries(self) -> usize {
        self.indices + MLD_COUNT
    }
}

impl<S, L, I> Group<S, L, I> {
    /// Bind the group before allocating any peer storage or starting WMI.
    #[must_use = "retain this authority through the physical group's lifetime"]
    pub const fn new(inventory: &Inventory) -> Self {
        Self {
            generations: Generations(0),
            inventory: *inventory,
            limits: [0; MAX_DEVICES],
            offsets: [0; MAX_DEVICES],
            storage: None,
            phase: GroupPhase::Waiting,
        }
    }

    /// Exact physical inventory retained through installation and restart.
    #[must_use = "verify the original group before binding its controllers"]
    pub const fn inventory(&self) -> &Inventory {
        &self.inventory
    }

    /// Current controller registration identity, including before WMI INIT.
    #[must_use = "reject controllers from a different or retired boot"]
    pub fn contains(&self, boot: BootIdentity) -> bool {
        self.phase != GroupPhase::Retired && self.inventory.contains(boot)
    }

    /// Begin a fresh boot only after all previous producers and owners retired.
    /// # Errors
    /// Active group or recovery proof for another physical inventory.
    pub fn begin_restart(&mut self, restart: &Restart) -> Result<(), Error> {
        if self.phase != GroupPhase::Retired {
            return Err(Error::WrongPhase);
        }
        if &self.inventory != restart.old() {
            return Err(Error::WrongBoot);
        }
        self.inventory = *restart.next();
        self.phase = GroupPhase::Waiting;
        Ok(())
    }
}

impl<S, L, I> Group<S, L, I>
where
    S: AsMut<[StationSlot]> + AsRef<[StationSlot]>,
    L: AsMut<[LinkSlot]> + AsRef<[LinkSlot]>,
    I: AsMut<[Option<NonZeroU16>]> + AsRef<[Option<NonZeroU16>]>,
{
    fn capacity(&self, members: &[Option<Member>; MAX_DEVICES]) -> Result<Capacity, Error> {
        if self.phase != GroupPhase::Waiting {
            return Err(Error::WrongPhase);
        }
        if self
            .inventory
            .boots()
            .iter()
            .zip(members)
            .any(|(boot, member)| *boot != member.map(Member::boot))
        {
            return Err(Error::WrongBoot);
        }
        Capacity::for_members(members)
    }

    /// Determine whether process-context allocation is required.
    /// # Errors
    /// Incomplete, stale or already installed acknowledged inventory.
    pub fn allocation_required(
        &self,
        members: &[Option<Member>; MAX_DEVICES],
    ) -> Result<Option<Capacity>, Error> {
        let capacity = self.capacity(members)?;
        Ok(self
            .storage
            .as_ref()
            .is_none_or(|storage| !storage.fits(capacity))
            .then_some(capacity))
    }

    /// Install the complete group's acknowledged WMI resource plan.
    ///
    /// If new storage is supplied, successful installation replaces it with
    /// the old empty buffers (or none). The caller can free those outside the
    /// lock. Without new storage, reuse the previous allocation if it fits.
    /// Failure leaves the group and the caller's allocation unchanged.
    /// # Errors
    /// Incorrect epoch, missing member, invalid or occupied backing storage.
    pub fn install(
        &mut self,
        members: &[Option<Member>; MAX_DEVICES],
        replacement: &mut Option<Storage<S, L, I>>,
    ) -> Result<(), Error> {
        let capacity = self.capacity(members)?;
        let candidate = replacement
            .as_ref()
            .or(self.storage.as_ref())
            .ok_or(Error::InvalidLayout)?;
        if !candidate.fits(capacity) || !candidate.empty() {
            return Err(Error::InvalidLayout);
        }
        if replacement.is_some() {
            core::mem::swap(&mut self.storage, replacement);
        }
        self.limits = members.map(|member| member.map_or(0, |member| member.peers));
        let mut next = 0;
        for (offset, boot) in self.offsets.iter_mut().zip(self.inventory.boots()) {
            if boot.is_some() {
                *offset = next;
                next += usize::from(crate::reo_lookup::PEERS);
            }
        }
        self.phase = GroupPhase::Active;
        Ok(())
    }

    /// Borrow the live authority without allocation or rescanning its storage.
    /// The caller holds the group lock through publication or packet admission.
    #[must_use = "use the same registry for every member of this group"]
    pub fn registry(&mut self) -> Option<Registry<'_>> {
        if self.phase != GroupPhase::Active {
            return None;
        }
        let storage = self.storage.as_mut()?;
        let split = storage.indices.as_ref().len() - MLD_COUNT;
        let (by_link, by_mld) = storage.indices.as_mut().split_at_mut(split);
        Some(Registry {
            generations: &mut self.generations,
            boots: *self.inventory.boots(),
            stride: usize::from(crate::reo_lookup::PEERS),
            offsets: self.offsets,
            limits: self.limits,
            stations: storage.stations.as_mut(),
            links: storage.links.as_mut(),
            by_link,
            by_mld,
        })
    }

    /// Retire the epoch after all protocol, packet and key owners drain.
    ///
    /// This also handles a startup failure before storage installation. The
    /// physical fence must cover even idle group members. Keep allocations and
    /// incarnation numbering for the next epoch.
    /// # Errors
    /// Wrong group proof or outstanding station/link ownership.
    pub fn retire(&mut self, proof: &DevicesDrained<'_>) -> Result<(), Error> {
        if self.phase == GroupPhase::Retired {
            return Err(Error::WrongPhase);
        }
        if &self.inventory != proof.quiesced().inventory() {
            return Err(Error::WrongBoot);
        }
        if self
            .storage
            .as_ref()
            .is_some_and(|storage| !storage.empty())
        {
            return Err(Error::Busy);
        }
        self.phase = GroupPhase::Retired;
        Ok(())
    }
}

fn valid_address(address: [u8; 6]) -> bool {
    address[0] & 1 == 0 && address != [0; 6]
}

const fn index(slot: NonZeroU16) -> usize {
    (slot.get() - 1) as usize
}

fn slot_number(index: usize) -> Result<NonZeroU16, Error> {
    u16::try_from(index + 1)
        .ok()
        .and_then(NonZeroU16::new)
        .ok_or(Error::Full)
}

impl<'a> Registry<'a> {
    /// Build an empty group registry with one link-ID range per device.
    ///
    /// The stride is chosen from the negotiated firmware capability, not
    /// assumed from a particular chipset's device-index packing.
    ///
    /// # Errors
    /// Rejects inconsistent, nonempty or oversized storage.
    pub fn new(
        generations: &'a mut Generations,
        boots: [Option<BootIdentity>; MAX_DEVICES],
        stride: usize,
        stations: &'a mut [StationSlot],
        links: &'a mut [LinkSlot],
        by_link: &'a mut [Option<NonZeroU16>],
        by_mld: &'a mut [Option<NonZeroU16>],
    ) -> Result<Self, Error> {
        let inventory = Inventory::new(&boots).map_err(|_| Error::InvalidLayout)?;
        if stride == 0
            || stride > usize::from(MLD_BIT)
            || by_link.len() != stride * inventory.boots().iter().flatten().count()
            || by_mld.len() != MLD_COUNT
            || stations.len() > usize::from(u16::MAX)
            || links.len() > usize::from(u16::MAX)
            || stations.iter().any(|slot| slot.0.is_some())
            || links.iter().any(|slot| slot.0.is_some())
            || by_link.iter().chain(by_mld.iter()).any(Option::is_some)
        {
            return Err(Error::InvalidLayout);
        }
        let mut offsets = [0; MAX_DEVICES];
        let mut next = 0;
        for (offset, boot) in offsets.iter_mut().zip(boots) {
            if boot.is_some() {
                *offset = next;
                next += stride;
            }
        }
        Ok(Self {
            generations,
            boots,
            stride,
            offsets,
            limits: boots.map(|boot| if boot.is_some() { stride } else { 0 }),
            stations,
            links,
            by_link,
            by_mld,
        })
    }

    fn station(&self, id: StationId) -> Result<&Station, Error> {
        self.stations
            .get(index(id.slot))
            .and_then(|slot| slot.0.as_ref())
            .filter(|station| station.id == id)
            .ok_or(Error::UnknownStation)
    }

    fn station_mut(&mut self, id: StationId) -> Result<&mut Station, Error> {
        self.stations
            .get_mut(index(id.slot))
            .and_then(|slot| slot.0.as_mut())
            .filter(|station| station.id == id)
            .ok_or(Error::UnknownStation)
    }

    fn link(&self, id: LinkId) -> Result<&Link, Error> {
        self.links
            .get(index(id.slot))
            .and_then(|slot| slot.0.as_ref())
            .filter(|link| link.id == id)
            .ok_or(Error::UnknownLink)
    }

    fn link_mut(&mut self, id: LinkId) -> Result<&mut Link, Error> {
        self.links
            .get_mut(index(id.slot))
            .and_then(|slot| slot.0.as_mut())
            .filter(|link| link.id == id)
            .ok_or(Error::UnknownLink)
    }

    pub(crate) fn matches_inventory(&self, inventory: &Inventory) -> bool {
        self.boots == *inventory.boots()
    }

    /// Identify the original producer in this exact group inventory.
    /// # Errors
    /// The boot is not part of this group.
    pub fn device_for_boot(&self, boot: BootIdentity) -> Result<u8, Error> {
        let index = self
            .boots
            .iter()
            .position(|entry| *entry == Some(boot))
            .ok_or(Error::WrongBoot)?;
        u8::try_from(index).map_err(|_| Error::InvalidDevice)
    }

    fn boot(&self, device: u8) -> Result<BootIdentity, Error> {
        self.boots
            .get(usize::from(device))
            .copied()
            .flatten()
            .ok_or(Error::InvalidDevice)
    }

    fn check_boot(&self, device: u8, boot: BootIdentity) -> Result<(), Error> {
        if self.boot(device)? == boot {
            Ok(())
        } else {
            Err(Error::WrongBoot)
        }
    }

    fn link_index(&self, device: u8, peer: u16) -> Result<usize, Error> {
        self.boot(device)?;
        if usize::from(peer) >= self.stride {
            return Err(Error::InvalidPeer);
        }
        Ok(self.offsets[usize::from(device)] + usize::from(peer))
    }

    /// Register the MAC station before sending any firmware create command.
    ///
    /// # Errors
    /// Rejects ambiguous MLD addresses, reserved MLD IDs and full storage.
    pub fn create_station(&mut self, address: [u8; 6], mode: Mode) -> Result<StationId, Error> {
        if !valid_address(address) {
            return Err(Error::InvalidAddress);
        }
        if !matches!(mode, Mode::Single)
            && self
                .stations
                .iter()
                .filter_map(|slot| slot.0)
                .any(|s| !matches!(s.mode, Mode::Single) && s.address == address)
        {
            return Err(Error::Duplicate);
        }
        let mld = if let Mode::HostMld(raw) = mode {
            let entry = self
                .by_mld
                .get(usize::from(raw))
                .ok_or(Error::InvalidPeer)?;
            if entry.is_some() {
                return Err(Error::Duplicate);
            }
            Some(raw)
        } else {
            None
        };
        if self.stations.iter().filter(|slot| slot.0.is_some()).count()
            >= self.limits.iter().sum::<usize>()
        {
            return Err(Error::Full);
        }
        let slot = slot_number(
            self.stations
                .iter()
                .position(|slot| slot.0.is_none())
                .ok_or(Error::Full)?,
        )?;
        let id = StationId {
            slot,
            generation: self.generations.next()?,
        };
        self.stations[index(slot)].0 = Some(Station {
            id,
            address,
            mode,
            mld,
            links: [None; HARDWARE_LINKS],
            deleting: false,
            primary: None,
            migration: None,
        });
        if let Some(raw) = mld {
            self.by_mld[usize::from(raw)] = Some(slot);
        }
        Ok(id)
    }

    /// Reserve an independent station and its single link atomically.
    /// A rejected link leaves no orphan station or occupied capacity.
    ///
    /// # Errors
    /// Invalid topology, exhausted identity or unavailable peer capacity.
    pub fn reserve_single(&mut self, spec: LinkSpec) -> Result<Single, Error> {
        let station = self.create_station(spec.address, Mode::Single)?;
        match self.create_link(station, spec) {
            Ok(link) => Ok(Single { station, link }),
            Err(error) => {
                self.stations[index(station.slot)].0 = None;
                Err(error)
            }
        }
    }

    /// Reserve the link incarnation before encoding the firmware create command.
    ///
    /// # Errors
    /// Rejects invalid topology, aliases, a deleting station or full storage.
    pub fn create_link(&mut self, station: StationId, spec: LinkSpec) -> Result<LinkId, Error> {
        self.check_boot(spec.device, spec.vif.radio.boot)?;
        if u8::try_from(spec.vif.vdev).is_err() {
            return Err(Error::InvalidLink);
        }
        if !valid_address(spec.address) {
            return Err(Error::InvalidAddress);
        }
        if usize::from(spec.hardware_link) >= HARDWARE_LINKS
            || usize::from(spec.logical_link) >= HARDWARE_LINKS
            || usize::from(spec.ieee_link) >= HARDWARE_LINKS
        {
            return Err(Error::InvalidLink);
        }
        let parent = self.station(station)?;
        if parent.deleting {
            return Err(Error::WrongPhase);
        }
        if parent.migration.is_some() || self.partner_referenced(parent, spec.hardware_link) {
            return Err(Error::Busy);
        }
        if parent.links[usize::from(spec.hardware_link)].is_some()
            || matches!(parent.mode, Mode::Single) && parent.links.iter().any(Option::is_some)
            || self.links.iter().filter_map(|slot| slot.0).any(|link| {
                (link.station == station
                    && (link.spec.logical_link == spec.logical_link
                        || link.spec.ieee_link == spec.ieee_link))
                    || (link.spec.device == spec.device
                        && (link.spec.vif.vdev == spec.vif.vdev || link.spec.pdev == spec.pdev)
                        && link.spec.address == spec.address)
            })
        {
            return Err(Error::Duplicate);
        }
        if self
            .links
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .filter(|link| link.spec.device == spec.device)
            .count()
            >= self.limits[usize::from(spec.device)]
        {
            return Err(Error::Full);
        }
        let slot = slot_number(
            self.links
                .iter()
                .position(|slot| slot.0.is_none())
                .ok_or(Error::Full)?,
        )?;
        let id = LinkId {
            slot,
            generation: self.generations.next()?,
        };
        self.links[index(slot)].0 = Some(Link {
            id,
            station,
            spec,
            map: None,
            phase: Phase::Reserved,
            deletion: DeletionCounts::default(),
            default_routing: ReceiveRoute::Unconfigured,
            associated: false,
            sawf_latency: 0,
            sawf_queues: 0,
            sawf_dynamic: crate::sawf::DynamicQueues::EMPTY,
            serial: 0,
            pending: None,
        });
        if let Some(parent) = self.stations[index(station.slot)].0.as_mut() {
            parent.links[usize::from(spec.hardware_link)] = Some(slot);
        }
        Ok(id)
    }

    /// Reserve and encode creation for a reserved link. The station mode
    /// supplies MLO enablement. Only one prepared command can own this lane.
    /// # Errors
    /// Stale incarnation, wrong phase, deleting station, busy lane or wire error.
    pub fn prepare_create(
        &mut self,
        id: LinkId,
        kind: wmi_peer::Kind,
        dst: &mut [u8],
    ) -> Result<Prepared, Error> {
        let link = self.link(id)?;
        let station = self.station(link.station)?;
        if station.migration.is_some() {
            return Err(Error::Busy);
        }
        if link.phase != Phase::Reserved || station.deleting {
            return Err(Error::WrongPhase);
        }
        if link.pending.is_some() {
            return Err(Error::Busy);
        }
        let command =
            wmi_peer::Command::create(link.target(), kind, !matches!(station.mode, Mode::Single))?;
        let bytes = command.bytes();
        dst.get_mut(..bytes.len())
            .ok_or(wmi_assoc::Error::Buffer)?
            .copy_from_slice(bytes);
        self.link_mut(id)?.prepare(
            Operation::Create,
            bytes.len(),
            AssociationDependencies::default(),
        )
    }

    fn check_default_routing(&self, id: LinkId) -> Result<&Link, Error> {
        let link = self.link(id)?;
        let station = self.station(link.station)?;
        if station.migration.is_some() {
            return Err(Error::Busy);
        }
        if station.deleting
            || !matches!(station.mode, Mode::Single)
            || link.spec.pdev != 0
            || link.phase != Phase::Mapped
            || link.map.is_none()
            || link.associated
            || link.default_routing != ReceiveRoute::Unconfigured
        {
            return Err(Error::WrongPhase);
        }
        Ok(link)
    }

    fn prepare_default_routing(&mut self, id: LinkId, dst: &mut [u8]) -> Result<Prepared, Error> {
        let link = self.check_default_routing(id)?;
        if link.pending.is_some() {
            return Err(Error::Busy);
        }
        let command = wmi_peer::Command::default_routing(link.target())?;
        let bytes = command.bytes();
        dst.get_mut(..bytes.len())
            .ok_or(wmi_assoc::Error::Buffer)?
            .copy_from_slice(bytes);
        self.link_mut(id)?.prepare(
            Operation::DefaultRouting,
            bytes.len(),
            AssociationDependencies::default(),
        )
    }

    /// Reserve and encode deletion after new packet admission has been fenced.
    /// # Errors
    /// Stale incarnation, wrong phase, busy lane or invalid wire target.
    pub fn prepare_delete(&mut self, id: LinkId, dst: &mut [u8]) -> Result<Prepared, Error> {
        if self.station(self.link(id)?.station)?.migration.is_some() {
            return Err(Error::Busy);
        }
        let link = self.link_mut(id)?;
        if link.phase != Phase::DeletePending {
            return Err(Error::WrongPhase);
        }
        if link.pending.is_some() {
            return Err(Error::Busy);
        }
        let command = wmi_peer::Command::delete(link.target())?;
        let bytes = command.bytes();
        dst.get_mut(..bytes.len())
            .ok_or(wmi_assoc::Error::Buffer)?
            .copy_from_slice(bytes);
        link.prepare(
            Operation::Delete,
            bytes.len(),
            AssociationDependencies::default(),
        )
    }

    fn partner_referenced(&self, station: &Station, hardware_link: u8) -> bool {
        let mask = 1u16 << hardware_link;
        station.links.iter().flatten().any(|slot| {
            self.links[index(*slot)].0.as_ref().is_some_and(|link| {
                link.pending
                    .is_some_and(|p| p.dependencies.partners & mask != 0)
            })
        })
    }

    const fn partner_available(link: &Link) -> bool {
        !matches!(
            link.phase,
            Phase::DeletePending | Phase::Deleting | Phase::Unmapped | Phase::Faulted
        )
    }

    fn association_dependencies(
        &self,
        link: &Link,
        station: &Station,
        parameters: &wmi_assoc::Association<'_>,
    ) -> Result<AssociationDependencies, Error> {
        match (station.mode, parameters.mlo) {
            (Mode::Single, None) => Ok(AssociationDependencies::default()),
            (Mode::Single, Some(_)) | (_, None) => Err(Error::MetadataMismatch),
            (mode, Some(ml)) => {
                let expected_id = match mode {
                    Mode::HostMld(id) => Some(u32::from(id)),
                    _ => None,
                };
                if ml.address != station.address
                    || ml.peer_id != expected_id
                    || ml.ieee_link != u32::from(link.spec.ieee_link)
                    || ml
                        .flags
                        .logical
                        .is_some_and(|logical| logical != u32::from(link.spec.logical_link))
                {
                    return Err(Error::MetadataMismatch);
                }
                let mut partners = 0u16;
                for partner in ml.partners {
                    let hw = usize::try_from(partner.hardware_link)
                        .map_err(|_| Error::MetadataMismatch)?;
                    let slot = station
                        .links
                        .get(hw)
                        .copied()
                        .flatten()
                        .ok_or(Error::MetadataMismatch)?;
                    let other = self.links[index(slot)]
                        .0
                        .as_ref()
                        .ok_or(Error::MetadataMismatch)?;
                    if other.id == link.id
                        || other.spec.vif.vdev != partner.vdev
                        || !Self::partner_available(other)
                        || partner
                            .flags
                            .logical
                            .is_some_and(|logical| logical != u32::from(other.spec.logical_link))
                        || partners & (1u16 << hw) != 0
                    {
                        return Err(Error::MetadataMismatch);
                    }
                    partners |= 1u16 << hw;
                }
                let wait_mld = mode == Mode::FirmwareMld && station.mld.is_none();
                if wait_mld && !ml.flags.association {
                    return Err(Error::MissingMap);
                }
                if wait_mld
                    && station.links.iter().flatten().any(|slot| {
                        self.links[index(*slot)].0.as_ref().is_some_and(|other| {
                            other.pending.is_some_and(|p| p.dependencies.wait_mld)
                        })
                    })
                {
                    return Err(Error::Busy);
                }
                Ok(AssociationDependencies { wait_mld, partners })
            }
        }
    }

    fn validate_association_dependencies(
        &self,
        link: &Link,
        pending: Pending,
    ) -> Result<(), Error> {
        let station = self.station(link.station)?;
        if station.deleting
            || station.links.iter().enumerate().any(|(hw, slot)| {
                pending.dependencies.partners & (1u16 << hw) != 0
                    && slot
                        .and_then(|slot| self.links[index(slot)].0.as_ref())
                        .is_none_or(|other| !Self::partner_available(other))
            })
        {
            return Err(Error::WrongPhase);
        }
        Ok(())
    }

    /// Prepare a peer association or rate update. The existing MAC packet
    /// admission phase is independent of the firmware confirmation, so a
    /// live peer does not have to lose RX admission during a rate update.
    /// # Errors
    /// Invalid topology/capabilities, stale link, busy lane or insufficient storage.
    pub fn prepare_associate(
        &mut self,
        id: LinkId,
        parameters: &wmi_assoc::Association<'_>,
        dst: &mut [u8],
    ) -> Result<Prepared, Error> {
        let link = self.link(id)?;
        let station = self.station(link.station)?;
        if station.migration.is_some() {
            return Err(Error::Busy);
        }
        if !matches!(link.phase, Phase::Mapped | Phase::Live) || station.deleting {
            return Err(Error::WrongPhase);
        }
        if link.pending.is_some() || (link.sawf_latency != 0 || link.sawf_queues != 0) {
            return Err(Error::Busy);
        }
        let dependencies = self.association_dependencies(link, station, parameters)?;
        let bytes = parameters.write(link.target(), dst)?;
        self.link_mut(id)?
            .prepare(Operation::Associate, bytes, dependencies)
    }

    /// Cancel only an unpublished reservation, without reopening RX admission
    /// for a deleting link. Retry obtains a distinct serial.
    /// # Errors
    /// Stale or already published operation.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<(), Error> {
        let link = self.link_mut(ticket.link)?;
        if link.pending(ticket)?.published {
            return Err(Error::WrongPhase);
        }
        link.pending = None;
        Ok(())
    }

    /// Look up the VIF and address owned by an exact link incarnation.
    /// # Errors
    /// Stale or unknown link.
    pub fn target(&self, id: LinkId) -> Result<wmi_peer::Target, Error> {
        Ok(self.link(id)?.target())
    }

    /// Prepare a lifecycle command with its unique serial.
    /// # Errors
    /// Rejects wrong phase, stale identity and busy reservations.
    pub fn prepare(&mut self, command: Command<'_>, dst: &mut [u8]) -> Result<Prepared, Error> {
        match command {
            Command::Create { link, kind } => self.prepare_create(link, kind, dst),
            Command::DefaultRouting(link) => self.prepare_default_routing(link, dst),
            Command::Associate { link, parameters } => {
                self.prepare_associate(link, parameters, dst)
            }
            Command::Delete(link) => self.prepare_delete(link, dst),
        }
    }

    pub(crate) fn validate_unpublished(&self, ticket: Ticket) -> Result<(), Error> {
        if self.link(ticket.link)?.pending(ticket)?.published {
            return Err(Error::WrongPhase);
        }
        Ok(())
    }

    pub(crate) fn validate_publication(&self, ticket: Ticket) -> Result<Phase, Error> {
        self.validate_unpublished(ticket)?;
        let link = self.link(ticket.link)?;
        if self.station(link.station)?.migration.is_some() {
            return Err(Error::Busy);
        }
        match (link.phase, ticket.operation) {
            (Phase::Reserved, Operation::Create) => {
                if self.station(link.station)?.deleting {
                    return Err(Error::WrongPhase);
                }
                Ok(Phase::Creating)
            }
            (Phase::Mapped, Operation::DefaultRouting) => {
                self.check_default_routing(ticket.link)?;
                Ok(Phase::Mapped)
            }
            (Phase::Mapped | Phase::Live, Operation::Associate) => {
                self.validate_association_dependencies(link, link.pending(ticket)?)?;
                Ok(link.phase)
            }
            (Phase::DeletePending, Operation::Delete) => Ok(Phase::Deleting),
            _ => Err(Error::WrongPhase),
        }
    }

    // Called only after checking every reservation under the same exclusive
    // registry borrow. The CE owner has staged all descriptors, and each
    // ticket is unique because transport reservation tokens are non-copy.
    pub(crate) const fn commit_prevalidated(&mut self, ticket: Ticket, publish: bool) {
        if let Some(link) = self.links[index(ticket.link.slot)].0.as_mut() {
            if publish {
                let next = match ticket.operation {
                    Operation::Create => Phase::Creating,
                    Operation::Associate | Operation::DefaultRouting => link.phase,
                    Operation::Delete => Phase::Deleting,
                };
                link.publish(next);
            } else {
                link.pending = None;
            }
        }
    }

    /// Validate exact ownership and hold it exclusively while the caller
    /// stages CE descriptors. Commit is infallible; a failed stage leaves the
    /// command pending for retry or cancellation.
    /// # Errors
    /// Stale target, duplicate or wrong-phase publication.
    pub fn publication(&mut self, ticket: Ticket) -> Result<Publication<'_>, Error> {
        let next = self.validate_publication(ticket)?;
        Ok(Publication {
            link: self.link_mut(ticket.link)?,
            next,
        })
    }

    /// Resolve the retained original MLD peer identity, including a
    /// deleting or faulted link. This is inventory identity, not live
    /// admission or a firmware mapping/retirement receipt.
    ///
    /// # Errors
    /// Stale link/station or a single-link peer without an MLD identity.
    pub fn retained_mld_link(&self, id: LinkId) -> Result<(StationId, LinkSpec, [u8; 6]), Error> {
        let link = self.link(id)?;
        let station = self.station(link.station)?;
        if matches!(station.mode, Mode::Single) {
            return Err(Error::WrongPhase);
        }
        Ok((station.id, link.spec, station.address))
    }

    /// Observe the committed link phase for this exact incarnation.
    /// # Errors
    /// Unknown or replaced link.
    pub fn phase(&self, id: LinkId) -> Result<Phase, Error> {
        Ok(self.link(id)?.phase)
    }

    /// Observe the exact original peer, including its response owner.
    ///
    /// # Errors
    /// Unknown or replaced link.
    pub fn snapshot(&self, id: LinkId) -> Result<Snapshot, Error> {
        let link = self.link(id)?;
        let migrating = self.station(link.station)?.migration.is_some();
        Ok(Snapshot {
            phase: link.phase,
            default_routing: link.default_routing,
            associated: link.associated,
            busy: migrating || link.pending.is_some(),
            awaiting: link
                .pending
                .filter(|pending| pending.published)
                .and_then(|pending| {
                    NonZeroU64::new(link.serial).map(|serial| Ticket {
                        link: id,
                        operation: pending.operation,
                        serial,
                    })
                }),
            retirable: !migrating
                && link.pending.is_none()
                && (link.phase == Phase::Reserved
                    || (link.phase == Phase::Unmapped && link.deletion.deleted != 0)),
        })
    }

    /// A deferred consumer must retain its owner until every accepted
    /// deletion notice has been dispatched. Check again under the registry
    /// lock when retiring the link, since more notices can arrive.
    ///
    /// # Errors
    /// Unknown or replaced link.
    pub fn snapshot_after(&self, delivered: DeletionReceipts) -> Result<Snapshot, Error> {
        let mut state = self.snapshot(delivered.link)?;
        state.retirable &= self.link(delivered.link)?.deletion == delivered.counts;
        Ok(state)
    }

    /// Inspect the original mapped peer before enabling RX admission.
    /// The caller can allocate and publish hardware queue owners first.
    ///
    /// # Errors
    /// Peer mapping absent, stale, migrating or already being deleted.
    pub fn mapped_link(&self, id: LinkId) -> Result<Resolved, Error> {
        let link = self.link(id)?;
        let station = self.station(link.station)?;
        if station.migration.is_some() {
            return Err(Error::Busy);
        }
        if station.deleting || !matches!(link.phase, Phase::Mapped | Phase::Live) {
            return Err(Error::WrongPhase);
        }
        Ok(Resolved {
            station: station.id,
            link: id,
            spec: link.spec,
            boot: link.spec.vif.radio.boot,
            peer: link.map.ok_or(Error::MissingMap)?,
            mld: station.mld,
        })
    }

    /// Whether the group retains any link, including a pending or faulted
    /// firmware owner, on this exact VIF incarnation. Drain before VDEV reuse.
    #[must_use = "a retained peer prevents VIF retirement"]
    pub fn has_vif(&self, vif: VifTarget) -> bool {
        self.vif_links(vif).next().is_some()
    }

    /// Enumerate the exact VIF's retained link identities, including pending
    /// creation, deletion and faulted owners. Not merely the mapped peers.
    pub fn vif_links(&self, vif: VifTarget) -> impl Iterator<Item = LinkId> + '_ {
        self.links
            .iter()
            .filter_map(|slot| slot.0)
            .filter(move |link| link.spec.vif == vif)
            .map(|link| link.id)
    }

    /// Deliver one ordered event under the same registry serialization as CE publication.
    /// # Errors
    /// Stale boot, unknown owner, invalid or unsolicited transition.
    pub fn receive(&mut self, boot: BootIdentity, event: WireEvent) -> Result<Receipt, Error> {
        let device = self.device_for_boot(boot)?;
        match event {
            WireEvent::Map(map) => self.map_link(device, boot, map).map(Receipt::Mapped),
            WireEvent::Unmap(peer) => self.unmap_link(device, boot, peer).map(Receipt::Unmapped),
            WireEvent::MldMap(map) => self.map_mld(device, boot, map).map(Receipt::MldMapped),
            WireEvent::Wmi(wmi_peer::Event::Deleted(address)) => self
                .delete_response(device, boot, address)
                .map(Receipt::Deleted),
            WireEvent::Wmi(wmi_peer::Event::Associated(address)) => {
                self.association_response(device, address)
            }
        }
    }

    /// Whether this link has a completed association and no association
    /// update in flight. Separate from MAC queues and key admission.
    /// # Errors
    /// Unknown or replaced link.
    pub fn associated(&self, id: LinkId) -> Result<bool, Error> {
        let link = self.link(id)?;
        Ok(link.associated
            && matches!(link.phase, Phase::Mapped | Phase::Live)
            && link.pending.is_none())
    }

    fn finish_association(link: &mut Link, mld_ready: bool) -> Option<Ticket> {
        let pending = link.pending?;
        if !pending.published
            || pending.operation != Operation::Associate
            || !pending.confirmed
            || (pending.dependencies.wait_mld && !mld_ready)
        {
            return None;
        }
        let serial = NonZeroU64::new(link.serial)?;
        link.pending = None;
        link.associated = true;
        Some(Ticket {
            link: link.id,
            operation: Operation::Associate,
            serial,
        })
    }

    fn association_response(
        &mut self,
        device: u8,
        address: wmi_peer::Address,
    ) -> Result<Receipt, Error> {
        let link = self
            .links
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .find(|link| {
                link.spec.device == device
                    && link.spec.vif.vdev == address.vdev
                    && link.spec.address == address.peer
            })
            .ok_or(Error::UnknownLink)?;
        let id = link.id;
        let mld_ready = self.station(link.station)?.mld.is_some();
        let link = self.link_mut(id)?;
        if !matches!(link.phase, Phase::Mapped | Phase::Live) {
            return Err(Error::WrongPhase);
        }
        let pending = link
            .pending
            .as_mut()
            .filter(|pending| {
                pending.operation == Operation::Associate && pending.published && !pending.confirmed
            })
            .ok_or(Error::WrongOperation)?;
        pending.confirmed = true;
        let ticket = Ticket {
            link: id,
            operation: Operation::Associate,
            serial: NonZeroU64::new(link.serial).ok_or(Error::WrongOperation)?,
        };
        Ok(Self::finish_association(link, mld_ready)
            .map_or(Receipt::AssociationPending(ticket), Receipt::Associated))
    }

    /// Handle an ordered HTT link-map event. Duplicate identical events
    /// are idempotent; a conflicting ID never overwrites a reservation.
    ///
    /// # Errors
    /// Requires a matching pending create and current firmware boot.
    pub fn map_link(
        &mut self,
        device: u8,
        boot: BootIdentity,
        map: PeerMap,
    ) -> Result<LinkId, Error> {
        self.check_boot(device, boot)?;
        let key = self.link_index(device, map.peer)?;
        let link = self
            .links
            .iter_mut()
            .filter_map(|slot| slot.0.as_mut())
            .find(|link| {
                link.spec.device == device
                    && link.spec.vif.vdev == u32::from(map.vdev)
                    && link.spec.address == map.address
            })
            .ok_or(Error::UnknownLink)?;
        if matches!(link.phase, Phase::Mapped | Phase::Live) && link.map == Some(map) {
            return Ok(link.id);
        }
        if link.phase != Phase::Creating {
            return Err(Error::WrongPhase);
        }
        if self.by_link[key].is_some() {
            return Err(Error::ConflictingMap);
        }
        link.map = Some(map);
        link.phase = Phase::Mapped;
        link.pending = None;
        self.by_link[key] = Some(link.id.slot);
        Ok(link.id)
    }

    /// Handle the MLD mapping acknowledgement for host- or firmware-assigned IDs.
    ///
    /// # Errors
    /// Rejects a stale boot, unexpected station or alias in the group namespace.
    pub fn map_mld(
        &mut self,
        device: u8,
        boot: BootIdentity,
        map: MloPeerMap,
    ) -> Result<MldReceipt, Error> {
        self.check_boot(device, boot)?;
        let entry = self
            .by_mld
            .get_mut(usize::from(map.firmware_id))
            .ok_or(Error::InvalidPeer)?;
        let station = self
            .stations
            .iter_mut()
            .filter_map(|slot| slot.0.as_mut())
            .find(|s| !matches!(s.mode, Mode::Single) && s.address == map.address)
            .ok_or(Error::UnknownStation)?;
        if !station.links.iter().flatten().any(|slot| {
            self.links[index(*slot)].0.is_some_and(|link| {
                link.spec.device == device
                    && matches!(link.phase, Phase::Creating | Phase::Mapped | Phase::Live)
            })
        }) {
            return Err(Error::InvalidDevice);
        }
        if station.deleting && station.mld.is_some() {
            return Err(Error::WrongPhase);
        }
        if let Some(raw) = station.mld {
            return if raw == map.firmware_id && *entry == Some(station.id.slot) {
                Ok(MldReceipt {
                    station: station.id,
                    association: None,
                })
            } else {
                Err(Error::ConflictingMap)
            };
        }
        if entry.is_some() {
            return Err(Error::ConflictingMap);
        }
        let owner = station
            .links
            .iter()
            .flatten()
            .copied()
            .find(|slot| {
                self.links[index(*slot)].0.is_some_and(|link| {
                    matches!(link.phase, Phase::Mapped | Phase::Live)
                        && link.pending.is_some_and(|p| {
                            p.operation == Operation::Associate
                                && p.published
                                && p.dependencies.wait_mld
                        })
                })
            })
            .ok_or(Error::WrongOperation)?;
        let link = self.links[index(owner)]
            .0
            .as_mut()
            .ok_or(Error::UnknownLink)?;
        station.mld = Some(map.firmware_id);
        *entry = Some(station.id.slot);
        Ok(MldReceipt {
            station: station.id,
            association: Self::finish_association(link, true),
        })
    }

    /// Publish RX lookup only after queues and the MAC context are ready.
    ///
    /// # Errors
    /// Requires both the link and any required MLD mapping.
    pub fn activate(&mut self, id: LinkId) -> Result<(), Error> {
        let link = *self.link(id)?;
        let station = self.station(link.station)?;
        if station.migration.is_some() {
            return Err(Error::Busy);
        }
        if station.deleting || link.phase != Phase::Mapped || link.pending.is_some() {
            return Err(Error::WrongPhase);
        }
        if !matches!(station.mode, Mode::Single) && station.mld.is_none() {
            return Err(Error::MissingMap);
        }
        if let Some(link) = self.links[index(id.slot)].0.as_mut() {
            link.phase = Phase::Live;
        }
        Ok(())
    }

    pub(crate) fn retain_sawf_queues(
        &mut self,
        route: Resolved,
        revision: u64,
        kind: crate::sawf::QueueKind,
    ) -> Result<(), Error> {
        if self.live_link(route.link)? != route
            || self.tx_revision(route.link)? != revision
            || !self.associated(route.link)?
        {
            return Err(Error::WrongPhase);
        }
        let link = self.link_mut(route.link)?;
        if link.sawf_queues & kind.bit() != 0 {
            return Err(Error::Busy);
        }
        link.sawf_queues |= kind.bit();
        Ok(())
    }

    pub(crate) fn release_sawf_queues(
        &mut self,
        route: Resolved,
        revision: u64,
        kind: crate::sawf::QueueKind,
    ) -> Result<(), Error> {
        let link = self.link_mut(route.link)?;
        if link.serial != revision || link.sawf_queues & kind.bit() == 0 {
            return Err(Error::WrongOperation);
        }
        link.sawf_queues &= !kind.bit();
        Ok(())
    }

    pub(crate) fn has_boot_links(&self, boot: BootIdentity) -> bool {
        self.links.iter().any(|slot| {
            slot.0
                .as_ref()
                .is_some_and(|link| link.spec.vif.radio.boot == boot)
        })
    }

    // Dynamic queue geometry belongs to the mapped peer, not the current
    // service contract. Capture under the ordered ingress registry lock,
    // before deferred processing and even before RX/association activation.
    pub(crate) fn record_sawf_dynamic(
        &mut self,
        boot: BootIdentity,
        profile: crate::sawf::dynamic_owner::Profile,
        mapping: crate::sawf::DynamicMap,
    ) -> Result<LinkId, crate::sawf::Error> {
        let device = self.device_for_boot(boot)?;
        let slot =
            self.by_link[self.link_index(device, mapping.peer())?].ok_or(Error::UnknownLink)?;
        let id = self.links[index(slot)]
            .0
            .as_ref()
            .ok_or(Error::UnknownLink)?
            .id;
        let route = self.mapped_link(id)?;
        if route.boot != boot || route.peer.peer != mapping.peer() || route.mld.is_some() {
            return Err(crate::sawf::Error::Identity);
        }
        self.link_mut(id)?.sawf_dynamic.record(profile, mapping)?;
        Ok(id)
    }

    pub(crate) fn sawf_dynamic_geometry(
        &self,
        id: LinkId,
        profile: crate::sawf::dynamic_owner::Profile,
        host_queue: u8,
    ) -> Option<crate::sawf::DynamicGeometry> {
        self.link(id).ok()?.sawf_dynamic.get(profile, host_queue)
    }

    pub(crate) fn retain_sawf_latency(
        &mut self,
        route: Resolved,
        tid: wireless_ieee80211::qos::Tid,
        revision: u64,
    ) -> Result<(), Error> {
        if self.live_link(route.link)? != route
            || self.tx_revision(route.link)? != revision
            || !self.associated(route.link)?
            || tid.get() >= 8
        {
            return Err(Error::WrongPhase);
        }
        let bit = 1u8 << tid.get();
        let link = self.link_mut(route.link)?;
        if link.sawf_latency & bit != 0 {
            return Err(Error::Busy);
        }
        link.sawf_latency |= bit;
        Ok(())
    }

    pub(crate) fn release_sawf_latency(
        &mut self,
        id: LinkId,
        tid: wireless_ieee80211::qos::Tid,
        revision: u64,
    ) -> Result<LatencyRelease<'_>, Error> {
        let link = self.link_mut(id)?;
        if tid.get() >= 8 || link.serial != revision {
            return Err(Error::WrongOperation);
        }
        let bit = 1u8 << tid.get();
        if link.sawf_latency & bit == 0 {
            return Err(Error::WrongOperation);
        }
        Ok(LatencyRelease {
            mask: &mut link.sawf_latency,
            bit,
        })
    }

    /// Logical peer address belonging to the original station incarnation.
    /// For an MLD this is distinct from any individual link address.
    /// # Errors
    /// The station identity is stale or no longer exists.
    pub(crate) fn station_address(&self, id: StationId) -> Result<[u8; 6], Error> {
        Ok(self.station(id)?.address)
    }

    /// Return a drained single-link association to its original firmware
    /// mapping. The caller has stopped and joined all packet, key and
    /// management users; the REO owner is retired before reactivation.
    /// No peer-delete or new peer reservation is inferred.
    ///
    /// # Errors
    /// Stale, non-single, unassociated or transitional link, or exhausted
    /// control revision.
    pub fn disassociate_drained(&mut self, single: Single) -> Result<(), Error> {
        let link = *self.link(single.link())?;
        let station = self.station(single.station())?;
        if link.station != station.id
            || station.mode != Mode::Single
            || station.deleting
            || !link.associated
            || !matches!(link.phase, Phase::Mapped | Phase::Live)
        {
            return Err(Error::WrongPhase);
        }
        if station.migration.is_some()
            || link.pending.is_some()
            || link.sawf_latency != 0
            || link.sawf_queues != 0
        {
            return Err(Error::Busy);
        }
        let revision = link.serial.checked_add(1).ok_or(Error::Exhausted)?;
        let link = self.link_mut(single.link())?;
        link.serial = revision;
        link.associated = false;
        link.phase = Phase::Mapped;
        Ok(())
    }

    /// Last reserved control-operation serial for the exact live link.
    /// A reassociation or pending lifecycle operation invalidates old
    /// transmit evidence, even if the numeric firmware mapping is unchanged.
    ///
    /// # Errors
    /// Rejects stale, inactive or transitional peers.
    pub fn tx_revision(&self, id: LinkId) -> Result<u64, Error> {
        self.live_link(id)?;
        let link = self.link(id)?;
        if link.pending.is_some() {
            return Err(Error::Busy);
        }
        Ok(link.serial)
    }

    /// Find a peer by its original VDEV incarnation and link address,
    /// including reservations, closing peers and faults. Only genuine
    /// absence permits unassociated management admission.
    ///
    /// # Errors
    /// Foreign or retired device boot.
    pub fn link_for_address(
        &self,
        target: VifTarget,
        address: [u8; 6],
    ) -> Result<Option<LinkId>, Error> {
        let device = self.device_for_boot(target.radio.boot)?;
        Ok(self
            .links
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .find(|link| {
                link.spec.device == device
                    && link.spec.vif == target
                    && link.spec.address == address
            })
            .map(|link| link.id))
    }

    /// Resolve an exact link incarnation selected by a live VIF association.
    ///
    /// # Errors
    /// Rejects deleted, replaced, unmapped, inactive or migrating links.
    pub fn live_link(&self, id: LinkId) -> Result<Resolved, Error> {
        let link = self.link(id)?;
        if self.station(link.station)?.migration.is_some() {
            return Err(Error::Busy);
        }
        self.live_identity(id)
    }

    fn live_identity(&self, id: LinkId) -> Result<Resolved, Error> {
        let link = self.link(id)?;
        let origin = Origin {
            device: link.spec.device,
            boot: link.spec.vif.radio.boot,
            link: Some(link.spec.hardware_link),
            pdev: Some(link.spec.pdev),
        };
        let resolved = self.resolve_identity(origin, link.map.ok_or(Error::MissingMap)?.peer)?;
        if resolved.link != id {
            return Err(Error::MetadataMismatch);
        }
        Ok(resolved)
    }

    /// Resolve a live link by device-local peer ID or MLD ID and source link.
    ///
    /// # Errors
    /// Rejects stale firmware epochs, incomplete topology, inactive or migrating links.
    pub fn resolve(&self, origin: Origin, peer: u16) -> Result<Resolved, Error> {
        let resolved = self.resolve_identity(origin, peer)?;
        if self.station(resolved.station)?.migration.is_some() {
            return Err(Error::Busy);
        }
        Ok(resolved)
    }

    fn resolve_identity(&self, origin: Origin, peer: u16) -> Result<Resolved, Error> {
        self.check_boot(origin.device, origin.boot)?;
        let slot = if peer & MLD_BIT == 0 {
            self.by_link[self.link_index(origin.device, peer)?].ok_or(Error::UnknownLink)?
        } else {
            let raw = peer ^ MLD_BIT;
            let station_slot = self
                .by_mld
                .get(usize::from(raw))
                .copied()
                .flatten()
                .ok_or(Error::UnknownStation)?;
            let station = self.stations[index(station_slot)]
                .0
                .ok_or(Error::UnknownStation)?;
            let hw = usize::from(origin.link.ok_or(Error::InvalidLink)?);
            station
                .links
                .get(hw)
                .copied()
                .flatten()
                .ok_or(Error::UnknownLink)?
        };
        let link = self.links[index(slot)].0.ok_or(Error::UnknownLink)?;
        let station = self.station(link.station)?;
        if station.deleting || link.phase != Phase::Live {
            return Err(Error::WrongPhase);
        }
        if link.spec.device != origin.device
            || link.spec.vif.radio.boot != origin.boot
            || origin.link.is_some_and(|hw| hw != link.spec.hardware_link)
            || origin.pdev.is_some_and(|pdev| pdev != link.spec.pdev)
        {
            return Err(Error::MetadataMismatch);
        }
        Ok(Resolved {
            station: station.id,
            link: link.id,
            spec: link.spec,
            boot: link.spec.vif.radio.boot,
            peer: link.map.ok_or(Error::MissingMap)?,
            mld: station.mld,
        })
    }

    /// Cross-check the decoded firmware metadata against the actual source.
    ///
    /// # Errors
    /// Rejects inconsistent vdev, device and logical/hardware link fields.
    pub fn resolve_metadata(&self, origin: Origin, meta: PeerMetadata) -> Result<Resolved, Error> {
        let resolved = self.resolve(origin, meta.peer)?;
        if u32::from(meta.vdev) != resolved.spec.vif.vdev
            || meta
                .device
                .is_some_and(|device| device != resolved.spec.device)
            || meta.link.is_some_and(|link| match link {
                LinkMetadata::Logical(id) => id != resolved.spec.logical_link,
                LinkMetadata::Hardware(id) => id != resolved.spec.hardware_link,
            })
        {
            return Err(Error::MetadataMismatch);
        }
        Ok(resolved)
    }

    /// Enumerate a stable station's complete live link set in hardware-link order.
    ///
    /// # Errors
    /// Rejects a station with a partially created/deleted link.
    pub fn visit_live_links(
        &self,
        id: StationId,
        mut visit: impl FnMut(Resolved),
    ) -> Result<(), Error> {
        let station = self.station(id)?;
        if station.migration.is_some() {
            return Err(Error::Busy);
        }
        if station.deleting {
            return Err(Error::WrongPhase);
        }
        for slot in station.links.iter().flatten() {
            let link = self.links[index(*slot)].0.ok_or(Error::UnknownLink)?;
            let map = link.map.ok_or(Error::MissingMap)?;
            visit(self.resolve(
                Origin {
                    device: link.spec.device,
                    boot: link.spec.vif.radio.boot,
                    link: Some(link.spec.hardware_link),
                    pdev: Some(link.spec.pdev),
                },
                map.peer,
            )?);
        }
        Ok(())
    }

    /// Bind an independently established primary once. Subsequent callers
    /// cannot replace the original primary outside a fenced migration.
    pub(crate) fn bind_primary(&mut self, route: Resolved) -> Result<(), Error> {
        if route.mld.is_none()
            || self.live_link(route.link)? != route
            || !self.associated(route.link)?
        {
            return Err(Error::WrongPhase);
        }
        let station = self.station_mut(route.station)?;
        if station.primary.is_some_and(|primary| primary != route.link) {
            return Err(Error::WrongOperation);
        }
        station.primary = Some(route.link);
        Ok(())
    }

    pub(crate) fn primary_route(&self, station: StationId) -> Result<Resolved, Error> {
        let primary = self.station(station)?.primary.ok_or(Error::MissingMap)?;
        let route = self.live_link(primary)?;
        if !self.associated(primary)? {
            return Err(Error::WrongPhase);
        }
        Ok(route)
    }

    /// Enumerate every MLD with an assigned identifier. An MLD whose
    /// association or primary transition is unfinished prevents a complete
    /// committed topology snapshot, rather than silently disappearing.
    pub(crate) fn visit_primary_routes(
        &self,
        mut visit: impl FnMut(Resolved),
    ) -> Result<(), Error> {
        for station in self.stations.iter().filter_map(|slot| slot.0.as_ref()) {
            if station.mld.is_some() {
                visit(self.primary_route(station.id)?);
            }
        }
        Ok(())
    }

    pub(crate) fn reserve_migration(
        &mut self,
        old: Resolved,
        new: Resolved,
        ingress: MigrationBinding,
    ) -> Result<(NonZeroU64, MigrationMembers), Error> {
        if self.primary_route(old.station)? != old
            || self.live_link(new.link)? != new
            || old.station != new.station
            || old.link == new.link
        {
            return Err(Error::WrongOperation);
        }
        // A station-wide migration cannot overlap any topology or control
        // change, including one on a third participating link.
        let slots = self.station(old.station)?.links;
        let mut members = MigrationMembers {
            links: 0,
            boots: [None; MAX_DEVICES],
        };
        for slot in slots.iter().flatten() {
            let link = self.links[index(*slot)].0.ok_or(Error::UnknownLink)?;
            if link.phase != Phase::Live
                || (link.sawf_latency != 0 || link.sawf_queues != 0)
                || !self.associated(link.id)?
            {
                return Err(Error::Busy);
            }
            if link.serial == u64::MAX {
                return Err(Error::Exhausted);
            }
            members.links |= 1u16 << link.spec.hardware_link;
            members.boots[usize::from(link.spec.device)] = Some(link.spec.vif.radio.boot);
        }
        let generation = self.generations.next()?;
        self.station_mut(old.station)?.migration = Some(Migration {
            generation,
            destination: new.link,
            ingress,
            ingress_armed: false,
            events_held: 0,
            pending_events: [0; MAX_DEVICES],
            ingress_fault: false,
        });
        // Previously captured TX route evidence must not become valid again
        // after commit, withdrawal or rollback, even if a link is unchanged.
        // All links and serial increments were checked before closing the gate.
        for slot in slots.iter().flatten() {
            if let Some(link) = self.links[index(*slot)].0.as_mut() {
                link.serial += 1;
            }
        }
        Ok((generation, members))
    }

    fn migration(&self, station: StationId, generation: NonZeroU64) -> Result<&Station, Error> {
        let station = self.station(station)?;
        if station
            .migration
            .is_none_or(|migration| migration.generation != generation)
        {
            return Err(Error::WrongOperation);
        }
        Ok(station)
    }

    fn migration_mut(
        &mut self,
        station: StationId,
        generation: NonZeroU64,
    ) -> Result<&mut Migration, Error> {
        self.station_mut(station)?
            .migration
            .as_mut()
            .filter(|migration| migration.generation == generation)
            .ok_or(Error::WrongOperation)
    }

    pub(crate) fn arm_migration_ingress(
        &mut self,
        station: StationId,
        generation: NonZeroU64,
    ) -> Result<(), Error> {
        let migration = self.migration_mut(station, generation)?;
        migration.ingress_armed = true;
        if migration.ingress_fault {
            return Err(Error::WrongPhase);
        }
        Ok(())
    }

    pub(crate) fn hold_migration_events(
        &mut self,
        station: StationId,
        generation: NonZeroU64,
        device: u8,
    ) -> Result<(), Error> {
        let migration = self.migration_mut(station, generation)?;
        if migration.pending_events[usize::from(device)] != 0 {
            return Err(Error::Busy);
        }
        migration.events_held |= 1u8 << device;
        Ok(())
    }

    // Retain every captured event until its exact owner consumes it.
    // A discarded token cannot be mistaken for a drained ingress queue.
    pub(crate) fn retain_migration_event(
        &mut self,
        station: StationId,
        generation: NonZeroU64,
        boot: BootIdentity,
    ) -> Result<(), Error> {
        let device = self.device_for_boot(boot)?;
        let migration = self.migration_mut(station, generation)?;
        migration.ingress_fault |=
            !migration.ingress_armed || migration.events_held & (1u8 << device) != 0;
        let pending = &mut migration.pending_events[usize::from(device)];
        let Some(next) = pending.checked_add(1) else {
            migration.ingress_fault = true;
            return Err(Error::Exhausted);
        };
        *pending = next;
        Ok(())
    }

    // Consume a non-cloneable event token. A contradicted event fence is
    // latched until physical retirement, even if dispatch is delayed.
    pub(crate) fn consume_migration_event(
        &mut self,
        station: StationId,
        generation: NonZeroU64,
        boot: BootIdentity,
    ) -> Result<bool, Error> {
        let device = self.device_for_boot(boot)?;
        let migration = self.migration_mut(station, generation)?;
        let pending = &mut migration.pending_events[usize::from(device)];
        let Some(next) = pending.checked_sub(1) else {
            migration.ingress_fault = true;
            return Err(Error::WrongOperation);
        };
        *pending = next;
        migration.ingress_fault |=
            !migration.ingress_armed || migration.events_held & (1u8 << device) != 0;
        Ok(migration.ingress_fault)
    }

    // Capture while the original ordered firmware ingress is serialized
    // with peer admission and publication. A numeric MLD lookup after
    // deferred dispatch could instead find a different migration.
    pub(crate) fn migration_ingress(
        &self,
        mld: u16,
    ) -> Result<(StationId, NonZeroU64, MigrationBinding), Error> {
        let slot = self
            .by_mld
            .get(usize::from(mld))
            .copied()
            .flatten()
            .ok_or(Error::UnknownStation)?;
        let station = self.stations[index(slot)].0.ok_or(Error::UnknownStation)?;
        if station.mld != Some(mld) || station.deleting {
            return Err(Error::WrongOperation);
        }
        let migration = station.migration.ok_or(Error::WrongOperation)?;
        Ok((station.id, migration.generation, migration.ingress))
    }

    // Original identity remains inspectable for fence evidence even if an
    // unexpected unmap or deletion closed this link. Slot and mapping reuse
    // are prohibited while the station's migration gate remains held.
    pub(crate) fn migration_identity(
        &self,
        station: StationId,
        generation: NonZeroU64,
        id: LinkId,
    ) -> Result<Resolved, Error> {
        let owner = self.migration(station, generation)?;
        let link = self.link(id)?;
        if link.station != station
            || owner.links[usize::from(link.spec.hardware_link)] != Some(id.slot)
        {
            return Err(Error::WrongOperation);
        }
        let map = link.map.ok_or(Error::MissingMap)?;
        if self.by_link[self.link_index(link.spec.device, map.peer)?] != Some(id.slot) {
            return Err(Error::MetadataMismatch);
        }
        Ok(Resolved {
            station,
            link: id,
            spec: link.spec,
            boot: link.spec.vif.radio.boot,
            peer: map,
            mld: owner.mld,
        })
    }

    pub(crate) fn migration_route(
        &self,
        station: StationId,
        generation: NonZeroU64,
        link: LinkId,
    ) -> Result<Resolved, Error> {
        let original = self.migration_identity(station, generation, link)?;
        let route = self.live_identity(link)?;
        if route != original || !self.associated(link)? {
            return Err(Error::WrongPhase);
        }
        Ok(route)
    }

    pub(crate) fn migration_live(
        &self,
        station: StationId,
        generation: NonZeroU64,
    ) -> Result<(), Error> {
        let owner = self.migration(station, generation)?;
        if owner
            .migration
            .is_some_and(|migration| migration.ingress_fault)
        {
            return Err(Error::WrongPhase);
        }
        for slot in owner.links.iter().flatten() {
            let link = self.links[index(*slot)].0.ok_or(Error::UnknownLink)?;
            self.migration_route(station, generation, link.id)?;
        }
        Ok(())
    }

    pub(crate) fn finish_migration(
        &mut self,
        station: StationId,
        generation: NonZeroU64,
        route: Resolved,
    ) -> Result<MigrationFinish<'_>, Error> {
        self.migration_live(station, generation)?;
        let owner = self.migration(station, generation)?;
        if owner
            .migration
            .is_some_and(|migration| migration.pending_events.iter().any(|count| *count != 0))
        {
            return Err(Error::Busy);
        }
        if owner.primary != Some(route.link)
            && !owner.migration.is_some_and(|m| m.destination == route.link)
        {
            return Err(Error::WrongOperation);
        }
        if self.migration_route(station, generation, route.link)? != route {
            return Err(Error::WrongOperation);
        }
        Ok(MigrationFinish {
            station: self.station_mut(station)?,
            primary: route.link,
        })
    }

    pub(crate) fn retire_migration(
        &mut self,
        station: StationId,
        generation: NonZeroU64,
        proof: &Quiesced,
    ) -> Result<(), Error> {
        self.migration(station, generation)?;
        self.validate_migration_reset(station, proof)?;
        self.close_reset_station(station)
    }

    fn validate_migration_reset(&self, station: StationId, proof: &Quiesced) -> Result<(), Error> {
        let owner = self.station(station)?;
        for slot in owner.links.iter().flatten() {
            let link = self.links[index(*slot)].0.ok_or(Error::UnknownLink)?;
            if !proof.contains(link.spec.vif.radio.boot) {
                return Err(Error::WrongBoot);
            }
        }
        Ok(())
    }

    fn close_reset_station(&mut self, station: StationId) -> Result<(), Error> {
        let owner = self.station_mut(station)?;
        // Reset retirement is terminal for this station. Do not reopen
        // packet lookup while the individual peer owners are still present.
        owner.deleting = true;
        owner.primary = None;
        owner.migration = None;
        Ok(())
    }

    /// Stop new admission before issuing the firmware delete command.
    ///
    /// # Errors
    /// Requires a live or mapped link outside an active migration.
    pub fn begin_delete(&mut self, id: LinkId) -> Result<(), Error> {
        let link = self.link(id)?;
        let station = self.station(link.station)?;
        if station.migration.is_some() {
            return Err(Error::Busy);
        }
        if !matches!(link.phase, Phase::Live | Phase::Mapped) {
            return Err(Error::WrongPhase);
        }
        if link.pending.is_some()
            || (link.sawf_latency != 0 || link.sawf_queues != 0)
            || self.partner_referenced(station, link.spec.hardware_link)
        {
            return Err(Error::Busy);
        }
        if let Some(link) = self.links[index(id.slot)].0.as_mut() {
            link.phase = Phase::DeletePending;
        }
        Ok(())
    }

    /// Handle a firmware unmap without releasing its ID reservation.
    /// Unexpected unmap fences this incarnation and requires boot recovery.
    /// # Errors
    /// Rejects stale boots and unknown peer IDs.
    pub fn unmap_link(
        &mut self,
        device: u8,
        boot: BootIdentity,
        peer: u16,
    ) -> Result<Unmap, Error> {
        self.check_boot(device, boot)?;
        let key = self.link_index(device, peer)?;
        let slot = self.by_link[key].ok_or(Error::UnknownLink)?;
        let link = self.links[index(slot)]
            .0
            .as_mut()
            .ok_or(Error::UnknownLink)?;
        link.phase = match link.phase {
            Phase::Deleting | Phase::Unmapped => Phase::Unmapped,
            _ => Phase::Faulted,
        };
        let unmap = Unmap {
            link: link.id,
            recovery_required: link.phase == Phase::Faulted,
        };
        if !unmap.recovery_required {
            link.deletion.record(link.id, Receipt::Unmapped(unmap))?;
            if link.deletion.deleted != 0 {
                link.pending = None;
            }
        }
        Ok(unmap)
    }

    /// Handle the WMI address-qualified delete confirmation independently
    /// of the HTT unmap. Both acknowledgements are required for retirement.
    /// # Errors
    /// Stale boot, unknown address tuple or unsolicited confirmation.
    pub fn delete_response(
        &mut self,
        device: u8,
        boot: BootIdentity,
        event: wmi_peer::Address,
    ) -> Result<LinkId, Error> {
        self.check_boot(device, boot)?;
        let link = self
            .links
            .iter_mut()
            .filter_map(|slot| slot.0.as_mut())
            .find(|link| {
                link.spec.device == device
                    && link.spec.vif.vdev == event.vdev
                    && link.spec.address == event.peer
            })
            .ok_or(Error::UnknownLink)?;
        if !matches!(link.phase, Phase::Deleting | Phase::Unmapped) {
            return Err(Error::WrongPhase);
        }
        link.deletion.record(link.id, Receipt::Deleted(link.id))?;
        if link.phase == Phase::Unmapped {
            link.pending = None;
        }
        Ok(link.id)
    }

    /// Fault only the exact published operation that lacks terminal evidence.
    /// # Errors
    /// Stale identity or already completed/unpublished operation.
    pub fn timeout(&mut self, ticket: Ticket) -> Result<(), Error> {
        let link = self.link_mut(ticket.link)?;
        if !link.pending(ticket)?.published {
            return Err(Error::WrongPhase);
        }
        match (link.phase, ticket.operation) {
            (Phase::Creating, Operation::Create)
            | (Phase::Deleting, Operation::Delete)
            | (Phase::Mapped | Phase::Live, Operation::Associate) => (),
            (Phase::Unmapped, Operation::Delete) if link.deletion.deleted == 0 => (),
            _ => return Err(Error::WrongPhase),
        }
        link.phase = Phase::Faulted;
        // A published association may still refer to partners until the
        // producer is fenced. Retain the dependency mask for reset retirement.
        if ticket.operation != Operation::Associate {
            link.pending = None;
        }
        Ok(())
    }

    /// Release a never-published reservation or a peer with both terminal
    /// events after the caller has drained ordered event/DMA/reader owners.
    /// # Errors
    /// Stale identity or missing terminal evidence.
    pub fn retire_link_drained(&mut self, id: LinkId) -> Result<(), Error> {
        let link = *self.link(id)?;
        if link.pending.is_some()
            || (link.sawf_latency != 0 || link.sawf_queues != 0)
            || (link.phase != Phase::Reserved
                && !(link.phase == Phase::Unmapped && link.deletion.deleted != 0))
        {
            return Err(Error::WrongPhase);
        }
        let station = self.station(link.station)?;
        if station.migration.is_some() || self.partner_referenced(station, link.spec.hardware_link)
        {
            return Err(Error::Busy);
        }
        self.retire_link(link)
    }

    /// Retire the exact independent station/link reservation together.
    /// The caller has drained all original ordered ingress, queues and readers.
    ///
    /// # Errors
    /// Foreign station/link pair, other links or missing terminal evidence.
    pub fn retire_single_drained(&mut self, single: Single) -> Result<(), Error> {
        let link = *self.link(single.link)?;
        let station = *self.station(single.station)?;
        if link.station != station.id
            || station.mode != Mode::Single
            || station
                .links
                .iter()
                .flatten()
                .copied()
                .ne(core::iter::once(link.id.slot))
        {
            return Err(Error::WrongPhase);
        }
        self.retire_link_drained(single.link)?;
        self.stations[index(single.station.slot)].0 = None;
        Ok(())
    }

    /// Release an uncertain firmware owner only with the original physical
    /// producer's full shutdown proof and dependent software owners drained.
    /// A migrating station additionally requires every original participating
    /// boot in the proof. Reset retirement closes its migration gate permanently,
    /// even if the initiating transaction handle no longer exists.
    /// # Errors
    /// Stale identity or incomplete physical proof.
    pub fn retire_link_after_reset(&mut self, id: LinkId, proof: &Quiesced) -> Result<(), Error> {
        let link = *self.link(id)?;
        if !proof.contains(link.spec.vif.radio.boot) {
            return Err(Error::WrongBoot);
        }
        let station = self.station(link.station)?;
        let migrating = station.migration.is_some();
        let mask = 1u16 << link.spec.hardware_link;
        let dependencies = station.links;
        if migrating {
            self.validate_migration_reset(link.station, proof)?;
        }
        for slot in dependencies.iter().flatten() {
            if self.links[index(*slot)].0.as_ref().is_some_and(|other| {
                other
                    .pending
                    .is_some_and(|p| p.dependencies.partners & mask != 0)
                    && !proof.contains(other.spec.vif.radio.boot)
            }) {
                return Err(Error::WrongBoot);
            }
        }
        if migrating {
            self.close_reset_station(link.station)?;
        }
        for slot in dependencies.iter().flatten() {
            if let Some(other) = self.links[index(*slot)].0.as_mut()
                && other
                    .pending
                    .is_some_and(|p| p.dependencies.partners & mask != 0)
            {
                other.phase = Phase::Faulted;
                other.pending = None;
            }
        }
        self.retire_link(link)
    }

    fn retire_link(&mut self, link: Link) -> Result<(), Error> {
        if let Some(map) = link.map {
            let key = self.link_index(link.spec.device, map.peer)?;
            self.by_link[key] = None;
        }
        self.links[index(link.id.slot)].0 = None;
        if let Some(station) = self.stations[index(link.station.slot)].0.as_mut() {
            station.links[usize::from(link.spec.hardware_link)] = None;
            if station.primary == Some(link.id) {
                station.primary = None;
            }
        }
        Ok(())
    }

    /// Stop admission through every link of this station.
    ///
    /// # Errors
    /// Rejects a stale station identity or an active migration. The
    /// migration owner must resolve or physically retire it before deletion.
    pub fn begin_station_delete(&mut self, id: StationId) -> Result<(), Error> {
        let station = self.station(id)?;
        if station.migration.is_some()
            || station.links.iter().flatten().any(|slot| {
                self.links[index(*slot)]
                    .0
                    .as_ref()
                    .is_some_and(|link| link.sawf_latency != 0 || link.sawf_queues != 0)
            })
        {
            return Err(Error::Busy);
        }
        self.station_mut(id)?.deleting = true;
        Ok(())
    }

    /// Release the MLD reservation after all links and firmware are quiesced.
    ///
    /// # Errors
    /// Requires deletion to have begun and all link incarnations retired.
    pub fn retire_station_quiesced(&mut self, id: StationId) -> Result<(), Error> {
        let station = *self.station(id)?;
        if !station.deleting {
            return Err(Error::WrongPhase);
        }
        if station.migration.is_some() || station.links.iter().any(Option::is_some) {
            return Err(Error::Busy);
        }
        if let Some(raw) = station.mld {
            self.by_mld[usize::from(raw)] = None;
        }
        self.stations[index(id.slot)].0 = None;
        Ok(())
    }
}
