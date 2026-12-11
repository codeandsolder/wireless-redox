// SPDX-License-Identifier: GPL-2.0-only
//! Qualcomm service-aware Wi-Fi class and peer-latency wire projections.
//!
//! The shared MAC service-policy authority owns admission, accepted contracts,
//! and actual terminal observations. Class tables are SoC-wide, queue maps are
//! peer-wide, and uplink latency changes are relative, not idempotent writes.
//! The existing transport and peer owners serialize these operations.

pub mod class_owner;
pub mod dynamic_owner;
pub mod peer_owner;
pub mod queue_owner;

use crate::{
    peer::{self, Registry, Resolved},
    transport::BootIdentity,
    wmi::{Services, Tag, Tlv},
    wmi_startup::Extension2,
};
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::{
    service_policy::{Contract, Delegation, EntryView, Phase},
    tx_scheduler::Ac,
};

/// WMI command including its fixed service-class TLV.
pub const CLASS_BYTES: usize = 64;
/// WMI command including its fixed disable-class TLV.
pub const DISABLE_BYTES: usize = 12;
/// Complete single-peer uplink latency WMI command.
pub const LATENCY_BYTES: usize = 52;
/// Raw WMI service bitmap ID for VDEV latency configuration.
pub const VDEV_LATENCY_SERVICE: u16 = 135;
/// WMI service for class creation and disable, not proof of scheduler enablement.
pub const CLASS_SERVICE: u16 = 311;
/// Later HTT queue reconfiguration service, distinct from legacy mapping.
pub const QUEUE_RECONFIG_SERVICE: u16 = 407;
/// Nested EXT2 queue-index to queue-type record.
pub const QUEUE_TYPE_TAG: Tag = Tag(0x3fa);

/// Stock firmware class-rate field limit.
pub const MAX_RATE: u32 = 10_485_760;
/// Stock class burst byte limit.
pub const MAX_BURST: u32 = 16_777_216;
/// Stock class time/loss field limit.
pub const MAX_TIME: u32 = 10_000;

/// Rejected wire projection or ownership binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unsupported or unqualified feature.
    Unsupported,
    /// Invalid class or unrepresentable target.
    Field,
    /// Foreign or retired association or boot.
    Identity,
    /// Shared policy does not own this programming operation.
    Policy,
    /// Output storage or message limit is insufficient.
    Length,
    /// Malformed, duplicate, or inconsistent report records.
    Report,
    /// Existing peer registry rejected the original lookup.
    Peer(peer::Error),
}

impl From<peer::Error> for Error {
    fn from(error: peer::Error) -> Self {
        Self::Peer(error)
    }
}

/// Nonzero shared service class ID; the firmware namespace is zero-based.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClassId(NonZeroU32);

impl ClassId {
    /// Validate the complete 128-entry firmware namespace.
    #[must_use = "retain only representable firmware classes"]
    pub const fn new(id: NonZeroU32) -> Option<Self> {
        if id.get() <= 128 {
            Some(Self(id))
        } else {
            None
        }
    }

    /// The nonzero identity used in shared service policy.
    #[must_use = "join the original shared delegation"]
    pub const fn shared(self) -> NonZeroU32 {
        self.0
    }

    /// The corresponding zero-based firmware index.
    #[must_use = "do not send a one-based ID to firmware"]
    pub const fn wire(self) -> u32 {
        self.0.get() - 1
    }
}

/// Qualified field scales for an explicit firmware image/boot.
///
/// Static field layout is not evidence that a running image implements this
/// feature or interprets a particular rate unit. The platform owner supplies
/// these scales after qualification; there is no guessed default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Units {
    /// Payload bits per second represented by one class rate unit.
    pub class_rate_bps: NonZeroU32,
    /// Microseconds represented by one per-peer latency interval unit.
    pub peer_interval_us: NonZeroU32,
    /// Microseconds represented by one per-peer delay unit.
    pub peer_delay_us: NonZeroU32,
    /// Payload bits per second represented by one peer throughput unit.
    pub peer_rate_bps: NonZeroU32,
    /// Maximum burst supported by the qualified firmware storage path.
    pub peer_burst_max: NonZeroU32,
}

/// Per-boot qualification supplied by the existing firmware owner.
///
/// Each boolean requires independent positive qualification. The firmware
/// class-table and HTT queue-map capability IDs are not established by the
/// stock VDEV-latency service bit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Qualification {
    /// Original firmware boot.
    pub boot: BootIdentity,
    /// Stock-compatible class create/disable layout and feature enabled.
    pub classes: bool,
    /// Stock-compatible default-queue mapping and report layout.
    pub queues: bool,
    /// Stock-compatible peer uplink SCS latency layout and feature enabled.
    pub peer_latency: bool,
    /// Qualified field scales for this image.
    pub units: Units,
}

impl Qualification {
    /// Whether the separate VDEV latency service is advertised.
    #[must_use = "do not infer the SAWF service class capability from this bit"]
    pub fn vdev_latency_advertised(services: &Services) -> bool {
        services.contains(VDEV_LATENCY_SERVICE)
    }
}

/// Exact original association selected by the existing shared routing owner.
///
/// Shared interface/peer incarnations may not be the same namespace as the
/// firmware registry. The owner joins them once during association and
/// retains this binding with the original operation until terminal handling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Original live link selected for programming.
    pub route: Resolved,
    /// Original shared service-policy interface incarnation.
    pub interface: NonZeroU64,
    /// Original shared service-policy peer incarnation.
    pub peer: NonZeroU64,
}

impl Binding {
    fn check(
        self,
        qualification: Qualification,
        registry: &Registry<'_>,
        entry: EntryView,
    ) -> Result<ClassId, Error> {
        if qualification.boot != self.route.boot
            || registry.live_link(self.route.link)? != self.route
            || !registry.associated(self.route.link)?
            || entry.flow.interface != self.interface
            || entry.flow.peer != self.peer
        {
            return Err(Error::Identity);
        }
        let Delegation::Firmware { class } = entry.delegation else {
            return Err(Error::Policy);
        };
        if entry.flow.tid.get() >= 8 {
            return Err(Error::Field);
        }
        ClassId::new(class).ok_or(Error::Field)
    }
}

/// Optional class-only fields not owned by shared per-flow admission.
///
/// None follows the stock wire's field-specific unset representation.
/// Rate fields are already in the explicitly qualified wire units.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Extras {
    /// Optional maximum rate in qualified class units.
    pub maximum_rate: Option<NonZeroU32>,
    /// Optional lifetime in qualified firmware wire units, independent of queue age.
    pub lifetime_wire: Option<NonZeroU32>,
    /// Optional firmware scheduler priority (0..=127).
    pub priority: Option<u8>,
    /// Maximum loss field in the stock wire's native units.
    pub loss: u32,
    /// Qualified four-bit disabled-scheduler mask.
    pub disabled_schedulers: u8,
}

fn scale_exact(value: u64, unit: NonZeroU32) -> Result<u32, Error> {
    let divisor = u64::from(unit.get());
    if !value.is_multiple_of(divisor) {
        return Err(Error::Field);
    }
    u32::try_from(value / divisor).map_err(|_| Error::Field)
}

fn time_ms(value: Option<NonZeroU32>) -> Result<u32, Error> {
    value.map_or(Ok(u32::MAX), |value| {
        if !value.get().is_multiple_of(1000) || value.get() / 1000 > MAX_TIME {
            Err(Error::Field)
        } else {
            Ok(value.get() / 1000)
        }
    })
}

fn write_words(words: &[u32], limit: usize, out: &mut [u8]) -> Result<usize, Error> {
    let bytes = words.len() * 4;
    if bytes > limit || bytes > out.len() {
        return Err(Error::Length);
    }
    for (word, dest) in words.iter().zip(out[..bytes].as_chunks_mut::<4>().0) {
        *dest = word.to_le_bytes();
    }
    Ok(bytes)
}

/// Validated class configuration projected from the existing admission owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Class {
    id: ClassId,
    tid: Tid,
    contract: Contract,
    words: [u32; CLASS_BYTES / 4],
}

impl Class {
    /// Project the original installing service contract without stock host
    /// rate inflation or heuristic TID reassignment.
    ///
    /// The caller reserves this SoC-global class exclusively or establishes
    /// identical configuration for all consumers before programming.
    ///
    /// # Errors
    /// Unqualified ABI, stale binding, wrong policy phase or field extent.
    pub fn project(
        qualification: Qualification,
        registry: &Registry<'_>,
        binding: Binding,
        entry: EntryView,
        extras: Extras,
    ) -> Result<Self, Error> {
        if !qualification.classes {
            return Err(Error::Unsupported);
        }
        let id = binding.check(qualification, registry, entry)?;
        if entry.phase != Phase::Installing {
            return Err(Error::Policy);
        }
        let targets = entry.desired.targets();
        let minimum_rate = scale_exact(targets.minimum_bps, qualification.units.class_rate_bps)?;
        let maximum_rate = extras.maximum_rate.map_or(u32::MAX, NonZeroU32::get);
        let burst = targets.burst_bytes.map_or(0, NonZeroU32::get);
        let lifetime = extras.lifetime_wire.map_or(0, NonZeroU32::get);
        if minimum_rate > MAX_RATE
            || extras
                .maximum_rate
                .is_some_and(|max| max.get() > MAX_RATE || max.get() < minimum_rate)
            || burst > MAX_BURST
            || lifetime > MAX_TIME
            || extras.priority.is_some_and(|priority| priority > 127)
            || extras.loss > MAX_TIME
            || extras.disabled_schedulers > 15
        {
            return Err(Error::Field);
        }
        let words = [
            0x49001,
            0x040a_0038,
            id.wire(),
            minimum_rate,
            maximum_rate,
            burst,
            time_ms(targets.interval_us)?,
            time_ms(targets.delay_us)?,
            lifetime,
            extras.priority.map_or(u32::MAX, u32::from),
            u32::from(entry.flow.tid.get()),
            extras.loss,
            u32::from(extras.disabled_schedulers),
            // Stock encoder does not initialize these newer extension
            // fields. Explicitly select zero rather than leaking memory.
            0,
            0,
            0,
        ];
        Ok(Self {
            id,
            tid: entry.flow.tid,
            contract: entry.desired,
            words,
        })
    }

    /// Class identity of the desired firmware configuration.
    #[must_use = "use the original class identity"]
    pub const fn id(self) -> ClassId {
        self.id
    }

    /// Requested classified TID, not an observed firmware assignment.
    #[must_use = "preserve shared MAC classification"]
    pub const fn tid(self) -> Tid {
        self.tid
    }

    /// Desired traffic envelope, not accepted or observed performance.
    #[must_use = "retain desired and accepted contracts separately"]
    pub const fn requested(self) -> Contract {
        self.contract
    }

    /// Encode the complete command atomically.
    ///
    /// # Errors
    /// Output or negotiated message extent is insufficient.
    pub fn encode(self, limit: usize, out: &mut [u8]) -> Result<usize, Error> {
        write_words(&self.words, limit, out)
    }
}

/// Disable a SoC-wide class after the existing class owner has retired every
/// consumer. Removing one peer/TID is not permission to disable the class.
///
/// # Errors
/// Unqualified class ABI or insufficient output/negotiated extent.
pub fn disable(
    qualification: Qualification,
    class: ClassId,
    limit: usize,
    out: &mut [u8],
) -> Result<usize, Error> {
    if !qualification.classes {
        return Err(Error::Unsupported);
    }
    write_words(&[0x49002, 0x040b_0004, class.wire()], limit, out)
}

/// Direction of the original relative uplink service change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delta {
    /// Add one admitted service requirement.
    Add,
    /// Subtract the exact previously installed requirement.
    Subtract,
}

/// Original relative uplink service command.
///
/// Keep this value with the original admitted operation; a retry after
/// uncertain publication could add or subtract twice. Fence or reconcile instead.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerLatency {
    words: [u32; LATENCY_BYTES / 4],
}

impl PeerLatency {
    /// Project the actual admitted uplink service requirement.
    ///
    /// Add uses the desired installing envelope; subtract requires the
    /// previously accepted envelope on the original removing entry. The
    /// original owner must retain the exact add projection if firmware
    /// acceptance is uncertain, and cannot invent a removal amount.
    ///
    /// # Errors
    /// Unqualified feature/boot, stale association, invalid phase or units.
    pub fn project(
        qualification: Qualification,
        registry: &Registry<'_>,
        binding: Binding,
        entry: EntryView,
        delta: Delta,
    ) -> Result<Self, Error> {
        if !qualification.peer_latency {
            return Err(Error::Unsupported);
        }
        binding.check(qualification, registry, entry)?;
        let contract = match (delta, entry.phase) {
            (Delta::Add, Phase::Installing) => entry.desired,
            (Delta::Subtract, Phase::Removing) => entry.accepted.ok_or(Error::Policy)?,
            _ => return Err(Error::Policy),
        };
        let targets = contract.targets();
        let units = qualification.units;
        let interval = scale_exact(
            u64::from(targets.interval_us.map_or(0, NonZeroU32::get)),
            units.peer_interval_us,
        )?;
        let delay = scale_exact(
            u64::from(targets.delay_us.map_or(0, NonZeroU32::get)),
            units.peer_delay_us,
        )?;
        let rate = scale_exact(targets.minimum_bps, units.peer_rate_bps)?;
        let burst = targets.burst_bytes.map_or(0, NonZeroU32::get);
        // Target latency paths retain delay and throughput as halfwords.
        if delay > u32::from(u16::MAX)
            || rate > u32::from(u16::MAX)
            || burst > units.peer_burst_max.get()
            || interval > u32::from(u16::MAX)
        {
            return Err(Error::Field);
        }
        let [mac0, mac1, mac2, mac3, mac4, mac5] = binding.route.spec.address;
        let ac = match Ac::from_tid(entry.flow.tid) {
            Ac::BestEffort => 0,
            Ac::Background => 1,
            Ac::Video => 2,
            Ac::Voice => 3,
        };
        let change = match delta {
            Delta::Add => 1,
            Delta::Subtract => 2,
        };
        let flags =
            u32::from(entry.flow.tid.get()) | (ac << 8) | (1 << 11) | (change << 12) | (1 << 20);
        Ok(Self {
            words: [
                0x47002,
                0x03b9_0004,
                binding.route.spec.vif.radio.firmware_pdev,
                0x0012_0024,
                0x03ba_0020,
                u32::from_le_bytes([mac0, mac1, mac2, mac3]),
                u32::from_le_bytes([mac4, mac5, 0, 0]),
                interval,
                burst,
                delay,
                0,
                rate,
                flags,
            ],
        })
    }

    /// Encode a single relative change, including the WMI header.
    ///
    /// # Errors
    /// Output or negotiated extent is insufficient.
    pub fn encode(self, limit: usize, out: &mut [u8]) -> Result<usize, Error> {
        write_words(&self.words, limit, out)
    }
}

/// Default queue mapping command. Unlike shared policy, this command has
/// peer-wide class semantics, not an arbitrary independent TID selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueCommand {
    /// Map the class to the firmware's default queues for the peer.
    Map,
    /// Unmap this exact class from the peer's default queues.
    Unmap,
    /// Query selected TIDs (bitmask 0..7), without changing mapping.
    Report(u8),
}

/// Encode a default-queue operation against the original live peer.
///
/// The owner serializes peer-wide mapping and must retain the original
/// operation across the report. An arbitrary firmware peer ID, broadcast
/// unmap, or a stale peer slot is not accepted.
///
/// # Errors
/// Unqualified queues, foreign association, wrong phase or short output.
pub fn queue_command(
    qualification: Qualification,
    registry: &Registry<'_>,
    binding: Binding,
    entry: EntryView,
    command: QueueCommand,
    limit: usize,
    out: &mut [u8],
) -> Result<usize, Error> {
    if !qualification.queues {
        return Err(Error::Unsupported);
    }
    let class = binding.check(qualification, registry, entry)?;
    let peer = u32::from(binding.route.peer.peer) << 16;
    match command {
        QueueCommand::Map if entry.phase == Phase::Installing => {
            write_words(&[peer | class.wire() << 8 | 0x1c], limit, out)
        }
        QueueCommand::Unmap if entry.phase == Phase::Removing => {
            write_words(&[peer | class.wire() << 8 | 0x1d], limit, out)
        }
        QueueCommand::Report(mask) if mask != 0 => {
            write_words(&[peer | u32::from(mask) << 8 | 0x1e, 0], limit, out)
        }
        _ => Err(Error::Policy),
    }
}

/// A single observed default queue's service class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mapping {
    /// Firmware reports its unmapped sentinel (0xff).
    Unmapped,
    /// Firmware reports a valid class index.
    Mapped(ClassId),
}

/// Parsed default-queue map report. Missing TIDs are not reported as unmapped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    peer: u16,
    entries: [Option<Mapping>; 8],
}

impl Report {
    /// Parse a complete stock HTT T2H 0x2d payload, without HTC framing.
    ///
    /// # Errors
    /// Truncated, wrong message type, duplicate TID or invalid class/index.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let (words, tail) = bytes.as_chunks::<4>();
        let [header, records @ ..] = words else {
            return Err(Error::Length);
        };
        if !tail.is_empty() || header[0] != 0x2d || records.len() > 8 {
            return Err(Error::Report);
        }
        let peer = u16::from_le_bytes([header[2], header[3]]);
        let mut entries = [None; 8];
        for record in records {
            let slot = entries
                .get_mut(usize::from(record[0]))
                .ok_or(Error::Report)?;
            let mapping = if record[1] == u8::MAX {
                Mapping::Unmapped
            } else {
                let id = NonZeroU32::MIN.saturating_add(u32::from(record[1]));
                Mapping::Mapped(ClassId::new(id).ok_or(Error::Report)?)
            };
            if slot.replace(mapping).is_some() {
                return Err(Error::Report);
            }
        }
        Ok(Self { peer, entries })
    }

    /// Firmware peer selector, not an association incarnation.
    #[must_use = "correlate with the original query and boot"]
    pub const fn peer(self) -> u16 {
        self.peer
    }

    /// Complete observation only if all eight TIDs were reported.
    #[must_use = "missing records are not an unmapped sentinel"]
    pub fn complete(self) -> Option<[Mapping; 8]> {
        let mut complete = [Mapping::Unmapped; 8];
        for (out, observed) in complete.iter_mut().zip(self.entries) {
            *out = observed?;
        }
        Some(complete)
    }

    /// Observe the mapping for the original shared flow.
    ///
    /// The transport owner must correlate this report to the original
    /// serialized peer query and drain old reports before peer reuse.
    /// This does not confirm class programming, contract acceptance,
    /// queue delay or goodput; those require independent evidence.
    ///
    /// # Errors
    /// Unqualified queues, mismatched original peer or invalid shared flow.
    pub fn observe(
        self,
        source: BootIdentity,
        qualification: Qualification,
        registry: &Registry<'_>,
        binding: Binding,
        entry: EntryView,
    ) -> Result<Option<Mapping>, Error> {
        if !qualification.queues {
            return Err(Error::Unsupported);
        }
        binding.check(qualification, registry, entry)?;
        if source != qualification.boot || binding.route.peer.peer != self.peer {
            return Err(Error::Identity);
        }
        Ok(self.entries[usize::from(entry.flow.tid.get())])
    }
}

/// Borrowed queue-index to queue-type capability table from WMI EXT2.
///
/// This is a raw firmware observation. Queue type, index, and reserved bytes
/// do not by themselves establish a host queue layout or admission authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueTypes<'a>(&'a [[u8; 8]]);

impl<'a> QueueTypes<'a> {
    /// Decode the typed, densely indexed array, preserving the original bytes.
    ///
    /// # Errors
    /// Rejects wrong array and record tags, lengths, and out-of-order indices.
    pub fn parse(array: Tlv<'a>) -> Result<Self, Error> {
        if array.tag != Tag::ARRAY_STRUCT {
            return Err(Error::Report);
        }
        let (records, tail) = array.value.as_chunks::<8>();
        if !tail.is_empty() || records.len() > 256 {
            return Err(Error::Length);
        }
        for (index, record) in records.iter().enumerate() {
            if u16::from_le_bytes([record[0], record[1]]) != 4
                || Tag(u16::from_le_bytes([record[2], record[3]])) != QUEUE_TYPE_TAG
                || usize::from(record[4]) != index
            {
                return Err(Error::Report);
            }
        }
        Ok(Self(records))
    }

    /// Locate the table in the stock EXT2 positional layout (field eight).
    ///
    /// A missing or empty table is not affirmative capability evidence.
    /// The caller must qualify this positional layout for the original boot.
    ///
    /// # Errors
    /// A present field with incorrect tags, lengths, or indices is malformed.
    pub fn from_stock_ext2(extension: Extension2<'a>) -> Result<Option<Self>, Error> {
        let Some(array) = extension.message.tlvs.iter().nth(8) else {
            return Ok(None);
        };
        let table = Self::parse(array)?;
        Ok((!table.0.is_empty()).then_some(table))
    }

    /// Original complete records, including reserved upper halfwords.
    #[must_use = "retain original firmware capability evidence"]
    pub const fn records(self) -> &'a [[u8; 8]] {
        self.0
    }

    /// Firmware queue type at the advertised index, without interpretation.
    #[must_use = "do not invent a type for an absent index"]
    pub fn queue_type(self, index: u8) -> Option<u8> {
        self.0.get(usize::from(index)).map(|record| record[5])
    }
}

/// Original firmware queue-index encoding, selected by qualified boot profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueLayout {
    /// Queue group in bits 11..14 of the second HTT word.
    Group,
    /// Two-bit group and one-bit bank in bits 8..10.
    Banked,
}

/// Firmware-observed dynamic MSDU queue mapping (not a service-class receipt).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DynamicMap {
    peer: u16,
    /// Original two HTT words, including fields not yet interpreted.
    pub raw: [u32; 2],
    /// Original firmware queue type (2 or 3 for service queues).
    pub queue_type: u8,
    /// Firmware-assigned TID, which can differ from host classification.
    pub mapped_tid: Tid,
    /// Host queue index including the default queue range.
    pub host_queue: u8,
}

impl DynamicMap {
    /// Decode the recovered two-word prefix of HTT T2H 0x2e.
    ///
    /// The caller retains any additional firmware payload separately. The
    /// queue layout is independently qualified for the source boot; neither
    /// layout can be inferred from a queue number alone.
    ///
    /// # Errors
    /// Truncated prefix, incorrect type, invalid TID or queue group.
    pub fn parse(layout: QueueLayout, bytes: &[u8]) -> Result<Self, Error> {
        let (words, _) = bytes.as_chunks::<4>();
        let [header, info, ..] = words else {
            return Err(Error::Length);
        };
        if header[0] != 0x2e || !matches!(header[1], 2 | 3) {
            return Err(Error::Report);
        }
        let info = u32::from_le_bytes(*info);
        let host_tid = ((info >> 4) & 0xf) as u8;
        let mapped_tid = (info & 0xf) as u8;
        let group = u8::try_from(match layout {
            QueueLayout::Group => (info >> 11) & 0xf,
            QueueLayout::Banked => (((info >> 8) & 3) << 1) | ((info >> 10) & 1),
        })
        .map_err(|_| Error::Report)?;
        // The native service queue inventory has sixteen slots, 16..31.
        // Do not turn default queues or unrepresentable indices into slots.
        if host_tid >= 8 || mapped_tid >= 8 || !matches!(group, 2 | 3) {
            return Err(Error::Report);
        }
        Ok(Self {
            peer: u16::from_le_bytes([header[2], header[3]]),
            raw: [u32::from_le_bytes(*header), info],
            queue_type: header[1],
            mapped_tid: Tid::new(mapped_tid).ok_or(Error::Report)?,
            host_queue: host_tid + group * 8,
        })
    }

    /// Firmware peer selector, not a peer incarnation.
    #[must_use = "correlate within the original producer and peer lifecycle"]
    pub const fn peer(self) -> u16 {
        self.peer
    }

    /// Compact physical queue geometry, without host class ownership.
    #[must_use = "retain the original firmware queue type and remapped TID"]
    pub const fn geometry(self) -> DynamicGeometry {
        DynamicGeometry {
            queue_type: self.queue_type,
            mapped_tid: self.mapped_tid,
        }
    }

    /// Bind an observation to its original live peer and shared flow.
    ///
    /// The original association owner must have established the selected
    /// queue layout, correlated the event, and fenced earlier peer epochs.
    /// The event carries no class ID; it cannot establish one.
    ///
    /// # Errors
    /// Unqualified feature or stale/foreign association.
    pub fn observe(
        self,
        source: BootIdentity,
        qualification: Qualification,
        registry: &Registry<'_>,
        binding: Binding,
        entry: EntryView,
    ) -> Result<Self, Error> {
        if !qualification.queues {
            return Err(Error::Unsupported);
        }
        binding.check(qualification, registry, entry)?;
        if source != qualification.boot
            || self.peer != binding.route.peer.peer
            || self.host_queue % 8 != entry.flow.tid.get()
        {
            return Err(Error::Identity);
        }
        Ok(self)
    }
}

/// Firmware-observed physical queue geometry. A separate host allocation
/// associates this slot with an actual class and shared policy ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DynamicGeometry {
    /// Queue type in the firmware notification.
    pub queue_type: u8,
    /// Firmware queue TID, distinct from the descriptor host selector.
    pub mapped_tid: Tid,
}

/// Compact per-link mapping inventory. Zero is unknown, 255 is a conflicting
/// unsequenced observation. A slot never becomes valid again within this
/// original peer incarnation after a conflict.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DynamicQueues {
    layout: Option<(QueueLayout, dynamic_owner::TidRouting)>,
    entries: [u8; 16],
    // A conflicting geometry cannot be reassigned to a new host selector
    // even after the original selector has been quarantined.
    poisoned: u16,
}

impl DynamicQueues {
    pub(crate) const EMPTY: Self = Self {
        layout: None,
        entries: [0; 16],
        poisoned: 0,
    };

    const fn geometry_bit(encoded: u8) -> u16 {
        if encoded >= 1 && encoded <= 16 {
            1 << (encoded - 1)
        } else {
            0
        }
    }

    pub(crate) fn record(
        &mut self,
        profile: dynamic_owner::Profile,
        mapping: DynamicMap,
    ) -> Result<(), Error> {
        let layout = (profile.layout, profile.tid_routing);
        if self.layout.is_some_and(|actual| actual != layout) {
            return Err(Error::Identity);
        }
        let index = usize::from(mapping.host_queue.checked_sub(16).ok_or(Error::Field)?);
        let previous = *self.entries.get(index).ok_or(Error::Field)?;
        let encoded = 1 + mapping.mapped_tid.get() + (mapping.queue_type - 2) * 8;
        let bit = Self::geometry_bit(encoded);
        self.layout = Some(layout);
        // Both directions must be stable: host selector -> firmware
        // geometry and firmware (type, TID) -> host selector.
        let alias = self
            .entries
            .iter()
            .enumerate()
            .any(|(i, value)| i != index && *value == encoded);
        if (previous != 0 && previous != encoded) || alias || self.poisoned & bit != 0 {
            self.poisoned |= bit | Self::geometry_bit(previous);
            self.entries[index] = u8::MAX;
            return Err(Error::Report);
        }
        self.entries[index] = encoded;
        Ok(())
    }

    pub(crate) fn get(
        &self,
        profile: dynamic_owner::Profile,
        host_queue: u8,
    ) -> Option<DynamicGeometry> {
        if self.layout != Some((profile.layout, profile.tid_routing)) {
            return None;
        }
        let index = usize::from(host_queue.checked_sub(16)?);
        let value = *self.entries.get(index)?;
        let bit = Self::geometry_bit(value);
        if bit == 0 || self.poisoned & bit != 0 {
            return None;
        }
        let encoded = value - 1;
        Some(DynamicGeometry {
            queue_type: 2 + encoded / 8,
            mapped_tid: Tid::new(encoded % 8)?,
        })
    }
}

/// Independent physical queue dependencies on the original peer. Default
/// programming and dynamic host allocation can coexist on distinct flows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QueueKind {
    Default,
    Dynamic,
}

impl QueueKind {
    pub(crate) const fn bit(self) -> u8 {
        match self {
            Self::Default => 1,
            Self::Dynamic => 2,
        }
    }
}
