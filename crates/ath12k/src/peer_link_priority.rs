// SPDX-License-Identifier: GPL-2.0-only
//! Qualcomm peer TID mapping and link priority command.
//!
//! The peer registry and shared TTLM authority retain ownership. This
//! fixed-topology projection does not migrate packets or certify a route.

pub mod observation;

use crate::{
    peer::{self, LinkId, Registry, Resolved},
    vdev::TxConfig,
    wmi_vdev::Kind,
};
use core::num::NonZeroU64;
use wireless_mac80211::{
    link_reconfiguration::{self, Id, LinkState, Mld},
    runtime::tx::DrainedPeer,
    tid_link::{self, Authority, Direction, Eligibility, Revision, TIDS, TimeWindow},
};

/// Qualified peer mapping/link-control WMI command, not the equal-ID event.
pub const COMMAND: u32 = 0x48005;
/// Advertised TID-to-link mapping support (not optional link control).
pub const MAPPING_SERVICE: u16 = 379;
/// Actual target tuple-processing limit, despite five wire positions.
pub const MAX_LINKS: usize = 4;
/// Maximum complete command including the WMI header.
pub const MAX_BYTES: usize = 220;

/// Rejected policy projection or command encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Incomplete, replaced or unrelated peer/association binding.
    Identity,
    /// Duplicate or unrepresentable firmware link identity.
    Topology,
    /// Tuple or preference would violate existing logical eligibility.
    Policy,
    /// Static programming cannot replace a scheduled timed map.
    Timed,
    /// Firmware programming cannot replace an outstanding negotiation.
    Negotiating,
    /// An original cohort ingress lock is contended; retry without retiring the reservation.
    Contended,
    /// Requested operation lacks the necessary firmware capability.
    Unsupported,
    /// Output or negotiated command limit is too small.
    Length,
    /// Existing peer registry rejected the live lookup.
    Peer(peer::Error),
    /// Shared TTLM authority rejected the requested snapshot.
    Mapping(tid_link::Error),
}

impl From<peer::Error> for Error {
    fn from(value: peer::Error) -> Self {
        Self::Peer(value)
    }
}

impl From<tid_link::Error> for Error {
    fn from(value: tid_link::Error) -> Self {
        Self::Mapping(value)
    }
}

/// Caller-resolved join between the original firmware and shared link owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Exact live peer route, not a numeric firmware peer ID alone.
    pub route: Resolved,
    /// Exact shared association and IEEE link incarnation.
    pub shared: Id,
}

/// Whether to change the firmware's per-peer TID mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Maps {
    /// Leave existing TID maps untouched; only program link control.
    Keep,
    /// Project the current stable shared TTLM map.
    ///
    /// The caller serializes the existing negotiated-map owner and
    /// guarantees no outstanding negotiation. Scheduled maps are rejected;
    /// their timer/acknowledgement lifecycle belongs to the shared owner.
    StaticCurrent,
}

/// Whether to write the optional link-control record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    /// Preserve existing firmware tuple and preferred-link policy.
    Keep,
    /// Explicitly replace both optional controls, including disable.
    Configure {
        /// Nonempty tuple in IEEE link-number space; None disables it.
        tuple: Option<u16>,
        /// Preferred-link timeouts in firmware AC order; None disables it.
        preferred_timeout_ms: Option<[u16; 4]>,
    },
}

impl Control {
    const fn tuple(self) -> Option<u16> {
        match self {
            Self::Configure { tuple, .. } => tuple,
            Self::Keep => None,
        }
    }

    const fn timeouts(self) -> Option<[u16; 4]> {
        match self {
            Self::Configure {
                preferred_timeout_ms,
                ..
            } => preferred_timeout_ms,
            Self::Keep => None,
        }
    }
}

/// Complete fixed-topology scheduling request, not a publication permit.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Original live link receiving the command.
    pub target: LinkId,
    /// Every live link of the station exactly once, in requested priority order.
    pub order: &'a [Binding],
    /// Local TX direction relative to the AP MLD (not Both).
    pub direction: Direction,
    /// Preserve or explicitly configure the optional scheduling controls.
    pub control: Control,
    /// Whether to project static current TID maps.
    pub maps: Maps,
}

/// Original shared topology, mapping authority and requested wire projection.
#[derive(Debug)]
pub struct Projection<'a> {
    /// Original association owner.
    pub association: &'a link_reconfiguration::Authority,
    /// Original per-peer mapping owner.
    pub mapping: &'a mut tid_link::Authority,
    /// Exact requested peer command.
    pub request: Request<'a>,
    /// Current link clock windows.
    pub times: &'a [tid_link::TimeWindow],
}

/// Original shared topology, mapping and drained TX/key owners held
/// through the actual CE doorbell. The caller separately joins hardware
/// crypto/PN, RX and physical producer fences.
#[derive(Clone, Copy, Debug)]
pub struct Publication<'a> {
    /// Original live association owner.
    pub association: &'a link_reconfiguration::Authority,
    /// Original peer mapping owner.
    pub mapping: &'a tid_link::Authority,
    /// Borrowed drain of the original shared scheduler, peer and MLME.
    pub drained: &'a DrainedPeer<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LinkStamp {
    link: LinkId,
    serial: u64,
    shared_number: u8,
    shared_lifetime: NonZeroU64,
}

/// Requested wire projection with the original routing and mapping identity.
/// It does not report firmware completion or actual multicast selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Encoded {
    target: Resolved,
    revision: Revision,
    bytes: usize,
    control: Control,
    direction: Direction,
    mld: Mld,
    links: [Option<LinkStamp>; MAX_LINKS],
}

impl Encoded {
    /// Exact original peer route.
    #[must_use = "the destination identifies the original firmware owner"]
    pub const fn target(&self) -> Resolved {
        self.target
    }

    /// Shared TTLM revision used to construct the request.
    #[must_use = "the revision identifies the projected mapping"]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Number of initialized bytes, including the WMI header.
    #[must_use = "only the initialized extent is valid for publication"]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// Whether the command writes the separately qualified optional control.
    #[must_use = "mapping support alone does not qualify link-control writes"]
    pub const fn control(&self) -> Control {
        self.control
    }

    /// Revalidate the original projection at the actual publication boundary.
    ///
    /// The caller must retain serialization of both owners through publication.
    /// This does not certify RF, key/BA quiescence or firmware completion.
    /// # Errors
    /// A mapping, link incarnation, peer lifecycle or topology has changed.
    pub fn revalidate(&self, registry: &Registry<'_>, authority: &Authority) -> Result<(), Error> {
        if authority.revision() != self.revision {
            return Err(Error::Identity);
        }
        self.revalidate_peers(registry)
    }

    pub(crate) fn revalidate_peers(&self, registry: &Registry<'_>) -> Result<(), Error> {
        if registry.live_link(self.target.link)? != self.target {
            return Err(Error::Identity);
        }
        let mut count = 0;
        let mut exact = true;
        registry.visit_live_links(self.target.station, |route| {
            count += 1;
            exact &= self.links.iter().flatten().any(|stamp| {
                stamp.link == route.link && registry.tx_revision(route.link) == Ok(stamp.serial)
            });
        })?;
        if !exact || count != self.links.iter().flatten().count() {
            return Err(Error::Identity);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Topology {
    target: Resolved,
    ieee_mask: u16,
    priority: [u32; 5],
    tuple: u32,
    links: [Option<LinkStamp>; MAX_LINKS],
    mld: Mld,
}

impl Topology {
    fn check(
        request: Request<'_>,
        registry: &Registry<'_>,
        revision: Revision,
    ) -> Result<Self, Error> {
        let first = request.order.first().ok_or(Error::Topology)?;
        if request.order.len() > MAX_LINKS || request.direction == Direction::Both {
            return Err(Error::Topology);
        }
        let target = registry.live_link(request.target)?;
        if target.mld.is_none()
            || first.shared.mld.peer != revision.association()
            || first.shared.mld.remote.bytes() != registry.station_address(target.station)?
        {
            return Err(Error::Identity);
        }
        let mut ieee_mask = 0u16;
        let mut hardware_mask = 0u8;
        let mut priority = [0; 5];
        let mut tuple = 0u32;
        let mut target_found = false;
        let mut links = [None; MAX_LINKS];
        for (index, binding) in request.order.iter().enumerate() {
            let route = binding.route;
            if registry.live_link(route.link)? != route
                || route.station != target.station
                || route.mld != target.mld
                || binding.shared.mld != first.shared.mld
                || binding.shared.number != route.spec.ieee_link
            {
                return Err(Error::Identity);
            }
            if binding.shared.number >= 15 || route.spec.hardware_link >= 7 {
                return Err(Error::Topology);
            }
            let ieee = 1u16 << binding.shared.number;
            let hardware = 1u8 << route.spec.hardware_link;
            if ieee_mask & ieee != 0 || hardware_mask & hardware != 0 {
                return Err(Error::Topology);
            }
            ieee_mask |= ieee;
            hardware_mask |= hardware;
            priority[index] = u32::from(route.spec.hardware_link);
            links[index] = Some(LinkStamp {
                link: route.link,
                serial: registry.tx_revision(route.link)?,
                shared_number: binding.shared.number,
                shared_lifetime: binding.shared.lifetime,
            });
            if request.control.tuple().is_some_and(|mask| mask & ieee != 0) {
                tuple |= 1u32 << index;
            }
            target_found |= route == target;
        }
        let mut inventory = 0;
        let mut exact = true;
        registry.visit_live_links(target.station, |route| {
            inventory += 1;
            exact &= request.order.iter().any(|binding| binding.route == route);
        })?;
        if !exact
            || inventory != request.order.len()
            || !target_found
            || target.spec.vif.radio.firmware_pdev > 1
        {
            return Err(Error::Identity);
        }
        if request
            .control
            .tuple()
            .is_some_and(|mask| mask == 0 || mask & !ieee_mask != 0)
        {
            return Err(Error::Policy);
        }
        Ok(Self {
            target,
            ieee_mask,
            priority,
            tuple,
            links,
            mld: first.shared.mld,
        })
    }

    fn map(
        &self,
        request: Request<'_>,
        eligible: &Eligibility,
        revision: Revision,
    ) -> Result<u8, Error> {
        if eligible.revision() != revision {
            return Err(Error::Identity);
        }
        for number in 0..15 {
            let original = request
                .order
                .iter()
                .find(|binding| binding.shared.number == number);
            if eligible.incarnation(number) != original.map(|binding| binding.shared.lifetime) {
                return Err(Error::Identity);
            }
        }
        let live = eligible.live();
        let resident = eligible.resident();
        if live & !self.ieee_mask != 0 || resident & !live != 0 {
            return Err(Error::Identity);
        }
        if eligible.direction() == request.direction
            && let Some(tuple) = request.control.tuple()
            && (tuple & live == 0 || (resident != 0 && tuple & resident == 0))
        {
            return Err(Error::Policy);
        }
        if request.maps == Maps::StaticCurrent && live == 0 {
            return Err(Error::Policy);
        }
        let mut hardware = 0;
        for binding in request.order {
            if live & (1u16 << binding.shared.number) != 0 {
                hardware |= 1u8 << binding.route.spec.hardware_link;
            }
        }
        Ok(hardware)
    }
}

fn current_maps(
    topology: &Topology,
    request: Request<'_>,
    authority: &mut Authority,
    times: &[TimeWindow],
    revision: Revision,
) -> Result<[[u8; TIDS]; 2], Error> {
    if request.maps == Maps::StaticCurrent || request.control.tuple().is_some() {
        if authority.pending().is_some() {
            return Err(Error::Negotiating);
        }
        if authority.deadlines().iter().any(Option::is_some) {
            return Err(Error::Timed);
        }
    }
    let mut maps = [[0; TIDS]; 2];
    for (direction, masks) in [Direction::Downlink, Direction::Uplink]
        .into_iter()
        .zip(&mut maps)
    {
        for (tid, mask) in (0u8..8).zip(masks) {
            let eligible = authority.eligibility(direction, tid, times)?;
            *mask = topology.map(request, &eligible, revision)?;
        }
    }
    Ok(maps)
}

fn write_words(out: &mut [u8], words: impl IntoIterator<Item = u32>) {
    for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *dst = word.to_le_bytes();
    }
}

fn mapping_words(maps: [[u8; TIDS]; 2], mode: Maps) -> ([u32; 32], usize) {
    let mut words = [0; 32];
    if mode == Maps::Keep {
        return (words, 0);
    }
    let same = maps[0] == maps[1];
    let groups = if same { 1 } else { 2 };
    for (index, (mask, record)) in (0u32..).zip(
        maps.into_iter()
            .take(groups)
            .flatten()
            .zip(words.as_chunks_mut::<2>().0.iter_mut()),
    ) {
        let direction = if same { 2 } else { index / 8 };
        let tid = index % 8;
        // The target consumes the low eight mask bits in its hardware-link
        // domain, not the on-air IEEE mask; default flag is clear.
        let control = direction * 32 + tid;
        *record = [0x043b_0004, control | (u32::from(mask) << 8)];
    }
    (words, groups * TIDS * 2)
}

/// Project the shared current mapping and policy at the publication boundary.
///
/// Caller retains the registry/TTLM/routing serialization through command
/// publication and qualifies the target service, fixed topology and absence
/// of incompatible in-flight TX/BA/key work. This sends no command itself.
///
/// # Errors
/// Wrong or incomplete topology, stale mapping, incompatible tuple, timed
/// mapping, invalid target or insufficient command capacity. Output is
/// unchanged on error. TTLM's own time observations remain authoritative.
pub fn encode(
    request: Request<'_>,
    registry: &Registry<'_>,
    authority: &mut Authority,
    times: &[TimeWindow],
    max_message: usize,
    out: &mut [u8],
) -> Result<Encoded, Error> {
    if request.maps == Maps::Keep && request.control == Control::Keep {
        return Err(Error::Policy);
    }
    let revision = authority.revision();
    let topology = Topology::check(request, registry, revision)?;
    let maps = current_maps(&topology, request, authority, times, revision)?;
    let (records, record_words) = mapping_words(maps, request.maps);
    let control_bytes = if request.control == Control::Keep {
        0u8
    } else {
        52
    };
    let bytes = 40 + usize::from(control_bytes) + record_words * 4;
    if bytes > max_message || bytes > out.len() {
        return Err(Error::Length);
    }
    let [first, second, third, fourth, fifth, sixth] = topology.target.spec.address;
    let flags = u32::from(request.control.tuple().is_some())
        | (u32::from(request.control.timeouts().is_some()) << 1);
    let count = u32::try_from(request.order.len()).map_err(|_| Error::Topology)?;
    let array_bytes = u32::try_from(record_words * 4).map_err(|_| Error::Length)?;
    let header = [
        COMMAND,
        0x043c_0014,
        topology.target.spec.vif.radio.firmware_pdev,
        u32::from_le_bytes([first, second, third, fourth]),
        u32::from(u16::from_le_bytes([fifth, sixth])),
        0, // untimed map switch
        0, // untimed expected duration
        0x0012_0000 | array_bytes,
    ];
    let control_header = [0x0012_0000, 0x0012_0000 | u32::from(control_bytes)];
    let control_words = [0x048f_0030, flags, count]
        .into_iter()
        .chain(topology.priority)
        .chain([topology.tuple])
        .chain(request.control.timeouts().unwrap_or([0; 4]).map(u32::from));
    write_words(
        &mut out[..bytes],
        header
            .into_iter()
            .chain(records[..record_words].iter().copied())
            .chain(control_header)
            .chain(control_words.take(usize::from(control_bytes) / 4)),
    );
    Ok(Encoded {
        target: topology.target,
        revision,
        bytes,
        control: request.control,
        direction: request.direction,
        mld: topology.mld,
        links: topology.links,
    })
}

/// Original committed VDEV observed under its transport serialization.
/// The group adapter must retain the shared peer lock from cohort capture
/// through the actual command publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VifEvidence {
    link: LinkId,
    config: TxConfig,
    primary_mhz: u32,
}

impl VifEvidence {
    pub(crate) const fn new(link: LinkId, config: TxConfig, primary_mhz: u32) -> Self {
        Self {
            link,
            config,
            primary_mhz,
        }
    }

    pub(crate) const fn revision(self) -> u64 {
        self.config.revision()
    }
}

impl Encoded {
    /// Resolve every original live link against the shared association and
    /// committed VDEV owners, independently of numeric firmware IDs.
    /// # Errors
    /// A topology transition, wrong association, incomplete VDEV cohort or
    /// missing original association completion.
    pub(crate) fn vif_revisions(
        &self,
        association: &link_reconfiguration::Authority,
        registry: &Registry<'_>,
        vifs: &[Option<VifEvidence>],
    ) -> Result<[Option<u64>; MAX_LINKS], Error> {
        if association.mld() != self.mld || association.closed() || association.pending().is_some()
        {
            return Err(Error::Identity);
        }
        self.revalidate_peers(registry)?;
        let mut revisions = [None; MAX_LINKS];
        let mut mask = 0u16;
        for (index, stamp) in self.links.iter().enumerate() {
            let Some(stamp) = stamp else { continue };
            let id = Id {
                mld: self.mld,
                number: stamp.shared_number,
                lifetime: stamp.shared_lifetime,
            };
            let (shared, state, deadline) = association.view(id).ok_or(Error::Identity)?;
            let route = registry.live_link(stamp.link)?;
            let mut candidates = vifs.iter().flatten().filter(|vif| vif.link == stamp.link);
            let evidence = candidates.next().ok_or(Error::Identity)?;
            let config = evidence.config;
            let (direction, bssid) = match config.kind() {
                Kind::Ap => (Direction::Downlink, shared.local.bytes()),
                Kind::Station => (Direction::Uplink, shared.peer.bytes()),
                _ => return Err(Error::Identity),
            };
            if candidates.next().is_some()
                || state != LinkState::Live
                || deadline.is_some()
                || !registry.associated(stamp.link)?
                || config.target() != route.spec.vif
                || config.mld() != Some(self.mld.local.bytes())
                || config.address() != shared.local.bytes()
                || route.spec.address != shared.peer.bytes()
                || config.bssid() != bssid
                || self.direction != direction
                || shared.channel.frequency_khz() != evidence.primary_mhz.checked_mul(1000)
            {
                return Err(Error::Identity);
            }
            mask |= 1u16 << stamp.shared_number;
            revisions[index] = Some(config.revision());
        }
        if association.setup_mask() != mask
            || association.live_mask() != mask
            || vifs.iter().flatten().count() != self.links.iter().flatten().count()
        {
            return Err(Error::Identity);
        }
        Ok(revisions)
    }

    pub(crate) fn target_revision(&self, revisions: &[Option<u64>; MAX_LINKS]) -> Option<u64> {
        self.links
            .iter()
            .zip(revisions)
            .find_map(|(stamp, revision)| {
                (stamp.as_ref()?.link == self.target.link)
                    .then_some(*revision)
                    .flatten()
            })
    }
}
