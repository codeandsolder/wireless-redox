// SPDX-License-Identifier: GPL-2.0-only
//! Experimental manual uplink trigger ABI.
//!
//! Firmware chooses the actual RU allocation. The existing RF, association and service owners authorize
//! the request; neither trigger feedback nor RX telemetry grants admission.

use crate::{
    peer::{Registry, Resolved},
    transport::VifTarget,
    wmi::{Message, MessageId, Services, Tag, Tlv},
    wmi_vdev::Kind,
};
use core::num::{NonZeroU8, NonZeroU16, NonZeroU64};
use wireless_mac80211::{
    telemetry::{Scope, Stamp},
    tx_mode::{Channel, Identity, Placement},
    tx_scheduler::Ac,
};

/// Manual UL OFDMA firmware service.
pub const SERVICE: u16 = 368;
/// HE service.
pub const HE_SERVICE: u16 = 98;
/// Complete RX event capacity: the recovered producer narrows its size to eight bits.
pub const MAX_PEERS: usize = 4;
/// Feedback MAC array capacity, independently of RX event capacity.
pub const MAX_FEEDBACK_PEERS: usize = 8;
/// Maximum complete command including the WMI header.
pub const MAX_BYTES: usize = 52;

/// Deny manual UL triggers on the generic WMI publication path.
///
/// They require the original experimental owner, including current
/// admission and a retained ingress fence; no production owner is qualified.
#[must_use = "prevent bypass of manual trigger admission"]
pub const fn is_command(id: MessageId) -> bool {
    matches!(id, MessageId::UL_OFDMA_SU | MessageId::UL_OFDMA_MU)
}

/// Wire or ownership rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unsupported capability or experimental mode not explicitly enabled.
    Unsupported,
    /// Stale route, peer, or policy identity.
    Identity,
    /// Illegal allocation or command field.
    Geometry,
    /// Ineligible peer or unavailable resource admission.
    Admission,
    /// Invalid wire framing or values.
    Wire,
    /// Invalid lifecycle transition.
    Phase,
    /// Reversed or incomparable clock.
    Clock,
    /// Observation outside the original deadline.
    Expired,
    /// Repeated or contradictory progress.
    Progress,
}

/// Exact original AP and physical resource snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    /// Live firmware interface.
    pub vif: VifTarget,
    /// Generations from the shared scheduling owner.
    pub identity: Identity,
    /// Qualified channel geometry.
    pub channel: Channel,
}

/// Explicit owner authorization for the experimental trigger interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// Firmware-owned ordinary scheduling or otherwise blocked.
    Blocked,
    /// Original owner has qualified RF, HE, TWT, queue, BA, chain and service
    /// constraints and retained exclusive manual-trigger ownership.
    Qualified,
}

/// Qualified SU rate codes and their limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateCodes {
    /// Allowed wire MCS codes.
    pub mcs: u16,
    /// Allowed wire NSS codes, not inferred physical stream counts.
    pub nss: u16,
}

/// One original peer and an admissible candidate footprint. The footprint
/// is an admission constraint, not a wire-programmed or observed allocation.
#[derive(Clone, Copy, Debug)]
pub struct User<'a> {
    /// Exact registry incarnation.
    pub peer: Resolved,
    /// Original shared peer and link identity.
    pub scope: Scope,
    /// Candidate placement qualified by the shared PHY owner.
    pub placement: Placement<'a>,
    /// Current admission from the original owner.
    pub admission: Admission,
    /// Qualified rate codes for SU.
    pub rates: RateCodes,
}

/// SU parameters in the recovered firmware wire units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Su {
    /// Number of requested triggers.
    pub count: NonZeroU8,
    /// Twelve-bit UL length field, not a duration in microseconds.
    pub length: NonZeroU16,
    /// Raw MCS code.
    pub mcs: u8,
    /// Raw NSS code, independently qualified by the rate owner.
    pub nss_code: u8,
    /// Target RSSI in dBm.
    pub target_rssi: i8,
}

/// Wire command type. MU has no host-controlled RU or rate fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trigger {
    /// Single-peer trigger.
    Su(Su),
    /// Firmware-allocated multi-peer trigger.
    Mu,
}

/// A bounded manual trigger request from the original runtime owner.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Original route and scheduling generation.
    pub route: Route,
    /// Exclusive nonreused command incarnation supplied by the ingress owner.
    pub generation: NonZeroU64,
    /// Live VDEV role.
    pub role: Kind,
    /// Current experimental-mode admission.
    pub admission: Admission,
    /// Preferred access category.
    pub ac: Ac,
    /// Trigger parameters.
    pub trigger: Trigger,
    /// Original peer set, in command order.
    pub users: &'a [User<'a>],
    /// Logical observation window, from actual publication.
    pub timeout_ns: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Member {
    peer: Resolved,
    revision: u64,
    scope: Scope,
    footprint: [u64; 4],
    rates: RateCodes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Prepared {
    route: Route,
    generation: NonZeroU64,
    trigger: Trigger,
    count: usize,
    timeout_ns: NonZeroU64,
    bytes: [u8; MAX_BYTES],
    len: usize,
}

fn unicast(mac: [u8; 6]) -> bool {
    mac != [0; 6] && mac[0] & 1 == 0
}

const fn ac_code(ac: Ac) -> u32 {
    match ac {
        Ac::BestEffort => 0,
        Ac::Background => 1,
        Ac::Video => 2,
        Ac::Voice => 3,
    }
}

fn live(registry: &Registry<'_>, peer: Resolved) -> Result<u64, Error> {
    if registry.live_link(peer.link) != Ok(peer) || registry.associated(peer.link) != Ok(true) {
        return Err(Error::Identity);
    }
    registry.tx_revision(peer.link).map_err(|_| Error::Identity)
}

impl Request<'_> {
    // One streaming validation path, shared by reservation and revalidation.
    // Complete current admission checks before comparing the saved request;
    // a changed earlier member must not hide lost authorization later.
    #[inline(never)]
    fn validate(
        &self,
        services: &Services,
        registry: &Registry<'_>,
        mut visit: impl FnMut(usize, Member),
    ) -> Result<Prepared, Error> {
        if self.role != Kind::Ap || !services.contains(SERVICE) || !services.contains(HE_SERVICE) {
            return Err(Error::Unsupported);
        }
        if self.admission != Admission::Qualified {
            return Err(Error::Admission);
        }
        let count = self.users.len();
        if self.route.vif.vdev > 29
            || count == 0
            || count > MAX_PEERS
            || matches!(self.trigger, Trigger::Su(_)) && count != 1
        {
            return Err(Error::Geometry);
        }
        let first = self.users.first().ok_or(Error::Geometry)?;
        let mut occupied = [0; 4];
        for (index, user) in self.users.iter().enumerate() {
            let revision = live(registry, user.peer)?;
            let id = self.route.identity;
            if user.peer.spec.vif != self.route.vif
                || !unicast(user.peer.spec.address)
                || user.scope.device != id.device
                || user.scope.radio != id.radio
                || user.scope.interface != Some(id.interface)
                || user.scope.link.is_none()
                || user.scope.peer.is_none()
                || user.scope.per_link() != first.scope.per_link()
                || self.users[..index].iter().any(|old| {
                    old.peer.station == user.peer.station
                        || old.peer.spec.address == user.peer.spec.address
                        || old.scope.peer == user.scope.peer
                })
            {
                return Err(Error::Identity);
            }
            if user.admission != Admission::Qualified {
                return Err(Error::Admission);
            }
            let footprint = self
                .route
                .channel
                .footprint(user.placement)
                .map_err(|_| Error::Geometry)?
                .resource_key();
            for (used, new) in occupied.iter_mut().zip(footprint) {
                if *used & new != 0 {
                    return Err(Error::Geometry);
                }
                *used |= new;
            }
            visit(
                index,
                Member {
                    peer: user.peer,
                    revision,
                    scope: user.scope,
                    footprint,
                    rates: user.rates,
                },
            );
        }
        let (bytes, len) = self.encode(first, count)?;
        Ok(Prepared {
            route: self.route,
            generation: self.generation,
            trigger: self.trigger,
            count,
            timeout_ns: self.timeout_ns,
            bytes,
            len,
        })
    }

    fn encode(&self, first: &User<'_>, count: usize) -> Result<([u8; MAX_BYTES], usize), Error> {
        let mut bytes = [0; MAX_BYTES];
        let len = match self.trigger {
            Trigger::Su(su) => {
                if su.length.get() > 4095
                    || su.mcs >= 16
                    || su.nss_code >= 16
                    || first.rates.mcs & (1 << su.mcs) == 0
                    || first.rates.nss & (1 << su.nss_code) == 0
                {
                    return Err(Error::Geometry);
                }
                let words = [
                    MessageId::UL_OFDMA_SU.get(),
                    0x048c_0024,
                    self.route.vif.vdev,
                    0,
                    0,
                    ac_code(self.ac),
                    u32::from(su.count.get()),
                    u32::from(su.length.get()),
                    u32::from(su.mcs),
                    u32::from(su.nss_code),
                    u32::from_ne_bytes(i32::from(su.target_rssi).to_ne_bytes()),
                ];
                for (word, out) in words.into_iter().zip(bytes.as_chunks_mut::<4>().0) {
                    out.copy_from_slice(&word.to_le_bytes());
                }
                bytes[12..18].copy_from_slice(&first.peer.spec.address);
                44
            }
            Trigger::Mu => {
                let array_len = u32::try_from(count * 8).map_err(|_| Error::Geometry)?;
                for (word, out) in [
                    MessageId::UL_OFDMA_MU.get(),
                    0x048d_0008,
                    self.route.vif.vdev,
                    ac_code(self.ac),
                    0x0013_0000 | array_len,
                ]
                .into_iter()
                .zip(bytes.as_chunks_mut::<4>().0)
                {
                    out.copy_from_slice(&word.to_le_bytes());
                }
                for (user, out) in self.users.iter().zip(bytes[20..].as_chunks_mut::<8>().0) {
                    out[..6].copy_from_slice(&user.peer.spec.address);
                }
                20 + count * 8
            }
        };
        Ok((bytes, len))
    }
}

/// Firmware trigger TX feedback, not RX completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Feedback {
    /// Firmware VDEV number.
    pub vdev: u32,
    /// True for MU feedback, false for SU.
    pub mu: bool,
    /// Reported current SU count.
    pub current_su: u32,
    /// Reported remaining SU count.
    pub remaining_su: u32,
    /// Reported remaining MU peers.
    pub remaining_mu: u32,
    /// Original status (zero means no reported trigger error).
    pub status: u32,
    peers: [Option<[u8; 6]>; MAX_FEEDBACK_PEERS],
}

/// One reported RX user; not an authenticated data delivery or RU placement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RxPeer {
    /// Reported MAC.
    pub address: [u8; 6],
    /// Original packed QoS/MCS/NSS/GI-LTF word, including unknown bits.
    pub flags: u32,
    /// Original per-chain RSSI words.
    pub rssi: [i32; 8],
}

impl RxPeer {
    /// Reported `QoS` data indication (rather than `QoS` null).
    #[must_use = "The reported QoS data indication must be inspected"]
    pub const fn data(self) -> bool {
        self.flags & 1 != 0
    }
    /// Reported MCS.
    #[must_use = "The reported modulation and coding scheme must be inspected"]
    pub const fn mcs(self) -> u32 {
        (self.flags >> 1) & 31
    }
    /// Reported NSS, not the command NSS code.
    #[must_use = "The reported spatial stream count must be inspected"]
    pub const fn nss(self) -> u32 {
        (self.flags >> 6) & 15
    }
    /// Reported GI/LTF selector.
    #[must_use = "The reported guard interval and LTF selector must be inspected"]
    pub const fn gi_ltf(self) -> u32 {
        (self.flags >> 10) & 15
    }
}

/// Reported PPDU telemetry, independently of trigger TX status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rx {
    /// Firmware VDEV number.
    pub vdev: u32,
    /// Combined RSSI in dBm.
    pub combined_rssi: i32,
    /// Original response type (SU, MIMO or OFDMA).
    pub response_type: u32,
    /// Original channel width selector (20 through 320 MHz).
    pub width: u32,
    peers: [Option<RxPeer>; MAX_PEERS],
}

fn words<const N: usize>(tlv: Tlv<'_>, tag: Tag) -> Result<[u32; N], Error> {
    let (chunks, tail) = tlv.value.as_chunks::<4>();
    if tlv.tag != tag || !tail.is_empty() || chunks.len() != N {
        return Err(Error::Wire);
    }
    Ok(core::array::from_fn(|i| u32::from_le_bytes(chunks[i])))
}

fn mac(bytes: &[u8]) -> Result<[u8; 6], Error> {
    let (address, padding) = bytes.split_first_chunk::<6>().ok_or(Error::Wire)?;
    if padding != [0, 0] || !unicast(*address) {
        return Err(Error::Wire);
    }
    Ok(*address)
}

impl Feedback {
    /// Decode exact fixed and peer array TLVs.
    /// # Errors
    /// Wrong ID, malformed framing, invalid type or duplicate peer.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        if message.header.id != MessageId::UL_OFDMA_SU {
            return Err(Error::Wire);
        }
        let mut records = message.tlvs.iter();
        let [vdev, kind, current_su, remaining_su, pending_peers, status] =
            words(records.next().ok_or(Error::Wire)?, Tag(0x48e))?;
        let array = records.next().ok_or(Error::Wire)?;
        let (chunks, tail) = array.value.as_chunks::<8>();
        if vdev > 29
            || kind > 1
            || array.tag != Tag::ARRAY_FIXED_STRUCT
            || !tail.is_empty()
            || chunks.len() > MAX_FEEDBACK_PEERS
            || records.next().is_some()
        {
            return Err(Error::Wire);
        }
        let mut peers = [None; MAX_FEEDBACK_PEERS];
        for (index, chunk) in chunks.iter().enumerate() {
            let address = mac(chunk)?;
            if peers[..index].contains(&Some(address)) {
                return Err(Error::Wire);
            }
            peers[index] = Some(address);
        }
        Ok(Self {
            vdev,
            mu: kind == 1,
            current_su,
            remaining_su,
            remaining_mu: pending_peers,
            status,
            peers,
        })
    }

    /// Reported peer MACs in original order.
    pub fn peers(&self) -> impl Iterator<Item = [u8; 6]> + '_ {
        self.peers.iter().copied().flatten()
    }
}

impl Rx {
    /// Decode the bounded, separately produced RX report.
    /// # Errors
    /// Wrong ID, malformed nested record, duplicate peer or unqualified size.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        if message.header.id != MessageId::UL_OFDMA_MU {
            return Err(Error::Wire);
        }
        let mut records = message.tlvs.iter();
        let [vdev, rssi, response_type, width] =
            words(records.next().ok_or(Error::Wire)?, Tag(0x496))?;
        let array = records.next().ok_or(Error::Wire)?;
        if vdev > 29
            || response_type > 2
            || width > 4
            || array.tag != Tag::ARRAY_STRUCT
            || records.next().is_some()
        {
            return Err(Error::Wire);
        }
        let mut peers: [Option<RxPeer>; MAX_PEERS] = [None; MAX_PEERS];
        let nested = array.nested().map_err(|_| Error::Wire)?;
        for (index, record) in nested.iter().enumerate() {
            let fields: [u32; 11] = words(record, Tag(0x495))?;
            let address = mac(&record.value[..8])?;
            if index >= MAX_PEERS
                || peers[..index]
                    .iter()
                    .flatten()
                    .any(|old| old.address == address)
            {
                return Err(Error::Wire);
            }
            peers[index] = Some(RxPeer {
                address,
                flags: fields[2],
                rssi: core::array::from_fn(|i| i32::from_le_bytes(fields[3 + i].to_le_bytes())),
            });
        }
        if peers[0].is_none() {
            return Err(Error::Wire);
        }
        Ok(Self {
            vdev,
            combined_rssi: i32::from_le_bytes(rssi.to_le_bytes()),
            response_type,
            width,
            peers,
        })
    }

    /// Reported RX user records in original order.
    pub fn peers(&self) -> impl Iterator<Item = RxPeer> + '_ {
        self.peers.iter().copied().flatten()
    }
}

/// Original retained command identity. Only the transaction mints it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    vif: VifTarget,
    generation: NonZeroU64,
}

impl Ticket {
    /// Original AP incarnation; the full route remains in retained storage.
    #[must_use = "the VIF identity binds feedback to the original owner"]
    pub const fn vif(self) -> VifTarget {
        self.vif
    }

    /// Nonreused command incarnation.
    #[must_use = "the generation identifies the original trigger transaction"]
    pub const fn generation(self) -> NonZeroU64 {
        self.generation
    }
}

/// Original command lifecycle; terminal feedback is not an ingress fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Request reserved.
    Reserved,
    /// Revalidated for publication.
    Armed,
    /// Actually submitted.
    Active,
    /// Firmware reported zero remaining work; RX observations may still arrive.
    FeedbackEnded,
    /// Uncertain, expired or cancelled; actual producer fence required.
    Drain,
    /// Original producer fenced.
    Retired,
}

/// Transport's actual publication outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publication {
    /// Definitely submitted.
    Sent,
    /// Definitely not submitted.
    NotSent,
    /// Publication cannot be determined.
    Unknown,
}

/// Original event ingress identity; no event carries a transaction ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ingress {
    /// Original route.
    pub route: Route,
    /// Original exclusive command incarnation.
    pub generation: NonZeroU64,
    /// Timestamp sampled by the original ingress owner.
    pub stamp: Stamp,
}

/// Correlated telemetry and publication-to-observation latency, not airtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation<T> {
    /// Original command incarnation.
    pub generation: NonZeroU64,
    /// Original ingress observation latency in nanoseconds.
    pub latency_ns: u64,
    /// Reported event.
    pub event: T,
}

/// Independently correlated observations from the original firmware command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// Trigger transmission progress, not successful reception.
    Feedback(Observation<Feedback>),
    /// Original RX user information, not authenticated delivery.
    Rx(Observation<Rx>),
}

/// One exclusive original command.
///
/// The existing ingress owner must serialize
/// this scope and fence it before reuse, including late RX and duplicate events.
/// There is no wire serial to distinguish two commands with identical peers.
#[derive(Debug)]
pub struct Transaction {
    prepared: Option<Prepared>,
    members: [Option<Member>; MAX_PEERS],
    phase: Phase,
    published: Option<Stamp>,
    last: Option<Stamp>,
    feedback: Option<Feedback>,
}

impl Transaction {
    /// Empty retained transaction storage. Allocate or embed it in the
    /// existing process-context owner; do not construct it on the hot path.
    pub const EMPTY: Self = Self {
        prepared: None,
        members: [None; MAX_PEERS],
        phase: Phase::Retired,
        published: None,
        last: None,
        feedback: None,
    };

    fn header(&self) -> Result<&Prepared, Error> {
        self.prepared.as_ref().ok_or(Error::Phase)
    }

    /// Reserve directly in the original retained storage, without returning
    /// a complete transaction by value. No active or unfenced owner is
    /// replaced. Failed validation leaves the slot retired.
    ///
    /// # Errors
    /// Invalid admission, capabilities, identity, geometry, wire field or phase.
    pub fn reserve(
        &mut self,
        request: Request<'_>,
        services: &Services,
        registry: &Registry<'_>,
    ) -> Result<(), Error> {
        if self.phase != Phase::Retired {
            return Err(Error::Phase);
        }
        if self
            .prepared
            .as_ref()
            .is_some_and(|old| request.generation <= old.generation)
        {
            return Err(Error::Identity);
        }
        self.members.fill(None);
        let prepared = match request.validate(services, registry, |index, member| {
            self.members[index] = Some(member);
        }) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.members.fill(None);
                return Err(error);
            }
        };
        self.prepared = Some(prepared);
        self.phase = Phase::Reserved;
        self.published = None;
        self.last = None;
        self.feedback = None;
        Ok(())
    }

    /// Revalidate the original snapshot immediately before publication.
    /// # Errors
    /// Changed request, lost admission, stale peers or wrong phase.
    pub fn arm(
        &mut self,
        request: Request<'_>,
        services: &Services,
        registry: &Registry<'_>,
    ) -> Result<&[u8], Error> {
        if self.phase != Phase::Reserved {
            return Err(Error::Phase);
        }
        self.revalidate(request, services, registry)?;
        self.phase = Phase::Armed;
        let prepared = self.header()?;
        Ok(&prepared.bytes[..prepared.len])
    }

    fn revalidate(
        &self,
        request: Request<'_>,
        services: &Services,
        registry: &Registry<'_>,
    ) -> Result<(), Error> {
        let mut same = true;
        let prepared = request.validate(services, registry, |index, member| {
            same &= self.members[index] == Some(member);
        })?;
        if !same || prepared != *self.header()? {
            return Err(Error::Identity);
        }
        Ok(())
    }

    /// Exact command currently retained by the original owner.
    #[must_use = "the ticket identifies the exact prepared trigger owner"]
    pub fn ticket(&self) -> Option<Ticket> {
        self.prepared.as_ref().map(|prepared| Ticket {
            vif: prepared.route.vif,
            generation: prepared.generation,
        })
    }

    pub(crate) fn route_for(&self, ticket: Ticket) -> Result<Route, Error> {
        if self.ticket() != Some(ticket) {
            return Err(Error::Identity);
        }
        Ok(self.header()?.route)
    }

    pub(crate) fn check_armed(&self, generation: NonZeroU64) -> Result<(), Error> {
        if self.phase != Phase::Armed {
            return Err(Error::Phase);
        }
        if self.header()?.generation != generation {
            return Err(Error::Identity);
        }
        Ok(())
    }

    pub(crate) fn revalidate_armed(
        &self,
        generation: NonZeroU64,
        request: Request<'_>,
        services: &Services,
        registry: &Registry<'_>,
    ) -> Result<(), Error> {
        self.check_armed(generation)?;
        self.revalidate(request, services, registry)
    }

    // Only the serialized original CE owner may call these after validation.
    pub(crate) const fn commit_sent(&mut self, stamp: Stamp) {
        self.phase = Phase::Active;
        self.published = Some(stamp);
        self.last = Some(stamp);
    }

    pub(crate) const fn commit_not_sent(&mut self) {
        self.phase = Phase::Retired;
    }

    /// Record actual transport publication; uncertain submission requires draining.
    /// # Errors
    /// Wrong lifecycle phase.
    pub fn publication(&mut self, outcome: Publication, stamp: Stamp) -> Result<(), Error> {
        if self.phase != Phase::Armed {
            return Err(Error::Phase);
        }
        match outcome {
            Publication::Sent => self.commit_sent(stamp),
            Publication::NotSent => self.commit_not_sent(),
            Publication::Unknown => self.phase = Phase::Drain,
        }
        Ok(())
    }

    /// Current phase.
    #[must_use = "The phase determines whether the producer still owns the transaction"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Revoke a published manual trigger while preserving its producer
    /// ownership. An unpublished DMA reservation remains Armed so its
    /// original CE owner can cancel it and return its credits.
    pub(crate) const fn revoke_published(&mut self) {
        if matches!(self.phase, Phase::Active | Phase::FeedbackEnded) {
            self.phase = Phase::Drain;
        }
    }

    /// The original firmware producer or unpublished reservation is still
    /// owned. Other radio-wide producers cannot replace it before retirement.
    pub(crate) const fn owns_radio(&self) -> bool {
        !matches!(self.phase, Phase::Retired)
    }

    fn ingress(
        &mut self,
        ingress: Ingress,
        vdev: u32,
        registry: &Registry<'_>,
    ) -> Result<u64, Error> {
        let prepared = self.header()?;
        if ingress.route != prepared.route
            || ingress.generation != prepared.generation
            || vdev != ingress.route.vif.vdev
        {
            return Err(Error::Identity);
        }
        for member in self.members.iter().flatten() {
            if live(registry, member.peer) != Ok(member.revision) {
                self.revoke_published();
                return Err(Error::Identity);
            }
        }
        let elapsed = self.elapsed(ingress.stamp)?;
        if self.expire_after(elapsed)? {
            return Err(Error::Expired);
        }
        Ok(elapsed)
    }

    fn elapsed(&self, stamp: Stamp) -> Result<u64, Error> {
        let elapsed = stamp
            .elapsed_ns(self.published.ok_or(Error::Phase)?)
            .ok_or(Error::Clock)?;
        stamp
            .elapsed_ns(self.last.ok_or(Error::Phase)?)
            .ok_or(Error::Clock)?;
        Ok(elapsed)
    }

    fn expire_after(&mut self, elapsed: u64) -> Result<bool, Error> {
        if elapsed <= self.header()?.timeout_ns.get() {
            return Ok(false);
        }
        self.phase = Phase::Drain;
        Ok(true)
    }

    /// Check the original publication deadline even if firmware is silent.
    /// Expiry stops observations but retains producer ownership until fenced.
    /// # Errors
    /// Wrong phase, reversed or incomparable clock.
    pub fn expire(&mut self, now: Stamp) -> Result<bool, Error> {
        if !matches!(self.phase, Phase::Active | Phase::FeedbackEnded) {
            return Err(Error::Phase);
        }
        let elapsed = self.elapsed(now)?;
        self.expire_after(elapsed)
    }

    fn contains(&self, address: [u8; 6]) -> bool {
        self.members
            .iter()
            .flatten()
            .any(|member| member.peer.spec.address == address)
    }

    /// Observe monotonic bounded trigger progress. This never establishes RX success.
    /// # Errors
    /// Wrong lifecycle, ingress, peer set, deadline or progress.
    pub fn feedback(
        &mut self,
        ingress: Ingress,
        event: Feedback,
        registry: &Registry<'_>,
    ) -> Result<Observation<Feedback>, Error> {
        if self.phase != Phase::Active {
            return Err(Error::Phase);
        }
        let latency_ns = self.ingress(ingress, event.vdev, registry)?;
        if event.peers().any(|address| !self.contains(address)) {
            return Err(Error::Identity);
        }
        let ended = match self.header()?.trigger {
            Trigger::Su(su) => {
                let count = u32::from(su.count.get());
                if event.mu
                    || event.current_su > count
                    || event.remaining_su > count
                    || event.current_su + event.remaining_su > count
                    || self.feedback.is_some_and(|old| {
                        event.current_su < old.current_su || event.remaining_su > old.remaining_su
                    })
                {
                    return Err(Error::Progress);
                }
                event.remaining_su == 0
            }
            Trigger::Mu => {
                if !event.mu
                    || usize::try_from(event.remaining_mu).map_err(|_| Error::Progress)?
                        > self.header()?.count
                    || self
                        .feedback
                        .is_some_and(|old| event.remaining_mu > old.remaining_mu)
                {
                    return Err(Error::Progress);
                }
                event.remaining_mu == 0
            }
        };
        if self.feedback == Some(event) {
            return Err(Error::Progress);
        }
        self.feedback = Some(event);
        self.last = Some(ingress.stamp);
        if ended {
            self.phase = Phase::FeedbackEnded;
        }
        Ok(Observation {
            generation: ingress.generation,
            latency_ns,
            event,
        })
    }

    /// Observe an RX report, including after final trigger TX feedback.
    /// Multiple reports may be identical; no PPDU serial exists for deduplication.
    /// # Errors
    /// Wrong lifecycle, ingress, peer set, clock or deadline.
    pub fn rx(
        &mut self,
        ingress: Ingress,
        event: Rx,
        registry: &Registry<'_>,
    ) -> Result<Observation<Rx>, Error> {
        if !matches!(self.phase, Phase::Active | Phase::FeedbackEnded) {
            return Err(Error::Phase);
        }
        let latency_ns = self.ingress(ingress, event.vdev, registry)?;
        if event.peers().any(|peer| !self.contains(peer.address)) {
            return Err(Error::Identity);
        }
        self.last = Some(ingress.stamp);
        Ok(Observation {
            generation: ingress.generation,
            latency_ns,
            event,
        })
    }

    /// Cancel a reservation or stop accepting observations. A reservation
    /// that never exposed its command bytes needs no producer fence. Armed
    /// or submitted work retains ownership until fenced.
    pub const fn drain(&mut self) {
        self.phase = match self.phase {
            Phase::Reserved | Phase::Retired => Phase::Retired,
            _ => Phase::Drain,
        };
    }

    /// Retire after the original producer and ingress owner has actually fenced
    /// the request and all late events. Not an operation that performs a fence.
    /// # Errors
    /// Wrong original identity or lifecycle phase.
    pub fn fenced(&mut self, route: Route, generation: NonZeroU64) -> Result<(), Error> {
        let prepared = self.header()?;
        if route != prepared.route || generation != prepared.generation {
            return Err(Error::Identity);
        }
        if !matches!(self.phase, Phase::FeedbackEnded | Phase::Drain) {
            return Err(Error::Phase);
        }
        self.phase = Phase::Retired;
        Ok(())
    }
}
