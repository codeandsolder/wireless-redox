// SPDX-License-Identifier: GPL-2.0-only
//! Live MT7925 peer ownership shared by both WFDMA receive streams.
//!
//! Lock order: delivery gate -> association state -> station registry.
//! The gate serializes ordered replay and subsequent publication, but
//! callbacks run without the association state or registry mutex.
//! Neither a delivery callback nor a control operation holding this gate
//! may wait for an MCU command or re-enter association/ring ownership.

use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    time::msecs_to_jiffies,
    workqueue::{DelayedWork, WorkItem},
};
use wireless_ieee80211::{
    block_ack::{BarInformation, Request as Bar},
    frame::{Frame, FrameControl, FrameType},
    qos::Tid,
    scatter::Cursor,
};
use wireless_mac80211::{
    pmf,
    reorder::{Discard, Slot},
    runtime::tx::{Peer as TxPeer, key::HardwareKeys},
    rx_ba::Agreement,
    rx_data::AggregateFormat,
    rx_fragments::{PacketNumber, Progress},
    rx_security::{Identity, KeyTables, Keys, Scope},
};
use wireless_mt7925::{
    key::local,
    mac_rx::{self, Metadata},
    mac_txs::Status,
    management_rx::{Capture as ManagementCapture, Source as ManagementSource},
    rx::PacketKind,
    rx_admission::{self, Binding, DataPolicy, Error as AdmissionError, Link, Policy},
    rx_dispatch::{
        self, Mpdu, Software,
        peer::{self, KeyLease, Lane, LaneTicket, LinkState, Peer, Released},
    },
    rx_normalize::{self, Format},
    session::Epoch,
    station::{BSS_COUNT, Kind, Phase, Record},
    status::{STATION_COUNT, Station},
    tx_admission::{OwnerContext, PeerContext},
};

use super::{
    irq_lock::{flush, reschedule},
    mt7925::monotonic_ms,
    mt7925_inbox::Mailbox,
    mt7925_runtime_control::integrity::{Integrity, Prepared},
    mt7925_rx::{
        self, Complete, EthernetBatch, EthernetStage, Fragments, ManagementPacket, Queued,
        ReceiveError,
    },
    mt7925_station::Stations,
    mt7925_status,
    streaming::{self, CpuPacket},
};

/// Original key material, allocated before programming and erased on
/// every retirement, failed install or abandoned proposal.
pub(crate) struct Material {
    bytes: KBox<[u8; 32]>,
    len: usize,
}

impl Material {
    pub(crate) fn new(bytes: &[u8]) -> Result<Self> {
        if !matches!(bytes.len(), 16 | 32) {
            return Err(EINVAL);
        }
        let mut storage = KBox::new([0; 32], GFP_KERNEL)?;
        storage[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            bytes: storage,
            len: bytes.len(),
        })
    }
}

impl AsRef<[u8]> for Material {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Drop for Material {
    fn drop(&mut self) {
        streaming::erase(&mut self.bytes[..]);
    }
}

struct Storage<T>(KVVec<T>);
impl<T> Storage<T> {
    fn allocate(count: usize, mut item: impl FnMut() -> T) -> Result<Self> {
        let mut slots = KVVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            slots.push(item(), GFP_KERNEL)?;
        }
        Ok(Self(slots))
    }
}
impl<T> AsRef<[T]> for Storage<T> {
    fn as_ref(&self) -> &[T] {
        &self.0
    }
}
impl<T> AsMut<[T]> for Storage<T> {
    fn as_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

type Table = KBox<Keys<Material>>;
pub(crate) type Lease = KeyLease<Table>;
pub(crate) type LocalLease = local::Lease<Table>;
pub(crate) type Ba = Software<Complete, KVVec<Slot<Complete>>>;
type NativePeer =
    Peer<Table, Storage<Option<LinkState<Table>>>, Storage<Lane<Complete, KVVec<Slot<Complete>>>>>;

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) fragments_per_link: NonZeroUsize,
    pub(crate) fragment_bytes: NonZeroUsize,
    pub(crate) fragment_timeout_ms: NonZeroU64,
}

#[derive(Debug)]
pub(crate) enum Failure {
    Kernel(Error),
    Topology(peer::Error),
    Station(super::mt7925_station::Failure),
    Dispatch(rx_dispatch::Error),
    Session(wireless_mac80211::rx_ba::SessionError),
    LocalKey(wireless_mt7925::key::Error),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}
impl From<kernel::alloc::AllocError> for Failure {
    fn from(error: kernel::alloc::AllocError) -> Self {
        Self::Kernel(error.into())
    }
}
impl From<peer::Error> for Failure {
    fn from(error: peer::Error) -> Self {
        Self::Topology(error)
    }
}
impl From<super::mt7925_station::Failure> for Failure {
    fn from(error: super::mt7925_station::Failure) -> Self {
        Self::Station(error)
    }
}

fn table(scope: Scope, receive_only: bool) -> Result<Table> {
    Ok(KBox::new_uninit(GFP_KERNEL)?.write(Keys::new(scope, receive_only)))
}

struct FragmentEntry {
    binding: Binding,
    collector: Fragments,
}

struct PeerEntry {
    origin: Station,
    owner: NativePeer,
    integrity: Storage<Option<KBox<Integrity>>>,
    fragments: KVVec<FragmentEntry>,
}

impl PeerEntry {
    fn allocate(
        epoch: Epoch,
        identity: NonZeroU64,
        origin: Station,
    ) -> core::result::Result<Self, Failure> {
        Ok(Self {
            origin,
            owner: Peer::new(
                epoch,
                identity,
                table(Scope::Pairwise { peer: identity }, false)?,
                Storage::allocate(peer::LINKS, || None)?,
                Storage::allocate(peer::LANES, || Lane::Vacant)?,
            )?,
            integrity: Storage::allocate(peer::LINKS, || None)?,
            fragments: KVVec::new(),
        })
    }

    fn expire_fragments(&mut self, now: u64) {
        self.fragments.retain(|entry| {
            entry
                .collector
                .expires()
                .is_some_and(|deadline| deadline > now)
        });
    }

    fn discard_fragments(&mut self, station: Station) {
        self.fragments
            .retain(|entry| entry.binding.link().station != station);
    }

    fn deadline(&self) -> Option<u64> {
        let fragments = self
            .fragments
            .iter()
            .filter_map(|entry| entry.collector.expires())
            .min();
        [
            fragments,
            self.owner.reorder_deadline(),
            self.owner.inactivity_deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    #[inline(never)]
    fn fragment(
        &mut self,
        packet: Queued,
        limits: Limits,
        now: u64,
    ) -> core::result::Result<Option<(Link, EthernetBatch)>, ReceiveError> {
        self.expire_fragments(now);
        let binding = packet.binding();
        let fragments = &mut self.fragments;
        self.owner
            .with_link(binding.link().station, |link, policy, tables| {
                binding.check_current(link, policy, tables)?;
                // A sequence is link- and traffic-domain specific, unlike BA.
                let index = fragments.iter().position(|entry| {
                    entry.binding.link() == link
                        && entry.binding.sequence() == binding.sequence()
                        && entry.binding.traffic() == binding.traffic()
                });
                let index = match index {
                    Some(index) => index,
                    None => {
                        let same_link =
                            |entry: &&FragmentEntry| entry.binding.link().station == link.station;
                        if fragments.iter().filter(same_link).count()
                            >= limits.fragments_per_link.get()
                        {
                            return Err(ReceiveError::Kernel(ENOSPC));
                        }
                        let collector = Fragments::new(
                            link,
                            limits.fragment_bytes.get(),
                            limits.fragment_timeout_ms,
                        )?;
                        fragments.push(FragmentEntry { binding, collector }, GFP_KERNEL)?;
                        fragments.len() - 1
                    }
                };
                let entry = fragments.get_mut(index).ok_or(EINVAL)?;
                match entry.collector.push(packet, link, policy, tables, now) {
                    Ok(Progress::Pending) => Ok(None),
                    Ok(Progress::Complete) => {
                        let entry = fragments.remove(index).map_err(|_| EINVAL)?;
                        let batch = entry.collector.finish()?.admit(
                            link,
                            policy,
                            tables,
                            limits.fragment_bytes.get(),
                            EthernetStage::new(),
                        )?;
                        Ok(Some((link, batch)))
                    }
                    Err(rejected) => {
                        // Preserve a valid previous sequence on duplicate or
                        // conflicting input; an empty failed collector has no owner.
                        if entry.collector.expires().is_none() {
                            let _ = fragments.remove(index);
                        }
                        Err(rejected.error.into())
                    }
                }
            })
            .ok_or(ReceiveError::Admission(AdmissionError::Link))?
    }
}

const EXPIRY_PEERS: usize = 4;
type Inactivity = (
    NonZeroU64,
    Agreement,
    core::result::Result<LaneTicket, peer::Error>,
);

struct State {
    closed: bool,
    serial: u64,
    armed: Option<u64>,
    peers: KVVec<PeerEntry>,
    groups: [Option<local::Group<Table>>; BSS_COUNT as usize],
    inactivity: KVVec<Inactivity>,
}

impl State {
    fn peer(&mut self, id: NonZeroU64) -> Option<&mut PeerEntry> {
        self.peers
            .iter_mut()
            .find(|entry| entry.owner.identity() == id)
    }

    fn deadline(&self) -> Option<u64> {
        self.peers.iter().filter_map(PeerEntry::deadline).min()
    }
}

/// Platform callbacks receive complete, privately staged Ethernet owners.
/// They must not synchronously re-enter the association, wait on MCU
/// commands or acquire an RX ring lock. Queue control work instead.
pub(crate) trait Management: Send + Sync + 'static {
    // Both management and pending EAPOL carry the original peer identity
    // and detached owner before the ring may reuse the descriptor.
    fn receive_control(&self, packet: mt7925_rx::ControlPacket) -> Result;
    // Non-data without a qualified receipt is discovery/monitor input,
    // never a deferred connection event or a new WCID lookup.
    fn non_data(&self, epoch: Epoch, frame: rx_normalize::Frame<'_, '_, CpuPacket>) -> Result;
    fn rejected(&self, epoch: Epoch, error: ReceiveError);
    fn malformed(&self, epoch: Epoch, packet: PacketKind, error: mac_rx::Error);
    fn discarded(&self, link: Link, reason: Discard);
    fn inactive(
        &self,
        peer: NonZeroU64,
        agreement: Agreement,
        ticket: core::result::Result<LaneTicket, peer::Error>,
    );
}

/// Own the authenticated Ethernet delivery and the remaining native events.
pub(crate) trait Delivery: Send + Sync + 'static {
    type Management: Management;
    fn management(&self) -> &Self::Management;
    fn data(&self, link: Link, batch: EthernetBatch);
}

enum Notice {
    Data(Link, EthernetBatch),
    Rejected(ReceiveError),
    Discarded(Link, Discard),
}

/// The single-frame fast path requires no extra notice allocation. A
/// release burst is staged privately and published in the exact order.
struct Notices {
    first: Option<Notice>,
    rest: KVVec<Notice>,
    shortage: bool,
}

impl Notices {
    const fn new() -> Self {
        Self {
            first: None,
            rest: KVVec::new(),
            shortage: false,
        }
    }

    fn push(&mut self, notice: Notice) {
        if self.first.is_none() {
            self.first = Some(notice);
        } else if self.rest.push(notice, GFP_KERNEL).is_err() {
            // Ordered replay may already have committed. Drop only the
            // private output, never retry packet authentication.
            self.shortage = true;
        }
    }

    #[inline(never)]
    fn released(&mut self, event: Released<'_, Material, Complete>) {
        match event {
            Released::Ready {
                packet,
                link,
                policy,
                mut tables,
            } => {
                match packet.admit(
                    link,
                    policy,
                    AggregateFormat::Plain,
                    &mut tables,
                    EthernetStage::new(),
                ) {
                    Ok(batch) => self.push(Notice::Data(link, batch)),
                    Err(error) => self.push(Notice::Rejected(error)),
                }
            }
            Released::Rejected(rejected) => {
                self.push(Notice::Rejected(ReceiveError::Dispatch(rejected.reason)))
            }
            Released::Discarded { packet, reason } => {
                self.push(Notice::Discarded(packet.binding().link(), reason));
            }
            Released::Inactive { .. } => self.push(Notice::Rejected(ReceiveError::Kernel(EIO))),
        }
    }

    fn publish<D: Delivery>(self, epoch: Epoch, delivery: &D) {
        for notice in Iterator::chain(self.first.into_iter(), self.rest) {
            match notice {
                Notice::Data(link, batch) => delivery.data(link, batch),
                Notice::Rejected(error) => delivery.management().rejected(epoch, error),
                Notice::Discarded(link, reason) => delivery.management().discarded(link, reason),
            }
        }
        if self.shortage {
            delivery
                .management()
                .rejected(epoch, ReceiveError::Kernel(ENOMEM));
        }
    }
}

/// The one shared receive association owner of the actual device binding.
#[pin_data]
pub(crate) struct Association<T: Send + 'static, C: mt7925_status::Delivery<T>, D: Delivery> {
    epoch: Epoch,
    mailbox: Arc<Mailbox>,
    stations: Arc<Stations<T, C>>,
    delivery: D,
    limits: Limits,
    #[pin]
    gate: Mutex<()>,
    #[pin]
    state: Mutex<State>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{T: Send + 'static, C: mt7925_status::Delivery<T>, D: Delivery}
    HasDelayedWork<Association<T,C,D>> for Association<T,C,D> { self.work }
}

fn record_matches(record: Record, link: Link) -> bool {
    record.station == link.station
        && matches!(
            record.kind,
            Kind::Peer { interface, peer, link: id, lifetime }
                if interface.wlan == link.interface_wlan
                    && peer == link.peer && id == link.id && lifetime == link.lifetime
        )
}

/// Scoped access under the native delivery gate. The original source
/// can be authenticated once, while shared Core still owns its policy.
pub(crate) struct ManagementAdmission<
    'a,
    T: Send + 'static,
    C: mt7925_status::Delivery<T>,
    D: Delivery,
> {
    association: &'a Association<T, C, D>,
    capture: ManagementCapture,
}

impl<T: Send + 'static, C: mt7925_status::Delivery<T>, D: Delivery>
    ManagementAdmission<'_, T, C, D>
{
    pub(crate) fn admit<'a>(
        self,
        bytes: &'a [u8],
        policy: pmf::Peer,
        channel: wireless_ieee80211::channel::Channel,
    ) -> core::result::Result<pmf::Admitted<'a>, wireless_mt7925::management_rx::Error> {
        self.association
            .admit_management_locked(self.capture, bytes, policy, channel)
    }
}

/// Scoped delivery-gate ownership for native producers that also join Core.
/// Enter this gate before Core, then borrow the short association state and
/// station registry only inside the producer. No MCU wait under this gate.
pub(crate) struct Producer<'a, T: Send + 'static, C: mt7925_status::Delivery<T>, D: Delivery> {
    association: &'a Association<T, C, D>,
}

impl<T: Send + 'static, C: mt7925_status::Delivery<T>, D: Delivery> Producer<'_, T, C, D> {
    pub(super) fn with_tx<R>(
        &self,
        operation: impl FnOnce(&mut dyn FnMut(Station) -> Option<OwnerContext>) -> R,
    ) -> R {
        self.association.with_tx_locked(operation)
    }

    /// Access the original host integrity table under the existing gate.
    /// The caller can join shared Core before entering the native state.
    pub(crate) fn integrity<R>(
        &self,
        source: ManagementSource,
        operation: impl FnOnce(&mut Integrity) -> R,
    ) -> Result<R> {
        self.association.with_integrity_locked(source, operation)
    }

    /// Rejoin the admitted original action to the same current native
    /// link and (if protected) exact programming epoch, without replaying.
    pub(crate) fn check_action(
        &self,
        source: ManagementSource,
        proof: Option<&wireless_mac80211::rx_security::Proof>,
    ) -> Result {
        let mut state = self.association.state.lock();
        if !self.association.admitted(&state) {
            return Err(EPIPE);
        }
        let original = source.link();
        let entry = state.peer(original.peer).ok_or(ENOENT)?;
        entry
            .owner
            .with_link(original.station, |link, _, keys| {
                self.association
                    .stations
                    .encode(|registry| source.check(registry, link))
                    .map_err(|_| ENOENT)?;
                if let Some(proof) = proof {
                    let scope = Scope::Pairwise { peer: link.peer };
                    let epoch = keys
                        .get(scope)
                        .map_err(|_| EACCES)?
                        .epoch(proof.identity().index)
                        .ok_or(EACCES)?;
                    if proof.identity().scope != scope
                        || proof.traffic() != wireless_mac80211::rx_security::Traffic::Management
                        || !proof.matches_epoch(epoch)
                    {
                        return Err(EACCES);
                    }
                }
                Ok(())
            })
            .ok_or(ENOENT)?
    }

    /// Inspect the installed recipient BA lane under the already-held
    /// association gate; do not enter a second producer transaction.
    pub(crate) fn check_ba(&self, ticket: LaneTicket, retired: bool) -> bool {
        if retired {
            self.association.retired_ba(ticket.peer(), ticket.tid()) == Some(ticket)
        } else {
            self.association
                .active_ba(ticket.peer(), ticket.tid())
                .is_some_and(|(active, _)| active == ticket)
        }
    }

    /// Update host data authorization on the acknowledged associated
    /// WCIDs without closing management RX or resetting key replay state.
    /// Port and the producer gate serialize the shared and native join.
    pub(crate) fn data_policy(
        &self,
        updates: &[(Link, Policy)],
    ) -> core::result::Result<(), Failure> {
        use wireless_mt7925::control::{BssState, StationState};
        let (first, _) = updates.first().ok_or(EINVAL)?;
        let mut state = self.association.state.lock();
        if !self.association.admitted(&state) {
            return Err(EPIPE.into());
        }
        let entry = state.peer(first.peer).ok_or(ENOENT)?;
        for (link, policy) in updates {
            if link.peer != first.peer || !self.association.current(*link) {
                return Err(ENOENT.into());
            }
            self.association
                .stations
                .encode(|registry| {
                    let record = registry.record(link.station)?;
                    let (interface, _) = registry.interface(link.station)?;
                    let parent = registry.record(interface)?;
                    if record.peer_program().is_none_or(|program| {
                        program.state != StationState::Associated
                            || program.translation != Some(policy.offload.translation)
                    }) || parent
                        .bss_profile()
                        .is_none_or(|profile| profile.state != BssState::Connected)
                    {
                        return Err(wireless_mt7925::station::Error::Phase);
                    }
                    Ok(())
                })
                .map_err(super::mt7925_station::Failure::Registry)?;
        }
        if entry.owner.data_policy(updates)? {
            for (link, _) in updates {
                entry.discard_fragments(link.station);
            }
        }
        Ok(())
    }

    /// Borrow the exact live association key table without duplicating
    /// either the material or its replay owner.
    pub(crate) fn data_key<R>(
        &self,
        source: ManagementSource,
        scope: Scope,
        operation: impl FnOnce(&mut Keys<Material>) -> R,
    ) -> Result<R> {
        let mut state = self.association.state.lock();
        if !self.association.admitted(&state) {
            return Err(EPIPE);
        }
        let original = source.link();
        state
            .peer(original.peer)
            .ok_or(ENOENT)?
            .owner
            .with_link(original.station, |link, _, keys| {
                self.association
                    .stations
                    .encode(|registry| source.check(registry, link))
                    .map_err(|_| ENOENT)?;
                Ok(operation(keys.get_mut(scope).map_err(|_| EACCES)?))
            })
            .ok_or(ENOENT)?
    }

    /// Check out an initial key or a receive GTK rotation while retaining
    /// the active station identities. Only a PTK changes the TX view.
    pub(crate) fn take_active_key(
        &self,
        scope: Scope,
        admission: wireless_mt7925::key::Admission,
        tx: &mut TxPeer<HardwareKeys>,
    ) -> core::result::Result<Lease, Failure> {
        let mut state = self.association.state.lock();
        if !self.association.admitted(&state) {
            return Err(EPIPE.into());
        }
        let peer = match scope {
            Scope::Pairwise { peer } | Scope::Group { peer, .. } => peer,
        };
        if peer != tx.lifetime() {
            return Err(EINVAL.into());
        }
        let owner = &mut state.peer(peer).ok_or(ENOENT)?.owner;
        let lease = match admission {
            wireless_mt7925::key::Admission::Initial => owner.take_initial_key(scope)?,
            wireless_mt7925::key::Admission::Rotate(key) if key.scope == scope => {
                owner.take_group_rotation(key)?
            }
            _ => return Err(EINVAL.into()),
        };
        if matches!(scope, Scope::Pairwise { .. }) {
            tx.revoke_hardware_keys();
        }
        Ok(lease)
    }

    /// Rejoin only after the actual programming lease has returned.
    pub(crate) fn refresh_tx_keys(
        &self,
        tx: &mut TxPeer<HardwareKeys>,
    ) -> core::result::Result<(), Failure> {
        self.association.refresh_tx_keys_locked(tx)
    }

    /// Revoke shared TX and check out the original closed pairwise table.
    pub(crate) fn take_pairwise_key(
        &self,
        tx: &mut TxPeer<HardwareKeys>,
    ) -> core::result::Result<Lease, Failure> {
        tx.revoke_hardware_keys();
        self.association.take_key_locked(Scope::Pairwise {
            peer: tx.lifetime(),
        })
    }
}

impl<T: Send + 'static, C: mt7925_status::Delivery<T>, D: Delivery> Association<T, C, D> {
    pub(crate) fn allocate(
        mailbox: Arc<Mailbox>,
        stations: Arc<Stations<T, C>>,
        delivery: D,
        limits: Limits,
    ) -> Result<Arc<Self>> {
        let epoch = mailbox.epoch();
        let peers = KVVec::with_capacity(STATION_COUNT, GFP_KERNEL)?;
        let inactivity = KVVec::with_capacity(EXPIRY_PEERS * peer::LANES, GFP_KERNEL)?;
        Arc::pin_init(
            pin_init!(Self {
                epoch, mailbox, stations, delivery, limits,
                gate <- kernel::new_mutex!((), "mt7925-association-publication"),
                state <- kernel::new_mutex!(State { closed: false, serial: 0, armed: None, peers, groups: core::array::from_fn(|_| None), inactivity }, "mt7925-association-state"),
                work <- kernel::new_delayed_work!("mt7925-association-timer"),
            }),
            GFP_KERNEL,
        )
    }

    fn admitted(&self, state: &State) -> bool {
        !state.closed && !self.mailbox.is_closed()
    }

    fn current(&self, link: Link) -> bool {
        self.stations
            .active(link.station.epoch, link.station.wlan)
            .is_some_and(|record| record_matches(record, link))
    }

    fn identity(&self, epoch: Epoch, wlan: u16) -> Option<(Station, NonZeroU64)> {
        let record = self.stations.active(epoch, wlan)?;
        let Kind::Peer { peer, .. } = record.kind else {
            return None;
        };
        Some((record.station, peer))
    }

    // Caller holds the delivery gate; do not resolve a queued WCID again
    // after its original frame and station admission revision are lost.
    fn capture_source(&self, epoch: Epoch, wlan: u16) -> Option<ManagementSource> {
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return None;
        }
        let (station, peer) = self.identity(epoch, wlan)?;
        state.peer(peer)?.owner.with_link(station, |link, _, _| {
            self.stations
                .encode(|registry| ManagementSource::new(registry, link).ok())
        })?
    }

    /// Obtain the actual native source during physical link preparation,
    /// after the original registry and RX association have opened.
    pub(crate) fn management_source(&self, link: Link) -> Option<ManagementSource> {
        let _gate = self.gate.lock();
        let source = self.capture_source(link.station.epoch, link.station.wlan)?;
        (source.link() == link).then_some(source)
    }

    /// Select terminal management protection from the original native
    /// key table, including its sticky programming history. The caller
    /// holds Port across selection and publication; no key lease can
    /// race this selection, and the original source is revalidated.
    #[inline(never)]
    pub(crate) fn termination_key(
        &self,
        source: ManagementSource,
        pmf: bool,
    ) -> Result<Option<wireless_mac80211::rx_security::KeyEpoch>> {
        let _gate = self.gate.lock();
        let original = source.link();
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EINVAL);
        }
        let entry = state.peer(original.peer).ok_or(EINVAL)?;
        entry
            .owner
            .with_link(original.station, |link, _, keys| {
                self.stations
                    .encode(|registry| source.check(registry, link))
                    .map_err(|_| EINVAL)?;
                let keys = keys.pairwise.as_deref().ok_or(EINVAL)?;
                wireless_mt7925::management_tx::Termination::pairwise(pmf, original.peer, keys)
                    .map_err(|_| EACCES)
            })
            .ok_or(EINVAL)?
    }

    /// Enter the original delivery gate before entering shared Core.
    /// The scoped admission can only authenticate this original frame;
    /// replay and MLME mutation happen under the same ordered gates.
    /// The closure must not perform hardware access or publish notices.
    pub(crate) fn with_management<R>(
        &self,
        capture: ManagementCapture,
        route: impl for<'gate> FnOnce(ManagementAdmission<'gate, T, C, D>) -> R,
    ) -> R {
        let _gate = self.gate.lock();
        route(ManagementAdmission {
            association: self,
            capture,
        })
    }

    fn admit_management_locked<'a>(
        &self,
        capture: ManagementCapture,
        bytes: &'a [u8],
        policy: pmf::Peer,
        channel: wireless_ieee80211::channel::Channel,
    ) -> core::result::Result<pmf::Admitted<'a>, wireless_mt7925::management_rx::Error> {
        use wireless_mt7925::management_rx::Error as RxError;
        let source = capture.source();
        let original = source.link();
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(RxError::Stale);
        }
        let entry = state.peer(original.peer).ok_or(RxError::Stale)?;
        let integrity = entry
            .integrity
            .0
            .get_mut(usize::from(original.id))
            .and_then(Option::as_mut)
            .ok_or(RxError::Stale)?;
        entry
            .owner
            .with_link(original.station, |link, _, keys| {
                self.stations
                    .encode(|registry| source.check(registry, link))?;
                let pmf::Peer::Known {
                    associated,
                    pmf,
                    beacon_required,
                    encrypted_association,
                    ..
                } = policy
                else {
                    return Err(RxError::Stale);
                };
                let pairwise_required = keys
                    .pairwise
                    .as_deref()
                    .ok_or(RxError::Stale)?
                    .has_programmed();
                let policy = pmf::Peer::Known {
                    associated,
                    pmf,
                    beacon_required,
                    encrypted_association,
                    pairwise_required,
                };
                if capture.hardware_protected() {
                    capture.admit_hardware(bytes, policy, channel, keys)
                } else {
                    integrity.admit(capture, bytes, policy, channel)
                }
            })
            .ok_or(RxError::Stale)?
    }

    /// Install a host-owned IGTK/BIGTK on the original active link.
    /// The prepared transform is allocated before acquiring the delivery
    /// gate. No WFDMA or firmware key table is programmed here.
    pub(crate) fn install_integrity(
        &self,
        source: ManagementSource,
        index: u8,
        initial: Option<PacketNumber>,
        key: Prepared,
    ) -> Result<Identity> {
        self.with_integrity(source, |integrity| integrity.install(index, initial, key))?
    }

    pub(crate) fn remove_integrity(&self, source: ManagementSource, identity: Identity) -> Result {
        self.with_integrity(source, |integrity| integrity.remove(identity))?
    }

    fn with_integrity<R>(
        &self,
        source: ManagementSource,
        operation: impl FnOnce(&mut Integrity) -> R,
    ) -> Result<R> {
        self.with_producer(|producer| producer.integrity(source, operation))
    }

    fn with_integrity_locked<R>(
        &self,
        source: ManagementSource,
        operation: impl FnOnce(&mut Integrity) -> R,
    ) -> Result<R> {
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EPIPE);
        }
        let original = source.link();
        let entry = state.peer(original.peer).ok_or(ENOENT)?;
        entry
            .owner
            .with_link(original.station, |link, _, _| {
                self.stations
                    .encode(|registry| source.check(registry, link))
            })
            .ok_or(ENOENT)?
            .map_err(|_| ENOENT)?;
        let integrity = entry
            .integrity
            .0
            .get_mut(usize::from(original.id))
            .and_then(Option::as_mut)
            .ok_or(ENOENT)?;
        if integrity.station() != original.station {
            return Err(ENOENT);
        }
        Ok(operation(integrity))
    }

    /// Resolve the original descriptor before detaching its packet. Only
    /// a qualified interface-owned beacon may select a unique active
    /// child link by its direct AP addresses; all other management frames
    /// require the exact peer WCID.
    #[inline(never)]
    fn management_identity(
        &self,
        state: &State,
        epoch: Epoch,
        metadata: &Metadata,
        header: &[u8],
    ) -> Option<(Station, NonZeroU64)> {
        self.stations.encode(|registry| {
            let record = registry.active(epoch, metadata.wlan)?;
            match record.kind {
                Kind::Peer { peer, .. } => Some((record.station, peer)),
                Kind::Interface { .. } => {
                    let source = ManagementSource::interface_beacon(
                        registry,
                        epoch,
                        metadata,
                        header,
                        state.peers.iter().flat_map(|entry| entry.owner.retained_links()),
                    ).ok()?;
                    let link = source.link();
                    Some((link.station, link.peer))
                }
                _ => None,
            }
        })
    }

    fn capture_management(
        &self,
        epoch: Epoch,
        frame: &rx_normalize::Frame<'_, '_, CpuPacket>,
    ) -> Option<ManagementCapture> {
        if !matches!(frame.plan().format(), Format::Native { .. }) {
            return None;
        }
        let mut cursor = Cursor::new(frame.chunks().ok()?);
        let control = FrameControl::from_wire(cursor.read::<2>().ok()?);
        if control.frame_type() != FrameType::Management {
            return None;
        }
        let mut bytes = [0; 28];
        bytes[..2].copy_from_slice(&control.to_wire());
        let length = control.fixed_header_len();
        cursor.read_into(bytes.get_mut(2..length)?).ok()?;
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return None;
        }
        let (station, peer) = self.management_identity(
            &state,
            epoch,
            frame.metadata(),
            &bytes[..length],
        )?;
        let entry = state.peer(peer)?;
        entry.owner.with_link(station, |link, _, keys| {
            let source = self
                .stations
                .encode(|registry| ManagementSource::new(registry, link).ok())?;
            let integrity = entry
                .integrity
                .0
                .get(usize::from(link.id))?
                .as_ref()?
                .epochs(link)
                .ok()?;
            ManagementCapture::new(
                source,
                epoch,
                frame.metadata(),
                frame.plan().format(),
                &bytes[..length],
                keys,
                integrity,
            )
            .ok()
        })?
    }

    fn arm(this: &Arc<Self>, state: &mut State, now: u64) {
        if this.admitted(state)
            && let Some(deadline) = state.deadline()
            && state.armed != Some(deadline)
        {
            state.armed = Some(deadline);
            let delay = u32::try_from(deadline.saturating_sub(now)).unwrap_or(u32::MAX);
            // A newly negotiated inactivity timer can be earlier than
            // the already-pending gap or fragment timer.
            reschedule(this.clone(), msecs_to_jiffies(delay));
        }
    }

    /// Keep the association revision and peer policy stable across the
    /// checked TX stage or doorbell. The station operation gate must be
    /// acquired first, before this gate and the station registry.
    pub(crate) fn with_producer<R>(
        &self,
        operation: impl for<'gate> FnOnce(Producer<'gate, T, C, D>) -> R,
    ) -> R {
        let _gate = self.gate.lock();
        operation(Producer { association: self })
    }

    pub(super) fn with_tx<R>(
        &self,
        operation: impl FnOnce(&mut dyn FnMut(Station) -> Option<OwnerContext>) -> R,
    ) -> R {
        self.with_producer(|producer| producer.with_tx(operation))
    }

    fn with_tx_locked<R>(
        &self,
        operation: impl FnOnce(&mut dyn FnMut(Station) -> Option<OwnerContext>) -> R,
    ) -> R {
        let mut state = self.state.lock();
        let admitted = self.admitted(&state);
        operation(&mut |station| {
            if !admitted {
                return None;
            }
            if let Some(group) = state
                .groups
                .iter()
                .flatten()
                .find(|group| group.interface() == station)
            {
                return Some(OwnerContext::Group {
                    interface: station,
                    key: group.current_epoch(),
                });
            }
            let entry = state
                .peers
                .iter_mut()
                .find(|entry| entry.owner.stations().any(|id| id == station))?;
            entry.owner.with_link(station, |link, policy, keys| {
                OwnerContext::Peer(PeerContext {
                    link,
                    policy: policy.configuration(),
                    key: keys.pairwise.as_deref().and_then(local::live_epoch),
                })
            })
        })
    }

    /// Reserve the original local transmit GTK owner before opening the BSS.
    #[inline(never)]
    pub(crate) fn attach_local_group(
        &self,
        interface: Station,
    ) -> core::result::Result<(), Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EPIPE.into());
        }
        let group = self
            .stations
            .encode(|registry| {
                let record = registry
                    .record(interface)
                    .map_err(wireless_mt7925::key::Error::from)?;
                let Kind::Interface { bss } = record.kind else {
                    return Err(wireless_mt7925::key::Error::Inventory);
                };
                Ok(bss)
            })
            .map_err(Failure::LocalKey)?;
        let slot = &mut state.groups[usize::from(group)];
        if slot.is_some() {
            return Err(EBUSY.into());
        }
        let keys = table(local::scope(interface), false)?;
        *slot = Some(
            self.stations
                .encode(|registry| local::Group::new(registry, interface, keys))
                .map_err(Failure::LocalKey)?,
        );
        Ok(())
    }

    /// Transfer the exact local key table only while its BSS is quiesced.
    pub(crate) fn take_local_group(
        &self,
        interface: Station,
    ) -> core::result::Result<LocalLease, Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EPIPE.into());
        }
        let group = state
            .groups
            .iter_mut()
            .flatten()
            .find(|group| group.interface() == interface)
            .ok_or(ENOENT)?;
        self.stations
            .encode(|registry| group.take(registry))
            .map_err(Failure::LocalKey)
    }

    /// Return the original table even after device closure.
    pub(crate) fn restore_local_group(
        &self,
        lease: LocalLease,
    ) -> core::result::Result<(), LocalLease> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        let Some(group) = state
            .groups
            .iter_mut()
            .flatten()
            .find(|group| group.interface() == lease.interface())
        else {
            return Err(lease);
        };
        group.restore(lease)
    }

    /// Drop key storage only after retirement and before releasing the WCID.
    pub(crate) fn retire_local_group(
        &self,
        interface: Station,
    ) -> core::result::Result<(), Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        let slot = state
            .groups
            .iter_mut()
            .find(|slot| {
                slot.as_ref()
                    .is_some_and(|group| group.interface() == interface)
            })
            .ok_or(ENOENT)?;
        let group = slot.as_ref().ok_or(ENOENT)?;
        self.stations
            .encode(|registry| group.can_retire(registry))
            .map_err(Failure::LocalKey)?;
        *slot = None;
        Ok(())
    }

    /// Mint a nonreusable peer identity before reserving any WCIDs.
    pub(crate) fn reserve_peer(
        &self,
        origin: Station,
    ) -> core::result::Result<NonZeroU64, Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        if !self.admitted(&state) || state.peers.len() == STATION_COUNT {
            return Err(EBUSY.into());
        }
        if self
            .stations
            .active(origin.epoch, origin.wlan)
            .is_none_or(|record| {
                record.station != origin || !matches!(record.kind, Kind::Interface { .. })
            })
        {
            return Err(EINVAL.into());
        }
        let id = state
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(EOVERFLOW)?;
        state.serial = id.get();
        let peer = PeerEntry::allocate(self.epoch, id, origin)?;
        state.peers.push(peer, GFP_KERNEL)?;
        Ok(id)
    }

    /// Attach the exact reserved/closed WCID and its private group table.
    pub(crate) fn attach(&self, link: Link, policy: Policy) -> core::result::Result<(), Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EPIPE.into());
        }
        let record = self
            .stations
            .encode(|registry| registry.record(link.station))
            .map_err(|_| EINVAL)?;
        if !record_matches(record, link)
            || !matches!(
                record.phase,
                Phase::Reserved | Phase::Prepared | Phase::Closing | Phase::Reconfigured
            )
        {
            return Err(EINVAL.into());
        }
        let entry = state.peer(link.peer).ok_or(ENOENT)?;
        if entry.owner.stations().next().is_none()
            && !matches!(record.kind, Kind::Peer { interface, .. } if interface == entry.origin)
        {
            return Err(EINVAL.into());
        }
        let group = table(
            Scope::Group {
                peer: link.peer,
                link: link.lifetime,
            },
            true,
        )?;
        let slot = entry
            .integrity
            .0
            .get_mut(usize::from(link.id))
            .ok_or(EINVAL)?;
        if slot.is_some() {
            return Err(EBUSY.into());
        }
        let integrity = Integrity::allocate(link)?;
        entry.owner.attach(link, policy, group)?;
        *slot = Some(integrity);
        Ok(())
    }

    /// Close RX and synchronize delivery before station/key reconfiguration.
    /// The upper operation gate also closes TX and fences old wire events.
    pub(crate) fn close_link(&self, station: Station) -> core::result::Result<(), Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        let entry = state
            .peers
            .iter_mut()
            .find(|entry| entry.owner.stations().any(|id| id == station))
            .ok_or(ENOENT)?;
        entry.owner.close(station)?;
        entry.discard_fragments(station);
        Ok(())
    }

    pub(crate) fn policy(
        &self,
        station: Station,
        policy: Policy,
    ) -> core::result::Result<(), Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EPIPE.into());
        }
        let entry = state
            .peers
            .iter_mut()
            .find(|entry| entry.owner.stations().any(|id| id == station))
            .ok_or(ENOENT)?;
        entry.owner.policy(station, policy)?;
        Ok(())
    }

    /// Install local RX admission before the original registry activates.
    /// # Safety
    /// The caller holds the upper lifecycle/association gate and has
    /// fenced all old RX events for this link and key programming epoch.
    /// The registry must still be prepared/reconfigured until this returns.
    pub(crate) unsafe fn open_link_after_fence(
        &self,
        station: Station,
    ) -> core::result::Result<Link, Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EPIPE.into());
        }
        let record = self
            .stations
            .encode(|registry| {
                registry.check_activation(station)?;
                registry.record(station)
            })
            .map_err(|_| EINVAL)?;
        let Kind::Peer { peer, .. } = record.kind else {
            return Err(EINVAL.into());
        };
        Ok(state.peer(peer).ok_or(ENOENT)?.owner.open(station)?)
    }

    /// Retire the private group table after the original registry record is
    /// retired or released. Old deferred frames still fail exact identity.
    pub(crate) fn detach(&self, station: Station) -> core::result::Result<(), Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        if self.stations.encode(|registry| {
            registry
                .record(station)
                .is_ok_and(|record| !matches!(record.phase, Phase::Retired | Phase::Reserved))
        }) {
            return Err(EBUSY.into());
        }
        let entry = state
            .peers
            .iter_mut()
            .find(|entry| entry.owner.stations().any(|id| id == station))
            .ok_or(ENOENT)?;
        let slot = entry
            .integrity
            .0
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|key| key.station() == station))
            .ok_or(ENOENT)?;
        drop(entry.owner.detach(station)?);
        drop(slot.take());
        entry.discard_fragments(station);
        Ok(())
    }

    /// Discard CPU-only deferred owners only after every link and lease
    /// has been retired. The minted peer identity is never reused.
    pub(crate) fn retire_peer(
        &self,
        origin: Station,
        peer: NonZeroU64,
    ) -> core::result::Result<(), Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        let index = state
            .peers
            .iter()
            .position(|entry| entry.owner.identity() == peer && entry.origin == origin)
            .ok_or(ENOENT)?;
        let entry = state.peers.get(index).ok_or(ENOENT)?;
        if entry.owner.stations().next().is_some()
            || !entry.owner.keys_returned()
            || entry.integrity.0.iter().any(Option::is_some)
        {
            return Err(EBUSY.into());
        }
        drop(state.peers.remove(index).map_err(|_| EINVAL)?);
        Ok(())
    }

    /// Rejoin the shared TX view under the existing producer gate.
    /// No material or replay state is copied.
    fn refresh_tx_keys_locked(
        &self,
        tx: &mut TxPeer<HardwareKeys>,
    ) -> core::result::Result<(), Failure> {
        tx.revoke_hardware_keys();
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EPIPE.into());
        }
        let entry = state.peer(tx.lifetime()).ok_or(ENOENT)?;
        let table = entry.owner.pairwise().ok_or(EBUSY)?;
        tx.refresh_hardware_keys(table).map_err(|_| EACCES.into())
    }

    /// Enumerate the actual retained association links after the upper
    /// owner has stopped management and ordinary data publication. The
    /// inventory is independent of the now-revoked capture routes.
    pub(crate) fn retirement_links(
        &self,
        origin: Station,
        peer: NonZeroU64,
    ) -> core::result::Result<KVVec<Link>, Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        let entry = state.peer(peer).ok_or(ENOENT)?;
        if entry.origin != origin || !entry.owner.keys_returned() {
            return Err(EBUSY.into());
        }
        let count = entry.owner.stations().count();
        if count == 0 {
            return Err(ENOENT.into());
        }
        for link in entry.owner.retained_links() {
            let record = self
                .stations
                .encode(|registry| registry.record(link.station))
                .map_err(|_| ENOENT)?;
            if !record_matches(record, link) {
                return Err(EINVAL.into());
            }
        }
        // Close logical attribution before allocating the inventory or
        // issuing any fallible teardown command. All retained identities
        // were validated under the original association and Port gates.
        self.stations
            .retire_cnm_peers(entry.owner.retained_links().map(|link| link.station));
        let mut links = KVVec::with_capacity(count, GFP_KERNEL)?;
        for link in entry.owner.retained_links() {
            links.push(link, GFP_KERNEL)?;
        }
        Ok(links)
    }

    /// Close all original receive lanes and discard buffered frames.
    /// The firmware station retirement still has to acknowledge teardown
    /// of the hardware BA state; no lane is reopened by this operation.
    pub(crate) fn close_retirement_ba(
        &self,
        origin: Station,
        peer: NonZeroU64,
    ) -> core::result::Result<(), Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        let entry = state.peer(peer).ok_or(ENOENT)?;
        if entry.origin != origin {
            return Err(EINVAL.into());
        }
        for number in 0..peer::LANES {
            let tid = Tid::new(u8::try_from(number).map_err(|_| EINVAL)?).ok_or(EINVAL)?;
            if entry.owner.active_agreement(tid).is_some() {
                entry.owner.close_lane(tid, drop)?;
            }
        }
        state.inactivity.retain(|(owner, _, _)| *owner != peer);
        Ok(())
    }

    /// Checkout the pairwise table after the upper shared TX scheduler
    /// has retired its original peer and all affected native links closed.
    /// The exclusive Port operation serializes the original authority.
    pub(crate) fn take_retirement_pairwise(
        &self,
        peer: NonZeroU64,
    ) -> core::result::Result<Lease, Failure> {
        self.with_producer(|_| self.take_key_locked(Scope::Pairwise { peer }))
    }

    /// Transfer the exact closed remote group replay table. Pairwise
    /// checkout must also revoke the original shared scheduler owner.
    pub(crate) fn take_group_key(&self, scope: Scope) -> core::result::Result<Lease, Failure> {
        if !matches!(scope, Scope::Group { .. }) {
            return Err(EINVAL.into());
        }
        self.with_producer(|_| self.take_key_locked(scope))
    }

    fn take_key_locked(&self, scope: Scope) -> core::result::Result<Lease, Failure> {
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EPIPE.into());
        }
        let (Scope::Pairwise { peer } | Scope::Group { peer, .. }) = scope;
        Ok(state.peer(peer).ok_or(ENOENT)?.owner.take_key(scope)?)
    }

    /// Even after device closure the original lease must be returned.
    /// Shared TX remains revoked until refresh_tx_keys observes this exact
    /// returned table and its definitive firmware result.
    pub(crate) fn restore_key(&self, lease: Lease) -> core::result::Result<(), Lease> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        let (Scope::Pairwise { peer } | Scope::Group { peer, .. }) = lease.scope();
        let Some(entry) = state.peer(peer) else {
            return Err(lease);
        };
        entry.owner.restore_key(lease)
    }

    pub(crate) fn active_ba(&self, peer: NonZeroU64, tid: Tid) -> Option<(LaneTicket, Agreement)> {
        self.state.lock().peer(peer)?.owner.active_agreement(tid)
    }

    pub(crate) fn retired_ba(&self, peer: NonZeroU64, tid: Tid) -> Option<LaneTicket> {
        self.state.lock().peer(peer)?.owner.retired_lane(tid)
    }

    /// Allocate the original window before programming BA in firmware.
    pub(crate) fn prepare_ba(
        peer: NonZeroU64,
        agreement: Agreement,
    ) -> core::result::Result<Ba, Failure> {
        let mut slots = KVVec::with_capacity(usize::from(agreement.window().get()), GFP_KERNEL)?;
        for _ in 0..agreement.window().get() {
            slots.push(Slot::empty(), GFP_KERNEL)?;
        }
        Software::new(
            peer,
            agreement,
            slots,
            NonZeroU32::new(1000).ok_or(EINVAL)?,
            monotonic_ms(),
        )
        .map_err(Failure::Session)
    }

    pub(crate) fn close_ba(
        &self,
        peer: NonZeroU64,
        tid: Tid,
        expected: Option<LaneTicket>,
    ) -> core::result::Result<LaneTicket, Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EPIPE.into());
        }
        let owner = &mut state.peer(peer).ok_or(ENOENT)?.owner;
        if owner.pending_lane(tid).is_some()
            || owner.active_agreement(tid).map(|(ticket, _)| ticket) != expected
        {
            return Err(EBUSY.into());
        }
        Ok(owner.close_lane(tid, drop)?)
    }

    /// Publish only the exact pending transaction after firmware accepted.
    pub(crate) fn install_ba(
        this: &Arc<Self>,
        ticket: LaneTicket,
        lane: Ba,
    ) -> core::result::Result<(), Ba> {
        let _gate = this.gate.lock();
        let mut state = this.state.lock();
        if !this.admitted(&state) {
            return Err(lane);
        }
        let Some(entry) = state.peer(ticket.peer()) else {
            return Err(lane);
        };
        entry.owner.install_lane(ticket, lane, monotonic_ms())?;
        Self::arm(this, &mut state, monotonic_ms());
        Ok(())
    }

    pub(crate) fn pending_ba(&self, peer: NonZeroU64, tid: Tid) -> Option<LaneTicket> {
        self.state.lock().peer(peer)?.owner.pending_lane(tid)
    }

    /// Revalidate the pending lane and complete open association inventory
    /// before entering the sleepable station command owner.
    pub(crate) fn qualify_ba(
        &self,
        ticket: LaneTicket,
        agreement: Agreement,
        links: &[wireless_mt7925::control::BaLink],
    ) -> Result {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EPIPE);
        }
        let owner = &mut state.peer(ticket.peer()).ok_or(ENOENT)?.owner;
        if ticket.tid() != agreement.tid()
            || owner.pending_lane(ticket.tid()) != Some(ticket)
            || links.is_empty()
            || owner.stations().count() != links.len()
        {
            return Err(EINVAL);
        }
        for binding in links {
            if owner.with_link(binding.station, |link, _, _| self.current(link)) != Some(true) {
                return Err(EINVAL);
            }
        }
        Ok(())
    }

    /// Reopen direct RX only after the actual firmware BA removal.
    pub(crate) fn disable_ba(&self, ticket: LaneTicket) -> core::result::Result<(), Failure> {
        let _gate = self.gate.lock();
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return Err(EPIPE.into());
        }
        Ok(state
            .peer(ticket.peer())
            .ok_or(ENOENT)?
            .owner
            .disable_lane(ticket)?)
    }

    /// Join the deadline worker without retaining either association lock.
    /// Retain the graph if an exclusive MCU key lease is still outstanding.
    pub(crate) fn close_and_join(&self) -> Result {
        let returned = {
            let _gate = self.gate.lock();
            let mut state = self.state.lock();
            state.closed = true;
            let returned = state.peers.iter().all(|entry| entry.owner.keys_returned())
                && state.groups.iter().flatten().all(local::Group::returned);
            if returned {
                state.peers.clear();
                state.groups.fill_with(|| None);
            }
            returned
        };
        flush(&self.work);
        if returned { Ok(()) } else { Err(EBUSY) }
    }

    #[inline(never)]
    fn try_bar(
        this: &Arc<Self>,
        epoch: Epoch,
        frame: &rx_normalize::Frame<'_, '_, CpuPacket>,
    ) -> core::result::Result<bool, ReceiveError> {
        if !matches!(frame.plan().format(), Format::Native { .. }) {
            return Ok(false);
        }
        let control = FrameControl::from_wire(
            Cursor::new(frame.chunks()?)
                .read::<2>()
                .map_err(AdmissionError::from)?,
        );
        if control.frame_type() != FrameType::Control || control.subtype() != 8 {
            return Ok(false);
        }
        if control.version() != 0
            || control.protected()
            || frame.metadata().fcs_error()
            || frame.metadata().security.icv_error
            || frame.metadata().security.tkip_mic_error
        {
            return Err(AdmissionError::Hardware.into());
        }
        // BAR is at most 16-byte header + two-byte control + sixteen
        // four-byte records. Never allocate or linearize a data payload.
        let mut bytes = [0; 82];
        let mut len = 0usize;
        for chunk in frame.chunks()? {
            let end = len.checked_add(chunk.len()).ok_or(EOVERFLOW)?;
            bytes
                .get_mut(len..end)
                .ok_or(EINVAL)?
                .copy_from_slice(chunk);
            len = end;
        }
        let parsed = Frame::parse(&bytes[..len]).map_err(|_| EINVAL)?;
        let bar = Bar::from_frame(parsed).map_err(|_| EINVAL)?;
        if !bar.remainder.is_empty() {
            return Err(EINVAL.into());
        }
        if matches!(bar.information, BarInformation::Group { .. }) {
            return Ok(false);
        }
        if !frame.metadata().unicast() {
            return Err(AdmissionError::Header.into());
        }
        if let BarInformation::Multi(records) = bar.information {
            let mut seen = 0u16;
            for request in records.requests() {
                let tid = request.tid.get();
                if usize::from(tid) >= peer::LANES || seen & (1 << tid) != 0 {
                    return Err(AdmissionError::Header.into());
                }
                seen |= 1 << tid;
            }
        }
        let mut notices = Notices::new();
        let _gate = this.gate.lock();
        {
            let mut state = this.state.lock();
            if !this.admitted(&state) {
                return Ok(true);
            }
            let (station, peer) = this
                .identity(epoch, frame.metadata().wlan)
                .ok_or(AdmissionError::Link)?;
            let entry = state.peer(peer).ok_or(AdmissionError::Link)?;
            let link = entry
                .owner
                .with_link(station, |link, _, _| link)
                .ok_or(AdmissionError::Link)?;
            if bar.receiver != link.addresses.local || bar.transmitter != link.addresses.peer {
                return Err(AdmissionError::Header.into());
            }
            let now = monotonic_ms();
            let mut apply = |request| {
                if let Err(error) = entry.owner.bar(
                    link,
                    request,
                    now,
                    |link| this.current(link),
                    |event| notices.released(event),
                ) {
                    notices.push(Notice::Rejected(ReceiveError::Dispatch(error)));
                }
            };
            match bar.information {
                BarInformation::Single(request) => apply(request),
                BarInformation::Multi(records) => records.requests().for_each(apply),
                // Groupcast-with-retries does not use a unicast BA lane.
                BarInformation::Group { .. } => return Ok(false),
            }
            Self::arm(this, &mut state, now);
        }
        notices.publish(epoch, &this.delivery);
        Ok(true)
    }
}

impl<T: Send + 'static, C: mt7925_status::Delivery<T>, D: Delivery> mt7925_rx::Owner
    for Arc<Association<T, C, D>>
{
    type Key = Material;

    fn with_link<R>(
        &mut self,
        epoch: Epoch,
        metadata: &Metadata,
        visit: impl FnOnce(Link, DataPolicy, &KeyTables<'_, Material>) -> R,
    ) -> Option<R> {
        let mut state = self.state.lock();
        if !self.admitted(&state) {
            return None;
        }
        let (station, peer) = self
            .stations
            .encode(|registry| rx_admission::data_peer(registry, epoch, metadata))?;
        state
            .peer(peer)?
            .owner
            .with_link(station, |link, policy, tables| visit(link, policy, tables))
    }

    fn mpdu(&mut self, packet: Complete) -> Result {
        let _gate = self.gate.lock();
        let mut notices = Notices::new();
        {
            let mut state = self.state.lock();
            if !self.admitted(&state) {
                return Ok(());
            }
            let now = monotonic_ms();
            if let Some(entry) = state.peer(packet.binding().link().peer) {
                entry.owner.receive(
                    packet,
                    now,
                    |link| self.current(link),
                    |event| notices.released(event),
                );
            } else {
                notices.push(Notice::Rejected(AdmissionError::Link.into()));
            }
            Association::arm(self, &mut state, now);
        }
        notices.publish(self.epoch, &self.delivery);
        Ok(())
    }

    fn fragment(&mut self, packet: Queued) -> Result {
        let _gate = self.gate.lock();
        let binding = packet.binding();
        let result = {
            let mut state = self.state.lock();
            if !self.admitted(&state) {
                return Ok(());
            }
            let now = monotonic_ms();
            let result = if self.current(binding.link()) {
                state
                    .peer(binding.link().peer)
                    .ok_or(ReceiveError::Admission(AdmissionError::Link))
                    .and_then(|entry| entry.fragment(packet, self.limits, now))
            } else {
                Err(AdmissionError::Link.into())
            };
            Association::arm(self, &mut state, now);
            result
        };
        match result {
            Ok(Some((link, batch))) => self.delivery.data(link, batch),
            Ok(None) => {}
            Err(error) => self.delivery.management().rejected(self.epoch, error),
        }
        Ok(())
    }

    fn early_control(&mut self, packet: mt7925_rx::EarlyPacket) -> Result {
        let _gate = self.gate.lock();
        if self.admitted(&self.state.lock()) {
            self.delivery
                .management()
                .receive_control(mt7925_rx::ControlPacket::Early(packet))?;
        }
        Ok(())
    }

    fn non_data(&mut self, epoch: Epoch, frame: rx_normalize::Frame<'_, '_, CpuPacket>) -> Result {
        match Association::try_bar(self, epoch, &frame) {
            Ok(true) => return Ok(()),
            Err(error) => {
                self.rejected(epoch, error);
                return Ok(());
            }
            Ok(false) => {}
        }
        let _gate = self.gate.lock();
        let admitted = self.admitted(&self.state.lock());
        if admitted {
            if let Some(capture) = self.capture_management(epoch, &frame) {
                let packet = ManagementPacket::detach(frame, capture)?;
                self.delivery
                    .management()
                    .receive_control(mt7925_rx::ControlPacket::Management(packet))
            } else {
                self.delivery.management().non_data(epoch, frame)
            }
        } else {
            Ok(())
        }
    }

    fn status(&mut self, _: Epoch, _: Status) -> Result {
        // The enclosing RxStatus routes all TXS to the original status owner.
        Ok(())
    }

    fn rejected(&mut self, epoch: Epoch, error: ReceiveError) {
        let _gate = self.gate.lock();
        let admitted = self.admitted(&self.state.lock());
        if admitted {
            self.delivery.management().rejected(epoch, error);
        }
    }

    fn malformed(&mut self, epoch: Epoch, packet: PacketKind, error: mac_rx::Error) {
        let _gate = self.gate.lock();
        let admitted = self.admitted(&self.state.lock());
        if admitted {
            self.delivery.management().malformed(epoch, packet, error);
        }
    }
}

impl<T: Send + 'static, C: mt7925_status::Delivery<T>, D: Delivery> WorkItem
    for Association<T, C, D>
{
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let _gate = this.gate.lock();
        let mut notices = Notices::new();
        let mut inactive;
        {
            let mut state = this.state.lock();
            state.armed = None;
            if !this.admitted(&state) {
                return;
            }
            inactive = core::mem::replace(&mut state.inactivity, KVVec::new());
            let now = monotonic_ms();
            // Bound one callback by the number of due peer owners, rather
            // than scanning/releasing every peer during a large burst.
            for entry in state
                .peers
                .iter_mut()
                .filter(|entry| entry.deadline().is_some_and(|deadline| deadline <= now))
                .take(EXPIRY_PEERS)
            {
                entry.expire_fragments(now);
                entry.owner.expire(
                    now,
                    |link| this.current(link),
                    |event| match event {
                        Released::Inactive {
                            peer,
                            agreement,
                            ticket,
                        } => {
                            // One entry per lane and at most EXPIRY_PEERS peers.
                            // The storage was allocated before device startup.
                            if inactive
                                .push_within_capacity((peer, agreement, ticket))
                                .is_err()
                            {
                                notices.push(Notice::Rejected(ReceiveError::Kernel(EIO)));
                            }
                        }
                        other => notices.released(other),
                    },
                );
            }
            Self::arm(&this, &mut state, now);
        }
        notices.publish(this.epoch, &this.delivery);
        for (peer, agreement, ticket) in inactive.drain_all() {
            this.delivery.management().inactive(peer, agreement, ticket);
        }
        this.state.lock().inactivity = inactive;
    }
}
