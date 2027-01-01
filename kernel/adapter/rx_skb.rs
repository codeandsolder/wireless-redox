// SPDX-License-Identifier: GPL-2.0-only
//! Linux Ethernet delivery from admitted native scatter frames.
//!
//! Stage the complete batch before exposing any skb to the network stack.
//! Each referenced fragment is bound to the exact original CPU-owned RX
//! span, not merely an equal byte sequence. No mutable skb access escapes
//! staging while the native receive owners remain borrowed.

use core::ptr::NonNull;
use kernel::{
    bindings::{net_device, sk_buff},
    prelude::*,
};
use wireless_ath12k::{
    peer::{Registry, Resolved},
    rx_admission::{
        self, Admitted, Assembly, AssemblyError, AssemblyLimits, AssemblyProgress, Binding,
        KeyTables, MichaelVerifier, Part, Policy, Route,
    },
    rx_compact::Metadata,
    rx_fragment::{self, ReinjectionRoute, ReplayOwner},
    rx_msdu::{Chain, Fragment, Packet, Storage},
    rx_owner::CpuBuffer,
    rx_wire::MetadataVersion,
};
use wireless_cfg80211::{
    dispatch::{
        self,
        replies::{ControlRx, Encoding, Event},
    },
    runtime::control_port,
};
use wireless_ieee80211::{
    msdu::{Ethernet, LinearEthernet},
    scatter::{Cursor, Span},
    sequence::Sequence,
};
use wireless_mac80211::{
    rx_data::{AggregateFormat, DeliveryFrame, Role},
    rx_security::{Keys, MichaelFailure},
};

use super::{data_vdev, packets::RxPacket, tx_skb::Skb};

// Keep short protocol headers linear; the rest of the payload is shared.
const LINEAR_PAYLOAD: usize = 64;

unsafe extern "C" {
    fn wireless_redox_rx_skb_alloc(bytes: u32) -> *mut sk_buff;
    fn wireless_redox_rx_skb_append(skb: *mut sk_buff, data: *const u8, bytes: u32) -> c_int;
    fn wireless_redox_rx_skb_deliver(
        skb: *mut sk_buff,
        dev: *mut net_device,
        checksum_verified: bool,
    ) -> c_int;
    fn wireless_redox_rx_skb_enqueue(
        skb: *mut sk_buff,
        dev: *mut net_device,
        checksum_verified: bool,
    ) -> c_int;
}

pub(crate) struct Frame {
    skb: Skb,
    checksum_verified: bool,
}

impl Frame {
    pub(crate) fn len(&self) -> u32 {
        self.skb.len()
    }

    fn protocol(&self) -> Option<u16> {
        self.skb.header().map(|header| header.protocol)
    }

    /// Enqueue from process context, rather than calling the NAPI-only
    /// receive helper from a sleepable endpoint worker.
    ///
    /// # Safety
    /// Retain the actual registered device through enqueue; unregister
    /// must join the endpoint and Linux backlog before freeing it.
    pub(crate) unsafe fn enqueue(self, dev: NonNull<net_device>) -> c_int {
        // SAFETY: the caller holds the original live endpoint; the skb
        // is CPU-owned and contains the complete Ethernet header.
        unsafe {
            wireless_redox_rx_skb_enqueue(self.skb.into_raw(), dev.as_ptr(), self.checksum_verified)
        }
    }

    /// Transfer the staged Ethernet frame to Linux receive processing.
    ///
    /// # Safety
    /// The caller is in a valid RX softirq context and retains a live,
    /// registered target netdev for this admitted interface. The device
    /// must remain valid for normal Linux receive processing.
    pub(crate) unsafe fn deliver(self, dev: NonNull<net_device>) -> c_int {
        // SAFETY: staging has ended, native RX owners were released, the
        // skb is uniquely owned and contains a complete Ethernet header.
        unsafe {
            wireless_redox_rx_skb_deliver(self.skb.into_raw(), dev.as_ptr(), self.checksum_verified)
        }
    }
}

/// A complete encoded control-port notification, independent of the RX
/// allocation. Publish only to the exact socket in the event; a failed
/// netlink notification never falls back to the Ethernet path.
pub(crate) struct ControlFrame {
    protocol: u16,
    pub event: Event,
    pub output: KVec<u8>,
}

impl ControlFrame {
    fn encode(
        rx: ControlRx,
        payload: Span<'_>,
        align64: bool,
    ) -> core::result::Result<Self, DeliveryError> {
        // Fixed identity, MAC, protocol, flags and alignment consume
        // less than 128 bytes, including final NLA padding.
        let capacity = payload.len().checked_add(128).ok_or(EOVERFLOW)?;
        let mut output = KVec::with_capacity(capacity, GFP_ATOMIC).map_err(|_| ENOMEM)?;
        output.resize(capacity, 0, GFP_ATOMIC).map_err(|_| ENOMEM)?;
        let event = rx.event(
            Encoding::new(&mut output, 0, align64),
            payload.len(),
            |out| {
                Cursor::new(payload.chunks())
                    .read_into(out)
                    .map_err(|_| wireless_cfg80211::nl80211::Error::Payload)
            },
        )?;
        Ok(Self {
            protocol: rx.header.protocol,
            event,
            output,
        })
    }
}

/// Exactly one destination owns each admitted frame.
pub(crate) enum Delivery {
    Ethernet(Frame),
    Netlink(ControlFrame),
}

/// Keep the common single Ethernet delivery inline and allocate only for
/// additional deliveries or control notifications.
pub(crate) struct Deliveries {
    first: Option<Frame>,
    rest: KVec<Delivery>,
}

impl Deliveries {
    pub(crate) const fn new() -> Self {
        Self { first: None, rest: KVec::new() }
    }

    fn push(&mut self, delivery: Delivery) -> Result {
        match delivery {
            Delivery::Ethernet(frame) if self.first.is_none() && self.rest.is_empty() => {
                self.first = Some(frame);
                Ok(())
            }
            other => self.rest.push(other, GFP_ATOMIC).map_err(|_| ENOMEM),
        }
    }

    pub(crate) fn into_frames(self) -> impl Iterator<Item = Delivery> {
        Iterator::chain(self.first.into_iter().map(Delivery::Ethernet), self.rest)
    }
}

impl Delivery {
    pub(crate) fn allowed(&self, port: wireless_mac80211::rx_data::Port) -> bool {
        let protocol = match self {
            Self::Ethernet(frame) => frame.protocol(),
            Self::Netlink(frame) => Some(frame.protocol),
        };
        protocol.is_some_and(|protocol| port.check(protocol).is_ok())
    }
}

/// Original authenticated peer and endpoint. AP and STA use the same
/// negotiated transport scope; no Ethernet fallback bypasses AP policy.
#[derive(Clone, Copy, Eq, PartialEq)]
struct DestinationIdentity {
    vdev: data_vdev::Binding,
    scope: control_port::ReceiveIdentity,
}

pub(crate) struct Destination<'a> {
    pub(crate) scope: &'a control_port::Receive<'a>,
    pub(crate) vdev: data_vdev::Binding,
    pub(crate) align64: bool,
}

impl Destination<'_> {
    fn identity(&self) -> DestinationIdentity {
        DestinationIdentity {
            vdev: self.vdev,
            scope: self.scope.identity(),
        }
    }

    fn check(&self, peer: Resolved, policy: Policy) -> core::result::Result<(), DeliveryError> {
        let identity = self.scope.identity();
        let (role, vdev_role) = if self.scope.is_ap() {
            (
                Role::AccessPoint,
                wireless_cfg80211::inventory::capability::Role::Ap,
            )
        } else {
            (
                Role::Station,
                wireless_cfg80211::inventory::capability::Role::Station,
            )
        };
        if policy.role != role
            || self.vdev.role() != vdev_role
            || identity.link != self.vdev.link()
            || identity.local != self.vdev.address()
            || identity.remote != peer.spec.address
            || identity.peer_lifetime != peer.station.generation()
            || peer.spec.vif != self.vdev.target()
            || policy.local != identity.local
            || (policy.port, policy.cleartext) != self.scope.policy()
        {
            return Err(dispatch::Error::STALE.into());
        }
        Ok(())
    }

    fn select(
        &self,
        frame: Ethernet<'_>,
        protected: bool,
    ) -> core::result::Result<control_port::Delivery, DeliveryError> {
        Ok(self.scope.deliver(frame.header, protected)?)
    }

    fn netlink(
        &self,
        rx: ControlRx,
        payload: Span<'_>,
    ) -> core::result::Result<ControlFrame, DeliveryError> {
        ControlFrame::encode(rx, payload, self.align64)
    }
}

/// Private receive staging. A caller may choose multiple Ethernet frames
/// from the original fully admitted packet, including A-MSDU subframes.
/// Frames cannot escape this object before all receive borrows end.
pub(crate) struct Stage<'a, S: Storage<RxPacket>> {
    packet: &'a Chain<RxPacket, S>,
    frames: KVec<Frame>,
    failed: bool,
}

impl<S: Storage<RxPacket>> Stage<'_, S> {
    /// Stage an Ethernet result from the native admission/delivery path.
    /// The caller must pass the qualified checksum result for this frame.
    pub(crate) fn ethernet(&mut self, frame: Ethernet<'_>, checksum_verified: bool) -> Result {
        if self.failed {
            return Err(EINVAL);
        }
        let result = build_frame(self.packet, frame, checksum_verified)
            .and_then(|frame| self.frames.push(frame, GFP_ATOMIC).map_err(Into::into));
        self.failed = result.is_err();
        result
    }
}

fn build_frame<S: Storage<RxPacket>>(
    packet: &Chain<RxPacket, S>,
    frame: Ethernet<'_>,
    checksum_verified: bool,
) -> Result<Frame> {
    let payload = frame.payload;
    let mut page_backed = true;
    // Validate provenance even for the short copied linear prefix.
    // Reassembled skb storage has no page-pool reference to attach.
    for chunk in payload.chunks() {
        let fragment = packet.locate(chunk, RxPacket::bytes).map_err(|_| EINVAL)?;
        page_backed &= matches!(fragment.owner, RxPacket::Page(_));
    }
    let linear = if page_backed {
        payload.len().min(LINEAR_PAYLOAD)
    } else {
        payload.len()
    };
    let header = frame.header.to_wire();
    let bytes =
        u32::try_from(header.len().checked_add(linear).ok_or(EOVERFLOW)?).map_err(|_| EOVERFLOW)?;
    // SAFETY: fresh private, aligned skb or NULL, no publication.
    let raw = NonNull::new(unsafe { wireless_redox_rx_skb_alloc(bytes) }).ok_or(ENOMEM)?;
    // SAFETY: this fresh skb has unique metadata and no other owner.
    let skb = unsafe { Skb::from_raw(raw.as_ptr()) }?;
    append(raw, &header)?;
    for chunk in payload.range(0, linear).map_err(|_| EINVAL)?.chunks() {
        append(raw, chunk)?;
    }
    for chunk in payload.suffix(linear).map_err(|_| EINVAL)?.chunks() {
        let fragment = packet.locate(chunk, RxPacket::bytes).map_err(|_| EINVAL)?;
        let RxPacket::Page(page) = fragment.owner else {
            return Err(EINVAL);
        };
        // SAFETY: the skb remains private until prepare returns; the
        // validated fragment belongs to this synchronized page owner.
        unsafe { page.attach(raw, fragment.offset, fragment.length) }?;
    }
    Ok(Frame {
        skb,
        checksum_verified,
    })
}

fn append(raw: NonNull<sk_buff>, chunk: &[u8]) -> Result {
    let bytes = u32::try_from(chunk.len()).map_err(|_| EOVERFLOW)?;
    // SAFETY: private skb with checked capacity in C; borrowed chunk
    // remains initialized and live for the duration of the copy.
    kernel::error::to_result(unsafe {
        wireless_redox_rx_skb_append(raw.as_ptr(), chunk.as_ptr(), bytes)
    })
}

/// Consume the original packet only after its complete delivery batch has
/// been staged. The admission callback must finish replay/authentication
/// and resolve all Ethernet subframes before returning success. A failure
/// drops every staged skb; no partially delivered aggregate escapes.
pub(crate) fn prepare<S: Storage<RxPacket>>(
    packet: Chain<RxPacket, S>,
    admit: impl for<'a> FnOnce(&'a Chain<RxPacket, S>, &mut Stage<'a, S>) -> Result,
) -> Result<KVec<Frame>> {
    let frames = {
        let mut stage = Stage {
            packet: &packet,
            frames: KVec::new(),
            failed: false,
        };
        admit(&packet, &mut stage)?;
        if stage.failed {
            return Err(EINVAL);
        }
        stage.frames
    };
    // All Rust borrows are over before Linux can mutate or clone the skbs.
    // Referenced pages now survive via the skb's page-pool refs alone.
    drop(packet);
    Ok(frames)
}

/// Deferred native RX packet storage, independent of the destination ring.
pub(crate) enum CpuSlots {
    Single(Option<CpuBuffer<RxPacket>>),
    Multiple(KVec<Option<CpuBuffer<RxPacket>>>),
}

impl CpuSlots {
    /// Transfer the NAPI scratch chain exactly once. An MSDU that fits in
    /// one DMA buffer carries its owner inline through deferred delivery.
    pub(crate) fn detach(packet: Packet<'_, RxPacket>) -> Result<Chain<RxPacket, Self>> {
        let count = packet.len();
        if count == 1 {
            return packet.detach(Self::Single(None)).map_err(|_| EINVAL);
        }
        let mut storage = KVec::with_capacity(count, GFP_ATOMIC)?;
        for _ in 0..count {
            storage.push(None, GFP_ATOMIC)?;
        }
        packet.detach(Self::Multiple(storage)).map_err(|_| EINVAL)
    }
}

impl AsRef<[Option<CpuBuffer<RxPacket>>]> for CpuSlots {
    fn as_ref(&self) -> &[Option<CpuBuffer<RxPacket>>] {
        match self {
            Self::Single(buffer) => core::slice::from_ref(buffer),
            Self::Multiple(buffers) => buffers,
        }
    }
}

impl AsMut<[Option<CpuBuffer<RxPacket>>]> for CpuSlots {
    fn as_mut(&mut self) -> &mut [Option<CpuBuffer<RxPacket>>] {
        match self {
            Self::Single(buffer) => core::slice::from_mut(buffer),
            Self::Multiple(buffers) => buffers,
        }
    }
}

/// Live station/link/key identity captured before buffering or reorder.
/// The owned chain can move between receive workers without copying bytes.
pub(crate) struct Queued {
    packet: Chain<RxPacket, CpuSlots>,
    metadata: Metadata,
    binding: Binding,
}

#[derive(Debug)]
pub(crate) enum DeliveryError {
    Kernel(Error),
    Admission(rx_admission::Error),
    Assembly(AssemblyError),
    Fragment(rx_fragment::Error),
    Control(dispatch::Error),
    Mesh,
}

impl From<Error> for DeliveryError {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}

impl From<dispatch::Error> for DeliveryError {
    fn from(error: dispatch::Error) -> Self {
        Self::Control(error)
    }
}

impl From<rx_admission::Error> for DeliveryError {
    fn from(error: rx_admission::Error) -> Self {
        Self::Admission(error)
    }
}

// Keep the checked first-header path. Later subframes can select a
// collector, but cannot bind a key until the original header is recovered.
enum Selection<'a> {
    First(rx_admission::CheckedLookup<'a>),
    Member { peer: Resolved, route: Route, metadata: &'a Metadata },
}

pub(crate) struct Prepared<'a> {
    packet: &'a mut Option<Chain<RxPacket, CpuSlots>>,
    selection: &'a Selection<'a>,
    epoch: u64,
}

impl Prepared<'_> {
    #[inline(never)]
    pub(crate) fn with_packet<R>(
        packet: Chain<RxPacket, CpuSlots>,
        metadata: &Metadata,
        version: MetadataVersion,
        registry: &super::peer_group::Group,
        epoch: u64,
        run: impl FnOnce(Prepared<'_>) -> R,
    ) -> core::result::Result<R, DeliveryError> {
        let route = Route::from_packet(&packet, version)?;
        let selection = registry.with_peers(|peers| -> core::result::Result<_, DeliveryError> {
            let peers = peers.ok_or(ENODEV)?;
            if metadata.msdu.first() {
                Ok(Selection::First(rx_admission::CheckedLookup::new(peers, route, metadata)?))
            } else {
                let peer = rx_admission::native_ap_peer(peers, route, *metadata)?;
                Ok(Selection::Member { peer, route, metadata })
            }
        })?;
        let mut packet = Some(packet);
        Ok(run(Prepared { packet: &mut packet, selection: &selection, epoch }))
    }

    pub(crate) fn peer(&self) -> Resolved {
        match self.selection {
            Selection::First(checked) => checked.peer(),
            Selection::Member { peer, .. } => *peer,
        }
    }

    pub(crate) fn metadata(&self) -> &Metadata {
        match self.selection {
            Selection::First(checked) => checked.metadata(),
            Selection::Member { metadata, .. } => metadata,
        }
    }

    pub(crate) const fn epoch(&self) -> u64 { self.epoch }

    #[inline(never)]
    pub(crate) fn capture<K>(
        self,
        registry: &super::peer_group::Group,
        tables: &KeyTables<'_, K>,
        collector: &Collector,
    ) -> core::result::Result<Queued, DeliveryError> {
        let mut metadata = *self.metadata();
        let checked;
        let lookup = match self.selection {
            Selection::First(first) => first,
            Selection::Member { peer, route, .. } => {
                collector.continue_native(self.packet.as_ref().ok_or(EINVAL)?, &mut metadata, self.epoch)?;
                checked = registry.with_peers(|peers| {
                    let peers = peers.ok_or(ENODEV)?;
                    rx_admission::CheckedLookup::new(peers, *route, &metadata).map_err(DeliveryError::from)
                })?;
                if checked.peer() != *peer {
                    return Err(rx_admission::Error::ChangedBinding.into());
                }
                &checked
            }
        };
        let binding = registry.with_peers(|peers| {
            let peers = peers.ok_or(ENODEV)?;
            lookup.capture(peers, tables).map_err(DeliveryError::from)
        })?;
        Ok(Queued { packet: self.packet.take().ok_or(EINVAL)?, metadata, binding })
    }
}

impl Queued {
    /// Resolve a chain that has already been detached from its RX ring.
    pub(crate) fn lookup_any<S: Storage<RxPacket>>(
        packet: &Chain<RxPacket, S>,
        metadata: Metadata,
        version: MetadataVersion,
        registry: &Registry<'_>,
    ) -> core::result::Result<rx_admission::Lookup, DeliveryError> {
        let route = Route::from_packet(packet, version)?;
        Ok(rx_admission::lookup(registry, route, metadata)?)
    }

    /// Capture an independently owned RX chain after resolving its exact
    /// station and arrival-time key evidence in process context.
    #[inline(never)]
    pub(crate) fn capture_owned<K>(
        packet: Chain<RxPacket, CpuSlots>,
        metadata: Metadata,
        version: MetadataVersion,
        registry: &super::peer_group::Group,
        tables: &KeyTables<'_, K>,
    ) -> core::result::Result<Self, DeliveryError> {
        let route = Route::from_packet(&packet, version)?;
        let binding = registry.with_peers(|peers| {
            let peers = peers.ok_or(ENODEV)?;
            rx_admission::capture(peers, route, metadata, tables).map_err(DeliveryError::from)
        })?;
        Ok(Self {
            packet,
            metadata,
            binding,
        })
    }

    /// Resolve station and key inventory before capturing any replay
    /// evidence. The caller serializes lookup/capture with peer changes.
    pub(crate) fn lookup(
        packet: &Packet<'_, RxPacket>,
        metadata: Metadata,
        version: MetadataVersion,
        registry: &Registry<'_>,
    ) -> core::result::Result<rx_admission::Lookup, DeliveryError> {
        let route = Route::from_packet(packet, version)?;
        Ok(rx_admission::lookup(registry, route, metadata)?)
    }

    /// Capture the current security identity, then release the ring's
    /// scratch slots while retaining every synchronized payload owner.
    pub(crate) fn capture<K>(
        packet: Packet<'_, RxPacket>,
        metadata: Metadata,
        version: MetadataVersion,
        registry: &Registry<'_>,
        tables: &KeyTables<'_, K>,
    ) -> core::result::Result<Self, DeliveryError> {
        let route = Route::from_packet(&packet, version)?;
        let binding = rx_admission::capture(registry, route, metadata, tables)?;
        let packet = CpuSlots::detach(packet)?;
        Ok(Self {
            packet,
            metadata,
            binding,
        })
    }

    pub(crate) const fn binding(&self) -> Binding {
        self.binding
    }

    pub(crate) const fn metadata(&self) -> Metadata {
        self.metadata
    }

    pub(crate) const fn length(&self) -> u16 {
        self.packet.length()
    }

    #[inline(never)]
    pub(crate) fn part<'data: 'scratch, 'scratch>(
        &'data self,
        slices: &'scratch mut [&'data [u8]],
    ) -> Result<Part<'scratch>> {
        let bytes = self
            .packet
            .borrow(RxPacket::bytes, slices)
            .map_err(|_| EINVAL)?;
        Ok(Part {
            binding: self.binding,
            metadata: self.metadata,
            bytes,
        })
    }
}

/// The exact returned reassembly owner and its opaque routing hint.
/// The queue/key owners must still be revalidated at ordered admission.
pub(crate) struct Returned {
    fragment: Fragment<RxPacket>,
    route: ReinjectionRoute,
}

pub(crate) struct ReassembledBatch {
    pub route: ReinjectionRoute,
    pub admitted: Admitted,
    pub frame: Delivery,
}

impl Returned {
    pub(crate) fn capture(
        mut packet: Packet<'_, RxPacket>,
    ) -> core::result::Result<Self, DeliveryError> {
        if !packet.reinjected() || packet.len() != 1 {
            return Err(EINVAL.into());
        }
        let mut fragment = packet.next().ok_or(EINVAL)?;
        let route = fragment
            .buffer
            .owner_mut()
            .replay_slot()
            .and_then(|slot| slot.route())
            .ok_or(EINVAL)?;
        Ok(Self { fragment, route })
    }

    pub(crate) const fn route(&self) -> ReinjectionRoute {
        self.route
    }

    /// Consume the single original skb only after the native code commits
    /// the authenticated PN range against its live queue/key incarnation.
    /// Fragment reassembly excludes A-MSDU; the Ethernet payload remains
    /// in its original allocation and only the discarded header changes.
    pub(crate) fn prepare<K, Q>(
        mut self,
        registry: &Registry<'_>,
        keys: Option<&mut Keys<K>>,
        queue: &wireless_ath12k::reo::Queue<Q>,
        policy: Policy,
        destination: &Destination<'_>,
    ) -> core::result::Result<ReassembledBatch, DeliveryError> {
        destination.check(self.route.peer, policy)?;
        let (route, admitted, plan, checksum_verified) = {
            let admitted = rx_admission::admit_reinjected(
                registry,
                keys,
                queue,
                &mut self.fragment,
                policy,
                RxPacket::bytes,
            )
            .map_err(DeliveryError::Fragment)?;
            let checksum_verified = admitted.received.checksum_verified;
            let mut deliveries = admitted
                .received
                .deliveries(AggregateFormat::Plain)
                .map_err(rx_admission::Error::Normalize)?;
            let frame = deliveries
                .next()
                .transpose()
                .map_err(|error| {
                    rx_admission::Error::Normalize(wireless_ath12k::rx_decap::Error::Mac(error))
                })?
                .ok_or(EINVAL)?;
            let DeliveryFrame::Ethernet(frame) = frame else {
                return Err(DeliveryError::Mesh);
            };
            if deliveries.next().is_some() {
                return Err(EINVAL.into());
            }
            let protected = matches!(&admitted.admitted, Admitted::Protected(_));
            let header = match destination.select(frame, protected)? {
                control_port::Delivery::Ethernet(header) => header,
                control_port::Delivery::Netlink(rx) => {
                    let output = destination.netlink(rx, frame.payload)?;
                    return Ok(ReassembledBatch {
                        route: admitted.route,
                        admitted: admitted.admitted,
                        frame: Delivery::Netlink(output),
                    });
                }
            };
            let plan = LinearEthernet::new(Ethernet { header, ..frame }, admitted.backing())
                .map_err(|_| EINVAL)?;
            (admitted.route, admitted.admitted, plan, checksum_verified)
        };
        let RxPacket::Reassembled(mut packet) = self.fragment.buffer.into_owner() else {
            return Err(EINVAL.into());
        };
        plan.apply(packet.bytes_mut()).map_err(|_| EINVAL)?;
        let raw = KBox::into_inner(packet).into_raw(plan.range())?;
        // SAFETY: into_raw transferred the original exclusive, unmapped
        // linear skb, now containing the checked Ethernet extent.
        let skb = unsafe { Skb::from_raw(raw.as_ptr()) }?;
        Ok(ReassembledBatch {
            route,
            admitted,
            frame: Delivery::Ethernet(Frame {
                skb,
                checksum_verified,
            }),
        })
    }
}

impl Queued {
    /// The MIC exception is notification-only. Consuming the original
    /// owner here prevents it from ever entering ordinary data delivery.
    pub(crate) fn report_michael<K>(
        self,
        registry: &Registry<'_>,
        tables: &KeyTables<'_, K>,
        policy: Policy,
        verifier: &mut impl MichaelVerifier<K>,
    ) -> core::result::Result<MichaelFailure, DeliveryError> {
        let mut slices = [&[][..]; WINDOWS];
        let part = self.part(&mut slices)?;
        Ok(rx_admission::report_hardware_michael(
            registry, &part, tables, policy, verifier,
        )?)
    }
}

/// One complete MPDU with its original arrival-time peer/key evidence.
/// Its owner is accepted directly by the complete-packet BA receive API;
/// no partial hardware MSDU can enter that reorder window.
pub(crate) struct Complete {
    packets: KVec<Queued>,
    binding: Binding,
    sequence: Sequence,
}

impl Complete {
    pub(crate) const fn binding(&self) -> Binding {
        self.binding
    }
    pub(crate) const fn sequence(&self) -> Sequence {
        self.sequence
    }
    pub(crate) fn parts(&self) -> &[Queued] {
        &self.packets
    }
}

impl wireless_ath12k::rx_dispatch::Mpdu for Complete {
    fn binding(&self) -> &Binding {
        &self.binding
    }
}

pub(crate) struct Collected {
    /// A new first MSDU resynchronizes an incomplete old aggregate.
    pub discarded: u16,
    pub complete: Option<Complete>,
}

/// A complete MPDU for synchronous admission. Reuses collector storage and
/// clears its owned packet buffers on every exit.
pub(crate) struct Ready<'a>(&'a mut KVec<Queued>);

impl Drop for Ready<'_> {
    fn drop(&mut self) {
        self.0.clear();
    }
}

/// One collector per hardware receive domain. Boundaries, peer/key epochs,
/// lengths and negotiated storage limits are checked before buffering.
/// Allocation or validation failure drops the whole incomplete aggregate.
pub(crate) struct Collector {
    assembly: Assembly,
    packets: KVec<Queued>,
    epoch: Option<u64>,
}

impl Collector {
    pub(crate) const fn new(limits: AssemblyLimits) -> Self {
        Self {
            assembly: Assembly::new(limits),
            packets: KVec::new(),
            epoch: None,
        }
    }

    pub(crate) fn parts(&self) -> u16 {
        self.assembly.parts()
    }

    /// Expire or flush this domain before changing its station/key owner.
    pub(crate) fn clear(&mut self) -> u16 {
        let count = self.assembly.parts();
        self.epoch = None;
        self.packets.clear();
        self.assembly.clear();
        count
    }

    /// Only the immediate successor of an unconsumed member can share
    /// that MPDU's header. A dropped chain leaves a gap even if the next
    /// successful enqueue has the expected MSDU ordinal.
    #[inline(never)]
    fn continue_native(
        &self,
        packet: &Chain<RxPacket, CpuSlots>,
        metadata: &mut Metadata,
        epoch: u64,
    ) -> core::result::Result<(), DeliveryError> {
        let first = self.packets.first().ok_or(EINVAL)?;
        let previous = self.packets.last().ok_or(EINVAL)?;
        if self.epoch != Some(epoch)
            || self.packets.len() != usize::from(self.parts())
            || !packet.follows_reo(&previous.packet)
            || first.packet.buffer_count() != 1
            || packet.buffer_count() != 1
        {
            return Err(EINVAL.into());
        }
        rx_admission::native_ap_continuation(
            (first.packet.first_event(), &first.metadata),
            (packet.first_event(), metadata),
            self.parts(),
            packet.single_descriptor(RxPacket::zeroed_refill),
        )?;
        Ok(())
    }

    fn append(
        &mut self,
        packet: Queued,
        epoch: Option<u64>,
    ) -> core::result::Result<(u16, AssemblyProgress), DeliveryError> {
        let discarded = if packet.metadata.msdu.first() {
            self.clear()
        } else {
            0
        };
        let progress = match self
            .assembly
            .push(&packet.binding, packet.metadata, packet.length())
        {
            Ok(progress) => progress,
            Err(error) => {
                self.clear();
                return Err(DeliveryError::Assembly(error));
            }
        };
        if self.packets.push(packet, GFP_ATOMIC).is_err() {
            self.clear();
            return Err(ENOMEM.into());
        }
        match progress {
            AssemblyProgress::Pending => self.epoch = epoch,
            AssemblyProgress::Ready => self.epoch = None,
        }
        Ok((discarded, progress))
    }

    /// Immediate delivery can reuse collector storage. Only complete
    /// aggregates are exposed to admission.
    pub(crate) fn push_live(
        &mut self,
        packet: Queued,
        epoch: u64,
    ) -> core::result::Result<Option<Ready<'_>>, DeliveryError> {
        match self.append(packet, Some(epoch))?.1 {
            AssemblyProgress::Pending => Ok(None),
            AssemblyProgress::Ready => {
                self.assembly.clear();
                Ok(Some(Ready(&mut self.packets)))
            }
        }
    }

    /// Deferred reorder needs an independent owner across later pushes.
    pub(crate) fn push(
        &mut self,
        packet: Queued,
    ) -> core::result::Result<Collected, DeliveryError> {
        let (discarded, progress) = self.append(packet, None)?;
        let complete = match progress {
            AssemblyProgress::Pending => None,
            AssemblyProgress::Ready => {
                let packets = core::mem::replace(&mut self.packets, KVec::new());
                self.assembly.clear();
                let first = packets.first().ok_or(EINVAL)?;
                let binding = first.binding;
                let sequence = Sequence::new(first.metadata.mpdu.sequence());
                Some(Complete {
                    packets,
                    binding,
                    sequence,
                })
            }
        };
        Ok(Collected {
            discarded,
            complete,
        })
    }
}

// Maximum number of windows for a 14-bit MSDU with 128-byte compact
// metadata and up to three bytes of first-window padding.
const WINDOW_PAYLOAD: usize =
    wireless_ath12k::rx_wire::RX_DMA_BYTES as usize - wireless_ath12k::rx_compact::DESCRIPTOR_BYTES;
pub(crate) const WINDOWS: usize = 1 + (0x3fffusize - (WINDOW_PAYLOAD - 3)).div_ceil(WINDOW_PAYLOAD);

pub(crate) struct Batch {
    pub binding: Binding,
    destination: DestinationIdentity,
    policy: Policy,
    pub admitted: Admitted,
    pub frames: Deliveries,
}

impl Batch {
    pub(crate) fn activation(&self) -> wireless_cfg80211::inventory::Activation {
        self.destination.vdev.activation()
    }

    /// Revalidate the actual live peer, original destination and key epoch
    /// after deferred authentication and before Linux or netlink delivery.
    /// Do not commit replay twice. A port transition may still permit
    /// control frames; the caller checks each frame against the returned
    /// current port. A change to framing or association policy is stale.
    pub(crate) fn revalidate<K>(
        &self,
        registry: &Registry<'_>,
        tables: &KeyTables<'_, K>,
        current: Policy,
        destination: &Destination<'_>,
    ) -> core::result::Result<wireless_mac80211::rx_data::Port, DeliveryError> {
        self.binding.check_current(registry, tables)?;
        destination.check(self.binding.peer(), current)?;
        if self.destination != destination.identity()
            || self.policy
                != (Policy {
                    port: wireless_mac80211::rx_data::Port {
                        authorized: self.policy.port.authorized,
                        ..current.port
                    },
                    ..current
                })
        {
            return Err(dispatch::Error::STALE.into());
        }
        let protected = match &self.admitted {
            Admitted::Open => false,
            Admitted::Protected(proof) => {
                tables
                    .get(proof.identity().scope)
                    .map_err(rx_admission::Error::from)?
                    .check_proof(proof)
                    .map_err(rx_admission::Error::from)?;
                true
            }
        };
        current
            .cleartext
            .admit(protected, current.port)
            .map_err(|_| dispatch::Error::PERMISSION.into())
    }
}

/// Admit exactly one complete MPDU after any required software reorder.
/// Preserve its captured security identity, revalidate current station/key
/// incarnations, and commit replay exactly once for hardware-split MSDUs.
/// No skb escapes until all native packet owners have been released.
/// Mesh and reinjected fragment traffic use their own admission routes.
/// The Michael verifier runs under the peer IRQ lock and cannot sleep,
/// allocate or call back into the radio. All payload staging follows it.
#[inline(never)]
pub(crate) fn prepare_mpdu<K: AsRef<[u8]>>(
    complete: Ready<'_>,
    registry: &super::peer_group::Group,
    tables: &mut KeyTables<'_, K>,
    policy: Policy,
    michael: &mut impl MichaelVerifier<K>,
    format: AggregateFormat,
    destination: &Destination<'_>,
) -> core::result::Result<Batch, DeliveryError> {
    let first = complete.0.first().ok_or(EINVAL)?;
    destination.check(first.binding.peer(), policy)?;
    let (admitted, frames) = admit_packets(
        complete.0,
        registry,
        tables,
        policy,
        michael,
        format,
        destination,
    )?;
    let binding = first.binding;
    drop(complete);
    Ok(Batch {
        binding,
        destination: destination.identity(),
        policy,
        admitted,
        frames,
    })
}

// Keep cryptographic admission's transient normalization and replay state
// out of the frame holding the original scatter-view storage.
#[inline(never)]
fn admit_views<'a, K: AsRef<[u8]>>(
    registry: &super::peer_group::Group,
    parts: &[Part<'a>],
    tables: &mut KeyTables<'_, K>,
    policy: Policy,
    michael: &mut impl MichaelVerifier<K>,
    output: &mut [Option<wireless_ath12k::rx_decap::Received<'a>>],
) -> core::result::Result<Admitted, DeliveryError> {
    // Only revalidation and the single replay commit need the shared
    // IRQ-safe peer lock. Scratch, skb and netlink allocation stay outside.
    registry.with_peers(|peers| {
        let peers = peers.ok_or(ENODEV)?;
        Ok(rx_admission::admit(
            peers, parts, tables, policy, michael, output,
        )?)
    })
}

// The queued owner remains in the caller until all borrowed staging has
// completed. Do not copy its captured binding into the admission frame.
#[inline(never)]
fn admit_packets<K: AsRef<[u8]>>(
    packets: &[Queued],
    registry: &super::peer_group::Group,
    tables: &mut KeyTables<'_, K>,
    policy: Policy,
    michael: &mut impl MichaelVerifier<K>,
    format: AggregateFormat,
    destination: &Destination<'_>,
) -> core::result::Result<(Admitted, Deliveries), DeliveryError> {
    match packets {
        [packet] => admit_single(
            packet,
            registry,
            tables,
            policy,
            michael,
            format,
            destination,
        ),
        _ => admit_multiple(
            packets,
            registry,
            tables,
            policy,
            michael,
            format,
            destination,
        ),
    }
}

// Single MSDU scratch never overlaps the aggregate allocation path.
#[inline(never)]
fn admit_single<K: AsRef<[u8]>>(
    packet: &Queued,
    registry: &super::peer_group::Group,
    tables: &mut KeyTables<'_, K>,
    policy: Policy,
    michael: &mut impl MichaelVerifier<K>,
    format: AggregateFormat,
    destination: &Destination<'_>,
) -> core::result::Result<(Admitted, Deliveries), DeliveryError> {
    // Ordinary single-MSDU traffic does not allocate admission scratch.
    let mut slices = [&[][..]; WINDOWS];
    let parts = [packet.part(&mut slices)?];
    let mut output = [None];
    let admitted = admit_views(registry, &parts, tables, policy, michael, &mut output)?;
    let protected = matches!(&admitted, Admitted::Protected(_));
    Ok((
        admitted,
        stage_received(
            core::slice::from_ref(packet),
            &mut output,
            format,
            destination,
            protected,
        )?,
    ))
}

#[inline(never)]
fn admit_multiple<K: AsRef<[u8]>>(
    packets: &[Queued],
    registry: &super::peer_group::Group,
    tables: &mut KeyTables<'_, K>,
    policy: Policy,
    michael: &mut impl MichaelVerifier<K>,
    format: AggregateFormat,
    destination: &Destination<'_>,
) -> core::result::Result<(Admitted, Deliveries), DeliveryError> {
    let count = packets.len();
    let mut slices = KVec::with_capacity(count, GFP_ATOMIC).map_err(|_| ENOMEM)?;
    let mut parts = KVec::with_capacity(count, GFP_ATOMIC).map_err(|_| ENOMEM)?;
    let mut output = KVec::with_capacity(count, GFP_ATOMIC).map_err(|_| ENOMEM)?;
    for _ in 0..count {
        slices
            .push([&[][..]; WINDOWS], GFP_ATOMIC)
            .map_err(|_| ENOMEM)?;
        output.push(None, GFP_ATOMIC).map_err(|_| ENOMEM)?;
    }
    for (packet, storage) in packets.iter().zip(slices.iter_mut()) {
        parts
            .push(packet.part(storage)?, GFP_ATOMIC)
            .map_err(|_| ENOMEM)?;
    }
    let admitted = admit_views(registry, &parts, tables, policy, michael, &mut output)?;
    let protected = matches!(&admitted, Admitted::Protected(_));
    Ok((
        admitted,
        stage_received(packets, &mut output, format, destination, protected)?,
    ))
}

// Delivery consumes normalized scatter views independently of admission
// scratch, so neither stage needs the other's temporary stack storage.
#[inline(never)]
fn stage_received<'a>(
    packets: &[Queued],
    output: &mut [Option<wireless_ath12k::rx_decap::Received<'a>>],
    format: AggregateFormat,
    destination: &Destination<'_>,
    protected: bool,
) -> core::result::Result<Deliveries, DeliveryError> {
    let mut frames = Deliveries::new();
    for (packet, received) in packets.iter().zip(output) {
        let Some(received) = received.take() else {
            continue;
        };
        let checksum = received.checksum_verified;
        let deliveries = received
            .deliveries(format)
            .map_err(rx_admission::Error::Normalize)?;
        for delivery in deliveries {
            let delivery = delivery.map_err(|error| {
                rx_admission::Error::Normalize(wireless_ath12k::rx_decap::Error::Mac(error))
            })?;
            match delivery {
                DeliveryFrame::Ethernet(frame) => {
                    let frame = match destination.select(frame, protected)? {
                        control_port::Delivery::Ethernet(header) => Delivery::Ethernet(
                            build_frame(&packet.packet, Ethernet { header, ..frame }, checksum)?,
                        ),
                        control_port::Delivery::Netlink(rx) => {
                            Delivery::Netlink(destination.netlink(rx, frame.payload)?)
                        }
                    };
                    frames.push(frame)?;
                }
                DeliveryFrame::Mesh(_) => return Err(DeliveryError::Mesh),
            }
        }
    }
    Ok(frames)
}
