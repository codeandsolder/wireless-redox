// SPDX-License-Identifier: GPL-2.0-only
//! Sleepable RX-worker ownership between WFDMA and the shared MAC.
//!
//! The association owner serializes live link/key access. No borrowed DMA
//! frame, mutable ring slot, or key-table reference escapes a worker call.

use core::num::NonZeroU64;
use kernel::prelude::*;
use wireless_ieee80211::{
    frame::{FrameControl, FrameType},
    msdu::{EthernetHeader, LinearEthernet},
    scatter::Cursor,
};
use wireless_mac80211::{
    rx_data::{AggregateFormat, Delivery, DeliveryFrame},
    rx_fragments::{self, OwnedSet, Stored},
    rx_security::KeyTables,
};
use wireless_mt7925::{
    mac_rx::{self, Metadata, Payload},
    mac_txs::Status,
    management_rx::Capture as ManagementCapture,
    pci::RingKind,
    rx::{FragmentRange, PacketKind},
    rx_admission::{
        self, Admitted, Assembly, Binding, DataPolicy, Input, Limits, Link, Part, Progress,
    },
    rx_dispatch,
    rx_normalize::{self, Context, Format},
    session::Epoch,
};

use super::{mt7925_mac::MacRx, streaming::CpuPacket};

struct Slots<T>(KVVec<Option<T>>);

impl<T> Slots<T> {
    fn allocate(count: usize) -> Result<Self> {
        let mut slots = KVVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            slots.push(None, GFP_KERNEL)?;
        }
        Ok(Self(slots))
    }
}

impl<T> AsRef<[Option<T>]> for Slots<T> {
    fn as_ref(&self) -> &[Option<T>] {
        &self.0
    }
}

impl<T> AsMut<[Option<T>]> for Slots<T> {
    fn as_mut(&mut self) -> &mut [Option<T>] {
        &mut self.0
    }
}

enum Ranges<T> {
    Inline([Option<T>; 1]),
    Scatter(Slots<T>),
}

impl<T> Ranges<T> {
    fn allocate(count: usize) -> Result<Self> {
        if count <= 1 {
            Ok(Self::Inline([None]))
        } else {
            Ok(Self::Scatter(Slots::allocate(count)?))
        }
    }
}

impl<T> AsRef<[Option<T>]> for Ranges<T> {
    fn as_ref(&self) -> &[Option<T>] {
        match self {
            Self::Inline(slot) => slot,
            Self::Scatter(slots) => slots.as_ref(),
        }
    }
}

impl<T> AsMut<[Option<T>]> for Ranges<T> {
    fn as_mut(&mut self) -> &mut [Option<T>] {
        match self {
            Self::Inline(slot) => slot,
            Self::Scatter(slots) => slots.as_mut(),
        }
    }
}

fn scratch<'a>(count: usize) -> Result<KVVec<&'a [u8]>> {
    let mut result = KVVec::with_capacity(count, GFP_KERNEL)?;
    for _ in 0..count {
        result.push(&[][..], GFP_KERNEL)?;
    }
    Ok(result)
}

#[derive(Debug)]
pub(crate) enum ReceiveError {
    Kernel(Error),
    Normalize(mac_rx::Error),
    Admission(rx_admission::Error),
    Assembly(rx_admission::AssemblyError),
    Dispatch(rx_dispatch::Error),
}

impl From<Error> for ReceiveError {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}
impl From<kernel::alloc::AllocError> for ReceiveError {
    fn from(error: kernel::alloc::AllocError) -> Self {
        Self::Kernel(error.into())
    }
}
impl From<mac_rx::Error> for ReceiveError {
    fn from(error: mac_rx::Error) -> Self {
        Self::Normalize(error)
    }
}
impl From<rx_admission::Error> for ReceiveError {
    fn from(error: rx_admission::Error) -> Self {
        Self::Admission(error)
    }
}

type Original = rx_normalize::Owned<CpuPacket, Ranges<FragmentRange<CpuPacket>>>;

/// Deferred management frame with its arrival-time security and route
/// receipt. The original skb owners are detached before DMA-ring reuse.
pub(crate) struct ManagementPacket(KBox<ManagementData>);

struct ManagementData {
    original: Original,
    capture: ManagementCapture,
    seen_ms: u64,
    boottime_ns: u64,
}

impl ManagementPacket {
    #[inline(never)]
    pub(crate) fn detach(
        frame: rx_normalize::Frame<'_, '_, CpuPacket>,
        capture: ManagementCapture,
    ) -> Result<Self> {
        let seen_ms = super::mt7925::monotonic_ms();
        let boottime_ns = {
            use kernel::time::{BootTime, ClockSource};
            BootTime::ktime_get() as u64
        };
        let slots = Ranges::allocate(frame.owner_count())?;
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let original = frame
            .detach(slots)
            .map_err(|_| Error::from_errno(-(kernel::bindings::EPROTO as i32)))?;
        Ok(Self(storage.write(ManagementData {
            original,
            capture,
            seen_ms,
            boottime_ns,
        })))
    }

    pub(crate) fn capture(&self) -> ManagementCapture {
        self.0.capture
    }

    /// Prepare a stable linear view before authentication or MLME commits.
    /// The original skb owners remain attached through effect execution.
    /// A failed allocation returns the unmodified original receipt.
    #[inline(never)]
    pub(crate) fn prepare(self) -> core::result::Result<PreparedManagementPacket, (Error, Self)> {
        let result = (|| {
            let original = &self.0.original;
            if original
                .contiguous()
                .map_err(|_| Error::from_errno(-(kernel::bindings::EPROTO as i32)))?
                .is_some()
            {
                return Ok(None);
            }
            let mut bytes = KVVec::with_capacity(original.plan().len(), GFP_KERNEL)?;
            bytes.resize(original.plan().len(), 0, GFP_KERNEL)?;
            original
                .copy_into(bytes.as_mut_slice())
                .map_err(|_| Error::from_errno(-(kernel::bindings::EPROTO as i32)))?;
            Ok(Some(bytes))
        })();
        match result {
            Ok(linearized) => Ok(PreparedManagementPacket {
                packet: self,
                linearized,
            }),
            Err(error) => Err((error, self)),
        }
    }
}

/// A management receipt with all fallible payload allocation completed.
/// No second allocation can fail after replay or MLME has committed.
/// The original packet remains owned, including its capture-time identity.
pub(crate) struct PreparedManagementPacket {
    packet: ManagementPacket,
    linearized: Option<KVVec<u8>>,
}

impl PreparedManagementPacket {
    pub(crate) fn reception(&self) -> (&Metadata, u64) {
        (self.packet.0.original.metadata(), self.packet.0.boottime_ns)
    }

    pub(crate) fn seen_ms(&self) -> u64 {
        self.packet.0.seen_ms
    }

    pub(crate) fn capture(&self) -> ManagementCapture {
        self.packet.capture()
    }

    pub(crate) fn bytes(&self) -> Result<&[u8]> {
        if let Some(bytes) = &self.linearized {
            return Ok(bytes.as_slice());
        }
        self.packet
            .0
            .original
            .contiguous()
            .map_err(|_| Error::from_errno(-(kernel::bindings::EPROTO as i32)))?
            .ok_or_else(|| Error::from_errno(-(kernel::bindings::EPROTO as i32)))
    }
}

/// Both variants share the management FIFO so a fast AP's first EAPOL
/// packet cannot overtake the response that opens its control port.
pub(crate) enum ControlPacket {
    Management(ManagementPacket),
    Early(EarlyPacket),
}

impl ControlPacket {
    pub(crate) fn epoch(&self) -> Epoch {
        match self {
            Self::Management(packet) => packet.capture().source().link().station.epoch,
            Self::Early(packet) => packet.0.pending.epoch(),
        }
    }
}

pub(crate) struct EarlyPacket(KBox<EarlyData>);

struct EarlyData {
    original: Original,
    pending: rx_admission::PendingControl,
    limits: Limits,
    seen_us: u64,
}

impl EarlyPacket {
    #[inline(never)]
    fn capture<K>(
        frame: rx_normalize::Frame<'_, '_, CpuPacket>,
        epoch: Epoch,
        link: Link,
        policy: DataPolicy,
        tables: &KeyTables<'_, K>,
        limits: Limits,
    ) -> core::result::Result<Self, ReceiveError> {
        // A handshake fits in one RX buffer. Keep the exception bounded to
        // a single original owner, with no RX ring storage borrowed.
        if frame.owner_count() != 1 {
            return Err(rx_admission::Error::Boundary.into());
        }
        let mut slices = [&[][..]; 2];
        let input = Input {
            metadata: frame.metadata(),
            format: frame.plan().format(),
            first_info: frame.first_info(),
            bytes: frame.span(&mut slices)?,
        };
        let pending = rx_admission::PendingControl::new(epoch, link, input, policy, tables)?;
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let original = frame.detach(Ranges::allocate(1)?)?;
        Ok(Self(storage.write(EarlyData {
            original,
            pending,
            limits,
            seen_us: arrival_us(),
        })))
    }

    // Keep the link lookup and assembly scratch out of the stack frame
    // that moves the original owner into QueuedData.
    #[inline(never)]
    fn resume_binding(
        original: &Original,
        pending: rx_admission::PendingControl,
        owner: &mut impl Owner,
    ) -> core::result::Result<Binding, ReceiveError> {
        let mut slices = [&[][..]; 2];
        let input = Input {
            metadata: original.metadata(),
            format: original.plan().format(),
            first_info: original.first_info(),
            bytes: original.span(&mut slices)?,
        };
        owner
            .with_link(pending.epoch(), input.metadata, |link, policy, tables| {
                pending.resume(link, input, policy, tables)
            })
            .ok_or(rx_admission::Error::Link)?
            .map_err(ReceiveError::Admission)
    }

    #[inline(never)]
    fn check_single(limits: Limits, binding: Binding) -> core::result::Result<(), ReceiveError> {
        if Assembly::new(limits)
            .push(binding)
            .map_err(ReceiveError::Assembly)?
            != Progress::Ready
        {
            return Err(rx_admission::Error::Boundary.into());
        }
        Ok(())
    }

    #[inline(never)]
    fn recapture(self, owner: &mut impl Owner) -> core::result::Result<Complete, ReceiveError> {
        let EarlyData {
            original,
            pending,
            limits,
            seen_us,
        } = KBox::into_inner(self.0);
        let binding = Self::resume_binding(&original, pending, owner)?;
        Self::check_single(limits, binding)?;
        let queued = Queued(KBox::new(
            QueuedData {
                original,
                binding,
                fragment: None,
                seen_us,
            },
            GFP_KERNEL,
        )?);
        Ok(Complete {
            packets: Packets::Single(queued),
            binding,
        })
    }

    pub(crate) fn resume(self, owner: &mut impl Owner) -> Result {
        let epoch = self.0.pending.epoch();
        match self.recapture(owner) {
            Ok(packet) => owner.mpdu(packet),
            Err(error) => {
                owner.rejected(epoch, error);
                Ok(())
            }
        }
    }
}

enum Captured {
    Data(Queued),
    Early(EarlyPacket),
}

/// The original unmapped packet plus capture-time security and ordering
/// evidence. It owns its metadata independently of the RX ring.
pub(crate) struct Queued(KBox<QueuedData>);

struct QueuedData {
    original: Original,
    binding: Binding,
    fragment: Option<rx_fragments::Fragment>,
    seen_us: u64,
}

fn arrival_us() -> u64 {
    use kernel::time::{ClockSource, Monotonic, NSEC_PER_USEC};
    (Monotonic::ktime_get() / NSEC_PER_USEC) as u64
}

/// Original data vector and host arrival instant, before any BA buffering.
#[derive(Clone, Copy)]
pub(crate) struct Reception {
    pub(crate) seen_us: u64,
    pub(crate) channel: wireless_ieee80211::channel::Channel,
    pub(crate) phy: mac_rx::Phy,
}

impl Queued {
    fn reception(&self) -> Option<Reception> {
        let metadata = self.0.original.metadata();
        if matches!(metadata.address_type, 2 | 3) {
            return None;
        }
        Some(Reception {
            seen_us: self.0.seen_us,
            channel: metadata.channel,
            phy: metadata.phy?,
        })
    }

    #[inline(never)]
    fn capture<K>(
        frame: rx_normalize::Frame<'_, '_, CpuPacket>,
        epoch: Epoch,
        link: Link,
        policy: DataPolicy,
        tables: &KeyTables<'_, K>,
    ) -> core::result::Result<Self, ReceiveError> {
        let count = frame.owner_count();
        let (binding, fragment) = {
            let mut inline = [&[][..]; 2];
            let mut allocated;
            let slices = if count <= 1 {
                &mut inline[..]
            } else {
                allocated = scratch(count.checked_add(1).ok_or(EOVERFLOW)?)?;
                allocated.as_mut_slice()
            };
            let input = Input {
                metadata: frame.metadata(),
                format: frame.plan().format(),
                first_info: frame.first_info(),
                bytes: frame.span(slices)?,
            };
            let binding = rx_admission::capture(epoch, link, input, policy, tables)?;
            let fragment = if binding.fragmented() {
                Some(binding.fragment(input)?)
            } else {
                None
            };
            (binding, fragment)
        };
        let slots = Ranges::allocate(count)?;
        // Allocate only metadata; the DMA payload stays in its original skb.
        // Reserve storage before detaching the original packet from the ring.
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let original = frame.detach(slots)?;
        Ok(Self(storage.write(QueuedData {
            original,
            binding,
            fragment,
            seen_us: arrival_us(),
        })))
    }

    pub(crate) fn binding(&self) -> Binding {
        self.0.binding
    }

    fn part<'data: 'view, 'view>(
        &'data self,
        slices: &'view mut [&'data [u8]],
    ) -> core::result::Result<Part<'view>, ReceiveError> {
        Ok(Part {
            binding: self.0.binding,
            input: Input {
                metadata: self.0.original.metadata(),
                format: self.0.original.plan().format(),
                first_info: self.0.original.first_info(),
                bytes: self.0.original.span(slices)?,
            },
        })
    }
}

impl Queued {
    #[inline(never)]
    fn consume(self, take: &mut impl FnMut(CpuPacket) -> Result) -> Result {
        let data = KBox::into_inner(self.0);
        let (_, mut ranges) = data.original.into_parts();
        for range in ranges.as_mut().iter_mut().filter_map(Option::take) {
            take(range.fragment.owner)?;
        }
        Ok(())
    }
}

enum Packets {
    Single(Queued),
    Split(KVVec<Queued>),
}

impl Packets {
    fn as_slice(&self) -> &[Queued] {
        match self {
            Self::Single(packet) => core::slice::from_ref(packet),
            Self::Split(packets) => packets,
        }
    }

    fn consume(self, mut take: impl FnMut(CpuPacket) -> Result) -> Result {
        match self {
            Self::Single(packet) => packet.consume(&mut take),
            Self::Split(packets) => {
                for packet in packets {
                    packet.consume(&mut take)?;
                }
                Ok(())
            }
        }
    }
}

/// All hardware-split parts of a complete MPDU, in original order.
pub(crate) struct Complete {
    packets: Packets,
    binding: Binding,
}

impl rx_dispatch::Mpdu for Complete {
    fn binding(&self) -> Binding {
        self.binding
    }
}

/// One bounded in-order collector per hardware RX domain. Any invalid
/// continuation discards the incomplete MPDU, never a partial delivery.
struct Collector {
    assembly: Assembly,
    packets: KVVec<Queued>,
}

impl Collector {
    fn new(limits: Limits) -> Self {
        Self {
            assembly: Assembly::new(limits),
            packets: KVVec::new(),
        }
    }

    fn clear(&mut self) {
        self.packets.clear();
        self.assembly.clear();
    }

    fn push(&mut self, packet: Queued) -> core::result::Result<Option<Complete>, ReceiveError> {
        if packet.binding().boundary().first() {
            self.clear();
        }
        let progress = match self.assembly.push(packet.binding()) {
            Ok(progress) => progress,
            Err(error) => {
                self.clear();
                return Err(ReceiveError::Assembly(error));
            }
        };
        if packet.binding().boundary().first() && progress == Progress::Ready {
            let binding = packet.binding();
            self.assembly.clear();
            return Ok(Some(Complete {
                packets: Packets::Single(packet),
                binding,
            }));
        }
        if let Err(error) = self.packets.push(packet, GFP_KERNEL) {
            self.clear();
            return Err(ReceiveError::Kernel(error.into()));
        }
        if progress == Progress::Pending {
            return Ok(None);
        }
        let packets = core::mem::replace(&mut self.packets, KVVec::new());
        self.assembly.clear();
        let binding = packets.first().ok_or(EINVAL)?.binding();
        Ok(Some(Complete {
            packets: Packets::Split(packets),
            binding,
        }))
    }
}

/// Fragment collector allocated on demand by the association owner for
/// the exact live link and sequence. Its timeout is independent of BA.
pub(crate) struct Fragments {
    set: OwnedSet<Queued, Slots<Stored<Queued>>>,
    link: Link,
}

pub(crate) struct FragmentReject {
    pub(crate) owner: Queued,
    pub(crate) error: rx_admission::Error,
}

impl Fragments {
    pub(crate) fn new(
        link: Link,
        max_payload: usize,
        timeout: NonZeroU64,
    ) -> core::result::Result<Self, ReceiveError> {
        let slots = Slots::allocate(rx_fragments::FRAGMENTS)?;
        let set = OwnedSet::new(slots, max_payload, timeout).map_err(rx_admission::Error::from)?;
        Ok(Self { set, link })
    }

    pub(crate) fn expires(&self) -> Option<u64> {
        self.set.deadline()
    }

    pub(crate) fn push<K>(
        &mut self,
        packet: Queued,
        link: Link,
        policy: DataPolicy,
        tables: &KeyTables<'_, K>,
        now: u64,
    ) -> core::result::Result<rx_fragments::Progress, FragmentReject> {
        if self.link != link {
            return Err(FragmentReject {
                owner: packet,
                error: rx_admission::Error::Link,
            });
        }
        if let Err(error) = packet.binding().check_current(link, policy, tables) {
            return Err(FragmentReject {
                owner: packet,
                error,
            });
        }
        let Some(fragment) = packet.0.fragment else {
            return Err(FragmentReject {
                owner: packet,
                error: rx_admission::Error::Boundary,
            });
        };
        self.set
            .push(
                now,
                Stored {
                    fragment,
                    owner: packet,
                },
            )
            .map_err(|rejected| FragmentReject {
                owner: rejected.fragment.owner,
                error: rejected.reason.into(),
            })
    }

    /// The caller retires the collector on expiration or key/link change.
    /// CPU-only owners can be dropped without a DMA fence.
    pub(crate) fn finish(self) -> core::result::Result<CompleteFragments, ReceiveError> {
        if !self.set.complete() {
            return Err(rx_admission::Error::Boundary.into());
        }
        Ok(CompleteFragments {
            packets: self.set.into_storage(),
        })
    }
}

pub(crate) struct CompleteFragments {
    packets: Slots<Stored<Queued>>,
}

/// Staging is private to the ordered association owner. A successful
/// admission may advance replay even if later skb allocation fails; in
/// that case discard all staged outputs, never retry the replay commit.
pub(crate) trait Stage {
    type Output;

    fn frame<'a>(
        &mut self,
        frame: DeliveryFrame<'_>,
        checksum_verified: bool,
        sources: impl Iterator<Item = &'a CpuPacket> + Clone,
        exclusive: bool,
    ) -> Result;
    fn take_original(&mut self, packet: CpuPacket) -> Result;
    fn finish(self, admitted: Admitted, reception: Option<Reception>) -> Result<Self::Output>;
}

#[inline(never)]
fn with_parts<'a, R>(
    packets: impl Iterator<Item = &'a Queued> + Clone,
    use_parts: impl FnOnce(&[Part<'_>]) -> core::result::Result<R, ReceiveError>,
) -> core::result::Result<R, ReceiveError> {
    let count = packets.clone().count();
    if count == 1
        && let Some(packet) = packets.clone().next()
        && packet.0.original.chunk_count() <= 2
    {
        let mut slices = [&[][..]; 2];
        return use_parts(&[packet.part(&mut slices)?]);
    }
    let mut rows = KVVec::with_capacity(count, GFP_KERNEL)?;
    for packet in packets.clone() {
        rows.push(scratch(packet.0.original.chunk_count())?, GFP_KERNEL)?;
    }
    let mut parts = KVVec::with_capacity(count, GFP_KERNEL)?;
    for (packet, row) in packets.zip(rows.iter_mut()) {
        parts.push(packet.part(row)?, GFP_KERNEL)?;
    }
    use_parts(&parts)
}

#[inline(never)]
fn stage_delivery<'a>(
    stage: &mut impl Stage,
    delivery: Delivery<'_>,
    part: Option<&Part<'_>>,
    sources: impl Iterator<Item = &'a CpuPacket> + Clone,
    exclusive: bool,
) -> core::result::Result<(), ReceiveError> {
    for frame in delivery {
        let frame = frame.map_err(rx_admission::Error::from)?;
        let checksum_verified = match &frame {
            DeliveryFrame::Ethernet(ethernet) => {
                part.is_some_and(|part| part.checksum_verified(ethernet.header.protocol))
            }
            DeliveryFrame::Mesh(_) => false,
        };
        stage.frame(frame, checksum_verified, sources.clone(), exclusive)?;
    }
    Ok(())
}

impl Complete {
    /// Called only after any required station-wide reorder. Output staging
    /// stays private until all parts have passed one replay commit.
    #[inline(never)]
    pub(crate) fn admit<K: AsRef<[u8]>, S: Stage>(
        self,
        link: Link,
        policy: DataPolicy,
        aggregate: AggregateFormat,
        tables: &mut KeyTables<'_, K>,
        mut stage: S,
    ) -> core::result::Result<S::Output, ReceiveError> {
        let packets = self.packets.as_slice();
        let admitted = with_parts(packets.iter(), |parts| {
            let mut inline = [None];
            let mut allocated;
            let output = if parts.len() == 1 {
                &mut inline[..]
            } else {
                allocated = Slots::allocate(parts.len())?;
                allocated.as_mut()
            };
            let admitted = rx_admission::admit(parts, link, policy, aggregate, tables, output)?;
            for ((packet, part), delivery) in packets
                .iter()
                .zip(parts)
                .zip(output.iter_mut().map(Option::take))
            {
                if let Some(delivery) = delivery {
                    let sources = packet
                        .0
                        .original
                        .fragments()
                        .map(|range| &range.fragment.owner);
                    let exclusive = parts.len() == 1
                        && !part.binding.aggregate()
                        && sources.clone().count() == 1;
                    stage_delivery(&mut stage, delivery, Some(part), sources, exclusive)?;
                }
            }
            Ok(admitted)
        })?;
        let reception = packets.iter().rev().find_map(Queued::reception);
        self.packets.consume(|packet| stage.take_original(packet))?;
        Ok(stage.finish(admitted, reception)?)
    }
}

impl CompleteFragments {
    #[inline(never)]
    pub(crate) fn admit<K: AsRef<[u8]>, S: Stage>(
        self,
        link: Link,
        policy: DataPolicy,
        tables: &mut KeyTables<'_, K>,
        payload_limit: usize,
        mut stage: S,
    ) -> core::result::Result<S::Output, ReceiveError> {
        let packets = self
            .packets
            .as_ref()
            .iter()
            .flatten()
            .map(|stored| &stored.owner);
        let admitted = with_parts(packets.clone(), |parts| {
            let count = parts.iter().try_fold(0usize, |count, part| {
                count
                    .checked_add(part.input.bytes.chunks().count())
                    .ok_or(EOVERFLOW)
            })?;
            let mut slices = scratch(count)?;
            let result = rx_admission::admit_fragments(
                parts,
                link,
                policy,
                tables,
                payload_limit,
                &mut slices,
            )?;
            if let Some(delivery) = result.delivery {
                let sources = packets.clone().flat_map(|packet| {
                    packet
                        .0
                        .original
                        .fragments()
                        .map(|range| &range.fragment.owner)
                });
                stage_delivery(&mut stage, delivery, None, sources, false)?;
            }
            Ok(result.admitted)
        })?;
        let reception = packets
            .filter_map(Queued::reception)
            .max_by_key(|rx| rx.seen_us);
        for stored in self.packets.0.into_iter().flatten() {
            stored
                .owner
                .consume(&mut |packet| stage.take_original(packet))?;
        }
        Ok(stage.finish(admitted, reception)?)
    }
}

/// Association/control-plane boundary. Resolve a live WCID while holding
/// its link/key ownership. Return original packet owners to the station's
/// reorder or fragment collector; no reference to ring scratch escapes.
pub(crate) trait Owner {
    type Key: AsRef<[u8]>;

    fn with_link<R>(
        &mut self,
        epoch: Epoch,
        metadata: &Metadata,
        visit: impl FnOnce(Link, DataPolicy, &KeyTables<'_, Self::Key>) -> R,
    ) -> Option<R>;

    fn mpdu(&mut self, packet: Complete) -> Result;
    fn early_control(&mut self, packet: EarlyPacket) -> Result;
    fn fragment(&mut self, packet: Queued) -> Result;
    fn non_data(&mut self, epoch: Epoch, frame: rx_normalize::Frame<'_, '_, CpuPacket>) -> Result;
    fn status(&mut self, epoch: Epoch, status: Status) -> Result;
    fn rejected(&mut self, epoch: Epoch, error: ReceiveError);
    fn malformed(&mut self, epoch: Epoch, packet: PacketKind, error: mac_rx::Error);
}

/// Install one receiver per physical RX stream behind MacSink.
pub(crate) struct Receiver<O> {
    owner: O,
    scan_routes: kernel::sync::Arc<super::mt7925_scan::Routes>,
    collector: KBox<Collector>,
    limits: Limits,
    reverse: Option<Link>,
}

impl<O: Owner> Receiver<O> {
    pub(crate) fn new(
        owner: O,
        scan_routes: kernel::sync::Arc<super::mt7925_scan::Routes>,
        limits: Limits,
    ) -> Result<Self> {
        Ok(Self {
            owner,
            scan_routes,
            collector: KBox::new(Collector::new(limits), GFP_KERNEL)?,
            limits,
            reverse: None,
        })
    }

    /// Call on reset, association teardown, or lost receive continuity.
    pub(crate) fn discard_incomplete(&mut self) {
        self.collector.clear();
        self.reverse = None;
    }

    #[inline(never)]
    fn accept(
        &mut self,
        epoch: Epoch,
        frame: rx_normalize::Frame<'_, '_, CpuPacket>,
    ) -> core::result::Result<Option<Complete>, ReceiveError> {
        let metadata = *frame.metadata();
        let reverse = self.reverse.take();
        let captured = self
            .owner
            .with_link(epoch, &metadata, |link, policy, tables| {
                if matches!(metadata.payload, Payload::ReverseTranslation { .. })
                    && reverse != Some(link)
                {
                    return Err(rx_admission::Error::Link.into());
                }
                if policy.configuration().admission == wireless_mac80211::mlme::Admission::Closed {
                    return EarlyPacket::capture(frame, epoch, link, policy, tables, self.limits)
                        .map(Captured::Early);
                }
                Queued::capture(frame, epoch, link, policy, tables).map(Captured::Data)
            })
            .ok_or(rx_admission::Error::Link)??;
        let queued = match captured {
            Captured::Data(packet) => packet,
            Captured::Early(packet) => {
                self.collector.clear();
                self.owner.early_control(packet)?;
                return Ok(None);
            }
        };
        if queued.0.fragment.is_some() {
            self.collector.clear();
            self.owner.fragment(queued)?;
            return Ok(None);
        }
        self.collector.push(queued)
    }
}

fn ordinary_data(
    frame: &rx_normalize::Frame<'_, '_, CpuPacket>,
) -> core::result::Result<bool, ReceiveError> {
    let metadata = frame.metadata();
    if metadata.fcs_error() || metadata.security.icv_error || metadata.security.tkip_mic_error {
        return Ok(false);
    }
    let control = match frame.plan().format() {
        Format::Ethernet => metadata.header.ok_or(rx_admission::Error::Header)?.control,
        Format::Native { .. } => FrameControl::from_wire(
            Cursor::new(frame.chunks()?)
                .read::<2>()
                .map_err(rx_admission::Error::from)?,
        ),
    };
    Ok(control.version() == 0
        && control.frame_type() == FrameType::Data
        && control.subtype() & 4 == 0)
}

impl<O: Owner> MacRx for Receiver<O> {
    fn discontinuity(&mut self, _epoch: Epoch) {
        self.discard_incomplete();
    }

    fn reverse_context(&mut self, epoch: Epoch, metadata: &Metadata) -> Option<Context> {
        let link = self.owner.with_link(epoch, metadata, |link, _, _| link)?;
        self.reverse = Some(link);
        Some(link.addresses)
    }

    #[inline(never)]
    fn data(
        &mut self,
        epoch: Epoch,
        kind: RingKind,
        frame: rx_normalize::Frame<'_, '_, CpuPacket>,
    ) -> Result {
        let result = match ordinary_data(&frame) {
            Ok(true) => self.accept(epoch, frame),
            Ok(false) => {
                self.discard_incomplete();
                self.scan_routes.receive(epoch, kind, &frame);
                return self.owner.non_data(epoch, frame);
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(Some(packet)) => self.owner.mpdu(packet),
            Ok(None) => Ok(()),
            Err(error) => {
                self.discard_incomplete();
                self.owner.rejected(epoch, error);
                Ok(())
            }
        }
    }

    fn status(&mut self, epoch: Epoch, status: Status) -> Result {
        self.owner.status(epoch, status)
    }

    fn malformed(&mut self, epoch: Epoch, packet: PacketKind, error: mac_rx::Error) {
        if packet.is_mac_frame() {
            self.discard_incomplete();
        }
        self.owner.malformed(epoch, packet, error);
    }
}

/// Concrete Linux Ethernet staging. Mesh forwarding requires its own
/// stage so it cannot accidentally enter the ordinary Ethernet fast path.
pub(crate) struct EthernetStage {
    frames: KVVec<EthernetFrame>,
    linear: Option<LinearDelivery>,
}

struct LinearDelivery {
    source: usize,
    plan: LinearEthernet,
    checksum_verified: bool,
}

pub(crate) struct EthernetFrame {
    header: EthernetHeader,
    skb: super::streaming::ReceiveSkb,
    checksum_verified: bool,
}

pub(crate) struct EthernetBatch {
    pub(crate) admitted: Admitted,
    pub(crate) reception: Option<Reception>,
    pub(crate) frames: KVVec<EthernetFrame>,
}

impl EthernetStage {
    pub(crate) fn new() -> Self {
        Self {
            frames: KVVec::new(),
            linear: None,
        }
    }
}

impl Stage for EthernetStage {
    type Output = EthernetBatch;

    fn frame<'a>(
        &mut self,
        frame: DeliveryFrame<'_>,
        checksum_verified: bool,
        sources: impl Iterator<Item = &'a CpuPacket> + Clone,
        exclusive: bool,
    ) -> Result {
        let DeliveryFrame::Ethernet(frame) = frame else {
            return Err(Error::from_errno(-(kernel::bindings::EOPNOTSUPP as i32)));
        };
        if self.linear.is_some() {
            return Err(EINVAL);
        }
        if exclusive
            && self.frames.is_empty()
            && let Some(source) = sources.clone().next()
            && let Ok(plan) = LinearEthernet::new(frame, source.bytes())
            && (source.bytes().as_ptr().addr() + plan.range().start + 14).is_multiple_of(4)
        {
            self.linear = Some(LinearDelivery {
                source: source.bytes().as_ptr().addr(),
                plan,
                checksum_verified,
            });
            return Ok(());
        }
        let skb = super::streaming::ReceiveSkb::ethernet(frame, sources)?;
        self.frames.push(
            EthernetFrame {
                header: frame.header,
                skb,
                checksum_verified,
            },
            GFP_KERNEL,
        )?;
        Ok(())
    }

    fn take_original(&mut self, packet: CpuPacket) -> Result {
        if self
            .linear
            .as_ref()
            .is_some_and(|linear| linear.source == packet.bytes().as_ptr().addr())
        {
            let linear = self.linear.take().ok_or(EINVAL)?;
            self.frames.push(
                EthernetFrame {
                    header: linear.plan.header(),
                    skb: packet.into_ethernet(linear.plan)?,
                    checksum_verified: linear.checksum_verified,
                },
                GFP_KERNEL,
            )?;
        }
        Ok(())
    }

    fn finish(self, admitted: Admitted, reception: Option<Reception>) -> Result<Self::Output> {
        if self.linear.is_some() {
            return Err(EINVAL);
        }
        Ok(EthernetBatch {
            admitted,
            reception,
            frames: self.frames,
        })
    }
}

impl EthernetFrame {
    pub(crate) const fn header(&self) -> EthernetHeader {
        self.header
    }

    pub(crate) fn payload_len(&self) -> Result<usize> {
        (self.skb.len() as usize).checked_sub(14).ok_or(EINVAL)
    }

    pub(crate) fn copy_payload(&self, output: &mut [u8]) -> Result {
        self.skb.copy_payload(output)
    }

    pub(crate) fn rewrite(&mut self, header: EthernetHeader) -> Result {
        if self.header.source != header.source || self.header.protocol != header.protocol {
            return Err(EINVAL);
        }
        if self.header.destination != header.destination {
            self.skb.rewrite_destination(header.destination)?;
            self.header = header;
        }
        Ok(())
    }

    pub(crate) fn len(&self) -> u32 {
        self.skb.len()
    }

    /// # Safety
    /// The caller retains the live registered target netdev, and has
    /// released station/key locks before publishing the private batch.
    pub(crate) unsafe fn enqueue(
        self,
        dev: core::ptr::NonNull<kernel::bindings::net_device>,
    ) -> c_int {
        // SAFETY: the complete private skb and device lifetime satisfy the
        // streaming receive handoff contract.
        unsafe { self.skb.enqueue(dev, self.checksum_verified) }
    }
}
