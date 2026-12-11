// SPDX-License-Identifier: GPL-2.0-only
//! Native MAC descriptor integration and zero-copy streaming packet owners.

use super::{
    mt7925::ReceiveSink,
    mt7925_tx::{Completions, TxService},
    streaming::{CpuPacket, DeviceRef, Tx},
};
use kernel::prelude::*;
use wireless_ieee80211::scatter::Span;
use wireless_mt7925::{
    descriptor::{Buffer, TX_POINTER_LEN_MAX, TX_POINTER_SEGMENTS},
    mac_rx::{self, Metadata},
    mac_tx::{self, Descriptor, Flags, Request},
    mac_txs::{Reports, Status},
    pci::RingKind,
    rx::{self, PacketKind},
    rx_normalize::{self, Context},
    session::Epoch,
    status,
    token::{self, ReserveError},
    tx::{self, StageError},
    tx_admission::{self, Authority},
};

/// Original CPU-owned packets and MAC accounting state. The same allocation
/// owns both CPU and mapped states, avoiding large by-value error returns
/// and a second metadata allocation during staging or terminal retirement.
pub(crate) struct Packet<T>(KBox<Storage<T>>);

pub(crate) struct Header<T> {
    pub(crate) request: Request,
    pub(crate) account: T,
    pub(crate) station: status::Station,
    pub(super) lease: Option<Lease>,
}

enum Fragment {
    Empty,
    Cpu(CpuPacket),
    Dma(Tx),
}

impl Fragment {
    fn cpu(&self) -> Option<&CpuPacket> {
        match self {
            Self::Cpu(packet) => Some(packet),
            _ => None,
        }
    }

    fn restore(&mut self) {
        *self = match core::mem::replace(self, Self::Empty) {
            Self::Dma(mapping) => Self::Cpu(mapping.into_cpu()),
            other => other,
        };
    }
}

struct Storage<T> {
    header: Header<T>,
    fragments: [Fragment; TX_POINTER_SEGMENTS],
    physical: Option<Tx>,
    authority: Option<Authority>,
    original_ticket: Option<status::Ticket>,
    retained_next: Option<Packet<T>>,
}

/// CPU owners whose native status lease could not be retired. Reuse the
/// original allocation as the list node: fault containment cannot itself
/// fail on allocation or discard an original accounting receipt.
pub(super) struct Retained<T>(Option<Packet<T>>);

impl<T> Retained<T> {
    pub(super) const fn new() -> Self {
        Self(None)
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    pub(super) fn push(&mut self, mut packet: Packet<T>) {
        packet.0.retained_next = self.0.take();
        self.0 = Some(packet);
    }

    pub(super) fn pop(&mut self) -> Option<Packet<T>> {
        let mut packet = self.0.take()?;
        self.0 = packet.0.retained_next.take();
        Some(packet)
    }
}

impl<T> Drop for Retained<T> {
    fn drop(&mut self) {
        // Normal teardown requires an empty list. Even on containment of
        // an invalid graph, dropping CPU-only owners must not recurse.
        while self.pop().is_some() {}
    }
}

/// Allocate the one original metadata owner before accepting the packet
/// into native staging. Failure leaves the caller's original reservation.
pub(crate) struct PacketStorage<T>(KBox<core::mem::MaybeUninit<Storage<T>>>);

impl<T> PacketStorage<T> {
    pub(crate) fn allocate() -> Result<Self> {
        Ok(Self(KBox::new_uninit(GFP_KERNEL)?))
    }

    pub(crate) fn initialize(
        self,
        mut request: Request,
        station: status::Station,
        fragments: [Option<CpuPacket>; TX_POINTER_SEGMENTS],
        account: T,
    ) -> Packet<T> {
        request.pid = u8::from(!request.flags.has(Flags::NO_ACK));
        request.report_format = wireless_mt7925::mac_txs::ReportFormat::Packet;
        Packet(self.0.write(Storage {
            header: Header {
                request,
                station,
                account,
                lease: None,
            },
            fragments: fragments.map(|packet| packet.map_or(Fragment::Empty, Fragment::Cpu)),
            physical: None,
            authority: None,
            original_ticket: None,
            retained_next: None,
        }))
    }
}

impl<T> core::ops::Deref for Packet<T> {
    type Target = Header<T>;

    fn deref(&self) -> &Self::Target {
        &self.0.header
    }
}

impl<T> core::ops::DerefMut for Packet<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0.header
    }
}

/// Exactly one admitted station lease for each staged packet.
pub(super) enum Lease {
    Tracked(status::Ticket),
    Untracked(status::Untracked),
}

impl Lease {
    pub(super) fn station(&self) -> status::Station {
        match self {
            Self::Tracked(ticket) => ticket.station(),
            Self::Untracked(lease) => lease.station(),
        }
    }
}

#[derive(Debug)]
pub(crate) enum PrepareError {
    Descriptor(mac_tx::Error),
    Mapping(Error),
    Geometry,
}

/// All mappings for one token, plus its original MAC context. Both the
/// TXD/TXP and payload mappings are retained through dual completion.
pub(crate) struct Mapped<T>(KBox<Storage<T>>);

type Preparation<T> = core::result::Result<(Mapped<T>, Buffer), (PrepareError, Packet<T>)>;

impl<T> Packet<T> {
    /// Original authorization retained after DMA unmapping. Only a
    /// physical terminal receipt can turn this into measurement evidence.
    pub(crate) fn authority(&self) -> Option<&Authority> {
        self.0.authority.as_ref()
    }

    /// The full original PID reservation survives status-service retirement
    /// and request PID reset. It is not a second live PID lease.
    pub(crate) fn original_ticket(&self) -> Option<status::Ticket> {
        self.0.original_ticket
    }

    /// Recover exactly one original CPU packet for the Ethernet scheduler.
    /// No payload geometry is changed; failure leaves the owner intact.
    pub(crate) fn take_single_cpu(&mut self) -> Option<CpuPacket> {
        if self.0.physical.is_some()
            || self.0.fragments[1..]
                .iter()
                .any(|slot| !matches!(slot, Fragment::Empty))
        {
            return None;
        }
        let slot = &mut self.0.fragments[0];
        if matches!(slot, Fragment::Cpu(_))
            && let Fragment::Cpu(packet) = core::mem::replace(slot, Fragment::Empty)
        {
            return Some(packet);
        }
        None
    }

    /// Restore the exact original single packet if scheduler retirement
    /// rejected its receipt. Called only after take_single_cpu succeeded.
    pub(crate) fn restore_single_cpu(&mut self, packet: CpuPacket) {
        self.0.fragments[0] = Fragment::Cpu(packet);
    }

    /// Borrow logical packet bytes without linearizing the DMA fragments.
    pub(super) fn with_bytes<R>(
        &self,
        read: impl FnOnce(Span<'_>) -> R,
    ) -> core::result::Result<R, tx_admission::Error> {
        let slices = self
            .0
            .fragments
            .each_ref()
            .map(|packet| packet.cpu().map_or(&[][..], CpuPacket::bytes));
        let span = Span::new(&slices).map_err(|_| tx_admission::Error::Descriptor)?;
        Ok(read(span))
    }

    fn descriptor(&self) -> core::result::Result<Descriptor, PrepareError> {
        let valid = match self.lease.as_ref() {
            Some(Lease::Tracked(ticket)) => {
                ticket.pid() == self.request.pid
                    && ticket.format() == self.request.report_format
                    && !self.request.flags.has(Flags::NO_ACK)
            }
            Some(Lease::Untracked(_)) => {
                self.request.pid == u8::from(!self.request.flags.has(Flags::NO_ACK))
                    && self.request.report_format == wireless_mt7925::mac_txs::ReportFormat::Packet
            }
            None => false,
        };
        if !valid
            || self
                .lease
                .as_ref()
                .is_none_or(|lease| lease.station() != self.station)
            || self.station.wlan != self.request.wlan
        {
            return Err(PrepareError::Geometry);
        }
        let mut slices = [&[][..]; TX_POINTER_SEGMENTS];
        let mut pointers = 0;
        for (index, packet) in self.0.fragments.iter().enumerate() {
            if let Some(packet) = packet.cpu() {
                slices[index] = packet.bytes();
                pointers += slices[index]
                    .len()
                    .div_ceil(usize::from(TX_POINTER_LEN_MAX));
            }
        }
        if pointers == 0 || pointers > TX_POINTER_SEGMENTS {
            return Err(PrepareError::Geometry);
        }
        let span = Span::new(&slices).map_err(|_| PrepareError::Geometry)?;
        Descriptor::encode(span, self.request).map_err(PrepareError::Descriptor)
    }

    #[inline(never)]
    fn prepare(mut self, device: &DeviceRef, token: u16, authority: &Authority) -> Preparation<T> {
        let descriptor = match self.descriptor() {
            Ok(descriptor) => descriptor,
            Err(error) => return Err((error, self)),
        };
        let result = (|| {
            let placeholder = Buffer::new(0, 1).map_err(|_| PrepareError::Geometry)?;
            let mut pointers = [placeholder; TX_POINTER_SEGMENTS];
            let mut count = 0;
            for slot in &mut self.0.fragments {
                let packet = match core::mem::replace(slot, Fragment::Empty) {
                    Fragment::Empty => continue,
                    Fragment::Cpu(packet) => packet,
                    other => {
                        *slot = other;
                        return Err(PrepareError::Geometry);
                    }
                };
                let mapped = match Tx::from_cpu(device.clone(), packet) {
                    Ok(mapped) => mapped,
                    Err(failure) => {
                        *slot = Fragment::Cpu(failure.owner);
                        return Err(PrepareError::Mapping(failure.reason));
                    }
                };
                let (address, length) = mapped.extent();
                // Retain every successful mapping in the same original
                // allocation before any fallible pointer geometry check.
                *slot = Fragment::Dma(mapped);
                let mut left = usize::from(length.get());
                let mut offset = 0_u64;
                while left != 0 {
                    let bytes = left.min(usize::from(TX_POINTER_LEN_MAX));
                    let start = address.checked_add(offset).ok_or(PrepareError::Geometry)?;
                    let pointer = Buffer::new(start, bytes).map_err(|_| PrepareError::Geometry)?;
                    *pointers.get_mut(count).ok_or(PrepareError::Geometry)? = pointer;
                    count += 1;
                    left -= bytes;
                    offset += u64::try_from(bytes).map_err(|_| PrepareError::Geometry)?;
                }
            }
            let bytes = descriptor
                .metadata(token, &pointers[..count])
                .map_err(PrepareError::Descriptor)?;
            Tx::prepare_mt7925(device.clone(), &bytes, &[]).map_err(PrepareError::Mapping)
        })();
        match result {
            Ok(metadata) => {
                self.0.physical = Some(metadata.owner);
                self.0.authority = Some(*authority);
                self.0.original_ticket = match self.lease.as_ref() {
                    Some(Lease::Tracked(ticket)) => Some(*ticket),
                    _ => None,
                };
                Ok((Mapped(self.0), metadata.buffer))
            }
            Err(error) => {
                for slot in &mut self.0.fragments {
                    slot.restore();
                }
                Err((error, self))
            }
        }
    }
}

impl<T> Mapped<T> {
    pub(super) fn account(&self) -> &T {
        &self.0.header.account
    }

    pub(super) fn authority(&self) -> Option<&Authority> {
        self.0.authority.as_ref()
    }

    pub(super) fn lease(&self) -> Option<&Lease> {
        self.0.header.lease.as_ref()
    }
    pub(super) fn station(&self) -> status::Station {
        self.0.header.station
    }

    /// Recover original CPU packet owners only after terminal completion,
    /// known-unpublished cancellation, or matching fenced retirement.
    /// The original metadata allocation also returns, without copying or
    /// allocating a new accounting owner.
    pub(crate) fn into_packet(mut self) -> Packet<T> {
        drop(self.0.physical.take());
        for slot in &mut self.0.fragments {
            slot.restore();
        }
        Packet(self.0)
    }
}

#[derive(Debug)]
pub(crate) enum SubmitProblem {
    Queue(tx::Error<Error>),
    Pool(token::Error),
    Prepare(PrepareError),
    Descriptor(wireless_mt7925::ring::Error<Error>),
    Geometry,
    Status(status::Error),
    Admission(tx_admission::Error),
    StatusCleanup(status::Error),
}

/// A definite failure returns the original CPU packet. If the queue
/// or status service reports inconsistent ownership, it retains the
/// owner for fenced drain instead; packet is then None.
pub(crate) struct SubmitFailure<T> {
    pub(crate) problem: SubmitProblem,
    pub(crate) packet: Option<Packet<T>>,
}

impl<T, C: Completions<Mapped<T>>> TxService<Mapped<T>, C> {
    /// Stage one actual skb packet. Existing staged packets may share the
    /// next producer update. No payload mapping occurs until a token and
    /// a descriptor are available.
    #[inline(never)]
    pub(super) fn stage_packet(
        &self,
        device: &DeviceRef,
        packet: Packet<T>,
        authority: &Authority,
    ) -> core::result::Result<token::Ticket, SubmitFailure<T>> {
        let mut original = Some(packet);
        let result = self.stage(|id| {
            let Some(packet) = original.take() else {
                return Err(SubmitFailure {
                    problem: SubmitProblem::Geometry,
                    packet: None,
                });
            };
            packet
                .prepare(device, id, authority)
                .map_err(|(problem, packet)| SubmitFailure {
                    problem: SubmitProblem::Prepare(problem),
                    packet: Some(packet),
                })
        });
        match result {
            Ok(ticket) => Ok(ticket),
            Err(StageError::Queue(error)) => Err(SubmitFailure {
                problem: SubmitProblem::Queue(error),
                packet: original,
            }),
            Err(StageError::Prepare(ReserveError::Pool(error))) => Err(SubmitFailure {
                problem: SubmitProblem::Pool(error),
                packet: original,
            }),
            Err(StageError::Prepare(ReserveError::Prepare(error))) => Err(error),
            Err(StageError::Metadata(owner)) => Err(SubmitFailure {
                problem: SubmitProblem::Geometry,
                packet: Some(owner.into_packet()),
            }),
            Err(StageError::Descriptor { error, owner }) => Err(SubmitFailure {
                problem: SubmitProblem::Descriptor(error),
                packet: Some(owner.into_packet()),
            }),
        }
    }
}

/// MAC-side consumer of checked, already normalized receive frames.
/// Reverse translation resolves station and BSS addresses in the same
/// epoch before the original CPU packet owners can be delivered.
pub(crate) trait MacRx {
    fn discontinuity(&mut self, epoch: Epoch);
    fn reverse_context(&mut self, epoch: Epoch, metadata: &Metadata) -> Option<Context>;
    fn data(
        &mut self,
        epoch: Epoch,
        kind: RingKind,
        frame: rx_normalize::Frame<'_, '_, CpuPacket>,
    ) -> Result;
    fn status(&mut self, epoch: Epoch, status: Status) -> Result;
    fn malformed(&mut self, epoch: Epoch, packet: PacketKind, error: mac_rx::Error);
}

/// Install in either RX worker behind the MCU/TX-free routing layers.
pub(crate) struct MacSink<M, S> {
    pub(crate) mac: M,
    pub(crate) other: S,
}

impl<M: MacRx, S: ReceiveSink> ReceiveSink for MacSink<M, S> {
    fn discontinuity(&mut self, epoch: Epoch, kind: RingKind) {
        self.mac.discontinuity(epoch);
        self.other.discontinuity(epoch, kind);
    }

    fn frame(
        &mut self,
        epoch: Epoch,
        kind: RingKind,
        packet: PacketKind,
        frame: &mut rx::Frame<'_, CpuPacket>,
    ) -> Result {
        match packet {
            PacketKind::Normal | PacketKind::NormalMcu => {
                let parsed = rx_normalize::Frame::parse(frame, |metadata| {
                    self.mac.reverse_context(epoch, metadata)
                });
                match parsed {
                    Ok(frame) => self.mac.data(epoch, kind, frame),
                    Err(error) => {
                        self.mac.malformed(epoch, packet, error);
                        Ok(())
                    }
                }
            }
            PacketKind::TxStatus => {
                match Reports::parse(frame.fragments().map(|fragment| fragment.owner.bytes())) {
                    Ok(reports) => {
                        for status in reports {
                            self.mac.status(epoch, status)?;
                        }
                    }
                    Err(error) => self.mac.malformed(epoch, packet, error),
                }
                Ok(())
            }
            _ => self.other.frame(epoch, kind, packet, frame),
        }
    }
}
