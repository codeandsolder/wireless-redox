// SPDX-License-Identifier: GPL-2.0-only
//! RX refill descriptor slots and page-buffer ownership.
//!
//! A posted buffer is device-owned until a checked REO/WBM completion
//! transfers it. Reclaiming a consumed refill descriptor does not
//! release the page. A CPU synchronization step precedes any payload
//! access. The adapter retains the underlying page pool through recycle
//! and explicitly quiesces all DMA producers before draining.

use core::num::NonZeroU16;

use crate::{
    cookie::Cookie,
    cookie_pool::{self, Identity, Layout, Pool as CookiePool},
    ppe_direct_switch::{PacketCleaned, PpeRxReturn},
    release_layout::RxManagers,
    reo,
    rx_fragment::{Live, ReplayOwner},
    rx_link, rx_reinject,
    rx_route::{Event, Origin, Resolved},
    rx_wire::{self, REFILL_BYTES, Window},
    srng::{self, Slot, Source, SourceIo},
    srng_hw::DmaRegion,
    transport::BootIdentity,
};

/// The mapping kind determines the real kernel DMA synchronization
/// and unmap operation. RXDMA uses persistent page-pool mappings;
/// reinjection owns a separate bidirectional streaming mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mapping {
    /// Ordinary persistent RXDMA page-pool mapping.
    Refill(Window),
    /// Separate bidirectional streaming mapping of a reinjected packet.
    Reinjected(rx_reinject::Window),
}

impl Mapping {
    /// Start address of the original device-accessible mapping.
    #[must_use = "compare against the returned physical DMA address"]
    pub const fn address(self) -> u64 {
        match self {
            Self::Refill(window) => window.address(),
            Self::Reinjected(window) => window.address(),
        }
    }

    /// Full mapped byte extent to synchronize, not just received payload.
    #[must_use = "synchronize only the originally mapped DMA extent"]
    pub const fn mapped_bytes(self) -> u32 {
        match self {
            Self::Refill(_) => rx_wire::RX_DMA_BYTES as u32,
            Self::Reinjected(window) => window.mapped_bytes(),
        }
    }
}

/// An unpublished page-backed owner prepared for the RXDMA data window.
/// Kernel-side preparation includes the appropriate DMA sync for device.
#[derive(Debug)]
pub struct Buffer<T> {
    mapping: Mapping,
    ppe_boot: Option<BootIdentity>,
    owner: T,
}

impl<T> Buffer<T> {
    /// Prepare an unpublished RXDMA owner with its checked data window.
    pub const fn new(window: Window, owner: T) -> Self {
        Self {
            mapping: Mapping::Refill(window),
            ppe_boot: None,
            owner,
        }
    }

    /// Bind an unpublished refill page to the additional EDMA DMA domain.
    /// The caller must retain both actual mappings and establish their
    /// shared device-visible data window, including DMA synchronization.
    ///
    /// # Errors
    /// Rejects different address, extent, mapping class or a window
    /// crossing the 32-bit EDMA address boundary.
    pub fn bind_ppe(&mut self, edma: BootIdentity, region: DmaRegion) -> Result<(), Error> {
        if !matches!(self.mapping, Mapping::Refill(_))
            || region.address() != self.mapping.address()
            || region.bytes() != self.mapping.mapped_bytes()
            || region.address() + u64::from(region.bytes()) > 1u64 << 32
            || self.ppe_boot.is_some_and(|boot| boot != edma)
        {
            return Err(Error::WrongMapping);
        }
        self.ppe_boot = Some(edma);
        Ok(())
    }

    /// Mapping identity and extent attached to this unpublished owner.
    #[must_use = "use the checked DMA window for posting"]
    pub const fn mapping(&self) -> Mapping {
        self.mapping
    }

    /// Recover the underlying owner before publication or after quiescence.
    #[must_use = "recover a never-published or quiesced page owner"]
    pub fn into_owner(self) -> T {
        self.owner
    }
}

// Ordinary completion has already proved its DMA origin. The additional
// EDMA-domain admission metadata is needed only while the slot is published,
// not on the host RX packet/continuation hot path. The original owner still
// retains all actual DMA mappings.
#[derive(Debug)]
struct Returned<T> {
    mapping: Mapping,
    owner: T,
}

/// Cookie slot retaining the corresponding RX buffer owner.
pub type OwnerSlot<T> = cookie_pool::Slot<Buffer<T>>;

/// Receive ownership or refill-ring operation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Packet cookie pool could not establish the requested ownership.
    Pool(cookie_pool::Error),
    /// Underlying SRNG cursor or progress failure.
    Ring(srng::Error),
    /// RX descriptor or buffer-address encoding failure.
    Wire(rx_wire::Error),
    /// Refill ring does not have the required geometry.
    InvalidRing,
    /// Refill ring contains another outstanding operation.
    RingBusy,
    /// Required packet owner is absent from caller storage.
    MissingBuffer,
    /// Completion or publication uses the wrong return manager.
    WrongManager,
    /// Returned physical mapping does not match the original buffer.
    WrongMapping,
    /// Reinjection validation or publication failure.
    Reinjection(rx_reinject::Error),
    /// Coherent link ownership or return failure.
    Link(rx_link::Error),
}

impl From<cookie_pool::Error> for Error {
    fn from(error: cookie_pool::Error) -> Self {
        Self::Pool(error)
    }
}
impl From<srng::Error> for Error {
    fn from(error: srng::Error) -> Self {
        Self::Ring(error)
    }
}
impl From<rx_wire::Error> for Error {
    fn from(error: rx_wire::Error) -> Self {
        Self::Wire(error)
    }
}

/// Reason a bounded refill batch stopped.
#[derive(Debug, Eq, PartialEq)]
pub enum Stop<E> {
    /// No further prepared buffer is available.
    Exhausted,
    /// Hardware refill ring cannot accept another entry.
    RingFull,
    /// Native ownership or descriptor validation failed.
    Failure(Error),
    /// Platform failed to write the next descriptor.
    Write(E),
}

/// Outcome of a bounded refill batch.
#[derive(Debug, Eq, PartialEq)]
pub struct RefillReport<E> {
    /// Number of buffer owners published to hardware.
    pub posted: u32,
    /// First stop reason, leaving remaining buffers unpublished.
    pub stop: Option<Stop<E>>,
}

/// Rejected receive claim retaining the resolved terminal completion.
#[derive(Debug)]
pub struct ClaimError {
    /// Reason the packet ownership transfer failed.
    pub reason: Error,
    /// Unconsumed completion for diagnostics or retry.
    pub completion: Resolved,
}

/// An RX slot is free after its terminal completion, but its buffer
/// is not returned to the adapter's CPU-data path until DMA sync.
#[derive(Debug)]
#[must_use = "sync for CPU or recycle the completed page without reading its contents"]
pub struct Reaped<T> {
    identity: Identity,
    origin: Origin,
    event: Event,
    buffer: Returned<T>,
}

impl<T> Reaped<T> {
    /// Original cookie allocation identity associated with the returned buffer.
    #[must_use = "bind the completed buffer to its exact allocation serial"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// Origin whose refill debt must be accounted for.
    #[must_use = "replenish the original device's refill ring"]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// Terminal RX ring metadata retained before CPU synchronization.
    #[must_use = "retain terminal RX descriptor metadata"]
    pub const fn event(&self) -> Event {
        self.event
    }

    /// Original mapping type and extent to synchronize.
    #[must_use = "distinguish page-pool refill debt from streaming reinjection"]
    pub const fn mapping(&self) -> Mapping {
        self.buffer.mapping
    }

    /// Sync the full mapped data window, never skb metadata, before handing
    /// ownership to the CPU packet path. The adapter implements the correct
    /// page-pool or streaming DMA synchronization.
    ///
    /// # Errors
    /// If synchronization fails, the original completed owner is returned
    /// without exposing it through the CPU access type.
    pub fn sync<E>(
        mut self,
        synchronize: impl FnOnce(&mut T, Mapping) -> Result<(), E>,
    ) -> Result<CpuBuffer<T>, SyncError<T, E>> {
        if let Err(reason) = synchronize(&mut self.buffer.owner, self.buffer.mapping) {
            return Err(SyncError {
                reason,
                reaped: self,
            });
        }
        Ok(CpuBuffer {
            identity: self.identity,
            origin: self.origin,
            event: self.event,
            buffer: self.buffer,
        })
    }
}

/// Terminal EDMA return of an original shared RX page. No host receive
/// event or packet metadata is fabricated for hardware-forwarded traffic.
#[derive(Debug)]
#[must_use = "recycle the original page and join the EDMA cleanup receipt"]
pub struct PpeReaped<T> {
    identity: Identity,
    completion: PpeRxReturn,
    buffer: Buffer<T>,
}

impl<T> PpeReaped<T> {
    /// Original allocation identity, not the EDMA polling device.
    #[must_use = "validate the original allocation identity"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// The original WLAN refill owner, including a partner radio.
    #[must_use = "return the page to its original WLAN refill owner"]
    pub const fn origin(&self) -> Origin {
        self.completion.origin()
    }

    /// Recycle the original page and both DMA mappings, with required
    /// synchronization performed by the adapter. Do not deliver a packet
    /// to the host data path; EDMA has already forwarded it.
    pub fn finish(self, recycle: impl FnOnce(Buffer<T>)) -> PacketCleaned {
        recycle(self.buffer);
        self.completion.cleaned()
    }
}

/// Failed CPU synchronization retaining the completed DMA owner.
#[derive(Debug)]
pub struct SyncError<T, E> {
    /// Platform synchronization failure.
    pub reason: E,
    /// Original completed buffer not exposed to the CPU data path.
    pub reaped: Reaped<T>,
}

/// CPU-owned received buffer. The original page-pool handle remains
/// attached to the owner even after the cookie slot has been reused.
#[derive(Debug)]
pub struct CpuBuffer<T> {
    identity: Identity,
    origin: Origin,
    event: Event,
    buffer: Returned<T>,
}

impl<T> CpuBuffer<T> {
    /// Exact original boot and descriptor allocation identity.
    #[must_use = "retain the original boot and descriptor allocation identity"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// Physical receive origin and link.
    #[must_use = "retain the original RX device and link"]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// Terminal ring event used for continuation assembly.
    #[must_use = "retain the ring metadata for assembly"]
    pub const fn event(&self) -> Event {
        self.event
    }

    /// Original synchronized DMA mapping type and extent.
    #[must_use = "bound payload reads to the synchronized window"]
    pub const fn mapping(&self) -> Mapping {
        self.buffer.mapping
    }

    /// Borrow the synchronized underlying packet owner.
    #[must_use = "access the synchronized buffer"]
    pub const fn owner(&self) -> &T {
        &self.buffer.owner
    }

    /// Mutably borrow the synchronized underlying packet owner.
    #[must_use = "access the synchronized buffer"]
    pub const fn owner_mut(&mut self) -> &mut T {
        &mut self.buffer.owner
    }

    /// Transfer ownership of the synchronized packet or page.
    #[must_use = "transfer the synchronized packet/page owner"]
    pub fn into_owner(self) -> T {
        self.buffer.owner
    }
}

/// Per-origin RX packet cookie pool and return-manager authority.
#[derive(Debug)]
pub struct Pool<T, S> {
    slots: CookiePool<Buffer<T>, S>,
    managers: RxManagers,
    recovery: Option<recovery::Cursor>,
}

mod recovery;
pub use recovery::Repost;

impl<T, S: cookie_pool::Storage<Buffer<T>>> Pool<T, S> {
    /// # Errors
    /// Rejects invalid page geometry, occupied storage.
    pub fn new(
        boot: BootIdentity,
        first_page: u16,
        pages: NonZeroU16,
        managers: RxManagers,
        slots: &mut Option<S>,
    ) -> Result<Self, Error> {
        let layout = Layout::new(first_page, pages, NonZeroU16::MIN)?;
        Ok(Self {
            slots: CookiePool::new(boot, layout, 0, slots)?,
            managers,
            recovery: None,
        })
    }

    /// Physical boot epoch owning this packet pool.
    #[must_use = "bind the original RX ownership epoch"]
    pub const fn boot(&self) -> BootIdentity {
        self.slots.boot_identity()
    }

    /// Retire the entire old RX descriptor inventory after the group fence.
    ///
    /// # Errors
    /// Rejects a fence which does not include this pool's original boot.
    pub fn drain_all(
        &mut self,
        proof: &crate::platform_lifecycle::Quiesced,
        mut retire: impl FnMut(Buffer<T>),
    ) -> Result<(), Error> {
        Ok(self.slots.drain_all(proof, |owner| {
            retire(owner);
            Ok(())
        })?)
    }

    /// Number of free cookie ownership slots.
    #[must_use = "bound replenishment by free RX descriptor ownership"]
    pub const fn free(&self) -> usize {
        self.slots.free()
    }

    fn post_one<E>(
        &mut self,
        entry: &mut Option<Buffer<T>>,
        write: impl FnOnce(&[u8; REFILL_BYTES]) -> Result<(), E>,
    ) -> Result<(), Stop<E>> {
        let buffer = entry.take().ok_or(Stop::Failure(Error::MissingBuffer))?;
        let Mapping::Refill(window) = buffer.mapping else {
            *entry = Some(buffer);
            return Err(Stop::Failure(Error::WrongMapping));
        };
        let reservation = match self.slots.reserve(buffer) {
            Ok(reservation) => reservation,
            Err(error) => {
                *entry = Some(error.owner);
                return Err(Stop::Failure(error.reason.into()));
            }
        };
        let identity = reservation.identity();
        let result = window
            .refill(identity.cookie, self.managers.refill())
            .map_err(|error| Stop::Failure(error.into()))
            .and_then(|bytes| write(&bytes).map_err(Stop::Write));
        if let Err(error) = result {
            *entry = Some(
                self.slots
                    .retract(identity)
                    .map_err(|reason| Stop::Failure(reason.into()))?,
            );
            return Err(error);
        }
        if let Err(error) = self.slots.publish(reservation) {
            *entry = Some(
                self.slots
                    .retract(identity)
                    .map_err(|reason| Stop::Failure(reason.into()))?,
            );
            return Err(Stop::Failure(error.reason.into()));
        }
        Ok(())
    }

    /// Publish the available prefix of prepared RX buffers, even if a
    /// later descriptor write fails. Independent refill buffers do not
    /// require the all-or-nothing TX aggregate transaction.
    ///
    /// The caller holds this pool and the refill ring exclusively. A
    /// single ordered doorbell exposes all successful entries. Unposted
    /// owners remain in caller storage. Refresh/reclaim refill ring slots
    /// without claiming the device-owned pages.
    ///
    /// # Errors
    /// Rejects a wrong ring geometry, busy private head, invalid remote
    /// pointer, exhausted serials, or a hole in the attempted prefix.
    pub fn refill<B: SourceIo, E>(
        &mut self,
        ring: &mut Source<B>,
        entries: &mut [Option<Buffer<T>>],
        mut write: impl FnMut(&mut B, Slot, &[u8; REFILL_BYTES]) -> Result<(), E>,
    ) -> Result<RefillReport<E>, Error> {
        if ring.geometry().stride_words() != 2 {
            return Err(Error::InvalidRing);
        }
        if ring.staged() != 0 {
            return Err(Error::RingBusy);
        }
        if entries.is_empty() {
            return Ok(RefillReport {
                posted: 0,
                stop: None,
            });
        }
        ring.refresh()?;
        ring.reclaim_consumed();
        let requested = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        let free =
            u32::try_from(self.slots.free()).map_err(|_| cookie_pool::Error::InvalidGeometry)?;
        let count = requested.min(ring.free()).min(free);
        self.slots.preflight(count)?;
        let count_usize =
            usize::try_from(count).map_err(|_| cookie_pool::Error::InvalidGeometry)?;
        let prefix = entries.get_mut(..count_usize).ok_or(Error::MissingBuffer)?;
        if prefix.iter().any(Option::is_none) {
            return Err(Error::MissingBuffer);
        }
        let mut stop = if count < requested {
            Some(if free < ring.free() {
                Stop::Exhausted
            } else {
                Stop::RingFull
            })
        } else {
            None
        };
        for entry in prefix {
            match ring.stage(|io, slot| self.post_one(entry, |bytes| write(io, slot, bytes))) {
                Ok(true) => {}
                Ok(false) => {
                    stop = Some(Stop::RingFull);
                    break;
                }
                Err(error) => {
                    stop = Some(error);
                    break;
                }
            }
        }
        Ok(RefillReport {
            posted: ring.publish(),
            stop,
        })
    }

    /// Reinject one reassembled frame using its retained coherent link.
    /// The caller holds the originating link and packet pools, live queue
    /// and source ring exclusively (including the queue's lookup binding).
    /// The writer replaces the 96-byte packet-entry area and stages the
    /// entrance descriptor; it must not publish the doorbell itself.
    ///
    /// # Errors
    /// A failed write, full ring or exhausted cookie pool retains both
    /// owners in the request. Queue replacement, wrong origin, wrong
    /// geometry and invalid ring progress reject publication.
    pub fn reinject<B: SourceIo, Q, E, K, L: rx_link::StateStorage>(
        &mut self,
        links: &mut rx_link::Pool<L>,
        queue: &reo::Queue<Q>,
        live: &Live<'_, '_, K>,
        ring: &mut Source<B>,
        pending: &mut Option<rx_reinject::Request<T>>,
        write: impl FnOnce(
            &rx_link::Pool<L>,
            &rx_link::FragmentLink,
            &mut B,
            Slot,
            &rx_reinject::Wire,
        ) -> Result<(), E>,
    ) -> Result<RefillReport<E>, Error>
    where
        T: ReplayOwner,
    {
        if ring.geometry().stride_words() != 8 {
            return Err(Error::InvalidRing);
        }
        if ring.staged() != 0 {
            return Err(Error::RingBusy);
        }
        let request = pending.as_mut().ok_or(Error::MissingBuffer)?;
        request.check_queue(queue).map_err(Error::Reinjection)?;
        request.check_live(live).map_err(Error::Reinjection)?;
        if request.link.origin().boot != self.slots.boot() {
            return Err(Error::Pool(cookie_pool::Error::WrongBoot));
        }
        let link_index = links.check_fragment(&request.link).map_err(Error::Link)?;
        ring.refresh()?;
        ring.reclaim_consumed();
        if ring.free() == 0 {
            return Ok(RefillReport {
                posted: 0,
                stop: Some(Stop::RingFull),
            });
        }
        if self.slots.free() == 0 {
            return Ok(RefillReport {
                posted: 0,
                stop: Some(Stop::Exhausted),
            });
        }
        self.slots.preflight(1)?;
        match ring.stage(|io, slot| {
            self.stage_reinject(request, |link, wire| write(links, link, io, slot, wire))
        }) {
            Ok(true) => {
                links.publish_fragment(link_index);
                *pending = None;
                Ok(RefillReport {
                    posted: ring.publish(),
                    stop: None,
                })
            }
            Ok(false) => Ok(RefillReport {
                posted: 0,
                stop: Some(Stop::RingFull),
            }),
            Err(error) => Ok(RefillReport {
                posted: 0,
                stop: Some(error),
            }),
        }
    }

    fn stage_reinject<E>(
        &mut self,
        request: &mut rx_reinject::Request<T>,
        write: impl FnOnce(&rx_link::FragmentLink, &rx_reinject::Wire) -> Result<(), E>,
    ) -> Result<(), Stop<E>> {
        let owner = request
            .owner
            .take()
            .ok_or(Stop::Failure(Error::MissingBuffer))?;
        let buffer = Buffer {
            mapping: Mapping::Reinjected(request.window),
            ppe_boot: None,
            owner,
        };
        let reservation = match self.slots.reserve(buffer) {
            Ok(reservation) => reservation,
            Err(error) => {
                request.owner = Some(error.owner.into_owner());
                return Err(Stop::Failure(error.reason.into()));
            }
        };
        let identity = reservation.identity();
        let result = request
            .encode(identity.cookie, self.managers.release())
            .map_err(|error| Stop::Failure(Error::Reinjection(error)))
            .and_then(|wire| write(&request.link, &wire).map_err(Stop::Write));
        if let Err(error) = result {
            request.owner = Some(
                self.slots
                    .retract(identity)
                    .map_err(|reason| Stop::Failure(reason.into()))?
                    .into_owner(),
            );
            return Err(error);
        }
        if let Err(error) = self.slots.publish(reservation) {
            request.owner = Some(
                self.slots
                    .retract(identity)
                    .map_err(|reason| Stop::Failure(reason.into()))?
                    .into_owner(),
            );
            return Err(Stop::Failure(error.reason.into()));
        }
        Ok(())
    }

    fn check_manager(&self, completion: &Resolved) -> Result<(), Error> {
        let valid = match completion.event() {
            Event::Wbm(entry) => entry.manager() == self.managers.release(),
            Event::Link { packet, .. } => {
                let manager = packet.buffer.manager;
                manager == self.managers.refill()
                    || manager == self.managers.release()
                    || completion.origin().device.checked_add(1) == Some(manager) && manager <= 3
            }
            Event::Reo(_) => true,
        };
        if valid {
            Ok(())
        } else {
            Err(Error::WrongManager)
        }
    }

    pub(crate) fn check_claim(&self, completion: &Resolved) -> Result<(), Error> {
        self.check_manager(completion)?;
        self.slots
            .check_published(completion.origin().boot, completion.cookie(), |buffer| {
                completion
                    .event()
                    .physical()
                    .matches(buffer.mapping.address())
            })?;
        Ok(())
    }

    /// Transfer the posted page only after its originating directory and
    /// physical address agree with the live descriptor owner.
    ///
    /// # Errors
    /// Rejects wrong boot, absent owner, wrong WBM manager or mismatch
    /// between the published and returned physical address. The completion
    /// is returned intact; no owner is freed on error.
    pub fn claim(&mut self, completion: Resolved) -> Result<Reaped<T>, ClaimError> {
        let origin = completion.origin();
        let event = completion.event();
        if let Err(reason) = self.check_manager(&completion) {
            return Err(ClaimError { reason, completion });
        }
        let (identity, buffer) = self
            .slots
            .claim_published(origin.boot, completion.cookie(), |buffer| {
                event.physical().matches(buffer.mapping.address())
            })
            .map_err(|reason| ClaimError {
                reason: reason.into(),
                completion,
            })?;
        Ok(Reaped {
            identity,
            origin,
            event,
            buffer: Returned {
                mapping: buffer.mapping,
                owner: buffer.owner,
            },
        })
    }

    /// Transfer the exact published shared RX page returned by EDMA.
    /// No ordinary refill or reinjected owner without the matching
    /// additional EDMA mapping may be retired by this path.
    ///
    /// # Errors
    /// Rejects a wrong origin, stale cookie or non-shared mapping;
    /// the original packet remains retained on failure.
    pub fn claim_ppe(&mut self, completion: PpeRxReturn) -> Result<PpeReaped<T>, Error> {
        let (identity, buffer) = self.slots.claim_published(
            completion.origin().boot,
            completion.cookie(),
            |buffer| buffer.ppe_boot == Some(completion.edma_boot()),
        )?;
        Ok(PpeReaped {
            identity,
            completion,
            buffer,
        })
    }

    /// Drain after the lifecycle has actually stopped all DMA producers,
    /// including partner radios and their WBM/REO rings. Never infer
    /// quiescence from a matching epoch alone.
    ///
    /// # Errors
    /// Rejects wrong boot or cookie outside this pool.
    pub fn drain_quiesced(
        &mut self,
        proof: &crate::platform_lifecycle::Quiesced,
        cookie: Cookie,
    ) -> Result<Option<Buffer<T>>, Error> {
        Ok(self.slots.drain_quiesced(proof, cookie)?)
    }
}
