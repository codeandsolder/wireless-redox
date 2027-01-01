// SPDX-License-Identifier: GPL-2.0-only
//! Runtime-owned RX/TX cookie inventories and concrete RXDMA page owners.

use super::{ce, irq::IrqSave, page_pool, spt, streaming};
use core::num::NonZeroU16;
use kernel::{
    device::{Bound, Device},
    prelude::*,
    sync::{Arc, lock::Lock},
};
use wireless_ath12k::{
    cookie_pool::{self, Slot},
    dp_hw, dp_lmac,
    platform_lifecycle::{GroupDrained, Inventory, Quiesced},
    ppe_direct_switch,
    release_layout::WAVE7,
    rx_fragment, rx_owner, rx_reinject, rx_route, srng,
    transport::BootIdentity,
};

pub(crate) struct Slots<T>(KVVec<Slot<T>>);

impl<T> Slots<T> {
    fn new(count: usize) -> Result<Self> {
        let mut slots = KVVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            slots.push(Slot::vacant(), GFP_KERNEL)?;
        }
        Ok(Self(slots))
    }
}

impl<T> AsRef<[Slot<T>]> for Slots<T> {
    fn as_ref(&self) -> &[Slot<T>] {
        &self.0
    }
}

impl<T> AsMut<[Slot<T>]> for Slots<T> {
    fn as_mut(&mut self) -> &mut [Slot<T>] {
        &mut self.0
    }
}

pub(crate) enum RxPacket {
    Page(page_pool::Page),
    Reassembled(KBox<streaming::Reassembled<rx_fragment::ReplaySlot>>),
}

impl RxPacket {
    pub(crate) fn zeroed_refill(&self) -> Option<&[u8]> {
        match self {
            Self::Page(page) => page.zeroed_refill(),
            Self::Reassembled(_) => None,
        }
    }

    pub(crate) fn reassembly(bytes: NonZeroU16) -> Result<Self> {
        Ok(Self::Reassembled(KBox::new(
            streaming::Reassembled::new(bytes)?,
            GFP_ATOMIC,
        )?))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Page(page) => page.bytes(),
            Self::Reassembled(packet) => packet.bytes(),
        }
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Page(_) => &mut [],
            Self::Reassembled(packet) => packet.bytes_mut(),
        }
    }

    pub(super) fn synchronize(&mut self, mapping: rx_owner::Mapping) -> Result {
        match (self, mapping) {
            (Self::Page(page), rx_owner::Mapping::Refill(window)) => page.sync(window),
            (Self::Reassembled(packet), rx_owner::Mapping::Reinjected(window)) => {
                packet.sync(window)
            }
            _ => Err(EINVAL),
        }
    }
}

impl rx_fragment::ReplayOwner for RxPacket {
    fn replay_slot(&mut self) -> Option<&mut rx_fragment::ReplaySlot> {
        match self {
            Self::Page(_) => None,
            Self::Reassembled(packet) => Some(packet.replay()),
        }
    }
}

pub(super) type RxSlots = rx_owner::Pool<RxPacket, Slots<rx_owner::Buffer<RxPacket>>>;
type RefillRing = srng::Source<ce::LmacSource>;
const BATCH: usize = 32;

/// Independent claim authority for the original RX cookie inventory.
/// The refill allocator and its ring remain a single movable owner, but
/// terminal claims may run on any NAPI worker. Never hold this lock while
/// allocating pages, synchronizing CPU data, or delivering packets.
#[derive(Clone)]
pub(crate) struct RxClaims {
    directory: spt::OwnedDirectory,
    slots: Arc<Lock<Option<RxSlots>, IrqSave>>,
}

impl RxClaims {
    fn new(directory: spt::OwnedDirectory, slots: RxSlots) -> Result<Self> {
        let slots = Arc::pin_init(
            Lock::new(
                Some(slots),
                kernel::c_str!("wireless-redox-rx-cookies"),
                kernel::static_lock_class!(),
            ),
            GFP_KERNEL,
        )?;
        Ok(Self { directory, slots })
    }

    pub(crate) fn boot(&self) -> BootIdentity {
        self.directory.boot()
    }

    pub(crate) fn matches(&self, directory: &spt::OwnedDirectory) -> bool {
        self.boot() == directory.boot() && self.directory.pages() == directory.pages()
    }

    pub(super) fn with<R>(&self, action: impl FnOnce(&mut RxSlots) -> R) -> Result<R> {
        let mut slots = self.slots.lock();
        Ok(action(slots.as_mut().ok_or(EINVAL)?))
    }

    pub(crate) fn claim(
        &self,
        completion: rx_route::Resolved,
    ) -> core::result::Result<rx_owner::Reaped<RxPacket>, rx_owner::ClaimError> {
        let mut slots = self.slots.lock();
        match slots.as_mut() {
            Some(slots) => slots.claim(completion),
            None => Err(rx_owner::ClaimError {
                reason: rx_owner::Error::Pool(cookie_pool::Error::Inactive),
                completion,
            }),
        }
    }

    /// EDMA returns to the same original refill pool as ordinary RX.
    /// The caller performs mapping cleanup outside this lock.
    pub(super) fn claim_ppe(
        &self,
        completion: ppe_direct_switch::PpeRxReturn,
    ) -> core::result::Result<rx_owner::PpeReaped<RxPacket>, rx_owner::Error> {
        self.slots
            .lock()
            .as_mut()
            .ok_or(cookie_pool::Error::Inactive)?
            .claim_ppe(completion)
    }

    /// The group fence and callback join make taking the pool permanent.
    /// Drain and page recycling run outside the IRQ-save lock.
    fn release(&self, proof: &Quiesced) -> Result {
        if !proof.contains(self.boot()) {
            return Err(EINVAL);
        }
        let input = self.slots.lock().take();
        let Some(mut slots) = input else {
            return Ok(());
        };
        if slots.drain_all(proof, drop).is_err() {
            *self.slots.lock() = Some(slots);
            return Err(EINVAL);
        }
        Ok(())
    }
}

pub(crate) struct RefillProgress {
    pub posted: u32,
    pub blocked: Option<Error>,
}

pub(crate) struct Rx {
    boot: BootIdentity,
    device: streaming::DeviceRef,
    claims: RxClaims,
    pages: page_pool::Pool,
    refill: Option<RefillRing>,
    scratch: KVVec<Option<rx_owner::Buffer<RxPacket>>>,
    retired: bool,
}

impl Rx {
    /// Bind the actual original RXDMA ring, programmed SPT inventory and
    /// originating device. All fallible allocation precedes the ring claim.
    ///
    /// # Safety
    /// The caller must pass the original bound DMA device of this boot and
    /// retain its DMA configuration until group retirement.
    pub(crate) unsafe fn new(
        device: &Device<Bound>,
        bindings: &mut ce::LmacBindings,
        allocation: &mut Option<ce::Armed>,
        spt: &spt::ArmedGroup,
    ) -> Result<Self> {
        let initialized = bindings.initialized();
        let layout = spt
            .programmed()?
            .member(initialized.cmem(), initialized.init().profile())
            .map_err(|_| EINVAL)?;
        let boot = layout.boot;
        let entries = dp_lmac::Kind::Refill.entries(layout.profile);
        let geometry = srng::Geometry::new(entries, dp_lmac::Kind::Refill.entry_bytes())
            .map_err(|_| EINVAL)?;
        let pages = NonZeroU16::new(layout.pages() - layout.tx_pages()).ok_or(EINVAL)?;
        let first = layout.rx.first_page(0).map_err(|_| EINVAL)?;
        let slots = rx_owner::Pool::new(
            boot,
            first,
            pages,
            WAVE7.rx(),
            &mut Some(Slots::new(layout.rx.slots_per_pool())?),
        )
        .map_err(|_| EINVAL)?;
        let claims = RxClaims::new(spt.directory(boot, true)?.clone(), slots)?;
        // SAFETY: caller provides original device and lifetime contract.
        let device = unsafe { streaming::DeviceRef::from_bound(device) };
        let pool = match spt.ppe_domain()? {
            Some(domain) => page_pool::Prepared::shared(device.clone(), boot, entries, domain)?,
            // Hardware omits MPDU-start on subsequent split MSDUs. Clear
            // the recycled window with both DMA ownership transitions so
            // an omitted block cannot masquerade as an old valid header.
            None if cfg!(wireless_redox_wave7_ap) => {
                page_pool::Prepared::seeded(device.clone(), boot, entries, 0)?
            }
            None => page_pool::Prepared::new(device.clone(), boot, entries)?,
        };
        let scratch = super::completions::vacant(BATCH)?;
        let io = bindings.source(dp_lmac::Kind::Refill, allocation)?;
        Ok(Self {
            boot,
            device,
            claims,
            pages: pool.arm(),
            refill: Some(srng::Source::new(geometry, io)),
            scratch,
            retired: false,
        })
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(crate) fn capacity(&self) -> Result<u32> {
        Ok(self.refill.as_ref().ok_or(EINVAL)?.geometry().capacity())
    }

    fn recovery_deadline(permit: &wireless_ath12k::htt::umac_recovery::StagePermit) -> Result {
        use kernel::time::{ClockSource, Monotonic};
        let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EOVERFLOW)?;
        if now >= permit.deadline_ns() {
            Err(ETIMEDOUT)
        } else {
            Ok(())
        }
    }

    /// Retain the original common RXDMA pages and cookies. Recycle only
    /// surplus and reinjected owners, outside the original cookie lock.
    ///
    /// # Safety
    /// Both original firmware/external producers must be excluded and
    /// both upper packet/reference inventories joined for this permit.
    #[inline(never)]
    pub(crate) unsafe fn reconcile_refill(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result {
        if self.boot != permit.setup().boot()
            || self.retired
            || self.scratch.iter().any(Option::is_some)
        {
            return Err(EINVAL);
        }
        let capacity = self.capacity()?;
        loop {
            Self::recovery_deadline(permit)?;
            let scratch = self.scratch.as_mut_slice();
            let result = self
                .claims
                .with(|slots| slots.reconcile_refill(permit, capacity, 256, scratch));
            for owner in scratch {
                // Both original producer domains and old packet references
                // have been reconciled. Never run mapping cleanup locked.
                drop(owner.take());
            }
            if result?.map_err(|_| EIO)? {
                return Self::recovery_deadline(permit);
            }
        }
    }

    fn verify_recovery_refill(&mut self, posted: u32) -> Result {
        let ring = self.refill.as_mut().ok_or(EINVAL)?;
        if ring.refresh().map_err(|_| EIO)? != 0
            || ring.outstanding() != posted
            || ring.consumed() != 0
            || ring.staged() != 0
        {
            return Err(EIO);
        }
        Ok(())
    }

    /// Republish original retained RX owners, then bring the same ring to
    /// the vendor minimum fill level using the ordinary allocator.
    ///
    /// # Safety
    /// Both original physical ring namespaces have been restored, all
    /// old references reconciled and every producer remains excluded.
    #[inline(never)]
    pub(crate) unsafe fn repopulate_refill(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<u32> {
        if self.boot != permit.setup().boot() || self.retired {
            return Err(EINVAL);
        }
        let capacity = self.capacity()?;
        let mut posted = loop {
            Self::recovery_deadline(permit)?;
            let ring = self.refill.as_mut().ok_or(EINVAL)?;
            match self
                .claims
                .with(|slots| {
                    slots.repost_refill(permit, ring, 256, |io, slot, wire| io.write(slot, 0, wire))
                })?
                .map_err(|_| EIO)?
            {
                rx_owner::Repost::More => {}
                rx_owner::Repost::Complete(count) => break count,
            }
        };
        self.verify_recovery_refill(posted)?;
        let minimum = ((capacity + 1) / 3).saturating_sub(1);
        while posted < minimum {
            Self::recovery_deadline(permit)?;
            let result = self.refill((minimum - posted).min(BATCH as u32))?;
            posted = posted.checked_add(result.posted).ok_or(EOVERFLOW)?;
            if let Some(error) = result.blocked {
                return Err(error);
            }
            if result.posted == 0 {
                return Err(EIO);
            }
            self.verify_recovery_refill(posted)?;
        }
        Self::recovery_deadline(permit)?;
        Ok(posted)
    }

    /// Reconstruct the retained common RXDMA ring, preserving all packet
    /// and page-pool owners for the paired repopulation stage.
    ///
    /// # Safety
    /// Original firmware/external producers must be excluded and all old
    /// packet ownership reconciled for both members of this permit.
    #[inline(never)]
    pub(crate) unsafe fn restore_for_recovery(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        mapping: &ce::Mapping,
    ) -> Result {
        if self.boot != permit.setup().boot()
            || self.retired
            || self.scratch.iter().any(Option::is_some)
        {
            return Err(EINVAL);
        }
        let ring = self.refill.as_mut().ok_or(EINVAL)?;
        // SAFETY: the caller holds the paired reconciliation barrier.
        let progress = unsafe { ce::restore_refill(ring, permit, group_ready_ns, mapping) }
            .map_err(super::datapath::recovery_access_error)?;
        super::datapath::recovery_restored(progress)
    }

    /// Report every successful publication even when a later allocation,
    /// pointer refresh or descriptor write fails in the same service pass.
    #[inline(never)]
    pub(crate) fn refill(&mut self, limit: u32) -> Result<RefillProgress> {
        if self.retired || self.scratch.iter().any(Option::is_some) {
            return Err(EINVAL);
        }
        let ring = self.refill.as_mut().ok_or(EINVAL)?;
        ring.refresh().map_err(|_| EIO)?;
        ring.reclaim_consumed();
        let limit = limit
            .min(ring.free())
            .min(u32::try_from(self.claims.with(|slots| slots.free())?).map_err(|_| EOVERFLOW)?);
        let mut progress = RefillProgress {
            posted: 0,
            blocked: None,
        };
        while progress.posted < limit {
            let count = usize::try_from(limit - progress.posted)
                .map_err(|_| EOVERFLOW)?
                .min(BATCH);
            let batch = self.scratch.as_mut_slice();
            let mut filled = 0;
            for entry in &mut batch[..count] {
                match self.pages.allocate() {
                    Ok(page) => match Self::refill_buffer(page) {
                        Ok(buffer) => {
                            *entry = Some(buffer);
                            filled += 1;
                        }
                        Err(error) => {
                            progress.blocked = Some(error);
                            break;
                        }
                    },
                    Err(error) => {
                        progress.blocked = Some(error);
                        break;
                    }
                }
            }
            if filled == 0 {
                break;
            }
            // Allocate and initialize outside the cookie lock; serialize
            // only owner reservations, descriptor writes and publication.
            let result = self.claims.with(|slots| {
                slots.refill(ring, &mut batch[..filled], |io, slot, bytes| {
                    io.write(slot, 0, bytes)
                })
            });
            // Return unposted pages outside the cookie lock.
            for entry in &mut batch[..filled] {
                drop(entry.take());
            }
            let report = match result {
                Ok(Ok(report)) => report,
                Ok(Err(_)) | Err(_) => {
                    progress.blocked = Some(EIO);
                    break;
                }
            };
            progress.posted += report.posted;
            match report.stop {
                None => {}
                Some(rx_owner::Stop::Exhausted | rx_owner::Stop::RingFull) => break,
                Some(_) => {
                    progress.blocked = Some(EIO);
                    break;
                }
            }
            if filled < count {
                break;
            }
        }
        Ok(progress)
    }

    fn refill_buffer(page: page_pool::Page) -> Result<rx_owner::Buffer<RxPacket>> {
        let shared = page.shared_region()?;
        let mut buffer = rx_owner::Buffer::new(page.window(), RxPacket::Page(page));
        if let Some((boot, region)) = shared {
            buffer.bind_ppe(boot, region).map_err(|_| EINVAL)?;
        }
        Ok(buffer)
    }

    pub(crate) fn claims(&self) -> &RxClaims {
        &self.claims
    }

    pub(crate) fn sync(
        reaped: rx_owner::Reaped<RxPacket>,
    ) -> core::result::Result<rx_owner::CpuBuffer<RxPacket>, rx_owner::SyncError<RxPacket, Error>>
    {
        reaped.sync(RxPacket::synchronize)
    }

    pub(crate) fn map_reassembly(
        &self,
        prepared: &mut Option<rx_fragment::Prepared<RxPacket>>,
        mode: rx_reinject::QueueMode,
    ) -> Result<rx_reinject::Request<RxPacket>> {
        if self.retired {
            return Err(EINVAL);
        }
        let value = prepared.as_mut().ok_or(EINVAL)?;
        if value.origin().boot != self.boot {
            return Err(EINVAL);
        }
        let frame = value.frame_bytes();
        let RxPacket::Reassembled(packet) = value.owner_mut() else {
            return Err(EINVAL);
        };
        let window = packet.map(self.device.clone(), frame)?;
        match rx_fragment::Prepared::mapped(prepared, window.address(), window.mapped_bytes(), mode)
        {
            Ok(request) => Ok(request),
            Err(_) => {
                if let Some(value) = prepared.as_mut() {
                    if let RxPacket::Reassembled(packet) = value.owner_mut() {
                        packet.sync(window)?;
                    }
                }
                Err(EINVAL)
            }
        }
    }

    /// Return every published buffer to its original owner. Keep the
    /// page pool and coherent ring until shared packet consumers drain.
    pub(crate) fn drain(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.boot) {
            return Err(EINVAL);
        }
        self.retired = true;
        self.claims.release(proof)
    }

    /// The group barrier has drained any remaining CPU-owned packet chains.
    /// Keep a busy page pool intact for retry.
    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.boot) || !self.retired {
            return Err(EINVAL);
        }
        self.pages.release(proof)?;
        if let Some(ring) = self.refill.take() {
            let (words, _) = ring.into_io().into_parts();
            words.into_storage().release(proof).map_err(|_| EINVAL)?;
        }
        Ok(())
    }
}

pub(crate) type TxPool<T> = cookie_pool::Pool<T, Slots<T>>;

/// Dedicated EDMA TX allocation from the pre-published PPE directory.
pub(super) type PpeBuffer = ppe_direct_switch::TxBuffer<page_pool::Page>;
pub(super) type PpePool = ppe_direct_switch::TxPool<page_pool::Page, Slots<PpeBuffer>>;

pub(super) struct PpeTx {
    pub(super) directory: spt::OwnedDirectory,
    pub(super) pool: PpePool,
}

impl PpeTx {
    pub(super) fn new(
        group: &Inventory,
        boot: BootIdentity,
        edma: BootIdentity,
        layout: cookie_pool::Layout,
        directory: &spt::OwnedDirectory,
    ) -> Result<Self> {
        let first = usize::from(layout.first_page(0).map_err(|_| EINVAL)?);
        if directory.boot() != boot
            || directory.pages().len() * usize::from(wireless_ath12k::cookie::SPT_ENTRIES)
                != layout.slots_per_pool()
            || directory
                .pages()
                .iter()
                .enumerate()
                .any(|(index, page)| usize::from(page.page()) != first + index)
        {
            return Err(EINVAL);
        }
        let pool = ppe_direct_switch::TxPool::new(
            group,
            boot,
            edma,
            ppe_direct_switch::TxBinding { layout, index: 0 },
            &mut Some(Slots::new(layout.slots_per_pool())?),
        )
        .map_err(|_| EINVAL)?;
        Ok(Self {
            directory: directory.clone(),
            pool,
        })
    }

    pub(super) fn retire(
        &mut self,
        boot: BootIdentity,
        layout: cookie_pool::Layout,
        original: &spt::OwnedDirectory,
        proof: &GroupDrained<'_>,
    ) -> Result {
        if self.directory.boot() != boot || self.directory.pages() != original.pages() {
            return Err(EINVAL);
        }
        self.pool
            .retire_returned(
                boot,
                ppe_direct_switch::TxBinding { layout, index: 0 },
                proof,
            )
            .map_err(|_| EINVAL)
    }
}

/// Four native TCL pools from the exact per-radio SPT allocation.
/// The worker supplies its concrete TX packet/mapping type.
pub(crate) struct Tx<T> {
    directory: spt::OwnedDirectory,
    layout: cookie_pool::Layout,
    pools: [TxPool<T>; 4],
}

impl<T> Tx<T> {
    pub(crate) fn new(spt: &spt::ArmedGroup, initialized: &dp_hw::Initialized) -> Result<Self> {
        let layout = spt
            .programmed()?
            .member(initialized.cmem(), initialized.init().profile())
            .map_err(|_| EINVAL)?;
        let directory = spt.directory(layout.boot, false)?.clone();
        let allocate = |index| {
            cookie_pool::Pool::new(
                layout.boot,
                layout.tx,
                index,
                &mut Some(Slots::new(layout.tx.slots_per_pool())?),
            )
            .map_err(|_| EINVAL)
        };
        Ok(Self {
            directory,
            layout: layout.tx,
            pools: [allocate(0)?, allocate(1)?, allocate(2)?, allocate(3)?],
        })
    }

    pub(crate) fn pool(&mut self, index: u16) -> Result<&mut TxPool<T>> {
        self.pools.get_mut(usize::from(index)).ok_or(EINVAL)
    }

    pub(crate) fn claim(
        &mut self,
        terminal: wireless_ath12k::wbm::Terminal,
        eligible: impl FnOnce(&T) -> bool,
    ) -> core::result::Result<wireless_ath12k::tx_owner::Retirement<T>, cookie_pool::Error> {
        let pool = self.layout.pool(terminal.cookie())?;
        self.pools[usize::from(pool)].claim(terminal, eligible)
    }

    pub(crate) fn boot(&self) -> BootIdentity {
        self.directory.boot()
    }

    pub(crate) fn matches(&self, directory: &spt::OwnedDirectory) -> bool {
        self.boot() == directory.boot() && self.directory.pages() == directory.pages()
    }

    /// Resolve consecutive runs before taking any packet owner. The
    /// caller retires the resulting owners outside pool access.
    pub(crate) fn claim_batch(
        &mut self,
        releases: &mut [Option<wireless_ath12k::wbm::Terminal>],
        output: &mut [Option<
            core::result::Result<wireless_ath12k::tx_owner::Retirement<T>, cookie_pool::Error>,
        >],
        mut eligible: impl FnMut(&T) -> bool,
    ) -> core::result::Result<usize, cookie_pool::Error> {
        if releases.len() != output.len() || output.iter().any(Option::is_some) {
            return Err(cookie_pool::Error::InvalidGeometry);
        }
        // Every terminal has already passed the same registered directory.
        // Preflight nevertheless, so no owner disappears on layout mismatch.
        for terminal in releases.iter().flatten() {
            if terminal.boot() != self.boot() {
                return Err(cookie_pool::Error::WrongBoot);
            }
            let pool = self.layout.pool(terminal.cookie())?;
            if self.pools.get(usize::from(pool)).is_none() {
                return Err(cookie_pool::Error::WrongPool);
            }
        }
        let mut cursor = 0;
        let mut retired = 0;
        while let Some(run) = self.layout.next_run(releases, &mut cursor) {
            retired += self.pools[usize::from(run.pool)].claim_batch(
                &mut releases[run.records.clone()],
                &mut output[run.records],
                &mut eligible,
            )?;
        }
        Ok(retired)
    }

    /// Bounded transfer from the original four native TCL cookie pools.
    /// The caller owns the paired hardware exclusion and joined admission.
    pub(super) fn reconcile_recovery(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        mut retire: impl FnMut(T) -> core::result::Result<(), T>,
    ) -> Result<bool> {
        if permit.setup().boot() != self.boot() {
            return Err(EINVAL);
        }
        for pool in &mut self.pools {
            if !pool
                .reconcile_tx(permit, 256, &mut retire)
                .map_err(|_| EIO)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn drain(
        &mut self,
        proof: &Quiesced,
        mut retire: impl FnMut(T) -> core::result::Result<(), T>,
    ) -> Result {
        if !proof.contains(self.boot()) {
            return Err(EINVAL);
        }
        for pool in &mut self.pools {
            pool.drain_all(proof, &mut retire)
                .map_err(|reason| match reason {
                    cookie_pool::Error::RetirementRejected => EIO,
                    _ => EINVAL,
                })?;
        }
        Ok(())
    }
}
