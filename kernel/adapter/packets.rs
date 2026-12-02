// SPDX-License-Identifier: GPL-2.0-only
//! Runtime-owned RX/TX cookie inventories and concrete RXDMA page owners.

use super::{ce, page_pool, spt, streaming};
use core::num::NonZeroU16;
use kernel::{
    device::{Bound, Device},
    prelude::*,
};
use wireless_ath12k::{
    cookie_hw::DeviceLayout,
    cookie_pool::{self, Slot},
    dp_lmac,
    platform_lifecycle::Quiesced,
    release_layout::WAVE7,
    rx_fragment, rx_owner, rx_reinject, rx_route, srng,
    transport::BootIdentity,
};

pub struct Slots<T>(KVVec<Slot<T>>);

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

pub enum RxPacket {
    Page(page_pool::Page),
    Reassembled(KBox<streaming::Reassembled>),
}

impl RxPacket {
    pub fn reassembly(bytes: NonZeroU16) -> Result<Self> {
        Ok(Self::Reassembled(KBox::new(
            streaming::Reassembled::new(bytes)?,
            GFP_ATOMIC,
        )?))
    }

    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Page(page) => page.bytes(),
            Self::Reassembled(packet) => packet.bytes(),
        }
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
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

type RxSlots = rx_owner::Pool<RxPacket, Slots<rx_owner::Buffer<RxPacket>>>;
type RefillRing = srng::Source<ce::LmacSource>;
const BATCH: usize = 32;

pub struct RefillProgress {
    pub posted: u32,
    pub blocked: Option<Error>,
}

pub struct Rx {
    boot: BootIdentity,
    device: streaming::DeviceRef,
    slots: RxSlots,
    pages: page_pool::Pool,
    refill: Option<RefillRing>,
    retired: bool,
}

impl Rx {
    /// Bind the actual original RXDMA ring, programmed SPT inventory and
    /// originating device. All fallible allocation precedes the ring claim.
    ///
    /// # Safety
    /// The caller must pass the original bound DMA device of this boot and
    /// retain its DMA configuration until group retirement.
    pub unsafe fn new(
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
        // SAFETY: caller provides original device and lifetime contract.
        let device = unsafe { streaming::DeviceRef::from_bound(device) };
        let pool = page_pool::Prepared::new(device.clone(), boot, entries)?;
        let io = bindings.source(dp_lmac::Kind::Refill, allocation)?;
        Ok(Self {
            boot,
            device,
            slots,
            pages: pool.arm(),
            refill: Some(srng::Source::new(geometry, io)),
            retired: false,
        })
    }

    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub fn capacity(&self) -> Result<u32> {
        Ok(self.refill.as_ref().ok_or(EINVAL)?.geometry().capacity())
    }

    /// Report every successful publication even when a later allocation,
    /// pointer refresh or descriptor write fails in the same service pass.
    pub fn refill(&mut self, limit: u32) -> Result<RefillProgress> {
        if self.retired {
            return Err(EINVAL);
        }
        let ring = self.refill.as_mut().ok_or(EINVAL)?;
        ring.refresh().map_err(|_| EIO)?;
        ring.reclaim_consumed();
        let limit = limit
            .min(ring.free())
            .min(u32::try_from(self.slots.free()).map_err(|_| EOVERFLOW)?);
        let mut progress = RefillProgress {
            posted: 0,
            blocked: None,
        };
        while progress.posted < limit {
            let count = usize::try_from(limit - progress.posted)
                .map_err(|_| EOVERFLOW)?
                .min(BATCH);
            let mut batch = [const { None }; BATCH];
            let mut filled = 0;
            for entry in &mut batch[..count] {
                match self.pages.allocate() {
                    Ok(page) => {
                        *entry = Some(rx_owner::Buffer::new(page.window(), RxPacket::Page(page)));
                        filled += 1;
                    }
                    Err(error) => {
                        progress.blocked = Some(error);
                        break;
                    }
                }
            }
            if filled == 0 {
                break;
            }
            let report = match self
                .slots
                .refill(ring, &mut batch[..filled], |io, slot, bytes| {
                    io.write(slot, 0, bytes)
                }) {
                Ok(report) => report,
                Err(_) => {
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

    pub fn claim(
        &mut self,
        completion: rx_route::Resolved,
    ) -> core::result::Result<rx_owner::Reaped<RxPacket>, rx_owner::ClaimError> {
        self.slots.claim(completion)
    }

    pub fn sync(
        reaped: rx_owner::Reaped<RxPacket>,
    ) -> core::result::Result<rx_owner::CpuBuffer<RxPacket>, rx_owner::SyncError<RxPacket, Error>>
    {
        reaped.sync(RxPacket::synchronize)
    }

    pub fn map_reassembly(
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

    pub fn slots(&mut self) -> &mut RxSlots {
        &mut self.slots
    }

    /// Retire in process context after all group DMA producers are fenced.
    /// A busy pool remains intact until every completed page is returned.
    pub fn release(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.boot) {
            return Err(EINVAL);
        }
        self.retired = true;
        self.slots.drain_all(proof, drop).map_err(|_| EINVAL)?;
        self.pages.release(proof)?;
        if let Some(ring) = self.refill.take() {
            let (words, _) = ring.into_io().into_parts();
            words.into_storage().release(proof).map_err(|_| EINVAL)?;
        }
        Ok(())
    }
}

pub type TxPool<T> = cookie_pool::Pool<T, Slots<T>>;

/// Four native TCL pools from the exact per-radio SPT allocation.
/// The worker supplies its concrete TX packet/mapping type.
pub struct Tx<T> {
    boot: BootIdentity,
    layout: cookie_pool::Layout,
    pools: [TxPool<T>; 4],
}

impl<T> Tx<T> {
    pub fn new(layout: DeviceLayout) -> Result<Self> {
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
            boot: layout.boot,
            layout: layout.tx,
            pools: [allocate(0)?, allocate(1)?, allocate(2)?, allocate(3)?],
        })
    }

    pub fn pool(&mut self, index: u16) -> Result<&mut TxPool<T>> {
        self.pools.get_mut(usize::from(index)).ok_or(EINVAL)
    }

    pub fn claim(
        &mut self,
        terminal: wireless_ath12k::wbm::Terminal,
        eligible: impl FnOnce(&T) -> bool,
    ) -> core::result::Result<wireless_ath12k::tx_owner::Retirement<T>, cookie_pool::Error> {
        let pool = self.layout.pool(terminal.cookie())?;
        self.pools[usize::from(pool)].claim(terminal, eligible)
    }

    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Resolve consecutive runs before taking any packet owner. The
    /// caller retires the resulting owners outside pool access.
    pub fn claim_batch(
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
            if terminal.boot() != self.boot {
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

    pub fn release(&mut self, proof: &Quiesced, mut retire: impl FnMut(T)) -> Result {
        if !proof.contains(self.boot) {
            return Err(EINVAL);
        }
        for pool in &mut self.pools {
            pool.drain_all(proof, &mut retire).map_err(|_| EINVAL)?;
        }
        Ok(())
    }
}
