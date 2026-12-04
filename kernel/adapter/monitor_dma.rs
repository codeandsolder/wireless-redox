// SPDX-License-Identifier: GPL-2.0-only
//! Native RX monitor DMA owner. The status payload is exposed only for the
//! lifetime of the synchronized original page; capture interpretation is
//! separate from descriptor and buffer ownership.

use super::{ce, completions, page_pool, streaming};
use kernel::{
    device::{Bound, Device},
    prelude::*,
};
use wireless_ath12k::{
    dp_lmac::Kind,
    dp_service::{Pending, Progress, WorkError},
    monitor::{self, Buffer, Event, Record, RefillStop},
    platform_lifecycle::{GroupDrained, Quiesced},
    srng::{self, Geometry},
    transport::BootIdentity,
};

const BATCH: usize = 32;

struct Slots(KVVec<monitor::Slot<page_pool::Page>>);

impl AsRef<[monitor::Slot<page_pool::Page>]> for Slots {
    fn as_ref(&self) -> &[monitor::Slot<page_pool::Page>] {
        self.0.as_slice()
    }
}

impl AsMut<[monitor::Slot<page_pool::Page>]> for Slots {
    fn as_mut(&mut self) -> &mut [monitor::Slot<page_pool::Page>] {
        self.0.as_mut_slice()
    }
}

pub(crate) struct Owner {
    boot: BootIdentity,
    geometry: [Geometry; 2],
    ids: monitor::Pool<page_pool::Page, Slots>,
    pages: page_pool::Pool,
    source: Option<srng::Source<ce::LmacSource>>,
    destination: Option<srng::Destination<ce::LmacDestination>>,
    scratch: KVVec<Option<Event<page_pool::Page>>>,
    drained: bool,
}

impl Owner {
    /// Allocate all host storage before claiming any coherent ring.
    /// # Safety
    /// Device is the original bound DMA producer, retained until retirement.
    pub(crate) unsafe fn prepare(
        device: &Device<Bound>,
        bindings: &ce::LmacBindings,
    ) -> Result<Self> {
        let plan = bindings.initialized().init();
        let geometry = |kind: Kind| {
            Geometry::new(kind.entries(plan.profile()), kind.entry_bytes()).map_err(|_| EINVAL)
        };
        let source = geometry(Kind::MonitorBuffer)?;
        let destination = geometry(Kind::MonitorDestination)?;
        let count = monitor::slots(source).map_err(|_| EINVAL)?;
        let mut slots = KVVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            slots.push(monitor::Slot::vacant(), GFP_KERNEL)?;
        }
        let ids = monitor::Pool::new(plan.boot(), source, Slots(slots)).map_err(|_| EINVAL)?;
        let scratch = completions::vacant(BATCH)?;
        // SAFETY: the retained original platform binding outlives the pool.
        let device = unsafe { streaming::DeviceRef::from_bound(device) };
        let pages = page_pool::Prepared::new(device, plan.boot(), source.entries())?;
        Ok(Self {
            boot: plan.boot(),
            geometry: [source, destination],
            ids,
            pages: pages.arm(),
            source: None,
            destination: None,
            scratch,
            drained: false,
        })
    }

    /// Retain the successful prefix in this owner even if the second
    /// coherent ring claim fails. The caller has installed this owner
    /// in recovery-visible storage before invoking it.
    pub(crate) fn bind(
        &mut self,
        bindings: &mut ce::LmacBindings,
        storage: &mut ce::DatapathStorage,
    ) -> Result {
        if self.boot != bindings.initialized().init().boot()
            || self.drained
            || self.source.is_some()
            || self.destination.is_some()
        {
            return Err(EINVAL);
        }
        let source =
            bindings.source(Kind::MonitorBuffer, storage.lmac_slot(Kind::MonitorBuffer)?)?;
        self.source = Some(srng::Source::new(self.geometry[0], source));
        let destination = bindings.destination(storage.lmac_slot(Kind::MonitorDestination)?)?;
        self.destination = Some(srng::Destination::new(self.geometry[1], destination));
        Ok(())
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(crate) fn bound(&self) -> bool {
        !self.drained && self.source.is_some() && self.destination.is_some()
    }

    pub(crate) fn primed(&self) -> bool {
        self.bound() && self.ids.debt() == 0
    }

    /// Shared startup/runtime refill path. The source cursor and IDs
    /// never diverge when allocation or descriptor writing fails.
    pub(crate) fn refill(&mut self, limit: u32) -> Result<Pending> {
        if !self.bound() {
            return Err(EINVAL);
        }
        let report = self.ids.refill(
            self.source.as_mut().ok_or(EINVAL)?,
            limit,
            || {
                let page = self.pages.allocate()?;
                Ok::<_, Error>(Buffer {
                    window: page.window(),
                    owner: page,
                })
            },
            |io, slot, bytes| io.write(slot, 0, &bytes),
        );
        if let Some(stop) = report.stop {
            return match stop {
                RefillStop::Allocate(error) if error == ENOMEM || error == EAGAIN => {
                    Ok(Pending::Deferred)
                }
                RefillStop::Allocate(error) => Err(error),
                RefillStop::Write(_) | RefillStop::State(_) => Err(EIO),
            };
        }
        Ok(if self.ids.debt() == 0 {
            Pending::Idle
        } else if report.posted == 0 {
            Pending::Deferred
        } else {
            Pending::Immediate
        })
    }

    /// Service the one original monitor destination with separate bounded
    /// descriptor and PPDU budgets. Flush/truncation notifications contain
    /// no payload but let the upper layer discard incomplete PPDU state.
    pub(crate) fn poll(
        &mut self,
        limit: u32,
        mut status: impl FnMut(Record, &[u8]),
    ) -> core::result::Result<Progress, WorkError<Error>> {
        let fail = |reason, packets| WorkError { reason, packets };
        if !self.bound() {
            return Err(fail(EINVAL, 0));
        }
        if limit == 0 {
            return Ok(Progress::default());
        }
        let mut sync_error = None;
        let report = self.ids.poll(
            self.destination.as_mut().ok_or_else(|| fail(EINVAL, 0))?,
            limit,
            limit.saturating_mul(8).min(256),
            self.scratch.as_mut_slice(),
            |io, slot| {
                let mut bytes = [0; monitor::BYTES];
                io.read(slot, 0, &mut bytes)?;
                Ok::<_, wireless_ath12k::ring_io::Error<Error>>(bytes)
            },
            |event| {
                if let Event::Buffer { record, mut buffer } = event {
                    if !record.end.has_data() {
                        status(record, &[]);
                    } else if let Err(error) = buffer.owner.sync(buffer.window) {
                        sync_error = Some(error);
                    } else if let Some(bytes) =
                        buffer.owner.bytes().get(..usize::from(record.bytes))
                    {
                        status(record, bytes);
                    } else {
                        sync_error = Some(EIO);
                    }
                }
            },
        );
        if let Some(error) = sync_error {
            return Err(fail(error, report.ppdus));
        }
        if report.fault.is_some() {
            return Err(fail(EIO, report.ppdus));
        }
        // Replenishment uses actual transferred owners, not empty records.
        let pending = self
            .refill(limit.saturating_mul(8).min(256))
            .map_err(|error| fail(error, report.ppdus))?;
        Ok(Progress {
            packets: report.ppdus,
            pending: if report.more {
                Pending::Immediate
            } else {
                pending
            },
        })
    }

    pub(crate) fn drain(&mut self, proof: &Quiesced) -> Result {
        self.ids.drain(proof, drop).map_err(|_| EINVAL)?;
        self.drained = true;
        Ok(())
    }

    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !self.drained || !proof.quiesced().contains(self.boot) {
            return Err(EINVAL);
        }
        self.pages.release(proof)?;
        if let Some(ring) = self.source.take() {
            let (words, _) = ring.into_io().into_parts();
            words.into_storage().release(proof).map_err(|_| EINVAL)?;
        }
        if let Some(ring) = self.destination.take() {
            let (words, _) = ring.into_io().into_parts();
            words.into_storage().release(proof).map_err(|_| EINVAL)?;
        }
        Ok(())
    }
}
