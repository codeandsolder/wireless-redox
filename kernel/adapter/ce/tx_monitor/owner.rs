// SPDX-License-Identifier: GPL-2.0-only
//! Original TX-monitor DMA node: one coherent ring pair, one independent
//! page pool, and one full-cookie inventory. No raw send or synthetic ACK.
//! Retain every successful binding and every unresolved mapping until the
//! original physical group fence.

use super::super::super::{completions, page_pool, streaming};
use super::super::{DescriptorWords, LmacPointer};
use super::{Bindings, Destination, Source};
use kernel::{
    device::{Bound, Device},
    prelude::*,
};
use wireless_ath12k::{
    dp_hw, dp_lmac,
    dp_service::{Pending, Progress, WorkError},
    monitor::Buffer,
    platform_lifecycle::{GroupDrained, Quiesced},
    ring_io,
    srng_hw::DmaRegion,
    transport::BootIdentity,
    tx_monitor::{
        owner::{self, Event, PollError, RefillStop, Slot},
        status::{self, Mode, Observation, Raw},
    },
    tx_monitor_rings::{self, Notification, Ready},
};

const BATCH: usize = 32;

struct Slots(KVVec<Slot<page_pool::Page>>);

impl AsRef<[Slot<page_pool::Page>]> for Slots {
    fn as_ref(&self) -> &[Slot<page_pool::Page>] {
        self.0.as_slice()
    }
}

impl AsMut<[Slot<page_pool::Page>]> for Slots {
    fn as_mut(&mut self) -> &mut [Slot<page_pool::Page>] {
        self.0.as_mut_slice()
    }
}

type Pool =
    owner::Pool<page_pool::Page, Slots, ring_io::Source<DescriptorWords, LmacPointer<false>>>;

#[derive(Clone, Copy)]
pub(crate) struct Config {
    pub(crate) entries: [u32; 2],
    pub(crate) notification: Notification,
    pub(crate) mode: Mode,
}

#[derive(Debug)]
pub(crate) enum Failure {
    Resource(Error),
    Pool(owner::Error),
    Ring(ring_io::Error<Error>),
    Status(status::Error),
    Inspect(status::InspectError<Error>),
}

/// Retained by the original physical runtime before binding or priming.
pub(crate) struct Owner {
    bindings: KBox<Bindings>,
    pages: page_pool::Pool,
    slots: Option<Slots>,
    source: Option<Source>,
    pool: Option<Pool>,
    destination: Option<Destination>,
    scratch: KVVec<Option<Event<page_pool::Page>>>,
    mode: Mode,
    started: bool,
    drained: bool,
}

impl Owner {
    /// Allocate all host state before arming any original coherent or
    /// streaming resources. The original boot and all additional live
    /// allocation regions must come from the same physical device owner.
    ///
    /// # Safety
    /// Retain the bound device and its DMA configuration until the
    /// original group has drained all mappings.
    #[inline(never)]
    pub(crate) unsafe fn prepare(
        device: &Device<Bound>,
        hardware: &dp_hw::Initialized,
        lmac: &dp_lmac::Initialized,
        config: Config,
        additional_live: &[DmaRegion],
    ) -> Result<KBox<Self>> {
        let geometry = tx_monitor_rings::geometry(config.entries[0]).map_err(|_| EINVAL)?;
        let count = owner::slots(geometry).map_err(|_| EINVAL)?;
        let mut slots = KVVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            slots.push(Slot::vacant(), GFP_KERNEL)?;
        }
        let scratch = completions::vacant(BATCH)?;
        let output = KBox::new_uninit(GFP_KERNEL)?;
        // SAFETY: the retained platform binding satisfies the documented
        // device lifetime and DMA configuration contract.
        let reference = unsafe { streaming::DeviceRef::from_bound(device) };
        let pages = page_pool::Prepared::seeded(
            reference,
            hardware.init().boot(),
            geometry.entries(),
            status::DIAGNOSTIC_SEED,
        )?;
        let bindings = Bindings::allocate(
            device,
            hardware,
            lmac,
            config.entries,
            config.notification,
            additional_live,
        )?;
        Ok(output.write(Self {
            bindings,
            pages: pages.arm(),
            slots: Some(Slots(slots)),
            source: None,
            pool: None,
            destination: None,
            scratch,
            mode: config.mode,
            started: false,
            drained: false,
        }))
    }

    /// Keep a successful prefix installed even if binding its successor
    /// fails. Retry only the missing resource, never claim a second ring.
    #[inline(never)]
    pub(crate) fn bind(&mut self) -> Result {
        if self.drained || self.started {
            return Err(EINVAL);
        }
        if self.pool.is_none() {
            if self.source.is_none() {
                self.source = Some(self.bindings.source()?);
            }
            self.pool = Some(
                Pool::new(self.bindings.boot(), &mut self.source, &mut self.slots)
                    .map_err(|_| EINVAL)?,
            );
        }
        if self.destination.is_none() {
            self.destination = Some(self.bindings.destination()?);
        }
        Ok(())
    }

    pub(crate) fn boot(&self) -> BootIdentity {
        self.bindings.boot()
    }

    fn bound(&self) -> bool {
        !self.drained
            && self.pool.as_ref().is_some_and(|pool| !pool.inactive())
            && self.destination.is_some()
    }

    /// Startup may prepare HTT only for the complete original node.
    /// Runtime still needs actual CE publication and firmware qualification.
    pub(crate) fn ready(&self) -> Option<Ready<'_>> {
        if self.bound() {
            self.bindings.ready()
        } else {
            None
        }
    }

    pub(crate) fn primed(&self) -> bool {
        self.bound() && self.pool.as_ref().is_some_and(|pool| pool.debt() == 0)
    }

    /// Refill the original owner deficit, not source-tail consumption.
    /// Unqualified diagnostics use only the first posted cohort; no
    /// further publication after the first real poll, since embedded
    /// packet references cannot yet be reliably interpreted.
    #[inline(never)]
    pub(crate) fn refill(&mut self, limit: u32) -> core::result::Result<Pending, Failure> {
        if !self.bound() {
            return Err(Failure::Resource(EINVAL));
        }
        if self.started && self.mode == Mode::Diagnostic {
            return Ok(Pending::Idle);
        }
        let pool = self.pool.as_mut().ok_or(Failure::Resource(EINVAL))?;
        let report = pool.refill(
            limit,
            || {
                let owner = self.pages.allocate()?;
                Ok::<_, Error>(Buffer {
                    window: owner.window(),
                    owner,
                })
            },
            |io, slot, bytes| io.write(slot, 0, &bytes),
        );
        if let Some(stop) = report.stop {
            return match stop {
                RefillStop::Allocate(error) if error == ENOMEM || error == EAGAIN => {
                    Ok(Pending::Deferred)
                }
                RefillStop::Allocate(error) => Err(Failure::Resource(error)),
                RefillStop::Write(error) => Err(Failure::Ring(error)),
                RefillStop::State(error) => Err(Failure::Pool(error)),
            };
        }
        Ok(if pool.debt() == 0 {
            Pending::Idle
        } else if report.posted == 0 {
            Pending::Deferred
        } else {
            Pending::Immediate
        })
    }

    /// Account for an original terminal return before interpreting any
    /// bytes. Unqualified capture emits the entire initialized mapping
    /// with the raw descriptor; no interpretation or packet reference
    /// retirement is attempted.
    fn consume(
        boot: BootIdentity,
        mode: Mode,
        claims: &mut owner::Claims<'_, page_pool::Page>,
        event: Event<page_pool::Page>,
        deliver: &mut impl FnMut(BootIdentity, Observation<'_>) -> Result,
    ) -> core::result::Result<(), Failure> {
        let (descriptor, mut buffer) = match event {
            Event::Drop(descriptor) => {
                return deliver(boot, Observation::Loss(descriptor)).map_err(Failure::Resource);
            }
            Event::Buffer { descriptor, buffer } => (descriptor, buffer),
        };
        buffer
            .owner
            .sync(buffer.window)
            .map_err(Failure::Resource)?;
        let raw = Raw::new(descriptor, buffer.owner.bytes()).map_err(Failure::Status)?;
        let observation = match mode {
            Mode::Diagnostic => Observation::Raw(raw),
            Mode::Qualified(unit) => {
                let extent = status::inspect(raw, unit, claims, |mut packet| {
                    packet.owner.sync(packet.window)
                })
                .map_err(Failure::Inspect)?;
                Observation::Framed(extent)
            }
        };
        deliver(boot, observation).map_err(Failure::Resource)
    }

    /// One bounded destination descriptor pass. Callback borrows the
    /// synchronized original window; it cannot outlive this CPU owner.
    /// All copied events are delivered/retired even after a first error.
    /// A loss record counts against the actual descriptor budget.
    #[inline(never)]
    pub(crate) fn poll(
        &mut self,
        limit: u32,
        mut deliver: impl FnMut(BootIdentity, Observation<'_>) -> Result,
    ) -> core::result::Result<Progress, WorkError<Failure>> {
        let fail = |reason, packets| WorkError { reason, packets };
        if !self.bound() {
            return Err(fail(Failure::Resource(EINVAL), 0));
        }
        if limit == 0 {
            return Ok(Progress::default());
        }
        if !self.started && !self.primed() {
            return Err(fail(Failure::Resource(EBUSY), 0));
        }
        self.started = true;
        let boot = self.boot();
        let mode = self.mode;
        let report = self
            .pool
            .as_mut()
            .ok_or_else(|| fail(Failure::Resource(EINVAL), 0))?
            .poll(
                self.destination
                    .as_mut()
                    .ok_or_else(|| fail(Failure::Resource(EINVAL), 0))?,
                limit,
                self.scratch.as_mut_slice(),
                |io, slot| {
                    let mut bytes = [0; owner::ENTRY_BYTES];
                    io.read(slot, 0, &mut bytes).map_err(Failure::Ring)?;
                    Ok(bytes)
                },
                |claims, event| Self::consume(boot, mode, claims, event, &mut deliver),
            );
        if let Some(error) = report.fault {
            let reason = match error {
                PollError::Read(reason) | PollError::Consume(reason) => reason,
                PollError::State(reason) => Failure::Pool(reason),
            };
            return Err(fail(reason, report.descriptors));
        }
        let pending = self
            .refill(limit.min(256))
            .map_err(|reason| fail(reason, report.descriptors))?;
        Ok(Progress {
            packets: report.descriptors,
            pending: if report.more {
                Pending::Immediate
            } else {
                pending
            },
        })
    }

    /// Physical group fence, not a filter disable or CE completion.
    /// Return all original mappings and both cursor allocations to the
    /// retained binding before the separate resource-release phase.
    #[inline(never)]
    pub(crate) fn drain(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.boot()) {
            return Err(EINVAL);
        }
        if self.drained {
            return Ok(());
        }
        if let Some(pool) = self.pool.take() {
            if self.source.is_some() {
                self.pool = Some(pool);
                return Err(EINVAL);
            }
            match pool.drain(proof, drop) {
                Ok(source) => self.source = Some(source),
                Err(error) => {
                    self.pool = Some(error.pool);
                    return Err(EINVAL);
                }
            }
        }
        // Verify both return slots before consuming either cursor.
        if (self.source.is_some() && self.bindings.rings[0].is_some())
            || (self.destination.is_some() && self.bindings.rings[1].is_some())
        {
            return Err(EINVAL);
        }
        if let Some(source) = self.source.take() {
            let (words, _) = source.into_io().into_parts();
            self.bindings.rings[0] = Some(words.into_storage());
        }
        if let Some(destination) = self.destination.take() {
            let (words, _) = destination.into_io().into_parts();
            self.bindings.rings[1] = Some(words.into_storage());
        }
        self.drained = true;
        Ok(())
    }

    /// Release after every original device and shared owner has drained.
    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !self.drained || !proof.quiesced().contains(self.boot()) {
            return Err(EINVAL);
        }
        self.pages.release(proof)?;
        self.bindings.release(proof)
    }
}
