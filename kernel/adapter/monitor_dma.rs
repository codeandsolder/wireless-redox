// SPDX-License-Identifier: GPL-2.0-only
//! Native RX monitor DMA owner. The status payload is exposed only for the
//! lifetime of the synchronized original page; capture interpretation is
//! separate from descriptor and buffer ownership.

use super::{ce, completions, monitor_skb, page_pool, streaming, tx_skb::Skb};
use kernel::{
    device::{Bound, Device},
    prelude::*,
};
use wireless_ath12k::{
    dp_lmac::Kind,
    dp_service::{Pending, Progress, WorkError},
    monitor::{self, Buffer, Event, RefillStop},
    monitor_mpdu::{self, Frame, MsduRecord, Segment},
    monitor_output::{self, Policy},
    monitor_status::{self, Cursor, Delivery},
    monitor_telemetry::{self, User},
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
    cursor: Cursor,
    assembly: monitor_mpdu::Assembly<
        page_pool::Page,
        completions::Slots<Segment<page_pool::Page>>,
        completions::Slots<Frame>,
        completions::Slots<MsduRecord>,
    >,
    telemetry: monitor_telemetry::State,
    users: KVVec<User>,
    target: Option<monitor_skb::Binding>,
    staged: KVVec<Skb>,
    drained: bool,
}

impl Owner {
    /// Allocate all host storage before claiming any coherent ring.
    /// # Safety
    /// Device is the original bound DMA producer, retained until retirement.
    #[inline(never)]
    pub(crate) unsafe fn prepare(
        device: &Device<Bound>,
        bindings: &ce::LmacBindings,
    ) -> Result<KBox<Self>> {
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
        let capture_slots = usize::try_from(source.entries()).map_err(|_| EOVERFLOW)?;
        let assembly = monitor_mpdu::Assembly::new(
            completions::Slots(completions::vacant(capture_slots)?),
            completions::Slots(completions::vacant(capture_slots)?),
            completions::Slots(completions::vacant(capture_slots)?),
            page_pool::Page::bytes,
        );
        let mut users = KVVec::with_capacity(monitor_telemetry::USERS, GFP_KERNEL)?;
        for _ in 0..monitor_telemetry::USERS {
            users.push(User::default(), GFP_KERNEL)?;
        }
        // SAFETY: the retained original platform binding outlives the pool.
        let device = unsafe { streaming::DeviceRef::from_bound(device) };
        let pages = page_pool::Prepared::new(device, plan.boot(), source.entries())?;
        let staged = KVVec::with_capacity(capture_slots, GFP_KERNEL)?;
        let output = KBox::new_uninit(GFP_KERNEL)?;
        // Every fallible allocation is complete before arming the pool.
        Ok(output.write(Self {
            boot: plan.boot(),
            geometry: [source, destination],
            ids,
            pages: pages.arm(),
            source: None,
            destination: None,
            scratch,
            cursor: Cursor::default(),
            assembly,
            telemetry: monitor_telemetry::State::default(),
            users,
            target: None,
            staged,
            drained: false,
        }))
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
            if !matches!(
                &stop,
                RefillStop::Allocate(error) if *error == ENOMEM || *error == EAGAIN
            ) {
                pr_err!(
                    "Wave7 monitor refill fault: boot={:?} geometry={:?} live={} posted={} reason={:?}\n",
                    self.boot, self.geometry[0], self.ids.live(), report.posted, stop
                );
            }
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
        policy: Policy,
        router: &monitor_skb::Router,
        mut deliver: impl FnMut(Delivery<'_>),
    ) -> core::result::Result<Progress, WorkError<Error>> {
        let fail = |reason, packets| WorkError { reason, packets };
        if !self.bound() {
            return Err(fail(EINVAL, 0));
        }
        if limit == 0 {
            return Ok(Progress::default());
        }
        let cursor = &mut self.cursor;
        let assembly = &mut self.assembly;
        let telemetry = &mut self.telemetry;
        let target = &mut self.target;
        let staged = &mut self.staged;
        let users = <&mut [User; monitor_telemetry::USERS]>::try_from(self.users.as_mut_slice())
            .map_err(|_| fail(EIO, 0))?;
        let report = self.ids.poll(
            self.destination.as_mut().ok_or_else(|| fail(EINVAL, 0))?,
            limit,
            limit.saturating_mul(8).min(256),
            self.scratch.as_mut_slice(),
            |io, slot| {
                let mut bytes = [0; monitor::BYTES];
                io.read(slot, 0, &mut bytes).map_err(|reason| {
                    pr_err!("Wave7 monitor descriptor read: slot={} reason={:?}\n", slot.index(), reason);
                    EIO
                })?;
                Ok(bytes)
            },
            |claims, event| {
                let Event::Buffer { record, mut buffer } = event else {
                    return Ok(());
                };
                #[cfg(wireless_redox_live_umac_test)]
                let record = record.with_inclusive_rx_end().map_err(|error| {
                    pr_err!("Wave7 RX monitor inclusive end: {:?} {:?}\n", record, error);
                    EIO
                })?;
                let bytes = if record.end.has_data() {
                    buffer.owner.sync(buffer.window).map_err(|reason| {
                        pr_err!("Wave7 monitor status DMA sync: record={:?} reason={:?}\n", record, reason);
                        reason
                    })?;
                    buffer
                        .owner
                        .bytes()
                        .get(..usize::from(record.bytes))
                        .ok_or_else(|| {
                            pr_err!("Wave7 monitor status extent: record={:?} available={}\n", record, buffer.owner.bytes().len());
                            EIO
                        })?
                } else {
                    &[]
                };
                cursor
                    .visit(record, bytes, |event| {
                        // Retain the exact endpoint seen at PPDU begin.
                        // A new activation must not receive a partly collected
                        // PPDU from the previous host binding.
                        match event {
                            monitor_status::Event::Begin(_) => *target = router.snapshot(),
                            monitor_status::Event::Discard { .. } => *target = None,
                            _ => {}
                        }
                        let endpoint = if matches!(event, monitor_status::Event::Complete(_)) {
                            target.take().and_then(|binding| router.resolve(binding))
                        } else {
                            None
                        };
                        let activity = endpoint.as_ref().and_then(|target| target.enter().ok());
                        let completed = telemetry.observe(users, event);
                        if let Some(report) = completed {
                            deliver(Delivery::Telemetry(report));
                        }
                        let phy = match completed {
                            Some(monitor_telemetry::Completed::Report(report)) => Some(report),
                            _ => None,
                        };
                        let mut network = None;
                        assembly.observe(event, |report| {
                            let mut result = monitor_status::NetworkSummary {
                                ppdu: report.summary.ppdu,
                                ..Default::default()
                            };
                            let mut header = [0; monitor_output::HEADER_BYTES];
                            for (frame, parts) in report.frames() {
                                let capture = monitor_output::prepare(
                                    frame,
                                    &parts,
                                    phy,
                                    policy,
                                    &mut header,
                                );
                                match (activity.is_some(), capture) {
                                    (false, _) => result.no_route += 1,
                                    (true, Err(_)) => result.unqualified += 1,
                                    (true, Ok(capture)) => {
                                        let staged_frame = monitor_skb::stage(capture, &parts)
                                            .and_then(|skb| {
                                                staged.push(skb, GFP_ATOMIC).map_err(Into::into)
                                            });
                                        if staged_frame.is_err() {
                                            result.stage_failed += 1;
                                        }
                                    }
                                }
                                deliver(Delivery::Mpdu {
                                    frame: &frame,
                                    parts: &parts,
                                    capture,
                                });
                            }
                            deliver(Delivery::Assembly(report.summary));
                            network = Some(result);
                        });
                        // Assembly.observe has released every original page
                        // borrow before the staged skbs can enter Linux.
                        if let Some(mut result) = network {
                            for skb in staged.drain_all() {
                                match (&endpoint, &activity) {
                                    (Some(endpoint), Some(activity))
                                        if router.current_is(endpoint) =>
                                    {
                                        if activity.deliver(skb) == 0 {
                                            result.delivered += 1;
                                        } else {
                                            result.stack_rejected += 1;
                                        }
                                    }
                                    _ => result.route_lost += 1,
                                }
                            }
                            deliver(Delivery::Network(result));
                        }
                        if let monitor_status::Event::Tlv { ppdu, tlv } = event
                            && let Some(address) = tlv.packet().map_err(|_| EIO)?
                        {
                            let mut packet = claims.capture(address).map_err(|reason| {
                                pr_err!("Wave7 monitor capture owner: record={:?} capture_id={} reason={:?}\n", record, address.id(), reason);
                                EIO
                            })?;
                            packet.owner.sync(packet.window).map_err(|reason| {
                                pr_err!("Wave7 monitor capture DMA sync: record={:?} capture_id={} reason={:?}\n", record, address.id(), reason);
                                reason
                            })?;
                            assembly.capture(ppdu, Segment::new(address, packet.owner));
                        } else {
                            deliver(Delivery::Status(event));
                        }
                        Ok(())
                    })
                    .map_err(|error| {
                        pr_err!("Wave7 monitor status fault: record={:?} reason={:?}\n", record, error);
                        match error {
                            monitor_status::VisitError::Wire(_) => EIO,
                            monitor_status::VisitError::Consume(error) => error,
                        }
                    })
            },
        );
        if let Some(error) = report.fault {
            pr_err!(
                "Wave7 monitor poll fault: boot={:?} geometry={:?} live={} descriptors={} ppdus={} reason={:?}\n",
                self.boot, self.geometry[1], self.ids.live(), report.descriptors, report.ppdus, error
            );
            let reason = match error {
                monitor::PollError::Consume(error) | monitor::PollError::Read { reason: error, .. } => error,
                monitor::PollError::State(_) | monitor::PollError::Descriptor { .. } => EIO,
            };
            return Err(fail(reason, report.ppdus));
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
        self.cursor = Cursor::default();
        self.assembly.reset();
        self.target = None;
        self.staged.clear();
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
