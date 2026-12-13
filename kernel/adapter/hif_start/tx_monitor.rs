// SPDX-License-Identifier: GPL-2.0-only
//! Explicit finite TX-monitor diagnostic on the original HIF process owner.
//! No default capture, background worker, alternate transport or DMA fence.

use super::{Datapath, Owner, Stage, State, ce, htc, platform_resources, service::Hif};
use kernel::{
    prelude::*,
    time::{ClockSource, Monotonic},
};
use wireless_ath12k::{
    dp_service::{self, Pending},
    platform_lifecycle::{GroupDrained, Quiesced},
    transport::{
        BootIdentity, ControlTicket, RetirementError, TxMonitorPublication, TxMonitorStep,
    },
    tx_monitor::{
        Filter,
        status::{Mode, capture},
    },
    tx_monitor_rings::{self, Notification},
};

#[cfg(CONFIG_DEBUG_FS)]
#[path = "tx_monitor/debugfs.rs"]
pub(crate) mod debugfs;

type DmaOwner = ce::tx_monitor::owner::Owner;
const PASS: u32 = 32;

/// Explicit finite capture configuration. The original source and destination
/// geometries are independent; the record limit also counts loss records.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Config {
    pub(crate) entries: [u32; 2],
    pub(crate) records: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Priming(Pending),
    Bound,
    Published(ControlTicket),
    RingBusy,
    Cancelled,
    Capture(dp_service::Progress),
    Stopped,
}

#[derive(Debug)]
pub(crate) enum Failure {
    Resource(Error),
    Dma(ce::tx_monitor::owner::Failure),
    Poll(dp_service::WorkError<ce::tx_monitor::owner::Failure>),
    Prepare(htc::PrepareError),
    Publish(htc::PublishError),
    Retirement(wireless_ath12k::transport::Error),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Resource(error)
    }
}

/// Readback of the finite capture, retained even after stop publication.
/// Stopped is a host intent, not firmware acknowledgement or DMA quiescence.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Snapshot {
    pub(crate) boot: BootIdentity,
    pub(crate) records: u32,
    pub(crate) bytes: usize,
    pub(crate) stop_requested: bool,
    pub(crate) stopped: bool,
    pub(crate) last: Option<Progress>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Goal {
    Setup,
    Enable,
    Disable,
}

/// Entire diagnostic capture lives in the original Datapath until group
/// release. The evidence allocation is CPU-only; the DMA inventory remains
/// independently owned by the native ring/page-pool node.
pub(super) struct Session {
    dma: KBox<DmaOwner>,
    evidence: KVVec<u8>,
    used: usize,
    records: u32,
    limit: u32,
    bound: bool,
    begun: bool,
    stop_requested: bool,
    stopped: bool,
    last: Option<Progress>,
    pending: Option<(Goal, htc::Pending)>,
    unmapped: Option<RetirementError>,
}

impl Session {
    #[inline(never)]
    fn prepare<P: htc::Protocol>(
        resources: &platform_resources::Owner,
        dp: &Datapath<P>,
        ce_regions: &[wireless_ath12k::srng_hw::DmaRegion],
        config: Config,
    ) -> Result<KBox<Self>> {
        // Validate both actual firmware ring geometries before allocating
        // the independently bounded CPU evidence storage. Loss records can
        // outnumber the initial source cohort, so use the caller's explicit
        // record budget rather than silently constraining it to ring size.
        tx_monitor_rings::geometry(config.entries[0]).map_err(|_| EINVAL)?;
        tx_monitor_rings::geometry(config.entries[1]).map_err(|_| EINVAL)?;
        if config.records == 0 {
            return Err(EINVAL);
        }
        let bytes = usize::try_from(config.records)
            .map_err(|_| EOVERFLOW)?
            .checked_mul(capture::RECORD_BYTES)
            .ok_or(EOVERFLOW)?;
        let mut evidence = KVVec::with_capacity(bytes, GFP_KERNEL)?;
        evidence.resize(bytes, 0, GFP_KERNEL)?;
        let output = KBox::new_uninit(GFP_KERNEL)?;
        let hardware = dp.umac.as_ref().ok_or(EINVAL)?.initialized();
        let lmac = dp.lmac.as_ref().ok_or(EINVAL)?.initialized();
        let dp_regions = dp.storage.as_ref().ok_or(EINVAL)?.allocation_regions();
        let mut regions = KVVec::new();
        regions.extend_from_slice(ce_regions, GFP_KERNEL)?;
        regions.extend_from_slice(dp_regions, GFP_KERNEL)?;
        regions.extend_from_slice(dp.cookie_regions.as_slice(), GFP_KERNEL)?;
        let dma = resources.with(|armed| {
            // SAFETY: this is the original live HIF resource lease. The
            // original Datapath retains the node until group release.
            unsafe {
                DmaOwner::prepare(
                    armed.bound(),
                    hardware,
                    lmac,
                    ce::tx_monitor::owner::Config {
                        entries: config.entries,
                        notification: Notification::Poll,
                        mode: Mode::Diagnostic,
                    },
                    regions.as_slice(),
                )
            }
        })?;
        // No fallible operation between arming and handing the owner to
        // the original serialized Datapath slot.
        Ok(output.write(Self {
            dma,
            evidence,
            used: 0,
            records: 0,
            limit: config.records,
            bound: false,
            begun: false,
            stop_requested: false,
            stopped: false,
            last: None,
            pending: None,
            unmapped: None,
        }))
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            boot: self.dma.boot(),
            records: self.records,
            bytes: self.used,
            stop_requested: self.stop_requested,
            stopped: self.stopped,
            last: self.last,
        }
    }

    fn request_stop(&mut self) {
        self.stop_requested = true;
    }

    fn cancel_unmapped<P: htc::Protocol>(
        &mut self,
        controller: &htc::Controller<P>,
    ) -> core::result::Result<bool, Failure> {
        let Some(retirement) = self.unmapped.take() else {
            return Ok(false);
        };
        match controller.cancel_unmapped(retirement.reservation) {
            Ok(_) => Ok(true),
            Err(retained) => {
                let reason = retained.reason;
                self.unmapped = Some(retained);
                Err(Failure::Retirement(reason))
            }
        }
    }

    fn stop(&mut self) -> Progress {
        self.stopped = true;
        Progress::Stopped
    }

    fn prepare_command<P: htc::Protocol>(
        &mut self,
        controller: &htc::Controller<P>,
        goal: Goal,
        initial_disable: bool,
    ) -> core::result::Result<(), Failure> {
        let result = match goal {
            Goal::Setup => controller.prepare_tx_monitor_setup(),
            Goal::Enable => controller.prepare_tx_monitor_filter(Filter::PowerEvidence),
            Goal::Disable if initial_disable => controller.prepare_tx_monitor_setup(),
            Goal::Disable => controller.prepare_tx_monitor_filter(Filter::Disabled),
        };
        match result {
            Ok(Some(pending)) => {
                self.pending = Some((goal, pending));
                Ok(())
            }
            Ok(None) => Err(EINVAL.into()),
            Err(htc::PrepareError::Mapping {
                reason, retirement, ..
            }) => {
                self.unmapped = retirement;
                Err(reason.into())
            }
            Err(error) => Err(Failure::Prepare(error)),
        }
    }

    fn publish<P: htc::Protocol>(
        &mut self,
        controller: &htc::Controller<P>,
        hif: &Hif<htc::Controller<P>>,
    ) -> core::result::Result<Progress, Failure> {
        let (goal, pending) = self.pending.as_mut().ok_or(EINVAL)?;
        if self.stop_requested && *goal != Goal::Disable {
            // A setup-disabled command can be prepared again if required.
            // Never enable capture after a stop request.
            controller.cancel(pending).map_err(Failure::Publish)?;
            self.pending = None;
            return Ok(Progress::Cancelled);
        }
        let Some(htc::Ticket::TxMonitor(ticket)) = pending.ticket() else {
            return Err(EINVAL.into());
        };
        if !controller.publish(hif, pending).map_err(Failure::Publish)? {
            return Ok(Progress::RingBusy);
        }
        self.pending = None;
        Ok(Progress::Published(ticket))
    }

    #[inline(never)]
    fn capture(
        &mut self,
        publication: TxMonitorPublication,
    ) -> core::result::Result<Progress, Failure> {
        let limit = PASS.min(self.limit - self.records);
        let evidence = &mut self.evidence;
        let used = &mut self.used;
        let records = &mut self.records;
        let progress = self.dma.poll(limit, |boot, observation| {
            let time = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
            let bytes = capture::write(
                evidence.as_mut_slice().get_mut(*used..).ok_or(EINVAL)?,
                boot,
                publication,
                time,
                *records,
                observation,
            )
            .map_err(|_| EINVAL)?;
            *used += bytes;
            *records += 1;
            Ok(())
        });
        if *records == self.limit || progress.is_err() {
            self.stop_requested = true;
        }
        progress.map(Progress::Capture).map_err(Failure::Poll)
    }

    /// One bounded process-context operation. Only the original transport
    /// advances HTT publication state. The local session tracks binding,
    /// priming, retained reservations and finite capture policy.
    #[inline(never)]
    fn advance<P: htc::Protocol>(
        &mut self,
        controller: &htc::Controller<P>,
        hif: &Hif<htc::Controller<P>>,
    ) -> core::result::Result<Progress, Failure> {
        if self.stopped {
            return Ok(Progress::Stopped);
        }
        if self.cancel_unmapped(controller)? {
            return Ok(Progress::Cancelled);
        }
        if self.pending.is_some() {
            return self.publish(controller, hif);
        }
        if !self.begun {
            if self.stop_requested {
                return Ok(self.stop());
            }
            if !self.bound {
                self.dma.bind()?;
                self.bound = true;
            }
            if !self.dma.primed() {
                return self
                    .dma
                    .refill(PASS)
                    .map(Progress::Priming)
                    .map_err(Failure::Dma);
            }
            controller
                .begin_tx_monitor(&self.dma.ready().ok_or(EINVAL)?)
                .map_err(Failure::Prepare)?;
            self.begun = true;
            return Ok(Progress::Bound);
        }
        let progress = controller
            .tx_monitor_progress()
            .map_err(Failure::Prepare)?
            .ok_or(ENODEV)?;
        let goal = match (progress.step, self.stop_requested, progress.publication) {
            (TxMonitorStep::Source | TxMonitorStep::Destination, true, _) => return Ok(self.stop()),
            // If destination setup was published, explicitly publish the
            // initial disabled filter even when a stop arrived before it.
            (TxMonitorStep::Disable, _, _) => Goal::Disable,
            (TxMonitorStep::Complete, true, Some(last)) if last.filter == Filter::Disabled => {
                return Ok(self.stop());
            }
            (TxMonitorStep::Complete, true, _) => Goal::Disable,
            (TxMonitorStep::Complete, false, Some(last))
                if last.filter == Filter::PowerEvidence =>
            {
                return self.capture(last);
            }
            (TxMonitorStep::Complete, false, _) => Goal::Enable,
            (_, false, _) => Goal::Setup,
        };
        self.prepare_command(controller, goal, progress.step == TxMonitorStep::Disable)?;
        self.publish(controller, hif)
    }

    /// Keep all mappings until the exact physical group fence. Abandon a
    /// failed cancellation only after that fence, just like startup HIF.
    pub(super) fn drain<P: htc::Protocol>(
        &mut self,
        controller: &htc::Controller<P>,
        proof: &Quiesced,
    ) -> Result {
        self.dma.drain(proof)?;
        if let Some((_, pending)) = &mut self.pending {
            let _ = controller.cancel(pending);
        }
        self.pending = None;
        let _ = self.cancel_unmapped(controller);
        self.unmapped = None;
        self.stopped = true;
        Ok(())
    }

    pub(super) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        self.dma.release(proof)
    }
}

impl<P: htc::Protocol> Owner<P> {
    /// Serialize diagnostic publication with the actual group recovery.
    /// Input/diagnostic failures remain local to the capture. In particular
    /// a paused group cannot start or advance a monitor even through debugfs.
    fn monitor_runtime<T, E: From<Error>>(
        &self,
        group: &crate::wlfw_group::Group,
        operation: impl FnOnce() -> core::result::Result<T, E>,
    ) -> core::result::Result<T, E> {
        if !self.uses_group(group) {
            return Err(EINVAL.into());
        }
        let result = group.runtime(self.boot(), || {
            Ok::<_, core::convert::Infallible>(operation())
        })?;
        match result {
            Ok(Some(result)) => result,
            Ok(None) => Err(EBUSY.into()),
            Err(never) => match never {},
        }
    }

    /// Explicitly retain one finite diagnostic capture on this boot. The
    /// ordinary startup path never allocates or enables a TX-monitor ring.
    #[inline(never)]
    pub(crate) fn begin_tx_monitor(
        &self,
        group: &crate::wlfw_group::Group,
        config: Config,
    ) -> Result {
        self.monitor_runtime(group, || self.begin_tx_monitor_inner(config))
    }

    #[inline(never)]
    fn begin_tx_monitor_inner(&self, config: Config) -> Result {
        let mut state = self.0.state.lock();
        if state.stage != Stage::Runtime || state.closed || !state.controller.group_open() {
            return Err(ENODEV);
        }
        if state.recovery.is_some() {
            return Err(EBUSY);
        }
        let State {
            storage, datapath, ..
        } = &mut **state;
        let dp = datapath.as_mut().ok_or(EINVAL)?;
        if dp.tx_monitor.is_some() {
            return Err(EBUSY);
        }
        dp.tx_monitor = Some(Session::prepare(
            &self.0.resources,
            dp,
            storage.regions.as_slice(),
            config,
        )?);
        Ok(())
    }

    /// Advance the finite capture (or request stop) under the original HIF
    /// process mutex. Caller supplies scheduling; there is no hidden polling
    /// loop or firmware acknowledgement inferred from a publication.
    #[inline(never)]
    pub(crate) fn advance_tx_monitor(
        &self,
        group: &crate::wlfw_group::Group,
        stop: bool,
    ) -> core::result::Result<Progress, Failure> {
        self.monitor_runtime(group, || self.advance_tx_monitor_inner(stop))
    }

    #[inline(never)]
    fn advance_tx_monitor_inner(&self, stop: bool) -> core::result::Result<Progress, Failure> {
        let mut state = self.0.state.lock();
        if state.stage != Stage::Runtime || state.closed || !state.controller.group_open() {
            return Err(ENODEV.into());
        }
        let State {
            controller,
            hif,
            datapath,
            ..
        } = &mut **state;
        let session = datapath
            .as_mut()
            .and_then(|dp| dp.tx_monitor.as_mut())
            .ok_or(EINVAL)?;
        if stop {
            session.request_stop();
        }
        let progress = session.advance(controller, hif.as_ref().ok_or(EINVAL)?)?;
        session.last = Some(progress);
        Ok(progress)
    }

    /// Copy the completed prefix, without exporting a borrow beyond the
    /// original HIF mutex. Available after stop/close until group release.
    pub(crate) fn tx_monitor_read(
        &self,
        offset: usize,
        output: &mut [u8],
    ) -> Result<(Snapshot, usize)> {
        let state = self.0.state.lock();
        let session = state
            .datapath
            .as_ref()
            .and_then(|dp| dp.tx_monitor.as_ref())
            .ok_or(ENODEV)?;
        let data = session
            .evidence
            .as_slice()
            .get(offset..session.used)
            .ok_or(EINVAL)?;
        let count = data.len().min(output.len());
        output[..count].copy_from_slice(&data[..count]);
        Ok((session.snapshot(), count))
    }
}
