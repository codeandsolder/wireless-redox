// SPDX-License-Identifier: GPL-2.0-only
//! The wakeable physical producer for the original shared scan lane.
//! Native Port -> Core is the only lock ordering during hardware entry.
//! Notification and frame destruction are outside both owner locks.

use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    time::msecs_to_jiffies,
    workqueue::{DelayedWork, WorkItem},
};
use wireless_cfg80211::{
    dispatch::Error as DError,
    inventory::{ProfileSource, Registry, WiphyId},
    regulatory as rf,
    runtime::{
        production::{EventPhase, EventWork},
        work::{Gate, Schedule},
    },
    scan::Ticket,
};
use wireless_ieee80211::channel::Channel;
use wireless_mt7925::{offchannel, scan::retirement::Layout};

use super::{DResult, Device, Wake, scan::ScanState};
use crate::{
    genl::{Net, Publisher, RequestBuffer},
    irq_lock::{flush, reschedule},
    mt7925::monotonic_ms,
    mt7925_driver::{DeviceRetirement, Frontend, Live, Port},
    mt7925_netdev::scheduled::{Account, terminal},
    mt7925_scan::{self, Routes, Session},
    mt7925_scan_worker::{Batch, Pass},
    production_core::Core,
};

/// Board-qualified requests for every waveform the firmware can transmit
/// on this one channel. No power or 6 GHz power class is inferred here.
pub(crate) struct Requests {
    pub(crate) primary: rf::Request,
    pub(crate) secondary: Option<rf::Request>,
}

impl Requests {
    fn with<R>(&self, f: impl FnOnce(&[rf::Request]) -> R) -> R {
        let grants = [self.primary, self.secondary.unwrap_or(self.primary)];
        f(&grants[..if self.secondary.is_some() { 2 } else { 1 }])
    }
}

/// Physical scan qualification from the actual board/firmware owner.
///
/// # Safety
/// requests supplies real board power/antenna/class evidence and bounds
/// the complete firmware waveform set. The layout qualifies autonomous
/// cleanup and the ordered scan receive stream. transmit_fence is called
/// only for initiating scans and may return true only when all autonomous
/// probe TX has ceased and its original hardware ownership is retired.
/// Callbacks must not acquire the original Core or reenter the Port.
pub(crate) unsafe trait Qualification<P: Frontend>: Send + 'static {
    /// The actual original firmware images must qualify this layout.
    fn retirement_layout(&self) -> Layout;
    fn requests(&mut self, channel: Channel, passive: bool, now_ms: u64) -> DResult<Requests>;
    fn transmit_fence(
        &mut self,
        live: &mut Live<'_, P>,
        ticket: offchannel::Ticket,
    ) -> Result<bool>;
}

type Project<P, I, F, G, S> = fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>;

#[derive(Clone, Copy)]
pub(crate) struct Timing {
    pub(crate) drain_ms: NonZeroU64,
    pub(crate) poll_ms: NonZeroU32,
}

struct InFlight {
    work: Option<EventWork<(Ticket, bool)>>,
    delivered: DResult<()>,
}

struct Runner<P, I, F, G, S, Q>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
    Q: Qualification<P>,
{
    port: Arc<Port<P>>,
    core: Core<I, F, G>,
    id: WiphyId,
    project: Project<P, I, F, G, S>,
    routes: Arc<Routes>,
    net: Net,
    publisher: Publisher,
    qualified: Q,
    timing: Timing,
    antennas: u8,
    batch: Option<Batch>,
    pending: Option<InFlight>,
    faulted: bool,
    bound: bool,
    joined: bool,
}

fn errno(error: Error) -> DError {
    DError::platform(error.to_errno())
}

fn kernel_error(error: DError) -> Error {
    Error::from_errno(error.linux())
}

fn channel(frequency: u32) -> DResult<Channel> {
    wireless_mt7925::regulatory::primary_from_frequency_khz(frequency).ok_or(DError::INVALID)
}

impl<P, I, F, G, S, Q> Runner<P, I, F, G, S, Q>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
    Q: Qualification<P>,
{
    fn with_scan<T>(
        &self,
        operation: impl FnOnce(&mut Device<P, I, F, G, S>, &mut Registry<'_, I>) -> DResult<T>,
    ) -> DResult<T> {
        self.core.terminal(self.id, |frontend, registry| {
            operation((self.project)(frontend)?, registry)
        })?
    }

    fn finish_event(
        project: Project<P, I, F, G, S>,
        frontend: &mut F,
        registry: &mut Registry<'_, I>,
        receipt: (Ticket, bool),
        delivery: DResult<()>,
    ) -> DResult<Option<RequestBuffer>> {
        let device = project(frontend)?;
        let Some((buffer, id)) = device
            .scan
            .as_mut()
            .ok_or(DError::STALE)?
            .joined_event(receipt.0, receipt.1, delivery)?
        else {
            return Ok(None);
        };
        // Do not fabricate host drainage. This only retries a real
        // earlier ndo_stop/host-removal join now that scan is finished.
        if device
            .interfaces
            .finish_down(registry, &device.data, id, true)
            .is_err()
        {
            pr_err!("wireless-redox MT7925 scan activation join failed\n");
        }
        device.wake();
        Ok(Some(buffer))
    }

    /// The exact event receipt stays owned across a failed join. A new
    /// multicast is never sent just because the original join failed.
    #[inline(never)]
    fn event(&mut self, ticket: Ticket, terminal: bool) -> DResult<()> {
        if let Some(pending) = &mut self.pending {
            let buffer = self.core.finish_notification(
                &mut pending.work,
                pending.delivered,
                |frontend, registry, receipt, delivered| {
                    Self::finish_event(self.project, frontend, registry, receipt, delivered)
                },
            )?;
            self.pending = None;
            drop(buffer?);
            return Ok(());
        }
        // The fixed MT7925 channel set, ten SSIDs and 600 bytes of IEs
        // fit in this exact bounded netlink event allocation.
        let result = self.core.notify(
            self.id,
            EventPhase::Terminal,
            self.publisher,
            Some(&self.net),
            4096,
            |frontend, _, output| {
                let scan = (self.project)(frontend)?
                    .scan
                    .as_mut()
                    .ok_or(DError::STALE)?;
                Ok((scan.event(ticket, terminal, output)?, (ticket, terminal)))
            },
            |frontend, registry, receipt, delivered| {
                Self::finish_event(self.project, frontend, registry, receipt, delivered)
            },
        );
        match result {
            Ok(buffer) => {
                drop(buffer?);
                Ok(())
            }
            Err(error) => {
                if let Some(work) = error.retained {
                    self.pending = Some(InFlight {
                        work: Some(work),
                        delivered: error.delivery.ok_or(DError::PROTOCOL)?,
                    });
                }
                Err(error.error)
            }
        }
    }

    fn expire(&self, successful: bool) -> DResult<()> {
        while let Some(retired) = self.with_scan(|device, _| {
            Ok(device
                .scan
                .as_mut()
                .ok_or(DError::STALE)?
                .expire(monotonic_ms(), successful))
        })? {
            drop(retired);
        }
        Ok(())
    }

    fn cancel(&self, ticket: Ticket) -> DResult<()> {
        self.with_scan(|device, _| {
            let scan = device.scan.as_mut().ok_or(DError::STALE)?;
            scan.cancel_unpublished_or_fenced(&mut device.data.rf, ticket, monotonic_ms())?;
            scan.complete(ticket)
        })
    }

    // Separate input qualification from native session construction.
    // Neither phase publishes hardware work, and the large Session is
    // moved directly into its persistent owner, never through retry results.
    #[inline(never)]
    fn prepare_input(
        &mut self,
        ticket: Ticket,
        channel: Channel,
        passive: bool,
        revision: wireless_mt7925::regulatory_gate::Ticket,
    ) -> DResult<mt7925_scan::Input> {
        let requests = self.qualified.requests(channel, passive, monotonic_ms())?;
        if passive
            && requests.with(|rs| {
                rs.iter()
                    .any(|r| !matches!(r.operation, rf::Operation::Listen(_)))
            })
        {
            return Err(DError::INVALID);
        }
        self.core.live(self.id, |frontend, registry| {
            let device = (self.project)(frontend)?;
            requests.with(|requests| {
                device.scan.as_mut().ok_or(DError::STALE)?.prepare(
                    registry,
                    &mut device.data.rf,
                    ticket,
                    revision,
                    requests,
                    monotonic_ms(),
                )
            })
        })?
    }

    #[inline(never)]
    fn install_batch(
        &mut self,
        live: &Live<'_, P>,
        ticket: Ticket,
        input: mt7925_scan::Input,
        revision: wireless_mt7925::regulatory_gate::Ticket,
    ) -> DResult<()> {
        let session = Session::prepare::<P>(live, ticket, input, revision).map_err(errno)?;
        self.batch = Some(Batch::new(
            session,
            self.timing.drain_ms,
            self.qualified.retirement_layout(),
        ));
        Ok(())
    }

    fn prepare_attempt(
        &mut self,
        live: &Live<'_, P>,
        ticket: Ticket,
        channel: Channel,
        passive: bool,
    ) -> DResult<()> {
        let revision = live
            .context
            .host_gate()
            .admitted()
            .ok_or(DError::PERMISSION)?;
        let input = self.prepare_input(ticket, channel, passive, revision)?;
        self.install_batch(live, ticket, input, revision)
    }

    /// Acquire each batch under its original activation and the current
    /// native regulatory revision. An active request denied RF authority
    /// may still listen, but never silently omit an accepted channel.
    #[inline(never)]
    fn prepare(&mut self, ticket: Ticket, frequency: u32, passive: bool) -> DResult<()> {
        let channel = channel(frequency)?;
        let port = self.port.clone();
        let result = port
            .with_live(|live| {
                let attempt = self.prepare_attempt(&live, ticket, channel, passive);
                match attempt {
                    Err(error)
                        if !passive
                            && (error == DError::PERMISSION
                                || error.linux() == EACCES.to_errno()) =>
                    {
                        // Both shared admission and native permit preparation
                        // occur before any hardware publication. Join the
                        // exact original grant prefix even if closing raced.
                        self.with_scan(|device, _| {
                            device
                                .scan
                                .as_mut()
                                .ok_or(DError::STALE)?
                                .release_unpublished(&mut device.data.rf, ticket, monotonic_ms())
                        })?;
                        self.prepare_attempt(&live, ticket, channel, true)
                    }
                    result => result,
                }
            })
            .map_err(errno)
            .and_then(core::convert::identity);
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                // Session::prepare never submits a command. All retained
                // shared permits are definitely unpublished here.
                self.cancel(ticket)?;
                if error != DError::PERMISSION && error != DError::STALE {
                    pr_err!(
                        "wireless-redox MT7925 scan preparation rejected: {}\n",
                        error.linux()
                    );
                }
                Ok(())
            }
        }
    }

    fn observations(&self, batch: &Batch) -> DResult<()> {
        let mut lost = false;
        for observation in self.routes.take() {
            let result =
                self.core
                    .live_owned(
                        self.id,
                        observation,
                        |frontend, registry, observation| match (self.project)(frontend) {
                            Ok(device) => match device.scan.as_mut() {
                                Some(scan) => Ok(scan.observe(
                                    registry,
                                    &mut device.data.rf,
                                    monotonic_ms(),
                                    batch,
                                    observation,
                                )),
                                None => Err(observation),
                            },
                            Err(_) => Err(observation),
                        },
                    );
            match result {
                Ok(Ok(Ok(update))) => drop(update.retired),
                Ok(Ok(Err((error, frame)))) => {
                    drop(frame);
                    lost |= error == DError::NO_SPACE || error == DError::NO_MEMORY;
                }
                // Failed routing means this observation's original
                // activation or frontend is already unavailable.
                Ok(Err(observation)) | Err((_, observation)) => drop(observation),
            }
        }
        if lost {
            self.with_scan(|device, _| {
                device
                    .scan
                    .as_mut()
                    .ok_or(DError::STALE)?
                    .abort_ticket(batch.host())
            })?;
        }
        Ok(())
    }

    #[inline(never)]
    fn advance(&mut self) -> DResult<bool> {
        let batch = self.batch.as_mut().ok_or(DError::STALE)?;
        let result = self.port.with_live(|mut live| {
            // SAFETY: this is the original physical Port and shared
            // scan owner. Qualification supplies the actual firmware
            // publication fence, not a command-result approximation.
            unsafe {
                batch.advance::<P>(
                    &mut live,
                    &self.routes,
                    self.antennas,
                    |target, grants| {
                        self.core
                            .live(self.id, |frontend, registry| {
                                let device = (self.project)(frontend)?;
                                device.scan.as_ref().ok_or(DError::STALE)?.validate(
                                    registry,
                                    &mut device.data.rf,
                                    target,
                                    grants,
                                    monotonic_ms(),
                                )
                            })
                            .is_ok_and(|r| r.is_ok())
                    },
                    |target, grants, doorbell| {
                        self.core
                            .live(self.id, |frontend, registry| {
                                let device = (self.project)(frontend)?;
                                device.scan.as_mut().ok_or(DError::STALE)?.publish(
                                    registry,
                                    &mut device.data.rf,
                                    target,
                                    grants,
                                    monotonic_ms(),
                                    doorbell,
                                )
                            })
                            .and_then(core::convert::identity)
                            .map_err(kernel_error)
                    },
                    |live, ticket| self.qualified.transmit_fence(live, ticket),
                )
            }
        });
        let pass = match result {
            Ok(pass) => pass,
            // Physical close/recovery owns this original batch now.
            Err(_) => return Ok(false),
        };
        let batch = self.batch.as_ref().ok_or(DError::STALE)?;
        self.observations(batch)?;
        match pass {
            Pass::Pending => Ok(true),
            Pass::Faulted => {
                self.faulted = true;
                Ok(false)
            }
            Pass::Drained { aborted } => {
                self.with_scan(|device, _| {
                    device.scan.as_mut().ok_or(DError::STALE)?.release_batch(
                        &mut device.data.rf,
                        batch.host(),
                        aborted,
                        monotonic_ms(),
                    )
                })?;
                self.batch = None;
                Ok(true)
            }
        }
    }

    /// Bounded worker pass. Pending native firmware work is revisited
    /// on real event wakes or the qualified deadline polling interval.
    fn step(&mut self) -> DResult<bool> {
        if self.faulted {
            return Ok(false);
        }
        let (ticket, event, successful, next) = self.with_scan(|device, _| {
            let scan = device.scan.as_ref().ok_or(DError::STALE)?;
            Ok((
                scan.ticket(),
                scan.event_due(),
                scan.successful(),
                scan.next(),
            ))
        })?;
        if let Some((ticket, terminal)) = event {
            if terminal {
                self.expire(successful)?;
            }
            self.event(ticket, terminal)?;
            return Ok(true);
        }
        if self.batch.is_some() {
            return self.advance();
        }
        if let Some((ticket, frequency, passive)) = next {
            self.prepare(ticket, frequency, passive)?;
            return Ok(true);
        }
        if let Some(ticket) = ticket {
            self.with_scan(|device, _| {
                device.scan.as_mut().ok_or(DError::STALE)?.complete(ticket)
            })?;
            return Ok(true);
        }
        Ok(false)
    }

    /// The sole physical owner supplies the exact post-retirement proof.
    /// No Port access is attempted here; all original scan work is
    /// aborted and its terminal receipt joined before MLME retirement.
    /// Retain the BSS database until the original connection holds join.
    #[inline(never)]
    fn join_retired(&mut self, proof: &DeviceRetirement<'_, P>) -> DResult<()> {
        if !proof.matches(&self.port) {
            return Err(DError::STALE);
        }
        if !self.bound || self.joined {
            return Ok(());
        }
        drop(self.routes.take());
        let ticket = self.core.inspect_retained(self.id, |frontend, _| {
            Ok::<_, DError>(
                (self.project)(frontend)?
                    .scan
                    .as_deref()
                    .and_then(ScanState::ticket),
            )
        })??;
        if let Some(ticket) = ticket {
            let completed = self.with_scan(|device, _| {
                Ok(device.scan.as_ref().ok_or(DError::STALE)?.completed())
            })?;
            if !completed {
                self.cancel(ticket)?;
            }
            self.batch = None;
            while let Some((ticket, terminal)) = self
                .with_scan(|device, _| Ok(device.scan.as_ref().ok_or(DError::STALE)?.event_due()))?
            {
                self.event(ticket, terminal)?;
            }
        }
        self.batch = None;
        self.joined = true;
        Ok(())
    }

    /// The original management owner has now joined all BSS references.
    /// If one remains, retain the exact cache and retry after its release.
    fn retire_cache(&mut self, proof: &DeviceRetirement<'_, P>) -> DResult<()> {
        if !proof.matches(&self.port) {
            return Err(DError::STALE);
        }
        if !self.bound {
            return Ok(());
        }
        if !self.joined {
            return Err(DError::BUSY);
        }
        loop {
            let retired = self.core.inspect_retained(self.id, |frontend, _| {
                Ok::<_, DError>(
                    (self.project)(frontend)?
                        .scan
                        .as_mut()
                        .and_then(|scan| scan.drain_cache()),
                )
            })??;
            let Some(retired) = retired else { break };
            drop(retired);
        }
        let scan = self.core.inspect_retained(self.id, |frontend, _| {
            let device = (self.project)(frontend)?;
            if device.scan.as_ref().is_some_and(|scan| !scan.drained()) {
                return Err(DError::BUSY);
            }
            Ok(device.scan.take())
        })??;
        drop(scan);
        self.bound = false;
        Ok(())
    }
}

/// Original scan workqueue owner. The route and the shared scan state
/// reference this same wake gate; the physical Host retains it through
/// seal_join and retired, which break the original reference cycles.
#[pin_data]
pub(crate) struct ScanService<
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
    Q: Qualification<P>,
> {
    #[pin]
    runner: Mutex<Runner<P, I, F, G, S, Q>>,
    #[pin]
    gate: Mutex<Gate>,
    #[pin]
    work: DelayedWork<Self>,
    poll_ms: NonZeroU32,
}

kernel::impl_has_delayed_work! {
    impl{P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
         I: ProfileSource + Send + 'static, F: Send + 'static,
         G: Send + 'static, S: terminal::Sink, Q: Qualification<P>}
    HasDelayedWork<ScanService<P, I, F, G, S, Q>> for ScanService<P, I, F, G, S, Q> { self.work }
}

impl<P, I, F, G, S, Q> ScanService<P, I, F, G, S, Q>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
    Q: Qualification<P>,
{
    #[inline(never)]
    pub(crate) fn allocate(
        core: Core<I, F, G>,
        port: Arc<Port<P>>,
        id: WiphyId,
        project: Project<P, I, F, G, S>,
        net: Net,
        publisher: Publisher,
        qualified: Q,
        timing: Timing,
        antennas: u8,
    ) -> Result<Arc<Self>> {
        let routes = port.with_live(|live| live.context.scan_routes())?;
        Arc::pin_init(
            pin_init!(Self {
                runner <- kernel::new_mutex!(Runner {
                    port, core, id, project, routes, net, publisher, qualified,
                    timing, antennas, batch: None, pending: None, faulted: false, bound: false, joined: false,
                }, "mt7925-scan-runner"),
                gate <- kernel::new_mutex!(Gate::new(), "mt7925-scan-wake"),
                work <- DelayedWork::new(
                    kernel::c_str!("mt7925-scan-work"), kernel::static_lock_class!(),
                    kernel::c_str!("mt7925-scan-timer"), kernel::static_lock_class!(),
                ),
                poll_ms: timing.poll_ms,
            }),
            GFP_KERNEL,
        )
    }

    /// Bind the actual original worker before PHY publication. The Host
    /// retains self even if private attachment fails and closes it during
    /// the original probe unwind.
    pub(crate) fn bind(
        this: &Arc<Self>,
        channels: NonZeroUsize,
        records: NonZeroUsize,
    ) -> Result<()> {
        let mut runner = this.runner.lock();
        if runner.bound {
            return Err(EBUSY);
        }
        let wake: Arc<dyn Wake> = Arc::new(this.clone(), GFP_KERNEL)?;
        let route_wake: Arc<dyn mt7925_scan::Wake> = Arc::new(this.clone(), GFP_KERNEL)?;
        let mut state = Some(ScanState::allocate(runner.id, channels, records, wake)?);
        runner.routes.attach_wake(route_wake.clone())?;
        let result = runner
            .core
            .preparing(runner.id, |frontend| {
                let device = (runner.project)(frontend)?;
                match device.install_scan(state.take().ok_or(DError::STALE)?) {
                    Ok(()) => Ok(()),
                    Err((error, original)) => {
                        state = Some(original);
                        Err(error)
                    }
                }
            })
            .and_then(core::convert::identity);
        if result.is_err() {
            runner.routes.detach_private_wake(&route_wake);
        } else {
            runner.bound = true;
        }
        // No original allocation or callback Arc is destroyed under Core.
        drop(state);
        result.map_err(kernel_error)
    }

    /// Reversibly stop and join the original scheduled worker. The caller
    /// must not hold any lock acquired by its callback.
    pub(crate) fn pause_join(&self) -> DResult<()> {
        if !self.gate.lock().pause() {
            return Err(DError::BUSY);
        }
        flush(&self.work);
        if !self.gate.lock().joined() {
            return Err(DError::BUSY);
        }
        Ok(())
    }

    /// Reevaluate retained work immediately after a joined pause.
    pub(crate) fn resume(this: &Arc<Self>) -> DResult<()> {
        let mut gate = this.gate.lock();
        if gate.resume().map_err(|_| DError::BUSY)? == Schedule::Immediate {
            reschedule(this.clone(), 0);
        }
        Ok(())
    }

    /// Close all actual wake ingress, then synchronously join queued work
    /// outside Port, RTNL, Core and the worker itself.
    pub(crate) fn seal_join(&self) -> DResult<()> {
        self.gate.lock().seal();
        flush(&self.work);
        if !self.gate.lock().joined() {
            return Err(DError::BUSY);
        }
        Ok(())
    }

    pub(crate) fn join_retired(&self, proof: &DeviceRetirement<'_, P>) -> DResult<()> {
        {
            let gate = self.gate.lock();
            if !gate.sealed() || !gate.joined() {
                return Err(DError::BUSY);
            }
        }
        self.runner.lock().join_retired(proof)
    }

    pub(crate) fn retire_cache(&self, proof: &DeviceRetirement<'_, P>) -> DResult<()> {
        self.runner.lock().retire_cache(proof)
    }
}

impl<P, I, F, G, S, Q> Wake for Arc<ScanService<P, I, F, G, S, Q>>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
    Q: Qualification<P>,
{
    fn kick(&self) {
        let mut gate = self.gate.lock();
        if gate.request(false) == Schedule::Immediate {
            reschedule(self.clone(), 0);
        }
    }
}

impl<P, I, F, G, S, Q> mt7925_scan::Wake for Arc<ScanService<P, I, F, G, S, Q>>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
    Q: Qualification<P>,
{
    fn wake(&self) {
        self.kick();
    }
}

impl<P, I, F, G, S, Q> WorkItem for ScanService<P, I, F, G, S, Q>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
    Q: Qualification<P>,
{
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        {
            let mut gate = this.gate.lock();
            if !gate.begin() {
                return;
            }
        }
        let pending = match this.runner.lock().step() {
            Ok(pending) => pending,
            Err(error) => {
                pr_err!(
                    "wireless-redox MT7925 scan work retained: {}\n",
                    error.linux()
                );
                true
            }
        };
        let mut gate = this.gate.lock();
        match gate.finish(pending) {
            Schedule::None => {}
            Schedule::Immediate => reschedule(this.clone(), 0),
            Schedule::Delayed => reschedule(this.clone(), msecs_to_jiffies(this.poll_ms.get())),
        }
    }
}
