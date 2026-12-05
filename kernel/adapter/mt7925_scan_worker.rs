// SPDX-License-Identifier: GPL-2.0-only
//! Deferred immediate-scan ownership. The Linux callback queue is never
//! held during Port/MCU work. BSS publication and completion happen only
//! after releasing the native Port and RX locks.

use core::num::NonZeroU64;
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_cfg80211::scan::{Producer, Ticket};
use wireless_ieee80211::channel::Channel;
use wireless_mt7925::{
    interface::{Route, ScanBinding},
    offchannel::Ticket as NativeTicket,
    regulatory_gate::{Gate, Ticket as Revision},
};

use super::{
    mt7925::monotonic_ms,
    mt7925_driver::{Frontend, Live},
    mt7925_interface::Interfaces,
    mt7925_scan::{Routes, Session, State, Wake},
    mt7925_setup,
    wiphy::{self, Interface, ScanInput},
};

/// Original Linux request sink. No native lock may be held while calling
/// this interface. The registered wiphy owns its exact request pointer.
pub(super) trait Reporter: Send + Sync {
    fn report(
        &self,
        ticket: Ticket,
        channel: Channel,
        signal: i32,
        bytes: &[u8],
        admitted: &dyn Fn() -> bool,
    ) -> Result;
    fn complete(&self, ticket: Ticket, aborted: bool, admitted: &dyn Fn() -> bool) -> Result;
}

impl<C: wiphy::Operations> Reporter for wiphy::Controller<C> {
    fn report(
        &self,
        ticket: Ticket,
        channel: Channel,
        signal: i32,
        bytes: &[u8],
        admitted: &dyn Fn() -> bool,
    ) -> Result {
        self.report_bss(ticket, channel, signal, bytes, admitted)
    }
    fn complete(&self, ticket: Ticket, aborted: bool, admitted: &dyn Fn() -> bool) -> Result {
        self.complete(ticket, aborted, admitted)
    }
}

/// Native firmware publication fence provider.
/// # Safety
/// Called under Port, without acquiring wiphy/RTNL or reentering Port.
/// firmware_fence may return true only after old autonomous RF has
/// stopped and all firmware events/frames for the exact native ticket
/// have been published to host DMA with visibility ordering. The native
/// worker drains the actual RX rings and mailbox itself.
pub(crate) unsafe trait Policy<P: Frontend>: Send + Sync {
    fn firmware_fence(&self, live: &mut Live<'_, P>, ticket: NativeTicket) -> Result<bool>;
}

struct Request {
    route: Route,
    input: ScanInput,
    revision: Revision,
    deadline_ms: u64,
}

struct Queue {
    producer: Producer<Request>,
    reporter: Option<Arc<dyn Reporter>>,
    revision: Option<Revision>,
    route: Option<Route>,
}

struct Active {
    ticket: Ticket,
    binding: ScanBinding,
    session: Session,
    drain_deadline: Option<u64>,
    firmware_fenced: Option<NativeTicket>,
    host_drained: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Pass {
    Idle,
    Retry(Ticket),
    Complete(Ticket, bool),
}

/// Shared original request and route owners. The active session lock is
/// acquired only from the worker under Port or after synchronous join.
#[pin_data]
pub(super) struct Service {
    gate: Arc<Gate>,
    routes: Arc<Routes>,
    interfaces: Arc<Interfaces>,
    antennas: u8,
    scan_ms: NonZeroU64,
    drain_ms: NonZeroU64,
    #[pin]
    queue: Mutex<Queue>,
    #[pin]
    active: Mutex<Option<Active>>,
}

impl Service {
    pub(super) fn allocate(
        gate: Arc<Gate>,
        routes: Arc<Routes>,
        interfaces: Arc<Interfaces>,
        antennas: u8,
        scan_ms: NonZeroU64,
        drain_ms: NonZeroU64,
    ) -> Result<Arc<Self>> {
        if gate.epoch() != routes.epoch()
            || gate.epoch() != interfaces.epoch()
            || antennas == 0
            || antennas & !0xf != 0
        {
            return Err(EINVAL);
        }
        Arc::pin_init(
            pin_init!(Self { gate, routes, interfaces, antennas, scan_ms, drain_ms,
                queue <- kernel::new_mutex!(Queue { producer: Producer::new(), reporter: None, revision: None, route: None }, "mt7925-scan-callback"),
                active <- kernel::new_mutex!(None, "mt7925-scan-session"),
            }),
            GFP_KERNEL,
        )
    }

    pub(super) fn attach(&self, reporter: Arc<dyn Reporter>, wake: Arc<dyn Wake>) -> Result {
        let mut queue = self.queue.lock();
        if !queue.producer.open() || queue.reporter.is_some() {
            return Err(EBUSY);
        }
        self.routes.attach_wake(wake)?;
        queue.reporter = Some(reporter);
        Ok(())
    }

    /// Enqueue under the close gate, including the wake. Callback return
    /// failure therefore never leaves an accepted producer.
    pub(super) fn submit(
        &self,
        ticket: Ticket,
        interface: Interface,
        input: ScanInput,
        wake: impl FnOnce(),
    ) -> Result {
        let mut queue = self.queue.lock();
        let revision = self.gate.admitted().ok_or(EBUSY)?;
        let route = self.interfaces.capture(interface)?;
        if queue.reporter.is_none() {
            return Err(ENODEV);
        }
        let deadline_ms = monotonic_ms()
            .checked_add(self.scan_ms.get())
            .ok_or(EOVERFLOW)?;
        queue
            .producer
            .submit(
                ticket,
                Request {
                    route,
                    input,
                    revision,
                    deadline_ms,
                },
            )
            .map_err(|(error, _)| match error {
                wireless_cfg80211::scan::Error::Closed => ENODEV,
                _ => EBUSY,
            })?;
        queue.revision = Some(revision);
        queue.route = Some(route);
        wake();
        Ok(())
    }

    pub(super) fn abort(&self, ticket: Option<Ticket>, wake: impl FnOnce()) {
        let mut queue = self.queue.lock();
        if queue.producer.open()
            && let Some(ticket) = ticket.or_else(|| queue.producer.active())
            && queue.producer.abort(ticket)
        {
            wake();
        }
    }

    pub(super) fn wake(&self, wake: impl FnOnce()) {
        let queue = self.queue.lock();
        if queue.producer.open() && queue.producer.active().is_some() {
            wake();
        }
    }

    fn running(&self, ticket: Ticket) -> bool {
        let queue = self.queue.lock();
        queue.producer.running(ticket)
            && queue
                .route
                .is_some_and(|route| self.interfaces.current(route))
    }

    fn prepare<P: Frontend>(
        &self,
        live: &Live<'_, P>,
        ticket: Ticket,
        request: Request,
    ) -> Result<Active> {
        if !self.running(ticket)
            || !self.gate.current(request.revision)
            || monotonic_ms() >= request.deadline_ms
        {
            return Err(EINTR);
        }
        let binding = self.interfaces.binding::<P>(live, request.route)?;
        let session = Session::prepare::<P>(
            live,
            ticket,
            binding.target(request.deadline_ms),
            request.input,
            request.revision,
        )?;
        Ok(Active {
            ticket,
            binding,
            session,
            drain_deadline: None,
            firmware_fenced: None,
            host_drained: false,
        })
    }

    fn fault<P: Frontend>(&self, live: &mut Live<'_, P>, active: &Active, error: Error) -> Pass {
        if let Some(native) = active.session.native() {
            self.routes.discard(native);
        }
        live.scan_fault(error);
        Pass::Complete(active.ticket, true)
    }

    fn advance<P: Frontend>(
        &self,
        live: &mut Live<'_, P>,
        policy: &impl Policy<P>,
        active: &mut Active,
    ) -> Pass {
        let ticket = active.ticket;
        if !self.running(ticket)
            || self.interfaces.binding::<P>(live, active.binding.route()) != Ok(active.binding)
            || active
                .session
                .native()
                .is_some_and(|native| self.routes.lost(native))
        {
            let _ = self.queue.lock().producer.abort(ticket);
            active.session.abort();
        }
        let state = active.session.state::<P>(live);
        if matches!(state, State::Stop(_) | State::Fence(_)) {
            let now = monotonic_ms();
            let deadline = *active
                .drain_deadline
                .get_or_insert(now.saturating_add(self.drain_ms.get()));
            if now >= deadline {
                return self.fault::<P>(live, active, ETIMEDOUT);
            }
        }
        match state {
            State::Ready => {
                if let Err(error) =
                    active
                        .session
                        .start::<P>(live, &self.routes, self.antennas, || self.running(ticket))
                {
                    // Definite prepublication busy may retry; all other
                    // failures are reflected by Session's retained state.
                    if matches!(active.session.state::<P>(live), State::Ready)
                        && !matches!(error, mt7925_setup::Failure::Kernel(e) if e == EBUSY)
                    {
                        active.session.abort();
                    }
                }
            }
            State::Running(_) => {}
            State::Stop(native) => {
                let _ = self.routes.retire(native);
                // Terminal completion can race prepare_stop. Re-evaluate
                // exact state on the next pass, rather than faulting a
                // successful terminal event or retryable unpublished stop.
                let _ = active.session.stop::<P>(live);
            }
            State::Fence(native) => {
                if !active.session.observes() {
                    let _ = self.routes.retire(native);
                }
                if active.firmware_fenced != Some(native) {
                    match policy.firmware_fence(live, native) {
                        Ok(false) => return Pass::Retry(ticket),
                        Ok(true) => active.firmware_fenced = Some(native),
                        Err(error) => return self.fault::<P>(live, active, error),
                    }
                }
                if !active.host_drained {
                    match live.engine.drain_scan_events(native) {
                        Ok(false) => return Pass::Retry(ticket),
                        Ok(true) => active.host_drained = true,
                        Err(error) => return self.fault::<P>(live, active, error),
                    }
                }
                match live.engine.check_data_idle() {
                    Ok(()) => {}
                    Err(error) if error == EBUSY => return Pass::Retry(ticket),
                    Err(error) => return self.fault::<P>(live, active, error),
                }
                // Natural completion keeps its route during the receive
                // drain. Stop capture now, before reusing the native lane.
                if self.routes.retire(native) {
                    active.session.abort();
                }
                // SAFETY: exact firmware publication fence, joined RX,
                // drained MCU mailbox, retired route and idle data owner.
                if unsafe { active.session.release::<P>(live) }.is_err() {
                    return self.fault::<P>(live, active, EIO);
                }
                active.firmware_fenced = None;
                active.host_drained = false;
                active.drain_deadline = None;
            }
            State::Faulted(_) => return self.fault::<P>(live, active, EIO),
            State::Done { aborted } => return Pass::Complete(ticket, aborted),
        }
        Pass::Retry(ticket)
    }

    /// Run one bounded lifecycle step under Port. Do not retain the short
    /// callback queue lock through allocation, firmware, or upper policy.
    pub(super) fn pass<P: Frontend>(
        &self,
        live: &mut Live<'_, P>,
        policy: &impl Policy<P>,
    ) -> Pass {
        let mut active = self.active.lock();
        if active.is_none() {
            let (ticket, request) = {
                let mut queue = self.queue.lock();
                let Some(ticket) = queue.producer.active() else {
                    return Pass::Idle;
                };
                (ticket, queue.producer.take(ticket))
            };
            let Some(request) = request else {
                return Pass::Complete(ticket, true);
            };
            match self.prepare::<P>(live, ticket, request) {
                Ok(session) => *active = Some(session),
                Err(_) => return Pass::Complete(ticket, true),
            }
        }
        let Some(session) = active.as_mut() else {
            return Pass::Idle;
        };
        let pass = self.advance(live, policy, session);
        if matches!(pass, Pass::Complete(_, _)) {
            *active = None;
        }
        pass
    }

    /// If Port has already closed/faulted, no new native operation is
    /// possible. The lane remains in the retained native graph for its
    /// actual PCI retirement; only the host request/route is joined here.
    pub(super) fn unavailable(&self) -> Pass {
        self.gate.seal();
        self.routes.close();
        *self.active.lock() = None;
        self.queue
            .lock()
            .producer
            .active()
            .map_or(Pass::Idle, |ticket| Pass::Complete(ticket, true))
    }

    /// Publish observations and complete outside Port. A canceled or
    /// superseded revision cannot publish even if copied before revocation.
    pub(super) fn deliver(&self, pass: Pass, retry: impl FnOnce()) {
        let reporter = self.queue.lock().reporter.clone();
        let Some(reporter) = reporter else {
            return;
        };
        for observation in self.routes.take() {
            if self.gate.current(observation.revision) && self.running(observation.host) {
                let _ = reporter.report(
                    observation.host,
                    observation.channel,
                    observation.signal,
                    &observation.bytes,
                    &|| self.gate.current(observation.revision) && self.running(observation.host),
                );
            }
        }
        match pass {
            Pass::Idle => {}
            Pass::Retry(ticket) => {
                let queue = self.queue.lock();
                if queue.producer.open() && queue.producer.active() == Some(ticket) {
                    retry();
                }
            }
            Pass::Complete(ticket, aborted) => {
                let completion = {
                    let mut queue = self.queue.lock();
                    queue
                        .producer
                        .finish(ticket, aborted)
                        .map(|aborted| (aborted, queue.revision.take(), queue.route.take()))
                };
                if let Ok((aborted, revision, route)) = completion {
                    let _ = reporter.complete(ticket, aborted, &|| {
                        revision.is_some_and(|revision| self.gate.current(revision))
                            && route.is_some_and(|route| self.interfaces.current(route))
                    });
                }
            }
        }
    }

    pub(super) fn close(&self) {
        self.queue.lock().producer.close();
        self.routes.close();
        self.interfaces.seal();
    }

    /// Called only after joining the worker. Break the registration cycle
    /// and leave any nonretired native lane with the original PCI owner.
    pub(super) fn joined(&self) -> bool {
        let retained = self
            .active
            .lock()
            .take()
            .is_some_and(|active| active.session.native().is_some());
        let mut queue = self.queue.lock();
        if let Some(ticket) = queue.producer.active() {
            let _ = queue.producer.finish(ticket, true);
        }
        queue.revision = None;
        queue.route = None;
        queue.reporter = None;
        retained
    }
}
