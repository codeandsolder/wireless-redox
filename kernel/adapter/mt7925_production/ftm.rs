// SPDX-License-Identifier: GPL-2.0-only
//! Bounded physical FTM service on the original native control plane.
//!
//! The upper exchange owner must retain the original firmware producer
//! exclusion, peer/channel, RF authority and RX admission exclusion from
//! before idle coefficient programming through negotiated report service.
//! This adapter does not negotiate a session or advertise calibrated ranging.

use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use kernel::{
    prelude::*,
    time::{ClockSource, Monotonic},
};
use wireless_ieee80211::{channel::Band, frame::Frame};
use wireless_mac80211::{ranging::ExchangeId, telemetry::Stamp};
use wireless_mt7925::{
    control::Bandwidth,
    ftm::{
        TimingReport,
        engine::RetiredReport,
        ingress::{self, Signal, Slot, Table},
        route::{self, Snapshot, Transaction},
    },
    mac_rx::Metadata,
    management_tx::{self, FtmCompletion, FtmRequest},
    mmio::Registers,
    regulatory::{Access, Permit, Phy},
    regulatory_gate::Ticket,
    session::{Epoch, FtmTicket},
};

use crate::{
    mt7925::Bar,
    mt7925_driver::{Frontend, Live},
    mt7925_irq::Service,
};

/// Use the same monotonic clock for capture, latch observation and ACK.
pub(crate) fn now_ns() -> u64 {
    u64::try_from(Monotonic::ktime_get()).unwrap_or_default()
}

fn delay_us(us: u32) {
    // The control plane holds IRQ-save serialization; the original
    // estimator requests only short, bounded busy waits.
    let start = now_ns();
    let duration = u64::from(us) * 1_000;
    while now_ns().saturating_sub(start) < duration {
        core::hint::spin_loop();
    }
}

// Keep the control-lock result separate from the upper heap-owner handoff.
#[inline(never)]
fn operation<P: Frontend, R>(
    live: &mut Live<'_, P>,
    apply: impl FnOnce(&mut route::Owner, &mut Registers<Bar>) -> R,
) -> Result<R> {
    let (result, fault) = live.context.control.with_ftm(apply);
    if let Some(fault) = fault {
        live.context.close_radio();
        live.engine.fault(fault);
        return Err(EIO);
    }
    result
}

/// One retained upper session and at most one original latch transaction.
/// The physical route journal itself remains in the device control plane
/// even if an upper failure drops this handle.
pub(crate) struct Session {
    epoch: Epoch,
    permit: Permit,
    revision: Ticket,
    command: FtmTicket,
    phase: Phase,
    serial: NonZeroU64,
    tx_serial: u64,
    tx_request: Option<management_tx::Receipt>,
    snapshot: Option<Snapshot>,
    transaction: Option<KBox<Transaction>>,
    capture: Table<KVVec<Slot>>,
    admitted: Option<NonZeroU8>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Reserved,
    Preparing,
    Prepared,
    Routed,
    Restored,
    Released,
}

impl Session {
    /// Reserve one upcoming ordinary HT20 exchange before negotiation.
    /// The original command service excludes new ordinary MCU commands.
    /// The upper management owner independently excludes existing and
    /// autonomous firmware producers, other RF/data admission and RX races.
    /// This handle is retained through teardown even on preparation error.
    pub(crate) fn reserve<P: Frontend>(
        live: &mut Live<'_, P>,
        permit: Permit,
        scope: ingress::Session,
    ) -> Result<Self> {
        let epoch = live.inventory.epoch();
        let revision = live.context.host_gate().admitted().ok_or(EBUSY)?;
        let channel = permit.channel();
        if scope.epoch != epoch
            || scope.channel != channel.control
            || !live.context.ready_for(epoch)
            || !live.context.regulatory().current(permit)
            || !live.context.offchannel_idle()
            || permit.access() == Access::Listen
            || permit.phy() != Phy::Ofdm
            || channel.control.band != Band::Ghz2
            || channel.width != Bandwidth::Mhz20
        {
            return Err(EBUSY);
        }
        let serial = scope.serial;
        // Preallocate every vector before changing physical routing.
        let mut slots = KVVec::with_capacity(ingress::SLOTS, GFP_KERNEL)?;
        for _ in 0..ingress::SLOTS {
            slots.push(Slot::default(), GFP_KERNEL)?;
        }
        let capture = Table::new(scope, slots).ok_or(EINVAL)?;
        // Acquire the command gate only after fallible allocation and
        // validation. No route or coefficient write has occurred here.
        if !live.context.host_gate().current(revision) || !live.context.regulatory().current(permit)
        {
            return Err(EBUSY);
        }
        let command = live.engine.reserve_ftm(epoch, serial)?;
        Ok(Self {
            epoch,
            permit,
            revision,
            command,
            phase: Phase::Reserved,
            serial,
            tx_serial: 0,
            tx_request: None,
            snapshot: None,
            transaction: None,
            capture,
            admitted: None,
        })
    }

    /// Allocate an original management request serial before private skb
    /// construction. The caller retains exclusive access to this session
    /// until retain_request installs the exact bound receipt or construction
    /// fails without publication. No ACK or negotiation state is inferred.
    pub(super) fn next_request(&mut self, operation: FtmRequest) -> Result<management_tx::Ftm> {
        if self.tx_request.is_some() {
            return Err(EBUSY);
        }
        let allowed = match operation {
            FtmRequest::Start(_) => self.phase == Phase::Routed,
            FtmRequest::Continue => self.phase == Phase::Routed,
            FtmRequest::Stop => matches!(
                self.phase,
                Phase::Reserved | Phase::Prepared | Phase::Routed | Phase::Restored
            ),
        };
        if !allowed {
            return Err(EBUSY);
        }
        let request = self
            .tx_serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(EOVERFLOW)?;
        self.tx_serial = request.get();
        Ok(management_tx::Ftm {
            session: self.capture.session(),
            command: self.command,
            request,
            operation,
        })
    }

    pub(super) fn retain_request(&mut self, receipt: management_tx::Receipt) -> Result {
        let management_tx::Operation::Ftm(request) = receipt.operation() else {
            return Err(EINVAL);
        };
        if self.tx_request.is_some()
            || request.channel != self.capture.session().channel
            || request.channel_generation != self.capture.session().channel_generation
            || request.command != self.command
            || request.request.get() != self.tx_serial
        {
            return Err(EINVAL);
        }
        self.tx_request = Some(receipt);
        Ok(())
    }

    pub(super) fn request(&self) -> Option<management_tx::Receipt> {
        self.tx_request
    }

    /// Check the exact original retained request and RF/command authority
    /// under the existing Port gate before any mapping/publication. A stop
    /// frame still requires RF permission even after the route is restored.
    pub(super) fn validate_request<P: Frontend>(
        &self,
        live: &Live<'_, P>,
        receipt: management_tx::Receipt,
    ) -> Result {
        self.validate::<P>(live, false)?;
        let management_tx::Operation::Ftm(request) = receipt.operation() else {
            return Err(EINVAL);
        };
        if self.tx_request != Some(receipt)
            || !live.context.host_gate().current(self.revision)
            || !live.context.regulatory().current(self.permit)
            || (request.operation != FtmRequest::Stop && self.capture.discontinued())
        {
            return Err(EBUSY);
        }
        Ok(())
    }

    /// Called only when the original private skb is consumed without
    /// publication, or after the exact retained physical completion joins.
    pub(super) fn join_request(&mut self, completion: FtmCompletion) -> Result {
        if self.tx_request != Some(completion.receipt) {
            return Err(EINVAL);
        }
        self.tx_request = None;
        Ok(())
    }

    /// Reserve the original idle PHY for this already-retained exchange.
    /// No firmware negotiation has started. On error the caller retains
    /// this handle; an uncertain physical operation requires recovery.
    pub(crate) fn start_preload<P: Frontend>(
        &mut self,
        live: &mut Live<'_, P>,
        polls: NonZeroU32,
    ) -> Result {
        self.validate::<P>(live, true)?;
        if self.phase != Phase::Reserved || self.tx_request.is_some() {
            return Err(EBUSY);
        }
        operation::<P, _>(live, |owner, registers| {
            owner.reserve_preload(registers, self.epoch, self.serial, 0, 0, polls)
        })?
        .map_err(|_| EIO)?;
        self.phase = Phase::Preparing;
        Ok(())
    }

    /// Run one bounded idle upload batch. A completed batch journal stays
    /// active in the original control plane, blocking RF and power changes.
    /// The caller may arm the host route only after the method returns true.
    pub(crate) fn preinitialize<P: Frontend>(&mut self, live: &mut Live<'_, P>) -> Result<bool> {
        self.validate::<P>(live, true)?;
        if self.phase != Phase::Preparing {
            return Err(EBUSY);
        }
        let units = NonZeroU32::new(32).ok_or(EINVAL)?;
        let complete = operation::<P, _>(live, |owner, registers| {
            owner.preload(registers, self.serial, units, delay_us)
        })?
        .map_err(|_| EIO)?;
        if complete {
            self.phase = Phase::Prepared;
        }
        Ok(complete)
    }

    /// Arm the cold or preinitialized host route before publishing the FTM request.
    /// The caller independently retains producer exclusion and excludes the
    /// RX admission cutoff transition.
    pub(crate) fn activate<P: Frontend>(&mut self, live: &mut Live<'_, P>) -> Result {
        if !matches!(self.phase, Phase::Reserved | Phase::Prepared) || self.tx_request.is_some() {
            return Err(EBUSY);
        }
        self.activate_route::<P>(live)
    }

    fn activate_route<P: Frontend>(&mut self, live: &mut Live<'_, P>) -> Result {
        self.validate::<P>(live, true)?;
        let cutoff = operation::<P, _>(live, |owner, registers| {
            owner
                .begin_host(registers, self.epoch, self.serial, now_ns)
                .map_err(|_| EIO)?;
            owner.ingress_cutoff(self.serial).map_err(|_| EIO)
        })??;
        self.phase = Phase::Routed;
        if !self.capture.rearm(cutoff) {
            return Err(EIO);
        }
        Ok(())
    }

    fn validate<P: Frontend>(&self, live: &Live<'_, P>, measurement: bool) -> Result {
        if live.inventory.epoch() != self.epoch || !live.context.ready_for(self.epoch) {
            return Err(ENODEV);
        }
        if !live.engine.ftm_current(self.command) {
            return Err(EBUSY);
        }
        if measurement
            && (!live.context.host_gate().current(self.revision)
                || !live.context.regulatory().current(self.permit)
                || self.capture.discontinued())
        {
            return Err(EBUSY);
        }
        Ok(())
    }

    fn validate_routed<P: Frontend>(&self, live: &Live<'_, P>) -> Result {
        if self.phase != Phase::Routed {
            return Err(EBUSY);
        }
        self.validate::<P>(live, true)
    }

    /// Observe or revalidate the original held latch while the upper
    /// ingress gate excludes a concurrent capture-window transition.
    pub(crate) fn observe<P: Frontend>(
        &mut self,
        live: &mut Live<'_, P>,
        budget: NonZeroU64,
    ) -> Result<Option<Snapshot>> {
        self.validate_routed::<P>(live)?;
        if self.transaction.is_some() {
            return Err(EBUSY);
        }
        let snapshot = operation::<P, _>(live, |owner, registers| {
            owner.observe(registers, self.serial, now_ns(), budget)
        })?
        .map_err(|_| EIO)?;
        self.snapshot = snapshot;
        Ok(snapshot)
    }

    /// RX callbacks share the session's original serialization. Capture
    /// only the actual normalized frame and the original MAC identity;
    /// Wake queues work and must not enter the Port synchronously.
    pub(crate) fn capture_frame(
        &mut self,
        epoch: Epoch,
        id: ExchangeId,
        stamp: Stamp,
        rx: &Metadata,
        frame: Frame<'_>,
    ) -> Signal {
        self.capture.frame(epoch, id, stamp, rx, frame)
    }

    /// Join an original admitted frame's retained peer feedback across
    /// physical ACK cutoffs. The result is a raw peer claim, not a local
    /// measurement or a qualified remote clock. Keep the original receipt
    /// until this join and the separately verified physical retirement.
    pub(crate) fn take_feedback(
        &mut self,
        receipt: &ingress::Receipt,
        timeout_ns: NonZeroU64,
    ) -> core::result::Result<Option<ingress::CapturedFeedback>, ingress::FeedbackError> {
        let now = Stamp {
            clock: self.capture.session().clock,
            ticks: now_ns(),
        };
        self.capture.take_feedback(receipt, now, timeout_ns)
    }

    /// The separately delivered type-4 report uses the same capture
    /// clock and session gate as the native management frame.
    pub(crate) fn capture_report(
        &mut self,
        epoch: Epoch,
        serial: NonZeroU64,
        stamp: Stamp,
        report: TimingReport<'_>,
    ) -> Signal {
        self.capture.report(epoch, serial, stamp, report)
    }

    /// A broken RX chain invalidates the original session. Schedule
    /// exact physical cancellation/restoration outside the callback.
    pub(crate) fn capture_discontinuity(&mut self, epoch: Epoch) -> Signal {
        if self.epoch != epoch {
            return Signal::Ignored;
        }
        self.capture.discontinue();
        Signal::Wake
    }

    /// Retain the exact selected capture and heap transaction before any
    /// physical service pass. No external numeric candidate list is accepted.
    pub(crate) fn admit<P: Frontend>(
        &mut self,
        live: &mut Live<'_, P>,
        poll_budget: u32,
    ) -> Result<ingress::Receipt> {
        self.validate_routed::<P>(live)?;
        if self.transaction.is_some() {
            return Err(EBUSY);
        }
        let snapshot = self.snapshot.ok_or(EINVAL)?;
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        // Return only the initialized heap owner across the control
        // lock boundary, rather than wrapping the large transaction in
        // nested by-value Results and moving it again on the stack.
        let (transaction, receipt) = operation::<P, _>(live, |owner, _| {
            owner
                .admit_capture(self.serial, now_ns(), snapshot, &self.capture, poll_budget)
                .map(|(transaction, receipt)| (storage.write(transaction), receipt))
        })?
        .map_err(|_| EINVAL)?;
        self.admitted = Some(receipt.frame().vector);
        self.transaction = Some(transaction);
        Ok(receipt)
    }

    /// Advance at most 32 original estimator units per IRQ-save pass.
    /// Completion retires the latch and opens its next capture window
    /// before releasing the upper ingress gate or native register lock.
    pub(crate) fn service<P: Frontend>(
        &mut self,
        live: &mut Live<'_, P>,
    ) -> Result<Option<RetiredReport>> {
        self.validate_routed::<P>(live)?;
        let vector = self.admitted.ok_or(EINVAL)?;
        if !self.capture.retained(vector) {
            return Err(EIO);
        }
        let transaction = self.transaction.as_deref_mut().ok_or(EINVAL)?;
        let units = NonZeroU32::new(32).ok_or(EINVAL)?;
        let (receipt, cutoff) = operation::<P, _>(live, |owner, registers| {
            let receipt = owner
                .service(registers, self.serial, transaction, units, delay_us, now_ns)
                .map_err(|_| EIO)?;
            let cutoff = owner.ingress_cutoff(self.serial).map_err(|_| EIO)?;
            Ok::<_, Error>((receipt, cutoff))
        })??;
        if receipt.is_some() {
            self.transaction = None;
            self.snapshot = None;
            self.admitted = None;
            if !self.capture.rearm(cutoff) {
                return Err(EIO);
            }
        }
        Ok(receipt)
    }

    /// Retire pending work and restore the original firmware route, or
    /// cancel a pre-negotiation reservation without starting another
    /// coefficient. The upper owner must first tear down any unactivated
    /// negotiation and retain the original idle authority for cancellation.
    /// RF revocation forbids measurement but must not prevent exact cleanup.
    /// Returns true after the physical route is restored or no route was
    /// published; repeat pending cancellation. Command admission remains
    /// reserved until explicit release after the upper producer teardown.
    /// On uncertainty retain the physical owner for device recovery.
    pub(crate) fn restore<P: Frontend>(&mut self, live: &mut Live<'_, P>) -> Result<bool> {
        self.capture.discontinue();
        self.validate::<P>(live, false)?;
        if self.tx_request.is_some() {
            return Err(EBUSY);
        }
        match self.phase {
            Phase::Preparing | Phase::Prepared => {
                let units = NonZeroU32::new(32).ok_or(EINVAL)?;
                let complete = operation::<P, _>(live, |owner, registers| {
                    owner.cancel_preload(registers, self.serial, units, delay_us)
                })?
                .map_err(|_| EIO)?;
                if complete {
                    self.phase = Phase::Restored;
                }
                return Ok(complete);
            }
            Phase::Routed => {}
            Phase::Reserved => {
                self.phase = Phase::Restored;
                return Ok(true);
            }
            Phase::Restored => return Ok(true),
            Phase::Released => return Err(EINVAL),
        }
        if let Some(transaction) = self.transaction.as_deref_mut() {
            operation::<P, _>(live, |owner, registers| {
                owner.cancel(registers, self.serial, transaction, delay_us)
            })?
            .map_err(|_| EIO)?;
            self.transaction = None;
            self.snapshot = None;
            self.admitted = None;
        } else if let Some(snapshot) = self.snapshot {
            operation::<P, _>(live, |owner, registers| {
                owner.discard(registers, self.serial, snapshot)
            })?
            .map_err(|_| EIO)?;
            self.snapshot = None;
        }
        operation::<P, _>(live, |owner, registers| {
            owner.restore(registers, self.serial)
        })?
        .map_err(|_| EIO)?;
        self.phase = Phase::Restored;
        Ok(true)
    }

    /// Exact RF permit retained by the original ranging session.
    pub(crate) fn permit(&self) -> Permit {
        self.permit
    }

    /// Reopen ordinary MCU publication only after the physical restore and
    /// the upper owner's verified firmware/management producer teardown.
    /// A restored route, a completed MCU ACK or idle DMA alone does not
    /// satisfy that teardown requirement.
    pub(crate) fn release<P: Frontend>(&mut self, live: &mut Live<'_, P>) -> Result {
        self.validate::<P>(live, false)?;
        if self.phase != Phase::Restored
            || self.tx_request.is_some()
            || live.context.control.ftm_active()
        {
            return Err(EBUSY);
        }
        live.engine.release_ftm(self.command)?;
        self.phase = Phase::Released;
        Ok(())
    }
}
