// SPDX-License-Identifier: GPL-2.0-only
//! Bounded physical FTM service on the original native control plane.
//!
//! The upper exchange owner must retain the negotiated firmware session,
//! peer/channel, RF authority and RX admission exclusion across each call.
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
    mmio::Registers,
    regulatory::{Access, Permit, Phy},
    session::Epoch,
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
    serial: NonZeroU64,
    snapshot: Option<Snapshot>,
    transaction: Option<KBox<Transaction>>,
    capture: Table<KVVec<Slot>>,
    admitted: Option<NonZeroU8>,
}

impl Session {
    /// The caller has negotiated the ordinary 20 MHz FTM exchange with
    /// this firmware and holds the original channel/peer and producer gate.
    /// No scan, power transition or another route can replace it.
    pub(crate) fn begin<P: Frontend>(
        live: &mut Live<'_, P>,
        permit: Permit,
        scope: ingress::Session,
    ) -> Result<Self> {
        let epoch = live.inventory.epoch();
        let channel = permit.channel();
        if scope.epoch != epoch
            || scope.channel != channel.control
            || !live.context.ready_for(epoch)
            || !live.context.rf_allowed()
            || !live.context.regulatory().current(permit)
            || !live.context.offchannel_idle()
            || permit.access() == Access::Listen
            || permit.phy() != Phy::Ofdm
            || channel.control.band != Band::Ghz2
            || channel.width != Bandwidth::Mhz20
        {
            return Err(EBUSY);
        }
        live.engine.check_data_idle()?;
        let serial = scope.serial;
        // Preallocate every vector before changing physical routing.
        let mut slots = KVVec::with_capacity(ingress::SLOTS, GFP_KERNEL)?;
        for _ in 0..ingress::SLOTS {
            slots.push(Slot::default(), GFP_KERNEL)?;
        }
        let mut capture = Table::new(scope, slots).ok_or(EINVAL)?;
        let cutoff = operation::<P, _>(live, |owner, registers| {
            owner
                .begin(registers, epoch, serial, now_ns)
                .map_err(|_| EIO)?;
            owner.ingress_cutoff(serial).map_err(|_| EIO)
        })??;
        if !capture.rearm(cutoff) {
            return Err(EIO);
        }
        Ok(Self {
            epoch,
            permit,
            serial,
            snapshot: None,
            transaction: None,
            capture,
            admitted: None,
        })
    }

    fn validate<P: Frontend>(&self, live: &Live<'_, P>, measurement: bool) -> Result {
        if live.inventory.epoch() != self.epoch || !live.context.ready_for(self.epoch) {
            return Err(ENODEV);
        }
        if measurement
            && (!live.context.rf_allowed() || !live.context.regulatory().current(self.permit))
        {
            return Err(EBUSY);
        }
        Ok(())
    }

    /// Observe or revalidate the original held latch while the upper
    /// ingress gate excludes a concurrent capture-window transition.
    pub(crate) fn observe<P: Frontend>(
        &mut self,
        live: &mut Live<'_, P>,
        budget: NonZeroU64,
    ) -> Result<Option<Snapshot>> {
        self.validate::<P>(live, true)?;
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
        self.validate::<P>(live, true)?;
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
        self.validate::<P>(live, true)?;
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

    /// Retire pending work and restore the original firmware route. RF
    /// revocation forbids measurement but must not prevent exact cleanup.
    /// On uncertainty retain the physical owner for device recovery.
    pub(crate) fn restore<P: Frontend>(&mut self, live: &mut Live<'_, P>) -> Result {
        self.capture.discontinue();
        self.validate::<P>(live, false)?;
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
        .map_err(|_| EIO)
    }
}
