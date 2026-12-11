// SPDX-License-Identifier: GPL-2.0-only
//! Bounded physical FTM service on the original native control plane.
//!
//! The upper exchange owner must retain the negotiated firmware session,
//! peer/channel, RF authority and RX admission exclusion across each call.
//! This adapter does not negotiate a session or advertise calibrated ranging.

use core::num::{NonZeroU32, NonZeroU64};
use kernel::{
    prelude::*,
    time::{ClockSource, Monotonic},
};
use wireless_ieee80211::channel::Band;
use wireless_mt7925::{
    control::Bandwidth,
    ftm::{
        TimingReport,
        admission::Candidate,
        engine::RetiredReport,
        route::{self, Snapshot, Transaction},
    },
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
}

impl Session {
    /// The caller has negotiated the ordinary 20 MHz FTM exchange with
    /// this firmware and holds the original channel/peer and producer gate.
    /// No scan, power transition or another route can replace it.
    pub(crate) fn begin<P: Frontend>(
        live: &mut Live<'_, P>,
        permit: Permit,
        serial: NonZeroU64,
    ) -> Result<Self> {
        let epoch = live.inventory.epoch();
        let channel = permit.channel();
        if !live.context.ready_for(epoch)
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
        operation::<P, _>(live, |owner, registers| {
            owner.begin(registers, epoch, serial, now_ns)
        })?
        .map_err(|_| EIO)?;
        Ok(Self {
            epoch,
            permit,
            serial,
            snapshot: None,
            transaction: None,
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

    /// Retain the admitted original report in heap storage before any
    /// physical service pass. The upper capture owner supplies the exact
    /// filtered frame/report candidates, not an arbitrary matching vector.
    pub(crate) fn admit<P: Frontend>(
        &mut self,
        live: &mut Live<'_, P>,
        report: TimingReport<'_>,
        candidates: &[Candidate],
        poll_budget: u32,
    ) -> Result {
        self.validate::<P>(live, true)?;
        if self.transaction.is_some() {
            return Err(EBUSY);
        }
        let snapshot = self.snapshot.ok_or(EINVAL)?;
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        // Return only the initialized heap owner across the control
        // lock boundary, rather than wrapping the large transaction in
        // nested by-value Results and moving it again on the stack.
        let transaction = operation::<P, _>(live, |owner, _| {
            owner
                .admit(
                    self.serial,
                    now_ns(),
                    snapshot,
                    report,
                    candidates.iter().copied(),
                    poll_budget,
                )
                .map(|transaction| storage.write(transaction))
        })?
        .map_err(|_| EINVAL)?;
        self.transaction = Some(transaction);
        Ok(())
    }

    /// Advance at most 32 original estimator units per IRQ-save pass.
    /// Completion retires the latch and opens its next capture window
    /// before releasing the upper ingress gate or native register lock.
    pub(crate) fn service<P: Frontend>(
        &mut self,
        live: &mut Live<'_, P>,
    ) -> Result<Option<RetiredReport>> {
        self.validate::<P>(live, true)?;
        let transaction = self.transaction.as_deref_mut().ok_or(EINVAL)?;
        let units = NonZeroU32::new(32).ok_or(EINVAL)?;
        let receipt = operation::<P, _>(live, |owner, registers| {
            owner.service(registers, self.serial, transaction, units, delay_us, now_ns)
        })?
        .map_err(|_| EIO)?;
        if receipt.is_some() {
            self.transaction = None;
            self.snapshot = None;
        }
        Ok(receipt)
    }

    /// Retire pending work and restore the original firmware route. RF
    /// revocation forbids measurement but must not prevent exact cleanup.
    /// On uncertainty retain the physical owner for device recovery.
    pub(crate) fn restore<P: Frontend>(&mut self, live: &mut Live<'_, P>) -> Result {
        self.validate::<P>(live, false)?;
        if let Some(transaction) = self.transaction.as_deref_mut() {
            operation::<P, _>(live, |owner, registers| {
                owner.cancel(registers, self.serial, transaction, delay_us)
            })?
            .map_err(|_| EIO)?;
            self.transaction = None;
            self.snapshot = None;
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
