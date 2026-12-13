// SPDX-License-Identifier: GPL-2.0-only
//! Physical scan work step under the original PCI Port.
//!
//! The common runtime owns the host request, frequencies, RF permits,
//! cancellation and BSS publication. This owner executes only the exact
//! current tuning reservation and retains the native operation until the
//! terminal firmware event, firmware publication fence and host drain.

use core::num::NonZeroU64;
use kernel::prelude::*;
use wireless_cfg80211::{dispatch::Target, regulatory::Grant, scan::Ticket as HostTicket};
use wireless_mt7925::{offchannel::Ticket, scan::retirement::Layout, transport::Doorbell};

use super::{
    mt7925::monotonic_ms,
    mt7925_driver::{Frontend, Live},
    mt7925_offchannel::Controller,
    mt7925_scan::{Bss, Routes, Session, State},
    mt7925_setup,
};

/// One physical context, not a second logical host scan owner.
pub(crate) struct Batch {
    session: Session,
    layout: Layout,
    drain_ms: NonZeroU64,
    drain_deadline: Option<u64>,
    mcu_ordered: Option<Ticket>,
    transmit_fenced: Option<Ticket>,
    host_drained: bool,
    observation: Option<Ticket>,
    faulted: bool,
}

/// Work progress for the original shared scan receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Pass {
    /// Retain the current physical and shared work receipt.
    Pending,
    /// Physical context has drained. Publish/join the copied observations
    /// before releasing the corresponding shared RF permit. The original
    /// logical scan may still have more channels.
    Drained { aborted: bool },
    /// Recovery owns the retained physical operation. Neither the RF permit
    /// nor the host work may be retired without the actual device fence.
    Faulted,
}

impl Batch {
    pub(crate) const fn new(session: Session, drain_ms: NonZeroU64, layout: Layout) -> Self {
        Self {
            session,
            layout,
            drain_ms,
            drain_deadline: None,
            mcu_ordered: None,
            transmit_fenced: None,
            host_drained: false,
            observation: None,
            faulted: false,
        }
    }

    pub(crate) const fn host(&self) -> HostTicket {
        self.session.host()
    }

    pub(crate) fn admission(&self) -> (Target, &[Grant]) {
        self.session.admission()
    }

    pub(crate) fn abort(&mut self) {
        self.session.abort();
    }

    /// Check a copied management observation before passing it to the
    /// original shared BSS owner. That owner additionally validates the
    /// retained host ticket, target activation and current RF admission.
    pub(crate) fn accepts(&self, bss: &Bss) -> bool {
        !self.faulted
            && self.session.observes()
            && self.host() == bss.host
            && self.observation == Some(bss.native)
    }

    fn fault<P: Frontend>(
        &mut self,
        live: &mut Live<'_, P>,
        routes: &Routes,
        error: Error,
    ) -> Pass {
        if let Some(native) = self.session.native() {
            routes.discard(native);
        }
        self.faulted = true;
        live.scan_fault(error);
        Pass::Faulted
    }

    /// Execute a bounded step under the original device owner. Cancellation
    /// or revocation is sticky, even after the command has become visible.
    ///
    /// # Safety
    /// The caller retains the original shared scan and RF work receipt,
    /// serializes its admission through hardware visibility, and supplies
    /// retirement evidence for autonomous probe transmissions if initiating.
    /// Passive observations and completion events are restricted to the
    /// qualified MCU stream ordered by the cleanup and marker transaction.
    /// A transmit fence may return true only when all autonomous probe TX
    /// has ceased and its previous hardware ownership is retired.
    #[inline(never)]
    pub(crate) unsafe fn advance<P: Frontend>(
        &mut self,
        live: &mut Live<'_, P>,
        routes: &Routes,
        antennas: u8,
        admitted: impl FnOnce(Target, &[Grant]) -> bool,
        publish: impl FnOnce(Target, &[Grant], &mut Doorbell<'_>) -> Result,
        transmit_fence: impl FnOnce(&mut Live<'_, P>, Ticket) -> Result<bool>,
    ) -> Pass {
        if self.faulted {
            return Pass::Faulted;
        }
        let (target, grants) = self.session.admission();
        if !admitted(target, grants)
            || self
                .session
                .native()
                .is_some_and(|native| routes.lost(native))
        {
            self.session.abort();
        }
        let state = self.session.state::<P>(live);
        if matches!(state, State::Stop(_) | State::Fence(_)) {
            let now = monotonic_ms();
            let deadline = *self
                .drain_deadline
                .get_or_insert(now.saturating_add(self.drain_ms.get()));
            if now >= deadline {
                return self.fault::<P>(live, routes, ETIMEDOUT);
            }
        }
        match state {
            State::Ready => {
                let started = self
                    .session
                    .start::<P>(live, routes, self.layout, antennas, publish);
                self.observation = self.session.native();
                if let Err(error) = started
                    && matches!(self.session.state::<P>(live), State::Ready)
                    && !matches!(error, mt7925_setup::Failure::Kernel(e) if e == EBUSY)
                {
                    self.session.abort();
                }
            }
            State::Running(_) => {}
            State::Stop(native) => {
                let _ = routes.retire(native);
                // Re-evaluate the exact native state on the next pass.
                let _ = self.session.stop::<P>(live);
            }
            State::Fence(native) => {
                if !self.session.observes() {
                    let _ = routes.retire(native);
                }
                if self.mcu_ordered != Some(native) {
                    match Controller::scan_event_marker(
                        &live.context.offchannel,
                        live.engine,
                        &live.context.control,
                        self.layout,
                        native,
                    ) {
                        Ok(false) => return Pass::Pending,
                        Ok(true) => self.mcu_ordered = Some(native),
                        Err(error) => return self.fault::<P>(live, routes, error),
                    }
                }
                if self.session.transmits() && self.transmit_fenced != Some(native) {
                    match transmit_fence(live, native) {
                        Ok(false) => return Pass::Pending,
                        Ok(true) => self.transmit_fenced = Some(native),
                        Err(error) => return self.fault::<P>(live, routes, error),
                    }
                }
                if !self.host_drained {
                    match live.engine.drain_scan_events(live.context, native) {
                        Ok(false) => return Pass::Pending,
                        Ok(true) => self.host_drained = true,
                        Err(error) => return self.fault::<P>(live, routes, error),
                    }
                }
                match live.engine.check_data_idle() {
                    Ok(()) => {}
                    Err(error) if error == EBUSY => return Pass::Pending,
                    Err(error) => return self.fault::<P>(live, routes, error),
                }
                if routes.retire(native) {
                    self.session.abort();
                }
                // SAFETY: qualified autonomous cleanup and MCU marker,
                // joined scan RX prefix and mailbox, retired route, idle
                // host data owner and (if initiating) autonomous TX fence.
                if unsafe { self.session.release::<P>(live) }.is_err() {
                    return self.fault::<P>(live, routes, EIO);
                }
            }
            State::Faulted(_) => return self.fault::<P>(live, routes, EIO),
            State::Done { aborted } => return Pass::Drained { aborted },
        }
        Pass::Pending
    }
}
