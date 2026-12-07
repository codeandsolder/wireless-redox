// SPDX-License-Identifier: GPL-2.0-only
//! Bounded physical-to-shared TX ownership handoff.
//!
//! Reserve an inbox credit before mapping. A physical callback only moves
//! the original terminal owner into that preallocated slot, never enters
//! the shared control lock or allocates. The process worker joins the
//! original MAC/status receipt outside physical ring and HIF locks.

use super::super::{host_skb::HostSkb, irq_lock::IrqSave, tx_skb, wireless_core::Arena};
use super::{Failure, StationCharge, Terminal};
use core::num::NonZeroU64;
use kernel::{
    prelude::*,
    sync::{Arc, lock::Lock},
};
use wireless_ath12k::{
    platform_lifecycle::Quiesced, transport::BootIdentity, tx_owner::Retirement,
};

/// Copyable receipt attached to the original physical owner. Slot numbers
/// are recycled only after retirement or a definitely private cancellation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Credit {
    index: usize,
    serial: NonZeroU64,
}

enum SlotState {
    Free,
    Reserved,
    Ready(Terminal),
    Joining,
}

struct Slot {
    serial: Option<NonZeroU64>,
    next: Option<usize>,
    state: SlotState,
}

struct State {
    slots: Arena<Slot>,
    free: Option<usize>,
    first: Option<usize>,
    last: Option<usize>,
    serial: u64,
    joining: bool,
    sealed: bool,
}

impl State {
    fn slot(&self, credit: Credit) -> Result<&Slot> {
        self.slots
            .get(credit.index)
            .filter(|slot| slot.serial == Some(credit.serial))
            .ok_or(EINVAL)
    }

    fn reserve(&mut self) -> Result<Credit> {
        if self.sealed {
            return Err(EBUSY);
        }
        let index = self.free.ok_or(EBUSY)?;
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(EOVERFLOW)?;
        self.serial = serial.get();
        let slot = &mut self.slots[index];
        self.free = slot.next.take();
        slot.serial = Some(serial);
        slot.state = SlotState::Reserved;
        Ok(Credit { index, serial })
    }

    fn release(&mut self, credit: Credit) {
        let slot = &mut self.slots[credit.index];
        slot.serial = None;
        slot.state = SlotState::Free;
        slot.next = self.free;
        self.free = Some(credit.index);
    }

    fn cancel(&mut self, credit: Credit) -> Result {
        if !matches!(self.slot(credit)?.state, SlotState::Reserved) {
            return Err(EBUSY);
        }
        self.release(credit);
        Ok(())
    }

    fn ready(&mut self, terminal: Terminal) -> core::result::Result<(), Terminal> {
        let credit = terminal.charge.credit;
        if !self
            .slot(credit)
            .is_ok_and(|slot| matches!(slot.state, SlotState::Reserved))
        {
            return Err(terminal);
        }
        self.slots[credit.index].state = SlotState::Ready(terminal);
        if let Some(last) = self.last {
            self.slots[last].next = Some(credit.index);
        } else {
            self.first = Some(credit.index);
        }
        self.last = Some(credit.index);
        Ok(())
    }

    fn take(&mut self) -> Result<Option<Terminal>> {
        if self.joining {
            return Err(EBUSY);
        }
        let Some(index) = self.first else {
            return Ok(None);
        };
        let SlotState::Ready(terminal) =
            core::mem::replace(&mut self.slots[index].state, SlotState::Joining)
        else {
            return Err(EIO);
        };
        self.joining = true;
        Ok(Some(terminal))
    }

    fn finish(&mut self, terminal: Terminal) {
        let credit = terminal.charge.credit;
        // Only the single consumer that took the head can reach here.
        // Producers append but cannot reuse a Joining slot.
        if terminal.joined() {
            self.first = self.slots[credit.index].next.take();
            if self.first.is_none() {
                self.last = None;
            }
            self.release(credit);
        } else {
            self.slots[credit.index].state = SlotState::Ready(terminal);
        }
        self.joining = false;
    }
}

/// One original physical boot's terminal slots. The count is explicit
/// backpressure: staging must acquire a credit even if a TCL ring is free.
#[pin_data]
pub(crate) struct Inbox {
    boot: BootIdentity,
    #[pin]
    state: Lock<State, IrqSave>,
}

/// A callback that rejects a foreign owner returns it intact. An invariant
/// failure after unmapping returns the original terminal for fenced recovery.
pub(crate) enum Rejected<T> {
    Physical(T),
    Terminal(Terminal),
}

impl Inbox {
    pub(crate) fn allocate(boot: BootIdentity, count: usize) -> Result<Arc<Self>> {
        if count == 0 {
            return Err(EINVAL);
        }
        let mut index = 0;
        let slots = Arena::allocate(count, || {
            index += 1;
            Slot {
                serial: None,
                next: (index < count).then_some(index),
                state: SlotState::Free,
            }
        })?;
        Arc::pin_init(
            pin_init!(Self {
                boot,
                state <- Lock::new(State {
                    slots, free: Some(0), first: None, last: None, serial: 0,
                    joining: false, sealed: false,
                }, kernel::c_str!("wave7-terminal"), kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(super) fn reserve(&self) -> Result<Credit> {
        self.state.lock().reserve()
    }

    pub(super) fn cancel(&self, credit: Credit) -> Result {
        self.state.lock().cancel(credit)
    }

    fn valid(&self, charge: StationCharge) -> bool {
        charge.boot == self.boot
            && self
                .state
                .lock()
                .slot(charge.credit)
                .is_ok_and(|slot| matches!(slot.state, SlotState::Reserved))
    }

    /// Eligibility is checked before removing the physical cookie owner.
    /// No shared control lock is acquired from the native callback.
    pub(crate) fn eligible<M: Copy>(
        &self,
        owner: &tx_skb::Owner<M>,
        station: impl FnOnce(M) -> Option<StationCharge>,
    ) -> bool {
        station(tx_skb::owner_charge(owner).context).is_some_and(|charge| self.valid(charge))
    }

    /// Actual WBM terminal ownership; intermediate TSO segments do not
    /// consume the original terminal credit.
    pub(crate) fn retired<M: Copy>(
        &self,
        retirement: Retirement<tx_skb::Owner<M>>,
        station: impl FnOnce(M) -> Option<StationCharge>,
    ) -> core::result::Result<bool, Rejected<Retirement<tx_skb::Owner<M>>>> {
        let Some(charge) = station(tx_skb::owner_charge(&retirement.owner).context) else {
            return Err(Rejected::Physical(retirement));
        };
        if !self.valid(charge) || retirement.identity.boot != charge.boot {
            return Err(Rejected::Physical(retirement));
        }
        let retired = tx_skb::complete(retirement).map_err(Rejected::Physical)?;
        let Some(completed) = retired.completed else {
            return Ok(false);
        };
        self.state
            .lock()
            .ready(Terminal::new(completed, charge, false))
            .map_err(Rejected::Terminal)?;
        Ok(true)
    }

    /// Fenced cancellation requires the actual original boot proof before
    /// unmapping. No ACK or successful on-air publication is inferred.
    pub(crate) fn aborted<M: Copy>(
        &self,
        owner: tx_skb::Owner<M>,
        proof: &Quiesced,
        station: impl FnOnce(M) -> Option<StationCharge>,
    ) -> core::result::Result<bool, Rejected<tx_skb::Owner<M>>> {
        let Some(charge) = station(tx_skb::owner_charge(&owner).context) else {
            return Err(Rejected::Physical(owner));
        };
        if !self.valid(charge) || !proof.contains(charge.boot) {
            return Err(Rejected::Physical(owner));
        }
        let retired = tx_skb::aborted(owner, proof).map_err(Rejected::Physical)?;
        let Some(completed) = retired.completed else {
            return Ok(false);
        };
        self.state
            .lock()
            .ready(Terminal::new(completed, charge, true))
            .map_err(Rejected::Terminal)?;
        Ok(true)
    }

    /// Process one original terminal outside the IRQ lock. The callback
    /// routes to the exact retained shared owner and joins scheduler/status.
    /// The original slot stays occupied across errors and cannot be reused.
    pub(crate) fn step(
        &self,
        join: impl FnOnce(&mut Terminal) -> core::result::Result<Option<HostSkb>, Failure>,
    ) -> core::result::Result<bool, Failure> {
        let Some(mut terminal) = self.state.lock().take()? else {
            return Ok(false);
        };
        let result = join(&mut terminal);
        let joined = terminal.joined();
        self.state.lock().finish(terminal);
        // Release no-status skb outside both physical and shared locks.
        drop(result?);
        if !joined {
            return Err(Failure::Ownership);
        }
        Ok(true)
    }

    /// Close new reservations, but continue accepting old physical owners.
    /// The actual group fence and callback join precede the final check.
    pub(crate) fn seal(&self) {
        self.state.lock().sealed = true;
    }

    /// Called only after actual producers have joined and private staging
    /// has been returned. Never wait for the worker while holding HIF/Core.
    pub(crate) fn drained(&self, proof: &Quiesced) -> bool {
        if !proof.contains(self.boot) {
            return false;
        }
        let state = self.state.lock();
        state.sealed
            && !state.joining
            && state
                .slots
                .iter()
                .all(|slot| matches!(slot.state, SlotState::Free))
    }
}
