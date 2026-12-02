// SPDX-License-Identifier: GPL-2.0-only
//! Group-wide shutdown and recovery across every possible DMA producer.
//!
//! The platform serializes this owner with firmware and data-path admission.
//! A firmware OFF response, QRTR disappearance, interrupt masking or timeout
//! is not a hardware DMA fence. The backend must actually establish each
//! barrier; failures preserve all subsequent owners and resources.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::{qmi_host::MAX_CHIPS, transport::BootIdentity};

const CLOSED: usize = 1 << (usize::BITS - 1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionError {
    Closed,
    Exhausted,
}

/// One-way software admission barrier for a single boot. An admitted
/// operation retains its lease until all of its resource access is over.
/// Closing is nonblocking, including from interrupt context; the platform
/// must wait for drainage before claiming that host producers are joined.
#[derive(Debug, Default)]
pub struct Admission {
    state: AtomicUsize,
}

impl Admission {
    #[must_use = "retain the barrier for this boot's complete lifetime"]
    pub const fn new() -> Self {
        Self {
            state: AtomicUsize::new(0),
        }
    }

    /// # Errors
    /// Rejects a permanently closed barrier or exhausted activity count.
    pub fn enter(&self) -> Result<Activity<'_>, AdmissionError> {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & CLOSED != 0 {
                return Err(AdmissionError::Closed);
            }
            if state == CLOSED - 1 {
                return Err(AdmissionError::Exhausted);
            }
            match self.state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Activity(self)),
                Err(current) => state = current,
            }
        }
    }

    /// Permanently refuse new operations. Existing leases can finish.
    pub fn close(&self) {
        self.state.fetch_or(CLOSED, Ordering::AcqRel);
    }

    /// Software admission is closed and all admitted operations returned.
    /// This does not replace callback synchronization or a hardware fence.
    #[must_use = "verify closure and drainage before resource retirement"]
    pub fn drained(&self) -> bool {
        self.state.load(Ordering::Acquire) == CLOSED
    }
}

#[derive(Debug)]
#[must_use = "retain the activity lease through the last resource access"]
pub struct Activity<'a>(&'a Admission);

impl Drop for Activity<'_> {
    fn drop(&mut self) {
        self.0.state.fetch_sub(1, Ordering::Release);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Inventory,
    DuplicateDevice,
    GenerationExhausted,
    NotRetired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shutdown {
    CloseAdmission,
    MaskInterrupts,
    JoinCallbacks,
    StopDma,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Shutdown(Shutdown),
    DrainOwners,
    ReleaseResources,
    Retired,
}

/// Evidence that every member of the physical producer inventory has
/// stopped both host callbacks and device DMA. Never construct from a
/// generation number alone. Borrow it for the old epoch's retirement.
#[derive(Debug)]
pub struct Quiesced {
    boots: [BootIdentity; MAX_CHIPS],
    count: usize,
}

impl Quiesced {
    #[must_use = "verify the original device and boot before releasing ownership"]
    pub fn contains(&self, boot: BootIdentity) -> bool {
        self.boots[..self.count].contains(&boot)
    }
}

/// Synchronous adapter operations. Each successful action is permanent
/// for the old epoch; a failed action can be retried idempotently.
/// No resources may be freed by a shutdown action.
pub trait Ops {
    /// Close all new ingress, mask interrupt producers, join software
    /// activity (including QRTR, BH work, NAPI and retry timers), or
    /// establish a real device DMA fence as requested. The adapter must
    /// also prevent a queued interrupt worker from re-enabling IRQs.
    ///
    /// # Errors
    /// A failed or uncertain hardware/software operation is not a barrier.
    fn shutdown(&mut self, boot: BootIdentity, action: Shutdown) -> Result<(), Self::Error>;

    type Error;

    /// Retire all packet/command/descriptor owners for this member after
    /// every group member is quiesced. Do not free coherent shared
    /// allocations while another member's ownership remains unresolved.
    ///
    /// # Errors
    /// Failed retirement preserves the remaining owners for retry.
    fn drain(&mut self, boot: BootIdentity, proof: &Quiesced) -> Result<(), Self::Error>;

    /// Release retired ring, pointer-table, firmware-memory and platform
    /// resources. All members' packet and command owners have been drained.
    ///
    /// # Errors
    /// Failed resource release is retryable without reopening the epoch.
    fn release(&mut self, boot: BootIdentity, proof: &Quiesced) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    pub boot: BootIdentity,
    pub phase: Phase,
}

#[derive(Debug)]
pub struct Failure<E> {
    pub step: Progress,
    pub reason: E,
}

/// No per-device restart before the complete group's retirement.
/// The inventory must include every `SoC` able to access shared MLO
/// allocations, even if its own service has already disappeared.
#[derive(Debug)]
pub struct Recovery {
    proof: Quiesced,
    index: usize,
    phase: Phase,
}

impl Recovery {
    /// Capture the authoritative physical group inventory. The caller
    /// serializes group invalidation and stops creation of new epochs.
    ///
    /// # Errors
    /// Requires a nonempty bounded inventory of distinct physical devices.
    pub fn new(boots: &[BootIdentity]) -> Result<Self, Error> {
        if boots.is_empty() || boots.len() > MAX_CHIPS {
            return Err(Error::Inventory);
        }
        let first = boots.first().copied().ok_or(Error::Inventory)?;
        let mut inventory = [first; MAX_CHIPS];
        for (index, boot) in boots.iter().enumerate() {
            if boots[..index]
                .iter()
                .any(|previous| previous.device == boot.device)
            {
                return Err(Error::DuplicateDevice);
            }
            inventory[index] = *boot;
        }
        Ok(Self {
            proof: Quiesced {
                boots: inventory,
                count: boots.len(),
            },
            index: 0,
            phase: Phase::Shutdown(Shutdown::CloseAdmission),
        })
    }

    #[must_use = "inspect the current group recovery barrier"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    #[must_use = "drain ownership only after all DMA producers are fenced"]
    pub const fn quiesced(&self) -> Option<&Quiesced> {
        match self.phase {
            Phase::Shutdown(_) => None,
            Phase::DrainOwners | Phase::ReleaseResources | Phase::Retired => Some(&self.proof),
        }
    }

    const fn next_phase(&mut self) {
        self.index = 0;
        self.phase = match self.phase {
            Phase::Shutdown(Shutdown::CloseAdmission) => Phase::Shutdown(Shutdown::MaskInterrupts),
            Phase::Shutdown(Shutdown::MaskInterrupts) => Phase::Shutdown(Shutdown::JoinCallbacks),
            Phase::Shutdown(Shutdown::JoinCallbacks) => Phase::Shutdown(Shutdown::StopDma),
            Phase::Shutdown(Shutdown::StopDma) => Phase::DrainOwners,
            Phase::DrainOwners => Phase::ReleaseResources,
            Phase::ReleaseResources | Phase::Retired => Phase::Retired,
        };
    }

    /// Perform one barrier action on one device. Each barrier covers all
    /// members before the next barrier starts. Failure retains the exact
    /// current step, with no attempt to release subsequent resources.
    ///
    /// # Errors
    /// Returns the failed adapter operation without advancing its cursor.
    pub fn advance<O: Ops>(&mut self, ops: &mut O) -> Result<Option<Progress>, Failure<O::Error>> {
        if self.phase == Phase::Retired {
            return Ok(None);
        }
        let boot = self.proof.boots[self.index];
        let step = Progress {
            boot,
            phase: self.phase,
        };
        let result = match self.phase {
            Phase::Shutdown(action) => ops.shutdown(boot, action),
            Phase::DrainOwners => ops.drain(boot, &self.proof),
            Phase::ReleaseResources => ops.release(boot, &self.proof),
            Phase::Retired => return Ok(None),
        };
        result.map_err(|reason| Failure { step, reason })?;
        self.index += 1;
        if self.index == self.proof.count {
            self.next_phase();
        }
        Ok(Some(step))
    }

    /// Derive the entire new group's boot generations after retirement.
    /// No in-place reactivation of old owners or generation wrap.
    ///
    /// # Errors
    /// Requires complete retirement and a representable next generation for
    /// every member; an exhausted generation prevents the entire restart.
    pub fn restart(self) -> Result<[Option<BootIdentity>; MAX_CHIPS], RestartError> {
        if self.phase != Phase::Retired {
            return Err(RestartError {
                reason: Error::NotRetired,
                recovery: self,
            });
        }
        let mut next = [None; MAX_CHIPS];
        for (old, new) in self.proof.boots[..self.proof.count].iter().zip(&mut next) {
            let Some(generation) = old.generation.checked_add(1) else {
                return Err(RestartError {
                    reason: Error::GenerationExhausted,
                    recovery: self,
                });
            };
            *new = Some(BootIdentity { generation, ..*old });
        }
        Ok(next)
    }
}

#[derive(Debug)]
pub struct RestartError {
    pub reason: Error,
    pub recovery: Recovery,
}
