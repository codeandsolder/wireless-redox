// SPDX-License-Identifier: GPL-2.0-only
//! One child `UserPD` boot reference per physical WSI member.
//!
//! The target remoteproc core can successfully release a power reference
//! while another user keeps the processor running. Moreover, the Wave 7
//! `UserPD` stop callback can drop a root power reference before returning an
//! error. Repeating an uncertain stop is therefore not a valid recovery
//! strategy. An offline child is a firmware-stop observation, not a fence
//! for autonomous CE, WBM or `PCIe` bus masters.

/// Child processor state observed under the remoteproc mutex.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Processor is offline.
    Offline,
    /// Firmware is running.
    Running,
    /// Firmware has crashed and requires recovery.
    Crashed,
    /// Any other state, including attached or transitioning processors.
    Other,
}

/// A single coherent snapshot of processor state and power references.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Number of active Linux remoteproc power references.
    pub references: u32,
    /// Processor state.
    pub state: State,
}

impl Snapshot {
    const fn offline(self) -> bool {
        self.references == 0 && matches!(self.state, State::Offline)
    }
}

/// Original child processor operations, serialized by the platform owner.
pub trait Io {
    /// Linux or platform operation failure.
    type Error;

    /// Read a consistent state and reference count.
    /// # Errors
    /// The original processor cannot be inspected.
    fn snapshot(&mut self) -> Result<Snapshot, Self::Error>;

    /// Acquire exactly one child power reference.
    /// # Errors
    /// The boot may have partially modified hardware.
    fn boot(&mut self) -> Result<(), Self::Error>;

    /// Release exactly one child power reference.
    /// # Errors
    /// The child or its parent may have partially shut down.
    fn shutdown(&mut self) -> Result<(), Self::Error>;
}

/// Ownership of one child's power reference for one firmware epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// No boot attempted.
    New,
    /// Exactly one successful boot reference belongs to this epoch.
    Held,
    /// The successful shutdown consumed the reference; verify offline.
    Released,
    /// The boot or shutdown failed with potentially partial side effects.
    Uncertain,
    /// The original child was observed offline without owned references.
    Offline,
}

/// Failure to acquire or retire the original child's boot reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Snapshot does not permit the requested operation.
    State(Snapshot),
    /// The epoch cannot boot again or repeat an uncertain operation.
    Phase(Phase),
    /// Snapshot failed without changing the boot reference.
    Observe(E),
    /// Boot failed with uncertain hardware state.
    Boot(E),
    /// Shutdown failed with uncertain hardware state.
    Shutdown(E),
}

/// Stateful owner of the power-reference transition, not a DMA fence.
#[derive(Debug)]
pub struct Power {
    phase: Phase,
}

impl Power {
    /// Construct a never-booted epoch.
    #[must_use = "retain across all startup and recovery operations"]
    pub const fn new() -> Self {
        Self { phase: Phase::New }
    }

    /// Current ownership state.
    #[must_use = "do not discard an uncertain remoteproc reference"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Acquire the exclusively managed child reference once.
    ///
    /// The platform must serialize all child boot/shutdown users, including
    /// any sysfs control, for the lifetime of this owner.
    /// # Errors
    /// Rejects an already active child, uncertain or retired epoch, failed
    /// boot or unsuccessful verification of the running child.
    pub fn start<B: Io>(&mut self, io: &mut B) -> Result<(), Error<B::Error>> {
        match self.phase {
            Phase::New => {
                let snapshot = io.snapshot().map_err(Error::Observe)?;
                if !snapshot.offline() {
                    return Err(Error::State(snapshot));
                }
                self.phase = Phase::Uncertain;
                io.boot().map_err(Error::Boot)?;
                self.phase = Phase::Held;
            }
            Phase::Held => {}
            phase => return Err(Error::Phase(phase)),
        }
        let snapshot = io.snapshot().map_err(Error::Observe)?;
        if snapshot.references != 1 || snapshot.state != State::Running {
            return Err(Error::State(snapshot));
        }
        Ok(())
    }

    /// Release the owned reference and verify the child is offline.
    ///
    /// After a successful release, retries observe state only. After an
    /// unsuccessful release, no repeated shutdown is permitted because
    /// the target `UserPD` callback may already have released its parent.
    /// # Errors
    /// Failed operation, uncertain ownership, or a child not yet offline.
    pub fn stop<B: Io>(&mut self, io: &mut B) -> Result<(), Error<B::Error>> {
        match self.phase {
            Phase::Held => {
                self.phase = Phase::Uncertain;
                io.shutdown().map_err(Error::Shutdown)?;
                self.phase = Phase::Released;
            }
            Phase::New | Phase::Released | Phase::Offline => {}
            phase @ Phase::Uncertain => return Err(Error::Phase(phase)),
        }
        let snapshot = io.snapshot().map_err(Error::Observe)?;
        if !snapshot.offline() {
            return Err(Error::State(snapshot));
        }
        self.phase = Phase::Offline;
        Ok(())
    }
}

impl Default for Power {
    fn default() -> Self {
        Self::new()
    }
}
