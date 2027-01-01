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

/// Coherent child/root state while both original remoteproc locks are held.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PairSnapshot {
    /// Original child processor.
    pub child: Snapshot,
    /// Original shared root processor.
    pub root: Snapshot,
    /// Linux child crash counter.
    pub child_crashes: u32,
    /// Linux shared-root crash counter.
    pub root_crashes: u32,
}

/// A powered peripheral operation could not be tied to the original epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EpochError {
    /// Either processor has incompatible state or reference ownership.
    State,
    /// A reported crash invalidated the original processor epoch.
    Changed,
}

/// Crash-counter baseline captured before the first group boot.
///
/// The original processor references must remain exclusively managed.
/// These counters detect Linux-reported crashes, not arbitrary hardware
/// faults or an out-of-contract external power transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Epoch {
    child_crashes: u32,
    root_crashes: u32,
}

impl Epoch {
    /// Capture the initial child and root counters before either is started.
    ///
    /// # Errors
    /// Requires both original processors offline with zero power references.
    pub const fn prepare(pair: PairSnapshot) -> Result<Self, EpochError> {
        if !pair.child.offline() || !pair.root.offline() {
            return Err(EpochError::State);
        }
        Ok(Self {
            child_crashes: pair.child_crashes,
            root_crashes: pair.root_crashes,
        })
    }

    /// Check the same original epoch under the paired processor locks.
    ///
    /// # Errors
    /// Rejects unowned, stopped or crashed processors, and a changed
    /// crash count even if Linux has already restarted the processor.
    pub const fn powered(self, pair: PairSnapshot) -> Result<(), EpochError> {
        if pair.child_crashes != self.child_crashes || pair.root_crashes != self.root_crashes {
            return Err(EpochError::Changed);
        }
        if pair.child.references != 1
            || !matches!(pair.child.state, State::Running)
            || pair.root.references == 0
            || !matches!(pair.root.state, State::Running)
        {
            return Err(EpochError::State);
        }
        Ok(())
    }

    /// Verify both original members under a common root transition lock.
    ///
    /// # Errors
    /// Requires exactly two owned child references to the original root
    /// and rejects a recovered, unowned or independently stopped member.
    /// The caller verifies the two child handles are distinct and actually
    /// share the same root object.
    pub fn powered_group(epochs: [Self; 2], pairs: [PairSnapshot; 2]) -> Result<(), EpochError> {
        Self::retirement_group(epochs, pairs, [false; 2])
    }

    /// Check the exact original pair before and after each owned child stop.
    ///
    /// A stopped child must be offline with zero references; the shared
    /// root retains exactly one reference per child not yet stopped. A
    /// changed crash counter is not an orderly stop. This is execution
    /// retirement only, not a DMA fence or transaction drain.
    /// # Errors
    /// Inconsistent state, unexpected references, or an invalidated epoch.
    pub fn retirement_group(
        epochs: [Self; 2],
        pairs: [PairSnapshot; 2],
        stopped: [bool; 2],
    ) -> Result<(), EpochError> {
        let remaining = 2 - u32::from(stopped[0]) - u32::from(stopped[1]);
        let root = Snapshot {
            references: remaining,
            state: if remaining == 0 {
                State::Offline
            } else {
                State::Running
            },
        };
        for ((epoch, pair), stopped) in epochs.into_iter().zip(pairs).zip(stopped) {
            if pair.child_crashes != epoch.child_crashes || pair.root_crashes != epoch.root_crashes
            {
                return Err(EpochError::Changed);
            }
            let expected = Snapshot {
                references: u32::from(!stopped),
                state: if stopped {
                    State::Offline
                } else {
                    State::Running
                },
            };
            if pair.child != expected || pair.root != root {
                return Err(EpochError::State);
            }
        }
        if pairs[0].root_crashes != pairs[1].root_crashes {
            return Err(EpochError::State);
        }
        Ok(())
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

/// Root subsystem restart notification for the shared Q6 processor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootEvent {
    /// Root startup has begun.
    BeforePowerup,
    /// Root startup completed.
    AfterPowerup,
    /// Root shutdown has begun, including crash recovery.
    BeforeShutdown,
    /// Root shutdown completed.
    AfterShutdown,
}

/// One-shot notification gate tied to one original physical boot. A
/// recovered root does not revive its old child firmware epoch.
#[derive(Debug)]
pub struct RootWatch {
    boot: crate::transport::BootIdentity,
    state: core::sync::atomic::AtomicU8,
}

impl RootWatch {
    const NEW: u8 = 0;
    const ARMED: u8 = 1;
    const INVALIDATED: u8 = 2;
    const CLOSED: u8 = 4;
    const CRASHED: u8 = 8;

    /// Allocate a private, initially inactive root watcher.
    #[must_use = "retain through notifier unregister and callback join"]
    pub const fn new(boot: crate::transport::BootIdentity) -> Self {
        Self {
            boot,
            state: core::sync::atomic::AtomicU8::new(Self::NEW),
        }
    }

    /// Arm before registering with the root notifier chain. An invalidated
    /// or closed watcher cannot be reused for a new hardware epoch.
    #[must_use = "registration requires a fresh watcher"]
    pub fn arm(&self) -> bool {
        use core::sync::atomic::Ordering;
        self.state
            .compare_exchange(Self::NEW, Self::ARMED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Disarm before joining the notifier chain and before intentionally
    /// stopping firmware. The recovery owner closes group admission.
    pub fn close(&self) {
        use core::sync::atomic::Ordering;
        self.state.fetch_or(Self::CLOSED, Ordering::AcqRel);
    }

    /// A shutdown invalidated this epoch, including a notification that
    /// arrived after scheduling was closed but before unregister joined.
    #[must_use = "reject a shutdown-invalidated original processor epoch"]
    pub fn invalidated(&self) -> bool {
        use core::sync::atomic::Ordering;
        self.state.load(Ordering::Acquire) & Self::INVALIDATED != 0
    }

    /// Record the provider's report about an original processor. A crash
    /// is terminal even if SSR has already queued ordinary retirement or
    /// scheduling has closed while an atomic callback remains registered.
    #[must_use = "queue terminal retirement for the returned boot"]
    pub fn crash(
        &self,
        admission: &crate::platform_lifecycle::Admission,
    ) -> Option<crate::transport::BootIdentity> {
        use core::sync::atomic::Ordering;
        // ARMED never clears. A callback can still mark a real crash during
        // close, but disarming suppresses new retirement work.
        if self.state.load(Ordering::Acquire) & Self::ARMED == 0 {
            return None;
        }
        admission.report_crash();
        let prior = self
            .state
            .fetch_or(Self::CRASHED | Self::INVALIDATED, Ordering::AcqRel);
        (prior & (Self::CLOSED | Self::CRASHED) == 0).then_some(self.boot)
    }

    /// A shutdown event invalidates the original epoch exactly once.
    /// Root powerup is not evidence that the old child remains valid.
    #[must_use = "schedule process-context recovery for the returned boot"]
    pub fn notify(
        &self,
        event: RootEvent,
        admission: &crate::platform_lifecycle::Admission,
    ) -> Option<crate::transport::BootIdentity> {
        use core::sync::atomic::Ordering;
        if !matches!(event, RootEvent::BeforeShutdown | RootEvent::AfterShutdown) {
            return None;
        }
        let prior = self
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state & Self::ARMED != 0 && state & Self::INVALIDATED == 0)
                    .then_some(state | Self::INVALIDATED)
            })
            .ok()?;
        if prior & Self::CLOSED != 0 {
            return None;
        }
        admission.close();
        Some(self.boot)
    }
}
