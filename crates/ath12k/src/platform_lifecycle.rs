// SPDX-License-Identifier: GPL-2.0-only
//! Group-wide shutdown and recovery across every possible DMA producer.
//!
//! The platform serializes this owner with firmware and data-path admission.
//! A firmware OFF response, QRTR disappearance, interrupt masking or timeout
//! is not a hardware DMA fence. The backend must actually establish each
//! barrier; failures preserve all subsequent owners and resources.

use core::{
    ops::Deref,
    sync::atomic::{AtomicUsize, Ordering},
};

use crate::{platform_group::DiagnosticAdmission, qmi_host::MAX_CHIPS, transport::BootIdentity};

const CLOSED: usize = 1 << (usize::BITS - 1);
const PAUSED: usize = 1 << (usize::BITS - 2);
const CRASHED: usize = 1 << (usize::BITS - 3);
const NON_ADMITTING: usize = CLOSED | PAUSED;

/// Failure to acquire a software activity lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionError {
    /// Admission is paused or permanently closed.
    Closed,
    /// The concurrent activity counter cannot represent another lease.
    Exhausted,
}

/// Software admission barrier for a single boot.
///
/// An admitted operation retains its lease until all resource access is over.
/// Terminal close is permanent; only an explicit owned pause can resume.
/// Both are nonblocking, including from interrupt context. Neither
/// establishes callback synchronization or a hardware fence.
#[derive(Debug, Default)]
pub struct Admission {
    state: AtomicUsize,
}

impl Admission {
    /// Construct an open admission barrier with no admitted operations.
    #[must_use = "retain the barrier for this boot's complete lifetime"]
    pub const fn new() -> Self {
        Self {
            state: AtomicUsize::new(0),
        }
    }

    /// # Errors
    /// Rejects a paused or permanently closed barrier or exhausted activity count.
    pub fn enter(&self) -> Result<Activity<'_>, AdmissionError> {
        self.acquire()?;
        Ok(Activity(self))
    }

    /// Retain the original admission owner across process callbacks.
    /// The owner must dereference to a stable allocation, such as an Arc.
    /// A changed dereference target is never allowed to release a different
    /// barrier (the original barrier would remain closed and undrained).
    ///
    /// # Errors
    /// Rejects a paused or permanently closed barrier or exhausted activity count.
    pub fn enter_owned<A: Deref<Target = Self>>(
        owner: A,
    ) -> Result<OwnedActivity<A>, AdmissionError> {
        let admission = &*owner;
        admission.acquire()?;
        let identity = core::ptr::from_ref(admission).addr();
        Ok(OwnedActivity { owner, identity })
    }

    /// Admit an operation whose original owner can wake a paused producer
    /// when its final activity returns. A borrowed owner avoids a reference
    /// count on the hot path; an owned reference spans queued preparation.
    ///
    /// # Errors
    /// Rejects paused or closed admission, or an exhausted counter.
    pub fn enter_notified<A: AsRef<Self> + DrainWake>(
        owner: A,
    ) -> Result<NotifiedActivity<A>, AdmissionError> {
        let admission = owner.as_ref();
        admission.acquire()?;
        let identity = core::ptr::from_ref(admission).addr();
        Ok(NotifiedActivity { owner, identity })
    }

    fn acquire(&self) -> Result<(), AdmissionError> {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & NON_ADMITTING != 0 {
                return Err(AdmissionError::Closed);
            }
            if state == CRASHED - 1 {
                return Err(AdmissionError::Exhausted);
            }
            match self.state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(current) => state = current,
            }
        }
    }

    /// Pause the original admission owner without closing its boot.
    /// Existing leases may complete. The unique token never implicitly
    /// resumes on drop; terminal close always defeats a later resume.
    ///
    /// # Errors
    /// Rejects a prior pause or permanent close.
    pub fn pause_owned<A: Deref<Target = Self>>(owner: A) -> Result<OwnedPause<A>, PauseError> {
        let admission = &*owner;
        let mut state = admission.state.load(Ordering::Acquire);
        loop {
            if state & CLOSED != 0 {
                return Err(PauseError::Closed);
            }
            if state & PAUSED != 0 {
                return Err(PauseError::AlreadyPaused);
            }
            match admission.state.compare_exchange_weak(
                state,
                state | PAUSED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let identity = core::ptr::from_ref(admission).addr();
                    return Ok(OwnedPause { owner, identity });
                }
                Err(current) => state = current,
            }
        }
    }

    /// Permanently refuse new operations. Existing leases can finish.
    pub fn close(&self) {
        self.state.fetch_or(CLOSED, Ordering::AcqRel);
    }

    /// Close for a reported crash of an original firmware processor.
    /// The crash remains visible to terminal CE paths that may run after
    /// an orderly software close. This operation is IRQ-safe.
    pub(crate) fn report_crash(&self) {
        self.state.fetch_or(CLOSED | CRASHED, Ordering::AcqRel);
    }

    /// Whether an original firmware processor has reported a crash.
    #[must_use = "reject new MMIO for the faulted firmware epoch"]
    pub fn crashed(&self) -> bool {
        self.state.load(Ordering::Acquire) & CRASHED != 0
    }

    /// Whether a new operation may be admitted. This observation alone
    /// does not reserve a lease or replace producer serialization.
    #[must_use = "reject new operations after closure"]
    pub fn is_open(&self) -> bool {
        self.state.load(Ordering::Acquire) & NON_ADMITTING == 0
    }

    /// Software admission is closed and all admitted operations returned.
    /// This does not replace callback synchronization or a hardware fence.
    #[must_use = "verify closure and drainage before resource retirement"]
    pub fn drained(&self) -> bool {
        self.state.load(Ordering::Acquire) & !(PAUSED | CRASHED) == CLOSED
    }
}

/// Lease for one admitted operation, released on drop.
#[derive(Debug)]
#[must_use = "retain the activity lease through the last resource access"]
pub struct Activity<'a>(&'a Admission);

impl Drop for Activity<'_> {
    fn drop(&mut self) {
        self.0.state.fetch_sub(1, Ordering::Release);
    }
}

/// Activity retaining a reference-counted original barrier. Staging may
/// move between process calls without borrowing a runtime lock or creating
/// a self-referential owner.
#[derive(Debug)]
#[must_use = "retain through the last access to the original resources"]
pub struct OwnedActivity<A: Deref<Target = Admission>> {
    owner: A,
    identity: usize,
}

impl<A: Deref<Target = Admission>> Drop for OwnedActivity<A> {
    fn drop(&mut self) {
        let admission = &*self.owner;
        if core::ptr::from_ref(admission).addr() == self.identity {
            admission.state.fetch_sub(1, Ordering::Release);
        }
    }
}

/// Queue the original serialized recovery worker when the final admitted
/// activity returns during a reversible pause. Implementations must not
/// wait for that worker or access the producer's resources.
pub trait DrainWake {
    /// Notify the original pause consumer.
    fn wake_drained(&self);
}

impl<T: DrainWake + ?Sized> DrainWake for &T {
    fn wake_drained(&self) {
        T::wake_drained(self);
    }
}

/// A producer activity that wakes exactly on the last return during
/// a reversible pause.
///
/// The owner must retain the original stable barrier.
/// The pause consumer must install its notification before pausing and
/// check its token for already-drained admission.
#[derive(Debug)]
#[must_use = "retain through the last access to the original resources"]
pub struct NotifiedActivity<A: AsRef<Admission> + DrainWake> {
    owner: A,
    identity: usize,
}

impl<A: AsRef<Admission> + DrainWake> Drop for NotifiedActivity<A> {
    fn drop(&mut self) {
        let admission = self.owner.as_ref();
        if core::ptr::from_ref(admission).addr() == self.identity
            && admission.state.fetch_sub(1, Ordering::AcqRel) == (PAUSED | 1)
        {
            self.owner.wake_drained();
        }
    }
}

/// A reversible pause is distinct from terminal boot retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PauseError {
    /// Terminal close has won; this boot cannot resume.
    Closed,
    /// Another unique pause already owns the barrier.
    AlreadyPaused,
    /// Original admitted activity has not yet returned.
    Busy,
    /// The retained owner no longer dereferences to the original barrier.
    ForeignOwner,
}

/// Unique pause of the original admission allocation. Dropping the token
/// does not reopen it; a terminal close still permits permanent drainage.
#[derive(Debug)]
#[must_use = "retain through quiescence and explicit same-boot resume"]
pub struct OwnedPause<A: Deref<Target = Admission>> {
    owner: A,
    identity: usize,
}

impl<A: Deref<Target = Admission>> OwnedPause<A> {
    /// Whether this exact original software pause has drained.
    /// This does not establish a DMA fence or callback join.
    #[must_use = "require all original software owners to retire"]
    pub fn drained(&self) -> bool {
        let admission = &*self.owner;
        core::ptr::from_ref(admission).addr() == self.identity
            && admission.state.load(Ordering::Acquire) == PAUSED
    }

    /// Resume the original same-boot owner only after its activity drains.
    /// Call after the real recovery operation has restored its resources.
    ///
    /// # Errors
    /// A busy or terminally closed barrier retains the original pause.
    pub fn resume(self) -> Result<(), (PauseError, Self)> {
        let admission = &*self.owner;
        if core::ptr::from_ref(admission).addr() != self.identity {
            return Err((PauseError::ForeignOwner, self));
        }
        match admission
            .state
            .compare_exchange(PAUSED, 0, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(state) => {
                let reason = if state & CLOSED != 0 {
                    PauseError::Closed
                } else {
                    PauseError::Busy
                };
                Err((reason, self))
            }
        }
    }
}

/// Ordinary upper runtime publication is deferred during the original
/// paired UMAC handshake.
///
/// This cursor is serialized by the group runtime
/// lock, independently of the still-live terminal CE/WLFW admission.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RuntimeRecovery {
    /// Ordinary upper runtime passes may run.
    #[default]
    Open,
    /// Firmware recovery has started; only original recovery traffic runs.
    Paused,
    /// Host resources are restored; final firmware ACK clearance is pending.
    Restored,
}

impl RuntimeRecovery {
    /// Close ordinary runtime before consuming the original initiation.
    ///
    /// # Errors
    /// Rejects overlapping recovery.
    pub fn pause(&mut self) -> Result<(), PauseError> {
        if *self != Self::Open {
            return Err(PauseError::AlreadyPaused);
        }
        *self = Self::Paused;
        Ok(())
    }

    /// The original paired post-reset-complete host operation succeeded.
    ///
    /// # Errors
    /// Rejects missing or duplicate pause.
    pub fn restored(&mut self) -> Result<(), PauseError> {
        if *self != Self::Paused {
            return Err(PauseError::ForeignOwner);
        }
        *self = Self::Restored;
        Ok(())
    }

    /// Reopen only after both firmware members consumed the final ACKs.
    ///
    /// # Errors
    /// Rejects incomplete host restoration.
    pub fn complete(&mut self) -> Result<(), PauseError> {
        if *self != Self::Restored {
            return Err(PauseError::Busy);
        }
        *self = Self::Open;
        Ok(())
    }

    /// Ordinary runtime work is eligible only in the open phase.
    #[must_use = "respect current runtime admission"]
    pub const fn open(self) -> bool {
        matches!(self, Self::Open)
    }
}

/// Physical WSI device slots; distinct from the eight REO source-link indices.
pub const MAX_DEVICES: usize = MAX_CHIPS;

/// Complete physical producer inventory, preserving sparse descriptor indices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inventory {
    boots: [Option<BootIdentity>; MAX_DEVICES],
}

impl Inventory {
    /// Validate the complete physical group before any controller starts.
    /// # Errors
    /// Empty inventory, duplicate physical devices or unsupported group size.
    pub fn new(boots: &[Option<BootIdentity>; MAX_DEVICES]) -> Result<Self, Error> {
        let count = boots.iter().flatten().count();
        if count == 0 {
            return Err(Error::Inventory);
        }
        for (index, boot) in boots.iter().enumerate() {
            if boot.is_some_and(|boot| {
                boots[..index]
                    .iter()
                    .flatten()
                    .any(|other| other.device == boot.device)
            }) {
                return Err(Error::DuplicateDevice);
            }
        }
        Ok(Self { boots: *boots })
    }

    /// The fixed descriptor-index assignment, including unpopulated slots.
    #[must_use = "preserve descriptor device indices throughout recovery"]
    pub const fn boots(&self) -> &[Option<BootIdentity>; MAX_DEVICES] {
        &self.boots
    }

    /// Verify that the exact physical boot belongs to the inventory.
    #[must_use = "reject producers belonging to a different group or epoch"]
    pub fn contains(&self, boot: BootIdentity) -> bool {
        self.boots.contains(&Some(boot))
    }

    /// Return the stable descriptor-device index of this exact physical boot.
    #[must_use = "use the original descriptor index, not the discovery order"]
    pub fn device_index(&self, boot: BootIdentity) -> Option<u8> {
        self.boots
            .iter()
            .position(|entry| *entry == Some(boot))
            .and_then(|index| u8::try_from(index).ok())
    }

    fn successor(&self) -> Result<Self, Error> {
        let mut next = *self;
        for boot in next.boots.iter_mut().flatten() {
            boot.generation = boot
                .generation
                .checked_add(1)
                .ok_or(Error::GenerationExhausted)?;
        }
        Ok(next)
    }
}

/// Invalid physical inventory or impossible recovery transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Empty inventory or too many physical producers.
    Inventory,
    /// Two entries name the same physical producer.
    DuplicateDevice,
    /// A physical boot generation cannot advance without wrapping.
    GenerationExhausted,
    /// Resource release has not completed for every physical producer.
    NotRetired,
    /// A startup attempt already selected and consumed its lifetime.
    StartupConsumed,
}

/// Ordered shutdown barriers, each completed across all physical members.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shutdown {
    /// Permanently refuse new operations.
    CloseAdmission,
    /// Disable interrupt producers without permitting a deferred unmask.
    MaskInterrupts,
    /// Join all software callbacks and admitted operations.
    JoinCallbacks,
    /// Stop the original firmware execution owner, independently of DMA.
    StopFirmware,
}

/// Physical barriers that must retain and inspect the entire original
/// group together. A local register stop is not a group DMA fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GroupShutdown {
    /// Hold powered producers while all necessary registers remain accessible.
    HaltPoweredDma,
    /// Establish the complete held physical fence after firmware shutdown.
    StopDma,
}

/// Current barrier in whole-group recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Close and fence all physical producers.
    Shutdown(Shutdown),
    /// A physical barrier spanning the entire original inventory.
    GroupShutdown(GroupShutdown),
    /// Join submission workers and return private staging leases.
    JoinProducers,
    /// Join shared callback consumers after all physical callbacks stop.
    JoinGroupCallbacks,
    /// Drain per-device packet, descriptor and command owners.
    DrainOwners,
    /// Drain shared station, key and peer authorities after every device.
    DrainGroup,
    /// Release resources only after all device and group ownership is drained.
    ReleaseResources,
    /// Every producer's resources have been released.
    Retired,
    /// The successor boot inventory has already been issued.
    Restarted,
}

/// Evidence that every member of the physical producer inventory has
/// stopped both host callbacks and device DMA. Never construct from a
/// generation number alone. Borrow it for the old epoch's retirement.
#[derive(Debug)]
pub struct Quiesced {
    inventory: Inventory,
}

impl Quiesced {
    /// Whether this fence covers the exact physical boot.
    #[must_use = "verify the original device and boot before releasing ownership"]
    pub fn contains(&self, boot: BootIdentity) -> bool {
        self.inventory.contains(boot)
    }

    /// Exact inventory covered by the fence, including device indices.
    #[must_use = "compare the entire physical group before retiring shared owners"]
    pub const fn inventory(&self) -> &Inventory {
        &self.inventory
    }
}

/// Proof that every physical producer is fenced and every per-device
/// packet, descriptor and command owner has drained.
///
/// Shared group owners may now be retired; this is not yet a
/// resource-release or restart proof.
#[derive(Debug)]
pub struct DevicesDrained<'a>(&'a Quiesced);

impl DevicesDrained<'_> {
    /// Complete producer fence underlying this owner-drain barrier.
    #[must_use = "verify the exact group before draining shared ownership"]
    pub const fn quiesced(&self) -> &Quiesced {
        self.0
    }
}

/// Evidence that every device and shared group owner has drained.
#[derive(Debug)]
pub struct GroupDrained<'a>(&'a Quiesced);

impl GroupDrained<'_> {
    /// Physical fence retained for hardware resource release.
    #[must_use = "release only resources belonging to this fenced group"]
    pub const fn quiesced(&self) -> &Quiesced {
        self.0
    }
}

/// Evidence of complete device and shared-owner retirement and resource
/// release, with the exact successor boot inventory derived without wrap.
#[derive(Debug)]
pub struct Restart {
    old: Inventory,
    next: Inventory,
}

impl Restart {
    /// Old group covered by all recovery barriers.
    #[must_use = "match the old physical inventory before restarting"]
    pub const fn old(&self) -> &Inventory {
        &self.old
    }

    /// New inventory with the original descriptor indices and advanced epochs.
    #[must_use = "bind all replacement controllers to this inventory"]
    pub const fn next(&self) -> &Inventory {
        &self.next
    }
}

/// Synchronous adapter operations. Each successful action is permanent
/// for the old epoch; a failed action can be retried idempotently.
/// No resources may be freed by a shutdown action.
pub trait Ops {
    /// Close all new ingress, mask interrupt producers, join software
    /// activity (including QRTR, BH work, NAPI and retry timers), stop
    /// or stop firmware execution as requested. The adapter must
    /// also prevent a queued interrupt worker from re-enabling IRQs.
    ///
    /// # Errors
    /// A failed or uncertain hardware/software operation is not a barrier.
    fn shutdown(&mut self, boot: BootIdentity, action: Shutdown) -> Result<(), Self::Error>;

    /// Join upper submission workers before physical callback drainage.
    /// # Errors
    /// Private DMA staging or unfinished submissions prevent advancement.
    fn join_producers(&mut self) -> Result<(), Self::Error>;

    /// Join shared callback consumers after physical callbacks have joined.
    /// # Errors
    /// Outstanding callbacks prevent advancement.
    fn join_group_callbacks(&mut self) -> Result<(), Self::Error>;

    /// Execute a physical barrier across the exact original group,
    /// retaining all members and previous stop progress across retries.
    ///
    /// # Errors
    /// A failed or uncertain member blocks the entire group barrier.
    fn shutdown_group(
        &mut self,
        inventory: &Inventory,
        action: GroupShutdown,
    ) -> Result<(), Self::Error>;

    /// Error returned by a failed platform barrier.
    type Error;

    /// Retire all packet/command/descriptor owners for this member after
    /// every group member is quiesced. Do not free coherent shared
    /// allocations while another member's ownership remains unresolved.
    ///
    /// # Errors
    /// Failed retirement preserves the remaining owners for retry.
    fn drain(&mut self, boot: BootIdentity, proof: &Quiesced) -> Result<(), Self::Error>;

    /// Retire shared station, key and peer ownership exactly once after
    /// every per-device owner drained. This includes shared software reorder
    /// and replay state. The proof cannot be produced during per-device drain.
    /// # Errors
    /// Failure blocks every resource release and retains the group barrier.
    fn drain_group(&mut self, proof: &DevicesDrained<'_>) -> Result<(), Self::Error>;

    /// Release retired ring, pointer-table, firmware-memory and platform
    /// resources. All per-device and group owners have been drained.
    ///
    /// # Errors
    /// Failed resource release is retryable without reopening the epoch.
    fn release(&mut self, boot: BootIdentity, proof: &GroupDrained<'_>) -> Result<(), Self::Error>;
}

/// Exact barrier action completed, or awaiting retry after failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Per-device barrier operation.
    Device {
        /// Physical producer being processed.
        boot: BootIdentity,
        /// Barrier phase.
        phase: Phase,
    },
    /// Group-wide barrier, independent of any one producer.
    Group {
        /// Exact barrier phase.
        phase: Phase,
    },
}

/// Failed barrier action and backend error.
#[derive(Debug)]
pub struct Failure<E> {
    /// Exact action retained for retry.
    pub step: Progress,
    /// Backend failure.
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
    retain_until_power_loss: bool,
}

impl Recovery {
    /// Capture the validated physical group inventory. The caller serializes
    /// group invalidation and stops creation of new epochs.
    #[must_use = "retain the recovery owner until every barrier completes"]
    pub const fn new(inventory: &Inventory) -> Self {
        Self {
            proof: Quiesced {
                inventory: *inventory,
            },
            index: 0,
            phase: Phase::Shutdown(Shutdown::CloseAdmission),
            retain_until_power_loss: false,
        }
    }

    /// Exact physical inventory retained through shutdown and restart.
    #[must_use = "use the same inventory for every ownership barrier"]
    pub const fn inventory(&self) -> &Inventory {
        self.proof.inventory()
    }

    /// Current recovery barrier.
    #[must_use = "inspect the current group recovery barrier"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Producer fence, available only after all physical shutdown actions.
    #[must_use = "drain ownership only after all DMA producers are fenced"]
    pub const fn quiesced(&self) -> Option<&Quiesced> {
        match self.phase {
            Phase::Shutdown(_)
            | Phase::GroupShutdown(_)
            | Phase::JoinProducers
            | Phase::JoinGroupCallbacks => None,
            Phase::DrainOwners
            | Phase::DrainGroup
            | Phase::ReleaseResources
            | Phase::Retired
            | Phase::Restarted => Some(&self.proof),
        }
    }

    /// Proof for shared-owner retirement, unavailable during device drainage.
    #[must_use = "shared owners require every device owner to be drained"]
    pub const fn devices_drained(&self) -> Option<DevicesDrained<'_>> {
        match self.phase {
            Phase::DrainGroup | Phase::ReleaseResources | Phase::Retired | Phase::Restarted => {
                Some(DevicesDrained(&self.proof))
            }
            Phase::Shutdown(_)
            | Phase::GroupShutdown(_)
            | Phase::JoinProducers
            | Phase::JoinGroupCallbacks
            | Phase::DrainOwners => None,
        }
    }

    const fn next_phase(&mut self) {
        self.index = 0;
        self.phase = match self.phase {
            Phase::Shutdown(Shutdown::CloseAdmission) => Phase::Shutdown(Shutdown::MaskInterrupts),
            Phase::Shutdown(Shutdown::MaskInterrupts) => Phase::JoinProducers,
            Phase::JoinProducers => Phase::Shutdown(Shutdown::JoinCallbacks),
            Phase::Shutdown(Shutdown::JoinCallbacks) => Phase::JoinGroupCallbacks,
            Phase::JoinGroupCallbacks => Phase::GroupShutdown(GroupShutdown::HaltPoweredDma),
            Phase::GroupShutdown(GroupShutdown::HaltPoweredDma) => {
                Phase::Shutdown(Shutdown::StopFirmware)
            }
            Phase::Shutdown(Shutdown::StopFirmware) => Phase::GroupShutdown(GroupShutdown::StopDma),
            Phase::GroupShutdown(GroupShutdown::StopDma) => Phase::DrainOwners,
            Phase::DrainOwners => Phase::DrainGroup,
            Phase::DrainGroup => Phase::ReleaseResources,
            Phase::ReleaseResources | Phase::Retired => Phase::Retired,
            Phase::Restarted => Phase::Restarted,
        };
    }

    /// Perform one barrier action on one device. Each barrier covers all
    /// members before the next barrier starts. Failure retains the exact
    /// current step, with no attempt to release subsequent resources.
    ///
    /// # Errors
    /// Returns the failed adapter operation without advancing its cursor.
    pub fn advance<O: Ops>(&mut self, ops: &mut O) -> Result<Option<Progress>, Failure<O::Error>> {
        if matches!(self.phase, Phase::Retired | Phase::Restarted)
            || (self.retain_until_power_loss
                && self.phase == Phase::GroupShutdown(GroupShutdown::HaltPoweredDma))
        {
            return Ok(None);
        }
        let group = match self.phase {
            Phase::JoinProducers => Some(ops.join_producers()),
            Phase::JoinGroupCallbacks => Some(ops.join_group_callbacks()),
            Phase::GroupShutdown(action) => {
                Some(ops.shutdown_group(self.proof.inventory(), action))
            }
            Phase::DrainGroup => Some(ops.drain_group(&DevicesDrained(&self.proof))),
            _ => None,
        };
        if let Some(result) = group {
            let step = Progress::Group { phase: self.phase };
            result.map_err(|reason| Failure { step, reason })?;
            self.next_phase();
            return Ok(Some(step));
        }
        // The validated inventory is nonempty. Advance over sparse descriptor
        // indices without changing their meaning in the replacement epoch.
        let Some((index, boot)) = self
            .proof
            .inventory
            .boots
            .iter()
            .copied()
            .enumerate()
            .skip(self.index)
            .find_map(|(index, boot)| boot.map(|boot| (index, boot)))
        else {
            return Ok(None);
        };
        let step = Progress::Device {
            boot,
            phase: self.phase,
        };
        let result = match self.phase {
            Phase::Shutdown(action) => ops.shutdown(boot, action),
            Phase::DrainOwners => ops.drain(boot, &self.proof),
            Phase::ReleaseResources => ops.release(boot, &GroupDrained(&self.proof)),
            Phase::GroupShutdown(_)
            | Phase::JoinProducers
            | Phase::JoinGroupCallbacks
            | Phase::DrainGroup
            | Phase::Retired
            | Phase::Restarted => return Ok(None),
        };
        result.map_err(|reason| Failure { step, reason })?;
        self.index = index + 1;
        if self.proof.inventory.boots[self.index..]
            .iter()
            .all(Option::is_none)
        {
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
    pub fn restart(&mut self) -> Result<Restart, Error> {
        if self.phase != Phase::Retired {
            return Err(Error::NotRetired);
        }
        let next = self.proof.inventory.successor()?;
        self.phase = Phase::Restarted;
        Ok(Restart {
            old: self.proof.inventory,
            next,
        })
    }
}

/// Concrete boot-qualified device owner used by the group recovery driver.
///
/// A backend must retain its actual resources through partial startup and
/// failed shutdown. Successful operations are permanent; retries must be
/// idempotent. No DMA resource is released by `shutdown` or `drain`.
pub trait DeviceOps {
    /// Backend failure, also used by the shared group owner.
    type Error;

    /// Original physical boot of the device and all its resources.
    fn boot(&self) -> BootIdentity;

    /// Perform the specified real shutdown operation on this device.
    /// # Errors
    /// Failure prevents the group from advancing to the next barrier.
    fn shutdown(&mut self, action: Shutdown) -> Result<(), Self::Error>;

    /// Execute the exact physical group barrier over the original retained
    /// devices in their original sparse inventory positions. Never substitute
    /// local independent success for paired physical quiescence.
    ///
    /// # Errors
    /// Failed barrier preserves the original member owners for retry.
    fn shutdown_group(
        inventory: &Inventory,
        devices: &mut [Option<Self>; MAX_DEVICES],
        action: GroupShutdown,
    ) -> Result<(), Self::Error>
    where
        Self: Sized;

    /// Retire local packet and command owners; retain the armed allocations.
    /// # Errors
    /// Outstanding device ownership or failed retirement.
    fn drain(&mut self, proof: &Quiesced) -> Result<(), Self::Error>;

    /// Release local allocations after all shared owners have drained.
    /// # Errors
    /// Outstanding references or failed resource release.
    fn release(&mut self, proof: &GroupDrained<'_>) -> Result<(), Self::Error>;
}

/// A diagnostic operation on the original joined physical group. It
/// cannot complete a physical shutdown barrier or issue a retirement proof.
pub trait ParkedDiagnostic: DeviceOps {
    /// Exercise the original retained members after all software producers
    /// and callbacks have joined, without stopping firmware or releasing DMA.
    /// # Errors
    /// A failed diagnostic is terminal for this cold-boot epoch.
    fn diagnose_powered_group(
        inventory: &Inventory,
        devices: &mut [Option<Self>; MAX_DEVICES],
    ) -> Result<(), Self::Error>
    where
        Self: Sized;
}

/// Optional live preparatory stage of a cold-only diagnostic.
///
/// Shared
/// upper submission has closed and joined, but device command completion
/// callbacks remain live. This stage cannot issue a quiescence proof.
pub trait LiveDiagnostic: ParkedDiagnostic {
    /// Exercise the exact original group before device admission closes.
    /// # Errors
    /// A failed operation consumes the entire diagnostic attempt.
    fn prepare_live_group(
        inventory: &Inventory,
        devices: &mut [Option<Self>; MAX_DEVICES],
    ) -> Result<(), Self::Error>
    where
        Self: Sized;
}

/// Failure of the one-shot cold-only diagnostic admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticError<E> {
    /// Startup did not complete or software retirement has not parked.
    NotParked,
    /// The readiness receipt describes another boot inventory.
    Foreign,
    /// This retained epoch already attempted its diagnostic.
    Consumed,
    /// Original retained backend reported a failure.
    Backend(E),
}

/// Concrete owner of resources and callback producers shared by the group.
pub trait SharedOps {
    /// Backend failure, matching the device owner error.
    type Error;

    /// Complete original physical inventory of shared ownership.
    fn inventory(&self) -> &Inventory;

    /// Close shared admission before closing any individual producer.
    /// # Errors
    /// Failure retains the close barrier.
    fn close(&mut self) -> Result<(), Self::Error>;

    /// Join upper submission workers and return private staging leases.
    /// No terminal DMA completion may be required: those owners remain
    /// retained until physical callbacks or the eventual hardware fence.
    /// # Errors
    /// Pending submission work blocks the physical callback join.
    fn join_producers(&mut self) -> Result<(), Self::Error>;

    /// Join shared callback producers after every device callback has joined.
    /// # Errors
    /// Remaining shared activity blocks DMA fencing.
    fn join(&mut self) -> Result<(), Self::Error>;

    /// Drain shared packet, key, station and peer ownership.
    /// # Errors
    /// Remaining ownership blocks release of every resource.
    fn drain(&mut self, proof: &DevicesDrained<'_>) -> Result<(), Self::Error>;

    /// Release shared hardware resources before the physical bindings go away.
    /// # Errors
    /// Remaining shared resource references block device release.
    fn release(&mut self, proof: &GroupDrained<'_>) -> Result<(), Self::Error>;
}

/// One startup barrier across the complete original group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupStage {
    /// Check every child and the shared physical root before exposure.
    Preflight,
    /// Retain the original resources before any external publication.
    Retain,
    /// Publish all original service lookups before booting firmware.
    Connect,
    /// Start every original firmware execution owner.
    Boot,
}

/// Device operations before the first recovery barrier.
pub trait StartupDevice: DeviceOps {
    /// Verify this original private member without publication.
    /// # Errors
    /// The original device is not ready to start.
    fn preflight(&mut self) -> Result<(), Self::Error>;
    /// Retain resources across all possible partial publication outcomes.
    /// # Errors
    /// The private owner cannot enter the exposed state.
    fn retain(&mut self) -> Result<(), Self::Error>;
    /// Open the exact original service registration.
    /// # Errors
    /// Service publication failed.
    fn connect(&mut self) -> Result<(), Self::Error>;
    /// Start the exact original physical firmware owner.
    /// # Errors
    /// Firmware start failed or has uncertain effects.
    fn boot_firmware(&mut self) -> Result<(), Self::Error>;
    /// Cancel only the original preboot registrations, after the shared
    /// firmware ingress gate has permanently closed without ever opening.
    /// No physical fence or DMA retirement proof is issued by this path.
    /// The operation must be retry-safe, even after partial retention.
    /// # Errors
    /// Original callback join or private-resource rollback failed.
    fn cancel_unbooted(&mut self) -> Result<(), Self::Error>;
}

/// Shared resource transition before any physical member is exposed.
pub trait StartupShared: SharedOps {
    /// Retain the group across every subsequent partial startup outcome.
    /// # Errors
    /// The group cannot enter the exposed state.
    fn retain(&mut self) -> Result<(), Self::Error>;
    /// Open firmware ingress for the entire original group immediately
    /// before the first physical boot. A successful call is irreversible.
    /// # Errors
    /// Gate could not be opened; an error must leave ingress unopened.
    fn activate_firmware(&mut self) -> Result<(), Self::Error>;
    /// Permanently close the original preboot gate. A backend must reject
    /// this path if firmware ingress ever opened.
    /// # Errors
    /// Firmware admission was opened or closure failed.
    fn close_unbooted(&mut self) -> Result<(), Self::Error>;
    /// Verify that all original preboot registrations have joined, without
    /// issuing a physical fence. Private upper owners may then drop normally.
    /// # Errors
    /// Original registration or exposure remains.
    fn cancel_unbooted(&mut self) -> Result<(), Self::Error>;
}

/// First failed startup barrier. A failed attempt can only recover.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupFailure<E> {
    /// An earlier startup or recovery already consumed this attempt.
    Consumed,
    /// Startup admission was closed or the lease counter exhausted.
    /// No subsequent startup operation was admitted.
    Admission(AdmissionError),
    /// Shared resource retention failed.
    Shared(E),
    /// The original firmware ingress gate could not be opened.
    Activate(E),
    /// Exact member and stage that failed.
    Device {
        /// Original physical boot.
        boot: BootIdentity,
        /// Original startup barrier.
        stage: StartupStage,
        /// Backend failure.
        reason: E,
    },
}

/// Error from binding or operating an owned recovery group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnedError<E> {
    /// Missing, stale or incorrectly indexed device or shared inventory.
    Inventory,
    /// Error from a concrete device or shared operation.
    Backend(E),
}

#[derive(Debug)]
struct BoundOps<D, G> {
    devices: [Option<D>; MAX_DEVICES],
    shared: G,
    inventory: Inventory,
    closed: bool,
    producers_joined: bool,
    released: bool,
}

impl<D: DeviceOps, G: SharedOps<Error = D::Error>> BoundOps<D, G> {
    fn close_shared(&mut self) -> Result<(), OwnedError<D::Error>> {
        if !self.closed {
            self.shared.close().map_err(OwnedError::Backend)?;
            self.closed = true;
        }
        Ok(())
    }

    fn join_shared_producers(&mut self) -> Result<(), OwnedError<D::Error>> {
        if !self.producers_joined {
            self.shared.join_producers().map_err(OwnedError::Backend)?;
            self.producers_joined = true;
        }
        Ok(())
    }

    fn device(&mut self, boot: BootIdentity) -> Result<&mut D, OwnedError<D::Error>> {
        let index = self
            .inventory
            .device_index(boot)
            .ok_or(OwnedError::Inventory)?;
        self.devices[usize::from(index)]
            .as_mut()
            .ok_or(OwnedError::Inventory)
    }
}

impl<D: DeviceOps, G: SharedOps<Error = D::Error>> Ops for BoundOps<D, G> {
    type Error = OwnedError<D::Error>;

    fn shutdown(&mut self, boot: BootIdentity, action: Shutdown) -> Result<(), Self::Error> {
        if action == Shutdown::CloseAdmission {
            self.close_shared()?;
        }
        self.device(boot)?
            .shutdown(action)
            .map_err(OwnedError::Backend)
    }

    fn join_producers(&mut self) -> Result<(), Self::Error> {
        self.join_shared_producers()
    }

    fn join_group_callbacks(&mut self) -> Result<(), Self::Error> {
        self.shared.join().map_err(OwnedError::Backend)
    }

    fn shutdown_group(
        &mut self,
        inventory: &Inventory,
        action: GroupShutdown,
    ) -> Result<(), Self::Error> {
        if inventory != &self.inventory {
            return Err(OwnedError::Inventory);
        }
        D::shutdown_group(inventory, &mut self.devices, action).map_err(OwnedError::Backend)
    }

    fn drain(&mut self, boot: BootIdentity, proof: &Quiesced) -> Result<(), Self::Error> {
        self.device(boot)?.drain(proof).map_err(OwnedError::Backend)
    }

    fn drain_group(&mut self, proof: &DevicesDrained<'_>) -> Result<(), Self::Error> {
        self.shared.drain(proof).map_err(OwnedError::Backend)
    }

    fn release(&mut self, boot: BootIdentity, proof: &GroupDrained<'_>) -> Result<(), Self::Error> {
        if !self.released {
            self.shared.release(proof).map_err(OwnedError::Backend)?;
            self.released = true;
        }
        self.device(boot)?
            .release(proof)
            .map_err(OwnedError::Backend)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Startup {
    PrivateReady,
    PrivateConsumed,
    RetainedUnbooted,
    Retained,
}

/// Recovery owner that retains the actual device and shared resources.
///
/// The group cannot dispatch a barrier to a different backend on retry.
/// All constructors preflight the inventory before transferring any owner.
#[derive(Debug)]
pub struct OwnedRecovery<D, G> {
    startup: Startup,
    startup_completed: bool,
    live_diagnostic_consumed: bool,
    diagnostic_consumed: bool,
    recovery: Recovery,
    ops: BoundOps<D, G>,
}

impl<D: DeviceOps, G: SharedOps<Error = D::Error>> OwnedRecovery<D, G> {
    /// Bind exactly the expected physical and shared owners.
    /// # Errors
    /// Missing or mismatched owners leave both input slots intact.
    pub fn new(
        inventory: &Inventory,
        devices: &mut Option<[Option<D>; MAX_DEVICES]>,
        shared: &mut Option<G>,
    ) -> Result<Self, OwnedError<D::Error>> {
        let input = devices.as_ref().ok_or(OwnedError::Inventory)?;
        let group = shared.as_ref().ok_or(OwnedError::Inventory)?;
        if group.inventory() != inventory
            || input
                .iter()
                .zip(inventory.boots())
                .any(|(device, boot)| device.as_ref().map(DeviceOps::boot) != *boot)
        {
            return Err(OwnedError::Inventory);
        }
        let devices = devices.take().ok_or(OwnedError::Inventory)?;
        let shared = shared.take().ok_or(OwnedError::Inventory)?;
        Ok(Self {
            recovery: Recovery::new(inventory),
            startup: Startup::PrivateReady,
            startup_completed: false,
            live_diagnostic_consumed: false,
            diagnostic_consumed: false,
            ops: BoundOps {
                devices,
                shared,
                inventory: *inventory,
                closed: false,
                producers_joined: false,
                released: false,
            },
        })
    }

    /// Current ordered recovery barrier.
    #[must_use = "do not construct replacement owners before retirement"]
    pub const fn phase(&self) -> Phase {
        self.recovery.phase()
    }

    /// No retention was attempted, or all preboot registrations have
    /// been cancelled successfully. A failed retention or rollback must
    /// keep the original recovery owner.
    #[must_use = "discard only a provably private group"]
    pub const fn is_private(&self) -> bool {
        matches!(
            self.startup,
            Startup::PrivateReady | Startup::PrivateConsumed
        )
    }

    /// Select a permanent cold-boot-only lifetime before any startup
    /// attempt. Software closure and join remain real operations; the
    /// recovery cursor can never enter powered DMA retirement or issue
    /// a quiescence/restart proof for this group.
    ///
    /// # Errors
    /// Startup was already attempted.
    pub fn retain_until_power_loss(&mut self) -> Result<(), Error> {
        if self.startup != Startup::PrivateReady {
            return Err(Error::StartupConsumed);
        }
        self.recovery.retain_until_power_loss = true;
        Ok(())
    }

    /// Advance the original bound backend exactly one step.
    /// # Errors
    /// Retains all original owners and the failed barrier cursor.
    pub fn advance(&mut self) -> Result<Option<Progress>, Failure<OwnedError<D::Error>>> {
        self.startup = Startup::Retained;
        self.recovery.advance(&mut self.ops)
    }

    /// Borrow the original runtime owners without moving or replacing any
    /// DMA resource. Same-boot recovery uses this path, not terminal restart.
    /// The caller serializes the operation with shutdown and binding removal.
    ///
    /// # Errors
    /// The original startup has not completed or shutdown has begun.
    pub fn with_live<R>(
        &self,
        operation: impl FnOnce(&Inventory, &[Option<D>; MAX_DEVICES], &G) -> R,
    ) -> Result<R, Error> {
        if !self.startup_completed
            || self.phase() != Phase::Shutdown(Shutdown::CloseAdmission)
            || self.ops.closed
            || self.ops.producers_joined
            || self.live_diagnostic_consumed
            || self.diagnostic_consumed
        {
            return Err(Error::StartupConsumed);
        }
        Ok(operation(
            &self.ops.inventory,
            &self.ops.devices,
            &self.ops.shared,
        ))
    }

    /// Issue the exact successor and borrow the original retired shared
    /// owner. A caller can retain its peer generation authority without
    /// moving the entire old recovery graph onto a kernel stack.
    ///
    /// # Errors
    /// Requires complete retirement and a representable successor epoch.
    /// On failure the original group remains unchanged.
    pub fn restart(&mut self) -> Result<(Restart, &G), Error> {
        let restart = self.recovery.restart()?;
        Ok((restart, &self.ops.shared))
    }
}

impl<D: LiveDiagnostic, G: SharedOps<Error = D::Error>> OwnedRecovery<D, G> {
    /// Execute the one-shot live preparation on a complete cold-only group.
    ///
    /// The original shared upper gate closes and its submission producers
    /// join first. Device callback admission remains live until ordinary
    /// parking advances. This does not advance the physical cursor.
    /// A failure consumes both live and parked diagnostic permission,
    /// but the ordinary software park can still close every owner.
    ///
    /// # Errors
    /// Foreign or already consumed admission, incomplete startup, incorrect
    /// phase, or an original shared/backend failure.
    pub fn prepare_live_diagnostic(
        &mut self,
        admission: &DiagnosticAdmission,
    ) -> Result<(), DiagnosticError<D::Error>> {
        if admission.inventory() != &self.ops.inventory {
            return Err(DiagnosticError::Foreign);
        }
        if !self.startup_completed
            || !self.recovery.retain_until_power_loss
            || self.phase() != Phase::Shutdown(Shutdown::CloseAdmission)
        {
            return Err(DiagnosticError::NotParked);
        }
        if self.live_diagnostic_consumed || self.diagnostic_consumed {
            return Err(DiagnosticError::Consumed);
        }
        self.live_diagnostic_consumed = true;
        let result = (|| {
            self.ops.close_shared()?;
            self.ops.join_shared_producers()?;
            D::prepare_live_group(&self.ops.inventory, &mut self.ops.devices)
                .map_err(OwnedError::Backend)
        })();
        if result.is_err() {
            self.diagnostic_consumed = true;
        }
        result.map_err(|error| match error {
            OwnedError::Backend(error) => DiagnosticError::Backend(error),
            OwnedError::Inventory => DiagnosticError::Foreign,
        })
    }
}

impl<D: ParkedDiagnostic, G: SharedOps<Error = D::Error>> OwnedRecovery<D, G> {
    /// Exercise the exact original members once, only at the retained
    /// powered barrier after successful startup and software callback join.
    /// The readiness receipt covers every original member in this inventory.
    /// No result advances the recovery phase or grants a retirement proof.
    ///
    /// # Errors
    /// Non-cold lifetime, incomplete startup/join, repeated attempt, or
    /// the first backend failure. A backend failure consumes the attempt.
    pub fn diagnose_parked(
        &mut self,
        admission: &DiagnosticAdmission,
    ) -> Result<(), DiagnosticError<D::Error>> {
        if admission.inventory() != &self.ops.inventory {
            return Err(DiagnosticError::Foreign);
        }
        if !self.startup_completed
            || !self.recovery.retain_until_power_loss
            || self.phase() != Phase::GroupShutdown(GroupShutdown::HaltPoweredDma)
        {
            return Err(DiagnosticError::NotParked);
        }
        if self.diagnostic_consumed {
            return Err(DiagnosticError::Consumed);
        }
        self.diagnostic_consumed = true;
        D::diagnose_powered_group(&self.ops.inventory, &mut self.ops.devices)
            .map_err(DiagnosticError::Backend)
    }
}

impl<D: StartupDevice, G: StartupShared<Error = D::Error>> OwnedRecovery<D, G> {
    /// Cancel a startup that never attempted to open firmware ingress.
    /// The shared gate closes before joining any member; a failed step
    /// retains the original group for retry. This is not a DMA fence and
    /// does not advance the physical recovery cursor.
    /// # Errors
    /// Original preboot closure, join or rollback failed.
    pub fn cancel_unbooted(&mut self) -> Result<bool, OwnedError<D::Error>> {
        match self.startup {
            Startup::PrivateReady | Startup::PrivateConsumed => {
                self.startup = Startup::PrivateConsumed;
                return Ok(true);
            }
            Startup::Retained => return Ok(false),
            Startup::RetainedUnbooted if self.recovery.retain_until_power_loss => return Ok(false),
            Startup::RetainedUnbooted => (),
        }
        self.ops
            .shared
            .close_unbooted()
            .map_err(OwnedError::Backend)?;
        for device in self.ops.devices.iter_mut().flatten() {
            device.cancel_unbooted().map_err(OwnedError::Backend)?;
        }
        self.ops
            .shared
            .cancel_unbooted()
            .map_err(OwnedError::Backend)?;
        self.startup = Startup::PrivateConsumed;
        Ok(true)
    }

    /// Start the complete original group exactly once. Every stage covers
    /// every member before the next stage begins. The group already owns
    /// recovery, so even a failed partial startup retains the exact backend.
    ///
    /// The original binding coordinator owns the admission gate through
    /// startup and unbind. Closing it prevents admission of any subsequent
    /// stage or member operation; an already admitted blocking operation
    /// may finish. Join the startup worker before advancing recovery.
    /// Successful return does not supersede concurrent binding invalidation.
    ///
    /// # Errors
    /// Consumed attempt, closed admission or the first failing startup action.
    pub fn start_once(&mut self, admission: &Admission) -> Result<(), StartupFailure<D::Error>> {
        if self.startup != Startup::PrivateReady {
            return Err(StartupFailure::Consumed);
        }
        self.startup = Startup::PrivateConsumed;
        for stage in [
            StartupStage::Preflight,
            StartupStage::Retain,
            StartupStage::Connect,
            StartupStage::Boot,
        ] {
            if stage == StartupStage::Retain {
                let _activity = admission.enter().map_err(StartupFailure::Admission)?;
                self.startup = Startup::RetainedUnbooted;
                self.ops.shared.retain().map_err(StartupFailure::Shared)?;
            }
            if stage == StartupStage::Boot {
                let _activity = admission.enter().map_err(StartupFailure::Admission)?;
                self.ops
                    .shared
                    .activate_firmware()
                    .map_err(StartupFailure::Activate)?;
                self.startup = Startup::Retained;
            }
            for device in self.ops.devices.iter_mut().flatten() {
                let _activity = admission.enter().map_err(StartupFailure::Admission)?;
                let boot = device.boot();
                let result = match stage {
                    StartupStage::Preflight => device.preflight(),
                    StartupStage::Retain => device.retain(),
                    StartupStage::Connect => device.connect(),
                    StartupStage::Boot => device.boot_firmware(),
                };
                result.map_err(|reason| StartupFailure::Device {
                    boot,
                    stage,
                    reason,
                })?;
            }
        }
        // Detect cancellation during the final blocking member operation too.
        let _activity = admission.enter().map_err(StartupFailure::Admission)?;
        self.startup_completed = true;
        Ok(())
    }
}
