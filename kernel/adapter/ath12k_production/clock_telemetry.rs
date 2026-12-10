// SPDX-License-Identifier: GPL-2.0-only
//! Process-owned storage for one qualified physical timing stream.
//!
//! The native composition binds the original boot and independently
//! qualified clock domains. Start the window and fit mappings outside
//! ingress/CE locks; the ordered callback only admits copied observations.
//! A new boot owns a new window. No additional transport or clock source.

use kernel::{alloc::AllocError, prelude::*};
use wireless_ath12k::clock_telemetry::{
    self, Binding, Correction, Observation, OffsetTracker, ReceivedOffset, TqmReferenceBinding,
    TqmReferenceObservation, TqmReferencePolicy, TqmReferenceRead, TqmReferenceTracker,
};
use wireless_mac80211::clock_correlation::{Limits, Mapping, Slot, Workspace};

struct Slots(KVVec<Slot>);

impl AsRef<[Slot]> for Slots {
    fn as_ref(&self) -> &[Slot] {
        self.0.as_slice()
    }
}

impl AsMut<[Slot]> for Slots {
    fn as_mut(&mut self) -> &mut [Slot] {
        self.0.as_mut_slice()
    }
}

#[derive(Debug)]
pub(crate) enum AllocateError {
    Allocation(AllocError),
    Timing(clock_telemetry::Error),
}

impl From<AllocError> for AllocateError {
    fn from(value: AllocError) -> Self {
        Self::Allocation(value)
    }
}

impl From<clock_telemetry::Error> for AllocateError {
    fn from(value: clock_telemetry::Error) -> Self {
        Self::Timing(value)
    }
}

/// A bounded estimator and preallocated pairwise fitting scratch.
/// No allocation occurs when admitting a report or fitting the window.
pub(crate) struct OffsetWindow {
    tracker: OffsetTracker<Slots>,
    workspace: KVVec<Workspace>,
}

impl OffsetWindow {
    /// Start from an already qualified original report in process context.
    /// The composition chooses its independently established bounds,
    /// sample capacity and clock incarnations; no implicit defaults.
    pub(crate) fn allocate(
        binding: Binding,
        received: ReceivedOffset,
        correction: Correction,
        limits: Limits,
        capacity: usize,
    ) -> core::result::Result<Self, AllocateError> {
        let required = OffsetTracker::<Slots>::required_workspace(capacity)?;
        let mut slots = KVVec::with_capacity(capacity, GFP_KERNEL)?;
        slots.resize(capacity, Slot::EMPTY, GFP_KERNEL)?;
        let tracker = OffsetTracker::new(binding, received, correction, limits, Slots(slots))?;
        let mut workspace = KVVec::with_capacity(required, GFP_KERNEL)?;
        workspace.resize(required, Workspace::EMPTY, GFP_KERNEL)?;
        Ok(Self { tracker, workspace })
    }

    /// Admit the original typed MloOffset event outside the HTC lock.
    /// No duplicate synchronization interrupt adds another constraint.
    /// Other events remain owned by the original protocol dispatcher.
    pub(crate) fn observe(
        &mut self,
        received: ReceivedOffset,
        correction: Correction,
    ) -> core::result::Result<Option<Observation>, clock_telemetry::Error> {
        self.tracker.push(received, correction)
    }

    /// Fit in process context without holding the ingress/CE locks.
    pub(crate) fn fit(&mut self) -> core::result::Result<Mapping, clock_telemetry::Error> {
        self.tracker.fit(self.workspace.as_mut_slice())
    }
}

/// Original device-reference window with all estimator storage allocated
/// in process context. No independent hardware owner or callback thread.
pub(crate) struct ReferenceWindow {
    tracker: TqmReferenceTracker<Slots>,
    workspace: KVVec<Workspace>,
}

impl ReferenceWindow {
    /// Start a fresh qualified source incarnation from the original read.
    pub(crate) fn allocate(
        binding: TqmReferenceBinding,
        reading: TqmReferenceRead,
        policy: TqmReferencePolicy,
        limits: Limits,
        capacity: usize,
    ) -> core::result::Result<Self, AllocateError> {
        let required = TqmReferenceTracker::<Slots>::required_workspace(capacity)?;
        let mut slots = KVVec::with_capacity(capacity, GFP_KERNEL)?;
        slots.resize(capacity, Slot::EMPTY, GFP_KERNEL)?;
        let tracker = TqmReferenceTracker::new(binding, reading, policy, limits, Slots(slots))?;
        let mut workspace = KVVec::with_capacity(required, GFP_KERNEL)?;
        workspace.resize(required, Workspace::EMPTY, GFP_KERNEL)?;
        Ok(Self { tracker, workspace })
    }

    pub(crate) fn binding(&self) -> TqmReferenceBinding {
        self.tracker.binding()
    }

    /// The original HIF owner has returned a copied, boot-qualified read.
    /// No allocation or hardware access occurs while extending the counter.
    pub(crate) fn observe(
        &mut self,
        reading: TqmReferenceRead,
    ) -> core::result::Result<Option<TqmReferenceObservation>, clock_telemetry::Error> {
        self.tracker.push(reading)
    }

    /// Fit outside HIF, CE and ingress locks.
    pub(crate) fn fit(&mut self) -> core::result::Result<Mapping, clock_telemetry::Error> {
        self.tracker.fit(self.workspace.as_mut_slice())
    }
}
