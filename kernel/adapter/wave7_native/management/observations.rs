// SPDX-License-Identifier: GPL-2.0-only
//! One-shot, identifier-free AP management milestones for a physical boot.

use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub(in super::super::super) enum Stage {
    ManagementRxRejected,
    ManagementRxQueueFull,
    AuthenticationReceived,
    AssociationReceived,
    AuthenticationDelivered,
    AssociationDelivered,
    MlmeRxUnrouted,
    MlmeRxFailed,
    MlmeTxRequested,
    MlmeTxBusy,
    MlmeTxRejected,
    MlmeTxPublished,
    MlmeTxAcked,
    MlmeTxFailed,
    MlmeTxStatusDeliveryFailed,
    ManagementTxCompletionRejected,
    ManagementTxTimedOut,
    StationAssociationRequested,
    StationAssociated,
    StationAssociationFailed,
    AuthorizationRequested,
    StationAuthorized,
    AuthorizationFailed,
}

const DISABLED: u32 = 1 << (u32::BITS - 1);
const _: () = assert!((Stage::AuthorizationFailed as u32) < u32::BITS - 1);

pub(super) struct Observations(AtomicU32);

impl Observations {
    pub(super) const fn new(enabled: bool) -> Self {
        Self(AtomicU32::new(if enabled { 0 } else { DISABLED }))
    }

    /// Marks only the first observation of this stage. The mask carries no
    /// data used by the receive, transmit or station state machines.
    pub(super) fn first(&self, stage: Stage) -> bool {
        let bit = 1 << stage as u32;
        self.0.load(Relaxed) & (DISABLED | bit) == 0 && self.0.fetch_or(bit, Relaxed) & bit == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_are_independent_and_disabled_routes_are_silent() {
        let disabled = Observations::new(false);
        assert!(!disabled.first(Stage::AuthenticationReceived));
        assert!(!disabled.first(Stage::StationAuthorized));

        let active = Observations::new(true);
        assert!(active.first(Stage::AuthenticationReceived));
        assert!(!active.first(Stage::AuthenticationReceived));
        assert!(active.first(Stage::StationAuthorized));
        assert!(!active.first(Stage::StationAuthorized));
    }

    #[test]
    fn simultaneous_publishers_report_a_stage_once() {
        let active = Observations::new(true);
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| active.first(Stage::MlmeTxPublished));
            let second = scope.spawn(|| active.first(Stage::MlmeTxPublished));
            (first.join().unwrap(), second.join().unwrap())
        });
        assert_ne!(first, second);
    }
}
