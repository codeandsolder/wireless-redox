// SPDX-License-Identifier: GPL-2.0-only
//! Group-wide datapath startup barriers after shared RX priming.

use crate::{
    platform_lifecycle::{Inventory, MAX_DEVICES},
    transport::BootIdentity,
};

/// Last globally completed runtime startup step.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Stage {
    /// Local packet ownership and NAPI registrations not yet complete.
    Primed,
    /// All original local workers and masked IRQs are retained.
    Bound,
    /// Every member published its complete LMAC command sequence.
    Published,
    /// All members enabled their NAPI sets and requested initial polls.
    Enabled,
}

impl Stage {
    const fn next(self) -> Option<Self> {
        match self {
            Self::Primed => Some(Self::Bound),
            Self::Bound => Some(Self::Published),
            Self::Published => Some(Self::Enabled),
            Self::Enabled => None,
        }
    }
}

/// Invalid member or out-of-order startup observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Not an original physical boot.
    UnknownBoot,
    /// Duplicate, premature or skipped startup step.
    Stage,
}

/// Fixed physical inventory and per-member runtime receipts.
/// A member cannot publish LMAC before every ring owner is installed;
/// it cannot enable interrupts before every LMAC command is published.
#[derive(Debug)]
pub struct Barrier {
    inventory: Inventory,
    stages: [Stage; MAX_DEVICES],
    complete: Stage,
}

impl Barrier {
    /// Bind one cursor to the original physical inventory.
    #[must_use = "retain the original group startup cursor"]
    pub const fn new(inventory: &Inventory) -> Self {
        Self {
            inventory: *inventory,
            stages: [Stage::Primed; MAX_DEVICES],
            complete: Stage::Primed,
        }
    }

    /// Last completed group-wide barrier.
    #[must_use = "gate progress on the completed group stage"]
    pub const fn stage(&self) -> Stage {
        self.complete
    }

    /// Record the next local step, returning true when it completes the group.
    /// # Errors
    /// Rejects stale boots, duplicates and any attempt to skip a group barrier.
    pub fn observe(&mut self, boot: BootIdentity, stage: Stage) -> Result<bool, Error> {
        let index = usize::from(
            self.inventory
                .device_index(boot)
                .ok_or(Error::UnknownBoot)?,
        );
        if self.complete.next() != Some(stage) || self.stages[index] != self.complete {
            return Err(Error::Stage);
        }
        self.stages[index] = stage;
        let complete = self
            .inventory
            .boots()
            .iter()
            .zip(self.stages)
            .all(|(boot, local)| boot.is_none() || local == stage);
        if complete {
            self.complete = stage;
        }
        Ok(complete)
    }
}
