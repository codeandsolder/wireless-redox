// SPDX-License-Identifier: GPL-2.0-only
//! Event-driven deadline for startup phases with no outstanding command.
//! Command publication, readiness and refill retain their own clocks.

use core::num::NonZeroU32;

/// The actual unsolicited event or cross-member barrier awaited.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Waiting {
    /// Original QRTR service announcement after group activation.
    Service,
    /// Complete original WLFW PHY capability group.
    PeerCapabilities,
    /// Firmware memory request indication.
    MemoryRequest,
    /// Firmware memory-ready indication.
    MemoryReady,
    /// Firmware-ready indication after image transfers.
    FirmwareReady,
    /// All original member cookie tables are programmed.
    CookieTables,
    /// All original member WMI/HTT receipts install the peer registry.
    PeerRegistry,
    /// All original radios successfully completed hardware-group MLO setup.
    MloSetup,
    /// All original radios published their hardware-group READY command.
    MloReady,
    /// All original member pool owners are installed.
    SharedPools,
    /// All original runtime workers are bound.
    RuntimeBound,
    /// All original LMAC commands are published.
    RuntimePublished,
    /// All original member NAPI workers are enabled.
    RuntimeEnabled,
}

/// The exact phase which exceeded its configured monotonic budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Expired {
    /// Current unsatisfied event or barrier.
    pub waiting: Waiting,
    /// Original absolute deadline in milliseconds.
    pub deadline_ms: u64,
}

/// One original startup owner with a stable per-wait deadline.
///
/// Repeated irrelevant packets, wakeups or timer invocations never extend
/// it; only actual phase progress (including leaving and reentering a
/// memory negotiation phase) begins a new budget.
#[derive(Debug)]
pub struct Wait {
    budget_ms: NonZeroU32,
    current: Option<Expired>,
}

impl Wait {
    /// Use the immutable module-selected asynchronous startup budget.
    #[must_use = "retain the returned owner or validated protocol value"]
    pub const fn new(budget_ms: NonZeroU32) -> Self {
        Self {
            budget_ms,
            current: None,
        }
    }

    /// Observe the current unsatisfied wait, or actual phase progress.
    /// # Errors
    /// The same wait is still unsatisfied at its original deadline.
    pub fn observe(&mut self, waiting: Option<Waiting>, now_ms: u64) -> Result<(), Expired> {
        let Some(waiting) = waiting else {
            self.current = None;
            return Ok(());
        };
        if let Some(current) = self.current
            && current.waiting == waiting
        {
            return if now_ms >= current.deadline_ms {
                Err(current)
            } else {
                Ok(())
            };
        }
        self.current = Some(Expired {
            waiting,
            deadline_ms: now_ms.saturating_add(u64::from(self.budget_ms.get())),
        });
        Ok(())
    }

    /// Schedule the original serialized worker, not a separate dispatcher.
    #[must_use = "schedule the actual original worker deadline"]
    pub const fn deadline(&self) -> Option<u64> {
        match self.current {
            Some(current) => Some(current.deadline_ms),
            None => None,
        }
    }
}
