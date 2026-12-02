// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 datapath service order and independent NAPI work limits.
//!
//! The reference IPQ5332 and QCN6432 masks differ for the fourth TX
//! completion ring and monitor groups. MSI vector sharing does not change
//! logical group ownership. See downstream patches 701, 731, 753 and 764.

use crate::ce_hw::Chip;

/// Number of logical interrupt groups in the Wave 7 mask profile.
pub const GROUPS: u8 = 12;
/// TX completion limit for a zero-RX-budget NAPI pass.
pub const DEFAULT_TX_LIMIT: u32 = 64;

/// One bounded physical datapath service operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Work {
    /// Retire TX completions for the logical transmit ring.
    Tx(u8),
    /// Retire correlated REO command status records.
    ReoStatus,
    /// Service REO exceptions, including coherent link chains.
    Exception,
    /// Service WBM receive release records.
    RxRelease,
    /// Consume receive completions for the logical REO destination.
    ReoDestination(u8),
    /// Service a physical RX monitor group.
    RxMonitor(u8),
    /// Service a physical TX monitor group.
    TxMonitor(u8),
    /// Settle receive refill debt for the original device.
    Refill,
}

/// Validated logical service group for one physical chip.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Group {
    chip: Chip,
    index: u8,
}

impl Group {
    /// # Errors
    /// Rejects a logical group outside the hardware mask domain.
    pub const fn new(chip: Chip, index: u8) -> Result<Self, Error> {
        if index >= GROUPS {
            return Err(Error::InvalidGroup);
        }
        Ok(Self { chip, index })
    }

    /// Index in the chip-specific group mask.
    #[must_use = "bind the callback to its original logical interrupt group"]
    pub const fn index(self) -> u8 {
        self.index
    }

    /// Chip controlling the group's physical service layout.
    #[must_use = "use the physical chip's own datapath service layout"]
    pub const fn chip(self) -> Chip {
        self.chip
    }

    /// The status ring precedes budget-consuming RX (patch 764).
    /// Monitor groups are retained as explicit work, not silently ignored.
    /// Both chips also settle originating-device refill debt after data RX.
    #[must_use = "visit only the work selected by the hardware group"]
    pub fn work(self) -> impl Iterator<Item = Work> {
        let tx = match (self.chip, self.index) {
            (_, index @ 0..=2) => Some(Work::Tx(index)),
            (Chip::Ipq5332, 3) | (Chip::Qcn6432, 11) => Some(Work::Tx(3)),
            _ => None,
        };
        let common = self.index == 3;
        let reo = match self.index {
            index @ 4..=7 => Some(Work::ReoDestination(index - 4)),
            _ => None,
        };
        let monitor = match (self.chip, self.index) {
            (_, 8) => Some(Work::RxMonitor(0)),
            (Chip::Qcn6432, index @ 9..=10) => Some(Work::RxMonitor(index - 8)),
            _ => None,
        };
        let tx_monitor = match self.index {
            index @ 0..=1 => Some(Work::TxMonitor(index)),
            _ => None,
        };
        [
            tx,
            common.then_some(Work::ReoStatus),
            common.then_some(Work::Exception),
            common.then_some(Work::RxRelease),
            reo,
            monitor,
            tx_monitor,
            (common || reo.is_some()).then_some(Work::Refill),
        ]
        .into_iter()
        .flatten()
    }
}

/// Service group or reported progress validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Logical interrupt group index is out of range.
    InvalidGroup,
    /// Worker reported progress outside its assigned budget.
    InvalidProgress,
}

/// Immediate work and process-context retries are distinct. A deferred
/// exception or allocation must not monopolize softirq through repolling.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub enum Pending {
    /// No known service work remains.
    #[default]
    Idle,
    /// Another bounded immediate poll is required.
    Immediate,
    /// Process-context work must finish before the next poll.
    Deferred,
}

/// Actual work, independently from the NAPI return value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    /// Number of actual packets or records processed by the worker.
    pub packets: u32,
    /// Scheduling debt remaining after this service operation.
    pub pending: Pending,
}

/// Failed service retaining its completed prefix.
#[derive(Debug, Eq, PartialEq)]
pub struct WorkError<E> {
    /// Actual progress completed before the fault.
    pub packets: u32,
    /// Original worker failure.
    pub reason: E,
}

/// Platform service interface for a bounded logical group pass.
pub trait Io {
    /// Original worker failure type.
    type Error;

    /// # Errors
    /// A failed service retains the affected worker's ownership for recovery.
    fn service(&mut self, work: Work, limit: u32) -> Result<Progress, WorkError<Self::Error>>;
}

/// Failure recorded during a bounded group service pass.
#[derive(Debug, Eq, PartialEq)]
pub enum Failure<E> {
    /// Native group or budget policy violation.
    Policy(Error),
    /// Platform worker failed after its completed prefix.
    Worker {
        /// Logical operation that failed.
        work: Work,
        /// Original worker failure.
        reason: E,
    },
}

/// Complete accounting and scheduling report of one group service pass.
#[derive(Debug, Eq, PartialEq)]
pub struct Report<E> {
    /// RX packet budget actually consumed by the pass.
    pub packets: u32,
    /// Strongest scheduling requirement of the serviced workers.
    pub pending: Pending,
    /// First policy or worker fault, if any.
    pub fault: Option<Failure<E>>,
}

impl<E> Report<E> {
    /// Translate actual service progress and failure into the native IRQ decision.
    #[must_use = "translate the actual pass into a native scheduling decision"]
    pub const fn disposition(&self) -> crate::dp_irq::Disposition {
        use crate::dp_irq::Disposition;
        if self.fault.is_some() {
            Disposition::Fault
        } else {
            match self.pending {
                Pending::Idle => Disposition::Rearm,
                Pending::Immediate => Disposition::Repoll,
                Pending::Deferred => Disposition::Defer,
            }
        }
    }
}

/// Service a logical group once, preserving independent TX work and
/// status progress even under RX saturation.
///
/// A zero-budget poll never
/// calls RX, monitor, status or refill workers. A fault preserves the
/// actual work completed by the preceding workers.
#[must_use = "return actual RX work and scheduling disposition"]
pub fn poll<I: Io>(group: Group, budget: u32, io: &mut I) -> Report<I::Error> {
    let mut remaining = budget;
    let mut pending = Pending::Idle;
    let mut fault = None;
    for work in group.work() {
        let limit = match work {
            Work::Tx(_) => {
                if budget == 0 {
                    DEFAULT_TX_LIMIT
                } else {
                    budget
                }
            }
            _ if budget == 0 => continue,
            Work::ReoStatus | Work::Refill => budget,
            _ if remaining == 0 => {
                pending = pending.max(Pending::Immediate);
                continue;
            }
            _ => remaining,
        };
        let (progress, failure) = match io.service(work, limit) {
            Ok(progress) => (progress, None),
            Err(error) => (
                Progress {
                    packets: error.packets,
                    pending: Pending::Idle,
                },
                Some(error.reason),
            ),
        };
        match work {
            Work::Tx(_) if progress.packets <= limit => {}
            Work::ReoStatus | Work::Refill if progress.packets == 0 => {}
            Work::Tx(_) | Work::ReoStatus | Work::Refill => {
                fault = Some(Failure::Policy(Error::InvalidProgress));
                break;
            }
            _ => {
                let Some(next) = remaining.checked_sub(progress.packets) else {
                    fault = Some(Failure::Policy(Error::InvalidProgress));
                    break;
                };
                remaining = next;
            }
        }
        pending = pending.max(progress.pending);
        if let Some(reason) = failure {
            fault = Some(Failure::Worker { work, reason });
            break;
        }
    }
    Report {
        packets: budget - remaining,
        pending,
        fault,
    }
}
