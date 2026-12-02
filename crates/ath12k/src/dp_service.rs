// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 datapath service order and independent NAPI work limits.
//!
//! The reference IPQ5332 and QCN6432 masks differ for the fourth TX
//! completion ring and monitor groups. MSI vector sharing does not change
//! logical group ownership. See downstream patches 701, 731, 753 and 764.

use crate::ce_hw::Chip;

pub const GROUPS: u8 = 12;
pub const DEFAULT_TX_LIMIT: u32 = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Work {
    Tx(u8),
    ReoStatus,
    Exception,
    RxRelease,
    ReoDestination(u8),
    RxMonitor(u8),
    TxMonitor(u8),
    Refill,
}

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidGroup,
    InvalidProgress,
}

/// Actual work, independently from the NAPI return value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    pub packets: u32,
    pub more: bool,
}

pub trait Io {
    type Error;

    /// # Errors
    /// A failed service retains the affected worker's ownership for recovery.
    fn service(&mut self, work: Work, limit: u32) -> Result<Progress, Self::Error>;
}

#[derive(Debug, Eq, PartialEq)]
pub enum Failure<E> {
    Policy(Error),
    Worker { work: Work, reason: E },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub packets: u32,
    pub more: bool,
    pub napi_return: u32,
}

/// Service a logical group once, preserving independent TX work and
/// status progress even under RX saturation. A zero-budget poll never
/// calls RX, monitor, status or refill workers.
///
/// # Errors
/// Invalid worker progress or a failed worker aborts the pass.
pub fn poll<I: Io>(group: Group, budget: u32, io: &mut I) -> Result<Report, Failure<I::Error>> {
    let mut remaining = budget;
    let mut more = false;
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
                more = true;
                continue;
            }
            _ => remaining,
        };
        let progress = io
            .service(work, limit)
            .map_err(|reason| Failure::Worker { work, reason })?;
        match work {
            Work::Tx(_) if progress.packets <= limit => {}
            Work::ReoStatus | Work::Refill if progress.packets == 0 => {}
            Work::Tx(_) | Work::ReoStatus | Work::Refill => {
                return Err(Failure::Policy(Error::InvalidProgress));
            }
            _ => {
                remaining = remaining
                    .checked_sub(progress.packets)
                    .ok_or(Failure::Policy(Error::InvalidProgress))?;
            }
        }
        more |= progress.more;
    }
    let packets = budget - remaining;
    Ok(Report {
        packets,
        more,
        napi_return: if more { budget } else { packets },
    })
}
