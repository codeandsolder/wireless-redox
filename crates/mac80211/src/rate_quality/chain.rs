// SPDX-License-Identifier: GPL-2.0-only
//! Estimated retry-chain accounting, separate from actual attempt evidence.
//!
//! Reference: pinned Linux `net/mac80211/rc80211_minstrel_ht.c`,
//! `minstrel_ht_tx_status`. Try-count times aggregate length is an estimator,
//! not proof of each attempted MPDU or individual acknowledgement.

use super::{Error, Fraction, Rate};
use core::num::{NonZeroU32, NonZeroU64};

/// Reported acknowledgement/aggregation semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ack {
    /// No acknowledgement requested; no success ratio.
    NotRequested,
    /// Aggregated but without aggregate status; no success ratio.
    MissingAggregate,
    /// Actual single packet status.
    Single(bool),
    /// Qualified aggregate lengths, not individual packet ACKs.
    Aggregate {
        /// Original aggregate MPDU count.
        mpdus: NonZeroU32,
        /// Acknowledged MPDUs in aggregate.
        acked: u32,
    },
}

/// One reported rate stage with qualified rate identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stage {
    /// Reported normalized rate.
    pub rate: Rate,
    /// Reported number of tries at this stage.
    pub tries: NonZeroU32,
}

/// Stage estimate only; use actual attempt counts when available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Estimate {
    /// Original rate.
    pub rate: Rate,
    /// Estimated success and attempt counts.
    pub success: Fraction,
}

/// Validated complete rate-chain view. No allocation or per-packet inference.
#[derive(Clone, Debug)]
pub struct Chain<'a> {
    stages: core::slice::Iter<'a, Stage>,
    mpdus: NonZeroU32,
    acked: u32,
}

impl<'a> Chain<'a> {
    /// Normalize a complete sequence of reported stages. No-ACK and missing
    /// aggregate status yield no estimator input, matching Linux.
    ///
    /// # Errors
    /// Invalid rate or aggregate lengths.
    pub fn new(stages: &'a [Stage], ack: Ack) -> Result<Option<Self>, Error> {
        let (mpdus, acked) = match ack {
            Ack::NotRequested | Ack::MissingAggregate => return Ok(None),
            Ack::Single(acked) => (NonZeroU32::MIN, u32::from(acked)),
            Ack::Aggregate { mpdus, acked } => (mpdus, acked),
        };
        if acked > mpdus.get() || stages.iter().any(|stage| !stage.rate.valid()) {
            return Err(Error::Invalid);
        }
        Ok(Some(Self {
            stages: stages.iter(),
            mpdus,
            acked,
        }))
    }

    /// Pool remaining stages of the same rate into a single inferred sample.
    ///
    /// # Errors
    /// Count overflow.
    pub fn estimate_for(&self, rate: Rate) -> Result<Option<Fraction>, Error> {
        let mut sum: Option<Fraction> = None;
        for stage in self.clone().filter(|s| s.rate == rate) {
            sum = Some(match sum {
                None => stage.success,
                Some(previous) => previous.add(stage.success).ok_or(Error::Overflow)?,
            });
        }
        Ok(sum)
    }
}

impl Iterator for Chain<'_> {
    type Item = Estimate;

    fn next(&mut self) -> Option<Self::Item> {
        let stage = self.stages.next()?;
        let attempts = NonZeroU64::from(stage.tries).checked_mul(NonZeroU64::from(self.mpdus))?;
        let acked = if self.stages.len() == 0 {
            self.acked
        } else {
            0
        };
        Some(Estimate {
            rate: stage.rate,
            success: Fraction {
                count: u64::from(acked),
                total: attempts,
            },
        })
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.stages.size_hint()
    }
}

impl ExactSizeIterator for Chain<'_> {}
impl core::iter::FusedIterator for Chain<'_> {}
