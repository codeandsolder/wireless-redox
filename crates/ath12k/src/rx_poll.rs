// SPDX-License-Identifier: GPL-2.0-only
//! Separate RX descriptor work, logical MSDU budget and origin refill debt.
//!
//! A finite descriptor snapshot bounds malformed or continuation-only rings.
//! Zero-budget NAPI polls are TX-only, including no page-pool operations.

use crate::{
    rx_owner::{Mapping, Reaped},
    rx_route::LINKS,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Exhausted,
    InvalidOrigin,
}

/// One finite snapshot of a receive ring. The outer NAPI scheduler
/// carries the remaining packet budget between rings and services REO
/// status before RX on positive-budget polls (Wave 7 patch 764).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Budget {
    packets: u32,
    descriptor_limit: u32,
    consumed: u32,
    completed: u32,
    invalid: u32,
    refill: [u32; LINKS],
}

impl Budget {
    #[must_use = "track descriptor and packet work for this poll"]
    pub const fn new(packets: u32, descriptor_limit: u32) -> Self {
        Self {
            packets,
            descriptor_limit,
            consumed: 0,
            completed: 0,
            invalid: 0,
            refill: [0; LINKS],
        }
    }

    #[must_use = "do not consume another RX descriptor after either limit"]
    pub const fn can_consume(&self) -> bool {
        self.completed < self.packets && self.consumed < self.descriptor_limit
    }

    #[must_use = "carry packet budget between receive rings"]
    pub const fn remaining(&self) -> u32 {
        self.packets - self.completed
    }

    #[must_use = "report logical MSDU work, including dropped terminal records"]
    pub const fn completed(&self) -> u32 {
        self.completed
    }

    #[must_use = "report physical descriptor work separately"]
    pub const fn consumed(&self) -> u32 {
        self.consumed
    }

    #[must_use = "diagnose malformed or unowned descriptor entries"]
    pub const fn invalid(&self) -> u32 {
        self.invalid
    }

    #[must_use = "replenish every originating device even without a complete MSDU"]
    pub const fn refill(&self) -> &[u32; LINKS] {
        &self.refill
    }

    /// Account a transferred buffer before CPU synchronization or assembly.
    /// A dropped or incomplete RXDMA buffer earns a refill at the
    /// originating device. Reinjected streaming owners never consume
    /// a refill-ring entry and therefore create no additional refill debt.
    ///
    /// # Errors
    /// Rejects exhausted budget or an unregistered origin index.
    pub fn record<T>(&mut self, buffer: &Reaped<T>) -> Result<(), Error> {
        if !self.can_consume() {
            return Err(Error::Exhausted);
        }
        let count = self
            .refill
            .get_mut(usize::from(buffer.origin().device))
            .ok_or(Error::InvalidOrigin)?;
        if matches!(buffer.mapping(), Mapping::Refill(_)) {
            *count += 1;
        }
        self.consumed += 1;
        if !buffer.event().msdu().continuation() {
            self.completed += 1;
        }
        Ok(())
    }

    /// Account a consumed ring entry whose owner could not be resolved.
    /// Unknown continuation state still consumes descriptor work; a known
    /// terminal record also consumes one logical MSDU budget unit.
    ///
    /// # Errors
    /// Rejects exhausted packet or descriptor budget.
    pub const fn record_invalid(&mut self, continuation: Option<bool>) -> Result<(), Error> {
        if !self.can_consume() {
            return Err(Error::Exhausted);
        }
        self.consumed += 1;
        self.invalid += 1;
        if matches!(continuation, Some(false)) {
            self.completed += 1;
        }
        Ok(())
    }
}
