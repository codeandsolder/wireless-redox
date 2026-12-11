// SPDX-License-Identifier: GPL-2.0-only
//! Retained ordinary parser cache-1 request for the original powered pair.
//! Mode 20 qualified the request-associated completion on both members,
//! not aggregate UMAC idle or independent fabric isolation.

use super::ParserCache;
use crate::transport::BootIdentity;

/// Original powered mappings, with all earlier local and peer gates held.
pub trait Io {
    /// Mapping/access failure.
    type Error;

    /// Read the original member without changing hardware.
    ///
    /// # Errors
    /// Unavailable register, original mapping or prior gate.
    fn sample(&mut self, member: usize) -> Result<ParserCache, Self::Error>;

    /// Assert the ordinary cache-1 request, only if the original control
    /// and status are still the qualified baseline. Cache 2 stays disabled.
    ///
    /// # Errors
    /// Changed baseline or uncertain write/readback.
    fn request(&mut self, member: usize) -> Result<(), Self::Error>;
}

/// Failure to obtain or retain the qualified parser completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Original register access or write failed.
    Access(E),
    /// Original boot identity or physical pair did not match.
    Foreign,
    /// Original baseline or observed request/status was not qualified.
    Changed,
    /// Confirmed request or completion was subsequently lost.
    Lost,
    /// Original absolute deadline elapsed.
    Timeout,
}

/// Progress of the original request, not physical DMA authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Awaiting ordered request publication or actual completion.
    Waiting,
    /// Both original request and completion states are currently observed.
    Held([ParserCache; 2]),
}

/// Original paired cache request. Never reconstruct after a failed write.
/// A confirmed request cannot be repeated or cleared during retirement.
#[derive(Debug)]
pub struct Session {
    boots: [BootIdentity; 2],
    deadline: Option<u64>,
    attempted: u8,
    requested: u8,
    completed: u8,
    lost: bool,
}

impl Session {
    /// Bind the original chip-ordered pair.
    #[must_use = "retain this original paired parser session across every request and restoration"]
    pub const fn new(boots: [BootIdentity; 2]) -> Self {
        Self {
            boots,
            deadline: None,
            attempted: 0,
            requested: 0,
            completed: 0,
            lost: false,
        }
    }

    /// Original boot identities.
    #[must_use = "bind the paired operation and samples to the original physical epochs"]
    pub const fn boots(&self) -> [BootIdentity; 2] {
        self.boots
    }

    /// Whether both original completions were observed and not
    /// subsequently lost. Fresh verification is still mandatory.
    #[must_use = "check both original parser completions remain retained before fresh verification"]
    pub const fn held(&self) -> bool {
        self.completed == 3 && !self.lost
    }

    fn check<E>(&mut self, member: usize, sample: ParserCache) -> Result<(), Error<E>> {
        if sample.boot() != self.boots[member] || self.boots[0].device == self.boots[1].device {
            return Err(Error::Foreign);
        }
        let bit = 1 << member;
        if self.attempted & bit == 0 {
            return if sample.baseline() {
                Ok(())
            } else {
                Err(Error::Changed)
            };
        }
        if (self.requested & bit != 0 && sample.control != 5)
            || (self.completed & bit != 0 && !sample.flush_complete())
        {
            self.lost = true;
            return Err(Error::Lost);
        }
        match sample.control {
            4 if sample.baseline() => (),
            5 if sample.status & !0x3_ffff == 0 => {
                self.requested |= bit;
                if sample.flush_complete() {
                    self.completed |= bit;
                }
            }
            _ => return Err(Error::Changed),
        }
        Ok(())
    }

    fn sample<I: Io>(&mut self, io: &mut I) -> Result<[ParserCache; 2], Error<I::Error>> {
        let first = io.sample(0).map_err(Error::Access)?;
        self.check(0, first)?;
        let second = io.sample(1).map_err(Error::Access)?;
        self.check(1, second)?;
        Ok([first, second])
    }

    /// Perform at most one original write, or sample both completions.
    /// Both baseline samples precede the first request. The first
    /// request must read back before the second is issued. An uncertain
    /// write is never blindly repeated; only actual readback advances it.
    /// Reentry preserves the original deadline, even after errors.
    ///
    /// # Errors
    /// Foreign or changed state, lost request, access error or timeout.
    #[inline(never)]
    pub fn advance<I: Io>(
        &mut self,
        io: &mut I,
        now: u64,
        deadline: u64,
    ) -> Result<Progress, Error<I::Error>> {
        if self.lost {
            return Err(Error::Lost);
        }
        if self.completed == 3 {
            return self.verify(io).map(Progress::Held);
        }
        let end = *self.deadline.get_or_insert(deadline);
        if now >= end {
            return Err(Error::Timeout);
        }
        let samples = self.sample(io)?;
        if self.completed == 3 {
            return Ok(Progress::Held(samples));
        }
        // Do not advance to the peer while the first write is uncertain.
        if self.attempted != self.requested {
            return Ok(Progress::Waiting);
        }
        if let Some(member) = (0..2).find(|member| self.attempted & (1 << member) == 0) {
            self.attempted |= 1 << member;
            io.request(member).map_err(Error::Access)?;
            let after = self.sample(io)?;
            if self.completed == 3 {
                return Ok(Progress::Held(after));
            }
        }
        Ok(Progress::Waiting)
    }

    /// Reobserve both completed original requests without another write.
    ///
    /// # Errors
    /// A missing completion or invalid/changed original register.
    pub fn verify<I: Io>(&mut self, io: &mut I) -> Result<[ParserCache; 2], Error<I::Error>> {
        if self.lost {
            return Err(Error::Lost);
        }
        if self.completed != 3 {
            return Err(Error::Changed);
        }
        self.sample(io)
    }
}
