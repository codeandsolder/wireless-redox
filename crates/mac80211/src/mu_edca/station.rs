// SPDX-License-Identifier: GPL-2.0-only
//! Station-side trigger lifetime and actual contention application.

use super::{Control, Error, Identity, Outcome, Parameters, Record, Result, elapsed, next};
use crate::{telemetry::Stamp, tx_scheduler::Ac};

/// Original ordinary EDCA contention configuration, retained independently
/// of the advertised MU table. TXOP remains an ordinary EDCA property.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Legacy {
    aifsn: u8,
    ecw_min: u8,
    ecw_max: u8,
    txop: u16,
    acm: bool,
}

impl Legacy {
    /// Construct qualified ordinary EDCA parameters (AP may use AIFSN 1).
    ///
    /// # Errors
    /// Invalid AIFSN or contention window exponents.
    pub const fn new(aifsn: u8, ecw_min: u8, ecw_max: u8, txop: u16, acm: bool) -> Result<Self> {
        if aifsn == 0 || aifsn > 15 || ecw_min > ecw_max || ecw_max > 15 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            aifsn,
            ecw_min,
            ecw_max,
            txop,
            acm,
        })
    }
    /// Ordinary AIFSN.
    #[must_use = "restore the current ordinary contention parameters"]
    pub const fn aifsn(self) -> u8 {
        self.aifsn
    }
    /// Ordinary `CWmin` exponent.
    #[must_use = "restore the current ordinary contention parameters"]
    pub const fn ecw_min(self) -> u8 {
        self.ecw_min
    }
    /// Ordinary `CWmax` exponent.
    #[must_use = "restore the current ordinary contention parameters"]
    pub const fn ecw_max(self) -> u8 {
        self.ecw_max
    }
    /// Ordinary TXOP limit in 32 microsecond units.
    #[must_use = "preserve the actual qualified TXOP limit"]
    pub const fn txop(self) -> u16 {
        self.txop
    }
    /// Ordinary admission requirement.
    #[must_use = "preserve ordinary admission control"]
    pub const fn acm(self) -> bool {
        self.acm
    }
}

/// Expected contention state, not permission to transmit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Ordinary EDCA contention.
    Legacy(Legacy),
    /// Temporary MU EDCA contention; zero AIFSN disables contention.
    /// The ordinary TXOP and admission owner are not replaced.
    Mu {
        /// Latched parameters at the original trigger success.
        record: Record,
        /// Original trigger success time.
        started: Stamp,
        /// Independent ordinary EDCA configuration.
        legacy: Legacy,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Active {
    record: Record,
    started: Stamp,
}

/// Exact generation of a complete physical contention snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Original link incarnation.
    pub identity: Identity,
    /// Never reused local application generation.
    pub generation: u64,
    /// All ACs in native scheduler order.
    pub modes: [Mode; 4],
}

/// One nonreused physical application attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Application {
    serial: u64,
    /// Exact complete state to apply.
    pub snapshot: Snapshot,
}

/// A qualified, original successful HE TB transmission report.
///
/// The caller joins the Basic Trigger addressed to this STA with original
/// `QoS` data ACs that succeeded (immediate ACK/BA if required, otherwise
/// successful no-ACK transmission). A null, BSR, ordinary EDCA success or
/// mere trigger reception is not this report. The mask uses native AC order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TriggerSuccess {
    /// Exact link and timer owner incarnation.
    pub identity: Identity,
    /// Monotonic original event serial, not a recycled hardware token.
    pub serial: u64,
    /// Original success time in the owner clock.
    pub at: Stamp,
    /// ACs with at least one successful qualifying `QoS` data frame.
    pub acs: u8,
}

/// Ordered admitted parameter snapshot from this link's AP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advertisement {
    /// Exact receiving association/link.
    pub identity: Identity,
    /// Monotonic original receive serial, not the four-bit wire count.
    pub serial: u64,
    /// Original receive time in the same clock.
    pub at: Stamp,
    /// Latest ordinary EDCA table.
    pub legacy: [Legacy; 4],
    /// Present advertised MU table; None is authenticated withdrawal.
    pub mu: Option<Parameters>,
}

/// One station/link's expected state and independent actual apply receipt.
/// No packet queue or BA owner is held here.
#[derive(Debug)]
pub struct Authority {
    identity: Identity,
    control: Control,
    time: Stamp,
    generation: u64,
    legacy: [Legacy; 4],
    advertised: Option<Parameters>,
    active: [Option<Active>; 4],
    last_advertisement: u64,
    last_trigger: u64,
    pending: Option<Application>,
    application_serial: u64,
    applied: Option<Snapshot>,
    uncertain: bool,
    closed: bool,
}

impl Authority {
    /// Create a fresh link owner. Physical ordinary EDCA application is
    /// initially unconfirmed.
    ///
    /// # Errors
    /// Missing exact association or link identity.
    pub fn new(
        identity: Identity,
        control: Control,
        at: Stamp,
        legacy: [Legacy; 4],
    ) -> Result<Self> {
        if !identity.valid()
            || identity.scope.peer.is_none()
            || legacy.iter().any(|entry| entry.aifsn() < 2)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            identity,
            control,
            time: at,
            generation: 1,
            legacy,
            advertised: None,
            active: [None; 4],
            last_advertisement: 0,
            last_trigger: 0,
            pending: None,
            application_serial: 0,
            applied: None,
            uncertain: false,
            closed: false,
        })
    }

    fn check(&self, identity: Identity, at: Stamp) -> Result<()> {
        if self.closed || identity != self.identity {
            return Err(Error::Stale);
        }
        elapsed(at, self.time)?;
        Ok(())
    }

    fn expired(&self, at: Stamp) -> Result<[Option<Active>; 4]> {
        let mut active = self.active;
        for value in &mut active {
            if let Some(timer) = *value
                && elapsed(at, timer.started)? >= timer.record.duration_ns()
            {
                *value = None;
            }
        }
        Ok(active)
    }

    fn update(
        &mut self,
        at: Stamp,
        legacy: [Legacy; 4],
        advertised: Option<Parameters>,
        active: [Option<Active>; 4],
    ) -> Result<()> {
        // Advertisement changes also invalidate deferred hardware receipts,
        // even if the currently latched contention mode is unchanged.
        if self.active != active || self.legacy != legacy || self.advertised != advertised {
            self.generation = next(self.generation)?;
        }
        self.time = at;
        self.active = active;
        self.legacy = legacy;
        self.advertised = advertised;
        Ok(())
    }

    /// Accept an ordered complete admitted beacon/association snapshot.
    ///
    /// Identical duplicate serial is stale; identical new snapshots do not
    /// restart timers. A fresh same-count snapshot can represent 16 missed
    /// updates; the full payload, not wire count, determines local change.
    /// Running timers latch the original trigger parameters until another
    /// qualified success or expiry. Withdrawal cancels MU contention.
    ///
    /// # Errors
    /// Foreign or stale report, clock or exhausted generation.
    pub fn advertise(&mut self, report: Advertisement) -> Result<()> {
        self.check(report.identity, report.at)?;
        if report.serial <= self.last_advertisement {
            return Err(Error::Stale);
        }
        if report.legacy.iter().any(|entry| entry.aifsn() < 2) {
            return Err(Error::Invalid);
        }
        let active = if report.mu.is_some() {
            self.expired(report.at)?
        } else {
            [None; 4]
        };
        self.update(report.at, report.legacy, report.mu, active)?;
        self.last_advertisement = report.serial;
        Ok(())
    }

    /// Start or restart only the successful ACs using the current table.
    ///
    /// # Errors
    /// Foreign, duplicate, malformed or nonmonotonic report.
    pub fn triggered(&mut self, report: TriggerSuccess) -> Result<()> {
        self.check(report.identity, report.at)?;
        if report.serial <= self.last_trigger {
            return Err(Error::Stale);
        }
        if report.acs == 0 || report.acs & !15 != 0 {
            return Err(Error::Invalid);
        }
        let mut active = self.expired(report.at)?;
        if let Some(table) = self.advertised {
            for ac in Ac::ALL {
                if report.acs & (1 << ac.index()) != 0 {
                    active[ac.index()] = Some(Active {
                        record: table.record(ac),
                        started: report.at,
                    });
                }
            }
        }
        self.update(report.at, self.legacy, self.advertised, active)?;
        self.last_trigger = report.serial;
        Ok(())
    }

    /// Process timer expiry from the original owner clock. No wall-clock
    /// conversion or raw TSF comparison is performed.
    ///
    /// # Errors
    /// Foreign/closed owner, time rollback or exhausted generation.
    pub fn advance(&mut self, identity: Identity, at: Stamp) -> Result<()> {
        self.check(identity, at)?;
        self.update(at, self.legacy, self.advertised, self.expired(at)?)
    }

    /// Current logical snapshot, after advancing time. This does not imply
    /// that hardware has applied it. It cannot grant an EDCA TXOP.
    #[must_use = "distinguish desired state from hardware application"]
    pub fn desired(&self) -> Snapshot {
        Snapshot {
            identity: self.identity,
            generation: self.generation,
            modes: Ac::ALL.map(|ac| {
                self.active[ac.index()].map_or_else(
                    || Mode::Legacy(self.legacy[ac.index()]),
                    |active| Mode::Mu {
                        record: active.record,
                        started: active.started,
                        legacy: self.legacy[ac.index()],
                    },
                )
            }),
        }
    }

    /// Time until the next currently retained expiry, in nanoseconds.
    ///
    /// # Errors
    /// Foreign clock or time rollback.
    pub fn remaining(&self, at: Stamp) -> Result<Option<u64>> {
        elapsed(at, self.time)?;
        let mut remaining = None;
        for active in self.active.iter().flatten() {
            let duration = active
                .record
                .duration_ns()
                .saturating_sub(elapsed(at, active.started)?);
            remaining = Some(remaining.map_or(duration, |old: u64| old.min(duration)));
        }
        Ok(remaining)
    }

    /// Reserve one physical application of the complete current snapshot.
    ///
    /// # Errors
    /// Device-owned mode, closed/uncertain owner or outstanding operation.
    pub fn begin_apply(&mut self, identity: Identity, at: Stamp) -> Result<Application> {
        if self.control != Control::Host || self.closed || self.uncertain || self.pending.is_some()
        {
            return Err(Error::Busy);
        }
        let serial = next(self.application_serial)?;
        self.advance(identity, at)?;
        let application = Application {
            serial,
            snapshot: self.desired(),
        };
        self.application_serial = serial;
        self.pending = Some(application);
        Ok(application)
    }

    /// Recheck the exact application immediately before physical
    /// programming under the existing producer serialization.
    ///
    /// An expired timer or changed table invalidates a deferred attempt;
    /// complete the rejected attempt only after joining its original work.
    ///
    /// # Errors
    /// Stale receipt, owner or clock.
    pub fn validate_apply(&mut self, application: Application, at: Stamp) -> Result<()> {
        if self.pending != Some(application) {
            return Err(Error::Stale);
        }
        self.advance(application.snapshot.identity, at)?;
        if self.desired() != application.snapshot {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Complete the exact outstanding application. A stale desired
    /// generation can still have physically applied; it does not qualify
    /// the current generation. Unknown requires a real producer fence.
    ///
    /// # Errors
    /// Wrong or already retired application receipt.
    pub fn finish_apply(&mut self, application: Application, outcome: Outcome) -> Result<()> {
        if self.pending != Some(application) {
            return Err(Error::Stale);
        }
        self.pending = None;
        match outcome {
            Outcome::Applied => self.applied = Some(application.snapshot),
            Outcome::Rejected => (),
            Outcome::Unknown => {
                self.applied = None;
                self.uncertain = true;
            }
        }
        Ok(())
    }

    /// Accept actual device-owned application evidence, not a request to
    /// program host contention. Stale generations cannot qualify.
    ///
    /// # Errors
    /// Host ownership, closed/uncertain owner or stale snapshot.
    pub fn report_device(&mut self, snapshot: Snapshot, at: Stamp) -> Result<()> {
        if self.control != Control::Device || self.closed || self.uncertain {
            return Err(Error::Busy);
        }
        self.advance(snapshot.identity, at)?;
        if snapshot != self.desired() {
            return Err(Error::Stale);
        }
        self.applied = Some(snapshot);
        Ok(())
    }

    /// Current exact confirmed hardware state, if synchronized.
    ///
    /// # Errors
    /// Foreign clock, time rollback or exhausted generation.
    pub fn confirmed(&mut self, identity: Identity, at: Stamp) -> Result<Option<Snapshot>> {
        if self.closed {
            return Ok(None);
        }
        self.advance(identity, at)?;
        Ok((!self.closed
            && !self.uncertain
            && self.pending.is_none()
            && self.applied == Some(self.desired()))
        .then_some(self.desired()))
    }

    /// Close this link to further work; join the original application
    /// producer and restore/retire physical resources separately.
    pub const fn close(&mut self) {
        self.closed = true;
    }

    /// Forget physical application only after an actual joined reset/fence.
    /// For an open link a new full application is required; a closed link
    /// remains closed. No ordinary TXQ ownership is retired here.
    ///
    /// # Errors
    /// Application generation exhausted.
    pub fn fenced(&mut self) -> Result<()> {
        self.generation = next(self.generation)?;
        self.pending = None;
        self.applied = None;
        self.uncertain = false;
        Ok(())
    }
}
