// SPDX-License-Identifier: GPL-2.0-only
//! Atomic AP advertisement and physical parameter ownership.

pub mod adaptation;

use super::station::Legacy;
use super::{Control, Error, Identity, Outcome, Parameters, Record, Result, elapsed, next};
use crate::telemetry::Stamp;

/// Independent local AP contention and STA-advertised MU parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    /// Actual AP contention; never copied implicitly from the STA MU table.
    pub local: [Legacy; 4],
    /// Advertised `QoS` Info upper nibble, excluding the update count.
    pub qos_flags: u8,
    /// MU parameters in native AC order. None withdraws the element.
    pub mu: Option<[Record; 4]>,
}

impl Config {
    const fn valid(self) -> bool {
        self.qos_flags.trailing_zeros() >= 4
    }
}

/// One complete prospective beacon/physical generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Publication {
    /// Exact original link owner.
    pub identity: Identity,
    /// Nonreused transaction serial.
    pub generation: u64,
    /// Actual AP contention to apply as part of this transaction.
    pub local: [Legacy; 4],
    /// Complete advertised table, including four-bit count.
    pub advertised: Option<Parameters>,
}

/// Qualified original firmware proposal, not proof of actual application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Suggestion {
    /// Original link incarnation.
    pub identity: Identity,
    /// Last confirmed generation, None only before initial publication.
    pub base: Option<u64>,
    /// Nonreused source serial.
    pub serial: u64,
    /// Observation time.
    pub at: Stamp,
    /// Proposed advertised and local configuration.
    pub config: Config,
}

/// AP configuration authority. The caller integrates the transaction with
/// the actual immutable beacon template and all physical producers.
#[derive(Debug)]
pub struct Authority {
    identity: Identity,
    control: Control,
    current: Config,
    count: u8,
    serial: u64,
    applied: Option<Publication>,
    pending: Option<(Publication, Config)>,
    changed: Stamp,
    time: Stamp,
    suggestion_serial: u64,
    device_at: Option<Stamp>,
    uncertain: bool,
    closed: bool,
}

impl Authority {
    /// Create a fresh AP link owner with a qualified initial configuration.
    /// Initial hardware/beacon state is unconfirmed until a complete publish.
    ///
    /// # Errors
    /// Missing AP link identity or invalid `QoS` flags.
    pub const fn new(
        identity: Identity,
        control: Control,
        config: Config,
        at: Stamp,
    ) -> Result<Self> {
        if !identity.valid() || identity.scope.peer.is_some() || !config.valid() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            identity,
            control,
            current: config,
            count: 0,
            serial: 0,
            applied: None,
            pending: None,
            changed: at,
            time: at,
            suggestion_serial: 0,
            device_at: None,
            uncertain: false,
            closed: false,
        })
    }

    /// Last confirmed configuration and actual publication time, if known.
    #[must_use = "use only a confirmed generation for adaptation"]
    pub fn confirmed(&self) -> Option<(Publication, Stamp)> {
        if self.uncertain || self.closed || self.pending.is_some() {
            None
        } else {
            self.applied.map(|p| (p, self.changed))
        }
    }

    /// Last committed configuration (not an application receipt).
    #[must_use = "retain the original configuration for recovery"]
    pub const fn config(&self) -> Config {
        self.current
    }

    fn check_begin(&self, source: Control, config: Config, at: Stamp) -> Result<()> {
        if self.closed || self.uncertain || self.pending.is_some() || source != self.control {
            return Err(Error::Busy);
        }
        if !config.valid() {
            return Err(Error::Invalid);
        }
        elapsed(at, self.time)?;
        Ok(())
    }

    /// Reserve a complete update. The caller must stage all four ACs and
    /// the exact complete beacon IE before physical visibility.
    fn begin(&mut self, source: Control, config: Config, at: Stamp) -> Result<Publication> {
        self.check_begin(source, config, at)?;
        let serial = next(self.serial)?;
        let changed = self.current.mu != config.mu || self.current.qos_flags != config.qos_flags;
        let count = if changed && self.applied.is_some() {
            self.count.wrapping_add(1) & 15
        } else {
            self.count
        };
        let publication = Publication {
            identity: self.identity,
            generation: serial,
            local: config.local,
            advertised: config
                .mu
                .map(|records| Parameters::new(config.qos_flags | count, records)),
        };
        self.serial = serial;
        self.time = at;
        self.pending = Some((publication, config));
        Ok(publication)
    }

    /// Stage the configured initial table before starting the AP. This is
    /// not an adaptation decision: both device- and host-controlled links
    /// need a confirmed baseline before firmware feedback can be useful.
    ///
    /// # Errors
    /// Already published, pending, closed, uncertain or invalid clock.
    pub fn begin_initial(&mut self, at: Stamp) -> Result<Publication> {
        if self.applied.is_some() {
            return Err(Error::Busy);
        }
        self.begin(self.control, self.current, at)
    }

    /// Reserve a host-owned configuration update.
    ///
    /// # Errors
    /// Wrong ownership, clock or conflicting transaction.
    pub fn begin_host(&mut self, config: Config, at: Stamp) -> Result<Publication> {
        self.begin(Control::Host, config, at)
    }

    /// Accept a fresh original qualified firmware suggestion for this generation.
    /// Identical feedback on a confirmed generation is a no-op, but still
    /// consumes the original source serial and advances the authority clock.
    /// An initial configuration requires a real publication even if identical.
    ///
    /// # Errors
    /// Stale source, wrong owner, clock or conflicting transaction.
    pub fn begin_device(
        &mut self,
        suggestion: Suggestion,
        now: Stamp,
        max_age_ns: core::num::NonZeroU64,
    ) -> Result<Option<Publication>> {
        if suggestion.identity != self.identity
            || suggestion.base != self.applied.map(|p| p.generation)
            || suggestion.serial <= self.suggestion_serial
        {
            return Err(Error::Stale);
        }
        elapsed(suggestion.at, self.changed)?;
        if let Some(previous) = self.device_at {
            elapsed(suggestion.at, previous)?;
        }
        if elapsed(now, suggestion.at)? > max_age_ns.get() {
            return Err(Error::Stale);
        }
        let publication = if self.applied.is_some() && self.current == suggestion.config {
            self.check_begin(Control::Device, suggestion.config, now)?;
            self.time = now;
            None
        } else {
            Some(self.begin(Control::Device, suggestion.config, now)?)
        };
        self.suggestion_serial = suggestion.serial;
        self.device_at = Some(suggestion.at);
        Ok(publication)
    }

    /// Last confirmed generation beneath this exact outstanding transaction.
    /// Use for staging against the original immutable physical/beacon state,
    /// not to reopen adaptation admission while a transaction is pending.
    ///
    /// # Errors
    /// Foreign or retired publication, closed or uncertain authority.
    pub fn pending_base(&self, publication: Publication) -> Result<Option<Publication>> {
        if self.closed || self.uncertain || self.pending.is_none_or(|(p, _)| p != publication) {
            return Err(Error::Stale);
        }
        Ok(self.applied)
    }

    /// Recheck the staged publication before physical visibility.
    ///
    /// # Errors
    /// Wrong or closed owner or nonmonotonic clock.
    pub fn validate(&mut self, publication: Publication, at: Stamp) -> Result<()> {
        let _ = self.pending_base(publication)?;
        elapsed(at, self.time)?;
        self.time = at;
        Ok(())
    }

    /// Complete actual joined beacon and physical parameter application.
    ///
    /// Applied means both are confirmed for exactly this generation.
    /// Rejected means no new beacon became visible and local programming
    /// was either unapplied or definitely restored. Once any new beacon
    /// was transmitted, rollback cannot erase its wire count. A partially
    /// visible/unknown transaction closes further
    /// updates until all original producers have been fenced.
    ///
    /// # Errors
    /// Wrong publication receipt or nonmonotonic confirmation.
    pub fn finish(&mut self, publication: Publication, outcome: Outcome, at: Stamp) -> Result<()> {
        let (pending, config) = self.pending.ok_or(Error::Stale)?;
        if pending != publication {
            return Err(Error::Stale);
        }
        elapsed(at, self.time)?;
        self.time = at;
        self.pending = None;
        match outcome {
            Outcome::Applied => {
                let changed =
                    self.current.mu != config.mu || self.current.qos_flags != config.qos_flags;
                if changed && self.applied.is_some() {
                    self.count = self.count.wrapping_add(1) & 15;
                }
                self.current = config;
                self.applied = Some(publication);
                self.changed = at;
            }
            Outcome::Rejected => (),
            Outcome::Unknown => {
                self.uncertain = true;
                self.applied = None;
            }
        }
        Ok(())
    }

    /// Close the link to new updates. Pending work still belongs to the
    /// original beacon/programming producers until they are joined.
    pub const fn close(&mut self) {
        self.closed = true;
    }

    /// Retire physical knowledge after an actual joined fence; a new
    /// owner incarnation is required to resume after uncertainty or closure.
    pub const fn fenced(&mut self) {
        self.pending = None;
        self.applied = None;
        self.closed = true;
    }
}
