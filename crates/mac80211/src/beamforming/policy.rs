// SPDX-License-Identifier: GPL-2.0-only
//! Advisory refresh decisions. These never authorize sounding, DMA, rate
//! selection or a transmit permit; the existing owners do that.

use super::{Completion, End, Error, Feedback, Identity, Profile, Result, Ticket};
use crate::telemetry::Stamp;
use core::num::NonZeroU64;

/// Who controls the sounding interval on this qualified peer/link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authority {
    /// Host may request a new sounding transaction.
    Host,
    /// Firmware owns sounding; host may consume observations, not compete.
    Firmware,
}

/// Bounded policy configuration, expressed in nanoseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Minimum interval between attempts, including failed attempts.
    pub minimum_interval: NonZeroU64,
    /// Absolute upper bound on the usable measurement age.
    pub maximum_age: NonZeroU64,
    /// Initial retry delay after failure.
    pub initial_backoff: NonZeroU64,
    /// Maximum exponential retry delay.
    pub maximum_backoff: NonZeroU64,
}

/// Independently qualified measurements for an upcoming queue/service horizon.
///
/// All durations are in nanoseconds and refer to that same horizon and link. No estimate means
/// no speculative refresh recommendation. The caller supplies existing
/// scheduler/service evidence, not a second rate controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Demand {
    /// Estimated airtime saved by fresh feedback versus not sounding.
    pub saved_airtime: u64,
    /// Estimated full sounding exchange cost including feedback.
    pub sounding_airtime: NonZeroU64,
    /// Time before the earliest queued transmission must be served, if any.
    pub deadline_slack: Option<u64>,
    /// Independently measured channel coherence horizon, if available.
    pub coherence: Option<NonZeroU64>,
}

/// Advisory next action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Firmware owns the sounding interval.
    FirmwareOwned,
    /// A valid measurement remains fresh.
    Fresh,
    /// Minimum interval or failure backoff has not elapsed.
    Deferred,
    /// Expected benefit does not cover the sounding cost.
    NotWorthwhile,
    /// Sounding would consume the available queue deadline slack.
    TooUrgent,
    /// The caller may attempt a new qualified sounding transaction.
    Refresh,
}

/// Matrix evidence from the most recent successful transaction.
///
/// This is a ceiling on represented columns, not a claim that those streams
/// are usable at a particular MCS, nor that the hardware supports MU steering.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Measurement {
    ticket: Ticket,
    profile: Profile,
    started: Stamp,
    average_snr_qdb: [Option<i16>; 8],
}

impl Measurement {
    /// Original sounding transaction and peer/link/capability identity.
    #[must_use = "match the exact sounding transaction before using feedback"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }

    /// Feedback profile associated with this measurement.
    #[must_use = "use the qualified feedback profile"]
    pub const fn profile(self) -> Profile {
        self.profile
    }

    /// Conservative age bound begins at sounding submission, not completion.
    #[must_use = "age the measurement from sounding submission"]
    pub const fn started(self) -> Stamp {
        self.started
    }

    /// Average SNR for a reported stream, if this is matrix feedback.
    #[must_use = "use the measured stream SNR evidence"]
    pub fn average_snr_qdb(self, stream: usize) -> Option<i16> {
        self.average_snr_qdb.get(stream).copied().flatten()
    }

    /// Whether matrix feedback supplies evidence for the requested number
    /// of streams at a caller-qualified SNR floor. The low saturation
    /// code cannot establish a lower bound. This is not a hardware
    /// capability, rate recommendation or MU-compatibility decision.
    #[must_use = "respect measured spatial stream eligibility"]
    pub fn supports_streams(self, streams: core::num::NonZeroU8, minimum_snr_qdb: i16) -> bool {
        self.represented_streams()
            .is_some_and(|count| streams.get() <= count)
            && self
                .average_snr_qdb
                .iter()
                .take(usize::from(streams.get()))
                .all(|snr| snr.is_some_and(|value| value > -40 && value >= minimum_snr_qdb))
    }

    /// Number of columns for which matrix evidence exists, if not CQI-only.
    #[must_use = "respect the represented matrix stream count"]
    pub const fn represented_streams(self) -> Option<u8> {
        match self.profile.feedback() {
            Feedback::Su | Feedback::Mu => Some(self.profile.columns()),
            Feedback::Cqi => None,
        }
    }
}

/// One refresh policy instance per exact peer/link, frequency coverage and
/// feedback profile (dialog tokens may change). Never retains packet owners.
#[derive(Debug)]
pub struct Refresh {
    identity: Identity,
    profile: Profile,
    authority: Authority,
    limits: Limits,
    last_serial: u64,
    last_finished: Option<Stamp>,
    last_measurement: Option<Measurement>,
    retry_ns: u64,
}

impl Refresh {
    /// Construct a new policy for one incarnation.
    ///
    /// # Errors
    /// Invalid interval ordering.
    pub fn new(
        identity: Identity,
        profile: Profile,
        authority: Authority,
        limits: Limits,
    ) -> Result<Self> {
        if !identity.valid()
            || limits.minimum_interval > limits.maximum_age
            || limits.initial_backoff > limits.maximum_backoff
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            identity,
            profile,
            authority,
            limits,
            last_serial: 0,
            last_finished: None,
            last_measurement: None,
            retry_ns: 0,
        })
    }

    /// Consume retired transaction evidence. Reject duplicates, another
    /// peer/profile and backwards or cross-domain timestamps without mutation.
    ///
    /// # Errors
    /// Wrong transaction identity/profile/serial or invalid observation clock.
    pub fn observe<T: AsRef<[u8]>>(
        &mut self,
        completion: &Completion<T>,
        finished: Stamp,
    ) -> Result<()> {
        let request = completion.request();
        let serial = completion.ticket().serial().get();
        let profile = request.geometry.profile();
        if request.identity != self.identity
            || !self.profile.same_measurement(profile)
            || serial <= self.last_serial
        {
            return Err(Error::Stale);
        }
        finished.elapsed_ns(request.started).ok_or(Error::Clock)?;
        if let Some(last) = self.last_finished {
            request.started.elapsed_ns(last).ok_or(Error::Clock)?;
        }
        let measured = completion.end() == End::Measured;
        if measured {
            // Validate the actual data owners, not just status.
            let report = completion.report()?;
            let average_snr_qdb = core::array::from_fn(|stream| report.average_snr_qdb(stream));
            self.last_measurement = Some(Measurement {
                ticket: completion.ticket(),
                profile,
                started: request.started,
                average_snr_qdb,
            });
            self.retry_ns = 0;
        } else if completion.end() == End::Cancelled {
            self.last_measurement = None;
        } else {
            self.retry_ns = if self.retry_ns == 0 {
                self.limits.initial_backoff.get()
            } else {
                self.retry_ns
                    .saturating_mul(2)
                    .min(self.limits.maximum_backoff.get())
            };
        }
        self.last_serial = serial;
        self.last_finished = Some(finished);
        Ok(())
    }

    /// Fresh measurement, based on the smaller of the configured maximum
    /// age and independently measured coherence horizon.
    ///
    /// # Errors
    /// Unrelated or ambiguous clock.
    pub fn measurement(
        &self,
        now: Stamp,
        coherence: Option<NonZeroU64>,
    ) -> Result<Option<Measurement>> {
        let Some(measurement) = self.last_measurement else {
            return Ok(None);
        };
        let age = now.elapsed_ns(measurement.started).ok_or(Error::Clock)?;
        let limit = coherence.map_or(self.limits.maximum_age, |value| {
            value.min(self.limits.maximum_age)
        });
        Ok((age < limit.get()).then_some(measurement))
    }

    /// Evaluate a refresh opportunity. The caller still checks transaction
    /// availability, residency, regulatory and scheduler ownership.
    ///
    /// # Errors
    /// Unrelated or ambiguous clock.
    pub fn decide(&self, now: Stamp, demand: Demand) -> Result<Decision> {
        if self.authority == Authority::Firmware {
            return Ok(Decision::FirmwareOwned);
        }
        if self.measurement(now, demand.coherence)?.is_some() {
            return Ok(Decision::Fresh);
        }
        if let Some(last) = self.last_finished {
            let since = now.elapsed_ns(last).ok_or(Error::Clock)?;
            if since < self.limits.minimum_interval.get().max(self.retry_ns) {
                return Ok(Decision::Deferred);
            }
        }
        let cost = demand.sounding_airtime.get();
        if demand.deadline_slack.is_some_and(|slack| slack <= cost) {
            return Ok(Decision::TooUrgent);
        }
        if demand.saved_airtime <= cost {
            return Ok(Decision::NotWorthwhile);
        }
        Ok(Decision::Refresh)
    }
}
