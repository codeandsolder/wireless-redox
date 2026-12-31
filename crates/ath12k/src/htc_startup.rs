// SPDX-License-Identifier: GPL-2.0-only
//! Deadline ownership for mandatory HTC, WMI and HTT startup.
//!
//! The transport remains the sole command/reservation owner. This clock
//! records only the HIF-ready wait, unpublished retry, and publication-bound
//! response deadline. Times are supplied by the actual serialized worker.

use crate::transport::ControlTicket;

/// Reference `ATH12K_HTC_WAIT_TIMEOUT_HZ`, for each Ready wait.
pub const READY_MS: u64 = 1_000;
/// Reference `WMI_SERVICE_READY_TIMEOUT_HZ`, both discovery and Unified Ready.
pub const WMI_READY_MS: u64 = 5_000;

/// Response deadline for the actual published startup command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Response {
    /// HTC connection: reference `ATH12K_HTC_CONN_SVC_TIMEOUT_HZ`.
    Connect,
    /// WMI INIT: reference `WMI_SERVICE_READY_TIMEOUT_HZ`.
    WmiInit,
    /// HTT version: reference `HTT_TARGET_VERSION_TIMEOUT_HZ`.
    HttVersion,
    /// Original hardware-group WMI setup completion.
    MloSetup,
}

impl Response {
    /// Reference duration in monotonic milliseconds.
    #[must_use = "use the actual command's response interval"]
    pub const fn millis(self) -> u64 {
        match self {
            Self::Connect => 1_000,
            Self::WmiInit | Self::MloSetup => WMI_READY_MS,
            Self::HttVersion => 3_000,
        }
    }
}
/// Maximum time to retry an unpublished mandatory control frame.
pub const PUBLICATION_MS: u64 = 1_000;
/// Minimum deferred retry interval for a full source ring.
pub const RETRY_MS: u64 = 1;

/// Incorrect startup clock transition or stale command identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Transition does not match the current deadline owner.
    State,
    /// Ticket differs from the original prepared or published command.
    Ticket,
    /// Absolute monotonic deadline cannot be represented.
    Time,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    BeforeHif,
    Ready {
        expires: u64,
        polled: bool,
    },
    Idle,
    Publication {
        ticket: ControlTicket,
        expires: u64,
        retry: u64,
    },
    Response {
        ticket: ControlTicket,
        expires: u64,
    },
}

/// Next deadline action; no new publication is implied by a timer firing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Due {
    /// No outstanding deadline.
    Idle,
    /// An actual deadline remains in the future.
    Wait,
    /// First Ready wait expired; request one CE service pass.
    PollReady,
    /// Second Ready wait expired.
    ReadyTimeout,
    /// Retry this still-unpublished command.
    Publish(ControlTicket),
    /// The original unpublished command exhausted its retry budget.
    PublicationTimeout(ControlTicket),
    /// The original published command is due for atomic timeout checking.
    ResponseTimeout(ControlTicket),
}

/// One boot's startup clock. A response timeout must still be validated
/// against the transport under its own serialization, since the actual
/// completion may race a scheduled worker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Clock {
    stage: Stage,
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock {
    /// Create before HIF startup; no deadline is armed yet.
    #[must_use = "retain the clock for the same boot"]
    pub const fn new() -> Self {
        Self {
            stage: Stage::BeforeHif,
        }
    }

    /// Start waiting only after actual HIF publication.
    /// # Errors
    /// Requires the original not-yet-started clock and a representable deadline.
    pub fn start(&mut self, now: u64) -> Result<(), Error> {
        if self.stage != Stage::BeforeHif {
            return Err(Error::State);
        }
        self.stage = Stage::Ready {
            expires: add(now, READY_MS)?,
            polled: false,
        };
        Ok(())
    }

    /// First Ready wait expired and the actual CE polling pass was queued.
    /// Start a fresh reference-length wait after that operation.
    /// # Errors
    /// Requires the first expired Ready deadline.
    pub fn polled(&mut self, now: u64) -> Result<(), Error> {
        if self.due(now) != Due::PollReady {
            return Err(Error::State);
        }
        self.stage = Stage::Ready {
            expires: add(now, READY_MS)?,
            polled: true,
        };
        Ok(())
    }

    /// Consume the original synchronized HTC Ready event.
    /// # Errors
    /// Requires either of the two Ready waits.
    pub const fn ready(&mut self) -> Result<(), Error> {
        if !matches!(self.stage, Stage::Ready { .. }) {
            return Err(Error::State);
        }
        self.stage = Stage::Idle;
        Ok(())
    }

    /// Remember the exact mapped but unpublished control command.
    /// # Errors
    /// Requires no outstanding startup command and a representable deadline.
    pub fn prepared(&mut self, ticket: ControlTicket, now: u64) -> Result<(), Error> {
        if self.stage != Stage::Idle {
            return Err(Error::State);
        }
        self.stage = Stage::Publication {
            ticket,
            expires: add(now, PUBLICATION_MS)?,
            retry: now,
        };
        Ok(())
    }

    /// The source ring was full; retain the same unpublished command and
    /// wait before retrying. Never extend the original publication limit.
    /// # Errors
    /// Requires the exact original unpublished command.
    pub fn retry(&mut self, ticket: ControlTicket, now: u64) -> Result<(), Error> {
        let Stage::Publication {
            ticket: original,
            expires,
            ..
        } = self.stage
        else {
            return Err(Error::State);
        };
        if original != ticket {
            return Err(Error::Ticket);
        }
        self.stage = Stage::Publication {
            ticket,
            expires,
            retry: add(now, RETRY_MS)?.min(expires),
        };
        Ok(())
    }

    /// Start the response deadline at the actual CE publication time.
    /// Setup-complete has no response and immediately retires the clock.
    /// # Errors
    /// Requires the exact original prepared command and representable time.
    pub fn published(
        &mut self,
        ticket: ControlTicket,
        now: u64,
        response: Option<Response>,
    ) -> Result<(), Error> {
        let Stage::Publication {
            ticket: original, ..
        } = self.stage
        else {
            return Err(Error::State);
        };
        if original != ticket {
            return Err(Error::Ticket);
        }
        self.stage = if let Some(response) = response {
            Stage::Response {
                ticket,
                expires: add(now, response.millis())?,
            }
        } else {
            Stage::Idle
        };
        Ok(())
    }

    /// Exact response operation still tracked by this clock.
    #[must_use = "reconcile the current transport ticket before testing expiry"]
    pub const fn response(&self) -> Option<ControlTicket> {
        match self.stage {
            Stage::Response { ticket, .. } => Some(ticket),
            _ => None,
        }
    }

    /// Retire the exact published deadline after its transport response.
    /// # Errors
    /// Rejects stale tickets and non-response stages.
    pub fn completed(&mut self, ticket: ControlTicket) -> Result<(), Error> {
        if self.response().ok_or(Error::State)? != ticket {
            return Err(Error::Ticket);
        }
        self.stage = Stage::Idle;
        Ok(())
    }

    /// Earliest monotonic wakeup; stale scheduled wakeups may simply recheck.
    #[must_use = "schedule the original serialized worker"]
    pub const fn deadline(&self) -> Option<u64> {
        match self.stage {
            Stage::Ready { expires, .. } | Stage::Response { expires, .. } => Some(expires),
            Stage::Publication { expires, retry, .. } => {
                Some(if retry < expires { retry } else { expires })
            }
            Stage::BeforeHif | Stage::Idle => None,
        }
    }

    /// Inspect the current clock without advancing transport or returning credits.
    #[must_use = "perform only the currently due startup operation"]
    pub const fn due(&self, now: u64) -> Due {
        match self.stage {
            Stage::BeforeHif | Stage::Idle => Due::Idle,
            Stage::Ready { expires, polled } if now >= expires => {
                if polled {
                    Due::ReadyTimeout
                } else {
                    Due::PollReady
                }
            }
            Stage::Publication {
                ticket, expires, ..
            } if now >= expires => Due::PublicationTimeout(ticket),
            Stage::Publication { ticket, retry, .. } if now >= retry => Due::Publish(ticket),
            Stage::Response { ticket, expires } if now >= expires => Due::ResponseTimeout(ticket),
            _ => Due::Wait,
        }
    }
}

const fn add(now: u64, interval: u64) -> Result<u64, Error> {
    match now.checked_add(interval) {
        Some(deadline) => Ok(deadline),
        None => Err(Error::Time),
    }
}
