// SPDX-License-Identifier: GPL-2.0-only
//! Outer Linux PCI entry lifecycle.
//!
//! The native device lifecycle owns actual DMA retirement. This layer
//! coordinates upper-layer publication with the non-fallible bus remove
//! boundary. A failed cleanup while still bound may be retried on remove;
//! once remove returns the DMA-domain lifetime has ended and the original
//! retained owner must not be accessed or released by this driver.

/// State of one original bus entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Private, prepared owner with no published upper interface.
    Prepared,
    /// Native startup and upper registration completed.
    Live,
    /// Admission closed; original graph retained for bound removal.
    Closed,
    /// Original graph fully retired before the bus releases DMA setup.
    Retired,
    /// Removal failed; original graph must be retained without reuse.
    Quarantined,
}

/// The original startup boundary that failed.
#[derive(Debug, Eq, PartialEq)]
pub enum Startup<E> {
    /// Native device startup failed.
    Native(E),
    /// Upper interface registration failed, possibly after partial publication.
    Frontend(E),
}

/// Failure to complete retirement. Containment is independent evidence
/// and never substitutes for a successful physical fence.
#[derive(Debug, Eq, PartialEq)]
pub struct Retained<E> {
    /// Original retirement failure.
    pub retirement: E,
    /// Additional failure to disable bus mastering/drain transactions.
    pub containment: Option<E>,
}

/// Outcome of a failed probe.
#[derive(Debug, Eq, PartialEq)]
pub enum ProbeFailure<E> {
    /// Original owner was not private and prepared.
    State(State),
    /// Startup failed and retirement completed. Return a Linux probe error.
    Retired(Startup<E>),
    /// Startup and retirement failed. Return a closed, still-bound owner.
    Closed {
        /// Original startup failure.
        startup: Startup<E>,
        /// Independent retirement and containment results.
        retained: Retained<E>,
    },
}

/// Result of an unsuccessful non-fallible removal.
#[derive(Debug, Eq, PartialEq)]
pub enum RemovalFailure<E> {
    /// This removal failed; retain the complete original owner permanently.
    Retained(Retained<E>),
    /// A previous remove already quarantined this owner. It cannot be retried.
    Quarantined,
}

/// Platform operations over one original private owner.
pub trait Platform {
    /// Original platform failure.
    type Error;

    /// Start native hardware without publishing upper-layer entry points.
    /// # Errors
    /// Native startup failed; keep all owners for retirement.
    fn start(&mut self) -> Result<(), Self::Error>;

    /// Open entry and register the frontend.
    /// # Errors
    /// Registration failed; close must undo partial publication.
    fn publish(&mut self) -> Result<(), Self::Error>;

    /// Permanently close upper admission, join all upper producers and
    /// return outstanding exclusive leases. Must also handle a partial
    /// publication. No platform-owned callback may retain an entry borrow.
    ///
    /// # Errors
    /// Some original producer or exclusive lease has not joined. The
    /// native graph must not be retired until this operation succeeds.
    fn close(&mut self) -> Result<(), Self::Error>;

    /// Retire the native graph through its original physical fence.
    /// # Errors
    /// The original graph remains owned, possibly partly retired.
    fn retire_native(&mut self) -> Result<(), Self::Error>;

    /// Join the shared frontend only after native fence/drain callbacks.
    /// The original shared inventory and terminal owners must remain
    /// alive until this operation succeeds. No hardware access is allowed.
    ///
    /// # Errors
    /// Original frontend or terminal ownership has not drained.
    fn retire_frontend(&mut self) -> Result<(), Self::Error>;

    /// Best-effort containment while the PCI device is still bound.
    /// This does not release any DMA mappings or qualify a fence.
    /// # Errors
    /// Bus mastering or transaction quiescence could not be verified.
    fn contain(&mut self) -> Result<(), Self::Error>;
}

/// Last completed retirement boundary, separate from external admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Cleanup {
    Close,
    Native,
    Frontend,
}

/// One non-reusable outer bus entry.
#[derive(Debug)]
pub struct Owner {
    state: State,
    cleanup: Cleanup,
}

impl Owner {
    /// Create a private entry.
    #[must_use = "retain the original bus owner through removal"]
    pub const fn new() -> Self {
        Self {
            state: State::Prepared,
            cleanup: Cleanup::Close,
        }
    }

    /// Last completed outer boundary.
    #[must_use = "only live entries may admit upper operations"]
    pub const fn state(&self) -> State {
        self.state
    }

    fn retire<P: Platform>(&mut self, platform: &mut P) -> Result<(), Retained<P::Error>> {
        if self.cleanup == Cleanup::Close {
            if let Err(retirement) = platform.close() {
                return Err(Retained {
                    retirement,
                    containment: platform.contain().err(),
                });
            }
            self.cleanup = Cleanup::Native;
        }
        if self.cleanup == Cleanup::Native {
            if let Err(retirement) = platform.retire_native() {
                return Err(Retained {
                    retirement,
                    containment: platform.contain().err(),
                });
            }
            self.cleanup = Cleanup::Frontend;
        }
        // Native hardware and DMA owners are already retired. In particular
        // do not touch the device again on a frontend-only retirement error.
        platform.retire_frontend().map_err(|retirement| Retained {
            retirement,
            containment: None,
        })?;
        self.state = State::Retired;
        Ok(())
    }

    /// Start the original owner. On a retained failure the bus must keep
    /// it bound, with no upper admission, so remove can retry retirement.
    /// # Errors
    /// Invalid state or original startup and cleanup errors.
    pub fn probe<P: Platform>(&mut self, platform: &mut P) -> Result<(), ProbeFailure<P::Error>> {
        if self.state != State::Prepared {
            return Err(ProbeFailure::State(self.state));
        }
        let result = platform
            .start()
            .map_err(Startup::Native)
            .and_then(|()| platform.publish().map_err(Startup::Frontend));
        match result {
            Ok(()) => {
                self.state = State::Live;
                Ok(())
            }
            Err(startup) => {
                self.state = State::Closed;
                match self.retire(platform) {
                    Ok(()) => Err(ProbeFailure::Retired(startup)),
                    Err(retained) => Err(ProbeFailure::Closed { startup, retained }),
                }
            }
        }
    }

    /// Handle the last opportunity to retire before Linux removes the
    /// device's DMA-domain ownership. Failure is terminal quarantine,
    /// not a retryable unbind or permission to create a new generation.
    /// # Errors
    /// Original retirement failure and independent containment result.
    pub fn remove<P: Platform>(
        &mut self,
        platform: &mut P,
    ) -> Result<(), RemovalFailure<P::Error>> {
        match self.state {
            State::Prepared | State::Live => {
                self.state = State::Closed;
            }
            State::Closed => {}
            State::Retired => return Ok(()),
            State::Quarantined => return Err(RemovalFailure::Quarantined),
        }
        self.retire(platform).map_err(|error| {
            self.state = State::Quarantined;
            RemovalFailure::Retained(error)
        })
    }
}

impl Default for Owner {
    fn default() -> Self {
        Self::new()
    }
}
