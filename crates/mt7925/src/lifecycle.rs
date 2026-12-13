// SPDX-License-Identifier: GPL-2.0-only
//! Order one device's startup and irreversible retirement.
//!
//! The platform retains the actual owners and physical fence. This state
//! machine records only the order of completed operations; it cannot
//! manufacture DMA quiescence evidence.

/// Outer PCI entry and frontend publication/retirement ordering.
pub mod entry;
/// Reversible upper and physical power transition ordering.
pub mod power;

/// Externally observable device admission and retirement progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// CPU-only owners allocated; no new DMA address exposed.
    Prepared,
    /// Firmware initialized; upper layers may enter device operations.
    Live,
    /// Startup failed or retirement started; no new upper-layer operations.
    Closing {
        /// Hardware may know one or more DMA addresses.
        exposed: bool,
    },
    /// All IRQ, command, status and submission producers joined.
    Closed {
        /// An actual platform fence is still required if addresses escaped.
        exposed: bool,
    },
    /// The platform has established and retained the actual device fence.
    Fenced,
    /// All retained resources released.
    Retired,
}

/// An individually fallible lifecycle boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    /// Reset prior hardware and stop WFDMA.
    Reset,
    /// Arm and configure the complete ring inventory.
    Expose,
    /// Fully populate both RX rings.
    Refill,
    /// Install the IRQ registration.
    Register,
    /// Enable bus mastering and start WFDMA.
    StartDma,
    /// Download firmware through the installed command owner.
    Boot,
    /// Discover device configuration and establish initial receive policy.
    Discover,
    /// Activate the firmware-reserved global station.
    GlobalStation,
    /// Close admission and join every producer.
    Close,
    /// Establish the platform's actual physical DMA fence.
    Fence,
    /// Retire the owners, including all original streaming mappings.
    Release,
}

/// Lifecycle operation failure, preserving the original cause and stage.
#[derive(Debug, Eq, PartialEq)]
pub enum Failure<E> {
    /// Operation cannot run in the current state.
    State(State),
    /// The platform operation failed and retained its owners.
    Stage {
        /// Exact failing step.
        stage: Stage,
        /// Original platform error.
        error: E,
    },
}

/// A failed probe, including its independent retirement outcome.
#[derive(Debug, Eq, PartialEq)]
pub enum StartupFailure<E> {
    /// Probe was rejected without modifying an existing graph.
    State(State),
    /// Startup failed, but the original graph was fully retired.
    Retired(Failure<E>),
    /// Both startup and retirement failed; retry the retained graph.
    Retained {
        /// Original startup failure.
        startup: Failure<E>,
        /// Most recent failed retirement boundary.
        retirement: Failure<E>,
    },
}

/// Platform operations over one retained set of device resources.
///
/// Startup steps are attempted once. Failed exposure is treated as
/// potentially published. Close, fence and release must support retry
/// without recreating, rearming or discarding an earlier owner. The
/// platform must retain actual fence evidence independently of this state.
pub trait Platform {
    /// Error from a hardware, kernel or MAC operation.
    type Error;

    /// Reset the prior device state while new DMA addresses remain private.
    /// # Errors
    /// Hardware reset, WFDMA stop or access failed.
    fn reset(&mut self) -> Result<(), Self::Error>;
    /// Arm all owners before publishing any DMA address.
    /// # Errors
    /// A ring could not be armed or configured; treat exposure as possible.
    fn expose(&mut self) -> Result<(), Self::Error>;
    /// Fill the entire original RX inventory before IRQ/DMA admission.
    /// # Errors
    /// Allocation, mapping or ring publication failed.
    fn refill(&mut self) -> Result<(), Self::Error>;
    /// Register the actual IRQ owner while interrupts are masked.
    /// # Errors
    /// IRQ or vector allocation/registration failed.
    fn register(&mut self) -> Result<(), Self::Error>;
    /// Start WFDMA using the installed, fully posted owners.
    /// # Errors
    /// Bus mastering or WFDMA startup failed.
    fn start_dma(&mut self) -> Result<(), Self::Error>;
    /// Boot firmware over the live native command transport.
    /// # Errors
    /// Firmware download or readiness confirmation failed.
    fn boot(&mut self) -> Result<(), Self::Error>;
    /// Establish acknowledged device configuration.
    /// # Errors
    /// Firmware inventory or initial configuration was rejected.
    fn discover(&mut self) -> Result<(), Self::Error>;
    /// Install the firmware-reserved global station in the host registry.
    /// # Errors
    /// Host registry or status owner activation failed.
    fn global_station(&mut self) -> Result<(), Self::Error>;
    /// Stop new admission, remove IRQ and join all original producers.
    /// # Errors
    /// A producer could not be synchronized or joined.
    fn close(&mut self) -> Result<(), Self::Error>;
    /// Establish the actual physical fence and retain the evidence.
    /// # Errors
    /// Physical reset or transaction quiescence could not be established.
    fn fence(&mut self) -> Result<(), Self::Error>;
    /// Release all remaining owners, preserving failed owners for retry.
    ///
    /// If exposed, the platform must use its retained physical fence.
    /// Otherwise every new DMA owner must still be private and unarmed.
    /// # Errors
    /// An original owner could not be retired; retain it for retry.
    fn release(&mut self, exposed: bool) -> Result<(), Self::Error>;
}

/// Exclusive lifecycle owner for one prepared resource graph.
#[derive(Debug)]
pub struct Owner {
    state: State,
}

impl Owner {
    /// Begin with CPU-only allocations and no published DMA addresses.
    #[must_use = "retain one lifecycle owner for each prepared device"]
    pub const fn new() -> Self {
        Self {
            state: State::Prepared,
        }
    }

    /// The last verified admission/retirement boundary.
    #[must_use = "do not admit device operations unless live"]
    pub const fn state(&self) -> State {
        self.state
    }

    fn step<P: Platform>(
        platform: &mut P,
        stage: Stage,
        action: impl FnOnce(&mut P) -> Result<(), P::Error>,
    ) -> Result<(), Failure<P::Error>> {
        action(platform).map_err(|error| Failure::Stage { stage, error })
    }

    /// Start the exact original prepared resource graph.
    ///
    /// # Errors
    /// Invalid state or any platform startup failure. On error the owner
    /// enters irreversible retirement, with exposure recorded before the
    /// first possibly device-visible action.
    pub fn start<P: Platform>(&mut self, platform: &mut P) -> Result<(), Failure<P::Error>> {
        if self.state != State::Prepared {
            return Err(Failure::State(self.state));
        }
        self.state = State::Closing { exposed: false };
        Self::step(platform, Stage::Reset, P::reset)?;
        self.state = State::Closing { exposed: true };
        Self::step(platform, Stage::Expose, P::expose)?;
        Self::step(platform, Stage::Refill, P::refill)?;
        Self::step(platform, Stage::Register, P::register)?;
        Self::step(platform, Stage::StartDma, P::start_dma)?;
        Self::step(platform, Stage::Boot, P::boot)?;
        Self::step(platform, Stage::Discover, P::discover)?;
        Self::step(platform, Stage::GlobalStation, P::global_station)?;
        self.state = State::Live;
        Ok(())
    }

    /// Probe the graph and retire it immediately if any startup stage fails.
    ///
    /// The caller retains the original owner on `StartupFailure::Retained`.
    /// An invalid probe of an existing graph never triggers its retirement.
    /// # Errors
    /// Invalid state, startup failure with complete retirement, or startup
    /// failure with an independently failed retirement stage.
    pub fn probe<P: Platform>(&mut self, platform: &mut P) -> Result<(), StartupFailure<P::Error>> {
        if self.state != State::Prepared {
            return Err(StartupFailure::State(self.state));
        }
        let Err(startup) = self.start(platform) else {
            return Ok(());
        };
        match self.retire(platform) {
            Ok(()) => Err(StartupFailure::Retired(startup)),
            Err(retirement) => Err(StartupFailure::Retained {
                startup,
                retirement,
            }),
        }
    }

    /// Retire the original graph. On failure, retry the same owner.
    /// No later step executes before the preceding proof succeeds.
    ///
    /// # Errors
    /// A platform close, physical fence or owner retirement failed.
    pub fn retire<P: Platform>(&mut self, platform: &mut P) -> Result<(), Failure<P::Error>> {
        match self.state {
            State::Prepared => self.state = State::Closing { exposed: false },
            State::Live => self.state = State::Closing { exposed: true },
            State::Retired => return Ok(()),
            _ => {}
        }
        if let State::Closing { exposed } = self.state {
            Self::step(platform, Stage::Close, P::close)?;
            self.state = State::Closed { exposed };
        }
        if self.state == (State::Closed { exposed: true }) {
            Self::step(platform, Stage::Fence, P::fence)?;
            self.state = State::Fenced;
        }
        let exposed = self.state == State::Fenced;
        Self::step(platform, Stage::Release, |p| p.release(exposed))?;
        self.state = State::Retired;
        Ok(())
    }
}

impl Default for Owner {
    fn default() -> Self {
        Self::new()
    }
}
