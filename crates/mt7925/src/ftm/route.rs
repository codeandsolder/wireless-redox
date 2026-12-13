// SPDX-License-Identifier: GPL-2.0-only
//! Exclusive host timing-report route and original latch retirement.
//!
//! The recovered RAM layout is specific to the original uncompressed Wyse
//! firmware pair. It is not a generic MT7925 capability or a request ABI.
//! The caller owns the actual negotiated session, RF, awake device and
//! producer exclusion, and serializes every operation with the existing
//! BAR/remap owner. No independent MMIO owner is introduced here.

use core::num::{NonZeroU32, NonZeroU64};

mod host;
mod preload;

use super::{
    PhyTimingInput, TimingReport,
    admission::{Candidate, LatchWindow, checked_ordinary_snapshot},
    correction::TableAdjustment,
    engine::{
        Banks, CoefficientImage, EngineFailure, EngineFault, EngineHistory, EngineIo, EngineOwner,
        ReportInput, ReportIo, ReportProgress, ReportTransaction, RetiredReport, RetirementError,
        SelectorReadback,
    },
};
use crate::{
    board_policy::{Digests, Identity},
    mmio::{self, Address, Registers},
    session::Epoch,
};

const ROUTE: Address = Address::Physical(0x820e_701c);
const READY: Address = Address::Physical(0x820e_5060);
const STOCK: u32 = 0xd803;
const HOST: u32 = 0xd001;
const MASK: u32 = 0x3802;
const STATUS: u32 = 0xf000_0000;
const IDLE: u32 = 0xe000_0000;
const STATE: u32 = 0x0226_7e48;
const SELECTOR: u32 = 0x0225_dab8;
const BIAS: u32 = 0x0225_dae4; // workspace +0x150 (lab snapshot word 42)
const TABLE: u32 = 0x0223_00a0;
const RESIDUAL: u32 = 0x0225_db14;
const INDEXED_SELECTOR: u32 = 0x830a_5e64;

/// Runtime witness for the physically qualified indexed command semantics.
/// Require a real strobe readback for each command family independently;
/// one family cannot qualify the other. Reset for each route.
#[derive(Debug, Default)]
struct SelectorWitness {
    coefficient: bool,
    candidate: bool,
}

impl SelectorWitness {
    const fn readback(&self) -> SelectorReadback {
        match (self.coefficient, self.candidate) {
            (true, true) => SelectorReadback::CommandBitCleared,
            (true, false) => SelectorReadback::Coefficient,
            (false, true) => SelectorReadback::Candidate,
            (false, false) => SelectorReadback::Live,
        }
    }

    fn observe(&mut self, requested: u32, actual: u32) {
        if actual == requested & !0x10 {
            match requested & 0x1e {
                0x14 => self.coefficient = true,
                0x1a => self.candidate = true,
                _ => {}
            }
        } else {
            *self = Self::default();
        }
    }
}

/// Failure in the original route/latch authority.
#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Original route or session is not available.
    State,
    /// Route, latch, or report identity changed.
    Identity,
    /// The observed table path or report format is not qualified.
    Input,
    /// Read/write or remap restoration failed.
    Register(mmio::Error<E>),
    /// Readback did not establish the requested physical transition.
    Readback,
    /// A physical transition is uncertain; recover the original device.
    Recovery,
}

impl<E> From<mmio::Error<E>> for Error<E> {
    fn from(error: mmio::Error<E>) -> Self {
        Self::Register(error)
    }
}

/// Actual source image qualification, tied to the original boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile(Epoch);

impl Profile {
    /// Boot whose retained firmware layout was qualified.
    #[must_use = "use the profile only for its original firmware boot"]
    pub const fn epoch(self) -> Epoch {
        self.0
    }

    /// Select only the original firmware pair and board used by the
    /// active-bank physical controls. The adapter supplies the digests
    /// of the actual retained boot images, not reported version strings.
    #[must_use = "do not infer the original RAM layout from chip identity"]
    pub fn qualify(epoch: Epoch, identity: Identity, digests: Digests) -> Option<Self> {
        (identity == Identity::WYSE && digests == Digests::WYSE).then_some(Self(epoch))
    }
}

/// Original held latch, captured twice while the ready indication stayed
/// asserted. The serial is allocated by the route owner, not the RX vector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    owner: EngineOwner,
    observation: Observation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Observation {
    phy: PhyTimingInput,
    ancillary: [u32; 3],
    selector: Option<u8>,
    bias: i32,
    table_gate: u8,
    residual: u32,
}

impl Snapshot {
    /// Original physical report identity.
    #[must_use = "bind the original report rather than a later snapshot"]
    pub const fn owner(self) -> EngineOwner {
        self.owner
    }
}

#[derive(Clone, Copy, Debug)]
struct Held {
    snapshot: Snapshot,
    window: LatchWindow,
    latest_at: u64,
    admitted: bool,
}

#[derive(Debug)]
enum Authority {
    Firmware,
    Host(host::Arm),
}

#[derive(Debug)]
struct Session {
    authority: Authority,
    serial: NonZeroU64,
    since: u64,
    original: u32,
    held: Option<Held>,
    last_phy: Option<PhyTimingInput>,
    coefficients: Option<(Banks, CoefficientImage)>,
    preloaded_selector: Option<u32>,
    page: Option<mmio::L2Page>,
    selector: SelectorWitness,
    residual: Option<u32>,
    abort: bool,
}

#[derive(Debug)]
enum Reservation {
    Free,
    Preparing(NonZeroU64, preload::Preload),
    Routed(Session),
}

/// Single original physical route controller. Retain the controller on
/// uncertain publication or retirement; dropping it is not a reset fence.
#[must_use = "retain the original route owner through restoration or physical reset"]
#[derive(Debug)]
pub struct Owner {
    profile: Profile,
    next: u64,
    last_session: u64,
    reservation: Reservation,
    faulted: bool,
}

impl Owner {
    /// Create the sole route owner for the original boot. The platform
    /// must never construct a second one over the same physical BAR.
    pub const fn new(profile: Profile) -> Self {
        Self {
            profile,
            next: 0,
            last_session: 0,
            reservation: Reservation::Free,
            faulted: false,
        }
    }

    /// Whether this original route requires device recovery.
    #[must_use = "retain resources until the physical recovery fence"]
    pub const fn faulted(&self) -> bool {
        self.faulted
    }

    /// Whether the pre-negotiation reservation or host route journal remains retained.
    #[must_use = "do not release session or BAR ownership before restoration"]
    pub const fn active(&self) -> bool {
        !matches!(self.reservation, Reservation::Free)
    }

    const fn routed(&self) -> Option<&Session> {
        match &self.reservation {
            Reservation::Routed(session) => Some(session),
            _ => None,
        }
    }

    const fn routed_mut(&mut self) -> Option<&mut Session> {
        match &mut self.reservation {
            Reservation::Routed(session) => Some(session),
            _ => None,
        }
    }

    fn session<E>(&self, serial: NonZeroU64) -> Result<&Session, Error<E>> {
        if self.faulted {
            return Err(Error::Recovery);
        }
        self.routed()
            .filter(|s| s.serial == serial)
            .ok_or(Error::Identity)
    }

    const fn fault<T, E>(&mut self, result: Result<T, Error<E>>) -> Result<T, Error<E>> {
        if result.is_err() {
            self.faulted = true;
            if let Some(session) = self.routed_mut() {
                session.coefficients = None;
                session.preloaded_selector = None;
            }
        }
        result
    }

    /// Reserve the original idle PHY for this one upcoming exchange and
    /// capture its disabled-gate and selector witnesses. The caller must
    /// already hold continuous, independent exclusion of all competing
    /// PHY/MCU producers, RF changes and power/reset transitions, through
    /// upload, negotiation, activation and report retirement. Neither
    /// this reservation nor an idle register observation grants exclusion.
    /// No coefficient, route or ACK register is written by reservation.
    ///
    /// # Errors
    /// Foreign or reused session, busy route, invalid geometry or idle state,
    /// register access or remap failure.
    pub fn reserve_preload<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        epoch: Epoch,
        session: NonZeroU64,
        width: u8,
        primary: u8,
        polls: NonZeroU32,
    ) -> Result<(), Error<B::Error>> {
        if self.faulted {
            return Err(Error::Recovery);
        }
        if self.active() || self.profile.0 != epoch || session.get() <= self.last_session {
            return Err(Error::State);
        }
        let result = preload::Preload::new(registers, width, primary, polls);
        let prepared = if registers.is_faulted() {
            self.fault(result)?
        } else {
            result?
        };
        self.last_session = session.get();
        self.reservation = Reservation::Preparing(session, prepared);
        Ok(())
    }

    /// Advance the original coefficient upload before negotiation. Keep
    /// the same reservation and physical exclusion across every bounded
    /// batch. A completed upload retains the reservation until activation
    /// or explicit cancellation, not merely until the last register write.
    ///
    /// # Errors
    /// Foreign/cancelled reservation, lost original idle witness, exhausted
    /// budget, physical access or remap failure. An uncertain operation
    /// retains the owner for recovery rather than permitting another session.
    pub fn preload<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        session: NonZeroU64,
        units: NonZeroU32,
        delay: impl FnMut(u32),
    ) -> Result<bool, WorkError<B::Error>> {
        self.advance_preload(registers, session, units, delay, false)
    }

    /// Cancel an idle reservation before negotiation, finishing only an
    /// already-started coefficient command. Returns true when the physical
    /// idle boundary and remap restoration are verified, without certifying
    /// any image. A pending cancellation must be advanced with this method.
    ///
    /// # Errors
    /// Foreign reservation, lost idle/producer authority or uncertain command.
    pub fn cancel_preload<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        session: NonZeroU64,
        units: NonZeroU32,
        delay: impl FnMut(u32),
    ) -> Result<bool, WorkError<B::Error>> {
        self.advance_preload(registers, session, units, delay, true)
    }

    fn advance_preload<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        session: NonZeroU64,
        units: NonZeroU32,
        delay: impl FnMut(u32),
        cancel: bool,
    ) -> Result<bool, WorkError<B::Error>> {
        if self.faulted {
            return Err(WorkError::Route(Error::Recovery));
        }
        let Reservation::Preparing(serial, preparation) = &mut self.reservation else {
            return Err(WorkError::Route(Error::Identity));
        };
        if *serial != session {
            return Err(WorkError::Route(Error::Identity));
        }
        if !cancel && preparation.cancelling() {
            return Err(WorkError::Route(Error::State));
        }
        let result = preparation.advance(registers, units, delay, cancel);
        match result {
            Ok(done) => {
                if done && cancel {
                    self.reservation = Reservation::Free;
                }
                Ok(done)
            }
            Err(error) => {
                self.faulted = true;
                Err(error)
            }
        }
    }

    /// Install only the observed active-bank host route after the original
    /// MAC session negotiated with firmware. No route change is attempted
    /// before the stock ready state and original firmware state are present.
    /// A matching completed pre-negotiation reservation is consumed here;
    /// continuous producer exclusion remains the caller's responsibility.
    /// A cold exchange may also start without such a reservation. The caller
    /// excludes RX admission through the clock sample taken after verified
    /// publication, using the same clock as its ingress timestamps.
    ///
    /// # Errors
    /// Stale session, unsupported state, register error or uncertain write.
    pub fn begin<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        epoch: Epoch,
        session: NonZeroU64,
        now: impl FnOnce() -> u64,
    ) -> Result<(), Error<B::Error>> {
        if self.faulted {
            return Err(Error::Recovery);
        }
        if self.profile.0 != epoch {
            return Err(Error::State);
        }
        let prepared = self.prepared(session)?;
        let observed = registers.scoped(|regs| {
            let original = read(regs, ROUTE)?;
            if original != STOCK
                || read(regs, READY)? & STATUS != IDLE
                || physical(regs, STATE)? != 6
            {
                return Err(Error::State);
            }
            Ok(original)
        });
        let original = if registers.is_faulted() {
            self.fault(observed)?
        } else {
            observed?
        };
        let (coefficients, preloaded_selector) = if let Some((image, marker)) = prepared {
            let result = registers.scoped(|registers| {
                preload::verify_marker(registers, marker)?;
                if read(registers, ROUTE)? != original
                    || read(registers, READY)? & STATUS != IDLE
                    || physical(registers, STATE)? != 6
                {
                    return Err(Error::Identity);
                }
                Ok(())
            });
            self.fault(result)?;
            (
                Some((Banks::new(0, 0).ok_or(Error::Input)?, image)),
                Some(marker),
            )
        } else {
            (None, None)
        };
        self.publish(
            session,
            original,
            coefficients,
            preloaded_selector,
            Authority::Firmware,
        );
        let result = registers
            .write(ROUTE, (original & !MASK) | (HOST & MASK))
            .map_err(Error::from)
            .and_then(|()| {
                if read(registers, ROUTE)? != HOST {
                    return Err(Error::Readback);
                }
                Ok(())
            });
        self.fault(result)?;
        self.routed_mut().ok_or(Error::State)?.since = now();
        Ok(())
    }

    fn prepared<E>(
        &self,
        session: NonZeroU64,
    ) -> Result<Option<(CoefficientImage, u32)>, Error<E>> {
        let prepared = match &self.reservation {
            Reservation::Preparing(serial, preparation) if *serial == session => {
                Some(preparation.completed().ok_or(Error::State)?)
            }
            Reservation::Preparing(..) => return Err(Error::Identity),
            Reservation::Free if session.get() > self.last_session => None,
            _ => return Err(Error::State),
        };
        Ok(prepared)
    }

    fn publish(
        &mut self,
        session: NonZeroU64,
        original: u32,
        coefficients: Option<(Banks, CoefficientImage)>,
        preloaded_selector: Option<u32>,
        authority: Authority,
    ) {
        self.last_session = session.get();
        // Install the retained route/arming journal before any posted write.
        self.reservation = Reservation::Routed(Session {
            authority,
            serial: session,
            since: 0,
            original,
            held: None,
            last_phy: None,
            coefficients,
            preloaded_selector,
            page: None,
            selector: SelectorWitness::default(),
            residual: None,
            abort: false,
        });
    }

    /// Arm the physically qualified cold/warm host profile before ordinary
    /// FTM request publication. The upper owner must already exclude all
    /// competing producers, RF changes and power/reset transitions, retain
    /// the awake device, and fence RX admission until the returned cutoff.
    /// No firmware FTM session or private scratch is used. A sampled idle
    /// state or a command reservation alone does not grant that exclusion.
    ///
    /// # Errors
    /// Stale session, incomplete preload, unsupported baseline, register
    /// error or uncertain arming. Retain the journal for recovery on error.
    #[inline(never)]
    pub fn begin_host<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        epoch: Epoch,
        session: NonZeroU64,
        now: impl FnOnce() -> u64,
    ) -> Result<(), Error<B::Error>> {
        if self.faulted {
            return Err(Error::Recovery);
        }
        if self.profile.0 != epoch {
            return Err(Error::State);
        }
        let prepared = self.prepared(session)?;
        let observed = registers.scoped(host::Arm::capture);
        let arm = if registers.is_faulted() {
            self.fault(observed)?
        } else {
            observed?
        };
        let (coefficients, marker) = if let Some((image, marker)) = prepared {
            let result = registers.scoped(|regs| preload::verify_marker(regs, marker));
            self.fault(result)?;
            (
                Some((Banks::new(0, 0).ok_or(Error::Input)?, image)),
                Some(marker),
            )
        } else {
            (None, None)
        };
        self.publish(session, STOCK, coefficients, marker, Authority::Host(arm));
        let result = registers.scoped(|regs| {
            let active = self.routed_mut().ok_or(Error::State)?;
            let Authority::Host(arm) = &mut active.authority else {
                return Err(Error::State);
            };
            arm.activate(regs)
        });
        self.fault(result)?;
        let active = self.routed_mut().ok_or(Error::State)?;
        active.since = now();
        // The host initializes and owns this software scratch. Cold
        // physical JiNgDz observed the original firmware scratch at zero;
        // never import stale firmware residual or bias into this mode.
        active.residual = Some(0);
        Ok(())
    }

    /// Observe the original held PHY and retain the first coherent latch.
    /// No ready report is a normal idle result. A changing first observed
    /// identity, route revocation or inaccessible registers faults the owner.
    ///
    /// # Errors
    /// Stale session, hardware access/identity failure, unqualified input
    /// or exhaustion of the original report serial.
    pub fn observe<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        session: NonZeroU64,
        now: u64,
        budget: NonZeroU64,
    ) -> Result<Option<Snapshot>, Error<B::Error>> {
        let active = self.session(session)?;
        if active.abort || active.held.is_some_and(|held| held.admitted) {
            return Err(Error::State);
        }
        if now < active.since {
            return self.fault(Err(Error::Identity));
        }
        let result =
            registers.scoped(|registers| observe(registers, active.last_phy, &active.authority));
        let Some(observation) = self.fault(result)? else {
            if self.session(session)?.held.is_some() {
                return self.fault(Err(Error::Identity));
            }
            return Ok(None);
        };
        if let Some(held) = self.session(session)?.held {
            if now < held.latest_at || observation != held.snapshot.observation {
                return self.fault(Err(Error::Identity));
            }
            self.routed_mut()
                .ok_or(Error::State)?
                .held
                .as_mut()
                .ok_or(Error::State)?
                .latest_at = now;
            return Ok(Some(held.snapshot));
        }
        let Some(serial) = self.next.checked_add(1).and_then(NonZeroU64::new) else {
            return self.fault(Err(Error::State));
        };
        let Some(window) = LatchWindow::new(self.session(session)?.since, now, budget) else {
            return self.fault(Err(Error::State));
        };
        self.next = serial.get();
        let snapshot = Snapshot {
            owner: EngineOwner {
                epoch: self.profile.0,
                report: serial,
            },
            observation,
        };
        let active = self.routed_mut().ok_or(Error::State)?;
        active.held = Some(Held {
            snapshot,
            window,
            latest_at: now,
            admitted: false,
        });
        Ok(Some(snapshot))
    }

    /// Bind exactly one original RX descriptor/TMR candidate to the held
    /// snapshot and construct its estimator transaction. The caller has
    /// checked peer/session/channel and capture ownership; a numeric vector
    /// alone is not a logical session. Residual history is seeded from the
    /// actual first snapshot, then retained only after successful retirement.
    ///
    /// # Errors
    /// Expired, duplicate, foreign or ambiguous pair; unsupported table
    /// or input geometry.
    #[inline(never)] // Keep construction separate from the kernel's heap owner handoff.
    pub fn admit(
        &mut self,
        session: NonZeroU64,
        now: u64,
        snapshot: Snapshot,
        report: TimingReport<'_>,
        candidates: impl IntoIterator<Item = Candidate>,
        poll_budget: u32,
    ) -> Result<Transaction, Error<core::convert::Infallible>> {
        let active = self.session(session)?;
        let held = active.held.ok_or(Error::State)?;
        if held.admitted || snapshot != held.snapshot || active.abort || now < held.latest_at {
            return Err(Error::Identity);
        }
        let input = report.input();
        let vector = held.window.select(now, candidates).ok_or(Error::Identity)?;
        if input.rx_vector_candidate() != Some(vector) {
            return Err(Error::Identity);
        }
        let observation = snapshot.observation;
        let table = TableAdjustment::from_gate(observation.table_gate, None).ok_or(Error::Input)?;
        if input.metadata >> 14 != 0 {
            return Err(Error::Input);
        }
        let input = ReportInput {
            report: input,
            phy: observation.phy,
            physical: 0,
            ancillary: observation.ancillary,
            table,
            bias: observation.bias,
        };
        let history = EngineHistory::from_residual(
            self.profile.0,
            active.residual.unwrap_or(observation.residual),
        );
        let engine = ReportTransaction::new(snapshot.owner, input, history, poll_budget)
            .map_err(|_| Error::Input)?;
        let held = self
            .routed_mut()
            .ok_or(Error::State)?
            .held
            .as_mut()
            .ok_or(Error::State)?;
        held.admitted = true;
        held.latest_at = now;
        Ok(Transaction {
            owner: snapshot.owner,
            engine,
            state: WorkState::Pending,
        })
    }

    /// Actual ingress cutoff published after verified route setup or ACK.
    /// # Errors
    /// Foreign or faulted physical session.
    pub fn ingress_cutoff(
        &self,
        session: NonZeroU64,
    ) -> Result<u64, Error<core::convert::Infallible>> {
        Ok(self.session(session)?.since)
    }

    /// Admit the exact original frame/TMR retained by the shared producer
    /// table. Both arrival orders and terminal frames are supported.
    /// # Errors
    /// Lost, expired, foreign or ambiguous capture, or invalid engine input.
    #[inline(never)] // Do not move large transactions through nested kernel frames.
    pub fn admit_capture<S: core::ops::DerefMut<Target = [super::ingress::Slot]>>(
        &mut self,
        session: NonZeroU64,
        now: u64,
        snapshot: Snapshot,
        table: &super::ingress::Table<S>,
        poll_budget: u32,
    ) -> Result<(Transaction, super::ingress::Receipt), Error<core::convert::Infallible>> {
        let active = self.session(session)?;
        let held = active.held.ok_or(Error::State)?;
        if held.admitted || snapshot != held.snapshot || active.abort {
            return Err(Error::Identity);
        }
        let pair = table
            .select(self.profile.0, session, active.since, held.window, now)
            .ok_or(Error::Identity)?;
        let receipt = pair.receipt(snapshot.owner);
        let transaction = self.admit(
            session,
            now,
            snapshot,
            pair.report,
            core::iter::once(pair.candidate),
            poll_budget,
        )?;
        Ok((transaction, receipt))
    }

    fn engine<'a, B: mmio::Io, D: FnMut(u32)>(
        &'a mut self,
        registers: &'a mut Registers<B>,
        session: NonZeroU64,
        owner: EngineOwner,
        delay: D,
    ) -> Result<Engine<'a, B, D>, Error<B::Error>> {
        let held = self.session(session)?.held.ok_or(Error::State)?;
        if !held.admitted || held.snapshot.owner != owner {
            return Err(Error::Identity);
        }
        // The borrow alone performs no physical access. The estimator
        // verifies the complete owner at the start of every bounded pass;
        // cancellation and acknowledgement each have their own verified
        // entry point. Do not repeat that receipt merely to build the IO
        // adapter. The page probe also verifies before any aperture read.
        Ok(Engine {
            route: self,
            registers,
            owner,
            delay,
            retired: false,
            selector_request: None,
        })
    }

    /// Advance the exact admitted report in a bounded service pass.
    /// On completion, restore the remap scope and acknowledge the latch
    /// immediately under the same register and RX-admission ownership.
    /// Only a physically retired report can escape this API. The clock
    /// callback samples the new ingress cutoff after the verified ACK;
    /// it is not called for pending or failed work.
    ///
    /// # Errors
    /// Wrong transaction, lost original latch, estimator or retirement
    /// failure, or uncertain remap restoration.
    pub fn service<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        session: NonZeroU64,
        transaction: &mut Transaction,
        units: NonZeroU32,
        delay: impl FnMut(u32),
        now: impl FnOnce() -> u64,
    ) -> Result<Option<RetiredReport>, WorkError<B::Error>> {
        if transaction.state != WorkState::Pending {
            return Err(WorkError::Route(Error::State));
        }
        let page = self.session(session).map_err(WorkError::Route)?.page;
        let result = registers.scoped_with_page(page, |registers| {
            self.advance_scoped(registers, session, transaction, units, delay)
        });
        if registers.is_faulted() {
            self.faulted = true;
            transaction.state = WorkState::Done;
            if let Some(active) = self.routed_mut() {
                active.coefficients = None;
                active.preloaded_selector = None;
            }
        }
        if result? {
            self.retire(registers, session, transaction, now).map(Some)
        } else {
            Ok(None)
        }
    }

    fn advance_scoped<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        session: NonZeroU64,
        transaction: &mut Transaction,
        units: NonZeroU32,
        delay: impl FnMut(u32),
    ) -> Result<bool, WorkError<B::Error>> {
        let mut io = self
            .engine(registers, session, transaction.owner, delay)
            .map_err(WorkError::Route)?;
        io.qualify_phy_page().map_err(WorkError::Route)?;
        match transaction.engine.advance(&mut io, units) {
            Ok(ReportProgress::Pending) => Ok(false),
            Ok(ReportProgress::Complete(result)) => {
                transaction.state = WorkState::Complete(result.residual);
                Ok(true)
            }
            Err(error) => {
                if matches!(
                    &error,
                    EngineFailure::Interrupted {
                        cleanup: Ok(()),
                        ..
                    }
                ) && !self.faulted
                {
                    transaction.state = WorkState::CleanAbort;
                } else {
                    transaction.state = WorkState::Done;
                    self.faulted = true;
                }
                if let Some(active) = self.routed_mut() {
                    active.coefficients = None;
                    active.preloaded_selector = None;
                    active.selector = SelectorWitness::default();
                }
                Err(WorkError::Engine(error))
            }
        }
    }

    /// Retire the exact completed estimator receipt. No caller-provided
    /// estimate, report identity or residual can substitute for this result.
    /// Exclude RX admission through the clock sample after the verified ACK;
    /// the next latch can only consume ingress from this new window.
    ///
    /// # Errors
    /// Incomplete or stale transaction, or uncertain physical ACK.
    fn retire<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        session: NonZeroU64,
        transaction: &mut Transaction,
        now: impl FnOnce() -> u64,
    ) -> Result<RetiredReport, WorkError<B::Error>> {
        let WorkState::Complete(residual) = transaction.state else {
            return Err(WorkError::Route(Error::State));
        };
        let active = self.session(session).map_err(WorkError::Route)?;
        let latest_at = active.held.ok_or(WorkError::Route(Error::State))?.latest_at;
        let prior_cutoff = active.since;
        let mut io = self
            .engine(registers, session, transaction.owner, |_| {})
            .map_err(WorkError::Route)?;
        transaction.state = WorkState::Done;
        let receipt = transaction
            .engine
            .retire(&mut io)
            .map_err(WorkError::Retire)?;
        let active = self.routed_mut().ok_or(WorkError::Route(Error::State))?;
        let retired_at = now();
        if retired_at < latest_at || retired_at <= prior_cutoff {
            return self.fault(Err(Error::Identity)).map_err(WorkError::Route);
        }
        active.since = retired_at;
        active.residual = Some(residual);
        Ok(receipt)
    }

    /// Cancel pending work or discard a report with established cleanup,
    /// then acknowledge only its original latch. A complete report must
    /// instead use retirement. After an abort, restore the route; a new
    /// session must establish fresh firmware scratch and ownership.
    ///
    /// # Errors
    /// Foreign or completed transaction, cleanup failure or uncertain ACK.
    pub fn cancel<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        session: NonZeroU64,
        transaction: &mut Transaction,
        delay: impl FnMut(u32),
    ) -> Result<(), WorkError<B::Error>> {
        if !matches!(
            transaction.state,
            WorkState::Pending | WorkState::CleanAbort
        ) {
            return Err(WorkError::Route(Error::State));
        }
        let mut io = self
            .engine(registers, session, transaction.owner, delay)
            .map_err(WorkError::Route)?;
        if transaction.state == WorkState::Pending
            && let Err(error) = transaction.engine.cancel(&mut io)
        {
            transaction.state = WorkState::Done;
            self.faulted = true;
            return Err(WorkError::Cancel(error));
        }
        transaction.state = WorkState::Done;
        io.acknowledge(transaction.owner)
            .map_err(WorkError::Route)?;
        let active = self.routed_mut().ok_or(WorkError::Route(Error::State))?;
        active.coefficients = None;
        active.preloaded_selector = None;
        active.residual = None;
        active.abort = true;
        Ok(())
    }

    /// Abandon an exactly observed but never admitted latch, for example
    /// after a delivery timeout or an unsupported report. No estimator
    /// was started and no measured result is published. This ends the
    /// session; it does not manufacture a fresh measurement window.
    ///
    /// # Errors
    /// Wrong session or latch, admitted transaction, or uncertain ACK.
    pub fn discard<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        session: NonZeroU64,
        snapshot: Snapshot,
    ) -> Result<(), Error<B::Error>> {
        let held = self.session(session)?.held.ok_or(Error::State)?;
        if held.admitted || held.snapshot != snapshot {
            return Err(Error::Identity);
        }
        if matches!(self.session(session)?.authority, Authority::Host(_)) {
            // An unpaired host latch is not yet a physically admitted
            // report. Do not clear it merely because delivery timed out.
            return self.fault(Err(Error::Identity));
        }
        self.acknowledge(registers, snapshot)?;
        let active = self.routed_mut().ok_or(Error::State)?;
        active.coefficients = None;
        active.preloaded_selector = None;
        active.residual = None;
        active.abort = true;
        Ok(())
    }

    fn acknowledge<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        snapshot: Snapshot,
    ) -> Result<(), Error<B::Error>> {
        let result = (|| {
            let authority = &self.routed().ok_or(Error::State)?.authority;
            registers.scoped(|registers| verify(registers, snapshot, authority))?;
            let original = read(registers, READY)?;
            if original & STATUS != STATUS {
                return Err(Error::Identity);
            }
            registers.write(READY, original | (1 << 28))?;
            if guard(registers)? != IDLE {
                return Err(Error::Readback);
            }
            Ok(())
        })();
        self.fault(result)?;
        let session = self.routed_mut().ok_or(Error::State)?;
        session.held = None;
        session.last_phy = Some(snapshot.observation.phy);
        Ok(())
    }

    /// Restore the original stock route after all latch work has joined.
    /// Only the two original fields are written; unrelated live bits are
    /// preserved. A still-held or ambiguous latch is never discarded here.
    ///
    /// # Errors
    /// Active latch, revoked session, readback or register failure.
    pub fn restore<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        session: NonZeroU64,
    ) -> Result<(), Error<B::Error>> {
        let active = self.session(session)?;
        if active.held.is_some() {
            return Err(Error::State);
        }
        if matches!(active.authority, Authority::Host(_)) {
            let result = registers.scoped(|regs| {
                let active = self.routed_mut().ok_or(Error::State)?;
                let Authority::Host(arm) = &mut active.authority else {
                    return Err(Error::State);
                };
                arm.restore(regs)
            });
            self.fault(result)?;
            self.reservation = Reservation::Free;
            return Ok(());
        }
        let original = active.original;
        let result = (|| {
            let current = read(registers, ROUTE)?;
            if current & MASK != HOST & MASK || read(registers, READY)? & STATUS != IDLE {
                return Err(Error::Identity);
            }
            registers.write(ROUTE, (current & !MASK) | (original & MASK))?;
            if read(registers, ROUTE)? & MASK != original & MASK {
                return Err(Error::Readback);
            }
            Ok(())
        })();
        self.fault(result)?;
        self.reservation = Reservation::Free;
        Ok(())
    }
}

fn read<B: mmio::Io>(
    registers: &mut Registers<B>,
    address: Address,
) -> Result<u32, Error<B::Error>> {
    let value = registers.read(address)?;
    if value == u32::MAX {
        return Err(Error::Readback);
    }
    Ok(value)
}

fn physical<B: mmio::Io>(
    registers: &mut Registers<B>,
    address: u32,
) -> Result<u32, Error<B::Error>> {
    read(registers, Address::Physical(address))
}

fn fields<B: mmio::Io, const N: usize>(
    registers: &mut Registers<B>,
    addresses: [u32; N],
) -> Result<[u32; N], Error<B::Error>> {
    let mut result = [0; N];
    for (value, address) in result.iter_mut().zip(addresses) {
        *value = physical(registers, address)?;
    }
    Ok(result)
}

fn phy<B: mmio::Io>(registers: &mut Registers<B>) -> Result<PhyTimingInput, Error<B::Error>> {
    let timing = fields(
        registers,
        Banks::new(0, 0).ok_or(Error::Input)?.timing_ports(),
    )?;
    let Some((words, [width_config])) = timing.split_first_chunk::<7>() else {
        return Err(Error::Input);
    };
    Ok(PhyTimingInput {
        words: *words,
        width_config: *width_config,
    })
}

fn guard<B: mmio::Io>(registers: &mut Registers<B>) -> Result<u32, Error<B::Error>> {
    if read(registers, ROUTE)? != HOST {
        return Err(Error::Identity);
    }
    Ok(read(registers, READY)? & STATUS)
}

fn observe<B: mmio::Io>(
    registers: &mut Registers<B>,
    previous: Option<PhyTimingInput>,
    authority: &Authority,
) -> Result<Option<Observation>, Error<B::Error>> {
    let before = guard(registers)?;
    if let Authority::Host(arm) = authority {
        arm.verify(registers, before)?;
    }
    if before == IDLE {
        return Ok(None);
    }
    if before != STATUS {
        return Err(Error::Identity);
    }
    let firmware = matches!(authority, Authority::Firmware);
    if firmware && physical(registers, STATE)? != 6 {
        return Err(Error::Identity);
    }
    let first = phy(registers)?;
    let selector = if firmware {
        Some(((physical(registers, SELECTOR)? >> 16) & 255) as u8)
    } else {
        None
    };
    let ancillary = fields(
        registers,
        Banks::new(0, 0).ok_or(Error::Input)?.front_end_ports(),
    )?;
    let (bias, table_gate, residual) = if firmware {
        (
            i32::from_ne_bytes(physical(registers, BIAS)?.to_ne_bytes()),
            ((physical(registers, TABLE)? >> 8) & 255) as u8,
            physical(registers, RESIDUAL)?,
        )
    } else {
        // Host arming requires the original table gate disabled. The
        // host software owns its initial history and does not read the
        // MCU's unowned, possibly stale private workspace.
        (0, 0, 0)
    };
    let second = phy(registers)?;
    let after = guard(registers)?;
    match authority {
        Authority::Firmware => {
            if physical(registers, STATE)? != 6
                || Some(((physical(registers, SELECTOR)? >> 16) & 255) as u8) != selector
            {
                return Err(Error::Identity);
            }
        }
        Authority::Host(arm) => arm.verify(registers, after)?,
    }
    let phy = checked_ordinary_snapshot(before, first, second, after, previous)
        .map_err(|_| Error::Identity)?;
    Ok(Some(Observation {
        phy,
        ancillary,
        selector,
        bias,
        table_gate,
        residual,
    }))
}

fn verify<B: mmio::Io>(
    registers: &mut Registers<B>,
    snapshot: Snapshot,
    authority: &Authority,
) -> Result<(), Error<B::Error>> {
    if guard(registers)? != STATUS {
        return Err(Error::Identity);
    }
    let [low, high] = fields(registers, [0x8308_0cc0, 0x8308_0cc4])?;
    if guard(registers)? != STATUS {
        return Err(Error::Identity);
    }
    match authority {
        Authority::Firmware => {
            if physical(registers, STATE)? != 6
                || Some(((physical(registers, SELECTOR)? >> 16) & 255) as u8)
                    != snapshot.observation.selector
            {
                return Err(Error::Identity);
            }
        }
        Authority::Host(arm) => arm.verify(registers, STATUS)?,
    }
    if u64::from(low) | (u64::from(high & 0x7ff) << 32) != snapshot.observation.phy.coarse()
        || guard(registers)? != STATUS
    {
        return Err(Error::Identity);
    }
    Ok(())
}

/// Original estimator transaction retained until exact physical retirement
/// or explicit cancellation. No copied snapshot can recreate this owner.
#[must_use = "retain the original report transaction until retirement or cancellation"]
#[derive(Debug)]
pub struct Transaction {
    owner: EngineOwner,
    engine: ReportTransaction,
    state: WorkState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkState {
    Pending,
    Complete(u32),
    CleanAbort,
    Done,
}

/// Bounded engine work or exact retirement failure.
#[derive(Debug, Eq, PartialEq)]
pub enum WorkError<E> {
    /// Route or report identity failure.
    Route(Error<E>),
    /// Failure of the exclusive idle coefficient program or its cancellation.
    Coefficient(EngineFault<Error<E>>),
    /// Original estimator failure and its cleanup result.
    Engine(EngineFailure<Error<E>>),
    /// Physical cancellation cleanup failure.
    Cancel(EngineFault<Error<E>>),
    /// Exact report retirement failed.
    Retire(RetirementError<Error<E>>),
}

impl<E> From<mmio::Error<E>> for WorkError<E> {
    fn from(error: mmio::Error<E>) -> Self {
        Self::Route(Error::Register(error))
    }
}

/// Borrow of the original owned report under exclusive register access.
/// Its lifetime cannot outlive either the route or the original BAR borrow.
struct Engine<'a, B, D> {
    route: &'a mut Owner,
    registers: &'a mut Registers<B>,
    owner: EngineOwner,
    delay: D,
    retired: bool,
    // At most the last successful selector request in this bounded
    // borrow. Never carry predictions across an unrelated write or pass.
    selector_request: Option<u32>,
}

const fn allowed(address: u32) -> bool {
    matches!(
        address,
        0x8308_0004
            | 0x8308_0008
            | 0x8309_0004
            | 0x8309_0008
            | 0x8308_0ca4
            | 0x8309_0ca4
            | 0x830a_3050
            | 0x830a_3054
            | 0x830a_481c
            | 0x830a_5bc4
            | 0x830a_5e10
            | 0x830a_5e18
            | 0x830a_5e50
            | 0x830a_5e54
            | 0x830a_5e58
            | 0x830a_5e5c
            | 0x830a_5e60
            | 0x830a_5e64
            | 0x830a_5e68
            | 0x830a_5e6c
            | 0x830a_5e88
            | 0x830a_5e8c
            | 0x830a_5e90
            | 0x830a_5e9c
    )
}

impl<B: mmio::Io, D: FnMut(u32)> Engine<'_, B, D> {
    fn snapshot(&self) -> Result<Snapshot, Error<B::Error>> {
        if self.route.faulted || self.retired {
            return Err(Error::Recovery);
        }
        self.route
            .routed()
            .and_then(|s| s.held)
            .filter(|h| h.admitted && h.snapshot.owner == self.owner)
            .map(|h| h.snapshot)
            .ok_or(Error::Identity)
    }

    fn qualify_phy_page(&mut self) -> Result<(), Error<B::Error>> {
        if self.route.routed().is_some_and(|s| s.page.is_some()) {
            return Ok(());
        }
        if let Some(marker) = self.route.routed().and_then(|s| s.preloaded_selector) {
            // Before any measurement writes, re-observe the marker under
            // the held report. Later batches can legitimately be busy;
            // the first estimator selector read independently checks it.
            self.verify_owner()?;
            let result = preload::verify_marker(self.registers, marker);
            self.route.fault(result)?;
        }
        // These are the same two independent read-only witnesses used
        // by the physical stock-kernel lab on the qualified Wyse firmware.
        // Never assume all L2 targets support offset addressing.
        self.verify_owner()?;
        let page = self.registers.qualify_l2_page([0x830a_5bc4, 0x830a_5e88])?;
        let snapshot = self.snapshot()?;
        let authority = &self.route.routed().ok_or(Error::State)?.authority;
        let result = verify(self.registers, snapshot, authority);
        self.route.fault(result)?;
        self.route.routed_mut().ok_or(Error::State)?.page = Some(page);
        Ok(())
    }

    fn access(&mut self, address: u32) -> Result<(), Error<B::Error>> {
        self.snapshot()?;
        if !allowed(address) {
            return Err(Error::Input);
        }
        let result = guard(self.registers).and_then(|status| {
            if status == STATUS {
                Ok(())
            } else {
                Err(Error::Identity)
            }
        });
        self.route.fault(result)
    }
}

impl<B: mmio::Io, D: FnMut(u32)> EngineIo for Engine<'_, B, D> {
    type Error = Error<B::Error>;

    fn verify_owner(&mut self) -> Result<EngineOwner, Self::Error> {
        let snapshot = self.snapshot()?;
        let authority = &self.route.routed().ok_or(Error::State)?.authority;
        let result = verify(self.registers, snapshot, authority);
        self.route.fault(result)?;
        Ok(self.owner)
    }

    fn selector_readback(&self) -> SelectorReadback {
        self.route
            .routed()
            .map_or(SelectorReadback::Live, |s| s.selector.readback())
    }

    fn take_resident_coefficients(&mut self, banks: Banks) -> Option<CoefficientImage> {
        self.route
            .routed_mut()?
            .coefficients
            .take()
            .filter(|(original, _)| *original == banks)
            .map(|(_, image)| image)
    }

    fn retain_coefficients(&mut self, banks: Banks, image: CoefficientImage) {
        if self.retired
            && !self.route.faulted
            && let Some(session) = self.route.routed_mut()
        {
            session.coefficients = Some((banks, image));
        }
    }

    fn read(&mut self, address: u32) -> Result<u32, Self::Error> {
        self.access(address)?;
        let result = physical(self.registers, address);
        if address == INDEXED_SELECTOR
            && let Some(marker) = self
                .route
                .routed_mut()
                .and_then(|s| s.preloaded_selector.take())
        {
            // The first real selector read is after report preparation,
            // and before the estimator's own first indexed write.
            match &result {
                Ok(actual) if *actual == marker => {}
                Ok(_) => return self.route.fault(Err(Error::Identity)),
                Err(_) => return self.route.fault(result),
            }
        }
        if address == INDEXED_SELECTOR
            && let Some(requested) = self.selector_request.take()
            && let Some(session) = self.route.routed_mut()
        {
            if let Ok(actual) = &result {
                session.selector.observe(requested, *actual);
            } else {
                session.selector = SelectorWitness::default();
            }
        }
        if self.registers.is_faulted() {
            self.route.fault(result)
        } else {
            result
        }
    }

    fn write(&mut self, address: u32, value: u32) -> Result<(), Self::Error> {
        self.access(address)?;
        if address == INDEXED_SELECTOR
            && self
                .route
                .routed()
                .is_some_and(|s| s.preloaded_selector.is_some())
        {
            return self.route.fault(Err(Error::Identity));
        }
        self.selector_request = None;
        let result = self
            .registers
            .write(Address::Physical(address), value)
            .map_err(Error::from);
        if result.is_ok() && address == INDEXED_SELECTOR {
            self.selector_request = Some(value);
        }
        if self.registers.is_faulted() {
            self.route.fault(result)
        } else {
            result
        }
    }

    fn delay_us(&mut self, microseconds: u32) {
        (self.delay)(microseconds);
    }
}

impl<B: mmio::Io, D: FnMut(u32)> ReportIo for Engine<'_, B, D> {
    fn acknowledge(&mut self, owner: EngineOwner) -> Result<(), Self::Error> {
        if owner != self.owner {
            return Err(Error::Identity);
        }
        let snapshot = self.snapshot()?;
        self.route.acknowledge(self.registers, snapshot)?;
        self.retired = true;
        Ok(())
    }
}
