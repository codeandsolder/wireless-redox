// SPDX-License-Identifier: GPL-2.0-only
//! Vendor-derived peer fetch-stop sequencing, independent of hardware I/O.
//!
//! The original topology remains retained. Each proposed write is pending
//! until a new paired sample verifies that write and all other held controls.
//! Completion is only local admission readback, not a DMA retirement witness.

use super::{Error as AdmissionError, HostEndpoints, HostSample, Operation, Sample, Session};
use crate::{
    ce_hw::Chip,
    dp_hw::{observation, peer},
    firmware_boot::Off,
    qmi::diagnostic::{
        ConsumerPrefetch, MloEngineWord, MloRing, PeerMlo, ReadResult, RegisterWord,
    },
    qmi_session::Identity,
    srng_hw::Register,
    transport::BootIdentity,
};

/// Additional consumer observations from one original physical incarnation.
/// The caller acquires these on the same original lane as the endpoint sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrefetchSample {
    /// Original device boot.
    pub boot: BootIdentity,
    /// Original chip layout.
    pub chip: Chip,
    /// Original peer link family.
    pub family: PeerMlo,
    /// Local endpoints in producer-first order, with consumer-only values.
    pub consumers: [Option<ConsumerPrefetch>; 4],
}

impl PrefetchSample {
    /// Sample the original consumer registers, not the producer registers.
    ///
    /// # Errors
    /// An original register read failed.
    pub fn read<E>(
        boot: BootIdentity,
        chip: Chip,
        family: PeerMlo,
        mut read: impl FnMut(RegisterWord) -> Result<ReadResult, E>,
    ) -> Result<Self, E> {
        let mut consumers = [None; 4];
        for (ring, slot) in family.rings(chip).into_iter().zip(&mut consumers) {
            *slot = ConsumerPrefetch::read(ring, &mut read)?;
        }
        Ok(Self {
            boot,
            chip,
            family,
            consumers,
        })
    }

    /// Read consumer timer/status from the original host UMAC mapping.
    /// No RXDMA mapping or producer prefetch registers are accessed.
    ///
    /// # Errors
    /// The original powered register read is unavailable.
    pub fn read_host<E>(
        boot: BootIdentity,
        chip: Chip,
        family: PeerMlo,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, observation::Error<E>> {
        Self::read(boot, chip, family, |reg| {
            peer::word(&mut read, reg.offset()).map(ReadResult::Word)
        })
    }

    fn verify_origin(&self, original: &Sample) -> Result<(), Error> {
        if self.boot != original.boot
            || self.chip != original.chip
            || self.family != original.family
        {
            return Err(
                AdmissionError::Topology(crate::dp_hw::peer::TopologyError::Foreign).into(),
            );
        }
        Ok(())
    }
}

/// Additional original consumer observations in group member order.
pub type Prefetch = [PrefetchSample; 2];

/// Paired original host geometry and consumer readback from one locked observation.
pub type HostObservation = ([HostSample; 2], Prefetch);
type Timers = [[Option<u32>; 4]; 2];

/// A proposed register change on one original local endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FetchWrite {
    member: usize,
    origin: Identity,
    ring: MloRing,
    kind: FetchControl,
    before: u32,
    word: u32,
}

/// Original firmware-derived fetch control.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FetchControl {
    /// Clear the consumer prefetch timer.
    Timer,
    /// Clear only the pointer-fetch interval field.
    Interval,
}

impl FetchWrite {
    /// Original member in group order.
    #[must_use = "route the write to its original member"]
    pub const fn member(self) -> usize {
        self.member
    }

    /// Original service incarnation.
    #[must_use = "validate the original service incarnation"]
    pub const fn origin(self) -> Identity {
        self.origin
    }

    /// Exact local ring.
    #[must_use = "access the original local ring"]
    pub const fn ring(self) -> MloRing {
        self.ring
    }

    /// Proposed operation type.
    #[must_use = "qualify the exact fetch operation"]
    pub const fn kind(self) -> FetchControl {
        self.kind
    }

    /// Complete original target word expected immediately before publication.
    #[must_use = "compare the full original word before writing"]
    pub const fn before(self) -> u32 {
        self.before
    }

    /// Check that the target has not changed since the paired observation.
    /// No rebasing of the write on an unexpected hardware word.
    #[must_use = "do not publish after unexpected hardware progress"]
    pub const fn matches_before(self, actual: u32) -> bool {
        self.before == actual
    }

    /// Full expected register word after the operation.
    #[must_use = "compare the full expected readback"]
    pub const fn word(self) -> u32 {
        self.word
    }

    /// Register belonging to the operation, if it is valid on this ring.
    #[must_use = "validate that the operation has a register on this ring"]
    pub const fn register(self) -> Option<RegisterWord> {
        match self.kind {
            FetchControl::Timer => match self.ring.consumer_prefetch() {
                Some([timer, _]) => Some(timer),
                None => None,
            },
            FetchControl::Interval => Some(self.ring.engine()),
        }
    }
}

/// A single proposed operation; the owner remains pending until readback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Consumer timer or local pointer interval.
    Fetch(FetchWrite),
    /// Existing source-first local enable clear.
    Enable(Operation),
}

/// Failure to verify a fetch-stop sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Original topology, endpoint, or enable verification failed.
    Admission(AdmissionError),
    /// Missing, refused, or invalid prefetch observation.
    Prefetch {
        /// Original member.
        member: usize,
        /// Original local ring.
        ring: MloRing,
    },
    /// Unexpected timer change, including a lost or reopened clear.
    TimerChanged {
        /// Original member.
        member: usize,
        /// Original local ring.
        ring: MloRing,
        /// Expected complete timer word.
        expected: u32,
        /// Actual complete timer word.
        observed: u32,
    },
    /// The consumer still has prefetched entries.
    Prefetched {
        /// Original member.
        member: usize,
        /// Original local ring.
        ring: MloRing,
        /// Actual sampled prefetch count.
        count: u32,
    },
}

impl From<AdmissionError> for Error {
    fn from(error: AdmissionError) -> Self {
        Self::Admission(error)
    }
}

/// Retained staged peer closure. No hardware transport is implemented here.
///
/// First clear every configured consumer's timer, then clear the interval
/// on both ends of all configured links, then use the existing source-first
/// enable sequence. No additional write is returned on uncertain readback.
#[derive(Debug)]
pub struct FetchSession {
    session: Session,
    original_timers: Timers,
    timers: Timers,
    pending: Option<FetchWrite>,
}

fn timer(
    member: usize,
    ring: MloRing,
    prefetch: Option<ConsumerPrefetch>,
) -> Result<Option<u32>, Error> {
    let bad = Error::Prefetch { member, ring };
    match (ring.consumer_prefetch(), prefetch) {
        (None, None) => Ok(None),
        (Some(_), Some(sample)) => {
            let ReadResult::Word(timer) = sample.timer else {
                return Err(bad);
            };
            // Both generated headers define a three-bit timer register.
            if timer > 7 {
                return Err(bad);
            }
            let count = sample.count().ok_or(bad)?;
            if count != 0 {
                return Err(Error::Prefetched {
                    member,
                    ring,
                    count,
                });
            }
            Ok(Some(timer))
        }
        _ => Err(bad),
    }
}

fn verify_timer(
    member: usize,
    ring: MloRing,
    expected: Option<u32>,
    prefetch: Option<ConsumerPrefetch>,
) -> Result<(), Error> {
    let observed = timer(member, ring, prefetch)?;
    match (expected, observed) {
        (Some(expected), Some(observed)) if expected != observed => Err(Error::TimerChanged {
            member,
            ring,
            expected,
            observed,
        }),
        (a, b) if a == b => Ok(()),
        _ => Err(Error::Prefetch { member, ring }),
    }
}

impl FetchSession {
    /// Establish the same original paired ownership plus accessible, empty
    /// consumer prefetch observations. No additional writes are permitted
    /// for unconfigured endpoints.
    ///
    /// # Errors
    /// Foreign or busy endpoints, invalid topology or inaccessible prefetch.
    pub fn new(
        origins: [Identity; 2],
        original: &[Sample; 2],
        prefetch: &Prefetch,
    ) -> Result<Self, Error> {
        let session = Session::new(origins, original)?;
        let mut timers = [[None; 4]; 2];
        for (member, sample) in original.iter().enumerate() {
            prefetch[member].verify_origin(sample)?;
            for (index, ring) in sample.family.rings(sample.chip).into_iter().enumerate() {
                timers[member][index] = timer(member, ring, prefetch[member].consumers[index])?;
            }
        }
        Ok(Self {
            session,
            original_timers: timers,
            timers,
            pending: None,
        })
    }

    /// Retain the original admitted inventory; never rebaseline after a write.
    #[must_use = "retain the admitted inventory without rebasing"]
    pub const fn original(&self) -> &[Sample; 2] {
        self.session.original()
    }

    /// Original complete consumer timer words.
    #[must_use = "retain the original timer words"]
    pub const fn original_timers(&self) -> &Timers {
        &self.original_timers
    }

    /// Original operation awaiting independent readback.
    #[must_use = "reconcile the original pending operation"]
    pub fn pending(&self) -> Option<Step> {
        self.pending
            .map(Step::Fetch)
            .or_else(|| self.session.pending().map(Step::Enable))
    }

    /// All configured fetch controls and enables have been checked closed.
    #[must_use = "require every fetch control and enable to close"]
    pub fn complete(&self) -> bool {
        self.pending.is_none() && self.session.complete()
    }

    fn verify_timers(&self, prefetch: &Prefetch, expected: &Timers) -> Result<(), Error> {
        for (member, sample) in self.original().iter().enumerate() {
            prefetch[member].verify_origin(sample)?;
            for (index, ring) in sample.family.rings(sample.chip).into_iter().enumerate() {
                verify_timer(
                    member,
                    ring,
                    expected[member][index],
                    prefetch[member].consumers[index],
                )?;
            }
        }
        Ok(())
    }

    const fn propose(
        &mut self,
        member: usize,
        ring: MloRing,
        kind: FetchControl,
        before: u32,
        word: u32,
    ) -> Step {
        let operation = FetchWrite {
            member,
            origin: self.session.origins[member],
            ring,
            kind,
            before,
            word,
        };
        self.pending = Some(operation);
        Step::Fetch(operation)
    }

    /// Verify the original pair and return at most one new operation.
    ///
    /// # Errors
    /// Missing or changed readback, reenabled controls, busy or foreign
    /// endpoints, or inaccessible prefetch status.
    pub fn next(
        &mut self,
        current: &[Sample; 2],
        prefetch: &Prefetch,
    ) -> Result<Option<Step>, Error> {
        let mut timers = self.timers;
        let mut engines = self.session.expected_engine;
        if let Some(operation) = self.pending {
            let sample = &self.original()[operation.member];
            let index = sample
                .family
                .rings(sample.chip)
                .iter()
                .position(|&ring| ring == operation.ring)
                .ok_or(AdmissionError::PendingRing)?;
            match operation.kind {
                FetchControl::Timer => timers[operation.member][index] = Some(operation.word),
                FetchControl::Interval => engines[operation.member][index] = operation.word,
            }
        }
        self.verify_timers(prefetch, &timers)?;
        // Once enable closure has begun its retained pending operation must
        // be verified by the shared Session, not against an obsolete mask.
        if self.session.pending().is_some() || self.session.complete() {
            return self
                .session
                .next(current)
                .map(|op| op.map(Step::Enable))
                .map_err(Into::into);
        }
        self.session
            .verify_current(current, self.session.closed, &engines)?;
        self.timers = timers;
        self.session.expected_engine = engines;
        self.pending = None;

        // Stop consumer prefetch before changing either end's interval.
        for (member, sample) in self.original().iter().enumerate() {
            for (index, ring) in sample.family.rings(sample.chip).into_iter().enumerate() {
                if sample.endpoints[index].geometry.configured()
                    && let Some(timer) = timers[member][index].filter(|&timer| timer != 0)
                {
                    return Ok(Some(self.propose(
                        member,
                        ring,
                        FetchControl::Timer,
                        timer,
                        0,
                    )));
                }
            }
        }
        // Both ends are still allocated and their enable state is unchanged.
        for index in 0..4 {
            for (member, sample) in self.original().iter().enumerate() {
                if !sample.endpoints[index].geometry.configured() {
                    continue;
                }
                let ring = sample.family.rings(sample.chip)[index];
                let engine =
                    MloEngineWord::new(engines[member][index]).ok_or(AdmissionError::Control)?;
                if engine.interval() != 0 {
                    return Ok(Some(self.propose(
                        member,
                        ring,
                        FetchControl::Interval,
                        engine.raw(),
                        engine.without_interval(),
                    )));
                }
            }
        }
        self.session
            .next(current)
            .map(|op| op.map(Step::Enable))
            .map_err(Into::into)
    }

    /// Reobserve one still-running member immediately before its original OFF.
    /// This includes its RXDMA endpoints, unlike the independent host readback.
    /// No operation can be created through this check.
    ///
    /// # Errors
    /// Incomplete closure, foreign observation or any changed/active control.
    pub fn verify_member(
        &self,
        member: usize,
        sample: &Sample,
        prefetch: &PrefetchSample,
    ) -> Result<(), Error> {
        if !self.complete() {
            return Err(AdmissionError::NotHeld.into());
        }
        let original = self
            .original()
            .get(member)
            .ok_or(AdmissionError::Topology(peer::TopologyError::Foreign))?;
        self.session.verify_current_member(
            member,
            sample,
            self.session.closed[member],
            &self.session.expected_engine[member],
        )?;
        prefetch.verify_origin(original)?;
        for (index, ring) in original.family.rings(original.chip).into_iter().enumerate() {
            verify_timer(
                member,
                ring,
                self.timers[member][index],
                prefetch.consumers[index],
            )?;
        }
        Ok(())
    }

    fn verify_host_timers(
        &self,
        current: &[HostSample; 2],
        prefetch: &Prefetch,
    ) -> Result<(), Error> {
        for (member, sample) in current.iter().enumerate() {
            let start = match sample.endpoints {
                HostEndpoints::Reo(_) => 2,
                HostEndpoints::Tqm(_) => 0,
            };
            let original = &self.original()[member];
            prefetch[member].verify_origin(original)?;
            for index in start..4 {
                let ring = original.family.rings(original.chip)[index];
                verify_timer(
                    member,
                    ring,
                    self.timers[member][index],
                    prefetch[member].consumers[index],
                )?;
            }
        }
        Ok(())
    }

    /// Reobserve original host-accessible peer endpoints and fetch controls.
    ///
    /// # Errors
    /// Incomplete closure or any original host admission/control mismatch.
    pub fn verify_host(&self, current: &[HostSample; 2], prefetch: &Prefetch) -> Result<(), Error> {
        if !self.complete() {
            return Err(AdmissionError::NotHeld.into());
        }
        self.session.verify_host(current)?;
        self.verify_host_timers(current, prefetch)
    }

    /// Reobserve the held original host endpoints after original OFF replies.
    ///
    /// # Errors
    /// Incomplete closure, foreign OFF or any original host control mismatch.
    pub fn verify_host_after_off(
        &self,
        off: [Off; 2],
        current: &[HostSample; 2],
        prefetch: &Prefetch,
    ) -> Result<(), Error> {
        if !self.complete() {
            return Err(AdmissionError::NotHeld.into());
        }
        self.session.verify_host_after_off(off, current)?;
        self.verify_host_timers(current, prefetch)
    }
}
