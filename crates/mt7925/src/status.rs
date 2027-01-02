// SPDX-License-Identifier: GPL-2.0-only
//! Per-station TX status ownership, independent of WFDMA and TX-free.
//!
//! The firmware reports only WCID/PID. Host tickets additionally bind the
//! device epoch, station incarnation and allocation serial. The platform
//! must fence old station events before reusing a WCID. A PID with a missing
//! report is quarantined until that report arrives or the station is fenced.
//! After a matched report, normal rotating PID reuse assumes firmware does
//! not send additional duplicates after reuse; the wire has no host serial.

use core::{mem::replace, num::NonZeroU64};

use crate::{
    mac_txs::{ReportFormat, Status},
    session::Epoch,
    txfree::{Counters, PairGroup},
};

/// `MT792x` firmware station inventory, including the reserved global entry.
pub const STATION_COUNT: usize = 20;
/// First host-allocated status PID (0..=2 are firmware policy IDs).
pub const FIRST_PID: u8 = 3;
/// Exclusive limit used by the reference's IDR allocation.
pub const END_PID: u8 = 127;
/// Maximum separately tracked transmissions per station.
pub const PID_COUNT: usize = (END_PID - FIRST_PID) as usize;
/// Reference timeout, measured after both data ownership completions.
pub const TIMEOUT_MS: u64 = 250;
/// Ordinary-data TXS sampling interval, matching the PCI firmware driver's
/// quarter-second request cadence. Mandatory control status is independent.
pub const SAMPLE_INTERVAL_MS: u64 = 250;

/// Identity of one firmware station lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Station {
    /// Device instance and firmware generation.
    pub epoch: Epoch,
    /// Firmware station index (WCID).
    pub wlan: u16,
    /// Host station allocation generation, never reused in this epoch.
    pub incarnation: NonZeroU64,
}

/// Host identity of one reserved status PID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    station: Station,
    pid: u8,
    serial: u64,
    format: ReportFormat,
}

impl Ticket {
    /// Exact firmware PID for TXD.
    #[must_use = "encode only the PID belonging to this reservation"]
    pub const fn pid(self) -> u8 {
        self.pid
    }

    /// Body format requested by the original descriptor.
    #[must_use = "Qualify the received status against the original requested format"]
    pub const fn format(self) -> ReportFormat {
        self.format
    }

    /// Full host station identity.
    #[must_use = "route host completions to the same station incarnation"]
    pub const fn station(self) -> Station {
        self.station
    }
}

/// Linear station admission for a packet that does not request TXS.
/// The data token owner retains it until definite cancellation or both
/// terminal DMA observations. It has no firmware PID to match.
#[derive(Debug, Eq, PartialEq)]
pub struct Untracked {
    station: Station,
}

impl Untracked {
    /// Original station incarnation.
    #[must_use = "retire the admission on the exact station"]
    pub const fn station(&self) -> Station {
        self.station
    }
}

/// Order in which the serialized host status owner observed the two events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArrivalOrder {
    /// Status arrived before both independent DMA/token owners returned.
    StatusFirst,
    /// Both DMA/token owners returned before status arrived.
    RetirementFirst,
}

/// Host observations of the original report/CPU-owner join.
///
/// The caller samples the same monotonic millisecond clock under the status
/// lock. Neither timestamp is an over-the-air TX time or firmware clock mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportTiming {
    /// First accepted report, not a later duplicate.
    pub report_ms: u64,
    /// Host observed CPU ownership after both DMA/token owners returned.
    pub retirement_ms: u64,
    /// Actual serialized arrival order, even at equal clock ticks.
    pub order: ArrivalOrder,
}

impl ReportTiming {
    /// Delay between the two host observations; a reversed clock sample
    /// provides no timing evidence, but does not invalidate packet ownership.
    #[must_use = "do not infer RF airtime or latency from host service delay"]
    pub const fn separation_ms(self) -> Option<u64> {
        match self.order {
            ArrivalOrder::StatusFirst => self.retirement_ms.checked_sub(self.report_ms),
            ArrivalOrder::RetirementFirst => self.report_ms.checked_sub(self.retirement_ms),
        }
    }
}

/// Terminal status evidence. Timeout or cancellation is never an ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Matched firmware report and the original host observation times.
    Reported {
        /// Original complete wire record.
        status: Status,
        /// Host-side observation order and timing, not RF airtime.
        timing: ReportTiming,
    },
    /// No report arrived before the post-retirement deadline.
    Timeout,
    /// Transmission retired during recovery, after the platform fence.
    Canceled,
}

/// Immutable evidence issued only by the original PID owner when the
/// original CPU packet returns. Copying metadata does not retire ownership
/// or authorize a second accounting observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    ticket: Ticket,
    outcome: Outcome,
    report_sequence: Option<NonZeroU64>,
}

impl Receipt {
    /// Exact host reservation, including station incarnation and allocation.
    #[must_use = "retain the original reservation identity"]
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }

    /// Nonreused sequence of the first accepted report in this station's
    /// serialized observation order. Late/timeout/canceled reports have none.
    #[must_use = "use the original sequence rather than minting another sample"]
    pub const fn report_sequence(&self) -> Option<NonZeroU64> {
        self.report_sequence
    }

    /// Whether this report is provably newer in the original host observation
    /// order, using the station's sequence to disambiguate equal clock ticks.
    ///
    /// Reports from different stations at the same tick have no common
    /// sequence. Clock regression, replay and foreign epochs cannot replace
    /// retained evidence.
    #[must_use = "Reject stale or replayed telemetry before replacing retained evidence"]
    pub fn report_newer_than(&self, previous: &Self) -> bool {
        let (Outcome::Reported { timing: now, .. }, Outcome::Reported { timing: before, .. }) =
            (self.outcome, previous.outcome)
        else {
            return false;
        };
        let station = self.ticket.station();
        let other = previous.ticket.station();
        if station.epoch != other.epoch || now.report_ms < before.report_ms {
            return false;
        }
        if station == other {
            return matches!((self.report_sequence, previous.report_sequence),
                (Some(a), Some(b)) if a > b);
        }
        now.report_ms > before.report_ms
    }

    /// The original terminal outcome, not a separately matched raw record.
    #[must_use = "retain the actual terminal outcome"]
    pub const fn outcome(&self) -> &Outcome {
        &self.outcome
    }
}

/// Original CPU owner plus the unforgeable terminal evidence.
#[derive(Debug, Eq, PartialEq)]
pub struct Completion<T> {
    receipt: Receipt,
    owner: T,
}

impl<T> Completion<T> {
    /// Inspect evidence without moving the original CPU packet.
    #[must_use = "retain original completion provenance"]
    pub const fn receipt(&self) -> &Receipt {
        &self.receipt
    }

    /// Inspect the original returned owner.
    #[must_use = "retain the actual returned owner"]
    pub const fn owner(&self) -> &T {
        &self.owner
    }

    /// Transfer the original owner and its receipt together to the next
    /// serialized terminal consumer.
    #[must_use = "retain both the packet and its completion evidence"]
    pub fn into_parts(self) -> (T, Receipt) {
        (self.owner, self.receipt)
    }
}

#[derive(Debug)]
struct Retired<T> {
    owner: T,
    at_ms: u64,
}

impl<T> Retired<T> {
    const fn deadline(&self) -> u64 {
        self.at_ms.saturating_add(TIMEOUT_MS)
    }
}

#[derive(Debug)]
struct Observed {
    status: Status,
    at_ms: u64,
    sequence: Option<NonZeroU64>,
}

#[derive(Debug)]
struct Pending<T> {
    ticket: Ticket,
    published: bool,
    report: Option<Observed>,
    retired: Option<Retired<T>>,
}

#[derive(Debug)]
enum State<T> {
    Free,
    Live(Pending<T>),
    Quarantined(ReportFormat),
}

/// Caller-allocated PID metadata. No DMA-owned packet is stored here.
#[derive(Debug)]
pub struct Slot<T>(State<T>);

impl<T> Slot<T> {
    /// Initialize vacant status storage.
    #[must_use = "initialize all status slots before binding the station"]
    pub const fn vacant() -> Self {
        Self(State::Free)
    }
}

/// Stable per-station status storage, allocated outside the data path.
pub trait Storage {
    /// Original CPU packet owner.
    type Owner;
    /// Borrow the fixed slot inventory.
    fn slots(&self) -> &[Slot<Self::Owner>];
    /// Mutably borrow the same fixed inventory.
    fn slots_mut(&mut self) -> &mut [Slot<Self::Owner>];
}

impl<T> Storage for &mut [Slot<T>] {
    type Owner = T;

    fn slots(&self) -> &[Slot<T>] {
        self
    }

    fn slots_mut(&mut self) -> &mut [Slot<T>] {
        self
    }
}

impl<T, const N: usize> Storage for [Slot<T>; N] {
    type Owner = T;

    fn slots(&self) -> &[Slot<T>] {
        self
    }

    fn slots_mut(&mut self) -> &mut [Slot<T>] {
        self
    }
}

/// Rejected reservation or ownership transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid station or slot inventory.
    Geometry,
    /// All available PIDs are live or quarantined.
    Full,
    /// Admission is closed.
    Closed,
    /// Allocation serial would wrap.
    Exhausted,
    /// Evidence belongs to a different device/station incarnation.
    WrongStation,
    /// Host ticket does not match the live allocation.
    Stale,
    /// Publication or retirement transition is inconsistent.
    State,
    /// Fenced removal still has live host owners to retire.
    Busy,
}

/// Failure to transfer a CPU owner; the original owner is returned intact.
#[derive(Debug, Eq, PartialEq)]
pub struct RetireError<T> {
    /// Ownership error.
    pub reason: Error,
    /// Original CPU owner.
    pub owner: T,
}

/// Applying a firmware status record never retires a DMA token.
#[derive(Debug, Eq, PartialEq)]
pub enum Observation<T> {
    /// Unsupported, unknown, wrong station or not yet published.
    Unknown,
    /// First report retained while waiting for the packet owner.
    Stored,
    /// Duplicate report for an allocation still awaiting retirement.
    Duplicate,
    /// A timed-out PID's late report releases its quarantine.
    Late,
    /// Terminal status and CPU owner are now both present.
    Complete(Completion<T>),
}

/// Status inventory pressure, independent of WFDMA token pressure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pressure {
    /// Immediately reusable IDs (zero after admission closes).
    pub available: u32,
    /// Prepared or published IDs still associated with a host packet.
    pub live: u32,
    /// CPU-only owners still awaiting reports, a subset of live.
    pub waiting: u32,
    /// Missing-report IDs awaiting late evidence or a real station fence.
    pub quarantined: u32,
    /// Original packet tokens not requesting separate status.
    pub untracked: usize,
}

/// Exclusive per-station PID owner. Allocation is a rotating bitmap lookup;
/// only timeout maintenance scans the small fixed inventory.
#[derive(Debug)]
pub struct Pool<S> {
    station: Station,
    storage: S,
    free: u128,
    waiting: u128,
    untracked: usize,
    cursor: u32,
    serial: u64,
    report_serial: u64,
    closing: bool,
    sample: Option<u8>,
    sample_after_ms: u64,
    txfree: Counters,
}

impl<S: Storage> Pool<S> {
    /// Bind one station's vacant PID inventory. Smaller inventories are
    /// useful for tests; all allocated PIDs remain within the wire range.
    ///
    /// # Errors
    /// Invalid station or non-vacant/out-of-range inventory.
    pub fn new(station: Station, storage: S) -> Result<Self, (Error, S)> {
        let count = storage.slots().len();
        if usize::from(station.wlan) >= STATION_COUNT
            || count == 0
            || count > PID_COUNT
            || storage
                .slots()
                .iter()
                .any(|slot| !matches!(slot.0, State::Free))
        {
            return Err((Error::Geometry, storage));
        }
        Ok(Self {
            station,
            storage,
            free: (1_u128 << count) - 1,
            waiting: 0,
            untracked: 0,
            cursor: 0,
            serial: 0,
            report_serial: 0,
            closing: false,
            sample: None,
            sample_after_ms: 0,
            txfree: Counters::default(),
        })
    }

    /// Station incarnation that owns all slots.
    #[must_use = "match the original station lifetime"]
    pub const fn station(&self) -> Station {
        self.station
    }

    /// Raw aggregate evidence attached to this exact station lifetime.
    /// These counters cover only qualified TX-free sections, not all TX.
    #[must_use = "Keep aggregate TX-free evidence separate from complete traffic counters"]
    pub const fn txfree_counters(&self) -> &Counters {
        &self.txfree
    }

    /// Record one original pair section while its token owners are still
    /// serialized. Reject unqualified or foreign station lifetimes.
    ///
    /// # Errors
    /// Pair section does not identify this exact station.
    pub fn record_txfree(&mut self, group: &PairGroup) -> Result<(), Error> {
        if group.station() != Some(self.station) {
            return Err(Error::WrongStation);
        }
        self.txfree.merge(group.counters());
        Ok(())
    }

    /// Number of immediately allocatable PIDs, zero when closed.
    #[must_use = "apply backpressure when separate status IDs are exhausted"]
    pub const fn available(&self) -> u32 {
        if self.closing {
            0
        } else {
            self.free.count_ones()
        }
    }

    /// Expose PID pressure to the station/recovery owner. Missing status
    /// reports must not be hidden by silently downgrading requested status.
    #[must_use = "distinguish live backpressure from quarantined IDs"]
    pub fn pressure(&self) -> Pressure {
        let quarantined = self
            .storage
            .slots()
            .iter()
            .filter(|slot| matches!(slot.0, State::Quarantined(_)))
            .count();
        let quarantined = u32::try_from(quarantined).unwrap_or_default();
        let count = u32::try_from(self.storage.slots().len()).unwrap_or_default();
        Pressure {
            available: self.available(),
            live: count - self.free.count_ones() - quarantined,
            waiting: self.waiting.count_ones(),
            quarantined,
            untracked: self.untracked,
        }
    }

    /// Close admission while still accepting outstanding completions.
    pub const fn close(&mut self) {
        self.closing = true;
    }

    /// Reopen the same station after a quiesced update. Quarantined PIDs
    /// retain their quarantine; no identity or sequence counter is reset.
    ///
    /// # Errors
    /// Admission is not closed or an original packet remains live.
    pub fn reopen_quiesced(&mut self) -> Result<(), Error> {
        self.finish_after_fence()?;
        self.closing = false;
        Ok(())
    }

    /// Reassign a drained client's wire slot while preserving every missing
    /// report, including the sample reservation. An old report can only free
    /// its own quarantined PID. It cannot complete the new peer's packet.
    ///
    /// # Errors
    /// A different slot or epoch, an old incarnation, open admission or a
    /// pending packet still owned by the previous client.
    pub fn reassign_client(&mut self, next: Station) -> Result<(), Error> {
        if next.wlan != self.station.wlan
            || next.epoch != self.station.epoch
            || next.incarnation <= self.station.incarnation
        {
            return Err(Error::WrongStation);
        }
        self.finish_after_fence()?;
        self.station = next;
        self.txfree = Counters::default();
        self.closing = false;
        Ok(())
    }

    /// Admit a packet without a host status PID. This still prevents the
    /// station from being removed while the original token remains live.
    ///
    /// # Errors
    /// Admission closed or inventory counter exhausted.
    pub fn admit_untracked(&mut self) -> Result<Untracked, Error> {
        if self.closing {
            return Err(Error::Closed);
        }
        self.untracked = self.untracked.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(Untracked {
            station: self.station,
        })
    }

    /// Validate an untracked packet before the actual doorbell.
    ///
    /// # Errors
    /// Station closed, wrong incarnation or inconsistent admission.
    pub fn check_untracked(&self, lease: &Untracked) -> Result<(), Error> {
        if self.closing {
            return Err(Error::Closed);
        }
        self.validate_untracked(lease)
    }

    fn validate_untracked(&self, lease: &Untracked) -> Result<(), Error> {
        if lease.station != self.station {
            return Err(Error::WrongStation);
        }
        if self.untracked == 0 {
            return Err(Error::State);
        }
        Ok(())
    }

    /// Consume the unique admission after definite cancellation, terminal
    /// DMA completion or a matching external fence.
    ///
    /// # Errors
    /// Wrong station or inconsistent admission; returns the lease intact.
    pub fn release_untracked(&mut self, lease: Untracked) -> Result<(), (Error, Untracked)> {
        if let Err(error) = self.validate_untracked(&lease) {
            return Err((error, lease));
        }
        self.untracked -= 1;
        Ok(())
    }

    /// Reserve a fresh PID, initially invisible to firmware reports.
    ///
    /// # Errors
    /// Admission closed, inventory exhausted or host serial exhausted.
    pub fn reserve(&mut self, format: ReportFormat) -> Result<Ticket, Error> {
        if self.closing {
            return Err(Error::Closed);
        }
        if self.free == 0 {
            return Err(Error::Full);
        }
        let serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        let remaining = self.free & (u128::MAX << self.cursor);
        let index = if remaining == 0 { self.free } else { remaining }.trailing_zeros();
        let pid = FIRST_PID + u8::try_from(index).map_err(|_| Error::Geometry)?;
        let slot = self
            .storage
            .slots_mut()
            .get_mut(usize::from(pid - FIRST_PID))
            .ok_or(Error::Geometry)?;
        if !matches!(slot.0, State::Free) {
            return Err(Error::State);
        }
        let ticket = Ticket {
            station: self.station,
            pid,
            serial,
            format,
        };
        slot.0 = State::Live(Pending {
            ticket,
            published: false,
            report: None,
            retired: None,
        });
        self.free &= !(1_u128 << index);
        self.cursor = (index + 1) % u32::from(END_PID - FIRST_PID);
        self.serial = serial;
        Ok(ticket)
    }

    /// Opportunistically track an ordinary ACK-eligible data packet.
    ///
    /// Sample at most one live or quarantined PID per station. Leave at
    /// least one free slot for mandatory status and limit admission to the
    /// physical reference cadence. A missing sample cannot consume further
    /// PID slots until the original late report or station retirement.
    /// No sample is itself a legitimate untracked-data policy decision.
    ///
    /// # Errors
    /// Closed admission or an inconsistent/exhausted original PID owner.
    pub fn reserve_sample(
        &mut self,
        format: ReportFormat,
        now_ms: u64,
    ) -> Result<Option<Ticket>, Error> {
        if self.closing {
            return Err(Error::Closed);
        }
        if self.sample.is_some() || now_ms < self.sample_after_ms || self.free.count_ones() < 2 {
            return Ok(None);
        }
        let ticket = self.reserve(format)?;
        self.sample = Some(ticket.pid());
        self.sample_after_ms = now_ms.saturating_add(SAMPLE_INTERVAL_MS);
        Ok(Some(ticket))
    }

    fn index(&self, ticket: Ticket) -> Result<usize, Error> {
        if ticket.station != self.station {
            return Err(Error::WrongStation);
        }
        let index = usize::from(ticket.pid - FIRST_PID);
        match self.storage.slots().get(index).map(|slot| &slot.0) {
            Some(State::Live(pending)) if pending.ticket == ticket => Ok(index),
            _ => Err(Error::Stale),
        }
    }

    fn pending(&mut self, ticket: Ticket) -> Result<&mut Pending<S::Owner>, Error> {
        let index = self.index(ticket)?;
        match &mut self.storage.slots_mut()[index].0 {
            State::Live(pending) => Ok(pending),
            _ => Err(Error::State),
        }
    }

    fn free(&mut self, index: usize) {
        self.storage.slots_mut()[index].0 = State::Free;
        self.free |= 1_u128 << index;
        self.waiting &= !(1_u128 << index);
        if self
            .sample
            .is_some_and(|pid| usize::from(pid - FIRST_PID) == index)
        {
            self.sample = None;
        }
    }

    /// Check publication eligibility without changing the reservation.
    ///
    /// # Errors
    /// Stale ticket or already-published reservation.
    pub fn check_prepared(&self, ticket: Ticket) -> Result<(), Error> {
        if self.closing {
            return Err(Error::Closed);
        }
        let index = self.index(ticket)?;
        if matches!(&self.storage.slots()[index].0, State::Live(pending) if !pending.published) {
            Ok(())
        } else {
            Err(Error::State)
        }
    }

    /// Arm before publishing the descriptor, with the RX status consumer
    /// excluded until the result of the doorbell is known.
    ///
    /// # Errors
    /// Stale ticket or already-published reservation.
    pub fn publish(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.check_prepared(ticket)?;
        self.pending(ticket)?.published = true;
        Ok(())
    }

    /// Roll back only a definite pre-doorbell failure.
    ///
    /// # Errors
    /// Stale ticket or evidence has already arrived.
    pub fn unpublish(&mut self, ticket: Ticket) -> Result<(), Error> {
        let pending = self.pending(ticket)?;
        if !pending.published || pending.report.is_some() || pending.retired.is_some() {
            return Err(Error::State);
        }
        pending.published = false;
        Ok(())
    }

    /// Cancel a reservation that never became visible to hardware.
    ///
    /// # Errors
    /// Stale or published reservation.
    pub fn cancel_unpublished(&mut self, ticket: Ticket) -> Result<(), Error> {
        let index = self.index(ticket)?;
        let pending = self.pending(ticket)?;
        if pending.published {
            return Err(Error::State);
        }
        self.free(index);
        Ok(())
    }

    /// Transfer the CPU packet after both WFDMA and firmware token-free.
    /// A missing status begins its 250 ms deadline here, not at submission.
    ///
    /// # Errors
    /// Stale ticket, unpublished or previously retired; returns the owner.
    pub fn retire(
        &mut self,
        ticket: Ticket,
        owner: S::Owner,
        now: u64,
    ) -> Result<Option<Completion<S::Owner>>, RetireError<S::Owner>> {
        let pending = match self.pending(ticket) {
            Ok(pending) if pending.published && pending.retired.is_none() => pending,
            Ok(_) => {
                return Err(RetireError {
                    reason: Error::State,
                    owner,
                });
            }
            Err(reason) => return Err(RetireError { reason, owner }),
        };
        if let Some(report) = pending.report.take() {
            self.free(usize::from(ticket.pid - FIRST_PID));
            Ok(Some(Completion {
                receipt: Receipt {
                    ticket,
                    report_sequence: report.sequence,
                    outcome: Outcome::Reported {
                        status: report.status,
                        timing: ReportTiming {
                            report_ms: report.at_ms,
                            retirement_ms: now,
                            order: ArrivalOrder::StatusFirst,
                        },
                    },
                },
                owner,
            }))
        } else {
            pending.retired = Some(Retired { owner, at_ms: now });
            self.waiting |= 1_u128 << (ticket.pid - FIRST_PID);
            Ok(None)
        }
    }

    /// Apply one current-epoch wire status. Do not invent a generation
    /// carried by the wire: the caller must fence before station reuse.
    #[must_use = "deliver any terminal CPU owner after releasing the lock"]
    pub fn report(&mut self, epoch: Epoch, status: Status, now: u64) -> Observation<S::Owner> {
        if epoch != self.station.epoch
            || status.wlan != self.station.wlan
            || !status.host_report()
            || !(FIRST_PID..END_PID).contains(&status.pid)
        {
            return Observation::Unknown;
        }
        let index = usize::from(status.pid - FIRST_PID);
        let Some(slot) = self.storage.slots_mut().get_mut(index) else {
            return Observation::Unknown;
        };
        match &mut slot.0 {
            State::Quarantined(format) if status.format == *format as u8 => {
                self.free(index);
                Observation::Late
            }
            State::Free | State::Quarantined(_) => Observation::Unknown,
            State::Live(pending)
                if !pending.published || status.format != pending.ticket.format as u8 =>
            {
                Observation::Unknown
            }
            State::Live(pending) if pending.report.is_some() => Observation::Duplicate,
            State::Live(pending) => {
                if let Some(retired) = pending.retired.take() {
                    let ticket = pending.ticket;
                    let (outcome, report_sequence) = if now >= retired.deadline() {
                        (Outcome::Timeout, None)
                    } else {
                        (
                            Outcome::Reported {
                                status,
                                timing: ReportTiming {
                                    report_ms: now,
                                    retirement_ms: retired.at_ms,
                                    order: ArrivalOrder::RetirementFirst,
                                },
                            },
                            next_report_sequence(&mut self.report_serial),
                        )
                    };
                    self.free(index);
                    Observation::Complete(Completion {
                        receipt: Receipt {
                            ticket,
                            outcome,
                            report_sequence,
                        },
                        owner: retired.owner,
                    })
                } else {
                    pending.report = Some(Observed {
                        status,
                        at_ms: now,
                        sequence: next_report_sequence(&mut self.report_serial),
                    });
                    Observation::Stored
                }
            }
        }
    }

    fn waiters(&self) -> impl Iterator<Item = (usize, u64)> + '_ {
        let mut waiting = self.waiting;
        core::iter::from_fn(move || {
            while waiting != 0 {
                let index = waiting.trailing_zeros() as usize;
                waiting &= waiting - 1;
                if let State::Live(pending) = &self.storage.slots()[index].0
                    && let Some(retired) = &pending.retired
                {
                    return Some((index, retired.deadline()));
                }
            }
            None
        })
    }

    /// Earliest active post-retirement deadline, if any. Iterate only the
    /// waiting bitmap, not the full station inventory.
    #[must_use = "schedule the timer only while a CPU packet awaits status"]
    pub fn next_deadline(&self) -> Option<u64> {
        self.waiters().map(|(_, deadline)| deadline).min()
    }

    /// Expire one CPU owner at or beyond its deadline. Its PID stays
    /// quarantined until a late report or a station fence.
    #[must_use = "deliver each timed-out CPU owner exactly once"]
    pub fn expire_one(&mut self, now: u64) -> Option<Completion<S::Owner>> {
        let index = self.waiters().find(|(_, deadline)| now >= *deadline)?.0;
        let slot = self.storage.slots_mut().get_mut(index)?;
        let State::Live(pending) = &slot.0 else {
            return None;
        };
        let format = pending.ticket.format;
        let State::Live(Pending {
            ticket,
            retired: Some(retired),
            ..
        }) = replace(&mut slot.0, State::Quarantined(format))
        else {
            return None;
        };
        self.waiting &= !(1_u128 << index);
        Some(Completion {
            receipt: Receipt {
                ticket,
                outcome: Outcome::Timeout,
                report_sequence: None,
            },
            owner: retired.owner,
        })
    }

    /// Cancel a token-owned allocation after a real external station/device
    /// fence. The token caller still owns the packet and reports cancellation.
    ///
    /// # Errors
    /// Admission still open, stale ticket or owner already transferred.
    pub fn cancel_after_fence(&mut self, ticket: Ticket) -> Result<(), Error> {
        if !self.closing {
            return Err(Error::State);
        }
        let index = self.index(ticket)?;
        if self.pending(ticket)?.retired.is_some() {
            return Err(Error::State);
        }
        self.free(index);
        Ok(())
    }

    /// Drain one CPU-only waiter after closing admission and fencing all
    /// station events. Token-owned reservations must be canceled separately.
    ///
    /// # Errors
    /// Admission still open.
    pub fn drain_one_after_fence(&mut self) -> Result<Option<Completion<S::Owner>>, Error> {
        if !self.closing {
            return Err(Error::State);
        }
        if self.waiting == 0 {
            return Ok(None);
        }
        let index = self.waiting.trailing_zeros() as usize;
        let State::Live(Pending {
            ticket,
            retired: Some(retired),
            ..
        }) = replace(&mut self.storage.slots_mut()[index].0, State::Free)
        else {
            return Err(Error::State);
        };
        self.free(index);
        Ok(Some(Completion {
            receipt: Receipt {
                ticket,
                outcome: Outcome::Canceled,
                report_sequence: None,
            },
            owner: retired.owner,
        }))
    }

    /// Verify that all original owners have retired. After the external
    /// fence, quarantined slots carry no remaining obligation.
    ///
    /// # Errors
    /// Admission still open or any live reservation remains.
    pub fn finish_after_fence(&self) -> Result<(), Error> {
        if !self.closing {
            return Err(Error::State);
        }
        if self.untracked != 0
            || self
                .storage
                .slots()
                .iter()
                .any(|slot| matches!(slot.0, State::Live(_)))
        {
            return Err(Error::Busy);
        }
        Ok(())
    }
}

fn next_report_sequence(serial: &mut u64) -> Option<NonZeroU64> {
    let next = NonZeroU64::new(serial.checked_add(1)?)?;
    *serial = next.get();
    Some(next)
}
