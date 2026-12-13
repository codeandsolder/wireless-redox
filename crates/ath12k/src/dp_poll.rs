// SPDX-License-Identifier: GPL-2.0-only
//! Finite UMAC completion snapshots.
//!
//! Descriptor memory is copied and its
//! slots released before the worker takes packet or REO command owner locks.
//! No head refresh follows the live producer within one snapshot.

use crate::{
    cookie::{self, ConversionPage, Directory},
    dp_hw::{RINGS, Role},
    platform_lifecycle::Quiesced,
    release_layout::RxManagers,
    reo, reo_wire, rx_link, rx_route, rx_wire,
    srng::{self, Destination, DestinationIo, Slot},
    srng_hw::Direction,
    transport::BootIdentity,
    wbm,
};

/// Copy the complete acquired descriptor through the platform's DMA access
/// primitives. It must not publish the tail or retain a DMA memory borrow.
pub trait Io: DestinationIo {
    /// Platform descriptor-read failure type.
    type Error;

    /// # Errors
    /// A failed read leaves the current descriptor available for retry.
    fn read_entry(&mut self, slot: Slot, output: &mut [u8]) -> Result<(), Self::Error>;
}

/// Completion snapshot construction or binding validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Physical ring role does not support the requested operation.
    Role,
    /// Ring geometry or owner storage does not match the initialized hardware.
    Geometry,
    /// Ring or directory belongs to another physical boot.
    WrongBoot,
    /// Caller output scratch already contains an unconsumed owner.
    Scratch,
    /// SRNG pointer or progress validation failed.
    Ring(srng::Error),
}

impl From<srng::Error> for Error {
    fn from(error: srng::Error) -> Self {
        Self::Ring(error)
    }
}

impl From<srng::OccupiedScratch> for Error {
    fn from(_: srng::OccupiedScratch) -> Self {
        Self::Scratch
    }
}

/// Failure while copying or interpreting an acquired descriptor.
#[derive(Debug, Eq, PartialEq)]
pub enum Fault<E> {
    /// Platform descriptor access failed.
    Io(E),
    /// WBM TX completion framing is invalid.
    TxWire(wbm::Error),
    /// RX descriptor wire framing is invalid.
    RxWire(rx_wire::Error),
    /// RX origin or cookie routing failed.
    Route(rx_route::Error),
    /// A link descriptor appeared where the configured ring expects a packet.
    UnexpectedLink,
    /// Hardware emitted inline capture entries despite capture being disabled.
    InlineCapture,
}

/// Result of a bounded descriptor copy, including successful prefix and fault.
pub type Batch<E> = Result<srng::BatchReport<Fault<E>>, Error>;

/// Classified TX completion without consuming the packet owner.
#[derive(Debug)]
pub enum TxRecord {
    /// Terminal completion that may retire its correlated packet owner.
    Terminal(wbm::Terminal),
    /// Nonterminal firmware notification that must not retire an owner.
    Notification(wbm::Completion),
    /// Terminal completion whose cookie cannot be resolved.
    Invalid {
        /// Original completion record retained for diagnostics.
        completion: wbm::Completion,
        /// Cookie conversion failure.
        reason: cookie::Error,
    },
}

/// Rejected receive completion with available boundary evidence.
#[derive(Debug, Eq, PartialEq)]
pub enum InvalidRx {
    /// Invalid wire framing prevents reliable boundary determination.
    Wire(rx_wire::Error),
    /// Wire framing is valid but packet routing failed.
    Route {
        /// Origin or cookie routing failure.
        reason: rx_route::Error,
        /// Original continuation flag from the validated descriptor.
        continuation: bool,
    },
}

impl InvalidRx {
    /// Known MSDU continuation bit, or none if the descriptor framing failed.
    #[must_use = "invalidate the current MSDU chain at the known boundary"]
    pub const fn continuation(&self) -> Option<bool> {
        match self {
            Self::Wire(_) => None,
            Self::Route { continuation, .. } => Some(*continuation),
        }
    }
}

/// Classified receive completion before packet-owner transfer.
#[derive(Debug)]
pub enum RxRecord {
    /// Resolved original receive packet and routing evidence.
    Packet(rx_route::Resolved),
    /// Rejected completion retaining any validated boundary information.
    Invalid(InvalidRx),
}

impl RxRecord {
    /// Known continuation flag for logical packet-budget accounting.
    #[must_use = "charge the logical packet budget only at an MSDU boundary"]
    pub const fn continuation(&self) -> Option<bool> {
        match self {
            Self::Packet(packet) => Some(packet.event().msdu().continuation()),
            Self::Invalid(invalid) => invalid.continuation(),
        }
    }
}

/// REO exception entries may hold a directly returned MSDU or a coherent
/// link chain.
///
/// The actual number of transferred buffers is only known
/// after validating and draining that chain. Read at most one at a time.
#[derive(Debug)]
pub enum Exception {
    /// Directly returned receive packet record.
    Packet(RxRecord),
    /// Coherent link-chain arrival requiring a separate ownership transfer.
    Link(rx_link::Arrival),
}

/// Decoded REO status record or wire validation failure.
pub type StatusRecord = Result<reo::Status, reo_wire::Error>;

/// Sole consumer of an initialized physical UMAC destination.
#[derive(Debug)]
pub struct Worker<B> {
    boot: BootIdentity,
    role: Role,
    ring: Destination<B>,
    statistics: wbm::Statistics,
}

impl<B: Io> Worker<B> {
    /// Bind the already initialized, exclusively owned ring.
    ///
    /// # Errors
    /// Wrong role or geometry leaves the original ring in the input slot.
    pub fn new(
        boot: BootIdentity,
        role: Role,
        input: &mut Option<Destination<B>>,
    ) -> Result<Self, Error> {
        let spec = RINGS
            .iter()
            .find(|spec| spec.role == role)
            .ok_or(Error::Role)?;
        if spec.direction != Direction::Destination {
            return Err(Error::Role);
        }
        let ring = input.as_ref().ok_or(Error::Geometry)?;
        if usize::try_from(ring.geometry().stride_words()).ok() != Some(spec.descriptor_bytes / 4) {
            return Err(Error::Geometry);
        }
        Ok(Self {
            boot,
            role,
            ring: input.take().ok_or(Error::Geometry)?,
            statistics: wbm::Statistics::default(),
        })
    }

    /// Physical boot identity of this destination ring owner.
    #[must_use = "route completions in the original ring epoch"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Logical role bound to the initialized physical ring.
    #[must_use = "bind the worker to its actual initialized ring role"]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// TX completion classification counters for this worker.
    #[must_use = "observe TX release counters without taking packet owner locks"]
    pub const fn statistics(&self) -> &wbm::Statistics {
        &self.statistics
    }

    /// One bounded follow-up head observation after the original snapshot.
    /// No descriptor is consumed; a new arrival schedules another poll.
    ///
    /// # Errors
    /// Invalid hardware pointer or progress.
    pub fn pending(&mut self) -> Result<u32, Error> {
        self.ring.refresh()?;
        Ok(self.ring.available())
    }

    /// Take one finite acquired head-pointer snapshot.
    ///
    /// # Errors
    /// Propagates invalid hardware pointer/progress.
    pub fn snapshot(&mut self) -> Result<Poll<'_, B>, Error> {
        Ok(Poll {
            boot: self.boot,
            role: self.role,
            snapshot: self.ring.snapshot()?,
            statistics: &mut self.statistics,
        })
    }

    /// Disable this actual destination ring without discarding its cursor
    /// or cumulative statistics. The caller has joined both producers.
    /// # Errors
    /// Foreign stage or original hardware failure.
    pub fn disable_for_recovery<C: ?Sized>(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        context: &C,
    ) -> Result<u64, crate::srng_hw::restore::Error<B::ResetError>>
    where
        B: srng::ResetIo<C>,
    {
        if permit.setup().boot() != self.boot {
            return Err(crate::srng_hw::restore::Error::Authority);
        }
        self.ring.disable_for_recovery(permit, context)
    }

    /// Rebase the original destination cursor only after the hardware
    /// ring is restored. The upper completion owner must reconcile all
    /// retained packet/status records before this operation.
    /// # Errors
    /// Foreign stage or original hardware failure.
    pub fn restore_for_recovery<C: ?Sized>(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        context: &C,
    ) -> Result<crate::srng_hw::restore::Progress, crate::srng_hw::restore::Error<B::ResetError>>
    where
        B: srng::ResetIo<C>,
    {
        if permit.setup().boot() != self.boot {
            return Err(crate::srng_hw::restore::Error::Authority);
        }
        self.ring
            .restore_for_recovery(permit, group_ready_ns, context)
    }

    /// Return the original backend only after group DMA quiescence.
    ///
    /// # Errors
    /// A stale fence or absent input leaves the original worker unchanged.
    pub fn retire(input: &mut Option<Self>, proof: &Quiesced) -> Result<B, Error> {
        let worker = input.as_ref().ok_or(Error::Geometry)?;
        if !proof.contains(worker.boot) {
            return Err(Error::WrongBoot);
        }
        Ok(input.take().ok_or(Error::Geometry)?.ring.into_io())
    }
}

/// Finite acquired completion snapshot borrowing its original worker.
#[derive(Debug)]
pub struct Poll<'a, B> {
    boot: BootIdentity,
    role: Role,
    snapshot: srng::Snapshot<'a, B>,
    statistics: &'a mut wbm::Statistics,
}

fn entry<B: Io, const N: usize>(io: &mut B, slot: Slot) -> Result<[u8; N], Fault<B::Error>> {
    let mut bytes = [0; N];
    io.read_entry(slot, &mut bytes).map_err(Fault::Io)?;
    Ok(bytes)
}

const fn route(
    result: Result<rx_route::Resolved, rx_route::Error>,
    continuation: bool,
) -> RxRecord {
    match result {
        Ok(packet) => RxRecord::Packet(packet),
        Err(reason) => RxRecord::Invalid(InvalidRx::Route {
            reason,
            continuation,
        }),
    }
}

fn read_reo<B: Io>(io: &mut B, slot: Slot) -> Result<rx_wire::ReoDestination, Fault<B::Error>> {
    let bytes = entry::<B, { rx_wire::RECEIVE_BYTES }>(io, slot)?;
    let value = rx_wire::ReoDestination::parse(&bytes).map_err(Fault::RxWire)?;
    // Capture mode is disabled by the ring setup. If hardware unexpectedly
    // emits inline records, stop without interpreting or releasing them.
    if value.captured_entries() != 0 {
        return Err(Fault::InlineCapture);
    }
    Ok(value)
}

impl<B: Io> Poll<'_, B> {
    /// Number of entries left in the original acquired head snapshot.
    #[must_use = "continue only within the original snapshot"]
    pub const fn remaining(&self) -> u32 {
        self.snapshot.remaining()
    }

    /// Copy and classify TX completions; the caller transfers terminal
    /// owners by pool runs outside the ring cursor operation. Nonterminal
    /// firmware notifications must never resolve or retire a cookie.
    ///
    /// # Errors
    /// Rejects wrong ring, directory epoch or occupied scratch before
    /// reading. Read faults leave the current descriptor unconsumed.
    pub fn tx<P: AsRef<[ConversionPage]>>(
        &mut self,
        directory: &Directory<P>,
        output: &mut [Option<TxRecord>],
    ) -> Batch<B::Error> {
        if !matches!(self.role, Role::TxCompletion(_)) {
            return Err(Error::Role);
        }
        if directory.boot() != self.boot {
            return Err(Error::WrongBoot);
        }
        let boot = self.boot;
        let statistics = &mut *self.statistics;
        Ok(self.snapshot.batch(output, |io, slot| {
            let bytes = entry::<B, { wbm::COMPLETION_BYTES }>(io, slot)?;
            let completion = wbm::Completion::parse(&bytes).map_err(Fault::TxWire)?;
            statistics.observe(completion);
            let record = match directory.terminal(boot, completion) {
                Ok(Some(terminal)) => TxRecord::Terminal(terminal),
                Ok(None) => TxRecord::Notification(completion),
                Err(reason) => TxRecord::Invalid { completion, reason },
            };
            Ok((record, false))
        })?)
    }

    /// Copy ordinary REO or WBM RX descriptors up to the remaining packet
    /// budget. Continuations cost descriptor work but not packet work.
    /// The caller records exact refill debt only after claiming each owner.
    ///
    /// # Errors
    /// Rejects other ring roles and occupied scratch. An unexpected link
    /// descriptor or inline capture faults at that slot without release.
    pub fn rx<D: crate::cookie::DirectoryHandle>(
        &mut self,
        group: &rx_route::Group<D>,
        managers: RxManagers,
        mut packets: u32,
        output: &mut [Option<RxRecord>],
    ) -> Batch<B::Error> {
        if !matches!(self.role, Role::ReoDestination(_) | Role::RxRelease) {
            return Err(Error::Role);
        }
        let boot = self.boot;
        group.check_boot(boot).map_err(|_| Error::WrongBoot)?;
        if packets == 0 {
            return Ok(srng::BatchReport {
                copied: 0,
                remaining: self.remaining(),
                fault: None,
            });
        }
        let reo = matches!(self.role, Role::ReoDestination(_));
        Ok(self.snapshot.batch(output, |io, slot| {
            let record = if reo {
                let value = read_reo(io, slot)?;
                if value.buffer_type() != rx_wire::BufferType::Msdu {
                    return Err(Fault::UnexpectedLink);
                }
                route(group.reo(boot, value), value.msdu().continuation())
            } else {
                let bytes = entry::<B, { rx_wire::RECEIVE_BYTES }>(io, slot)?;
                match rx_wire::WbmRelease::parse(&bytes, managers) {
                    Ok(value) => route(group.wbm(boot, value), value.msdu().continuation()),
                    Err(reason) => RxRecord::Invalid(InvalidRx::Wire(reason)),
                }
            };
            if record.continuation() == Some(false) {
                packets -= 1;
            }
            Ok((record, packets == 0))
        })?)
    }

    /// Copy a single exception descriptor. A valid coherent link arrival
    /// must be retained for chain validation, retirement or recovery.
    ///
    /// # Errors
    /// Rejects wrong ring/boot or occupied output. An unrouteable link or
    /// inline capture faults without releasing the offending slot.
    pub fn exception<D: crate::cookie::DirectoryHandle>(
        &mut self,
        group: &rx_route::Group<D>,
        output: &mut Option<Exception>,
    ) -> Batch<B::Error> {
        if self.role != Role::Exception {
            return Err(Error::Role);
        }
        let boot = self.boot;
        group.check_boot(boot).map_err(|_| Error::WrongBoot)?;
        Ok(self
            .snapshot
            .batch(core::slice::from_mut(output), |io, slot| {
                let value = read_reo(io, slot)?;
                let record = match value.buffer_type() {
                    rx_wire::BufferType::Msdu => Exception::Packet(route(
                        group.reo(boot, value),
                        value.msdu().continuation(),
                    )),
                    rx_wire::BufferType::LinkDescriptor => {
                        Exception::Link(group.reo_link(boot, value).map_err(Fault::Route)?)
                    }
                };
                Ok((record, true))
            })?)
    }

    /// Copy a finite REO status snapshot without charging RX packet budget.
    /// Malformed statuses are returned as diagnostics; no command owner is
    /// transferred until the separate command ring correlates the status.
    ///
    /// # Errors
    /// Rejects wrong ring or occupied scratch; read faults leave the slot.
    pub fn status(&mut self, output: &mut [Option<StatusRecord>]) -> Batch<B::Error> {
        if self.role != Role::ReoStatus {
            return Err(Error::Role);
        }
        Ok(self.snapshot.batch(output, |io, slot| {
            let bytes = entry::<B, { reo_wire::STATUS_BYTES }>(io, slot)?;
            Ok((reo_wire::decode_status(&bytes), false))
        })?)
    }
}
