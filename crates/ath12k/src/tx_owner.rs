// SPDX-License-Identifier: GPL-2.0-only
//! Per-pool TX allocation and terminal ownership transfer.
//!
//! The pool lock serializes free-list and slot state. The caller maps DMA,
//! keeps the original accounting/pdev owner with the packet, stages the TCL
//! descriptor, marks the reservation published, and only then rings the
//! doorbell. The returned retirement is handled outside the pool lock.
//! Neither TCL descriptor consumption nor a WBM notification frees the owner.

use core::ops::Range;

use crate::{
    cookie_pool::{Error, Identity, Layout, Pool, Storage},
    srng, tcl,
    wbm::Terminal,
};

/// Terminal TX ownership transfer for cleanup outside the pool lock.
#[derive(Debug)]
pub struct Retirement<T> {
    /// Original published slot identity.
    pub identity: Identity,
    /// Terminal hardware completion evidence.
    pub terminal: Terminal,
    /// Original packet, mappings and accounting owner.
    pub owner: T,
}

/// Result of handing off a preallocated terminal slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Handoff {
    /// There was no terminal record.
    Empty,
    /// The original packet owner was accepted.
    Accepted,
    /// A cookie error was delivered; it held no packet.
    Invalid,
}

/// Transfer a detached terminal record to its actual consumer.
///
/// A rejected packet remains in the same original slot with its exact terminal receipt.
/// The caller stops processing that batch and retains it for recovery.
///
/// # Errors
/// The consumer refused ownership and returned the original retirement.
pub fn handoff<T>(
    slot: &mut Option<Result<Retirement<T>, Error>>,
    consume: impl FnOnce(Result<Retirement<T>, Error>) -> Result<(), Retirement<T>>,
) -> Result<Handoff, Error> {
    let Some(result) = slot.take() else {
        return Ok(Handoff::Empty);
    };
    let invalid = result.is_err();
    if let Err(owner) = consume(result) {
        *slot = Some(Ok(owner));
        return Err(Error::RetirementRejected);
    }
    Ok(if invalid {
        Handoff::Invalid
    } else {
        Handoff::Accepted
    })
}

impl<T, S: Storage<T>> Pool<T, S> {
    /// Transfer a terminal owner exactly once, with its original pdev,
    /// packet, DMA and accounting metadata intact. Eligibility is checked
    /// while serialized with teardown; a disappearing pdev leaves its
    /// descriptor owned by teardown. The callback must not reenter the pool.
    ///
    /// The terminal identity includes the completion ring's device context.
    /// The wire cookie lacks a serial: the hardware must not deliver a
    /// duplicate terminal completion after that physical slot is reused.
    ///
    /// # Errors
    /// Wrong epoch/pool, unpublished slot or unavailable owner leave state
    /// unchanged. Nonterminal notifications cannot construct a Terminal.
    pub fn claim(
        &mut self,
        terminal: Terminal,
        eligible: impl FnOnce(&T) -> bool,
    ) -> Result<Retirement<T>, Error> {
        let (identity, owner) =
            self.claim_published(terminal.boot(), terminal.cookie(), eligible)?;
        Ok(Retirement {
            identity,
            terminal,
            owner,
        })
    }
}
impl Layout {
    /// Find the next consecutive run. Holes, including rejected descriptors,
    /// do not split acquisitions of the same pool. The caller takes one
    /// lock per run and releases it before the next run. Advance a cursor
    /// instead of borrowing the whole batch through an iterator, so the
    /// caller can consume each run in place without allocating.
    #[must_use = "process consecutive runs without nested pool locks"]
    pub fn next_run(self, releases: &[Option<Terminal>], cursor: &mut usize) -> Option<Run> {
        let mut current = None;
        while let Some(record) = releases.get(*cursor) {
            if let Some(pool) = record
                .as_ref()
                .and_then(|release| self.pool(release.cookie()).ok())
            {
                match current {
                    Some((previous, _)) if pool != previous => break,
                    None => current = Some((pool, *cursor)),
                    _ => {}
                }
            }
            *cursor += 1;
        }
        current.map(|(pool, start)| Run {
            pool,
            records: start..*cursor,
        })
    }
}

/// Consecutive completion records belonging to one pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Run {
    /// Pool index to lock for this run.
    pub pool: u16,
    /// Range of completion records to process under that lock.
    pub records: Range<usize>,
}

impl<T, S: Storage<T>> Pool<T, S> {
    /// Claim one run while the caller holds this pool's lock. The
    /// output is preallocated; retire DMA and call TX status callbacks
    /// only after releasing the pool lock.
    ///
    /// # Errors
    /// Rejects mismatched or already occupied output storage before
    /// transferring any owner. Individual failures remain in the output.
    pub fn claim_batch(
        &mut self,
        releases: &mut [Option<Terminal>],
        output: &mut [Option<Result<Retirement<T>, Error>>],
        mut eligible: impl FnMut(&T) -> bool,
    ) -> Result<usize, Error> {
        if releases.len() != output.len() {
            return Err(Error::InvalidGeometry);
        }
        if output.iter().any(Option::is_some) {
            return Err(Error::OccupiedOutput);
        }
        let mut retired = 0;
        for (release, result) in releases.iter_mut().zip(output) {
            if let Some(terminal) = release.take() {
                let claim = self.claim(terminal, &mut eligible);
                retired += usize::from(claim.is_ok());
                *result = Some(claim);
            }
        }
        Ok(retired)
    }
}

/// Caller-owned scratch for one transmission.
///
/// The owner includes the packet, mapped buffers and original accounting
/// metadata. Failed batch submission returns it intact, allowing a retry
/// on another ring without remapping. Success leaves only its identity.
#[derive(Debug)]
pub struct Submission<T> {
    command: tcl::Command,
    owner: Option<T>,
    identity: Option<Identity>,
}

impl<T> Submission<T> {
    /// Prepare an unpublished submission with its command and owner.
    pub const fn new(owner: T, command: tcl::Command) -> Self {
        Self {
            command,
            owner: Some(owner),
            identity: None,
        }
    }

    /// Command fields retained for this submission.
    #[must_use = "retain all fields when retrying another hardware queue"]
    pub const fn command(&self) -> tcl::Command {
        self.command
    }

    /// Retarget a fully rolled-back or never-published submission.
    /// A published cookie's original command cannot be modified.
    #[must_use = "only submit after successfully replacing the private command"]
    pub const fn replace_command(&mut self, command: tcl::Command) -> bool {
        if self.owner.is_none() || self.identity.is_some() {
            return false;
        }
        self.command = command;
        true
    }

    /// Original owner while the submission remains unpublished.
    #[must_use = "inspect the owner when submission has not succeeded"]
    pub const fn owner(&self) -> Option<&T> {
        self.owner.as_ref()
    }

    /// Published slot identity after successful submission.
    #[must_use = "identify the published descriptor after successful submission"]
    pub const fn identity(&self) -> Option<Identity> {
        self.identity
    }

    /// Recover the original unpublished resource owner.
    #[must_use = "recover the original unpublished owner"]
    pub fn into_owner(self) -> Option<T> {
        self.owner
    }
}

/// TX batch preparation or publication failure.
#[derive(Debug, Eq, PartialEq)]
pub enum SubmitError<E> {
    /// Cookie pool allocation or ownership failure.
    Pool(Error),
    /// Insufficient free ring entries.
    RingFull,
    /// Ring already has staged operations.
    RingBusy,
    /// Ring does not match the required descriptor geometry.
    InvalidRing,
    /// Submission lacks a valid unpublished owner.
    InvalidSubmission,
    /// Descriptor encoding failed.
    Descriptor(tcl::Error),
    /// Backend descriptor write failed.
    Write(E),
}

impl<T, S: Storage<T>> Pool<T, S> {
    fn arm<E>(
        &mut self,
        entry: &mut Submission<T>,
        write: impl FnOnce(&[u8; tcl::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<(), SubmitError<E>> {
        let owner = entry.owner.take().ok_or(SubmitError::InvalidSubmission)?;
        let reservation = match self.reserve(owner) {
            Ok(reservation) => reservation,
            Err(error) => {
                entry.owner = Some(error.owner);
                return Err(SubmitError::Pool(error.reason));
            }
        };
        let identity = reservation.identity();
        // Record even the current reservation so the rollback also covers
        // a writer which fails after touching its private DMA descriptor.
        entry.identity = Some(identity);
        let descriptor = entry
            .command
            .encode(identity.cookie)
            .map_err(SubmitError::Descriptor)?;
        write(&descriptor).map_err(SubmitError::Write)?;
        self.publish(reservation)
            .map_err(|error| SubmitError::Pool(error.reason))?;
        Ok(())
    }

    fn rollback<E>(&mut self, entries: &mut [Submission<T>]) -> Result<(), SubmitError<E>> {
        // Only this transaction could have armed these identities. The
        // source ring still has its original private and published heads.
        for entry in entries {
            if let Some(identity) = entry.identity {
                entry.owner = Some(self.retract(identity).map_err(SubmitError::Pool)?);
                entry.identity = None;
            }
        }
        Ok(())
    }

    /// Submit an entire packet or TSO aggregate in one ordered doorbell.
    ///
    /// Hold the source ring and this pool exclusively until return. The
    /// writer receives the descriptor encoded with the reserved cookie
    /// and writes only the private descriptor. It must not publish the ring or consume the
    /// owner. The nonfallible accounting callback runs once after every
    /// owner is installed and before the head becomes hardware-visible.
    /// Pre-reserve any fallible accounting resources before calling this.
    /// No allocations, packet copies or nested pool locks are required.
    ///
    /// # Errors
    /// Capacity and input errors do not modify any state. A descriptor
    /// write failure rolls back every owner, leaves the private head
    /// unchanged and does not invoke accounting. Only unreachable
    /// descriptor bytes and free-list order may differ after rollback.
    /// An empty batch performs no accounting or publication.
    pub fn submit_batch<B: srng::SourceIo, E>(
        &mut self,
        ring: &mut srng::Source<B>,
        entries: &mut [Submission<T>],
        mut write: impl FnMut(&mut B, srng::Slot, &[u8; tcl::COMMAND_BYTES]) -> Result<(), E>,
        account: impl FnOnce(&[Submission<T>]),
    ) -> Result<u32, SubmitError<E>> {
        let count = u32::try_from(entries.len()).map_err(|_| SubmitError::RingFull)?;
        if count == 0 {
            return Ok(0);
        }
        if ring.geometry().stride_words() != tcl::COMMAND_WORDS {
            return Err(SubmitError::InvalidRing);
        }
        if ring.staged() != 0 {
            return Err(SubmitError::RingBusy);
        }
        if count > ring.free() {
            return Err(SubmitError::RingFull);
        }
        self.preflight(count).map_err(SubmitError::Pool)?;
        if entries
            .iter()
            .any(|entry| entry.owner.is_none() || entry.identity.is_some())
        {
            return Err(SubmitError::InvalidSubmission);
        }
        let mut pending = entries.iter_mut();
        let staged = ring.stage_batch(count, |io, slot, _| {
            let entry = pending.next().ok_or(SubmitError::InvalidSubmission)?;
            self.arm(entry, |descriptor| write(io, slot, descriptor))
        });
        match staged {
            Ok(true) => {
                account(entries);
                Ok(ring.publish())
            }
            Ok(false) => Err(SubmitError::RingFull),
            Err(error) => {
                self.rollback(entries)?;
                Err(error)
            }
        }
    }
}
