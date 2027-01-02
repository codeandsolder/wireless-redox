// SPDX-License-Identifier: GPL-2.0-only
//! Complete data-key programming barrier across live links and REO queues.
//!
//! The device owner serializes topology/key transitions and supplies the
//! entire active queue inventory, with traffic quiesced until finalization.
//! The transaction owns no DMA buffers or firmware lanes: outstanding
//! commands remain owned by their respective rings/lanes until completion.

use crate::{
    peer::{self, LinkId, Registry, Resolved, StationId},
    reo::{self, Allocation, Queue, Replay},
    srng::{Slot, SourceIo},
    wmi_key::{self, Action, Cipher, Command, Kind, Lane, Target},
};
use wireless_mac80211::{
    runtime::tx::Protection,
    rx_security::{
        self, Algorithm, KeyEpoch, Keys, Operation, Outcome, Phase, ProgrammingClaim, Scope,
        Traffic,
    },
};

/// AP self peer multicast selection, derived from terminal WMI data-key operations.
///
/// The pinned ath12k driver records the last successfully installed multicast
/// key and clears that selection on group key removal. Ethernet TCL has no
/// key index override, so the intended default must match that exact epoch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GroupTxKey {
    /// No multicast key selection remains.
    #[default]
    Empty,
    /// Most recently programmed AP self peer data key.
    Installed(KeyEpoch),
    /// The firmware state is no longer known.
    Unknown,
}

impl GroupTxKey {
    /// Update the selection after joining the exact physical data-key operation.
    pub fn complete<K>(&mut self, keys: &Keys<K>, operation: Operation, outcome: Outcome) {
        let identity = operation.identity();
        if !matches!(keys.scope(), Scope::Group { .. })
            || identity.scope != keys.scope()
            || keys.receive_only()
            || keys.software_tx()
        {
            *self = Self::Unknown;
            return;
        }
        match outcome {
            Outcome::Accepted => {
                *self = match keys.epoch(identity.index) {
                    Some(epoch) if epoch.identity() == identity => Self::Installed(epoch),
                    Some(_) => Self::Unknown,
                    None => Self::Empty,
                };
            }
            Outcome::Rejected => {
                if let Self::Installed(old) = *self {
                    // The firmware selection survives rejection. The table
                    // refreshed every live epoch when closing admission.
                    let previous = old.identity();
                    *self = match keys.epoch(previous.index) {
                        Some(epoch) if epoch.identity() == previous => Self::Installed(epoch),
                        _ => Self::Unknown,
                    };
                }
            }
            Outcome::Unknown => *self = Self::Unknown,
        }
    }

    /// Firmware switched to a newer live GTK while the AP still selects
    /// the previous slot. Retry the original packet after default selection.
    /// No stale epoch or unknown firmware state is a reason to wait.
    #[must_use = "retry only a confirmed transition between live GTK slots"]
    pub fn waiting_for_default<K>(self, keys: &Keys<K>, protection: Protection) -> bool {
        let (Self::Installed(programmed), Protection::Hardware(selected)) = (self, protection)
        else {
            return false;
        };
        programmed.identity().index != selected.identity().index
            && programmed.identity().generation > selected.identity().generation
            && keys.check_epoch(selected).is_ok()
            && self.admits(keys, Protection::Hardware(programmed))
    }

    /// Check the exact programmed multicast selection at Ethernet publication.
    #[must_use = "reject an unqualified multicast protection selection"]
    pub fn admits<K>(self, keys: &Keys<K>, protection: Protection) -> bool {
        if !matches!(keys.scope(), Scope::Group { .. })
            || !keys.stable()
            || keys.receive_only()
            || keys.software_tx()
        {
            return false;
        }
        match (self, protection) {
            (Self::Empty, Protection::Clear) => (0..4).all(|index| keys.epoch(index).is_none()),
            (Self::Installed(programmed), Protection::Hardware(selected)) => {
                programmed == selected && keys.check_epoch(selected).is_ok()
            }
            _ => false,
        }
    }
}

/// Multi-link data-key programming barrier failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Shared MAC key transaction or replay security validation failed.
    Key(rx_security::Error),
    /// Live peer topology could not be validated.
    Peer(peer::Error),
    /// Firmware key command preparation or correlation failed.
    Wmi(wmi_key::Error),
    /// REO queue programming or ownership validation failed.
    Reo(reo::Error),
    /// Supplied links or queue inventory is incomplete or inconsistent.
    Inventory,
    /// Operation does not match the expected programming step.
    WrongStep,
    /// Required programming completion remains outstanding.
    Pending,
    /// Transaction is faulted and requires recovery.
    Faulted,
    /// Step belongs to another physical boot.
    WrongBoot,
}

impl From<rx_security::Error> for Error {
    fn from(error: rx_security::Error) -> Self {
        Self::Key(error)
    }
}
impl From<peer::Error> for Error {
    fn from(error: peer::Error) -> Self {
        Self::Peer(error)
    }
}
impl From<wmi_key::Error> for Error {
    fn from(error: wmi_key::Error) -> Self {
        Self::Wmi(error)
    }
}
impl From<reo::Error> for Error {
    fn from(error: reo::Error) -> Self {
        Self::Reo(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step<T> {
    Waiting,
    Pending(T),
    Done,
    Failed,
}

/// Per-link firmware key programming step retaining its operation ticket.
#[derive(Clone, Copy, Debug)]
pub struct LinkStep {
    peer: Resolved,
    state: Step<wmi_key::Ticket>,
}

/// Per-allocation REO queue programming step retaining its operation ticket.
#[derive(Clone, Copy, Debug)]
pub struct QueueStep {
    allocation: Allocation,
    state: Step<reo::Ticket>,
}

impl QueueStep {
    /// Prepare a queue step for one unique live REO allocation.
    #[must_use = "include every unique active queue allocation in the transition"]
    pub const fn new(allocation: Allocation) -> Self {
        Self {
            allocation,
            state: Step::Waiting,
        }
    }
}

/// Caller-selected retained storage for asynchronous programming steps.
pub trait Storage<T>: AsRef<[T]> + AsMut<[T]> {}
impl<T, S: AsRef<[T]> + AsMut<[T]>> Storage<T> for S {}

/// Next permitted step of the complete programming barrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Prepare a command for this original live link.
    Wmi(LinkId),
    /// Update the replay state of this original queue allocation.
    Reo(Allocation),
    /// Wait for original outstanding completions.
    Awaiting,
    /// Revalidate and finalize the shared MAC operation.
    Finish,
}

/// One operation per MAC key programming epoch. Caller-owned storage is
/// retained across asynchronous replies; no allocation or per-event copy.
#[derive(Debug)]
#[must_use = "retain through completion or quiesced recovery"]
pub struct Transaction<L, Q> {
    operation: Operation,
    claim: ProgrammingClaim,
    phase: Phase,
    algorithm: Algorithm,
    replay: Replay,
    station: StationId,
    links: L,
    queues: Q,
    faulted: bool,
    visible: bool,
}

impl<L: Storage<Option<LinkStep>>, Q: Storage<QueueStep>> Transaction<L, Q> {
    /// Capture all live links for PTK, or exactly the scoped GTK link.
    ///
    /// # Errors
    /// Rejects inconsistent key scope, incomplete topology, insufficient
    /// scratch, duplicate or unrelated queue allocations. Queue inventory
    /// completeness must be established by the owning datapath registry.
    pub fn new<K>(
        registry: &Registry<'_>,
        station: StationId,
        keys: &mut Keys<K>,
        operation: Operation,
        mut links: L,
        queues: Q,
    ) -> Result<Self, Error> {
        let (phase, algorithm) = keys.programming(operation)?;
        // A live-link extension must never be treated as a removal.
        if phase == Phase::Extending {
            return Err(Error::WrongStep);
        }
        // The firmware command has no qualified TX-PN restoration.
        // Reinstalling previously active TX material would reset its nonce.
        if phase == Phase::Installing && !keys.receive_only() && !keys.fresh_install(operation)? {
            return Err(Error::Key(rx_security::Error::KeyReuse));
        }
        let replay = if keys.single_pairwise_after(operation)? {
            Replay::Enable48
        } else {
            Replay::Disable
        };
        let scope = operation.identity().scope;
        let peer = match scope {
            Scope::Pairwise { peer } | Scope::Group { peer, .. } => peer,
        };
        if peer != station.generation()
            || links.as_ref().iter().any(Option::is_some)
            || queues.as_ref().iter().any(|q| q.state != Step::Waiting)
        {
            return Err(Error::Inventory);
        }
        let mut count = 0;
        let result = registry.visit_live_links(station, |peer| {
            if matches!(scope,Scope::Group{link,..} if link!=peer.link.generation()) {
                return;
            }
            if let Some(slot) = links.as_mut().get_mut(count) {
                *slot = Some(LinkStep {
                    peer,
                    state: Step::Waiting,
                });
            }
            count += 1;
        });
        let valid = result.is_ok()
            && count != 0
            && count <= links.as_ref().len()
            && (!matches!(scope, Scope::Group { .. }) || queues.as_ref().is_empty())
            && queues.as_ref().iter().enumerate().all(|(i, queue)| {
                let a = queue.allocation;
                links
                    .as_ref()
                    .iter()
                    .flatten()
                    .any(|l| queue_matches(a, &l.peer))
                    && !queues.as_ref()[..i].iter().any(|q| {
                        let b = q.allocation;
                        a.id() == b.id()
                            || (a.id().boot == b.id().boot
                                && (a.address() == b.address()
                                    || (a.peer() == b.peer() && a.tid() == b.tid())))
                    })
            });
        if !valid {
            links.as_mut().fill(None);
            result?;
            return Err(Error::Inventory);
        }
        let claim = match keys.claim_programming(operation) {
            Ok(claim) => claim,
            Err(error) => {
                links.as_mut().fill(None);
                return Err(error.into());
            }
        };
        Ok(Self {
            operation,
            claim,
            phase,
            algorithm,
            replay,
            station,
            links,
            queues,
            faulted: false,
            visible: false,
        })
    }

    /// Original claimed MAC key operation.
    #[must_use = "identify the original operation through recovery"]
    pub const fn operation(&self) -> Operation {
        self.operation
    }

    /// Select the next permitted asynchronous step without changing ownership.
    #[must_use = "drive the transaction until all original owners retire"]
    pub fn progress(&self) -> Progress {
        let links = self.links.as_ref();
        let queues = self.queues.as_ref();
        if !self.faulted {
            if let Some(step) = links
                .iter()
                .flatten()
                .find(|step| step.state == Step::Waiting)
            {
                return Progress::Wmi(step.peer.link);
            }
            if links.iter().flatten().all(|step| step.state == Step::Done)
                && let Some(step) = queues.iter().find(|step| step.state == Step::Waiting)
            {
                return Progress::Reo(step.allocation);
            }
        }
        if links
            .iter()
            .flatten()
            .any(|step| matches!(step.state, Step::Pending(_)))
            || queues
                .iter()
                .any(|step| matches!(step.state, Step::Pending(_)))
        {
            Progress::Awaiting
        } else {
            Progress::Finish
        }
    }

    fn link_mut(&mut self, link: LinkId) -> Result<&mut LinkStep, Error> {
        self.links
            .as_mut()
            .iter_mut()
            .flatten()
            .find(|step| step.peer.link == link)
            .ok_or(Error::WrongStep)
    }

    fn target(&self, link: LinkId) -> Result<Target, Error> {
        let step = self
            .links
            .as_ref()
            .iter()
            .flatten()
            .find(|step| step.peer.link == link)
            .ok_or(Error::WrongStep)?;
        Ok(Target {
            vdev: step.peer.spec.vif.vdev,
            peer: step.peer.spec.address,
            index: self.operation.identity().index,
            kind: if matches!(self.operation.identity().scope, Scope::Pairwise { .. }) {
                Kind::Pairwise
            } else {
                Kind::Group
            },
        })
    }

    /// Encode from the retained MAC key, not caller-supplied cipher or material.
    ///
    /// # Errors
    /// Rejects stale operations, unknown links and insufficient output.
    pub fn encode<K: AsRef<[u8]>>(
        &self,
        keys: &Keys<K>,
        link: LinkId,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if self.faulted {
            return Err(Error::Faulted);
        }
        let (phase, algorithm) = keys.programming(self.operation)?;
        if phase != self.phase || algorithm != self.algorithm {
            return Err(Error::WrongStep);
        }
        let action = if self.phase == Phase::Installing {
            Action::Install {
                cipher: Cipher::Data(self.algorithm),
                material: keys.material(self.operation.identity())?.as_ref(),
                receive_counter: keys.floor(self.operation.identity(), Traffic::NonQos)?,
            }
        } else {
            Action::Remove
        };
        Ok(Command {
            target: self.target(link)?,
            action,
        }
        .write(out)?)
    }

    /// Exact live peer snapshot for one waiting programming step.
    /// # Errors
    /// Unknown link, faulted operation or already pending step.
    pub fn waiting_peer(&self, link: LinkId) -> Result<Resolved, Error> {
        if self.faulted {
            return Err(Error::Faulted);
        }
        self.links
            .as_ref()
            .iter()
            .flatten()
            .find(|step| step.peer.link == link && step.state == Step::Waiting)
            .map(|step| step.peer)
            .ok_or(Error::WrongStep)
    }

    /// Reserve one target on its actual radio's command lane.
    ///
    /// # Errors
    /// Rejects wrong boot, repeated reservation or faulted operation.
    pub fn reserve(&mut self, link: LinkId, lane: &mut Lane) -> Result<wmi_key::Ticket, Error> {
        if self.faulted {
            return Err(Error::Faulted);
        }
        let target = self.target(link)?;
        let operation = self.operation;
        let step = self.link_mut(link)?;
        if step.state != Step::Waiting || step.peer.spec.vif.radio != lane.radio() {
            return Err(Error::WrongStep);
        }
        let ticket = lane.reserve(target, operation)?;
        step.state = Step::Pending(ticket);
        Ok(ticket)
    }

    /// Exact pending command for this link.
    #[must_use = "correlate only the original command"]
    pub fn pending_ticket(&self, link: LinkId) -> Option<wmi_key::Ticket> {
        self.links
            .as_ref()
            .iter()
            .flatten()
            .find_map(|step| match step.state {
                Step::Pending(ticket) if step.peer.link == link => Some(ticket),
                _ => None,
            })
    }

    /// Consume the original transport retirement receipt. A cancellation
    /// before CE publication keeps the step retryable; terminal firmware
    /// evidence (including timeout) establishes actual visibility.
    /// # Errors
    /// Stale, duplicate or unrelated retirement.
    pub fn retire_wmi(&mut self, receipt: wmi_key::Receipt) -> Result<(), Error> {
        let step = self
            .links
            .as_mut()
            .iter_mut()
            .flatten()
            .find(|step| step.state == Step::Pending(receipt.ticket()))
            .ok_or(Error::WrongStep)?;
        step.state = match receipt.outcome() {
            None => Step::Waiting,
            Some(outcome) => {
                self.visible = true;
                self.faulted |= outcome != Outcome::Accepted;
                if outcome == Outcome::Accepted {
                    Step::Done
                } else {
                    Step::Failed
                }
            }
        };
        Ok(())
    }

    /// Stage an exact queue update only after all WMI commands succeeded.
    /// The caller publishes the ring after this method returns.
    ///
    /// # Errors
    /// Rejects unrelated allocations, repeated updates or incomplete WMI.
    pub fn stage_reo<B: SourceIo, O, E>(
        &mut self,
        ring: &mut reo::CommandRing<B, reo::Ticket, impl reo::PendingStorage<reo::Ticket>>,
        queue: &mut Queue<O>,
        now_ns: u64,
        write: impl FnOnce(&mut B, Slot, &[u8; crate::reo_wire::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<(), StageError<E>> {
        if self.faulted
            || !self
                .links
                .as_ref()
                .iter()
                .flatten()
                .all(|step| step.state == Step::Done)
        {
            return Err(StageError::State(Error::Pending));
        }
        let step = self
            .queues
            .as_mut()
            .iter_mut()
            .find(|step| step.allocation == queue.allocation())
            .ok_or(StageError::State(Error::WrongStep))?;
        if step.state != Step::Waiting {
            return Err(StageError::State(Error::WrongStep));
        }
        step.state = Step::Pending(
            ring.stage_replay(queue, self.replay, now_ns, write)
                .map_err(StageError::Queue)?,
        );
        Ok(())
    }

    /// Apply a correlated ring completion to its exact queue owner.
    ///
    /// # Errors
    /// Rejects an unrelated queue, allocation or command attempt.
    pub fn complete_reo<O>(
        &mut self,
        queue: &mut Queue<O>,
        completion: &reo::Completion<reo::Ticket>,
        now_ms: u64,
    ) -> Result<(), Error> {
        let step = self
            .queues
            .as_mut()
            .iter_mut()
            .find(|step| step.allocation == queue.allocation())
            .ok_or(Error::WrongStep)?;
        if step.state != Step::Pending(completion.owner) {
            return Err(Error::WrongStep);
        }
        queue.apply_completion(completion, now_ms)?;
        let success = completion.status.outcome() == reo::Outcome::Success;
        step.state = if success { Step::Done } else { Step::Failed };
        self.faulted |= !success;
        Ok(())
    }

    /// Reconcile the original REO step after same-boot ring recovery.
    /// The key transaction fails rather than committing unknown replay
    /// programming. All other original steps still require retirement.
    /// # Errors
    /// Wrong original allocation, ticket or recovery stage.
    pub fn abort_reo<O>(
        &mut self,
        queue: &mut Queue<O>,
        permit: &crate::htt::umac_recovery::StagePermit,
        receipt: &reo::RecoveryAbort<reo::Ticket>,
        now_ms: u64,
    ) -> Result<(), Error> {
        let step = self
            .queues
            .as_mut()
            .iter_mut()
            .find(|step| step.allocation == queue.allocation())
            .ok_or(Error::WrongStep)?;
        if step.state != Step::Pending(receipt.aborted().owner) {
            return Err(Error::WrongStep);
        }
        queue.abort_for_recovery(permit, receipt, now_ms)?;
        step.state = Step::Failed;
        self.faulted = true;
        Ok(())
    }

    /// Stop issuing new work; outstanding owners still require retirement.
    pub const fn abort(&mut self) {
        self.faulted = true;
    }

    /// Finalize once all required acknowledgements arrived or all outstanding
    /// commands have drained following failure. Revalidate topology before
    /// publishing the MAC key. The owner must freeze the active queue set
    /// throughout the operation, including the final key publication.
    ///
    /// # Errors
    /// Pending commands or incomplete successful operations retain the transaction.
    pub fn finish<K>(
        &mut self,
        registry: &Registry<'_>,
        keys: &mut Keys<K>,
        current_queues: &[Allocation],
    ) -> Result<Outcome, Error> {
        if self
            .links
            .as_ref()
            .iter()
            .flatten()
            .any(|step| matches!(step.state, Step::Pending(_)))
            || self
                .queues
                .as_ref()
                .iter()
                .any(|step| matches!(step.state, Step::Pending(_)))
        {
            return Err(Error::Pending);
        }
        if !self.faulted
            && (!self
                .links
                .as_ref()
                .iter()
                .flatten()
                .all(|step| step.state == Step::Done)
                || !self
                    .queues
                    .as_ref()
                    .iter()
                    .all(|step| step.state == Step::Done))
        {
            return Err(Error::Pending);
        }
        let scope = self.operation.identity().scope;
        let mut count = 0;
        let mut same = true;
        let topology = registry.visit_live_links(self.station, |peer| {
            if matches!(scope,Scope::Group{link,..} if link!=peer.link.generation()) {
                return;
            }
            count += 1;
            same &= self
                .links
                .as_ref()
                .iter()
                .flatten()
                .any(|step| step.peer == peer);
        });
        let topology_changed =
            topology.is_err() || !same || count != self.links.as_ref().iter().flatten().count();
        let queues_changed = current_queues.len() != self.queues.as_ref().len()
            || self
                .queues
                .as_ref()
                .iter()
                .any(|step| !current_queues.contains(&step.allocation));
        let outcome = if topology_changed || queues_changed || (self.faulted && self.visible) {
            Outcome::Unknown
        } else if self.faulted {
            Outcome::Rejected
        } else {
            Outcome::Accepted
        };
        self.finish_key(keys, outcome)?;
        Ok(outcome)
    }

    /// After actual DMA and event quiescence, fail an ambiguous transaction
    /// even when the device could not deliver its outstanding acknowledgements.
    ///
    /// # Errors
    /// Requires the original key operation and a fence covering every link and queue.
    pub fn fail_quiesced<K>(
        &mut self,
        proof: &crate::platform_lifecycle::Quiesced,
        keys: &mut Keys<K>,
    ) -> Result<(), Error> {
        if self
            .links
            .as_ref()
            .iter()
            .flatten()
            .any(|link| !proof.contains(link.peer.boot))
            || self
                .queues
                .as_ref()
                .iter()
                .any(|queue| !proof.contains(queue.allocation.id().boot))
        {
            return Err(Error::WrongBoot);
        }
        self.finish_key(keys, Outcome::Unknown)
    }

    fn finish_key<K>(&mut self, keys: &mut Keys<K>, outcome: Outcome) -> Result<(), Error> {
        keys.finish_claim(&self.claim, outcome)?;
        self.faulted = true;
        self.links.as_mut().fill(None);
        Ok(())
    }
}

fn queue_matches(a: Allocation, peer: &Resolved) -> bool {
    a.id().boot == peer.boot
        && match a.peer() {
            reo::Peer::Link(id) => id == peer.peer.peer,
            reo::Peer::Mld(id) => peer.mld == Some(id),
        }
}

/// Failure preparing or publishing one REO queue programming step.
#[derive(Debug)]
pub enum StageError<E> {
    /// Transaction state does not permit the requested step.
    State(Error),
    /// REO queue submission failed, retaining its original ownership evidence.
    Queue(reo::QueueSubmitError<E>),
}
