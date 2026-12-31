// SPDX-License-Identifier: GPL-2.0-only
//! Physical tuning, DFS history, RF grant and producer retirement ownership.

use core::num::NonZeroU64;

mod persistence;
mod retune;
pub use persistence::{
    ClockBounds, DfsCheckpoint, InstallationId, journal_installation, new_installation_journal,
};
mod storage;
pub use retune::RetuneId;
use storage::State;
pub use storage::{Authority, History, Resources, StartError};
use wireless_ieee80211::channel::{Band, Channel};

use super::geometry::{ChannelDef, Error, Width};
use super::policy::{
    Admission, DfsRegion, Evaluation, EvaluationOperation, NetworkEvidence, Operation, Phy, Policy,
    PolicyProvider, PowerClass, PowerEvidence, RadioChannel, Request, Resolved, Restrictions,
};

/// DFS availability of a physical subchannel. Time is monotonic milliseconds
/// in the same clock domain across driver recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DfsState {
    /// Requires successful CAC before initiating radiation.
    Usable,
    /// Available while a confirmed continuous monitor is owned.
    Monitoring,
    /// Available until this time without a continuous monitor owner.
    Available {
        /// Absolute pre-CAC expiry.
        until_ms: u64,
    },
    /// ETSI CAC credit remains valid at the same installation until radar.
    AvailableIndefinitely {
        /// Qualified duration of continuous observation in milliseconds.
        observed_ms: u32,
    },
    /// Radar observed; no TX before this time. Receive-only ETSI CAC may overlap NOP.
    NonOccupancy {
        /// Absolute NOP expiry.
        until_ms: u64,
    },
}

/// Current read-only primary advertisement from the original RF authority.
/// This is not a TX grant; full geometry, waveform, network and AFC
/// evidence are still required at every actual admission boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelStatus {
    /// Original physical primary.
    pub channel: Channel,
    /// Exact selected rule power category.
    pub class: PowerClass,
    /// Per-primary physical and selected rule restrictions.
    pub restrictions: Restrictions,
    /// Independent selected regulatory and board ceilings.
    pub limits: super::policy::Limits,
    /// Current detector availability, including retained NOP history.
    pub dfs: Option<DfsState>,
    /// Current required CAC duration, only for actual DFS rules.
    pub cac_ms: Option<u32>,
}

/// Caller-owned DFS storage, retained across firmware/driver resets.
///
/// A slot is allocated to each ever-advertised physical primary; it is
/// never silently reused for a different channel with pending radar history.
#[derive(Clone, Copy, Debug)]
pub struct DfsSlot {
    channel: Option<Channel>,
    state: DfsState,
    radar_ms: Option<u64>,
    radar_utc_latest_ms: Option<u64>,
    nop_utc_latest_ms: Option<u64>,
}

impl DfsSlot {
    /// Unassigned storage.
    #[must_use = "install the vacant storage slot"]
    pub const fn empty() -> Self {
        Self {
            channel: None,
            state: DfsState::Usable,
            radar_ms: None,
            radar_utc_latest_ms: None,
            nop_utc_latest_ms: None,
        }
    }

    /// Retained physical channel and its radar history.
    #[must_use = "use the returned radar history"]
    pub const fn state(self) -> Option<(Channel, DfsState)> {
        match self.channel {
            Some(channel) => Some((channel, self.state)),
            None => None,
        }
    }
}

/// Opaque authorization from the shared RF owner. Client admission must
/// present a still-installed network grant, not user-supplied BSSID bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkGrant {
    identity: Ticket,
    evidence: NetworkEvidence,
}

impl NetworkGrant {
    /// Exact network evidence originally installed by upper MLME.
    #[must_use = "use the qualified network evidence"]
    pub const fn evidence(self) -> NetworkEvidence {
        self.evidence
    }
}

/// One possible client waveform, including firmware rate/width fallback.
/// The network authorization is supplied by the transaction, not by each
/// individual waveform.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientWaveform {
    /// Actual occupied channel definition.
    pub channel: ChannelDef,
    /// Exact PHY class.
    pub phy: Phy,
    /// Qualified board waveform power evidence.
    pub power: PowerEvidence,
    /// Requested absolute monotonic expiry.
    pub expires_ms: u64,
}

/// Caller-owned network grant storage.
#[derive(Clone, Copy, Debug)]
pub struct NetworkSlot(Option<NetworkGrant>);

impl NetworkSlot {
    /// Vacant network slot.
    #[must_use = "install the vacant storage slot"]
    pub const fn empty() -> Self {
        Self(None)
    }
}

/// Unique RF/network operation identity, scoped to a physical owner
/// incarnation. It is never reused even after cancellation or expiry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    radio: NonZeroU64,
    serial: NonZeroU64,
    index: usize,
}

/// Identity of a physical tuning reservation, not of a logical producer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContextId {
    radio: NonZeroU64,
    serial: NonZeroU64,
}

impl ContextId {
    /// Physical radio incarnation.
    #[must_use = "retain the physical radio incarnation"]
    pub const fn radio(self) -> NonZeroU64 {
        self.radio
    }
    /// Context serial within this radio incarnation.
    #[must_use = "retain the context incarnation serial"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }
}

/// Shared tuning context; its exact geometry stays fixed until all its
/// producers have drained. A narrower compatible producer may share it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    /// Stable context identity shared by its logical producers.
    pub id: ContextId,
    /// Actual selected tuning geometry, which may exceed an individual grant.
    pub channel: ChannelDef,
}

/// Outcome of an acknowledged continuous radar observation interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacOutcome {
    /// Radar observation failed or was interrupted.
    Failed,
    /// CAC succeeded and observation has stopped at completion.
    Complete,
    /// CAC succeeded and monitoring remains continuously active.
    Continuous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CacState {
    None,
    Reserved,
    Started(u64),
    Complete,
}

#[derive(Clone, Copy, Debug)]
struct Coverage {
    channel: ChannelDef,
    mask: u16,
}

impl Coverage {
    fn channels(self) -> impl Iterator<Item = Channel> {
        self.channel
            .subchannels()
            .enumerate()
            .filter_map(move |(i, sub)| {
                if self.mask & (1 << i) == 0 {
                    return None;
                }
                Channel::from_frequency_khz(self.channel.primary().band, sub.center_khz)
            })
    }
}

#[derive(Clone, Copy, Debug)]
struct Record {
    grant: Grant,
    dfs_mask: u16,
    cac: CacState,
    monitor_started_ms: Option<u64>,
    revoked: bool,
    nop_ms: u64,
    durable_exposure: bool,
}

impl Record {
    const fn live(&self, now: u64) -> bool {
        !self.revoked && now < self.grant.admission.expires_ms
    }

    const fn coverage(&self) -> Coverage {
        Coverage {
            channel: self.grant.request.channel,
            mask: self.dfs_mask,
        }
    }

    const fn needs_exposure(&self) -> bool {
        self.dfs_mask != 0
            && matches!(
                self.grant.request.operation,
                Operation::Cac(_) | Operation::Initiate(_)
            )
    }

    const fn monitoring(&self) -> bool {
        self.monitor_started_ms.is_some()
    }
}

/// Caller-owned RF grant slot. Revocation does not release the occupied
/// slot: the actual producer must be stopped before it can be reused.
#[derive(Clone, Copy, Debug)]
pub struct GrantSlot(Option<Record>);

impl GrantSlot {
    /// Vacant RF slot.
    #[must_use = "install the vacant storage slot"]
    pub const fn empty() -> Self {
        Self(None)
    }
}

/// Reserved RF grant and its original power/EDCA/expiry constraints.
///
/// Revalidate the ticket under the authority's serialization at every
/// admission boundary; these copied constraints alone are not authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Grant {
    /// Exact reserved producer identity.
    pub ticket: Ticket,
    /// Stable physical tuning reservation shared with compatible producers.
    pub context: Context,
    /// Original exact channel, operation and waveform evidence.
    pub request: Request,
    /// Original limits to program before RF operation.
    pub admission: Admission,
}

impl Grant {
    /// Whether this live grant is an expiry-only extension of the original
    /// configuration. Hardware constraints, operation identity and tuning
    /// must remain identical. A client may extend only its original
    /// network observation expiry. This comparison alone is not admission.
    #[must_use = "do not reuse hardware configuration across changed RF authority"]
    pub fn extends(&self, original: &Self) -> bool {
        let operation = match (self.request.operation, original.request.operation) {
            (Operation::Client(current), Operation::Client(previous)) => {
                current.identity == previous.identity
                    && current.evidence.expires_ms >= previous.evidence.expires_ms
                    && current.evidence
                        == NetworkEvidence {
                            expires_ms: current.evidence.expires_ms,
                            ..previous.evidence
                        }
            }
            (current, previous) => current == previous,
        };
        self.ticket == original.ticket
            && self.context == original.context
            && operation
            && self.request
                == Request {
                    operation: self.request.operation,
                    expires_ms: self.request.expires_ms,
                    ..original.request
                }
            && self.admission
                == Admission {
                    expires_ms: self.admission.expires_ms,
                    ..original.admission
                }
            && self.request.expires_ms >= original.request.expires_ms
            && self.admission.expires_ms >= original.admission.expires_ms
    }

    /// Detector requirements for this producer, not for passive reception or
    /// associated client TX. The inventory adapter maps these typed values
    /// to its normalized interface-combination capability masks.
    #[must_use = "configure the actual qualified detector requirements"]
    pub const fn radar_requirement(&self) -> Option<(Width, DfsRegion)> {
        if self.admission.restrictions.intersects(Restrictions::DFS)
            && matches!(
                self.request.operation,
                Operation::Initiate(_) | Operation::Cac(_)
            )
        {
            Some((self.request.channel.width(), self.admission.dfs_region))
        } else {
            None
        }
    }
}

/// Scoped serialized view of the shared physical RF authority.
///
/// The caller serializes state, hardware publication and drain. Multiple logical
/// users may share an identical actual tuned context; independent hardware
/// tuning contexts require separate owners and board-qualified concurrency.
/// Radar history must outlive the firmware epoch.
#[derive(Debug)]
pub struct Owner<'storage, P> {
    state: &'storage mut State<P>,
    dfs: &'storage mut [DfsSlot],
    grants: &'storage mut [GrantSlot],
    networks: &'storage mut [NetworkSlot],
}

impl<P: PolicyProvider> Owner<'_, P> {
    /// Exact physical radio incarnation for prospective resource selection.
    #[must_use = "match the qualified physical member before reservation"]
    pub const fn radio(&self) -> NonZeroU64 {
        self.state.identity.radio
    }

    const fn advance(&mut self, now: u64) -> Result<(), Error> {
        if now < self.state.identity.now {
            return Err(Error::Time);
        }
        self.state.identity.now = now;
        Ok(())
    }

    fn next_ticket(&mut self, index: usize) -> Result<Ticket, Error> {
        let serial = self
            .state
            .identity
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Time)?;
        self.state.identity.serial = serial.get();
        Ok(Ticket {
            radio: self.state.identity.radio,
            serial,
            index,
        })
    }

    fn record(&self, ticket: Ticket) -> Result<&Record, Error> {
        self.grants
            .get(ticket.index)
            .and_then(|slot| slot.0.as_ref())
            .filter(|record| record.grant.ticket == ticket)
            .ok_or(Error::Stale)
    }

    fn record_mut(&mut self, ticket: Ticket) -> Result<&mut Record, Error> {
        self.grants
            .get_mut(ticket.index)
            .and_then(|slot| slot.0.as_mut())
            .filter(|record| record.grant.ticket == ticket)
            .ok_or(Error::Stale)
    }

    fn dfs_slot(&self, channel: Channel) -> Result<DfsSlot, Error> {
        self.dfs
            .iter()
            .copied()
            .find(|slot| slot.channel == Some(channel))
            .ok_or(Error::Policy)
    }

    fn dfs_slot_mut(&mut self, channel: Channel) -> Result<&mut DfsSlot, Error> {
        self.dfs
            .iter_mut()
            .find(|slot| slot.channel == Some(channel))
            .ok_or(Error::Policy)
    }

    fn nop_until(&self, channel: Channel) -> Option<u64> {
        nop_until(self.dfs, channel, self.state.identity.now)
    }

    fn is_monitored(&self, channel: Channel) -> bool {
        is_monitored(self.grants, channel, self.state.identity.now)
    }

    /// Effective DFS state at a monotonic time. The owner retains original
    /// history even if the current regulatory snapshot omits the channel.
    /// # Errors
    /// Unknown physical channel or time rollback.
    pub fn dfs_state(&mut self, channel: Channel, now: u64) -> Result<DfsState, Error> {
        self.advance(now)?;
        let state = self.dfs_slot(channel)?.state;
        if let Some(until_ms) = self.nop_until(channel) {
            return Ok(DfsState::NonOccupancy { until_ms });
        }
        Ok(match state {
            _ if self.is_monitored(channel) => DfsState::Monitoring,
            DfsState::Available { until_ms } if until_ms > now => state,
            DfsState::AvailableIndefinitely { .. }
                if self.state.policy.policy().dfs_region == DfsRegion::Etsi =>
            {
                state
            }
            _ => DfsState::Usable,
        })
    }

    /// Install evidence obtained by the upper MLME. The opaque returned
    /// grant is invalidated on disassociation or explicit withdrawal.
    /// # Errors
    /// Invalid BSSID/class/channel, expired evidence, closed owner or storage exhausted.
    pub fn authorize_network(
        &mut self,
        evidence: NetworkEvidence,
        now: u64,
    ) -> Result<NetworkGrant, Error> {
        self.advance(now)?;
        let index = self.network_slot(evidence, now)?;
        let grant = NetworkGrant {
            identity: self.next_ticket(index)?,
            evidence,
        };
        self.networks.get_mut(index).ok_or(Error::Capacity)?.0 = Some(grant);
        Ok(grant)
    }

    fn network_slot(&self, evidence: NetworkEvidence, now: u64) -> Result<usize, Error> {
        if self.state.closed
            || !self.state.policy_open
            || now >= self.state.policy.policy().expires_ms
        {
            return Err(Error::Policy);
        }
        if evidence.bssid == [0; 6]
            || evidence.bssid[0] & 1 != 0
            || evidence.expires_ms <= now
            || (evidence.channel.primary().band == Band::Ghz6)
                == (evidence.class == PowerClass::Legacy)
        {
            return Err(Error::Evidence);
        }
        let index = self
            .networks
            .iter()
            .position(|slot| slot.0.is_none_or(|old| old.evidence.expires_ms <= now))
            .ok_or(Error::Capacity)?;
        Ok(index)
    }

    /// Qualify a prospective client waveform for candidate ranking without
    /// installing a network or allocating any producer identity. The result
    /// is a policy observation only; the actual reservation must repeat the
    /// checks before publication under the same authoritative owner.
    ///
    /// # Errors
    /// Same RF, DFS, power and channel conflicts as actual client admission.
    pub fn preview_client(
        &mut self,
        evidence: NetworkEvidence,
        waveform: ClientWaveform,
        now: u64,
    ) -> Result<Admission, Error> {
        self.advance(now)?;
        self.network_slot(evidence, now)?;
        if self.state.retune.is_some()
            || self
                .grants
                .iter()
                .filter_map(|slot| slot.0.as_ref())
                .any(|active| {
                    !active.live(now)
                        || active.grant.context.channel != evidence.channel
                        || matches!(active.cac, CacState::Reserved | CacState::Started(_))
                })
        {
            return Err(Error::Busy);
        }
        if !self.grants.iter().any(|slot| slot.0.is_none()) {
            return Err(Error::Capacity);
        }
        let request = Evaluation {
            channel: waveform.channel,
            operation: EvaluationOperation::Client(evidence),
            phy: waveform.phy,
            power: Some(waveform.power),
            expires_ms: waveform.expires_ms,
        };
        let resolved = self.state.policy.policy().resolve(request, now)?;
        self.check_dfs(request, resolved)?;
        Ok(resolved.admission)
    }

    /// Reserve a fresh network and its complete set of client waveforms
    /// as one private transaction. The first waveform establishes the
    /// tuning context (unless an existing compatible owner supplies it).
    /// Subsequent waveforms must fit that context. No physical producer
    /// can observe a partially reserved set under the caller's owner lock.
    ///
    /// The caller provides one initially empty output slot per waveform.
    /// On any error all new reservations and the new network are removed;
    /// pre-existing producers, network grants and DFS history are untouched.
    /// Consumed serial identities are deliberately never reused.
    ///
    /// # Errors
    /// Empty/mismatched/nonempty output, duplicate waveform, incompatible
    /// network or channel, policy/DFS/power denial, expiry or capacity.
    #[inline(never)]
    pub fn reserve_client_set(
        &mut self,
        evidence: NetworkEvidence,
        waveforms: &[ClientWaveform],
        output: &mut [Option<Grant>],
        now: u64,
    ) -> Result<NetworkGrant, Error> {
        if waveforms.is_empty()
            || waveforms.len() != output.len()
            || output.iter().any(Option::is_some)
            || waveforms.iter().enumerate().any(|(i, waveform)| {
                waveforms[..i]
                    .iter()
                    .any(|old| old.channel == waveform.channel && old.phy == waveform.phy)
            })
        {
            return Err(Error::Evidence);
        }
        let previous = self
            .networks
            .iter()
            .find(|slot| slot.0.is_none_or(|old| old.evidence.expires_ms <= now))
            .copied();
        let network = self.authorize_network(evidence, now)?;
        for (waveform, slot) in waveforms.iter().zip(output.iter_mut()) {
            match self.request(
                Request {
                    channel: waveform.channel,
                    operation: Operation::Client(network),
                    phy: waveform.phy,
                    power: Some(waveform.power),
                    expires_ms: waveform.expires_ms,
                },
                now,
            ) {
                Ok(grant) => *slot = Some(grant),
                Err(error) => {
                    // Only this fresh, private Client network can occur in
                    // these slots. Client reservations never own a radar
                    // monitor or durable DFS exposure. No physical drain
                    // or credit mutation is necessary for this rollback.
                    for grant in output.iter_mut().filter_map(Option::take) {
                        self.grants[grant.ticket.index].0 = None;
                    }
                    self.networks[network.identity.index].0 = previous.and_then(|slot| slot.0);
                    return Err(error);
                }
            }
        }
        Ok(network)
    }

    fn check_client_set(
        &self,
        network: NetworkGrant,
        grants: &[Option<Grant>],
    ) -> Result<(), Error> {
        if grants.is_empty() {
            return Err(Error::Evidence);
        }
        for (i, grant) in grants.iter().enumerate() {
            let grant = grant.ok_or(Error::Stale)?;
            let record = self.record(grant.ticket)?;
            if record.grant.request.operation != Operation::Client(network)
                || grants[..i]
                    .iter()
                    .flatten()
                    .any(|old| old.ticket == grant.ticket)
            {
                return Err(Error::Stale);
            }
        }
        // A later independently added waveform still belongs to the same
        // network. Do not silently release it or withdraw its authority.
        if self
            .grants
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .any(|record| {
                record.grant.request.operation == Operation::Client(network)
                    && !grants
                        .iter()
                        .flatten()
                        .any(|grant| grant.ticket == record.grant.ticket)
            })
        {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Earliest expiry of the exact complete client waveform set.
    ///
    /// `None` means that at least one original producer or its network
    /// authorization has ceased to be admissible. It remains owned until
    /// physical drain. No packet traffic is needed to detect expiry.
    /// # Errors
    /// Time rollback, foreign, stale or incomplete set.
    pub fn client_set_deadline(
        &mut self,
        network: NetworkGrant,
        grants: &[Option<Grant>],
        now: u64,
    ) -> Result<Option<u64>, Error> {
        self.advance(now)?;
        self.check_client_set(network, grants)?;
        let mut expiry = network.evidence.expires_ms;
        if !self
            .networks
            .get(network.identity.index)
            .is_some_and(|slot| slot.0 == Some(network))
            || expiry <= now
        {
            return Ok(None);
        }
        for grant in grants.iter().flatten() {
            let record = self.record(grant.ticket)?;
            if record.grant != *grant {
                return Err(Error::Stale);
            }
            if !self.admissible(record, now) {
                return Ok(None);
            }
            expiry = expiry.min(record.grant.admission.expires_ms);
        }
        Ok(Some(expiry))
    }

    /// Renew the complete original live client waveform set from fresh,
    /// independently qualified evidence of the same network. Only expiry
    /// may change; a changed channel, class, advertised limit or resolved
    /// hardware constraint requires a new admission transaction.
    ///
    /// The caller serializes replacement of all copied proof projections
    /// with hardware publication. No new producer, tuning context or
    /// network lifetime is allocated. All old snapshots become stale as
    /// one transaction; the returned network and grants are the current
    /// receipt. Failure preserves the original network and producer set.
    ///
    /// # Errors
    /// Incomplete, stale, expired or revoked set, changed network or
    /// waveform constraints, shortened deadline, DFS or policy denial.
    #[inline(never)]
    pub fn renew_client_set(
        &mut self,
        network: &mut NetworkGrant,
        grants: &mut [Option<Grant>],
        evidence: NetworkEvidence,
        expires_ms: u64,
        now: u64,
    ) -> Result<(), Error> {
        self.advance(now)?;
        self.check_client_set(*network, grants)?;
        if !self
            .networks
            .get(network.identity.index)
            .is_some_and(|slot| slot.0 == Some(*network))
            || network.evidence.expires_ms <= now
        {
            return Err(Error::Stale);
        }
        if evidence
            != (NetworkEvidence {
                expires_ms: evidence.expires_ms,
                ..network.evidence
            })
            || evidence.expires_ms <= network.evidence.expires_ms
        {
            return Err(Error::Evidence);
        }
        let replacement = NetworkGrant {
            evidence,
            ..*network
        };
        let policy = self.state.policy.policy();
        let expiry = policy.expires_ms.min(evidence.expires_ms).min(expires_ms);
        for grant in grants.iter().flatten() {
            let record = self.record(grant.ticket)?;
            if record.grant != *grant || !self.admissible(record, now) {
                return Err(Error::Stale);
            }
            if expires_ms < grant.request.expires_ms || expiry < grant.admission.expires_ms {
                return Err(Error::Evidence);
            }
            let evaluation = Request {
                operation: Operation::Client(replacement),
                expires_ms,
                ..grant.request
            }
            .into();
            let resolved = policy.resolve(evaluation, now)?;
            self.check_dfs(evaluation, resolved)?;
            if resolved.admission
                != (Admission {
                    expires_ms: expiry,
                    ..grant.admission
                })
                || resolved.dfs_mask != record.dfs_mask
            {
                return Err(Error::Evidence);
            }
        }

        // Every slot and its exact original receipt was validated under
        // this exclusive owner. No policy lookup or allocation is needed
        // during commit. The entire set changes before the lock is released.
        for grant in grants.iter_mut().flatten() {
            grant.request.operation = Operation::Client(replacement);
            grant.request.expires_ms = expires_ms;
            grant.admission.expires_ms = expiry;
            if let Some(record) = self.grants[grant.ticket.index].0.as_mut() {
                record.grant = *grant;
            }
        }
        self.networks[network.identity.index].0 = Some(replacement);
        *network = replacement;
        Ok(())
    }

    /// Withdraw this exact client set atomically, retaining its original
    /// producer reservations until physical drain. A replaced network
    /// slot is left intact. Repeated revocation of the same retained
    /// producer set is harmless.
    /// # Errors
    /// Missing, duplicate, foreign or incomplete tickets, or time rollback.
    pub fn revoke_client_set(
        &mut self,
        network: NetworkGrant,
        grants: &[Option<Grant>],
        now: u64,
    ) -> Result<(), Error> {
        self.advance(now)?;
        self.check_client_set(network, grants)?;
        for grant in grants.iter().flatten() {
            if let Some(record) = self.grants[grant.ticket.index].0.as_mut() {
                record.revoked = true;
            }
        }
        if let Some(slot) = self.networks.get_mut(network.identity.index)
            && slot.0 == Some(network)
        {
            slot.0 = None;
        }
        Ok(())
    }

    /// Retire the exact complete client set after the physical owner has
    /// joined every producer, or before any producer was published.
    /// Admission should be withdrawn before draining a live set. Expiry,
    /// prior withdrawal, or reuse of the network slot does not prevent
    /// joining the original grant tickets; a replacement is never removed.
    ///
    /// # Errors
    /// Missing, duplicate, foreign or incomplete tickets, or time rollback.
    /// Failure preserves every original reservation and caller slot.
    #[inline(never)]
    pub fn release_client_set_after_drain(
        &mut self,
        network: NetworkGrant,
        grants: &mut [Option<Grant>],
        now: u64,
    ) -> Result<(), Error> {
        self.advance(now)?;
        self.check_client_set(network, grants)?;
        for grant in grants.iter_mut().filter_map(Option::take) {
            self.grants[grant.ticket.index].0 = None;
        }
        if let Some(slot) = self.networks.get_mut(network.identity.index)
            && slot.0 == Some(network)
        {
            slot.0 = None;
        }
        Ok(())
    }

    /// Withdraw an exact MLME authorization. Existing producers become
    /// invalid immediately but still occupy their RF slot until drain.
    /// # Errors
    /// Stale network identity or time rollback.
    pub fn withdraw_network(&mut self, grant: NetworkGrant, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let slot = self
            .networks
            .get_mut(grant.identity.index)
            .filter(|slot| slot.0 == Some(grant))
            .ok_or(Error::Stale)?;
        slot.0 = None;
        for record in self.grants.iter_mut().filter_map(|slot| slot.0.as_mut()) {
            if matches!(record.grant.request.operation, Operation::Client(network) if network == grant)
            {
                record.revoked = true;
            }
        }
        Ok(())
    }

    fn check_dfs(&self, request: Evaluation, resolved: Resolved) -> Result<(), Error> {
        let dfs_mask = resolved.dfs_mask;
        let initiating = matches!(request.operation, EvaluationOperation::Initiate(_));
        let cac = matches!(request.operation, EvaluationOperation::Cac(_));
        if cac && dfs_mask == 0 {
            return Err(Error::Dfs);
        }
        if matches!(request.operation, EvaluationOperation::Listen(_)) {
            return Ok(());
        }
        for (i, sub) in request.channel.subchannels().enumerate() {
            let channel =
                Channel::from_frequency_khz(request.channel.primary().band, sub.center_khz)
                    .ok_or(Error::Geometry)?;
            let slot = self.dfs_slot(channel)?;
            if self.nop_until(channel).is_some()
                && !(cac && resolved.admission.dfs_region == DfsRegion::Etsi)
            {
                return Err(Error::Dfs);
            }
            if initiating
                && dfs_mask & (1 << i) != 0
                && !dfs_available(
                    slot.state,
                    resolved.admission.dfs_region,
                    resolved.admission.cac_ms,
                    self.state.identity.now,
                )
                && !(resolved.admission.dfs_region != DfsRegion::Etsi && self.is_monitored(channel))
            {
                return Err(Error::Dfs);
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn resolve_request(&self, request: Request, now: u64) -> Result<Resolved, Error> {
        if self.state.closed || !self.state.policy_open {
            return Err(Error::Policy);
        }
        if let Operation::Client(network) = request.operation
            && !self
                .networks
                .get(network.identity.index)
                .is_some_and(|slot| slot.0 == Some(network))
        {
            return Err(Error::Stale);
        }
        let policy = self.state.policy.policy();
        let evaluation = request.into();
        let resolved = policy.resolve(evaluation, now)?;
        self.check_dfs(evaluation, resolved)?;
        Ok(resolved)
    }

    /// Reserve an RF operation after intersecting all independent policy
    /// sources and the current DFS/network/AFC state. No hardware is
    /// published by this method. The caller must program the returned
    /// limits and serialize publication with revocation.
    /// # Errors
    /// Incompatible context, policy, evidence, DFS, expiry or capacity.
    pub fn request(&mut self, request: Request, now: u64) -> Result<Grant, Error> {
        self.advance(now)?;
        if self.state.retune.is_some() {
            return Err(Error::Busy);
        }
        let resolved = self.resolve_request(request, now)?;
        let mut context = None;
        for active in self.grants.iter().filter_map(|slot| slot.0.as_ref()) {
            if !active.live(now)
                || active.grant.context.channel.compatible(request.channel)
                    != Some(active.grant.context.channel)
                || matches!(request.operation, Operation::Cac(_))
                || matches!(active.cac, CacState::Reserved | CacState::Started(_))
            {
                return Err(Error::Busy);
            }
            context = Some(active.grant.context);
        }
        self.allocate_grant(request, resolved, context)
    }

    fn allocate_grant(
        &mut self,
        request: Request,
        resolved: Resolved,
        context: Option<Context>,
    ) -> Result<Grant, Error> {
        let nop_ms = self.state.policy.policy().nop_ms;
        let index = self
            .grants
            .iter()
            .position(|slot| slot.0.is_none())
            .ok_or(Error::Capacity)?;
        let ticket = self.next_ticket(index)?;
        let cac = if matches!(request.operation, Operation::Cac(_)) {
            CacState::Reserved
        } else {
            CacState::None
        };
        let grant = Grant {
            ticket,
            context: context.unwrap_or(Context {
                id: ContextId {
                    radio: ticket.radio,
                    serial: ticket.serial,
                },
                channel: request.channel,
            }),
            request,
            admission: resolved.admission,
        };
        self.grants.get_mut(index).ok_or(Error::Capacity)?.0 = Some(Record {
            grant,
            dfs_mask: resolved.dfs_mask,
            cac,
            monitor_started_ms: None,
            revoked: false,
            nop_ms,
            durable_exposure: false,
        });
        if resolved.dfs_mask != 0
            && matches!(
                request.operation,
                Operation::Cac(_) | Operation::Initiate(_)
            )
        {
            self.state.persistence_dirty = true;
        }
        Ok(grant)
    }

    /// Revalidate the exact reservation before hardware publication or
    /// packet admission. A listen or CAC reservation never authorizes TX.
    /// # Errors
    /// Stale, revoked or expired operation; TX requested from a receive-only owner.
    pub fn validate(&mut self, ticket: Ticket, transmit: bool, now: u64) -> Result<&Grant, Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if !self.admissible(record, now) {
            return Err(Error::Stale);
        }
        if record.needs_exposure() && !record.durable_exposure {
            return Err(Error::Dfs);
        }
        if transmit {
            if !record.grant.request.operation.transmitting() {
                return Err(Error::Prohibited);
            }
            if matches!(record.grant.request.operation, Operation::Initiate(_))
                && record.dfs_mask != 0
                && !record.monitoring()
            {
                return Err(Error::Dfs);
            }
        }
        Ok(&record.grant)
    }

    /// Acknowledge actual continuous radar monitoring for an initiating
    /// grant. A reserved grant is not itself proof of monitoring. Verify
    /// that pre-CAC or another confirmed monitor still covers the context
    /// before recording the hardware acknowledgement.
    /// # Errors
    /// Expired/stale reservation, wrong operation, missing DFS authority.
    pub fn monitor_started(&mut self, ticket: Ticket, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if !self.admissible(record, now) || record.monitoring() {
            return Err(Error::Stale);
        }
        if !matches!(record.grant.request.operation, Operation::Initiate(_)) || record.dfs_mask == 0
        {
            return Err(Error::Dfs);
        }
        if !record.durable_exposure {
            return Err(Error::Dfs);
        }
        self.check_dfs(
            record.grant.request.into(),
            Resolved {
                admission: record.grant.admission,
                dfs_mask: record.dfs_mask,
            },
        )?;
        self.record_mut(ticket)?.monitor_started_ms = Some(now);
        Ok(())
    }

    /// Start the CAC timer only after acknowledgement of continuous radar
    /// observation on this exact reserved context. A request timestamp is
    /// not a hardware-start acknowledgement.
    /// # Errors
    /// Wrong ticket/state or insufficient remaining policy lifetime.
    pub fn cac_started(&mut self, ticket: Ticket, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if !self.admissible(record, now) || record.cac != CacState::Reserved {
            return Err(Error::Stale);
        }
        if !record.durable_exposure {
            return Err(Error::Dfs);
        }
        let record = self.record_mut(ticket)?;
        if now
            .checked_add(u64::from(record.grant.admission.cac_ms))
            .is_none_or(|end| end >= record.grant.admission.expires_ms)
        {
            record.revoked = true;
            return Err(Error::Evidence);
        }
        record.cac = CacState::Started(now);
        Ok(())
    }

    /// Outcome of actual CAC observation, including whether the detector
    /// remains continuously active after successful completion.
    /// # Errors
    /// Wrong ticket/state, early completion or time rollback.
    pub fn cac_completed(
        &mut self,
        ticket: Ticket,
        outcome: CacOutcome,
        now: u64,
    ) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if !self.admissible(record, now) {
            return Err(Error::Stale);
        }
        let CacState::Started(started) = record.cac else {
            return Err(Error::Stale);
        };
        let success = outcome != CacOutcome::Failed;
        if !success || now - started < u64::from(record.grant.admission.cac_ms) {
            self.record_mut(ticket)?.revoked = true;
            return if success { Err(Error::Dfs) } else { Ok(()) };
        }
        let coverage = record.coverage();
        if record.grant.request.channel.subchannels().any(|sub| {
            Channel::from_frequency_khz(record.grant.request.channel.primary().band, sub.center_khz)
                .is_some_and(|channel| self.nop_until(channel).is_some())
        }) {
            // Only a detector that remains continuously active may later
            // complete the same observation at the end of NOP.
            if outcome == CacOutcome::Complete {
                self.record_mut(ticket)?.revoked = true;
            }
            return Err(Error::Dfs);
        }
        let credit = if record.grant.admission.dfs_region == DfsRegion::Etsi {
            DfsState::AvailableIndefinitely {
                observed_ms: u32::try_from(now - started).unwrap_or(u32::MAX),
            }
        } else {
            DfsState::Available {
                until_ms: now.saturating_add(self.state.policy.policy().pre_cac_ms),
            }
        };
        for channel in coverage.channels() {
            let slot = self.dfs_slot_mut(channel)?;
            if !matches!((slot.state, credit), (DfsState::AvailableIndefinitely { observed_ms: old }, DfsState::AvailableIndefinitely { observed_ms: new }) if old > new)
            {
                slot.state = credit;
            }
            slot.radar_ms = None;
            slot.radar_utc_latest_ms = None;
            slot.nop_utc_latest_ms = None;
        }
        self.state.persistence_dirty = true;
        let record = self.record_mut(ticket)?;
        record.cac = CacState::Complete;
        record.monitor_started_ms = (outcome == CacOutcome::Continuous).then_some(started);
        Ok(())
    }

    /// Record radar from the exact still-retained producer, including a
    /// retiring or expired one. NOP survives snapshot replacement and
    /// firmware recovery; every overlapping RF grant is revoked.
    /// # Errors
    /// Unknown producer, non-DFS context or time rollback.
    pub fn radar(&mut self, ticket: Ticket, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if self
            .state
            .retune
            .is_some_and(|change| change.prospective(record) && !change.armed())
        {
            return Err(Error::Stale);
        }
        if record.dfs_mask == 0 {
            return Err(Error::Dfs);
        }
        self.exclude_context(record.grant.context.channel, record.nop_ms, now, true);
        Ok(())
    }

    fn exclude_context(
        &mut self,
        channel: ChannelDef,
        nop_ms: u64,
        now: u64,
        confirmed_radar: bool,
    ) {
        // A report or unresolved detector exposure identifies the operating
        // context, not a localized 20 MHz frequency.
        let coverage = Coverage {
            channel,
            mask: u16::MAX,
        };
        let until_ms = now.saturating_add(nop_ms.max(self.state.policy.policy().nop_ms));
        for slot in &mut *self.dfs {
            if !slot.channel.is_some_and(|channel| {
                coverage
                    .channels()
                    .any(|observed| spectral_overlap(channel, observed))
            }) {
                continue;
            }
            let old = match slot.state {
                DfsState::NonOccupancy { until_ms } => until_ms,
                _ => 0,
            };
            slot.state = DfsState::NonOccupancy {
                until_ms: until_ms.max(old),
            };
            if confirmed_radar {
                slot.radar_ms = Some(now);
                slot.radar_utc_latest_ms = None;
            }
            // Any previous absolute NOP bound cannot shorten the new interval.
            slot.nop_utc_latest_ms = None;
        }
        self.state.persistence_dirty = true;
        for active in self.grants.iter_mut().filter_map(|slot| slot.0.as_mut()) {
            if overlaps_dfs(active, coverage) {
                active.revoked = true;
            }
        }
    }

    /// Close admission for an exact grant, retaining the producer owner.
    /// # Errors
    /// Unknown ticket or time rollback.
    pub fn revoke(&mut self, ticket: Ticket, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record_mut(ticket)?;
        record.revoked = true;
        Ok(())
    }

    fn finish_monitor(&mut self, coverage: Coverage, stopped_ms: Option<u64>) -> Result<(), Error> {
        let pre_cac_ms = self.state.policy.policy().pre_cac_ms;
        for channel in coverage.channels() {
            if self.is_monitored(channel) {
                continue;
            }
            let slot = self.dfs_slot_mut(channel)?;
            if matches!(
                slot.state,
                DfsState::NonOccupancy { .. } | DfsState::AvailableIndefinitely { .. }
            ) {
                continue;
            }
            slot.state = stopped_ms.map_or(DfsState::Usable, |stopped| DfsState::Available {
                until_ms: stopped.saturating_add(pre_cac_ms),
            });
        }
        Ok(())
    }

    /// Return the producer slot only after physical TX/RX/monitor events,
    /// DMA and callbacks for this ticket have drained without losing radar
    /// events. A verified monitor stop timestamp may retain timed pre-CAC
    /// authority; unknown stop time supplies no new credit. Revoked or expired
    /// owners never extend credit. Use `Self::release_after_uncertain_drain`
    /// when a physical fence succeeds but detector-event continuity is lost.
    /// # Errors
    /// Unknown ticket, invalid stop timestamp or time rollback.
    pub fn release_after_drain(
        &mut self,
        ticket: Ticket,
        stopped_ms: Option<u64>,
        now: u64,
    ) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if stopped_ms.is_some_and(|stopped| {
            stopped > now
                || record
                    .monitor_started_ms
                    .is_none_or(|started| stopped < started)
        }) {
            return Err(Error::Time);
        }
        let coverage = record.coverage();
        let monitoring = record.monitoring();
        let stopped = if record.live(now) { stopped_ms } else { None };
        if record.needs_exposure() {
            self.state.persistence_dirty = true;
        }
        self.grants.get_mut(ticket.index).ok_or(Error::Stale)?.0 = None;
        if monitoring {
            self.finish_monitor(coverage, stopped)?;
        }
        Ok(())
    }

    /// Retire a physically fenced producer after possible loss of radar events.
    /// The caller must close affected admission immediately on detector loss,
    /// then stop all affected physical producers before calling this method.
    /// A durable reservation may have exposed its full tuning context even if
    /// monitor-start acknowledgement was lost. Establish a channel-specific
    /// exclusion from the fence time, not an invented radar detection time.
    /// Reservations without durable authorization cannot acquire detector exposure.
    /// Unaffected channels retain their CAC history.
    /// # Errors
    /// Unknown ticket or time rollback.
    pub fn release_after_uncertain_drain(&mut self, ticket: Ticket, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if record.needs_exposure()
            && record.durable_exposure
            && !self
                .state
                .retune
                .is_some_and(|change| change.prospective(record) && !change.armed())
        {
            self.exclude_context(record.grant.context.channel, record.nop_ms, now, false);
        }
        self.release_after_drain(ticket, None, now)
    }

    /// Replace the policy atomically. First revoke all old RF and network
    /// permissions, even if the replacement is malformed or storage is
    /// insufficient. NOP is never discarded. Existing producers still
    /// require physical drain. Returns the old owned policy on success
    /// (the proposed one on failure) for allocation-free caller reuse.
    /// # Errors
    /// Closed authority, rollback, invalid policy or insufficient DFS storage.
    pub fn replace_policy(&mut self, policy: P, now: u64) -> Result<P, (Error, P)> {
        if let Err(error) = self.advance(now) {
            return Err((error, policy));
        }
        if self.state.closed {
            return Err((Error::Policy, policy));
        }
        self.invalidate_policy();
        let view = policy.policy();
        if let Err(error) = validate_policy(view, now)
            .and_then(|()| ensure_dfs_slots(self.dfs, view.channels, self.grants, now))
        {
            return Err((error, policy));
        }
        self.state.policy_open = true;
        Ok(core::mem::replace(&mut self.state.policy, policy))
    }

    /// Invalidate the current policy before asynchronous replacement.
    ///
    /// This operation cannot fail or allocate: old RF/network admission
    /// closes immediately, producer receipts and radar history stay owned,
    /// and only a validated replacement may reopen admission. It is not a
    /// physical drain receipt or permanent device shutdown.
    pub fn invalidate_policy(&mut self) {
        self.state.policy_open = false;
        for record in self.grants.iter_mut().filter_map(|slot| slot.0.as_mut()) {
            record.revoked = true;
        }
        for slot in &mut *self.networks {
            slot.0 = None;
        }
        clear_timed_availability(self.dfs);
    }

    /// Close admission for this running authority. Retain radar history and
    /// producer identities until drained; recover the original physical
    /// identity and serial sequence only after all producers have stopped.
    /// # Errors
    /// Time rollback.
    pub fn close(&mut self, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        self.state.closed = true;
        self.invalidate_policy();
        Ok(())
    }

    /// Earliest retained live grant expiration. The kernel schedules an
    /// expiry event at this absolute time, independently of packet traffic.
    #[must_use = "schedule retirement independently of packet traffic"]
    pub fn next_deadline(&self) -> Option<u64> {
        self.grants
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .filter(|record| record.live(self.state.identity.now))
            .map(|record| record.grant.admission.expires_ms)
            .min()
    }

    /// Enumerate producers that must stop and return their owners, including
    /// expired, revoked and policy-replaced grants. Repeated calls return the
    /// same retained tickets until physical drain is acknowledged.
    /// # Errors
    /// Time rollback.
    pub fn retiring(&mut self, now: u64) -> Result<impl Iterator<Item = Ticket> + '_, Error> {
        self.advance(now)?;
        let retune = self.state.retune;
        Ok(self
            .grants
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .filter(move |record| {
                !record.live(now) || retune.is_some_and(|change| change.retiring(record))
            })
            .map(|record| record.grant.ticket))
    }

    /// Extend a live reservation under the same immutable policy, waveform,
    /// class and network grant. Does not authorize a policy change or a
    /// resurrection of an expired/revoked producer.
    /// # Errors
    /// Stale ticket, invalid deadline, changed authority or clock rollback.
    pub fn renew(&mut self, ticket: Ticket, expires_ms: u64, now: u64) -> Result<&Grant, Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if !self.admissible(record, now) {
            return Err(Error::Stale);
        }
        let request = Request {
            expires_ms,
            ..record.grant.request
        };
        let resolved = self.resolve_request(request, now)?;
        let replacement = Grant {
            request,
            admission: resolved.admission,
            ..record.grant
        };
        if !replacement.extends(&record.grant) || resolved.dfs_mask != record.dfs_mask {
            return Err(Error::Evidence);
        }
        let record = self.record_mut(ticket)?;
        record.grant = replacement;
        Ok(&record.grant)
    }

    /// Whether all RF producers have returned their exact owners.
    #[must_use = "do not release radio resources until all producers drain"]
    pub fn drained(&self) -> bool {
        self.state.retune.is_none() && self.grants.iter().all(|slot| slot.0.is_none())
    }
}

fn spectral_overlap(a: Channel, b: Channel) -> bool {
    a.band == b.band
        && a.frequency_khz()
            .zip(b.frequency_khz())
            .is_some_and(|(a, b)| a.abs_diff(b) < 20_000)
}

fn overlaps_dfs(active: &Record, radar: Coverage) -> bool {
    let band = active.grant.context.channel.primary().band;
    radar.channels().any(|channel| {
        channel.band == band
            && active.grant.context.channel.subchannels().any(|sub| {
                Channel::from_frequency_khz(band, sub.center_khz)
                    .is_some_and(|occupied| spectral_overlap(channel, occupied))
            })
    })
}

fn nop_until(dfs: &[DfsSlot], channel: Channel, now: u64) -> Option<u64> {
    dfs.iter()
        .filter_map(|slot| {
            let observed = slot.channel?;
            if !spectral_overlap(observed, channel) {
                return None;
            }
            match slot.state {
                DfsState::NonOccupancy { until_ms } if until_ms > now => Some(until_ms),
                _ => None,
            }
        })
        .max()
}

fn is_monitored(grants: &[GrantSlot], channel: Channel, now: u64) -> bool {
    grants
        .iter()
        .filter_map(|slot| slot.0.as_ref())
        .any(|record| {
            record.live(now)
                && record.monitoring()
                && record.coverage().channels().any(|c| c == channel)
        })
}

/// The actual CAC credit must cover the current rule's required duration.
/// Shared by the TX admission gate and read-only discovery.
fn dfs_available(state: DfsState, region: DfsRegion, cac_ms: u32, now: u64) -> bool {
    match state {
        DfsState::Available { until_ms } => until_ms > now,
        DfsState::AvailableIndefinitely { observed_ms } => {
            region == DfsRegion::Etsi && observed_ms >= cac_ms
        }
        _ => false,
    }
}

fn clear_timed_availability(slots: &mut [DfsSlot]) {
    for slot in slots {
        if matches!(slot.state, DfsState::Available { .. }) {
            slot.state = DfsState::Usable;
        }
    }
}

fn validate_policy(policy: Policy<'_>, now: u64) -> Result<(), Error> {
    if !policy.valid()
        || policy.expires_ms <= now
        || policy.afc.is_some_and(|afc| {
            afc.rules.is_empty() || !afc.rules.iter().all(|rule| rule.raw_valid())
        })
    {
        return Err(Error::Policy);
    }
    Ok(())
}

fn ensure_dfs_slots(
    slots: &mut [DfsSlot],
    channels: &[RadioChannel],
    grants: &[GrantSlot],
    now: u64,
) -> Result<(), Error> {
    if slots.iter().enumerate().any(|(i, slot)| {
        slot.channel.is_some() && slots[..i].iter().any(|old| old.channel == slot.channel)
    }) {
        return Err(Error::Policy);
    }
    let missing = channels
        .iter()
        .filter(|entry| !slots.iter().any(|slot| slot.channel == Some(entry.channel)))
        .count();
    // Removed channels may be reclaimed only after NOP expiry and after all
    // retained producers that could still report radar have drained.
    let reclaimable = |slot: &DfsSlot| {
        slot.channel.is_none_or(|channel| {
            !channels.iter().any(|entry| entry.channel == channel)
                && !matches!(slot.state, DfsState::NonOccupancy { until_ms } if until_ms > now)
                && !matches!(slot.state, DfsState::AvailableIndefinitely { .. })
                && !grants
                    .iter()
                    .filter_map(|grant| grant.0.as_ref())
                    .any(|record| {
                        record
                            .coverage()
                            .channels()
                            .any(|observed| observed == channel)
                    })
        })
    };
    if missing > slots.iter().filter(|slot| reclaimable(slot)).count() {
        return Err(Error::Capacity);
    }
    for entry in channels {
        if !slots.iter().any(|slot| slot.channel == Some(entry.channel)) {
            let slot = slots
                .iter_mut()
                .find(|slot| reclaimable(slot))
                .ok_or(Error::Capacity)?;
            *slot = DfsSlot {
                channel: Some(entry.channel),
                state: DfsState::Usable,
                radar_ms: None,
                radar_utc_latest_ms: None,
                nop_utc_latest_ms: None,
            };
        }
    }
    Ok(())
}
