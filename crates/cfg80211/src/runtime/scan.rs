// SPDX-License-Identifier: GPL-2.0-only
//! Retained native scan request, exact RF producer slots and terminal events.
//!
//! The driver holds the same serialization through admission and physical
//! command publication. A firmware scan that tunes multiple channels must
//! obtain appropriate per-context authority; these permits cannot authorize
//! an autonomous sweep across incompatible contexts on one radio.

use crate::{
    dispatch::{
        self, Error, Operation, Policy, Result, Target, owners,
        replies::{self, Encoding, Event, ScanEvent},
    },
    inventory::{ProfileSource, Registry, WiphyId},
    nl80211::{
        decoder::{INDEX_LEN, RequestHeader},
        uapi,
    },
    regulatory as rf,
    runtime::connection::Transport,
    scan,
};
use core::{fmt, ops::DerefMut};

/// Original immutable transport bytes and normalized accepted frequency list.
/// No borrowed field survives the callback that supplied the transport.
pub struct Plan<B, F> {
    buffer: B,
    frequencies: F,
    count: usize,
    transport: Transport,
    target: Target,
    passive: bool,
}

impl<B, F> fmt::Debug for Plan<B, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanPlan")
            .field("target", &self.target)
            .field("count", &self.count)
            .field("passive", &self.passive)
            .finish_non_exhaustive()
    }
}

impl<B: AsRef<[u8]>, F: AsRef<[u32]> + AsMut<[u32]>> Plan<B, F> {
    /// Validate the original owned command and snapshot every eligible
    /// frequency (including the implicit all-channel form). No firmware work
    /// starts here. The original allocations remain in the slot on error.
    ///
    /// # Errors
    /// Invalid or unauthorized request, busy frontend or insufficient storage.
    pub fn accept<P: ProfileSource>(
        resources: &mut Option<(B, F)>,
        transport: Transport,
        registry: &Registry<'_, P>,
        policy: &impl Policy,
        index: &mut [u32; INDEX_LEN],
    ) -> Result<Self> {
        let (buffer, frequencies) = resources.as_mut().ok_or(Error::INVALID)?;
        let command = dispatch::prepare(
            transport.context,
            transport.features,
            buffer.as_ref(),
            transport.flags,
            index,
            registry,
            policy,
        )?;
        let (target, passive, count) = Self::snapshot(&command, frequencies, policy)?;
        let (buffer, frequencies) = resources.take().ok_or(Error::INVALID)?;
        Ok(Self {
            buffer,
            frequencies,
            count,
            transport,
            target,
            passive,
        })
    }

    pub(crate) fn from_checked(
        buffer: &mut Option<B>,
        frequencies: &mut Option<F>,
        transport: Transport,
        command: &dispatch::Command<'_>,
        policy: &impl Policy,
    ) -> Result<Self> {
        if buffer.is_none() {
            return Err(Error::INVALID);
        }
        let (target, passive, count) =
            Self::snapshot(command, frequencies.as_mut().ok_or(Error::INVALID)?, policy)?;
        Ok(Self {
            buffer: buffer.take().ok_or(Error::INVALID)?,
            frequencies: frequencies.take().ok_or(Error::INVALID)?,
            count,
            transport,
            target,
            passive,
        })
    }

    fn snapshot(
        command: &dispatch::Command<'_>,
        frequencies: &mut F,
        policy: &impl Policy,
    ) -> Result<(Target, bool, usize)> {
        let Operation::TriggerScan(request) = command.operation else {
            return Err(Error::UNSUPPORTED);
        };
        let target = request.target;
        let passive = request.passive();
        let storage = frequencies.as_mut();
        let count = request.frequencies(policy).count();
        if count == 0 {
            return Err(Error::INVALID);
        }
        if count > storage.len() {
            return Err(Error::NO_SPACE);
        }
        for (out, frequency) in storage.iter_mut().zip(request.frequencies(policy)) {
            *out = frequency;
        }
        Ok((target, passive, count))
    }

    /// Original checked parameters for firmware command encoding.
    ///
    /// # Errors
    /// Retained bytes no longer satisfy the original structural decoder.
    pub fn view(&self, index: &mut [u32; INDEX_LEN]) -> Result<dispatch::scan::Scan<'_>> {
        let header = RequestHeader::parse(
            self.buffer.as_ref(),
            self.transport.flags,
            self.transport.features,
        )?;
        if header.command() != uapi::NL80211_CMD_TRIGGER_SCAN {
            return Err(Error::STALE);
        }
        dispatch::scan::view(&header.validate(index)?, self.target)
    }

    /// Original accepted frequencies, not a new enumeration after policy changes.
    #[must_use = "bind firmware work and notifications to the accepted channels"]
    pub fn frequencies(&self) -> &[u32] {
        &self.frequencies.as_ref()[..self.count]
    }

    /// Return the original allocations after the scan and notification drain.
    #[must_use = "retire the original scan request resources"]
    pub fn into_resources(self) -> (B, F) {
        (self.buffer, self.frequencies)
    }

    fn event<'a>(
        &'a self,
        kind: ScanEvent,
        index: &mut [u32; INDEX_LEN],
        ssids: &mut [&'a [u8]],
        output: Encoding<'_>,
    ) -> Result<Event> {
        let view = self.view(index)?;
        let count = view.ssids().count();
        if count > ssids.len() {
            return Err(Error::NO_SPACE);
        }
        for (out, ssid) in ssids.iter_mut().zip(view.ssids()) {
            *out = ssid;
        }
        replies::ScanInfo {
            interface: self.target.interface,
            namespace: self.transport.context.socket.namespace,
            ssids: &ssids[..count],
            frequencies: self.frequencies(),
            ies: view.ies,
            flags: view.flags,
        }
        .event(kind, output)
    }
}

/// Exact scan/RF producer identity; the full configuration remains in its slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permit {
    scan: scan::Ticket,
    ticket: rf::Ticket,
    index: usize,
}

/// Caller-allocated slot retaining the original RF producer configuration.
#[derive(Debug, Default)]
pub struct Slot {
    owner: Option<(Permit, rf::Grant)>,
}

/// Allocation-owning native scan lane with bounded per-radio RF producer slots.
///
/// Multiple physical radios may hold independent compatible work; all must
/// drain before terminal completion. Caller controls actual worker fencing.
#[derive(Debug)]
pub struct Runtime<B, F, G> {
    lane: owners::ScanLane<Plan<B, F>>,
    grants: G,
    submitted: Option<scan::Ticket>,
}

impl<B: AsRef<[u8]>, F: AsRef<[u32]> + AsMut<[u32]>, G: DerefMut<Target = [Slot]>>
    Runtime<B, F, G>
{
    /// Construct a lane from vacant producer storage.
    ///
    /// # Errors
    /// Empty or occupied producer arena; returns the original arena.
    pub fn new(wiphy: WiphyId, grants: G) -> core::result::Result<Self, (Error, G)> {
        if grants.is_empty() || grants.iter().any(|slot| slot.owner.is_some()) {
            return Err((Error::INVALID, grants));
        }
        Ok(Self {
            lane: owners::ScanLane::new(wiphy),
            grants,
            submitted: None,
        })
    }

    /// A scan or terminal notification retains this wiphy.
    #[must_use = "derive frontend scan admission from the actual lane"]
    pub fn busy(&self) -> bool {
        self.lane.busy()
    }

    /// Transfer the exact accepted plan under the live inventory gate.
    ///
    /// # Errors
    /// Stale activation, busy or closed lane; original plan remains in its slot.
    pub fn begin<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        plan: &mut Option<Plan<B, F>>,
    ) -> Result<scan::Ticket> {
        let proposed = plan.take().ok_or(Error::INVALID)?;
        self.lane
            .begin(
                registry,
                proposed.transport.context.socket,
                proposed.target,
                proposed,
            )
            .map_err(|(error, proposed)| {
                *plan = Some(proposed);
                error
            })
    }

    /// Record actual acceptance by the scan work producer. Before this
    /// acknowledgment a synchronous rejection returns the original plan.
    /// After it, completion and notification are mandatory.
    ///
    /// # Errors
    /// Foreign or already submitted ticket.
    pub fn submitted(&mut self, ticket: scan::Ticket) -> Result<()> {
        if self.submitted.is_some() || !self.lane.running(ticket) {
            return Err(Error::STALE);
        }
        self.submitted = Some(ticket);
        Ok(())
    }

    /// Original plan while the scan owns the lane.
    #[must_use = "derive firmware parameters from the accepted plan"]
    pub fn request(&self, ticket: scan::Ticket) -> Option<&Plan<B, F>> {
        self.lane.request(ticket)
    }

    fn live<P: ProfileSource>(
        &self,
        registry: &Registry<'_, P>,
        ticket: scan::Ticket,
    ) -> Result<&Plan<B, F>> {
        if self.submitted != Some(ticket) || !self.lane.running(ticket) {
            return Err(Error::STALE);
        }
        let plan = self.request(ticket).ok_or(Error::STALE)?;
        owners::live(registry, plan.transport.context.socket, plan.target)?;
        Ok(plan)
    }

    /// Reserve one physical producer from the accepted channel set. A
    /// passive scan cannot obtain an initiating grant; active requests
    /// may still listen on restricted channels.
    ///
    /// # Errors
    /// Stale or aborted scan, foreign radio, unrequested frequency,
    /// unqualified physical geometry, RF refusal or exhausted arena.
    pub fn reserve<P: ProfileSource, R: rf::PolicyProvider>(
        &mut self,
        registry: &Registry<'_, P>,
        owner: &mut rf::Owner<'_, R>,
        ticket: scan::Ticket,
        request: rf::Request,
        now: u64,
    ) -> Result<Permit> {
        let plan = self.live(registry, ticket)?;
        let profile = registry.profile(
            plan.transport.context.socket.namespace,
            plan.target.id().wiphy(),
        )?;
        let radio = profile.radio(owner.radio()).ok_or(Error::STALE)?;
        let primary = request
            .channel
            .primary()
            .frequency_khz()
            .ok_or(Error::INVALID)?;
        if !plan.frequencies().contains(&primary) {
            return Err(Error::PERMISSION);
        }
        if !matches!(request.operation, rf::Operation::Listen(_))
            && (!matches!(request.operation, rf::Operation::Initiate(_)) || plan.passive)
        {
            return Err(Error::PERMISSION);
        }
        let (first, second) = request.channel.segments();
        for segment in [Some(first), second].into_iter().flatten() {
            if !radio
                .frequencies
                .iter()
                .any(|range| range.low <= segment.low && range.high >= segment.high)
            {
                return Err(Error::PERMISSION);
            }
        }
        let index = self
            .grants
            .iter()
            .position(|slot| slot.owner.is_none())
            .ok_or(Error::NO_SPACE)?;
        let grant = owner
            .request(request, now)
            .map_err(owners::regulatory_error)?;
        let permit = Permit {
            scan: ticket,
            ticket: grant.ticket,
            index,
        };
        self.grants[index].owner = Some((permit, grant));
        Ok(permit)
    }

    /// Original physical constraints to program, not live authorization.
    ///
    /// # Errors
    /// Stale or foreign permit.
    pub fn grant(&self, permit: Permit) -> Result<&rf::Grant> {
        self.grants
            .get(permit.index)
            .and_then(|slot| slot.owner.as_ref())
            .filter(|(id, _)| *id == permit)
            .map(|(_, grant)| grant)
            .ok_or(Error::STALE)
    }

    /// Revalidate the exact permit immediately before hardware publication.
    /// Keep serialization through firmware/descriptor visibility.
    ///
    /// # Errors
    /// Stale, canceled, foreign or revoked scan/RF owner.
    pub fn validate<P: ProfileSource, R: rf::PolicyProvider>(
        &self,
        registry: &Registry<'_, P>,
        owner: &mut rf::Owner<'_, R>,
        permit: Permit,
        transmit: bool,
        now: u64,
    ) -> Result<()> {
        self.live(registry, permit.scan)?;
        let grant = self.grant(permit)?;
        owners::validate_channel(owner, grant, transmit, now)
    }

    /// Release a permit only after actual firmware scan, RX observations and
    /// all callbacks for its physical context have drained. Works after abort.
    ///
    /// # Errors
    /// Foreign or already retired permit, or RF drain rejected.
    pub fn release_after_drain<R: rf::PolicyProvider>(
        &mut self,
        owner: &mut rf::Owner<'_, R>,
        permit: Permit,
        stopped_ms: Option<u64>,
        now: u64,
    ) -> Result<()> {
        self.grant(permit)?;
        owner
            .release_after_drain(permit.ticket, stopped_ms, now)
            .map_err(owners::regulatory_error)?;
        self.grants[permit.index].owner = None;
        Ok(())
    }

    /// Synchronous submission rejection before any physical work remains.
    ///
    /// # Errors
    /// Stale scan or retained producer.
    pub fn reject(&mut self, ticket: scan::Ticket) -> Result<Plan<B, F>> {
        if self.submitted.is_some() || self.grants.iter().any(|slot| slot.owner.is_some()) {
            return Err(Error::BUSY);
        }
        self.lane.reject(ticket)
    }

    /// Request abort of the exact original interface.
    ///
    /// # Errors
    /// No matching scan.
    pub fn abort(&mut self, target: Target) -> Result<Option<scan::Ticket>> {
        self.lane.abort(target)
    }

    /// Close all new admission before joining the real scan worker.
    #[must_use = "cancel the original producer"]
    pub fn close(&mut self) -> Option<scan::Ticket> {
        self.lane.close()
    }

    /// Actual terminal completion after every physical permit and observation
    /// producer has drained; the original request remains for notification.
    ///
    /// # Errors
    /// Stale scan or outstanding physical ownership.
    pub fn complete(&mut self, ticket: scan::Ticket, aborted: bool) -> Result<()> {
        if self.submitted != Some(ticket) {
            return Err(Error::STALE);
        }
        if self.grants.iter().any(|slot| slot.owner.is_some()) {
            return Err(Error::BUSY);
        }
        self.lane.complete(ticket, aborted)
    }

    /// Encode the trigger notification from the exact retained plan.
    ///
    /// # Errors
    /// Stale ticket or insufficient output/SSID scratch.
    pub fn started<'a>(
        &'a self,
        ticket: scan::Ticket,
        index: &mut [u32; INDEX_LEN],
        ssids: &mut [&'a [u8]],
        output: Encoding<'_>,
    ) -> Result<Event> {
        if self.submitted != Some(ticket) {
            return Err(Error::STALE);
        }
        self.request(ticket)
            .or_else(|| {
                self.lane
                    .pending()
                    .filter(|p| p.ticket == ticket)
                    .map(|p| &p.completion.request)
            })
            .ok_or(Error::STALE)?
            .event(ScanEvent::Started, index, ssids, output)
    }

    /// Encode the retained exact terminal notification. Repeated attempts
    /// are permitted until actual publication or definitive destination loss.
    ///
    /// # Errors
    /// Stale ticket or insufficient output/SSID scratch.
    pub fn terminal<'a>(
        &'a self,
        ticket: scan::Ticket,
        index: &mut [u32; INDEX_LEN],
        ssids: &mut [&'a [u8]],
        output: Encoding<'_>,
    ) -> Result<Event> {
        let pending = self
            .lane
            .pending()
            .filter(|p| p.ticket == ticket)
            .ok_or(Error::STALE)?;
        let kind = if pending.completion.aborted {
            ScanEvent::Aborted
        } else {
            ScanEvent::Completed
        };
        pending.completion.request.event(kind, index, ssids, output)
    }

    /// Retire the terminal notification after actual delivery or definitive
    /// destination loss, returning the original request and allocations.
    ///
    /// # Errors
    /// Stale or not yet terminal.
    pub fn notified(&mut self, ticket: scan::Ticket) -> Result<scan::Completion<Plan<B, F>>> {
        let completion = self.lane.notified(ticket)?;
        self.submitted = None;
        Ok(completion)
    }
}
