// SPDX-License-Identifier: GPL-2.0-only
//! The original shared scan lane and BSS database for one MT7925 PHY.
//!
//! Only the physical producer owns firmware work. This state retains the
//! original netlink buffer, channel cursor and exact shared RF permits.
//! All transitions run under the original Core; no firmware call is made
//! here except the already staged, one-shot producer doorbell.

use core::num::NonZeroUsize;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{self, Policy, Target, bss, replies},
    inventory::{InterfaceId, InterfaceView, ProfileSource, Registry, WiphyId},
    nl80211::decoder::INDEX_LEN,
    regulatory as rf,
    runtime::{production::Reservation, scan},
    scan::Ticket,
};
use wireless_mt7925::{
    regulatory_gate::Ticket as Revision, scan::MAX_FILTERS, transport::Doorbell,
};

use super::{DResult, Wake};
use crate::{
    genl::RequestBuffer,
    mt7925_scan::{Bss, Input},
    mt7925_scan_worker::Batch as PhysicalBatch,
    wireless_core::{Arena, Rf, RfPolicy},
};

type Plan = scan::Plan<RequestBuffer, Arena<u32>>;
type Lane = scan::Runtime<RequestBuffer, Arena<u32>, Arena<scan::Slot>>;
/// The existing kernel-owned frame allocation; no second frame copy.
pub(crate) struct FrameOwner(pub(super) KVVec<u8>);
impl AsRef<[u8]> for FrameOwner {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}
pub(super) type Cache = bss::Cache<FrameOwner, Arena<bss::Slot<FrameOwner>>>;

struct Flight {
    ticket: Ticket,
    cursor: usize,
    batch: scan::Batch<2>,
    random_mac: Option<[u8; 6]>,
    flush_before: Option<u64>,
    revision: Option<Revision>,
    started: bool,
    completed: Option<bool>,
}

pub(crate) struct ScanState {
    id: WiphyId,
    wake: Arc<dyn Wake>,
    lane: Lane,
    cache: Cache,
    frequencies: Option<Arena<u32>>,
    index: KBox<[u32; INDEX_LEN]>,
    flight: Option<Flight>,
}

fn errno(error: Error) -> dispatch::Error {
    dispatch::Error::platform(error.to_errno())
}

impl ScanState {
    pub(crate) fn allocate(
        id: WiphyId,
        channels: NonZeroUsize,
        records: NonZeroUsize,
        wake: Arc<dyn Wake>,
    ) -> Result<KBox<Self>> {
        let index = Self::allocate_index()?;
        KBox::new_uninit(GFP_KERNEL)?.write_init(try_init!(Self {
            id,
            wake,
            lane: Lane::new(*id, Arena::allocate(2, scan::Slot::default)?)
                .map_err(|(e, _)| Error::from_errno(e.linux()))?,
            cache: Cache::new(*id, Arena::allocate(records.get(), bss::Slot::empty)?)
                .map_err(|(e, _)| Error::from_errno(e.linux()))?,
            frequencies: Some(Arena::allocate(channels.get(), || 0)?),
            index,
            flight: None,
        }))
    }

    #[inline(never)]
    fn allocate_index() -> Result<KBox<[u32; INDEX_LEN]>> {
        Ok(KBox::new([0; INDEX_LEN], GFP_KERNEL)?)
    }

    pub(crate) fn id(&self) -> WiphyId {
        self.id
    }

    pub(crate) fn kick(&self) {
        self.wake.kick();
    }

    pub(crate) fn busy(&self) -> bool {
        self.lane.busy()
    }

    pub(crate) fn references(&self, id: InterfaceId) -> bool {
        self.lane.references(id)
    }

    /// The caller reserves the request and its actual wakeable producer
    /// together. A synchronous rejection restores both original owners.
    pub(crate) fn accept<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        request: &mut Reservation<'_, '_, RequestBuffer>,
        policy: &impl Policy,
        now_ms: u64,
    ) -> DResult<Ticket> {
        if self.flight.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        let mut plan = Some(request.scan_plan(&mut self.frequencies, policy)?);
        let prepared = Self::parameters(
            plan.as_ref().ok_or(dispatch::Error::STALE)?,
            &mut self.index,
        );
        let (random_mac, flush) = match prepared {
            Ok(parameters) => parameters,
            Err(error) => {
                self.restore(request, plan.take().ok_or(dispatch::Error::STALE)?)?;
                return Err(error);
            }
        };
        let ticket = match self.lane.begin(registry, &mut plan) {
            Ok(ticket) => ticket,
            Err(error) => {
                self.restore(request, plan.take().ok_or(dispatch::Error::STALE)?)?;
                return Err(error);
            }
        };
        if let Err(error) = self.lane.submitted(ticket) {
            let plan = self.lane.reject(ticket)?;
            self.restore(request, plan)?;
            return Err(error);
        }
        self.flight = Some(Flight {
            ticket,
            cursor: 0,
            batch: scan::Batch::new(ticket),
            random_mac,
            flush_before: flush.then_some(now_ms),
            revision: None,
            started: false,
            completed: None,
        });
        Ok(ticket)
    }

    fn restore(
        &mut self,
        request: &mut Reservation<'_, '_, RequestBuffer>,
        plan: Plan,
    ) -> DResult<()> {
        let (buffer, frequencies) = plan.into_resources();
        self.frequencies = Some(frequencies);
        request.restore_buffer(buffer).map_err(|(error, _)| error)
    }

    fn parameters(plan: &Plan, index: &mut [u32; INDEX_LEN]) -> DResult<(Option<[u8; 6]>, bool)> {
        let view = plan.view(index)?;
        Input::validate_request(view).map_err(errno)?;
        let random = match view.random {
            None => None,
            Some((address, mask)) => {
                let mut bytes = [0u8; 6];
                // SAFETY: the initialized array is writable for exactly six bytes.
                unsafe {
                    kernel::bindings::get_random_bytes(bytes.as_mut_ptr().cast(), bytes.len())
                };
                for i in 0..6 {
                    bytes[i] = (bytes[i] & !mask[i]) | address[i];
                }
                if bytes == [0; 6] {
                    // A fixed all-zero mask/address is invalid; for a variable
                    // address choose a legal nonzero bit without changing the mask.
                    let Some((i, bit)) = (0..6).find_map(|i| {
                        let bits = !mask[i] & if i == 0 { 0xfe } else { 0xff };
                        (bits != 0).then(|| (i, bits & bits.wrapping_neg()))
                    }) else {
                        return Err(dispatch::Error::INVALID);
                    };
                    bytes[i] = bit;
                }
                Some(bytes)
            }
        };
        Ok((random, view.flags & (1 << 1) != 0))
    }

    pub(crate) fn abort(&mut self, target: Target) -> DResult<()> {
        let _ = self.lane.abort(target)?;
        self.kick();
        Ok(())
    }

    pub(crate) fn abort_interface(&mut self, id: InterfaceId) {
        if self.lane.abort_interface(id).is_some() {
            self.kick();
        }
    }

    pub(crate) fn close(&mut self) {
        let _ = self.lane.close();
        self.cache.close();
        self.kick();
    }

    /// Exact current physical channel of the accepted request. Cancellation
    /// closes this cursor without relinquishing any retained physical batch.
    pub(crate) fn ticket(&self) -> Option<Ticket> {
        self.flight.as_ref().map(|flight| flight.ticket)
    }

    pub(crate) fn event_due(&self) -> Option<(Ticket, bool)> {
        let flight = self.flight.as_ref()?;
        if !flight.started {
            Some((flight.ticket, false))
        } else {
            flight.completed.map(|_| (flight.ticket, true))
        }
    }

    pub(crate) fn completed(&self) -> bool {
        self.flight
            .as_ref()
            .is_some_and(|flight| flight.completed.is_some())
    }

    pub(crate) fn successful(&self) -> bool {
        self.flight.as_ref().and_then(|flight| flight.completed) == Some(true)
    }

    pub(crate) fn abort_ticket(&mut self, ticket: Ticket) -> DResult<()> {
        let plan = self.lane.request(ticket).ok_or(dispatch::Error::STALE)?;
        let _ = self.lane.abort_interface(plan.target().id());
        Ok(())
    }

    /// The caller has either never published this private work or owns the
    /// exact device fence. No other release route may discard this batch.
    pub(crate) fn cancel_unpublished_or_fenced(
        &mut self,
        radio: &mut Rf<RfPolicy>,
        ticket: Ticket,
        now_ms: u64,
    ) -> DResult<()> {
        self.abort_ticket(ticket)?;
        self.release_unpublished(radio, ticket, now_ms)
    }

    /// Retire the exact definitely unpublished RF reservation without
    /// aborting the host request or advancing its channel cursor. The
    /// physical producer can retry the same channel as passive when the
    /// board/firmware's active transmission ceiling rejects it.
    pub(crate) fn release_unpublished(
        &mut self,
        radio: &mut Rf<RfPolicy>,
        ticket: Ticket,
        now_ms: u64,
    ) -> DResult<()> {
        let flight = self
            .flight
            .as_mut()
            .filter(|flight| flight.ticket == ticket)
            .ok_or(dispatch::Error::STALE)?;
        self.lane
            .release_batch(&mut radio.owner(), &mut flight.batch, now_ms)?;
        flight.revision = None;
        Ok(())
    }

    pub(crate) fn next(&self) -> Option<(Ticket, u32, bool)> {
        let flight = self.flight.as_ref()?;
        if !self.lane.running(flight.ticket) || !flight.batch.drained() {
            return None;
        }
        let plan = self.lane.request(flight.ticket)?;
        Some((
            flight.ticket,
            *plan.frequencies().get(flight.cursor)?,
            plan.passive(),
        ))
    }

    /// Reserve the exact waveform group using board-qualified requests,
    /// then form the actual immutable firmware input. Private preparation
    /// failure retires only grants which never reached hardware.
    #[inline(never)]
    pub(crate) fn prepare<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        radio: &mut Rf<RfPolicy>,
        ticket: Ticket,
        revision: Revision,
        requests: &[rf::Request],
        now_ms: u64,
    ) -> DResult<Input> {
        let (_, frequency, _) = self
            .next()
            .filter(|(id, _, _)| *id == ticket)
            .ok_or(dispatch::Error::STALE)?;
        if requests
            .first()
            .and_then(|r| r.channel.primary().frequency_khz())
            != Some(frequency)
        {
            return Err(dispatch::Error::INVALID);
        }
        let flight = self.flight.as_mut().ok_or(dispatch::Error::STALE)?;
        self.lane.reserve_batch(
            registry,
            &mut radio.owner(),
            &mut flight.batch,
            requests,
            now_ms,
        )?;
        flight.revision = Some(revision);
        let input = Self::capture(&self.lane, flight, &mut self.index);
        if input.is_err() {
            self.lane
                .release_batch(&mut radio.owner(), &mut flight.batch, now_ms)?;
            flight.revision = None;
        }
        input
    }

    #[inline(never)]
    fn capture(lane: &Lane, flight: &Flight, index: &mut [u32; INDEX_LEN]) -> DResult<Input> {
        let mut permits = flight.batch.permits();
        let first = *lane.grant(permits.next().ok_or(dispatch::Error::STALE)?)?;
        let second = permits
            .next()
            .map(|permit| lane.grant(permit).copied())
            .transpose()?;
        let grants = [first, second.unwrap_or(first)];
        let count = if second.is_some() { 2 } else { 1 };
        let plan = lane.request(flight.ticket).ok_or(dispatch::Error::STALE)?;
        Input::capture(plan, index, &grants[..count], flight.random_mac).map_err(errno)
    }

    /// Exact shared permission at the native WFDMA producer boundary.
    /// The caller holds Core through this operation and commit.
    pub(crate) fn publish<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        radio: &mut Rf<RfPolicy>,
        target: Target,
        grants: &[rf::Grant],
        now_ms: u64,
        doorbell: &mut Doorbell<'_>,
    ) -> DResult<()> {
        self.validate(registry, radio, target, grants, now_ms)?;
        doorbell.commit();
        Ok(())
    }

    pub(crate) fn validate<P: ProfileSource>(
        &self,
        registry: &Registry<'_, P>,
        radio: &mut Rf<RfPolicy>,
        target: Target,
        grants: &[rf::Grant],
        now_ms: u64,
    ) -> DResult<()> {
        let flight = self.flight.as_ref().ok_or(dispatch::Error::STALE)?;
        if self
            .lane
            .request(flight.ticket)
            .is_none_or(|plan| plan.target() != target)
        {
            return Err(dispatch::Error::STALE);
        }
        self.lane
            .validate_batch(registry, &mut radio.owner(), &flight.batch, grants, now_ms)
    }

    /// Join an observation from the actual physical batch before its RF
    /// permits are released. Move the frame allocation into the sole cache;
    /// displaced or rejected owners must be dropped outside Core.
    pub(crate) fn observe<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        radio: &mut Rf<RfPolicy>,
        now_ms: u64,
        batch: &PhysicalBatch,
        observation: Bss,
    ) -> core::result::Result<bss::Update<FrameOwner>, (dispatch::Error, FrameOwner)> {
        let valid = self.flight.as_ref().is_some_and(|flight| {
            flight.ticket == observation.host
                && flight.revision == Some(observation.revision)
                && self.lane.running(flight.ticket)
                && !flight.batch.drained()
                && flight.batch.permits().any(|permit| {
                    self.lane.grant(permit).is_ok_and(|grant| {
                        grant.request.channel.primary() == observation.channel
                            && observation.seen_ms < grant.admission.expires_ms
                    })
                })
        }) && batch.accepts(&observation)
            && {
                let (target, grants) = batch.admission();
                self.validate(registry, radio, target, grants, now_ms)
                    .is_ok()
            };
        let frequency = observation.channel.frequency_khz();
        if !valid || frequency.is_none() {
            return Err((dispatch::Error::STALE, FrameOwner(observation.bytes)));
        }
        self.cache.inform(
            FrameOwner(observation.bytes),
            bss::Metadata {
                frequency_khz: frequency.unwrap_or_default(),
                seen_ms: observation.seen_ms,
                boottime_ns: Some(observation.boottime_ns),
                signal_mbm: Some(observation.signal),
                chain_dbm: observation.chain_dbm,
            },
        )
    }

    /// Caller has joined the original physical batch and every queued
    /// observation, or proved that the private batch was never published.
    /// An actual device fence also permits aborted retirement.
    pub(crate) fn release_batch(
        &mut self,
        radio: &mut Rf<RfPolicy>,
        ticket: Ticket,
        aborted: bool,
        now_ms: u64,
    ) -> DResult<()> {
        let flight = self
            .flight
            .as_mut()
            .filter(|f| f.ticket == ticket)
            .ok_or(dispatch::Error::STALE)?;
        if flight.batch.drained() {
            return Err(dispatch::Error::STALE);
        }
        self.lane
            .release_batch(&mut radio.owner(), &mut flight.batch, now_ms)?;
        flight.revision = None;
        if aborted {
            let plan = self.lane.request(ticket).ok_or(dispatch::Error::STALE)?;
            let _ = self.lane.abort_interface(plan.target().id());
        } else {
            flight.cursor += 1;
        }
        Ok(())
    }

    /// Finish only after cancellation or the last original channel.
    /// Terminal message ownership survives until its actual delivery joins.
    pub(crate) fn complete(&mut self, ticket: Ticket) -> DResult<()> {
        let flight = self
            .flight
            .as_ref()
            .filter(|f| f.ticket == ticket)
            .ok_or(dispatch::Error::STALE)?;
        let aborted = !self.lane.running(ticket);
        if !aborted && self.next().is_some() || !flight.batch.drained() {
            return Err(dispatch::Error::BUSY);
        }
        self.lane.complete(ticket, aborted)?;
        self.flight
            .as_mut()
            .ok_or(dispatch::Error::STALE)?
            .completed = Some(!aborted);
        Ok(())
    }

    pub(crate) fn event(
        &mut self,
        ticket: Ticket,
        terminal: bool,
        output: replies::Encoding<'_>,
    ) -> DResult<replies::Event> {
        let mut ssids = [&[][..]; MAX_FILTERS];
        if terminal {
            self.lane
                .terminal(ticket, &mut self.index, &mut ssids, output)
        } else {
            self.lane
                .started(ticket, &mut self.index, &mut ssids, output)
        }
    }

    /// Expire one old record, retaining the exact displaced owner for
    /// destruction outside Core. FLUSH applies only to a successful scan.
    pub(crate) fn expire(
        &mut self,
        now_ms: u64,
        successful: bool,
    ) -> Option<bss::Retired<FrameOwner>> {
        let cutoff = self
            .flight
            .as_ref()
            .and_then(|f| if successful { f.flush_before } else { None });
        self.cache.expire(now_ms, cutoff)
    }

    pub(crate) fn joined_event(
        &mut self,
        ticket: Ticket,
        terminal: bool,
        delivery: DResult<()>,
    ) -> DResult<Option<(RequestBuffer, InterfaceId)>> {
        // A temporary multicast or encoding failure does not consume the
        // original scan. No-listener success is handled by Publisher.
        if !matches!(
            delivery,
            Ok(()) | Err(dispatch::Error::NO_DEVICE | dispatch::Error::STALE)
        ) {
            return delivery.map(|()| None);
        }
        let flight = self
            .flight
            .as_mut()
            .filter(|flight| flight.ticket == ticket)
            .ok_or(dispatch::Error::STALE)?;
        if !terminal {
            if flight.started {
                return Err(dispatch::Error::STALE);
            }
            flight.started = true;
            return Ok(None);
        }
        if !flight.started || flight.completed.is_none() {
            return Err(dispatch::Error::STALE);
        }
        self.notified(ticket).map(Some)
    }

    fn notified(&mut self, ticket: Ticket) -> DResult<(RequestBuffer, InterfaceId)> {
        let completion = self.lane.notified(ticket)?;
        let id = completion.request.target().id();
        let (buffer, frequencies) = completion.request.into_resources();
        self.frequencies = Some(frequencies);
        self.flight = None;
        Ok((buffer, id))
    }

    /// The same cache and decoder storage are shared by scan and
    /// connection admission under the original Core serialization.
    pub(super) fn connection_resources(&mut self) -> (&mut Cache, &mut [u32; INDEX_LEN]) {
        (&mut self.cache, &mut self.index)
    }

    pub(crate) fn generation(&self) -> u32 {
        self.cache.generation()
    }

    /// Retain useful signal reporting on an idle link without assigning
    /// beacon transmission rates to unicast traffic.
    pub(crate) fn beacon_signal(
        &self,
        id: bss::Id,
        peer: [u8; 6],
        frequency_khz: u32,
        now_ms: u64,
    ) -> Option<i8> {
        let view = self.cache.view(id, now_ms)?;
        let beacon = view.beacon?;
        if !view.held
            || beacon.bssid != peer
            || beacon.metadata.frequency_khz != frequency_khz
            || now_ms.wrapping_sub(beacon.metadata.seen_ms) > 1000
        {
            return None;
        }
        i8::try_from(beacon.metadata.signal_mbm?.div_euclid(100)).ok()
    }

    pub(crate) fn next_bss(
        &self,
        interface: InterfaceView,
        after: Option<bss::Id>,
        now_ms: u64,
        associated: Option<bss::Id>,
    ) -> Option<replies::ScanResult<'_>> {
        let view = self.cache.view(self.cache.next(after, now_ms)?, now_ms)?;
        Some(replies::ScanResult {
            interface,
            generation: self.cache.generation(),
            now_ms,
            status: (view.held && associated == Some(view.id))
                .then_some(replies::BssStatus::Associated(None)),
            bss: view,
            // The currently implemented station path uses ordinary BSSs,
            // never fabricated multi-link usage.
            use_for: 1,
            cannot_use: 0,
        })
    }

    pub(crate) fn drain_cache(&mut self) -> Option<bss::Retired<FrameOwner>> {
        self.cache.drain()
    }

    pub(crate) fn drained(&self) -> bool {
        !self.lane.busy() && self.cache.drained()
    }
}
