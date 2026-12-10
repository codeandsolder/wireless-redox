// SPDX-License-Identifier: GPL-2.0-only
//! Runtime REO exception traversal and SW2WBM link returns.
//!
//! All coherent claims and pending packet owners survive a poll boundary.
//! Scratch growth is requested from NAPI but performed only in process
//! context by an exclusive worker. No chain-sized allocation is made in
//! the packet path and no link is returned before child-owner transfer.

use super::{
    ce,
    completions::{Routing, Slots, geometry, vacant},
    packets::{self, RxPacket},
};
use kernel::prelude::*;
use wireless_ath12k::{
    cookie::SPT_ENTRIES,
    dp_hw::Role,
    dp_poll::{Exception, RxRecord},
    platform_lifecycle::GroupDrained,
    ring_io,
    rx_exception::{self, Returns},
    rx_fragment,
    rx_link::{self, Chain, Disposition, Held, ReturnRequest, ReturnStop},
    rx_owner::Reaped,
    rx_poll::Budget,
    rx_route::Origin,
    srng,
    transport::BootIdentity,
};

const INITIAL_LINKS: usize = 32;
const RETURN_BATCH: usize = 32;

pub(crate) struct LinkReturnRing {
    boot: BootIdentity,
    ring: Option<srng::Source<ce::Source>>,
}

impl LinkReturnRing {
    pub(crate) fn bind(
        bindings: &mut ce::UmacBindings<'_>,
        allocation: &mut Option<ce::Armed>,
    ) -> Result<Self> {
        let boot = bindings.initialized().init().boot();
        let geometry = geometry(bindings, Role::LinkRelease)?;
        let io = bindings.source(Role::LinkRelease, allocation)?;
        Ok(Self {
            boot,
            ring: Some(srng::Source::new(geometry, io)),
        })
    }

    /// Disable the original source ring without altering packet ownership.
    pub(super) fn disable_for_recovery(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        mapping: &ce::Mapping,
    ) -> Result<u64> {
        if permit.setup().boot() != self.boot {
            return Err(EINVAL);
        }
        self.ring
            .as_mut()
            .ok_or(EINVAL)?
            .disable_for_recovery(permit, mapping)
            .map_err(super::datapath::recovery_access_error)
    }

    /// Rebuild the original ring after both members' descriptor owners
    /// have reconciled and every original UMAC ring has settled.
    pub(super) fn restore_for_recovery(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        mapping: &ce::Mapping,
    ) -> Result {
        if permit.setup().boot() != self.boot {
            return Err(EINVAL);
        }
        let progress = self
            .ring
            .as_mut()
            .ok_or(EINVAL)?
            .restore_for_recovery(permit, group_ready_ns, mapping)
            .map_err(super::datapath::recovery_access_error)?;
        super::datapath::recovery_restored(progress)
    }

    pub(super) fn publish(
        &mut self,
        idle: &mut ce::IdleBanks,
        origin: Origin,
        bank: u8,
        requests: &mut [Option<ReturnRequest>],
    ) -> Result<rx_link::ReturnReport<ring_io::Error<Error>>> {
        if self.boot != origin.boot || idle.initialized().boot() != origin.boot {
            return Err(EINVAL);
        }
        let ring = self.ring.as_mut().ok_or(EINVAL)?;
        let (pool, _memory) = idle.bank(bank)?;
        pool.return_batch(ring, requests, |io, slot, bytes| io.write(slot, 0, bytes))
            .map_err(|_| EIO)
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.boot) {
            return Err(EINVAL);
        }
        if let Some(ring) = self.ring.take() {
            let (words, _) = ring.into_io().into_parts();
            words.into_storage().release(proof).map_err(|_| EINVAL)?;
        }
        Ok(())
    }
}

/// The fragment subsystem receives the checked synchronized packet and
/// its exact coherent link together. It must retain the link in the
/// collector/reinjection transaction, or return it for idle publication.
/// Any additional expired collector returns remain owned by that subsystem.
pub(crate) trait Sink {
    fn fragment(&mut self, input: rx_fragment::Input<RxPacket>) -> Option<ReturnRequest>;
    fn invalid(&mut self);
}

/// Access to the original per-device owners. Ordinary cookie claims do
/// not borrow the refill allocator. Coherent bank and return-ring service
/// must be exclusive to that origin, not to the entire MLO group.
pub(crate) trait Io: Sink {
    fn claims(&self, origin: Origin) -> Result<&packets::RxClaims>;

    fn with_idle<R>(
        &self,
        origin: Origin,
        action: impl FnOnce(&mut ce::IdleBanks) -> Result<R>,
    ) -> Result<R>;

    fn publish(
        &self,
        run: &rx_exception::Run,
        requests: &mut [Option<ReturnRequest>],
    ) -> Result<rx_link::ReturnReport<ring_io::Error<Error>>>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Growth {
    Links(usize),
    Packets(usize),
}

type Traversal = Chain<Slots<Held>>;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Reading,
    Ready,
    Returning,
    Faulted,
}

pub(crate) struct Handler {
    chain: Option<Traversal>,
    spare: Option<Slots<Held>>,
    returns: Returns<Slots<ReturnRequest>>,
    packets: KVVec<Option<Reaped<RxPacket>>>,
    cookies: KVVec<u32>,
    phase: Phase,
    growth: Option<Growth>,
}

fn cookie_storage(count: usize) -> Result<KVVec<u32>> {
    let mut storage = KVVec::with_capacity(count, GFP_KERNEL)?;
    for _ in 0..count {
        storage.push(0, GFP_KERNEL)?;
    }
    Ok(storage)
}

impl Handler {
    pub(crate) fn new() -> Result<Self> {
        let packets = INITIAL_LINKS * rx_link::ENTRIES;
        Ok(Self {
            chain: None,
            spare: Some(Slots(vacant(INITIAL_LINKS)?)),
            returns: Returns::new(Slots(vacant(RETURN_BATCH)?)).map_err(|_| EINVAL)?,
            packets: vacant(packets)?,
            cookies: cookie_storage(packets)?,
            phase: Phase::Reading,
            growth: None,
        })
    }

    pub(crate) const fn growth(&self) -> Option<Growth> {
        self.growth
    }

    /// Called only from process context, serialized with polling.
    pub(crate) fn grow(&mut self) -> Result {
        match self.growth {
            Some(Growth::Links(count)) => {
                let mut replacement = Some(Slots(vacant(count)?));
                self.chain
                    .as_mut()
                    .ok_or(EINVAL)?
                    .replace_storage(&mut replacement)
                    .map_err(|_| EIO)?;
            }
            Some(Growth::Packets(count)) => {
                if self.packets.iter().any(Option::is_some) {
                    return Err(EIO);
                }
                let packets = vacant(count)?;
                let cookies = cookie_storage(count)?;
                self.packets = packets;
                self.cookies = cookies;
            }
            None => return Ok(()),
        }
        self.growth = None;
        Ok(())
    }

    pub(crate) fn pending(&self) -> bool {
        self.chain.is_some() || self.returns.pending()
    }

    /// The caller has established the complete group fence. Native idle
    /// bank and RX pool retirement invalidates every surviving identity.
    pub(crate) fn retire(&mut self) {
        self.chain = None;
        self.spare = None;
        self.packets.as_mut_slice().fill_with(|| None);
        self.phase = Phase::Faulted;
        self.growth = None;
        // Pending ReturnRequest values contain numeric identities only.
        // They are dropped with this retired Handler, never re-published.
    }

    /// Join the original partial traversal and return queue before
    /// rebuilding the retained coherent banks. Preserve the reusable
    /// traversal scratch and dispose only already-transferred RX pages.
    ///
    /// # Safety
    /// Both members' producers are excluded, old packet references are
    /// reconciled, and reclaim joins the exact original bank claim
    /// without publication.
    pub(crate) unsafe fn reconcile_for_recovery(
        &mut self,
        mut reclaim: impl FnMut(&rx_link::Claim) -> Result<rx_link::Reclaimed>,
    ) -> Result {
        fn recovery_error(error: rx_link::RecoveryError<Error>) -> Error {
            match error {
                rx_link::RecoveryError::Storage | rx_link::RecoveryError::Identity => EINVAL,
                rx_link::RecoveryError::Claim(error) => error,
            }
        }
        self.returns
            .reconcile_for_recovery(&mut reclaim)
            .map_err(recovery_error)?;
        Chain::reconcile_for_recovery(&mut self.chain, &mut self.spare, reclaim)
            .map_err(recovery_error)?;
        self.packets.as_mut_slice().fill_with(|| None);
        self.phase = Phase::Reading;
        self.growth = None;
        Ok(())
    }

    fn fail<T>(&mut self) -> Result<T> {
        self.phase = Phase::Faulted;
        Err(EIO)
    }

    /// Return already-accounted links before another exception is accepted.
    /// Full return rings preserve the precise unpublished prefix.
    pub(crate) fn flush(&mut self, access: &mut impl Io, work: &mut u32) -> Result<bool> {
        if self.phase == Phase::Faulted {
            return Err(EIO);
        }
        if self.growth.is_some() {
            return Ok(false);
        }
        loop {
            if !self.returns.pending() {
                if self.phase != Phase::Returning {
                    return Ok(true);
                }
                let chain = self.chain.as_mut().ok_or(EIO)?;
                if self.returns.fill(chain).map_err(|_| EIO)? == 0 {
                    self.returns
                        .finish(&mut self.chain, &mut self.spare)
                        .map_err(|_| EIO)?;
                    self.phase = Phase::Reading;
                    return Ok(true);
                }
            }
            if *work == 0 {
                return Ok(false);
            }
            let run = self.returns.run().map_err(|_| EIO)?.ok_or(EIO)?;
            let records = self.returns.records(&run).map_err(|_| EIO)?;
            let count = records
                .len()
                .min(usize::try_from(*work).map_err(|_| EOVERFLOW)?);
            let report = access.publish(&run, &mut records[..count])?;
            *work = work.checked_sub(report.posted).ok_or(EIO)?;
            match report.stop {
                None if report.posted != 0 => {}
                Some(ReturnStop::Invalid(rx_link::Error::RingFull)) => return Ok(false),
                Some(ReturnStop::Write(_)) => return Err(EIO), // retry retains the same requests
                _ => return self.fail(),
            }
        }
    }

    pub(crate) fn handle(
        &mut self,
        group: &Routing,
        input: &mut Option<Exception>,
        budget: &mut Budget,
        access: &mut impl Io,
        work: &mut u32,
    ) -> Result {
        if self.phase == Phase::Faulted || self.phase == Phase::Returning || self.returns.pending()
        {
            return Err(EIO);
        }
        if self.chain.is_none() {
            match input.take().ok_or(EIO)? {
                Exception::Packet(record) => return Self::direct(record, input, budget, access),
                Exception::Link(arrival) => match Chain::new(&mut self.spare, arrival) {
                    Ok(chain) => self.chain = Some(chain),
                    Err((_, arrival)) => {
                        *input = Some(Exception::Link(arrival));
                        return self.fail();
                    }
                },
            }
        }
        if self.phase == Phase::Reading && !self.traverse(access, work)? {
            return Ok(());
        }
        if self.phase == Phase::Ready {
            self.drain(group, budget, access)?;
        }
        Ok(())
    }

    fn direct(
        record: RxRecord,
        input: &mut Option<Exception>,
        budget: &mut Budget,
        access: &mut impl Io,
    ) -> Result {
        // Original exception path counts actual reaped buffers, not the
        // normal REO continuation flag. A direct unassociated-client
        // exception is dropped without reading the CPU payload.
        let owner = match record {
            RxRecord::Packet(packet) => {
                let origin = packet.origin();
                let rx = match access.claims(origin) {
                    Ok(rx) => rx,
                    Err(error) => {
                        *input = Some(Exception::Packet(RxRecord::Packet(packet)));
                        return Err(error);
                    }
                };
                rx.claim(packet).ok()
            }
            RxRecord::Invalid(_) => None,
        };
        if let Some(owner) = owner {
            budget.record_exception(&[Some(owner)]).map_err(|_| EIO)?;
        } else {
            budget.record_invalid(None).map_err(|_| EIO)?;
            access.invalid();
        }
        Ok(())
    }

    fn traverse(&mut self, access: &mut impl Io, work: &mut u32) -> Result<bool> {
        let origin = self.chain.as_ref().ok_or(EIO)?.origin();
        access.with_idle(origin, |idle| {
            let chain = self.chain.as_mut().ok_or(EIO)?;
            let limit = idle.initialized().capacity();
            while *work != 0 {
                if chain.len() >= limit {
                    return self.fail();
                }
                if chain.len() == chain.capacity() {
                    self.growth =
                        Some(Growth::Links(chain.capacity().saturating_mul(2).min(limit)));
                    return Ok(false);
                }
                *work -= 1;
                match idle.advance(chain) {
                    Ok(true) => {
                        self.phase = Phase::Ready;
                        return Ok(true);
                    }
                    Ok(false) => {}
                    Err(rx_link::StepError::Read(_)) => return Err(EIO),
                    Err(rx_link::StepError::Chain(_)) => return self.fail(),
                }
            }
            Ok(false)
        })
    }

    fn drain(&mut self, group: &Routing, budget: &mut Budget, access: &mut impl Io) -> Result {
        let chain = self.chain.as_mut().ok_or(EIO)?;
        let origin = chain.origin();
        let count = chain.packet_count().map_err(|_| EIO)?;
        let member = group.member(origin.device).ok_or(EINVAL)?;
        if member.directory.boot() != origin.boot {
            return self.fail();
        }
        let limit = member.directory.pages().len() * usize::from(SPT_ENTRIES);
        if count > limit {
            return self.fail();
        }
        if count > self.packets.len() {
            self.growth = Some(Growth::Packets(count.next_power_of_two().min(limit)));
            return Ok(());
        }
        let disposition = chain.disposition().map_err(|_| EIO)?;
        let rx = access.claims(origin)?;
        // One exclusive pool transaction preflights every child and
        // duplicate cookie before claiming any. No refill interleaves.
        if rx
            .with(|slots| {
                chain.claim_packets(
                    group,
                    slots,
                    self.cookies.as_mut_slice(),
                    self.packets.as_mut_slice(),
                )
            })?
            .is_err()
        {
            return self.fail();
        }
        if budget
            .record_exception(&self.packets.as_slice()[..count])
            .is_err()
        {
            return self.fail();
        }
        match disposition {
            Disposition::Drop => {
                self.packets.as_mut_slice()[..count].fill_with(|| None);
                self.phase = Phase::Returning;
            }
            Disposition::Fragment => {
                let link = chain.take_fragment().map_err(|_| EIO)?;
                let packet = self.packets.as_mut_slice()[0].take().ok_or(EIO)?;
                let idle = match packets::Rx::sync(packet) {
                    Ok(buffer) => access.fragment(rx_fragment::Input { link, buffer }),
                    Err(_) => {
                        access.invalid();
                        Some(link.return_idle())
                    }
                };
                Chain::recycle(&mut self.chain, &mut self.spare).map_err(|_| EIO)?;
                self.phase = Phase::Reading;
                if let Some(idle) = idle {
                    self.returns.fragment(&mut Some(idle)).map_err(|_| EIO)?;
                }
            }
        }
        Ok(())
    }
}
