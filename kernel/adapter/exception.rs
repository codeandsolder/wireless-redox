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
    platform_lifecycle::Quiesced,
    ring_io,
    rx_exception::{self, Returns},
    rx_fragment,
    rx_link::{self, Chain, Disposition, Held, ReturnRequest, ReturnStop},
    rx_owner::{self, Reaped},
    rx_poll::Budget,
    rx_route::{LINKS, Origin},
    srng,
    transport::BootIdentity,
};

const INITIAL_LINKS: usize = 32;
const RETURN_BATCH: usize = 32;

pub struct LinkReturnRing {
    boot: BootIdentity,
    ring: Option<srng::Source<ce::Source>>,
}

impl LinkReturnRing {
    pub fn bind(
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

    fn publish(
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

    pub fn release(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.boot) {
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
pub trait Sink {
    fn fragment(&mut self, input: rx_fragment::Input<RxPacket>) -> Option<ReturnRequest>;
    fn invalid(&mut self);
}

pub struct Access<'a, S> {
    pub rx: &'a mut [Option<packets::Rx>; LINKS],
    pub idle: &'a mut [Option<ce::IdleBanks>; LINKS],
    pub returns: &'a mut [Option<LinkReturnRing>; LINKS],
    pub sink: &'a mut S,
}

impl<S> Access<'_, S> {
    fn rx(&mut self, origin: Origin) -> Result<&mut packets::Rx> {
        let rx = self
            .rx
            .get_mut(usize::from(origin.device))
            .and_then(Option::as_mut)
            .ok_or(EINVAL)?;
        if rx.boot() != origin.boot {
            return Err(EINVAL);
        }
        Ok(rx)
    }

    fn idle(&mut self, origin: Origin) -> Result<&mut ce::IdleBanks> {
        let idle = self
            .idle
            .get_mut(usize::from(origin.device))
            .and_then(Option::as_mut)
            .ok_or(EINVAL)?;
        if idle.initialized().boot() != origin.boot {
            return Err(EINVAL);
        }
        Ok(idle)
    }

    fn publish(
        &mut self,
        run: &rx_exception::Run,
        requests: &mut [Option<ReturnRequest>],
    ) -> Result<rx_link::ReturnReport<ring_io::Error<Error>>> {
        let index = usize::from(run.origin.device);
        let ring = self
            .returns
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(EINVAL)?;
        let idle = self
            .idle
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(EINVAL)?;
        ring.publish(idle, run.origin, run.bank, requests)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Growth {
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

pub struct Handler {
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
    pub fn new() -> Result<Self> {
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

    pub const fn growth(&self) -> Option<Growth> {
        self.growth
    }

    /// Called only from process context, serialized with polling.
    pub fn grow(&mut self) -> Result {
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

    pub fn pending(&self) -> bool {
        self.chain.is_some() || self.returns.pending()
    }

    /// The caller has established the complete group fence. Native idle
    /// bank and RX pool retirement invalidates every surviving identity.
    pub fn retire(&mut self) {
        self.chain = None;
        self.spare = None;
        self.packets.as_mut_slice().fill_with(|| None);
        self.phase = Phase::Faulted;
        self.growth = None;
        // Pending ReturnRequest values contain numeric identities only.
        // They are dropped with this retired Handler, never re-published.
    }

    fn fail<T>(&mut self) -> Result<T> {
        self.phase = Phase::Faulted;
        Err(EIO)
    }

    /// Return already-accounted links before another exception is accepted.
    /// Full return rings preserve the precise unpublished prefix.
    pub fn flush<S: Sink>(&mut self, access: &mut Access<'_, S>, work: &mut u32) -> Result<bool> {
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

    pub fn handle<S: Sink>(
        &mut self,
        group: &Routing,
        input: &mut Option<Exception>,
        budget: &mut Budget,
        access: &mut Access<'_, S>,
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

    fn direct<S: Sink>(
        record: RxRecord,
        input: &mut Option<Exception>,
        budget: &mut Budget,
        access: &mut Access<'_, S>,
    ) -> Result {
        // Original exception path counts actual reaped buffers, not the
        // normal REO continuation flag. A direct unassociated-client
        // exception is dropped without reading the CPU payload.
        let owner = match record {
            RxRecord::Packet(packet) => {
                let origin = packet.origin();
                let rx = match access.rx(origin) {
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
            access.sink.invalid();
        }
        Ok(())
    }

    fn traverse<S>(&mut self, access: &mut Access<'_, S>, work: &mut u32) -> Result<bool> {
        let chain = self.chain.as_mut().ok_or(EIO)?;
        let idle = access.idle(chain.origin())?;
        let limit = idle.initialized().capacity();
        while *work != 0 {
            if chain.len() >= limit {
                return self.fail();
            }
            if chain.len() == chain.capacity() {
                self.growth = Some(Growth::Links(chain.capacity().saturating_mul(2).min(limit)));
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
    }

    fn drain<S: Sink>(
        &mut self,
        group: &Routing,
        budget: &mut Budget,
        access: &mut Access<'_, S>,
    ) -> Result {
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
        let rx = access.rx(origin)?;
        // One exclusive pool transaction preflights every child and
        // duplicate cookie before claiming any. No refill interleaves.
        if chain
            .claim_packets(
                group,
                rx.slots(),
                self.cookies.as_mut_slice(),
                self.packets.as_mut_slice(),
            )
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
                    Ok(buffer) => access.sink.fragment(rx_fragment::Input { link, buffer }),
                    Err(_) => {
                        access.sink.invalid();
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
