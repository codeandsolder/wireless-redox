// SPDX-License-Identifier: GPL-2.0-only
//! Per-station status ownership and one deadline-driven Linux worker.
//!
//! The queue mutex precedes the status mutex during publication. Submission
//! releases the status lock before entering the queue; RX and completion
//! callbacks never acquire the queue lock while holding status state.

use super::{
    irq_lock::flush,
    mt7925::{Fence, monotonic_ms},
    mt7925_mac::{Lease, MacRx, Mapped, Packet, Retained, SubmitFailure, SubmitProblem},
    mt7925_tx::{Completions, Queue, TxService},
    streaming::{CpuPacket, DeviceRef},
};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    time::msecs_to_jiffies,
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_mt7925::{
    mac_rx::{self, Metadata},
    pci::RingKind,
    rx::PacketKind,
    rx_normalize::{self, Context},
};
use wireless_mt7925::{
    mac_tx::Flags,
    mac_txs::{ReportFormat, Status},
    session::Epoch,
    status::{self, Observation, Pool, Station},
    token, tx,
    tx_admission::Authority,
    txfree::{Counters, PairGroup, Record, Release},
};

/// CPU-owned original packet and independent terminal DMA evidence.
pub(crate) struct Retired<T> {
    pub(crate) packet: Packet<T>,
    pub(crate) token: token::Ticket,
    pub(crate) firmware: Release,
}

/// Explicit status evidence for the original MAC accounting owner.
#[derive(Clone, Copy)]
pub(crate) enum Evidence {
    Untracked,
    Tracked(status::Receipt),
}

/// Explicit request for a separate firmware TX status.
pub(crate) enum ReportPolicy {
    /// Original packet does not require separate status.
    Untracked,
    /// Ordinary ACK-eligible data may be sampled without mandatory pressure.
    Sampled,
    /// Original control/management owner requires terminal status.
    Required,
}

/// Platform callbacks run without the data queue or status mutex held.
/// No ACK can be inferred from resource retirement alone.
pub(crate) trait Delivery<T>: Send + Sync + 'static {
    fn complete(&self, packet: Retired<T>, evidence: Evidence);
    fn canceled(&self, packet: Packet<T>);
    /// Physical queue capacity returned independently of terminal status.
    /// Defer this notification; never reenter the shared Core from here.
    fn credit(&self);
    fn record(&self, epoch: Epoch, record: Record);
    fn fault(&self, error: status::Error);
}

struct Slots<T>(KVVec<status::Slot<Retired<T>>>);

impl<T> Slots<T> {
    fn allocate() -> Result<Self> {
        let mut slots = KVVec::with_capacity(status::PID_COUNT, GFP_KERNEL)?;
        for _ in 0..status::PID_COUNT {
            slots.push(status::Slot::vacant(), GFP_KERNEL)?;
        }
        Ok(Self(slots))
    }
}

impl<T> status::Storage for Slots<T> {
    type Owner = Retired<T>;
    fn slots(&self) -> &[status::Slot<Self::Owner>] {
        self.0.as_slice()
    }
    fn slots_mut(&mut self) -> &mut [status::Slot<Self::Owner>] {
        self.0.as_mut_slice()
    }
}

type StationPool<T> = Pool<Slots<T>>;
type Terminal<T> = status::Completion<Retired<T>>;

struct Table<T> {
    stations: KVVec<Option<StationPool<T>>>,
    generations: [u64; status::STATION_COUNT],
    closed: bool,
    armed: bool,
    retained: Retained<T>,
    unattributed_txfree: Counters,
}

impl<T> Table<T> {
    fn allocate() -> Result<Self> {
        let mut stations = KVVec::with_capacity(status::STATION_COUNT, GFP_KERNEL)?;
        for _ in 0..status::STATION_COUNT {
            stations.push(None, GFP_KERNEL)?;
        }
        Ok(Self {
            stations,
            generations: [0; status::STATION_COUNT],
            closed: false,
            armed: false,
            retained: Retained::new(),
            unattributed_txfree: Counters::default(),
        })
    }

    fn close(&mut self) {
        self.closed = true;
        for pool in self.stations.iter_mut().filter_map(Option::as_mut) {
            pool.close();
        }
    }

    fn station(
        &mut self,
        key: Station,
    ) -> core::result::Result<&mut StationPool<T>, status::Error> {
        self.stations
            .as_mut_slice()
            .get_mut(usize::from(key.wlan))
            .and_then(Option::as_mut)
            .filter(|pool| pool.station() == key)
            .ok_or(status::Error::WrongStation)
    }

    fn next_deadline(&self) -> Option<u64> {
        self.stations
            .iter()
            .filter_map(Option::as_ref)
            .filter_map(Pool::next_deadline)
            .min()
    }

    fn expire(&mut self, now: u64) -> Option<Terminal<T>> {
        self.stations
            .iter_mut()
            .filter_map(Option::as_mut)
            .find_map(|pool| pool.expire_one(now))
    }
}

/// Evidence that an individual WCID's firmware and DMA activity and queued
/// RX status are fenced. A station deletion response alone is insufficient.
pub(crate) struct StationFence(Station);

impl StationFence {
    /// # Safety
    /// The caller stopped and synchronized station submissions, retired
    /// all published tokens, removed the station from firmware, and fenced
    /// all earlier station RX/TXS events before reusing the WCID.
    pub(crate) unsafe fn after_platform_fence(station: Station) -> Self {
        Self(station)
    }
}

/// One device's actual status registry and preallocated delayed work.
#[pin_data]
pub(crate) struct StatusService<T: Send + 'static, C: Delivery<T>> {
    epoch: Epoch,
    delivery: C,
    #[pin]
    table: Mutex<Table<T>>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{T: Send + 'static, C: Delivery<T>} HasDelayedWork<StatusService<T, C>> for StatusService<T, C> { self.work }
}

impl<T: Send + 'static, C: Delivery<T>> StatusService<T, C> {
    #[inline(never)]
    pub(crate) fn allocate(epoch: Epoch, delivery: C) -> Result<Arc<Self>> {
        let table = Table::allocate()?;
        Arc::pin_init(
            pin_init!(Self {
                epoch, delivery,
                table <- kernel::new_mutex!(table, "mt7925-status"),
                work <- DelayedWork::new(
                    kernel::c_str!("mt7925-status-work"),
                    kernel::static_lock_class!(),
                    kernel::c_str!("mt7925-status-timer"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) const fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub(crate) fn quiesced(&self, key: Station) -> core::result::Result<(), status::Error> {
        let mut table = self.table.lock();
        if !table.retained.is_empty() {
            return Err(status::Error::Busy);
        }
        table.station(key)?.finish_after_fence()
    }

    /// Install status storage for the exact identity allocated by the
    /// device-wide station registry. No second station serial is minted.
    pub(crate) fn register(&self, key: Station) -> Result {
        if key.epoch != self.epoch || usize::from(key.wlan) >= status::STATION_COUNT {
            return Err(EINVAL);
        }
        let slots = Slots::allocate()?;
        let mut table = self.table.lock();
        if table.closed {
            return Err(ENODEV);
        }
        let index = usize::from(key.wlan);
        if table.stations[index].is_some() || key.incarnation.get() <= table.generations[index] {
            return Err(EBUSY);
        }
        let pool = Pool::new(key, slots).map_err(|_| EINVAL)?;
        table.stations[index] = Some(pool);
        table.generations[index] = key.incarnation.get();
        Ok(())
    }

    /// Called only for a slot reserved from the same interface's client
    /// rotation. Keep the wire PID inventory in place under the RX lock.
    pub(crate) fn reassign_client(&self, key: Station) -> core::result::Result<(), status::Error> {
        let mut table = self.table.lock();
        if table.closed || !table.retained.is_empty() {
            return Err(status::Error::Busy);
        }
        let index = usize::from(key.wlan);
        let pool = table
            .stations
            .as_mut_slice()
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(status::Error::WrongStation)?;
        pool.reassign_client(key)?;
        table.generations[index] = key.incarnation.get();
        Ok(())
    }

    /// Reopen an existing, quiesced status pool after a firmware update.
    pub(crate) fn reopen_station(&self, key: Station) -> core::result::Result<(), status::Error> {
        let mut table = self.table.lock();
        if table.closed {
            return Err(status::Error::Closed);
        }
        table.station(key)?.reopen_quiesced()
    }

    fn admit(
        &self,
        station: Station,
        policy: ReportPolicy,
    ) -> core::result::Result<Lease, status::Error> {
        let mut table = self.table.lock();
        if table.closed {
            return Err(status::Error::Closed);
        }
        let pool = table.station(station)?;
        match policy {
            ReportPolicy::Required => pool.reserve(ReportFormat::Packet).map(Lease::Tracked),
            ReportPolicy::Sampled => {
                match pool.reserve_sample(ReportFormat::Packet, monotonic_ms())? {
                    Some(ticket) => Ok(Lease::Tracked(ticket)),
                    None => pool.admit_untracked().map(Lease::Untracked),
                }
            }
            ReportPolicy::Untracked => pool.admit_untracked().map(Lease::Untracked),
        }
    }

    fn release_packet(
        &self,
        packet: &mut Packet<T>,
        fenced: bool,
    ) -> core::result::Result<(), status::Error> {
        let lease = packet.lease.take().ok_or(status::Error::State)?;
        let result = if lease.station() != packet.station {
            Err((status::Error::WrongStation, lease))
        } else {
            let mut table = self.table.lock();
            match table.station(packet.station) {
                Ok(pool) => match lease {
                    Lease::Tracked(ticket) => {
                        let result = if fenced {
                            pool.cancel_after_fence(ticket)
                        } else {
                            pool.cancel_unpublished(ticket)
                        };
                        result.map_err(|error| (error, Lease::Tracked(ticket)))
                    }
                    Lease::Untracked(lease) => pool
                        .release_untracked(lease)
                        .map_err(|(error, lease)| (error, Lease::Untracked(lease))),
                },
                Err(error) => Err((error, lease)),
            }
        };
        match result {
            Ok(()) => {
                packet.request.pid = u8::from(!packet.request.flags.has(Flags::NO_ACK));
                packet.request.report_format = ReportFormat::Packet;
                Ok(())
            }
            Err((error, lease)) => {
                packet.lease = Some(lease);
                Err(error)
            }
        }
    }

    /// Keep a CPU-only packet and its unresolved lease with the device
    /// status graph. Shut admission before releasing the table lock.
    /// The caller reports the fault outside native publication locks.
    fn retain_failed(&self, packet: Packet<T>) {
        let mut table = self.table.lock();
        table.close();
        table.retained.push(packet);
    }

    pub(crate) fn all_idle(&self) -> bool {
        let table = self.table.lock();
        table.retained.is_empty()
            && table.stations.iter().flatten().all(|pool| {
                let pressure = pool.pressure();
                pressure.live == 0 && pressure.untracked == 0
            })
    }

    pub(crate) fn pressure(
        &self,
        station: Station,
    ) -> core::result::Result<status::Pressure, status::Error> {
        Ok(self.table.lock().station(station)?.pressure())
    }

    /// Snapshot aggregate evidence for the original station incarnation.
    /// The caller can distinguish device-wide unattributed sections from
    /// the station's qualified sections; neither is a lifetime packet count.
    pub(crate) fn txfree_counters(
        &self,
        station: Station,
    ) -> core::result::Result<(Counters, Counters), status::Error> {
        let mut table = self.table.lock();
        let qualified = table.station(station)?.txfree_counters().clone();
        Ok((qualified, table.unattributed_txfree.clone()))
    }

    /// Stop new admission. Resolve staged descriptors before station fence.
    pub(crate) fn close_station(
        &self,
        station: Station,
    ) -> core::result::Result<(), status::Error> {
        self.table.lock().station(station)?.close();
        Ok(())
    }

    /// Close timer and submission admission before joining workers.
    pub(crate) fn close(&self) {
        self.table.lock().close();
    }

    /// Join outside the queue/status locks, from process context.
    pub(crate) fn join(&self) -> Result {
        if !self.table.lock().closed {
            return Err(EINVAL);
        }
        flush(&self.work);
        if self.table.lock().armed {
            return Err(EBUSY);
        }
        Ok(())
    }

    fn deliver(&self, completion: Terminal<T>) {
        let (mut packet, receipt) = completion.into_parts();
        packet.packet.request.pid = 1;
        packet.packet.request.report_format = ReportFormat::Packet;
        self.delivery.complete(packet, Evidence::Tracked(receipt));
    }

    /// Remove one station only after fencing old wire events and retiring
    /// token owners. CPU-only waiters are drained with explicit cancellation.
    pub(crate) fn remove_station(
        &self,
        fence: StationFence,
    ) -> core::result::Result<(), status::Error> {
        let key = fence.0;
        loop {
            let completion = {
                let mut table = self.table.lock();
                if !table.retained.is_empty() {
                    return Err(status::Error::Busy);
                }
                let pool = table.station(key)?;
                match pool.drain_one_after_fence()? {
                    Some(completion) => Some(completion),
                    None => {
                        pool.finish_after_fence()?;
                        table.stations.as_mut_slice()[usize::from(key.wlan)] = None;
                        None
                    }
                }
            };
            let Some(completion) = completion else {
                return Ok(());
            };
            self.deliver(completion);
        }
    }

    /// Device recovery order: close/join this worker and all RX/submission
    /// workers, establish the PCI fence, drain TX tokens, then drain status.
    pub(crate) fn drain_after_fence(
        &self,
        fence: &Fence,
    ) -> core::result::Result<(), status::Error> {
        if fence.epoch() != self.epoch {
            return Err(status::Error::WrongStation);
        }
        {
            let table = self.table.lock();
            if !table.closed || table.armed {
                return Err(status::Error::State);
            }
        }
        // All producers and callbacks have joined, and the PCI fence
        // covers even ambiguous publication. Resolve retained native
        // leases before destroying any station pool. On failure put the
        // original packet back so a failed binding retirement owns it.
        loop {
            let packet = self.table.lock().retained.pop();
            let Some(mut packet) = packet else {
                break;
            };
            if let Err(error) = self.release_packet(&mut packet, true) {
                self.retain_failed(packet);
                return Err(error);
            }
            self.delivery.canceled(packet);
        }
        for index in 0..status::STATION_COUNT {
            let key = self.table.lock().stations.as_slice()[index]
                .as_ref()
                .map(Pool::station);
            if let Some(key) = key {
                // A device fence is stronger than an individual station
                // fence; all token owners must already have been drained.
                self.remove_station(StationFence(key))?;
            }
        }
        Ok(())
    }

    /// RX data and MCU queues may both carry status. Route by WCID only
    /// within this epoch and never hold the registry lock across callbacks.
    pub(crate) fn report(&self, epoch: Epoch, report: Status) {
        let observed = {
            let mut table = self.table.lock();
            if table.closed || epoch != self.epoch {
                return;
            }
            let Some(pool) = table
                .stations
                .as_mut_slice()
                .get_mut(usize::from(report.wlan))
                .and_then(Option::as_mut)
            else {
                return;
            };
            pool.report(epoch, report, monotonic_ms())
        };
        if let Observation::Complete(completion) = observed {
            self.deliver(completion);
        }
    }

    fn arm_timer(this: &Arc<Self>, table: &mut Table<T>, deadline: u64, now: u64) {
        if table.closed || table.armed {
            return;
        }
        table.armed = true;
        // Pending deadlines are at most TIMEOUT_MS away. Saturating
        // conversion is also safe near a monotonic clock wrap boundary.
        let delay = u32::try_from(deadline.saturating_sub(now)).unwrap_or(u32::MAX);
        let _ = workqueue::system().enqueue_delayed(this.clone(), msecs_to_jiffies(delay));
    }

    fn inconsistent(&self, packet: Retired<T>, error: status::Error) {
        self.retain_failed(packet.packet);
        self.delivery.fault(error);
    }

    fn retire(this: &Arc<Self>, mut packet: Retired<T>) {
        let Some(lease) = packet.packet.lease.take() else {
            this.inconsistent(packet, status::Error::State);
            return;
        };
        let station = packet.packet.station;
        let ticket = match lease {
            Lease::Tracked(ticket) => ticket,
            Lease::Untracked(lease) => {
                packet.packet.lease = Some(Lease::Untracked(lease));
                match this.release_packet(&mut packet.packet, false) {
                    Ok(()) => this.delivery.complete(packet, Evidence::Untracked),
                    Err(error) => this.inconsistent(packet, error),
                }
                return;
            }
        };
        if ticket.station() != station {
            packet.packet.lease = Some(Lease::Tracked(ticket));
            this.inconsistent(packet, status::Error::WrongStation);
            return;
        }
        let result = {
            let mut table = this.table.lock();
            let now = monotonic_ms();
            match table.station(station) {
                Ok(pool) => {
                    let result = pool.retire(ticket, packet, now);
                    if matches!(result, Ok(None)) {
                        Self::arm_timer(
                            this,
                            &mut table,
                            now.saturating_add(status::TIMEOUT_MS),
                            now,
                        );
                    }
                    result
                }
                Err(reason) => Err(status::RetireError {
                    reason,
                    owner: packet,
                }),
            }
        };
        match result {
            Ok(Some(completion)) => this.deliver(completion),
            Ok(None) => {}
            Err(failure) => {
                let mut packet = failure.owner;
                packet.packet.lease = Some(Lease::Tracked(ticket));
                this.inconsistent(packet, failure.reason);
            }
        }
    }
}

impl<T: Send + 'static, C: Delivery<T>> WorkItem for StatusService<T, C> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        // One callback is bounded, even if every station times out at once.
        for _ in 0..64 {
            let completion = {
                let mut table = this.table.lock();
                if table.closed {
                    None
                } else {
                    table.expire(monotonic_ms())
                }
            };
            let Some(completion) = completion else {
                break;
            };
            this.deliver(completion);
        }
        let mut table = this.table.lock();
        table.armed = false;
        if !table.closed
            && let Some(deadline) = table.next_deadline()
        {
            Self::arm_timer(&this, &mut table, deadline, monotonic_ms());
        }
    }
}

impl<T> tx::Publication<Mapped<T>, Error> for Table<T> {
    fn validate(&mut self, owner: &Mapped<T>) -> Result {
        let lease = owner.lease().ok_or(EINVAL)?;
        if lease.station() != owner.station() {
            return Err(EINVAL);
        }
        let pool = self.station(owner.station()).map_err(|_| EINVAL)?;
        match lease {
            Lease::Tracked(ticket) => pool.check_prepared(*ticket),
            Lease::Untracked(lease) => pool.check_untracked(lease),
        }
        .map_err(|_| EINVAL)
    }

    fn arm_batch(&mut self) -> Result {
        Ok(())
    }

    fn arm(&mut self, owner: &Mapped<T>) -> Result {
        if let Some(Lease::Tracked(ticket)) = owner.lease() {
            self.station(ticket.station())
                .and_then(|pool| pool.publish(*ticket))
                .map_err(|_| EIO)?;
        }
        Ok(())
    }

    fn rollback(&mut self, owner: &Mapped<T>) -> Result {
        if let Some(Lease::Tracked(ticket)) = owner.lease() {
            self.station(ticket.station())
                .and_then(|pool| pool.unpublish(*ticket))
                .map_err(|_| EIO)?;
        }
        Ok(())
    }
}

struct CheckedPublication<'a, T, U> {
    table: &'a mut Table<T>,
    upper: &'a mut U,
}
impl<T, U: tx::Publication<Mapped<T>, Error>> tx::Publication<Mapped<T>, Error>
    for CheckedPublication<'_, T, U>
{
    fn validate(&mut self, owner: &Mapped<T>) -> Result {
        self.table.validate(owner)?;
        self.upper.validate(owner)
    }
    fn arm_batch(&mut self) -> Result {
        self.upper.arm_batch()
    }
    fn arm(&mut self, owner: &Mapped<T>) -> Result {
        self.table.arm(owner)?;
        self.upper.arm(owner)
    }
    fn rollback(&mut self, owner: &Mapped<T>) -> Result {
        self.table.rollback(owner)?;
        self.upper.rollback(owner)
    }
}

impl<T: Send + 'static, C: Delivery<T>> Completions<Mapped<T>> for Arc<StatusService<T, C>> {
    fn publish(
        &self,
        queue: &mut Queue<Mapped<T>>,
        publication: &mut impl tx::Publication<Mapped<T>, Error>,
    ) -> core::result::Result<usize, tx::Error<Error>> {
        // The data queue mutex already excludes staging/reaping. Hold
        // status serialization across the actual producer update so RX
        // cannot observe a prepared or rolled-back PID as published.
        let mut table = self.table.lock();
        if table.closed {
            return Err(tx::Error::Publication(ENODEV));
        }
        queue.publish(&mut CheckedPublication {
            table: &mut *table,
            upper: publication,
        })
    }

    fn complete(&self, completion: token::Completion<Mapped<T>>) {
        StatusService::retire(
            self,
            Retired {
                packet: completion.owner.into_packet(),
                token: completion.ticket,
                firmware: completion.firmware,
            },
        );
    }

    fn credit(&self) {
        self.delivery.credit();
    }

    fn pair_station(&self, owner: &Mapped<T>, wlan: u16) -> Option<Station> {
        owner.authority()?.pair_station(wlan)
    }

    fn record_pair(&self, epoch: Epoch, group: &PairGroup) {
        if epoch != self.epoch || group.counters().groups == 0 {
            return;
        }
        let mut table = self.table.lock();
        if let Some(station) = group.station()
            && let Ok(pool) = table.station(station)
            && pool.record_txfree(group).is_ok()
        {
            return;
        }
        table.unattributed_txfree.merge(group.counters());
    }

    fn record(&self, epoch: Epoch, record: Record) {
        self.delivery.record(epoch, record);
    }

    fn canceled(&self, owner: Mapped<T>) {
        let mut packet = owner.into_packet();
        if let Err(error) = self.release_packet(&mut packet, true) {
            self.retain_failed(packet);
            self.delivery.fault(error);
        } else {
            self.delivery.canceled(packet);
        }
    }
}

impl<T: Send + 'static, C: Delivery<T>> TxService<Mapped<T>, Arc<StatusService<T, C>>> {
    /// Assign a host PID before mapping. A failed stage restores the CPU
    /// packet and its never-published reservation; ambiguous ownership
    /// remains with the queue for fenced recovery.
    #[inline(never)]
    pub(super) fn stage_mac(
        &self,
        device: &DeviceRef,
        mut packet: Packet<T>,
        policy: ReportPolicy,
        authority: &Authority,
    ) -> core::result::Result<token::Ticket, SubmitFailure<T>> {
        if packet.lease.is_some() {
            self.completions().retain_failed(packet);
            return Err(SubmitFailure {
                problem: SubmitProblem::StatusCleanup(status::Error::State),
                packet: None,
            });
        }
        if packet.station.wlan != packet.request.wlan
            || !matches!(policy, ReportPolicy::Untracked) && packet.request.flags.has(Flags::NO_ACK)
        {
            return Err(SubmitFailure {
                problem: SubmitProblem::Status(status::Error::State),
                packet: Some(packet),
            });
        }
        let lease = match self.completions().admit(packet.station, policy) {
            Ok(lease) => lease,
            Err(error) => {
                return Err(SubmitFailure {
                    problem: SubmitProblem::Status(error),
                    packet: Some(packet),
                });
            }
        };
        (packet.request.pid, packet.request.report_format) = match &lease {
            Lease::Tracked(ticket) => (ticket.pid(), ticket.format()),
            Lease::Untracked(_) => (
                u8::from(!packet.request.flags.has(Flags::NO_ACK)),
                ReportFormat::Packet,
            ),
        };
        packet.lease = Some(lease);
        match self.stage_packet(device, packet, authority) {
            Ok(token) => Ok(token),
            Err(mut failure) => {
                if let Some(mut packet) = failure.packet.take() {
                    if let Err(error) = self.completions().release_packet(&mut packet, false) {
                        self.completions().retain_failed(packet);
                        failure.problem = SubmitProblem::StatusCleanup(error);
                    } else {
                        failure.packet = Some(packet);
                    }
                }
                Err(failure)
            }
        }
    }

    /// Report a failed PID cleanup outside the higher-level TX locks.
    pub(super) fn report_cleanup_fault(&self, error: status::Error) {
        self.completions().delivery.fault(error);
    }

    /// Cancel the most recent staged packet before any producer update.
    /// Return the original CPU skb and release its never-published PID.
    pub(crate) fn cancel_staged(
        &self,
    ) -> core::result::Result<Option<Packet<T>>, SubmitFailure<T>> {
        let owner = self.cancel_prepared().map_err(|error| SubmitFailure {
            problem: SubmitProblem::Queue(error),
            packet: None,
        })?;
        let Some(owner) = owner else {
            return Ok(None);
        };
        let mut packet = owner.into_packet();
        if let Err(error) = self.completions().release_packet(&mut packet, false) {
            self.completions().retain_failed(packet);
            self.completions().delivery.fault(error);
            return Err(SubmitFailure {
                problem: SubmitProblem::StatusCleanup(error),
                packet: None,
            });
        }
        Ok(Some(packet))
    }
}

/// Wrap a native RX MAC consumer with the same status service that owns
/// the data TX completions. Rate/ACK accounting is delivered only once.
pub(crate) struct RxStatus<T: Send + 'static, C: Delivery<T>, M> {
    pub(crate) status: Arc<StatusService<T, C>>,
    pub(crate) mac: M,
}

impl<T: Send + 'static, C: Delivery<T>, M: MacRx> MacRx for RxStatus<T, C, M> {
    fn discontinuity(&mut self, epoch: Epoch) {
        self.mac.discontinuity(epoch);
    }

    fn reverse_context(&mut self, epoch: Epoch, metadata: &Metadata) -> Option<Context> {
        self.mac.reverse_context(epoch, metadata)
    }

    fn data(
        &mut self,
        epoch: Epoch,
        kind: RingKind,
        frame: rx_normalize::Frame<'_, '_, CpuPacket>,
    ) -> Result {
        self.mac.data(epoch, kind, frame)
    }

    fn status(&mut self, epoch: Epoch, report: Status) -> Result {
        self.status.report(epoch, report);
        Ok(())
    }

    fn malformed(&mut self, epoch: Epoch, packet: PacketKind, error: mac_rx::Error) {
        self.mac.malformed(epoch, packet, error);
    }
}
