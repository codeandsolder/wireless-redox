// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave7 AP host-MLME subscriptions and management WMI ownership.

#[path = "management/observations.rs"]
mod observations;

use core::{convert::Infallible, num::NonZeroU64};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_ath12k::{
    htc_ingress::{Delivery, Event},
    mgmt_tx::{self, Identity, Status},
    peer::Single,
    transport::{BootIdentity, Radio},
    wmi_mgmt::Metadata,
};
use wireless_cfg80211::{
    dispatch::{
        self, Socket, Target,
        management::{Registration, Subtype, Types},
        operations::FrameTx,
        replies,
    },
    inventory::{InterfaceId, Registry, WiphyId, capability::Role},
    runtime::{
        management::{BeaconReceivers, Registrations, Slot},
        production::Response,
    },
};
use wireless_ieee80211::{fifo::Fifo, frame::Frame, management::Header, scatter::Span};

use self::observations::Observations;
pub(in super::super) use self::observations::Stage;
use super::{DResult, Device, Global, Published};
use crate::{
    genl::{self, Net},
    hif_start::{self, Runtime},
    htc,
    production_core::Core,
    streaming::CpuPacket,
    wave7_protocol::Protocol,
    wireless_core::Arena,
    wlfw_group::Group,
};

/// Legacy AP host-MLME subtypes implemented by AP RX and WMI TX.
pub(super) const AP_TYPES: Types = Types {
    tx: (1 << 1) | (1 << 3) | (1 << 5) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14),
    rx: (1 << 0) | (1 << 2) | (1 << 4) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13),
};

const SUBSCRIPTIONS_PER_AP: usize = 32;
const BEACON_SUBSCRIPTIONS: usize = 8;
const MAX_MATCH: usize = 256;
const MAX_FRAME: usize = 4096;
const RX_QUEUE: usize = 64;
const STATUS_DELAY_MS: u64 = 5_000;
const BA_COMMAND_RETRY_MS: u64 = 5_000;
const BA_TX_PUBLICATION_MS: u64 = 5_000;

/// The serial doubles as cookie for acknowledged TX.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Ticket {
    serial: NonZeroU64,
    target: Target,
    cookie: Option<NonZeroU64>,
}

struct Flight {
    ticket: Ticket,
    issuer: Socket,
    issuer_closed: bool,
    /// Set before the CE doorbell, allowing an immediate WMI completion.
    original: Option<Identity>,
    deadline_ms: Option<u64>,
    net: Net,
    terminal: bool,
    uncertain: Option<KBox<wmi::Tx>>,
}

/// One radio-wide BA negotiation. The pause and original peer owner remain
/// retained until REO status and, when needed, the guarded WMI reply receipt.
struct BaFlow {
    interface: InterfaceId,
    peer: Single,
    /// Dropped only after REO completion and any terminal reply receipt.
    _pause: super::rx::Pause,
    stage: BaStage,
    // Bound a stalled command worker or full ring while RX remains paused.
    command_retry_deadline_ms: Option<u64>,
}

impl BaFlow {
    fn retry_command(&mut self) -> DResult<BaStep> {
        let now = crate::monitor_control::now_ms();
        let deadline = self
            .command_retry_deadline_ms
            .get_or_insert_with(|| now.saturating_add(BA_COMMAND_RETRY_MS));
        if now >= *deadline {
            return Err(platform(ETIMEDOUT));
        }
        Ok(BaStep::Wait)
    }
}

enum BaStep {
    Done,
    Continue,
    Wait,
}

enum BaStage {
    Request(crate::wave7_control::ba::QualifiedAction),
    Pending(Option<crate::wave7_control::ba::Pending>),
    Reply(crate::wave7_control::ba::Reply),
    Tx {
        original: crate::wave7_control::management::Tx,
        publish_deadline_ms: Option<u64>,
    },
}

pub(super) struct State {
    subscriptions: Arena<Slot<Arena<u8>>>,
    beacons: [Option<Socket>; BEACON_SUBSCRIPTIONS],
    flights: Arena<Option<Flight>>,
    next: Option<NonZeroU64>,
    ba: Option<BaFlow>,
}

impl State {
    pub(super) fn allocate(interfaces: usize) -> Result<KBox<Self>> {
        let count = interfaces
            .checked_mul(SUBSCRIPTIONS_PER_AP)
            .ok_or(EOVERFLOW)?;
        Ok(KBox::new(
            Self {
                subscriptions: Arena::allocate(count, || Slot::EMPTY)?,
                beacons: [None; BEACON_SUBSCRIPTIONS],
                flights: Arena::allocate(mgmt_tx::MAX_PENDING, || None)?,
                next: Some(NonZeroU64::MIN),
                ba: None,
            },
            GFP_KERNEL,
        )?)
    }

    fn subscriptions(&mut self) -> Registrations<'_, Arena<u8>> {
        Registrations::new(&mut self.subscriptions)
    }

    pub(super) fn subscribe_beacons(&mut self, socket: Socket) -> DResult<()> {
        BeaconReceivers::new(&mut self.beacons).register(socket)
    }

    pub(super) fn subscribe(
        &mut self,
        target: Target,
        socket: Socket,
        registration: Registration<&[u8]>,
    ) -> DResult<()> {
        if target.interface.spec.role != Role::Ap || registration.prefix.len() > MAX_MATCH {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        let prefix = Arena::copy_from(registration.prefix).map_err(platform)?;
        self.subscriptions().register_frame(
            target.id(),
            socket,
            Registration {
                subtype: registration.subtype,
                prefix,
            },
        )
    }

    pub(super) fn subscribe_unexpected(&mut self, target: Target, socket: Socket) -> DResult<()> {
        if target.interface.spec.role != Role::Ap {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        self.subscriptions()
            .register_unexpected(target.id(), socket)
    }

    pub(super) fn close_socket(&mut self, socket: Socket) {
        self.subscriptions().close_socket(socket);
        BeaconReceivers::new(&mut self.beacons).close_socket(socket);
        for flight in self
            .flights
            .iter_mut()
            .flatten()
            .filter(|flight| flight.issuer == socket)
        {
            flight.issuer_closed = true;
        }
    }

    pub(super) fn close_interface(&mut self, id: InterfaceId) {
        self.subscriptions().close_interface(id);
    }

    pub(super) fn close_all(&mut self) {
        self.subscriptions.fill_with(|| Slot::EMPTY);
        self.beacons.fill(None);
        for flight in self.flights.iter_mut().flatten() {
            flight.issuer_closed = true;
        }
    }

    pub(super) fn drained(&self) -> bool {
        self.flights.iter().all(Option::is_none) && self.ba.is_none()
    }

    fn queue_ba(
        &mut self,
        interface: InterfaceId,
        action: super::super::wave7_control::ba::QualifiedAction,
        pause: super::rx::Pause,
    ) -> DResult<()> {
        if self.ba.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        self.ba = Some(BaFlow {
            interface,
            peer: action.peer(),
            _pause: pause,
            stage: BaStage::Request(action),
            command_retry_deadline_ms: None,
        });
        Ok(())
    }

    pub(super) fn has_ba(&self) -> bool {
        self.ba.is_some()
    }

    fn complete_ba(&mut self, retired: &htc::management::Retired) -> bool {
        let complete = match self.ba.as_mut().map(|flow| &mut flow.stage) {
            Some(BaStage::Tx { original, .. }) => original.complete(retired),
            _ => false,
        };
        if complete {
            self.ba = None;
        }
        complete
    }

    pub(super) fn flight_pending(&self, id: InterfaceId) -> bool {
        self.flights
            .iter()
            .flatten()
            .any(|entry| entry.ticket.target.id() == id)
            || self.ba.as_ref().is_some_and(|flow| flow.interface == id)
    }

    fn reserve(
        &mut self,
        net: Net,
        target: Target,
        issuer: Socket,
        no_ack: bool,
    ) -> DResult<Ticket> {
        let slot = self
            .flights
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(dispatch::Error::NO_SPACE)?;
        let serial = self.next.ok_or(dispatch::Error::NO_SPACE)?;
        self.next = serial.checked_add(1);
        let ticket = Ticket {
            serial,
            target,
            cookie: (!no_ack).then_some(serial),
        };
        *slot = Some(Flight {
            ticket,
            issuer,
            issuer_closed: false,
            original: None,
            deadline_ms: None,
            net,
            terminal: false,
            uncertain: None,
        });
        Ok(ticket)
    }

    fn send_allowed(&self, ticket: Ticket) -> bool {
        self.flights
            .iter()
            .flatten()
            .any(|flight| flight.ticket == ticket && !flight.issuer_closed)
    }

    fn record_identity(&mut self, ticket: Ticket, original: Identity) -> DResult<()> {
        let flight = self
            .flights
            .iter_mut()
            .flatten()
            .find(|flight| flight.ticket == ticket)
            .ok_or(dispatch::Error::STALE)?;
        if flight.original.is_some() {
            return Err(dispatch::Error::PROTOCOL);
        }
        flight.original = Some(original);
        flight.deadline_ms = Some(crate::monitor_control::now_ms().saturating_add(STATUS_DELAY_MS));
        Ok(())
    }

    fn cancel(&mut self, ticket: Ticket) -> DResult<()> {
        self.take(|flight| flight.ticket == ticket && flight.uncertain.is_none())
            .map(drop)
    }

    fn begin_completion(&mut self, retired: &htc::management::Retired) -> DResult<(Ticket, Net)> {
        let flight = self
            .flights
            .iter_mut()
            .flatten()
            .find(|flight| {
                !flight.terminal
                    && flight.original == Some(retired.identity)
                    && flight.ticket.cookie == retired.original.cookie
            })
            .ok_or(dispatch::Error::STALE)?;
        flight.deadline_ms = None;
        flight.terminal = true;
        if flight
            .uncertain
            .as_mut()
            .is_some_and(|tx| tx.complete(retired))
        {
            flight.uncertain = None;
        }
        let ticket = if flight.uncertain.is_some() {
            Ticket {
                cookie: None,
                ..flight.ticket
            }
        } else {
            flight.ticket
        };
        Ok((ticket, flight.net.clone()))
    }

    fn finish_completion(&mut self, ticket: Ticket) -> DResult<()> {
        let flight = self
            .flights
            .iter_mut()
            .find(|slot| {
                slot.as_ref().is_some_and(|flight| {
                    flight.ticket.serial == ticket.serial
                        && flight.ticket.target == ticket.target
                        && flight.terminal
                })
            })
            .ok_or(dispatch::Error::STALE)?;
        if flight
            .as_ref()
            .is_some_and(|flight| flight.uncertain.is_none())
        {
            *flight = None;
        }
        Ok(())
    }

    pub(super) fn retire_fenced(&mut self) -> Result {
        // The terminal worker has already joined lower receipts. Only an
        // uncertain upper command mapping can remain through this fence.
        for flight in self.flights.iter_mut() {
            if flight
                .as_ref()
                .is_some_and(|owner| owner.uncertain.is_some())
            {
                *flight = None;
            }
        }
        if !self.drained() {
            return Err(EBUSY);
        }
        Ok(())
    }

    fn retain_uncertain(
        &mut self,
        ticket: Ticket,
        tx: KBox<wmi::Tx>,
    ) -> core::result::Result<(), KBox<wmi::Tx>> {
        let Some(flight) = self
            .flights
            .iter_mut()
            .flatten()
            .find(|flight| flight.ticket == ticket)
        else {
            return Err(tx);
        };
        flight.original = tx.pending_identity().or(flight.original);
        flight.uncertain = Some(tx);
        Ok(())
    }

    fn take(&mut self, matches: impl Fn(&Flight) -> bool) -> DResult<Flight> {
        self.flights
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(&matches))
            .and_then(Option::take)
            .ok_or(dispatch::Error::STALE)
    }

    fn next_deadline(&mut self, now: u64) -> (Option<Identity>, Option<u64>) {
        let next = self
            .flights
            .iter_mut()
            .flatten()
            .filter_map(|flight| {
                Some((
                    flight.deadline_ms?,
                    flight.original?,
                    &mut flight.deadline_ms,
                ))
            })
            .min_by_key(|(deadline, _, _)| *deadline);
        match next {
            Some((deadline, original, pending)) if deadline <= now => {
                *pending = None;
                (Some(original), None)
            }
            Some((deadline, _, _)) => (None, Some(deadline - now)),
            None => (None, None),
        }
    }
}

fn platform(error: Error) -> dispatch::Error {
    dispatch::Error::platform(error.to_errno())
}

enum Reception {
    Management {
        delivery: Delivery<CpuPacket>,
        epoch: Option<super::rx::Epoch>,
    },
    Unexpected {
        interface: InterfaceId,
        source: [u8; 6],
        kind: replies::UnexpectedKind,
    },
}

struct Queues {
    rx: Fifo<Reception, Arena<Option<Reception>>>,
    retired: Fifo<htc::management::Retired, Arena<Option<htc::management::Retired>>>,
    flush_at: Option<u64>,
    ba_ready: bool,
    orphan: Option<KBox<wmi::Tx>>,
    sealed: bool,
}

enum Job {
    Receive(Reception),
    Retired(htc::management::Retired),
    Discard(Reception),
}

#[pin_data]
pub(in super::super) struct Route {
    core: Core<Published, Device, Global>,
    id: WiphyId,
    boot: BootIdentity,
    publisher: genl::Publisher,
    hif: hif_start::Owner<Protocol>,
    group: Group,
    observations: Observations,
    #[pin]
    queues: Mutex<Queues>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl HasDelayedWork<Route> for Route { self.work }
}

impl Route {
    pub(in super::super) fn allocate(
        core: Core<Published, Device, Global>,
        id: WiphyId,
        publisher: genl::Publisher,
        hif: hif_start::Owner<Protocol>,
        group: Group,
        observe_ap: bool,
    ) -> Result<Arc<Self>> {
        let boot = hif.boot();
        let queues = Queues {
            rx: Fifo::new(Arena::allocate(RX_QUEUE, || None)?).map_err(|_| EINVAL)?,
            retired: Fifo::new(Arena::allocate(mgmt_tx::MAX_PENDING, || None)?)
                .map_err(|_| EINVAL)?,
            flush_at: None,
            ba_ready: false,
            orphan: None,
            sealed: false,
        };
        Arc::pin_init(
            pin_init!(Self {
                core, id, boot, publisher, hif, group,
                observations: Observations::new(observe_ap),
                queues <- kernel::new_mutex!(queues, "wave7-management-queues"),
                work <- DelayedWork::new(kernel::c_str!("wave7-management"),
                    kernel::static_lock_class!(), kernel::c_str!("wave7-management-delay"),
                    kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    pub(in super::super) fn observe(&self, stage: Stage) {
        if self.observations.first(stage) {
            // Stages concern the configured radio as a whole; concurrent
            // RX, TX and station callers do not share a peer or frame ID.
            pr_info!("Wave7 AP MLME stage={:?}\n", stage);
        }
    }

    /// The original receive owner crosses the firmware callback without
    /// acquiring the HIF mutex or invoking netlink in the IRQ-facing path.
    pub(in super::super) fn receive(
        this: &Arc<Self>,
        delivery: Delivery<CpuPacket>,
        epoch: Option<super::rx::Epoch>,
    ) {
        Self::enqueue_rx(this, Reception::Management { delivery, epoch });
    }

    /// Queue the exact AP and transmitter selected by the receive owner.
    /// Call from its process-context handoff after physical classification.
    pub(in super::super) fn unexpected(
        this: &Arc<Self>,
        interface: InterfaceId,
        source: [u8; 6],
        kind: replies::UnexpectedKind,
    ) {
        Self::enqueue_rx(
            this,
            Reception::Unexpected {
                interface,
                source,
                kind,
            },
        );
    }

    fn enqueue_rx(this: &Arc<Self>, frame: Reception) {
        let mut queues = this.queues.lock();
        if queues.sealed {
            return;
        }
        let management = matches!(frame, Reception::Management { .. });
        if queues.rx.push(frame).is_ok() {
            crate::irq_lock::reschedule(this.clone(), 0);
        } else if management {
            drop(queues);
            this.observe(Stage::ManagementRxQueueFull);
        }
    }

    /// An REO command completed while a Block Ack exchange was in progress.
    /// Preserve the wakeup across the worker's final timer selection.
    pub(super) fn ba_ready(this: &Arc<Self>) {
        let mut queues = this.queues.lock();
        if !queues.sealed && !queues.ba_ready {
            queues.ba_ready = true;
            crate::irq_lock::reschedule(this.clone(), 0);
        }
    }

    /// A handoff or a real completion can advance the next cache deadline.
    /// The same lock protects the worker's final timer selection.
    pub(super) fn flush_ready(this: &Arc<Self>) {
        let mut queues = this.queues.lock();
        if !queues.sealed && queues.flush_at != Some(0) {
            queues.flush_at = Some(0);
            crate::irq_lock::reschedule(this.clone(), 0);
        }
    }

    /// Terminal capacity equals the bounded original flight table.
    pub(in super::super) fn retire(this: &Arc<Self>, retired: htc::management::Retired) -> Result {
        let mut queues = this.queues.lock();
        if queues.sealed {
            return Err(ENODEV);
        }
        queues.retired.push(retired).map_err(|_| ENOSPC)?;
        crate::irq_lock::reschedule(this.clone(), 0);
        Ok(())
    }

    pub(in super::super) fn seal_join(this: &Arc<Self>) -> Result {
        {
            this.queues.lock().sealed = true;
            crate::irq_lock::reschedule(this.clone(), 0);
        }
        crate::irq_lock::flush(&this.work);
        let orphan = {
            let mut queues = this.queues.lock();
            if !queues.rx.is_empty() || !queues.retired.is_empty() {
                return Err(EBUSY);
            }
            queues.orphan.take()
        };
        // Member calls this only after the exact physical DMA fence.
        drop(orphan);
        Ok(())
    }

    fn next_job(&self) -> Option<Job> {
        let mut queues = self.queues.lock();
        if let Some(retired) = queues.retired.pop() {
            return Some(Job::Retired(retired));
        }
        if queues.sealed {
            return queues.rx.pop().map(Job::Discard);
        }
        queues.rx.pop().map(Job::Receive)
    }

    fn with_admission<T>(
        &self,
        operation: impl FnOnce(Runtime<'_, Protocol>) -> DResult<T>,
    ) -> DResult<Option<T>> {
        // Request rejection is local. The paired gate treats an error in its
        // outer result as loss of the original group's physical ownership.
        self.group
            .runtime(self.boot, || {
                Ok::<_, Infallible>(
                    self.hif
                        .with_runtime(|runtime| Ok(operation(runtime)))
                        .map_err(platform)
                        .and_then(core::convert::identity),
                )
            })
            .map_err(platform)?
            .unwrap_or_else(|never| match never {})
            .transpose()
    }

    fn process_rx(
        &self,
        delivery: &Delivery<CpuPacket>,
        epoch: Option<super::rx::Epoch>,
    ) -> DResult<()> {
        let Event::ManagementRx {
            radio,
            metadata,
            frame,
            ..
        } = delivery.event()
        else {
            return Err(dispatch::Error::PROTOCOL);
        };
        let frame = frame
            .bytes(delivery.owner().as_ref())
            .ok_or(dispatch::Error::PROTOCOL)?;
        if frame.len() > MAX_FRAME {
            return Ok(());
        }
        let parsed = Frame::parse(frame).map_err(|_| dispatch::Error::PROTOCOL)?;
        let delivered = match Subtype::from_frame(parsed) {
            Some(subtype) if subtype.in_mask(1 << 8) => {
                return self.process_beacon(radio, metadata, frame);
            }
            Some(Subtype::AUTHENTICATION) => {
                self.observe(Stage::AuthenticationReceived);
                Some(Stage::AuthenticationDelivered)
            }
            Some(subtype) if subtype.in_mask((1 << 0) | (1 << 2)) => {
                self.observe(Stage::AssociationReceived);
                Some(Stage::AssociationDelivered)
            }
            _ => None,
        };
        let result = (|| {
            let mut payload = Arena::allocate(frame.len() + 128, || 0).map_err(platform)?;
            let result = self.with_admission(|runtime| {
                self.core.live(self.id, |device, registry| {
                    // This is the original host capture epoch. The retained
                    // MIC check still ties packets delayed below this queue
                    // to the current pairwise key.
                    if parsed.control().protected()
                        && !epoch.is_some_and(|epoch| device.member.rx_guard().matches(epoch))
                    {
                        return Ok(None);
                    }
                    device.management_rx(&runtime, registry, radio, metadata, frame, &mut payload)
                })?
            })?;
            let Some(Some((net, event))) = result else {
                return Ok(false);
            };
            self.publisher.notify(Some(&net), event, &payload)?;
            Ok(true)
        })();
        if let Some(delivered) = delivered {
            self.observe(match result {
                Ok(true) => delivered,
                Ok(false) => Stage::MlmeRxUnrouted,
                Err(_) => Stage::MlmeRxFailed,
            });
        }
        result.map(|_| ())
    }

    #[inline(never)]
    fn process_beacon(&self, radio: Radio, metadata: Metadata, frame: &[u8]) -> DResult<()> {
        let mut receivers = [None; BEACON_SUBSCRIPTIONS];
        let result = self.with_admission(|runtime| {
            self.core.live(self.id, |device, registry| {
                device.beacon_destinations(&runtime, registry, radio, metadata, &mut receivers)
            })?
        })?;
        let Some(Some((net, frequency))) = result else {
            return Ok(());
        };
        let mut payload = Arena::allocate(frame.len() + 128, || 0).map_err(platform)?;
        let length = replies::BeaconRx {
            wiphy: self.id,
            frequency_khz: Some(frequency),
            signal_dbm: (-127..=-1)
                .contains(&metadata.rssi)
                .then_some(metadata.rssi),
            frame,
        }
        .encode(genl::standalone_encoding(&mut payload))?;
        for socket in receivers.into_iter().flatten() {
            let event = replies::Event {
                length,
                destination: replies::Destination::Unicast(socket),
            };
            // A socket may close after the snapshot. The publisher checks its
            // original Linux incarnation before sending. Other listeners still
            // receive their own notification even if this one has closed.
            let _ = self.publisher.notify(Some(&net), event, &payload);
        }
        Ok(())
    }

    fn process_unexpected(
        &self,
        interface: InterfaceId,
        source: [u8; 6],
        kind: replies::UnexpectedKind,
    ) -> DResult<()> {
        let mut payload = [0; 128];
        let event = self.core.live(self.id, |device, registry| -> DResult<_> {
            if !device.command_open() || interface.wiphy() != self.id || !device.has_bss(interface)
            {
                return Ok(None);
            }
            registry.running(interface)?;
            let net = device.interfaces()?.host(interface)?.net;
            let Some(socket) = device
                .management_mut()?
                .subscriptions()
                .unexpected_destination(interface, net.id())
            else {
                return Ok(None);
            };
            let interface = registry.terminal_interface(net.id(), interface)?;
            let event = replies::UnexpectedFrame {
                interface,
                socket,
                source,
                kind,
                link: None,
            }
            .event(genl::standalone_encoding(&mut payload))?;
            Ok(Some((net, event)))
        })??;
        if let Some((net, event)) = event {
            self.publisher.notify(Some(&net), event, &payload)?;
        }
        Ok(())
    }

    fn process_terminal(&self, retired: &htc::management::Retired) -> DResult<()> {
        let completion = self.core.terminal(self.id, |device, registry| {
            if device.management_mut()?.complete_ba(retired) {
                return Ok(None);
            }
            let (ticket, net) = match device.management_mut()?.begin_completion(retired) {
                Ok(owner) => owner,
                Err(_) => {
                    device.member.fail();
                    return Err(dispatch::Error::PROTOCOL);
                }
            };
            let interface = registry.terminal_interface(net.id(), ticket.target.id());
            Ok(Some((ticket, net, interface)))
        })??;
        let Some((ticket, net, interface)) = completion else {
            return Ok(());
        };
        let result =
            self.publish_status(retired, &net, ticket.cookie, interface.map_err(Into::into));
        self.core.terminal(self.id, |device, _| {
            device.management_mut()?.finish_completion(ticket)?;
            device.close_requested_bsses()
        })??;
        Device::wake_host(&self.core, self.id);
        result
    }

    fn publish_status(
        &self,
        retired: &htc::management::Retired,
        net: &Net,
        cookie: Option<NonZeroU64>,
        interface: DResult<wireless_cfg80211::inventory::InterfaceView>,
    ) -> DResult<()> {
        let (Some(cookie), Some(frame)) = (cookie, retired.original.status_frame()) else {
            return Ok(());
        };
        if retired.status == Status::Reset {
            // A fenced boot owns the retirement without waking a restarted MLME.
            return Ok(());
        }
        let mlme = Frame::parse(frame).is_ok_and(is_mlme_response);
        if mlme {
            match retired.status {
                Status::Acked { .. } => self.observe(Stage::MlmeTxAcked),
                Status::Failed { .. } => self.observe(Stage::MlmeTxFailed),
                _ => (),
            }
        }
        let result = (|| {
            let mut payload = Arena::allocate(frame.len() + 128, || 0).map_err(platform)?;
            let event = replies::ManagementStatus {
                interface: interface?,
                namespace: net.id(),
                cookie,
                frame: Span::linear(frame),
                acked: matches!(retired.status, Status::Acked { .. }),
            }
            .event(genl::standalone_encoding(&mut payload))?;
            self.publisher.notify(Some(net), event, &payload)
        })();
        if mlme && result.is_err() {
            self.observe(Stage::MlmeTxStatusDeliveryFailed);
        }
        result
    }

    #[inline(never)]
    fn service_flushes(&self) {
        {
            let mut queues = self.queues.lock();
            if queues.sealed
                || queues
                    .flush_at
                    .is_none_or(|at| at > crate::monitor_control::now_ms())
            {
                return;
            }
            queues.flush_at = None;
        }
        // Recovery pauses ordinary admission. Its resume callback wakes the
        // same worker after reconciling all original command tickets.
        let next = self.with_admission(|runtime| {
            self.core.live(self.id, |device, _| {
                if !device.command_open() {
                    return Ok(None);
                }
                let data = device.data.as_deref_mut().ok_or(dispatch::Error::NO_DEVICE)?;
                data.advance_flushes(&runtime).map_err(|error| {
                    device.member.fail();
                    platform(error)
                })
            })?
        });
        if let Ok(Some(Some(at))) = next {
            let mut queues = self.queues.lock();
            // A status delivered after leaving Core takes precedence.
            queues.flush_at = Some(queues.flush_at.unwrap_or(u64::MAX).min(at));
        }
    }

    fn timeout(&self) -> Option<u64> {
        if self.queues.lock().sealed {
            return None;
        }
        let ba = self
            .core
            .live(self.id, |device, _| {
                (device.member.open() && device.management.as_deref().is_some_and(State::has_ba))
                    .then(|| device.member.rx_guard())
            })
            .ok()?;
        if let Some(guard) = &ba {
            // The permit drain is observed after leaving Core. A new ingress
            // cannot pass the held pause while this exact action is pending.
            if guard.publications_drained() {
                let _ = self.with_admission(|runtime| {
                    self.core.live(self.id, |device, registry| {
                        device.advance_ba(&runtime, registry)
                    })?
                });
            }
        }
        // A BA negotiation cannot suppress unrelated management timeouts.
        let (expired, next) = self
            .core
            .live(self.id, |device, _| {
                device
                    .management_mut()
                    .map(|state| state.next_deadline(crate::monitor_control::now_ms()))
            })
            .ok()?
            .ok()?;
        if let Some(identity) = expired {
            // Transport checks the exact allocation again. A completion
            // that raced this pass already removed that lower owner.
            let timed_out = self.hif.with_runtime(|runtime| {
                Ok(runtime.controller.management_timeout(identity).is_ok())
            });
            if matches!(timed_out, Ok(true)) {
                self.observe(Stage::ManagementTxTimedOut);
            }
            return Some(0);
        }
        if ba.is_some() {
            Some(next.unwrap_or(1).min(1))
        } else {
            next
        }
    }
}

impl WorkItem for Route {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        while let Some(job) = this.next_job() {
            let result = match job {
                Job::Receive(Reception::Management { delivery, epoch }) => {
                    this.process_rx(&delivery, epoch)
                }
                Job::Receive(Reception::Unexpected {
                    interface,
                    source,
                    kind,
                }) => this.process_unexpected(interface, source, kind),
                Job::Retired(retired) => this.process_terminal(&retired),
                Job::Discard(delivery) => {
                    drop(delivery);
                    Ok(())
                }
            };
            if let Err(error) = result
                && !matches!(
                    error,
                    dispatch::Error::STALE | dispatch::Error::NO_DEVICE | dispatch::Error::DOWN
                )
            {
                pr_debug!("Wave7 management event delivery: {:?}\n", error);
            }
        }
        this.service_flushes();
        this.queues.lock().ba_ready = false;
        let management = this.timeout();
        let queues = this.queues.lock();
        if !queues.sealed && queues.rx.is_empty() && queues.retired.is_empty() {
            let flush = queues
                .flush_at
                .map(|at| at.saturating_sub(crate::monitor_control::now_ms()));
            let ready = queues.ba_ready.then_some(0);
            if let Some(delay) = [management, flush, ready].into_iter().flatten().min() {
                crate::irq_lock::reschedule(
                    this.clone(),
                    kernel::time::msecs_to_jiffies(u32::try_from(delay).unwrap_or(u32::MAX)),
                );
            }
        }
    }
}

impl Device {
    pub(super) fn management_mut(&mut self) -> DResult<&mut State> {
        self.management
            .as_deref_mut()
            .ok_or(dispatch::Error::NO_DEVICE)
    }

    #[inline(never)]
    fn advance_ba(
        &mut self,
        runtime: &Runtime<'_, Protocol>,
        registry: &mut Registry<'_, Published>,
    ) -> DResult<()> {
        // With Core held, split off the existing allocation so the large
        // TX owner stays in place across synchronous steps. Restore the
        // always-present state on all outcomes, including physical errors.
        let mut state = self.management.take().ok_or(dispatch::Error::NO_DEVICE)?;
        let result = if let Some(flow) = state.ba.as_mut() {
            // Request -> optional REO completion -> reply -> TX preparation
            // -> publication. Only a new TX reservation can repeat the TX stage.
            loop {
                match self.step_ba(runtime, registry, flow) {
                    Ok(BaStep::Continue) => flow.command_retry_deadline_ms = None,
                    result => break result,
                }
            }
        } else {
            Ok(BaStep::Wait)
        };
        if matches!(result, Ok(BaStep::Done)) {
            state.ba = None;
        }
        self.management = Some(state);
        if result.is_err() {
            // Keep the pause and any original REO or management owner.
            // A consumed but inconsistent ticket stays Pending(None).
            self.member.fail();
        }
        result.map(|_| ())
    }

    /// Keep the radio paused until the negotiation or its original TX retires.
    #[inline(never)]
    fn step_ba(
        &mut self,
        runtime: &Runtime<'_, Protocol>,
        registry: &mut Registry<'_, Published>,
        flow: &mut BaFlow,
    ) -> DResult<BaStep> {
        use crate::wave7_control::{ba::Completion, management::Progress};

        let identity = flow.peer;
        match &mut flow.stage {
            BaStage::Request(action) => {
                let action = *action;
                return self.step_ba_request(runtime, registry, flow, action);
            }
            BaStage::Pending(owner) => {
                let result = self.with_ba_remote(identity, |remote| {
                    remote
                        .control
                        .finish_rx_ba(runtime, owner)
                        .map_err(super::commands::rejected)
                })?;
                match result {
                    Completion::Retry => return flow.retry_command(),
                    Completion::Wait if owner.is_some() => {
                        flow.command_retry_deadline_ms = None;
                        return Ok(BaStep::Wait);
                    }
                    Completion::Wait => return Err(dispatch::Error::PROTOCOL),
                    Completion::Complete => return Ok(BaStep::Done),
                    Completion::Reply(reply) => flow.stage = BaStage::Reply(reply),
                }
            }
            BaStage::Reply(reply) => {
                let reply = *reply;
                self.start_ba_tx(runtime, registry, identity, reply, &mut flow.stage)?;
            }
            BaStage::Tx {
                original,
                publish_deadline_ms,
            } => {
                if publish_deadline_ms
                    .is_some_and(|deadline| crate::monitor_control::now_ms() >= deadline)
                {
                    // Keep the original reply and RX pause for the existing
                    // failure path. Only actual publication starts the WMI
                    // response timer held by the management TX owner.
                    return Err(platform(ETIMEDOUT));
                }
                let had_reservation = original.pending_identity().is_some();
                match self.advance_ba_tx(runtime, registry, identity, original)? {
                    Progress::Retired => return Ok(BaStep::Done),
                    Progress::Response { .. } => {
                        *publish_deadline_ms = None;
                    }
                    // Preparation must acquire the reservation before we
                    // recheck the peer and key and try to publish in Core.
                    Progress::Again => {
                        if had_reservation || original.pending_identity().is_none() {
                            return Err(dispatch::Error::PROTOCOL);
                        }
                        return Ok(BaStep::Continue);
                    }
                    Progress::Wait => (),
                }
                return Ok(BaStep::Wait);
            }
        }
        Ok(BaStep::Continue)
    }

    // Keep the decision and the original TX in separate stack frames.
    #[inline(never)]
    fn step_ba_request(
        &mut self,
        runtime: &Runtime<'_, Protocol>,
        registry: &mut Registry<'_, Published>,
        flow: &mut BaFlow,
        action: crate::wave7_control::ba::QualifiedAction,
    ) -> DResult<BaStep> {
        use crate::wave7_control::ba::Received;

        let received = self.receive_ba(runtime, registry, flow.peer, action)?;
        match received {
            Received::Ignored | Received::Complete => return Ok(BaStep::Done),
            Received::Pending(pending) => flow.stage = BaStage::Pending(Some(pending)),
            Received::Reply(reply) => flow.stage = BaStage::Reply(reply),
            Received::Retry => return flow.retry_command(),
        }
        Ok(BaStep::Continue)
    }

    #[inline(never)]
    fn start_ba_tx(
        &mut self,
        runtime: &Runtime<'_, Protocol>,
        registry: &mut Registry<'_, Published>,
        identity: Single,
        reply: crate::wave7_control::ba::Reply,
        stage: &mut BaStage,
    ) -> DResult<()> {
        let original = self.prepare_ba_reply(runtime, registry, identity, reply)?;
        let now = crate::monitor_control::now_ms();
        *stage = BaStage::Tx {
            original,
            publish_deadline_ms: Some(now.saturating_add(BA_TX_PUBLICATION_MS)),
        };
        Ok(())
    }

    // Keep the command/REO scratch disjoint from the management TX owner.
    #[inline(never)]
    fn receive_ba(
        &mut self,
        runtime: &Runtime<'_, Protocol>,
        registry: &mut Registry<'_, Published>,
        identity: Single,
        action: crate::wave7_control::ba::QualifiedAction,
    ) -> DResult<crate::wave7_control::ba::Received> {
        self.with_ba_peer(registry, identity, |ap, remote, authority| {
            // The producer has been fenced. An incomplete split MPDU from
            // before the fence cannot be joined to a new BA agreement.
            remote.clear_rx();
            // SAFETY: ingress paused the entire radio before queuing
            // this action. The sole route worker drained its tail
            // outside Core and still holds this exact pause.
            unsafe {
                remote
                    .control
                    .receive_block_ack(ap, runtime, authority, action)
                    .map_err(super::commands::rejected)
            }
        })
    }

    fn with_ba_peer<T>(
        &mut self,
        registry: &mut Registry<'_, Published>,
        identity: Single,
        step: impl FnOnce(
            &mut crate::wave7_control::Ap,
            &mut super::ap::Remote,
            &mut crate::ap_control::Authority<
                '_,
                '_,
                '_,
                Published,
                crate::regulatory_control::NativePolicy,
            >,
        ) -> DResult<T>,
    ) -> DResult<T> {
        let data = self.data.as_deref_mut().ok_or(dispatch::Error::NO_DEVICE)?;
        let (bsses, peers, rf) = data.management_parts()?;
        let remote = peers
            .iter_mut()
            .flatten()
            .find(|remote| remote.control.identity() == identity)
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let bss = bsses
            .iter_mut()
            .flatten()
            .find(|bss| bss.target() == remote.control.target() && !bss.closed())
            .ok_or(dispatch::Error::STALE)?;
        let ap = bss.ap_mut().map_err(super::commands::rejected)?;
        let (_, mut rf) = rf.owner().map_err(platform)?;
        let mut authority = crate::ap_control::Authority {
            registry,
            rf: &mut rf,
            firmware: &*self.firmware,
        };
        step(ap, remote, &mut authority)
    }

    fn with_ba_remote<T>(
        &mut self,
        identity: Single,
        step: impl FnOnce(&mut super::ap::Remote) -> DResult<T>,
    ) -> DResult<T> {
        let data = self.data.as_deref_mut().ok_or(dispatch::Error::NO_DEVICE)?;
        let (_, peers, _) = data.management_parts()?;
        let remote = peers
            .iter_mut()
            .flatten()
            .find(|remote| remote.control.identity() == identity)
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        step(remote)
    }

    #[inline(never)]
    fn prepare_ba_reply(
        &mut self,
        runtime: &Runtime<'_, Protocol>,
        registry: &mut Registry<'_, Published>,
        identity: Single,
        reply: super::super::wave7_control::ba::Reply,
    ) -> DResult<super::super::wave7_control::management::Tx> {
        self.with_ba_peer(registry, identity, |ap, remote, authority| {
            let super::ap::Remote { control, data, .. } = remote;
            let owner = data.as_deref_mut().ok_or(dispatch::Error::NOT_CONNECTED)?;
            let keys = owner.keys_mut()?;
            reply
                .prepare(control, ap, runtime, authority, keys)
                .map_err(control_error)
        })
    }

    #[inline(never)]
    fn advance_ba_tx(
        &mut self,
        runtime: &Runtime<'_, Protocol>,
        registry: &mut Registry<'_, Published>,
        identity: Single,
        tx: &mut super::super::wave7_control::management::Tx,
    ) -> DResult<super::super::wave7_control::management::Progress> {
        self.with_ba_peer(registry, identity, |ap, remote, authority| {
            let keys = remote
                .data
                .as_deref()
                .ok_or(dispatch::Error::NOT_CONNECTED)?
                .peer()?
                .keys();
            let key = if tx.needs_firmware_key() {
                super::super::wave7_control::management::KeyCheck::Firmware(keys)
            } else {
                super::super::wave7_control::management::KeyCheck::Clear
            };
            tx.advance(ap, runtime, authority, Some(&remote.control), key)
                .map_err(control_error)
        })
    }

    fn beacon_destinations(
        &mut self,
        runtime: &Runtime<'_, Protocol>,
        registry: &Registry<'_, Published>,
        radio: Radio,
        metadata: Metadata,
        receivers: &mut [Option<Socket>; BEACON_SUBSCRIPTIONS],
    ) -> DResult<Option<(Net, u32)>> {
        if !self.command_open()
            || radio.boot != self.member.boot()
            || metadata.pdev != radio.firmware_pdev
            || !metadata.status.clean()
            || !runtime
                .controller
                .radio_ready()
                .is_ok_and(|ready| ready.is_some_and(|ready| ready.radio() == radio))
        {
            return Ok(None);
        }
        let id = self.id.ok_or(dispatch::Error::NO_DEVICE)?;
        let net = self.interfaces()?.net().clone();
        registry.profile(net.id(), id)?;
        let frequency = self
            .profile
            .bands()
            .flat_map(|band| band.channels())
            .find_map(|channel| {
                let frequency = channel.frequency_khz()?;
                let observed = if metadata.frequency == 0 {
                    metadata.channel == u32::from(channel.number)
                } else {
                    metadata.frequency.checked_mul(1000) == Some(frequency)
                };
                observed.then_some(frequency)
            });
        let Some(frequency) = frequency else {
            return Ok(None);
        };
        let state = self.management_mut()?;
        let owner = BeaconReceivers::new(&mut state.beacons);
        for (slot, socket) in receivers.iter_mut().zip(owner.sockets(net.id())) {
            *slot = Some(socket);
        }
        Ok(receivers[0].is_some().then_some((net, frequency)))
    }

    fn management_rx(
        &mut self,
        runtime: &Runtime<'_, Protocol>,
        registry: &mut Registry<'_, Published>,
        radio: Radio,
        metadata: Metadata,
        bytes: &[u8],
        output: &mut [u8],
    ) -> DResult<Option<(Net, replies::Event)>> {
        if !self.command_open() || radio.boot != self.member.boot() {
            return Ok(None);
        }
        let frame = Frame::parse(bytes).map_err(|_| dispatch::Error::INVALID)?;
        let header = Header::parse(frame).map_err(|_| dispatch::Error::INVALID)?;
        let mutating = self.peer_mutation_interface();
        let state = self
            .management
            .as_deref_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?;
        let data = self.data.as_deref_mut().ok_or(dispatch::Error::NO_DEVICE)?;
        let (bsses, peers, rf) = data.management_parts()?;
        let (_, mut rf) = rf.owner().map_err(platform)?;
        let firmware = &*self.firmware;
        for bss in bsses.iter().flatten().filter(|bss| {
            !bss.closed() && bss.target().radio == radio && mutating != Some(bss.id())
        }) {
            let Some(host) = bss.host() else { continue };
            if registry.running(bss.id()).is_err() {
                continue;
            }
            let Ok(ap) = bss.ap() else { continue };
            let mut authority = crate::ap_control::Authority {
                registry,
                rf: &mut rf,
                firmware,
            };
            let Ok(grant) = ap.data_grant(runtime, &mut authority) else {
                continue;
            };
            let Some(frequency_khz) = grant.request.channel.primary().frequency_khz() else {
                continue;
            };
            let peer = peers.iter_mut().flatten().find(|peer| {
                peer.control.target() == bss.target()
                    && peer.control.address() == header.addresses.transmitter
            });
            let mut plain = None;
            let mut ba_action = None;
            let Ok(Some(bytes)) = receive_frame(
                ap,
                runtime,
                &mut authority,
                peer,
                radio,
                metadata,
                bytes,
                &mut plain,
                &mut ba_action,
            ) else {
                continue;
            };
            if let Some(action) = ba_action {
                let pause = super::rx::Guard::pause(&self.member.rx_guard()).map_err(platform)?;
                state.queue_ba(bss.id(), action, pause)?;
                return Ok(None);
            }
            let parsed = Frame::parse(bytes).map_err(|_| dispatch::Error::PROTOCOL)?;
            let Some(socket) =
                state
                    .subscriptions()
                    .frame_destination(bss.id(), host.net.id(), parsed)
            else {
                continue;
            };
            let interface = registry.terminal_interface(host.net.id(), bss.id())?;
            let event = replies::ManagementRx {
                interface,
                socket,
                frequency_khz,
                signal_dbm: (-127..=-1)
                    .contains(&metadata.rssi)
                    .then_some(metadata.rssi),
                flags: 0,
                link: None,
                frame: bytes,
            }
            .event(genl::standalone_encoding(output))?;
            return Ok(Some((host.net.clone(), event)));
        }
        Ok(None)
    }
}

fn receive_frame<'a>(
    ap: &crate::wave7_control::Ap,
    runtime: &Runtime<'_, Protocol>,
    authority: &mut crate::ap_control::Authority<
        '_,
        '_,
        '_,
        Published,
        crate::regulatory_control::NativePolicy,
    >,
    peer: Option<&mut KBox<super::ap::Remote>>,
    radio: Radio,
    metadata: Metadata,
    bytes: &'a [u8],
    plain: &'a mut Option<Arena<u8>>,
    ba_action: &mut Option<super::super::wave7_control::ba::QualifiedAction>,
) -> DResult<Option<&'a [u8]>> {
    let Some(peer) = peer.map(|peer| &mut **peer) else {
        return Ok(ap
            .unassociated(runtime, authority, radio, metadata, bytes)
            .ok()
            .map(|admitted| admitted.frame));
    };
    if let Ok(admitted) = peer
        .control
        .initial_receive(ap, runtime, authority, radio, metadata, bytes)
    {
        return Ok(Some(admitted.frame));
    }
    let Some(data) = peer.data.as_deref_mut() else {
        return Ok(None);
    };
    // Probe and initial authentication frames borrow the original RX
    // packet. Allocate plaintext storage only for an associated peer,
    // before authentication can advance its replay window.
    let plain = plain.insert(Arena::allocate(bytes.len(), || 0).map_err(platform)?);
    let keys = data.keys_mut()?;
    let request_size = (0..4)
        .filter_map(|index| {
            let epoch = keys.epoch(index)?;
            keys.material(epoch.identity())
                .ok()
                .map(crate::crypto::Key::request_size)
        })
        .max()
        .unwrap_or_default();
    let workspace = crate::crypto::Workspace::new(request_size, 8).map_err(platform)?;
    let mut crypto = wireless_mac80211::crypto::Engine::new(workspace);
    let mut scratch = Arena::allocate(bytes.len(), || 0).map_err(platform)?;
    let Ok(result) = peer.control.admit_management(
        ap,
        runtime,
        authority,
        radio,
        metadata,
        bytes,
        keys,
        &mut crypto,
        &mut scratch,
    ) else {
        return Ok(None);
    };
    let Some(admitted) = result.admitted().copy_frame(plain) else {
        return Err(dispatch::Error::PROTOCOL);
    };
    if Header::parse(Frame::parse(bytes).map_err(|_| dispatch::Error::PROTOCOL)?)
        .is_ok_and(|header| header.control.subtype() == 13)
    {
        if let Ok(block_ack) = result.block_ack() {
            *ba_action = Some(
                peer.control
                    .qualify_block_ack(ap, runtime, authority, block_ack, keys)
                    .map_err(super::commands::rejected)?,
            );
            return Ok(Some(admitted));
        }
    }
    Ok(Some(admitted))
}

use crate::wave7_control::management as wmi;

fn is_mlme_response(frame: Frame<'_>) -> bool {
    Subtype::from_frame(frame)
        .is_some_and(|subtype| subtype.in_mask((1 << 1) | (1 << 3) | (1 << 11)))
}

struct Packet {
    frame: Arena<u8>,
    frequency_khz: Option<u32>,
    duration_ms: Option<u32>,
    no_ack: bool,
    mlme: bool,
}

impl Packet {
    fn new(frame: FrameTx<'_>) -> DResult<Self> {
        if frame.link.is_some()
            || frame.offchannel
            || frame.duration_ms.is_some_and(|duration| duration != 0)
        {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        let parsed = Frame::parse(frame.frame).map_err(|_| dispatch::Error::INVALID)?;
        if frame.frame.len() > MAX_FRAME
            || !Subtype::from_frame(parsed).is_some_and(|value| value.in_mask(AP_TYPES.tx))
        {
            return Err(dispatch::Error::INVALID);
        }
        Ok(Self {
            frame: Arena::copy_from(frame.frame).map_err(platform)?,
            frequency_khz: frame.frequency_khz,
            duration_ms: frame.duration_ms,
            no_ack: frame.no_ack,
            mlme: is_mlme_response(parsed),
        })
    }

    fn request(&self) -> FrameTx<'_> {
        FrameTx {
            frame: &self.frame,
            frequency_khz: self.frequency_khz,
            duration_ms: self.duration_ms,
            no_ack: self.no_ack,
            offchannel: false,
            link: None,
        }
    }

    fn receiver(&self) -> DResult<[u8; 6]> {
        Frame::parse(&self.frame)
            .ok()
            .and_then(Frame::addresses)
            .map(|addresses| addresses.receiver)
            .ok_or(dispatch::Error::INVALID)
    }
}

pub(crate) struct FrameWork {
    route: Arc<Route>,
    ticket: Ticket,
    packet: Packet,
}

impl FrameWork {
    pub(super) fn execute(self) -> DResult<Response> {
        if self.packet.mlme {
            self.route.observe(Stage::MlmeTxRequested);
        }
        let response = self
            .route
            .with_admission(|runtime| self.run(&runtime))
            .and_then(|result| result.ok_or(dispatch::Error::BUSY));
        if self.packet.mlme {
            self.route.observe(match response {
                Ok(_) => Stage::MlmeTxPublished,
                Err(dispatch::Error::BUSY) => Stage::MlmeTxBusy,
                Err(_) => Stage::MlmeTxRejected,
            });
        }
        if response.is_err() {
            let _ = self.route.core.terminal(self.route.id, |device, _| {
                device.management_mut()?.cancel(self.ticket)?;
                device.close_requested_bsses()
            });
            Device::wake_host(&self.route.core, self.route.id);
        }
        crate::irq_lock::reschedule(self.route.clone(), 0);
        response
    }

    #[inline(never)]
    fn run(&self, runtime: &Runtime<'_, Protocol>) -> DResult<Response> {
        if self.route.queues.lock().orphan.is_some() {
            return Err(dispatch::Error::DOWN);
        }
        let receiver = self.packet.receiver()?;
        // Allocate before admission and any irreversible key epoch/PN use.
        // Cancellation and terminal error handoffs move a single pointer.
        let storage = KBox::new_uninit(GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
        let mut tx = self.route.core.live(self.route.id, |device, registry| {
            device.management_tx(
                runtime,
                registry,
                self.ticket,
                self.packet.request(),
                receiver,
                storage,
            )
        })??;
        match self.submit(runtime, &mut tx, receiver) {
            Ok(()) => Ok(self
                .ticket
                .cookie
                .map_or(Response::Ack, Response::FrameCookie)),
            Err(error) => {
                if let Err(failure) = tx.cancel(runtime) {
                    // The original lower reservation and its command
                    // mappings remain retained until the hardware fence.
                    pr_err!(
                        "Wave7 cannot cancel management preparation: {:?}\n",
                        failure
                    );
                    let result =
                        self.route
                            .core
                            .terminal_owned(self.route.id, tx, |device, _, tx| {
                                device.member.fail();
                                match device.management_mut() {
                                    Ok(state) => state.retain_uncertain(self.ticket, tx),
                                    Err(_) => Err(tx),
                                }
                            });
                    if let Err(tx) = result.unwrap_or_else(|(_, tx)| Err(tx)) {
                        // This handoff is serialized by the paired runtime
                        // gate. A retained orphan blocks the next entrant.
                        pr_err!("Wave7 lost the original management flight before fencing\n");
                        self.route.queues.lock().orphan = Some(tx);
                    }
                }
                Err(error)
            }
        }
    }

    #[inline(never)]
    fn submit(
        &self,
        runtime: &Runtime<'_, Protocol>,
        tx: &mut wmi::Tx,
        receiver: [u8; 6],
    ) -> DResult<()> {
        if tx.prepare_packet(runtime).map_err(control_error)? != wmi::Progress::Again {
            return Err(dispatch::Error::BUSY);
        }
        let identity = tx.pending_identity().ok_or(dispatch::Error::PROTOCOL)?;
        self.route.core.live(self.route.id, |device, registry| {
            device.management_recheck(runtime, registry, self.ticket, tx, receiver)?;
            device
                .management_mut()?
                .record_identity(self.ticket, identity)
        })??;
        // The paired runtime gate and HIF remain held across this final
        // physical handoff. No Core lock reaches the HIF send.
        match tx.publish_prepared(runtime).map_err(control_error)? {
            wmi::Progress::Response {
                identity: accepted, ..
            } if accepted == identity => Ok(()),
            wmi::Progress::Wait => Err(dispatch::Error::BUSY),
            _ => Err(dispatch::Error::PROTOCOL),
        }
    }
}

fn control_error(error: wmi::Error) -> dispatch::Error {
    use wireless_ath12k::mgmt_tx::ap::Error as Policy;
    match error {
        wmi::Error::Kernel(error) => platform(error),
        wmi::Error::Route(error) => super::data::projection_failure(error).dispatch(),
        wmi::Error::Policy(Policy::Routing) => dispatch::Error::UNSUPPORTED,
        wmi::Error::Policy(Policy::Peer | Policy::Protection | Policy::Key(_) | Policy::Bip(_)) => {
            dispatch::Error::PERMISSION
        }
        wmi::Error::Policy(_) => dispatch::Error::INVALID,
        wmi::Error::Transport(_) => dispatch::Error::PROTOCOL,
    }
}

impl Device {
    pub(super) fn reserve_management(
        &mut self,
        target: Target,
        issuer: Socket,
        frame: FrameTx<'_>,
    ) -> DResult<FrameWork> {
        if target.interface.spec.role != Role::Ap || !self.has_bss(target.id()) {
            return Err(dispatch::Error::DOWN);
        }
        let packet = Packet::new(frame)?;
        let route = self.member.management().ok_or(dispatch::Error::NO_DEVICE)?;
        let net = self.interfaces()?.host(target.id())?.net;
        if issuer.namespace != net.id() {
            return Err(dispatch::Error::STALE);
        }
        let ticket = self
            .management_mut()?
            .reserve(net, target, issuer, packet.no_ack)?;
        Ok(FrameWork {
            route,
            ticket,
            packet,
        })
    }

    fn check_management(&self, registry: &Registry<'_, Published>, ticket: Ticket) -> DResult<()> {
        if !self.command_open() || self.id != Some(ticket.target.id().wiphy()) {
            return Err(dispatch::Error::DOWN);
        }
        if Some(registry.running(ticket.target.id())?) != ticket.target.activation
            || !self
                .management
                .as_deref()
                .is_some_and(|state| state.send_allowed(ticket))
        {
            return Err(dispatch::Error::STALE);
        }
        Ok(())
    }

    #[inline(never)]
    fn management_tx(
        &mut self,
        runtime: &Runtime<'_, Protocol>,
        registry: &mut Registry<'_, Published>,
        ticket: Ticket,
        request: FrameTx<'_>,
        receiver: [u8; 6],
        storage: KBox<core::mem::MaybeUninit<wmi::Tx>>,
    ) -> DResult<KBox<wmi::Tx>> {
        self.check_management(registry, ticket)?;
        let data = self.data.as_deref_mut().ok_or(dispatch::Error::DOWN)?;
        let (bsses, peers, rf) = data.management_parts()?;
        let bss = bsses
            .iter_mut()
            .flatten()
            .find(|bss| bss.id() == ticket.target.id() && !bss.closed())
            .ok_or(dispatch::Error::DOWN)?;
        let target = bss.target();
        let ap = bss
            .ap_mut()
            .map_err(|error| super::data::projection_failure(error).dispatch())?;
        let peer = peers
            .iter_mut()
            .flatten()
            .find(|peer| peer.control.target() == target && peer.control.address() == receiver);
        let (_, mut rf) = rf.owner().map_err(platform)?;
        let mut authority = crate::ap_control::Authority {
            registry,
            rf: &mut rf,
            firmware: &*self.firmware,
        };
        // mac80211 normally assigns non-QoS management sequences before
        // invoking ath12k. This owner is the host equivalent for WMI TX.
        let sequence = ap.reserve_management_sequence();
        let request = ap
            .management_tx(
                runtime,
                &mut authority,
                request,
                peer.as_ref().map(|peer| &peer.control),
                ticket.cookie,
                sequence,
            )
            .map_err(control_error)?;
        use wireless_ath12k::mgmt_tx::ap::Protection;
        let tx = match request.protection() {
            Protection::Clear => request.clear(),
            Protection::Integrity(_) => request.integrity_packet(ap),
            Protection::Firmware(_) => {
                let owner = peer
                    .and_then(|peer| peer.data.as_deref_mut())
                    .ok_or(dispatch::Error::DOWN)?;
                let epoch = owner
                    .peer()?
                    .selected_key()
                    .ok_or(dispatch::Error::PERMISSION)?;
                request.firmware(owner.keys_mut()?, epoch)
            }
        }
        .map_err(control_error)?;
        Ok(storage.write(tx))
    }

    #[inline(never)]
    fn management_recheck(
        &mut self,
        runtime: &Runtime<'_, Protocol>,
        registry: &mut Registry<'_, Published>,
        ticket: Ticket,
        tx: &wmi::Tx,
        receiver: [u8; 6],
    ) -> DResult<()> {
        self.check_management(registry, ticket)?;
        let data = self.data.as_deref_mut().ok_or(dispatch::Error::DOWN)?;
        let (bsses, peers, rf) = data.management_parts()?;
        let bss = bsses
            .iter()
            .flatten()
            .find(|bss| bss.id() == ticket.target.id() && !bss.closed())
            .ok_or(dispatch::Error::DOWN)?;
        let target = bss.target();
        let ap = bss
            .ap()
            .map_err(|error| super::data::projection_failure(error).dispatch())?;
        let peer = peers
            .iter()
            .flatten()
            .find(|peer| peer.control.target() == target && peer.control.address() == receiver);
        let key = if tx.needs_firmware_key() {
            let owner = peer
                .and_then(|peer| peer.data.as_deref())
                .ok_or(dispatch::Error::DOWN)?;
            wmi::KeyCheck::Firmware(&**owner.peer()?.keys())
        } else if tx.needs_integrity_key() {
            wmi::KeyCheck::Integrity
        } else {
            wmi::KeyCheck::Clear
        };
        let (_, mut rf) = rf.owner().map_err(platform)?;
        let mut authority = crate::ap_control::Authority {
            registry,
            rf: &mut rf,
            firmware: &*self.firmware,
        };
        tx.recheck(
            ap,
            runtime,
            &mut authority,
            peer.map(|peer| &peer.control),
            key,
        )
        .map_err(control_error)
    }
}
