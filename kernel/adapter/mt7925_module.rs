// SPDX-License-Identifier: GPL-2.0-only
//! Concrete Wyse MT7925 production module ownership. Initial discovery
//! exposes qualified passive discovery; RF transmit, connection and data
//! remain unavailable until their respective owners are qualified.

use core::num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};
use core::pin::Pin;
use kernel::{
    device::Core as DeviceCore,
    driver, pci,
    prelude::*,
    sync::{Arc, Mutex, lock::Lock},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_cfg80211::{
    dispatch::{
        self, ApState, DiscoveryNetdev, InterfaceState, Limits, ScanChannel, Target, replies,
    },
    inventory::{
        InterfaceId, InterfaceView, Namespace, Physical as RadioMember, Registry, WiphyId,
        capability,
    },
    nl80211::uapi as u,
    regulatory as rf,
    runtime::{
        production::{
            Accepted, Control, Frontend, Reservation, Response, StationRecord, StationSelection,
            WiphyReport,
        },
        work::{Gate as WorkGate, Schedule},
    },
};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::{mlme, tx_scheduler};
use wireless_mt7925::{
    board_policy::{Board, Identity, Installation},
    cqm, mac_rx, offchannel,
    pci::RingKind,
    profile,
    rx::{Frame, PacketKind},
    rx_normalize,
    scan::retirement::Layout,
    session::Epoch,
    status,
    transport::Observation,
    txfree,
};

use crate::{
    genl::RequestBuffer,
    irq_lock::{IrqSave, flush, reschedule},
    mt7925::ReceiveSink,
    mt7925_association::{self, Management},
    mt7925_cqm, mt7925_device,
    mt7925_driver::{self, DeviceRetirement, Live, Port},
    mt7925_inbox,
    mt7925_irq::Fault,
    mt7925_netdev::scheduled::{Account, terminal},
    mt7925_offchannel,
    mt7925_production::{
        self as prod, Configuration, Wake, board_policy,
        boot::Boot,
        physical::{self, Family, Host, Initial, NativeDevice, Physical},
        scan_service,
    },
    mt7925_runtime_control::{
        ba,
        ingress::{Ingress, Rejection, Routed},
        notices,
        service::{Effects, Service},
    },
    mt7925_rx, mt7925_service, mt7925_setup,
    mt7925_station::Stations,
    mt7925_wiphy::Published,
    native_netdev,
    production_core::{self, Core},
    production_rx,
    production_status::{CoreSink, Signals},
    streaming::CpuPacket,
    wireless_core::RfPolicy,
};

type DResult<T> = dispatch::Result<T>;
type Native = Physical<Wyse>;
type SharedCore = Core<Published, Composite, Global>;
type Sink = Arc<CoreSink<Published, Composite, Global, RfPolicy, Callbacks>>;
type Status = Arc<terminal::Deferred<Sink>>;
type Work = prod::Work<Native, Published, Composite, Global, Sink>;
type Device = NativeDevice<Wyse>;
type ManagementService = Service<Native, Published, Composite, Global, RfPolicy, Callbacks>;
type BoardOwner = Arc<Board<board_policy::Ranges>>;

fn control_data(frontend: &mut Composite) -> DResult<&mut prod::Data> {
    Ok(&mut frontend.0.data)
}
type PciRegistration = Pin<KBox<driver::Registration<pci::Adapter<mt7925_driver::Driver<Native>>>>>;
type FamilyRegistration = production_core::Registration<Published, Composite, Global>;

struct Composite(KBox<Device>, Option<BoardOwner>);
// SAFETY: the recursive reference is through the original serialized
// Core and Port handles, not another unsynchronized mutable Device.
unsafe impl Send for Composite {}
const _: fn() = || {
    fn check<T: Send>() {}
    check::<Device>();
};

impl dispatch::Policy for Composite {
    fn discovery_netdev(&self, namespace: Namespace, index: NonZeroU32) -> DiscoveryNetdev {
        self.0.discovery_netdev(namespace, index)
    }
    fn supports(&self, id: Option<WiphyId>, command: u8) -> bool {
        matches!(
            command,
            u::NL80211_CMD_GET_WIPHY
                | u::NL80211_CMD_GET_INTERFACE
                | u::NL80211_CMD_NEW_INTERFACE
                | u::NL80211_CMD_TRIGGER_SCAN
                | u::NL80211_CMD_ABORT_SCAN
                | u::NL80211_CMD_GET_SCAN
                | u::NL80211_CMD_GET_STATION
        ) && self.0.supports(id, command)
    }
    fn limits(&self, id: WiphyId) -> Limits<'_> {
        self.0.limits(id)
    }
    fn antenna_masks(&self, id: WiphyId) -> Option<replies::AntennaMasks> {
        self.0.antenna_masks(id)
    }
    fn radio_details(&self, id: WiphyId, member: RadioMember) -> replies::RadioDetails {
        self.0.radio_details(id, member)
    }
    fn interface_state(&self, id: InterfaceId) -> InterfaceState {
        self.0.interface_state(id)
    }
    fn ap_state(&self, target: Target, link: dispatch::LinkTarget) -> ApState {
        self.0.ap_state(target, link)
    }
    fn scan_busy(&self, id: WiphyId) -> bool {
        self.0.scan_busy(id)
    }
    fn scan_channel(&self, id: InterfaceId, frequency: u32) -> ScanChannel {
        self.0.scan_channel(id, frequency)
    }
    fn scan_frequencies(&self, id: WiphyId) -> impl Iterator<Item = u32> + '_ {
        self.0.scan_frequencies(id)
    }
}
impl Control<Published, RequestBuffer> for Composite {
    type Work = Work;
    type Completion = prod::Completion;
    fn reserve(
        &mut self,
        registry: &mut Registry<'_, Published>,
        request: Reservation<'_, '_, RequestBuffer>,
    ) -> DResult<Accepted<Work>> {
        match request.command().operation {
            dispatch::Operation::NewInterface(..)
            | dispatch::Operation::TriggerScan(..)
            | dispatch::Operation::AbortScan(..)
            | dispatch::Operation::Disconnect(..)
            | dispatch::Operation::Deauthenticate(..)
            | dispatch::Operation::Disassociate(..)
            | dispatch::Operation::Key(..)
            | dispatch::Operation::SetStation(..)
            | dispatch::Operation::ControlPort(..) => self.0.reserve(registry, request),
            dispatch::Operation::Authenticate(..)
            | dispatch::Operation::Associate(..)
            | dispatch::Operation::Connect(..) => {
                let board = self.1.as_ref().ok_or(dispatch::Error::NO_DEVICE)?.clone();
                self.0.reserve_connection(registry, request, board)
            }
            _ => Err(dispatch::Error::UNSUPPORTED),
        }
    }
    fn complete(
        &mut self,
        registry: &mut Registry<'_, Published>,
        completion: prod::Completion,
        output: replies::Encoding<'_>,
    ) -> DResult<Response> {
        self.0.complete(registry, completion, output)
    }
    fn socket_closed(&mut self, registry: &mut Registry<'_, Published>, socket: dispatch::Socket) {
        self.0.socket_closed(registry, socket);
    }
}
impl Frontend<Published, RequestBuffer> for Composite {
    fn with_wiphy_report<R>(
        &self,
        consume: impl FnOnce(WiphyReport<'_>) -> DResult<R>,
    ) -> DResult<R> {
        self.0.with_wiphy_report(consume)
    }
    fn interface_report(
        &self,
        view: InterfaceView,
        generation: u32,
    ) -> DResult<replies::Interface<'_>> {
        self.0.interface_report(view, generation)
    }
    fn station_revision(&self, view: InterfaceView) -> Option<u64> {
        self.0.station_revision(view)
    }
    fn with_station<R>(
        &self,
        view: InterfaceView,
        selection: StationSelection,
        consume: impl FnOnce(Option<StationRecord<'_>>) -> DResult<R>,
    ) -> DResult<R> {
        self.0.with_station(view, selection, consume)
    }
    fn scan_generation(&self) -> Option<u32> {
        self.0.scan_generation()
    }
    fn next_bss(
        &self,
        interface: InterfaceView,
        after: Option<dispatch::bss::Id>,
        now_ms: u64,
    ) -> DResult<Option<replies::ScanResult<'_>>> {
        self.0.next_bss(interface, after, now_ms)
    }
    fn close(&mut self, registry: &mut Registry<'_, Published>, id: WiphyId) {
        self.0.close(registry, id);
    }
    fn drained(&self) -> bool {
        self.0.drained()
    }
}

/// No independent global regulatory owner: the acknowledged installation
/// belongs to the exact physical device, not a fictional global radio.
struct Global;
impl dispatch::Policy for Global {
    fn discovery_netdev(&self, _: Namespace, _: NonZeroU32) -> DiscoveryNetdev {
        DiscoveryNetdev::Missing
    }
    fn supports(&self, _: Option<WiphyId>, _: u8) -> bool {
        false
    }
    fn limits(&self, _: WiphyId) -> Limits<'_> {
        Limits::default()
    }
    fn interface_state(&self, _: InterfaceId) -> InterfaceState {
        InterfaceState::default()
    }
    fn ap_state(&self, _: Target, _: dispatch::LinkTarget) -> ApState {
        ApState::Idle
    }
    fn scan_busy(&self, _: WiphyId) -> bool {
        false
    }
    fn scan_channel(&self, _: InterfaceId, _: u32) -> ScanChannel {
        ScanChannel::Disabled
    }
    fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
        core::iter::empty()
    }
}
impl Control<Published, RequestBuffer> for Global {
    type Work = Work;
    type Completion = prod::Completion;
    fn reserve(
        &mut self,
        _: &mut Registry<'_, Published>,
        _: Reservation<'_, '_, RequestBuffer>,
    ) -> DResult<Accepted<Work>> {
        Err(dispatch::Error::UNSUPPORTED)
    }
    fn complete(
        &mut self,
        _: &mut Registry<'_, Published>,
        _: prod::Completion,
        _: replies::Encoding<'_>,
    ) -> DResult<Response> {
        Err(dispatch::Error::STALE)
    }
    fn socket_closed(&mut self, _: &mut Registry<'_, Published>, _: dispatch::Socket) {
        // No global resource can be reserved by this owner.
    }
}

#[derive(Clone)]
struct Destination {
    core: SharedCore,
    id: WiphyId,
    port: Arc<Port<Native>>,
    control: Arc<dyn Wake>,
    board: BoardOwner,
    publisher: crate::genl::Publisher,
}

#[derive(Default)]
struct Gate {
    bound: bool,
    work: WorkGate,
    prebind_wake: bool,
    faulted: bool,
    mcu: u64,
    rx: u64,
    rejected: u64,
    terminal: u64,
}

/// All asynchronous callbacks have a real per-epoch destination, an
/// IRQ-safe admission gate and one joined process-context work item.
/// Unsupported frames/events are counted and retired, never admitted to
/// a fake MLME or a fabricated successful connection.
#[pin_data]
struct CallbackState {
    epoch: Epoch,
    #[pin]
    gate: Lock<Gate, IrqSave>,
    #[pin]
    destination: Mutex<Option<Destination>>,
    #[pin]
    pending: Mutex<PendingControl>,
    #[pin]
    work: DelayedWork<Self>,
}
kernel::impl_has_delayed_work! { impl HasDelayedWork<CallbackState> for CallbackState { self.work } }

#[derive(Clone)]
struct Callbacks(Arc<CallbackState>);
impl Callbacks {
    fn allocate(epoch: Epoch) -> Result<Self> {
        Ok(Self(Arc::pin_init(
            pin_init!(CallbackState {
                epoch,
                gate <- Lock::new(Gate::default(), kernel::c_str!("mt7925-host-callback"), kernel::static_lock_class!()),
                destination <- kernel::new_mutex!(None, "mt7925-host-destination"),
                pending <- kernel::new_mutex!(PendingControl::default(), "mt7925-control-effect"),
                work <- DelayedWork::new(kernel::c_str!("mt7925-host-work"), kernel::static_lock_class!(), kernel::c_str!("mt7925-host-timer"), kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )?))
    }

    fn notify(&self, fault: bool) {
        let mut gate = self.0.gate.lock();
        if fault && !gate.faulted {
            gate.faulted = true;
            pr_err!(
                "MT7925 native epoch {:?}: host containment requested\n",
                self.0.epoch
            );
        }
        if gate.work.sealed() {
            return;
        }
        if !gate.bound {
            gate.prebind_wake = true;
        } else if gate.work.request(false) == Schedule::Immediate {
            reschedule(self.0.clone(), 0);
        }
    }

    fn bind(&self, destination: Destination) -> Result {
        if destination.port.epoch() != self.0.epoch {
            return Err(EINVAL);
        }
        let mut slot = self.0.destination.lock();
        let mut gate = self.0.gate.lock();
        if gate.work.sealed() || gate.bound || gate.faulted || slot.is_some() {
            return Err(EIO);
        }
        *slot = Some(destination);
        gate.bound = true;
        if core::mem::take(&mut gate.prebind_wake)
            && gate.work.request(false) == Schedule::Immediate
        {
            reschedule(self.0.clone(), 0);
        }
        Ok(())
    }

    fn pause_join(&self) -> Result {
        {
            let mut gate = self.0.gate.lock();
            if !gate.bound || gate.faulted || !gate.work.pause() {
                return Err(EBUSY);
            }
        }
        flush(&self.0.work);
        let gate = self.0.gate.lock();
        if gate.faulted || !gate.work.joined() {
            return Err(EBUSY);
        }
        Ok(())
    }

    fn resume(&self) -> Result {
        let mut gate = self.0.gate.lock();
        if !gate.bound {
            return Err(EBUSY);
        }
        // A fault arriving during the pause still reaches containment.
        if gate.work.resume().map_err(|_| EBUSY)? == Schedule::Immediate {
            reschedule(self.0.clone(), 0);
        }
        if gate.faulted {
            return Err(EIO);
        }
        Ok(())
    }

    fn seal_work(&self) -> Result {
        self.0.gate.lock().work.seal();
        flush(&self.0.work);
        if !self.0.gate.lock().work.joined() {
            return Err(EBUSY);
        }
        Ok(())
    }

    fn detach(&self) -> Result {
        if !self.0.gate.lock().work.sealed() {
            return Err(EBUSY);
        }
        let destination = self.0.destination.lock().take();
        drop(destination);
        Ok(())
    }

    fn rejected(&self) {
        let mut gate = self.0.gate.lock();
        gate.rejected = gate.rejected.saturating_add(1);
    }
}
/// One currently executing original effect, not another queue. On a
/// failed or not-yet-qualified transition keep its frame and private TX
/// owner until the original device is fenced. Never replay RX admission.
#[derive(Default)]
struct PendingControl {
    effect: Option<(InterfaceId, mlme::Effect)>,
    routed: Option<Routed>,
    frame: Option<prod::connection::PreparedManagement>,
    ba: Option<ba::ActionTx>,
    notification: Option<notices::Pending>,
}

impl PendingControl {
    fn empty(&self) -> bool {
        self.effect.is_none()
            && self.routed.is_none()
            && self.frame.is_none()
            && self.ba.is_none()
            && self.notification.is_none()
    }
}

impl Destination {
    #[inline(never)]
    fn execute(&self, pending: &mut PendingControl) -> DResult<()> {
        // Only this FIFO worker may execute an accepted effect. All
        // physical calls enter the original Port outside shared Core.
        while let Some((id, effect)) = pending.effect {
            if let Some(notice) = effect.notice {
                if !matches!(notice, mlme::Notice::Port(_, false)) {
                    self.send_notice(
                        pending,
                        notices::Receipt {
                            interface: id,
                            kind: notices::Kind::Live(notice),
                        },
                    )?;
                }
                // The exact delivery was joined. Do not repeat it if
                // the following physical work fails.
                pending.effect = Some((
                    id,
                    mlme::Effect {
                        notice: None,
                        work: effect.work,
                    },
                ));
            }
            let next = self.execute_work(id, effect.work, pending)?;
            pending.effect = (next != mlme::Effect::NONE).then_some((id, next));
        }
        pending.routed = None;
        Ok(())
    }

    #[inline(never)]
    fn execute_connection_drain(
        &self,
        id: InterfaceId,
        ticket: mlme::Ticket,
    ) -> DResult<mlme::Effect> {
        let transport = self
            .core
            .terminal(self.id, |frontend, _| frontend.0.management_transport(id))??;
        transport.drain(ticket)
    }

    #[inline(never)]
    fn execute_terminal_drain(
        &self,
        id: InterfaceId,
        ticket: mlme::Ticket,
    ) -> DResult<mlme::Effect> {
        let transport = self
            .core
            .terminal(self.id, |frontend, _| frontend.0.management_transport(id))??;
        transport.terminate(ticket)
    }

    #[inline(never)]
    fn execute_work(
        &self,
        id: InterfaceId,
        work: mlme::Work,
        pending: &mut PendingControl,
    ) -> DResult<mlme::Effect> {
        if work == mlme::Work::None {
            return Ok(mlme::Effect::NONE);
        }
        if let mlme::Work::Drain(ticket, retirement) = work
            && retirement.transmit
        {
            return self.execute_terminal_drain(id, ticket);
        }
        if let mlme::Work::Drain(ticket, _) | mlme::Work::Recover(ticket) = work {
            return self.execute_connection_drain(id, ticket);
        }
        let transport = self
            .core
            .live(self.id, |frontend, _| frontend.0.management_transport(id))??;
        Ok(match work {
            mlme::Work::None => mlme::Effect::NONE,
            mlme::Work::Prepare(ticket) => transport.prepare_peer(ticket, &self.board)?,
            mlme::Work::MarkAuthenticated(ticket) => transport.mark_authenticated(ticket)?,
            mlme::Work::SplitAuthentication(ticket, _) => {
                self.core.live(self.id, |frontend, registry| {
                    let owner = frontend.0.data.station_mut(id)?;
                    if owner.native.deadline().map(|(current, _)| current) != Some(ticket) {
                        return Err(dispatch::Error::STALE);
                    }
                    frontend
                        .0
                        .initial_authentication(registry, id, crate::mt7925::monotonic_ms())
                })??
            }
            mlme::Work::SendAuthentication(ticket)
            | mlme::Work::SendExternalAuthentication(_, ticket)
            | mlme::Work::RetrySplitAuthentication(_, _, ticket) => {
                pending.frame = Some(transport.prepare_authentication(ticket)?);
                transport.submit(&mut pending.frame)?;
                mlme::Effect::NONE
            }
            mlme::Work::PrepareAssociation(ticket) => {
                transport.prepare_association_transition(ticket)?
            }
            mlme::Work::SendAssociation(ticket, _) => {
                pending.frame = Some(transport.prepare_association(ticket)?);
                transport.submit(&mut pending.frame)?;
                mlme::Effect::NONE
            }
            mlme::Work::ExternalFrame(ticket) => {
                self.send_notice(
                    pending,
                    notices::Receipt {
                        interface: id,
                        kind: notices::Kind::External(ticket),
                    },
                )?;
                mlme::Effect::NONE
            }
            mlme::Work::InstallAssociation(ticket, _) => {
                let routed = pending.routed.as_ref().ok_or(dispatch::Error::STALE)?;
                if routed.effect().work != work {
                    return Err(dispatch::Error::STALE);
                }
                transport.program_association(routed)?;
                // Physical BSS/STA/EDCA and original queue bindings are
                // acknowledged. Join native control-port admission and
                // Installed before #361 commits the original endpoint.
                // Live notices check that endpoint before publication.
                transport.join_data_policy(ticket)?
            }
            mlme::Work::SetPort(ticket, _) => transport.join_data_policy(ticket)?,
            // The association/data owner, userspace notifications and
            // per-WCID physical fence are independent publication gates.
            // Keep the accepted response and exact transition, not a
            // fabricated Installed or Drained acknowledgement.
            _ => return Err(dispatch::Error::UNSUPPORTED),
        })
    }

    #[inline(never)]
    fn send_notice(&self, pending: &mut PendingControl, receipt: notices::Receipt) -> DResult<()> {
        use wireless_cfg80211::runtime::production::EventPhase;
        if pending.notification.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        let (net, request_len) = self.core.terminal(self.id, |frontend, registry| {
            let (owner, _) = frontend.0.data.mlme_notice_owner(registry, receipt)?;
            Ok::<_, dispatch::Error>((
                owner.net().clone(),
                owner.association_ies.as_ref().map_or(0, |ies| ies.len()),
            ))
        })??;
        let frame_len = match pending.routed.as_ref() {
            Some(frame) => frame
                .frame()
                .map_err(|error| dispatch::Error::platform(error.to_errno()))?
                .len(),
            None => 0,
        };
        let capacity = frame_len
            .checked_add(request_len)
            .and_then(|n| n.checked_add(256))
            .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        let result = self.core.notify(
            self.id,
            if receipt.terminal().is_some() {
                EventPhase::Terminal
            } else {
                EventPhase::Live
            },
            self.publisher,
            Some(&net),
            capacity,
            |frontend, registry, output| {
                let event = frontend.0.data.reserve_mlme_notice(
                    registry,
                    receipt,
                    &net,
                    pending.routed.as_ref(),
                    output,
                )?;
                Ok((event, receipt))
            },
            |frontend, registry, original, delivered| {
                let (retired, lifecycle) = frontend.0.finish_mlme_notice(registry, original)?;
                Ok::<_, dispatch::Error>((retired, lifecycle.and(delivered)))
            },
        );
        match result {
            Ok(joined) => {
                let (retired, delivered) = joined?;
                // The original secure request owner is destroyed outside Core.
                drop(retired);
                delivered
            }
            Err(error) => {
                if error.retained.is_some() {
                    pending.notification = Some(notices::Pending {
                        work: error.retained,
                        delivered: error.delivery.ok_or(dispatch::Error::PROTOCOL)?,
                    });
                }
                Err(error.error)
            }
        }
    }

    fn join_notice(&self, pending: &mut PendingControl) -> DResult<()> {
        if let Some(notification) = &mut pending.notification {
            let joined = self.core.finish_notification(
                &mut notification.work,
                notification.delivered,
                |frontend, registry, receipt, _| frontend.0.finish_mlme_notice(registry, receipt),
            )?;
            pending.notification = None;
            let (retired, lifecycle) = joined?;
            drop(retired);
            lifecycle?;
        }
        Ok(())
    }

    /// Handle only recipient-side BA actions here. Other action classes
    /// retain their independent protocol owners; do not reinterpret
    /// arbitrary management traffic as a BA request.
    #[inline(never)]
    fn receive_action(&self, routed: Routed, pending: &mut PendingControl) -> DResult<bool> {
        use wireless_ieee80211::block_ack::Action;
        let recipient = routed
            .with_frame(|header, body| {
                header.first().is_some_and(|fc| fc & 0xfc == 0xd0)
                    && header.get(4).is_some_and(|address| address & 1 == 0)
                    && match Action::parse_body(body) {
                        Ok(Action::AddRequest(_)) => true,
                        Ok(Action::Delete(delete)) => delete.parameters.initiator(),
                        _ => false,
                    }
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        if !recipient {
            return Ok(false);
        }
        let ingress = Ingress {
            core: &self.core,
            wiphy: self.id,
            project: control_data,
        };
        match ingress.receive_rx_ba(&self.port, routed)? {
            ba::Outcome::Reply(reply) => {
                pending.ba = Some(reply);
                self.send_ba(pending)?;
            }
            ba::Outcome::Deleted | ba::Outcome::Ignored => {}
        }
        Ok(true)
    }

    fn send_ba(&self, pending: &mut PendingControl) -> DResult<()> {
        let reply = pending.ba.as_ref().ok_or(dispatch::Error::STALE)?;
        let transport = self.core.live(self.id, |frontend, _| {
            frontend.0.management_transport(reply.route.interface)
        })??;
        transport.submit_ba(&mut pending.ba)
    }
}

impl Effects for Callbacks {
    fn admitting(&self) -> bool {
        let gate = self.0.gate.lock();
        !gate.faulted && !gate.work.sealed()
    }

    fn accepted(&self, routed: Routed) {
        let effect = routed.effect();
        let mut pending = self.0.pending.lock();
        if !pending.empty() {
            self.notify(true);
            return;
        }
        if effect == mlme::Effect::NONE {
            let destination = self.0.destination.lock().clone();
            let result = destination
                .ok_or(dispatch::Error::STALE)
                .and_then(|destination| destination.receive_action(routed, &mut pending));
            match result {
                Ok(true) => {}
                Ok(false) => self.rejected(),
                Err(error) => {
                    // A private reply remains owned on a failed submission.
                    // Ordinary stale/unadmitted actions need no device reset.
                    self.rejected();
                    if pending.ba.is_some()
                        || !matches!(
                            error,
                            dispatch::Error::STALE
                                | dispatch::Error::NOT_CONNECTED
                                | dispatch::Error::PERMISSION
                                | dispatch::Error::UNSUPPORTED
                                | dispatch::Error::BUSY
                                | dispatch::Error::NO_MEMORY
                        )
                    {
                        pr_err!(
                            "MT7925 native recipient BA transition failed: {:?}\n",
                            error
                        );
                        self.notify(true);
                    }
                }
            }
            return;
        }
        pending.effect = Some((routed.interface(), effect));
        pending.routed = Some(routed);
        let destination = self.0.destination.lock().clone();
        let result = destination
            .ok_or(dispatch::Error::STALE)
            .and_then(|destination| destination.execute(&mut pending));
        if let Err(error) = result {
            pr_err!(
                "MT7925 native management transition retained: {:?}\n",
                error
            );
            self.notify(true);
        }
    }

    fn rejected(&self, _: Rejection, notification: DResult<bool>) {
        self.rejected();
        if let Err(error) = notification {
            pr_err!("MT7925 native management notice failed: {:?}\n", error);
            self.notify(true);
        }
    }

    fn expired(&self, _: ba::Inactive, action: DResult<Option<ba::ActionTx>>) {
        match action {
            Ok(Some(reply)) => {
                let mut pending = self.0.pending.lock();
                if !pending.empty() {
                    self.notify(true);
                    return;
                }
                pending.ba = Some(reply);
                let destination = self.0.destination.lock().clone();
                if let Err(error) = destination
                    .ok_or(dispatch::Error::STALE)
                    .and_then(|destination| destination.send_ba(&mut pending))
                {
                    pr_err!("MT7925 native BA reply retained: {:?}\n", error);
                    self.notify(true);
                }
            }
            Ok(None) => {}
            Err(error) => {
                pr_err!("MT7925 native BA expiry failed: {:?}\n", error);
                self.notify(true);
            }
        }
    }

    fn wake(&self) {
        if !self.admitting() {
            return;
        }
        let Some(destination) = self.0.destination.lock().clone() else {
            return;
        };
        let mut pending = self.0.pending.lock();
        if !pending.empty() {
            self.notify(true);
            return;
        }
        loop {
            let effect = destination.core.live(destination.id, |frontend, _| {
                let Some(id) = frontend.0.next_management_effect() else {
                    return Ok(None);
                };
                Ok::<_, dispatch::Error>(
                    frontend
                        .0
                        .take_management_effect(id)?
                        .map(|effect| (id, effect)),
                )
            });
            match effect {
                Ok(Ok(Some(effect))) => pending.effect = Some(effect),
                Ok(Ok(None)) | Err(dispatch::Error::STALE | dispatch::Error::NO_DEVICE) => return,
                Ok(Err(error)) | Err(error) => {
                    pr_err!("MT7925 native management wake failed: {:?}\n", error);
                    self.notify(true);
                    return;
                }
            }
            if let Err(error) = destination.execute(&mut pending) {
                pr_err!("MT7925 native management work retained: {:?}\n", error);
                self.notify(true);
                return;
            }
        }
    }
}

impl WorkItem for CallbackState {
    type Pointer = Arc<Self>;
    fn run(this: Arc<Self>) {
        let faulted = {
            let mut gate = this.gate.lock();
            if !gate.work.begin() {
                return;
            }
            gate.faulted
        };
        let destination = this.destination.lock().clone();
        if let Some(destination) = destination {
            if faulted {
                // A native IRQ fault has already closed the mailbox and
                // masked interrupt admission. For upper-only faults,
                // enter the original live Port to perform the same close.
                let _ = destination
                    .port
                    .with_live(|mut live| live.interface_fault(EIO));
                // No reset or DMA release outside the PCI lifecycle. The
                // original unbind owns the fence and retryable retirement.
                let _ = destination.core.close(destination.id);
            } else {
                let _ = destination
                    .core
                    .inspect_retained(destination.id, |frontend, _| frontend.0.wake());
                // Both terminal and deadline signals enter the original
                // management FIFO; this worker never executes MLME itself.
                destination.control.kick();
            }
        }
        let mut gate = this.gate.lock();
        if gate.work.finish(false) == Schedule::Immediate {
            reschedule(this.clone(), 0);
        }
    }
}
impl Wake for Callbacks {
    fn kick(&self) {
        self.notify(false);
    }
}
impl mt7925_service::Recovery for Callbacks {
    fn fault(&self, fault: Fault) {
        pr_err!("MT7925 native IRQ/service fault: {:?}\n", fault);
        self.notify(true);
    }
}
impl Signals for Callbacks {
    fn wake(&self) {
        self.notify(false);
    }
    fn management(&self, _: InterfaceId) {
        self.notify(false);
    }
    fn record(&self, epoch: Epoch, _: txfree::Record) {
        if epoch != self.0.epoch {
            self.notify(true);
            return;
        }
        let mut gate = self.0.gate.lock();
        gate.terminal = gate.terminal.saturating_add(1);
    }
    fn fault(&self, error: status::Error) {
        pr_err!("MT7925 native terminal fault: {:?}\n", error);
        self.notify(true);
    }
    fn lost(&self, error: dispatch::Error) {
        pr_err!("MT7925 native terminal delivery failed: {:?}\n", error);
        self.notify(true);
    }
}
impl mt7925_inbox::Events for Callbacks {
    fn event(&mut self, observation: Observation<'_>) -> Result {
        let event = observation.event();
        {
            let mut gate = self.0.gate.lock();
            gate.mcu = gate.mcu.saturating_add(1);
        }
        // Connac3 unified firmware assertion, or legacy coredump event.
        // Fail the real boot/command rather than acknowledge recovery.
        if (event.unified() && event.id == 0x0a) || (event.legacy() && event.id == 0xf0) {
            self.notify(true);
            return Err(EIO);
        }
        Ok(())
    }
}
impl mt7925_offchannel::Observer for Callbacks {
    fn offchannel(&mut self, _: offchannel::Notice) -> Result {
        self.rejected();
        Ok(())
    }
}
impl mt7925_cqm::Observer for Callbacks {
    fn cqm(&mut self, _: cqm::Notice) -> Result {
        self.rejected();
        Ok(())
    }
}
impl ReceiveSink for Callbacks {
    fn discontinuity(&mut self, epoch: Epoch, _: RingKind) {
        if epoch != self.0.epoch {
            self.notify(true);
        }
        self.rejected();
    }
    fn frame(
        &mut self,
        epoch: Epoch,
        _: RingKind,
        _: PacketKind,
        _: &mut Frame<'_, CpuPacket>,
    ) -> Result {
        if epoch != self.0.epoch {
            return Err(EIO);
        }
        let mut gate = self.0.gate.lock();
        gate.rx = gate.rx.saturating_add(1);
        Ok(())
    }
}
/// The native RX callback retains the actual deferred service, not a
/// second queue or a direct Core/Port entry. It can run during unbind;
/// closure is checked against the original host gate.
#[derive(Clone)]
struct ControlRx {
    callbacks: Callbacks,
    service: ManagementService,
}

impl Management for ControlRx {
    fn receive_management(&self, packet: mt7925_rx::ManagementPacket) -> Result {
        if packet.capture().source().link().station.epoch != self.callbacks.0.epoch {
            return Err(EIO);
        }
        if self.service.enqueue(packet).is_err() {
            self.callbacks.rejected();
        }
        Ok(())
    }

    fn non_data(&self, epoch: Epoch, _: rx_normalize::Frame<'_, '_, CpuPacket>) -> Result {
        if epoch != self.callbacks.0.epoch {
            return Err(EIO);
        }
        self.callbacks.rejected();
        Ok(())
    }

    fn rejected(&self, _: Epoch, _: mt7925_rx::ReceiveError) {
        self.callbacks.rejected();
    }

    fn malformed(&self, _: Epoch, _: PacketKind, _: mac_rx::Error) {
        self.callbacks.rejected();
    }

    fn discarded(
        &self,
        _: wireless_mt7925::rx_admission::Link,
        _: wireless_mac80211::reorder::Discard,
    ) {
        self.callbacks.rejected();
    }

    fn inactive(
        &self,
        peer: NonZeroU64,
        agreement: wireless_mac80211::rx_ba::Agreement,
        ticket: core::result::Result<
            wireless_mt7925::rx_dispatch::peer::LaneTicket,
            wireless_mt7925::rx_dispatch::peer::Error,
        >,
    ) {
        let event = ba::Inactive {
            peer,
            agreement,
            ticket,
        };
        if self.service.enqueue_inactive(event).is_err() {
            // The original timer has already closed the lane. Losing an
            // admitted expiry in a live epoch is a containment condition,
            // not an ordinary RX pressure drop.
            let sealed = self.callbacks.0.gate.lock().work.sealed();
            if !sealed {
                self.callbacks.notify(true);
            }
        }
    }
}

impl production_rx::Observer for ControlRx {
    fn data_result(
        &self,
        _: wireless_mt7925::rx_admission::Link,
        result: DResult<production_rx::Report>,
    ) {
        if result.is_err() {
            self.callbacks.notify(true);
        }
        self.callbacks.rejected();
    }
}

// Board::new already checked the exact PCI identity, firmware images
// and installation. This capability authorizes reception only.
struct WyseScan {
    layout: Layout,
    expires_ms: u64,
}

// SAFETY: no initiating waveform is admitted. Cleanup and the MCU
// publication path are bound to the exact qualified firmware layout;
// a transmit fence cannot be produced by this receive-only owner.
unsafe impl scan_service::Qualification<Native> for WyseScan {
    fn retirement_layout(&self) -> Layout {
        self.layout
    }

    fn requests(
        &mut self,
        channel: Channel,
        passive: bool,
        now_ms: u64,
    ) -> DResult<scan_service::Requests> {
        if !passive || self.expires_ms <= now_ms {
            return Err(dispatch::Error::PERMISSION);
        }
        let (class, phy) = match channel.band {
            Band::Ghz2 | Band::Ghz5 => (rf::PowerClass::Legacy, rf::Phy::Ofdm),
            Band::Ghz6 => (rf::PowerClass::Lpi, rf::Phy::He),
            _ => return Err(dispatch::Error::INVALID),
        };
        let frequency = channel.frequency_khz().ok_or(dispatch::Error::INVALID)?;
        let channel = rf::ChannelDef::new(channel, rf::Width::Mhz20, frequency, None, 0)
            .map_err(|_| dispatch::Error::INVALID)?;
        let expires_ms = now_ms.saturating_add(5_000).min(self.expires_ms);
        Ok(scan_service::Requests {
            primary: rf::Request {
                channel,
                operation: rf::Operation::Listen(class),
                phy,
                power: None,
                expires_ms,
            },
            secondary: None,
        })
    }

    fn transmit_fence(&mut self, _: &mut Live<'_, Native>, _: offchannel::Ticket) -> Result<bool> {
        Err(EACCES)
    }
}

kernel::sync::global_lock! {
    // SAFETY: Module initializes before PCI registration and clears the
    // slot after PCI unregister; no callback can run after removal.
    unsafe(uninit) static FAMILY: Mutex<Option<Family<Wyse>>> = None;
}
struct Wyse {
    family: Family<Self>,
    identity: Identity,
    callbacks: Callbacks,
    management: ManagementService,
    installation: Option<Installation<board_policy::Ranges>>,
    board: Option<BoardOwner>,
}
fn family_clone(family: &Family<Wyse>) -> Family<Wyse> {
    Family {
        core: family.core.clone(),
        publisher: family.publisher,
        notifier: family.notifier.clone(),
    }
}

// SAFETY: all original callbacks retain the device epoch, defer process
// work outside the IRQ/Port/Core locks, and synchronously seal/join before
// native retirement. The shared Publication owns interface cleanup.
unsafe impl Host for Wyse {
    type Profile = Published;
    type Composite = Composite;
    type Global = Global;
    type Signals = Callbacks;
    type Management = ControlRx;
    type Events = Callbacks;
    type Other = Callbacks;
    type Recovery = Callbacks;
    type Scan = WyseScan;
    fn prepare(pdev: &pci::Device<DeviceCore>, epoch: Epoch) -> Result<Self> {
        let identity = board_policy::identity(pdev)?;
        let installation = board_policy::load(pdev)?;
        let family = family_clone(FAMILY.lock().as_ref().ok_or(ENODEV)?);
        let callbacks = Callbacks::allocate(epoch)?;
        let management = ManagementService::allocate(
            epoch,
            callbacks.clone(),
            const { NonZeroUsize::new(64).unwrap() },
        )?;
        Ok(Self {
            family,
            identity,
            callbacks,
            management,
            installation: Some(installation),
            board: None,
        })
    }
    fn limits(&self) -> mt7925_device::Limits {
        mt7925_device::Limits {
            rx: mt7925_setup::ReceiveLimits {
                fragments: const { NonZeroUsize::new(32).unwrap() },
                bytes: const { NonZeroUsize::new(65536).unwrap() },
                extent: const { NonZeroU16::new(2048).unwrap() },
            },
            assembly: wireless_mt7925::rx_admission::Limits {
                parts: const { NonZeroU16::new(64).unwrap() },
                bytes: const { NonZeroU32::new(65536).unwrap() },
            },
            association: mt7925_association::Limits {
                fragments_per_link: const { NonZeroUsize::new(16).unwrap() },
                fragment_bytes: const { NonZeroUsize::new(65536).unwrap() },
                fragment_timeout_ms: const { NonZeroU64::new(2000).unwrap() },
            },
            scan: crate::mt7925_scan::Limits {
                records: const { NonZeroUsize::new(256).unwrap() },
                bytes: const { NonZeroUsize::new(512 * 1024).unwrap() },
            },
            mailbox_records: const { NonZeroUsize::new(64).unwrap() },
            poll_budget: const { NonZeroUsize::new(64).unwrap() },
        }
    }
    fn signals(&self) -> Callbacks {
        self.callbacks.clone()
    }
    fn management(&self) -> ControlRx {
        ControlRx {
            callbacks: self.callbacks.clone(),
            service: self.management.clone(),
        }
    }
    fn management_wake(&self) -> Result<Arc<dyn Wake>> {
        Ok(Arc::new(self.management.clone(), GFP_KERNEL)?)
    }
    fn recovery(&self) -> Callbacks {
        self.callbacks.clone()
    }
    fn callbacks(
        &mut self,
        _: &Arc<Stations<Account, Status>>,
    ) -> Result<(Callbacks, [Callbacks; 2])> {
        Ok((
            self.callbacks.clone(),
            [self.callbacks.clone(), self.callbacks.clone()],
        ))
    }
    fn family(&self) -> Result<Family<Self>> {
        Ok(family_clone(&self.family))
    }
    fn initial(&mut self, live: &mut Live<'_, Native>) -> Result<Initial> {
        if self.callbacks.0.gate.lock().faulted || self.board.is_some() {
            return Err(EIO);
        }
        let band = |width| {
            Some(profile::BandLimit {
                width,
                modes: profile::Modes::ALL,
                power_dbm: 30,
            })
        };
        let mut boot = Boot {
            profile: profile::Limits {
                roles: profile::Roles::one(profile::Role::Station),
                bands: [
                    band(profile::Width::Mhz40),
                    band(profile::Width::Mhz160),
                    band(profile::Width::Mhz160),
                ],
                streams: 2,
                random_scan: false,
            },
            common: capability::Common {
                roles: capability::Role::Station.bit(),
                features: 0,
                extended: [0; 4],
                mlo_roles: 0,
                max_links: 1,
                netns: false,
            },
            combinations: &[],
            configuration: Configuration {
                interfaces: const { NonZeroUsize::new(1).unwrap() },
                host_capacity: const { NonZeroUsize::new(64).unwrap() },
                host_budget: const { NonZeroUsize::new(32).unwrap() },
                timing: mlme::Timing {
                    reports_ack: false,
                    firmware_sme: false,
                    driver_ms: const { NonZeroU32::new(1000).unwrap() },
                    external_ms: const { NonZeroU32::new(10000).unwrap() },
                    firmware_ms: const { NonZeroU32::new(10000).unwrap() },
                },
                limits: Limits::default(),
            },
            scheduler: tx_scheduler::Policy {
                aql: false,
                tx_airtime: false,
                rx_airtime: false,
                threshold: 0,
                limits: [tx_scheduler::Limits::new(0, 0).ok_or(EINVAL)?; 4],
                weight: const { NonZeroU16::new(256).unwrap() },
                active_us: 100000,
            },
            queues: const { NonZeroUsize::new(16).unwrap() },
            packets: const { NonZeroUsize::new(128).unwrap() },
            statuses: const { NonZeroUsize::new(128).unwrap() },
            rf_grants: const { NonZeroUsize::new(32).unwrap() },
            rf_networks: const { NonZeroUsize::new(1).unwrap() },
            pump_budget: const { NonZeroUsize::new(32).unwrap() },
        };
        let installation = self.installation.take().ok_or(ENODEV)?;
        let (initial, board) =
            board_policy::prepare::<Self, _>(self.identity, live, &mut boot, installation)?;
        self.board = Some(Arc::new(board, GFP_KERNEL)?);
        pr_info!(
            "MT7925 native firmware boot and receive-only regulatory transaction acknowledged\n"
        );
        Ok(initial)
    }
    fn scan(&mut self, _: &Published) -> Result<Option<physical::Scan<WyseScan>>> {
        let board = self.board.as_ref().ok_or(ENODEV)?;
        let layout = board.scan_layout();
        Ok(Some(physical::Scan {
            qualification: WyseScan {
                layout,
                expires_ms: board.expires_ms(),
            },
            timing: scan_service::Timing {
                drain_ms: const { NonZeroU64::new(3000).unwrap() },
                poll_ms: const { NonZeroU32::new(10).unwrap() },
            },
            records: const { NonZeroUsize::new(256).unwrap() },
        }))
    }
    fn wrap(device: KBox<Device>) -> Composite {
        Composite(device, None)
    }
    fn project(frontend: &mut Composite) -> DResult<&mut Device> {
        Ok(&mut frontend.0)
    }
    fn project_ref(frontend: &Composite) -> DResult<&Device> {
        Ok(&frontend.0)
    }
    fn bind(&mut self, family: &Family<Self>, id: WiphyId, port: &Arc<Port<Native>>) -> Result {
        let board = self.board.as_ref().ok_or(ENODEV)?.clone();
        family
            .core
            .preparing(id, |frontend| {
                if frontend.1.is_some() {
                    return Err(EBUSY);
                }
                frontend.1 = Some(board.clone());
                Ok(())
            })
            .map_err(|error| Error::from_errno(error.linux()))??;
        self.management
            .bind(
                port.clone(),
                family.core.clone(),
                id,
                control_data,
                family.publisher,
                const { NonZeroUsize::new(65536).unwrap() },
            )
            .map_err(|error| Error::from_errno(error.linux()))?;
        self.callbacks.bind(Destination {
            core: family.core.clone(),
            id,
            port: port.clone(),
            control: self.management_wake()?,
            board,
            publisher: family.publisher,
        })
    }
    fn pause_join(&mut self) -> Result {
        self.callbacks.pause_join()?;
        self.management
            .pause_join()
            .map_err(|error| Error::from_errno(error.linux()))?;
        let destination = self.callbacks.0.destination.lock().clone().ok_or(ENODEV)?;
        let mut pending = self.callbacks.0.pending.lock();
        destination
            .join_notice(&mut pending)
            .map_err(|error| Error::from_errno(error.linux()))?;
        if !pending.empty() || self.callbacks.0.gate.lock().faulted {
            return Err(EBUSY);
        }
        Ok(())
    }

    fn resume(&mut self) -> Result {
        self.management
            .resume()
            .map_err(|error| Error::from_errno(error.linux()))?;
        self.callbacks.resume()
    }

    fn close(&mut self) -> Result {
        // Stop wake producers, then join the single management FIFO
        // while its exact effect destination is still retained.
        self.callbacks.seal_work()?;
        self.management
            .close_join()
            .map_err(|error| Error::from_errno(error.linux()))?;
        let destination = self.callbacks.0.destination.lock().clone();
        if let Some(destination) = destination {
            destination
                .join_notice(&mut self.callbacks.0.pending.lock())
                .map_err(|error| Error::from_errno(error.linux()))?;
        }
        self.callbacks.detach()
    }
    fn retired(&mut self, retired: &DeviceRetirement<'_, Native>) -> Result {
        if retired.epoch() != self.callbacks.0.epoch {
            return Err(EINVAL);
        }
        self.close()?;
        *self.callbacks.0.pending.lock() = PendingControl::default();
        let gate = self.callbacks.0.gate.lock();
        pr_info!(
            "MT7925 native retired: MCU {}, other RX {}, rejected {}, terminal {}, faulted {}\n",
            gate.mcu,
            gate.rx,
            gate.rejected,
            gate.terminal,
            gate.faulted
        );
        Ok(())
    }
}

/// Module initialization publishes exactly one family and shared notifier
/// before PCI driver registration. The original bus registration retires
/// before either common owner is dropped.
pub(crate) struct Module {
    pci: Option<PciRegistration>,
    family: FamilyRegistration,
}
impl kernel::Module for Module {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: once per module lifetime, before any PCI callback.
        unsafe { FAMILY.init() };
        let family = FamilyRegistration::register(
            Global,
            production_core::Capacities {
                inventory: (1, 1, 1),
                devices: 1,
                work: 64,
                reply_bytes: 64 * 1024,
            },
        )?;
        let notifier = Arc::new(native_netdev::Notifier::register()?, GFP_KERNEL)?;
        *FAMILY.lock() = Some(Family {
            core: family.core(),
            publisher: family.publisher(),
            notifier,
        });
        // SAFETY: one original driver registration after common ownership.
        let pci = match unsafe {
            physical::register::<Wyse>(kernel::c_str!("wireless_mt7925_native"), module)
        } {
            Ok(pci) => pci,
            Err(error) => {
                let owner = FAMILY.lock().take();
                drop(owner);
                return Err(error);
            }
        };
        Ok(Self {
            pci: Some(pci),
            family,
        })
    }
}
impl Drop for Module {
    fn drop(&mut self) {
        // No global lock across Linux bus callbacks or notifier teardown.
        drop(self.pci.take());
        let owner = FAMILY.lock().take();
        drop(owner);
        if !self.family.core().empty() {
            pr_err!("MT7925 module retained native device ownership at exit\n");
        }
    }
}
