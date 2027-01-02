// SPDX-License-Identifier: GPL-2.0-only
//! Bind the complete native MT7925 Linux owner graph before DMA exposure.
//!
//! The upper PCI/MAC owner must serialize entry and removal, and retain
//! this object if retirement fails. A physical fence is never inferred
//! from software admission, firmware responses or WFDMA idle alone.

use core::num::NonZeroUsize;
use kernel::{device::Core, pci, prelude::*, sync::Arc};
use wireless_mt7925::{
    boot::Time,
    device_config::Inventory,
    lifecycle::{self, State},
    pci::RingKind,
    session::Epoch,
    status::{self, Station},
    token, tx, tx_admission,
};

use super::{
    mt7925::{CommandRing, Fence, LinuxTime, ReceiveQueue, ReceiveSink},
    mt7925_association::{self, Association},
    mt7925_cqm::{EventsFor, Observer},
    mt7925_irq::Workers,
    mt7925_mac::{MacSink, Mapped, Packet, SubmitFailure, SubmitProblem},
    mt7925_pci::Registered,
    mt7925_rx::Receiver,
    mt7925_scan,
    mt7925_service::{CommandResources, Commands, Engine, Receive, Recovery},
    mt7925_setup::{self, Context, ReceiveLimits, RetireFailure},
    mt7925_station::{self, Stations},
    mt7925_status::{Delivery, ReportPolicy, RxStatus, StatusService},
    mt7925_tx::{Queue, TokenSlots, TxFreeSink, TxService},
};

/// Join the native hardware authority with the shared scheduler's exact
/// original account. Validation collects receipts without arming them;
/// the batch hook runs once, before any native token/PID publication.
struct AccountPublication<'a, U, V> {
    upper: &'a mut U,
    validate_native: V,
}

impl<T, U, V> tx::Publication<Mapped<T>, Error> for AccountPublication<'_, U, V>
where
    U: tx::Publication<T, Error>,
    V: FnMut(&Mapped<T>) -> Result,
{
    fn validate(&mut self, owner: &Mapped<T>) -> Result {
        (self.validate_native)(owner)?;
        self.upper.validate(owner.account())
    }

    fn arm_batch(&mut self) -> Result {
        self.upper.arm_batch()
    }

    fn arm(&mut self, owner: &Mapped<T>) -> Result {
        self.upper.arm(owner.account())
    }

    fn rollback(&mut self, owner: &Mapped<T>) -> Result {
        self.upper.rollback(owner.account())
    }
}

type Status<T, C> = Arc<StatusService<T, C>>;
type Tx<T, C> = Arc<TxService<Mapped<T>, Status<T, C>>>;
type Rx<T, C, D> = Receiver<Arc<Association<T, C, D>>>;
type Sink<T, C, D, S> =
    TxFreeSink<Mapped<T>, Status<T, C>, MacSink<RxStatus<T, C, Rx<T, C, D>>, S>>;
type Native<T, C, E, D, S, F> = Engine<EventsFor<E, T, C>, Sink<T, C, D, S>, Tx<T, C>, F>;

#[derive(Debug)]
pub(crate) enum Failure {
    Kernel(Error),
    Setup(mt7925_setup::Failure),
    Station(mt7925_station::Failure),
    Association(mt7925_association::Failure),
    InitialRefill { kind: RingKind, error: Error },
    Retire(RingKind),
    Status(status::Error),
}

/// Initial peer preparation can fail before the original WCID is ever
/// visible, or after an operation that needs the physical retirement fence.
/// Only successful cancellation of the actual reserved WCID proves the former.
#[derive(Debug)]
pub(crate) enum PrepareFailure {
    Private(Failure),
    Uncertain(Failure),
}

#[derive(Debug)]
pub(crate) enum OperationFailure {
    Identity,
    Lifecycle(lifecycle::Failure<Failure>),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}
impl From<mt7925_setup::Failure> for Failure {
    fn from(error: mt7925_setup::Failure) -> Self {
        Self::Setup(error)
    }
}
impl From<mt7925_station::Failure> for Failure {
    fn from(error: mt7925_station::Failure) -> Self {
        Self::Station(error)
    }
}

impl From<mt7925_association::Failure> for Failure {
    fn from(error: mt7925_association::Failure) -> Self {
        Self::Association(error)
    }
}

pub(crate) struct Limits {
    pub(crate) rx: ReceiveLimits,
    pub(crate) assembly: wireless_mt7925::rx_admission::Limits,
    pub(crate) association: mt7925_association::Limits,
    pub(crate) scan: mt7925_scan::Limits,
    pub(crate) mailbox_records: NonZeroUsize,
    pub(crate) poll_budget: NonZeroUsize,
}

/// Each slot retains its original owner across a failed drain or release.
enum RetireSlot<R> {
    Installed,
    Detached(RetireFailure<R>),
    Retired,
}

struct Retirement<T> {
    tx: RetireSlot<Queue<Mapped<T>>>,
    mcu: RetireSlot<CommandRing>,
    firmware: RetireSlot<CommandRing>,
    rx_mcu: RetireSlot<ReceiveQueue>,
    rx_data: RetireSlot<ReceiveQueue>,
}

impl<T> Retirement<T> {
    const fn new() -> Self {
        Self {
            tx: RetireSlot::Installed,
            mcu: RetireSlot::Installed,
            firmware: RetireSlot::Installed,
            rx_mcu: RetireSlot::Installed,
            rx_data: RetireSlot::Installed,
        }
    }
}

impl<R> RetireSlot<R> {
    fn detach(&mut self, take: impl FnOnce() -> Result<R>) -> Result {
        if matches!(self, Self::Installed) {
            *self = Self::Detached(RetireFailure::Ring(take()?));
        }
        Ok(())
    }

    /// Retry the retained owner, never a replacement ring or allocation.
    #[inline(never)]
    fn retire(
        &mut self,
        fence: &Fence,
        kind: RingKind,
        drain: impl FnOnce(R, &Fence) -> core::result::Result<(), RetireFailure<R>>,
    ) -> core::result::Result<(), Failure> {
        match core::mem::replace(self, Self::Retired) {
            Self::Installed => {
                *self = Self::Installed;
                Err(Failure::Retire(kind))
            }
            Self::Retired => Ok(()),
            Self::Detached(owner) => {
                let result = match owner {
                    RetireFailure::Ring(ring) => drain(ring, fence),
                    RetireFailure::Backend(backend) => {
                        backend.release(fence).map_err(RetireFailure::Backend)
                    }
                };
                if let Err(owner) = result {
                    *self = Self::Detached(owner);
                    return Err(Failure::Retire(kind));
                }
                Ok(())
            }
        }
    }
}

struct Parts<T, C, E, D, S, F>
where
    T: Send + 'static,
    C: Delivery<T>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    // Drop registration before any context/worker resources, including
    // on an exceptional path where the explicit retirement was abandoned.
    registered: Option<Registered<Native<T, C, E, D, S, F>>>,
    workers: Option<Workers<Native<T, C, E, D, S, F>>>,
    engine: Arc<Native<T, C, E, D, S, F>>,
    status: Status<T, C>,
    stations: Arc<Stations<T, C>>,
    association: Arc<Association<T, C, D>>,
    tx: Tx<T, C>,
    context: KBox<Context>,
    global: Station,
    fence: Option<Fence>,
    retirement: KBox<Retirement<T>>,
}

impl<T, C, E, D, S, F> Parts<T, C, E, D, S, F>
where
    T: Send + 'static,
    C: Delivery<T>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    fn close(&mut self) -> core::result::Result<(), Failure> {
        self.context.close_radio();
        self.status.close();
        // Both normal and failed registration paths close the mailbox.
        // This wakes any sleeping command before waiting for its lock.
        if let Some(registered) = self.registered.take() {
            registered.close_registration();
        } else if let Err(error) = self.context.control.close() {
            pr_err!("MT7925 control close during retirement: {:?}\n", error);
        }
        self.workers = None;
        let commands = self.engine.join_closed().map_err(Failure::Kernel);
        let association = self.association.close_and_join().map_err(Failure::Kernel);
        let status = self.status.join().map_err(Failure::Kernel);
        commands.and(association).and(status)?;
        Ok(())
    }

    #[inline(never)]
    fn detach_commands(&mut self) -> Result {
        let retirement = &mut self.retirement;
        if matches!(retirement.mcu, RetireSlot::Installed) {
            if !matches!(retirement.firmware, RetireSlot::Installed) {
                return Err(EIO);
            }
            let (mcu, firmware) = self.engine.take_closed_commands()?.into_rings();
            retirement.mcu = RetireSlot::Detached(RetireFailure::Ring(mcu));
            retirement.firmware = RetireSlot::Detached(RetireFailure::Ring(firmware));
        }
        Ok(())
    }

    #[inline(never)]
    fn drain(&mut self) -> core::result::Result<(), Failure> {
        self.detach_commands()?;
        let fence = self.fence.as_ref().ok_or(EINVAL)?;
        let retirement = &mut *self.retirement;
        // Data tokens retain payload and metadata mappings. Their final
        // cancellations must precede the status-pool drain.
        retirement.tx.detach(|| self.tx.detach(fence))?;
        retirement
            .tx
            .retire(fence, RingKind::TxData, |queue, fence| {
                self.tx.drain(queue, fence)
            })?;
        self.status
            .drain_after_fence(fence)
            .map_err(Failure::Status)?;
        retirement
            .mcu
            .retire(fence, RingKind::TxMcu, mt7925_setup::retire)?;
        retirement
            .firmware
            .retire(fence, RingKind::TxFirmware, mt7925_setup::retire)?;
        retirement
            .rx_mcu
            .detach(|| self.engine.take_closed_receive(RingKind::RxMcu))?;
        retirement
            .rx_mcu
            .retire(fence, RingKind::RxMcu, mt7925_setup::retire_receive)?;
        retirement
            .rx_data
            .detach(|| self.engine.take_closed_receive(RingKind::RxData))?;
        retirement
            .rx_data
            .retire(fence, RingKind::RxData, mt7925_setup::retire_receive)?;
        Ok(())
    }
}

/// Borrow the one initialized graph under the upper device-operation gate.
/// No callback may retain an engine, TX service or registration beyond
/// that gate. Regulatory/association admission remains a MAC responsibility.
pub(crate) struct Live<'a, T, C, E, D, S, F>
where
    T: Send + 'static,
    C: Delivery<T>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    pub(crate) context: &'a mut Context,
    pub(crate) stations: &'a Arc<Stations<T, C>>,
    pub(crate) association: &'a Arc<Association<T, C, D>>,
    tx: &'a Tx<T, C>,
    pub(crate) engine: &'a Arc<Native<T, C, E, D, S, F>>,
    pub(crate) registered: &'a Registered<Native<T, C, E, D, S, F>>,
    pub(crate) global: Station,
    pub(crate) inventory: Inventory,
}

/// Original shared topology, resolved before touching the physical station
/// registry. The native peer lifetime was minted by this association owner.
#[derive(Clone, Copy)]
pub(crate) struct PeerPreparation {
    pub(crate) interface: Station,
    pub(crate) peer: core::num::NonZeroU64,
    pub(crate) number: u8,
    pub(crate) lifetime: core::num::NonZeroU64,
    pub(crate) local: [u8; 6],
    pub(crate) protocol: u16,
    pub(crate) initial: wireless_mt7925::control::InitialPeer,
}

/// Exact retained client BSS and its original key-programming link.
#[derive(Clone, Copy)]
struct RetiringLink {
    interface: Station,
    broadcast: Station,
    binding: wireless_mt7925::key::Binding,
    lifetime: core::num::NonZeroU64,
}

/// One native doorbell under station-operation -> association -> Core.
/// This receipt owns no data and is consumed by the producer write.
pub(crate) struct TxPublication<
    'a,
    T: Send + 'static,
    C: Delivery<T>,
    D: mt7925_association::Delivery,
> {
    context: &'a Context,
    stations: &'a Stations<T, C>,
    tx: &'a Tx<T, C>,
    producer: mt7925_association::Producer<'a, T, C, D>,
}

impl<T: Send + 'static, C: Delivery<T>, D: mt7925_association::Delivery>
    TxPublication<'_, T, C, D>
{
    /// The association gate is already held, so the accepted BA response
    /// cannot race an inactivity expiry or replacement at the doorbell.
    pub(crate) fn check_ba(&self, reply: &super::mt7925_runtime_control::ba::ActionTx) -> Result {
        use super::mt7925_runtime_control::ba::Guard;
        let current = match reply.guard() {
            // Originator sessions are revalidated in the shared Core.
            Guard::None | Guard::Request(_) | Guard::Delete(_) => true,
            Guard::Active(ticket) => self.producer.check_ba(ticket, false),
            Guard::Retired(ticket) => self.producer.check_ba(ticket, true),
        };
        if !current {
            return Err(Error::from_errno(
                wireless_cfg80211::dispatch::Error::STALE.linux(),
            ));
        }
        Ok(())
    }

    /// Revalidate native owners and the shared batch before the doorbell.
    #[inline(never)]
    pub(crate) fn publish(
        self,
        upper: &mut impl tx::Publication<T, Error>,
    ) -> core::result::Result<usize, tx::Error<Error>> {
        self.producer.with_tx(|peer| {
            self.stations.encode(|registry| {
                if !self.context.ready_for(registry.epoch()) || !self.context.home_tx_allowed() {
                    return Err(tx::Error::Publication(EBUSY));
                }
                self.tx.publish_checked(&mut AccountPublication {
                    upper,
                    validate_native: |owner: &Mapped<T>| {
                        owner
                            .authority()
                            .ok_or(EIO)?
                            .check(registry, self.context.regulatory(), &mut *peer)
                            .map_err(|_| EACCES)
                    },
                })
            })
        })
    }
}

impl<T, C, E, D, S, F> Live<'_, T, C, E, D, S, F>
where
    T: Send + 'static,
    C: Delivery<T>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    pub(super) fn netdev_capacity(&self) -> Result<usize> {
        if !self.context.rf_allowed() {
            return Err(EBUSY);
        }
        self.tx.netdev_capacity()
    }

    pub(super) fn netdev_credit(&self) -> Result<bool> {
        if !self.context.rf_allowed() {
            return Err(EBUSY);
        }
        self.tx.netdev_credit()
    }

    /// A possibly published packet cannot be canceled. Close the original
    /// controller and notify recovery without releasing its DMA owner.
    pub(super) fn netdev_fault(&self) {
        use super::mt7925_irq::{Cause, Service};
        if let Some(fault) = self.context.control.signal_fault(Cause::Service {
            poll: wireless_mt7925::dma::Poll::Tx,
            error: EIO,
        }) {
            self.engine.fault(fault);
        }
    }

    /// A failed policy drain or partially applied country requires native
    /// recovery, not another host revision on a possibly transmitting device.
    pub(super) fn regulatory_fault(&mut self, error: Error) {
        self.rf_fault(super::mt7925_irq::Cause::Regulatory(error));
    }

    pub(super) fn scan_fault(&mut self, error: Error) {
        self.rf_fault(super::mt7925_irq::Cause::Scan(error));
    }

    pub(super) fn interface_fault(&mut self, error: Error) {
        self.rf_fault(super::mt7925_irq::Cause::Interface(error));
    }

    fn rf_fault(&mut self, cause: super::mt7925_irq::Cause) {
        use super::mt7925_irq::Service;
        self.context.close_radio();
        if let Some(fault) = self.context.control.signal_fault(cause) {
            self.engine.fault(fault);
        }
    }

    /// Explicit laboratory qualification, not an ordinary RF operation.
    ///
    /// # Safety
    /// The original Port operation is exclusive, the exact target is
    /// approved for the experiment, and prior response producers that
    /// could alias this transaction have been excluded.
    #[inline(never)]
    pub(crate) unsafe fn qualify_hminfo<'a>(
        &mut self,
        probe: wireless_mt7925::hminfo::Probe,
        output: &'a mut wireless_mt7925::hminfo::Capture<'_>,
    ) -> core::result::Result<wireless_mt7925::hminfo::Exchange<'a>, mt7925_setup::DiagnosticFailure>
    {
        // SAFETY: the original Port owner supplies the qualification and
        // physical response producer exclusion described above.
        let result = unsafe { self.context.qualify_hminfo(self.engine, probe, output) };
        self.finish_diagnostic(result)
    }

    /// Explicit association-context laboratory exchange. Select the probe
    /// from the acknowledged operating band and compare the raw station
    /// label to the actual live native peer/link. No CNM event binding or
    /// metric ownership is granted.
    ///
    /// # Safety
    /// The same original Port operation and solicited response producer
    /// exclusion required by qualify_hminfo.
    #[inline(never)]
    pub(crate) unsafe fn qualify_station_hminfo<'a>(
        &mut self,
        peer: Station,
        output: &'a mut wireless_mt7925::hminfo::Capture<'_>,
    ) -> core::result::Result<
        wireless_mt7925::cnm_residency::StationDiagnostic<'a>,
        mt7925_setup::DiagnosticFailure,
    > {
        output.clear();
        let result = self.stations.serialize_tx(|| {
            let admission =
                self.diagnostic_link(peer)
                    .ok_or(mt7925_setup::DiagnosticFailure::Association(
                        wireless_mt7925::cnm_residency::Error::Target,
                    ))?;
            let request = self
                .stations
                .begin_station_probe(&self.context.mailbox, admission)?;
            // SAFETY: the original Port owner supplies the same physical
            // laboratory and response-producer exclusion contract as qualify_hminfo.
            let reply = unsafe {
                self.context
                    .qualify_station_hminfo(self.engine, request, output)
            }?;
            self.stations
                .finish_station_probe(self.diagnostic_link(peer), reply)
        });
        self.finish_diagnostic(result)
    }

    // Reuse the original association admission lookup. No association
    // mutex or registry lock is retained across the MCU wait.
    fn diagnostic_link(&self, peer: Station) -> Option<wireless_mt7925::rx_admission::Link> {
        use wireless_mt7925::tx_admission::OwnerContext;
        self.association.with_tx(|lookup| match lookup(peer) {
            Some(OwnerContext::Peer(context)) => Some(context.link),
            _ => None,
        })
    }

    fn finish_diagnostic<R>(
        &mut self,
        result: core::result::Result<R, mt7925_setup::DiagnosticFailure>,
    ) -> core::result::Result<R, mt7925_setup::DiagnosticFailure> {
        if matches!(result, Err(mt7925_setup::DiagnosticFailure::Exchange(_)))
            && !self.engine.ordinary_admitted()
        {
            // A rejected or ambiguous published command cannot silently
            // leave an otherwise live data plane with a faulted MCU owner.
            self.interface_fault(EIO);
        }
        result
    }

    /// Stage an original frame only after validating the exact association,
    /// firmware link selectors, key identity and full RF egress inventory.
    /// No DMA mapping or status reservation happens before admission.
    #[inline(never)]
    pub(crate) fn stage_mac(
        &self,
        packet: Packet<T>,
        policy: ReportPolicy,
        key: Option<wireless_mac80211::rx_security::KeyEpoch>,
        grants: &[tx_admission::Grant],
        mut qualify: impl FnMut(tx_admission::Waveform, wireless_mt7925::regulatory::Permit) -> Result,
    ) -> core::result::Result<token::Ticket, SubmitFailure<T>> {
        let result = self.stations.serialize_tx(|| {
            self.association.with_tx(|peer| {
                self.stations.encode(|registry| {
                    let authority =
                        self.authorize_tx(registry, &packet, key, grants, peer, &mut qualify);
                    match authority {
                        Ok(authority) => self.tx.stage_mac(
                            self.context.resources.device(),
                            packet,
                            policy,
                            &authority,
                        ),
                        Err(error) => Err(SubmitFailure {
                            problem: SubmitProblem::Admission(error),
                            packet: Some(packet),
                        }),
                    }
                })
            })
        });
        if let Err(SubmitFailure {
            problem: SubmitProblem::StatusCleanup(error),
            ..
        }) = &result
        {
            self.tx.report_cleanup_fault(*error);
        }
        result
    }

    #[inline(never)]
    fn authorize_tx(
        &self,
        registry: &wireless_mt7925::station::Registry,
        packet: &Packet<T>,
        key: Option<wireless_mac80211::rx_security::KeyEpoch>,
        grants: &[tx_admission::Grant],
        peer: &mut dyn FnMut(Station) -> Option<tx_admission::OwnerContext>,
        qualify: &mut dyn FnMut(
            tx_admission::Waveform,
            wireless_mt7925::regulatory::Permit,
        ) -> Result,
    ) -> core::result::Result<tx_admission::Authority, tx_admission::Error> {
        if !self.context.ready_for(packet.station.epoch) || !self.context.home_tx_allowed() {
            return Err(tx_admission::Error::OffChannel);
        }
        packet
            .with_bytes(|bytes| {
                tx_admission::authorize(
                    registry,
                    self.context.regulatory(),
                    tx_admission::Intent {
                        station: packet.station,
                        request: packet.request,
                        key,
                        grants,
                    },
                    bytes,
                    peer,
                    |waveform| {
                        let permit =
                            self.context
                                .permit(waveform.channel, waveform.usage, waveform.phy)?;
                        qualify(waveform, permit)
                            .map_err(|_| wireless_mt7925::regulatory::Error::Denied)?;
                        Ok(permit)
                    },
                )
            })
            .and_then(core::convert::identity)
    }

    /// Enter both native producer gates before borrowing shared Core. The
    /// scoped receipt cannot escape these gates or reacquire them.
    #[inline(never)]
    pub(crate) fn with_tx_publication<R>(
        &self,
        operation: impl for<'gate> FnOnce(TxPublication<'gate, T, C, D>) -> R,
    ) -> R {
        self.stations.serialize_tx(|| {
            self.association.with_producer(|producer| {
                operation(TxPublication {
                    context: self.context,
                    stations: self.stations,
                    tx: self.tx,
                    producer,
                })
            })
        })
    }

    /// Recover a never-published packet and its original status reservation.
    pub(crate) fn cancel_tx(&self) -> core::result::Result<Option<Packet<T>>, SubmitFailure<T>> {
        self.tx.cancel_staged()
    }

    /// Close native RX before closing the original TX/status registry.
    pub(crate) fn close_link(&self, station: Station) -> core::result::Result<(), Failure> {
        self.association.close_link(station)?;
        self.stations.close(station)?;
        Ok(())
    }

    /// # Safety
    /// The platform has fenced old WCID/key RX events and holds the
    /// exclusive upper MAC operation gate through both activations.
    pub(crate) unsafe fn activate_link_after_fence(
        &self,
        station: Station,
    ) -> core::result::Result<wireless_mt7925::rx_admission::Link, Failure> {
        // SAFETY: the upper owner supplies the exact old-event fence.
        let link = unsafe { self.association.open_link_after_fence(station)? };
        if let Err(error) = self.stations.activate(station) {
            self.association.close_link(station)?;
            return Err(error.into());
        }
        Ok(link)
    }

    /// Attach CNM telemetry to the original BSS/link only after its
    /// genuine producer fence. This is separate from peer WCID activation.
    ///
    /// # Safety
    /// The caller owns the original upper lifecycle, and old BSS/link
    /// event producers and host queues have been excluded and joined.
    pub(crate) unsafe fn bind_cnm_after_fence(
        &self,
        peer: Station,
        link: wireless_mt7925::cnm_residency::Link,
    ) -> Result<wireless_mt7925::cnm_residency::Binding> {
        // SAFETY: the caller supplies the original BSS/link fence.
        unsafe {
            self.stations
                .bind_cnm_after_fence(&self.context.mailbox, peer, link)
        }
    }

    /// Reprogram the selected client's power envelope before its first
    /// physical station record. An old peer, including a retained removed
    /// WCID, prohibits restoring any previous client constraint.
    #[inline(never)]
    pub(crate) fn apply_client_power(
        &mut self,
        interface: Station,
        plan: &wireless_mt7925::regulatory::ClientPowerPlan,
    ) -> core::result::Result<(), Failure> {
        self.stations
            .encode(|registry| registry.check_client_power_idle(self.global, interface))
            .map_err(mt7925_station::Failure::Registry)?;
        self.context.apply_client_power(self.engine, plan)?;
        Ok(())
    }

    /// Prepare a fresh original management WCID and its closed data policy.
    /// The original association peer is already reserved; unpublished
    /// failures release only this private link, leaving the peer retryable.
    /// Uncertain firmware commands retain the original registry/peer and
    /// request device recovery, never recycle the numeric WCID.
    #[inline(never)]
    pub(crate) fn prepare_peer(
        &mut self,
        config: &PeerPreparation,
        permit: wireless_mt7925::regulatory::Permit,
    ) -> core::result::Result<wireless_mt7925::management_rx::Source, PrepareFailure> {
        use wireless_mac80211::{
            mlme::Admission,
            rx_data::{Cleartext, Role},
        };
        use wireless_mt7925::{regulatory::Usage, rx_admission, rx_normalize};
        if permit.channel() != config.initial.channel
            || !matches!(permit.usage(), Usage::Client(_))
            || !self.context.regulatory().current(permit)
            || config.protocol < 1536
        {
            return Err(PrepareFailure::Private(EACCES.into()));
        }
        self.engine
            .check_data_idle()
            .map_err(|error| PrepareFailure::Private(error.into()))?;
        let station = self
            .stations
            .reserve_peer(
                config.interface,
                config.peer,
                config.number,
                config.lifetime,
            )
            .map_err(|error| PrepareFailure::Private(error.into()))?;
        let link = rx_admission::Link {
            station,
            interface_wlan: config.interface.wlan,
            peer: config.peer,
            id: config.number,
            lifetime: config.lifetime,
            revision: station.incarnation,
            addresses: rx_normalize::Context {
                local: config.local,
                peer: config.initial.address,
                bssid: config.initial.address,
            },
        };
        let policy = rx_admission::Policy {
            role: Role::Station,
            four_address: false,
            direct_link_peer: false,
            admission: Admission::Closed,
            protocol: config.protocol,
            cleartext: Cleartext::Rejected,
            offload: rx_admission::Offload {
                translation: true,
                tkip: rx_admission::TkipMic::Unverified,
            },
        };
        if let Err(error) = self.association.attach(link, policy) {
            if let Err(cancel) = self.stations.cancel(station) {
                self.interface_fault(EIO);
                return Err(PrepareFailure::Uncertain(cancel.into()));
            }
            return Err(PrepareFailure::Private(error.into()));
        }
        if let Err(error) = self.install_initial_peer(station, config, permit) {
            return match self.cleanup_initial_peer(station) {
                Ok(true) => Err(PrepareFailure::Private(error)),
                Ok(false) => Err(PrepareFailure::Uncertain(error)),
                Err(cleanup) => {
                    self.interface_fault(EIO);
                    Err(PrepareFailure::Uncertain(cleanup))
                }
            };
        }
        // A newly reserved slot can only be virgin in this reset-fenced
        // epoch, or released after the previous station's physical fence.
        // Port excludes concurrent physical operations throughout.
        let result = unsafe { self.activate_link_after_fence(station) };
        let result = result.and_then(|link| {
            self.association
                .management_source(link)
                .ok_or_else(|| Failure::Kernel(EPIPE))
        });
        if result.is_err() {
            self.interface_fault(EIO);
        }
        result.map_err(PrepareFailure::Uncertain)
    }

    #[inline(never)]
    fn install_initial_peer(
        &mut self,
        station: Station,
        config: &PeerPreparation,
        permit: wireless_mt7925::regulatory::Permit,
    ) -> core::result::Result<(), Failure> {
        use wireless_mt7925::station::Operation;
        let mut bytes = KBox::new([[0u8; 256]; 3], GFP_KERNEL)
            .map_err(|error| Failure::Kernel(error.into()))?;
        let [bss, sta, edca] = &mut *bytes;
        let ticket = self.stations.begin(station, Operation::Install)?;
        let result = self.program_advance(ticket, Some(permit), |registry, target, requests| {
            Self::encode_initial_bss(config, registry, target, bss, requests)?;
            Self::encode_initial_sta(config.initial, registry, target, sta, requests)?;
            requests
                .push(
                    config.initial.contention(registry, target, edca)?,
                    GFP_KERNEL,
                )
                .map_err(|_| wireless_mt7925::control::Error::Storage)
        });
        if result.is_err() {
            self.finish_failed_advance(ticket)?;
        }
        result
    }

    #[inline(never)]
    fn encode_initial_bss<'a>(
        config: &PeerPreparation,
        registry: &wireless_mt7925::station::Registry,
        target: wireless_mt7925::station::Target,
        bytes: &'a mut [u8],
        requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
    ) -> core::result::Result<(), wireless_mt7925::control::Error> {
        requests
            .push(
                config.initial.bss(registry, target, config.local, bytes)?,
                GFP_KERNEL,
            )
            .map_err(|_| wireless_mt7925::control::Error::Storage)
    }

    #[inline(never)]
    fn encode_initial_sta<'a>(
        initial: wireless_mt7925::control::InitialPeer,
        registry: &wireless_mt7925::station::Registry,
        target: wireless_mt7925::station::Target,
        bytes: &'a mut [u8],
        requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
    ) -> core::result::Result<(), wireless_mt7925::control::Error> {
        requests
            .push(initial.station(registry, target, bytes)?, GFP_KERNEL)
            .map_err(|_| wireless_mt7925::control::Error::Storage)
    }

    #[inline(never)]
    fn cleanup_initial_peer(&mut self, station: Station) -> core::result::Result<bool, Failure> {
        use wireless_mt7925::station::Phase;
        let phase = self
            .stations
            .encode(|registry| registry.record(station).map(|record| record.phase))
            .map_err(mt7925_station::Failure::Registry)?;
        if phase == Phase::Reserved {
            let result = (|| {
                self.association.detach(station)?;
                self.stations.cancel(station)?;
                Ok(true)
            })();
            if result.is_err() {
                self.interface_fault(EIO);
            }
            result
        } else {
            self.interface_fault(EIO);
            Ok(false)
        }
    }

    /// Build a retirement inventory from the actual original association,
    /// not the now-revoked management capture routes. Verify all native
    /// WCIDs belonging to the peer and the exact owning client BSS.
    #[inline(never)]
    fn retirement_inventory(
        &self,
        origin: Station,
        peer: core::num::NonZeroU64,
    ) -> core::result::Result<KVVec<RetiringLink>, Failure> {
        use wireless_mt7925::{
            control::Connection,
            station::{Error as StationError, Kind, Phase},
        };
        let links = self.association.retirement_links(origin, peer)?;
        let mut inventory = KVVec::with_capacity(links.len(), GFP_KERNEL)
            .map_err(|error| Failure::Kernel(error.into()))?;
        self.stations.encode(|registry| {
            if registry
                .records()
                .filter(|r| matches!(r.kind, Kind::Peer { peer: p, .. } if p == peer))
                .count()
                != links.len()
            {
                return Err(Failure::Station(StationError::Dependents.into()));
            }
            for link in &links {
                let record = registry
                    .record(link.station)
                    .map_err(mt7925_station::Failure::Registry)?;
                let (interface, _) = registry
                    .interface(link.station)
                    .map_err(mt7925_station::Failure::Registry)?;
                let parent = registry
                    .record(interface)
                    .map_err(mt7925_station::Failure::Registry)?;
                let bss = registry
                    .tx_bss_ref(interface)
                    .map_err(mt7925_station::Failure::Registry)?
                    .ok_or(mt7925_station::Failure::Registry(StationError::Phase))?;
                let broadcast = registry
                    .record(bss.broadcast)
                    .map_err(mt7925_station::Failure::Registry)?;
                if bss.broadcast != interface
                    && (broadcast.kind != (Kind::Broadcast { interface })
                        || !matches!(broadcast.phase, Phase::Active | Phase::Closing))
                {
                    return Err(Failure::Station(StationError::Phase.into()));
                }
                if !matches!(
                    record.phase,
                    Phase::Active | Phase::Closing | Phase::Retired
                ) || !matches!(
                    parent.phase,
                    Phase::Active | Phase::Closing | Phase::Reconfigured
                ) || bss.basic_station() != link.station
                    || parent.bss_profile().is_none_or(|profile| {
                        !matches!(
                            profile.connection,
                            Connection::InfrastructureStation | Connection::P2pClient
                        )
                    })
                    || inventory
                        .iter()
                        .any(|old: &RetiringLink| old.interface == interface)
                    || registry.records().any(|r| {
                        r.kind.parent() == Some(interface)
                            && !matches!(r.kind, Kind::Peer { peer: p, .. } if p == peer)
                            && r.station != bss.broadcast
                    })
                {
                    return Err(Failure::Station(StationError::Phase.into()));
                }
                inventory
                    .push(
                        RetiringLink {
                            interface,
                            broadcast: bss.broadcast,
                            binding: wireless_mt7925::key::Binding {
                                station: link.station,
                                address: link.addresses.peer,
                                bssid: link.addresses.bssid,
                                own_mac: bss.selectors.own_mac,
                            },
                            lifetime: link.lifetime,
                        },
                        GFP_KERNEL,
                    )
                    .map_err(|error| Failure::Kernel(error.into()))?;
            }
            if !inventory.iter().any(|link| link.interface == origin) {
                return Err(Failure::Station(StationError::Stale.into()));
            }
            Ok(inventory)
        })
    }

    fn retirement_phase(
        &self,
        station: Station,
    ) -> core::result::Result<wireless_mt7925::station::Phase, Failure> {
        self.stations
            .encode(|registry| registry.record(station).map(|record| record.phase))
            .map_err(mt7925_station::Failure::Registry)
            .map_err(Failure::Station)
    }

    fn close_retirement_station(&self, station: Station) -> core::result::Result<(), Failure> {
        use wireless_mt7925::station::{Error as StationError, Phase};
        match self.retirement_phase(station)? {
            Phase::Active => self.stations.close(station)?,
            Phase::Closing | Phase::Retired | Phase::Reconfigured => {}
            _ => return Err(Failure::Station(StationError::Phase.into())),
        }
        Ok(())
    }

    #[inline(never)]
    fn remove_retirement_keys(
        &mut self,
        mut lease: mt7925_association::Lease,
        bindings: &[wireless_mt7925::key::Binding],
    ) -> core::result::Result<(), Failure> {
        let result = self.remove_closed_keys(&mut lease, bindings);
        if self.association.restore_key(lease).is_err() {
            self.interface_fault(EIO);
            return Err(EIO.into());
        }
        result
    }

    /// Retire the firmware owners of a closed client association. Upper
    /// Port/Core serialization must have retired the shared TX scheduler,
    /// including all its original key views. Native RX, key tables and
    /// WCIDs stay owned throughout. An acknowledged removal is recoverable
    /// on retry from any retained member. No physical event fence is
    /// inferred here, and no association, status or WCID is released.
    #[inline(never)]
    pub(crate) fn remove_closed_association(
        &mut self,
        origin: Station,
        peer: core::num::NonZeroU64,
    ) -> core::result::Result<KVVec<wireless_mt7925::station::Removed>, Failure> {
        use wireless_mac80211::rx_security::Scope;
        use wireless_mt7925::station::{Error as StationError, Phase};

        let inventory = self.retirement_inventory(origin, peer)?;
        let mut bindings = KVVec::with_capacity(inventory.len(), GFP_KERNEL)
            .map_err(|error| Failure::Kernel(error.into()))?;
        let mut removed = KVVec::with_capacity(inventory.len(), GFP_KERNEL)
            .map_err(|error| Failure::Kernel(error.into()))?;
        // Close all peer admissions before closing their BSS parents.
        for link in &inventory {
            self.association.close_link(link.binding.station)?;
            self.close_retirement_station(link.binding.station)?;
            bindings
                .push(link.binding, GFP_KERNEL)
                .map_err(|error| Failure::Kernel(error.into()))?;
        }
        self.association.close_retirement_ba(origin, peer)?;
        for link in &inventory {
            if link.broadcast != link.interface {
                self.close_retirement_station(link.broadcast)?;
            }
            self.close_retirement_station(link.interface)?;
        }
        self.engine.check_data_idle()?;
        for link in &inventory {
            for station in [link.binding.station, link.broadcast, link.interface] {
                self.stations.check_retirement_idle(station)?;
                if self.context.offchannel.references(station)
                    || self.context.cqm.references(station)
                {
                    return Err(EBUSY.into());
                }
            }
        }
        // Every key operation uses the complete closed hardware scope,
        // with its original exclusive table returned on every result.
        let lease = self.association.take_retirement_pairwise(peer)?;
        self.remove_retirement_keys(lease, &bindings)?;
        for link in &inventory {
            let lease = self.association.take_group_key(Scope::Group {
                peer,
                link: link.lifetime,
            })?;
            self.remove_retirement_keys(lease, core::slice::from_ref(&link.binding))?;
        }
        // Deactivate every BSS before MLD_OFF can retire a whole firmware
        // group. Preserve acknowledged inactive parents on retries.
        for link in &inventory {
            match self.retirement_phase(link.interface)? {
                Phase::Closing => {
                    self.deactivate_closed_client(link.interface, link.binding.station)?
                }
                Phase::Reconfigured => {
                    let inactive = self.stations.encode(|registry| {
                        registry.record(link.interface).is_ok_and(|record| {
                            record.bss_profile().is_some_and(|profile| {
                                profile.state == wireless_mt7925::control::BssState::Inactive
                            })
                        })
                    });
                    if !inactive {
                        return Err(Failure::Station(StationError::Phase.into()));
                    }
                }
                _ => return Err(Failure::Station(StationError::Phase.into())),
            }
        }
        // A primary WCID can anchor an MLD without being a member of
        // that firmware group. Remove an eligible group first, then its
        // now-unreferenced anchor. Each iteration retires at least one.
        for _ in 0..inventory.len() {
            let next = self
                .stations
                .encode(|registry| {
                    let mut pending = false;
                    for link in &inventory {
                        let station = link.binding.station;
                        match registry.record(station)?.phase {
                            Phase::Retired => {}
                            Phase::Closing => {
                                pending = true;
                                if registry.check_peer_removal(station).is_ok() {
                                    return Ok(Some(station));
                                }
                            }
                            _ => return Err(StationError::Phase),
                        }
                    }
                    if pending {
                        Err(StationError::Dependents)
                    } else {
                        Ok(None)
                    }
                })
                .map_err(mt7925_station::Failure::Registry)?;
            let Some(station) = next else { break };
            self.remove_closed_peer(station)?;
        }
        for link in &inventory {
            // Validate local producer cleanup on the real removal path,
            // not only later when joining an externally proven fence.
            // Retain every acknowledged owner if observation must retry.
            self.observe_inactive_bss(link.interface)?;
            let receipt = self
                .stations
                .encode(|registry| registry.removed_for(link.binding.station))
                .map_err(mt7925_station::Failure::Registry)?;
            if !removed.contains(&receipt) {
                removed
                    .push(receipt, GFP_KERNEL)
                    .map_err(|error| Failure::Kernel(error.into()))?;
            }
        }
        Ok(removed)
    }

    /// Deactivate a closed original client BSS. All its key and TX owners
    /// must already be joined. Keep the parent and broadcast status
    /// admissions closed until the independent physical event fence.
    #[inline(never)]
    pub(crate) fn deactivate_closed_client(
        &mut self,
        interface: Station,
        peer: Station,
    ) -> core::result::Result<(), Failure> {
        use wireless_mt7925::station::Operation;
        self.engine.check_data_idle()?;
        let mut output = [0; 36];
        let mut disable = [0; 8];
        let mut arp = [0; 12];
        let ticket = self.stations.begin(interface, Operation::Update)?;
        let result = self.program_advance(ticket, None, |registry, target, requests| {
            Self::encode_client_deactivation(
                registry,
                target,
                peer,
                requests,
                &mut disable,
                &mut arp,
                &mut output,
            )
        });
        if result.is_err() {
            self.finish_failed_advance(ticket)?;
        }
        result
    }

    /// Reprogram the original disconnected interface BASIC, not the
    /// retired association's BASIC or an invented new interface.
    /// Keep both host status pools closed until the upper owner joins.
    ///
    /// # Safety
    /// Port exclusively retains this interface. All original peer WCIDs
    /// have been released after physical producer exclusion and both RX
    /// prefixes/mailbox joined; BSS/link and BMC producers have also
    /// been excluded and their old events joined. A removal ACK alone
    /// cannot authorize this operation.
    #[inline(never)]
    pub(crate) unsafe fn restore_disconnected_client(
        &mut self,
        interface: Station,
    ) -> core::result::Result<wireless_mt7925::station::Ticket, Failure> {
        self.program_disconnected_client(interface)
    }

    /// Called only after exclusion and release, or after permanently
    /// reserving the single peer WCID and joining the visible prefixes.
    #[inline(never)]
    fn program_disconnected_client(
        &mut self,
        interface: Station,
    ) -> core::result::Result<wireless_mt7925::station::Ticket, Failure> {
        self.engine.check_data_idle()?;
        let broadcast = self
            .stations
            .encode(|registry| {
                registry
                    .tx_bss_ref(interface)?
                    .map(|bss| bss.broadcast)
                    .ok_or(wireless_mt7925::station::Error::Phase)
            })
            .map_err(mt7925_station::Failure::Registry)?;
        if !self.context.offchannel_idle()
            || self.context.cqm.references(interface)
            || self.context.cqm.references(broadcast)
        {
            return Err(EBUSY.into());
        }
        self.observe_inactive_bss(interface)?;
        let ticket = self.stations.begin_restore_client(interface)?;
        let mut output = [0; 36];
        let result = self.program_advance(ticket, None, |registry, target, requests| {
            use wireless_mt7925::control;
            requests
                .push(
                    control::restore_client(registry, target.ticket(), &mut output)?,
                    GFP_KERNEL,
                )
                .map_err(|_| control::Error::Storage)
        });
        if let Err(error) = result {
            self.finish_failed_advance(ticket)?;
            return Err(error);
        }
        Ok(ticket)
    }

    #[inline(never)]
    fn encode_client_deactivation<'a>(
        registry: &wireless_mt7925::station::Registry,
        target: wireless_mt7925::station::Target,
        peer: Station,
        requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
        disable: &'a mut [u8],
        arp: &'a mut [u8],
        output: &'a mut [u8],
    ) -> core::result::Result<(), wireless_mt7925::control::Error> {
        use wireless_mt7925::{control, pm::BssCommand};
        let selectors = registry
            .tx_bss_ref(target.interface())?
            .ok_or(control::Error::Target)?
            .selectors;
        Self::push_retirement_power(
            registry,
            target,
            selectors,
            BssCommand::Disable,
            disable,
            requests,
        )?;
        Self::push_retirement_power(
            registry,
            target,
            selectors,
            BssCommand::Arp(&[]),
            arp,
            requests,
        )?;
        requests
            .push(
                control::deactivate_client(registry, target.ticket(), peer, output)?,
                GFP_KERNEL,
            )
            .map_err(|_| control::Error::Storage)
    }

    #[inline(never)]
    fn push_retirement_power<'a>(
        registry: &wireless_mt7925::station::Registry,
        target: wireless_mt7925::station::Target,
        selectors: wireless_mt7925::control::Selectors,
        command: wireless_mt7925::pm::BssCommand<'_>,
        output: &'a mut [u8],
        requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
    ) -> core::result::Result<(), wireless_mt7925::control::Error> {
        use wireless_mt7925::control;
        requests
            .push(
                control::bss_power(registry, target, selectors, command, output)?,
                GFP_KERNEL,
            )
            .map_err(|_| control::Error::Storage)
    }

    /// Execute the exact closed peer/group removal. The original upper
    /// owner has closed every member, retired its key and TX owners and
    /// disabled affected autonomous BSS producers. No WCID is released
    /// here, even after the firmware ACK and guarded cleanup observation.
    #[inline(never)]
    pub(crate) fn remove_closed_peer(
        &mut self,
        station: Station,
    ) -> core::result::Result<wireless_mt7925::station::Removed, Failure> {
        use wireless_mt7925::{control, station::Operation};
        let mut output = [0; 20];
        let ticket = self.stations.begin(station, Operation::Remove)?;
        let result = self.program_advance(ticket, None, |registry, _, requests| {
            requests
                .push(
                    control::Sta::peer_removal(registry, ticket, &mut output)?,
                    GFP_KERNEL,
                )
                .map_err(|_| control::Error::Storage)
        });
        if let Err(error) = result {
            self.finish_failed_advance(ticket)?;
            return Err(error);
        }
        self.stations
            .encode(|registry| registry.removed(ticket))
            .map_err(mt7925_station::Failure::Registry)
            .map_err(Failure::Station)
    }

    /// Join the ordered hardware receive prefixes and command mailbox
    /// after genuine producer exclusion, not merely removal ACK.
    ///
    /// # Safety
    /// All original member WCID/key and BSS/link event producers (including
    /// CNM) have been excluded, and all old events are already visible
    /// in their physical streams.
    /// Port retains every original member and serializes their reuse.
    #[inline(never)]
    pub(crate) unsafe fn join_removed_events(
        &self,
        removed: wireless_mt7925::station::Removed,
    ) -> core::result::Result<Option<super::mt7925_service::StationEventsJoined>, Failure> {
        self.stations
            .encode(|registry| registry.removed_members(removed).map(|_| ()))
            .map_err(mt7925_station::Failure::Registry)?;
        // SAFETY: this method requires the original producer-exclusion
        // proof and verifies the retained acknowledged removal identity.
        Ok(unsafe { self.engine.drain_station_events(self.context, removed)? })
    }

    #[inline(never)]
    fn observe_inactive_bss(&self, interface: Station) -> core::result::Result<(), Failure> {
        let bss = self
            .stations
            .encode(|registry| {
                let (owner, bss) = registry.interface(interface)?;
                if owner != interface {
                    return Err(wireless_mt7925::station::Error::Stale);
                }
                Ok(bss)
            })
            .map_err(mt7925_station::Failure::Registry)?;
        self.context.observe_bss_removal(interface, bss)?;
        Ok(())
    }

    /// Recover the complete original acknowledged peer scope, including
    /// independent firmware groups. Each parent BSS and its broadcast
    /// owner must remain closed with the inactive BASIC acknowledged.
    #[inline(never)]
    fn closed_peer_scope(
        &self,
        origin: Station,
        peer: core::num::NonZeroU64,
    ) -> core::result::Result<(wireless_mt7925::station::RemovedPeer, KVVec<RetiringLink>), Failure>
    {
        use wireless_mt7925::{
            control::BssState,
            station::{Error as StationError, Phase},
        };
        let inventory = self.retirement_inventory(origin, peer)?;
        let receipt = self
            .stations
            .encode(|registry| {
                for link in &inventory {
                    let parent = registry.record(link.interface)?;
                    if parent.phase != Phase::Reconfigured
                        || parent
                            .bss_profile()
                            .is_none_or(|profile| profile.state != BssState::Inactive)
                        || (link.broadcast != link.interface
                            && registry.record(link.broadcast)?.phase != Phase::Closing)
                    {
                        return Err(StationError::Phase);
                    }
                    registry.check_release(link.binding.station)?;
                }
                registry.removed_peer(origin, peer)
            })
            .map_err(mt7925_station::Failure::Registry)?;
        for link in &inventory {
            self.observe_inactive_bss(link.interface)?;
        }
        Ok((receipt, inventory))
    }

    /// Finish an acknowledged single-link station withdrawal without
    /// ever freeing the old wire ID. Only the original idle interface and
    /// its existing broadcast owner will be reopened. All station data,
    /// management TX and tracked status use the withdrawn peer WCID.
    #[inline(never)]
    pub(crate) fn retire_single_client(
        &mut self,
        origin: Station,
        peer: core::num::NonZeroU64,
    ) -> core::result::Result<Option<wireless_mt7925::station::Ticket>, Failure> {
        use wireless_mt7925::{control::BssMode, station::Error as StationError};
        let (receipt, inventory) = self.closed_peer_scope(origin, peer)?;
        let [link] = inventory.as_slice() else {
            return Err(Failure::Station(StationError::Dependents.into()));
        };
        if link.interface != origin
            || !self.stations.encode(|registry| {
                registry.tx_bss_ref(origin).is_ok_and(|bss| {
                    bss.and_then(|bss| bss.membership)
                        .is_some_and(|membership| membership.mode == BssMode::Single)
                })
            })
        {
            return Err(Failure::Station(StationError::Phase.into()));
        }
        if !self.engine.drain_retired_prefixes(self.context, receipt)? {
            return Ok(None);
        }
        self.engine
            .check_retirement_data_idle(self.context, receipt.epoch())?;
        for station in [link.binding.station, link.broadcast, origin] {
            self.stations.check_retirement_idle(station)?;
            if self.context.offchannel.references(station)
                || self.context.cqm.references(station)
            {
                return Err(Failure::Station(StationError::Dependents.into()));
            }
        }
        let result = (|| {
            self.association.detach(link.binding.station)?;
            self.stations.retire_peer_wcid(receipt, link.binding.station)?;
            self.association.retire_peer(origin, peer)?;
            self.program_disconnected_client(origin).map(Some)
        })();
        if result.is_err() {
            self.interface_fault(EIO);
        }
        result
    }

    /// Join both hardware RX prefixes and the command mailbox for the
    /// complete original peer retirement, preserving finite progress
    /// across repeated calls for that exact scope.
    ///
    /// # Safety
    /// All original peer/key and BSS/link/BMC producers have actually
    /// been excluded, and all their old events are visible in their
    /// physical streams. Port retains all original owners exclusively.
    #[inline(never)]
    pub(crate) unsafe fn join_closed_peer_events(
        &self,
        origin: Station,
        peer: core::num::NonZeroU64,
    ) -> core::result::Result<Option<super::mt7925_service::PeerEventsJoined>, Failure> {
        let (receipt, _) = self.closed_peer_scope(origin, peer)?;
        // SAFETY: the caller proved exclusion for the entire exact scope.
        Ok(unsafe { self.engine.drain_peer_events(self.context, receipt)? })
    }

    /// Release the entire peer only after its complete event join.
    /// Return the original inactive BSS owners for subsequent restoration.
    /// The Port caller retains the upper connection and all BSS owners.
    #[inline(never)]
    pub(crate) fn release_joined_peer(
        &mut self,
        joined: super::mt7925_service::PeerEventsJoined,
    ) -> core::result::Result<KVVec<Station>, Failure> {
        let receipt = joined.removal();
        let (current, inventory) = self.closed_peer_scope(receipt.origin(), receipt.peer())?;
        if current != receipt {
            return Err(Failure::Station(
                wireless_mt7925::station::Error::Stale.into(),
            ));
        }
        self.engine
            .check_retirement_data_idle(self.context, receipt.epoch())?;
        let mut parents = KVVec::with_capacity(inventory.len(), GFP_KERNEL)
            .map_err(|error| Failure::Kernel(error.into()))?;
        for link in &inventory {
            for station in [link.binding.station, link.broadcast, link.interface] {
                self.stations.check_retirement_idle(station)?;
                if self.context.offchannel.references(station)
                    || self.context.cqm.references(station)
                {
                    return Err(Failure::Station(
                        wireless_mt7925::station::Error::Dependents.into(),
                    ));
                }
            }
            parents
                .push(link.interface, GFP_KERNEL)
                .map_err(|error| Failure::Kernel(error.into()))?;
        }
        // Every fallible owner mutation follows complete preflight.
        // A partial release is a device fault, never another scope join.
        let result = (|| {
            for link in &inventory {
                self.association.detach(link.binding.station)?;
                self.stations
                    .release_peer_member(joined, link.binding.station)?;
            }
            self.association
                .retire_peer(receipt.origin(), receipt.peer())?;
            Ok(parents)
        })();
        if result.is_err() {
            self.interface_fault(EIO);
        }
        result
    }

    /// Execute an original pre-key authentication/association transition
    /// on the already installed WCID. The caller retains its MLME ticket
    /// and keeps data admission closed until this physical acknowledgement.
    /// No registry/association mutex is held across the firmware command.
    #[inline(never)]
    pub(crate) fn advance_peer<'a>(
        &mut self,
        station: Station,
        next: wireless_mt7925::control::StationState,
        permit: Option<wireless_mt7925::regulatory::Permit>,
        encode: impl FnOnce(
            &wireless_mt7925::station::Registry,
            wireless_mt7925::station::Target,
            &mut KVVec<wireless_mt7925::control::Request<'a>>,
        ) -> core::result::Result<(), wireless_mt7925::control::Error>,
    ) -> core::result::Result<(), Failure> {
        self.engine.check_data_idle()?;
        let ticket = self.stations.begin_advance(station, next)?;
        let result = self.program_advance(ticket, permit, encode);
        if result.is_err() {
            self.finish_failed_advance(ticket)?;
        }
        result
    }

    #[inline(never)]
    fn program_advance<'a>(
        &self,
        ticket: wireless_mt7925::station::Ticket,
        permit: Option<wireless_mt7925::regulatory::Permit>,
        encode: impl FnOnce(
            &wireless_mt7925::station::Registry,
            wireless_mt7925::station::Target,
            &mut KVVec<wireless_mt7925::control::Request<'a>>,
        ) -> core::result::Result<(), wireless_mt7925::control::Error>,
    ) -> core::result::Result<(), Failure> {
        // The native commands are constructed directly into one
        // heap-owned batch. Do not copy multi-record results through a
        // large kernel stack frame.
        let mut requests =
            KVVec::with_capacity(3, GFP_KERNEL).map_err(|error| Failure::Kernel(error.into()))?;
        self.encode_advance(ticket, &mut requests, encode)
            .map_err(mt7925_station::Failure::Control)?;
        self.stations
            .program(self.context, self.engine, ticket, &requests, permit)?;
        Ok(())
    }

    #[inline(never)]
    fn encode_advance<'a>(
        &self,
        ticket: wireless_mt7925::station::Ticket,
        requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
        encode: impl FnOnce(
            &wireless_mt7925::station::Registry,
            wireless_mt7925::station::Target,
            &mut KVVec<wireless_mt7925::control::Request<'a>>,
        ) -> core::result::Result<(), wireless_mt7925::control::Error>,
    ) -> core::result::Result<(), wireless_mt7925::control::Error> {
        self.stations
            .encode(|registry| encode(registry, registry.target(ticket)?, requests))
    }

    #[inline(never)]
    fn finish_failed_advance(
        &mut self,
        ticket: wireless_mt7925::station::Ticket,
    ) -> core::result::Result<(), Failure> {
        use wireless_mt7925::station::Phase;
        let (pending, phase) = self
            .stations
            .encode(|registry| {
                registry
                    .record(ticket.station())
                    .map(|record| (record.programming(), record.phase))
            })
            .map_err(mt7925_station::Failure::Registry)?;
        if pending {
            self.stations.abort(ticket)?;
        } else if phase == Phase::Faulted {
            self.interface_fault(EIO);
        }
        Ok(())
    }

    /// Program every active link and publish the exact pending host window
    /// only after the complete firmware batch acknowledged. The upper MAC
    /// serializes negotiations, and fences a previous ambiguous operation
    /// before retrying its pending ticket.
    #[inline(never)]
    pub(crate) fn setup_rx_ba(
        &self,
        ticket: wireless_mt7925::rx_dispatch::peer::LaneTicket,
        lane: mt7925_association::Ba,
        previous: Option<wireless_mac80211::rx_ba::Agreement>,
        links: &[wireless_mt7925::control::BaLink],
    ) -> core::result::Result<(), Failure> {
        let agreement = lane.agreement();
        if lane.domain().peer != ticket.peer() {
            return Err(EINVAL.into());
        }
        self.association.qualify_ba(ticket, agreement, links)?;
        // Replacement closes the old software window first and explicitly
        // disables its firmware agreement while the lane remains closed.
        // Never allow direct RX between the old and new window.
        if let Some(previous) = previous {
            self.association.qualify_ba(ticket, previous, links)?;
            self.program_rx_ba(ticket, previous, links, false)?;
        }
        self.program_rx_ba(ticket, agreement, links, true)?;
        Association::install_ba(self.association, ticket, lane).map_err(|_| EPIPE)?;
        Ok(())
    }

    /// Retire the firmware agreement for the exact closed lane, including
    /// a ticket emitted by the inactivity timer. A failure leaves it closed.
    pub(crate) fn stop_rx_ba(
        &self,
        ticket: wireless_mt7925::rx_dispatch::peer::LaneTicket,
        agreement: wireless_mac80211::rx_ba::Agreement,
        links: &[wireless_mt7925::control::BaLink],
    ) -> core::result::Result<(), Failure> {
        self.association.qualify_ba(ticket, agreement, links)?;
        self.program_rx_ba(ticket, agreement, links, false)?;
        self.association.disable_ba(ticket)?;
        Ok(())
    }

    fn program_rx_ba(
        &self,
        ticket: wireless_mt7925::rx_dispatch::peer::LaneTicket,
        agreement: wireless_mac80211::rx_ba::Agreement,
        links: &[wireless_mt7925::control::BaLink],
        enabled: bool,
    ) -> core::result::Result<(), Failure> {
        self.stations.program_ba(
            self.context,
            self.engine,
            ticket.peer(),
            wireless_mt7925::control::BlockAck {
                tid: agreement.tid(),
                direction: wireless_mt7925::control::BaDirection::Recipient,
                start: agreement.start(),
                window: agreement.window(),
                amsdu: agreement.amsdu(),
                enabled,
            },
            links,
        )?;
        Ok(())
    }

    /// Program the original local group table without retaining association locks.
    pub(crate) fn program_local_group_key(
        &self,
        lease: &mut mt7925_association::LocalLease,
        operation: wireless_mac80211::rx_security::Operation,
        binding: wireless_mt7925::key::Binding,
    ) -> core::result::Result<(), Failure> {
        if lease.interface() != binding.station
            || lease.interface().epoch != self.context.mailbox.epoch()
        {
            return Err(Failure::Kernel(EINVAL));
        }
        self.stations.program_key(
            self.context,
            self.engine,
            lease.keys(),
            operation,
            &[binding],
            wireless_mt7925::key::Admission::Closed,
        )?;
        Ok(())
    }

    /// Remove all installed data keys in the exact exclusively leased
    /// closed association scope. Retired material and replay history stay
    /// in the original table until the physical event fence. The caller
    /// restores this lease on every outcome and retains the closed links.
    #[inline(never)]
    pub(crate) fn remove_closed_keys(
        &self,
        lease: &mut mt7925_association::Lease,
        bindings: &[wireless_mt7925::key::Binding],
    ) -> core::result::Result<(), Failure> {
        use wireless_mac80211::rx_security::Outcome;
        use wireless_mt7925::key::Error as KeyError;
        if lease.admission().active() || !lease.keys().stable() {
            return Err(Failure::Kernel(EBUSY));
        }
        // KEY_V3 removal clears the complete group scope. Leave just its
        // latest assignment as the owner of the actual removal command.
        if let Some(current) = lease.keys().current_receive_group() {
            lease.keys().end_receive_group_overlap(current)
                .map_err(|error| mt7925_station::Failure::Key(KeyError::Key(error)))?;
        }
        for index in 0..4 {
            let Some(identity) = lease.keys().live(index) else {
                continue;
            };
            let operation = lease
                .keys()
                .begin_remove(identity)
                .map_err(|error| mt7925_station::Failure::Key(KeyError::Key(error)))?;
            if let Err(error) = self.program_association_key(lease, operation, bindings) {
                let table = lease.keys();
                // Batch::execute finalizes claimed operations itself.
                // Only an unclaimed pending removal can be rejected here.
                if table.programming(operation).is_ok() {
                    table
                        .finish_remove(operation, Outcome::Rejected)
                        .map_err(|error| mt7925_station::Failure::Key(KeyError::Key(error)))?;
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Program the exclusive original key lease while neither association
    /// lock is held. The caller must restore it even after firmware error.
    pub(crate) fn program_association_key(
        &self,
        lease: &mut mt7925_association::Lease,
        operation: wireless_mac80211::rx_security::Operation,
        bindings: &[wireless_mt7925::key::Binding],
    ) -> core::result::Result<(), Failure> {
        if lease.epoch() != self.context.mailbox.epoch() {
            return Err(Failure::Kernel(EINVAL));
        }
        let admission = lease.admission();
        self.stations.program_key(
            self.context,
            self.engine,
            lease.keys(),
            operation,
            bindings,
            admission,
        )?;
        Ok(())
    }
}

/// One original PCI binding graph. Failed startup and retirement leave
/// this owner available for explicit retry under PCI serialization.
#[must_use = "retain the original device until explicit fenced retirement"]
pub(crate) struct Binding<T, C, E, D, S, F>
where
    T: Send + 'static,
    C: Delivery<T>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    lifecycle: lifecycle::Owner,
    parts: Option<KBox<Parts<T, C, E, D, S, F>>>,
}

impl<T, C, E, D, S, F> Binding<T, C, E, D, S, F>
where
    T: Send + 'static,
    C: Delivery<T>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    /// Allocate and bind the actual command, RX, TX, status, station and
    /// worker owners before any new DMA address is visible to the device.
    /// Both MAC receive streams use the exact same native association.
    ///
    /// # Safety
    /// The caller holds the PCI device lock and exclusively owns this binding
    /// and DMA configuration;
    /// all previous generations are fenced. The callback factory must not
    /// publish commands or data and must not retain raw hardware owners.
    pub(crate) unsafe fn prepare(
        pdev: &pci::Device<Core>,
        epoch: Epoch,
        limits: Limits,
        delivery: C,
        recovery: F,
        callbacks: impl FnOnce(&Arc<Stations<T, C>>) -> Result<(E, D, [S; 2])>,
    ) -> core::result::Result<Self, Failure> {
        let (context, mut rings) =
            // SAFETY: the caller holds the device lock and exclusive ownership.
            unsafe { Context::prepare(pdev, epoch, limits.rx, limits.mailbox_records, limits.scan) }?;
        let status = StatusService::allocate(epoch, delivery)?;
        let stations = Stations::allocate(epoch, status.clone())?;
        let global = stations.reserve_global()?;
        let (events, delivery, [mcu_other, data_other]) = callbacks(&stations)?;
        let association = Association::allocate(
            context.mailbox.clone(),
            stations.clone(),
            delivery,
            limits.association,
        )?;
        let resources = CommandResources::prepare(
            context.resources.device().clone(),
            context.mailbox.clone(),
            context.event_router(&stations, events),
            limits.rx.bytes,
        )?;
        let tx = Self::allocate_tx(epoch, &context, &status, &mut rings)?;
        let engine = Engine::allocate(
            context.resources.device().clone(),
            context.mailbox.clone(),
            limits.poll_budget,
            context.receive_extent(),
            tx.clone(),
            recovery,
        )?;
        Self::install_commands(&engine, resources, &mut rings)?;
        Self::install_receive(
            &engine,
            rings.rx_mcu.take().ok_or(EIO)?,
            &tx,
            &status,
            &association,
            &context.scan_routes(),
            limits.assembly,
            mcu_other,
        )?;
        Self::install_receive(
            &engine,
            rings.rx_data.take().ok_or(EIO)?,
            &tx,
            &status,
            &association,
            &context.scan_routes(),
            limits.assembly,
            data_other,
        )?;
        let workers = Workers::new(context.control.clone(), engine.clone())?;
        let retirement = KBox::new_uninit(GFP_KERNEL)
            .map_err(|_| Failure::Kernel(ENOMEM))?
            .write(const { Retirement::new() });
        let parts = KBox::new_uninit(GFP_KERNEL)
            .map_err(|_| Failure::Kernel(ENOMEM))?
            .write_init(try_init!(Parts {
                registered: None,
                workers: Some(workers),
                engine,
                status,
                stations,
                association,
                tx,
                context,
                global,
                fence: None,
                retirement,
            } ? Failure))?;
        Ok(Self {
            lifecycle: lifecycle::Owner::new(),
            parts: Some(parts),
        })
    }

    #[inline(never)]
    fn allocate_tx(
        epoch: Epoch,
        context: &Context,
        status: &Status<T, C>,
        rings: &mut mt7925_setup::RingSet<token::Ticket>,
    ) -> core::result::Result<Tx<T, C>, Failure> {
        let tokens = token::Pool::new(epoch, TokenSlots::allocate()?).map_err(|_| EINVAL)?;
        let tx = TxService::allocate(context.mailbox.clone(), status.clone())?;
        let queue =
            TxService::<Mapped<T>, Status<T, C>>::bind(rings.data.take().ok_or(EIO)?, tokens)
                .map_err(|_| EINVAL)?;
        tx.install(queue).map_err(|_| EINVAL)?;
        Ok(tx)
    }

    #[inline(never)]
    fn install_commands(
        engine: &Native<T, C, E, D, S, F>,
        resources: CommandResources<EventsFor<E, T, C>>,
        rings: &mut mt7925_setup::RingSet<token::Ticket>,
    ) -> core::result::Result<(), Failure> {
        let commands = Commands::bind(
            resources,
            rings.mcu.take().ok_or(EIO)?,
            rings.firmware.take().ok_or(EIO)?,
        )
        .map_err(|_| EINVAL)?;
        engine.install_commands(commands)?;
        Ok(())
    }

    #[inline(never)]
    fn install_receive(
        engine: &Native<T, C, E, D, S, F>,
        queue: ReceiveQueue,
        tx: &Tx<T, C>,
        status: &Status<T, C>,
        association: &Arc<Association<T, C, D>>,
        routes: &Arc<mt7925_scan::Routes>,
        limits: wireless_mt7925::rx_admission::Limits,
        other: S,
    ) -> core::result::Result<(), Failure> {
        let sink = TxFreeSink::new(
            tx.clone(),
            MacSink {
                mac: RxStatus {
                    status: status.clone(),
                    mac: Receiver::new(association.clone(), routes.clone(), limits)?,
                },
                other,
            },
        )?;
        engine.install_receive(Receive { queue, sink })?;
        Ok(())
    }

    pub(crate) const fn state(&self) -> State {
        self.lifecycle.state()
    }

    /// Start the original prepared graph. The outer PCI entry owns
    /// retirement on failure, including a failed frontend publication.
    /// # Safety
    /// Same original PCI binding, device lock and exclusive lifecycle gate
    /// held. No earlier DMA owners may remain unfenced. Callbacks must
    /// accept boot-time events with no associated links or data admission.
    pub(crate) unsafe fn start_locked(
        &mut self,
        pdev: &pci::Device<Core>,
    ) -> core::result::Result<(), OperationFailure> {
        self.check_device(pdev)?;
        self.lifecycle
            .start(&mut Operations {
                parts: &mut self.parts,
                pdev,
            })
            .map_err(OperationFailure::Lifecycle)
    }

    /// Suspend only the original live binding after the upper graph joins.
    ///
    /// # Safety
    /// The original PCI device lock is held, old HIF result producers
    /// have been fenced and no upper operation can enter the Port.
    pub(super) unsafe fn suspend_locked(
        &mut self,
        pdev: &pci::Device<Core>,
    ) -> core::result::Result<(), Failure> {
        if self.state() != State::Live || self.check_device(pdev).is_err() {
            return Err(Failure::Kernel(ENODEV));
        }
        let parts = self.parts.as_deref_mut().ok_or(ENODEV)?;
        let registered = parts.registered.as_ref().ok_or(ENODEV)?;
        // SAFETY: the caller holds the exclusive original device and
        // has joined upper producers and qualified HIF result ownership.
        unsafe { parts.context.suspend(&parts.engine, registered) }?;
        Ok(())
    }

    /// Restore the original native transport, including an awake rollback
    /// that failed before HIF publication. Never create a new epoch here.
    ///
    /// # Safety
    /// The original PCI lock and valid configuration are retained.
    /// No upper operation can enter before the transport is awake;
    /// the caller has fenced old HIF result producers.
    pub(super) unsafe fn resume_locked(
        &mut self,
        pdev: &pci::Device<Core>,
    ) -> core::result::Result<(), Failure> {
        if self.state() != State::Live || self.check_device(pdev).is_err() {
            return Err(Failure::Kernel(ENODEV));
        }
        let parts = self.parts.as_deref_mut().ok_or(ENODEV)?;
        if parts.context.ready_for(parts.context.resources.epoch())
            && parts.engine.ordinary_admitted()
        {
            return Ok(());
        }
        let registered = parts.registered.as_ref().ok_or(ENODEV)?;
        // SAFETY: the original retained device and bus remain owned.
        unsafe { parts.context.resume(&parts.engine, registered) }?;
        if !parts.context.ready_for(parts.context.resources.epoch())
            || !parts.engine.ordinary_admitted()
        {
            return Err(Failure::Kernel(EIO));
        }
        Ok(())
    }

    /// Contain an unsuccessful retirement while the original PCI binding
    /// is still valid. No fence or retirement authority is issued here.
    ///
    /// # Safety
    /// The caller holds the original PCI device lock.
    pub(super) unsafe fn contain(&self, pdev: &pci::Device<Core>) -> Result {
        let parts = self.parts.as_ref().ok_or(ENODEV)?;
        // SAFETY: the caller holds the device lock.
        unsafe { parts.context.resources.contain(pdev) }
    }

    /// Borrow the initialized owners, not a second registry or transport.
    /// The caller must serialize upper MAC producers with this borrow.
    pub(crate) fn live(&mut self) -> Option<Live<'_, T, C, E, D, S, F>> {
        if self.state() != State::Live {
            return None;
        }
        let parts = self.parts.as_deref_mut()?;
        if parts.context.mailbox.is_closed() {
            return None;
        }
        let inventory = parts.context.inventory()?;
        Some(Live {
            context: &mut parts.context,
            stations: &parts.stations,
            association: &parts.association,
            tx: &parts.tx,
            engine: &parts.engine,
            registered: parts.registered.as_ref()?,
            global: parts.global,
            inventory,
        })
    }

    /// # Safety
    /// The caller holds the exact PCI device lock and lifecycle gate,
    /// has stopped/joined all upper MAC producers and retains valid PCI
    /// access and DMA configuration until this operation succeeds.
    /// On any failure retain this binding; never return it as a
    /// successfully removed device or start a replacement generation.
    pub(crate) unsafe fn retire_locked(
        &mut self,
        pdev: &pci::Device<Core>,
    ) -> core::result::Result<(), OperationFailure> {
        if self.state() == State::Retired {
            return Ok(());
        }
        self.check_device(pdev)?;
        self.lifecycle
            .retire(&mut Operations {
                parts: &mut self.parts,
                pdev,
            })
            .map_err(OperationFailure::Lifecycle)
    }

    fn check_device(&self, pdev: &pci::Device<Core>) -> core::result::Result<(), OperationFailure> {
        if self
            .parts
            .as_ref()
            .is_some_and(|parts| parts.context.resources.matches(pdev))
        {
            Ok(())
        } else {
            Err(OperationFailure::Identity)
        }
    }
}

impl<T, C, E, D, S, F> Drop for Binding<T, C, E, D, S, F>
where
    T: Send + 'static,
    C: Delivery<T>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    fn drop(&mut self) {
        let Some(parts) = self.parts.as_mut() else {
            return;
        };
        // Explicit retirement is mandatory for exposed resources. The
        // existing guarded ring/token mappings fail retained on accidental
        // destruction; never fabricate a fence in Drop.
        if self.lifecycle.state() != State::Prepared {
            pr_err!(
                "MT7925 binding dropped without complete retirement: {:?}\n",
                self.lifecycle.state()
            );
        }
        if matches!(self.lifecycle.state(), State::Live | State::Closing { .. })
            && let Err(error) = parts.close()
        {
            pr_err!("MT7925 binding close during drop: {:?}\n", error);
        }
    }
}

struct Operations<'a, T, C, E, D, S, F>
where
    T: Send + 'static,
    C: Delivery<T>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    parts: &'a mut Option<KBox<Parts<T, C, E, D, S, F>>>,
    pdev: &'a pci::Device<Core>,
}

impl<T, C, E, D, S, F> Operations<'_, T, C, E, D, S, F>
where
    T: Send + 'static,
    C: Delivery<T>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    fn parts(&mut self) -> core::result::Result<&mut Parts<T, C, E, D, S, F>, Failure> {
        self.parts.as_deref_mut().ok_or(Failure::Kernel(ENODEV))
    }
}

impl<T, C, E, D, S, F> lifecycle::Platform for Operations<'_, T, C, E, D, S, F>
where
    T: Send + 'static,
    C: Delivery<T>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    type Error = Failure;

    fn reset(&mut self) -> core::result::Result<(), Failure> {
        // SAFETY: start_locked establishes the original exclusive binding,
        // preceding generation fence and private new ring inventory.
        unsafe {
            self.parts()?.context.reset()?;
        }
        Ok(())
    }

    fn expose(&mut self) -> core::result::Result<(), Failure> {
        let parts = self.parts()?;
        let data = parts.tx.arm()?;
        let [mcu, firmware, rx_mcu, rx_data] = parts.engine.arm()?;
        parts
            .context
            .control
            .configure([data, mcu, firmware, rx_mcu, rx_data], true)
            .map_err(mt7925_setup::Failure::Plane)?;
        Ok(())
    }

    fn refill(&mut self) -> core::result::Result<(), Failure> {
        let parts = self.parts()?;
        let mut time = LinuxTime;
        let deadline = time.now_ms().saturating_add(100);
        loop {
            let Some((kind, error)) = parts.engine.initial_refill()? else {
                return Ok(());
            };
            if time.now_ms() >= deadline {
                return Err(Failure::InitialRefill { kind, error });
            }
            time.sleep_ms(1);
        }
    }

    fn register(&mut self) -> core::result::Result<(), Failure> {
        let pdev = self.pdev;
        let parts = self.parts()?;
        let workers = parts.workers.take().ok_or(EINVAL)?;
        let vector = parts.context.resources.irq_vector()?;
        parts.registered = Some(vector.register(pdev, workers)?);
        Ok(())
    }

    fn start_dma(&mut self) -> core::result::Result<(), Failure> {
        let parts = self.parts()?;
        let registration = parts.registered.as_ref().ok_or(EINVAL)?;
        if !registration.matches(&parts.context.control, &parts.engine) {
            return Err(EINVAL.into());
        }
        // SAFETY: exact five owners installed, armed, fully posted and
        // registered by preceding successful lifecycle steps.
        unsafe { registration.start(&parts.context.resources, &parts.context.control) }
            .map_err(mt7925_setup::Failure::Start)?;
        Ok(())
    }

    fn boot(&mut self) -> core::result::Result<(), Failure> {
        let parts = self.parts()?;
        parts.context.download(&parts.engine)?;
        Ok(())
    }

    fn discover(&mut self) -> core::result::Result<(), Failure> {
        let parts = self.parts()?;
        parts.context.configure(&parts.engine)?;
        Ok(())
    }

    fn global_station(&mut self) -> core::result::Result<(), Failure> {
        let parts = self.parts()?;
        parts
            .stations
            .prepare_global(&parts.context, parts.global)?;
        parts.stations.activate(parts.global)?;
        if !parts.engine.ordinary_admitted() {
            return Err(EPIPE.into());
        }
        Ok(())
    }

    fn close(&mut self) -> core::result::Result<(), Failure> {
        self.parts()?.close()
    }

    fn fence(&mut self) -> core::result::Result<(), Failure> {
        let pdev = self.pdev;
        let parts = self.parts()?;
        // SAFETY: retire_locked supplies the held PCI device lock; close
        // joined IRQ, command and status workers and the caller joined
        // all upper producers. No resource can be rearmed after closing.
        parts.fence = Some(unsafe { parts.context.resources.reset_fence_locked(pdev)? });
        Ok(())
    }

    fn release(&mut self, exposed: bool) -> core::result::Result<(), Failure> {
        if exposed {
            self.parts()?.drain()?;
        }
        // All mapping owners retired, or never armed. Drop CPU resources
        // and release the original exclusive PCI claim only now.
        *self.parts = None;
        Ok(())
    }
}
