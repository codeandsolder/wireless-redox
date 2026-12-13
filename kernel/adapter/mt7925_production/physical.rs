// SPDX-License-Identifier: GPL-2.0-only
//! Physical PCI entry of the native MT7925 frontend.
//!
//! The single module-owned family and board/MLME service supply the
//! original profile and hardware limits. This owner does not allocate
//! another family, wiphy, association or packet scheduler. The bus driver
//! retains it across every partial publication and retirement failure.

use core::pin::Pin;
use kernel::{device::Core as DeviceCore, driver, pci, prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch,
    inventory::{InterfaceId, ProfileSource, Registry, WiphyId},
    runtime::production::Frontend as SharedFrontend,
};
use wireless_mt7925::session::Epoch;

use super::{
    DResult, Data, Device, Publication, Tx, Wake, deadline::DeadlineService, scan_service,
};
use crate::{
    genl::{Net, Publisher, RequestBuffer},
    mt7925::ReceiveSink,
    mt7925_cqm, mt7925_device,
    mt7925_driver::{self, DeviceRetirement, Frontend, Live, Port},
    mt7925_netdev::scheduled::{Account, pump::Pump, terminal},
    mt7925_service,
    mt7925_station::Stations,
    mt7925_wiphy::Published,
    native_netdev,
    netdev::Endpoint,
    production_core::Core,
    production_owners::Admin,
    production_rx::{self, Ingress, Receiver},
    production_status::{CoreSink, Signals},
    wireless_core::RfPolicy,
};

type FamilyCore<H> = Core<<H as Host>::Profile, <H as Host>::Composite, <H as Host>::Global>;
type StatusSink<H> = Arc<
    CoreSink<
        <H as Host>::Profile,
        <H as Host>::Composite,
        <H as Host>::Global,
        RfPolicy,
        <H as Host>::Signals,
    >,
>;
type Status<H> = Arc<terminal::Deferred<StatusSink<H>>>;
pub(crate) type NativeDevice<H> = Device<
    Physical<H>,
    <H as Host>::Profile,
    <H as Host>::Composite,
    <H as Host>::Global,
    StatusSink<H>,
>;
type NativeTx<H> = Tx<
    Physical<H>,
    <H as Host>::Profile,
    <H as Host>::Composite,
    <H as Host>::Global,
    StatusSink<H>,
>;
type Rx<H> = Receiver<
    <H as Host>::Profile,
    <H as Host>::Composite,
    <H as Host>::Global,
    RfPolicy,
    NativeTx<H>,
    <H as Host>::Management,
>;
type NativeScan<H> = scan_service::ScanService<
    Physical<H>,
    <H as Host>::Profile,
    <H as Host>::Composite,
    <H as Host>::Global,
    StatusSink<H>,
    <H as Host>::Scan,
>;
type NativeDeadline<H> =
    DeadlineService<<H as Host>::Profile, <H as Host>::Composite, <H as Host>::Global, RfPolicy>;
type NativePublication<H> = Publication<
    Physical<H>,
    <H as Host>::Profile,
    <H as Host>::Composite,
    <H as Host>::Global,
    StatusSink<H>,
>;

/// A borrowed handle to the one module-owned family. The containing module
/// initializes this before PCI registration and destroys it after all
/// physical frontends have joined. The original Notifier is shared by
/// the actual host registrations.
pub(crate) struct Family<H: Host> {
    pub(crate) core: FamilyCore<H>,
    pub(crate) publisher: Publisher,
    pub(crate) notifier: Arc<native_netdev::Notifier>,
}

pub(crate) use super::boot::Initial;

/// Qualified scan inputs from the board/firmware owner. Absence means
/// the PHY must not advertise or accept scan commands.
pub(crate) struct Scan<Q> {
    pub(crate) qualification: Q,
    pub(crate) timing: scan_service::Timing,
    pub(crate) records: core::num::NonZeroUsize,
}

/// Module composition boundary. The physical entry implements the common
/// PCI transaction exactly once; the actual module supplies its board
/// policy, management/scan work owner and composite shared-family types.
///
/// # Safety
/// All callbacks belong to this exact device epoch. No hardware callback
/// may reenter Port or synchronously wait on an operation that needs it.
/// initial() runs within the original Port; use the actual boot inventory,
/// qualified board/installation policy and native command acknowledgments.
/// No new producer may be exposed by bind() until the final PHY
/// publication. close() joins even partially bound management, scan,
/// regulatory and recovery producers outside Port/Core/RTNL. retired()
/// joins their original remaining terminal owners after the physical
/// fence. Both must be retryable; preparation without bind is drop-safe.
/// No native boot callback starts upper work before bind(). close() and
/// retired() also accept an entirely unbound host, and retired() never
/// produces TX terminal receipts after the actual Deferred join.
/// The module retains the one Family through physical retirement.
pub(crate) unsafe trait Host: Sized + Send + 'static {
    type Profile: ProfileSource + From<Published> + Send + 'static;
    type Composite: SharedFrontend<Self::Profile, RequestBuffer> + Send + 'static;
    type Global: Send + 'static;
    type Signals: Signals;
    type Management: production_rx::Observer;
    type Events: mt7925_cqm::Observer + Send + 'static;
    type Other: ReceiveSink + Send + 'static;
    type Recovery: mt7925_service::Recovery;
    type Scan: scan_service::Qualification<Physical<Self>>;

    fn prepare(pdev: &pci::Device<DeviceCore>, epoch: Epoch) -> Result<Self>;
    fn limits(&self) -> mt7925_device::Limits;
    fn signals(&self) -> Self::Signals;
    fn management(&self) -> Self::Management;
    /// Queue the host management effect worker without entering Core or Port.
    /// This original wake owner must already exist before private binding.
    fn management_wake(&self) -> Result<Arc<dyn Wake>>;
    fn recovery(&self) -> Self::Recovery;
    fn callbacks(
        &mut self,
        stations: &Arc<Stations<Account, Status<Self>>>,
    ) -> Result<(Self::Events, [Self::Other; 2])>;
    fn family(&self) -> Result<Family<Self>>;
    fn initial(&mut self, live: &mut Live<'_, Physical<Self>>) -> Result<Initial>;
    fn scan(&mut self, profile: &Published) -> Result<Option<Scan<Self::Scan>>>;
    fn wrap(device: KBox<NativeDevice<Self>>) -> Self::Composite;
    fn project(frontend: &mut Self::Composite) -> DResult<&mut NativeDevice<Self>>;
    fn project_ref(frontend: &Self::Composite) -> DResult<&NativeDevice<Self>>;
    fn bind(
        &mut self,
        family: &Family<Self>,
        id: WiphyId,
        port: &Arc<Port<Physical<Self>>>,
    ) -> Result;
    /// Stop original management and regulatory work, retaining the
    /// actual receipts. Restore must be retryable after a partial pause.
    fn pause_join(&mut self) -> Result;
    fn resume(&mut self) -> Result;
    fn close(&mut self) -> Result;
    fn retired(&mut self, retired: &DeviceRetirement<'_, Physical<Self>>) -> Result;
}

fn errno(error: dispatch::Error) -> Error {
    Error::from_errno(error.linux())
}

fn data<H: Host>(frontend: &mut H::Composite) -> DResult<&mut Data> {
    H::project(frontend).map(|device| &mut *device.data)
}

fn data_ref<H: Host>(frontend: &H::Composite) -> DResult<&Data> {
    H::project_ref(frontend).map(|device| &*device.data)
}

fn endpoint<H: Host>(
    frontend: &H::Composite,
    id: InterfaceId,
) -> Option<Arc<Endpoint<NativeTx<H>>>> {
    H::project_ref(frontend).ok()?.endpoint(id)
}

fn up<H: Host>(
    frontend: &mut H::Composite,
    registry: &mut Registry<'_, H::Profile>,
    id: InterfaceId,
) -> DResult<()> {
    H::project(frontend)?.up(registry, id)
}

fn down<H: Host>(
    frontend: &mut H::Composite,
    registry: &mut Registry<'_, H::Profile>,
    id: InterfaceId,
) -> DResult<()> {
    H::project(frontend)?.down(registry, id)
}

fn drained<H: Host>(
    frontend: &mut H::Composite,
    registry: &mut Registry<'_, H::Profile>,
    id: InterfaceId,
) -> DResult<()> {
    H::project(frontend)?.host_drained(registry, id)
}

fn renamed<H: Host>(
    frontend: &mut H::Composite,
    registry: &mut Registry<'_, H::Profile>,
    id: InterfaceId,
    name: [u8; 16],
) -> DResult<()> {
    H::project(frontend)?.renamed(registry, id, name)
}

fn wake<H: Host>(core: &FamilyCore<H>, id: WiphyId) {
    let _ = core.inspect_retained(id, |frontend, _| {
        if let Ok(device) = H::project(frontend) {
            device.wake();
        }
    });
}

/// Reclaimed capacity must wake only the original live frontend.
fn wake_data<H: Host>(core: &FamilyCore<H>, id: WiphyId, epoch: Epoch) {
    let _ = core.inspect_retained(id, |frontend, phase| {
        // Capacity can return after the host producer has paused. Remember
        // it in the original FIFO; pause prevents actual dispatch.
        use wireless_cfg80211::runtime::production::Phase;
        if !matches!(phase, Phase::Live | Phase::Quiescing(_) | Phase::Paused(_)) {
            return Ok(());
        }
        let device = H::project(frontend)?;
        if device.data.epoch() != epoch {
            return Err(dispatch::Error::STALE);
        }
        device.interfaces.credit();
        if let Some(binding) = &device.binding {
            Pump::kick(&binding.pump);
        }
        Ok(())
    });
}

struct CreditWake<S: terminal::Sink>(Arc<terminal::Deferred<S>>);
impl<S: terminal::Sink> Wake for CreditWake<S> {
    fn kick(&self) {
        terminal::Deferred::request_data(&self.0);
    }
}

/// Actual original physical frontend. The callback Arcs exist before
/// boot; no device is visible until they bind the same private wiphy.
pub(crate) struct Physical<H: Host> {
    host: H,
    sink: StatusSink<H>,
    status: Status<H>,
    rx: Arc<Rx<H>>,
    publication: Option<NativePublication<H>>,
    scan: Option<Arc<NativeScan<H>>>,
    deadline: Option<Arc<NativeDeadline<H>>>,
    upper_paused: bool,
    closed: bool,
    retired: bool,
}

impl<H: Host> Physical<H> {
    #[inline(never)]
    fn publish_native(&mut self, port: Arc<Port<Self>>) -> Result {
        if self.publication.is_some() || self.closed {
            return Err(EBUSY);
        }
        let family = self.host.family()?;
        let initial = port.with_live(|mut live| self.host.initial(&mut live))??;
        let Initial {
            profile,
            data: datapath,
            configuration,
            channels,
            pump_budget,
        } = initial;
        let net = Net::initial()?;
        let hardware = profile.hardware();
        let scan = self.host.scan(&profile)?;
        let common = profile.common().ok_or(EINVAL)?;
        wireless_mt7925::scan::HostLimits {
            ssids: configuration.limits.scan_ssids,
            ie_bytes: configuration.limits.scan_ie_bytes,
            flags: configuration.limits.scan_flags,
        }
        .qualify(
            scan.is_some(),
            hardware.random_scan(),
            common.features,
            common.extended[0],
        )
        .map_err(|_| EINVAL)?;
        let mut device = NativeDevice::<H>::allocate(
            profile.clone(),
            port.clone(),
            net.clone(),
            datapath,
            configuration,
        )?;
        device
            .install_initial_channels(Some(channels))
            .map_err(errno)?;
        let publication = NativePublication::<H>::reserve(
            &family.core,
            port.clone(),
            net.clone(),
            profile,
            H::wrap(device),
            H::project,
        )
        .map_err(|(error, _original)| errno(error))?;
        // No fallible preparation after shared reservation may discard it.
        self.publication = Some(publication);
        let publication = self.publication.as_mut().ok_or(ENODEV)?;
        let id = publication.id();
        let admin: Arc<dyn native_netdev::Control> = Arc::new(
            Admin {
                core: family.core.clone(),
                up: up::<H>,
                down: down::<H>,
                drained: drained::<H>,
                renamed: renamed::<H>,
                wake: wake::<H>,
            },
            GFP_KERNEL,
        )?;
        publication.prepare(
            self.status.clone(),
            pump_budget,
            data::<H>,
            family.notifier.clone(),
            admin,
        )?;
        self.sink
            .bind(
                family.core.clone(),
                id,
                family.publisher,
                data::<H>,
                wake_data::<H>,
            )
            .map_err(errno)?;
        let credit: Arc<dyn Wake> = Arc::new(CreditWake(self.status.clone()), GFP_KERNEL)?;
        family
            .core
            .preparing(id, |frontend| {
                data::<H>(frontend)?.install_credit_wake(credit)
            })
            .map_err(errno)?
            .map_err(errno)?;
        self.rx
            .bind(Ingress::new(
                family.core.clone(),
                id,
                family.publisher,
                data_ref::<H>,
                endpoint::<H>,
            ))
            .map_err(errno)?;
        if let Some(scan) = scan {
            let count = hardware.bands().map(|band| band.channels().count()).sum();
            let channels = core::num::NonZeroUsize::new(count).ok_or(EINVAL)?;
            let service = NativeScan::<H>::allocate(
                family.core.clone(),
                port.clone(),
                id,
                H::project,
                net,
                family.publisher,
                scan.qualification,
                scan.timing,
                hardware.antenna_mask(),
            )?;
            // Retain the actual owner before attempting any fallible binding.
            self.scan = Some(service);
            NativeScan::<H>::bind(self.scan.as_ref().ok_or(ENODEV)?, channels, scan.records)?;
        }
        Self::bind_deadline(&mut self.deadline, &self.host, &family, id, port.epoch())?;
        self.host.bind(&family, id, &port)?;
        // SAFETY: the original data/status/admin and host control
        // callbacks are now bound to the exact private owner; Host
        // supplies the actual qualified board/boot policy.
        unsafe { publication.publish() }
    }

    #[inline(never)]
    fn bind_deadline(
        slot: &mut Option<Arc<NativeDeadline<H>>>,
        host: &H,
        family: &Family<H>,
        id: WiphyId,
        epoch: Epoch,
    ) -> Result {
        *slot = Some(NativeDeadline::<H>::allocate(
            family.core.clone(),
            id,
            epoch,
            data::<H>,
            host.management_wake()?,
        )?);
        NativeDeadline::<H>::bind(slot.as_ref().ok_or(ENODEV)?)
    }

    /// Block external work, join upper producers while internal callbacks
    /// can still finish, then close internal admission. The PCI owner
    /// must keep the original Port open until all these joins return.
    /// On failure, retain the exact partial pause for rollback.
    #[inline(never)]
    pub(crate) fn pause_upper(&mut self) -> Result {
        if self.closed || self.upper_paused {
            return Err(EBUSY);
        }
        let publication = self.publication.as_mut().ok_or(ENODEV)?;
        publication.begin_pause()?;
        self.upper_paused = true;
        if let Some(deadline) = &self.deadline {
            deadline.pause_join().map_err(errno)?;
        }
        if let Some(scan) = &self.scan {
            scan.pause_join().map_err(errno)?;
        }
        self.host.pause_join()?;
        publication.pause_hosts()?;
        self.rx.pause_join().map_err(errno)?;
        publication.finish_pause()
    }

    /// Restore after a completed native resume or a verified awake
    /// rollback. Internal callbacks must be admitted before their
    /// workers rearm; new external commands are admitted last.
    #[inline(never)]
    pub(crate) fn resume_upper(&mut self) -> Result {
        if self.closed {
            return Err(ENODEV);
        }
        if !self.upper_paused {
            return Ok(());
        }
        let publication = self.publication.as_mut().ok_or(ENODEV)?;
        publication.resume_internal()?;
        publication.resume_hosts()?;
        self.rx.resume().map_err(errno)?;
        self.host.resume()?;
        if let Some(scan) = &self.scan {
            NativeScan::<H>::resume(scan).map_err(errno)?;
        }
        if let Some(deadline) = &self.deadline {
            NativeDeadline::<H>::resume(deadline).map_err(errno)?;
        }
        publication.unpause()?;
        self.upper_paused = false;
        Ok(())
    }

    fn close_native(&mut self) -> Result {
        if self.closed {
            return Ok(());
        }
        if let Some(publication) = &mut self.publication {
            publication.close_admission()?;
        }
        // No new data admission survives logical closure. Join RX and
        // independent management producers before releasing the binding
        // they might still need to join their accepted work.
        self.rx.close_join().map_err(errno)?;
        if let Some(scan) = &self.scan {
            scan.seal_join().map_err(errno)?;
        }
        if let Some(deadline) = &self.deadline {
            deadline.seal_join().map_err(errno)?;
        }
        self.host.close()?;
        if let Some(publication) = &mut self.publication {
            publication.close()?;
            publication.drain_software(&self.status)?;
        }
        self.upper_paused = false;
        self.closed = true;
        Ok(())
    }

    fn finish_native(&mut self, retired: &DeviceRetirement<'_, Self>) -> Result {
        if self.retired {
            return Ok(());
        }
        // Native startup may have failed before publication was attempted.
        // No callbacks have bound in that case, but the original private
        // Deferred and RX owners still must be joined.
        self.close_native()?;
        terminal::Deferred::seal_join(&self.status)?;
        if let Some(scan) = &self.scan {
            scan.join_retired(retired).map_err(errno)?;
        }
        // MLME may retain a BSS hold even after all scanning is fenced.
        // The host releases those original references before cache removal.
        self.host.retired(retired)?;
        if let Some(publication) = &mut self.publication {
            publication.release_interfaces(retired)?;
        }
        if let Some(scan) = &self.scan {
            scan.retire_cache(retired).map_err(errno)?;
        }
        drop(self.scan.take());
        drop(self.deadline.take());
        self.sink.detach().map_err(errno)?;
        if let Some(publication) = &mut self.publication {
            // SAFETY: the PCI callback supplies the original complete
            // native proof; all upper and terminal producers joined above.
            let owners = unsafe { publication.finish(retired) }?;
            drop(owners);
        }
        self.retired = true;
        Ok(())
    }
}

// SAFETY: the original Port owns all hardware entry, the module-owned
// family owns the exact logical publication and Host guarantees the
// remaining management/board callback joins. All partial publication
// resources remain in self through unpublish and the physical fence.
unsafe impl<H: Host> Frontend for Physical<H> {
    type Account = Account;
    type Status = Status<H>;
    type Events = H::Events;
    type Receive = Arc<Rx<H>>;
    type Other = H::Other;
    type Recovery = H::Recovery;

    fn prepare(pdev: &pci::Device<DeviceCore>, epoch: Epoch) -> Result<Self> {
        let host = H::prepare(pdev, epoch)?;
        let sink = CoreSink::allocate(epoch, host.signals())?;
        let status = terminal::Deferred::allocate(sink.clone())?;
        let rx = Receiver::allocate(epoch, host.management())?;
        Ok(Self {
            host,
            sink,
            status,
            rx,
            publication: None,
            scan: None,
            deadline: None,
            upper_paused: false,
            closed: false,
            retired: false,
        })
    }

    fn limits(&self) -> mt7925_device::Limits {
        self.host.limits()
    }

    fn status(&self) -> Self::Status {
        self.status.clone()
    }

    fn recovery(&self) -> Self::Recovery {
        self.host.recovery()
    }

    fn callbacks(
        &mut self,
        stations: &Arc<Stations<Account, Self::Status>>,
    ) -> Result<(Self::Events, Self::Receive, [Self::Other; 2])> {
        let (events, other) = self.host.callbacks(stations)?;
        Ok((events, self.rx.clone(), other))
    }

    fn publish(&mut self, port: Arc<Port<Self>>) -> Result {
        self.publish_native(port)
    }

    fn pause_upper(&mut self) -> Result {
        Physical::pause_upper(self)
    }

    fn resume_upper(&mut self) -> Result {
        Physical::resume_upper(self)
    }

    fn unpublish(&mut self) -> Result {
        self.close_native()
    }

    fn retire_frontend(&mut self, retired: &DeviceRetirement<'_, Self>) -> Result {
        self.finish_native(retired)
    }
}

/// Register the actual physical driver against the module's already
/// registered single family. Keep this registration before the family in
/// the module's destruction order.
///
/// # Safety
/// Call once per module lifetime, after the family and Host's original
/// platform state exist. All Host callbacks and the family remain valid
/// until every original PCI binding has joined.
pub(crate) unsafe fn register<H: Host>(
    name: &'static CStr,
    module: &'static ThisModule,
) -> Result<Pin<KBox<driver::Registration<pci::Adapter<mt7925_driver::Driver<Physical<H>>>>>>> {
    // SAFETY: the caller supplies the original module lifetime and the
    // real Physical frontend satisfies the native PCI contract.
    unsafe { mt7925_driver::register::<Physical<H>>(name, module) }
}
