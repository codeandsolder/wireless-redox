// SPDX-License-Identifier: GPL-2.0-only
//! Concrete MT7925 upper frontend on the single native nl80211 Core.
//!
//! The physical PCI owner supplies its exact boot profile, owned RF
//! authority, callback services and Port. This frontend owns actual
//! native interface and station resources, not a Linux cfg80211 shadow.
//! Core reserves commands, unlocked work installs physical/host owners,
//! and actual completion encodes the response on the original identity.

use core::num::{NonZeroU32, NonZeroUsize};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_cfg80211::{
    dispatch::{self, DiscoveryNetdev, Limits, Operation, Socket, Target, replies},
    inventory::{
        InterfaceId, InterfaceView, Namespace, Physical, ProfileSource, Registry, WiphyId,
    },
    nl80211::uapi as u,
    runtime::production::{
        Accepted, Control, EventPhase, Frontend as SharedFrontend, Reservation, Response,
        WiphyReport,
    },
};
use wireless_mac80211::mlme;

use super::{
    genl::{self, Net, RequestBuffer},
    irq_lock::{flush, reschedule},
    mt7925_driver::{DeviceRetirement, Frontend, Port},
    mt7925_netdev::scheduled::{
        Account,
        pump::{self, Clock},
        terminal,
    },
    mt7925_wiphy::{Channels, Published},
    native_netdev,
    netdev::Endpoint,
    production_core::{Core, Execute},
    production_owners::{Cleanup, Create, Interfaces},
    production_station::Datapath,
    production_wiphy::Wiphy,
    wireless_core::RfPolicy,
};

type DResult<T> = dispatch::Result<T>;
pub(crate) type Data = Datapath<RfPolicy>;
pub(crate) type Pump<P, I, F, G, S> = pump::Pump<P, I, F, G, Data, S>;
pub(crate) type Tx<P, I, F, G, S> = pump::EndpointTx<P, I, F, G, Data, S>;
type ControlWork<P, I, F, G, S> = pump::ControlWork<P, I, F, G, Data, S>;

/// Physical lifecycle service notification. Called under Core, RTNL or
/// process context. Queue work only: never wait, enter Core or take Port.
pub(crate) trait Wake: Send + Sync + 'static {
    fn kick(&self);
}

/// Actual prequalified capacities; MLME timing and command limits are
/// supplied by the owning firmware/host implementation, not inferred
/// from the hardware capability bits alone.
#[derive(Clone, Copy)]
pub(crate) struct Configuration {
    pub(crate) interfaces: NonZeroUsize,
    pub(crate) host_capacity: NonZeroUsize,
    pub(crate) host_budget: NonZeroUsize,
    pub(crate) timing: mlme::Timing,
    pub(crate) limits: Limits<'static>,
}

/// Original private callback bindings. Construct outside Core, install
/// while the wiphy is still hidden. Explicit removal breaks Core/endpoint
/// reference cycles after original commands and host work have joined.
pub(crate) struct Binding<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    pub(crate) core: Core<I, F, G>,
    pub(crate) pump: Arc<Pump<P, I, F, G, S>>,
    pub(crate) project: fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>,
    pub(crate) notifier: Arc<native_netdev::Notifier>,
    pub(crate) admin: Arc<dyn native_netdev::Control>,
    pub(crate) wake: Arc<dyn Wake>,
}

/// One original MT7925 frontend in the composite native Core.
pub(crate) struct Device<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    pub(crate) data: KBox<Data>,
    pub(crate) interfaces: Interfaces<P, Tx<P, I, F, G, S>>,
    profile: Published,
    port: Arc<Port<P>>,
    net: Net,
    configuration: Configuration,
    binding: Option<Binding<P, I, F, G, S>>,
    channels: Option<Channels>,
    retired: bool,
}

impl<P, I, F, G, S> Device<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    #[inline(never)]
    pub(crate) fn allocate(
        profile: Published,
        port: Arc<Port<P>>,
        net: Net,
        data: KBox<Data>,
        configuration: Configuration,
    ) -> Result<KBox<Self>> {
        if profile.epoch() != port.epoch() || data.epoch() != port.epoch() {
            return Err(EINVAL);
        }
        let interfaces = Interfaces::allocate(configuration.interfaces)?;
        Ok(KBox::new(
            Self {
                profile,
                port,
                net,
                data,
                configuration,
                interfaces,
                binding: None,
                channels: None,
                retired: false,
            },
            GFP_KERNEL,
        )?)
    }

    /// The caller obtains the exact projection through Core.preparing.
    /// No hardware access or allocation follows this private binding.
    pub(crate) fn bind(
        &mut self,
        binding: Binding<P, I, F, G, S>,
        id: WiphyId,
    ) -> core::result::Result<(), (dispatch::Error, Binding<P, I, F, G, S>)> {
        if self.binding.is_some()
            || self.retired
            || binding.pump.wiphy() != id
            || binding.pump.epoch() != self.port.epoch()
        {
            return Err((dispatch::Error::STALE, binding));
        }
        self.binding = Some(binding);
        Ok(())
    }

    pub(crate) fn wake(&self) {
        if let Some(binding) = &self.binding {
            binding.wake.kick();
        }
    }

    pub(crate) fn endpoint(&self, id: InterfaceId) -> Option<Arc<Endpoint<Tx<P, I, F, G, S>>>> {
        self.interfaces.endpoint(id)
    }

    pub(crate) fn up(&mut self, registry: &mut Registry<'_, I>, id: InterfaceId) -> DResult<()> {
        self.interfaces
            .up(registry, &mut self.data, id, Clock::now().ms)
    }

    pub(crate) fn down(&mut self, registry: &mut Registry<'_, I>, id: InterfaceId) -> DResult<()> {
        let result = self
            .interfaces
            .down(registry, &mut self.data, id, Clock::now().ms);
        self.wake();
        result
    }

    /// The actual scan owner must supply its drained condition when
    /// scan support is attached. At this stage no scan is admitted.
    pub(crate) fn host_drained(
        &mut self,
        registry: &mut Registry<'_, I>,
        id: InterfaceId,
    ) -> DResult<()> {
        let result = self
            .interfaces
            .host_drained(registry, &self.data, id, true)
            .map(|_| ());
        self.wake();
        result
    }

    pub(crate) fn renamed(
        &mut self,
        registry: &mut Registry<'_, I>,
        id: InterfaceId,
        name: [u8; 16],
    ) -> DResult<()> {
        self.interfaces.renamed(registry, id, name)
    }

    /// Retire the bound command service after logical closure and after
    /// all actual commands and upper producers have joined outside Core.
    /// Caller closes/joins the returned pump outside serialization.
    pub(crate) fn take_binding(&mut self) -> Option<Binding<P, I, F, G, S>> {
        self.binding.take()
    }

    /// Install only acknowledged channel metadata of this exact device.
    /// Return the superseded allocation to the caller for outside-Core drop.
    pub(crate) fn replace_channels(
        &mut self,
        registry: &mut Registry<'_, I>,
        channels: Option<Channels>,
    ) -> core::result::Result<Option<Channels>, (dispatch::Error, Option<Channels>)> {
        if channels.as_ref().is_some_and(|rows| {
            rows.generation().epoch() != self.port.epoch()
                || rows.profile() != self.profile.hardware()
        }) {
            return Err((dispatch::Error::STALE, channels));
        }
        registry.discovery_changed();
        Ok(core::mem::replace(&mut self.channels, channels))
    }

    /// Final physical retirement evidence, after original child resources,
    /// callbacks and bindings have joined. The original Core still owns
    /// this frontend until its own exact retirement transaction completes.
    pub(crate) fn physically_retired(&mut self, retired: &DeviceRetirement<'_, P>) -> Result {
        if !retired.matches(&self.port)
            || self.binding.is_some()
            || !self.interfaces.drained()
            || !self.data.status_empty()
            || self.data.faulted()
        {
            return Err(EBUSY);
        }
        self.retired = true;
        Ok(())
    }

    fn generation(registry: &Registry<'_, I>) -> u32 {
        let [a, b, c, d, _, _, _, _] = registry.discovery_revision().to_le_bytes();
        u32::from_le_bytes([a, b, c, d])
    }

    fn report(&self, view: InterfaceView, generation: u32) -> DResult<replies::Interface<'_>> {
        let mut report = self.interfaces.report(view, generation)?;
        report.ssid = self.data.ssid(view.id);
        Ok(report)
    }
}

/// Original PCI lifecycle worker's unlocked interface receipts. Construct
/// once for a published device and retain through cleanup retries. The
/// owner serializes this service with other lifecycle work, closes command
/// admission before unpublish, and never holds Port/Core/RTNL while running
/// it. A failure to rejoin leaves the exact original resource in this
/// worker, not a second reservation or a dropped registration.
pub(crate) struct Lifecycle<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    core: Core<I, F, G>,
    id: WiphyId,
    project: fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>,
    host: Option<Cleanup<P, Tx<P, I, F, G, S>>>,
    physical: Option<Cleanup<P, Tx<P, I, F, G, S>>>,
}

impl<P, I, F, G, S> Lifecycle<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    pub(crate) fn new(
        core: Core<I, F, G>,
        id: WiphyId,
        project: fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>,
    ) -> Self {
        Self {
            core,
            id,
            project,
            host: None,
            physical: None,
        }
    }

    /// Process all currently closing host owners. An actual pending command
    /// or native close failure returns BUSY for retry, never a fake join.
    /// This does not wait on a physical completion or remove a live WCID.
    #[inline(never)]
    pub(crate) fn close_hosts(&mut self) -> DResult<()> {
        if self.physical.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        loop {
            if self.host.is_none() {
                let next = self.core.terminal(self.id, |frontend, _| {
                    let device = (self.project)(frontend)?;
                    device
                        .interfaces
                        .next_host_cleanup()?
                        .map(|id| device.interfaces.take_host_cleanup(id))
                        .transpose()
                })??;
                self.host = next;
            }
            let Some(work) = self.host.as_mut() else {
                return Ok(());
            };
            Interfaces::close_host(work);
            let clean = Interfaces::clean_private(work);
            let station = self.core.terminal(self.id, |frontend, registry| {
                let device = (self.project)(frontend)?;
                if clean {
                    // A clean private receipt has no shared station. Its
                    // original reservation can be cancelled directly.
                    device
                        .interfaces
                        .finish_retirement(registry, &mut device.data, &mut self.host)
                } else {
                    // No scan command is admitted by this frontend yet.
                    device.interfaces.join_host_cleanup(
                        registry,
                        &device.data,
                        &mut self.host,
                        true,
                    )?;
                    Ok(None)
                }
            })??;
            // Only a cancelled, empty private receipt can remain here.
            drop(station);
            drop(self.host.take());
        }
    }

    /// Unpublish boundary after the original command and endpoint joins.
    /// The physical PCI owner may close the pump and native producers only
    /// after every original host registration has actually unregistered.
    pub(crate) fn hosts_removed(&self) -> DResult<bool> {
        if self.host.is_some() || self.physical.is_some() {
            return Ok(false);
        }
        self.core.terminal(self.id, |frontend, _| {
            Ok((self.project)(frontend)?.interfaces.hosts_removed())
        })?
    }

    /// Retire interfaces after the exact whole-device proof. The physical
    /// owner supplies it only after native ring/status drainage, and must
    /// have joined all independent MLME/key/BA and scan owners. The shared
    /// records still verify those original joins before releasing identity.
    #[inline(never)]
    pub(crate) fn release_interfaces(&mut self, retired: &DeviceRetirement<'_, P>) -> DResult<()> {
        if self.host.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        self.core.terminal(self.id, |frontend, _| {
            let device = (self.project)(frontend)?;
            if retired.matches(&device.port) {
                Ok(())
            } else {
                Err(dispatch::Error::STALE)
            }
        })??;
        loop {
            if self.physical.is_none() {
                self.physical = self.core.terminal(self.id, |frontend, registry| {
                    let device = (self.project)(frontend)?;
                    if !device.interfaces.hosts_removed() {
                        return Err(dispatch::Error::BUSY);
                    }
                    let next = device.interfaces.cleanup_candidates().next();
                    let Some(id) = next else { return Ok(None) };
                    if !device
                        .interfaces
                        .finish_down(registry, &device.data, id, true)?
                    {
                        return Err(dispatch::Error::BUSY);
                    }
                    Ok(Some(device.interfaces.take_retirement(
                        &device.data,
                        id,
                        true,
                    )?))
                })??;
            }
            let Some(work) = self.physical.as_mut() else {
                return Ok(());
            };
            Interfaces::release_device(work, retired)
                .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
            let station = self.core.terminal(self.id, |frontend, registry| {
                let device = (self.project)(frontend)?;
                device
                    .interfaces
                    .finish_retirement(registry, &mut device.data, &mut self.physical)
            })??;
            // Both the original child and native station have retired.
            // Their final destruction is outside Core.
            drop(station);
            drop(self.physical.take());
        }
    }
}

struct ServiceGate {
    sealed: bool,
    requested: bool,
    armed: bool,
}

/// The actual host lifecycle worker. Its wake gate never takes the
/// Lifecycle mutex or enters Core, including a synchronous ndo_stop during
/// unregister. A concurrent wake is remembered, not lost behind the run.
/// BUSY awaits an original command/owner wake, never a polling loop.
#[pin_data]
pub(crate) struct LifecycleService<
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
> {
    #[pin]
    lifecycle: Mutex<Lifecycle<P, I, F, G, S>>,
    #[pin]
    gate: Mutex<ServiceGate>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
         I: ProfileSource + Send + 'static, F: Send + 'static,
         G: Send + 'static, S: terminal::Sink}
    HasDelayedWork<LifecycleService<P, I, F, G, S>> for LifecycleService<P, I, F, G, S> { self.work }
}

impl<P, I, F, G, S> LifecycleService<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    pub(crate) fn allocate(lifecycle: Lifecycle<P, I, F, G, S>) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                lifecycle <- kernel::new_mutex!(lifecycle, "mt7925-host-lifecycle"),
                gate <- kernel::new_mutex!(ServiceGate { sealed: false, requested: false, armed: false }, "mt7925-lifecycle-wake"),
                work <- DelayedWork::new(
                    kernel::c_str!("mt7925-lifecycle-work"), kernel::static_lock_class!(),
                    kernel::c_str!("mt7925-lifecycle-timer"), kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    /// The physical owner calls after logical closure and joining every
    /// accepted command, outside Port/RTNL/Core and the worker itself.
    /// A private registration never admitted interface work.
    pub(crate) fn seal_join(&self, published: bool) -> DResult<()> {
        self.gate.lock().sealed = true;
        flush(&self.work);
        if self.gate.lock().armed {
            return Err(dispatch::Error::BUSY);
        }
        if published {
            let mut lifecycle = self.lifecycle.lock();
            lifecycle.close_hosts()?;
            if !lifecycle.hosts_removed()? {
                return Err(dispatch::Error::BUSY);
            }
        }
        Ok(())
    }

    pub(crate) fn release_interfaces(&self, retired: &DeviceRetirement<'_, P>) -> DResult<()> {
        {
            let gate = self.gate.lock();
            if !gate.sealed || gate.armed {
                return Err(dispatch::Error::BUSY);
            }
        }
        self.lifecycle.lock().release_interfaces(retired)
    }
}

impl<P, I, F, G, S> Wake for Arc<LifecycleService<P, I, F, G, S>>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    fn kick(&self) {
        let mut gate = self.gate.lock();
        if gate.sealed {
            return;
        }
        gate.requested = true;
        if !gate.armed {
            gate.armed = true;
            reschedule(self.clone(), 0);
        }
    }
}

impl<P, I, F, G, S> WorkItem for LifecycleService<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        {
            let mut gate = this.gate.lock();
            gate.requested = false;
            if gate.sealed {
                gate.armed = false;
                return;
            }
        }
        if let Err(error) = this.lifecycle.lock().close_hosts()
            && error != dispatch::Error::BUSY
        {
            pr_err!("wireless-redox MT7925 host lifecycle retained an owner\n");
        }
        let mut gate = this.gate.lock();
        gate.armed = false;
        if !gate.sealed && gate.requested {
            gate.armed = true;
            reschedule(this.clone(), 0);
        }
    }
}

/// The actual upper publication transaction held by the physical PCI
/// frontend. Reserve the original shared identity first, initialize the
/// concrete command/host workers while hidden, then publish the same PHY.
/// Every fallible phase retains the original owner for unpublish/retirement.
pub(crate) struct Publication<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    wiphy: Wiphy<P, I, F, G>,
    core: Core<I, F, G>,
    port: Arc<Port<P>>,
    project: fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>,
    service: Option<Arc<LifecycleService<P, I, F, G, S>>>,
    published: bool,
    closed: bool,
    finished: bool,
}

impl<P, I, F, G, S> Publication<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + From<Published> + Send + 'static,
    F: SharedFrontend<I, RequestBuffer> + Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    /// The caller wraps the actual boxed Device in its composite frontend.
    /// No physical operation or registration is performed under Core.
    pub(crate) fn reserve(
        core: &Core<I, F, G>,
        port: Arc<Port<P>>,
        net: Net,
        profile: Published,
        frontend: F,
        project: fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>,
    ) -> core::result::Result<Self, (dispatch::Error, F)> {
        let wiphy = Wiphy::reserve(core, port.clone(), net, profile, frontend)?;
        Ok(Self {
            wiphy,
            core: core.clone(),
            port,
            project,
            service: None,
            published: false,
            closed: false,
            finished: false,
        })
    }

    pub(crate) const fn id(&self) -> WiphyId {
        self.wiphy.id()
    }

    /// Build the actual producer and host lifecycle service, then bind
    /// them to the original hidden frontend. Caller supplies the real
    /// netdev admin projection, notifier and original physical terminal
    /// owner. RX and terminal ingress must also be bound before publish.
    #[inline(never)]
    pub(crate) fn prepare(
        &mut self,
        status: Arc<terminal::Deferred<S>>,
        budget: NonZeroUsize,
        data: fn(&mut F) -> DResult<&mut Data>,
        notifier: Arc<native_netdev::Notifier>,
        admin: Arc<dyn native_netdev::Control>,
    ) -> Result {
        if self.service.is_some() || self.closed || self.published {
            return Err(EBUSY);
        }
        let id = self.id();
        let service =
            LifecycleService::allocate(Lifecycle::new(self.core.clone(), id, self.project))?;
        let wake: Arc<dyn Wake> = Arc::new(service.clone(), GFP_KERNEL)?;
        let pump = Pump::allocate(
            self.core.clone(),
            id,
            self.port.clone(),
            status,
            budget,
            data,
        )?;
        let mut binding = Some(Binding {
            core: self.core.clone(),
            pump,
            project: self.project,
            notifier,
            admin,
            wake,
        });
        self.wiphy
            .preparing(|frontend| {
                let device = (self.project)(frontend)?;
                match device.bind(binding.take().ok_or(dispatch::Error::STALE)?, id) {
                    Ok(()) => Ok(()),
                    Err((error, original)) => {
                        binding = Some(original);
                        Err(error)
                    }
                }
            })
            .and_then(core::convert::identity)
            .map_err(|error| Error::from_errno(error.linux()))?;
        self.service = Some(service);
        Ok(())
    }

    /// # Safety
    /// The physical frontend has bound the original RX and terminal
    /// callback owners and supplies actual qualified boot/board limits.
    /// No other publication or legacy wiphy represents this PCI device.
    pub(crate) unsafe fn publish(&mut self) -> Result {
        if self.service.is_none() || self.closed || self.published {
            return Err(EBUSY);
        }
        self.wiphy
            .project()
            .map_err(|error| Error::from_errno(error.linux()))?;
        self.wiphy
            .publish()
            .map_err(|error| Error::from_errno(error.linux()))?;
        self.published = true;
        Ok(())
    }

    /// Close upper admission and join accepted commands, host workers and
    /// the pump before the original PCI graph begins native retirement.
    /// The physical owner also joins RX ingress and other hardware-access
    /// producers; terminal status remains attached through native drain.
    #[inline(never)]
    pub(crate) fn close(&mut self) -> Result {
        if self.closed {
            return Ok(());
        }
        self.wiphy.close()?;
        self.wiphy.join_commands()?;
        if let Some(service) = &self.service {
            service
                .seal_join(self.published)
                .map_err(|error| Error::from_errno(error.linux()))?;
        }
        let pump = self
            .core
            .inspect_retained(self.id(), |frontend, _| {
                Ok((self.project)(frontend)?
                    .binding
                    .as_ref()
                    .map(|binding| binding.pump.clone()))
            })
            .and_then(core::convert::identity)
            .map_err(|error: dispatch::Error| Error::from_errno(error.linux()))?;
        if let Some(pump) = pump {
            Pump::close_join(&pump)?;
        }
        let binding = self
            .core
            .inspect_retained(self.id(), |frontend, _| {
                Ok((self.project)(frontend)?.take_binding())
            })
            .and_then(core::convert::identity)
            .map_err(|error: dispatch::Error| Error::from_errno(error.linux()))?;
        // Drop the exact callback graph outside Core.
        drop(binding);
        self.closed = true;
        Ok(())
    }

    /// # Safety
    /// All original native, RX/terminal, management and dependent shared
    /// producers have joined. The proof originates from this exact PCI
    /// entry's post-native-retirement callback. No new work can enter.
    #[inline(never)]
    pub(crate) unsafe fn finish(
        &mut self,
        retired: &DeviceRetirement<'_, P>,
    ) -> Result<Option<(I, F)>> {
        if self.finished {
            return Ok(None);
        }
        if !self.closed || !retired.matches(&self.port) {
            return Err(EBUSY);
        }
        if self.published {
            self.service
                .as_ref()
                .ok_or(ENODEV)?
                .release_interfaces(retired)
                .map_err(|error| Error::from_errno(error.linux()))?;
        }
        self.core
            .inspect_retained(self.id(), |frontend, _| {
                (self.project)(frontend)
                    .map_err(|error| Error::from_errno(error.linux()))?
                    .physically_retired(retired)
            })
            .map_err(|error| Error::from_errno(error.linux()))??;
        // SAFETY: exact physical proof and complete upper owner joins.
        let original = unsafe { self.wiphy.finish(retired) }?;
        self.finished = true;
        drop(self.service.take());
        Ok(original)
    }
}

/// Accepted NEW_INTERFACE operation, retaining the actual firmware/host
/// creation receipt. No new allocation under the shared lock.
pub(crate) struct CreateWork<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    core: Core<I, F, G>,
    original: Create<P, Tx<P, I, F, G, S>>,
    project: fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>,
    notifier: Arc<native_netdev::Notifier>,
    admin: Arc<dyn native_netdev::Control>,
    wake: Arc<dyn Wake>,
    tx: Tx<P, I, F, G, S>,
    configuration: Configuration,
    net: Net,
}

impl<P, I, F, G, S> CreateWork<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    #[inline(never)]
    fn run(self, publisher: genl::Publisher) -> Completion {
        let Self {
            core,
            original,
            project,
            notifier,
            admin,
            wake,
            tx,
            configuration,
            net,
        } = self;
        let id = original.id();
        let mut original = Some(original);
        let executed = core.wiphy(id.wiphy()).and_then(|phy| {
            let creation = original.as_mut().ok_or(dispatch::Error::STALE)?.owner_mut();
            // SAFETY: this is the original qualified private work receipt;
            // it retains its physical parent and notifier through actual
            // registration and explicit cleanup outside Core.
            unsafe {
                creation.execute(
                    notifier,
                    phy,
                    configuration.host_capacity,
                    configuration.host_budget,
                    configuration.timing,
                    tx,
                    admin,
                )
            }
            .map_err(|error| dispatch::Error::platform(error.to_errno()))
        });
        let result = core
            .terminal(id.wiphy(), |frontend, registry| {
                let device = project(frontend)?;
                device
                    .interfaces
                    .join_create(registry, &mut device.data, &mut original, executed)
            })
            .and_then(core::convert::identity);
        // A successful join leaves only an empty creation receipt. An
        // ordinary failed/cancelled join moved the original resource into
        // the retained private record. Invariant failures leave the
        // original receipt here: its Drop contains the native PCI fault,
        // never destroy an actual host/firmware owner under Core.
        drop(original);
        if result.is_ok() {
            announce(&core, project, publisher, id, &net);
        }
        wake.kick();
        Completion::Created(id, result)
    }
}

fn announce<P, I, F, G, S>(
    core: &Core<I, F, G>,
    project: fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>,
    publisher: genl::Publisher,
    id: InterfaceId,
    net: &Net,
) where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    let result = core.notify(
        id.wiphy(),
        EventPhase::Live,
        publisher,
        Some(net),
        0,
        |frontend, registry, output| {
            let view = registry.terminal_interface(net.id(), id)?;
            let report =
                project(frontend)?.report(view, Device::<P, I, F, G, S>::generation(registry))?;
            Ok((
                report.event(u::NL80211_CMD_NEW_INTERFACE, net.id(), output)?,
                (),
            ))
        },
        |_, _, (), delivered| delivered,
    );
    // Multicast delivery is best effort, never undo committed creation.
    // If the original join was interrupted, try to join its actual receipt
    // rather than emit a second notification.
    if let Err(mut failure) = result {
        if let Some(delivered) = failure.delivery {
            if core
                .finish_notification(&mut failure.retained, delivered, |_, _, (), result| result)
                .is_err()
            {
                pr_err!("wireless-redox MT7925 interface event receipt did not rejoin\n");
            }
        }
    }
}

/// Actual owned command work, dispatched through the composite module's
/// work enum. Other chip-specific operations will use their native owners.
pub(crate) enum Work<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    Create(CreateWork<P, I, F, G, S>),
    ControlPort(ControlWork<P, I, F, G, S>),
}

pub(crate) enum Completion {
    Created(InterfaceId, DResult<()>),
    ControlPort(DResult<Response>),
}

impl<P, I, F, G, S> Execute for Work<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    type Completion = Completion;
    fn execute(self, publisher: genl::Publisher) -> Completion {
        match self {
            Self::Create(work) => work.run(publisher),
            Self::ControlPort(work) => Completion::ControlPort(work.execute()),
        }
    }
}

impl<P, I, F, G, S> dispatch::Policy for Device<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    fn discovery_netdev(&self, namespace: Namespace, index: NonZeroU32) -> DiscoveryNetdev {
        self.interfaces.discovery_netdev(namespace, index)
    }

    fn supports(&self, id: Option<WiphyId>, command: u8) -> bool {
        let Some(binding) = &self.binding else {
            return false;
        };
        if id.is_some_and(|id| id != binding.pump.wiphy()) || self.retired {
            return false;
        }
        matches!(
            command,
            u::NL80211_CMD_GET_WIPHY
                | u::NL80211_CMD_GET_INTERFACE
                | u::NL80211_CMD_NEW_INTERFACE
                | u::NL80211_CMD_CONTROL_PORT_FRAME
        )
    }

    fn limits(&self, _: WiphyId) -> Limits<'_> {
        self.configuration.limits
    }

    fn antenna_masks(&self, _: WiphyId) -> Option<replies::AntennaMasks> {
        let mask = u32::from(self.profile.hardware().antenna_mask());
        Some(replies::AntennaMasks { tx: mask, rx: mask })
    }

    fn radio_details(&self, _: WiphyId, _: Physical) -> replies::RadioDetails {
        replies::RadioDetails {
            antenna_mask: NonZeroU32::new(u32::from(self.profile.hardware().antenna_mask())),
            rts_threshold: None,
        }
    }

    fn interface_state(&self, id: InterfaceId) -> dispatch::InterfaceState {
        self.data.interface_state(id)
    }

    fn ap_state(&self, _: Target, _: dispatch::LinkTarget) -> dispatch::ApState {
        dispatch::ApState::Idle
    }

    fn scan_busy(&self, _: WiphyId) -> bool {
        false
    }

    fn scan_channel(&self, _: InterfaceId, _: u32) -> dispatch::ScanChannel {
        dispatch::ScanChannel::Disabled
    }

    fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
        self.profile
            .hardware()
            .bands()
            .flat_map(|band| band.channels())
            .filter_map(|channel| channel.frequency_khz())
    }
}

impl<P, I, F, G, S> Control<I, RequestBuffer> for Device<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    type Work = Work<P, I, F, G, S>;
    type Completion = Completion;

    #[inline(never)]
    fn reserve(
        &mut self,
        registry: &mut Registry<'_, I>,
        request: Reservation<'_, '_, RequestBuffer>,
    ) -> DResult<Accepted<Self::Work>> {
        let binding = self.binding.as_ref().ok_or(dispatch::Error::NO_DEVICE)?;
        match request.command().operation {
            Operation::NewInterface(id, config) => {
                if id != binding.pump.wiphy() {
                    return Err(dispatch::Error::STALE);
                }
                let original = self.interfaces.reserve(
                    registry,
                    id,
                    &self.profile,
                    self.port.clone(),
                    self.net.clone(),
                    request.transport().context.socket,
                    config,
                )?;
                Ok(Accepted::Execute(Work::Create(CreateWork {
                    core: binding.core.clone(),
                    original,
                    project: binding.project,
                    notifier: binding.notifier.clone(),
                    admin: binding.admin.clone(),
                    wake: binding.wake.clone(),
                    tx: pump::EndpointTx(binding.pump.clone()),
                    configuration: self.configuration,
                    net: self.net.clone(),
                })))
            }
            Operation::ControlPort(..) => Ok(Accepted::Execute(Work::ControlPort(
                Pump::reserve_control(&binding.pump, &self.data, registry, request)?,
            ))),
            _ => Err(dispatch::Error::UNSUPPORTED),
        }
    }

    fn complete(
        &mut self,
        registry: &mut Registry<'_, I>,
        completion: Completion,
        output: replies::Encoding<'_>,
    ) -> DResult<Response> {
        match completion {
            Completion::Created(id, result) => {
                result?;
                let view = registry.terminal_interface(self.net.id(), id)?;
                Ok(Response::Reply(
                    self.report(view, Self::generation(registry))?
                        .encode(output)?,
                ))
            }
            Completion::ControlPort(result) => result,
        }
    }

    fn socket_closed(&mut self, registry: &mut Registry<'_, I>, socket: Socket) {
        let now = Clock::now().ms;
        let interfaces = self
            .interfaces
            .close_socket(registry, &mut self.data, socket, now);
        let connection = self.data.socket_closed(socket, now);
        if interfaces.is_err() || connection.is_err() {
            pr_err!("wireless-redox MT7925 socket owner close failed\n");
        }
        self.wake();
    }
}

impl<P, I, F, G, S> SharedFrontend<I, RequestBuffer> for Device<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    fn with_wiphy_report<R>(
        &self,
        consume: impl FnOnce(WiphyReport<'_>) -> DResult<R>,
    ) -> DResult<R> {
        self.profile.with_report(self.channels.as_ref(), consume)
    }

    fn interface_report(
        &self,
        view: InterfaceView,
        generation: u32,
    ) -> DResult<replies::Interface<'_>> {
        self.report(view, generation)
    }

    fn scan_generation(&self) -> Option<u32> {
        None
    }

    fn next_bss(
        &self,
        _: InterfaceView,
        _: Option<dispatch::bss::Id>,
        _: u64,
    ) -> DResult<Option<replies::ScanResult<'_>>> {
        Err(dispatch::Error::UNSUPPORTED)
    }

    fn close(&mut self, registry: &mut Registry<'_, I>, _: WiphyId) {
        if self
            .interfaces
            .close_all(registry, &mut self.data, Clock::now().ms)
            .is_err()
        {
            pr_err!("wireless-redox MT7925 frontend close retained an owner\n");
        }
        self.wake();
    }

    fn drained(&self) -> bool {
        self.retired
            && self.binding.is_none()
            && self.interfaces.drained()
            && self.data.status_empty()
            && !self.data.faulted()
    }
}
