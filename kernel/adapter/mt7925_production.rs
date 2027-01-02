// SPDX-License-Identifier: GPL-2.0-only
//! Concrete MT7925 upper frontend on the single native nl80211 Core.
//!
//! The physical PCI owner supplies its exact boot profile, owned RF
//! authority, callback services and Port. This frontend owns actual
//! native interface and station resources, not a Linux cfg80211 shadow.
//! Core reserves commands, unlocked work installs physical/host owners,
//! and actual completion encodes the response on the original identity.

use core::num::{NonZeroU32, NonZeroUsize};
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{self, DiscoveryNetdev, Limits, Operation, Socket, Target, replies},
    inventory::{
        InterfaceId, InterfaceView, Namespace, Physical, ProfileSource, Registry, WiphyId,
    },
    nl80211::uapi as u,
    runtime::production::{
        Accepted, Control, EventPhase, Frontend as SharedFrontend, Reservation, Response,
        StationRecord, StationSelection, WiphyReport,
    },
};
use wireless_mac80211::mlme;
use wireless_mt7925::session::Epoch;

use super::{
    genl::{self, Net, RequestBuffer},
    mt7925_driver::{DeviceRetirement, Frontend, Port},
    mt7925_netdev::scheduled::{
        Account,
        pump::{self, Clock},
        terminal,
    },
    mt7925_runtime_control::keys as station_keys,
    mt7925_wiphy::{Channels, Published},
    native_netdev,
    netdev::Endpoint,
    production_core::{Core, Execute},
    production_owners::{Create, Interfaces},
    production_station::{Datapath, PortRequest},
    wireless_core::RfPolicy,
};

#[path = "mt7925_board_policy.rs"]
pub(crate) mod board_policy;
#[path = "mt7925_production/boot.rs"]
pub(crate) mod boot;
#[path = "mt7925_production/connection.rs"]
pub(crate) mod connection;
#[path = "mt7925_production/deadline.rs"]
pub(crate) mod deadline;
#[path = "mt7925_production/lifecycle.rs"]
mod lifecycle;
#[path = "mt7925_production/physical.rs"]
pub(crate) mod physical;
#[path = "mt7925_production/publication.rs"]
mod publication;
#[path = "mt7925_production/scan.rs"]
pub(crate) mod scan;
#[path = "mt7925_production/scan_service.rs"]
pub(crate) mod scan_service;

pub(crate) use lifecycle::{Lifecycle, LifecycleService};
pub(crate) use publication::Publication;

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
    pub(crate) scan: Option<KBox<scan::ScanState>>,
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
        if profile.epoch() != port.epoch()
            || data.epoch() != port.epoch()
            || data.rf.radio() != port.epoch().device
        {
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
                scan: None,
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

    /// Install the original wakeable physical scan producer and cache
    /// while this wiphy is still private. The host owns the matching
    /// worker through callback closure and device-fenced retirement.
    pub(crate) fn install_scan(
        &mut self,
        state: KBox<scan::ScanState>,
    ) -> core::result::Result<(), (dispatch::Error, KBox<scan::ScanState>)> {
        if self.scan.is_some()
            || self.retired
            || self
                .binding
                .as_ref()
                .is_none_or(|binding| binding.pump.wiphy() != state.id())
        {
            return Err((dispatch::Error::STALE, state));
        }
        self.scan = Some(state);
        Ok(())
    }

    pub(crate) fn scan_drained(&self, id: InterfaceId) -> bool {
        self.scan.as_ref().is_none_or(|scan| !scan.references(id))
    }

    /// Resume the original producer after a control-plane transition
    /// (notably return from off-channel scan). Queue only under Core;
    /// neither kick enters Port or waits for a worker.
    pub(crate) fn wake(&self) {
        if let Some(binding) = &self.binding {
            pump::Pump::kick(&binding.pump);
            binding.wake.kick();
        }
    }

    /// The original device/epoch returned real downstream capacity.
    pub(crate) fn credit(&self, id: WiphyId, epoch: Epoch) {
        if let Some(binding) = &self.binding
            && binding.pump.wiphy() == id
            && binding.pump.epoch() == epoch
        {
            self.interfaces.credit();
            pump::Pump::kick(&binding.pump);
        }
    }

    pub(crate) fn endpoint(&self, id: InterfaceId) -> Option<Arc<Endpoint<Tx<P, I, F, G, S>>>> {
        self.interfaces.endpoint(id)
    }

    /// Stable endpoint for joining an association even while unregister
    /// owns the original Linux registration outside Core.
    pub(crate) fn retirement_endpoint(
        &self,
        id: InterfaceId,
    ) -> Option<Arc<Endpoint<Tx<P, I, F, G, S>>>> {
        self.interfaces.retirement_endpoint(id)
    }

    pub(crate) fn up(&mut self, registry: &mut Registry<'_, I>, id: InterfaceId) -> DResult<()> {
        self.interfaces
            .up(registry, &mut self.data, id, Clock::now().ms)
    }

    pub(crate) fn down(&mut self, registry: &mut Registry<'_, I>, id: InterfaceId) -> DResult<()> {
        self.release_private_bss(id)?;
        if let Some(scan) = &mut self.scan {
            scan.abort_interface(id);
        }
        let result = self
            .interfaces
            .down(registry, &mut self.data, id, Clock::now().ms);
        self.wake();
        result
    }

    /// Accept the checked command's actual original request allocation
    /// into a native execution receipt. Only the concrete host may
    /// supply its acknowledged physical board.
    #[inline(never)]
    pub(crate) fn reserve_connection(
        &mut self,
        registry: &Registry<'_, I>,
        mut request: Reservation<'_, '_, RequestBuffer>,
        board: Arc<wireless_mt7925::board_policy::Board<board_policy::Ranges>>,
    ) -> DResult<Accepted<Work<P, I, F, G, S>>> {
        let (Operation::Authenticate(connection)
        | Operation::Associate(connection)
        | Operation::Connect(connection)) = request.command().operation
        else {
            return Err(dispatch::Error::UNSUPPORTED);
        };
        let id = connection.target.id();
        if connection.target.activation != Some(registry.running(id)?) {
            return Err(dispatch::Error::STALE);
        }
        self.data.connection_command_ready(id, connection.mode)?;
        let transport = self.management_transport(id)?;
        let work = KBox::new_uninit(GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
        // Last fallible operation before transferring the actual request.
        let original = request.connection_request()?;
        Ok(Accepted::Execute(Work::Connection(work.write(
            connection::CommandWork {
                transport,
                request: Some(original),
                board,
            },
        ))))
    }

    /// Keep the original activation retained until its scan has joined.
    pub(crate) fn host_drained(
        &mut self,
        registry: &mut Registry<'_, I>,
        id: InterfaceId,
    ) -> DResult<()> {
        let scan_drained = self.scan_drained(id);
        let result = self
            .interfaces
            .host_drained(registry, &self.data, id, scan_drained)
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

    /// Initial acknowledged native report, before transfer to Core.
    /// No replacement can occur after the private owner is bound.
    pub(crate) fn install_initial_channels(&mut self, channels: Option<Channels>) -> DResult<()> {
        if self.binding.is_some()
            || self.channels.is_some()
            || self.retired
            || channels.as_ref().is_some_and(|rows| {
                rows.generation().epoch() != self.port.epoch()
                    || rows.profile() != self.profile.hardware()
            })
        {
            return Err(dispatch::Error::STALE);
        }
        self.channels = channels;
        Ok(())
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
            || self.scan.as_ref().is_some_and(|scan| !scan.drained())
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
    host_capacity: NonZeroUsize,
    host_budget: NonZeroUsize,
    timing: mlme::Timing,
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
            host_capacity,
            host_budget,
            timing,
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
                creation.execute(notifier, phy, host_capacity, host_budget, timing, tx, admin)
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
    Key(station_keys::Work<P, I, F, G, S>),
    Port(connection::ManagementTransport<P, I, F, G, S>, PortRequest),
    Connection(KBox<connection::CommandWork<P, I, F, G, S>>),
}

pub(crate) enum Completion {
    Created(InterfaceId, DResult<()>),
    ControlPort(DResult<Response>),
    Key(station_keys::Completion),
    Port(DResult<()>),
    Connection(DResult<()>),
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
            Self::Key(work) => Completion::Key(work.execute()),
            Self::Port(transport, request) => Completion::Port(transport.request_port(request)),
            Self::Connection(mut work) => Completion::Connection(work.execute()),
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
        if matches!(
            command,
            u::NL80211_CMD_TRIGGER_SCAN | u::NL80211_CMD_ABORT_SCAN | u::NL80211_CMD_GET_SCAN
        ) {
            return self.scan.is_some();
        }
        if matches!(
            command,
            u::NL80211_CMD_GET_KEY | u::NL80211_CMD_NEW_KEY | u::NL80211_CMD_DEL_KEY
        ) {
            return self
                .configuration
                .limits
                .ciphers
                .iter()
                .copied()
                .any(station_keys::supported_cipher);
        }
        if matches!(
            command,
            u::NL80211_CMD_AUTHENTICATE
                | u::NL80211_CMD_ASSOCIATE
                | u::NL80211_CMD_DEAUTHENTICATE
                | u::NL80211_CMD_DISASSOCIATE
        ) {
            return self.configuration.limits.auth_mask != 0
                && self
                    .profile
                    .hardware()
                    .roles()
                    .contains(wireless_mt7925::profile::Role::Station);
        }
        if command == u::NL80211_CMD_SET_STATION {
            return self
                .profile
                .hardware()
                .roles()
                .contains(wireless_mt7925::profile::Role::Station);
        }
        matches!(
            command,
            u::NL80211_CMD_GET_WIPHY
                | u::NL80211_CMD_GET_INTERFACE
                | u::NL80211_CMD_GET_STATION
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
        self.scan.as_deref().is_some_and(scan::ScanState::busy)
    }

    fn scan_channel(&self, _: InterfaceId, frequency: u32) -> dispatch::ScanChannel {
        if !self
            .profile
            .hardware()
            .bands()
            .flat_map(|band| band.channels())
            .any(|channel| channel.frequency_khz() == Some(frequency))
        {
            return dispatch::ScanChannel::Unknown;
        }
        let Some(row) = self
            .channels
            .as_ref()
            .and_then(|rows| rows.frequency(frequency))
        else {
            return dispatch::ScanChannel::Disabled;
        };
        if row.flags.attributes().any(|flag| {
            matches!(
                flag,
                u::NL80211_FREQUENCY_ATTR_DISABLED | u::NL80211_FREQUENCY_ATTR_NO_20MHZ
            )
        }) {
            return dispatch::ScanChannel::Disabled;
        }
        dispatch::ScanChannel::Available
    }

    fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
        self.profile
            .hardware()
            .bands()
            .flat_map(|band| band.channels())
            .filter_map(|channel| channel.frequency_khz())
    }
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
    fn reserve_other(
        &mut self,
        registry: &mut Registry<'_, I>,
        mut request: Reservation<'_, '_, RequestBuffer>,
    ) -> DResult<Accepted<Work<P, I, F, G, S>>> {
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
                    host_capacity: self.configuration.host_capacity,
                    host_budget: self.configuration.host_budget,
                    timing: self.configuration.timing,
                    net: self.net.clone(),
                })))
            }
            Operation::TriggerScan(_) => {
                let mut scan = self.scan.take().ok_or(dispatch::Error::UNSUPPORTED)?;
                let result = scan.accept(registry, &mut request, self, Clock::now().ms);
                self.scan = Some(scan);
                result?;
                if let Some(scan) = &self.scan {
                    scan.kick();
                }
                Ok(Accepted::Respond(Response::Ack))
            }
            Operation::AbortScan(target) => {
                self.scan
                    .as_mut()
                    .ok_or(dispatch::Error::UNSUPPORTED)?
                    .abort(target)?;
                Ok(Accepted::Respond(Response::Ack))
            }
            Operation::Key(key) if key.index <= 7 => {
                let action = station_keys::Action::prepare(key)?;
                let route = self.data.reserve_key(registry, key)?;
                Ok(Accepted::Execute(Work::Key(station_keys::Work {
                    port: self.port.clone(),
                    core: binding.core.clone(),
                    project: binding.project,
                    route,
                    action,
                })))
            }
            Operation::SetStation(target, peer) => {
                let request = self.data.port_request(registry, target, peer)?;
                Ok(Accepted::Execute(Work::Port(
                    self.management_transport(target.id())?,
                    request,
                )))
            }
            Operation::ControlPort(..) => Ok(Accepted::Execute(Work::ControlPort(
                Pump::reserve_control(&binding.pump, &self.data, registry, request)?,
            ))),
            _ => Err(dispatch::Error::UNSUPPORTED),
        }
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
        match request.command().operation {
            Operation::Disconnect(connection)
            | Operation::Deauthenticate(connection)
            | Operation::Disassociate(connection) => {
                let kind = if matches!(request.command().operation, Operation::Disassociate(_)) {
                    wireless_mac80211::mlme::wire::DisconnectKind::Disassociation
                } else {
                    wireless_mac80211::mlme::wire::DisconnectKind::Deauthentication
                };
                let result = self.data.disconnect(
                    registry,
                    request.transport().context.socket,
                    connection,
                    kind,
                    Clock::now().ms,
                );
                self.wake();
                result?;
                Ok(Accepted::Respond(Response::Ack))
            }
            _ => self.reserve_other(registry, request),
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
            Completion::Port(result) | Completion::Connection(result) => {
                result.map(|()| Response::Ack)
            }
            Completion::Key(completed) => {
                let view = self.data.finish_key(registry, completed.route)?;
                completed.response(view, output)
            }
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

    fn station_revision(&self, view: InterfaceView) -> Option<u64> {
        self.data.station_revision(view)
    }

    fn with_station<R>(
        &self,
        view: InterfaceView,
        selection: StationSelection,
        consume: impl FnOnce(Option<StationRecord<'_>>) -> DResult<R>,
    ) -> DResult<R> {
        self.data.with_station(
            view,
            selection,
            self.profile.hardware().antenna_mask(),
            self.scan.as_deref(),
            consume,
        )
    }

    fn scan_generation(&self) -> Option<u32> {
        self.scan.as_deref().map(scan::ScanState::generation)
    }

    fn next_bss(
        &self,
        interface: InterfaceView,
        after: Option<dispatch::bss::Id>,
        now_ms: u64,
    ) -> DResult<Option<replies::ScanResult<'_>>> {
        Ok(self
            .scan
            .as_ref()
            .ok_or(dispatch::Error::UNSUPPORTED)?
            .next_bss(interface, after, now_ms, self.data.associated_bss(interface.id)))
    }

    fn close(&mut self, registry: &mut Registry<'_, I>, _: WiphyId) {
        while let Some(id) = self.data.next_private_bss() {
            if let Err(error) = self.release_private_bss(id) {
                pr_err!("MT7925 private BSS receipt retained: {:?}\n", error);
                break;
            }
        }
        if let Some(scan) = &mut self.scan {
            scan.close();
        }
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
            && self.scan.as_deref().is_none_or(scan::ScanState::drained)
            && self.data.status_empty()
            && !self.data.faulted()
    }
}
