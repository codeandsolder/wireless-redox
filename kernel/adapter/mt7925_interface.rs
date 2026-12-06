// SPDX-License-Identifier: GPL-2.0-only
//! Original host interface -> native firmware ownership and lifecycle.
//! Callback capture is CPU-only; the PCI Port serializes firmware changes.
//! A removed host pointer never authorizes reuse of a retained WCID.

use core::num::{NonZeroU64, NonZeroUsize};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_cfg80211::inventory::{
    InterfaceId, InterfaceRegistration, Namespace, ProfileSource, Registry, capability::Role,
};
use wireless_mt7925::{
    control::{BssState, Connection},
    interface::{self, Config, Route, ScanBinding},
    session::Epoch,
    station::{self, Kind, Operation, Phase},
    status::Station,
    tx_admission::InterfaceRoute,
};

use super::{
    legacy_netdev,
    mt7925_driver::{Frontend, Live, Port},
    mt7925_netdev::{NativeTx, Selector},
    mt7925_station, netdev,
    wiphy::{self, Interface},
};

fn route_error(error: interface::Error) -> Error {
    match error {
        interface::Error::Closed | interface::Error::Stale => ENODEV,
        interface::Error::Duplicate => EBUSY,
        interface::Error::Full => ENOSPC,
        interface::Error::Native => EINVAL,
        interface::Error::Exhausted => EOVERFLOW,
    }
}

fn station_error(error: mt7925_station::Failure) -> Error {
    match error {
        mt7925_station::Failure::Kernel(error) => error,
        mt7925_station::Failure::Registry(station::Error::Full) => ENOSPC,
        mt7925_station::Failure::Registry(station::Error::Dependents | station::Error::Phase) => {
            EBUSY
        }
        mt7925_station::Failure::Registry(station::Error::Exhausted) => EOVERFLOW,
        _ => EIO,
    }
}

/// The native frontend never constructs a legacy Linux wdev pointer.
/// Both paths share the one physical routing inventory and WCID owner.
#[derive(Clone, Copy, Eq, PartialEq)]
enum HostIdentity {
    Legacy(Interface),
    Native(InterfaceId),
}

/// One callback-side map per original PCI epoch. No Port/firmware wait
/// occurs while this lock is held, and it never calls Linux.
#[pin_data]
pub(crate) struct Interfaces {
    epoch: Epoch,
    #[pin]
    routes: Mutex<interface::Routes<HostIdentity>>,
}

impl Interfaces {
    pub(super) fn allocate(epoch: Epoch) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self { epoch,
                routes <- kernel::new_mutex!(interface::Routes::new(*epoch), "mt7925-interface-routes"),
            }),
            GFP_KERNEL,
        )
    }

    pub(super) const fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub(super) fn capture(&self, interface: Interface) -> Result<Route> {
        self.routes
            .lock()
            .capture(HostIdentity::Legacy(interface))
            .ok_or(ENODEV)
    }

    pub(super) fn current(&self, route: Route) -> bool {
        self.routes.lock().current(route)
    }

    pub(super) fn binding<P: Frontend>(
        &self,
        live: &Live<'_, P>,
        route: Route,
    ) -> Result<ScanBinding> {
        live.stations
            .encode(|registry| self.routes.lock().scan_binding(registry, route))
            .map_err(route_error)
    }

    fn attach<P: Frontend>(
        &self,
        live: &Live<'_, P>,
        key: HostIdentity,
        station: Station,
    ) -> Result<Route> {
        live.stations
            .encode(|registry| self.routes.lock().attach(registry, key, station))
            .map_err(route_error)
    }

    fn close(&self, route: Route) {
        let _ = self.routes.lock().close(route);
    }

    fn detach(&self, route: Route) {
        let _ = self.routes.lock().detach(route);
    }

    pub(super) fn seal(&self) {
        self.routes.lock().seal();
    }
}

fn phase<P: Frontend>(live: &Live<'_, P>, station: Station) -> Result<Phase> {
    live.stations
        .encode(|registry| registry.record(station).map(|record| record.phase))
        .map_err(|_| ENODEV)
}

/// Use the one original command transaction and exact registry owner.
/// Preflight/encoding errors can leave the reservation in Programming or
/// Removing; return it to its original phase before any retry.
fn program<P: Frontend>(
    live: &Live<'_, P>,
    config: Config,
    operation: Operation,
    alias: Option<Station>,
) -> Result {
    let station = config.station();
    let ticket = live
        .stations
        .begin_interface(station, operation, alias)
        .map_err(station_error)?;
    let mut buffers = [[0; 36]; interface::Records::COUNT];
    let result = (|| {
        let mut requests = KVVec::with_capacity(interface::Records::COUNT, GFP_KERNEL)?;
        live.stations.encode(|registry| -> Result {
            let records = config
                .records(registry, registry.target(ticket).map_err(|_| EINVAL)?)
                .map_err(|_| EINVAL)?;
            for (index, buffer) in buffers.iter_mut().enumerate() {
                requests.push(
                    records
                        .request(registry, index, buffer)
                        .map_err(|_| EINVAL)?,
                    GFP_KERNEL,
                )?;
            }
            Ok(())
        })?;
        live.stations
            .program(live.context, live.engine, ticket, &requests, None)
            .map_err(station_error)
    })();
    if result.is_err()
        && matches!(
            phase::<P>(live, station),
            Ok(Phase::Programming | Phase::Removing)
        )
    {
        live.stations.abort(ticket).map_err(station_error)?;
    }
    result
}

fn install<P: Frontend>(
    live: &mut Live<'_, P>,
    mac: [u8; 6],
    connection: Connection,
    distinct_bmc: bool,
) -> Result<Config> {
    if !live.context.rf_allowed() || !live.context.offchannel_idle() {
        return Err(EBUSY);
    }
    live.engine.check_data_idle()?;
    let station = live.stations.reserve_interface().map_err(station_error)?;
    let config = match live
        .stations
        .encode(|registry| Config::new(registry, station, mac, connection))
    {
        Ok(config) => config,
        Err(error) => {
            live.stations.cancel(station).map_err(station_error)?;
            return Err(route_error(error));
        }
    };
    let alias = if distinct_bmc {
        match live.stations.reserve_broadcast(station) {
            Ok(alias) => Some(alias),
            Err(error) => {
                live.stations.cancel(station).map_err(station_error)?;
                return Err(station_error(error));
            }
        }
    } else {
        None
    };
    let result = program::<P>(live, config, Operation::Install, alias)
        .and_then(|()| live.stations.activate(station).map_err(station_error))
        .and_then(|()| {
            alias.map_or(Ok(()), |alias| {
                live.stations.activate(alias).map_err(station_error)
            })
        });
    if let Err(error) = result {
        if phase::<P>(live, station) == Ok(Phase::Reserved) {
            if let Some(alias) = alias {
                live.stations.cancel(alias).map_err(station_error)?;
            }
            live.stations.cancel(station).map_err(station_error)?;
        } else {
            // An acknowledged or ambiguous firmware prefix cannot be
            // discarded simply because Linux registration will fail.
            live.interface_fault(error);
        }
        return Err(error);
    }
    Ok(config)
}

fn broadcast<P: Frontend>(live: &Live<'_, P>, station: Station) -> Option<Station> {
    live.stations.encode(|registry| {
        registry
            .records()
            .find(|r| r.kind == (Kind::Broadcast { interface: station }))
            .map(|r| r.station)
    })
}

fn remove<P: Frontend>(live: &mut Live<'_, P>, config: Config) -> Result {
    let station = config.station();
    match phase::<P>(live, station)? {
        Phase::Retired => return Ok(()),
        Phase::Active | Phase::Closing => {}
        _ => return Err(EIO),
    }
    if !live.context.offchannel_idle() || live.context.cqm.references(station) {
        return Err(EBUSY);
    }
    live.engine.check_data_idle()?;
    let alias = broadcast::<P>(live, station);
    if let Some(alias) = alias
        && phase::<P>(live, alias)? == Phase::Active
    {
        live.stations.close(alias).map_err(station_error)?;
    }
    if phase::<P>(live, station)? == Phase::Active {
        live.stations.close(station).map_err(station_error)?;
    }
    let result = program::<P>(live, config, Operation::Remove, alias);
    if let Err(error) = result
        && phase::<P>(live, station) != Ok(Phase::Closing)
    {
        live.interface_fault(error);
    }
    result
}

/// Linux data-interface role and native initial BSS connection type.
/// The P2P roles additionally need a separately reserved BMC alias before
/// the first device activation; their lifecycle must install that owner.
fn connection(role: legacy_netdev::Role) -> (Connection, bool) {
    match role {
        legacy_netdev::Role::Station => (Connection::InfrastructureStation, false),
        legacy_netdev::Role::Ap => (Connection::InfrastructureAp, false),
        legacy_netdev::Role::P2pClient => (Connection::InfrastructureStation, true),
        legacy_netdev::Role::P2pGo => (Connection::InfrastructureAp, true),
    }
}

/// One original firmware interface independent of Linux registration.
/// The original Port owns its WCID even if host publication fails. No
/// second firmware station, route registry or MLME is introduced.
struct FirmwareInterface<P: Frontend> {
    port: Arc<Port<P>>,
    interfaces: Arc<Interfaces>,
    config: Option<Config>,
    route: Option<Route>,
}

impl<P: Frontend> FirmwareInterface<P> {
    fn install(
        port: Arc<Port<P>>,
        mac: [u8; 6],
        connection: Connection,
        distinct_bmc: bool,
    ) -> Result<Self> {
        let (interfaces, config) = port.with_live(|mut live| {
            let interfaces = live.context.interfaces();
            if port.epoch() != interfaces.epoch() {
                return Err(EINVAL);
            }
            Ok((
                interfaces,
                install::<P>(&mut live, mac, connection, distinct_bmc)?,
            ))
        })??;
        Ok(Self {
            port,
            interfaces,
            config: Some(config),
            route: None,
        })
    }

    fn attach(&mut self, key: HostIdentity) -> Result {
        if self.route.is_some() {
            return Err(EBUSY);
        }
        let station = self.config.ok_or(ENODEV)?.station();
        self.route = Some(
            self.port
                .with_live(|live| self.interfaces.attach::<P>(&live, key, station))??,
        );
        Ok(())
    }

    fn station(&self) -> Option<Station> {
        self.config.map(Config::station)
    }

    fn data_route(&self) -> Result<InterfaceRoute> {
        let route = self.route.ok_or(ENODEV)?;
        self.port.with_live(|live| {
            if !self.interfaces.current(route) {
                return Err(ENODEV);
            }
            live.stations.encode(|registry| {
                let record = registry.record(route.station()).map_err(|_| ENODEV)?;
                if record
                    .bss_profile()
                    .is_none_or(|profile| profile.state != BssState::Connected)
                {
                    return Err(EBUSY);
                }
                InterfaceRoute::new(registry, route.station()).map_err(|_| EINVAL)
            })
        })?
    }

    fn scan_binding(&self, live: &Live<'_, P>) -> Result<ScanBinding> {
        self.interfaces
            .binding::<P>(live, self.route.ok_or(ENODEV)?)
    }

    fn close_capture(&self) {
        if let Some(route) = self.route {
            self.interfaces.close(route);
        }
    }

    fn detach_joined(&mut self) {
        if let Some(route) = self.route.take() {
            self.interfaces.detach(route);
        }
    }

    fn retire(&mut self) -> Result {
        if self.route.is_some() {
            return Err(EBUSY);
        }
        let config = self.config.ok_or(ENODEV)?;
        self.port
            .with_live(|mut live| remove::<P>(&mut live, config))?
    }

    /// # Safety
    /// Firmware deletion is complete and all old WCID events are fenced.
    unsafe fn release_after_fence(&mut self) -> Result {
        if self.route.is_some() {
            return Err(EBUSY);
        }
        let config = self.config.ok_or(ENODEV)?;
        self.port.with_live(|live| {
            if phase::<P>(&live, config.station())? != Phase::Retired {
                return Err(EBUSY);
            }
            if let Some(alias) = broadcast::<P>(&live, config.station()) {
                // SAFETY: caller fences the entire original interface group.
                unsafe { live.stations.release_after_fence(alias) }.map_err(station_error)?;
            }
            // SAFETY: same exact physical event fence.
            unsafe { live.stations.release_after_fence(config.station()) }.map_err(station_error)
        })??;
        self.config = None;
        Ok(())
    }
}

impl<P: Frontend> Drop for FirmwareInterface<P> {
    fn drop(&mut self) {
        self.close_capture();
        if self.config.is_some() {
            // Abandoned publication/removal retains the physical registry.
            // If the Port is closed, whole-device retirement owns the fence.
            let _ = self.port.with_live(|mut live| live.interface_fault(EIO));
        }
    }
}

/// Exact shared inventory reservation captured while Core is locked.
/// The owner transfers it to work that performs MCU/Port operations
/// outside Core. It is not a second reservation or a Linux ifindex.
pub(crate) struct NativeInstall {
    id: InterfaceId,
    namespace: Namespace,
    registration: InterfaceRegistration,
    epoch: Epoch,
}

impl NativeInstall {
    pub(crate) fn prepare<P: ProfileSource>(
        registry: &Registry<'_, P>,
        namespace: Namespace,
        id: InterfaceId,
        epoch: Epoch,
    ) -> Result<Self> {
        let registration = registry
            .reserved_interface(namespace, id)
            .map_err(|error| {
                Error::from_errno(wireless_cfg80211::dispatch::Error::from(error).linux())
            })?;
        // One original single-radio PCI frontend. Do not equate an
        // arbitrary logical index with the physical device incarnation.
        if registration.radio != epoch.device || registration.role != Role::Station {
            return Err(EINVAL);
        }
        Ok(Self {
            id,
            namespace,
            registration,
            epoch,
        })
    }
}

/// Native frontend's original firmware interface. Logical registration
/// remains exclusively in shared cfg80211; the Linux endpoint is separately
/// registered using native_netdev, not legacy wiphy/cfg80211.
pub(crate) struct NativeInterface<P: Frontend> {
    id: InterfaceId,
    namespace: Namespace,
    registration: InterfaceRegistration,
    firmware: FirmwareInterface<P>,
}

impl<P: Frontend> NativeInterface<P> {
    /// Program and acknowledge the original interface then bind its exact
    /// WDEV incarnation. Must execute outside Core and RTNL. The reserved
    /// shared work receipt prevents retirement/reuse until this result joins.
    pub(crate) fn install(port: Arc<Port<P>>, request: NativeInstall) -> Result<Self> {
        if port.epoch() != request.epoch {
            return Err(ENODEV);
        }
        let mut firmware = FirmwareInterface::install(
            port,
            request.registration.address,
            Connection::InfrastructureStation,
            false,
        )?;
        firmware.attach(HostIdentity::Native(request.id))?;
        Ok(Self {
            id: request.id,
            namespace: request.namespace,
            registration: request.registration,
            firmware,
        })
    }

    pub(crate) const fn id(&self) -> InterfaceId {
        self.id
    }

    pub(super) const fn namespace(&self) -> Namespace {
        self.namespace
    }

    pub(super) const fn registration(&self) -> InterfaceRegistration {
        self.registration
    }

    pub(super) fn parent(&self) -> Result<super::streaming::DeviceRef> {
        self.firmware
            .port
            .with_live(|live| live.context.resources.device().clone())
    }

    pub(super) fn capture_open(&self) -> bool {
        self.firmware
            .route
            .is_some_and(|route| self.firmware.interfaces.current(route))
    }

    pub(crate) fn station(&self) -> Option<Station> {
        self.firmware.station()
    }

    /// Exact firmware route for the owning shared TX scheduler; this is
    /// not authorization to skip its admission or the hardware TX gate.
    pub(crate) fn data_route(&self) -> Result<InterfaceRoute> {
        self.firmware.data_route()
    }

    /// Resolve the original station/radio/activation revision for a scan.
    /// Caller already holds the original Port gate.
    pub(crate) fn scan_binding(&self, live: &Live<'_, P>) -> Result<ScanBinding> {
        self.firmware.scan_binding(live)
    }

    /// Close native callback capture before host queue/endpoint join.
    pub(crate) fn close_capture(&self) {
        self.firmware.close_capture();
    }

    /// # Safety
    /// The original shared endpoint, scan/MLME and TX producers have
    /// closed and joined. All dependent peer/key/BA owners were retired
    /// by their original authorities. Firmware removal may still be busy.
    pub(crate) unsafe fn retire_after_host_join(&mut self) -> Result {
        self.firmware.close_capture();
        self.firmware.detach_joined();
        self.firmware.retire()
    }

    /// # Safety
    /// The actual original firmware deletion and physical old-event fence
    /// have completed. A host-only drain is not sufficient.
    pub(crate) unsafe fn release_after_fence(&mut self) -> Result {
        // SAFETY: exact physical fence supplied by the frontend owner.
        unsafe { self.firmware.release_after_fence() }
    }
}

/// Legacy diagnostic registration over the same original firmware owner.
/// No native production path constructs this Linux wiphy adapter.
pub(crate) struct Child<P: Frontend, S: Selector<P>> {
    firmware: FirmwareInterface<P>,
    registered: Option<legacy_netdev::Registered<NativeTx<P, S>>>,
}

impl<P: Frontend, S: Selector<P>> Child<P, S> {
    /// # Safety
    /// Caller retains the original diagnostic wiphy through child teardown,
    /// serializes frontend MLME and removal, and joins all dependent owners.
    /// No call or Drop under Port, RTNL or wiphy locks.
    pub(super) unsafe fn register<C: wiphy::Operations>(
        port: Arc<Port<P>>,
        interfaces: Arc<Interfaces>,
        radio: &wiphy::Registered<C>,
        name: &CStr,
        mac: [u8; 6],
        role: legacy_netdev::Role,
        id: NonZeroU64,
        capacity: NonZeroUsize,
        budget: NonZeroUsize,
        selector: S,
    ) -> Result<Self> {
        if port.epoch() != interfaces.epoch() {
            return Err(EINVAL);
        }
        let (connection, distinct_bmc) = connection(role);
        let firmware = FirmwareInterface::install(port.clone(), mac, connection, distinct_bmc)?;
        if !Arc::ptr_eq(&firmware.interfaces, &interfaces) {
            return Err(EINVAL);
        }
        let mut child = Self {
            firmware,
            registered: None,
        };
        // SAFETY: original diagnostic wiphy and serialized frontend.
        let registered = unsafe {
            legacy_netdev::Registered::register(
                radio.raw(),
                name,
                mac,
                role,
                id,
                capacity,
                budget,
                NativeTx::new(port, selector),
                radio.controller(),
            )
        }?;
        let key = registered.interface();
        child.registered = Some(registered);
        child.firmware.attach(HostIdentity::Legacy(key))?;
        Ok(child)
    }

    pub(crate) fn station(&self) -> Option<Station> {
        self.firmware.station()
    }

    pub(crate) fn endpoint(&self) -> Option<Arc<netdev::Endpoint<NativeTx<P, S>>>> {
        self.registered
            .as_ref()
            .map(legacy_netdev::Registered::endpoint)
    }

    pub(crate) fn data_route(&self) -> Result<InterfaceRoute> {
        self.firmware.data_route()
    }

    fn close_host(&mut self) {
        self.firmware.close_capture();
        drop(self.registered.take());
        self.firmware.detach_joined();
    }

    pub(crate) fn retire(&mut self) -> Result {
        self.close_host();
        self.firmware.retire()
    }

    /// # Safety
    /// Firmware deletion and exact old-event fence are complete.
    pub(crate) unsafe fn release_after_fence(&mut self) -> Result {
        if self.registered.is_some() {
            return Err(EBUSY);
        }
        // SAFETY: caller supplies the original station/group fence.
        unsafe { self.firmware.release_after_fence() }
    }
}

impl<P: Frontend, S: Selector<P>> Drop for Child<P, S> {
    fn drop(&mut self) {
        self.close_host();
    }
}
