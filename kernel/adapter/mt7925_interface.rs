// SPDX-License-Identifier: GPL-2.0-only
//! Original host interface -> native firmware ownership and lifecycle.
//! Callback capture is CPU-only; the PCI Port serializes firmware changes.
//! A removed host pointer never authorizes reuse of a retained WCID.

use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_cfg80211::inventory::{
    InterfaceId, InterfaceRegistration, Namespace, ProfileSource, Registry, capability::Role,
};
use wireless_mt7925::{
    control::{self, BssState, Connection},
    interface::{self, Config, Route, ScanBinding},
    session::Epoch,
    station::{self, Kind, Operation, Phase, Ticket},
    status::Station,
    tx_admission::InterfaceRoute,
};

use super::{
    mt7925_driver::{DeviceRetirement, Frontend, Live, Port},
    mt7925_station,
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

/// One callback-side map per original PCI epoch. No Port/firmware wait
/// occurs while this lock is held, and it never calls Linux.
#[pin_data]
pub(crate) struct Interfaces {
    epoch: Epoch,
    #[pin]
    routes: Mutex<interface::Routes<InterfaceId>>,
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

    pub(super) fn capture(&self, interface: InterfaceId) -> Result<Route> {
        self.routes.lock().capture(interface).ok_or(ENODEV)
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
        key: InterfaceId,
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

/// Keep the two fixed lifecycle records in caller-owned storage. Isolate
/// record qualification from the Port transaction's kernel stack frame.
#[inline(never)]
fn encode_requests<'a>(
    registry: &station::Registry,
    config: Config,
    ticket: Ticket,
    buffers: &'a mut [[u8; 36]; interface::Records::COUNT],
) -> Result<[control::Request<'a>; interface::Records::COUNT]> {
    let records = config
        .records(registry, registry.target(ticket).map_err(|_| EINVAL)?)
        .map_err(|_| EINVAL)?;
    let [first, second] = buffers;
    Ok([
        records.request(registry, 0, first).map_err(|_| EINVAL)?,
        records.request(registry, 1, second).map_err(|_| EINVAL)?,
    ])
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
        let requests = live
            .stations
            .encode(|registry| encode_requests(registry, config, ticket, &mut buffers))?;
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

/// Distinguish a definite no-owner failure from an acknowledged or
/// ambiguous firmware prefix. A retained prefix without a complete Config
/// remains in the original PCI graph until whole-device retirement.
pub(crate) enum InstallFailure<T> {
    Clean(Error),
    Retained(Error, Option<T>),
}

impl<T> From<Error> for InstallFailure<T> {
    fn from(error: Error) -> Self {
        Self::Clean(error)
    }
}

impl<T> InstallFailure<T> {
    pub(super) fn map<U>(self, convert: impl FnOnce(T) -> U) -> InstallFailure<U> {
        match self {
            Self::Clean(error) => InstallFailure::Clean(error),
            Self::Retained(error, owner) => InstallFailure::Retained(error, owner.map(convert)),
        }
    }
}

fn failed_install<P: Frontend>(
    live: &mut Live<'_, P>,
    error: Error,
    config: Option<Config>,
) -> InstallFailure<Config> {
    live.interface_fault(error);
    InstallFailure::Retained(error, config)
}

fn install<P: Frontend>(
    live: &mut Live<'_, P>,
    mac: [u8; 6],
    connection: Connection,
    distinct_bmc: bool,
) -> core::result::Result<Config, InstallFailure<Config>> {
    if !live.context.rf_allowed() || !live.context.offchannel_idle() {
        return Err(EBUSY.into());
    }
    live.engine.check_data_idle()?;
    let station = live.stations.reserve_interface().map_err(station_error)?;
    let config = match live
        .stations
        .encode(|registry| Config::new(registry, station, mac, connection))
    {
        Ok(config) => config,
        Err(error) => {
            if let Err(rollback) = live.stations.cancel(station) {
                return Err(failed_install::<P>(live, station_error(rollback), None));
            }
            return Err(route_error(error).into());
        }
    };
    let alias = if distinct_bmc {
        match live.stations.reserve_broadcast(station) {
            Ok(alias) => Some(alias),
            Err(error) => {
                if let Err(rollback) = live.stations.cancel(station) {
                    return Err(failed_install::<P>(
                        live,
                        station_error(rollback),
                        Some(config),
                    ));
                }
                return Err(station_error(error).into());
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
            let rollback = alias
                .map_or(Ok(()), |alias| live.stations.cancel(alias))
                .and_then(|()| live.stations.cancel(station));
            match rollback {
                Ok(()) => return Err(error.into()),
                Err(rollback) => {
                    return Err(failed_install::<P>(
                        live,
                        station_error(rollback),
                        Some(config),
                    ));
                }
            }
        }
        // An acknowledged or ambiguous firmware prefix cannot be
        // discarded simply because Linux registration will fail.
        return Err(failed_install::<P>(live, error, Some(config)));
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
    ) -> core::result::Result<Self, InstallFailure<Self>> {
        let (interfaces, config) = port.with_live(|mut live| {
            let interfaces = live.context.interfaces();
            if port.epoch() != interfaces.epoch() {
                return Err(EINVAL);
            }
            let config = install::<P>(&mut live, mac, connection, distinct_bmc);
            Ok((interfaces, config))
        })??;
        let owner = |config| Self {
            port,
            interfaces,
            config: Some(config),
            route: None,
        };
        match config {
            Ok(config) => Ok(owner(config)),
            Err(error) => Err(error.map(owner)),
        }
    }

    fn attach(&mut self, key: InterfaceId) -> Result {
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
    /// All original BSS/link and WCID/key event producers have been
    /// excluded, with their earlier events visible in the hardware rings.
    /// The exact acknowledged removal is retained across bounded joins.
    unsafe fn release_after_producer_exclusion(&mut self) -> Result {
        if self.route.is_some() {
            return Err(EBUSY);
        }
        let config = self.config.ok_or(ENODEV)?;
        self.port.with_live(|live| {
            let station = config.station();
            let alias = broadcast::<P>(&live, station);
            let removed = live
                .stations
                .encode(|registry| {
                    let receipt = registry.removed_for(station)?;
                    if let Some(alias) = alias {
                        registry.check_removed(receipt, alias)?;
                    }
                    Ok::<_, station::Error>(receipt)
                })
                .map_err(|error| station_error(mt7925_station::Failure::Registry(error)))?;
            // SAFETY: caller excludes the original entire producer group;
            // this operation then joins both ordered hardware prefixes
            // and the mailbox under the same retained removal receipt.
            let joined = unsafe { live.join_removed_events(removed) }
                .map_err(|error| match error {
                    super::mt7925_device::Failure::Kernel(error) => error,
                    super::mt7925_device::Failure::Station(error) => station_error(error),
                    _ => EIO,
                })?
                .ok_or(EAGAIN)?;
            if let Some(alias) = alias {
                live.stations
                    .release_removed(joined, alias)
                    .map_err(station_error)?;
            }
            live.stations
                .release_removed(joined, station)
                .map_err(station_error)
        })??;
        self.config = None;
        Ok(())
    }

    /// The original whole-device retirement has already released all
    /// firmware station storage, including partially deleted interfaces.
    /// No Port access, additional firmware command or WCID reuse occurs.
    fn release_device(&mut self, retired: &DeviceRetirement<'_, P>) -> Result {
        if !retired.matches(&self.port) {
            return Err(EINVAL);
        }
        self.close_capture();
        self.detach_joined();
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
    pub(crate) fn install(
        port: Arc<Port<P>>,
        request: NativeInstall,
    ) -> core::result::Result<Self, InstallFailure<Self>> {
        if port.epoch() != request.epoch {
            return Err(ENODEV.into());
        }
        let owner = |firmware| Self {
            id: request.id,
            namespace: request.namespace,
            registration: request.registration,
            firmware,
        };
        let mut original = match FirmwareInterface::install(
            port,
            request.registration.address,
            Connection::InfrastructureStation,
            false,
        ) {
            Ok(firmware) => owner(firmware),
            Err(error) => return Err(error.map(owner)),
        };
        if let Err(error) = original.firmware.attach(request.id) {
            return Err(InstallFailure::Retained(error, Some(original)));
        }
        Ok(original)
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
    /// Original BSS/link and WCID/key producers have stopped and their old
    /// events are visible in the hardware rings. ACK is insufficient.
    pub(crate) unsafe fn release_after_producer_exclusion(&mut self) -> Result {
        // SAFETY: exact producer exclusion supplied by the frontend owner.
        unsafe { self.firmware.release_after_producer_exclusion() }
    }

    /// Release the original interface after the *whole* PCI binding has
    /// retired, not ordinary interface deletion. The host producers must
    /// already have joined; the original device proof replaces only the
    /// physical station deletion/event fence.
    pub(crate) fn release_device(&mut self, retired: &DeviceRetirement<'_, P>) -> Result {
        self.firmware.release_device(retired)
    }
}
