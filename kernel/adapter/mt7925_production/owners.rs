// SPDX-License-Identifier: GPL-2.0-only
//! Original platform interface resources, administrative callbacks and
//! retirement. The portable inventory owns all logical identity and activity;
//! this table retains the actual firmware/host registrations and external work.

use core::num::{NonZeroU32, NonZeroUsize};
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{self, DiscoveryNetdev, Socket, operations::InterfaceConfig, replies},
    inventory::{
        Activation, InterfaceId, InterfaceView, Namespace, ProfileSource, Registry, WiphyId,
    },
    regulatory::PolicyProvider,
    runtime::interface::{self, Resource},
};

use super::{
    genl::Net,
    mt7925_driver::{DeviceRetirement, Frontend, Port},
    mt7925_wiphy::Published,
    native_netdev,
    netdev::{Endpoint, Transmit},
    production_core::Core,
    production_interface::{Child, Creation},
    production_station::{Datapath, StationOwner},
    wireless_core::Arena,
};

type DResult<T> = dispatch::Result<T>;

struct Metadata<T: Transmit> {
    retirement_endpoint: Option<Arc<Endpoint<T>>>,
    namespace: Namespace,
    name: [u8; 16],
    ifindex: Option<NonZeroU32>,
    activation: Option<Activation>,
    stopping: bool,
    host_joined: bool,
    host_removed: bool,
    inventory_closed: bool,
    station_closed: bool,
}

impl<T: Transmit> Metadata<T> {
    fn new(namespace: Namespace) -> Self {
        Self {
            retirement_endpoint: None,
            namespace,
            name: [0; 16],
            ifindex: None,
            activation: None,
            stopping: false,
            host_joined: true,
            host_removed: false,
            inventory_closed: false,
            station_closed: false,
        }
    }

    fn down<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        id: InterfaceId,
        registry: &mut Registry<'_, I>,
        data: &mut Datapath<R>,
        now: u64,
    ) -> DResult<()> {
        if let Some(active) = self.activation {
            if !self.stopping {
                registry.stop(active)?;
                self.stopping = true;
            }
            data.admin_down(id, false, now)?;
        }
        Ok(())
    }

    fn finish_down<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        id: InterfaceId,
        registry: &mut Registry<'_, I>,
        data: &Datapath<R>,
        scan_drained: bool,
    ) -> DResult<bool> {
        let Some(active) = self.activation else {
            return Ok(true);
        };
        if !self.stopping || !self.host_joined || !scan_drained {
            return Ok(false);
        }
        match data.station_idle(id) {
            Ok(()) => {}
            Err(dispatch::Error::BUSY) => return Ok(false),
            Err(error) => return Err(error),
        }
        match registry.stopped_drained(active) {
            Ok(()) => {}
            Err(wireless_cfg80211::inventory::Error::Busy) => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        self.activation = None;
        self.stopping = false;
        Ok(true)
    }
}

type Record<P, T> = interface::Record<Metadata<T>, Creation<P, T>, Child<P, T>>;
type Table<P, T> =
    interface::Owners<Metadata<T>, Creation<P, T>, Child<P, T>, Arena<Option<Record<P, T>>>>;
pub(crate) type Create<P, T> = interface::Create<Creation<P, T>>;
pub(crate) type Cleanup<P, T> = interface::Cleanup<Creation<P, T>, Child<P, T>>;

/// Original terminal interface resources destroyed outside Core.
pub(crate) struct RetiredInterface<T: Transmit> {
    _metadata: Metadata<T>,
    _station: Option<KBox<StationOwner>>,
}

/// Preallocated per-device original interface resource records. Never
/// drop a Linux registration, firmware owner or retained connection while
/// Core is locked; their cleanup receipts travel outside serialization.
pub(crate) struct Interfaces<P: Frontend, T: Transmit> {
    table: Table<P, T>,
}

impl<P: Frontend, T: Transmit> Interfaces<P, T> {
    pub(crate) fn allocate(capacity: NonZeroUsize) -> Result<Self> {
        Ok(Self {
            table: Table::new(Arena::allocate(capacity.get(), || None)?)
                .map_err(|error| Error::from_errno(error.linux()))?,
        })
    }

    #[inline(never)]
    pub(crate) fn reserve<I: ProfileSource>(
        &mut self,
        registry: &mut Registry<'_, I>,
        wiphy: WiphyId,
        profile: &Published,
        port: Arc<Port<P>>,
        net: Net,
        socket: Socket,
        config: InterfaceConfig<'_>,
    ) -> DResult<Create<P, T>> {
        self.table.check_capacity()?;
        let namespace = net.id();
        let creation = Creation::reserve(registry, wiphy, profile, port, net, socket, config)?;
        let id = creation.id();
        match self.table.reserve(
            id,
            creation.socket_owner(),
            Metadata::new(namespace),
            creation,
        ) {
            Ok(work) => Ok(work),
            Err((error, _, mut original)) => {
                // Capacity and uniqueness were checked under the same lock.
                // No physical owner has been installed on this path.
                original.cancel(registry)?;
                Err(error)
            }
        }
    }

    /// Exact socket/device closure is checked before invoking publication.
    /// Both failed and cancelled receipts remain original private resources.
    pub(crate) fn join_create<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        data: &mut Datapath<R>,
        receipt: &mut Option<Create<P, T>>,
        executed: DResult<()>,
    ) -> DResult<()> {
        self.table
            .join_create(receipt, executed, |metadata, creation| {
                let (index, name) = creation.registered_identity()?;
                let child = creation.publish(registry, data)?;
                metadata.retirement_endpoint = child.endpoint();
                metadata.ifindex = Some(index);
                metadata.name = name;
                Ok(child)
            })
    }

    pub(crate) fn endpoint(&self, id: InterfaceId) -> Option<Arc<Endpoint<T>>> {
        self.table.get(id).ok()?.live()?.endpoint()
    }

    /// Snapshot only published host endpoints. The physical caller
    /// blocks new interface commands and joins lifecycle before copying
    /// these references; it never pauses an endpoint under Core.
    pub(crate) fn sleep_endpoints(&self) -> impl Iterator<Item = Arc<Endpoint<T>>> + '_ {
        self.table
            .iter()
            .filter_map(|record| record.live()?.endpoint())
    }

    /// Original endpoint reference remains accessible during and after
    /// unlocked unregister. It cannot authorize new host admission.
    pub(crate) fn retirement_endpoint(&self, id: InterfaceId) -> Option<Arc<Endpoint<T>>> {
        self.table
            .get(id)
            .ok()?
            .metadata
            .retirement_endpoint
            .clone()
    }

    /// Wake only retained live host FIFOs. Endpoint::credit never enters
    /// Core, Port or RTNL and holds the original registration during enqueue.
    pub(crate) fn credit(&self) {
        for endpoint in self
            .table
            .iter()
            .filter_map(|record| record.live()?.endpoint())
        {
            Endpoint::credit(&endpoint);
        }
    }

    pub(crate) fn discovery_netdev(
        &self,
        namespace: Namespace,
        ifindex: NonZeroU32,
    ) -> DiscoveryNetdev {
        self.table
            .iter()
            .find(|record| {
                record.metadata.namespace == namespace && record.metadata.ifindex == Some(ifindex)
            })
            .map_or(DiscoveryNetdev::Missing, |record| {
                DiscoveryNetdev::Wireless(record.id().wiphy().index())
            })
    }

    pub(crate) fn report(
        &self,
        view: InterfaceView,
        generation: u32,
    ) -> DResult<replies::Interface<'_>> {
        let record = self.table.get(view.id)?;
        if !record.published() {
            return Err(dispatch::Error::STALE);
        }
        let name = record
            .metadata
            .name
            .split(|byte| *byte == 0)
            .next()
            .ok_or(dispatch::Error::INVALID)?;
        if name.is_empty() {
            return Err(dispatch::Error::INVALID);
        }
        Ok(replies::Interface {
            view,
            name: Some(name),
            generation,
            four_addr: false,
            radio_mask: 1,
            ssid: None,
            channel: None,
            power: None,
            links: &[],
        })
    }

    /// No hardware/Port waits under RTNL. This opens only the original
    /// logical administrative activation and native MLME admission.
    pub(crate) fn up<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        data: &mut Datapath<R>,
        id: InterfaceId,
        now: u64,
    ) -> DResult<()> {
        let record = self.table.get_mut(id)?;
        if record.live().is_none() {
            return Err(dispatch::Error::NO_DEVICE);
        }
        let metadata = &mut record.metadata;
        if metadata.activation.is_some() || !metadata.host_joined || metadata.stopping {
            return Err(dispatch::Error::BUSY);
        }
        data.station_idle(id)?;
        let active = registry.start(id)?;
        if let Err(error) = data.admin_up(id) {
            registry.stop(active)?;
            registry.stopped_drained(active)?;
            return Err(error);
        }
        if let Err(error) = registry.publish_start(active) {
            data.admin_down(id, false, now)?;
            registry.stop(active)?;
            registry.stopped_drained(active)?;
            return Err(error.into());
        }
        metadata.activation = Some(active);
        metadata.host_joined = false;
        Ok(())
    }

    /// Close host and native control admission before actual host drainage.
    /// The original MLME drain effect remains in the station owner.
    pub(crate) fn down<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        data: &mut Datapath<R>,
        id: InterfaceId,
        now: u64,
    ) -> DResult<()> {
        let record = self.table.get_mut(id)?;
        if !record.published() {
            // A private endpoint is not allowed to start.
            return Ok(());
        }
        record.metadata.down(id, registry, data, now)
    }

    pub(crate) fn host_drained<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        data: &Datapath<R>,
        id: InterfaceId,
        scan_drained: bool,
    ) -> DResult<bool> {
        let record = self.table.get_mut(id)?;
        if !record.published() {
            return Ok(true);
        }
        record.metadata.host_joined = true;
        record
            .metadata
            .finish_down(id, registry, data, scan_drained)
    }

    /// Retry after the actual dependent scan/MLME/key/BA and TX owners join.
    pub(crate) fn finish_down<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        data: &Datapath<R>,
        id: InterfaceId,
        scan_drained: bool,
    ) -> DResult<bool> {
        self.table
            .get_mut(id)?
            .metadata
            .finish_down(id, registry, data, scan_drained)
    }

    pub(crate) fn renamed<I: ProfileSource>(
        &mut self,
        registry: &mut Registry<'_, I>,
        id: InterfaceId,
        name: [u8; 16],
    ) -> DResult<()> {
        let record = self.table.get_mut(id)?;
        if record.metadata.name != name {
            record.metadata.name = name;
            if record.published() && !record.closing() {
                registry.discovery_changed();
            }
        }
        Ok(())
    }

    /// Seal original published admission while retaining actual resources.
    /// Mark pending work first so late creation can never publish.
    fn close_requested<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        data: &mut Datapath<R>,
        now: u64,
    ) -> DResult<()> {
        let mut failure = None;
        for record in self
            .table
            .iter_mut()
            .filter(|r| r.closing() && r.published())
        {
            let id = record.id();
            let metadata = &mut record.metadata;
            let result = (|| {
                if !metadata.inventory_closed {
                    registry.close_interface(id)?;
                    metadata.inventory_closed = true;
                    metadata.stopping = metadata.activation.is_some();
                }
                if !metadata.station_closed {
                    data.admin_down(id, true, now)?;
                    metadata.station_closed = true;
                }
                Ok(())
            })();
            if let Err(error) = result {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    pub(crate) fn close<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        data: &mut Datapath<R>,
        id: InterfaceId,
        now: u64,
    ) -> DResult<()> {
        self.table.close(id)?;
        self.close_requested(registry, data, now)
    }

    pub(crate) fn close_socket<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        data: &mut Datapath<R>,
        socket: Socket,
        now: u64,
    ) -> DResult<()> {
        self.table.close_socket(socket);
        self.close_requested(registry, data, now)
    }

    pub(crate) fn close_all<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        data: &mut Datapath<R>,
        now: u64,
    ) -> DResult<()> {
        self.table.close_all();
        self.close_requested(registry, data, now)
    }

    pub(crate) fn drained(&self) -> bool {
        self.table.drained()
    }

    /// The external host worker must visit every closing original record,
    /// including failed private creation. Distinguish an in-flight owner
    /// from a completed host join; no polling or fabricated completion.
    pub(crate) fn next_host_cleanup(&self) -> DResult<Option<InterfaceId>> {
        let mut pending = false;
        for record in self
            .table
            .iter()
            .filter(|r| r.closing() && !r.metadata.host_removed)
        {
            if !record.in_flight()
                && (!record.published()
                    || (record.metadata.inventory_closed && record.metadata.station_closed))
            {
                return Ok(Some(record.id()));
            }
            pending = true;
        }
        if pending {
            Err(dispatch::Error::BUSY)
        } else {
            Ok(None)
        }
    }

    /// All original records have joined host removal. A live or in-flight
    /// record prevents physical device teardown, including a private create.
    pub(crate) fn hosts_removed(&self) -> bool {
        self.table
            .iter()
            .all(|r| r.closing() && r.metadata.host_removed && !r.in_flight())
    }

    /// Transfer one original host registration to unlocked closure.
    /// A pending creation still retains its own unique work receipt.
    pub(crate) fn take_host_cleanup(&mut self, id: InterfaceId) -> DResult<Cleanup<P, T>> {
        let record = self.table.get(id)?;
        if record.metadata.host_removed
            || (record.published()
                && (!record.metadata.inventory_closed || !record.metadata.station_closed))
        {
            return Err(dispatch::Error::BUSY);
        }
        self.table.take_cleanup(id)
    }

    /// Close actual host owners outside Core/RTNL/Port, before any physical
    /// retirement. The retained metadata continues to serve ndo_stop.
    pub(crate) fn close_host(work: &mut Cleanup<P, T>) {
        match work.resource_mut() {
            Resource::Private(creation) => creation.close_host(),
            Resource::Live(child) => child.close_host(),
        }
    }

    /// Join the actual host cleanup. Host drainage is not a physical WCID
    /// fence and does not imply a connection or scan has drained.
    pub(crate) fn join_host_cleanup<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        data: &Datapath<R>,
        receipt: &mut Option<Cleanup<P, T>>,
        scan_drained: bool,
    ) -> DResult<bool> {
        let work = receipt.as_ref().ok_or(dispatch::Error::INVALID)?;
        let id = work.id();
        let host_closed = match work.resource() {
            Resource::Private(creation) => creation.host_closed(),
            Resource::Live(child) => child.host_closed(),
        };
        if !host_closed {
            return Err(dispatch::Error::BUSY);
        }
        self.table.return_cleanup(receipt)?;
        let record = self.table.get_mut(id)?;
        record.metadata.ifindex = None;
        record.metadata.host_removed = true;
        record.metadata.host_joined = true;
        record
            .metadata
            .finish_down(id, registry, data, scan_drained)
    }

    /// Whether this original record owns an inserted shared station.
    pub(crate) fn has_published_station(&self, id: InterfaceId) -> DResult<bool> {
        Ok(self.table.get(id)?.published())
    }

    /// IDs whose original resource is available for external cleanup.
    pub(crate) fn cleanup_candidates(&self) -> impl Iterator<Item = InterfaceId> + '_ {
        self.table
            .iter()
            .filter(|r| r.closing() && !r.in_flight())
            .map(Record::id)
    }

    /// Transfer the exact interface to terminal whole-device retirement.
    /// The caller already holds the original PCI retirement proof, so an
    /// unresolved ordinary connection drain is no longer a prerequisite.
    pub(crate) fn take_device_retirement(
        &mut self,
        id: InterfaceId,
        scan_drained: bool,
    ) -> DResult<Cleanup<P, T>> {
        let record = self.table.get(id)?;
        if !record.metadata.host_removed {
            return Err(dispatch::Error::BUSY);
        }
        if record.published()
            && (!record.metadata.inventory_closed
                || !record.metadata.station_closed
                || !record.metadata.host_joined
                || record.metadata.ifindex.is_some()
                || !scan_drained)
        {
            return Err(dispatch::Error::BUSY);
        }
        self.table.take_cleanup(id)
    }

    /// # Safety
    /// For published work, take_retirement qualified the exact dependent
    /// owner joins; the caller retains that original receipt and serializes
    /// against further physical work. Execute outside all owner locks.
    pub(crate) unsafe fn retire_physical(work: &mut Cleanup<P, T>) -> Result {
        match work.resource_mut() {
            Resource::Private(creation) => creation.retire_private(),
            // SAFETY: original retirement receipt carries the host/dependent joins.
            Resource::Live(child) => unsafe { child.retire() },
        }
    }

    /// # Safety
    /// Actual original WCID deletion and old-event fence completed, not
    /// merely a command ACK or the host join.
    pub(crate) unsafe fn release_after_producer_exclusion(work: &mut Cleanup<P, T>) -> Result {
        match work.resource_mut() {
            // SAFETY: exact physical evidence supplied by caller.
            Resource::Private(creation) => unsafe { creation.release_private_after_fence() },
            // SAFETY: same exact evidence for original published child.
            Resource::Live(child) => unsafe { child.release_after_producer_exclusion() },
        }
    }

    pub(crate) fn release_device(
        work: &mut Cleanup<P, T>,
        retired: &DeviceRetirement<'_, P>,
    ) -> Result {
        match work.resource_mut() {
            Resource::Private(creation) => creation.release_device(retired),
            Resource::Live(child) => child.release_device(retired),
        }
    }

    pub(crate) fn return_cleanup(&mut self, receipt: &mut Option<Cleanup<P, T>>) -> DResult<()> {
        self.table.return_cleanup(receipt)
    }

    /// Definitely unstarted or clean failed creation can be cancelled
    /// immediately after host join without demanding an unnecessary RF fence.
    pub(crate) fn clean_private(work: &Cleanup<P, T>) -> bool {
        matches!(work.resource(), Resource::Private(creation) if creation.cancellable())
    }

    /// Cancel an unstarted or fully released private creation.
    pub(crate) fn finish_private<I: ProfileSource>(
        &mut self,
        registry: &mut Registry<'_, I>,
        receipt: &mut Option<Cleanup<P, T>>,
    ) -> DResult<RetiredInterface<T>> {
        let metadata = self
            .table
            .finish_cleanup(receipt, |_, resource| match resource {
                Resource::Private(creation) => creation.cancel(registry),
                Resource::Live(_) => Err(dispatch::Error::BUSY),
            })?;
        Ok(RetiredInterface {
            _metadata: metadata,
            _station: None,
        })
    }

    /// The exact original child has already been released with the PCI
    /// retirement proof. No still-live WCID or link is reused. Keep both
    /// the old endpoint Arc and station until outside Core destruction.
    pub(crate) fn finish_device_retirement<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        data: &mut Datapath<R>,
        receipt: &mut Option<Cleanup<P, T>>,
    ) -> DResult<RetiredInterface<T>> {
        let id = receipt.as_ref().ok_or(dispatch::Error::INVALID)?.id();
        let mut station = None;
        let metadata = self
            .table
            .finish_cleanup(receipt, |metadata, resource| match resource {
                Resource::Private(creation) => creation.cancel(registry),
                Resource::Live(child) => {
                    if !child.physically_retired()
                        || metadata.ifindex.is_some()
                        || !metadata.host_joined
                        || !metadata.host_removed
                    {
                        return Err(dispatch::Error::BUSY);
                    }
                    station = Some(data.retire_station_after_device(registry, id)?);
                    Ok(())
                }
            })?;
        Ok(RetiredInterface {
            _metadata: metadata,
            _station: station,
        })
    }
}

/// Actual netdev administrative callbacks projected into the original
/// composite Core. No callback takes the Port or waits for physical work.
/// The device callback is responsible for scheduling retained MLME/scan
/// effects after updating these owners.
pub(crate) struct Admin<I, F, G> {
    pub(crate) core: Core<I, F, G>,
    pub(crate) up: fn(&mut F, &mut Registry<'_, I>, InterfaceId) -> DResult<()>,
    pub(crate) down: fn(&mut F, &mut Registry<'_, I>, InterfaceId) -> DResult<()>,
    pub(crate) drained: fn(&mut F, &mut Registry<'_, I>, InterfaceId) -> DResult<()>,
    pub(crate) renamed: fn(&mut F, &mut Registry<'_, I>, InterfaceId, [u8; 16]) -> DResult<()>,
    pub(crate) wake: fn(&Core<I, F, G>, WiphyId),
}

impl<I, F, G> native_netdev::Control for Admin<I, F, G>
where
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
{
    fn up(&self, id: InterfaceId) -> Result {
        self.core
            .admit(id.wiphy(), |frontend, registry| {
                (self.up)(frontend, registry, id)
            })
            .and_then(core::convert::identity)
            .map_err(|error| Error::from_errno(error.linux()))
    }

    fn down(&self, id: InterfaceId) {
        let result = self
            .core
            .terminal(id.wiphy(), |frontend, registry| {
                (self.down)(frontend, registry, id)
            })
            .and_then(core::convert::identity);
        if result.is_err() {
            pr_err!("wireless-redox MT7925 admin close failed\n");
        }
        (self.wake)(&self.core, id.wiphy());
    }

    fn host_drained(&self, id: InterfaceId) {
        let result = self
            .core
            .terminal(id.wiphy(), |frontend, registry| {
                (self.drained)(frontend, registry, id)
            })
            .and_then(core::convert::identity);
        if result.is_err() {
            pr_err!("wireless-redox MT7925 host drain join failed\n");
        }
        (self.wake)(&self.core, id.wiphy());
    }

    fn renamed(&self, id: InterfaceId, name: [u8; 16]) {
        let _ = self.core.terminal(id.wiphy(), |frontend, registry| {
            (self.renamed)(frontend, registry, id, name)
        });
    }
}
