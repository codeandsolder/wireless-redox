// SPDX-License-Identifier: GPL-2.0-only
//! Original Linux registration receipts for the Wave7 frontend.
//! The shared inventory is the sole authority for visibility and activation.

use core::num::{NonZeroU32, NonZeroUsize};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_cfg80211::{
    dispatch::{self, DiscoveryNetdev, Socket, operations::InterfaceConfig, owners, replies},
    inventory::{
        InterfaceId, InterfaceRegistration, InterfaceView, LinkId, LinkNumber, LinkSpec, Namespace,
        Registry, WiphyId, capability::Role,
    },
    runtime::interface::{self, Admin, Resource},
};

use super::{DResult, Device, Family, Host, Member, Published, data::HostTx};
use crate::{
    genl::Net,
    native_netdev::{self, Registered},
    production_core::Core,
    regdb::Global,
    wireless_core::Arena,
};

type NativeCore = Core<Published, Device, Global>;
type Registration = Registered<HostTx>;

/// The actual registration is retained until Linux unregister has joined.
pub(super) struct Creation {
    id: InterfaceId,
    registration: InterfaceRegistration,
    name: [u8; 16],
    host: Option<Registration>,
}

struct Metadata {
    name: [u8; 16],
    ifindex: Option<NonZeroU32>,
    admin: Admin,
    link: Option<LinkId>,
    link_closed: bool,
    host_removed: bool,
}

impl Metadata {
    fn new(id: InterfaceId) -> Self {
        Self {
            name: [0; 16],
            ifindex: None,
            admin: Admin::new(id),
            link: None,
            link_closed: false,
            host_removed: false,
        }
    }

    fn down(&mut self, registry: &mut Registry<'_, Published>) -> DResult<()> {
        self.admin.stop(registry)?;
        if let Some(link) = self.link
            && !self.link_closed
        {
            registry.close_link(link)?;
            self.link_closed = true;
        }
        Ok(())
    }

    /// The caller has joined the original AP/VDEV, not merely the host FIFO.
    fn finish_down(&mut self, registry: &mut Registry<'_, Published>) -> DResult<()> {
        if !self.admin.can_finish() {
            return Err(dispatch::Error::BUSY);
        }
        if let Some(link) = self.link {
            if !self.link_closed {
                return Err(dispatch::Error::BUSY);
            }
            registry.retire_link_drained(link)?;
            self.link = None;
            self.link_closed = false;
        }
        if !self.admin.finish(registry, true)? {
            return Err(dispatch::Error::BUSY);
        }
        Ok(())
    }
}

type Record = interface::Record<Metadata, Creation, Option<Registration>>;
type Table = interface::Owners<Metadata, Creation, Option<Registration>, Arena<Option<Record>>>;
pub(super) type Cleanup = interface::Cleanup<Creation, Option<Registration>>;
type Create = interface::Create<Creation>;

pub(super) struct Interfaces {
    family: Family<Device>,
    net: Net,
    admin: Arc<dyn native_netdev::Control>,
    table: Table,
    worker: Arc<HostWorker>,
}

impl Interfaces {
    pub(super) fn allocate(
        family: Family<Device>,
        net: Net,
        capacity: usize,
        id: WiphyId,
        member: Arc<Member>,
    ) -> Result<KBox<Self>> {
        let admin: Arc<dyn native_netdev::Control> = Arc::new(
            native_netdev::Admin {
                core: family.core.clone(),
                up: Device::host_up,
                down: Device::host_down,
                drained: Device::host_drained,
                renamed: Device::host_renamed,
                wake: Device::wake_host,
            },
            GFP_KERNEL,
        )?;
        let worker = HostWorker::allocate(family.core.clone(), id, member)?;
        Ok(KBox::new(
            Self {
                family,
                net,
                admin,
                worker,
                table: Table::new(Arena::allocate(capacity, || None)?)
                    .map_err(|error| Error::from_errno(error.linux()))?,
            },
            GFP_KERNEL,
        )?)
    }

    #[inline(never)]
    pub(super) fn reserve(
        &mut self,
        registry: &mut Registry<'_, Published>,
        profile: &Published,
        id: WiphyId,
        socket: Socket,
        config: InterfaceConfig<'_>,
        tx: HostTx,
    ) -> DResult<CreateWork> {
        self.table.check_capacity()?;
        if self.net.id() != socket.namespace {
            return Err(dispatch::Error::STALE);
        }
        if config.role != Role::Ap
            || config.four_addr == Some(true)
            || config.monitor_flags.is_some()
            || config.mesh_id.is_some()
            || config.radio_mask.is_some_and(|mask| mask & !1 != 0)
        {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        let name = native_netdev::requested_name(config.name)?;
        let address = registry.unique_interface_address(id, profile.mac(), config.address)?;
        let registration = InterfaceRegistration {
            role: config.role,
            address,
            radio: profile.radio_id(),
        };
        let id =
            owners::reserve_interface(registry, socket, id, config, registration.radio, address)?;
        let creation = Creation {
            id,
            registration,
            name,
            host: None,
        };
        let original = match self.table.reserve(
            id,
            config.socket_owner.then_some(socket),
            Metadata::new(id),
            creation,
        ) {
            Ok(original) => original,
            Err((error, _, _)) => {
                registry.cancel_interface(id)?;
                return Err(error);
            }
        };
        Ok(CreateWork {
            core: self.family.core.clone(),
            notifier: self.family.notifier.clone(),
            admin: self.admin.clone(),
            net: self.net.clone(),
            tx,
            original,
        })
    }

    /// Hostapd restates AP mode after `NEW_INTERFACE`. Accept that request
    /// only when it names this published AP and carries no interface change.
    pub(super) fn confirm_role(
        &self,
        target: dispatch::Target,
        config: InterfaceConfig<'_>,
    ) -> DResult<()> {
        if target.interface.spec.role != Role::Ap || !config.role_only(Role::Ap) {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        let record = self.table.get(target.id())?;
        if !record.published() || record.metadata.host_removed {
            return Err(dispatch::Error::STALE);
        }
        Ok(())
    }

    pub(super) fn join_create(
        &mut self,
        registry: &mut Registry<'_, Published>,
        original: &mut Option<Create>,
        executed: DResult<()>,
    ) -> DResult<()> {
        self.table
            .join_create(original, executed, |metadata, creation| {
                let host = creation.host.as_ref().ok_or(dispatch::Error::STALE)?;
                // No allocation follows publication; the actual registration moves into the record.
                host.publish(registry)?;
                metadata.name = host.name();
                metadata.ifindex = Some(host.ifindex());
                Ok(creation.host.take())
            })
    }

    pub(super) fn discovery(&self, namespace: Namespace, index: NonZeroU32) -> DiscoveryNetdev {
        if namespace != self.net.id() {
            return DiscoveryNetdev::Missing;
        }
        self.table
            .iter()
            .find(|r| r.metadata.ifindex == Some(index))
            .map_or(DiscoveryNetdev::Missing, |r| {
                DiscoveryNetdev::Wireless(r.id().wiphy().index())
            })
    }

    pub(super) fn report(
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
            .split(|b| *b == 0)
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

    pub(super) fn host(&self, id: InterfaceId) -> DResult<Host> {
        let host = self
            .table
            .get(id)?
            .live()
            .and_then(Option::as_ref)
            .ok_or(dispatch::Error::NO_DEVICE)?;
        Ok(Host {
            id,
            endpoint: host.endpoint(),
            net: self.net.clone(),
        })
    }

    /// Up creates only the original logical link. No RF, VDEV or carrier
    /// admission is established until the actual AP control transaction.
    pub(super) fn up(
        &mut self,
        registry: &mut Registry<'_, Published>,
        id: InterfaceId,
    ) -> DResult<()> {
        let record = self.table.get_mut(id)?;
        if record.live().and_then(Option::as_ref).is_none() {
            return Err(dispatch::Error::NO_DEVICE);
        }
        let meta = &mut record.metadata;
        let view = registry.terminal_interface(self.net.id(), id)?;
        let active = meta.admin.start(registry)?;
        let link = match registry.reserve_link(
            active,
            LinkSpec {
                number: LinkNumber::Legacy,
                radio: view.spec.radio,
                address: view.spec.address,
                channel: None,
                beacon_interval: None,
            },
        ) {
            Ok(link) => link,
            Err(error) => {
                meta.down(registry)?;
                meta.finish_down(registry)?;
                return Err(error.into());
            }
        };
        if let Err(error) = registry.publish_link(link) {
            registry.cancel_link(link)?;
            meta.down(registry)?;
            meta.finish_down(registry)?;
            return Err(error.into());
        }
        // Both identities are retained even on an invariant error.
        meta.link = Some(link);
        if let Err(error) = meta.admin.publish(registry) {
            meta.down(registry)?;
            meta.finish_down(registry)?;
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn down(
        &mut self,
        registry: &mut Registry<'_, Published>,
        id: InterfaceId,
    ) -> DResult<()> {
        let record = self.table.get_mut(id)?;
        if record.published() {
            record.metadata.down(registry)?;
        }
        Ok(())
    }

    pub(super) fn host_drained(
        &mut self,
        registry: &mut Registry<'_, Published>,
        id: InterfaceId,
        physical_gone: bool,
    ) -> DResult<()> {
        let record = self.table.get_mut(id)?;
        if record.published() {
            record.metadata.admin.joined();
            if physical_gone {
                record.metadata.finish_down(registry)?;
            }
        }
        Ok(())
    }

    pub(super) fn renamed(
        &mut self,
        registry: &mut Registry<'_, Published>,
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

    fn close_requested(&mut self, registry: &mut Registry<'_, Published>) -> DResult<()> {
        for record in self
            .table
            .iter_mut()
            .filter(|r| r.closing() && r.published())
        {
            let meta = &mut record.metadata;
            meta.admin.close(registry)?;
            meta.down(registry)?;
        }
        Ok(())
    }

    pub(super) fn close(
        &mut self,
        registry: &mut Registry<'_, Published>,
        id: InterfaceId,
    ) -> DResult<()> {
        self.table.close(id)?;
        self.close_requested(registry)
    }

    pub(super) fn close_socket(
        &mut self,
        registry: &mut Registry<'_, Published>,
        socket: Socket,
    ) -> DResult<()> {
        self.table.close_socket(socket);
        self.close_requested(registry)
    }

    pub(super) fn close_all(&mut self, registry: &mut Registry<'_, Published>) -> DResult<()> {
        self.table.close_all();
        self.close_requested(registry)
    }

    pub(super) fn next_host_cleanup(
        &mut self,
        registry: &mut Registry<'_, Published>,
    ) -> DResult<Option<Cleanup>> {
        self.close_requested(registry)?;
        let id = self
            .table
            .iter()
            .find(|r| r.closing() && !r.in_flight() && !r.metadata.host_removed)
            .map(Record::id);
        id.map(|id| self.table.take_cleanup(id)).transpose()
    }

    /// Run only outside Core, RTNL and all physical driver locks.
    pub(super) fn unregister(work: &mut Cleanup) {
        match work.resource_mut() {
            Resource::Private(creation) => drop(creation.host.take()),
            Resource::Live(host) => drop(host.take()),
        }
    }

    pub(super) fn join_removed(
        &mut self,
        registry: &mut Registry<'_, Published>,
        receipt: &mut Option<Cleanup>,
        physical_gone: bool,
    ) -> DResult<()> {
        let work = receipt.as_ref().ok_or(dispatch::Error::STALE)?;
        let id = work.id();
        match work.resource() {
            Resource::Private(creation) if creation.host.is_none() => {
                self.table.finish_cleanup(receipt, |_, _| {
                    registry.cancel_interface(id)?;
                    Ok(())
                })?;
            }
            Resource::Live(host) if host.is_none() => {
                let meta = &mut self.table.get_mut(id)?.metadata;
                meta.admin.joined();
                meta.ifindex = None;
                meta.host_removed = true;
                if physical_gone {
                    self.table.finish_cleanup(receipt, |meta, _| {
                        meta.finish_down(registry)?;
                        registry.retire_interface_drained(id)?;
                        Ok(())
                    })?;
                } else {
                    self.table.return_cleanup(receipt)?;
                }
            }
            _ => return Err(dispatch::Error::BUSY),
        }
        Ok(())
    }

    pub(super) fn retire_fenced(&mut self, registry: &mut Registry<'_, Published>) -> DResult<()> {
        while let Some(id) = self.table.next_cleanup() {
            if !self.table.get(id)?.metadata.host_removed {
                return Err(dispatch::Error::BUSY);
            }
            let mut work = Some(self.table.take_cleanup(id)?);
            self.join_removed(registry, &mut work, true)?;
            // No Linux registration remains in this original receipt.
        }
        if !self.table.drained() {
            return Err(dispatch::Error::BUSY);
        }
        Ok(())
    }

    fn hosts_removed(&self) -> bool {
        self.table
            .iter()
            .all(|record| record.closing() && !record.in_flight() && record.metadata.host_removed)
    }

    pub(super) fn drained(&self) -> bool {
        self.table.drained()
    }

    pub(super) fn worker(&self) -> Arc<HostWorker> {
        self.worker.clone()
    }

    pub(super) fn net(&self) -> &Net {
        &self.net
    }

    pub(super) fn contains(&self, id: InterfaceId) -> bool {
        self.table.get(id).is_ok()
    }

    pub(super) fn bss_close_requested(&self, id: InterfaceId) -> bool {
        self.table
            .get(id)
            .is_ok_and(|record| record.closing() || record.metadata.link_closed)
    }

    pub(super) fn remove(
        &mut self,
        registry: &mut Registry<'_, Published>,
        id: InterfaceId,
    ) -> DResult<RemoveWork> {
        self.close(registry, id)?;
        Ok(RemoveWork {
            worker: self.worker.clone(),
            id,
        })
    }
}

/// Accepted NEW_INTERFACE uses the real shared creation receipt. No host
/// registration runs under Core; failure returns its exact resource.
pub(crate) struct CreateWork {
    core: NativeCore,
    notifier: Arc<native_netdev::Notifier>,
    admin: Arc<dyn native_netdev::Control>,
    net: Net,
    tx: HostTx,
    original: Create,
}

impl CreateWork {
    #[inline(never)]
    pub(super) fn execute(self, publisher: crate::genl::Publisher) -> (InterfaceId, DResult<()>) {
        let Self {
            core,
            notifier,
            admin,
            net,
            tx,
            original,
        } = self;
        let id = original.id();
        let mut original = Some(original);
        let executed = core.wiphy(id.wiphy()).and_then(|phy| {
            let creation = original.as_mut().ok_or(dispatch::Error::STALE)?.owner_mut();
            let name = native_netdev::name_cstr(&creation.name)
                .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
            // SAFETY: the exact creation retains its hidden inventory identity
            // and the original physical parent. Execution is outside Core.
            creation.host = Some(
                unsafe {
                    Registered::register(
                        notifier,
                        &net,
                        phy,
                        native_netdev::Config {
                            id: creation.id,
                            name,
                            registration: creation.registration,
                            capacity: NonZeroUsize::MIN.saturating_add(127),
                            budget: NonZeroUsize::MIN.saturating_add(31),
                        },
                        tx,
                        admin,
                    )
                }
                .map_err(|error| dispatch::Error::platform(error.to_errno()))?,
            );
            Ok(())
        });
        let result = core
            .terminal(id.wiphy(), |device, registry| {
                let executed = if device.command_open() {
                    executed
                } else {
                    Err(dispatch::Error::BUSY)
                };
                device
                    .interfaces_mut()?
                    .join_create(registry, &mut original, executed)
            })
            .and_then(core::convert::identity);
        // Normal failed publication leaves the actual creation in the table;
        // the host cleanup service takes it outside the command lock.
        drop(original);
        if result.is_ok() {
            let _ = core.notify(
                id.wiphy(),
                wireless_cfg80211::runtime::production::EventPhase::Live,
                publisher,
                Some(&net),
                0,
                |device, registry, output| {
                    let view = registry.terminal_interface(net.id(), id)?;
                    let report = device.interfaces()?.report(view, generation(registry))?;
                    Ok((
                        report.event(
                            wireless_cfg80211::nl80211::uapi::NL80211_CMD_NEW_INTERFACE,
                            net.id(),
                            output,
                        )?,
                        (),
                    ))
                },
                |_, _, (), delivered| delivered,
            );
        }
        Device::wake_host(&core, id.wiphy());
        (id, result)
    }
}

pub(super) fn generation(registry: &Registry<'_, Published>) -> u32 {
    let [a, b, c, d, _, _, _, _] = registry.discovery_revision().to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

/// One process worker per original wiphy for unlocked netdev cleanup.
/// It retains the exact cleanup receipt across errors. The admission
/// mutex is independent of the worker cursor and is never held across Core.
#[pin_data]
pub(crate) struct HostWorker {
    core: NativeCore,
    id: WiphyId,
    member: Arc<Member>,
    #[pin]
    open: Mutex<bool>,
    #[pin]
    cursor: Mutex<Option<Cleanup>>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl HasDelayedWork<HostWorker> for HostWorker { self.work }
}

impl HostWorker {
    fn allocate(core: NativeCore, id: WiphyId, member: Arc<Member>) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                core, id, member,
                open <- kernel::new_mutex!(true, "wave7-host-cleanup-admission"),
                cursor <- kernel::new_mutex!(None, "wave7-host-cleanup-cursor"),
                work <- DelayedWork::new(kernel::c_str!("wave7-host-cleanup"),
                    kernel::static_lock_class!(), kernel::c_str!("wave7-host-cleanup-delay"),
                    kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    pub(super) fn kick(this: &Arc<Self>) {
        let open = this.open.lock();
        if *open {
            crate::irq_lock::reschedule(this.clone(), 0);
        }
    }

    /// The cursor lock is only taken outside Core and RTNL. Never hold the
    /// enqueue-admission mutex across Linux unregister or Core routing.
    #[inline(never)]
    fn close_hosts(&self) -> DResult<()> {
        let mut cursor = self.cursor.lock();
        loop {
            if cursor.is_none() {
                *cursor = self.core.terminal(self.id, |device, registry| {
                    device.interfaces_mut()?.next_host_cleanup(registry)
                })??;
            }
            let Some(work) = cursor.as_mut() else {
                return Ok(());
            };
            let id = work.id();
            Interfaces::unregister(work);
            self.core.terminal(self.id, |device, registry| {
                let physical_gone = !device.has_bss(id);
                device
                    .interfaces_mut()?
                    .join_removed(registry, &mut cursor, physical_gone)
            })??;
            // A successful join left only an empty original receipt.
            drop(cursor.take());
        }
    }

    pub(super) fn close_join(this: &Arc<Self>) -> DResult<()> {
        *this.open.lock() = false;
        crate::irq_lock::flush(&this.work);
        let empty = this.core.inspect_retained(this.id, |device, phase| {
            if phase.is_private() {
                device.interfaces().map(Interfaces::drained)
            } else {
                Ok(false)
            }
        })??;
        if empty {
            return Ok(());
        }
        this.close_hosts()?;
        if !this.core.terminal(this.id, |device, _| {
            device.interfaces().map(Interfaces::hosts_removed)
        })?? {
            return Err(dispatch::Error::BUSY);
        }
        Ok(())
    }

    pub(super) fn retire_fenced(
        &self,
        proof: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> DResult<()> {
        if self.member.open() || !proof.quiesced().contains(self.member.boot()) {
            return Err(dispatch::Error::STALE);
        }
        if *self.open.lock() || self.cursor.lock().is_some() {
            return Err(dispatch::Error::BUSY);
        }
        let empty = self.core.inspect_retained(self.id, |device, _| {
            device.interfaces().map(Interfaces::drained)
        })??;
        if empty {
            return Ok(());
        }
        self.core.terminal(self.id, |device, registry| {
            device.interfaces_mut()?.retire_fenced(registry)
        })?
    }
}

impl WorkItem for HostWorker {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        if let Err(error) = this.close_hosts() {
            pr_err!("Wave7 original host cleanup failed: {:?}\n", error);
            this.member.fail();
        }
    }
}

pub(crate) struct RemoveWork {
    worker: Arc<HostWorker>,
    id: InterfaceId,
}

impl RemoveWork {
    pub(super) fn execute(self) -> DResult<wireless_cfg80211::runtime::production::Response> {
        self.worker.close_hosts()?;
        // Never ACK an interface whose original physical resources survive.
        if self.worker.core.terminal(self.id.wiphy(), |device, _| {
            device
                .interfaces()
                .map(|interfaces| interfaces.contains(self.id))
        })?? {
            return Err(dispatch::Error::BUSY);
        }
        Ok(wireless_cfg80211::runtime::production::Response::Ack)
    }
}
