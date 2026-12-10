// SPDX-License-Identifier: GPL-2.0-only
//! Native Linux endpoint paired with the original MT7925 firmware owner.
//!
//! Shared inventory reservation precedes hardware work. Linux registration
//! and firmware programming are outside the common Core lock; publication
//! joins the actual ifindex and the same original shared reservation.
//! On failure the owner retains the original WCID and any registered netdev
//! for explicit teardown outside Core, not a second or guessed identity.

use core::num::{NonZeroU32, NonZeroUsize};
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{self, Socket, operations::InterfaceConfig, owners},
    inventory::{InterfaceId, ProfileSource, Registry, WiphyId, capability::Role},
    regulatory as rf,
};

use super::{
    genl::Net,
    mt7925_driver::{DeviceRetirement, Frontend, Port},
    mt7925_interface::{InstallFailure, NativeInstall, NativeInterface},
    mt7925_wiphy::Published,
    native_netdev::{self, Registered},
    netdev::{Endpoint, Transmit},
    production_core::native_wiphy,
    production_station::{Datapath, StationOwner},
};

/// Configures only host storage. MAC, role, namespace, parent and WDEV
/// come from the original native interface, not from caller duplicates.
pub(crate) struct Host<'a> {
    pub name: &'a CStr,
    pub capacity: NonZeroUsize,
    pub budget: NonZeroUsize,
}

/// Original firmware owner and its eventual Linux Ethernet registration.
/// A Linux registration error leaves this object owned by the caller so
/// the exact physical interface can be removed and fenced. No automatic
/// registration retry allocates a new WCID.
pub(crate) struct Child<P: Frontend, T: Transmit> {
    // Drop explicitly closes host producers before the firmware owner.
    netdev: Option<Registered<T>>,
    firmware: NativeInterface<P>,
    socket_owner: Option<Socket>,
}

impl<P: Frontend, T: Transmit> Child<P, T> {
    /// Program the original reserved shared interface, outside Core.
    pub(crate) fn install(
        port: Arc<Port<P>>,
        request: NativeInstall,
    ) -> core::result::Result<Self, InstallFailure<Self>> {
        let owner = |firmware| Self {
            netdev: None,
            firmware,
            socket_owner: None,
        };
        match NativeInterface::install(port, request) {
            Ok(firmware) => Ok(owner(firmware)),
            Err(error) => Err(error.map(owner)),
        }
    }

    pub(crate) fn firmware(&self) -> &NativeInterface<P> {
        &self.firmware
    }

    pub(crate) const fn id(&self) -> InterfaceId {
        self.firmware.id()
    }

    /// Register the actual Linux netdev but keep its admin/data gate
    /// closed until shared inventory publication. If this fails, the
    /// original firmware owner remains in self.
    ///
    /// # Safety
    /// The original shared reservation is still held by the work receipt.
    /// Caller runs outside Core, RTNL, Port and endpoint locks and retains
    /// the device/module until the original endpoint is unregistered.
    /// TX must use the shared native scheduler and exact hardware grants.
    #[inline(never)]
    pub(crate) unsafe fn register(
        &mut self,
        notifier: Arc<native_netdev::Notifier>,
        net: &Net,
        phy: Arc<native_wiphy::Registered>,
        host: Host<'_>,
        tx: T,
        control: Arc<dyn native_netdev::Control>,
    ) -> Result {
        if self.netdev.is_some()
            || !self.firmware.capture_open()
            || self.firmware.namespace() != net.id()
        {
            return Err(EBUSY);
        }
        if phy.id() != self.id().wiphy() {
            return Err(Error::from_errno(dispatch::Error::STALE.linux()));
        }
        let config = native_netdev::Config {
            id: self.id(),
            name: host.name,
            registration: self.firmware.registration(),
            capacity: host.capacity,
            budget: host.budget,
        };
        // SAFETY: Core supplies the exact original wiphy projection. Its
        // child guard retains the physical parent and sysfs link through
        // netdev unregister. The original work receipt retains firmware.
        self.netdev =
            Some(unsafe { Registered::register(notifier, net, phy, config, tx, control)? });
        Ok(())
    }

    /// Join the actual index with the original hidden inventory reservation
    /// under the shared lock. Failure leaves all owners in self; perform
    /// host/firmware retirement outside that lock.
    pub(crate) fn publish<I: ProfileSource>(
        &self,
        registry: &mut Registry<'_, I>,
    ) -> dispatch::Result<()> {
        self.netdev
            .as_ref()
            .ok_or(dispatch::Error::STALE)?
            .publish(registry)
    }

    pub(crate) fn name(&self) -> Option<[u8; 16]> {
        self.netdev.as_ref().map(Registered::name)
    }

    pub(crate) const fn socket_owner(&self) -> Option<Socket> {
        self.socket_owner
    }

    pub(crate) fn ifindex(&self) -> Option<NonZeroU32> {
        self.netdev.as_ref().map(Registered::ifindex)
    }

    pub(crate) fn endpoint(&self) -> Option<Arc<Endpoint<T>>> {
        self.netdev.as_ref().map(Registered::endpoint)
    }

    pub(crate) fn host_closed(&self) -> bool {
        self.netdev.is_none()
    }

    pub(crate) fn physically_retired(&self) -> bool {
        self.host_closed() && self.firmware.station().is_none()
    }

    /// Close original capture and unregister the exact Linux endpoint.
    /// Endpoint drop joins both host directions before returning. This is
    /// not a firmware event fence. Execute outside all owner/RTNL locks.
    pub(crate) fn close_host(&mut self) {
        self.firmware.close_capture();
        drop(self.netdev.take());
    }

    /// # Safety
    /// Shared inventory admission is closed, dependent MLME, scan, peer,
    /// key, BA and scheduler owners have joined their original work.
    /// Caller does not hold Core, RTNL, Port or endpoint locks.
    pub(crate) unsafe fn retire(&mut self) -> Result {
        self.close_host();
        // SAFETY: host endpoint is joined above; caller supplies the
        // dependent shared owner joins, not a fabricated hardware fence.
        unsafe { self.firmware.retire_after_host_join() }
    }

    /// # Safety
    /// Original BSS/link and WCID/key event producers excluded, and all old
    /// events visible in hardware rings, after dependent owners joined.
    pub(crate) unsafe fn release_after_producer_exclusion(&mut self) -> Result {
        if self.netdev.is_some() {
            return Err(EBUSY);
        }
        // SAFETY: caller supplies exact producer exclusion.
        unsafe { self.firmware.release_after_producer_exclusion() }
    }

    /// Whole-device removal is deliberately separate from a live DEL_INTERFACE.
    /// The PCI entry gate is already closed and the native graph no longer
    /// exists. Only the exact original device retirement authorizes dropping
    /// its firmware identity. Never unregister a still-live endpoint here.
    pub(crate) fn release_device(&mut self, retired: &DeviceRetirement<'_, P>) -> Result {
        if self.netdev.is_some() {
            return Err(EBUSY);
        }
        self.firmware.release_device(retired)
    }
}

impl<P: Frontend, T: Transmit> Drop for Child<P, T> {
    fn drop(&mut self) {
        self.close_host();
        // The firmware owner retains ambiguous retirement and faults the
        // live Port; on unbind the closed binding owns complete retirement.
    }
}

fn dispatch_error(error: Error) -> dispatch::Error {
    dispatch::Error::platform(error.to_errno())
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum CreationPhase {
    Reserved,
    Clean,
    Retained,
    Ready,
    Published,
    Cancelled,
}

/// The original NEW_INTERFACE work receipt. Retain this receipt in the
/// command owner until publication or explicit rollback; failed MCU
/// programming never silently frees a shared identity while a native WCID
/// could still exist. A device-level fault may retain the native prefix
/// without a complete interface Config in the original Port itself.
pub(crate) struct Creation<P: Frontend, T: Transmit> {
    port: Arc<Port<P>>,
    net: Net,
    id: InterfaceId,
    name: [u8; 16],
    socket_owner: Option<Socket>,
    request: Option<NativeInstall>,
    child: Option<Child<P, T>>,
    station: Option<KBox<StationOwner>>,
    phase: CreationPhase,
}

impl<P: Frontend, T: Transmit> Creation<P, T> {
    /// Reserve while Core is locked, from the actual boot-derived profile.
    /// The caller retains the original work credit, including the socket
    /// owner, so a close during external work prevents its publication.
    #[inline(never)]
    pub(crate) fn reserve<I: ProfileSource>(
        registry: &mut Registry<'_, I>,
        wiphy: WiphyId,
        profile: &Published,
        port: Arc<Port<P>>,
        net: Net,
        socket: Socket,
        config: InterfaceConfig<'_>,
    ) -> dispatch::Result<Self> {
        if profile.epoch() != port.epoch() || net.id() != socket.namespace {
            return Err(dispatch::Error::STALE);
        }
        // Only the station interface and one physical radio are presently
        // implemented by this frontend. Never accept ignored role options.
        if config.role != Role::Station
            || config.four_addr == Some(true)
            || config.monitor_flags.is_some()
            || config.mesh_id.is_some()
            || config.radio_mask.is_some_and(|mask| mask & !1 != 0)
        {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        let bytes = config.name.ok_or(dispatch::Error::INVALID)?;
        let mut name = [0; 16];
        if bytes.is_empty() || bytes.len() >= name.len() || bytes.contains(&0) {
            return Err(dispatch::Error::INVALID);
        }
        name.get_mut(..bytes.len())
            .ok_or(dispatch::Error::INVALID)?
            .copy_from_slice(bytes);
        let address =
            registry.unique_interface_address(wiphy, profile.hardware().mac(), config.address)?;
        let id = owners::reserve_interface(
            registry,
            socket,
            wiphy,
            config,
            port.epoch().device,
            address,
        )?;
        let request = match NativeInstall::prepare(registry, net.id(), id, port.epoch()) {
            Ok(request) => request,
            Err(error) => {
                registry.cancel_interface(id)?;
                return Err(dispatch_error(error));
            }
        };
        Ok(Self {
            port,
            net,
            id,
            name,
            socket_owner: config.socket_owner.then_some(socket),
            request: Some(request),
            child: None,
            station: None,
            phase: CreationPhase::Reserved,
        })
    }

    pub(crate) const fn id(&self) -> InterfaceId {
        self.id
    }

    pub(crate) const fn socket_owner(&self) -> Option<Socket> {
        self.socket_owner
    }

    /// The caller holds the original physical parent and work credit.
    /// No Core, RTNL, Port or endpoint locks may span this operation.
    ///
    /// # Safety
    /// The supplied Linux PHY, notifier, TX and admin callbacks are the
    /// actual frontend's owners and remain valid until joined at teardown.
    #[inline(never)]
    pub(crate) unsafe fn execute(
        &mut self,
        notifier: Arc<native_netdev::Notifier>,
        phy: Arc<native_wiphy::Registered>,
        capacity: NonZeroUsize,
        budget: NonZeroUsize,
        timing: wireless_mac80211::mlme::Timing,
        tx: T,
        control: Arc<dyn native_netdev::Control>,
    ) -> Result {
        if self.phase != CreationPhase::Reserved || phy.id() != self.id.wiphy() {
            return Err(EBUSY);
        }
        let request = self.request.take().ok_or(EINVAL)?;
        self.phase = CreationPhase::Retained;
        let mut child = match Child::install(self.port.clone(), request) {
            Ok(child) => child,
            Err(InstallFailure::Clean(error)) => {
                self.phase = CreationPhase::Clean;
                return Err(error);
            }
            Err(InstallFailure::Retained(error, child)) => {
                self.child = child;
                return Err(error);
            }
        };
        child.socket_owner = self.socket_owner;
        self.child = Some(child);
        let child = self.child.as_mut().ok_or(EIO)?;
        let physical = child.firmware().station().ok_or(EIO)?;
        self.station = Some(StationOwner::allocate(
            self.id,
            physical,
            self.net.clone(),
            timing,
        )?);
        let end = self.name.iter().position(|byte| *byte == 0).ok_or(EINVAL)?;
        let name =
            CStr::from_bytes_with_nul(self.name.get(..=end).ok_or(EINVAL)?).map_err(|_| EINVAL)?;
        // SAFETY: private child, exact original registration and parent,
        // outside all owner locks as required by the caller.
        unsafe {
            child.register(
                notifier,
                &self.net,
                phy,
                Host {
                    name,
                    capacity,
                    budget,
                },
                tx,
                control,
            )
        }?;
        self.phase = CreationPhase::Ready;
        Ok(())
    }

    /// Join the actual endpoint and station together under Core. The
    /// original live frontend's reserved child slot must be available and
    /// the work/socket incarnation still accepted by the command owner.
    /// No failing allocation or firmware call follows inventory publication.
    pub(crate) fn publish<I: ProfileSource, R: rf::PolicyProvider>(
        &mut self,
        registry: &mut Registry<'_, I>,
        datapath: &mut Datapath<R>,
    ) -> dispatch::Result<Child<P, T>> {
        if self.phase != CreationPhase::Ready {
            return Err(dispatch::Error::STALE);
        }
        let child = self.child.take().ok_or(dispatch::Error::STALE)?;
        match datapath.publish_station(registry, &child, &mut self.station) {
            Ok(()) => {
                self.phase = CreationPhase::Published;
                Ok(child)
            }
            Err(error) => {
                self.child = Some(child);
                Err(error)
            }
        }
    }

    pub(crate) fn registered_identity(&self) -> dispatch::Result<(NonZeroU32, [u8; 16])> {
        let child = self.child.as_ref().ok_or(dispatch::Error::STALE)?;
        Ok((
            child.ifindex().ok_or(dispatch::Error::STALE)?,
            child.name().ok_or(dispatch::Error::STALE)?,
        ))
    }

    pub(crate) fn host_closed(&self) -> bool {
        self.child.as_ref().is_none_or(Child::host_closed)
    }

    /// Join Linux producers outside Core, including a failed private
    /// registration. No firmware deletion or WCID reuse is implied.
    pub(crate) fn close_host(&mut self) {
        if let Some(child) = self.child.as_mut() {
            child.close_host();
        }
    }

    /// Start deletion of the original unpublished firmware owner. There
    /// are no published MLME/peer/scheduler owners on this path.
    /// Execute outside all owner locks. A prefix without a complete Config
    /// must instead be retired with the original whole-device proof.
    pub(crate) fn retire_private(&mut self) -> Result {
        if !matches!(self.phase, CreationPhase::Retained | CreationPhase::Ready) {
            return Err(EBUSY);
        }
        self.phase = CreationPhase::Retained;
        let child = self.child.as_mut().ok_or(EBUSY)?;
        // SAFETY: unpublished station was never inserted into Datapath;
        // Child::retire joins the exact private host endpoint first.
        unsafe { child.retire() }
    }

    /// # Safety
    /// The exact private interface/BMC deletion has been acknowledged, all
    /// original BSS/link and WCID/key producers excluded, and old events
    /// visible in hardware rings. Call outside owner locks.
    pub(crate) unsafe fn release_private_after_producer_exclusion(&mut self) -> Result {
        if self.phase != CreationPhase::Retained {
            return Err(EBUSY);
        }
        let child = self.child.as_mut().ok_or(EBUSY)?;
        // SAFETY: caller provides original producer exclusion.
        unsafe { child.release_after_producer_exclusion() }?;
        drop(self.child.take());
        drop(self.station.take());
        self.phase = CreationPhase::Clean;
        Ok(())
    }

    /// Release any unpublished owner after exact whole-device retirement.
    /// Host must already be joined. Call outside owner locks.
    pub(crate) fn release_device(&mut self, retired: &DeviceRetirement<'_, P>) -> Result {
        if !retired.matches(&self.port)
            || matches!(
                self.phase,
                CreationPhase::Published | CreationPhase::Cancelled
            )
        {
            return Err(EINVAL);
        }
        if let Some(child) = self.child.as_mut() {
            child.release_device(retired)?;
        }
        drop(self.child.take());
        drop(self.station.take());
        self.request = None;
        self.phase = CreationPhase::Clean;
        Ok(())
    }

    /// No original hardware or host owner survives this private creation.
    pub(crate) fn cancellable(&self) -> bool {
        matches!(self.phase, CreationPhase::Reserved | CreationPhase::Clean)
            && self.child.is_none()
            && self.station.is_none()
    }

    /// Cancel only an unstarted or fully released reservation under Core.
    /// No physical owner is dropped here and ambiguous prefixes are not
    /// treated as successful rollback.
    pub(crate) fn cancel<I: ProfileSource>(
        &mut self,
        registry: &mut Registry<'_, I>,
    ) -> dispatch::Result<()> {
        if !self.cancellable() {
            return Err(dispatch::Error::BUSY);
        }
        registry.cancel_interface(self.id)?;
        self.request = None;
        self.phase = CreationPhase::Cancelled;
        Ok(())
    }
}
