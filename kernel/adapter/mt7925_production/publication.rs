// SPDX-License-Identifier: GPL-2.0-only
//! One original PCI device's private-to-published PHY transaction.

use core::num::NonZeroUsize;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch,
    endpoint::Pause as EndpointPause,
    inventory::{ProfileSource, WiphyId},
    runtime::production::Frontend as SharedFrontend,
};

use super::{
    Binding, DResult, Data, Device, Pump, Tx, Wake,
    lifecycle::{Lifecycle, LifecycleService},
};
use crate::{
    genl::{Net, RequestBuffer},
    mt7925_driver::{DeviceRetirement, Frontend, Port},
    mt7925_netdev::scheduled::{Account, terminal},
    mt7925_wiphy::Published,
    native_netdev,
    netdev::Endpoint,
    production_core::Core,
    production_wiphy::Wiphy,
};

type HostPause<P, I, F, G, S> = (Arc<Endpoint<Tx<P, I, F, G, S>>>, Option<EndpointPause>);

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
    paused_endpoints: KVVec<HostPause<P, I, F, G, S>>,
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
            paused_endpoints: KVVec::new(),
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

    pub(crate) fn begin_pause(&mut self) -> Result {
        if self.closed || !self.published {
            return Err(EBUSY);
        }
        self.wiphy.begin_pause()
    }

    /// Join lifecycle before retaining the original endpoints, then stop
    /// every host producer before joining the shared TX pump. The exact
    /// endpoint receipts survive any later partial failure.
    #[inline(never)]
    pub(crate) fn pause_hosts(&mut self) -> Result {
        self.service
            .as_ref()
            .ok_or(ENODEV)?
            .pause_join()
            .map_err(|error| Error::from_errno(error.linux()))?;
        if !self.paused_endpoints.is_empty() {
            return Err(EBUSY);
        }
        let capacity = self
            .core
            .inspect_retained(self.id(), |frontend, _| {
                Ok::<_, dispatch::Error>((self.project)(frontend)?.configuration.interfaces.get())
            })
            .and_then(core::convert::identity)
            .map_err(|error| Error::from_errno(error.linux()))?;
        // Reserve storage before taking Core. No allocation can occur
        // while projecting the original retained Linux endpoints.
        let mut endpoints = KVVec::with_capacity(capacity, GFP_KERNEL)?;
        self.core
            .inspect_retained(self.id(), |frontend, _| {
                for endpoint in (self.project)(frontend)?.interfaces.sleep_endpoints() {
                    endpoints
                        .push_within_capacity((endpoint, None))
                        .map_err(|_| dispatch::Error::NO_SPACE)?;
                }
                Ok::<_, dispatch::Error>(())
            })
            .and_then(core::convert::identity)
            .map_err(|error| Error::from_errno(error.linux()))?;
        self.paused_endpoints = endpoints;
        for (endpoint, receipt) in self.paused_endpoints.iter_mut() {
            *receipt = Some(endpoint.pause()?);
        }
        for (endpoint, receipt) in self.paused_endpoints.iter() {
            endpoint.join_paused(receipt.ok_or(EIO)?)?;
        }
        Pump::pause_join(&self.pump()?)
    }

    fn pump(&self) -> Result<Arc<Pump<P, I, F, G, S>>> {
        self.core
            .inspect_retained(self.id(), |frontend, _| {
                Ok((self.project)(frontend)?
                    .binding
                    .as_ref()
                    .ok_or(dispatch::Error::STALE)?
                    .pump
                    .clone())
            })
            .and_then(core::convert::identity)
            .map_err(|error: dispatch::Error| Error::from_errno(error.linux()))
    }

    pub(crate) fn finish_pause(&mut self) -> Result {
        self.wiphy.finish_pause()
    }

    pub(crate) fn resume_internal(&mut self) -> Result {
        self.wiphy.resume_internal()
    }

    /// Restore the original producers after native transport wake. A
    /// partially completed rollback retains only outstanding receipts.
    #[inline(never)]
    pub(crate) fn resume_hosts(&mut self) -> Result {
        Pump::resume(&self.pump()?)?;
        for (endpoint, receipt) in self.paused_endpoints.iter_mut() {
            if let Some(pause) = *receipt {
                Endpoint::resume(endpoint, pause)?;
                *receipt = None;
            }
        }
        self.paused_endpoints = KVVec::new();
        LifecycleService::resume(self.service.as_ref().ok_or(ENODEV)?)
            .map_err(|error| Error::from_errno(error.linux()))
    }

    pub(crate) fn unpause(&mut self) -> Result {
        self.wiphy.unpause()
    }

    /// Revoke logical admission and join the exact accepted commands.
    /// The physical caller can now stop independent management/RX/scan
    /// producers before it releases the shared worker binding.
    pub(crate) fn close_admission(&mut self) -> Result {
        if self.closed {
            return Ok(());
        }
        self.wiphy.close()?;
        self.wiphy.join_commands()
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
        self.close_admission()?;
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
        self.paused_endpoints = KVVec::new();
        self.closed = true;
        Ok(())
    }

    /// Join queued CPU packets after host and pump closure, before native
    /// status retirement. Never-visible tracked packets retain their
    /// original status credits; untracked owners drop outside Core.
    #[inline(never)]
    pub(crate) fn drain_software(&self, status: &Arc<terminal::Deferred<S>>) -> Result {
        use crate::production_station::Joined;
        if !self.closed {
            return Err(EBUSY);
        }
        if !self.published {
            return Ok(());
        }
        loop {
            let joined = self
                .core
                .terminal(self.id(), |frontend, registry| {
                    let device = (self.project)(frontend)?;
                    if !registry.wiphy_closing(self.id())
                        || !device.interfaces.hosts_removed()
                        || device.binding.is_some()
                    {
                        return Err(dispatch::Error::BUSY);
                    }
                    device.data.drain_closed_device()
                })
                .and_then(core::convert::identity)
                .map_err(|error| Error::from_errno(error.linux()))?;
            match joined {
                None => return Ok(()),
                Some(Joined::Release(packet)) => drop(packet),
                Some(Joined::Status) => terminal::Deferred::request_status(status),
                Some(Joined::Management(..) | Joined::Fault) => return Err(EIO),
            }
        }
    }

    /// Release every original interface after the PCI fence but before the
    /// cache is removed. This includes retained connection BSS references.
    pub(crate) fn release_interfaces(&mut self, retired: &DeviceRetirement<'_, P>) -> Result {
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
