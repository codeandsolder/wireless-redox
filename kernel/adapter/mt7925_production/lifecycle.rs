// SPDX-License-Identifier: GPL-2.0-only
//! Actual host removal and exact post-PCI-fence interface retirement.

use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_cfg80211::{
    dispatch,
    inventory::{ProfileSource, WiphyId},
    runtime::work::{Gate, Schedule},
};

use super::{DResult, Device, Tx, Wake};
use crate::{
    irq_lock::{flush, reschedule},
    mt7925_driver::{DeviceRetirement, Frontend},
    mt7925_netdev::scheduled::{Account, terminal},
    production_core::Core,
    production_owners::{Cleanup, Interfaces},
};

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

    // Materializing a native Cleanup receipt and joining the previous
    // station each need nontrivial scratch. Keep those moves in separate
    // frames, and retain the original receipt in the service across retries.
    #[inline(never)]
    fn prepare_host(&mut self) -> DResult<()> {
        let next = self.core.terminal(self.id, |frontend, _| {
            let device = (self.project)(frontend)?;
            device
                .interfaces
                .next_host_cleanup()?
                .map(|id| device.interfaces.take_host_cleanup(id))
                .transpose()
        })??;
        self.host = next;
        Ok(())
    }

    #[inline(never)]
    fn prepare_retirement(
        &mut self,
        id: wireless_cfg80211::inventory::InterfaceId,
        retired: &DeviceRetirement<'_, P>,
    ) -> DResult<()> {
        // Release original cache holds before removing the station
        // or its inventory. Return secure buffers outside Core.
        let released = self.core.terminal(self.id, |frontend, registry| {
            let device = (self.project)(frontend)?;
            if device.interfaces.has_published_station(id)? {
                device.release_connection_after_device(registry, id, retired)
            } else {
                Ok(None)
            }
        })??;
        drop(released);
        self.physical = Some(self.core.terminal(self.id, |frontend, _| {
            let device = (self.project)(frontend)?;
            let scan_drained = device.scan_drained(id);
            device.interfaces.take_device_retirement(id, scan_drained)
        })??);
        Ok(())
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
                self.prepare_host()?;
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
                        .finish_private(registry, &mut self.host)
                        .map(Some)
                } else {
                    let id = self.host.as_ref().ok_or(dispatch::Error::STALE)?.id();
                    let scan_drained = device.scan_drained(id);
                    device.interfaces.join_host_cleanup(
                        registry,
                        &device.data,
                        &mut self.host,
                        scan_drained,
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
                let next = self.core.terminal(self.id, |frontend, _| {
                    let device = (self.project)(frontend)?;
                    if !device.interfaces.hosts_removed() {
                        return Err(dispatch::Error::BUSY);
                    }
                    Ok(device.interfaces.cleanup_candidates().next())
                })??;
                let Some(id) = next else { return Ok(()) };
                self.prepare_retirement(id, retired)?;
            }
            let Some(work) = self.physical.as_mut() else {
                return Ok(());
            };
            Interfaces::release_device(work, retired)
                .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
            let station = self.core.terminal(self.id, |frontend, registry| {
                let device = (self.project)(frontend)?;
                device.interfaces.finish_device_retirement(
                    registry,
                    &mut device.data,
                    &mut self.physical,
                )
            })??;
            // Both the original child and native station have retired.
            // Their final destruction is outside Core.
            drop(station);
            drop(self.physical.take());
        }
    }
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
    gate: Mutex<Gate>,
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
                gate <- kernel::new_mutex!(Gate::new(), "mt7925-lifecycle-wake"),
                work <- DelayedWork::new(
                    kernel::c_str!("mt7925-lifecycle-work"), kernel::static_lock_class!(),
                    kernel::c_str!("mt7925-lifecycle-timer"), kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    /// Reversibly stop and join the original scheduled worker. The caller
    /// must not hold any lock acquired by its callback.
    pub(crate) fn pause_join(&self) -> DResult<()> {
        if !self.gate.lock().pause() {
            return Err(dispatch::Error::BUSY);
        }
        flush(&self.work);
        if !self.gate.lock().joined() {
            return Err(dispatch::Error::BUSY);
        }
        Ok(())
    }

    /// Reevaluate retained work immediately after a joined pause.
    pub(crate) fn resume(this: &Arc<Self>) -> DResult<()> {
        let mut gate = this.gate.lock();
        if gate.resume().map_err(|_| dispatch::Error::BUSY)? == Schedule::Immediate {
            reschedule(this.clone(), 0);
        }
        Ok(())
    }

    /// The physical owner calls after logical closure and joining every
    /// accepted command, outside Port/RTNL/Core and the worker itself.
    /// A private registration never admitted interface work.
    pub(crate) fn seal_join(&self, published: bool) -> DResult<()> {
        self.gate.lock().seal();
        flush(&self.work);
        if !self.gate.lock().joined() {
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
            if !gate.sealed() || !gate.joined() {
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
        if gate.request(false) == Schedule::Immediate {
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
            if !gate.begin() {
                return;
            }
        }
        if let Err(error) = this.lifecycle.lock().close_hosts()
            && error != dispatch::Error::BUSY
        {
            pr_err!("wireless-redox MT7925 host lifecycle retained an owner\n");
        }
        let mut gate = this.gate.lock();
        if gate.finish(false) == Schedule::Immediate {
            reschedule(this.clone(), 0);
        }
    }
}
