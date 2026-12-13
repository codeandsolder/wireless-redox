// SPDX-License-Identifier: GPL-2.0-only
//! One native WLFW capability barrier for the original physical inventory.
//! Callback wakeup never acquires the per-device process mutex. Publication
//! uses the lower group lock; upper runtime passes use a separate gate.

use super::{datapath_group, peer_group};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_ath12k::{
    firmware_boot::{self, Boot, HostSettings},
    platform_lifecycle::{
        Admission, DevicesDrained, GroupDrained, Inventory, MAX_DEVICES, RuntimeRecovery,
    },
    qmi_group::{self, Member, Status},
    qmi_session::{Identity, Ticket},
    transport::BootIdentity,
};

/// Only queue the original process worker; never take its state mutex.
pub(super) trait Kick: Send + Sync {
    fn kick(&self);
}

struct State {
    native: qmi_group::Group,
    datapath: KBox<datapath_group::Group>,
    workers: [Option<Arc<dyn Kick>>; MAX_DEVICES],
    reporter: Option<BootIdentity>,
    activated: bool,
}

impl State {
    fn wake_all(&self) {
        for worker in self.workers.iter().flatten() {
            worker.kick();
        }
    }
}

#[pin_data]
struct Shared {
    inventory: Inventory,
    admission: Arc<Admission>,
    #[pin]
    runtime: Mutex<RuntimeRecovery>,
    #[pin]
    state: Mutex<State>,
}

/// Group boot authority retained across all discovery callbacks and recovery.
#[derive(Clone)]
pub(crate) struct Group(Arc<Shared>);

impl Group {
    pub(crate) fn new(
        id: u8,
        inventory: &Inventory,
        members: &[Member],
        test_mode: bool,
        peers: &peer_group::Group,
        admission: Arc<Admission>,
    ) -> Result<Self> {
        let native =
            qmi_group::Group::new(id, inventory, members, test_mode).map_err(|_| EINVAL)?;
        let datapath = datapath_group::Group::new(inventory, peers, admission.clone())?;
        Ok(Self(Arc::pin_init(
            pin_init!(Shared {
                inventory: *inventory,
                admission,
                runtime <- kernel::new_mutex!(RuntimeRecovery::Open, "ath12k-wlfw-runtime"),
                state <- kernel::new_mutex!(State {
                    native, datapath, workers: core::array::from_fn(|_| None), reporter: None, activated: false,
                }, "ath12k-wlfw-group"),
            }),
            GFP_KERNEL,
        )?))
    }

    pub(super) fn inventory(&self) -> &Inventory {
        &self.0.inventory
    }

    /// Shared atomic gate covering root faults, WLFW publication, HTC
    /// and every radio's datapath. Available before any rings are armed.
    pub(super) fn admission(&self) -> &Arc<Admission> {
        &self.0.admission
    }

    pub(super) fn same_group(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(super) fn uses_peers(&self, peers: &peer_group::Group) -> bool {
        self.0.state.lock().datapath.uses_peers(peers)
    }

    pub(super) fn uses_pools(&self, radio: &impl Fn(&Arc<super::datapath::Pools>) -> bool) -> bool {
        self.0.state.lock().datapath.pools().is_some_and(radio)
    }

    pub(super) fn drain_datapath(&self, proof: &DevicesDrained<'_>) -> Result {
        let mut state = self.0.state.lock();
        if state.native.status() != Status::Invalidated
            || state.workers.iter().any(Option::is_some)
            || !state.datapath.joined()
        {
            return Err(EBUSY);
        }
        state.datapath.drain(proof)
    }

    pub(super) fn release_datapath(&self, proof: &GroupDrained<'_>) -> Result {
        let mut state = self.0.state.lock();
        if state.native.status() != Status::Invalidated || state.workers.iter().any(Option::is_some)
        {
            return Err(EBUSY);
        }
        state.datapath.release(proof)
    }

    pub(super) fn attach(&self, boot: BootIdentity, worker: Arc<dyn Kick>) -> Result {
        let slot = usize::from(self.inventory().device_index(boot).ok_or(EINVAL)?);
        let mut state = self.0.state.lock();
        if state.native.status() != Status::Collecting || state.workers[slot].is_some() {
            return Err(EBUSY);
        }
        state.workers[slot] = Some(worker);
        Ok(())
    }

    pub(super) fn check_image(&self, boot: BootIdentity, mlo: Option<bool>) -> Result {
        self.0
            .state
            .lock()
            .native
            .check_image(boot, mlo)
            .map_err(|_| EINVAL)
    }

    pub(super) fn connect(&self, origin: Identity) -> core::result::Result<(), qmi_group::Error> {
        self.0.state.lock().native.connect(origin)
    }

    /// The last successful observation seals the complete capability
    /// intersection and wakes earlier members without blocking their workers.
    pub(super) fn prepare_host<B: AsRef<[u8]>>(
        &self,
        boot: &mut Boot<B>,
        settings: HostSettings<'_>,
        output: &mut [u8],
    ) -> core::result::Result<Option<(Ticket, usize)>, firmware_boot::Error> {
        let mut state = self.0.state.lock();
        if state.native.status() == Status::Collecting {
            boot.observe_group(&mut state.native)?;
            match state.native.seal() {
                Ok(()) => (),
                Err(qmi_group::Error::Incomplete) => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
        // Sealing the QMI intersection does not itself configure the
        // physical MLO barrier. Never publish host capabilities after a
        // failed derivation, including on a later member's callback.
        if !state.datapath.mlo_configured() {
            let group = state.native.mlo_startup()?;
            state.datapath.configure_mlo(group)?;
            state.wake_all();
        }
        boot.prepare_host(&state.native, settings, output).map(Some)
    }

    pub(super) fn mode(&self) -> wireless_ath12k::qmi_wlan::OperatingMode {
        use wireless_ath12k::qmi_wlan::OperatingMode;
        if self.0.state.lock().native.test_mode() {
            OperatingMode::FactoryTest
        } else {
            OperatingMode::Normal
        }
    }

    pub(super) fn active(&self) -> bool {
        self.0.admission.is_open() && self.0.state.lock().native.status() != Status::Invalidated
    }

    /// Publish only the service lookup, not a firmware command. All
    /// original sockets are installed before any ingress is enabled.
    pub(super) fn lookup<R>(&self, boot: BootIdentity, send: impl FnOnce() -> R) -> Result<R> {
        let state = self.0.state.lock();
        let _activity = self.0.admission.enter().map_err(|_| ENODEV)?;
        if state.activated
            || state.native.status() != Status::Collecting
            || !self.inventory().contains(boot)
        {
            return Err(ENODEV);
        }
        Ok(send())
    }

    /// First irreversible firmware boot attempt. A shared root may expose
    /// both services during that call, so enable the complete group before
    /// calling remoteproc, not after its synchronous return.
    pub(super) fn activate(&self) -> Result {
        let mut state = self.0.state.lock();
        let _activity = self.0.admission.enter().map_err(|_| ENODEV)?;
        if state.activated
            || state.native.status() != Status::Collecting
            || self
                .inventory()
                .boots()
                .iter()
                .zip(&state.workers)
                .any(|(boot, worker)| boot.is_some() != worker.is_some())
        {
            return Err(EBUSY);
        }
        state.activated = true;
        state.wake_all();
        Ok(())
    }

    pub(super) fn activated(&self) -> bool {
        self.0.state.lock().activated
    }

    /// Hold group admission through the actual nonblocking socket send.
    /// No new command can be published after the group is invalidated.
    pub(super) fn publish<R, E>(
        &self,
        boot: BootIdentity,
        send: impl FnOnce() -> core::result::Result<R, E>,
    ) -> Result<core::result::Result<R, E>> {
        self.startup(boot, |_, _| send())
    }

    /// Retain the same group publication gate across actual datapath
    /// allocation, cookie publication and control-lane advancement.
    pub(super) fn startup<R, E>(
        &self,
        boot: BootIdentity,
        operation: impl FnOnce(&mut datapath_group::Group, bool) -> core::result::Result<R, E>,
    ) -> Result<core::result::Result<R, E>> {
        let mut state = self.0.state.lock();
        let _activity = self.0.admission.enter().map_err(|_| ENODEV)?;
        if !state.activated
            || state.native.status() == Status::Invalidated
            || !self.inventory().contains(boot)
        {
            return Err(ENODEV);
        }
        let milestones = state.datapath.milestones();
        let test_mode = state.native.test_mode();
        let result = operation(&mut state.datapath, test_mode);
        // Fault and new publication remain mutually exclusive.
        if result.is_err() && state.native.invalidate(boot) == Ok(true) {
            self.0.admission.close();
            state.datapath.close();
            state.reporter = Some(boot);
            state.wake_all();
        } else if state.datapath.milestones() != milestones {
            // The final member wakes earlier members at both barriers.
            state.wake_all();
        }
        Ok(result)
    }

    /// Ordinary upper publication shares the runtime mutex, but skips
    /// its pass during recovery rather than failing the original boot.
    pub(super) fn runtime<R, E>(
        &self,
        boot: BootIdentity,
        operation: impl FnOnce() -> core::result::Result<R, E>,
    ) -> Result<core::result::Result<Option<R>, E>> {
        self.recovery_runtime(boot, |gate| {
            if gate.open() {
                operation().map(Some)
            } else {
                Ok(None)
            }
        })
    }

    /// The original recovery path retains the terminal group admission
    /// and the same runtime mutex even while ordinary upper passes pause.
    /// No lower datapath mutex is held across host operations.
    pub(super) fn recovery_runtime<R, E>(
        &self,
        boot: BootIdentity,
        operation: impl FnOnce(&mut RuntimeRecovery) -> core::result::Result<R, E>,
    ) -> Result<core::result::Result<R, E>> {
        let mut serial = self.0.runtime.lock();
        let was_open = serial.open();
        let _activity = self.0.admission.enter().map_err(|_| ENODEV)?;
        {
            let state = self.0.state.lock();
            if !state.activated
                || state.native.status() != Status::Ready
                || !self.inventory().contains(boot)
                || state.datapath.runtime_stage() != wireless_ath12k::runtime_start::Stage::Enabled
            {
                return Err(ENODEV);
            }
        }
        let result = operation(&mut serial);
        if result.is_err() {
            let mut state = self.0.state.lock();
            if state.native.invalidate(boot) == Ok(true) {
                self.0.admission.close();
                state.datapath.close();
                state.reporter = Some(boot);
                state.wake_all();
            }
        } else if !was_open && serial.open() {
            // Both firmware final ACKs have cleared. Restart skipped upper
            // passes even if no new QRTR/CE event arrived.
            self.0.state.lock().wake_all();
        }
        Ok(result)
    }

    /// Invalidate before any new member can publish and wake all other
    /// services. The first failing member owns the sole recovery report.
    pub(super) fn fail(&self, boot: BootIdentity) -> bool {
        let mut state = self.0.state.lock();
        if state.native.invalidate(boot) == Ok(true) {
            self.0.admission.close();
            state.datapath.close();
            state.reporter = Some(boot);
            state.wake_all();
        }
        if state.reporter == Some(boot) {
            state.reporter = None;
            true
        } else {
            false
        }
    }

    pub(super) fn close(&self) {
        self.0.admission.close();
        // Wait for in-flight upper passes without holding the lower state.
        let _serial = self.0.runtime.lock();
        let mut state = self.0.state.lock();
        state.datapath.close();
        if let Some(boot) = self.inventory().boots().iter().flatten().next()
            && state.native.invalidate(*boot) == Ok(true)
        {
            state.wake_all();
        }
    }

    pub(super) fn detach(&self, boot: BootIdentity) {
        self.close();
        if let Some(slot) = self.inventory().device_index(boot) {
            let removed = self.0.state.lock().workers[usize::from(slot)].take();
            drop(removed);
        }
    }

    pub(super) fn joined(&self) -> bool {
        let state = self.0.state.lock();
        self.0.admission.drained()
            && state.native.status() == Status::Invalidated
            && state.workers.iter().all(Option::is_none)
            && state.datapath.joined()
    }
}
