// SPDX-License-Identifier: GPL-2.0-only
//! Wave7 cold-boot AP country program and original physical RF history.
//! A missing board file leaves discovery closed. The software association
//! with a trusted package is distinct from the original calibration work.

use super::{DResult, Device, Member, Phase, Protocol, Published, Snapshot, commands::Service};
use crate::{
    firmware_blob::Firmware,
    hif_start::Runtime,
    irq_lock::{flush, reschedule},
    monitor_control::now_ms,
    regulatory_control::{NativePolicy, Progress},
    wave7_module::ScanPolicy,
    wave7_services::{ActiveRf, Services},
};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    time::{Delta, delay},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_ath12k::{
    radio_profile::Wave7Rf,
    regulatory_policy::{Environment, Policy, SixGhz, wave7::Profile},
};
use wireless_cfg80211::{
    dispatch::Error as Denied,
    regulatory as rf,
    runtime::regulatory::{CountryDomain, Snapshot as View},
};

fn platform(error: Error) -> Denied {
    Denied::platform(error.to_errno())
}

#[cfg(wireless_redox_wave7_ap)]
fn expected_digest() -> Option<&'static [u8]> {
    unsafe extern "C" {
        static wireless_redox_wave7_rf_hash: [u8; 65];
    }
    // SAFETY: firmware_helper.c links an immutable array of exactly 65
    // bytes in the same permanent module, including a terminating NUL.
    let bytes = unsafe { &wireless_redox_wave7_rf_hash };
    Some(&bytes[..64])
}

#[cfg(not(wireless_redox_wave7_ap))]
fn expected_digest() -> Option<&'static [u8]> {
    None
}

/// Load once, before an active group or radio can borrow the record.
/// Installation is reserved for an independently qualified firmware image.
/// A missing optional record never turns a diagnostic into a transmitter.
pub(super) fn load(services: &Services) -> Result<Option<Profile>> {
    let Some(pin) = expected_digest() else {
        return Ok(None);
    };
    if !cfg!(wireless_redox_cold_boot)
        || cfg!(wireless_redox_live_umac_recovery)
        || cfg!(wireless_redox_live_umac_test)
        || cfg!(wireless_redox_powered_diagnostic)
    {
        return Err(EINVAL);
    }
    let bytes = match Firmware::request_global(c"ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin") {
        Ok(file) => file,
        Err(ENOENT) => return Ok(None),
        Err(error) => return Err(error),
    };
    if !Profile::pins(&crate::wlfw::artifact_digest(bytes.data()), pin) {
        return Err(EACCES);
    }
    let (scope, profile) = if bytes.data().get(4) == Some(&3) {
        (
            "companion",
            Profile::parse_companion(bytes.data(), services.companion_key()),
        )
    } else {
        (
            "integrated",
            Profile::parse(bytes.data(), services.integrated_key()),
        )
    };
    let profile = profile.map_err(|error| {
        pr_err!("Wave7 {} RF profile rejected: {:?}\n", scope, error);
        EINVAL
    })?;
    pr_info!(
        "Wave7 {} RF profile pinned, awaiting country selection\n",
        scope
    );
    Ok(Some(profile))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
    Idle,
    Programming,
    Installed,
    Revoked,
}

/// Only Core may select a domain or install a completed policy.
pub(super) struct Control {
    profile: Profile,
    domain: Option<Snapshot>,
    stage: Stage,
    worker: Arc<Worker>,
}

impl Control {
    pub(super) fn new(profile: Profile, worker: Arc<Worker>, view: View<'_, Snapshot>) -> Self {
        let mut state = Self {
            profile,
            domain: None,
            stage: Stage::Idle,
            worker,
        };
        state.select(&view, Phase::Reserved);
        state
    }

    pub(super) fn installed(&self) -> bool {
        self.stage == Stage::Installed
    }

    pub(super) fn worker(&self) -> Arc<Worker> {
        self.worker.clone()
    }

    pub(super) fn profile(&self) -> Profile {
        self.profile
    }

    pub(super) fn close(&mut self) {
        self.stage = Stage::Revoked;
        self.domain = None;
        *self.worker.open.lock() = false;
    }

    /// The immutable, authenticated regdb has one collection per alpha2.
    /// Repeating the same verified selection does not replace the physical
    /// program. A fixed indoor record establishes the installation
    /// environment independently of transient global indoor hints.
    fn select(&mut self, view: &View<'_, Snapshot>, phase: Phase) -> bool {
        if self.stage == Stage::Revoked {
            return false;
        }
        let eligible = !view.cell_hint
            && view.domain.alpha2() == self.profile.country().alpha2()
            && !(self.profile.environment() == Environment::Indoor
                && view.environment == rf::Environment::Outdoor);
        if !eligible {
            self.domain = None;
            if self.stage != Stage::Idle {
                self.close();
                return true;
            }
        } else if self.domain.is_none() {
            self.domain = Some(view.domain.clone());
            if phase == Phase::Live {
                Worker::kick(&self.worker);
            }
        }
        false
    }

    #[inline(never)]
    fn begin(&mut self, radio: &Published) -> Result<crate::regulatory_control::Input> {
        let domain = self.domain.as_ref().ok_or(ENODEV)?.domain();
        let profile = self.profile;
        let input = radio.scan_input(
            ScanPolicy {
                country: Some(profile.country()),
                channels: &[profile.channel()],
                board: rf::Source::constraints(&[profile.rule()]),
                kernel: rf::HostDomain::Managed(domain.source()),
                dfs_region: domain.dfs_region(),
                firmware: Policy {
                    six_ghz: SixGhz::Disabled,
                    environment: profile.environment(),
                },
                // Static factory qualification, original immutable country
                // database and firmware revision. Replacements invalidate
                // synchronously; none may be carried into another boot.
                expires_ms: u64::MAX,
            },
            |channel, mode| profile.evidence(channel, mode),
        )?;
        self.stage = Stage::Programming;
        Ok(input)
    }

    fn validate(&self, runtime: &Runtime<'_, Protocol>, policy: &NativePolicy) -> DResult<()> {
        if self.stage != Stage::Programming
            || !policy.current(runtime.controller)
            || policy.domain().alpha2() != self.profile.country().alpha2()
        {
            return Err(Denied::STALE);
        }
        let channel = self.profile.channel().channel;
        let def = rf::ChannelDef::new(
            channel,
            rf::Width::Mhz20,
            channel.frequency_khz().ok_or(Denied::INVALID)?,
            None,
            0,
        )
        .map_err(|_| Denied::INVALID)?;
        policy.ap_request(runtime.controller, def, self.profile.ap_phy(), now_ms())?;
        Ok(())
    }
}

impl Device {
    pub(in super::super) fn rf_worker(&self) -> Option<Arc<Worker>> {
        self.regulatory.as_deref().map(Control::worker)
    }

    pub(super) fn select_rf(&mut self, view: &View<'_, Snapshot>, phase: Phase) {
        if let Some(state) = self.regulatory.as_deref_mut()
            && state.select(view, phase)
        {
            self.invalidate_rf();
        }
    }

    /// The HTC ingress owner invalidates the program identity synchronously
    /// before this event reaches us. A different program may never renew a
    /// beacon or data grant on the original boot.
    pub(in super::super) fn rules_changed(&mut self) {
        if let Some(state) = self.regulatory.as_deref_mut()
            && state.stage == Stage::Installed
        {
            let current = self.rf_authority().ok().flatten().is_some_and(|authority| {
                matches!(
                    NativePolicy::current_policy(
                        authority,
                        &self.controller,
                        self.profile.radio(),
                        now_ms()
                    ),
                    Ok(Some(_))
                )
            });
            if !current {
                self.invalidate_rf();
            }
        }
    }

    fn invalidate_rf(&mut self) {
        if let Some(state) = self.regulatory.as_deref_mut() {
            state.close();
        }
        if let Some(data) = self.data.as_deref_mut() {
            data.invalidate_rf();
        }
        self.member.fail();
    }

    #[inline(never)]
    fn program_rf(&mut self, runtime: &Runtime<'_, Protocol>) -> DResult<Next> {
        let state = self.regulatory.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
        match state.stage {
            Stage::Idle if state.domain.is_some() => {
                let input = state.begin(&self.profile).map_err(|error| {
                    pr_err!("Wave7 country and board intersection failed: {:?}\n", error);
                    platform(error)
                })?;
                self.firmware.replace(runtime, input).map_err(platform)?;
                let scope = if state.profile.rf() == Wave7Rf::External5 {
                    "companion"
                } else {
                    "integrated"
                };
                pr_info!("Wave7 {} RF country program queued\n", scope);
            }
            Stage::Programming => (),
            _ => return Ok(Next::Idle),
        }
        match self.firmware.advance(runtime).map_err(platform)? {
            Progress::Blocked => Ok(Next::Retry(true)),
            Progress::Retry(ms) => Ok(Next::Retry(ms != 0)),
            Progress::Ready => {
                let policy = self
                    .firmware
                    .native_policy(runtime)
                    .map_err(platform)?
                    .ok_or(Denied::STALE)?;
                state.validate(runtime, &policy).inspect_err(|error| {
                    pr_err!("Wave7 firmware AP grant rejected: {:?}\n", error);
                })?;
                Ok(Next::Install(policy))
            }
        }
    }
}

enum Next {
    Idle,
    Retry(bool),
    Install(NativePolicy),
}

#[pin_data]
pub(crate) struct Worker {
    service: Arc<Service>,
    member: Arc<Member>,
    profile: Profile,
    #[pin]
    open: Mutex<bool>,
    // Own the exact physical history across the out-of-lock acquisition
    // and final installation. A failed return remains here for teardown.
    #[pin]
    retained: Mutex<Option<KBox<ActiveRf<NativePolicy>>>>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl HasDelayedWork<Worker> for Worker { self.work }
}

impl Worker {
    pub(super) fn allocate(
        service: Arc<Service>,
        member: Arc<Member>,
        profile: Profile,
    ) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                service, member, profile,
                open <- kernel::new_mutex!(true, "wave7-rf-admission"),
                retained <- kernel::new_mutex!(None, "wave7-rf-history"),
                work <- DelayedWork::new(kernel::c_str!("wave7-rf"),
                    kernel::static_lock_class!(), kernel::c_str!("wave7-rf-delay"),
                    kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    pub(super) fn kick(this: &Arc<Self>) {
        let open = this.open.lock();
        if *open {
            reschedule(this.clone(), 0);
        }
    }

    fn return_uninstalled(&self) -> Result {
        let mut retained = self.retained.lock();
        if let Some(active) = retained.as_deref_mut() {
            active.owner()?.1.close(now_ms()).map_err(|_| EIO)?;
            super::finish_rf(active)?;
            *retained = None;
        }
        Ok(())
    }

    pub(crate) fn close_join(this: &Arc<Self>) -> Result {
        *this.open.lock() = false;
        flush(&this.work);
        this.return_uninstalled()
    }

    #[inline(never)]
    fn install(&self, policy: NativePolicy) -> DResult<()> {
        if policy.domain().channels().len() != 1
            || policy.domain().channels()[0].channel != self.profile.channel().channel
            || policy.domain().channels()[0].radar
            || policy.domain().channels()[0].passive
        {
            return Err(Denied::PERMISSION);
        }
        let mut retained = self.retained.lock();
        if retained.is_some() {
            return Err(Denied::BUSY);
        }
        let view = rf::PolicyProvider::policy(&policy);
        let mut possible_dfs = KVVec::new();
        for channel in self
            .profile
            .history_candidates(view.kernel.source(), view.firmware)
        {
            possible_dfs
                .push(channel, GFP_KERNEL)
                .map_err(|_| Denied::NO_MEMORY)?;
        }
        // No HIF, WLFW, shared Core or RF lock spans journal access.
        let active = self
            .member
            .physical()
            .activate(policy, possible_dfs.as_slice(), 1_800_000, (1, 1))
            .map_err(|(error, _)| platform(error))?;
        *retained = Some(active);
        self.service.run(|runtime, device, registry| {
            let state = device.regulatory.as_deref_mut().ok_or(Denied::STALE)?;
            let authority = retained
                .as_ref()
                .ok_or(Denied::STALE)?
                .authority()
                .map_err(platform)?;
            let policy = NativePolicy::current_policy(
                authority,
                runtime.controller,
                device.profile.radio(),
                now_ms(),
            )?
            .ok_or(Denied::STALE)?;
            state.validate(runtime, policy)?;
            device
                .data
                .as_deref_mut()
                .ok_or(Denied::NO_DEVICE)?
                .install_rf(&mut retained)?;
            state.stage = Stage::Installed;
            registry.discovery_changed();
            pr_info!(
                "Wave7 verified AP channel program installed: boot={:?} country={:?}\n",
                self.member.boot(),
                state.profile.country().alpha2()
            );
            Ok(())
        })
    }

    #[inline(never)]
    fn drive(&self) -> DResult<()> {
        let deadline = now_ms().saturating_add(10_000);
        while *self.open.lock() && self.member.open() {
            if now_ms() >= deadline {
                return Err(platform(ETIMEDOUT));
            }
            match self
                .service
                .run(|runtime, device, _| device.program_rf(runtime))?
            {
                Next::Idle => return Ok(()),
                Next::Retry(false) => continue,
                Next::Retry(true) => delay::fsleep(Delta::from_millis(1)),
                Next::Install(policy) => return self.install(policy),
            }
        }
        Ok(())
    }
}

impl WorkItem for Worker {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        if let Err(error) = this.drive() {
            pr_err!(
                "Wave7 RF program stopped: {:?} {:?}\n",
                this.member.boot(),
                error
            );
            if let Err(reason) = this.return_uninstalled() {
                pr_err!("Wave7 retained RF history return deferred: {:?}\n", reason);
            }
            if this.member.open() {
                this.member.fail();
            }
        }
    }
}
