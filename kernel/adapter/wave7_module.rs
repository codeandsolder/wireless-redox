// SPDX-License-Identifier: GPL-2.0-only
//! Native Wave7 composition. The physical boot owns the firmware identity,
//! the shared Core owns the userspace identity, and recovery owns the proof
//! that allows these owners to be retired. No legacy cfg80211 registration.

use core::{num::NonZeroU64, pin::Pin, ptr::NonNull};
use kernel::{
    driver,
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_ath12k::{
    platform_group::Binding,
    platform_lifecycle::{Admission, DevicesDrained, Inventory as BootInventory, MAX_DEVICES},
    radio_profile::{BandProfile, BootBands},
    transport::BootIdentity,
};
use wireless_cfg80211::{
    dispatch::{
        self,
        replies::{self, Frequency, FrequencyFlags as Flags},
    },
    inventory::{
        FrequencyRange, ProfileSource, Radio, WiphyId,
        capability::{Combination, Common, Role},
    },
    nl80211::uapi as u,
    runtime::production::{Frontend, GlobalControl, PrivateRegulatory, WiphyReport},
};

use super::{
    ath12k_production, family,
    genl::{self, RequestBuffer},
    hif_start, htc,
    production_core::{self, Core, DeviceRegistration, Execute, native_wiphy},
    regulatory_control::NativePolicy,
    streaming::DeviceRef,
    wave7_services::Services,
    wireless_core::Rf,
};

#[path = "wiphy_report.rs"]
mod report;

struct Hardware {
    binding: Binding,
    parent: DeviceRef,
    mac: [u8; 6],
    bands: KBox<BootBands>,
    ranges: KVVec<FrequencyRange>,
}

/// The original firmware-derived profile, retained by both the physical
/// frontend and the shared inventory. Physical capabilities never confer
/// permission to transmit or establish that a host operation is implemented.
#[derive(Clone)]
pub(crate) struct Published(Arc<Inventory>);

struct Inventory {
    hardware: Hardware,
    radio_id: NonZeroU64,
    common: Common,
    combinations: KVVec<Combination>,
    report: report::Report,
}

impl Hardware {
    #[inline(never)]
    fn capture<P: htc::Protocol>(
        binding: Binding,
        hif: &hif_start::Owner<P>,
        allow_eht: bool,
    ) -> Result<Self> {
        if binding.boot != hif.boot() {
            return Err(EINVAL);
        }
        let parent = hif.parent()?;
        // Obtain the acknowledged firmware identity under its original
        // HIF lock. Never register Linux objects while holding that lock.
        let (mac, bands) = hif
            .with_runtime(|runtime| Self::capture_bands(binding, runtime.controller, allow_eht))?;
        let mut ranges = KVVec::new();
        for (low, high) in bands.spectral_ranges() {
            ranges.push(FrequencyRange { low, high }, GFP_KERNEL)?;
        }
        Ok(Self {
            binding,
            parent,
            mac,
            bands,
            ranges,
        })
    }

    // Keep large immutable firmware records and band construction in
    // separate frames; only the final owned band allocation escapes.
    #[inline(never)]
    fn capture_bands<P: htc::Protocol>(
        binding: Binding,
        controller: &htc::Controller<P>,
        allow_eht: bool,
    ) -> Result<([u8; 6], KBox<BootBands>)> {
        let (radio, physical, mac) = Self::ready_identity(binding, controller)?;
        let caps = controller
            .phy_capabilities()
            .map_err(|_| EIO)?
            .ok_or(ENODEV)?;
        if caps.boot != binding.boot || caps.radio != physical {
            return Err(EINVAL);
        }
        let bands = Self::allocate_bands(&caps, binding.rf.band(), allow_eht)?;
        if bands.radio() != radio {
            return Err(EINVAL);
        }
        Ok((mac, bands))
    }

    #[inline(never)]
    fn ready_identity<P: htc::Protocol>(
        binding: Binding,
        controller: &htc::Controller<P>,
    ) -> Result<(
        wireless_ath12k::transport::Radio,
        wireless_ath12k::wmi_init::Radio,
        [u8; 6],
    )> {
        let ready = controller.radio_ready().map_err(|_| EIO)?.ok_or(ENODEV)?;
        let mac = ready.mac();
        if ready.radio().boot != binding.boot
            || ready.plan().chip() != binding.rf.chip()
            || mac == [0; 6]
            || mac[0] & 1 != 0
        {
            return Err(EINVAL);
        }
        Ok((ready.radio(), ready.plan().radio(), mac))
    }

    #[inline(never)]
    fn allocate_bands(
        caps: &wireless_ath12k::wmi_init::Capabilities,
        band: wireless_ieee80211::channel::Band,
        allow_eht: bool,
    ) -> Result<KBox<BootBands>> {
        let allocation = KBox::new_uninit(GFP_KERNEL)?;
        let bands = BootBands::new(caps, allow_eht, &[band]).map_err(|_| EINVAL)?;
        Ok(allocation.write(bands))
    }
}

/// Inputs to the original native radio's firmware country transaction.
pub(crate) struct ScanPolicy<'a> {
    /// Explicit user country request, or None for the original boot domain.
    pub country: Option<wireless_ath12k::wmi_regulatory::Country>,
    pub channels: &'a [wireless_cfg80211::regulatory::RadioChannel],
    pub board: wireless_cfg80211::regulatory::Source<'a>,
    pub firmware: wireless_ath12k::regulatory_policy::Policy,
    pub expires_ms: u64,
}

impl Published {
    /// Separate physical radios at initial qualification. The supplied
    /// Common is the actual host implementation's capability intersection.
    /// No role, concurrency, or MLO bit is derived from WMI service bits.
    #[inline(never)]
    pub(crate) fn capture<P: htc::Protocol>(
        binding: Binding,
        radio_id: NonZeroU64,
        hif: &hif_start::Owner<P>,
        allow_eht: bool,
        common: Common,
        combinations: &[Combination],
    ) -> Result<Self> {
        let physical_roles =
            Role::Station.bit() | Role::Ap.bit() | Role::Mesh.bit() | Role::Monitor.bit();
        if common.roles & !physical_roles != 0
            || !common.valid()
            || common.mlo_roles != 0
            || common.max_links != 1
            || combinations
                .iter()
                .any(|c| !c.valid(common.roles, 0, false))
        {
            return Err(EINVAL);
        }
        let hardware = Hardware::capture(binding, hif, allow_eht)?;
        let mut owned = KVVec::with_capacity(combinations.len(), GFP_KERNEL)?;
        owned.extend_from_slice(combinations, GFP_KERNEL)?;
        let report = prepare_report(&hardware.bands, common.roles)?;
        Ok(Self(Arc::new(
            Inventory {
                hardware,
                radio_id,
                common,
                combinations: owned,
                report,
            },
            GFP_KERNEL,
        )?))
    }

    /// Borrow native discovery from the actual original RF authority.
    /// The same current program supplies private GET_REG and every channel
    /// row. An expired or replaced firmware program leaves the PHY inventory
    /// visible but closed. Never accept separately supplied live rows.
    pub(crate) fn with_report<P: htc::Protocol, R>(
        &self,
        authority: Option<&Rf<NativePolicy>>,
        controller: &htc::Controller<P>,
        consume: impl FnOnce(WiphyReport<'_>) -> dispatch::Result<R>,
    ) -> dispatch::Result<R> {
        let now = super::monitor_control::now_ms();
        let Some(authority) = authority else {
            return self.0.report.with(None, consume);
        };
        if NativePolicy::current_policy(authority, controller, self.radio(), now)?.is_none() {
            return self.0.report.with(None, consume);
        }
        let mut rows = KVVec::new();
        for profile in self.bands() {
            let flags = closed_flags(profile);
            let mut band = KVVec::new();
            for channel in profile.channels() {
                let closed =
                    closed_frequency(channel, flags).map_err(|_| dispatch::Error::INVALID)?;
                let row = NativePolicy::frequency(authority, channel, closed, now)?;
                band.push(row, GFP_KERNEL)
                    .map_err(|_| dispatch::Error::NO_MEMORY)?;
            }
            rows.push(band, GFP_KERNEL)
                .map_err(|_| dispatch::Error::NO_MEMORY)?;
        }
        // A firmware event can supersede the immutable list while this
        // projection is allocated, even under the shared Core lock.
        let current = NativePolicy::current_policy(
            authority,
            controller,
            self.radio(),
            super::monitor_control::now_ms(),
        )?
        .is_some();
        self.0
            .report
            .with(current.then_some(rows.as_slice()), consume)
    }

    /// Hardware discovery before the original RF authority has been
    /// installed. Every frequency remains closed; no power grant follows
    /// from a successful firmware capability query.
    pub(crate) fn with_closed_report<R>(
        &self,
        consume: impl FnOnce(WiphyReport<'_>) -> dispatch::Result<R>,
    ) -> dispatch::Result<R> {
        self.0.report.with(None, consume)
    }

    /// Private self-managed domain from the same authority as GET_WIPHY.
    pub(crate) fn private_regulatory<'a, P: htc::Protocol>(
        &self,
        authority: Option<&'a Rf<NativePolicy>>,
        controller: &htc::Controller<P>,
        wiphy: WiphyId,
    ) -> dispatch::Result<PrivateRegulatory<'a>> {
        let Some(authority) = authority else {
            return Ok(PrivateRegulatory::SelfManagedUnavailable);
        };
        let policy = NativePolicy::current_policy(
            authority,
            controller,
            self.radio(),
            super::monitor_control::now_ms(),
        )?;
        Ok(
            policy.map_or(PrivateRegulatory::SelfManagedUnavailable, |p| {
                PrivateRegulatory::Private(p.domain().report(wiphy))
            }),
        )
    }

    pub(crate) fn boot(&self) -> BootIdentity {
        self.0.hardware.binding.boot
    }

    pub(crate) fn radio_id(&self) -> NonZeroU64 {
        self.0.radio_id
    }

    pub(crate) fn mac(&self) -> [u8; 6] {
        self.0.hardware.mac
    }

    pub(crate) fn bands(&self) -> impl Iterator<Item = &BandProfile> {
        self.0.hardware.bands.bands()
    }

    /// Prepare a native scan list from actual board limits. Wave7 is
    /// firmware self-managed: the global regdb report is not its domain.
    /// The original firmware country transaction selects the radio rules.
    pub(crate) fn scan_input(
        &self,
        input: ScanPolicy<'_>,
        power: impl FnMut(
            wireless_ieee80211::channel::Channel,
            wireless_ath12k::wmi_regulatory::Modulation,
        ) -> Option<wireless_cfg80211::regulatory::PowerEvidence>,
    ) -> Result<super::regulatory_control::Input> {
        use wireless_ath12k::regulatory_policy::Environment;
        use wireless_cfg80211::regulatory as rf;
        let host = rf::HostScanPolicy {
            channels: input.channels,
            kernel: rf::HostDomain::SelfManaged,
            board: input.board,
            environment: match input.firmware.environment {
                Environment::Unknown => rf::Environment::Unknown,
                Environment::Indoor => rf::Environment::Indoor,
                Environment::Outdoor => rf::Environment::Outdoor,
            },
            dfs_region: rf::DfsRegion::Unset,
        };
        super::regulatory_control::Input::native(
            &self.0.hardware.bands,
            host,
            input.country,
            input.firmware,
            input.expires_ms,
            power,
        )
    }

    pub(crate) fn radio(&self) -> wireless_ath12k::transport::Radio {
        self.0.hardware.bands.radio()
    }
}

/// Keep presentation independent of regulatory authority and use the same
/// owned nested report storage as the MT7925 frontend.
fn prepare_report(bands: &BootBands, roles: u16) -> Result<report::Report> {
    let mut rows = KVVec::new();
    for band in bands.bands() {
        rows.push(prepare_band(band, roles)?, GFP_KERNEL)?;
    }
    Ok(report::Report::new(rows))
}

fn closed_flags(profile: &BandProfile) -> Flags {
    let mut flags = Flags::DISABLED;
    if !profile.supports_width(40) {
        flags = flags.union(Flags::NO_HT40_MINUS).union(Flags::NO_HT40_PLUS);
    }
    for (width, flag) in [
        (80, Flags::NO_80),
        (160, Flags::NO_160),
        (320, Flags::NO_320),
    ] {
        if !profile.supports_width(width) {
            flags = flags.union(flag);
        }
    }
    if profile.he.is_none() {
        flags = flags.union(Flags::NO_HE);
    }
    if profile.eht.is_none() {
        flags = flags.union(Flags::NO_EHT);
    }
    flags
}

fn closed_frequency(
    channel: wireless_ieee80211::channel::Channel,
    flags: Flags,
) -> Result<Frequency> {
    Ok(Frequency {
        khz: channel.frequency_khz().ok_or(EINVAL)?,
        power: 0,
        flags,
        psd_dbm_mhz: None,
        dfs_state: None,
        cac_ms: None,
    })
}

#[inline(never)]
fn prepare_band(profile: &BandProfile, roles: u16) -> Result<report::BandData> {
    use wireless_ieee80211::channel::Band;
    let index = match profile.band() {
        Band::Ghz2 => u::NL80211_BAND_2GHZ,
        Band::Ghz5 => u::NL80211_BAND_5GHZ,
        Band::Ghz6 => u::NL80211_BAND_6GHZ,
        _ => return Err(EINVAL),
    };
    let flags = closed_flags(profile);
    let mut closed = KVVec::new();
    for channel in profile.channels() {
        closed.push(closed_frequency(channel, flags)?, GFP_KERNEL)?;
    }
    let mut rates = KVVec::with_capacity(profile.rates().len(), GFP_KERNEL)?;
    for rate in profile.rates() {
        rates.push(
            replies::Rate {
                rate: u32::from(rate.bitrate),
                short_preamble: rate.short != 0,
            },
            GFP_KERNEL,
        )?;
    }
    let legacy = report::legacy(profile.ht, profile.vht)?;
    let mut role_data = KVVec::new();
    for role in [Role::Station, Role::Ap, Role::Mesh] {
        if roles & role.bit() != 0
            && let Some(data) = prepare_role(profile, role)?
        {
            role_data.push(data, GFP_KERNEL)?;
        }
    }
    Ok(report::BandData {
        index,
        closed,
        rates,
        legacy,
        roles: role_data,
    })
}

#[inline(never)]
fn prepare_role(profile: &BandProfile, role: Role) -> Result<Option<report::RoleData>> {
    let Some((he, eht)) = profile.role_phy(role) else {
        return Ok(None);
    };
    Ok(Some(report::RoleData::new(
        role,
        profile.band(),
        &he,
        eht.as_ref(),
    )?))
}

impl ProfileSource for Published {
    fn radios(&self) -> impl Iterator<Item = Radio<'_>> {
        core::iter::once(Radio {
            id: self.radio_id(),
            common: self.0.common,
            frequencies: self.0.hardware.ranges.as_slice(),
            combinations: self.0.combinations.as_slice(),
        })
    }

    fn combinations(&self) -> &[Combination] {
        self.0.combinations.as_slice()
    }

    fn software_roles(&self) -> u16 {
        0
    }
}

/// A linear publication owner tied to one original physical boot. A
/// failed attach or publish leaves the original reservation in this owner;
/// group recovery, not Drop, must retire it.
pub(crate) struct RadioRegistration<F, G> {
    device: DeviceRegistration<Published, F, G>,
    profile: Published,
    net: genl::Net,
}

impl<F, G> RadioRegistration<F, G> {
    pub(crate) fn reserve(
        core: &Core<Published, F, G>,
        net: genl::Net,
        profile: Published,
        frontend: F,
    ) -> core::result::Result<Self, (dispatch::Error, Published, F)> {
        let device = DeviceRegistration::reserve(core, &net, profile.clone(), frontend)?;
        Ok(Self {
            device,
            profile,
            net,
        })
    }

    pub(crate) const fn id(&self) -> WiphyId {
        self.device.id()
    }

    pub(crate) fn preparing<T>(&self, prepare: impl FnOnce(&mut F) -> T) -> dispatch::Result<T> {
        self.device.preparing(prepare)
    }

    /// Borrow the original global owner with the reserved frontend.
    pub(crate) fn preparing_with_global<T>(
        &self,
        prepare: impl FnOnce(&G, &mut F) -> T,
    ) -> dispatch::Result<T> {
        self.device.preparing_with_global(prepare)
    }

    /// Only call after the exact frontend callback routes have been prepared.
    /// Does not invent a MAC mask or alternate addresses.
    /// # Safety
    /// No RTNL, Port or shared Core lock may be held. The original
    /// physical group must remain live through projection removal.
    pub(crate) unsafe fn attach(&mut self) -> dispatch::Result<()> {
        let parent = NonNull::new(self.profile.0.hardware.parent.raw().cast())
            .ok_or(dispatch::Error::STALE)?;
        // SAFETY: profile owns the original parent; group recovery retains
        // its physical resources through the removal of this projection.
        unsafe {
            self.device.attach(
                &self.net,
                parent,
                None,
                native_wiphy::Addresses {
                    permanent: self.profile.mac(),
                    mask: [0; 6],
                    list: &[],
                },
            )
        }
    }

    pub(crate) fn publish(&mut self) -> dispatch::Result<()> {
        self.device.publish()
    }
}

impl<F: Frontend<Published, RequestBuffer>, G> RadioRegistration<F, G> {
    pub(crate) fn close(&mut self) -> dispatch::Result<()> {
        self.device.close()
    }

    pub(crate) fn join_commands(&self) -> dispatch::Result<()> {
        self.device.join_commands()
    }

    /// # Safety
    /// All original upper producers and callbacks have joined, not merely
    /// the device-level owners described by the physical barrier.
    pub(crate) unsafe fn finish(
        &mut self,
        proof: &DevicesDrained<'_>,
    ) -> dispatch::Result<Option<(Published, F)>> {
        if !proof.quiesced().contains(self.profile.boot()) {
            return Err(dispatch::Error::STALE);
        }
        // SAFETY: exact physical proof checked here; the group upper owner
        // must independently establish the join of all upper callbacks.
        unsafe { self.device.finish() }
    }
}

type PlatformRegistration<B> = Pin<KBox<driver::Registration<ath12k_production::Adapter<B>>>>;

/// Original common family handles for the concrete Wave7 frontend.
pub(crate) type Family<F> = family::Handles<Published, F, super::regdb::Global>;

/// Real Linux platform driver registration. The caller must supply the
/// concrete qualified Frontend; a cold-boot lifetime may only retain,
/// never manufacture a successful physical fence.
///
/// # Safety
/// Called once per module after the real family and notifier are published
/// to the concrete frontend. Drop the returned registration first.
pub(crate) unsafe fn register_platform<B: ath12k_production::Frontend>(
    module: &'static ThisModule,
) -> Result<PlatformRegistration<B>> {
    // SAFETY: caller supplies the one module lifetime.
    let name = if B::COLD_BOOT_ONLY {
        kernel::c_str!("wireless_ath12k_coldboot_native")
    } else {
        kernel::c_str!("wireless_ath12k_native")
    };
    unsafe { ath12k_production::register(name, module) }
}

/// Per-member upper owners. The common boot control captures the original
/// firmware profile and performs the single publication transaction;
/// concrete MAC/control code supplies only its actual frontend and routes.
pub(crate) trait RuntimeUpper: Send + 'static {
    type Protocol: htc::Protocol;
    type Frontend: Frontend<Published, RequestBuffer> + Send + 'static;

    fn target(&mut self, target: wireless_ath12k::qmi_target::TargetResponse<'_>) -> Result;
    /// Original persistent physical RF identity, never a firmware boot ID.
    fn radio_id(&self) -> NonZeroU64;
    /// Actual implemented host capabilities, not firmware service bits.
    fn capabilities(&self) -> (Common, &[Combination]);
    fn allow_eht(&self) -> bool;

    /// Allocate the original private frontend. Do not expose callbacks or
    /// start work before the exact common inventory reservation exists.
    fn frontend(
        &mut self,
        profile: &Published,
        controller: htc::Controller<Self::Protocol>,
    ) -> Result<Self::Frontend>;

    /// Bind the actual original producers to this exact reserved wiphy.
    /// The group upper owner must retain and join every producer, including
    /// partial bindings on failure. No second registration, no hardware
    /// operation under Core, and no lock held across Linux projection.
    fn bind(
        &mut self,
        family: &Family<Self::Frontend>,
        registration: &RadioRegistration<Self::Frontend, super::regdb::Global>,
        hif: &hif_start::Owner<Self::Protocol>,
    ) -> dispatch::Result<()>;

    /// Further progress of original upper firmware owners. The published
    /// profile remains the same throughout this boot. An absent/expired
    /// RF program continues to report a closed channel inventory.
    fn runtime(
        &mut self,
        hif: &hif_start::Owner<Self::Protocol>,
        boot: &wireless_ath12k::firmware_boot::Boot<super::wlfw_files::File>,
        image: Option<&wireless_ath12k::diagnostic_catalog::LoadedImage>,
        id: WiphyId,
    ) -> Result<bool>;
    fn runtime_deadline_ns(&self) -> Option<u64>;

    fn decap(&self) -> wireless_ath12k::wmi_init::Decap;
    fn logging(&self) -> bool;
}

enum MemberPublication<F> {
    Booting,
    // Failed reservation retains the original unexposed input here;
    // after reservation, the group publication slot owns it instead.
    Publishing(Option<(Published, F)>),
    Live(WiphyId),
}

/// Actual Wave7 host capability policy, one original boot publication
/// and asynchronous fault routing. The original WLFW owner substitutes
/// the retained DT memory mode before encoding host capabilities.
pub(crate) struct BootControl<U: RuntimeUpper> {
    binding: Binding,
    model: Option<KVec<u8>>,
    fault: Arc<dyn ath12k_production::FaultSignal>,
    family: Family<U::Frontend>,
    publications: Publications<U::Frontend, super::regdb::Global>,
    net: genl::Net,
    publication: MemberPublication<U::Frontend>,
    upper: U,
}

impl<U: RuntimeUpper> BootControl<U> {
    fn new(
        binding: Binding,
        fault: Arc<dyn ath12k_production::FaultSignal>,
        family: Family<U::Frontend>,
        publications: Publications<U::Frontend, super::regdb::Global>,
        net: genl::Net,
        upper: U,
    ) -> Result<Self> {
        let model = match binding.rf.chip() {
            wireless_ath12k::ce_hw::Chip::Ipq5332 => None,
            wireless_ath12k::ce_hw::Chip::Qcn6432 => super::ath12k_platform::root_model()?,
        };
        Ok(Self {
            binding,
            model,
            fault,
            family,
            publications,
            net,
            publication: MemberPublication::Booting,
            upper,
        })
    }

    /// The serialized WLFW runtime callback is the sole publisher. No
    /// Linux projection or Core registration occurs under the HIF mutex.
    #[inline(never)]
    fn publish(&mut self, hif: &hif_start::Owner<U::Protocol>) -> Result {
        let (common, combinations) = self.upper.capabilities();
        let profile = Published::capture(
            self.binding,
            self.upper.radio_id(),
            hif,
            self.upper.allow_eht(),
            common,
            combinations,
        )?;
        let controller = hif.with_runtime(|runtime| Ok(runtime.controller.clone()))?;
        let frontend = self.upper.frontend(&profile, controller)?;
        self.publication = MemberPublication::Publishing(Some((profile, frontend)));
        let MemberPublication::Publishing(input) = &mut self.publication else {
            return Err(EINVAL);
        };
        // SAFETY: this method is called only from the original serialized
        // WLFW upper runtime gate. The original upper producer routes
        // are bound before attachment and recovery retains failed slots.
        let id = unsafe {
            self.publications
                .publish(&self.family.core, &self.net, input, |registration| {
                    self.upper.bind(&self.family, registration, hif)
                })
        }
        .map_err(|error| Error::from_errno(error.linux()))?;
        self.publication = MemberPublication::Live(id);
        pr_info!(
            "Wave7 native wiphy published: boot={:?} radio={} wiphy={:?} roles={:#x}\n",
            self.binding.boot,
            self.upper.radio_id(),
            id,
            common.roles
        );
        self.fault.ready(self.binding.boot);
        Ok(())
    }
}

impl<U: RuntimeUpper> super::wlfw::Control for BootControl<U> {
    type Protocol = U::Protocol;

    fn host_settings(&self) -> wireless_ath12k::firmware_boot::HostSettings<'_> {
        self.binding.host_settings(
            0, // substituted from actual retained DT resources by WLFW
            0, // fresh normal boot, not a completed calibration operation
            self.model.as_deref(),
        )
    }

    fn target(&mut self, target: wireless_ath12k::qmi_target::TargetResponse<'_>) -> Result {
        self.upper.target(target)
    }

    fn runtime(
        &mut self,
        hif: &hif_start::Owner<Self::Protocol>,
        boot: &wireless_ath12k::firmware_boot::Boot<super::wlfw_files::File>,
        image: Option<&wireless_ath12k::diagnostic_catalog::LoadedImage>,
    ) -> Result<bool> {
        if self.binding.boot != hif.boot()
            || self.binding.boot != boot.identity().boot
            || image.is_some_and(|image| {
                image.boot != self.binding.boot || image.chip != self.binding.rf.chip()
            })
        {
            return Err(EINVAL);
        }
        match self.publication {
            MemberPublication::Booting => {
                self.publish(hif)?;
                Ok(true)
            }
            MemberPublication::Publishing(_) => Err(EBUSY),
            MemberPublication::Live(id) => self.upper.runtime(hif, boot, image, id),
        }
    }

    fn runtime_deadline_ns(&self) -> Option<u64> {
        self.upper.runtime_deadline_ns()
    }

    fn decap(&self) -> wireless_ath12k::wmi_init::Decap {
        self.upper.decap()
    }

    fn logging(&self) -> bool {
        self.upper.logging()
    }

    fn failed(
        &mut self,
        boot: BootIdentity,
        origin: Option<wireless_ath12k::qmi_session::Identity>,
        reason: super::wlfw::Failure,
    ) {
        pr_err!(
            "Wave7 WLFW failure: boot={:?} origin={:?} reason={:?}\n",
            boot,
            origin,
            reason
        );
        // No callback joins the notifying WLFW worker. Only the original
        // physical coordinator may close and retire the entire group.
        self.fault.failed(self.binding.boot);
    }
}

/// Prepare the original physical group, actual QMI/HIF owners and common
/// publication/recovery owner before any firmware or socket publication.
/// The caller binds the qualified physical backend to this exact private
/// owner before start. Neither callback creates a separate registration.
///
/// # Safety
/// Upper must own and join every producer for this physical group, including
/// those installed by RuntimeUpper::bind on partial publication failure.
#[inline(never)]
pub(crate) unsafe fn prepare_boot<U, R>(
    group: super::ath12k_platform::ReadyGroup,
    family: Family<R::Frontend>,
    fault: Arc<dyn ath12k_production::FaultSignal>,
    mut member: impl FnMut(Binding, &super::peer_group::Group) -> Result<(R::Protocol, R)>,
    upper: U,
) -> Result<(
    super::ath12k_platform::BootGroup<BootControl<R>>,
    GroupRecovery<R::Frontend, super::regdb::Global, U>,
)>
where
    U: super::recovery::GroupUpper,
    R: RuntimeUpper,
{
    let peers = group.peers();
    let net = genl::Net::initial()?;
    // SAFETY: the caller provides the exact group upper producer owner.
    let (publications, recovery) = unsafe { Publications::new(&group, upper) }?;
    let boot = group.prepare(|binding| {
        let (protocol, runtime) = member(binding, &peers)?;
        Ok((
            protocol,
            BootControl::new(
                binding,
                fault.clone(),
                family.clone(),
                publications.clone(),
                net.clone(),
                runtime,
            )?,
        ))
    })?;
    Ok((boot, recovery))
}

/// Shared bus registration and family owner, using the same lifecycle
/// as the actual MT7925 module rather than a second module-specific path.
pub(crate) struct ModuleRegistration<B, F, S>
where
    B: ath12k_production::Frontend,
    F: Frontend<Published, RequestBuffer> + Send + 'static,
    super::regdb::Global: GlobalControl<Published, RequestBuffer, F>,
    F::Work: Execute<Completion = F::Completion>,
{
    _owner: family::Module<PlatformRegistration<B>, S, Published, F, super::regdb::Global>,
    // Drop the bus, its original radio owners and family before the daemon
    // transport. The original C fops retain the executable while open.
    _dfs: super::dfs_store::Registration,
}

impl<B, F, S> ModuleRegistration<B, F, S>
where
    B: ath12k_production::Frontend,
    F: Frontend<Published, RequestBuffer> + Send + 'static,
    super::regdb::Global: GlobalControl<Published, RequestBuffer, F>,
    F::Work: Execute<Completion = F::Completion>,
{
    /// # Safety
    /// Called once per module lifetime. The slot must expose these exact
    /// family handles to the concrete frontend and revoke them on Drop.
    /// The frontend must retain the real qualified physical fence.
    pub(crate) unsafe fn register(
        module: &'static ThisModule,
        capacity: production_core::Capacities,
        slot: impl FnOnce(Family<F>, Arc<Services>) -> Result<S>,
    ) -> Result<Self> {
        let global = super::regdb::global()?;
        let dfs = super::dfs_store::Registration::register()?;
        let services = Services::new(
            dfs.broker(),
            super::wave7_dfs_identity::FactoryIdentity::read()?,
        )?;
        let owner = family::Module::register(
            global,
            capacity,
            |family| slot(family, services),
            || {
                // SAFETY: common family/slot precede the unique physical driver.
                unsafe { register_platform::<B>(module) }
            },
        )?;
        Ok(Self {
            _owner: owner,
            _dfs: dfs,
        })
    }
}

struct PublicationState<F, G> {
    closing: bool,
    slots: [Option<RadioRegistration<F, G>>; MAX_DEVICES],
}

#[pin_data]
struct PublicationOwners<F, G> {
    inventory: BootInventory,
    admission: Arc<Admission>,
    #[pin]
    state: Mutex<PublicationState<F, G>>,
}

/// Per-boot publication slots shared by the original WLFW runtime
/// callbacks and the sole recovery owner. No Core, RTNL or hardware
/// operation runs while holding this storage lock.
pub(crate) struct Publications<F, G>(Arc<PublicationOwners<F, G>>);

impl<F, G> Clone for Publications<F, G> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<F, G> Publications<F, G> {
    /// Allocate a single recovery owner and its clonable startup handle.
    /// # Safety
    /// Upper must own and join every producer for this physical group.
    pub(crate) unsafe fn new<U: super::recovery::GroupUpper>(
        group: &super::ath12k_platform::ReadyGroup,
        upper: U,
    ) -> Result<(Self, GroupRecovery<F, G, U>)> {
        let publications = Self(Arc::pin_init(
            pin_init!(PublicationOwners {
                inventory: *group.inventory(),
                admission: group.admission(),
                state <- kernel::new_mutex!(PublicationState {
                    closing: false,
                    slots: core::array::from_fn(|_| None),
                }, "wave7-publications"),
            }),
            GFP_KERNEL,
        )?);
        Ok((
            publications.clone(),
            GroupRecovery {
                publications,
                upper,
                upper_drained: false,
            },
        ))
    }

    /// Reserve, prepare callback routes, project and publish the exact
    /// boot once. Failed preflight leaves the original private owners in
    /// input; after reservation the recovery slot owns the exact frontend.
    ///
    /// The preparation callback runs outside Core and may use the private
    /// registration to install the concrete process workers. It may
    /// enter Core using the same original ID, but must never publish an
    /// independent userspace registration.
    ///
    /// # Safety
    /// Called only inside the original WLFW group's upper runtime gate,
    /// which serializes member publications with recovery close. Faults
    /// can close admission independently of this gate. No RTNL, Port or Core lock may be held. Frontend
    /// and profile must belong to this original member and be private.
    pub(crate) unsafe fn publish(
        &self,
        core: &Core<Published, F, G>,
        net: &genl::Net,
        input: &mut Option<(Published, F)>,
        prepare: impl FnOnce(&RadioRegistration<F, G>) -> dispatch::Result<()>,
    ) -> dispatch::Result<WiphyId> {
        let profile = &input.as_ref().ok_or(dispatch::Error::INVALID)?.0;
        let index = usize::from(
            self.0
                .inventory
                .device_index(profile.boot())
                .ok_or(dispatch::Error::STALE)?,
        );
        {
            let state = self.0.state.lock();
            if state.closing || state.slots[index].is_some() {
                return Err(dispatch::Error::BUSY);
            }
        }
        let (profile, frontend) = input.take().ok_or(dispatch::Error::INVALID)?;
        let mut owner = match RadioRegistration::reserve(core, net.clone(), profile, frontend) {
            Ok(owner) => owner,
            Err((error, profile, frontend)) => {
                *input = Some((profile, frontend));
                return Err(error);
            }
        };
        let id = owner.id();
        let result = (|| {
            // Preparation may bind the original Core and HIF worker
            // handles. No nested Core lock from a preparing callback.
            prepare(&owner)?;
            // SAFETY: caller provides the original group gate, lock context
            // and lifetime of the retained physical parent.
            unsafe { owner.attach() }?;
            // Projection can sleep while the IRQ fault path closes the
            // epoch. Re-admit at the commit boundary, not just at startup.
            // A refused commit leaves this exact private projection for
            // recovery; an admitted commit retains its lease to completion.
            let _commit = self
                .0
                .admission
                .enter()
                .map_err(|_| dispatch::Error::NO_DEVICE)?;
            owner.publish()?;
            Ok(id)
        })();
        // Recovery cannot take the slots while this upper runtime gate is held.
        self.0.state.lock().slots[index] = Some(owner);
        result
    }

    /// Transfer the exact slot owner temporarily, outside the storage
    /// lock. Only GroupRecovery uses this after the upper runtime gate closes.
    fn for_each(
        &self,
        mut operation: impl FnMut(&mut RadioRegistration<F, G>) -> dispatch::Result<()>,
    ) -> Result {
        let mut first = Ok(());
        for index in 0..MAX_DEVICES {
            let owner = self.0.state.lock().slots[index].take();
            if let Some(mut owner) = owner {
                let result = operation(&mut owner);
                self.0.state.lock().slots[index] = Some(owner);
                if let Err(error) = result
                    && first.is_ok()
                {
                    first = Err(Error::from_errno(error.linux()));
                }
            }
        }
        first
    }
}

/// Recovery composition for the actual upper producers and all original
/// logical wiphy owners. The shared recovery cursor runs this only after
/// closing WLFW admission and synchronizing against the upper runtime gate.
pub(crate) struct GroupRecovery<F, G, U> {
    publications: Publications<F, G>,
    upper: U,
    upper_drained: bool,
}

impl<F: Frontend<Published, RequestBuffer>, G, U: super::recovery::GroupUpper>
    super::recovery::GroupUpper for GroupRecovery<F, G, U>
{
    fn close(&mut self) -> Result {
        self.publications.0.state.lock().closing = true;
        let close = self.publications.for_each(RadioRegistration::close);
        let upper = self.upper.close();
        close.and(upper)
    }

    fn join_producers(&mut self) -> Result {
        self.publications.for_each(|owner| owner.join_commands())?;
        self.upper.join_producers()
    }

    fn join(&mut self) -> Result {
        self.upper.join()
    }

    fn drain(&mut self, proof: &DevicesDrained<'_>) -> Result {
        if proof.quiesced().inventory() != &self.publications.0.inventory {
            return Err(EINVAL);
        }
        if !self.upper_drained {
            self.upper.drain(proof)?;
            self.upper_drained = true;
        }
        self.publications.for_each(|owner| {
            // SAFETY: original upper join and drain have completed, and
            // the exact complete physical fence was checked above.
            drop(unsafe { owner.finish(proof) }?);
            Ok(())
        })
    }
}
