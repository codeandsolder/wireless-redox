// SPDX-License-Identifier: GPL-2.0-only
//! Native Wave7 composition. The physical boot owns the firmware identity,
//! the shared Core owns the userspace identity, and recovery owns the proof
//! that allows these owners to be retired. No legacy cfg80211 registration.

use core::{pin::Pin, ptr::NonNull};
use kernel::{driver, platform, prelude::*, sync::Arc};
use wireless_ath12k::{
    platform_group::Binding,
    platform_lifecycle::DevicesDrained,
    radio_profile::{BandProfile, BootBands, Wave7Rf},
    transport::BootIdentity,
};
use wireless_cfg80211::{
    dispatch,
    inventory::{
        FrequencyRange, ProfileSource, Radio, WiphyId,
        capability::{Combination, Common},
    },
    runtime::production::{Control, Frontend},
};

use super::{
    ath12k_production,
    genl::{self, RequestBuffer},
    hif_start, htc, native_netdev,
    production_core::{self, Core, DeviceRegistration, Execute, Registration, native_wiphy},
    streaming::DeviceRef,
};

unsafe extern "C" {
    fn wireless_redox_wave7_board_id(device: *mut c_void, board_id: *mut u32) -> c_int;
}

struct Hardware {
    binding: Binding,
    parent: DeviceRef,
    mac: [u8; 6],
    bands: BootBands,
    ranges: KVVec<FrequencyRange>,
}

/// The original firmware-derived profile, retained by both the physical
/// frontend and the shared inventory. Physical capabilities never confer
/// permission to transmit or establish that a host operation is implemented.
#[derive(Clone)]
pub(crate) struct Published(Arc<Inventory>);

struct Inventory {
    hardware: Hardware,
    common: Common,
    combinations: KVVec<Combination>,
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
        let mut board_id = 0;
        // SAFETY: parent retains the original device and the output is a
        // writable u32; the helper only reads its immutable DT properties.
        let board_id = match kernel::error::to_result(unsafe {
            wireless_redox_wave7_board_id(parent.raw().cast(), &mut board_id)
        }) {
            Ok(()) => Some(board_id),
            Err(ENOENT) => None,
            Err(error) => return Err(error),
        };
        let rf = Wave7Rf::from_board(binding.chip, board_id).map_err(|_| EINVAL)?;
        // Obtain the acknowledged firmware identity under its original
        // HIF lock. Never register Linux objects while holding that lock.
        let (mac, bands) = hif.with_runtime(|runtime| {
            let ready = runtime
                .controller
                .radio_ready()
                .map_err(|_| EIO)?
                .ok_or(ENODEV)?;
            let caps = runtime
                .controller
                .phy_capabilities()
                .map_err(|_| EIO)?
                .ok_or(ENODEV)?;
            if ready.radio().boot != binding.boot
                || caps.boot != binding.boot
                || ready.plan().chip() != binding.chip
                || ready.plan().radio() != caps.radio
            {
                return Err(EINVAL);
            }
            let bands = BootBands::new(&caps, allow_eht, &[rf.band()]).map_err(|_| EINVAL)?;
            let mac = ready.mac();
            if bands.radio() != ready.radio() || mac == [0; 6] || mac[0] & 1 != 0 {
                return Err(EINVAL);
            }
            Ok((mac, bands))
        })?;
        let mut ranges = KVVec::new();
        for band in bands.bands() {
            let mut channels = band
                .channels()
                .filter_map(|channel| channel.frequency_khz());
            let first = channels.next().ok_or(EINVAL)?;
            let (low, high) = channels.fold((first, first), |(low, high), frequency| {
                (low.min(frequency), high.max(frequency))
            });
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
}

impl Published {
    /// Separate physical radios at initial qualification. The supplied
    /// Common is the actual host implementation's capability intersection.
    /// No role, concurrency, or MLO bit is derived from WMI service bits.
    #[inline(never)]
    pub(crate) fn capture<P: htc::Protocol>(
        binding: Binding,
        hif: &hif_start::Owner<P>,
        allow_eht: bool,
        common: Common,
        combinations: &[Combination],
    ) -> Result<Self> {
        if !common.valid()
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
        Ok(Self(Arc::new(
            Inventory {
                hardware,
                common,
                combinations: owned,
            },
            GFP_KERNEL,
        )?))
    }

    pub(crate) fn boot(&self) -> BootIdentity {
        self.0.hardware.binding.boot
    }

    pub(crate) fn mac(&self) -> [u8; 6] {
        self.0.hardware.mac
    }

    pub(crate) fn bands(&self) -> impl Iterator<Item = &BandProfile> {
        self.0.hardware.bands.bands()
    }

    pub(crate) fn radio(&self) -> wireless_ath12k::transport::Radio {
        self.0.hardware.bands.radio()
    }
}

impl ProfileSource for Published {
    fn radios(&self) -> impl Iterator<Item = Radio<'_>> {
        core::iter::once(Radio {
            id: self.boot().device,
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

    /// Only call after the exact frontend callback routes have been prepared.
    /// Does not invent a MAC mask or alternate addresses.
    pub(crate) fn attach(&mut self) -> dispatch::Result<()> {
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

type PlatformRegistration<B> =
    Pin<KBox<driver::Registration<platform::Adapter<ath12k_production::Driver<B>>>>>;

/// One module-owned family and native netdev notifier, shared by every
/// physical group. Register before the bus, and unregister the bus before
/// releasing this family. A caller-owned static slot exposes clones to the
/// concrete Frontend::prepare callback.
pub(crate) struct Family<F, G>
where
    F: Frontend<Published, RequestBuffer> + Send + 'static,
    G: Control<Published, RequestBuffer, Work = F::Work, Completion = F::Completion>
        + Send
        + 'static,
    F::Work: Execute<Completion = F::Completion>,
{
    registration: Registration<Published, F, G>,
    notifier: Arc<native_netdev::Notifier>,
}

impl<F, G> Family<F, G>
where
    F: Frontend<Published, RequestBuffer> + Send + 'static,
    G: Control<Published, RequestBuffer, Work = F::Work, Completion = F::Completion>
        + Send
        + 'static,
    F::Work: Execute<Completion = F::Completion>,
{
    pub(crate) fn register(global: G, capacity: production_core::Capacities) -> Result<Self> {
        let registration = Registration::register(global, capacity)?;
        let notifier = Arc::new(native_netdev::Notifier::register()?, GFP_KERNEL)?;
        Ok(Self {
            registration,
            notifier,
        })
    }

    pub(crate) fn core(&self) -> Core<Published, F, G> {
        self.registration.core()
    }

    pub(crate) fn publisher(&self) -> genl::Publisher {
        self.registration.publisher()
    }

    pub(crate) fn notifier(&self) -> Arc<native_netdev::Notifier> {
        self.notifier.clone()
    }
}

/// Real Linux platform driver registration. The caller must supply the
/// concrete qualified Frontend; this cannot instantiate a diagnostic or
/// a success-valued stand-in physical fence.
///
/// # Safety
/// Called once per module after the real family and notifier are published
/// to the concrete frontend. Drop the returned registration first.
pub(crate) unsafe fn register_platform<B: ath12k_production::Frontend>(
    module: &'static ThisModule,
) -> Result<PlatformRegistration<B>> {
    // SAFETY: caller supplies the one module lifetime.
    unsafe { ath12k_production::register(kernel::c_str!("wireless_ath12k_native"), module) }
}
