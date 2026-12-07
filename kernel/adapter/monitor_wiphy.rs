// SPDX-License-Identifier: GPL-2.0-only
//! Bind the shared cfg80211 monitor wiphy to the exact live ath12k HIF.
//!
//! Capabilities come from the original firmware discovery; the platform
//! supplies independent board channel limits. cfg80211 owns the current
//! regulatory view. No initial channel
//! is assumed from firmware frequency bounds or an old boot.

use core::mem::ManuallyDrop;
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_ath12k::{
    monitor_channel::Request,
    monitor_control::Config,
    platform_lifecycle::GroupDrained,
    radio_profile::{self, BandProfile},
    transport::{BootIdentity, VifTarget},
    wmi_vdev::Streams,
};
use wireless_cfg80211::scan::Ticket;
use wireless_ieee80211::channel::Band;

use super::{
    hif_start, htc, monitor_netdev,
    regulatory_control::{Candidate, Input},
    wiphy,
};

const MONITOR_ROLE: u8 = 1 << 4;

/// Independent board restriction inventory, not a Linux capability
/// advertisement. Never derive RF power from the raw PHY frequency range.
pub(crate) struct Limits<'a> {
    pub(crate) channels: &'a [wiphy::ChannelSpec],
    pub(crate) allow_eht: bool,
}

struct Storage {
    band: u8,
    channels: KVVec<wiphy::ChannelSpec>,
    rates: KVVec<wiphy::Rate>,
    legacy: wiphy::LegacyCaps,
    roles: KBox<[wiphy::RoleCaps; 5]>,
}

fn legacy(profile: &BandProfile) -> wiphy::LegacyCaps {
    let mut caps = wiphy::LegacyCaps::default();
    if let Some(ht) = profile.ht {
        caps.ht_present = 1;
        caps.ht_cap = ht.cap;
        caps.ht_factor = ht.factor;
        caps.ht_density = ht.density;
        caps.ht_mcs = ht.mcs;
    }
    if let Some(vht) = profile.vht {
        caps.vht_present = 1;
        caps.vht_cap = vht.cap;
        caps.vht_mcs = vht.mcs;
    }
    caps
}

fn role(profile: &BandProfile) -> wiphy::RoleCaps {
    let mut caps = wiphy::RoleCaps::default();
    if let Some(he) = profile.he {
        caps.he_present = 1;
        caps.he_mac = he.mac;
        caps.he_phy = he.phy;
        caps.he_mcs = he.mcs;
        caps.he_ppe = he.ppe;
        caps.he_6ghz = he.six_ghz;
    }
    if let Some(eht) = profile.eht {
        caps.eht_present = 1;
        caps.eht_mac = eht.mac;
        caps.eht_phy = eht.phy;
        caps.eht_mcs = eht.mcs;
        caps.eht_ppe = eht.ppe;
    }
    caps
}

impl Storage {
    #[inline(never)]
    fn prepare(profile: BandProfile, limits: &Limits<'_>) -> Result<Option<Self>> {
        let band = match profile.band() {
            Band::Ghz2 => 0,
            Band::Ghz5 => 1,
            Band::Ghz6 => 2,
            _ => return Err(EINVAL),
        };
        let mut channels = KVVec::new();
        for channel in profile.channels() {
            let Some(board) = limits
                .channels
                .iter()
                .find(|board| board.band == band && board.number == channel.number)
            else {
                continue;
            };
            let mut channel = *board;
            // Publish the same width restrictions used by the control
            // callback; do not make userspace discover them by rejection.
            for (width, flags) in [
                (40, (1 << 4) | (1 << 5)),
                (80, 1 << 7),
                (160, 1 << 8),
                (320, 1 << 19),
            ] {
                if !profile.supports_width(width) {
                    channel.flags |= flags;
                }
            }
            if profile.he.is_none() {
                channel.flags |= 1 << 13;
            }
            if profile.eht.is_none() {
                channel.flags |= 1 << 20;
            }
            channels.push(channel, GFP_KERNEL)?;
        }
        if channels.is_empty() {
            return Ok(None);
        }
        let mut rates = KVVec::with_capacity(profile.rates().len(), GFP_KERNEL)?;
        for rate in profile.rates() {
            rates.push(
                wiphy::Rate {
                    flags: rate.flags,
                    bitrate: rate.bitrate,
                    value: rate.value,
                    short_value: rate.short,
                },
                GFP_KERNEL,
            )?;
        }
        let legacy = legacy(&profile);
        let mut roles = KBox::new([wiphy::RoleCaps::default(); 5], GFP_KERNEL)?;
        roles[4] = role(&profile);
        Ok(Some(Self {
            band,
            channels,
            rates,
            legacy,
            roles,
        }))
    }

    fn view(&self) -> wiphy::BandProfile<'_> {
        wiphy::BandProfile {
            band: self.band,
            channels: self.channels.as_slice(),
            rates: self.rates.as_slice(),
            legacy: &self.legacy,
            roles: &self.roles,
        }
    }
}

fn profile_error(error: radio_profile::Error) -> Error {
    match error {
        radio_profile::Error::Geometry | radio_profile::Error::Ppe => EINVAL,
        radio_profile::Error::MissingEht => ENODEV,
    }
}

#[pin_data]
struct Policy<P: htc::Protocol> {
    profiles: KVVec<BandProfile>,
    #[pin]
    endpoint: Mutex<Option<Arc<monitor_netdev::Registered<P>>>>,
}

// SAFETY: this policy never accepts a scan or joins a worker under wiphy.
// Channel callbacks only serialize original endpoint admission, revoke
// delivery and queue its work. HIF callbacks cannot reenter the wiphy.
unsafe impl<P: htc::Protocol> wiphy::Operations for Arc<Policy<P>> {
    fn start(&self, _: Ticket, _: wiphy::Interface, _: wiphy::ScanInput) -> Result {
        Err(ENOTSUPP)
    }

    fn abort(&self, _: Ticket) {}

    fn monitor_channel(
        &self,
        interface: Option<wiphy::Interface>,
        channel: wiphy::MonitorChannel,
    ) -> Result {
        let psd = if channel.flags & (1 << 2) != 0 {
            i32::from(channel.psd)
                + match channel.width {
                    20 => 13,
                    40 => 16,
                    80 => 19,
                    160 => 22,
                    320 => 25,
                    _ => return Err(EINVAL),
                }
        } else {
            i32::MAX
        };
        let request = Request {
            primary: channel.channel()?,
            center_mhz: channel.center,
            width_mhz: channel.width,
            max_power: channel.power.min(psd),
            max_reg_power: channel.reg_power.min(psd),
            max_antenna_gain: channel.antenna_gain,
            passive: channel.passive(),
            radar: channel.radar(),
        };
        let profile = self
            .profiles
            .iter()
            .find(|profile| profile.band() == request.primary.band)
            .ok_or(EINVAL)?;
        if !profile.supports_width(request.width_mhz)
            || !profile.permits_region(request.center_mhz, request.width_mhz, channel.dfs_region)
        {
            return Err(ENOTSUPP);
        }
        let candidate =
            Candidate::from_channel(request, *profile, channel.flags, channel.noht != 0);
        let endpoint = self.endpoint.lock();
        monitor_netdev::Registered::set_tuning(
            endpoint.as_ref().ok_or(ENODEV)?,
            interface,
            candidate,
        )
    }

    fn revoke(&self) {
        if let Some(endpoint) = self.endpoint.lock().as_ref() {
            // If HIF closed, recovery already revoked radio admission.
            // Other failures transition the endpoint to fenced recovery.
            monitor_netdev::Registered::revoke_regulatory(endpoint);
        }
    }

    fn regulatory(&self, change: wiphy::RegulatoryChange) {
        if let Some(endpoint) = self.endpoint.lock().as_ref() {
            monitor_netdev::Registered::regulatory(
                endpoint,
                Input::new(change, self.profiles.as_slice()),
            );
        }
    }

    fn join(&self) {
        // The recovery owner closes and joins the original endpoint before
        // shutting down this wiphy controller, outside both Linux locks.
        drop(self.endpoint.lock().take());
    }
}

struct Children<P: htc::Protocol> {
    radio: wiphy::Registered<Arc<Policy<P>>>,
    endpoint: Arc<monitor_netdev::Registered<P>>,
}

/// Registered radio and its original monitor child are one recovery owner.
/// If the platform abandons recovery, retain both rather than letting
/// wiphy's destructor unregister beneath a live child.
#[pin_data]
pub(crate) struct Registered<P: htc::Protocol> {
    hif: hif_start::Owner<P>,
    #[pin]
    children: Mutex<Option<ManuallyDrop<Children<P>>>>,
}

impl<P: htc::Protocol> Registered<P> {
    /// Register a monitor-only radio with a single native radiotap netdev.
    /// The physical identity, radio MAC and chain masks come from Unified
    /// Ready and the selected PHY, not from platform guesses.
    ///
    /// # Safety
    /// Caller supplies original board channel limits (power/flags),
    /// retains the module, serializes
    /// with recovery, and transfers the returned owner into that graph.
    /// Called outside RTNL, wiphy, HIF and group locks.
    pub(crate) unsafe fn register(
        hif: &hif_start::Owner<P>,
        limits: &Limits<'_>,
        name: &CStr,
        rts_threshold: u32,
    ) -> Result<Arc<Self>> {
        let (ready, storage, profiles, [tx_antennas, rx_antennas]) =
            Self::project_profile(hif, limits)?;
        let radio = ready.plan().radio();
        let mut views = KVVec::with_capacity(storage.len(), GFP_KERNEL)?;
        for band in &storage {
            views.push(band.view(), GFP_KERNEL)?;
        }
        let profile = wiphy::Profile {
            mac: ready.mac(),
            tx_antennas,
            rx_antennas,
            roles: MONITOR_ROLE,
            scan_ssids: 0,
            scan_ie: 0,
            random_scan: false,
            bands: views.as_slice(),
        };
        let streams = |band| radio.band(band).and_then(|limits| limits.streams());
        let absent = Streams { tx: 0, rx: 0 };
        let config = Config {
            address: ready.mac(),
            radio_address: ready.mac(),
            streams_2g: streams(Band::Ghz2).unwrap_or(absent),
            streams_5g: streams(Band::Ghz5)
                .or_else(|| streams(Band::Ghz6))
                .unwrap_or(absent),
            rts_threshold,
            stats_id: None,
        };
        let owner = Arc::pin_init(
            pin_init!(Self {
                hif: hif.clone(),
                children <- kernel::new_mutex!(None, "ath12k-monitor-wiphy-children"),
            }),
            GFP_KERNEL,
        )?;
        let policy = Arc::pin_init(
            pin_init!(Policy {
                profiles,
                endpoint <- kernel::new_mutex!(None, "ath12k-monitor-wiphy-endpoint"),
            }),
            GFP_KERNEL,
        )?;
        let parent = hif.parent()?;
        // SAFETY: profile, original parent and module lifetime are bound
        // to the current HIF; no child is yet published.
        let radio = unsafe {
            wiphy::Registered::register(&parent, hif.boot().generation, &profile, policy.clone())
        }?;
        // SAFETY: the returned owner retains the original wiphy before
        // publishing the child. No authorized channel exists yet.
        let endpoint =
            unsafe { monitor_netdev::Registered::register(hif, radio.raw(), name, config) }?;
        *policy.endpoint.lock() = Some(endpoint.clone());
        radio.refresh_regulatory();
        *owner.children.lock() = Some(ManuallyDrop::new(Children { radio, endpoint }));
        Ok(owner)
    }

    // Keep firmware capability and per-band projection scratch separate
    // from the Linux registration and child ownership transaction.
    #[inline(never)]
    fn project_profile(
        hif: &hif_start::Owner<P>,
        limits: &Limits<'_>,
    ) -> Result<(
        wireless_ath12k::transport::RadioReady,
        KVVec<Storage>,
        KVVec<BandProfile>,
        [u32; 2],
    )> {
        let (ready, caps) = hif.with_runtime(|runtime| {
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
            Ok((ready, caps))
        })?;
        let radio = ready.plan().radio();
        if caps.boot != hif.boot() || caps.radio != radio {
            return Err(EINVAL);
        }
        for (index, board) in limits.channels.iter().enumerate() {
            board.channel()?;
            if limits.channels[..index]
                .iter()
                .any(|old| old.band == board.band && old.number == board.number)
            {
                return Err(EINVAL);
            }
        }
        let (storage, profiles, antennas) = Self::project_bands(&caps, limits)?;
        Ok((ready, storage, profiles, antennas))
    }

    #[inline(never)]
    fn project_bands(
        caps: &wireless_ath12k::wmi_init::Capabilities,
        limits: &Limits<'_>,
    ) -> Result<(KVVec<Storage>, KVVec<BandProfile>, [u32; 2])> {
        let mut storage = KVVec::new();
        let mut profiles = KVVec::new();
        let mut tx_antennas = 0;
        let mut rx_antennas = 0;
        for band in [Band::Ghz2, Band::Ghz5, Band::Ghz6] {
            let Some(profile) =
                BandProfile::new(caps, band, limits.allow_eht).map_err(profile_error)?
            else {
                continue;
            };
            if let Some(band) = Storage::prepare(profile, limits)? {
                tx_antennas |= profile.antennas[0];
                rx_antennas |= profile.antennas[1];
                profiles.push(profile, GFP_KERNEL)?;
                storage.push(band, GFP_KERNEL)?;
            }
        }
        Ok((storage, profiles, [tx_antennas, rx_antennas]))
    }

    /// Exact retirement request from this registered radio.
    pub(crate) fn pending_drain(&self) -> Option<VifTarget> {
        self.children.lock().as_ref()?.endpoint.pending_drain()
    }

    /// # Safety
    /// Ordered ingress and all dependent owners for this original VDEV
    /// incarnation have drained. Called outside RTNL and HIF locks.
    pub(crate) unsafe fn complete_drain(&self, target: VifTarget) -> Result {
        let children = self.children.lock();
        let child = children.as_ref().ok_or(ENODEV)?;
        // SAFETY: inherited exact dependent-drain contract.
        unsafe { monitor_netdev::Registered::complete_drain(&child.endpoint, target) }
    }
}

impl<P: htc::Protocol> monitor_netdev::Callbacks<P> for Registered<P> {
    fn boot(&self) -> BootIdentity {
        self.hif.boot()
    }

    fn uses(&self, hif: &hif_start::Owner<P>) -> bool {
        self.hif.same(hif)
    }

    fn close(&self) {
        if let Some(children) = self.children.lock().as_ref() {
            children.endpoint.close();
        }
    }

    fn join(&self) -> Result {
        let mut children = self.children.lock();
        if let Some(children) = children.as_mut() {
            children.endpoint.join()?;
            children.radio.shutdown();
        }
        Ok(())
    }

    fn drain(&self, proof: &hif_start::Drained<'_, P>) -> Result {
        if !proof.matches(&self.hif) {
            return Err(EINVAL);
        }
        if let Some(children) = self.children.lock().as_ref() {
            children.endpoint.drain(proof)?;
        }
        Ok(())
    }

    fn release(&self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.boot()) {
            return Err(EINVAL);
        }
        let mut children = self.children.lock();
        if let Some(children) = children.as_ref() {
            children.endpoint.release(proof)?;
        }
        // Child unregistered and all producers joined; only now may Linux
        // unregister/free the original wiphy and its channel arrays.
        drop(children.take().map(ManuallyDrop::into_inner));
        Ok(())
    }
}
