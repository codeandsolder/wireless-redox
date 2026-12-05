// SPDX-License-Identifier: GPL-2.0-only
//! Bind the shared cfg80211 monitor wiphy to the exact live ath12k HIF.
//!
//! The platform supplies its firmware/board-derived band capability
//! profile. cfg80211 owns the current regulatory view. No initial channel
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
    transport::{BootIdentity, VifTarget},
    wmi_init::Radio,
    wmi_vdev::Streams,
};
use wireless_cfg80211::scan::Ticket;
use wireless_ieee80211::channel::Band;

use super::{hif_start, htc, monitor_netdev, wiphy};

const MONITOR_ROLE: u8 = 1 << 4;

#[pin_data]
struct Policy<P: htc::Protocol> {
    radio: Radio,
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
        let request = Request {
            primary: channel.channel()?,
            center_mhz: channel.center,
            width_mhz: channel.width,
            max_power: channel.power,
            max_reg_power: channel.reg_power,
            max_antenna_gain: channel.antenna_gain,
            passive: channel.passive(),
            radar: channel.radar(),
        };
        let tuning = request.tuning(self.radio).map_err(|_| EINVAL)?;
        let endpoint = self.endpoint.lock();
        monitor_netdev::Registered::set_tuning(
            endpoint.as_ref().ok_or(ENODEV)?,
            interface,
            Some(tuning),
        )
    }

    fn revoke(&self) {
        if let Some(endpoint) = self.endpoint.lock().as_ref() {
            // If HIF closed, recovery already revoked radio admission.
            // Other failures transition the endpoint to fenced recovery.
            let _ = monitor_netdev::Registered::set_tuning(endpoint, None, None);
        }
    }

    fn regulatory(&self, _: wiphy::RegulatoryChange) {
        // Monitor-only wiphy revalidates the original value geometry
        // directly under cfg80211's lock, without a scan inventory copy.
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
    /// Caller supplies the exact firmware/board-derived capability profile
    /// (including regulatory power/flags), retains the module, serializes
    /// with recovery, and transfers the returned owner into that graph.
    /// Called outside RTNL, wiphy, HIF and group locks.
    pub(crate) unsafe fn register(
        hif: &hif_start::Owner<P>,
        profile: &wiphy::Profile<'_>,
        name: &CStr,
        rts_threshold: u32,
    ) -> Result<Arc<Self>> {
        let ready = hif.with_runtime(|runtime| {
            runtime
                .controller
                .radio_ready()
                .map_err(|_| EIO)?
                .ok_or(ENODEV)
        })?;
        let radio = ready.plan().radio();
        if profile.roles != MONITOR_ROLE
            || profile.mac != ready.mac()
            || profile.scan_ssids != 0
            || profile.scan_ie != 0
            || profile.random_scan
        {
            return Err(EINVAL);
        }
        // Validate that every advertised channel actually belongs to the
        // selected PHY's physical band. This is not regulatory authority.
        let mut tx_antennas = 0;
        let mut rx_antennas = 0;
        for band in profile.bands {
            for channel in band.channels {
                let channel = channel.channel()?;
                let mhz = channel.frequency_khz().ok_or(EINVAL)? / 1000;
                let limits = radio.band(channel.band).ok_or(EINVAL)?;
                tx_antennas |= limits.tx_chains;
                rx_antennas |= limits.rx_chains;
                if !limits.contains(mhz) || limits.streams().is_none() {
                    return Err(EINVAL);
                }
            }
        }
        if profile.tx_antennas != tx_antennas || profile.rx_antennas != rx_antennas {
            return Err(EINVAL);
        }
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
                radio,
                endpoint <- kernel::new_mutex!(None, "ath12k-monitor-wiphy-endpoint"),
            }),
            GFP_KERNEL,
        )?;
        let parent = hif.parent()?;
        // SAFETY: profile, original parent and module lifetime are bound
        // to the current HIF; no child is yet published.
        let radio = unsafe {
            wiphy::Registered::register(&parent, hif.boot().generation, profile, policy.clone())
        }?;
        // SAFETY: the returned owner retains the original wiphy before
        // publishing the child. No authorized channel exists yet.
        let endpoint =
            unsafe { monitor_netdev::Registered::register(hif, radio.raw(), name, config) }?;
        *policy.endpoint.lock() = Some(endpoint.clone());
        *owner.children.lock() = Some(ManuallyDrop::new(Children { radio, endpoint }));
        Ok(owner)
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
