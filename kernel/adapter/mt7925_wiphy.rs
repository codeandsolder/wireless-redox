// SPDX-License-Identifier: GPL-2.0-only
//! Publish the actual boot inventory, with an explicit qualified frontend
//! contract, through the native cfg80211 wiphy owner. Registration runs
//! outside the PCI Port mutex because Linux can invoke regulatory callbacks.

use core::{
    num::{NonZeroU64, NonZeroUsize},
    sync::atomic::{AtomicU64, Ordering},
};
use kernel::{prelude::*, sync::Arc};
use wireless_ieee80211::channel::Band;
use wireless_mt7925::{
    legacy::Modulation,
    profile::{self, BandProfile, Limits, Profile, Role},
    scan,
};

use super::{
    legacy_netdev,
    mt7925_driver::{Frontend, Port},
    mt7925_interface::{Child, Interfaces},
    mt7925_netdev::Selector,
    mt7925_regulatory::{Upper, Worker},
    wiphy,
};

struct Storage {
    band: u8,
    channels: KVVec<wiphy::ChannelSpec>,
    rates: KVVec<wiphy::Rate>,
    legacy: wiphy::LegacyCaps,
    roles: [wiphy::RoleCaps; 5],
}

fn legacy(profile: BandProfile) -> wiphy::LegacyCaps {
    let mut caps = wiphy::LegacyCaps::default();
    if let Some(ht) = profile.ht() {
        caps.ht_present = 1;
        caps.ht_cap = ht.cap;
        caps.ht_factor = ht.factor;
        caps.ht_density = ht.density;
        caps.ht_mcs = ht.mcs;
    }
    if let Some(vht) = profile.vht() {
        caps.vht_present = 1;
        caps.vht_cap = vht.cap;
        caps.vht_mcs = vht.mcs;
    }
    caps
}

fn role(profile: BandProfile, role: Role) -> wiphy::RoleCaps {
    let mut caps = wiphy::RoleCaps::default();
    if let Some(he) = profile.he(role) {
        caps.he_present = 1;
        caps.he_mac = he.mac;
        caps.he_phy = he.phy;
        caps.he_mcs = he.mcs;
        caps.he_ppe = he.ppe;
        caps.he_6ghz = he.six_ghz;
    }
    if let Some(eht) = profile.eht(role) {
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
    fn prepare(profile: BandProfile) -> Result<Self> {
        let band = match profile.band() {
            Band::Ghz2 => 0,
            Band::Ghz5 => 1,
            Band::Ghz6 => 2,
            _ => return Err(EINVAL),
        };
        let mut channels = KVVec::new();
        let flags = profile.flags();
        for channel in profile.channels() {
            channels.push(
                wiphy::ChannelSpec::new(channel, flags, profile.power_dbm())?,
                GFP_KERNEL,
            )?;
        }
        let mut rates = KVVec::with_capacity(profile.rates().len(), GFP_KERNEL)?;
        for rate in profile.rates().iter().copied() {
            rates.push(
                wiphy::Rate {
                    flags: u32::from(rate.modulation == Modulation::Cck),
                    bitrate: rate.bitrate,
                    value: rate.hardware(),
                    short_value: rate.short(),
                },
                GFP_KERNEL,
            )?;
        }
        Ok(Self {
            band,
            channels,
            rates,
            legacy: legacy(profile),
            roles: core::array::from_fn(|index| {
                Role::ALL
                    .get(index)
                    .map_or_else(wiphy::RoleCaps::default, |&r| role(profile, r))
            }),
        })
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

static RADIO_SERIAL: AtomicU64 = AtomicU64::new(0);

fn next_id() -> Result<NonZeroU64> {
    let previous = RADIO_SERIAL
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |serial| {
            serial.checked_add(1)
        })
        .map_err(|_| EOVERFLOW)?;
    NonZeroU64::new(previous + 1).ok_or(EOVERFLOW)
}

fn error(e: profile::Error) -> Error {
    match e {
        profile::Error::Mac | profile::Error::Geometry => EINVAL,
        profile::Error::NoBand => ENODEV,
    }
}

/// Sole registered radio plus its exact immutable advertised inventory.
/// The frontend owns this through child interface teardown.
pub(crate) struct Radio<P: Frontend, C: Upper<P>> {
    pub(crate) registered: wiphy::Registered<Arc<Worker<P, C>>>,
    pub(crate) profile: Profile,
    port: Arc<Port<P>>,
    interfaces: Arc<Interfaces>,
}

impl<P: Frontend, C: Upper<P>> Radio<P, C> {
    /// Register using the actual original boot inventory and qualified
    /// frontend limits. Linux takes its own copies of every band record.
    /// # Safety
    /// Call only from the serialized original Frontend publish phase,
    /// outside RTNL, wiphy and Port locks. The frontend implements every
    /// advertised mode/role and joins/removes all child interfaces before
    /// dropping this radio. No producer may reenter the Port from wiphy
    /// callbacks; they only queue work under the original callback contract.
    pub(crate) unsafe fn register(
        port: Arc<Port<P>>,
        limits: Limits,
        ops: C,
        drain_ms: NonZeroU64,
        scan_ms: NonZeroU64,
    ) -> Result<Self> {
        let (parent, profile, gate, routes, interfaces) = port.with_live(|live| {
            if live.context.resources.epoch() != port.epoch()
                || live.inventory.epoch() != port.epoch()
            {
                return Err(ENODEV);
            }
            Ok((
                live.context.resources.device().clone(),
                Profile::new(live.inventory.capabilities, limits).map_err(error)?,
                live.context.host_gate(),
                live.context.scan_routes(),
                live.context.interfaces(),
            ))
        })??;
        let mut storage = KVVec::new();
        for band in profile.bands() {
            storage.push(Storage::prepare(band)?, GFP_KERNEL)?;
        }
        let mut views = KVVec::with_capacity(storage.len(), GFP_KERNEL)?;
        for band in storage.iter() {
            views.push(band.view(), GFP_KERNEL)?;
        }
        let linux = wiphy::Profile {
            mac: profile.mac(),
            tx_antennas: u32::from(profile.antenna_mask()),
            rx_antennas: u32::from(profile.antenna_mask()),
            roles: profile.roles().bits(),
            scan_ssids: u8::try_from(scan::MAX_FILTERS).map_err(|_| EOVERFLOW)?,
            scan_ie: u16::try_from(scan::MAX_IMMEDIATE_IE_LEN).map_err(|_| EOVERFLOW)?,
            random_scan: profile.random_scan(),
            bands: views.as_slice(),
        };
        // SAFETY: actual retained parent, copied boot profile, fresh radio
        // identity and serialized original frontend registration above.
        let worker = Worker::allocate(
            port.clone(),
            gate,
            profile,
            ops,
            drain_ms,
            scan_ms,
            routes,
            interfaces.clone(),
        )?;
        let registered =
            unsafe { wiphy::Registered::register(&parent, next_id()?, &linux, worker.clone()) }?;
        Worker::attach_scan_reporter(&worker, registered.controller())?;
        Ok(Self {
            registered,
            profile,
            port,
            interfaces,
        })
    }

    /// Register a data child using the original native interface owner.
    /// # Safety
    /// The caller retains this Radio through child teardown, serializes
    /// MLME, and invokes registration/retirement outside Linux/Port locks.
    pub(crate) unsafe fn register_interface<S: Selector<P>>(
        &self,
        name: &CStr,
        mac: [u8; 6],
        role: legacy_netdev::Role,
        id: NonZeroU64,
        capacity: NonZeroUsize,
        budget: NonZeroUsize,
        selector: S,
    ) -> Result<Child<P, S>> {
        let advertised = match role {
            legacy_netdev::Role::Station => Role::Station,
            legacy_netdev::Role::Ap => Role::Ap,
            legacy_netdev::Role::P2pClient => Role::P2pClient,
            legacy_netdev::Role::P2pGo => Role::P2pGo,
        };
        if !self.profile.roles().contains(advertised) {
            return Err(ENOTSUPP);
        }
        // SAFETY: original radio and Port retained by caller's contract.
        unsafe {
            Child::register(
                self.port.clone(),
                self.interfaces.clone(),
                &self.registered,
                name,
                mac,
                role,
                id,
                capacity,
                budget,
                selector,
            )
        }
    }
}
