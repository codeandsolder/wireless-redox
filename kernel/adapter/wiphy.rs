// SPDX-License-Identifier: GPL-2.0-only
//! Original Linux wiphy and asynchronous cfg80211 scan request ownership.
//! Linux ABI structures are copied by the C bridge; policy and lifetimes
//! remain in Rust. No original scan request pointer escapes this module.

use core::{num::NonZeroU64, ptr::NonNull};
use kernel::{
    prelude::*,
    sync::{Arc, ArcBorrow, Mutex},
};
use wireless_cfg80211::scan::{self, Owner, Ticket};
use wireless_ieee80211::{
    channel::{Band, Channel},
    element::Elements,
    frame::Frame,
    management::Header,
};

use super::streaming::DeviceRef;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct ChannelSpec {
    pub(crate) frequency: u32,
    pub(crate) flags: u32,
    pub(crate) power: i32,
    pub(crate) number: u16,
    pub(crate) band: u8,
    reserved: u8,
}

impl ChannelSpec {
    pub(crate) fn new(channel: Channel, flags: u32, power: i32) -> Result<Self> {
        let band = match channel.band {
            Band::Ghz2 => 0,
            Band::Ghz5 => 1,
            Band::Ghz6 => 2,
            _ => return Err(EINVAL),
        };
        Ok(Self {
            frequency: channel.frequency_khz().ok_or(EINVAL)?,
            flags,
            power,
            number: channel.number,
            band,
            reserved: 0,
        })
    }

    pub(crate) fn channel(self) -> Result<Channel> {
        let band = match self.band {
            0 => Band::Ghz2,
            1 => Band::Ghz5,
            2 => Band::Ghz6,
            _ => return Err(EINVAL),
        };
        let channel = Channel {
            band,
            number: self.number,
        };
        if channel.frequency_khz() != Some(self.frequency) {
            return Err(EINVAL);
        }
        Ok(channel)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Rate {
    pub(crate) flags: u32,
    pub(crate) bitrate: u16,
    pub(crate) value: u16,
    pub(crate) short_value: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct LegacyCaps {
    pub(crate) ht_present: u8,
    pub(crate) vht_present: u8,
    pub(crate) ht_factor: u8,
    pub(crate) ht_density: u8,
    pub(crate) ht_cap: u16,
    pub(crate) vht_cap: u32,
    pub(crate) ht_mcs: [u8; 16],
    pub(crate) vht_mcs: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct RoleCaps {
    pub(crate) he_present: u8,
    pub(crate) eht_present: u8,
    pub(crate) he_mac: [u8; 6],
    pub(crate) he_phy: [u8; 11],
    pub(crate) he_mcs: [u8; 12],
    pub(crate) he_ppe: [u8; 25],
    pub(crate) he_6ghz: [u8; 2],
    pub(crate) eht_mac: [u8; 2],
    pub(crate) eht_phy: [u8; 9],
    pub(crate) eht_mcs: [u8; 9],
    pub(crate) eht_ppe: [u8; 32],
}

/// Capabilities must be derived from the exact boot inventory and the
/// actual upper implementation. Station/AP/P2P capabilities are separate.
pub(crate) struct BandProfile<'a> {
    pub(crate) band: u8,
    pub(crate) channels: &'a [ChannelSpec],
    pub(crate) rates: &'a [Rate],
    pub(crate) legacy: &'a LegacyCaps,
    pub(crate) roles: &'a [RoleCaps; 5],
}

pub(crate) struct Profile<'a> {
    pub(crate) mac: [u8; 6],
    pub(crate) tx_antennas: u32,
    pub(crate) rx_antennas: u32,
    pub(crate) roles: u8,
    pub(crate) scan_ssids: u8,
    pub(crate) scan_ie: u16,
    pub(crate) random_scan: bool,
    pub(crate) bands: &'a [BandProfile<'a>],
}

#[repr(C)]
struct View {
    interface: *const c_void,
    ie: *const u8,
    ie_len: usize,
    channels: u32,
    ssids: u32,
    flags: u32,
    duration: u16,
    duration_mandatory: u8,
    no_cck: u8,
    scan_6ghz: u8,
    first_part: u8,
    tsf_link: i8,
    bssid: [u8; 6],
    mac: [u8; 6],
    mask: [u8; 6],
    random_mac: [u8; 6],
    rates_restricted: u8,
    hints: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Ssid {
    len: u8,
    data: [u8; 32],
}
impl Ssid {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.data[..usize::from(self.len)]
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Hint {
    pub(crate) short_ssid: u32,
    pub(crate) channel: u32,
    pub(crate) bssid: [u8; 6],
    pub(crate) short_ssid_valid: u8,
    pub(crate) unsolicited_probe: u8,
    pub(crate) psc_no_listen: u8,
    pub(crate) psd_20: i8,
}

/// Copy of every input needed by a deferred scan, including restrictions
/// the firmware may not implement. The upper policy must not ignore them.
pub(crate) struct ScanInput {
    pub(crate) channels: KVVec<ChannelSpec>,
    pub(crate) ssids: KVVec<Ssid>,
    pub(crate) ies: KVVec<u8>,
    pub(crate) rates: [u32; 3],
    pub(crate) flags: u32,
    pub(crate) duration: u16,
    pub(crate) duration_mandatory: bool,
    pub(crate) no_cck: bool,
    pub(crate) scan_6ghz: bool,
    pub(crate) first_part: bool,
    pub(crate) tsf_link: i8,
    pub(crate) bssid: [u8; 6],
    pub(crate) mac: [u8; 6],
    pub(crate) mask: [u8; 6],
    pub(crate) random_mac: Option<[u8; 6]>,
    pub(crate) rates_restricted: bool,
    pub(crate) hints: KVVec<Hint>,
}

/// Identity only; no dereference of an unregistered wireless_dev.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Interface(NonNull<c_void>);
// SAFETY: this is an opaque identity, never a borrowed C object.
unsafe impl Send for Interface {}
unsafe impl Sync for Interface {}

impl Interface {
    pub(crate) fn from_raw(raw: *const c_void) -> Result<Self> {
        Ok(Self(NonNull::new(raw.cast_mut()).ok_or(EINVAL)?))
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct RegulatoryChannel {
    pub(crate) channel: ChannelSpec,
    pub(crate) max_reg_power: i32,
    pub(crate) antenna_gain: i32,
    pub(crate) dfs_state: u32,
    pub(crate) cac_ms: u32,
    pub(crate) psd: i8,
}

pub(crate) struct RegulatoryChange {
    pub(crate) country: Option<[u8; 2]>,
    pub(crate) initiator: u8,
    pub(crate) dfs_region: u8,
    pub(crate) environment: u8,
    /// Snapshot under the original cfg80211 regulatory callback. A failed
    /// allocation or read must revoke, never preserve stale RF authority.
    pub(crate) channels: Result<KVVec<RegulatoryChannel>>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct MonitorChannel {
    pub(crate) primary: u32,
    pub(crate) center: u32,
    pub(crate) flags: u32,
    pub(crate) power: i32,
    pub(crate) reg_power: i32,
    pub(crate) antenna_gain: i32,
    pub(crate) width: u16,
    pub(crate) number: u16,
    pub(crate) band: u8,
    passive: u8,
    radar: u8,
    pub(crate) noht: u8,
    pub(crate) dfs_region: u8,
    pub(crate) psd: i8,
}

impl MonitorChannel {
    pub(crate) fn channel(self) -> Result<Channel> {
        let band = match self.band {
            0 => Band::Ghz2,
            1 => Band::Ghz5,
            2 => Band::Ghz6,
            _ => return Err(EINVAL),
        };
        let channel = Channel {
            band,
            number: self.number,
        };
        if channel.frequency_khz() != self.primary.checked_mul(1000) {
            return Err(EINVAL);
        }
        Ok(channel)
    }

    pub(crate) fn passive(self) -> bool {
        self.passive != 0
    }

    pub(crate) fn radar(self) -> bool {
        self.radar != 0
    }
}

#[repr(C)]
struct Callbacks {
    scan: unsafe extern "C" fn(*const c_void, *mut c_void, *const View) -> c_int,
    abort: unsafe extern "C" fn(*const c_void, *const c_void),
    monitor_channel:
        unsafe extern "C" fn(*const c_void, *const c_void, *const MonitorChannel) -> c_int,
    regulatory: unsafe extern "C" fn(*const c_void, *mut c_void, *const u8, u8, u8, u8),
}

unsafe extern "C" {
    fn wireless_redox_monitor_revalidate(
        wiphy: *mut c_void,
        old: *const MonitorChannel,
        out: *mut MonitorChannel,
    ) -> c_int;
    fn wireless_redox_wiphy_alloc(
        parent: *mut c_void,
        mac: *const u8,
        owner: *const c_void,
        ops: *const Callbacks,
        roles: u8,
        tx_antennas: u32,
        rx_antennas: u32,
        scan_ssids: u8,
        scan_ie: u16,
        random_scan: bool,
        output: *mut *mut c_void,
    ) -> c_int;
    fn wireless_redox_wiphy_band(
        wiphy: *mut c_void,
        band: u8,
        channels: *const ChannelSpec,
        count: u32,
        rates: *const Rate,
        n_rates: u32,
        legacy: *const LegacyCaps,
        roles_caps: *const RoleCaps,
        roles: u8,
    ) -> c_int;
    fn wireless_redox_wiphy_register(wiphy: *mut c_void) -> c_int;
    fn wireless_redox_wiphy_refresh_regulatory(wiphy: *mut c_void);
    fn wireless_redox_wiphy_channel_count(wiphy: *const c_void, band: u8) -> u32;
    fn wireless_redox_wiphy_channel(
        wiphy: *const c_void,
        band: u8,
        index: u32,
        output: *mut RegulatoryChannel,
    ) -> c_int;
    fn wireless_redox_wiphy_free(wiphy: *mut c_void, registered: bool);
    fn wireless_redox_scan_channel(req: *const c_void, index: u32, out: *mut ChannelSpec) -> c_int;
    fn wireless_redox_scan_ssid(req: *const c_void, index: u32, out: *mut Ssid) -> c_int;
    fn wireless_redox_scan_hint(req: *const c_void, index: u32, out: *mut Hint) -> c_int;
    fn wireless_redox_scan_rates(req: *const c_void, band: u8) -> u32;
    fn wireless_redox_scan_done(req: *mut c_void, aborted: bool);
    fn wireless_redox_wiphy_bss(
        wiphy: *mut c_void,
        frequency: u32,
        frame: *const u8,
        length: usize,
        signal: i32,
    ) -> c_int;
}

#[derive(Clone, Copy)]
struct Raw(NonNull<c_void>);
// SAFETY: raw identities are accessed only under the original state mutex
// and are never independently freed or dereferenced.
unsafe impl Send for Raw {}

impl ScanInput {
    fn copy(req: Raw, view: &View) -> Result<Self> {
        if view.channels == 0
            || view.channels > 192
            || view.ssids > 255
            || view.ie_len > u16::MAX as usize
        {
            return Err(EINVAL);
        }
        let mut channels = KVVec::with_capacity(view.channels as usize, GFP_KERNEL)?;
        for index in 0..view.channels {
            let mut channel = ChannelSpec::default();
            // SAFETY: original cfg80211 callback retains request and arrays.
            kernel::error::to_result(unsafe {
                wireless_redox_scan_channel(req.0.as_ptr(), index, &mut channel)
            })?;
            channel.channel()?;
            channels.push(channel, GFP_KERNEL)?;
        }
        let mut ssids = KVVec::with_capacity(view.ssids as usize, GFP_KERNEL)?;
        for index in 0..view.ssids {
            let mut ssid = Ssid::default();
            // SAFETY: original request and checked index.
            kernel::error::to_result(unsafe {
                wireless_redox_scan_ssid(req.0.as_ptr(), index, &mut ssid)
            })?;
            ssids.push(ssid, GFP_KERNEL)?;
        }
        let mut hints = KVVec::with_capacity(view.hints as usize, GFP_KERNEL)?;
        for index in 0..view.hints {
            let mut hint = Hint::default();
            // SAFETY: original request and checked index.
            kernel::error::to_result(unsafe {
                wireless_redox_scan_hint(req.0.as_ptr(), index, &mut hint)
            })?;
            hints.push(hint, GFP_KERNEL)?;
        }
        let mut ies = KVVec::with_capacity(view.ie_len, GFP_KERNEL)?;
        if view.ie_len != 0 {
            if view.ie.is_null() {
                return Err(EINVAL);
            }
            // SAFETY: cfg80211 retains the initialized IE extent in callback.
            ies.extend_from_slice(
                unsafe { core::slice::from_raw_parts(view.ie, view.ie_len) },
                GFP_KERNEL,
            )?;
        }
        Ok(Self {
            channels,
            ssids,
            ies,
            hints,
            // SAFETY: original request; fixed three supported band indices.
            rates: [0, 1, 2].map(|band| unsafe { wireless_redox_scan_rates(req.0.as_ptr(), band) }),
            flags: view.flags,
            duration: view.duration,
            duration_mandatory: view.duration_mandatory != 0,
            no_cck: view.no_cck != 0,
            scan_6ghz: view.scan_6ghz != 0,
            first_part: view.first_part != 0,
            tsf_link: view.tsf_link,
            bssid: view.bssid,
            mac: view.mac,
            mask: view.mask,
            random_mac: (view.flags & (1 << 3) != 0).then_some(view.random_mac),
            rates_restricted: view.rates_restricted != 0,
        })
    }
}

/// # Safety
/// Callbacks run under the Linux wiphy lock and this owner's state mutex.
/// They may enqueue work but must not wait on firmware, reenter the owner,
/// take RTNL or synchronously complete. Monitor callbacks may serialize
/// the endpoint and HIF admission, whose callbacks never reenter wiphy. A failed start must not leave
/// any queued producer. join() runs outside both locks, stops/joins all
/// producers and invalidates their upper routes before returning.
/// The frontend retains its module for every Controller clone.
pub(crate) unsafe trait Operations: Send + Sync + 'static {
    fn start(&self, ticket: Ticket, interface: Interface, request: ScanInput) -> Result;
    fn abort(&self, ticket: Ticket);
    /// Original cfg80211 chandef has been validated under the wiphy lock.
    /// Queue the value-only request to the exact endpoint, never take RTNL.
    fn monitor_channel(&self, interface: Option<Interface>, channel: MonitorChannel) -> Result;
    /// Immediately invalidate old host RF admission before allocating the
    /// snapshot. No synchronous MCU or Port operation is permitted here.
    fn revoke(&self);
    /// Queue the actual native fence and programming; a failed snapshot
    /// must leave RF admission closed.
    fn regulatory(&self, change: RegulatoryChange);
    fn join(&self);
}

struct State {
    wiphy: Option<Raw>,
    scan: Owner<Interface, Raw>,
    monitor: Option<(Option<Interface>, MonitorChannel)>,
    closed: bool,
}

#[pin_data]
pub(crate) struct Controller<C: Operations> {
    ops: C,
    monitor_only: bool,
    #[pin]
    state: Mutex<State>,
}

fn error(e: scan::Error) -> Error {
    match e {
        scan::Error::Busy => EBUSY,
        scan::Error::Closed => ENODEV,
        scan::Error::Exhausted => EOVERFLOW,
        scan::Error::Stale => EINVAL,
    }
}

impl<C: Operations> Controller<C> {
    fn allocate(id: NonZeroU64, roles: u8, ops: C) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                ops,
                monitor_only: roles == 1 << 4,
                state <- kernel::new_mutex!(State { wiphy: None, scan: Owner::new(id), monitor: None, closed: false }, "wireless-wiphy"),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) fn running(&self, ticket: Ticket) -> bool {
        self.state.lock().scan.running(ticket)
    }

    /// The caller has stopped the original scan producer, including all
    /// firmware batches and BSS publication, before completion.
    pub(crate) fn complete(
        &self,
        ticket: Ticket,
        aborted: bool,
        admitted: impl FnOnce() -> bool,
    ) -> Result {
        let mut state = self.state.lock();
        // Regulatory revocation holds the same state lock. Recheck the
        // original revision at publication, not before waiting for it.
        let done = state
            .scan
            .complete(ticket, aborted || !admitted())
            .map_err(error)?;
        // SAFETY: exact accepted request, exclusively taken from the lane.
        unsafe { wireless_redox_scan_done(done.request.0.as_ptr(), done.aborted) };
        Ok(())
    }

    /// Report a qualified native beacon/probe response. Only the exact
    /// currently running scan can populate this path.
    pub(crate) fn report_bss(
        &self,
        ticket: Ticket,
        channel: Channel,
        signal_mbm: i32,
        bytes: &[u8],
        admitted: impl FnOnce() -> bool,
    ) -> Result {
        let frame = Frame::parse(bytes).map_err(|_| EINVAL)?;
        let header = Header::parse(frame).map_err(|_| EINVAL)?;
        if !matches!(header.control.subtype(), 5 | 8)
            || header.control.protected()
            || header
                .addresses
                .bssid
                .is_none_or(|mac| mac[0] & 1 != 0 || mac == [0; 6])
            || frame.body().len() < 12
            || Elements::new(&frame.body()[12..]).any(|ie| ie.is_err())
        {
            return Err(EINVAL);
        }
        let state = self.state.lock();
        if !state.scan.running(ticket) || !admitted() {
            return Err(ENODEV);
        }
        let radio = state.wiphy.ok_or(ENODEV)?;
        // SAFETY: state retains the original wiphy until publication ends;
        // frame bytes and checked length remain borrowed for the C call.
        kernel::error::to_result(unsafe {
            wireless_redox_wiphy_bss(
                radio.0.as_ptr(),
                channel.frequency_khz().ok_or(EINVAL)?,
                bytes.as_ptr(),
                bytes.len(),
                signal_mbm,
            )
        })
    }

    /// Stop host publication and detach the exact Linux request before
    /// NETDEV_DOWN can complete/free it. Native cancellation is queued,
    /// not joined under RTNL/wiphy. Its separate producer retains the
    /// native ticket, so a subsequent scan cannot reuse the lane early.
    pub(crate) fn interface_down(&self, interface: Interface) {
        let mut state = self.state.lock();
        if let Some((ticket, done)) = state.scan.detach_interface(interface) {
            self.ops.abort(ticket);
            // SAFETY: sole original request, removed under the same lock
            // as report/completion. Linux has not been notified by us yet.
            unsafe { wireless_redox_scan_done(done.request.0.as_ptr(), true) };
        }
    }

    fn close(&self) {
        {
            let mut state = self.state.lock();
            if state.closed {
                return;
            }
            state.closed = true;
            state.monitor = None;
            if let Some(ticket) = state.scan.close() {
                self.ops.abort(ticket);
            }
        }
        self.ops.join();
        let mut state = self.state.lock();
        if let Some(ticket) = state.scan.active()
            && let Ok(done) = state.scan.complete(ticket, true)
        {
            // SAFETY: original accepted request retained until all
            // producers joined; Linux has not been notified before.
            unsafe { wireless_redox_scan_done(done.request.0.as_ptr(), true) };
        }
        state.wiphy = None;
    }

    const CALLBACKS: Callbacks = Callbacks {
        scan: Self::scan,
        abort: Self::abort,
        monitor_channel: Self::monitor_channel,
        regulatory: Self::regulatory,
    };

    unsafe extern "C" fn scan(
        owner: *const c_void,
        request: *mut c_void,
        view: *const View,
    ) -> c_int {
        // SAFETY: registration retains the Arc throughout callbacks.
        let this = unsafe { ArcBorrow::<Self>::from_raw(owner.cast()) };
        let result = (|| {
            let raw = Raw(NonNull::new(request).ok_or(EINVAL)?);
            // SAFETY: original stack view is valid throughout the callback.
            let view = unsafe { view.as_ref() }.ok_or(EINVAL)?;
            let interface = Interface::from_raw(view.interface)?;
            let mut state = this.state.lock();
            let ticket = state
                .scan
                .begin(interface, raw)
                .map_err(|(e, _)| error(e))?;
            let result = ScanInput::copy(raw, view)
                .and_then(|input| this.ops.start(ticket, interface, input));
            if result.is_err() {
                state.scan.reject(ticket).map_err(error)?;
            }
            result
        })();
        result.err().map_or(0, Error::to_errno)
    }

    unsafe extern "C" fn abort(owner: *const c_void, interface: *const c_void) {
        // SAFETY: registration retains the Arc throughout callbacks.
        let this = unsafe { ArcBorrow::<Self>::from_raw(owner.cast()) };
        if let Ok(interface) = Interface::from_raw(interface)
            && let Some(ticket) = this.state.lock().scan.abort(interface)
        {
            this.ops.abort(ticket);
        }
    }

    unsafe extern "C" fn monitor_channel(
        owner: *const c_void,
        interface: *const c_void,
        channel: *const MonitorChannel,
    ) -> c_int {
        // SAFETY: original registration and stack value survive this call.
        let this = unsafe { ArcBorrow::<Self>::from_raw(owner.cast()) };
        let result = (|| {
            let channel = unsafe { channel.as_ref() }.copied().ok_or(EINVAL)?;
            channel.channel()?;
            let interface = if interface.is_null() {
                None
            } else {
                Some(Interface::from_raw(interface)?)
            };
            let mut state = this.state.lock();
            if state.closed {
                return Err(ENODEV);
            }
            this.ops.monitor_channel(interface, channel)?;
            if this.monitor_only {
                state.monitor = Some((interface, channel));
            }
            Ok(())
        })();
        result.err().map_or(0, Error::to_errno)
    }

    fn regulatory_channels(wiphy: *mut c_void) -> Result<KVVec<RegulatoryChannel>> {
        let mut channels = KVVec::new();
        for band in 0..3 {
            // SAFETY: cfg80211 holds the original wiphy for its regulatory
            // callback and the channel arrays remain stable throughout it.
            let count = unsafe { wireless_redox_wiphy_channel_count(wiphy, band) };
            for index in 0..count {
                let mut channel = RegulatoryChannel::default();
                // SAFETY: checked original band/index and writable result.
                kernel::error::to_result(unsafe {
                    wireless_redox_wiphy_channel(wiphy, band, index, &mut channel)
                })?;
                channel.channel.channel()?;
                channels.push(channel, GFP_KERNEL)?;
            }
        }
        Ok(channels)
    }

    unsafe extern "C" fn regulatory(
        owner: *const c_void,
        wiphy: *mut c_void,
        country: *const u8,
        initiator: u8,
        dfs_region: u8,
        environment: u8,
    ) {
        // SAFETY: registration retains the Arc; optional country contains
        // the two original alpha2 bytes during this callback.
        let this = unsafe { ArcBorrow::<Self>::from_raw(owner.cast()) };
        let mut state = this.state.lock();
        if !state.closed {
            this.ops.revoke();
            // SAFETY: the C notifier supplies two bytes for this callback.
            let country = unsafe { country.cast::<[u8; 2]>().as_ref() }.copied();
            this.ops.regulatory(RegulatoryChange {
                country,
                initiator,
                dfs_region,
                environment,
                channels: Self::regulatory_channels(wiphy),
            });
            if this.monitor_only
                && let Some((interface, old)) = state.monitor
            {
                let mut fresh = old;
                // SAFETY: cfg80211 retains the original wiphy lock.
                let validated = kernel::error::to_result(unsafe {
                    wireless_redox_monitor_revalidate(wiphy, &old, &mut fresh)
                });
                if validated.is_ok() && this.ops.monitor_channel(interface, fresh).is_ok() {
                    state.monitor = Some((interface, fresh));
                }
            }
        }
    }
}

/// Host request detachment used by the original data netdev's stop
/// callback. It must not synchronously wait for a native worker.
pub(crate) trait InterfaceStop: Send + Sync {
    fn interface_down(&self, interface: Interface);
}

impl<C: Operations> InterfaceStop for Controller<C> {
    fn interface_down(&self, interface: Interface) {
        self.interface_down(interface);
    }
}

/// Sole registered radio owner. Netdevs must be destroyed first; the
/// original callbacks and their module remain pinned until unregister.
/// Call shutdown before removing children when a scan may still own one.
pub(crate) struct Registered<C: Operations> {
    controller: Arc<Controller<C>>,
    wiphy: Raw,
    registered: bool,
}

impl<C: Operations> Registered<C> {
    /// # Safety
    /// All advertised capabilities are supported by this boot and actual
    /// upper implementation. Destroy all children before dropping this
    /// radio; register/drop outside RTNL, wiphy and native Port gates.
    pub(crate) unsafe fn register(
        parent: &DeviceRef,
        id: NonZeroU64,
        profile: &Profile<'_>,
        ops: C,
    ) -> Result<Self> {
        if profile.bands.is_empty() || profile.bands.len() > 3 {
            return Err(EINVAL);
        }
        let controller = Controller::allocate(id, profile.roles, ops)?;
        let mut raw = core::ptr::null_mut();
        // SAFETY: original live device; C copies callback table and MAC.
        kernel::error::to_result(unsafe {
            wireless_redox_wiphy_alloc(
                parent.raw().cast(),
                profile.mac.as_ptr(),
                Arc::as_ptr(&controller).cast(),
                &Controller::<C>::CALLBACKS,
                profile.roles,
                profile.tx_antennas,
                profile.rx_antennas,
                profile.scan_ssids,
                profile.scan_ie,
                profile.random_scan,
                &mut raw,
            )
        })?;
        let wiphy = Raw(NonNull::new(raw).ok_or(EIO)?);
        let mut owner = Self {
            controller,
            wiphy,
            registered: false,
        };
        for band in profile.bands {
            owner.band(band, profile.roles)?;
        }
        owner.controller.state.lock().wiphy = Some(wiphy);
        // SAFETY: every band belongs to the wiphy allocation and callback
        // owner is live before publication.
        kernel::error::to_result(unsafe { wireless_redox_wiphy_register(raw) })?;
        owner.registered = true;
        Ok(owner)
    }

    fn band(&self, band: &BandProfile<'_>, roles: u8) -> Result {
        for (index, channel) in band.channels.iter().enumerate() {
            if channel.band != band.band
                || band.channels[..index]
                    .iter()
                    .any(|old| old.number == channel.number)
            {
                return Err(EINVAL);
            }
            channel.channel()?;
        }
        // SAFETY: private radio, complete borrowed arrays copied by C.
        kernel::error::to_result(unsafe {
            wireless_redox_wiphy_band(
                self.wiphy.0.as_ptr(),
                band.band,
                band.channels.as_ptr(),
                u32::try_from(band.channels.len()).map_err(|_| EOVERFLOW)?,
                band.rates.as_ptr(),
                u32::try_from(band.rates.len()).map_err(|_| EOVERFLOW)?,
                band.legacy,
                band.roles.as_ptr(),
                roles,
            )
        })
    }

    /// Copy the current Linux regulatory view after the child is attached.
    /// Call outside wiphy, RTNL and native controller locks.
    pub(crate) fn refresh_regulatory(&self) {
        // SAFETY: this registration retains the original wiphy. The C
        // helper takes its Linux lock and replays the last notifier metadata.
        unsafe { wireless_redox_wiphy_refresh_regulatory(self.wiphy.0.as_ptr()) };
    }

    /// Stop and join scan and regulatory producers before child retirement.
    /// Call outside RTNL, wiphy and native Port gates. The radio remains
    /// allocated and registered until all children have been removed.
    pub(crate) fn shutdown(&mut self) {
        self.controller.close();
    }

    pub(crate) fn controller(&self) -> Arc<Controller<C>> {
        self.controller.clone()
    }

    /// The caller must retain this owner for the entire netdev lifetime.
    pub(crate) fn raw(&self) -> NonNull<c_void> {
        self.wiphy.0
    }
}

impl<C: Operations> Drop for Registered<C> {
    fn drop(&mut self) {
        self.controller.close();
        // SAFETY: no upper producer remains; all children have been
        // unregistered. Linux joins its remaining cfg80211 callbacks.
        unsafe { wireless_redox_wiphy_free(self.wiphy.0.as_ptr(), self.registered) };
    }
}
