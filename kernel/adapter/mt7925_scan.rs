// SPDX-License-Identifier: GPL-2.0-only
//! Native Linux scan execution under the original PCI Port. One logical
//! host request can span multiple homogeneous firmware batches. Only
//! exact terminal evidence plus the external native event fence advances
//! the cursor. Timeout, cancel acknowledgement and a command result alone
//! never authorize reuse of the untagged firmware completion lane.

use core::num::NonZeroUsize;
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_cfg80211::scan::Ticket as HostTicket;
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mt7925::{
    control::{Bandwidth, ChannelContext},
    offchannel::{self, Progress, ScanTarget, Termination, Ticket},
    regulatory::{self, Permit, Phy, Usage},
    regulatory_gate::{Gate, Ticket as Revision},
    scan::{self, Ies, Plan},
};

use super::{
    mt7925::monotonic_ms,
    mt7925_driver::{Frontend, Live},
    mt7925_offchannel::Controller,
    mt7925_setup::{Context, Failure},
    wiphy::ScanInput,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum State {
    Ready,
    Running(Ticket),
    Stop(Ticket),
    Fence(Ticket),
    Faulted(Ticket),
    Done { aborted: bool },
}

/// The exact original native batch inventory. The caller retains this
/// owner and serializes its operations through the original Port.
/// Host scan ownership is separate and completed only after this retires.
pub(crate) struct Session {
    host: HostTicket,
    gate: Arc<Gate>,
    revision: Revision,
    target: ScanTarget,
    input: ScanInput,
    permits: KVVec<Permit>,
    cursor: usize,
    batch_count: usize,
    native: Option<Ticket>,
    aborted: bool,
}

impl Session {
    /// Resolve every requested channel against the live native regulatory
    /// policy before issuing any command. An active scan can include
    /// listen-only channels, which get a separate passive batch.
    pub(crate) fn prepare<P: Frontend>(
        live: &Live<'_, P>,
        host: HostTicket,
        target: ScanTarget,
        input: ScanInput,
        revision: Revision,
    ) -> Result<Self> {
        // Linux consumes FLUSH and FREQ_KHZ itself. Random MAC was generated
        // once from the original mask by the cfg80211 bridge. Firmware has
        // no demonstrated duration, per-band rate-mask or no-CCK controls.
        const HOST_FLAGS: u32 = (1 << 1) | (1 << 3) | (1 << 13);
        if input.flags & !HOST_FLAGS != 0
            || input.duration != 0
            || input.duration_mandatory
            || input.no_cck
            || input.rates_restricted
            || input.scan_6ghz
            || !input.hints.is_empty()
            || input.tsf_link != -1
        {
            return Err(ENOTSUPP);
        }
        if !live.context.ready_for(target.station.epoch)
            || target.deadline_ms <= monotonic_ms()
            || input.ssids.len() > scan::MAX_FILTERS
        {
            return Err(EINVAL);
        }
        let gate = live.context.host_gate();
        if !gate.current(revision) {
            return Err(EACCES);
        }
        let mut permits = KVVec::with_capacity(input.channels.len(), GFP_KERNEL)?;
        for spec in input.channels.iter().copied() {
            if spec.flags & regulatory::flags::DISABLED != 0 {
                return Err(EACCES);
            }
            let channel = spec.channel()?;
            let active = !input.ssids.is_empty()
                && spec.flags & (regulatory::flags::NO_IR | regulatory::flags::RADAR) == 0;
            permits.push(Self::permit(live.context, channel, active)?, GFP_KERNEL)?;
        }
        let session = Self {
            host,
            gate,
            revision,
            target,
            input,
            permits,
            cursor: 0,
            batch_count: 0,
            native: None,
            aborted: false,
        };
        // Full validation before the first native command.
        session.with_plan(live.context, |_| ())?;
        Ok(session)
    }

    fn permit(context: &Context, channel: Channel, active: bool) -> Result<Permit> {
        let geometry = ChannelContext {
            control: channel,
            center: channel,
            second: None,
            width: Bandwidth::Mhz20,
            streams: [1, 1],
        };
        let phy = if channel.band == Band::Ghz6 {
            Phy::He
        } else {
            Phy::Ofdm
        };
        let denied = |error| match error {
            regulatory::Error::Denied => EACCES,
            _ => EIO,
        };
        if active {
            // Firmware selects the actual legacy probe rate. On 2 GHz
            // both CCK and OFDM must be legal before allowing it to probe.
            let cck = if channel.band == Band::Ghz2 {
                match context.permit(geometry, Usage::Initiate, Phy::Cck) {
                    Ok(_) => true,
                    Err(regulatory::Error::Denied) => false,
                    Err(error) => return Err(denied(error)),
                }
            } else {
                true
            };
            if cck {
                match context.permit(geometry, Usage::Initiate, phy) {
                    Ok(permit) => return Ok(permit),
                    Err(regulatory::Error::Denied) => {}
                    Err(error) => return Err(denied(error)),
                }
            }
        }
        context.permit(geometry, Usage::Listen, phy).map_err(denied)
    }

    fn with_plan<R>(&self, context: &Context, operation: impl FnOnce(Plan<'_>) -> R) -> Result<R> {
        let mut ssids = [&[][..]; scan::MAX_FILTERS];
        for (slot, ssid) in ssids.iter_mut().zip(self.input.ssids.iter()) {
            *slot = ssid.bytes();
        }
        let plan = Plan::new(
            context.regulatory(),
            &self.permits[self.cursor..],
            &ssids[..self.input.ssids.len()],
            self.input.bssid,
            self.input.random_mac,
            Ies {
                common: self.input.ies.as_slice(),
                ..Ies::default()
            },
        )
        .map_err(|_| EACCES)?;
        Ok(operation(plan))
    }

    pub(super) const fn native(&self) -> Option<Ticket> {
        self.native
    }

    pub(super) fn observes(&self) -> bool {
        !self.aborted && self.gate.current(self.revision)
    }

    /// Abort is sticky across batches. Do not release any native ticket.
    pub(crate) fn abort(&mut self) {
        self.aborted = true;
    }

    pub(crate) fn state<P: Frontend>(&self, live: &Live<'_, P>) -> State {
        let Some(ticket) = self.native else {
            if self.aborted || !self.gate.current(self.revision) {
                return State::Done { aborted: true };
            }
            return if self.cursor == self.permits.len() {
                State::Done { aborted: false }
            } else if monotonic_ms() >= self.target.deadline_ms
                || self.permits[self.cursor..]
                    .iter()
                    .any(|permit| !live.context.regulatory().current(*permit))
            {
                State::Done { aborted: true }
            } else {
                State::Ready
            };
        };
        match live.context.offchannel.progress(live.context.regulatory()) {
            Progress::Scanning(id) if id == ticket => {
                if self.aborted || !self.gate.current(self.revision) {
                    State::Stop(ticket)
                } else {
                    State::Running(ticket)
                }
            }
            Progress::StopRequired(id) if id == ticket => State::Stop(ticket),
            Progress::Draining(id) if id == ticket => State::Fence(ticket),
            _ => State::Faulted(ticket),
        }
    }

    /// Issue only the next original batch. A failed start with ambiguous
    /// publication still retains the native operation for fenced recovery.
    #[inline(never)]
    pub(crate) fn start<P: Frontend>(
        &mut self,
        live: &mut Live<'_, P>,
        routes: &Routes,
        antennas: u8,
        can_start: impl FnOnce() -> bool,
    ) -> core::result::Result<(), Failure> {
        if self.state::<P>(live) != State::Ready || !live.context.offchannel_idle() {
            return Err(Failure::Kernel(EBUSY));
        }
        // Split borrows: the plan borrows only input and permit storage,
        // not the native context being mutated by start_scan.
        let mut ssids = [&[][..]; scan::MAX_FILTERS];
        for (slot, ssid) in ssids.iter_mut().zip(self.input.ssids.iter()) {
            *slot = ssid.bytes();
        }
        let mut plan = Plan::new(
            live.context.regulatory(),
            &self.permits[self.cursor..],
            &ssids[..self.input.ssids.len()],
            self.input.bssid,
            self.input.random_mac,
            Ies {
                common: self.input.ies.as_slice(),
                ..Ies::default()
            },
        )
        .map_err(|_| Failure::Kernel(EACCES))?;
        let batch = plan.next().ok_or(Failure::Kernel(EINVAL))?;
        self.batch_count = batch.channels.len();
        let mut installed = None;
        let result =
            live.context
                .start_scan(live.engine, live.stations, self.target, &batch, |ticket| {
                    if !can_start() {
                        return Err(EINTR);
                    }
                    let observation = Observation::new(
                        self.host,
                        self.gate.clone(),
                        self.revision,
                        ticket,
                        batch.channels,
                        antennas,
                    )?;
                    routes.install(observation)?;
                    installed = Some(ticket);
                    Ok(())
                });
        match result {
            Ok(ticket) => {
                self.native = Some(ticket);
                Ok(())
            }
            Err(error) => {
                if let Some(ticket) = installed {
                    routes.discard(ticket);
                }
                // The lane was idle at entry under the original Port.
                // Any retained native ticket therefore belongs to us.
                match live.context.offchannel.progress(live.context.regulatory()) {
                    Progress::Idle => {
                        self.batch_count = 0;
                        self.aborted = !matches!(&error, Failure::Kernel(e) if *e == EBUSY);
                    }
                    Progress::Faulted(ticket)
                    | Progress::Draining(ticket)
                    | Progress::Starting(ticket)
                    | Progress::Scanning(ticket)
                    | Progress::StopRequired(ticket) => {
                        self.aborted = true;
                        self.native = Some(ticket);
                    }
                    _ => self.aborted = true,
                }
                Err(error)
            }
        }
    }

    /// Stop the original native batch; failed/unpublished stop can retry.
    pub(crate) fn stop<P: Frontend>(
        &mut self,
        live: &Live<'_, P>,
    ) -> core::result::Result<(), Failure> {
        let State::Stop(ticket) = self.state::<P>(live) else {
            return Err(Failure::Kernel(EINVAL));
        };
        self.aborted = true;
        Controller::stop(&live.context.offchannel, live.engine, ticket).map_err(Failure::Offchannel)
    }

    /// # Safety
    /// The original firmware scan stopped, off-channel TX is retired and
    /// every prior untagged scan event has been drained from firmware,
    /// DMA and CPU queues. A result ACK or timer is not that evidence.
    /// No new batch is admitted before this exact fence.
    pub(crate) unsafe fn release<P: Frontend>(
        &mut self,
        live: &Live<'_, P>,
    ) -> core::result::Result<(), Failure> {
        let State::Fence(ticket) = self.state::<P>(live) else {
            return Err(Failure::Kernel(EINVAL));
        };
        // SAFETY: caller provides the exact native event fence above.
        let result = unsafe { live.context.offchannel.release_after_fence(ticket) }
            .map_err(Failure::Offchannel)?;
        self.native = None;
        self.aborted |= result != Termination::ScanComplete || !self.gate.current(self.revision);
        self.cursor += self.batch_count;
        self.batch_count = 0;
        Ok(())
    }
}

/// Immutable identity and channel membership for a single native batch.
/// The receive route owner must retain this exact object, not infer a
/// ticket from a late firmware notification.
pub(crate) struct Observation {
    host: HostTicket,
    gate: Arc<Gate>,
    revision: Revision,
    native: offchannel::Ticket,
    channels: KVVec<Channel>,
    antennas: u8,
}

impl Observation {
    fn new(
        host: HostTicket,
        gate: Arc<Gate>,
        revision: Revision,
        native: Ticket,
        permits: &[Permit],
        antennas: u8,
    ) -> Result<Arc<Self>> {
        if antennas == 0 || antennas & !0xf != 0 || permits.is_empty() {
            return Err(EINVAL);
        }
        let mut channels = KVVec::with_capacity(permits.len(), GFP_KERNEL)?;
        for permit in permits {
            channels.push(permit.channel().control, GFP_KERNEL)?;
        }
        Arc::new(
            Self {
                host,
                gate,
                revision,
                native,
                channels,
                antennas,
            },
            GFP_KERNEL,
        )
        .map_err(Into::into)
    }

    fn capture(
        &self,
        epoch: wireless_mt7925::session::Epoch,
        frame: &wireless_mt7925::rx_normalize::Frame<'_, '_, super::streaming::CpuPacket>,
        max_bytes: usize,
    ) -> Result<Bss> {
        let metadata = frame.metadata();
        if !self.gate.current(self.revision)
            || self.native.epoch() != epoch
            || !self.channels.contains(&metadata.channel)
            || metadata.fcs_error()
            || metadata.security.icv_error
            || metadata.security.tkip_mic_error
            || !matches!(
                frame.plan().format(),
                wireless_mt7925::rx_normalize::Format::Native { restored_iv: false }
            )
            || frame.plan().len() < 36
        {
            return Err(EINVAL);
        }
        use wireless_ieee80211::frame::{FrameControl, FrameType};
        let mut prefix = frame.chunks().map_err(|_| EINVAL)?.flatten().copied();
        let control =
            FrameControl::from_wire([prefix.next().ok_or(EINVAL)?, prefix.next().ok_or(EINVAL)?]);
        if control.version() != 0
            || control.frame_type() != FrameType::Management
            || !matches!(control.subtype(), 5 | 8)
            || control.protected()
        {
            return Err(EINVAL);
        }
        let phy = metadata.phy.ok_or(EINVAL)?;
        let rcpi = phy
            .rcpi
            .iter()
            .copied()
            .enumerate()
            .filter(|(index, value)| self.antennas & (1 << index) != 0 && *value <= 220)
            .map(|(_, value)| value)
            .max()
            .ok_or(EINVAL)?;
        if frame.plan().len() > max_bytes {
            return Err(ENOSPC);
        }
        let mut bytes = KVVec::with_capacity(frame.plan().len(), GFP_KERNEL)?;
        for chunk in frame.chunks().map_err(|_| EINVAL)? {
            bytes.extend_from_slice(chunk, GFP_KERNEL)?;
        }
        Ok(Bss {
            host: self.host,
            revision: self.revision,
            native: self.native,
            channel: metadata.channel,
            signal: (i32::from(rcpi) - 220) * 50,
            bytes,
        })
    }
}

/// A copied management observation, not an ordinary RX data owner.
/// Publication occurs outside the native Port and RX locks.
pub(super) struct Bss {
    pub(super) host: HostTicket,
    pub(super) revision: Revision,
    native: Ticket,
    pub(super) channel: Channel,
    pub(super) signal: i32,
    pub(super) bytes: KVVec<u8>,
}

/// Explicit memory budget for deferred discovery observations.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) records: NonZeroUsize,
    pub(crate) bytes: NonZeroUsize,
}

/// Wake the exact deferred worker without retaining its native Port lock.
pub(super) trait Wake: Send + Sync {
    fn wake(&self);
}

struct RouteState {
    closed: bool,
    wake: Option<Arc<dyn Wake>>,
    route: Option<Arc<Observation>>,
    lost: Option<Ticket>,
    queued: KVVec<Bss>,
    bytes: usize,
}

/// Shared by the original MAC RX callback and deferred scan producer.
/// No cfg80211 or firmware callback is invoked under this lock.
#[pin_data]
pub(crate) struct Routes {
    epoch: wireless_mt7925::session::Epoch,
    limits: Limits,
    #[pin]
    state: Mutex<RouteState>,
}

impl Routes {
    pub(crate) fn allocate(
        epoch: wireless_mt7925::session::Epoch,
        limits: Limits,
    ) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self { epoch, limits,
                state <- kernel::new_mutex!(RouteState {
                    closed: false, wake: None, route: None, lost: None, queued: KVVec::new(), bytes: 0
                }, "mt7925-scan-observations"),
            }),
            GFP_KERNEL,
        )
    }

    pub(super) const fn epoch(&self) -> wireless_mt7925::session::Epoch {
        self.epoch
    }

    fn install(&self, route: Arc<Observation>) -> Result {
        let mut state = self.state.lock();
        if state.closed
            || route.native.epoch() != self.epoch
            || state.route.is_some()
            || !route.gate.current(route.revision)
        {
            return Err(EBUSY);
        }
        state.lost = None;
        state.route = Some(route);
        Ok(())
    }

    pub(super) fn attach_wake(&self, wake: Arc<dyn Wake>) -> Result {
        let mut state = self.state.lock();
        if state.closed || state.wake.is_some() {
            return Err(EBUSY);
        }
        state.wake = Some(wake);
        Ok(())
    }

    /// The native event dispatcher observed the exact current terminal
    /// record. Early completion can wake the worker before command ACK.
    pub(super) fn terminal(&self, ticket: Ticket) {
        let wake = {
            let state = self.state.lock();
            if state
                .route
                .as_ref()
                .is_some_and(|route| route.native == ticket)
            {
                state.wake.clone()
            } else {
                None
            }
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    pub(super) fn lost(&self, ticket: Ticket) -> bool {
        self.state.lock().lost == Some(ticket)
    }

    /// Capture only the exact active batch. Recheck the Arc after the
    /// private copy so a concurrent retirement cannot enqueue late RX.
    /// Invalid or excess discovery observations do not fault the RX ring.
    pub(crate) fn receive(
        &self,
        epoch: wireless_mt7925::session::Epoch,
        frame: &wireless_mt7925::rx_normalize::Frame<'_, '_, super::streaming::CpuPacket>,
    ) {
        let route = self.state.lock().route.clone();
        let Some(route) = route else {
            return;
        };
        let captured = route.capture(epoch, frame, self.limits.bytes.get());
        let wake = {
            let mut state = self.state.lock();
            if state.closed
                || !route.gate.current(route.revision)
                || !state
                    .route
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &route))
            {
                return;
            }
            let lost = match captured {
                Ok(bss) => {
                    let bytes = state.bytes.checked_add(bss.bytes.len());
                    match bytes {
                        Some(bytes)
                            if bytes <= self.limits.bytes.get()
                                && state.queued.len() < self.limits.records.get() =>
                        {
                            if state.queued.push(bss, GFP_KERNEL).is_ok() {
                                state.bytes = bytes;
                                false
                            } else {
                                true
                            }
                        }
                        _ => true,
                    }
                }
                Err(error) if error == ENOMEM || error == ENOSPC => true,
                Err(_) => false,
            };
            if lost && state.lost != Some(route.native) {
                // Memory pressure makes this host scan incomplete. Do not
                // fault the receive ring, but wake its producer to cancel.
                state.lost = Some(route.native);
                state.wake.clone()
            } else {
                None
            }
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    /// Stop capture for this exact route. Natural completion retains the
    /// route through host drainage; cancellation can revoke it earlier.
    pub(super) fn retire(&self, ticket: Ticket) -> bool {
        let mut state = self.state.lock();
        if state
            .route
            .as_ref()
            .is_some_and(|route| route.native == ticket)
        {
            state.route = None;
        }
        // Capture and report loss under the same lock as route removal;
        // no callback can enqueue a new observation after this point.
        state.lost == Some(ticket)
    }

    pub(super) fn discard(&self, ticket: Ticket) {
        let mut state = self.state.lock();
        if state
            .route
            .as_ref()
            .is_some_and(|route| route.native == ticket)
        {
            state.route = None;
        }
        // A definitely unpublished batch cannot authorize observations.
        let mut index = 0;
        while index < state.queued.len() {
            if state.queued[index].native == ticket {
                if let Ok(bss) = state.queued.remove(index) {
                    state.bytes -= bss.bytes.len();
                }
            } else {
                index += 1;
            }
        }
    }

    pub(super) fn take(&self) -> KVVec<Bss> {
        let mut state = self.state.lock();
        state.bytes = 0;
        core::mem::take(&mut state.queued)
    }

    pub(super) fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        state.wake = None;
        state.route = None;
        state.lost = None;
        state.queued = KVVec::new();
        state.bytes = 0;
    }
}
