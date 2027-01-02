// SPDX-License-Identifier: GPL-2.0-only
//! Process-context AP work. Keep the original datagram alive, take the
//! runtime locks for one transition at a time and let CE ingress deliver
//! the original receipts between transitions.

use super::{Completion, DResult, Device, Global, Member, Protocol, Published, ap, genl};
use crate::{
    ap_control::{Failure, Progress},
    genl::{RequestBuffer, Scratch},
    hif_start::{Owner, Runtime},
    monitor_control::now_ms,
    production_core::Core,
    regulatory_control::NativePolicy,
    wlfw_group::Group,
};
use kernel::{
    prelude::*,
    sync::{Arc, CondVar, CondVarTimeoutResult, lock::Lock},
    time::{Delta, delay, msecs_to_jiffies},
};
use wireless_ath12k::ap_control::{Error as ApError, native};
use wireless_cfg80211::{
    dispatch::{self, Error as Denied, LinkTarget},
    inventory::{Registry, WiphyId, capability::Role},
    regulatory::{ChannelDef, Phy},
    runtime::{
        ap::{Command, Request},
        connection::Decode,
        production::Response,
    },
};
use wireless_mac80211::ap::BeaconTemplate;

fn platform(error: Error) -> Denied {
    Denied::platform(error.to_errno())
}

pub(super) fn rejected(reason: Failure) -> Denied {
    match reason {
        Failure::Kernel(error) => platform(error),
        Failure::Dispatch(error) => error,
        Failure::State(ApError::Busy) => Denied::BUSY,
        Failure::State(ApError::Unsupported) => Denied::UNSUPPORTED,
        Failure::State(ApError::Stale) => Denied::STALE,
        Failure::State(ApError::Template | ApError::Beacon(_) | ApError::Mac(_)) => Denied::INVALID,
        Failure::Timeout(_) => platform(ETIMEDOUT),
        _ => platform(EIO),
    }
}

/// The frontend drops its reference on close. A retained request cannot
/// cross a reprobe, even if Linux recycles the ifindex or wiphy number.
#[pin_data]
pub(super) struct Service {
    core: Core<Published, Device, Global>,
    id: WiphyId,
    publisher: genl::Publisher,
    hif: Owner<Protocol>,
    group: Group,
    #[pin]
    peer_progress: Lock<u64, crate::irq_lock::IrqSave>,
    #[pin]
    peer_changed: CondVar,
}

pub(super) struct RxSink(pub(super) Arc<Service>);

impl super::rx::Sink for RxSink {
    fn deliver(&self, raw: super::rx::Raw, pending: &mut super::rx::Pending<'_>) {
        if let Ok(Some((publication, permit))) = self
            .0
            .receive_raw(raw, pending, |runtime, device, registry, raw| {
                Ok(device
                    .receive_raw(runtime, registry, raw)?
                    .filter(|publication| publication.needs_notification()))
            })
        {
            // The permit covers the complete out-of-Core transport tail.
            // A BA pause cannot finish its drain while this publication is
            // still routing control notifications.
            let _permit = permit;
            let _ = publication.finish();
        }
    }
}

impl Service {
    pub(super) fn new(
        core: Core<Published, Device, Global>,
        id: WiphyId,
        publisher: genl::Publisher,
        hif: Owner<Protocol>,
        group: Group,
    ) -> DResult<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                core, id, publisher, hif, group,
                peer_progress <- Lock::new(0, kernel::c_str!("wave7-peer-progress"), kernel::static_lock_class!()),
                peer_changed <- kernel::new_condvar!(),
            }),
            GFP_KERNEL,
        )
        .map_err(|_| Denied::NO_MEMORY)
    }

    pub(super) fn peer_progress(&self) -> u64 {
        *self.peer_progress.lock()
    }

    /// The terminal owner has already consumed and validated the receipt.
    /// Signal progress only. The waiting command rechecks its own ticket.
    pub(super) fn peer_advanced(&self) {
        {
            let mut progress = self.peer_progress.lock();
            *progress = progress.wrapping_add(1);
        }
        self.peer_changed.notify_all();
    }

    /// Called in process context after releasing Core and the HIF locks.
    /// Compare under the wait lock so a completion between the step and
    /// enqueueing the waiter cannot be lost. Some resource waits have no
    /// associated receipt, so retain the previous retry interval for them.
    pub(super) fn wait_for_peer(&self, before: u64) {
        let mut progress = self.peer_progress.lock();
        if *progress != before {
            return;
        }
        if let CondVarTimeoutResult::Signal { .. } = self
            .peer_changed
            .wait_interruptible_timeout(&mut progress, msecs_to_jiffies(1))
        {
            drop(progress);
            delay::fsleep(Delta::from_millis(1));
        }
    }

    /// The caller must not hold any of these locks or wait for firmware,
    /// join a worker, or deliver a netlink notification in the callback.
    #[inline(never)]
    pub(super) fn run<T>(
        &self,
        step: impl FnOnce(
            &mut Runtime<'_, Protocol>,
            &mut Device,
            &mut Registry<'_, Published>,
        ) -> DResult<T>,
    ) -> DResult<T> {
        self.run_with(false, step)
    }

    /// State changing AP, peer, key and vdev transactions invalidate raw
    /// frames captured before the transition. Read-only passes use `run`.
    #[inline(never)]
    pub(super) fn mutate<T>(
        &self,
        step: impl FnOnce(
            &mut Runtime<'_, Protocol>,
            &mut Device,
            &mut Registry<'_, Published>,
        ) -> DResult<T>,
    ) -> DResult<T> {
        self.run_with(true, step)
    }

    #[inline(never)]
    fn run_with<T>(
        &self,
        transition: bool,
        step: impl FnOnce(
            &mut Runtime<'_, Protocol>,
            &mut Device,
            &mut Registry<'_, Published>,
        ) -> DResult<T>,
    ) -> DResult<T> {
        let result = self
            .group
            .runtime(self.hif.boot(), || {
                self.hif.with_runtime(|mut runtime| {
                    Ok(self.core.live(self.id, |device, registry| {
                        if !device.command_open()
                            || device.id != Some(self.id)
                            || device.profile.boot() != self.hif.boot()
                            || !device
                                .service
                                .as_deref()
                                .is_some_and(|active| core::ptr::eq(self, active))
                        {
                            return Err(Denied::STALE);
                        }
                        let rx_guard = device.member.rx_guard();
                        let _rx_transition = if transition {
                            Some(rx_guard.begin().map_err(platform)?)
                        } else {
                            None
                        };
                        if transition && let Some(data) = device.data.as_deref_mut() {
                            data.clear_rx();
                        }
                        step(&mut runtime, device, registry)
                    }))
                })
            })
            .map_err(platform)?
            .map_err(platform)?;
        result.ok_or(Denied::BUSY)??
    }

    /// Share the group, HIF and Core acquisition for a short run of
    /// Ethernet packets. Check each capture epoch and the asynchronous
    /// crash gate before every step. A deferred notification always ends
    /// the run so it reaches its socket before the next FIFO entry.
    #[inline(never)]
    pub(super) fn receive_raw<T>(
        &self,
        raw: super::rx::Raw,
        pending: &mut super::rx::Pending<'_>,
        mut step: impl FnMut(
            &mut Runtime<'_, Protocol>,
            &mut Device,
            &mut Registry<'_, Published>,
            super::rx::Raw,
        ) -> DResult<Option<T>>,
    ) -> DResult<Option<(T, super::rx::InFlight)>> {
        let mut raw = Some(raw);
        let gated = self
            .group
            .runtime(self.hif.boot(), || {
                self.hif
                    .with_runtime(|mut runtime| {
                        Ok(self.core.live(self.id, |device, registry| {
                            while let Some(epoch) = raw.as_ref().map(|packet| packet.epoch) {
                                if !runtime.controller.group_open()
                                    || !device.command_open()
                                    || device.id != Some(self.id)
                                    || device.profile.boot() != self.hif.boot()
                                    || !device.member.rx_guard().matches(epoch)
                                {
                                    break;
                                }
                                let packet = raw.take().ok_or(Denied::PROTOCOL)?;
                                if let Some(result) = step(&mut runtime, device, registry, packet)? {
                                    let permit = super::rx::Guard::retain(
                                        &device.member.rx_guard(),
                                        epoch,
                                    )
                                    .map_err(platform)?;
                                    return Ok(Some((result, permit)));
                                }
                                raw = pending.take_next();
                            }
                            Ok(None)
                        }))
                    })
                    .map_err(platform)
            })
            .map_err(platform)?;
        drop(raw);
        match gated? {
            None => Ok(None),
            Some(result) => result?,
        }
    }

    pub(super) const fn publisher(&self) -> genl::Publisher {
        self.publisher
    }
}

pub(super) fn channel_only(config: dispatch::operations::WiphyConfig<'_>) -> DResult<ChannelDef> {
    if config.name.is_some()
        || config.unsupported_parameters
        || config.power.is_some()
        || config.antennas.is_some()
        || config.short_retry.is_some()
        || config.long_retry.is_some()
        || config.fragmentation.is_some()
        || config.rts.is_some()
    {
        return Err(Denied::UNSUPPORTED);
    }
    config.channel.ok_or(Denied::INVALID)
}

impl Device {
    /// SET_WIPHY stages a preset for this running incarnation only.
    /// The original firmware START is the first physical VDEV operation.
    pub(super) fn stage_channel(
        &mut self,
        target: dispatch::Target,
        channel: ChannelDef,
    ) -> DResult<()> {
        if self.id != Some(target.id().wiphy())
            || target.interface.spec.role != Role::Ap
        {
            return Err(Denied::UNSUPPORTED);
        }
        let activation = target.activation.ok_or(Denied::DOWN)?;
        if self.peer_pending.is_some()
            || dispatch::Policy::ap_state(self, target, LinkTarget::Legacy)
                != dispatch::ApState::Idle
        {
            return Err(Denied::BUSY);
        }
        let now = now_ms();
        let board = self
            .regulatory
            .as_deref()
            .ok_or(Denied::PERMISSION)?
            .profile();
        if !board.allows_ap(channel, board.ap_phy()) {
            return Err(Denied::PERMISSION);
        }
        NativePolicy::current_policy(
            self.rf_authority()?.ok_or(Denied::PERMISSION)?,
            &self.controller,
            self.profile.radio(),
            now,
        )?
        .ok_or(Denied::PERMISSION)?
        .ap_request(&self.controller, channel, board.ap_phy(), now)?;
        self.staged_channel = Some((activation, channel));
        Ok(())
    }
}

pub(crate) struct Work {
    service: Arc<Service>,
    member: Arc<Member>,
    request: Request<RequestBuffer>,
    staged: Option<ChannelDef>,
}

enum Prepared {
    Start,
    Update,
    Stop,
}

impl Work {
    pub(super) fn reserve(device: &mut Device, request: Request<RequestBuffer>) -> DResult<Self> {
        if device.ap_pending.is_some() {
            return Err(Denied::BUSY);
        }
        let target = request.target();
        if request.link() != LinkTarget::Legacy || target.activation.is_none() {
            return Err(Denied::UNSUPPORTED);
        }
        let service = device.service.clone().ok_or(Denied::NO_DEVICE)?;
        if service.id != target.id().wiphy() {
            return Err(Denied::STALE);
        }
        if device.rf_authority()?.is_none() {
            return Err(Denied::PERMISSION);
        }
        device.ap_pending = Some(target);
        Ok(Self {
            service,
            member: device.member.clone(),
            staged: device
                .staged_channel
                .filter(|(activation, _)| Some(*activation) == target.activation)
                .map(|(_, channel)| channel),
            request,
        })
    }

    fn step<T>(
        &self,
        transition: impl FnOnce(
            &mut Runtime<'_, Protocol>,
            &mut Device,
            &mut Registry<'_, Published>,
        ) -> DResult<T>,
    ) -> DResult<T> {
        let target = self.request.target();
        self.service.mutate(|runtime, device, registry| {
            if device.ap_pending != Some(target)
                || Some(registry.running(target.id())?) != target.activation
            {
                return Err(Denied::STALE);
            }
            transition(runtime, device, registry)
        })
    }

    #[inline(never)]
    fn reserve_start(
        &self,
        command: &dispatch::ap::Start<'_>,
        frame: BeaconTemplate<'_>,
    ) -> DResult<Phy> {
        let channel = command.channel.ok_or(Denied::INVALID)?;
        let waveform =
            native::waveform(channel, frame).map_err(|error| rejected(Failure::State(error)))?;
        self.step(|runtime, device, registry| {
            let board = device
                .regulatory
                .as_deref()
                .ok_or(Denied::PERMISSION)?
                .profile();
            if !board.allows_ap(channel, waveform.phy()) {
                return Err(Denied::PERMISSION);
            }
            waveform
                .validate_vht(device.profile.bands().find_map(native::companion_vht))
                .map_err(|error| rejected(Failure::State(error)))?;
            let now = now_ms();
            let authority = device.rf_authority()?.ok_or(Denied::PERMISSION)?;
            NativePolicy::current_policy(
                authority,
                runtime.controller,
                device.profile.radio(),
                now,
            )?
            .ok_or(Denied::PERMISSION)?
            .ap_request(runtime.controller, channel, waveform.phy(), now)?;
            if !device.has_bss(command.target.id()) {
                // Initial wiphy default in net/wireless/core.c. A change to
                // the RTS threshold requires a separately acknowledged setter.
                device
                    .reserve_bss(
                        runtime,
                        registry,
                        self.request.transport().context.socket,
                        command.target,
                        u32::MAX,
                    )
                    .map_err(rejected)?;
            }
            Ok(waveform.phy())
        })
    }

    #[inline(never)]
    fn provision(&self) -> DResult<ap::Progress> {
        self.step(|runtime, device, registry| {
            device
                .data
                .as_deref_mut()
                .ok_or(Denied::NO_DEVICE)?
                .provision_bss(runtime, registry, self.request.target().id())
                .map_err(rejected)
        })
    }

    #[inline(never)]
    fn advance(&self, start: bool) -> DResult<ap::Progress> {
        let target = self.request.target();
        self.step(|runtime, device, registry| {
            let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
            match data
                .advance_ap(runtime, registry, &device.firmware, target)
                .map_err(rejected)?
            {
                Progress::Again => Ok(ap::Progress::Again),
                Progress::Wait { retry_ms } => Ok(ap::Progress::Wait { retry_ms }),
                Progress::Response { deadline_ms } => Ok(ap::Progress::Response { deadline_ms }),
                Progress::Drain => Err(Denied::BUSY),
                Progress::Complete => {
                    if start {
                        data.attach_group(runtime, registry, target.id())
                            .map_err(rejected)?;
                        let host = data
                            .bss_mut(target.id())
                            .map_err(rejected)?
                            .host()
                            .ok_or(Denied::NO_DEVICE)?;
                        host.endpoint
                            .activate(target.activation.ok_or(Denied::STALE)?, |_| Ok(()))?;
                    }
                    Ok(ap::Progress::Ready)
                }
            }
        })
    }

    #[inline(never)]
    fn sample_tpc(&self) {
        let target = self.request.target();
        let selected = self.service.run(|_, device, _| {
            let bss = device
                .data
                .as_deref()
                .ok_or(Denied::NO_DEVICE)?
                .bss(target.id())
                .map_err(rejected)?;
            let active = bss.host().and_then(|host| host.endpoint.active());
            if active.map(|active| active.route()) != target.activation {
                return Err(Denied::STALE);
            }
            Ok(bss.target())
        });
        let Ok(vdev) = selected else {
            pr_info!("Wave7 AP TPC unavailable: original access point closed\n");
            return;
        };
        // Map and publish under the original group/HIF lease, with no Core
        // lock. The transport rechecks the exact AP and regulatory owner.
        if !matches!(
            self.service.group.runtime(self.service.hif.boot(), || {
                self.service.hif.with_runtime(|runtime| {
                    runtime.controller.sample_ap_tpc(runtime.hif, vdev);
                    Ok(())
                })
            }),
            Ok(Ok(Some(())))
        ) {
            pr_info!("Wave7 AP TPC unavailable: original radio closed\n");
        }
    }

    /// All owners retain their own response deadlines. This additional
    /// upper bound also covers a permanently full CE or lost work wakeup.
    #[inline(never)]
    fn drive(&self, mut step: impl FnMut() -> DResult<ap::Progress>) -> DResult<()> {
        let end = now_ms().saturating_add(10_000);
        loop {
            let now = now_ms();
            let result = if now < end {
                step()
            } else {
                Err(platform(ETIMEDOUT))
            };
            match result {
                Ok(ap::Progress::Again) => continue,
                Ok(ap::Progress::Ready) => return Ok(()),
                Ok(ap::Progress::Wait { retry_ms }) if retry_ms <= now => continue,
                Ok(ap::Progress::Wait { .. } | ap::Progress::Response { .. }) => {
                    delay::fsleep(Delta::from_millis(1));
                }
                Err(error) => {
                    // After physical reservation no failed transition is a
                    // release proof. Keep all original owners until recovery.
                    self.member.fail();
                    return Err(error);
                }
            }
        }
    }

    /// Close the original netdev without unregistering it. There must be
    /// no Core, HIF or runtime lock around the callback and FIFO joins.
    #[inline(never)]
    fn stop(&self) -> DResult<()> {
        let target = self.request.target();
        let host = self.step(|_, device, _| {
            let bss = device
                .data
                .as_deref()
                .ok_or(Denied::NO_DEVICE)?
                .bss(target.id())
                .map_err(rejected)?;
            bss.host().cloned().ok_or(Denied::NO_DEVICE)
        })?;
        let active = host.endpoint.active().ok_or(Denied::STALE)?;
        if Some(active.route()) != target.activation {
            return Err(Denied::STALE);
        }
        let closed = host.endpoint.join_association_close(Some(active))?;
        // AP admission is sealed by this request. A prior management
        // producer may still need the old PTK or IGTK through status.
        self.drive(|| {
            self.step(|_, device, _| {
                if device.management_flight_pending(target.id()) {
                    Ok(ap::Progress::Wait {
                        retry_ms: now_ms().saturating_add(1),
                    })
                } else {
                    Ok(ap::Progress::Ready)
                }
            })
        })?;
        super::peers::drain(&self.service, &self.member, target)?;
        self.step(|_, device, _| {
            let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
            data.begin_stop(&host).map_err(rejected)
        })?;
        self.drive(|| {
            let step = self.step(|runtime, device, _| {
                if device.management_flight_pending(target.id()) || device.peer_pending.is_some() {
                    return Err(Denied::STALE);
                }
                let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
                data.join_stop(runtime, &host, active, closed)
            })?;
            Ok(match step {
                super::data::Drain::Packet(packet) => {
                    // Host skb destruction may re-enter the networking stack.
                    drop(packet);
                    ap::Progress::Again
                }
                super::data::Drain::Pending => ap::Progress::Wait {
                    retry_ms: now_ms().saturating_add(1),
                },
                super::data::Drain::Ready => ap::Progress::Ready,
            })
        })
    }

    #[inline(never)]
    fn prepare(&self, command: Command<'_>) -> DResult<Prepared> {
        match command {
            Command::Start(start) => {
                let mut start = *start;
                if let Some(channel) = self.staged {
                    if start.channel.is_some_and(|explicit| channel != explicit) {
                        return Err(Denied::INVALID);
                    }
                    start.channel = Some(channel);
                }
                if start.spatial_reuse.is_some() {
                    return Err(Denied::UNSUPPORTED);
                }
                let frame = start.beacon.template(None)?;
                let invalid = |error| rejected(Failure::State(error));
                native::security(start.crypto).map_err(invalid)?;
                native::protected(frame).map_err(invalid)?;
                native::host_ies(start.beacon, frame).map_err(invalid)?;
                let phy = self.reserve_start(&start, frame)?;
                self.drive(|| self.provision())?;
                self.step(|runtime, device, registry| {
                    device
                        .data
                        .as_deref_mut()
                        .ok_or(Denied::NO_DEVICE)?
                        .start_ap(
                            runtime,
                            registry,
                            &device.firmware,
                            self.request.transport().context.socket,
                            &start,
                            phy,
                        )
                        .map_err(rejected)
                })?;
                Ok(Prepared::Start)
            }
            Command::Update(beacon) => {
                self.step(|_, device, _| {
                    let bss = device
                        .data
                        .as_deref_mut()
                        .ok_or(Denied::NO_DEVICE)?
                        .bss_mut(self.request.target().id())
                        .map_err(rejected)?;
                    if bss.closed() {
                        return Err(Denied::STALE);
                    }
                    bss.ap_mut()
                        .map_err(rejected)?
                        .update(*beacon)
                        .map_err(rejected)
                })?;
                Ok(Prepared::Update)
            }
            Command::Stop => Ok(Prepared::Stop),
        }
    }

    // Drop the parser and the decoded beacon frame before a peer/key
    // drain on STOP, WMI mapping or a synchronous cancellation.
    #[inline(never)]
    fn prepare_request(&self) -> DResult<Prepared> {
        let mut scratch = Scratch::new().map_err(platform)?;
        let mut decode = Decode {
            limits: Device::ap_limits(),
            index: scratch.index_mut(),
        };
        self.request
            .with_command(&mut decode, |command| self.prepare(command))
    }

    pub(super) fn execute(self) -> Completion {
        let result = self.prepare_request().and_then(|prepared| {
            if matches!(prepared, Prepared::Stop)
                && let Err(error) = self.stop()
            {
                // Never reopen a partially closed or unconfirmed BSS.
                self.member.fail();
                return Err(error);
            }
            let started = matches!(prepared, Prepared::Start);
            self.drive(|| self.advance(started))?;
            if started {
                self.sample_tpc();
            }
            Ok(Response::Ack)
        });
        Completion::Ap(self.request.target(), result)
    }
}
