// SPDX-License-Identifier: GPL-2.0-only
//! Native scan submission and RF/notification ownership.

use super::*;
use wireless_cfg80211::{
    regulatory as rf,
    runtime::{
        connection::Transport,
        scan::{Batch, Plan, Runtime, Slot},
    },
};
use wireless_ieee80211::channel::{Band, Channel};

type Scan = Runtime<Vec<u8>, Vec<u32>, Vec<Slot>>;
type ScanPlan = Plan<Vec<u8>, Vec<u32>>;
type Rf =
    rf::Authority<rf::Policy<'static>, [rf::DfsSlot; 3], [rf::GrantSlot; 4], [rf::NetworkSlot; 1]>;
const CHANNEL: rf::RadioChannel = rf::RadioChannel {
    channel: Channel {
        band: Band::Ghz5,
        number: 36,
    },
    max_bw_khz: 20_000,
    ofdm_bw_khz: 20_000,
    he_bw_khz: 20_000,
    eht_bw_khz: 20_000,
    restrictions: rf::Restrictions::NONE,
    features: rf::RadioFeatures::RADAR,
    radar_regions: rf::DfsRegions::one(rf::DfsRegion::Etsi),
};
const CHANNELS: [rf::RadioChannel; 3] = [
    CHANNEL,
    rf::RadioChannel {
        channel: Channel {
            band: Band::Ghz2,
            number: 1,
        },
        features: rf::RadioFeatures::CCK.union(rf::RadioFeatures::RADAR),
        ..CHANNEL
    },
    rf::RadioChannel {
        channel: Channel {
            band: Band::Ghz5,
            number: 44,
        },
        ..CHANNEL
    },
];
const RULE: rf::Rule = rf::Rule {
    start_khz: 5_150_000,
    end_khz: 5_250_000,
    max_bw_khz: 20_000,
    auto_bw: false,
    classes: rf::Classes::ALL,
    restrictions: rf::Restrictions::NONE,
    limits: rf::Limits {
        eirp_mbm: Some(2000),
        conducted_mbm: Some(1800),
        psd_mbm_mhz: None,
        antenna_gain_mbi: Some(600),
    },
    cac_ms: 0,
    wmm: None,
};
const RULES: [rf::Rule; 2] = [
    RULE,
    rf::Rule {
        start_khz: 2_400_000,
        end_khz: 2_500_000,
        ..RULE
    },
];
fn radio(id: NonZeroU64) -> TestResult<Rf> {
    let history = checked(rf::History::fresh(id, 0, [rf::DfsSlot::empty(); 3]))?;
    checked(rf::Authority::start(
        rf::Resources {
            history,
            policy: rf::Policy {
                channels: &CHANNELS,
                kernel: wireless_cfg80211::regulatory::HostDomain::Managed(
                    rf::Source::constraints(&RULES),
                ),
                firmware: rf::Source::constraints(&RULES),
                board: rf::Source::constraints(&RULES),
                environment: rf::Environment::Indoor,
                expires_ms: 1000,
                dfs_region: rf::DfsRegion::Etsi,
                nop_ms: 1_800_000,
                pre_cac_ms: 1000,
                afc: None,
            },
            grants: [rf::GrantSlot::empty(); 4],
            networks: [rf::NetworkSlot::empty(); 1],
        },
        0,
    ))
}
fn request(ch: Channel, active: bool) -> TestResult<rf::Request> {
    Ok(rf::Request {
        channel: checked(rf::ChannelDef::new(
            ch,
            rf::Width::Mhz20,
            ch.frequency_khz().ok_or("freq")?,
            None,
            0,
        ))?,
        operation: if active {
            rf::Operation::Initiate(rf::PowerClass::Legacy)
        } else {
            rf::Operation::Listen(rf::PowerClass::Legacy)
        },
        phy: rf::Phy::Ofdm,
        power: active.then_some(rf::PowerEvidence::Measured {
            eirp_gain: 300,
            antenna_gain: 200,
            spectral_spreading: 1000,
        }),
        expires_ms: 100,
    })
}
fn input(active: bool) -> TestResult<Vec<u8>> {
    message(u::NL80211_CMD_TRIGGER_SCAN, |attrs| {
        index(attrs)?;
        if active {
            attrs.nest(u::NL80211_ATTR_SCAN_SSIDS, |list| {
                list.push(1, b"")?;
                list.push(2, b"network")
            })?;
        }
        attrs.push(u::NL80211_ATTR_IE, &[0xdd, 1, 0])
    })
}
fn transport() -> Transport {
    Transport {
        context: context(),
        features: Features::default(),
        flags: 0,
    }
}
fn plan(
    reg: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
    active: bool,
) -> TestResult<Plan<Vec<u8>, Vec<u32>>> {
    let mut resources = Some((input(active)?, vec![0; 3]));
    checked(Plan::accept(
        &mut resources,
        transport(),
        reg,
        frontend,
        &mut [0; INDEX_LEN],
    ))
}

fn busy_plan(
    reg: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
    lane: &mut Scan,
) -> TestResult {
    let unrequested = message(u::NL80211_CMD_TRIGGER_SCAN, |attrs| {
        index(attrs)?;
        attrs.nest(u::NL80211_ATTR_SCAN_FREQUENCIES, |list| list.u32(1, 5180))
    })?;
    let mut one = Some((unrequested, vec![0; 1]));
    let other = checked(Plan::accept(
        &mut one,
        transport(),
        reg,
        frontend,
        &mut [0; INDEX_LEN],
    ))?;
    assert_eq!(other.frequencies(), [5_180_000]);
    let mut slot = Some(other);
    assert_eq!(lane.begin(reg, &mut slot), Err(Error::BUSY));
    assert!(slot.is_some());
    Ok(())
}

fn insufficient_then_accepted(
    reg: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
) -> TestResult<(ScanPlan, *const u8)> {
    let mut resources = Some((input(true)?, vec![0; 1]));
    let pointer = resources.as_ref().ok_or("resources")?.0.as_ptr();
    assert!(matches!(
        Plan::accept(
            &mut resources,
            transport(),
            reg,
            frontend,
            &mut [0; INDEX_LEN]
        ),
        Err(Error::NO_SPACE)
    ));
    assert_eq!(resources.as_ref().ok_or("resources")?.0.as_ptr(), pointer);
    resources.as_mut().ok_or("resources")?.1.resize(3, 0);
    let plan = checked(Plan::accept(
        &mut resources,
        transport(),
        reg,
        frontend,
        &mut [0; INDEX_LEN],
    ))?;
    assert!(resources.is_none());
    assert_eq!(plan.frequencies(), [2_412_000, 5_180_000]);
    Ok((plan, pointer))
}

#[test]
fn original_plan_survives_abort_and_pending_notification() -> TestResult {
    let mut inventory = authority()?;
    let mut reg = inventory.registry();
    let target = setup(&mut reg, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let (plan, pointer) = insufficient_then_accepted(&reg, &frontend)?;
    let mut lane: Scan = checked(Runtime::new(
        target.id().wiphy(),
        vec![Slot::default(), Slot::default()],
    ))?;
    let ticket = checked(lane.begin(&reg, &mut Some(plan)))?;
    let mut physical = radio(NS)?;
    let mut owner = physical.owner();
    let tx = request(CHANNEL.channel, true)?;
    assert_eq!(
        lane.reserve(&reg, &mut owner, ticket, tx, 1),
        Err(Error::STALE)
    );
    checked(lane.submitted(ticket))?;
    assert!(lane.reject(ticket).is_err());
    let mut foreign = radio(NonZeroU64::new(2).ok_or("radio")?)?;
    assert_eq!(
        lane.reserve(&reg, &mut foreign.owner(), ticket, tx, 1),
        Err(Error::STALE)
    );
    busy_plan(&reg, &frontend, &mut lane)?;
    let permit = checked(lane.reserve(&reg, &mut owner, ticket, tx, 2))?;
    checked(lane.validate(&reg, &mut owner, permit, true, 3))?;
    let listen = checked(lane.reserve(
        &reg,
        &mut owner,
        ticket,
        request(CHANNEL.channel, false)?,
        3,
    ))?;
    assert!(lane.validate(&reg, &mut owner, listen, true, 3).is_err());
    checked(lane.validate(&reg, &mut owner, listen, false, 3))?;
    assert_eq!(
        lane.reserve(&reg, &mut owner, ticket, tx, 4),
        Err(Error::NO_SPACE)
    );
    let mut wire = [0; 512];
    let event = checked(lane.started(
        ticket,
        &mut [0; INDEX_LEN],
        &mut [&[][..]; 2],
        replies::Encoding::new(&mut wire, 0, false),
    ))?;
    assert_eq!(wire[0], u::NL80211_CMD_TRIGGER_SCAN);
    assert_eq!(
        event.destination,
        replies::Destination::Multicast(NS, Multicast::Scan)
    );
    assert_eq!(checked(lane.abort(target))?, Some(ticket));
    assert_eq!(
        lane.validate(&reg, &mut owner, permit, true, 4),
        Err(Error::STALE)
    );
    assert_eq!(lane.complete(ticket, false), Err(Error::BUSY));
    checked(lane.release_after_drain(&mut owner, permit, None, 5))?;
    assert_eq!(lane.complete(ticket, false), Err(Error::BUSY));
    checked(lane.release_after_drain(&mut owner, listen, None, 5))?;
    assert!(owner.drained());
    checked(lane.complete(ticket, false))?;
    assert!(lane.busy());
    assert!(
        lane.terminal(
            ticket,
            &mut [0; INDEX_LEN],
            &mut [&[][..]; 2],
            replies::Encoding::new(&mut [0; 4], 0, false)
        )
        .is_err()
    );
    let event = checked(lane.terminal(
        ticket,
        &mut [0; INDEX_LEN],
        &mut [&[][..]; 2],
        replies::Encoding::new(&mut wire, 0, false),
    ))?;
    assert_eq!(wire[0], u::NL80211_CMD_SCAN_ABORTED);
    assert_eq!(
        event.destination,
        replies::Destination::Multicast(NS, Multicast::Scan)
    );
    let terminal = checked(lane.notified(ticket))?;
    assert!(terminal.aborted);
    let (original, frequencies) = terminal.request.into_resources();
    assert_eq!(original.as_ptr(), pointer);
    assert_eq!(frequencies[..2], [2_412_000, 5_180_000]);
    assert!(!lane.busy());
    assert_eq!(lane.complete(ticket, false), Err(Error::STALE));
    Ok(())
}

#[test]
fn passive_and_unrequested_channels_and_closed_activation_cannot_emit() -> TestResult {
    let mut inventory = authority()?;
    let mut reg = inventory.registry();
    let target = setup(&mut reg, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let mut lane: Scan = checked(Runtime::new(target.id().wiphy(), vec![Slot::default()]))?;
    let ticket = checked(lane.begin(&reg, &mut Some(plan(&reg, &frontend, false)?)))?;
    checked(lane.submitted(ticket))?;
    let mut physical = radio(NS)?;
    let mut owner = physical.owner();
    assert_eq!(
        lane.reserve(&reg, &mut owner, ticket, request(CHANNEL.channel, true)?, 1),
        Err(Error::PERMISSION)
    );
    let unrequested = Channel {
        band: Band::Ghz5,
        number: 44,
    };
    assert_eq!(
        lane.reserve(&reg, &mut owner, ticket, request(unrequested, false)?, 1),
        Err(Error::PERMISSION)
    );
    let permit = checked(lane.reserve(
        &reg,
        &mut owner,
        ticket,
        request(CHANNEL.channel, false)?,
        2,
    ))?;
    checked(lane.validate(&reg, &mut owner, permit, false, 2))?;
    checked(reg.stop(target.activation.ok_or("activation")?))?;
    assert!(lane.validate(&reg, &mut owner, permit, false, 3).is_err());
    checked(lane.release_after_drain(&mut owner, permit, None, 4))?;
    checked(lane.complete(ticket, true))?;
    checked(lane.notified(ticket))?;
    Ok(())
}

#[test]
fn multi_waveform_batch_rolls_back_and_retains_interface_until_notification() -> TestResult {
    let mut inventory = authority()?;
    let mut reg = inventory.registry();
    let target = setup(&mut reg, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let mut lane: Scan = checked(Runtime::new(
        target.id().wiphy(),
        vec![Slot::default(), Slot::default()],
    ))?;
    let ticket = checked(lane.begin(&reg, &mut Some(plan(&reg, &frontend, true)?)))?;
    checked(lane.submitted(ticket))?;
    let mut physical = radio(NS)?;
    let mut owner = physical.owner();
    let ofdm = request(CHANNELS[1].channel, true)?;
    let cck = rf::Request {
        phy: rf::Phy::Cck,
        ..ofdm
    };
    let mut batch = Batch::<2>::new(ticket);
    let invalid = rf::Request { power: None, ..cck };
    assert_eq!(
        lane.reserve_batch(&reg, &mut owner, &mut batch, &[ofdm, invalid], 1),
        Err(Error::PERMISSION)
    );
    assert!(batch.drained());
    assert!(owner.drained());

    // Active permission failure must not consume the original scan or
    // prevent the same requested channel from being visited passively.
    let passive = request(CHANNELS[1].channel, false)?;
    checked(lane.reserve_batch(&reg, &mut owner, &mut batch, &[passive], 1))?;
    let permit = batch.permits().next().ok_or("passive permit")?;
    checked(lane.validate(&reg, &mut owner, permit, false, 1))?;
    assert!(lane.validate(&reg, &mut owner, permit, true, 1).is_err());
    checked(lane.release_batch(&mut owner, &mut batch, 1))?;
    assert!(owner.drained());
    assert!(lane.running(ticket));

    checked(lane.reserve_batch(&reg, &mut owner, &mut batch, &[ofdm, cck], 2))?;
    let original = checked(
        batch
            .permits()
            .map(|permit| lane.grant(permit).copied())
            .collect::<Result<Vec<_>, _>>(),
    )?;
    assert_eq!(original.len(), 2);
    assert_eq!(
        lane.validate_batch(&reg, &mut owner, &batch, &original[..1], 3),
        Err(Error::STALE)
    );
    checked(lane.validate_batch(&reg, &mut owner, &batch, &original, 3))?;
    checked(reg.stop(target.activation.ok_or("activation")?))?;
    assert_eq!(lane.abort_interface(target.id()), Some(ticket));
    assert!(lane.references(target.id()));
    assert!(!lane.running(ticket));
    assert!(
        lane.validate_batch(&reg, &mut owner, &batch, &original, 3)
            .is_err()
    );
    assert_eq!(lane.complete(ticket, true), Err(Error::BUSY));
    checked(lane.release_batch(&mut owner, &mut batch, 4))?;
    assert!(batch.drained());
    assert!(owner.drained());
    checked(lane.complete(ticket, true))?;
    assert!(lane.references(target.id()));
    assert!(checked(lane.notified(ticket))?.aborted);
    assert!(!lane.references(target.id()));
    Ok(())
}

// This simulated hardware producer is a real native scan/RF owner behind
// the production router, not another dispatcher or scan state machine.
mod production {
    use super::*;
    use wireless_cfg80211::{
        dispatch::DiscoveryNetdev,
        runtime::production::{
            Accepted, Control, DeviceSlot, EventPhase, Frontend as NativeFrontend, Input,
            Reservation, Response, Router, WiphyReport, WorkSlot,
        },
    };

    #[derive(Debug)]
    struct Device {
        scan: Option<Scan>,
        frequencies: Option<Vec<u32>>,
        activation: Option<wireless_cfg80211::inventory::Activation>,
        event: bool,
    }

    impl Device {
        fn new() -> Self {
            Self {
                scan: None,
                frequencies: Some(vec![0; 3]),
                activation: None,
                event: false,
            }
        }
        fn lane(&mut self) -> dispatch::Result<&mut Scan> {
            self.scan.as_mut().ok_or(Error::NO_DEVICE)
        }
    }

    impl Policy for Device {
        fn discovery_netdev(&self, _: NonZeroU64, _: NonZeroU32) -> DiscoveryNetdev {
            DiscoveryNetdev::Missing
        }
        fn supports(&self, _: Option<WiphyId>, command: u8) -> bool {
            matches!(
                command,
                u::NL80211_CMD_TRIGGER_SCAN | u::NL80211_CMD_ABORT_SCAN
            )
        }
        fn limits(&self, _: WiphyId) -> Limits<'_> {
            Limits {
                scan_ssids: 4,
                scan_ie_bytes: 256,
                ..Limits::default()
            }
        }
        fn interface_state(&self, _: InterfaceId) -> InterfaceState {
            InterfaceState::default()
        }
        fn ap_state(&self, _: Target, _: LinkTarget) -> ApState {
            ApState::Idle
        }
        fn scan_busy(&self, _: WiphyId) -> bool {
            self.scan.as_ref().is_some_and(Runtime::busy)
        }
        fn scan_channel(&self, _: InterfaceId, frequency: u32) -> ScanChannel {
            match frequency {
                2_412_000 | 5_180_000 => ScanChannel::Available,
                _ => ScanChannel::Disabled,
            }
        }
        fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
            [2_412_000, 5_180_000].into_iter()
        }
    }

    impl Control<Profile<'static>, Vec<u8>> for Device {
        type Work = wireless_cfg80211::scan::Ticket;
        type Completion = Self::Work;
        fn reserve(
            &mut self,
            registry: &mut Registry<'_, Profile<'static>>,
            mut request: Reservation<'_, '_, Vec<u8>>,
        ) -> dispatch::Result<Accepted<Self::Work>> {
            let mut frequencies = self.frequencies.take();
            let plan = request.scan_plan(&mut frequencies, self);
            self.frequencies = frequencies;
            let mut plan = Some(plan?);
            let ticket = match self.lane()?.begin(registry, &mut plan) {
                Ok(ticket) => ticket,
                Err(error) => {
                    if let Some(plan) = plan {
                        let (buffer, frequencies) = plan.into_resources();
                        self.frequencies = Some(frequencies);
                        request.restore_buffer(buffer).map_err(|(e, _)| e)?;
                    }
                    return Err(error);
                }
            };
            Ok(Accepted::Execute(ticket))
        }
        fn complete(
            &mut self,
            _: &mut Registry<'_, Profile<'static>>,
            ticket: Self::Completion,
            _: replies::Encoding<'_>,
        ) -> dispatch::Result<Response> {
            self.lane()?.submitted(ticket)?;
            Ok(Response::Ack)
        }
        fn socket_closed(&mut self, _: &mut Registry<'_, Profile<'static>>, _: Socket) {}
    }

    impl NativeFrontend<Profile<'static>, Vec<u8>> for Device {
        fn with_wiphy_report<R>(
            &self,
            consume: impl FnOnce(WiphyReport<'_>) -> dispatch::Result<R>,
        ) -> dispatch::Result<R> {
            consume(WiphyReport { bands: &[] })
        }
        fn interface_report(
            &self,
            _: wireless_cfg80211::inventory::InterfaceView,
            _: u32,
        ) -> dispatch::Result<replies::Interface<'_>> {
            Err(Error::UNSUPPORTED)
        }
        fn scan_generation(&self) -> Option<u32> {
            None
        }
        fn next_bss(
            &self,
            _: wireless_cfg80211::inventory::InterfaceView,
            _: Option<bss::Id>,
            _: u64,
        ) -> dispatch::Result<Option<replies::ScanResult<'_>>> {
            Err(Error::UNSUPPORTED)
        }
        fn close(&mut self, registry: &mut Registry<'_, Profile<'static>>, _: WiphyId) {
            if let Some(active) = self.activation {
                let _ = registry.close_interface(active.interface());
            }
            if let Some(scan) = self.scan.as_mut() {
                let _ = scan.close();
            }
        }
        fn drained(&self) -> bool {
            self.scan.as_ref().is_none_or(|scan| !scan.busy())
                && !self.event
                && self.activation.is_none()
        }
    }

    type ProductionRouter = Router<
        Device,
        wireless_cfg80211::runtime::production::NoGlobal,
        Vec<DeviceSlot<Device>>,
        Vec<WorkSlot>,
    >;

    fn register(
        reg: &mut Registry<'_, Profile<'static>>,
        router: &mut ProductionRouter,
    ) -> TestResult<WiphyId> {
        let id = checked(router.reserve(reg, NS, PROFILE, Device::new()))?;
        checked(router.preparing(id))?.scan =
            Some(checked(Runtime::new(id, vec![Slot::default()]))?);
        checked(router.publish(reg, id))?;
        let iface = checked(reg.reserve_interface(
            id,
            InterfaceRegistration {
                role: Role::Station,
                address: MAC,
                radio: NS,
            },
        ))?;
        checked(reg.bind_ifindex(NS, iface, NonZeroU32::MIN))?;
        checked(reg.publish_interface(iface))?;
        let activation = checked(reg.start(iface))?;
        checked(reg.publish_start(activation))?;
        checked(router.with_live(reg, id, |f, _| f.activation = Some(activation)))?;
        Ok(id)
    }

    fn actual_producer(
        router: &mut ProductionRouter,
        reg: &mut Registry<'_, Profile<'static>>,
        id: WiphyId,
        ticket: wireless_cfg80211::scan::Ticket,
    ) -> TestResult {
        let mut physical = radio(NS)?;
        let mut owner = physical.owner();
        let result = checked(router.with_live(reg, id, |frontend, reg| {
            let lane = frontend.lane()?;
            let config = request(CHANNEL.channel, true).map_err(|_| Error::INVALID)?;
            let permit = lane.reserve(reg, &mut owner, ticket, config, 2)?;
            lane.validate(reg, &mut owner, permit, true, 3)?;
            lane.release_after_drain(&mut owner, permit, None, 4)?;
            lane.complete(ticket, false)
        }))?;
        checked(result)
    }

    fn event(
        router: &mut ProductionRouter,
        reg: &mut Registry<'_, Profile<'static>>,
        id: WiphyId,
        ticket: wireless_cfg80211::scan::Ticket,
        delivered: bool,
    ) -> TestResult<Option<ScanPlan>> {
        let mut wire = [0; 512];
        let pending = checked(router.reserve_event(
            reg,
            id,
            EventPhase::Terminal,
            replies::Encoding::new(&mut wire, 0, false),
            |f, _, out| {
                if f.event {
                    return Err(Error::BUSY);
                }
                let event =
                    f.lane()?
                        .terminal(ticket, &mut [0; INDEX_LEN], &mut [&[][..]; 4], out)?;
                f.event = true;
                Ok((event, ticket))
            },
        ))?;
        assert_eq!(wire[0], u::NL80211_CMD_NEW_SCAN_RESULTS);
        assert_eq!(
            pending.event().destination,
            replies::Destination::Multicast(NS, Multicast::Scan)
        );
        let result = checked(
            router.finish_event(reg, &mut Some(pending), |f, _, receipt| {
                f.event = false;
                if delivered {
                    Ok(Some(f.lane()?.notified(receipt)?.request))
                } else {
                    Ok(None)
                }
            }),
        )?;
        checked::<_, Error>(result)
    }

    #[test]
    fn production_dispatch_joins_native_scan_rf_and_terminal_receipt() -> TestResult {
        let mut inv = authority()?;
        let mut reg = inv.registry();
        let mut router = checked(Router::new(
            NS,
            wireless_cfg80211::runtime::production::NoGlobal,
            vec![DeviceSlot::EMPTY],
            vec![WorkSlot::EMPTY],
        ))?;
        let id = register(&mut reg, &mut router)?;
        let bytes = input(true)?;
        let mut retained = Some(bytes.clone());
        let original = retained.as_ref().ok_or("retained")?.as_ptr();
        let dispatched = checked(router.dispatch(
            &mut reg,
            Input {
                transport: transport(),
                payload: &bytes,
                retained: &mut retained,
                index: &mut [0; INDEX_LEN],
            },
            &|_, _| DiscoveryNetdev::Missing,
            replies::Encoding::new(&mut [0; 512], 0, false),
        ))?;
        assert!(retained.is_none());
        let wireless_cfg80211::runtime::production::DispatchResult::Execute(work) =
            dispatched.result
        else {
            return Err("not executed".into());
        };
        let native = work.owner;
        assert_eq!(
            checked(router.complete::<Profile<'static>, Vec<u8>>(
                &mut reg,
                work.ticket,
                &mut Some(native),
                replies::Encoding::new(&mut [0; 512], 0, false)
            ))?,
            Response::Ack
        );
        actual_producer(&mut router, &mut reg, id, native)?;
        assert!(event(&mut router, &mut reg, id, native, false)?.is_none());
        assert!(checked(
            router.with_live(&mut reg, id, |f, _| f.scan_busy(id))
        )?);
        checked(router.close::<Profile<'static>, Vec<u8>>(&mut reg, id))?;
        assert!(matches!(
            router.retire::<Profile<'static>, Vec<u8>>(&mut reg, id),
            Err(Error::BUSY)
        ));
        let plan = event(&mut router, &mut reg, id, native, true)?.ok_or("terminal")?;
        assert_eq!(plan.frequencies(), [2_412_000, 5_180_000]);
        let (buffer, _) = plan.into_resources();
        assert_eq!(buffer.as_ptr(), original);
        assert_eq!(buffer, bytes);
        checked(router.with_terminal(&mut reg, id, |f, reg| {
            assert!(!f.scan_busy(id));
            let active = f.activation.take().ok_or("activation")?;
            checked(reg.stopped_drained(active))?;
            checked(reg.retire_interface_drained(active.interface()))
        }))??;
        checked(router.retire::<Profile<'static>, Vec<u8>>(&mut reg, id))?;
        assert!(router.empty());
        Ok(())
    }
}
