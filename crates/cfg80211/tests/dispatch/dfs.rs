// SPDX-License-Identifier: GPL-2.0-only
//! Original nl80211 request and radar notification ABI.

use super::*;
use wireless_cfg80211::{
    dispatch::{
        dfs::{Detection, Start},
        replies::{Destination, Encoding, RadarEvent, RadarNotice},
    },
    inventory::{LinkNumber, LinkSpec},
    regulatory::{ChannelDef, Width},
};
use wireless_ieee80211::channel::{Band, Channel};

const OTHER: [Radio<'static>; 1] = [Radio {
    id: NS.saturating_add(1),
    ..RADIO[0]
}];

fn radar_request(center: u32, link: Option<u8>, background: bool) -> TestResult<Vec<u8>> {
    message(u::NL80211_CMD_RADAR_DETECT, |a| {
        index(a)?;
        a.u32(u::NL80211_ATTR_WIPHY_FREQ, 5260)?;
        a.u32(u::NL80211_ATTR_CHANNEL_WIDTH, 3)?;
        a.u32(u::NL80211_ATTR_CENTER_FREQ1, center)?;
        if let Some(link) = link {
            a.u8(u::NL80211_ATTR_MLO_LINK_ID, link)?;
        }
        if background {
            a.flag(u::NL80211_ATTR_RADAR_BACKGROUND)?;
        }
        Ok(())
    })
}

fn start(command: &Command<'_>) -> TestResult<Start> {
    match command.operation {
        Operation::RadarDetect(request) => Ok(request),
        _ => Err("expected original DFS request".into()),
    }
}

#[test]
fn foreground_and_background_requests_preserve_actual_owner_and_geometry() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Ap)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    let ctx = context();
    let payload = radar_request(5290, None, false)?;
    let request = start(&checked(prepare(ctx, &payload, 0, &registry, &frontend))?)?;
    assert_eq!(request.target, target);
    assert_eq!(request.link, LinkTarget::Legacy);
    assert_eq!(request.channel.width(), Width::Mhz80);
    assert_eq!(request.channel.primary().frequency_khz(), Some(5_260_000));
    assert_eq!(request.channel.center_khz(), 5_290_000);
    assert_eq!(request.detection, Detection::Foreground);

    // Background mode must remain distinct, including while a foreground AP
    // is active. Only the actual frontend may qualify concurrent observation.
    frontend.ap = ApState::Running;
    assert_eq!(
        error(prepare(ctx, &payload, 0, &registry, &frontend)),
        Some(-16)
    );
    let background = radar_request(5290, None, true)?;
    let request = start(&checked(prepare(
        ctx,
        &background,
        0,
        &registry,
        &frontend,
    ))?)?;
    assert_eq!(request.target, target);
    assert_eq!(request.detection, Detection::Background);
    frontend.ap = ApState::Busy;
    assert_eq!(
        error(prepare(ctx, &payload, 0, &registry, &frontend)),
        Some(-16)
    );
    frontend.ap = ApState::Idle;

    let invalid = radar_request(5210, None, false)?;
    assert_eq!(
        error(prepare(ctx, &invalid, 0, &registry, &frontend)),
        Some(-22)
    );
    let explicit_zero = radar_request(5290, Some(0), false)?;
    assert_eq!(
        error(prepare(ctx, &explicit_zero, 0, &registry, &frontend)),
        Some(-22)
    );

    let unprivileged = Context {
        namespace_admin: false,
        global_admin: false,
        ..ctx
    };
    assert_eq!(
        error(prepare(unprivileged, &payload, 0, &registry, &frontend)),
        Some(-1)
    );
    let foreign = Context {
        socket: Socket {
            namespace: NS.saturating_add(1),
            ..ctx.socket
        },
        ..ctx
    };
    assert_eq!(
        error(prepare(foreign, &payload, 0, &registry, &frontend)),
        Some(-19)
    );

    checked(registry.stop(target.activation.ok_or("running activation")?))?;
    assert_eq!(
        error(prepare(ctx, &payload, 0, &registry, &frontend)),
        Some(-100)
    );
    Ok(())
}

#[test]
fn station_cannot_start_cac_and_mld_link_is_original_incarnation() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let station = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(station.id().wiphy());
    let payload = radar_request(5290, None, false)?;
    assert_eq!(
        error(prepare(context(), &payload, 0, &registry, &frontend)),
        Some(-22)
    );

    let mut authority = super::authority()?;
    let mut registry = authority.registry();
    let ap = setup(&mut registry, Role::Ap)?;
    let frontend = Frontend::new(ap.id().wiphy());
    let activation = ap.activation.ok_or("activation")?;
    let spec = LinkSpec {
        number: LinkNumber::Mld(1),
        radio: NS,
        address: PEER,
        channel: None,
        beacon_interval: None,
    };
    let link = checked(registry.reserve_link(activation, spec))?;
    checked(registry.publish_link(link))?;
    assert_eq!(
        error(prepare(context(), &payload, 0, &registry, &frontend)),
        Some(-22)
    );
    let wrong = radar_request(5290, Some(0), false)?;
    assert_eq!(
        error(prepare(context(), &wrong, 0, &registry, &frontend)),
        Some(-22)
    );
    let payload = radar_request(5290, Some(1), false)?;
    let request = start(&checked(prepare(
        context(),
        &payload,
        0,
        &registry,
        &frontend,
    ))?)?;
    assert_eq!(request.link, LinkTarget::Mld(link));
    checked(registry.close_link(link))?;
    checked(registry.retire_link_drained(link))?;
    let next = checked(registry.reserve_link(activation, spec))?;
    checked(registry.publish_link(next))?;
    assert_ne!(link, next);
    assert_eq!(
        start(&checked(prepare(
            context(),
            &payload,
            0,
            &registry,
            &frontend
        ))?)?
        .link,
        LinkTarget::Mld(next)
    );
    Ok(())
}

fn append(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) -> TestResult {
    bytes.extend(checked(u16::try_from(value.len() + 4))?.to_ne_bytes());
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(value);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    Ok(())
}

// Independently construct the complete pinned nl80211_radar_notify and
// nl80211_send_chandef wire message. Numeric UAPI values are from Linux 6.18.64.
fn expected(notice: RadarNotice, event: u32, align64: bool, start: usize) -> TestResult<Vec<u8>> {
    let mut bytes = vec![94, 1, 0, 0];
    append(&mut bytes, 1, &notice.wiphy.index().to_ne_bytes())?;
    if let Some(view) = notice.interface {
        append(
            &mut bytes,
            3,
            &view.spec.ifindex.ok_or("netdev")?.get().to_ne_bytes(),
        )?;
        // Outer nlmsghdr is 16 bytes, followed by this payload and NLA header.
        if align64 && (start + 16 + bytes.len() + 4) % 8 != 0 {
            append(&mut bytes, 229, &[])?;
        }
        append(&mut bytes, 153, &view.id.wire().get().to_ne_bytes())?;
    }
    append(&mut bytes, 168, &event.to_ne_bytes())?;
    append(&mut bytes, 38, &5260_u32.to_ne_bytes())?;
    append(&mut bytes, 290, &0_u32.to_ne_bytes())?;
    append(&mut bytes, 159, &3_u32.to_ne_bytes())?;
    append(&mut bytes, 160, &5290_u32.to_ne_bytes())?;
    Ok(bytes)
}

#[test]
fn radar_and_cac_multicast_exact_linux_wire_abi() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Ap)?;
    let other = checked(registry.reserve_wiphy(
        NS,
        Profile {
            radios: &OTHER,
            ..PROFILE
        },
    ))?;
    checked(registry.publish_wiphy(other))?;
    let primary = Channel::from_frequency_khz(Band::Ghz5, 5_260_000).ok_or("primary")?;
    let channel = checked(ChannelDef::new(primary, Width::Mhz80, 5_290_000, None, 0))?;
    let mut notice = RadarNotice {
        wiphy: target.id().wiphy(),
        namespace: NS,
        interface: None,
        event: RadarEvent::Detected,
        channel,
    };
    for (event, code, with_netdev) in [
        (RadarEvent::Detected, 0, false),
        (RadarEvent::CacFinished, 1, true),
        (RadarEvent::CacAborted, 2, true),
        (RadarEvent::NopFinished, 3, false),
        (RadarEvent::PreCacExpired, 4, false),
        (RadarEvent::CacStarted, 5, true),
        // Background CAC has no netdev in the pinned notification ABI.
        (RadarEvent::CacFinished, 1, false),
    ] {
        notice.event = event;
        notice.interface = with_netdev.then_some(target.interface);
        for (start, align64) in [(0, false), (0, true), (4, true)] {
            let mut out = [0; 128];
            let encoded = checked(notice.encode(Encoding::new(&mut out, start, align64)))?;
            assert_eq!(
                encoded.destination,
                Destination::Multicast(NS, Multicast::Mlme)
            );
            assert_eq!(
                &out[..encoded.length],
                expected(notice, code, align64, start)?
            );
            let mut short = vec![0xaa; encoded.length - 1];
            assert_eq!(
                notice.encode(Encoding::new(&mut short, start, align64)),
                Err(Error::MESSAGE_SIZE)
            );
            assert_eq!(&short[..4], &[0xaa; 4]);
        }
    }
    notice.interface = Some(target.interface);
    notice.wiphy = other;
    assert_eq!(
        notice.encode(Encoding::new(&mut [0; 128], 0, false)),
        Err(Error::INVALID)
    );
    Ok(())
}

#[test]
fn privileged_radar_indication_is_distinct_from_cac_start() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Ap)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    frontend.ap = ApState::Running;
    let mut payload = radar_request(5290, None, false)?;
    payload[0] = u::NL80211_CMD_NOTIFY_RADAR;
    let Operation::NotifyRadar(report) =
        checked(prepare(context(), &payload, 0, &registry, &frontend))?.operation
    else {
        return Err("not an external radar indication".into());
    };
    assert_eq!(report.target, target);
    assert_eq!(report.channel.center_khz(), 5_290_000);
    let unprivileged = Context {
        namespace_admin: false,
        global_admin: false,
        ..context()
    };
    assert_eq!(
        error(prepare(unprivileged, &payload, 0, &registry, &frontend)),
        Some(-1)
    );
    Ok(())
}

mod production {
    use super::*;
    use wireless_cfg80211::{
        dispatch::{DiscoveryNetdev, dfs::Report},
        inventory::InterfaceView,
        runtime::{
            connection::Transport,
            production::{
                Accepted, Control, DeviceSlot, DispatchResult, Frontend as NativeFrontend, Input,
                Reservation, Response, Router, WiphyReport, WorkSlot,
            },
        },
    };

    #[derive(Debug, Eq, PartialEq)]
    enum Work {
        Start(Start),
        Report(Report),
    }
    #[derive(Debug)]
    struct Device {
        radio: NonZeroU64,
        supported: bool,
    }

    impl Policy for Device {
        fn discovery_netdev(&self, _: NonZeroU64, _: NonZeroU32) -> DiscoveryNetdev {
            DiscoveryNetdev::Missing
        }
        fn supports(&self, _: Option<WiphyId>, command: u8) -> bool {
            self.supported
                && matches!(
                    command,
                    u::NL80211_CMD_RADAR_DETECT | u::NL80211_CMD_NOTIFY_RADAR
                )
        }
        fn limits(&self, _: WiphyId) -> Limits<'_> {
            Limits::default()
        }
        fn interface_state(&self, _: InterfaceId) -> InterfaceState {
            InterfaceState::default()
        }
        fn ap_state(&self, _: Target, _: LinkTarget) -> ApState {
            ApState::Idle
        }
        fn scan_busy(&self, _: WiphyId) -> bool {
            false
        }
        fn scan_channel(&self, _: InterfaceId, _: u32) -> ScanChannel {
            ScanChannel::Disabled
        }
        fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
            core::iter::empty()
        }
    }

    impl Control<Profile<'static>, Vec<u8>> for Device {
        type Work = Work;
        type Completion = Error;
        fn reserve(
            &mut self,
            _: &mut Registry<'_, Profile<'static>>,
            request: Reservation<'_, '_, Vec<u8>>,
        ) -> dispatch::Result<Accepted<Work>> {
            match request.command().operation {
                Operation::RadarDetect(start)
                    if start.target.interface.spec.radio == self.radio =>
                {
                    Ok(Accepted::Execute(Work::Start(start)))
                }
                Operation::NotifyRadar(report)
                    if report.target.interface.spec.radio == self.radio =>
                {
                    Ok(Accepted::Execute(Work::Report(report)))
                }
                _ => Err(Error::PROTOCOL),
            }
        }
        fn complete(
            &mut self,
            _: &mut Registry<'_, Profile<'static>>,
            error: Error,
            _: Encoding<'_>,
        ) -> dispatch::Result<Response> {
            // The test transport deliberately rejects execution. No hardware
            // ACK or completed CAC is synthesized by the routing fixture.
            Err(error)
        }
        fn socket_closed(&mut self, _: &mut Registry<'_, Profile<'static>>, _: Socket) {}
    }

    impl NativeFrontend<Profile<'static>, Vec<u8>> for Device {
        fn with_wiphy_report<R>(
            &self,
            _: impl FnOnce(WiphyReport<'_>) -> dispatch::Result<R>,
        ) -> dispatch::Result<R> {
            Err(Error::UNSUPPORTED)
        }
        fn interface_report(
            &self,
            _: InterfaceView,
            _: u32,
        ) -> dispatch::Result<replies::Interface<'_>> {
            Err(Error::UNSUPPORTED)
        }
        fn scan_generation(&self) -> Option<u32> {
            None
        }
        fn next_bss(
            &self,
            _: InterfaceView,
            _: Option<bss::Id>,
            _: u64,
        ) -> dispatch::Result<Option<replies::ScanResult<'_>>> {
            Err(Error::UNSUPPORTED)
        }
        fn close(&mut self, _: &mut Registry<'_, Profile<'static>>, _: WiphyId) {}
        fn drained(&self) -> bool {
            true
        }
    }

    #[test]
    fn actual_router_preserves_exact_frontend_and_never_acks_a_failed_execution() -> TestResult {
        let mut authority = authority()?;
        let mut registry = authority.registry();
        let mut router = checked(Router::new(
            NS,
            Device {
                radio: NS.saturating_add(5),
                supported: false,
            },
            Vec::from([const { DeviceSlot::EMPTY }; 2]),
            vec![WorkSlot::EMPTY],
        ))?;
        let id = checked(router.reserve(
            &mut registry,
            NS,
            PROFILE,
            Device {
                radio: NS,
                supported: true,
            },
        ))?;
        checked(router.publish(&mut registry, id))?;
        let iface = checked(registry.reserve_interface(
            id,
            InterfaceRegistration {
                role: Role::Ap,
                address: MAC,
                radio: NS,
            },
        ))?;
        checked(registry.bind_ifindex(NS, iface, NonZeroU32::MIN))?;
        checked(registry.publish_interface(iface))?;
        let active = checked(registry.start(iface))?;
        checked(registry.publish_start(active))?;
        let transport = Transport {
            context: context(),
            features: Features::default(),
            flags: 0,
        };
        let mut payload = radar_request(5290, None, false)?;
        for command in [u::NL80211_CMD_RADAR_DETECT, u::NL80211_CMD_NOTIFY_RADAR] {
            payload[0] = command;
            let response = checked(router.dispatch(
                &mut registry,
                Input {
                    transport,
                    payload: &payload,
                    retained: &mut Some(payload.clone()),
                    index: &mut [0; INDEX_LEN],
                },
                &|_, _| DiscoveryNetdev::Missing,
                Encoding::new(&mut [0; 128], 0, false),
            ))?;
            let DispatchResult::Execute(work) = response.result else {
                return Err("physical work was not retained".into());
            };
            assert_eq!(work.ticket.wiphy(), Some(id));
            match (command, work.owner) {
                (u::NL80211_CMD_RADAR_DETECT, Work::Start(request)) => {
                    assert_eq!(request.target.id(), iface);
                    assert_eq!(request.target.activation, Some(active));
                    assert_eq!(request.channel.center_khz(), 5_290_000);
                }
                (u::NL80211_CMD_NOTIFY_RADAR, Work::Report(report)) => {
                    assert_eq!(report.target.id(), iface);
                    assert_eq!(report.target.activation, Some(active));
                }
                _ => return Err("wrong original owner operation".into()),
            }
            assert!(matches!(
                router.complete::<Profile<'static>, Vec<u8>>(
                    &mut registry,
                    work.ticket,
                    &mut Some(Error::BUSY),
                    Encoding::new(&mut [0; 128], 0, false),
                ),
                Err(Error::BUSY)
            ));
        }
        checked(router.with_live(&mut registry, id, |f, _| f.supported = false))?;
        assert!(matches!(
            router.dispatch(
                &mut registry,
                Input {
                    transport,
                    payload: &payload,
                    retained: &mut Some(payload.clone()),
                    index: &mut [0; INDEX_LEN]
                },
                &|_, _| DiscoveryNetdev::Missing,
                Encoding::new(&mut [0; 128], 0, false),
            ),
            Err(Error::UNSUPPORTED)
        ));
        Ok(())
    }
}
