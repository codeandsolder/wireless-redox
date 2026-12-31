// SPDX-License-Identifier: GPL-2.0-only
//! Production registration and exact asynchronous owner qualification.
#[path = "../../../kernel/probe/production_core_test_frontend.rs"]
pub mod frontend;

use core::num::{NonZeroU32, NonZeroU64};
use frontend::{Device, Global, Loader, Profile, Work};
use wireless_cfg80211::{
    dispatch::{Context, DiscoveryNetdev, Error, Socket, replies::Encoding},
    inventory::{
        Authority, Generations, Interface, Link, Namespace, Registry, Wiphy, WiphyId,
        capability::Role,
    },
    nl80211::{
        Attributes,
        decoder::{Features, INDEX_LEN},
        uapi as u,
    },
    runtime::{
        connection::Transport,
        production::{
            DeviceSlot, DispatchResult, Dispatched, DumpProgress, Input, Phase, Response, Router,
            WorkSlot,
        },
    },
};
type Test<T = ()> = Result<T, String>;
type Inventory =
    Authority<Profile, [Option<Wiphy<Profile>>; 4], [Option<Interface>; 8], [Option<Link>; 15]>;
type Routing = Router<Device, Global, Vec<DeviceSlot<Device>>, Vec<WorkSlot>>;
const NS: Namespace = NonZeroU64::MIN;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn nz(n: u64) -> Test<NonZeroU64> {
    NonZeroU64::new(n).ok_or_else(|| "zero".into())
}
fn init() -> Test<(Inventory, Routing)> {
    init_with_work(1)
}

fn init_with_work(capacity: usize) -> Test<(Inventory, Routing)> {
    let inv = check(Authority::new(
        Generations::default(),
        [const { None }; 4],
        [const { None }; 8],
        [const { None }; 15],
    ))?;
    let global = check(Global::new(NS, Loader))?;
    let router = check(Router::new(
        NS,
        global,
        Vec::from([const { DeviceSlot::EMPTY }; 4]),
        (0..capacity).map(|_| WorkSlot::EMPTY).collect(),
    ))?;
    Ok((inv, router))
}
fn add(
    reg: &mut Registry<'_, Profile>,
    router: &mut Routing,
    ns: Namespace,
    radio: NonZeroU64,
) -> Test<WiphyId> {
    let id = check(router.reserve(reg, ns, Profile::new(radio, None), Device::new(radio)))?;
    check(router.publish(reg, id))?;
    Ok(id)
}
fn transport(namespace: Namespace, incarnation: NonZeroU64, flags: u16) -> Transport {
    Transport {
        context: Context {
            socket: Socket {
                namespace,
                incarnation,
                port: NonZeroU32::MIN,
            },
            namespace_admin: true,
            global_admin: true,
        },
        features: Features::default(),
        flags,
    }
}
const fn fallback(_: Namespace, _: NonZeroU32) -> DiscoveryNetdev {
    DiscoveryNetdev::Missing
}
fn request(
    cmd: u8,
    fill: impl FnOnce(&mut Attributes<'_>) -> Result<(), wireless_cfg80211::nl80211::Error>,
) -> Test<Vec<u8>> {
    let mut buffer = [0; 512];
    buffer[0] = cmd;
    buffer[1] = 1;
    let mut attrs = Attributes::new(&mut buffer[4..]);
    check(fill(&mut attrs))?;
    let len = attrs.len() + 4;
    Ok(buffer[..len].to_vec())
}
fn create(id: WiphyId, socket_owner: bool) -> Test<Vec<u8>> {
    request(u::NL80211_CMD_NEW_INTERFACE, |a| {
        a.u32(u::NL80211_ATTR_WIPHY, id.index())?;
        a.string(u::NL80211_ATTR_IFNAME, b"p2p-test")?;
        a.u32(u::NL80211_ATTR_IFTYPE, u32::from(Role::P2pDevice as u8))?;
        if socket_owner {
            a.flag(u::NL80211_ATTR_SOCKET_OWNER)?;
        }
        Ok(())
    })
}
fn dispatch(
    reg: &mut Registry<'_, Profile>,
    router: &mut Routing,
    t: Transport,
    payload: &[u8],
) -> Result<Dispatched<Work>, Error> {
    router.dispatch(
        reg,
        Input {
            transport: t,
            payload,
            retained: &mut Some(payload.to_vec()),
            index: &mut [0; INDEX_LEN],
        },
        &fallback,
        Encoding::new(&mut [0; 4096], 0, false),
    )
}
fn work(dispatched: Dispatched<Work>) -> Test<wireless_cfg80211::runtime::production::Work<Work>> {
    match dispatched.result {
        DispatchResult::Execute(w) => Ok(w),
        DispatchResult::Respond(r) => Err(format!("unexpected response: {r:?}")),
        DispatchResult::Rename(ticket) => Err(format!("unexpected rename: {ticket:?}")),
    }
}
fn complete(
    reg: &mut Registry<'_, Profile>,
    router: &mut Routing,
    w: wireless_cfg80211::runtime::production::Work<Work>,
) -> Result<Response, Error> {
    router.complete::<Profile, Vec<u8>>(
        reg,
        w.ticket,
        &mut Some(w.owner.run()),
        Encoding::new(&mut [0; 4096], 0, false),
    )
}
#[test]
fn exact_device_routing_and_socket_incarnation() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let a = add(&mut reg, &mut router, NS, nz(2)?)?;
    let b = add(&mut reg, &mut router, nz(3)?, nz(4)?)?;
    let t = transport(NS, NS, 0);
    assert!(dispatch(&mut reg, &mut router, t, &create(b, false)?).is_err());
    let w = work(check(dispatch(
        &mut reg,
        &mut router,
        t,
        &create(a, true)?,
    ))?)?;
    assert_eq!(w.ticket.wiphy(), Some(a));
    assert_eq!(reg.visible_interfaces(NS).count(), 0);
    assert!(matches!(
        check(complete(&mut reg, &mut router, w))?,
        Response::Reply(_)
    ));
    assert_eq!(reg.visible_interfaces(NS).count(), 1);
    router.socket_closed::<Profile, Vec<u8>>(&mut reg, transport(NS, nz(5)?, 0).context.socket);
    assert_eq!(reg.visible_interfaces(NS).count(), 1);
    router.socket_closed::<Profile, Vec<u8>>(&mut reg, t.context.socket);
    assert_eq!(reg.visible_interfaces(NS).count(), 0);
    router.close_registration();
    for id in [a, b] {
        check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
        let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, id))?;
    }
    assert!(router.empty());
    Ok(())
}
#[test]
fn terminal_routing_retains_original_owner_on_missing_or_private_device() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let radio = nz(2)?;
    let id = check(router.reserve(&mut reg, NS, Profile::new(radio, None), Device::new(radio)))?;
    assert_eq!(
        check(router.inspect_retained(id, |_, phase| phase))?,
        Phase::Reserved
    );
    let packet = Box::new([1u8, 2, 3]);
    let allocation = core::ptr::from_ref(packet.as_ref());
    let rejected = router
        .with_terminal_owned(&mut reg, id, packet, |_, _, _| ())
        .err()
        .ok_or("private device accepted terminal owner")?;
    assert_eq!(rejected.0, Error::NO_DEVICE);
    assert_eq!(core::ptr::from_ref(rejected.1.as_ref()), allocation);

    check(router.publish(&mut reg, id))?;
    assert_eq!(
        check(router.inspect_retained(id, |_, phase| phase))?,
        Phase::Live
    );
    check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
    assert_eq!(
        check(router.inspect_retained(id, |_, phase| phase))?,
        Phase::Closing
    );
    let rejected = router
        .with_live_owned(&mut reg, id, rejected.1, |_, _, _| ())
        .err()
        .ok_or("closed device accepted live owner")?;
    assert_eq!(rejected.0, Error::NO_DEVICE);
    assert_eq!(core::ptr::from_ref(rejected.1.as_ref()), allocation);
    router.close_registration();
    let packet = check(router.with_terminal_owned(&mut reg, id, rejected.1, |_, _, owner| owner))?;
    assert_eq!(core::ptr::from_ref(packet.as_ref()), allocation);
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, id))?;

    assert_eq!(
        router.inspect_retained(id, |_, phase| phase),
        Err(Error::STALE)
    );
    let rejected = router
        .with_terminal_owned(&mut reg, id, packet, |_, _, _| ())
        .err()
        .ok_or("retired device accepted terminal owner")?;
    assert_eq!(core::ptr::from_ref(rejected.1.as_ref()), allocation);
    assert_eq!(*rejected.1, [1, 2, 3]);
    Ok(())
}

#[test]
fn failed_private_preparation_closes_and_joins_original_frontend() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let radio = nz(2)?;
    let id = check(router.reserve(&mut reg, NS, Profile::new(radio, None), Device::new(radio)))?;
    let worker = nz(19)?;
    check(router.preparing(id))?.prepare_worker(worker);
    assert_eq!(reg.visible_wiphys(NS).count(), 0);
    assert!(matches!(
        router.cancel::<Profile, Vec<u8>>(&mut reg, id),
        Err(Error::BUSY)
    ));
    assert!(matches!(router.commands_pending(id), Err(Error::BUSY)));

    check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
    check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
    assert!(matches!(router.preparing(id), Err(Error::BUSY)));
    assert_eq!(router.publish(&mut reg, id), Err(Error::BUSY));
    assert!(!check(router.commands_pending(id))?);
    assert!(matches!(
        router.cancel::<Profile, Vec<u8>>(&mut reg, id),
        Err(Error::BUSY)
    ));
    assert_eq!(reg.visible_wiphys(NS).count(), 0);
    assert_eq!(
        router.with_terminal_owned(&mut reg, id, worker, |_, _, _| ()),
        Err((Error::NO_DEVICE, worker))
    );
    assert_eq!(
        check(router.inspect_retained(id, |frontend, _| frontend.join_worker()))?,
        Some(worker)
    );
    let _ = check(router.cancel::<Profile, Vec<u8>>(&mut reg, id))?;
    assert!(router.empty());
    assert_eq!(reg.visible_wiphys(NS).count(), 0);
    Ok(())
}

#[test]
fn failed_creation_and_retirement_join_original_work() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    check(router.with_live(&mut reg, id, |f, _| f.fail_next()))?;
    let t = transport(NS, NS, 0);
    let bytes = create(id, false)?;
    let w = work(check(dispatch(&mut reg, &mut router, t, &bytes))?)?;
    assert_eq!(complete(&mut reg, &mut router, w), Err(Error::NO_DEVICE));
    assert_eq!(reg.visible_interfaces(NS).count(), 0);
    let w = work(check(dispatch(&mut reg, &mut router, t, &bytes))?)?;
    assert_eq!(
        dispatch(&mut reg, &mut router, t, &bytes).err(),
        Some(Error::BUSY)
    );
    assert_eq!(router.commands_pending(id), Err(Error::BUSY));
    check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
    assert!(check(router.commands_pending(id))?);
    assert_eq!(
        router.retire::<Profile, Vec<u8>>(&mut reg, id).err(),
        Some(Error::BUSY)
    );
    let ticket = w.ticket;
    assert_eq!(complete(&mut reg, &mut router, w), Err(Error::NO_DEVICE));
    assert!(!check(router.commands_pending(id))?);
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, id))?;
    let mut duplicate = None;
    assert_eq!(
        router.complete::<Profile, Vec<u8>>(
            &mut reg,
            ticket,
            &mut duplicate,
            Encoding::new(&mut [0; 4096], 0, false)
        ),
        Err(Error::STALE)
    );
    assert!(router.empty());
    Ok(())
}
#[test]
fn dump_commit_and_inventory_generation() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    let bytes = request(u::NL80211_CMD_GET_WIPHY, |a| {
        a.flag(u::NL80211_ATTR_SPLIT_WIPHY_DUMP)
    })?;
    let (mut cursor, _) = check(router.start_dump::<Profile, Vec<u8>>(
        &reg,
        transport(NS, NS, 0x300),
        &bytes,
        &mut [0; INDEX_LEN],
        &fallback,
    ))?;
    let original = cursor;
    assert_eq!(
        router.next_dump::<Profile, Vec<u8>>(
            &reg,
            &mut cursor,
            0,
            Encoding::new(&mut [0; 4096], 0, false),
            |_| Err(Error::MESSAGE_SIZE)
        ),
        Err(Error::MESSAGE_SIZE)
    );
    assert_eq!(cursor, original);
    check(router.with_live(&mut reg, id, |_, _| ()))?;
    assert_eq!(
        check(router.next_dump::<Profile, Vec<u8>>(
            &reg,
            &mut cursor,
            0,
            Encoding::new(&mut [0; 4096], 0, false),
            |_| Ok(())
        ))?,
        DumpProgress::Record
    );
    let w = work(check(dispatch(
        &mut reg,
        &mut router,
        transport(NS, NS, 0),
        &create(id, false)?,
    ))?)?;
    check(complete(&mut reg, &mut router, w))?;
    assert_eq!(
        check(router.next_dump::<Profile, Vec<u8>>(
            &reg,
            &mut cursor,
            0,
            Encoding::new(&mut [0; 4096], 0, false),
            |_| Ok(())
        ))?,
        DumpProgress::Interrupted
    );
    Ok(())
}

#[test]
fn event_receipt_survives_frontend_closure() -> Test {
    use wireless_cfg80211::{
        dispatch::replies::{Destination, Event},
        nl80211::Multicast,
        runtime::production::EventPhase,
    };
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    let mut output = [0; 4096];
    let mut pending = Some(check(router.reserve_event(
        &mut reg,
        id,
        EventPhase::Live,
        Encoding::new(&mut output, 0, false),
        |_, _, _| {
            Ok((
                Event {
                    length: 0,
                    destination: Destination::Multicast(NS, Multicast::Config),
                },
                Box::new(71u32),
            ))
        },
    ))?);
    check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
    assert!(!check(router.commands_pending(id))?);
    assert_eq!(
        router.retire::<Profile, Vec<u8>>(&mut reg, id).err(),
        Some(Error::BUSY)
    );
    let (_, mut other) = init()?;
    assert_eq!(
        other.finish_event(&mut reg, &mut pending, |_, _, _| ()),
        Err(Error::STALE)
    );
    assert!(pending.is_some());
    let receipt = check(router.finish_event(&mut reg, &mut pending, |_, _, receipt| receipt))?;
    assert_eq!(*receipt, 71);
    assert!(pending.is_none());
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, id))?;
    assert!(router.empty());
    Ok(())
}

mod diagnostic_dumps {
    use super::*;
    use wireless_cfg80211::{
        dispatch::replies::{RegDevice, RegScope},
        nl80211::decoder::RequestHeader,
        runtime::production::Cursor,
    };

    fn begin(
        reg: &Registry<'_, Profile>,
        router: &Routing,
        ns: Namespace,
        bytes: &[u8],
    ) -> Result<Cursor, Error> {
        router
            .start_dump::<Profile, Vec<u8>>(
                reg,
                transport(ns, NS, 0x300),
                bytes,
                &mut [0; INDEX_LEN],
                &fallback,
            )
            .map(|(cursor, _)| cursor)
    }
    fn next(
        reg: &Registry<'_, Profile>,
        router: &Routing,
        cursor: &mut Cursor,
    ) -> Test<(DumpProgress, Vec<u8>)> {
        let mut bytes = Vec::new();
        let progress = check(router.next_dump::<Profile, Vec<u8>>(
            reg,
            cursor,
            0,
            Encoding::new(&mut [0; 4096], 0, false),
            |payload| {
                bytes.extend_from_slice(payload);
                Ok(())
            },
        ))?;
        Ok((progress, bytes))
    }
    fn field(payload: &[u8], kind: u16) -> Test<Option<&[u8]>> {
        let header = check(RequestHeader::parse(payload, 0, Features::default()))?;
        Ok(header
            .attributes()
            .find(|a| a.kind() == kind)
            .map(wireless_cfg80211::nl80211::decoder::Attribute::bytes))
    }
    fn failed_append(reg: &Registry<'_, Profile>, router: &Routing, cursor: &mut Cursor) {
        let old = *cursor;
        assert_eq!(
            router.next_dump::<Profile, Vec<u8>>(
                reg,
                cursor,
                0,
                Encoding::new(&mut [0; 4096], 0, false),
                |_| Err(Error::MESSAGE_SIZE)
            ),
            Err(Error::MESSAGE_SIZE)
        );
        assert_eq!(*cursor, old);
    }

    #[test]
    fn stations_retry_then_interrupt_only_on_membership_or_inventory_change() -> Test {
        let (mut inv, mut router) = init()?;
        let mut reg = inv.registry();
        let id = add(&mut reg, &mut router, NS, nz(2)?)?;
        let ifindex = NonZeroU32::MIN;
        let station = check(router.with_live(&mut reg, id, |f, reg| {
            f.install_station(reg, id, NS, Some(ifindex))
        }))?
        .map_err(|e| format!("{e:?}"))?;
        let bytes = request(u::NL80211_CMD_GET_STATION, |a| {
            a.u32(u::NL80211_ATTR_IFINDEX, ifindex.get())?;
            a.u32(u::NL80211_ATTR_WIPHY, 42)
        })?;
        let foreign = nz(7)?;
        assert_eq!(begin(&reg, &router, foreign, &bytes), Err(Error::NO_DEVICE));
        let mut cursor = check(begin(&reg, &router, NS, &bytes))?;
        failed_append(&reg, &router, &mut cursor);
        let (progress, first) = next(&reg, &router, &mut cursor)?;
        assert_eq!(progress, DumpProgress::Record);
        assert_eq!(
            field(&first, u::NL80211_ATTR_MAC)?,
            Some(&[2, 0, 0, 0, 0, 0x21][..])
        );
        assert_eq!(
            field(&first, u::NL80211_ATTR_WDEV)?,
            Some(station.wire().get().to_ne_bytes().as_slice())
        );
        check(router.with_live(&mut reg, id, |f, _| f.update_counter()))?;
        let (progress, second) = next(&reg, &router, &mut cursor)?;
        assert_eq!(progress, DumpProgress::Record);
        assert_eq!(
            field(&second, u::NL80211_ATTR_MAC)?,
            Some(&[2, 0, 0, 0, 0, 0x22][..])
        );
        assert_eq!(next(&reg, &router, &mut cursor)?.0, DumpProgress::Complete);
        let mut cursor = check(begin(&reg, &router, NS, &bytes))?;
        assert_eq!(next(&reg, &router, &mut cursor)?.0, DumpProgress::Record);
        check(router.with_live(&mut reg, id, |f, _| f.remove_peers()))?;
        assert_eq!(
            next(&reg, &router, &mut cursor)?.0,
            DumpProgress::Interrupted
        );
        let mut cursor = check(begin(&reg, &router, NS, &bytes))?;
        assert_eq!(next(&reg, &router, &mut cursor)?.0, DumpProgress::Complete);
        check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
        assert_eq!(
            next(&reg, &router, &mut cursor)?.0,
            DumpProgress::Interrupted
        );
        assert!(
            reg.resolve(
                NS,
                wireless_cfg80211::inventory::Selector {
                    wdev: Some(station.wire().get()),
                    ..Default::default()
                }
            )
            .is_err()
        );
        let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, id))?;
        Ok(())
    }

    #[test]
    fn patched_station_dump_filters_exact_peer_and_rejects_invalid_mac() -> Test {
        let (mut inv, mut router) = init()?;
        let mut reg = inv.registry();
        let id = add(&mut reg, &mut router, NS, nz(2)?)?;
        let ifindex = NonZeroU32::MIN;
        check(router.with_live(&mut reg, id, |f, reg| {
            f.install_station(reg, id, NS, Some(ifindex))
        }))?
        .map_err(|e| format!("{e:?}"))?;
        for (mac, expected) in [
            ([2, 0, 0, 0, 0, 0x21], true),
            ([2, 0, 0, 0, 0, 0x22], true),
            ([2, 0, 0, 0, 0, 0xff], false),
        ] {
            for links in [false, true] {
                let bytes = request(u::NL80211_CMD_GET_STATION, |a| {
                    a.u32(u::NL80211_ATTR_IFINDEX, ifindex.get())?;
                    a.push(u::NL80211_ATTR_MAC, &mac)?;
                    if links {
                        a.push(u::NL80211_ATTR_STA_DUMP_LINK_STATS, &[])?;
                    }
                    Ok(())
                })?;
                let mut cursor = check(begin(&reg, &router, NS, &bytes))?;
                if expected {
                    failed_append(&reg, &router, &mut cursor);
                    let (progress, first) = next(&reg, &router, &mut cursor)?;
                    assert_eq!(progress, DumpProgress::Record);
                    assert_eq!(field(&first, u::NL80211_ATTR_MAC)?, Some(mac.as_slice()));
                }
                assert_eq!(next(&reg, &router, &mut cursor)?.0, DumpProgress::Complete);
            }
        }
        for mac in [[0; 6], [0xff; 6], [1, 0, 0, 0, 0, 1]] {
            let bytes = request(u::NL80211_CMD_GET_STATION, |a| {
                a.u32(u::NL80211_ATTR_IFINDEX, ifindex.get())?;
                a.push(u::NL80211_ATTR_MAC, &mac)
            })?;
            assert_eq!(begin(&reg, &router, NS, &bytes), Err(Error::INVALID));
        }
        Ok(())
    }

    #[test]
    fn mld_dump_link_stats_and_removal() -> Test {
        use wireless_cfg80211::inventory::{LinkNumber, LinkSpec};
        let (mut inv, mut router) = init()?;
        let mut reg = inv.registry();
        let radio = nz(2)?;
        let other = nz(3)?;
        let id = check(router.reserve(
            &mut reg,
            NS,
            Profile::new(radio, Some(other)),
            Device::new(radio),
        ))?;
        check(router.publish(&mut reg, id))?;
        let station = check(router.with_live(&mut reg, id, |f, reg| {
            f.install_station(reg, id, NS, Some(NonZeroU32::MIN))
        }))?
        .map_err(|e| format!("{e:?}"))?;
        let act = check(reg.start(station))?;
        check(reg.publish_start(act))?;
        let mut add_link = |number, radio| -> Test<_> {
            let link = check(reg.reserve_link(
                act,
                LinkSpec {
                    number: LinkNumber::Mld(number),
                    radio,
                    address: [2, 0, 0, 0, 1, number],
                    channel: None,
                    beacon_interval: None,
                },
            ))?;
            check(reg.publish_link(link))?;
            Ok(link)
        };
        let _first = add_link(2, radio)?;
        let second = add_link(14, other)?;
        let peer = [2, 0, 0, 0, 0, 0x21];
        let query = |with_links: bool| {
            request(u::NL80211_CMD_GET_STATION, |a| {
                a.u32(u::NL80211_ATTR_IFINDEX, 1)?;
                a.push(u::NL80211_ATTR_MAC, &peer)?;
                if with_links {
                    a.flag(u::NL80211_ATTR_STA_DUMP_LINK_STATS)?;
                }
                Ok(())
            })
        };
        for with_links in [false, true] {
            let mut cursor = check(begin(&reg, &router, NS, &query(with_links)?))?;
            failed_append(&reg, &router, &mut cursor);
            let (progress, payload) = next(&reg, &router, &mut cursor)?;
            assert_eq!(progress, DumpProgress::Record);
            assert_eq!(
                field(&payload, u::NL80211_ATTR_MLD_ADDR)?,
                Some(peer.as_slice())
            );
            assert_eq!(
                field(&payload, u::NL80211_ATTR_MLO_LINKS)?.is_some(),
                with_links
            );
            assert_eq!(next(&reg, &router, &mut cursor)?.0, DumpProgress::Complete);
        }
        let mut cursor = check(begin(&reg, &router, NS, &query(true)?))?;
        check(reg.close_link(second))?;
        assert_eq!(
            next(&reg, &router, &mut cursor)?.0,
            DumpProgress::Interrupted
        );
        let mut cursor = check(begin(&reg, &router, NS, &query(true)?))?;
        let (progress, payload) = next(&reg, &router, &mut cursor)?;
        assert_eq!(progress, DumpProgress::Record);
        let raw = field(&payload, u::NL80211_ATTR_MLO_LINKS)?.ok_or("links")?;
        let [a, b, c, d] = *raw.first_chunk::<4>().ok_or("header")?;
        assert_eq!(
            (usize::from(u16::from_ne_bytes([a, b])) + 3) & !3,
            raw.len()
        );
        assert_eq!(u16::from_ne_bytes([c, d]), 0x8003);
        Ok(())
    }

    #[test]
    fn station_get_and_filtered_dump_encode_the_same_original_peer() -> Test {
        let (mut inv, mut router) = init()?;
        let mut reg = inv.registry();
        let id = add(&mut reg, &mut router, NS, nz(2)?)?;
        let ifindex = NonZeroU32::MIN;
        check(router.with_live(&mut reg, id, |f, reg| {
            f.install_station(reg, id, NS, Some(ifindex))
        }))?
        .map_err(|e| format!("{e:?}"))?;
        for mac in [[2, 0, 0, 0, 0, 0x21], [2, 0, 0, 0, 0, 0x22]] {
            let bytes = request(u::NL80211_CMD_GET_STATION, |a| {
                a.u32(u::NL80211_ATTR_IFINDEX, ifindex.get())?;
                a.push(u::NL80211_ATTR_MAC, &mac)
            })?;
            let mut cursor = check(begin(&reg, &router, NS, &bytes))?;
            let (progress, dumped) = next(&reg, &router, &mut cursor)?;
            assert_eq!(progress, DumpProgress::Record);
            let mut output = [0; 4096];
            let dispatched = check(router.dispatch(
                &mut reg,
                Input {
                    transport: transport(NS, NS, 0),
                    payload: &bytes,
                    retained: &mut Some(bytes.clone()),
                    index: &mut [0; INDEX_LEN],
                },
                &fallback,
                Encoding::new(&mut output, 0, false),
            ))?;
            let DispatchResult::Respond(Response::Reply(len)) = dispatched.result else {
                return Err("direct query reserved mutable work".into());
            };
            assert_eq!(output[..len], dumped);
        }
        for (mac, expected) in [
            ([2, 0, 0, 0, 0, 0xff], Error::NO_ENTRY),
            ([0; 6], Error::INVALID),
            ([0xff; 6], Error::INVALID),
        ] {
            let bytes = request(u::NL80211_CMD_GET_STATION, |a| {
                a.u32(u::NL80211_ATTR_IFINDEX, ifindex.get())?;
                a.push(u::NL80211_ATTR_MAC, &mac)
            })?;
            assert_eq!(
                dispatch(&mut reg, &mut router, transport(NS, NS, 0), &bytes).err(),
                Some(expected)
            );
        }
        Ok(())
    }

    #[test]
    fn station_dump_requires_netdev_and_single_query_requires_mac() -> Test {
        let (mut inv, mut router) = init()?;
        let mut reg = inv.registry();
        let id = add(&mut reg, &mut router, NS, nz(2)?)?;
        let t = transport(NS, NS, 0);
        let w = work(check(dispatch(
            &mut reg,
            &mut router,
            t,
            &create(id, false)?,
        ))?)?;
        check(complete(&mut reg, &mut router, w))?;
        let p2p = reg.visible_interfaces(NS).next().ok_or("p2p")?.id;
        let bytes = request(u::NL80211_CMD_GET_STATION, |a| {
            a.u64(
                u::NL80211_ATTR_WDEV,
                p2p.wire().get(),
                u::NL80211_ATTR_PAD,
                false,
            )
        })?;
        assert_eq!(begin(&reg, &router, NS, &bytes), Err(Error::INVALID));
        let station = check(router.with_live(&mut reg, id, |f, reg| {
            f.install_station(reg, id, NS, Some(NonZeroU32::MIN))
        }))?
        .map_err(|e| format!("{e:?}"))?;
        let bytes = request(u::NL80211_CMD_GET_STATION, |a| {
            a.u64(
                u::NL80211_ATTR_WDEV,
                station.wire().get(),
                u::NL80211_ATTR_PAD,
                false,
            )
        })?;
        assert_eq!(
            dispatch(&mut reg, &mut router, t, &bytes).err(),
            Some(Error::INVALID)
        );
        let mut cursor = check(begin(&reg, &router, NS, &bytes))?;
        assert_eq!(next(&reg, &router, &mut cursor)?.0, DumpProgress::Record);
        // Original wdev list is newest-first. Conflicting selectors for
        // the same PHY select the first matching entry, not strict AND.
        let bytes = request(u::NL80211_CMD_GET_STATION, |a| {
            a.u64(
                u::NL80211_ATTR_WDEV,
                p2p.wire().get(),
                u::NL80211_ATTR_PAD,
                false,
            )?;
            a.u32(u::NL80211_ATTR_IFINDEX, 1)
        })?;
        let mut cursor = check(begin(&reg, &router, NS, &bytes))?;
        assert_eq!(next(&reg, &router, &mut cursor)?.0, DumpProgress::Record);
        Ok(())
    }

    #[test]
    fn nan_station_dump_and_unsupported_peer_owner() -> Test {
        let (mut inv, mut router) = init()?;
        let mut reg = inv.registry();
        let radio = nz(2)?;
        let id = add(&mut reg, &mut router, NS, radio)?;
        let nan =
            check(router.with_live(&mut reg, id, |f, reg| f.install_station(reg, id, NS, None)))?
                .map_err(|e| format!("{e:?}"))?;
        let bytes = request(u::NL80211_CMD_GET_STATION, |a| {
            a.u64(
                u::NL80211_ATTR_WDEV,
                nan.wire().get(),
                u::NL80211_ATTR_PAD,
                false,
            )
        })?;
        let mut cursor = check(begin(&reg, &router, NS, &bytes))?;
        let (progress, payload) = next(&reg, &router, &mut cursor)?;
        assert_eq!(progress, DumpProgress::Record);
        assert!(field(&payload, u::NL80211_ATTR_IFINDEX)?.is_none());
        assert_eq!(
            field(&payload, u::NL80211_ATTR_WDEV)?,
            Some(nan.wire().get().to_ne_bytes().as_slice())
        );

        let unowned = check(reg.reserve_interface(
            id,
            wireless_cfg80211::inventory::InterfaceRegistration {
                role: Role::Station,
                address: [2, 0, 0, 0, 0, 10],
                radio,
            },
        ))?;
        check(reg.bind_ifindex(NS, unowned, NonZeroU32::MIN))?;
        check(reg.publish_interface(unowned))?;
        let bytes = request(u::NL80211_CMD_GET_STATION, |a| {
            a.u32(u::NL80211_ATTR_IFINDEX, 1)
        })?;
        assert_eq!(begin(&reg, &router, NS, &bytes), Err(Error::UNSUPPORTED));
        Ok(())
    }

    fn single_domain(
        reg: &mut Registry<'_, Profile>,
        router: &mut Routing,
        wiphy: Option<WiphyId>,
    ) -> Result<Vec<u8>, Error> {
        let mut payload = [0; 32];
        payload[0] = u::NL80211_CMD_GET_REG;
        payload[1] = 1;
        let mut attrs = Attributes::new(&mut payload[4..]);
        if let Some(id) = wiphy {
            attrs
                .u32(u::NL80211_ATTR_WIPHY, id.index())
                .map_err(|_| Error::MESSAGE_SIZE)?;
        }
        let length = attrs.len() + 4;
        let mut output = [0; 4096];
        let response = router.dispatch::<Profile, Vec<u8>>(
            reg,
            Input {
                transport: transport(NS, NS, 0),
                payload: &payload[..length],
                retained: &mut None,
                index: &mut [0; INDEX_LEN],
            },
            &fallback,
            Encoding::new(&mut output, 0, false),
        )?;
        let DispatchResult::Respond(Response::Reply(size)) = response.result else {
            return Err(Error::INVALID);
        };
        Ok(output.get(..size).ok_or(Error::MESSAGE_SIZE)?.to_vec())
    }

    fn country(alpha2: [u8; 2], cell: bool) -> Test<Vec<u8>> {
        request(u::NL80211_CMD_REQ_SET_REG, |a| {
            a.string(u::NL80211_ATTR_REG_ALPHA2, &alpha2)?;
            if cell {
                a.u32(u::NL80211_ATTR_USER_REG_HINT_TYPE, 1)?;
            }
            Ok(())
        })
    }

    fn indoor(asserted: bool, owned: bool) -> Test<Vec<u8>> {
        request(u::NL80211_CMD_REQ_SET_REG, |a| {
            a.u32(u::NL80211_ATTR_USER_REG_HINT_TYPE, 2)?;
            if asserted {
                a.flag(u::NL80211_ATTR_REG_INDOOR)?;
            }
            if owned {
                a.flag(u::NL80211_ATTR_SOCKET_OWNER)?;
            }
            Ok(())
        })
    }

    fn check_inherited_and_private(
        reg: &mut Registry<'_, Profile>,
        router: &mut Routing,
        new_live: WiphyId,
        dump: &[u8],
    ) -> Test {
        // Per-radio firmware domain is NOT overwritten by the global hint.
        let payload = check(single_domain(reg, router, Some(new_live)))?;
        assert_eq!(
            field(&payload, u::NL80211_ATTR_REG_ALPHA2)?,
            Some(b"PL\0".as_slice())
        );
        // The private owner is in another namespace; GET_REG dump reports it.
        let mut cursor = check(begin(reg, router, NS, dump))?;
        let _ = next(reg, router, &mut cursor)?;
        let (_, payload) = next(reg, router, &mut cursor)?;
        assert_eq!(
            field(&payload, u::NL80211_ATTR_REG_ALPHA2)?,
            Some(b"US\0".as_slice())
        );
        Ok(())
    }

    #[test]
    fn country_commit_reaches_current_original_radios_across_namespaces() -> Test {
        use wireless_cfg80211::{
            dispatch::replies::{Destination, Frequency, FrequencyFlags},
            nl80211::Multicast,
            regulatory::Environment,
            runtime::regulatory::CountryDomain,
        };
        let (mut inv, mut router) = init_with_work(3)?;
        let mut reg = inv.registry();
        let other_ns = nz(9)?;
        let retired = add(&mut reg, &mut router, NS, nz(2)?)?;
        let private = add(&mut reg, &mut router, other_ns, nz(3)?)?;
        let private_scope = RegScope::Private(RegDevice {
            wiphy: private,
            self_managed: true,
        });
        check(router.with_live(&mut reg, private, |f, _| {
            f.set_domain(*b"US", private_scope);
        }))?;
        let bytes = country(*b"PL", false)?;
        let t = transport(NS, NS, 0);
        let pending = work(check(dispatch(&mut reg, &mut router, t, &bytes))?)?;
        assert_eq!(pending.ticket.wiphy(), None);
        // Lookup can take place while the original inventory changes.
        assert_eq!(router.global().snapshot().domain.alpha2(), *b"00");
        check(router.close::<Profile, Vec<u8>>(&mut reg, retired))?;
        assert!(!check(router.commands_pending(retired))?);
        let (_, old) = check(router.retire::<Profile, Vec<u8>>(&mut reg, retired))?;
        let reserved = check(router.reserve(
            &mut reg,
            other_ns,
            Profile::new(nz(4)?, None),
            Device::new(nz(4)?),
        ))?;
        let new_live = add(&mut reg, &mut router, NS, nz(5)?)?;
        let closing = add(&mut reg, &mut router, NS, nz(6)?)?;
        check(router.close::<Profile, Vec<u8>>(&mut reg, closing))?;
        for id in [private, reserved, new_live, closing] {
            check(router.inspect_retained(id, |f, _| {
                f.set_channel(Frequency {
                    khz: 2_412_000,
                    power: 1000,
                    flags: FrequencyFlags::EMPTY,
                    psd_dbm_mhz: None,
                    dfs_state: None,
                    cac_ms: None,
                });
            }))?;
        }
        let dump = request(u::NL80211_CMD_GET_REG, |_| Ok(()))?;
        let mut cursor = check(begin(&reg, &router, NS, &dump))?;
        let mut output = [0; 4096];
        let ticket = pending.ticket;
        let mut completion = Some(pending.owner.run());
        let response = check(router.complete::<Profile, Vec<u8>>(
            &mut reg,
            ticket,
            &mut completion,
            Encoding::new(&mut output, 0, false),
        ))?;
        let Response::Notify(event) = response else {
            return Err("no global event".into());
        };
        assert_eq!(
            event.destination,
            Destination::AllNamespaces(Multicast::Regulatory)
        );
        assert_eq!(output[0], u::NL80211_CMD_REG_CHANGE);
        assert_eq!(
            wireless_cfg80211::nl80211::decoder::AttributeIter::new(&output[4..event.length], 20)
                .find(|a| a.kind() == u::NL80211_ATTR_REG_ALPHA2)
                .map(wireless_cfg80211::nl80211::decoder::Attribute::bytes),
            Some(b"PL\0".as_slice())
        );
        assert!(completion.is_none());
        assert_eq!(
            next(&reg, &router, &mut cursor)?.0,
            DumpProgress::Interrupted
        );
        assert_eq!(router.global().snapshot().domain.alpha2(), *b"PL");
        assert_eq!(old.policy().0, 0);
        for id in [private, reserved, new_live, closing] {
            assert_eq!(
                check(router.inspect_retained(id, |f, _| f.policy()))?,
                (2, *b"PL", Environment::Unknown, true)
            );
        }
        check_inherited_and_private(&mut reg, &mut router, new_live, &dump)?;
        // Private preparation can read the original global owner and exact
        // device together, with no second inventory or stale snapshot.
        let prepared = check(
            router.preparing_with_global(reserved, |g, f| (g.snapshot().revision, f.policy().0)),
        )?;
        assert_eq!(prepared, (2, 2));
        check(router.publish(&mut reg, reserved))?;
        Ok(())
    }

    #[test]
    fn only_a_newer_successful_country_supersedes_an_original_request() -> Test {
        use wireless_cfg80211::runtime::regulatory::CountryDomain;
        let (mut inv, mut router) = init_with_work(3)?;
        let mut reg = inv.registry();
        let id = add(&mut reg, &mut router, NS, nz(2)?)?;
        let t = transport(NS, NS, 0);
        let pl = work(check(dispatch(
            &mut reg,
            &mut router,
            t,
            &country(*b"PL", false)?,
        ))?)?;
        let missing = work(check(dispatch(
            &mut reg,
            &mut router,
            t,
            &country(*b"ZZ", false)?,
        ))?)?;
        assert_eq!(
            complete(&mut reg, &mut router, missing),
            Err(Error::NO_ENTRY)
        );
        assert_eq!(router.global().snapshot().revision, 1);
        assert_eq!(check(router.inspect_retained(id, |f, _| f.policy().0))?, 0);
        assert!(matches!(
            check(complete(&mut reg, &mut router, pl))?,
            Response::Notify(_)
        ));
        assert_eq!(router.global().snapshot().domain.alpha2(), *b"PL");

        let old = work(check(dispatch(
            &mut reg,
            &mut router,
            t,
            &country(*b"US", false)?,
        ))?)?;
        let newer = work(check(dispatch(
            &mut reg,
            &mut router,
            t,
            &country(*b"JP", false)?,
        ))?)?;
        assert!(matches!(
            check(complete(&mut reg, &mut router, newer))?,
            Response::Notify(_)
        ));
        assert_eq!(complete(&mut reg, &mut router, old), Err(Error::STALE));
        assert_eq!(router.global().snapshot().domain.alpha2(), *b"JP");
        assert_eq!(router.global().snapshot().revision, 3);
        assert_eq!(
            check(router.inspect_retained(id, |f, _| f.policy().1))?,
            *b"JP"
        );
        Ok(())
    }

    #[test]
    fn repeated_country_does_not_invalidate_policy_or_resurrect_pending_change() -> Test {
        let (mut inv, mut router) = init_with_work(3)?;
        let mut reg = inv.registry();
        let id = add(&mut reg, &mut router, NS, nz(2)?)?;
        let t = transport(NS, NS, 0);
        let first = work(check(dispatch(
            &mut reg,
            &mut router,
            t,
            &country(*b"PL", false)?,
        ))?)?;
        assert!(matches!(
            check(complete(&mut reg, &mut router, first))?,
            Response::Notify(_)
        ));
        let prior = check(router.inspect_retained(id, |f, _| f.policy()))?;
        let revision = router.global().snapshot().revision;
        let pending = work(check(dispatch(
            &mut reg,
            &mut router,
            t,
            &country(*b"JP", false)?,
        ))?)?;
        let repeated = work(check(dispatch(
            &mut reg,
            &mut router,
            t,
            &country(*b"PL", false)?,
        ))?)?;
        assert_eq!(
            check(complete(&mut reg, &mut router, repeated))?,
            Response::Ack
        );
        assert_eq!(complete(&mut reg, &mut router, pending), Err(Error::STALE));
        assert_eq!(router.global().snapshot().revision, revision);
        assert_eq!(
            check(router.inspect_retained(id, |f, _| f.policy()))?,
            prior
        );
        Ok(())
    }

    #[test]
    fn indoor_owner_is_exact_and_country_lookup_uses_current_environment() -> Test {
        use wireless_cfg80211::regulatory::Environment;
        let (mut inv, mut router) = init_with_work(3)?;
        let mut reg = inv.registry();
        let id = add(&mut reg, &mut router, NS, nz(2)?)?;
        let first = transport(NS, nz(3)?, 0);
        let second = transport(NS, nz(4)?, 0);
        let other_ns = transport(nz(9)?, nz(3)?, 0);
        let set = indoor(true, true)?;
        for t in [first, second] {
            assert!(matches!(
                check(dispatch(&mut reg, &mut router, t, &set))?.result,
                DispatchResult::Respond(Response::Ack)
            ));
        }
        assert_eq!(router.global().snapshot().environment, Environment::Indoor);
        assert_eq!(router.global().snapshot().revision, 2);
        for t in [second, other_ns] {
            router.socket_closed::<Profile, Vec<u8>>(&mut reg, t.context.socket);
            assert_eq!(router.global().snapshot().environment, Environment::Indoor);
        }
        let pending = work(check(dispatch(
            &mut reg,
            &mut router,
            first,
            &country(*b"PL", false)?,
        ))?)?;
        router.socket_closed::<Profile, Vec<u8>>(&mut reg, first.context.socket);
        assert_eq!(router.global().snapshot().environment, Environment::Unknown);
        assert_eq!(
            check(router.inspect_retained(id, |f, _| f.policy().2))?,
            Environment::Unknown
        );
        assert!(matches!(
            check(complete(&mut reg, &mut router, pending))?,
            Response::Notify(_)
        ));
        assert_eq!(
            check(router.inspect_retained(id, |f, _| f.policy()))?,
            (4, *b"PL", Environment::Unknown, true)
        );

        // Unowned indoor assertion does not depend on the presence of the
        // REG_INDOOR flag, and is not released with a socket.
        assert!(matches!(
            check(dispatch(
                &mut reg,
                &mut router,
                second,
                &indoor(false, false)?
            ))?
            .result,
            DispatchResult::Respond(Response::Ack)
        ));
        router.socket_closed::<Profile, Vec<u8>>(&mut reg, second.context.socket);
        assert_eq!(router.global().snapshot().environment, Environment::Indoor);
        assert!(matches!(
            check(dispatch(
                &mut reg,
                &mut router,
                second,
                &indoor(false, true)?
            ))?
            .result,
            DispatchResult::Respond(Response::Ack)
        ));
        assert_eq!(router.global().snapshot().environment, Environment::Unknown);
        Ok(())
    }

    #[test]
    fn regulatory_hints_require_privilege_valid_type_and_live_cellular_support() -> Test {
        let (mut inv, mut router) = init_with_work(2)?;
        let mut reg = inv.registry();
        let id = add(&mut reg, &mut router, NS, nz(2)?)?;
        let t = transport(NS, NS, 0);
        let mut unprivileged = t;
        unprivileged.context.global_admin = false;
        assert!(dispatch(&mut reg, &mut router, unprivileged, &indoor(true, true)?).is_err());
        let invalid = request(u::NL80211_CMD_REQ_SET_REG, |a| {
            a.u32(u::NL80211_ATTR_USER_REG_HINT_TYPE, 3)
        })?;
        assert_eq!(
            dispatch(&mut reg, &mut router, t, &invalid).err(),
            Some(Error::INVALID)
        );
        let absent = request(u::NL80211_CMD_REQ_SET_REG, |_| Ok(()))?;
        assert_eq!(
            dispatch(&mut reg, &mut router, t, &absent).err(),
            Some(Error::INVALID)
        );
        let cell = country(*b"PL", true)?;
        assert_eq!(
            dispatch(&mut reg, &mut router, t, &cell).err(),
            Some(Error::UNSUPPORTED)
        );
        check(router.inspect_retained(id, |f, _| f.enable_cellular()))?;
        let pending = work(check(dispatch(&mut reg, &mut router, t, &cell))?)?;
        check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
        assert_eq!(
            complete(&mut reg, &mut router, pending),
            Err(Error::UNSUPPORTED)
        );
        assert_eq!(router.global().snapshot().revision, 1);
        let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, id))?;
        let replacement = add(&mut reg, &mut router, NS, nz(3)?)?;
        check(router.inspect_retained(replacement, |f, _| f.enable_cellular()))?;
        let pending = work(check(dispatch(&mut reg, &mut router, t, &cell))?)?;
        assert!(matches!(
            check(complete(&mut reg, &mut router, pending))?,
            Response::Notify(_)
        ));
        assert!(router.global().snapshot().cell_hint);
        let payload = check(single_domain(&mut reg, &mut router, None))?;
        assert_eq!(
            field(&payload, u::NL80211_ATTR_USER_REG_HINT_TYPE)?,
            Some(1u32.to_ne_bytes().as_slice())
        );
        Ok(())
    }

    #[test]
    fn wiphy_reports_regulatory_owner_even_without_current_domain() -> Test {
        use wireless_cfg80211::nl80211::decoder::AttributeIter;

        fn self_managed(payload: &[u8]) -> Option<&[u8]> {
            AttributeIter::new(payload.get(4..)?, 20)
                .find(|attribute| attribute.kind() == u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG)
                .map(wireless_cfg80211::nl80211::decoder::Attribute::bytes)
        }

        let (mut inv, mut router) = init()?;
        let mut reg = inv.registry();
        let inherited = add(&mut reg, &mut router, NS, nz(2)?)?;
        let owned = add(&mut reg, &mut router, NS, nz(3)?)?;
        check(router.with_live(&mut reg, owned, |frontend, reg| {
            frontend.set_self_managed_unavailable();
            reg.discovery_changed();
        }))?;
        for id in [inherited, owned] {
            let bytes = request(u::NL80211_CMD_GET_WIPHY, |attrs| {
                attrs.u32(u::NL80211_ATTR_WIPHY, id.index())
            })?;
            let mut output = [0; 4096];
            let response = check(router.dispatch(
                &mut reg,
                Input {
                    transport: transport(NS, NS, 0),
                    payload: &bytes,
                    retained: &mut Some(bytes.clone()),
                    index: &mut [0; INDEX_LEN],
                },
                &fallback,
                Encoding::new(&mut output, 0, false),
            ))?;
            let DispatchResult::Respond(Response::Reply(length)) = response.result else {
                return Err("wiphy query did not reply".into());
            };
            let expected = (id == owned).then_some(&[][..]);
            assert_eq!(self_managed(&output[..length]), expected);
        }

        let request = request(u::NL80211_CMD_GET_WIPHY, |attrs| {
            attrs.u32(u::NL80211_ATTR_WIPHY, owned.index())?;
            attrs.flag(u::NL80211_ATTR_SPLIT_WIPHY_DUMP)
        })?;
        let mut cursor = check(begin(&reg, &router, NS, &request))?;
        for expected in [Some(&[][..]), None] {
            let (progress, payload) = next(&reg, &router, &mut cursor)?;
            assert_eq!(progress, DumpProgress::Record);
            assert_eq!(self_managed(&payload), expected);
        }
        assert_eq!(
            single_domain(&mut reg, &mut router, Some(owned)),
            Err(Error::INVALID)
        );
        Ok(())
    }

    #[test]
    fn single_regulatory_reply_resolves_inheritance_and_missing_private_domain() -> Test {
        let (mut inv, mut router) = init()?;
        let mut reg = inv.registry();
        let inherited = add(&mut reg, &mut router, NS, nz(2)?)?;
        let private = add(&mut reg, &mut router, NS, nz(3)?)?;
        let missing = add(&mut reg, &mut router, NS, nz(4)?)?;
        check(router.with_live(&mut reg, private, |f, reg| {
            f.set_domain(
                *b"PL",
                RegScope::Private(RegDevice {
                    wiphy: private,
                    self_managed: true,
                }),
            );
            reg.discovery_changed();
        }))?;
        check(router.with_live(&mut reg, missing, |f, reg| {
            f.set_self_managed_unavailable();
            reg.discovery_changed();
        }))?;
        for (requested, returned, alpha2) in [
            (None, None, *b"00"),
            (Some(inherited), None, *b"00"),
            (Some(private), Some(private), *b"PL"),
        ] {
            let payload = check(single_domain(&mut reg, &mut router, requested))?;
            assert_eq!(
                field(&payload, u::NL80211_ATTR_REG_ALPHA2)?,
                Some(&[alpha2[0], alpha2[1], 0][..])
            );
            let expected = returned.map(|id| id.index().to_ne_bytes());
            assert_eq!(
                field(&payload, u::NL80211_ATTR_WIPHY)?,
                expected.as_ref().map(<[u8; 4]>::as_slice)
            );
            assert_eq!(
                field(&payload, u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG)?,
                None
            );
        }
        assert_eq!(
            single_domain(&mut reg, &mut router, Some(missing)),
            Err(Error::INVALID)
        );
        Ok(())
    }

    #[test]
    fn regulatory_global_then_actual_private_newest_first_and_no_inherited_duplicates() -> Test {
        let (mut inv, mut router) = init()?;
        let mut reg = inv.registry();
        let ns2 = nz(9)?;
        let a = check(router.reserve(
            &mut reg,
            NS,
            Profile::new(nz(2)?, None),
            Device::new(nz(2)?),
        ))?;
        let b = check(router.reserve(
            &mut reg,
            ns2,
            Profile::new(nz(3)?, None),
            Device::new(nz(3)?),
        ))?;
        for (id, alpha2) in [(b, *b"US"), (a, *b"PL")] {
            check(router.preparing(id))?.set_domain(
                alpha2,
                RegScope::Private(RegDevice {
                    wiphy: id,
                    self_managed: true,
                }),
            );
            check(router.publish(&mut reg, id))?;
        }
        let _ = add(&mut reg, &mut router, NS, nz(4)?)?;
        // GET_REG dump deliberately ignores even malformed attributes.
        let mut bytes = request(u::NL80211_CMD_GET_REG, |a| a.u32(u::NL80211_ATTR_WIPHY, 99))?;
        bytes[4] = 2;
        let mut cursor = check(begin(&reg, &router, NS, &bytes))?;
        failed_append(&reg, &router, &mut cursor);
        for (alpha2, id) in [(*b"00", None), (*b"PL", Some(a)), (*b"US", Some(b))] {
            let (progress, payload) = next(&reg, &router, &mut cursor)?;
            assert_eq!(progress, DumpProgress::Record);
            assert_eq!(
                field(&payload, u::NL80211_ATTR_REG_ALPHA2)?,
                Some(&[alpha2[0], alpha2[1], 0][..])
            );
            let expected = id.map(|w| w.index().to_ne_bytes());
            assert_eq!(
                field(&payload, u::NL80211_ATTR_WIPHY)?,
                expected.as_ref().map(<[u8; 4]>::as_slice)
            );
        }
        assert_eq!(next(&reg, &router, &mut cursor)?.0, DumpProgress::Complete);
        let mut cursor = check(begin(&reg, &router, ns2, &bytes))?;
        assert_eq!(next(&reg, &router, &mut cursor)?.0, DumpProgress::Record);
        check(router.with_live(&mut reg, b, |f, reg| {
            f.set_domain(
                *b"JP",
                RegScope::Private(RegDevice {
                    wiphy: b,
                    self_managed: true,
                }),
            );
            reg.discovery_changed();
        }))?;
        assert_eq!(
            next(&reg, &router, &mut cursor)?.0,
            DumpProgress::Interrupted
        );
        Ok(())
    }
}

#[test]
fn shared_wiphy_rename_fences_discovery_and_preserves_identity() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    let other_ns = nz(3)?;
    let _ = add(&mut reg, &mut router, other_ns, nz(4)?)?;
    let t = transport(NS, NS, 0);
    let bytes = request(u::NL80211_CMD_SET_WIPHY, |a| {
        a.u32(u::NL80211_ATTR_WIPHY, id.index())?;
        a.string(u::NL80211_ATTR_WIPHY_NAME, b"radio-main")
    })?;
    assert!(dispatch(&mut reg, &mut router, transport(other_ns, NS, 0), &bytes).is_err());
    let dump = request(u::NL80211_CMD_GET_WIPHY, |a| {
        a.flag(u::NL80211_ATTR_SPLIT_WIPHY_DUMP)
    })?;
    let (mut cursor, _) = check(router.start_dump::<Profile, Vec<u8>>(
        &reg,
        transport(NS, NS, 0x300),
        &dump,
        &mut [0; INDEX_LEN],
        &fallback,
    ))?;
    let DispatchResult::Rename(ticket) = check(dispatch(&mut reg, &mut router, t, &bytes))?.result
    else {
        return Err("missing original rename".into());
    };
    assert_eq!(ticket.id(), id);
    assert_eq!(ticket.original().bytes(), b"phy0");
    assert_eq!(
        check(router.next_dump::<Profile, Vec<u8>>(
            &reg,
            &mut cursor,
            0,
            Encoding::new(&mut [0; 4096], 0, false),
            |_| Ok(()),
        ))?,
        DumpProgress::Interrupted
    );
    check(reg.finish_rename(ticket, false))?;
    assert_eq!(check(reg.wiphy_name(id))?.bytes(), b"phy0");
    let DispatchResult::Rename(ticket) = check(dispatch(&mut reg, &mut router, t, &bytes))?.result
    else {
        return Err("missing retry rename".into());
    };
    check(reg.finish_rename(ticket, true))?;
    let mut output = [0; 4096];
    let event = check(router.rename_event::<Profile, Vec<u8>>(
        &reg,
        NS,
        id,
        Encoding::new(&mut output, 0, false),
    ))?;
    assert_eq!(output[0], u::NL80211_CMD_NEW_WIPHY);
    assert!(
        output[..event.length]
            .windows(b"radio-main\0".len())
            .any(|x| x == b"radio-main\0")
    );
    assert!(matches!(
        check(router.dispatch_after_rename(
            &mut reg,
            Input {
                transport: t,
                payload: &bytes,
                retained: &mut Some(bytes.clone()),
                index: &mut [0; INDEX_LEN],
            },
            &fallback,
            Encoding::new(&mut [0; 4096], 0, false),
            ticket,
        ))?
        .result,
        DispatchResult::Respond(Response::Ack)
    ));
    check(reg.complete_rename_notification(ticket))?;
    assert!(matches!(
        check(dispatch(&mut reg, &mut router, t, &bytes))?.result,
        DispatchResult::Respond(Response::Ack)
    ));
    Ok(())
}

#[test]
fn mixed_rename_and_unsupported_parameter_preserves_committed_name() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    let t = transport(NS, NS, 0);
    let bytes = request(u::NL80211_CMD_SET_WIPHY, |a| {
        a.u32(u::NL80211_ATTR_WIPHY, id.index())?;
        a.string(u::NL80211_ATTR_WIPHY_NAME, b"new-name")?;
        a.u32(u::NL80211_ATTR_TXQ_LIMIT, 128)
    })?;
    let DispatchResult::Rename(ticket) = check(dispatch(&mut reg, &mut router, t, &bytes))?.result
    else {
        return Err("missing rename for mixed request".into());
    };
    check(reg.finish_rename(ticket, true))?;
    assert_eq!(
        router
            .dispatch_after_rename(
                &mut reg,
                Input {
                    transport: t,
                    payload: &bytes,
                    retained: &mut Some(bytes.clone()),
                    index: &mut [0; INDEX_LEN],
                },
                &fallback,
                Encoding::new(&mut [0; 4096], 0, false),
                ticket,
            )
            .err(),
        Some(Error::UNSUPPORTED)
    );
    check(reg.complete_rename_notification(ticket))?;
    assert_eq!(check(reg.wiphy_name(id))?.bytes(), b"new-name");
    assert_eq!(
        dispatch(&mut reg, &mut router, t, &bytes).err(),
        Some(Error::UNSUPPORTED)
    );
    Ok(())
}

fn verify_dynamic_wiphy_report(
    payload: &[u8],
    flags: wireless_cfg80211::dispatch::replies::FrequencyFlags,
) -> Test {
    use wireless_cfg80211::nl80211::decoder::{Attribute, AttributeIter};
    fn child(parent: Attribute<'_>, kind: u16) -> Test<Attribute<'_>> {
        parent
            .children()
            .find(|a| a.kind() == kind)
            .ok_or_else(|| format!("missing attribute {kind}"))
    }
    assert_eq!(payload.first(), Some(&u::NL80211_CMD_NEW_WIPHY));
    let bands = AttributeIter::new(payload.get(4..).ok_or("short reply")?, 20)
        .find(|a| a.kind() == u::NL80211_ATTR_WIPHY_BANDS)
        .ok_or("bands")?;
    let band = child(bands, u::NL80211_BAND_2GHZ)?;
    assert_eq!(
        child(band, u::NL80211_BAND_ATTR_HT_CAPA)?.bytes(),
        [0x34, 0x12]
    );
    let frequency = child(child(band, u::NL80211_BAND_ATTR_FREQS)?, 1)?;
    assert_eq!(
        child(frequency, u::NL80211_FREQUENCY_ATTR_FREQ)?.u32(),
        Some(2412)
    );
    assert_eq!(
        child(frequency, u::NL80211_FREQUENCY_ATTR_MAX_TX_POWER)?.i32(),
        Some(1250)
    );
    assert_eq!(
        child(frequency, u::NL80211_FREQUENCY_ATTR_PSD)?.i8(),
        Some(-1)
    );
    assert_eq!(
        child(frequency, u::NL80211_FREQUENCY_ATTR_DFS_CAC_TIME)?.u32(),
        Some(60_000)
    );
    for flag in flags.attributes() {
        assert_eq!(child(frequency, flag)?.bytes(), []);
    }
    assert!(
        frequency
            .children()
            .all(|a| a.kind() != u::NL80211_FREQUENCY_ATTR_DISABLED)
    );
    Ok(())
}

#[test]
fn dynamic_wiphy_report_borrows_local_capabilities_and_owned_channel_rows() -> Test {
    use wireless_cfg80211::dispatch::replies::{Frequency, FrequencyFlags};
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    let row = Frequency {
        khz: 2_412_000,
        power: 1250,
        flags: FrequencyFlags::NO_IR
            .union(FrequencyFlags::NO_160)
            .union(FrequencyFlags::RADAR),
        psd_dbm_mhz: Some(-1),
        dfs_state: Some(0),
        cac_ms: Some(60_000),
    };
    check(router.with_live(&mut reg, id, |frontend, registry| {
        frontend.set_channel(row);
        registry.discovery_changed();
    }))?;
    let bytes = request(u::NL80211_CMD_GET_WIPHY, |a| {
        a.flag(u::NL80211_ATTR_SPLIT_WIPHY_DUMP)
    })?;
    let (mut cursor, _) = check(router.start_dump::<Profile, Vec<u8>>(
        &reg,
        transport(NS, NS, 0x300),
        &bytes,
        &mut [0; INDEX_LEN],
        &fallback,
    ))?;
    assert_eq!(
        check(router.next_dump::<Profile, Vec<u8>>(
            &reg,
            &mut cursor,
            0,
            Encoding::new(&mut [0; 4096], 0, false),
            |_| Ok(()),
        ))?,
        DumpProgress::Record
    );
    let mut payload = Vec::new();
    assert_eq!(
        check(router.next_dump::<Profile, Vec<u8>>(
            &reg,
            &mut cursor,
            0,
            Encoding::new(&mut [0; 4096], 0, false),
            |bytes| {
                payload.extend_from_slice(bytes);
                Ok(())
            },
        ))?,
        DumpProgress::Record
    );
    verify_dynamic_wiphy_report(&payload, row.flags)?;
    assert_eq!(
        check(router.next_dump::<Profile, Vec<u8>>(
            &reg,
            &mut cursor,
            0,
            Encoding::new(&mut [0; 4096], 0, false),
            |_| Ok(()),
        ))?,
        DumpProgress::Complete
    );
    Ok(())
}

#[test]
fn reversible_pause_retains_published_inventory_and_exact_owners() -> Test {
    use wireless_cfg80211::{
        dispatch::replies::{Destination, Event},
        nl80211::Multicast,
        runtime::production::EventPhase,
    };
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let a = add(&mut reg, &mut router, NS, nz(2)?)?;
    let t = transport(NS, NS, 0);
    let create_a = create(a, false)?;
    let w = work(check(dispatch(&mut reg, &mut router, t, &create_a))?)?;
    check(complete(&mut reg, &mut router, w))?;

    let mut output = [0; 4096];
    let mut event = Some(check(router.reserve_event(
        &mut reg,
        a,
        EventPhase::Live,
        Encoding::new(&mut output, 0, false),
        |_, _, _| {
            Ok((
                Event {
                    length: 0,
                    destination: Destination::Multicast(NS, Multicast::Config),
                },
                Box::new(71u32),
            ))
        },
    ))?);
    let revision = reg.discovery_revision();
    let pause = check(router.begin_pause(&reg, a))?;
    assert_eq!(pause.id(), a);
    assert_eq!(
        check(router.inspect_retained(a, |_, phase| phase))?,
        Phase::Quiescing(pause)
    );
    assert_eq!(
        router.with_admission(&mut reg, a, |_, _| ()),
        Err(Error::BUSY)
    );
    check(router.with_live(&mut reg, a, |_, _| ()))?;
    assert_eq!(
        dispatch(&mut reg, &mut router, t, &create_a).err(),
        Some(Error::BUSY)
    );
    check(router.finish_pause(&reg, pause))?;
    assert_eq!(
        check(router.inspect_retained(a, |_, phase| phase))?,
        Phase::Paused(pause)
    );
    assert_eq!(reg.discovery_revision(), revision);
    assert!(reg.wiphy_live(a));
    assert_eq!(reg.visible_interfaces(NS).count(), 1);
    assert_eq!(router.begin_pause(&reg, a), Err(Error::BUSY));
    let packet = Box::new([1u8, 2, 3]);
    let allocation = core::ptr::from_ref(packet.as_ref());
    let rejected = router
        .with_live_owned(&mut reg, a, packet, |_, _, _| ())
        .err()
        .ok_or("paused device accepted new live owner")?;
    assert_eq!(rejected.0, Error::BUSY);
    assert_eq!(core::ptr::from_ref(rejected.1.as_ref()), allocation);

    let get = request(u::NL80211_CMD_GET_WIPHY, |attrs| {
        attrs.u32(u::NL80211_ATTR_WIPHY, a.index())
    })?;
    assert!(matches!(
        check(dispatch(&mut reg, &mut router, t, &get))?.result,
        DispatchResult::Respond(Response::Reply(_))
    ));
    assert_eq!(
        dispatch(&mut reg, &mut router, t, &create_a).err(),
        Some(Error::BUSY)
    );
    let rename = request(u::NL80211_CMD_SET_WIPHY, |attrs| {
        attrs.u32(u::NL80211_ATTR_WIPHY, a.index())?;
        attrs.string(u::NL80211_ATTR_WIPHY_NAME, b"paused-radio")
    })?;
    assert_eq!(
        dispatch(&mut reg, &mut router, t, &rename).err(),
        Some(Error::BUSY)
    );
    assert!(!reg.rename_pending(a));
    assert_eq!(reg.discovery_revision(), revision);
    let receipt = check(router.finish_event(&mut reg, &mut event, |_, _, receipt| receipt))?;
    assert_eq!(*receipt, 71);
    let packet = check(router.with_terminal_owned(&mut reg, a, rejected.1, |_, _, packet| packet))?;
    assert_eq!(core::ptr::from_ref(packet.as_ref()), allocation);

    assert_eq!(router.unpause(&reg, pause), Err(Error::STALE));
    check(router.resume_internal(&reg, pause))?;
    check(router.with_live(&mut reg, a, |_, _| ()))?;
    assert_eq!(
        router.with_admission(&mut reg, a, |_, _| ()),
        Err(Error::BUSY)
    );
    check(router.unpause(&reg, pause))?;
    assert_eq!(router.unpause(&reg, pause), Err(Error::STALE));
    check(router.with_live(&mut reg, a, |_, _| ()))?;
    check(router.close::<Profile, Vec<u8>>(&mut reg, a))?;
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, a))?;
    assert!(router.empty());
    Ok(())
}

#[test]
fn pause_is_per_device_and_retirement_supersedes_original_receipt() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let a = add(&mut reg, &mut router, NS, nz(2)?)?;
    let b = add(&mut reg, &mut router, NS, nz(3)?)?;
    let t = transport(NS, NS, 0);
    let w = work(check(dispatch(
        &mut reg,
        &mut router,
        t,
        &create(a, false)?,
    ))?)?;
    assert_eq!(router.begin_pause(&reg, a), Err(Error::BUSY));
    let pause_b = check(router.begin_pause(&reg, b))?;
    check(complete(&mut reg, &mut router, w))?;
    check(router.unpause(&reg, pause_b))?;
    let pause = check(router.begin_pause(&reg, a))?;
    assert_eq!(router.unpause(&reg, pause_b), Err(Error::STALE));
    let w = work(check(dispatch(
        &mut reg,
        &mut router,
        t,
        &create(b, false)?,
    ))?)?;
    check(complete(&mut reg, &mut router, w))?;
    check(router.unpause(&reg, pause))?;
    assert_eq!(reg.visible_interfaces(NS).count(), 2);

    let next = check(router.begin_pause(&reg, a))?;
    assert_ne!(pause, next);
    assert_eq!(router.unpause(&reg, pause), Err(Error::STALE));
    check(router.close::<Profile, Vec<u8>>(&mut reg, a))?;
    assert_eq!(router.unpause(&reg, next), Err(Error::STALE));
    assert_eq!(
        check(router.inspect_retained(a, |_, phase| phase))?,
        Phase::Closing
    );
    assert_eq!(reg.visible_interfaces(NS).count(), 1);
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, a))?;
    check(router.close::<Profile, Vec<u8>>(&mut reg, b))?;
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, b))?;
    assert!(router.empty());
    Ok(())
}

#[test]
fn pause_rejects_unjoined_rename_and_channel_transaction() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    let rename = check(reg.begin_rename(id, b"sleep-radio"))?.ok_or("rename receipt")?;
    assert_eq!(router.begin_pause(&reg, id), Err(Error::BUSY));
    check(reg.finish_rename(rename, true))?;
    assert!(!reg.rename_pending(id));
    // The physical name is committed but the original notification still
    // owns the transition. A pause must not overtake that receipt.
    assert_eq!(router.begin_pause(&reg, id), Err(Error::BUSY));
    check(reg.complete_rename_notification(rename))?;
    let change = check(reg.begin_change(id))?;
    assert_eq!(router.begin_pause(&reg, id), Err(Error::BUSY));
    check(reg.rollback_change_restored(change))?;
    let pause = check(router.begin_pause(&reg, id))?;
    check(router.unpause(&reg, pause))?;
    Ok(())
}

#[test]
fn quiesce_rechecks_inventory_before_final_pause_and_can_roll_back() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    let pause = check(router.begin_pause(&reg, id))?;
    // A terminal/internal operation already underway may still change
    // inventory while the platform joins it. Do not close the live gate
    // or lose the receipt until its actual transition has completed.
    let change = check(router.with_live(&mut reg, id, |_, registry| registry.begin_change(id)))?;
    let change = check(change)?;
    assert_eq!(router.finish_pause(&reg, pause), Err(Error::BUSY));
    assert_eq!(
        check(router.inspect_retained(id, |_, phase| phase))?,
        Phase::Quiescing(pause)
    );
    check(reg.rollback_change_restored(change))?;
    check(router.unpause(&reg, pause))?;
    let next = check(router.begin_pause(&reg, id))?;
    assert_eq!(router.finish_pause(&reg, pause), Err(Error::STALE));
    check(router.finish_pause(&reg, next))?;
    assert_eq!(router.with_live(&mut reg, id, |_, _| ()), Err(Error::BUSY));
    check(router.resume_internal(&reg, next))?;
    assert_eq!(
        router.with_admission(&mut reg, id, |_, _| ()),
        Err(Error::BUSY)
    );
    check(router.unpause(&reg, next))?;
    check(router.with_admission(&mut reg, id, |_, _| ()))?;
    Ok(())
}

#[test]
fn live_discovery_cannot_widen_original_phy_channel_inventory() {
    use wireless_cfg80211::dispatch::replies::{Frequency, FrequencyFlags as Flags};
    let closed = Frequency {
        khz: 5_180_000,
        power: 0,
        flags: Flags::DISABLED.union(Flags::NO_160).union(Flags::NO_EHT),
        psd_dbm_mhz: None,
        dfs_state: None,
        cac_ms: None,
    };
    let allowed = Frequency {
        power: 2000,
        flags: Flags::NO_160.union(Flags::NO_EHT).union(Flags::NO_IR),
        ..closed
    };
    assert!(allowed.preserves_physical(&closed));
    assert!(closed.preserves_physical(&closed));
    assert!(
        !Frequency {
            khz: 5_200_000,
            ..allowed
        }
        .preserves_physical(&closed)
    );
    assert!(
        !Frequency {
            flags: Flags::NO_EHT,
            ..allowed
        }
        .preserves_physical(&closed)
    );
    assert!(
        !Frequency {
            flags: Flags::NO_160,
            ..allowed
        }
        .preserves_physical(&closed)
    );
}

#[test]
fn discovery_only_frontend_rejects_interface_creation_through_router() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let radio = nz(5)?;
    let id = check(router.reserve(
        &mut reg,
        NS,
        Profile::discovery(radio),
        Device::discovery(radio),
    ))?;
    check(router.publish(&mut reg, id))?;
    let get = request(u::NL80211_CMD_GET_WIPHY, |attrs| {
        attrs.u32(u::NL80211_ATTR_WIPHY, id.index())
    })?;
    let transport = transport(NS, NS, 0);
    assert!(dispatch(&mut reg, &mut router, transport, &get).is_ok());
    assert!(matches!(
        dispatch(&mut reg, &mut router, transport, &create(id, false)?),
        Err(Error::UNSUPPORTED)
    ));
    check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
    assert!(!check(router.commands_pending(id))?);
    Ok(())
}
