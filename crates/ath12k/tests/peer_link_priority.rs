// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU64};
use wireless_ath12k::{
    htt::PeerMap,
    peer::{Generations, LinkSlot, LinkSpec, MLD_COUNT, Mode, Registry, StationSlot},
    peer_link_priority::{Binding, Control, Error, MAX_BYTES, Maps, Request, encode},
    platform_lifecycle::MAX_DEVICES,
    transport::{BootIdentity, Radio, VifTarget},
    wmi_peer::Kind,
};
use wireless_mac80211::{
    link_reconfiguration::{Id, Mld},
    mlme::topology::Address,
    telemetry::{Clock, Stamp},
    tid_link::{Authority, BssTime, Direction, Element, Link, Mapping, TIDS, Width},
};

const ONE: NonZeroU64 = NonZeroU64::MIN;
const A: [u8; 6] = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
const B: [u8; 6] = [2, 0, 0, 0, 0, 2];
const M: [u8; 6] = [2, 0, 0, 0, 0, 3];
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
const fn boot(device: u8) -> BootIdentity {
    BootIdentity {
        device: ONE.saturating_add(device as u64),
        generation: ONE,
    }
}
fn fixture(
    test: impl FnOnce(&mut Registry<'_>, &mut Authority, [Binding; 2], BssTime) -> Result<(), String>,
) -> Result<(), String> {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 4];
    let mut links = [LinkSlot::default(); 8];
    let mut by_link = vec![None; 2048];
    let mut by_mld = vec![None; MLD_COUNT];
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(boot(0));
    boots[2] = Some(boot(2));
    let mut registry = check(Registry::new(
        &mut generations,
        boots,
        1024,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    let station = check(registry.create_station(M, Mode::HostMld(17)))?;
    let association = ONE.saturating_add(100);
    let mld = Mld {
        device: ONE,
        interface: ONE,
        peer: association,
        local: Address::new(B).ok_or("local MAC")?,
        remote: Address::new(M).ok_or("peer MAC")?,
    };
    let mut setup = [None; 15];
    let mut bindings = Vec::new();
    for (device, hardware, ieee, address) in [(0u8, 2u8, 1u8, A), (2, 5, 9, B)] {
        let spec = LinkSpec {
            device,
            pdev: 1,
            hardware_link: hardware,
            logical_link: device,
            ieee_link: ieee,
            vif: VifTarget {
                radio: Radio {
                    boot: boot(device),
                    firmware_pdev: 1,
                },
                vdev: 10 + u32::from(device),
                incarnation: ONE,
            },
            address,
        };
        let id = check(registry.create_link(station, spec))?;
        let command = check(registry.prepare_create(id, Kind::Default, &mut [0; 36]))?;
        check(registry.publication(command.ticket()))?.commit();
        check(registry.map_link(
            device,
            boot(device),
            PeerMap {
                vdev: 10 + device,
                address,
                peer: 42,
                hardware: None,
            },
        ))?;
        check(registry.activate(id))?;
        let lifetime = ONE.saturating_add(u64::from(ieee));
        setup[usize::from(ieee)] = Some(Link {
            incarnation: lifetime,
            clock: Clock {
                domain: lifetime,
                hz: ONE.saturating_add(999_999),
            },
        });
        bindings.push(Binding {
            route: check(registry.live_link(id))?,
            shared: Id {
                mld,
                number: ieee,
                lifetime,
            },
        });
    }
    let order = [bindings[1], bindings[0]];
    let mut authority = check(Authority::new(association, &setup))?;
    let link = setup[1].ok_or("clock")?;
    let beacon = BssTime {
        id: 1,
        incarnation: link.incarnation,
        stamp: Stamp {
            clock: link.clock,
            ticks: 1024,
        },
    };
    test(&mut registry, &mut authority, order, beacon)
}
const fn request(order: &[Binding; 2]) -> Request<'_> {
    Request {
        target: order[1].route.link,
        order,
        direction: Direction::Downlink,
        control: Control::Configure {
            tuple: Some(1 << 1),
            preferred_timeout_ms: Some([0, 15, 65_535, 25]),
        },
        maps: Maps::Keep,
    }
}
fn bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}
#[test]
fn priority_wire_uses_list_positions_not_hardware_or_ieee_bitmap() -> Result<(), String> {
    fixture(|registry, authority, order, _| {
        let mut out = [0xaa; MAX_BYTES];
        let encoded = check(encode(
            request(&order),
            registry,
            authority,
            &[],
            MAX_BYTES,
            &mut out,
        ))?;
        let expected = bytes(&[
            0x48005,
            0x043c_0014,
            1,
            0x3322_1102,
            0x5544,
            0,
            0,
            0x0012_0000,
            0x0012_0000,
            0x0012_0034,
            0x048f_0030,
            3,
            2,
            5,
            2,
            0,
            0,
            0,
            2,
            0,
            15,
            65_535,
            25,
        ]);
        assert_eq!(encoded.bytes(), 92);
        assert_eq!(encoded.target(), order[1].route);
        assert_eq!(encoded.revision(), authority.revision());
        assert_eq!(&out[..92], expected);
        assert!(out[92..].iter().all(|byte| *byte == 0xaa));
        let disabled = Request {
            control: Control::Configure {
                tuple: None,
                preferred_timeout_ms: None,
            },
            ..request(&order)
        };
        check(encode(
            disabled,
            registry,
            authority,
            &[],
            MAX_BYTES,
            &mut out,
        ))?;
        assert_eq!(&out[44..48], &[0; 4]);
        assert_eq!(&out[72..92], &[0; 20]);
        Ok(())
    })
}
#[test]
fn shared_directional_maps_translate_ieee_to_hardware_and_preserve_residency() -> Result<(), String>
{
    fixture(|registry, authority, order, beacon| {
        let mut out = [0; MAX_BYTES];
        let req = Request {
            control: Control::Configure {
                tuple: None,
                preferred_timeout_ms: Some([0, 15, 65_535, 25]),
            },
            maps: Maps::StaticCurrent,
            ..request(&order)
        };
        let encoded = check(encode(req, registry, authority, &[], MAX_BYTES, &mut out))?;
        assert_eq!(encoded.bytes(), 156);
        assert_eq!(&out[28..32], &bytes(&[0x0012_0040]));
        let expected: Vec<u32> = (0..8).flat_map(|tid| [0x043b_0004, 0x2440 + tid]).collect();
        assert_eq!(&out[32..96], bytes(&expected));
        check(authority.set_disabled(9, order[0].shared.lifetime, true))?;
        check(encode(req, registry, authority, &[], MAX_BYTES, &mut out))?;
        assert_eq!(&out[32..96], bytes(&expected));
        check(authority.set_disabled(9, order[0].shared.lifetime, false))?;
        let element = check(Element::new(
            Direction::Downlink,
            Mapping::Explicit([NonZeroU16::new(1 << 9); TIDS]),
            Width::Two,
            None,
            None,
        ))?;
        check(authority.advertise(beacon, &[element]))?;
        let encoded = check(encode(req, registry, authority, &[], MAX_BYTES, &mut out))?;
        assert_eq!(encoded.bytes(), MAX_BYTES);
        assert_eq!(&out[28..32], &bytes(&[0x0012_0080]));
        let expected: Vec<u32> = (0..8)
            .flat_map(|tid| [0x043b_0004, 0x2000 + tid])
            .chain((0..8).flat_map(|tid| [0x043b_0004, 0x2420 + tid]))
            .collect();
        assert_eq!(&out[32..160], bytes(&expected));
        assert_eq!(
            encode(
                request(&order),
                registry,
                authority,
                &[],
                MAX_BYTES,
                &mut out
            ),
            Err(Error::Policy)
        );
        check(encode(
            Request {
                direction: Direction::Uplink,
                ..request(&order)
            },
            registry,
            authority,
            &[],
            MAX_BYTES,
            &mut out,
        ))?;
        Ok(())
    })
}
#[test]
fn rejection_is_atomic_and_checks_identity_and_all_tid_eligibility() -> Result<(), String> {
    fixture(|registry, authority, order, _| {
        let mut out = [0xaa; MAX_BYTES];
        let req = request(&order);
        for size in 0..92 {
            assert_eq!(
                encode(req, registry, authority, &[], size, &mut out),
                Err(Error::Length)
            );
            assert_eq!(
                encode(req, registry, authority, &[], MAX_BYTES, &mut out[..size]),
                Err(Error::Length)
            );
        }
        let mut stale = order;
        stale[0].shared.lifetime = ONE;
        assert_eq!(
            encode(
                Request {
                    order: &stale,
                    ..req
                },
                registry,
                authority,
                &[],
                MAX_BYTES,
                &mut out
            ),
            Err(Error::Identity)
        );
        assert_eq!(
            encode(
                Request {
                    order: &order[1..],
                    ..req
                },
                registry,
                authority,
                &[],
                MAX_BYTES,
                &mut out
            ),
            Err(Error::Identity)
        );
        let duplicate = [order[1]; 2];
        assert_eq!(
            encode(
                Request {
                    order: &duplicate,
                    ..req
                },
                registry,
                authority,
                &[],
                MAX_BYTES,
                &mut out
            ),
            Err(Error::Topology)
        );
        for mask in [0, 1 << 15, 1 << 7] {
            assert_eq!(
                encode(
                    Request {
                        control: Control::Configure {
                            tuple: Some(mask),
                            preferred_timeout_ms: Some([0, 15, 65_535, 25]),
                        },
                        ..req
                    },
                    registry,
                    authority,
                    &[],
                    MAX_BYTES,
                    &mut out
                ),
                Err(Error::Policy)
            );
        }
        check(authority.set_disabled(1, order[1].shared.lifetime, true))?;
        assert_eq!(
            encode(req, registry, authority, &[], MAX_BYTES, &mut out),
            Err(Error::Policy)
        );
        check(authority.set_disabled(1, order[1].shared.lifetime, false))?;
        check(registry.begin_delete(order[0].route.link))?;
        assert!(encode(req, registry, authority, &[], MAX_BYTES, &mut out).is_err());
        assert_eq!(out, [0xaa; MAX_BYTES]);
        Ok(())
    })
}
#[test]
fn scheduled_maps_cannot_be_replaced_or_stranded_by_static_tuple() -> Result<(), String> {
    fixture(|registry, authority, order, beacon| {
        let element = check(Element::new(
            Direction::Both,
            Mapping::Explicit([NonZeroU16::new(1 << 9); TIDS]),
            Width::Two,
            Some(10),
            None,
        ))?;
        check(authority.advertise(beacon, &[element]))?;
        let mut out = [0xaa; MAX_BYTES];
        for maps in [Maps::Keep, Maps::StaticCurrent] {
            assert_eq!(
                encode(
                    Request {
                        maps,
                        ..request(&order)
                    },
                    registry,
                    authority,
                    &[],
                    MAX_BYTES,
                    &mut out
                ),
                Err(Error::Timed)
            );
        }
        assert_eq!(out, [0xaa; MAX_BYTES]);
        Ok(())
    })
}

#[test]
fn mapping_and_original_peer_lifecycle_are_revalidated_at_publication() -> Result<(), String> {
    fixture(|registry, authority, order, _| {
        let mut out = [0; MAX_BYTES];
        let req = request(&order);
        let prepared = check(encode(req, registry, authority, &[], MAX_BYTES, &mut out))?;
        check(prepared.revalidate(registry, authority))?;
        check(authority.set_disabled(9, order[0].shared.lifetime, true))?;
        assert_eq!(
            prepared.revalidate(registry, authority),
            Err(Error::Identity)
        );
        check(authority.set_disabled(9, order[0].shared.lifetime, false))?;
        let prepared = check(encode(req, registry, authority, &[], MAX_BYTES, &mut out))?;
        check(registry.begin_delete(order[0].route.link))?;
        assert!(prepared.revalidate(registry, authority).is_err());
        Ok(())
    })
}

#[test]
fn shared_identity_must_name_the_original_station_not_just_the_link_numbers() -> Result<(), String>
{
    fixture(|registry, authority, mut order, _| {
        let other = Address::new([2, 0, 0, 0, 0, 99]).ok_or("remote address")?;
        for binding in &mut order {
            binding.shared.mld.remote = other;
        }
        let mut out = [0xaa; MAX_BYTES];
        assert_eq!(
            encode(
                request(&order),
                registry,
                authority,
                &[],
                MAX_BYTES,
                &mut out
            ),
            Err(Error::Identity)
        );
        assert_eq!(out, [0xaa; MAX_BYTES]);
        Ok(())
    })
}

#[test]
fn mapping_only_preserves_optional_link_control_and_rejects_no_operation() -> Result<(), String> {
    fixture(|registry, authority, order, beacon| {
        let req = Request {
            control: Control::Keep,
            maps: Maps::StaticCurrent,
            ..request(&order)
        };
        let mut out = [0xaa; MAX_BYTES];
        let encoded = check(encode(req, registry, authority, &[], MAX_BYTES, &mut out))?;
        assert_eq!(encoded.bytes(), 104);
        assert_eq!(&out[28..32], &bytes(&[0x0012_0040]));
        assert_eq!(&out[96..104], &bytes(&[0x0012_0000, 0x0012_0000]));
        assert!(out[104..].iter().all(|byte| *byte == 0xaa));
        let element = check(Element::new(
            Direction::Downlink,
            Mapping::Explicit([NonZeroU16::new(1 << 9); TIDS]),
            Width::Two,
            None,
            None,
        ))?;
        check(authority.advertise(beacon, &[element]))?;
        let encoded = check(encode(req, registry, authority, &[], MAX_BYTES, &mut out))?;
        assert_eq!(encoded.bytes(), 168);
        assert_eq!(&out[160..168], &bytes(&[0x0012_0000, 0x0012_0000]));
        assert_eq!(
            encode(
                Request {
                    maps: Maps::Keep,
                    ..req
                },
                registry,
                authority,
                &[],
                MAX_BYTES,
                &mut out
            ),
            Err(Error::Policy)
        );
        Ok(())
    })
}

#[test]
fn unsettled_negotiation_cannot_become_a_permanent_firmware_map() -> Result<(), String> {
    use wireless_mac80211::tid_link::Outcome;
    fixture(|registry, authority, order, _| {
        let element = check(Element::new(
            Direction::Both,
            Mapping::Explicit([NonZeroU16::new(1 << 1); TIDS]),
            Width::Two,
            None,
            None,
        ))?;
        let negotiation = check(authority.negotiate(1, &[element]))?;
        let req = Request {
            control: Control::Keep,
            maps: Maps::StaticCurrent,
            ..request(&order)
        };
        let mut out = [0xaa; MAX_BYTES];
        for outcome in [Outcome::Unknown, Outcome::Accepted] {
            assert_eq!(
                encode(req, registry, authority, &[], MAX_BYTES, &mut out),
                Err(Error::Negotiating)
            );
            assert_eq!(
                encode(
                    request(&order),
                    registry,
                    authority,
                    &[],
                    MAX_BYTES,
                    &mut out
                ),
                Err(Error::Negotiating)
            );
            assert_eq!(out, [0xaa; MAX_BYTES]);
            check(authority.finish(negotiation, outcome))?;
        }
        check(encode(req, registry, authority, &[], MAX_BYTES, &mut out))?;
        Ok(())
    })
}
