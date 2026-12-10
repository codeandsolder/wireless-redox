// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU64};
use wireless_ath12k::{
    htt::{MloPeerMap, PeerMap},
    peer::{
        Generations, LinkSlot, LinkSpec, MLD_COUNT, Mode, Registry, Resolved, StationSlot,
        WireEvent,
    },
    platform_lifecycle::{self as platform, Inventory, Recovery},
    primary_migration::{
        self as migration, Binding, Completion, Entry, Error, FenceReceipt, Indication, Owner,
        Phase, Producer, Status, Ticket,
    },
    transport::{BootIdentity, Radio, VifTarget},
    wmi::Message,
    wmi_assoc::{Association, LinkFlags, MAX_BYTES, Mlo},
    wmi_peer::{Address, Event, Kind},
};
use wireless_mac80211::telemetry::{Clock, Stamp};

const ONE: NonZeroU64 = NonZeroU64::MIN;
const TWO: NonZeroU64 = ONE.saturating_add(1);
const CLOCK: Clock = Clock {
    domain: ONE,
    hz: ONE.saturating_add(999_999_999),
};
const A: [u8; 6] = [2, 0, 0, 0, 0, 1];
const B: [u8; 6] = [2, 0, 0, 0, 0, 2];
const M: [u8; 6] = [2, 0, 0, 0, 0, 3];

const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: CLOCK,
        ticks,
    }
}
const fn boot(device: u8) -> BootIdentity {
    BootIdentity {
        device: ONE.saturating_add(device as u64),
        generation: ONE,
    }
}
const fn spec(device: u8, hardware_link: u8, vdev: u8, address: [u8; 6]) -> LinkSpec {
    LinkSpec {
        device,
        pdev: 0,
        hardware_link,
        logical_link: device,
        ieee_link: hardware_link,
        vif: VifTarget {
            radio: Radio {
                boot: boot(device),
                firmware_pdev: 0,
            },
            vdev: vdev as u32,
            incarnation: ONE,
        },
        address,
    }
}
const OLD: LinkSpec = spec(0, 2, 10, A);
const NEW: LinkSpec = spec(2, 7, 12, B);
const RAW: [u8; 8] = [0x37, 0x52, 12, 0, 0x9a, 0, 17, 0];
const IND: Indication = Indication {
    destination_chip: 2,
    selector: 5,
    vdev: 12,
    peer: 154,
    mld: 17,
};
const BINDING: Binding = Binding {
    completion: OLD.vif,
    htt_boot: NEW.vif.radio.boot,
    indication: IND,
};
const GOOD: [u8; 24] = [
    9, 0x80, 4, 0, 4, 0, 0xa5, 4, 10, 0, 0, 0, 8, 0, 18, 0, 4, 0, 0xa6, 4, 17, 0, 0, 0x37,
];
const DATA: [Producer; 7] = [
    Producer::Tx,
    Producer::Rx,
    Producer::Reo,
    Producer::Tqm,
    Producer::Ppe,
    Producer::Crypto,
    Producer::Routing,
];
fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn completion(bytes: &[u8]) -> Result<Completion<'_>, String> {
    checked(Completion::parse(checked(Message::parse(bytes))?))
}

#[test]
fn command_wire_batch_is_atomic_and_bounded() {
    let entries = [
        Entry {
            mld: 17,
            hardware_link: 7,
        },
        Entry {
            mld: 0xabc,
            hardware_link: 0x1234,
        },
    ];
    let mut dst = [0x55; 40];
    assert_eq!(
        migration::command(10, &entries, 31, &mut dst),
        Err(Error::Length)
    );
    assert_eq!(
        migration::command(10, &entries, 40, &mut dst[..31]),
        Err(Error::Length)
    );
    assert_eq!(
        migration::command(10, &[], 40, &mut dst),
        Err(Error::Length)
    );
    assert_eq!(
        migration::command(10, &[entries[0]; 2], 40, &mut dst),
        Err(Error::Duplicate)
    );
    assert_eq!(
        migration::command(
            10,
            &[Entry {
                mld: 4096,
                hardware_link: 0
            }],
            40,
            &mut dst
        ),
        Err(Error::Identity)
    );
    assert_eq!(dst, [0x55; 40]);
    assert_eq!(migration::command(10, &entries, 32, &mut dst), Ok(32));
    assert_eq!(
        &dst[..32],
        &[
            11, 0x80, 4, 0, 4, 0, 0xa3, 4, 10, 0, 0, 0, 16, 0, 18, 0, 4, 0, 0xa4, 4, 17, 0, 7, 0,
            4, 0, 0xa4, 4, 0xbc, 0xa, 0x34, 0x12
        ]
    );
    assert_eq!(&dst[32..], &[0x55; 8]);
    // Maximum representable unique 12-bit MLD namespace.
    let all: Vec<_> = (0..4096u16)
        .map(|mld| Entry {
            mld,
            hardware_link: 7,
        })
        .collect();
    let mut full = vec![0; 32784];
    assert_eq!(migration::command(255, &all, 32784, &mut full), Ok(32784));
    assert_eq!(
        &full[..16],
        &[11, 0x80, 4, 0, 4, 0, 0xa3, 4, 255, 0, 0, 0, 0, 128, 18, 0]
    );
    assert_eq!(&full[32776..], &[4, 0, 0xa4, 4, 0xff, 0xf, 7, 0]);
}

#[test]
fn completion_records_preserve_status_and_reject_duplicate_or_truncated_arrays()
-> Result<(), String> {
    let mut bytes = GOOD.to_vec();
    bytes[12] = 16;
    bytes.extend_from_slice(&[4, 0, 0xa6, 4, 0x34, 2, 16, 0xa8]);
    let event = completion(&bytes)?;
    assert_eq!(event.vdev, 10);
    assert_eq!(
        event.entries().collect::<Vec<_>>(),
        [
            Status {
                mld: 17,
                code: 0,
                extension: 0x37
            },
            Status {
                mld: 0x234,
                code: 16,
                extension: 0xa8
            },
        ]
    );
    for n in 0..bytes.len() {
        assert!(completion(&bytes[..n]).is_err());
    }
    bytes[28] = 17;
    bytes[29] = 0;
    assert!(matches!(
        Completion::parse(checked(Message::parse(&bytes))?),
        Err(Error::Duplicate)
    ));
    let mut wrong = GOOD;
    wrong[18] = 0xa4;
    assert!(completion(&wrong).is_err());
    wrong = GOOD;
    wrong[9] = 1;
    assert!(completion(&wrong).is_err());
    wrong = GOOD;
    wrong[0] = 11;
    assert!(completion(&wrong).is_err());
    Ok(())
}

#[test]
fn htt_response_echoes_exact_selectors_and_optional_ppe_source() {
    assert_eq!(Indication::parse(&RAW), Ok(IND));
    assert_eq!(
        IND.response(0, NonZeroU16::new(0xabcd)),
        Ok([0x24, 0x52, 12, 0, 0x9a, 0, 17, 0, 0, 0xcd, 0xab, 1])
    );
    assert_eq!(
        IND.response(16, None),
        Ok([0x24, 0x52, 12, 0, 0x9a, 0, 17, 0, 16, 0, 0, 0])
    );
    for n in 0..8 {
        assert_eq!(Indication::parse(&RAW[..n]), Err(Error::Length));
    }
    let mut bad = RAW;
    bad[7] = 0x20;
    assert_eq!(Indication::parse(&bad), Err(Error::Wire));
    assert_eq!(
        Indication {
            selector: 16,
            ..IND
        }
        .response(0, None),
        Err(Error::Wire)
    );
}

fn with_links(
    test: impl FnOnce(&mut Registry<'_>, Resolved, Resolved) -> Result<(), String>,
) -> Result<(), String> {
    with_members(false, |registry, old, new, _| test(registry, old, new))
}

fn activate_member(
    registry: &mut Registry<'_>,
    station: wireless_ath12k::peer::StationId,
    spec: LinkSpec,
    peer: u16,
    association: bool,
) -> Result<(), String> {
    let link = checked(registry.create_link(station, spec))?;
    let prepared = checked(registry.prepare_create(link, Kind::Default, &mut [0; 36]))?;
    checked(registry.publication(prepared.ticket()))?.commit();
    checked(registry.map_link(
        spec.device,
        spec.vif.radio.boot,
        PeerMap {
            vdev: spec.vif.vdev.to_le_bytes()[0],
            peer,
            address: spec.address,
            hardware: None,
        },
    ))?;
    let params = Association {
        nss: 1,
        new_assoc: true,
        mlo: Some(Mlo {
            address: M,
            flags: LinkFlags {
                association,
                ..LinkFlags::default()
            },
            peer_id: None,
            ieee_link: u32::from(spec.ieee_link),
            eml_cap: 0,
            partners: &[],
        }),
        ..Association::default()
    };
    let prepared = checked(registry.prepare_associate(link, &params, &mut [0; MAX_BYTES]))?;
    checked(registry.publication(prepared.ticket()))?.commit();
    checked(registry.receive(
        spec.vif.radio.boot,
        WireEvent::Wmi(Event::Associated(Address {
            vdev: spec.vif.vdev,
            peer: spec.address,
        })),
    ))?;
    if association {
        checked(registry.map_mld(
            spec.device,
            spec.vif.radio.boot,
            MloPeerMap {
                firmware_id: 17,
                address: M,
            },
        ))?;
    }
    checked(registry.activate(link))?;
    Ok(())
}

fn with_members(
    three: bool,
    test: impl FnOnce(&mut Registry<'_>, Resolved, Resolved, Option<Resolved>) -> Result<(), String>,
) -> Result<(), String> {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 2];
    let mut links = [LinkSlot::default(); 4];
    let mut by_link = vec![None; if three { 768 } else { 512 }];
    let mut by_mld = [None; MLD_COUNT];
    let mut boots = [None; platform::MAX_DEVICES];
    boots[0] = Some(boot(0));
    boots[2] = Some(boot(2));
    if three {
        boots[1] = Some(boot(1));
    }
    let mut registry = checked(Registry::new(
        &mut generations,
        boots,
        256,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    let station = checked(registry.create_station(M, Mode::FirmwareMld))?;
    let third = spec(1, 4, 11, [2, 0, 0, 0, 0, 4]);
    let members = [(OLD, 81, true), (NEW, 154, false)]
        .into_iter()
        .chain(three.then_some((third, 103, false)));
    for (spec, peer, association) in members {
        activate_member(&mut registry, station, spec, peer, association)?;
    }
    let old = checked(registry.resolve(
        wireless_ath12k::rx_route::Origin {
            device: 0,
            boot: boot(0),
            link: Some(2),
            pdev: Some(0),
        },
        81,
    ))?;
    let new = checked(registry.resolve(
        wireless_ath12k::rx_route::Origin {
            device: 2,
            boot: boot(2),
            link: Some(7),
            pdev: Some(0),
        },
        154,
    ))?;
    let other = if three {
        Some(checked(registry.resolve(
            wireless_ath12k::rx_route::Origin {
                device: third.device,
                boot: third.vif.radio.boot,
                link: Some(third.hardware_link),
                pdev: Some(third.pdev),
            },
            103,
        ))?)
    } else {
        None
    };
    test(&mut registry, old, new, other)
}

fn begin(owner: &mut Owner, registry: &mut Registry<'_>, new: Resolved) -> Result<Ticket, String> {
    checked(owner.begin(registry, new, BINDING, stamp(100), ONE.saturating_add(999)))
}
const fn receipt(ticket: Ticket, route: Resolved, producer: Producer) -> FenceReceipt {
    FenceReceipt {
        ticket,
        route,
        producer,
    }
}
fn deliver_indication(
    owner: &mut Owner,
    registry: &mut Registry<'_>,
    ticket: Ticket,
    boot: BootIdentity,
    event: Indication,
    at: Stamp,
) -> Result<(), Error> {
    let captured = event.capture(registry, boot, at)?;
    if captured.ticket() != ticket {
        return Err(Error::Identity);
    }
    owner.deliver(registry, &mut Some(captured))
}

fn deliver_completion(
    owner: &mut Owner,
    registry: &mut Registry<'_>,
    ticket: Ticket,
    vif: VifTarget,
    event: Completion<'_>,
    at: Stamp,
) -> Result<(), Error> {
    let mut captured = None;
    event.capture(registry, vif, at, |result| {
        if let Ok(event) = result
            && event.ticket() == ticket
        {
            captured = Some(event);
        }
    });
    if captured.is_none() {
        return Err(Error::Identity);
    }
    owner.deliver(registry, &mut captured)
}

fn data_fences(
    owner: &mut Owner,
    registry: &mut Registry<'_>,
    ticket: Ticket,
    old: Resolved,
    new: Resolved,
) -> Result<(), String> {
    for route in [old, new] {
        for producer in DATA {
            checked(owner.fenced(registry, receipt(ticket, route, producer)))?;
        }
    }
    Ok(())
}
fn event_fences(
    owner: &mut Owner,
    registry: &mut Registry<'_>,
    ticket: Ticket,
    old: Resolved,
    new: Resolved,
) -> Result<(), String> {
    for route in [old, new] {
        checked(owner.fenced(registry, receipt(ticket, route, Producer::Events)))?;
    }
    Ok(())
}

#[test]
fn prepared_cancel_keeps_old_primary_and_ticket_never_aliases() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let wrong = Binding {
            indication: Indication { peer: 81, ..IND },
            ..BINDING
        };
        assert_eq!(
            owner.begin(registry, new, wrong, stamp(100), ONE),
            Err(Error::Unsupported)
        );
        assert_eq!(owner.admitted(registry), Some(old));
        let ticket = begin(&mut owner, registry, new)?;
        assert_eq!(owner.admitted(registry), None);
        assert_eq!(owner.phase(), Phase::Prepared);
        let mut bytes = [0; 24];
        assert_eq!(
            owner.encode(ticket, registry, stamp(101), 24, &mut bytes),
            Ok((OLD.vif, 24))
        );
        assert_eq!(
            bytes,
            [
                11, 0x80, 4, 0, 4, 0, 0xa3, 4, 10, 0, 0, 0, 8, 0, 18, 0, 4, 0, 0xa4, 4, 17, 0, 7, 0
            ]
        );
        assert_eq!(owner.expire(ticket, stamp(1100)), Err(Error::Timeout));
        assert_eq!(
            owner.encode(ticket, registry, stamp(1100), 24, &mut bytes),
            Err(Error::Timeout)
        );
        // A delayed or reordered timestamp cannot revive this command.
        assert_eq!(
            owner.encode(ticket, registry, stamp(102), 24, &mut bytes),
            Err(Error::Timeout)
        );
        checked(owner.withdraw(ticket, registry, |_| Ok(())))?;
        assert_eq!(owner.admitted(registry), Some(old));
        let next = begin(&mut owner, registry, new)?;
        assert_ne!(ticket, next);
        assert_eq!(
            owner.published(ticket, registry, stamp(101)),
            Err(Error::Identity)
        );
        checked(owner.withdraw(next, registry, |_| Ok(())))
    })
}

#[test]
fn expired_preparation_cannot_be_revived_by_late_transport_acceptance() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        for (invalid, error) in [(stamp(1100), Error::Timeout), (stamp(99), Error::Clock)] {
            let ticket = begin(&mut owner, registry, new)?;
            let mut bytes = [0; 24];
            checked(owner.encode(ticket, registry, stamp(101), 24, &mut bytes))?;
            assert_eq!(owner.expire(ticket, invalid), Err(error));
            assert_eq!(
                owner.encode(ticket, registry, stamp(102), 24, &mut bytes),
                Err(error)
            );
            // The previously encoded frame was accepted by transport after
            // the deadline became invalid. Withdrawal is no longer legal.
            assert_eq!(owner.published(ticket, registry, stamp(102)), Err(error));
            assert_eq!(owner.phase(), Phase::Recovery);
            assert_eq!(owner.admitted(registry), None);
            assert_eq!(
                owner.withdraw(ticket, registry, |_| Ok(())),
                Err(Error::State)
            );
            data_fences(&mut owner, registry, ticket, old, new)?;
            event_fences(&mut owner, registry, ticket, old, new)?;
            checked(owner.restored(ticket, registry, |_| Ok(())))?;
            assert_eq!(owner.admitted(registry), Some(old));
        }
        Ok(())
    })
}

#[test]
fn each_data_and_event_barrier_is_independently_required() -> Result<(), String> {
    for omitted in 0..16 {
        with_links(|registry, old, new| {
            let mut owner = checked(Owner::new(registry, old))?;
            let ticket = begin(&mut owner, registry, new)?;
            checked(owner.published(ticket, registry, stamp(101)))?;
            checked(deliver_indication(
                &mut owner,
                registry,
                ticket,
                boot(2),
                IND,
                stamp(102),
            ))?;
            checked(deliver_completion(
                &mut owner,
                registry,
                ticket,
                OLD.vif,
                completion(&GOOD)?,
                stamp(103),
            ))?;
            // No event barrier may be recorded before response publication.
            assert_eq!(
                owner.fenced(registry, receipt(ticket, old, Producer::Events)),
                Err(Error::State)
            );
            for (index, route) in [old, new].into_iter().enumerate() {
                for (offset, producer) in DATA.into_iter().enumerate() {
                    if index * 8 + offset != omitted {
                        checked(owner.fenced(registry, receipt(ticket, route, producer)))?;
                    }
                }
            }
            if omitted % 8 == 7 {
                let mut prepared =
                    Some(checked(owner.response(ticket, registry, None, stamp(104)))?);
                checked(owner.response_published(&mut prepared))?;
                let route = if omitted == 7 { new } else { old };
                checked(owner.fenced(registry, receipt(ticket, route, Producer::Events)))?;
            } else {
                assert!(matches!(
                    owner.response(ticket, registry, None, stamp(104)),
                    Err(Error::State)
                ));
            }
            let mut installed = false;
            assert_eq!(
                owner.commit(ticket, registry, stamp(105), |_| {
                    installed = true;
                    Ok(())
                }),
                Err(Error::State)
            );
            assert!(!installed);
            assert_eq!(owner.admitted(registry), None);
            Ok(())
        })?;
    }
    Ok(())
}

fn publish_correlated_response(
    owner: &mut Owner,
    registry: &Registry<'_>,
    ticket: Ticket,
) -> Result<(), String> {
    let mut prepared = Some(checked(owner.response(ticket, registry, None, stamp(104)))?);
    assert_eq!(
        prepared.as_ref().ok_or("response")?.frame(),
        (
            NEW.vif.radio.boot,
            &[0x24, 0x52, 12, 0, 0x9a, 0, 17, 0, 0, 0, 0, 0]
        )
    );
    checked(owner.response_cancel(&mut prepared))?;
    assert!(prepared.is_none());
    prepared = Some(checked(owner.response(
        ticket,
        registry,
        NonZeroU16::new(0x1234),
        stamp(105),
    ))?);
    assert!(matches!(
        owner.response(ticket, registry, None, stamp(105)),
        Err(Error::State)
    ));
    assert_eq!(
        prepared.as_ref().ok_or("response")?.frame(),
        (
            NEW.vif.radio.boot,
            &[0x24, 0x52, 12, 0, 0x9a, 0, 17, 0, 0, 0x34, 0x12, 1]
        )
    );
    checked(owner.response_published(&mut prepared))?;
    assert!(prepared.is_none());
    Ok(())
}

fn reject_foreign_ingress(
    owner: &mut Owner,
    registry: &mut Registry<'_>,
    ticket: Ticket,
) -> Result<(), String> {
    assert_eq!(
        deliver_indication(owner, registry, ticket, boot(0), IND, stamp(102)),
        Err(Error::Identity)
    );
    assert_eq!(
        deliver_indication(
            owner,
            registry,
            ticket,
            boot(2),
            Indication { peer: 81, ..IND },
            stamp(102)
        ),
        Err(Error::Identity)
    );
    let stale = VifTarget {
        incarnation: TWO,
        ..OLD.vif
    };
    assert_eq!(
        deliver_completion(
            owner,
            registry,
            ticket,
            stale,
            completion(&GOOD)?,
            stamp(102)
        ),
        Err(Error::Identity)
    );
    Ok(())
}

#[test]
fn success_requires_exact_ingress_response_publication_and_real_route_install() -> Result<(), String>
{
    for completion_first in [false, true] {
        with_links(|registry, old, new| {
            let mut owner = checked(Owner::new(registry, old))?;
            let ticket = begin(&mut owner, registry, new)?;
            checked(owner.published(ticket, registry, stamp(101)))?;
            reject_foreign_ingress(&mut owner, registry, ticket)?;
            if completion_first {
                checked(deliver_completion(
                    &mut owner,
                    registry,
                    ticket,
                    OLD.vif,
                    completion(&GOOD)?,
                    stamp(102),
                ))?;
            }
            checked(deliver_indication(
                &mut owner,
                registry,
                ticket,
                boot(2),
                IND,
                stamp(103),
            ))?;
            assert_eq!(
                deliver_indication(&mut owner, registry, ticket, boot(2), IND, stamp(103)),
                Err(Error::Duplicate)
            );
            let wrong = receipt(
                ticket,
                Resolved {
                    boot: new.boot,
                    ..old
                },
                Producer::Tx,
            );
            assert_eq!(owner.fenced(registry, wrong), Err(Error::Identity));
            data_fences(&mut owner, registry, ticket, old, new)?;
            assert_eq!(
                owner.fenced(registry, receipt(ticket, new, Producer::Tx)),
                Err(Error::Duplicate)
            );
            publish_correlated_response(&mut owner, registry, ticket)?;
            if !completion_first {
                checked(deliver_completion(
                    &mut owner,
                    registry,
                    ticket,
                    OLD.vif,
                    completion(&GOOD)?,
                    stamp(106),
                ))?;
            }
            assert_eq!(
                deliver_completion(
                    &mut owner,
                    registry,
                    ticket,
                    OLD.vif,
                    completion(&GOOD)?,
                    stamp(107)
                ),
                Err(Error::Duplicate)
            );
            assert_eq!(
                owner.status(ticket),
                Ok(Some(Status {
                    mld: 17,
                    code: 0,
                    extension: 0x37
                }))
            );
            event_fences(&mut owner, registry, ticket, old, new)?;
            let mut actual = None;
            assert_eq!(
                owner.commit(ticket, registry, stamp(108), |route| {
                    actual = Some(route);
                    Ok(())
                }),
                Ok(new)
            );
            assert_eq!(actual, Some(new));
            assert_eq!(owner.admitted(registry), Some(new));
            assert_eq!(owner.phase(), Phase::Idle);
            assert_eq!(owner.abort(ticket, registry), Err(Error::Identity));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn abort_timeout_and_failed_status_never_reopen_admission_without_restore() -> Result<(), String> {
    with_links(|registry, old, new| {
        for failure in 0..3 {
            let mut owner = checked(Owner::new(registry, old))?;
            let ticket = begin(&mut owner, registry, new)?;
            checked(owner.published(ticket, registry, stamp(101)))?;
            match failure {
                0 => checked(owner.abort(ticket, registry))?,
                1 => assert_eq!(owner.expire(ticket, stamp(1100)), Err(Error::Timeout)),
                _ => {
                    let mut bad = GOOD;
                    bad[22] = 16;
                    checked(deliver_completion(
                        &mut owner,
                        registry,
                        ticket,
                        OLD.vif,
                        completion(&bad)?,
                        stamp(102),
                    ))?;
                    assert_eq!(
                        owner.status(ticket),
                        Ok(Some(Status {
                            mld: 17,
                            code: 16,
                            extension: 0x37
                        }))
                    );
                }
            }
            assert_eq!(owner.phase(), Phase::Recovery);
            assert_eq!(owner.admitted(registry), None);
            assert_eq!(
                owner.withdraw(ticket, registry, |_| Ok(())),
                Err(Error::State)
            );
            assert_eq!(
                owner.restored(ticket, registry, |_| Ok(())),
                Err(Error::State)
            );
            data_fences(&mut owner, registry, ticket, old, new)?;
            event_fences(&mut owner, registry, ticket, old, new)?;
            assert_eq!(
                owner.restored(ticket, registry, |_| Err(Error::State)),
                Err(Error::State)
            );
            assert_eq!(owner.admitted(registry), None);
            let mut actual = None;
            checked(owner.restored(ticket, registry, |route| {
                actual = Some(route);
                Ok(())
            }))?;
            assert_eq!(actual, Some(old));
            assert_eq!(owner.admitted(registry), Some(old));
        }
        Ok(())
    })
}

fn ready(
    owner: &mut Owner,
    registry: &mut Registry<'_>,
    ticket: Ticket,
    old: Resolved,
    new: Resolved,
) -> Result<(), String> {
    checked(owner.published(ticket, registry, stamp(101)))?;
    checked(deliver_indication(
        owner,
        registry,
        ticket,
        boot(2),
        IND,
        stamp(102),
    ))?;
    data_fences(owner, registry, ticket, old, new)?;
    let mut prepared = Some(checked(owner.response(ticket, registry, None, stamp(103)))?);
    checked(owner.response_published(&mut prepared))?;
    checked(deliver_completion(
        owner,
        registry,
        ticket,
        OLD.vif,
        completion(&GOOD)?,
        stamp(104),
    ))?;
    event_fences(owner, registry, ticket, old, new)
}

#[test]
fn failed_route_install_or_peer_deletion_retains_recovery() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        ready(&mut owner, registry, ticket, old, new)?;
        assert_eq!(
            owner.commit(ticket, registry, stamp(105), |_| Err(Error::State)),
            Err(Error::State)
        );
        assert_eq!(owner.phase(), Phase::Recovery);
        assert_eq!(owner.admitted(registry), None);
        checked(owner.restored(ticket, registry, |_| Ok(())))?;
        let ticket = begin(&mut owner, registry, new)?;
        ready(&mut owner, registry, ticket, old, new)?;
        assert_eq!(
            registry.begin_delete(new.link),
            Err(wireless_ath12k::peer::Error::Busy)
        );
        let unmap = checked(registry.unmap_link(new.spec.device, new.boot, new.peer.peer))?;
        assert!(unmap.recovery_required);
        let mut installed = false;
        assert!(
            owner
                .commit(ticket, registry, stamp(105), |_| {
                    installed = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!installed);
        assert_eq!(owner.phase(), Phase::Recovery);
        assert_eq!(owner.admitted(registry), None);
        Ok(())
    })
}

struct SimulatedFence;
impl platform::Ops for SimulatedFence {
    type Error = ();
    fn shutdown(&mut self, _: BootIdentity, _: platform::Shutdown) -> Result<(), ()> {
        Ok(())
    }
    fn drain(&mut self, _: BootIdentity, _: &platform::Quiesced) -> Result<(), ()> {
        Ok(())
    }
    fn drain_group(&mut self, _: &platform::DevicesDrained<'_>) -> Result<(), ()> {
        Ok(())
    }
    fn release(&mut self, _: BootIdentity, _: &platform::GroupDrained<'_>) -> Result<(), ()> {
        Ok(())
    }
}
fn physical_fence(
    boots: &[Option<BootIdentity>; platform::MAX_DEVICES],
) -> Result<Recovery, String> {
    let mut recovery = Recovery::new(&checked(Inventory::new(boots))?);
    while recovery.quiesced().is_none() {
        checked(recovery.advance(&mut SimulatedFence))?;
    }
    Ok(recovery)
}
#[test]
fn physical_reset_requires_both_original_boots() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        checked(owner.published(ticket, registry, stamp(101)))?;
        checked(owner.abort(ticket, registry))?;
        let mut boots = [None; platform::MAX_DEVICES];
        boots[0] = Some(boot(0));
        let partial = physical_fence(&boots)?;
        assert_eq!(
            owner.retire(ticket, registry, partial.quiesced().ok_or("partial fence")?),
            Err(Error::Identity)
        );
        boots[2] = Some(BootIdentity {
            generation: TWO,
            ..boot(2)
        });
        let stale = physical_fence(&boots)?;
        assert_eq!(
            owner.retire(ticket, registry, stale.quiesced().ok_or("stale fence")?),
            Err(Error::Identity)
        );
        boots[2] = Some(boot(2));
        let both = physical_fence(&boots)?;
        checked(owner.retire(ticket, registry, both.quiesced().ok_or("complete fence")?))?;
        assert_eq!(owner.phase(), Phase::Retired);
        assert_eq!(owner.admitted(registry), None);
        Ok(())
    })
}

#[test]
fn ambiguous_published_deadline_cannot_be_revived_by_a_later_valid_clock() -> Result<(), String> {
    with_links(|registry, old, new| {
        let invalid = [
            Stamp {
                clock: Clock {
                    domain: TWO,
                    ..CLOCK
                },
                ticks: 105,
            },
            stamp(99),
        ];
        for now in invalid {
            let mut owner = checked(Owner::new(registry, old))?;
            let ticket = begin(&mut owner, registry, new)?;
            ready(&mut owner, registry, ticket, old, new)?;
            let mut installed = false;
            assert_eq!(
                owner.commit(ticket, registry, now, |_| {
                    installed = true;
                    Ok(())
                }),
                Err(Error::Clock)
            );
            assert_eq!(owner.phase(), Phase::Recovery);
            assert_eq!(
                owner.commit(ticket, registry, stamp(106), |_| {
                    installed = true;
                    Ok(())
                }),
                Err(Error::State)
            );
            assert!(!installed);
            assert_eq!(owner.admitted(registry), None);
            checked(owner.restored(ticket, registry, |_| Ok(())))?;
            assert_eq!(owner.admitted(registry), Some(old));
        }
        Ok(())
    })
}

#[test]
fn contradictory_firmware_result_invalidates_original_success() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        checked(owner.published(ticket, registry, stamp(101)))?;
        checked(deliver_indication(
            &mut owner,
            registry,
            ticket,
            boot(2),
            IND,
            stamp(102),
        ))?;
        data_fences(&mut owner, registry, ticket, old, new)?;
        let mut response = Some(checked(owner.response(ticket, registry, None, stamp(103)))?);
        checked(owner.response_published(&mut response))?;
        checked(deliver_completion(
            &mut owner,
            registry,
            ticket,
            OLD.vif,
            completion(&GOOD)?,
            stamp(104),
        ))?;

        let mut bad = GOOD;
        bad[22] = 16;
        assert_eq!(
            deliver_completion(
                &mut owner,
                registry,
                ticket,
                OLD.vif,
                completion(&bad)?,
                stamp(105)
            ),
            Err(Error::Duplicate)
        );
        assert_eq!(owner.phase(), Phase::Recovery);
        event_fences(&mut owner, registry, ticket, old, new)?;
        let mut installed = false;
        assert_eq!(
            owner.commit(ticket, registry, stamp(106), |_| {
                installed = true;
                Ok(())
            }),
            Err(Error::State)
        );
        assert!(!installed);
        assert_eq!(owner.admitted(registry), None);
        checked(owner.restored(ticket, registry, |_| Ok(())))?;
        assert_eq!(owner.admitted(registry), Some(old));
        Ok(())
    })
}

#[test]
fn original_event_after_held_ingress_barrier_requires_physical_retirement() -> Result<(), String> {
    for recovering in [false, true] {
        for htt in [false, true] {
            with_links(|registry, old, new| {
                let mut owner = checked(Owner::new(registry, old))?;
                let ticket = begin(&mut owner, registry, new)?;
                if recovering {
                    checked(owner.published(ticket, registry, stamp(101)))?;
                    checked(owner.abort(ticket, registry))?;
                    data_fences(&mut owner, registry, ticket, old, new)?;
                    event_fences(&mut owner, registry, ticket, old, new)?;
                } else {
                    ready(&mut owner, registry, ticket, old, new)?;
                }
                let result = if htt {
                    deliver_indication(&mut owner, registry, ticket, boot(2), IND, stamp(105))
                } else {
                    deliver_completion(
                        &mut owner,
                        registry,
                        ticket,
                        OLD.vif,
                        completion(&GOOD)?,
                        stamp(105),
                    )
                };
                assert_eq!(result, Err(Error::FenceViolation));
                assert_eq!(owner.phase(), Phase::Recovery);
                let mut reopened = false;
                assert_eq!(
                    owner.restored(ticket, registry, |_| {
                        reopened = true;
                        Ok(())
                    }),
                    Err(Error::State)
                );
                assert_eq!(
                    owner.commit(ticket, registry, stamp(106), |_| {
                        reopened = true;
                        Ok(())
                    }),
                    Err(Error::State)
                );
                assert!(!reopened);
                assert_eq!(owner.admitted(registry), None);
                let mut boots = [None; platform::MAX_DEVICES];
                boots[0] = Some(boot(0));
                boots[2] = Some(boot(2));
                let proof = physical_fence(&boots)?;
                checked(owner.retire(ticket, registry, proof.quiesced().ok_or("complete fence")?))?;
                assert_eq!(owner.phase(), Phase::Retired);
                assert_eq!(owner.admitted(registry), None);
                Ok(())
            })?;
        }
    }
    Ok(())
}

#[test]
fn command_and_response_routes_are_independent_of_indication_ingress() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = checked(owner.begin(
            registry,
            new,
            Binding {
                htt_boot: old.boot,
                ..BINDING
            },
            stamp(100),
            ONE.saturating_add(999),
        ))?;
        let mut bytes = [0; 24];
        let (command_vif, len) =
            checked(owner.encode(ticket, registry, stamp(101), bytes.len(), &mut bytes))?;
        assert_eq!(command_vif, old.spec.vif);
        assert_eq!(len, bytes.len());
        checked(owner.published(ticket, registry, stamp(101)))?;
        checked(deliver_indication(
            &mut owner,
            registry,
            ticket,
            old.boot,
            IND,
            stamp(102),
        ))?;
        data_fences(&mut owner, registry, ticket, old, new)?;
        let mut response = Some(checked(owner.response(ticket, registry, None, stamp(103)))?);
        let (response_boot, frame) = response.as_ref().ok_or("response")?.frame();
        assert_eq!(response_boot, new.boot);
        assert_ne!(response_boot, old.boot);
        assert_eq!(frame, &[0x24, 0x52, 12, 0, 0x9a, 0, 17, 0, 0, 0, 0, 0]);
        checked(owner.response_published(&mut response))?;
        checked(deliver_completion(
            &mut owner,
            registry,
            ticket,
            OLD.vif,
            completion(&GOOD)?,
            stamp(104),
        ))?;
        event_fences(&mut owner, registry, ticket, old, new)?;
        assert_eq!(
            owner.commit(ticket, registry, stamp(105), |_| Ok(())),
            Ok(new)
        );
        Ok(())
    })
}

#[test]
fn shared_registry_fences_packet_admission_and_serializes_primary_owners() -> Result<(), String> {
    use wireless_ath12k::{peer, rx_route::Origin};

    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let mut observer = checked(Owner::new(registry, old))?;
        assert!(Owner::new(registry, new).is_err());
        assert_eq!(observer.admitted(registry), Some(old));

        let unrelated = spec(0, 3, 11, [2, 0, 0, 0, 0, 4]);
        let single = checked(registry.reserve_single(unrelated))?;
        let prepared =
            checked(registry.prepare_create(single.link(), Kind::Default, &mut [0; 36]))?;
        checked(registry.publication(prepared.ticket()))?.commit();
        checked(registry.map_link(
            unrelated.device,
            unrelated.vif.radio.boot,
            PeerMap {
                vdev: 11,
                peer: 82,
                address: unrelated.address,
                hardware: None,
            },
        ))?;
        checked(registry.activate(single.link()))?;
        let unaffected = checked(registry.live_link(single.link()))?;

        let ticket = begin(&mut owner, registry, new)?;
        assert!(begin(&mut observer, registry, new).is_err());
        assert!(Owner::new(registry, old).is_err());
        assert_eq!(observer.admitted(registry), None);
        for route in [old, new] {
            let origin = Origin {
                device: route.spec.device,
                boot: route.boot,
                link: Some(route.spec.hardware_link),
                pdev: Some(route.spec.pdev),
            };
            assert_eq!(
                registry.resolve(origin, route.peer.peer),
                Err(peer::Error::Busy)
            );
            assert_eq!(
                registry.resolve(origin, peer::MLD_BIT | 0x11),
                Err(peer::Error::Busy)
            );
            assert_eq!(registry.live_link(route.link), Err(peer::Error::Busy));
            assert_eq!(registry.mapped_link(route.link), Err(peer::Error::Busy));
            let snapshot = checked(registry.snapshot(route.link))?;
            assert!(snapshot.busy);
            assert!(!snapshot.retirable);
            assert_eq!(registry.tx_revision(route.link), Err(peer::Error::Busy));
            assert_eq!(registry.begin_delete(route.link), Err(peer::Error::Busy));
            assert_eq!(
                registry
                    .prepare_associate(route.link, &Association::default(), &mut [0; MAX_BYTES])
                    .err(),
                Some(peer::Error::Busy)
            );
        }
        assert_eq!(
            registry.begin_station_delete(old.station),
            Err(peer::Error::Busy)
        );
        let mut enumerated = 0;
        assert_eq!(
            registry.visit_live_links(old.station, |_| enumerated += 1),
            Err(peer::Error::Busy)
        );
        assert_eq!(enumerated, 0);
        let third = spec(0, 4, 13, [2, 0, 0, 0, 0, 5]);
        assert_eq!(
            registry.create_link(old.station, third),
            Err(peer::Error::Busy)
        );
        assert_eq!(registry.live_link(single.link()), Ok(unaffected));
        assert_eq!(registry.mapped_link(single.link()), Ok(unaffected));
        assert!(!checked(registry.snapshot(single.link()))?.busy);

        ready(&mut owner, registry, ticket, old, new)?;
        assert_eq!(
            owner.commit(ticket, registry, stamp(105), |_| Err(Error::State)),
            Err(Error::State)
        );
        assert_eq!(registry.live_link(old.link), Err(peer::Error::Busy));
        assert_eq!(observer.admitted(registry), None);
        checked(owner.restored(ticket, registry, |_| Ok(())))?;
        assert_eq!(observer.admitted(registry), Some(old));

        let next = begin(&mut observer, registry, new)?;
        assert_ne!(ticket, next);
        ready(&mut observer, registry, next, old, new)?;
        checked(observer.commit(next, registry, stamp(105), |_| Ok(())))?;
        assert_eq!(owner.admitted(registry), Some(new));
        assert_eq!(registry.live_link(old.link), Ok(old));
        assert_eq!(registry.live_link(new.link), Ok(new));
        assert_eq!(registry.mapped_link(new.link), Ok(new));
        assert!(!checked(registry.snapshot(new.link))?.busy);
        assert!(Owner::new(registry, old).is_err());
        assert_eq!(registry.live_link(single.link()), Ok(unaffected));
        Ok(())
    })
}

#[test]
fn migration_gate_prevents_peer_retirement_until_group_reset_is_joined() -> Result<(), String> {
    use wireless_ath12k::peer;
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        checked(owner.published(ticket, registry, stamp(101)))?;
        checked(owner.abort(ticket, registry))?;
        let mut boots = [None; platform::MAX_DEVICES];
        boots[0] = Some(old.boot);
        boots[2] = Some(new.boot);
        boots[2] = None;
        let partial = physical_fence(&boots)?;
        assert_eq!(
            registry.retire_link_after_reset(old.link, partial.quiesced().ok_or("partial fence")?),
            Err(peer::Error::WrongBoot)
        );
        assert_eq!(registry.live_link(old.link), Err(peer::Error::Busy));
        assert_eq!(registry.live_link(new.link), Err(peer::Error::Busy));
        boots[2] = Some(new.boot);
        let recovery = physical_fence(&boots)?;
        let proof = recovery.quiesced().ok_or("complete fence")?;
        checked(owner.retire(ticket, registry, proof))?;
        assert!(registry.live_link(old.link).is_err());
        assert!(registry.live_link(new.link).is_err());
        checked(registry.retire_link_after_reset(old.link, proof))?;
        checked(registry.retire_link_after_reset(new.link, proof))?;
        checked(registry.retire_station_quiesced(old.station))?;
        Ok(())
    })
}

#[test]
fn three_link_migration_requires_every_original_producer_and_invalidates_old_routes()
-> Result<(), String> {
    use wireless_ath12k::peer;
    with_members(true, |registry, old, new, other| {
        let third = other.ok_or("third route")?;
        let original_revisions = [
            checked(registry.tx_revision(old.link))?,
            checked(registry.tx_revision(new.link))?,
            checked(registry.tx_revision(third.link))?,
        ];
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = checked(owner.begin(
            registry,
            new,
            Binding {
                htt_boot: third.boot,
                ..BINDING
            },
            stamp(100),
            ONE.saturating_add(999),
        ))?;
        checked(owner.published(ticket, registry, stamp(101)))?;
        checked(deliver_indication(
            &mut owner,
            registry,
            ticket,
            third.boot,
            IND,
            stamp(102),
        ))?;
        data_fences(&mut owner, registry, ticket, old, new)?;
        assert_eq!(registry.live_link(third.link), Err(peer::Error::Busy));
        assert!(matches!(
            owner.response(ticket, registry, None, stamp(103)),
            Err(Error::State)
        ));
        for producer in DATA {
            checked(owner.fenced(registry, receipt(ticket, third, producer)))?;
        }
        let mut response = Some(checked(owner.response(ticket, registry, None, stamp(103)))?);
        checked(owner.response_published(&mut response))?;
        checked(deliver_completion(
            &mut owner,
            registry,
            ticket,
            OLD.vif,
            completion(&GOOD)?,
            stamp(104),
        ))?;
        event_fences(&mut owner, registry, ticket, old, new)?;
        assert_eq!(
            owner.commit(ticket, registry, stamp(105), |_| Ok(())),
            Err(Error::State)
        );
        checked(owner.fenced(registry, receipt(ticket, third, Producer::Events)))?;
        checked(owner.commit(ticket, registry, stamp(105), |_| Ok(())))?;
        for (route, revision) in [old, new, third].into_iter().zip(original_revisions) {
            assert_ne!(checked(registry.tx_revision(route.link))?, revision);
            assert_eq!(registry.live_link(route.link), Ok(route));
        }
        Ok(())
    })
}

#[test]
fn three_link_reset_requires_all_original_boots_and_never_reopens_admission() -> Result<(), String>
{
    with_members(true, |registry, old, new, other| {
        let third = other.ok_or("third route")?;
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        checked(owner.published(ticket, registry, stamp(101)))?;
        checked(owner.abort(ticket, registry))?;
        let mut boots = [None; platform::MAX_DEVICES];
        boots[0] = Some(old.boot);
        boots[2] = Some(new.boot);
        let partial = physical_fence(&boots)?;
        assert_eq!(
            owner.retire(ticket, registry, partial.quiesced().ok_or("partial fence")?),
            Err(Error::Identity)
        );
        boots[1] = Some(third.boot);
        let complete = physical_fence(&boots)?;
        let proof = complete.quiesced().ok_or("complete fence")?;
        checked(owner.retire(ticket, registry, proof))?;
        for route in [old, new, third] {
            assert!(registry.live_link(route.link).is_err());
            checked(registry.retire_link_after_reset(route.link, proof))?;
        }
        checked(registry.retire_station_quiesced(old.station))?;
        Ok(())
    })
}

#[test]
fn withdrawal_cannot_reopen_after_an_unsolicited_third_link_unmap() -> Result<(), String> {
    with_members(true, |registry, old, new, other| {
        let third = other.ok_or("third route")?;
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        let unmapped =
            checked(registry.unmap_link(third.spec.device, third.boot, third.peer.peer))?;
        assert!(unmapped.recovery_required);
        let mut restored = false;
        assert!(
            owner
                .withdraw(ticket, registry, |_| {
                    restored = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!restored);
        assert_eq!(owner.phase(), Phase::Recovery);
        assert_eq!(owner.admitted(registry), None);
        for route in [old, new, third] {
            assert!(registry.live_link(route.link).is_err());
        }
        let mut boots = [None; platform::MAX_DEVICES];
        for route in [old, new, third] {
            boots[usize::from(route.spec.device)] = Some(route.boot);
        }
        let recovery = physical_fence(&boots)?;
        let proof = recovery.quiesced().ok_or("physical fence")?;
        checked(owner.retire(ticket, registry, proof))?;
        for route in [old, new, third] {
            checked(registry.retire_link_after_reset(route.link, proof))?;
        }
        checked(registry.retire_station_quiesced(old.station))?;
        Ok(())
    })
}

#[test]
fn withdrawal_keeps_admission_closed_if_adapter_restore_fails() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        assert_eq!(
            owner.withdraw(ticket, registry, |route| {
                assert_eq!(route, old);
                Err(Error::State)
            }),
            Err(Error::State)
        );
        assert_eq!(owner.phase(), Phase::Recovery);
        assert_eq!(owner.admitted(registry), None);
        assert!(registry.live_link(new.link).is_err());
        // Recovery uses the same generation and original retained owners.
        data_fences(&mut owner, registry, ticket, old, new)?;
        event_fences(&mut owner, registry, ticket, old, new)?;
        checked(owner.restored(ticket, registry, |_| Ok(())))?;
        assert_eq!(owner.admitted(registry), Some(old));
        Ok(())
    })
}

#[test]
fn reset_retirement_does_not_depend_on_the_initiating_handle() -> Result<(), String> {
    use wireless_ath12k::peer;
    with_members(true, |registry, old, new, other| {
        let third = other.ok_or("third route")?;
        {
            let mut lost = checked(Owner::new(registry, old))?;
            let ticket = begin(&mut lost, registry, new)?;
            checked(lost.published(ticket, registry, stamp(101)))?;
        }
        assert!(Owner::new(registry, old).is_err());
        let mut boots = [None; platform::MAX_DEVICES];
        boots[0] = Some(old.boot);
        boots[2] = Some(new.boot);
        let partial = physical_fence(&boots)?;
        assert_eq!(
            registry.retire_link_after_reset(old.link, partial.quiesced().ok_or("partial fence")?),
            Err(peer::Error::WrongBoot)
        );
        for route in [old, new, third] {
            assert_eq!(registry.live_link(route.link), Err(peer::Error::Busy));
        }
        boots[1] = Some(third.boot);
        let reset = physical_fence(&boots)?;
        let proof = reset.quiesced().ok_or("complete fence")?;
        checked(registry.retire_link_after_reset(third.link, proof))?;
        for route in [old, new] {
            assert!(registry.live_link(route.link).is_err());
            checked(registry.retire_link_after_reset(route.link, proof))?;
        }
        checked(registry.retire_station_quiesced(old.station))?;
        Ok(())
    })
}

#[test]
fn independent_reset_invalidates_an_existing_migration_handle() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        ready(&mut owner, registry, ticket, old, new)?;
        let mut boots = [None; platform::MAX_DEVICES];
        boots[0] = Some(old.boot);
        boots[2] = Some(new.boot);
        let reset = physical_fence(&boots)?;
        let proof = reset.quiesced().ok_or("complete fence")?;
        checked(registry.retire_link_after_reset(new.link, proof))?;
        let mut installed = false;
        assert!(
            owner
                .commit(ticket, registry, stamp(105), |_| {
                    installed = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!installed);
        assert!(owner.admitted(registry).is_none());
        assert!(registry.live_link(old.link).is_err());
        checked(registry.retire_link_after_reset(old.link, proof))?;
        checked(registry.retire_station_quiesced(old.station))?;
        Ok(())
    })
}

#[test]
fn premature_ingress_latches_fault_before_deferred_delivery() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        let captured = checked(IND.capture(registry, new.boot, stamp(100)))?;
        assert_eq!(captured.ticket(), ticket);
        let mut reopened = false;
        assert!(
            owner
                .withdraw(ticket, registry, |_| {
                    reopened = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!reopened);
        assert!(owner.admitted(registry).is_none());
        assert_eq!(
            owner.deliver(registry, &mut Some(captured)),
            Err(Error::FenceViolation)
        );
        assert_eq!(owner.phase(), Phase::Recovery);
        Ok(())
    })
}

#[test]
fn ingress_violation_prevents_commit_even_when_deferred_event_is_discarded() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        ready(&mut owner, registry, ticket, old, new)?;
        let event = checked(IND.capture(registry, new.boot, stamp(105)))?;
        assert_eq!(event.ticket(), ticket);
        let mut installed = false;
        assert!(
            owner
                .commit(ticket, registry, stamp(106), |_| {
                    installed = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!installed);
        assert_eq!(owner.phase(), Phase::Recovery);
        assert!(owner.restored(ticket, registry, |_| Ok(())).is_err());
        assert!(owner.admitted(registry).is_none());
        Ok(())
    })
}

#[test]
fn queued_ingress_blocks_the_original_barrier_and_survives_wrong_owner_dispatch()
-> Result<(), String> {
    use wireless_ath12k::peer;
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let mut observer = checked(Owner::new(registry, old))?;
        let first = begin(&mut owner, registry, new)?;
        checked(owner.published(first, registry, stamp(101)))?;
        let mut queued = Some(checked(IND.capture(registry, new.boot, stamp(102)))?);
        assert_eq!(
            observer.deliver(registry, &mut queued),
            Err(Error::Identity)
        );
        assert_eq!(
            queued.as_ref().map(migration::CapturedEvent::ticket),
            Some(first)
        );

        checked(owner.abort(first, registry))?;
        data_fences(&mut owner, registry, first, old, new)?;
        checked(owner.fenced(registry, receipt(first, old, Producer::Events)))?;
        assert_eq!(
            owner.fenced(registry, receipt(first, new, Producer::Events)),
            Err(Error::Peer(peer::Error::Busy))
        );
        assert_eq!(
            owner.restored(first, registry, |_| Ok(())),
            Err(Error::State)
        );
        assert_eq!(owner.deliver(registry, &mut queued), Err(Error::State));
        assert!(queued.is_none());
        checked(owner.fenced(registry, receipt(first, new, Producer::Events)))?;
        checked(owner.restored(first, registry, |_| Ok(())))?;

        let second = begin(&mut owner, registry, new)?;
        assert_ne!(first, second);
        checked(owner.published(second, registry, stamp(101)))?;
        let current = checked(IND.capture(registry, new.boot, stamp(102)))?;
        assert_eq!(current.ticket(), second);
        checked(owner.deliver(registry, &mut Some(current)))?;
        Ok(())
    })
}

#[test]
fn full_reset_can_retire_a_station_with_an_undelivered_event() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        checked(owner.published(ticket, registry, stamp(101)))?;
        let mut queued = Some(checked(IND.capture(registry, new.boot, stamp(102)))?);
        let mut boots = [None; platform::MAX_DEVICES];
        boots[0] = Some(old.boot);
        boots[2] = Some(new.boot);
        let reset = physical_fence(&boots)?;
        let proof = reset.quiesced().ok_or("complete fence")?;
        checked(registry.retire_link_after_reset(new.link, proof))?;
        assert!(owner.deliver(registry, &mut queued).is_err());
        assert_eq!(
            queued.as_ref().map(migration::CapturedEvent::ticket),
            Some(ticket)
        );
        checked(registry.retire_link_after_reset(old.link, proof))?;
        checked(registry.retire_station_quiesced(old.station))?;
        Ok(())
    })
}

#[test]
fn batched_completion_captures_only_the_original_matching_entry() -> Result<(), String> {
    with_links(|registry, old, new| {
        let mut owner = checked(Owner::new(registry, old))?;
        let ticket = begin(&mut owner, registry, new)?;
        checked(owner.published(ticket, registry, stamp(101)))?;
        let mut bytes = GOOD.to_vec();
        bytes[12] = 16;
        bytes.extend_from_slice(&[4, 0, 0xa6, 4, 0x34, 2, 16, 0xa8]);
        let mut results = Vec::new();
        completion(&bytes)?.capture(registry, OLD.vif, stamp(102), |event| {
            results.push(event);
        });
        let mut results = results.into_iter();
        let event = checked(results.next().ok_or("missing first entry")?)?;
        assert_eq!(event.ticket(), ticket);
        assert_eq!(event.ticket().station(), old.station);
        assert!(matches!(results.next(), Some(Err(Error::Identity))));
        assert!(results.next().is_none());
        checked(owner.deliver(registry, &mut Some(event)))?;
        assert_eq!(
            owner.status(ticket),
            Ok(Some(Status {
                mld: 17,
                code: 0,
                extension: 0x37,
            }))
        );
        Ok(())
    })
}
