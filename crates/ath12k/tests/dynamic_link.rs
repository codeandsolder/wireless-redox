// SPDX-License-Identifier: GPL-2.0-only
//! Independent wire vectors and simulated original-link ownership transitions.

use core::num::NonZeroU64;
use wireless_ath12k::{
    dynamic_link::{
        self, Activity, Binding, Countdown, Error, LinkInfo, MldAddress, Query, QuerySlot, Report,
    },
    transport::{BootIdentity, Radio, VifTarget},
    wmi::Message,
};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::{
    clock_correlation::CrossTime,
    link_reconfiguration::{Authority, Deadline, LinkState, Mld, Removal, Support},
    mlme::topology::{Address, LINK_COUNT, Link},
    telemetry::{Clock, Stamp},
};

type Test<T = ()> = Result<T, String>;
fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
const fn nz(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(n) => n,
        None => NonZeroU64::MIN,
    }
}
const CLOCK: Clock = Clock {
    domain: nz(40),
    hz: nz(1_000_000_000),
};
fn addr(n: u8) -> Test<Address> {
    Address::new([2, 0, 0, 0, 0, n]).ok_or_else(|| "address".into())
}
fn fixture(epoch: u64) -> Test<(Authority, [Binding; 2])> {
    let mld = Mld {
        device: nz(1),
        interface: nz(2),
        peer: nz(3),
        local: addr(1)?,
        remote: addr(2)?,
    };
    let mut links = [None; LINK_COUNT];
    for (number, channel) in [(0u8, 36), (1, 44)] {
        links[usize::from(number)] = Some(Link {
            lifetime: nz(epoch + u64::from(number)),
            local: addr(10 + number)?,
            peer: addr(30 + number)?,
            channel: Channel {
                band: Band::Ghz5,
                number: channel,
            },
        });
    }
    let a = checked(Authority::new(
        mld,
        Support {
            add: true,
            delete: true,
            timed: true,
        },
        CLOCK,
        &links,
    ))?;
    let bind = |number: u8| -> Test<Binding> {
        Ok(Binding {
            vif: VifTarget {
                radio: Radio {
                    boot: BootIdentity {
                        device: nz(1),
                        generation: nz(8),
                    },
                    firmware_pdev: u32::from(number),
                },
                vdev: u32::from(number) + 7,
                incarnation: nz(50 + u64::from(number)),
            },
            link: a.id(number).ok_or("link")?,
        })
    };
    let routes = [bind(0)?, bind(1)?];
    Ok((a, routes))
}
fn parse_countdown(bytes: &[u8]) -> Result<Countdown, Error> {
    Countdown::parse(Message::parse(bytes).map_err(|_| Error::Wire)?)
}
fn parse_report(bytes: &[u8]) -> Result<Report, Error> {
    Report::parse(Message::parse(bytes).map_err(|_| Error::Wire)?)
}

// Exact independent QSDK declaration + recovered firmware framing:
// 0x48004, TLVs 0x463/4 and 0x462/20, low words precede high words.
const COUNTDOWN: [u8; 36] = [
    4, 0x80, 4, 0, 4, 0, 0x63, 4, 8, 0, 0, 0, 20, 0, 0x62, 4, 3, 0, 0, 0, 0x78, 0x56, 0x34, 0x12,
    0xef, 0xcd, 0xab, 0x90, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55,
];
// 0x48006 event, TLV 0x48a/20, nested ARRAY_STRUCT(24),
// two 0x48b/8 entries. The channel numbers are 5180 and 5220 MHz.
const REPORT: [u8; 56] = [
    6, 0x80, 4, 0, 20, 0, 0x8a, 4, 0, 0, 0, 0, 7, 0, 0, 0, 2, 0, 0, 0, 0, 2, 0, 0, 9, 0, 0, 0, 24,
    0, 0x12, 0, 8, 0, 0x8b, 4, 7, 0, 1, 0, 0x3c, 0x14, 0, 0, 8, 0, 0x8b, 4, 8, 1, 0, 0, 0x64, 0x14,
    0, 0,
];

#[test]
fn command_preserves_full_extension_ie_and_zero_padding() -> Test {
    let (a, routes) = fixture(100)?;
    // Local MLD, exact link 1 local MAC, removal timer 3.
    let ie = [
        255, 23, 107, 0x12, 0, 7, 2, 0, 0, 0, 0, 1, 0, 11, 0x61, 0, 9, 2, 0, 0, 0, 0, 11, 3, 0,
    ];
    let expected = [
        6, 0x80, 4, 0, 8, 0, 0x64, 4, 8, 0, 0, 0, 25, 0, 0, 0, 28, 0, 17, 0,
    ];
    let mut out = [0xaa; 64];
    let n = checked(dynamic_link::encode_removal(&a, routes[1], &ie, &mut out))?;
    assert_eq!(n, 48);
    assert_eq!(&out[..20], &expected);
    assert_eq!(&out[20..45], &ie);
    assert_eq!(&out[45..48], &[0; 3]);
    assert_eq!(&out[48..], &[0xaa; 16]);
    for n in 0..ie.len() {
        let mut guard = [0xaa; 64];
        assert!(dynamic_link::encode_removal(&a, routes[1], &ie[..n], &mut guard).is_err());
        assert_eq!(guard, [0xaa; 64]);
    }
    for (offset, bad) in [
        (0, 0),
        (2, 106),
        (3, 3),
        (11, 2),
        (12, 1),
        (14, 0x60),
        (22, 10),
        (16, 8),
    ] {
        let mut malformed = ie;
        malformed[offset] = bad;
        let mut guard = [0xaa; 64];
        assert_eq!(
            dynamic_link::encode_removal(&a, routes[1], &malformed, &mut guard),
            Err(Error::Wire)
        );
        assert_eq!(guard, [0xaa; 64]);
    }
    assert_eq!(
        dynamic_link::encode_removal(&a, routes[0], &ie, &mut out),
        Err(Error::Wire)
    );
    let mut short = [0xaa; 47];
    assert_eq!(
        dynamic_link::encode_removal(&a, routes[1], &ie, &mut short),
        Err(Error::Geometry)
    );
    assert_eq!(short, [0xaa; 47]);
    // Optional MLD, MAC and timer may be absent.
    let minimal = [255, 9, 107, 2, 0, 1, 0, 3, 1, 0, 1];
    let n = checked(dynamic_link::encode_removal(
        &a, routes[1], &minimal, &mut out,
    ))?;
    assert_eq!(n, 32);
    assert_eq!(&out[20..31], &minimal);
    assert_eq!(out[31], 0);
    Ok(())
}

#[test]
fn countdown_is_bound_to_retained_link_but_never_a_fence() -> Test {
    let (mut a, routes) = fixture(100)?;
    let c = checked(parse_countdown(&COUNTDOWN))?;
    assert_eq!(c.count, 3);
    assert_eq!(c.qtimer, 0x90ab_cdef_1234_5678);
    assert_eq!(c.tsf, 0x5566_7788_1122_3344);
    let notice = checked(c.notice(routes[1], routes[1], &a))?;
    assert_eq!(notice.id, routes[1].link);
    assert_eq!(notice.count, 3);
    assert_eq!(c.notice(routes[1], routes[0], &a), Err(Error::Identity));
    for n in 0..COUNTDOWN.len() {
        assert!(parse_countdown(&COUNTDOWN[..n]).is_err());
    }
    for (offset, bad) in [(0, 6), (6, 0x62), (14, 0x63), (18, 1), (9, 1)] {
        let mut bytes = COUNTDOWN;
        bytes[offset] = bad;
        assert_eq!(parse_countdown(&bytes), Err(Error::Wire));
    }
    let mut zero = COUNTDOWN;
    zero[16] = 0;
    assert_eq!(
        checked(checked(parse_countdown(&zero))?.notice(routes[1], routes[1], &a))?.count,
        0
    );
    assert_eq!(a.live_mask(), 3);
    assert_eq!(
        a.retire(notice.id),
        Err(wireless_mac80211::link_reconfiguration::Error::State)
    );
    // Only the shared authority may advance a separately qualified deadline.
    let now = |ticks| {
        CrossTime::point(Stamp {
            clock: CLOCK,
            ticks,
        })
    };
    let mut plan = [None; LINK_COUNT];
    plan[1] = Some(Removal {
        id: notice.id,
        deadline: checked(Deadline::new(now(20)))?,
    });
    assert_eq!(checked(a.announce(a.mld(), nz(1), &plan, now(10), 3))?, 0);
    assert_eq!(checked(a.advance(now(20), 3))?, 2);
    assert_eq!(a.live_mask(), 1);
    assert_eq!(
        a.view(notice.id).ok_or("retained")?.1,
        LinkState::Retiring {
            fenced: false,
            absent: false
        }
    );
    // Another firmware event cannot act as either retirement receipt.
    checked(c.notice(routes[1], routes[1], &a))?;
    assert!(a.retire(notice.id).is_err());
    checked(a.fenced(notice.id))?;
    assert!(a.retire(notice.id).is_err());
    checked(a.hardware_absent(notice.id))?;
    checked(a.retire(notice.id))?;
    assert_eq!(c.notice(routes[1], routes[1], &a), Err(Error::Identity));
    Ok(())
}

#[test]
fn query_and_report_use_distinct_directional_wire_contracts() -> Test {
    let (a, routes) = fixture(100)?;
    let q = Query {
        binding: routes[0],
        address: MldAddress::Peer,
    };
    let mut out = [0xaa; 24];
    assert_eq!(checked(q.encode(&a, &mut out))?, 20);
    assert_eq!(
        &out[..20],
        &[
            8, 0x80, 4, 0, 12, 0, 0x89, 4, 7, 0, 0, 0, 2, 0, 0, 0, 0, 2, 0, 0
        ]
    );
    assert_eq!(&out[20..], &[0xaa; 4]);
    let report = checked(parse_report(&REPORT))?;
    assert_eq!(report.status, 0);
    assert_eq!(report.hw_mode, 9);
    assert_eq!(
        report.link(0),
        Some(LinkInfo {
            vdev: 7,
            number: 0,
            activity: Activity::Active,
            frequency_mhz: 5180
        })
    );
    assert_eq!(
        report.link(1),
        Some(LinkInfo {
            vdev: 8,
            number: 1,
            activity: Activity::Inactive,
            frequency_mhz: 5220
        })
    );
    assert_eq!(report.link(2), None);
    assert_eq!(report.link(15), None);
    for n in 0..REPORT.len() {
        assert!(parse_report(&REPORT[..n]).is_err());
    }
    for (offset, bad) in [
        (0, 8),
        (6, 0x89),
        (12, 8),
        (13, 1),
        (16, 1),
        (30, 19),
        (34, 0x8a),
        (37, 15),
        (38, 4),
        (49, 0),
    ] {
        let mut bytes = REPORT;
        bytes[offset] = bad;
        if offset == 12 {
            // Different VDEV is structurally valid but not a query match.
            assert_eq!(checked(parse_report(&bytes))?.vdev, 8);
        } else {
            assert_eq!(parse_report(&bytes), Err(Error::Wire), "offset {offset}");
        }
    }
    let mut future = REPORT;
    future[38] = 3;
    assert_eq!(
        checked(parse_report(&future))?
            .link(0)
            .ok_or("link")?
            .activity,
        Activity::Unknown(3)
    );
    for status in 1..=4 {
        let mut error = REPORT;
        error[8] = status;
        error[28] = 0;
        assert_eq!(checked(parse_report(&error[..32]))?.link(0), None);
        assert_eq!(
            checked(parse_report(&error[..28]))?.status,
            u32::from(status)
        );
    }
    Ok(())
}

#[test]
fn query_completion_cannot_be_rebound_or_reused_without_ingress_fence() -> Test {
    let (a, routes) = fixture(100)?;
    let (replacement, newer) = fixture(200)?;
    let query = Query {
        binding: routes[0],
        address: MldAddress::Peer,
    };
    let mut slot = QuerySlot::new(routes[0].vif.radio);
    let mut out = [0xaa; 20];
    assert_eq!(
        slot.begin(query, &routes[..0], &a, &mut out),
        Err(Error::Identity)
    );
    assert_eq!(
        slot.begin(query, &routes, &replacement, &mut out),
        Err(Error::Identity)
    );
    let duplicates = [routes[0], routes[0]];
    assert_eq!(
        slot.begin(query, &duplicates, &a, &mut out),
        Err(Error::Identity)
    );
    assert_eq!(out, [0xaa; 20]);
    let ticket = checked(slot.begin(query, &routes, &a, &mut out))?.ticket;
    assert_eq!(slot.begin(query, &routes, &a, &mut out), Err(Error::Busy));
    let r = checked(parse_report(&REPORT))?;
    assert!(matches!(slot.complete(routes[0], &a, r), Err(Error::State)));
    checked(slot.validate_publication(ticket, routes[0], &a))?;
    checked(slot.published(ticket))?;
    let mut foreign = routes[0];
    foreign.vif.radio.boot.generation = nz(9);
    assert!(matches!(
        slot.complete(foreign, &a, r),
        Err(Error::Identity)
    ));
    assert!(matches!(
        slot.complete(newer[0], &replacement, r),
        Err(Error::Identity)
    ));
    let mut wrong_mld = REPORT;
    wrong_mld[21] = 1;
    assert!(matches!(
        slot.complete(routes[0], &a, checked(parse_report(&wrong_mld))?),
        Err(Error::Identity)
    ));
    let completed = checked(slot.complete(routes[0], &a, r))?;
    assert_eq!(completed.report(), &r);
    assert_eq!(checked(completed.observe(routes[1], &a))?, r.link(1));
    let mut reused = routes[1];
    reused.vif.incarnation = nz(99);
    assert_eq!(completed.observe(reused, &a), Err(Error::Identity));
    assert_eq!(
        completed.observe(newer[1], &replacement),
        Err(Error::Identity)
    );
    assert_eq!(a.live_mask(), 3);
    assert!(matches!(slot.complete(routes[0], &a, r), Err(Error::State)));
    assert_eq!(slot.begin(query, &routes, &a, &mut out), Err(Error::Busy));
    checked(slot.ingress_fenced(ticket))?;
    let ticket = checked(slot.begin(query, &routes, &a, &mut out))?.ticket;
    checked(slot.abandon(ticket))?;
    assert_eq!(slot.begin(query, &routes, &a, &mut out), Err(Error::Busy));
    assert!(matches!(slot.complete(routes[0], &a, r), Err(Error::State)));
    checked(slot.ingress_fenced(ticket))?;
    let ticket = checked(slot.begin(query, &routes, &a, &mut out))?.ticket;
    checked(slot.validate_publication(ticket, routes[0], &a))?;
    checked(slot.published(ticket))?;
    let mut failure = REPORT;
    failure[8] = 3;
    let failed = checked(slot.complete(routes[0], &a, checked(parse_report(&failure[..28]))?))?;
    assert_eq!(failed.report().status, 3);
    assert_eq!(checked(failed.observe(routes[0], &a))?, None);
    assert_eq!(a.live_mask(), 3);
    Ok(())
}

#[test]
fn only_original_published_query_can_consume_response_and_retire() -> Test {
    let (a, routes) = fixture(100)?;
    let q = Query {
        binding: routes[0],
        address: MldAddress::Peer,
    };
    let other = Query {
        binding: routes[1],
        address: MldAddress::Peer,
    };
    let mut slot = QuerySlot::new(routes[0].vif.radio);
    let mut out = [0xaa; 20];
    assert_eq!(
        slot.begin(other, &routes, &a, &mut out),
        Err(Error::Identity)
    );
    assert_eq!(out, [0xaa; 20]);

    let first = checked(slot.begin(q, &routes, &a, &mut out))?;
    assert_eq!(first.bytes, 20);
    assert_eq!(first.ticket.query(), q);
    let r = checked(parse_report(&REPORT))?;
    assert!(matches!(slot.complete(routes[0], &a, r), Err(Error::State)));
    assert_eq!(slot.ingress_fenced(first.ticket), Err(Error::State));
    checked(slot.cancel_unpublished(first.ticket))?;

    let second = checked(slot.begin(q, &routes, &a, &mut out))?.ticket;
    assert_ne!(first.ticket, second);
    assert_eq!(slot.published(first.ticket), Err(Error::State));
    assert_eq!(slot.cancel_unpublished(first.ticket), Err(Error::State));
    assert_eq!(slot.abandon(first.ticket), Err(Error::State));
    assert_eq!(
        slot.validate_publication(second, routes[1], &a),
        Err(Error::Identity)
    );
    let mut replaced = routes[0];
    replaced.vif.incarnation = nz(90);
    assert_eq!(
        slot.validate_publication(second, replaced, &a),
        Err(Error::Identity)
    );
    checked(slot.validate_publication(second, routes[0], &a))?;
    checked(slot.published(second))?;
    assert_eq!(slot.cancel_unpublished(second), Err(Error::State));
    assert_eq!(slot.published(second), Err(Error::State));
    let completed = checked(slot.complete(routes[0], &a, r))?;
    assert_eq!(completed.ticket(), second);
    assert_eq!(slot.ingress_fenced(first.ticket), Err(Error::State));
    assert_eq!(slot.begin(q, &routes, &a, &mut out), Err(Error::Busy));
    checked(slot.ingress_fenced(second))?;

    // Ambiguous doorbell failure is not proof of non-publication.
    let third = checked(slot.begin(q, &routes, &a, &mut out))?.ticket;
    checked(slot.abandon(third))?;
    assert_eq!(slot.cancel_unpublished(third), Err(Error::State));
    assert!(matches!(slot.complete(routes[0], &a, r), Err(Error::State)));
    assert_eq!(slot.ingress_fenced(second), Err(Error::State));
    checked(slot.ingress_fenced(third))?;
    let fourth = checked(slot.begin(q, &routes, &a, &mut out))?.ticket;
    checked(slot.cancel_unpublished(fourth))?;
    Ok(())
}

#[test]
fn asynchronous_query_retains_original_routes_across_inventory_updates() -> Test {
    let (a, original) = fixture(100)?;
    let q = Query {
        binding: original[0],
        address: MldAddress::Peer,
    };
    let mut slot = QuerySlot::new(original[0].vif.radio);
    let mut out = [0xaa; 20];
    let mut inventory = original;
    // Two IEEE links must not resolve to one identical VIF incarnation.
    inventory[1].vif = original[0].vif;
    assert_eq!(
        slot.begin(q, &inventory, &a, &mut out),
        Err(Error::Identity)
    );
    assert_eq!(out, [0xaa; 20]);

    inventory = original;
    let ticket = checked(slot.begin(q, &inventory, &a, &mut out))?.ticket;
    checked(slot.validate_publication(ticket, inventory[0], &a))?;
    checked(slot.published(ticket))?;
    // The owner can refresh/reuse its scratch inventory while firmware is
    // responding; the pending query must still name the original routes.
    inventory[1].vif.incarnation = nz(99);
    let r = checked(parse_report(&REPORT))?;
    let completed = checked(slot.complete(inventory[0], &a, r))?;
    assert_eq!(completed.observe(inventory[1], &a), Err(Error::Identity));
    assert_eq!(checked(completed.observe(original[1], &a))?, r.link(1));

    checked(slot.ingress_fenced(ticket))?;
    let ticket = checked(slot.begin(q, &inventory, &a, &mut out))?.ticket;
    checked(slot.validate_publication(ticket, inventory[0], &a))?;
    checked(slot.published(ticket))?;
    let completed = checked(slot.complete(inventory[0], &a, r))?;
    assert_eq!(completed.observe(original[1], &a), Err(Error::Identity));
    assert_eq!(checked(completed.observe(inventory[1], &a))?, r.link(1));
    Ok(())
}

#[test]
fn query_can_correlate_reused_numeric_vdev_across_distinct_radios() -> Test {
    let (a, mut routes) = fixture(100)?;
    routes[1].vif.vdev = routes[0].vif.vdev;
    let q = Query {
        binding: routes[0],
        address: MldAddress::Peer,
    };
    let mut slot = QuerySlot::new(routes[0].vif.radio);
    let mut out = [0; 20];
    let ticket = checked(slot.begin(q, &routes, &a, &mut out))?.ticket;
    checked(slot.validate_publication(ticket, routes[0], &a))?;
    checked(slot.published(ticket))?;
    let mut bytes = REPORT;
    bytes[48] = 7; // second entry uses the same numeric VDEV
    let r = checked(parse_report(&bytes))?;
    let completed = checked(slot.complete(routes[0], &a, r))?;
    assert_eq!(checked(completed.observe(routes[0], &a))?, r.link(0));
    assert_eq!(checked(completed.observe(routes[1], &a))?, r.link(1));
    let mut wrong = routes[1];
    wrong.vif.radio = routes[0].vif.radio;
    assert_eq!(completed.observe(wrong, &a), Err(Error::Identity));
    Ok(())
}

#[test]
fn empty_and_extended_reports_are_not_synthetic_hardware_state() -> Test {
    let (a, routes) = fixture(100)?;
    let q = Query {
        binding: routes[0],
        address: MldAddress::Peer,
    };
    let mut slot = QuerySlot::new(routes[0].vif.radio);
    let mut empty = REPORT[..32].to_vec();
    empty[28..32].fill(0);
    let r = checked(parse_report(&empty))?;
    assert_eq!(r.status, 0);
    let mut out = [0; 20];
    let ticket = checked(slot.begin(q, &routes, &a, &mut out))?.ticket;
    checked(slot.validate_publication(ticket, routes[0], &a))?;
    checked(slot.published(ticket))?;
    let completed = checked(slot.complete(routes[0], &a, r))?;
    assert_eq!(checked(completed.observe(routes[0], &a))?, None);
    assert_eq!(checked(completed.observe(routes[1], &a))?, None);
    assert_eq!(a.live_mask(), 3);
    empty[30] = 0x12;
    assert_eq!(checked(parse_report(&empty))?, r);
    empty[30] = 0x13;
    assert_eq!(parse_report(&empty), Err(Error::Wire));
    // The full representable IEEE link set is accepted without requiring
    // equal VDEV numbers on distinct radio/firmware owners to be globally unique.
    let mut full = REPORT[..32].to_vec();
    full[28..30].copy_from_slice(&180u16.to_le_bytes());
    for id in 0..15u8 {
        full.extend([8, 0, 0x8b, 4, 7, id, 1, 0, 0x3c, 0x14, 0, 0]);
    }
    let full = checked(parse_report(&full))?;
    for id in 0..15u8 {
        assert_eq!(full.link(id).ok_or("link")?.number, id);
    }
    Ok(())
}

#[test]
fn known_common_fields_are_preserved_and_wrong_local_identity_rejected() -> Test {
    let (a, routes) = fixture(100)?;
    // EML, MLD capabilities and extended MLD capabilities are defined
    // common-info fields, skipped by the stock parser through its length.
    let ie = [
        255, 15, 107, 0xe2, 0, 7, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0, 3, 1, 0, 1,
    ];
    let mut out = [0; 40];
    assert_eq!(
        checked(dynamic_link::encode_removal(&a, routes[1], &ie, &mut out))?,
        40
    );
    assert_eq!(&out[20..37], &ie);
    let (replacement, _) = fixture(200)?;
    assert_eq!(
        dynamic_link::encode_removal(&replacement, routes[1], &ie, &mut out),
        Err(Error::Identity)
    );
    Ok(())
}

// WMI management RX framing with unrelated typed and empty arrays,
// 0x461/4 entries: VDEV, hardware link, little-endian TBTT count.
const MGMT: [u8; 44] = [
    1, 0x70, 0, 0, 8, 0, 0x12, 0, 4, 0, 0x60, 4, 9, 8, 7, 6, 16, 0, 0x12, 0, 4, 0, 0x61, 4, 7, 41,
    5, 0, 4, 0, 0x61, 4, 8, 93, 0, 0, 0, 0, 0x12, 0, 0, 0, 0x11, 0,
];

#[test]
fn management_metadata_uses_hardware_link_not_ieee_link() -> Test {
    use dynamic_link::{HardwareBinding, MgmtCountdown, MgmtCountdowns};

    let (a, routes) = fixture(100)?;
    let records = checked(MgmtCountdowns::parse(checked(Message::parse(&MGMT))?))?;
    assert_eq!(
        records.entries().collect::<Vec<_>>(),
        [
            MgmtCountdown {
                vdev: 7,
                hardware_link: 41,
                count: 5
            },
            MgmtCountdown {
                vdev: 8,
                hardware_link: 93,
                count: 0
            },
        ]
    );
    let binding = HardwareBinding {
        binding: routes[1],
        hardware_link: 93,
    };
    let notice = checked(records.notice(binding, binding, &a))?.ok_or("notice missing")?;
    assert_eq!(notice.id, routes[1].link);
    assert_eq!(notice.count, 0);
    let ieee_as_hardware = HardwareBinding {
        hardware_link: 1,
        ..binding
    };
    assert_eq!(
        records.notice(ieee_as_hardware, ieee_as_hardware, &a),
        Ok(None)
    );
    assert_eq!(
        records.notice(binding, ieee_as_hardware, &a),
        Err(Error::Identity)
    );
    let (replacement, _) = fixture(200)?;
    assert_eq!(
        records.notice(binding, binding, &replacement),
        Err(Error::Identity)
    );
    let mut stale = binding;
    stale.binding.vif.incarnation = nz(999);
    assert_eq!(records.notice(binding, stale, &a), Err(Error::Identity));
    Ok(())
}

#[test]
fn management_metadata_rejects_malformed_and_ambiguous_records() -> Test {
    use dynamic_link::{HardwareBinding, MgmtCountdowns};

    fn parse(bytes: &[u8]) -> Result<MgmtCountdowns<'_>, Error> {
        MgmtCountdowns::parse(Message::parse(bytes).map_err(|_| Error::Wire)?)
    }
    let (a, routes) = fixture(100)?;
    let binding = HardwareBinding {
        binding: routes[0],
        hardware_link: 41,
    };
    let empty = checked(parse(&MGMT[..16]))?;
    assert_eq!(empty.entries().count(), 0);
    assert_eq!(empty.notice(binding, binding, &a), Ok(None));
    for n in 17..36 {
        assert!(parse(&MGMT[..n]).is_err());
    }
    let mut bad = MGMT;
    bad[30] = 0x60;
    assert!(parse(&bad).is_err());
    bad = MGMT;
    bad[0] = 2;
    assert!(parse(&bad).is_err());
    bad = MGMT;
    bad[20] = 3;
    assert!(parse(&bad).is_err());
    bad = MGMT;
    bad[32] = 7;
    bad[33] = 41;
    let duplicate = checked(parse(&bad))?;
    assert_eq!(duplicate.notice(binding, binding, &a), Err(Error::Wire));
    let mut repeated = MGMT.to_vec();
    repeated.extend_from_slice(&MGMT[16..36]);
    assert!(parse(&repeated).is_err());
    Ok(())
}
