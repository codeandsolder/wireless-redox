// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    transport::{BootIdentity, Radio, VifTarget},
    twt_dialog::*,
    wmi::{Message, Services},
};
use wireless_mac80211::{
    telemetry::{Clock, Scope, Stamp},
    twt::{
        Action, Agreement, Announcement, Applied, Authority, Completion, Features, Flow, Key,
        Owner, Recurrence, Schedule, Slot, State,
    },
};

type TestResult<T = ()> = Result<T, String>;
fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> TestResult<T> {
    r.map_err(|e| format!("{e:?}"))
}
const fn nz(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(v) => v,
        None => NonZeroU64::MIN,
    }
}
const RADIO: Radio = Radio {
    boot: BootIdentity {
        device: nz(11),
        generation: nz(12),
    },
    firmware_pdev: 2,
};
const VIF: VifTarget = VifTarget {
    radio: RADIO,
    vdev: 7,
    incarnation: nz(13),
};
const MAC: [u8; 6] = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
const START: u64 = 0x1234_5678_9abc_def0;
const TSF: Clock = Clock {
    domain: nz(1),
    hz: nz(1_000_000),
};
const HOST: Clock = Clock {
    domain: nz(2),
    hz: nz(1_000_000_000),
};
const SUPPORT: Features = Features::INDIVIDUAL
    .union(Features::IMPLICIT)
    .union(Features::ANNOUNCED)
    .union(Features::FIRMWARE)
    .union(Features::TERMINATE)
    .union(Features::PAUSE)
    .union(Features::RESUME)
    .union(Features::NUDGE);
fn address() -> TestResult<Address> {
    checked(Address::new(7, MAC, 42))
}
fn interval() -> TestResult<Interval> {
    checked(Interval::new(
        NonZeroU32::new(4096).ok_or("interval")?,
        NonZeroU16::new(16).ok_or("mantissa")?,
    ))
}
fn setup() -> TestResult<Setup> {
    Ok(Setup {
        interval: interval()?,
        duration_us: NonZeroU32::new(512).ok_or("duration")?,
        offset_us: 0,
        flags: 1,
        persistence: 0,
        recommendation: 0,
        interval_tolerance: [0; 2],
        duration_tolerance: [0; 2],
        start_tsf: START,
        announce_timeout_us: 0,
        link_bitmap: 0,
        restricted_tids: [0; 2],
    })
}
fn bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}
fn command(request: Request, expected: &[u32]) -> TestResult {
    let expected = bytes(expected);
    let mut out = [0xa5; 128];
    for short in 0..expected.len() {
        assert_eq!(
            request.write(address()?, &mut out[..short]),
            Err(Error::Buffer)
        );
        assert_eq!(out, [0xa5; 128]);
    }
    assert_eq!(
        checked(request.write(address()?, &mut out))?,
        expected.len()
    );
    assert_eq!(&out[..expected.len()], expected);
    assert!(out[expected.len()..].iter().all(|&b| b == 0xa5));
    Ok(())
}

#[test]
fn vendor_command_fixtures() -> TestResult {
    let mut config = setup()?;
    config.offset_us = 0x1122_3344;
    config.flags = 0x301;
    config.persistence = 3;
    config.recommendation = 2;
    config.interval_tolerance = [2048, 8192];
    config.duration_tolerance = [256, 768];
    config.announce_timeout_us = 77;
    config.link_bitmap = 5;
    config.restricted_tids = [0x12, 0x24];
    command(
        Request::Add(config),
        &[
            0x3e003,
            0x02d7_0054,
            7,
            0x3322_1102,
            0x5544,
            42,
            4096,
            16,
            512,
            0x1122_3344,
            0x301,
            3,
            2,
            2048,
            8192,
            256,
            768,
            0x9abc_def0,
            0x1234_5678,
            77,
            5,
            0x12,
            0x24,
        ],
    )?;
    command(
        Request::Delete {
            persistence: 8,
            broadcast: true,
        },
        &[0x3e004, 0x02d8_0018, 7, 0x3322_1102, 0x5544, 42, 8, 1],
    )?;
    command(
        Request::Pause,
        &[0x3e005, 0x02d9_0010, 7, 0x3322_1102, 0x5544, 42],
    )?;
    command(
        Request::Resume {
            offset_us: 12345,
            size: NextTwtSize::Bits48,
        },
        &[0x3e006, 0x02da_0018, 7, 0x3322_1102, 0x5544, 42, 12345, 2],
    )?;
    command(
        Request::Invite([1, 2]),
        &[0x3e007, 0x032b_0018, 7, 0x3322_1102, 0x5544, 42, 1, 2],
    )?;
    command(
        Request::Remove([4, 8]),
        &[0x3e008, 0x032c_0018, 7, 0x3322_1102, 0x5544, 42, 4, 8],
    )?;
    command(
        Request::Nudge {
            suspend_ms: 99,
            size: NextTwtSize::Bits64,
            offset_us: -12,
        },
        &[
            0x3e009,
            0x03ac_001c,
            7,
            0x3322_1102,
            0x5544,
            42,
            99,
            3,
            0xffff_fff4,
        ],
    )?;
    Ok(())
}

#[test]
fn radio_command_fixtures() -> TestResult {
    let enable = Enable {
        congestion_timer_ms: 10,
        slot_us: NonZeroU32::new(20).ok_or("slot")?,
        congestion: [30, 40, 50],
        interference: [60, 70],
        station_thresholds: [80, 90],
        multicast_slots: 100,
        minimum_slots: 110,
        maximum_stations: 120,
        intervals_ms: [130, 140, 150],
        flags: 0x160,
    };
    let mut out = [0xa5; 128];
    assert_eq!(checked(enable.write(RADIO, &mut out))?, 80);
    assert_eq!(
        &out[..80],
        bytes(&[
            0x3e001,
            0x02d5_0048,
            2,
            10,
            0,
            20,
            30,
            40,
            50,
            60,
            70,
            80,
            90,
            100,
            110,
            120,
            130,
            140,
            150,
            0x160
        ])
    );
    assert_eq!(checked(disable(RADIO, 0x10, 3, &mut out))?, 20);
    assert_eq!(&out[..20], bytes(&[0x3e002, 0x02d6_000c, 2, 0x10, 3]));
    Ok(())
}

#[test]
fn invalid_command_fields_do_not_write() -> TestResult {
    let mut out = [0xa5; 128];
    let mut invalid = setup()?;
    invalid.duration_us = NonZeroU32::new(257).ok_or("duration")?;
    assert_eq!(
        Request::Add(invalid).write(address()?, &mut out),
        Err(Error::Invalid)
    );
    invalid = setup()?;
    invalid.interval_tolerance = [8192, 4096];
    assert_eq!(
        Request::Add(invalid).write(address()?, &mut out),
        Err(Error::Invalid)
    );
    assert_eq!(out, [0xa5; 128]);
    assert_eq!(
        Interval::new(
            NonZeroU32::new(120).ok_or("interval")?,
            NonZeroU16::new(10).ok_or("mantissa")?
        ),
        Err(Error::Invalid)
    );
    assert_eq!(Address::new(7, MAC, 255), Err(Error::Invalid));
    Ok(())
}

const ADD: &[u32] = &[
    0x3e003,
    0x02dd_0014,
    7,
    0x3322_1102,
    0x5544,
    42,
    0,
    0x0012_001c,
    0x039c_0018,
    4,
    512,
    4096,
    0,
    0x9abc_def0,
    0x1234_5678,
];
#[test]
fn completion_records_and_malformed_events() -> TestResult {
    let raw = bytes(ADD);
    let event = checked(Event::parse(&raw))?;
    assert_eq!(event.operation(), Operation::Add);
    assert_eq!(event.target(), EventTarget::Dialog(address()?));
    assert_eq!(event.status(), 0);
    assert_eq!(
        event.parameters().collect::<Vec<_>>(),
        [Parameters {
            flags: 4,
            duration_us: 512,
            interval_us: 4096,
            offset_us: 0,
            start_tsf: START
        }]
    );
    for short in 0..28 {
        assert!(Event::parse(&raw[..short]).is_err());
    }
    for short in 29..raw.len() {
        assert!(Event::parse(&raw[..short]).is_err());
    }
    assert_eq!(checked(Event::parse(&raw[..28]))?.parameters().count(), 0);
    let mut duplicate = raw.clone();
    duplicate.extend_from_slice(&raw[4..28]);
    assert_eq!(Event::parse(&duplicate), Err(Error::Event));
    let mut malformed = raw.clone();
    malformed[34] = 0;
    assert_eq!(Event::parse(&malformed), Err(Error::Event));
    let nudge = bytes(&[
        0x3e00a,
        0x03ad_001c,
        7,
        0x3322_1102,
        0x5544,
        42,
        0,
        0x7654_3210,
        0xfedc_ba98,
    ]);
    assert_eq!(
        checked(Event::parse(&nudge))?.next_tsf(),
        Some(0xfedc_ba98_7654_3210)
    );
    let stats = bytes(&[0x3e009, 0x03ad_001c, 7, 0x3322_1102, 0x5544, 42, 0, 0, 0]);
    assert_eq!(Event::parse(&stats), Err(Error::Event));
    let radio = bytes(&[0x3e001, 0x02db_0008, 2, 5]);
    assert_eq!(
        checked(Event::parse(&radio))?.target(),
        EventTarget::Radio(2)
    );
    assert_eq!(checked(Event::parse(&radio))?.status(), 5);
    Ok(())
}
const fn stamp(clock: Clock, ticks: u64) -> Stamp {
    Stamp { clock, ticks }
}
fn agreement(start: u64) -> TestResult<Agreement> {
    Ok(Agreement {
        schedule: checked(Schedule::new(
            stamp(TSF, start),
            nz(4096),
            nz(512),
            Recurrence::Implicit,
        ))?,
        owner: Owner::Firmware,
        announcement: Announcement::Announced,
        triggered: false,
        protected: false,
    })
}

#[test]
fn shared_authority_requires_actual_correlated_negotiation() -> TestResult {
    let scope = Scope {
        device: nz(11),
        radio: nz(12),
        interface: Some(nz(13)),
        link: Some(nz(14)),
        peer: Some(nz(15)),
    };
    let key = checked(Key::new(scope, Flow::Individual(3)))?;
    let binding = checked(Binding::new(VIF, scope, address()?))?;
    let mut authority = checked(Authority::new(nz(3), HOST, [Slot::EMPTY; 2]))?;
    let pending =
        checked(authority.setup(key, agreement(START)?, SUPPORT, stamp(HOST, 0), nz(100)))?;
    let id = pending.ticket.id();
    let mut lane = Lane::new(RADIO);
    checked(lane.reserve(&authority, binding, pending, Request::Add(setup()?)))?;
    let mut out = [0; 128];
    assert_eq!(checked(lane.write(pending.ticket, &mut out))?, 92);
    let raw = bytes(ADD);
    let event = checked(Event::parse(&raw))?;
    assert_eq!(
        lane.complete(&mut authority, RADIO, event, Evidence::EventOnly),
        Err(Error::State)
    );
    checked(lane.publish(pending.ticket))?;
    let foreign = Radio {
        boot: BootIdentity {
            generation: nz(99),
            ..RADIO.boot
        },
        ..RADIO
    };
    assert_eq!(
        lane.complete(&mut authority, foreign, event, Evidence::EventOnly),
        Err(Error::Foreign)
    );
    assert_eq!(
        checked(lane.complete(&mut authority, RADIO, event, Evidence::EventOnly))?,
        Completion::Unknown
    );
    assert_eq!(
        authority.view(id).ok_or("agreement")?.state,
        State::Negotiating
    );
    assert!(
        authority
            .view(id)
            .ok_or("agreement")?
            .pending
            .ok_or("pending")?
            .uncertain
    );
    let wrong = Applied::Setup {
        flow: Flow::Individual(5),
        agreement: agreement(START + 1)?,
    };
    assert_eq!(
        lane.complete(&mut authority, RADIO, event, Evidence::Applied(wrong)),
        Err(Error::Evidence)
    );
    let actual = Applied::Setup {
        flow: Flow::Individual(5),
        agreement: agreement(START)?,
    };
    assert_eq!(
        checked(lane.complete(&mut authority, RADIO, event, Evidence::Applied(actual)))?,
        Completion::Applied(actual)
    );
    let view = authority.view(id).ok_or("installed")?;
    assert_eq!(view.key.flow(), Flow::Individual(5));
    assert_eq!(view.state, State::Active);

    verify_lifecycle(&mut authority, &mut lane, binding, id, event)
}

fn verify_lifecycle(
    authority: &mut Authority<[Slot; 2]>,
    lane: &mut Lane,
    binding: Binding,
    id: wireless_mac80211::twt::Id,
    event: Event<'_>,
) -> TestResult {
    let pause = checked(authority.begin(id, Action::Pause, stamp(HOST, 1), nz(100)))?;
    checked(lane.reserve(authority, binding, pause, Request::Pause))?;
    checked(lane.publish(pause.ticket))?;
    checked(lane.uncertain(authority, pause.ticket))?;
    assert_eq!(
        lane.complete(authority, RADIO, event, Evidence::EventOnly),
        Err(Error::Foreign)
    );
    let raw = bytes(&[0x3e005, 0x02df_0014, 7, 0x3322_1102, 0x5544, 42, 0]);
    assert_eq!(
        checked(lane.complete(
            authority,
            RADIO,
            checked(Event::parse(&raw))?,
            Evidence::EventOnly
        ))?,
        Completion::Applied(Applied::Paused)
    );
    assert_eq!(authority.view(id).ok_or("paused")?.state, State::Paused);
    let resume = checked(authority.begin(
        id,
        Action::Resume(stamp(TSF, START + 4096)),
        stamp(HOST, 2),
        nz(100),
    ))?;
    checked(lane.reserve(
        authority,
        binding,
        resume,
        Request::Resume {
            offset_us: 4096,
            size: NextTwtSize::Bits64,
        },
    ))?;
    checked(lane.publish(resume.ticket))?;
    let raw = bytes(&[0x3e006, 0x02e0_0014, 7, 0x3322_1102, 0x5544, 42, 0]);
    let event = checked(Event::parse(&raw))?;
    assert_eq!(
        checked(lane.complete(authority, RADIO, event, Evidence::EventOnly))?,
        Completion::Unknown
    );
    let actual = Applied::Resumed(stamp(TSF, START + 4096));
    assert_eq!(
        checked(lane.complete(authority, RADIO, event, Evidence::Applied(actual)))?,
        Completion::Applied(actual)
    );
    assert_eq!(
        authority
            .view(id)
            .ok_or("resumed")?
            .agreement
            .schedule
            .start()
            .ticks,
        START + 4096
    );

    let delete = checked(authority.begin(id, Action::Terminate, stamp(HOST, 3), nz(100)))?;
    checked(lane.reserve(
        authority,
        binding,
        delete,
        Request::Delete {
            persistence: 0,
            broadcast: false,
        },
    ))?;
    checked(lane.publish(delete.ticket))?;
    let raw = bytes(&[0x3e004, 0x02de_0014, 7, 0x3322_1102, 0x5544, 42, 7]);
    assert_eq!(
        checked(lane.complete(
            authority,
            RADIO,
            checked(Event::parse(&raw))?,
            Evidence::EventOnly
        ))?,
        Completion::Unknown
    );
    assert_eq!(lane.fenced(authority, delete.ticket), Err(Error::State));
    authority.close();
    checked(authority.fenced(id))?;
    checked(lane.fenced(authority, delete.ticket))?;
    assert!(authority.view(id).is_none());
    assert_eq!(lane.publish(delete.ticket), Err(Error::Foreign));
    Ok(())
}

#[test]
fn service_advertisements_remain_independent() -> TestResult {
    let mut map = Services::default();
    let raw = bytes(&[
        3,
        0x022f_0014,
        128,
        0x0100_0000,
        0,
        0x80,
        0,
        0x0010_0004,
        0x2000,
    ]);
    // The WMI service-available tag is checked against the literal protocol
    // fixture below after parsing the generic message.
    let msg = checked(Message::parse(&raw))?;
    checked(map.service_available(msg))?;
    assert!(Service::Station.advertised(&map));
    assert!(!Service::Ap.advertised(&map));
    assert!(Service::Broadcast.advertised(&map));
    assert!(Service::Nudge.advertised(&map));
    assert!(!Service::BroadcastRequester.advertised(&map));
    Ok(())
}
