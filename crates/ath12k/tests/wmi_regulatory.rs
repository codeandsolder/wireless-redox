// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    transport::{BootIdentity, Radio},
    wmi::{Header, Message, MessageId, Tag, Tlv},
    wmi_regulatory::{
        self, ChannelList, ClientClass, Country, Error, Event, Modulation, PowerClass, RuleSet,
        ScanChannel, Selection,
    },
};
use wireless_ieee80211::channel::{Band, Channel};

const RADIO: Radio = Radio {
    boot: BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    firmware_pdev: 42,
};
const SETS: [RuleSet; 11] = [
    RuleSet::Ghz2,
    RuleSet::Ghz5,
    RuleSet::Ap(PowerClass::Indoor),
    RuleSet::Ap(PowerClass::Standard),
    RuleSet::Ap(PowerClass::VeryLow),
    RuleSet::Client(PowerClass::Indoor, ClientClass::Default),
    RuleSet::Client(PowerClass::Indoor, ClientClass::Subordinate),
    RuleSet::Client(PowerClass::Standard, ClientClass::Default),
    RuleSet::Client(PowerClass::Standard, ClientClass::Subordinate),
    RuleSet::Client(PowerClass::VeryLow, ClientClass::Default),
    RuleSet::Client(PowerClass::VeryLow, ClientClass::Subordinate),
];
const COUNTS: [usize; 11] = [12, 13, 64, 63, 65, 70, 71, 66, 67, 74, 75];

fn record(tag: Tag, words: &[u32]) -> Vec<u8> {
    let mut result = Vec::new();
    let value: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    result.resize(value.len() + 4, 0);
    // Test fixture geometry is bounded by the fixed regulatory ABI.
    if Tlv::write(Tlv { tag, value: &value }, &mut result).is_err() {
        return Vec::new();
    }
    result
}

fn event(fixed: &[u32], rules: &[u32]) -> Vec<u8> {
    let mut result = Header {
        id: MessageId::REG_CHAN_LIST_EXT,
        upper: 0,
    }
    .to_wire()
    .to_vec();
    result.extend(record(Tag(938), fixed));
    result.extend(record(Tag::ARRAY_STRUCT, rules));
    result
}

fn fixture() -> ([u32; 78], Vec<u32>) {
    let mut fixed = core::array::from_fn(|i| u32::try_from(i).unwrap_or_default());
    fixed[0] = 0;
    fixed[1] = 0;
    fixed[2] = u32::from_le_bytes(*b"PL\0\0");
    fixed[3] = 1;
    for i in [68, 69, 72, 73, 76, 77] {
        fixed[i] = 0;
    }
    let mut rules = Vec::new();
    for (i, word) in COUNTS.into_iter().enumerate() {
        fixed[word] = if i == 1 { 3 } else { 1 };
        let i = u32::try_from(i).unwrap_or_default();
        let start = match i {
            0 => 2400,
            1 => 5170,
            _ => 5945 + i * 20,
        };
        let mut push = |start: u32| {
            rules.extend([
                0x03a9_0010,
                start | ((start + 40) << 16),
                0x28 | ((10 + i) << 16) | (3 << 24),
                0x8000 | i,
                4 | (0xfffa << 16),
            ]);
        };
        push(start);
        if i == 1 {
            push(5945);
            push(5500);
        }
    }
    (fixed, rules)
}

#[test]
fn country_command_layout_and_validation() -> Result<(), Error> {
    let country = Country::new(*b"PL")?;
    assert_eq!(
        wmi_regulatory::initial_country(RADIO, Selection::Alpha2(country)),
        [
            4, 160, 3, 0, 12, 0, 135, 2, 42, 0, 0, 0, 0, 0, 0, 0, b'P', b'L', 0, 0
        ]
    );
    assert_eq!(
        wmi_regulatory::current_country(RADIO, country),
        [1, 160, 3, 0, 8, 0, 95, 2, 42, 0, 0, 0, b'P', b'L', 0, 0]
    );
    assert_eq!(
        &wmi_regulatory::initial_country(RADIO, Selection::Domain(0x1234))[12..],
        &[2, 0, 0, 0, 0x34, 0x12, 0, 0]
    );
    assert_eq!(
        &wmi_regulatory::initial_country(RADIO, Selection::CountryCode(0x2345))[12..],
        &[1, 0, 0, 0, 0x45, 0x23, 0, 0]
    );
    assert!(Country::new(*b"00").is_ok());
    for invalid in [*b"pl", *b"0A", [0, 0]] {
        assert_eq!(Country::new(invalid), Err(Error::Country));
    }
    Ok(())
}

#[test]
fn extended_rule_sets_preserve_order_and_distinct_domains() -> Result<(), Error> {
    let (fixed, rules) = fixture();
    let bytes = event(&fixed, &rules);
    let event = Event::parse(Message::parse(&bytes)?)?;
    assert_eq!(event.alpha2(), *b"PL");
    assert_eq!(event.status(), 0);
    assert_eq!(event.phy_count(), 1);
    assert_eq!(event.country_id(), 4);
    assert_eq!(event.dfs_region(), 6);
    assert_eq!(event.phy_bitmap(), 7);
    let widths = [
        [8, 9],
        [10, 11],
        [35, 36],
        [33, 34],
        [37, 38],
        [47, 51],
        [48, 52],
        [39, 43],
        [40, 44],
        [55, 59],
        [56, 60],
    ];
    let domains = [5, 5, 17, 18, 19, 20, 21, 24, 25, 28, 29];
    for (i, set) in SETS.into_iter().enumerate() {
        assert_eq!(event.bandwidth(set), widths[i]);
        assert_eq!(event.domain_for(set), domains[i]);
        let selected: Vec<_> = event.rules(set).collect();
        assert_eq!(selected.len(), if i == 1 { 2 } else { 1 });
        for rule in selected {
            assert_eq!(usize::from(rule.power), 10 + i);
            assert_eq!(rule.antenna_gain, 3);
            assert_eq!(usize::from(rule.flags), 0x8000 + i);
            assert_eq!(rule.psd_eirp, Some(0xfffa));
            if i == 1 {
                assert!(rule.start_mhz < 5925);
            }
        }
    }
    Ok(())
}

#[test]
fn malformed_events_never_expose_partial_rules() -> Result<(), Error> {
    let (fixed, rules) = fixture();
    let bytes = event(&fixed, &rules);
    for i in 0..bytes.len() {
        assert!(
            Message::parse(&bytes[..i])
                .map_err(Error::from)
                .and_then(Event::parse)
                .is_err(),
            "prefix {i}"
        );
    }
    for (index, value) in [(12, 11), (64, 6), (68, 1), (70, 0)] {
        let mut malformed = fixed;
        malformed[index] = value;
        let bytes = event(&malformed, &rules);
        assert_eq!(Event::parse(Message::parse(&bytes)?), Err(Error::RuleCount));
    }
    let mut malformed = rules.clone();
    malformed[0] = 0x1234_0010;
    assert_eq!(
        Event::parse(Message::parse(&event(&fixed, &malformed))?),
        Err(Error::Rule)
    );
    malformed.clone_from(&rules);
    malformed[1] = 0;
    assert_eq!(
        Event::parse(Message::parse(&event(&fixed, &malformed))?),
        Err(Error::Rule)
    );
    let mut duplicate = bytes;
    duplicate.extend(record(Tag::ARRAY_STRUCT, &rules));
    assert_eq!(Event::parse(Message::parse(&duplicate)?), Err(Error::Event));
    Ok(())
}

#[test]
fn wave7_rule_tag_requires_extended_bodies_and_preserves_psd() -> Result<(), Error> {
    // The tags, priority slot and 2.4 GHz limits reflect the integrated
    // radio's PL response. Use a reduced two-rule inventory.
    let mut fixed = [0; 78];
    fixed[2] = u32::from_le_bytes(*b"PL\0\0");
    fixed[3] = 1;
    fixed[6] = 2;
    fixed[9] = 40;
    fixed[12] = 1;
    fixed[35] = 2;
    fixed[36] = 320;
    fixed[64] = 1;
    let rules = [
        0x0260_0010,
        0x09b2_0962,
        0x0014_0028,
        0,
        0,
        0x0260_0010,
        0x1919_1739,
        0x0017_0140,
        0x0200,
        0x000a_0001,
    ];
    let mut bytes = event(&fixed, &rules);
    bytes.extend(record(Tag::ARRAY_STRUCT, &[0x0426_0004, 0]));
    bytes.extend(record(Tag::ARRAY_STRUCT, &[]));
    let parsed = Event::parse(Message::parse(&bytes)?)?;
    assert_eq!(parsed.alpha2(), *b"PL");
    let first = parsed.rules(RuleSet::Ghz2).next().ok_or(Error::Rule)?;
    assert_eq!(
        (first.start_mhz, first.end_mhz, first.max_bw_mhz),
        (2402, 2482, 40)
    );
    assert_eq!(
        (first.power, first.antenna_gain, first.psd_eirp),
        (20, 0, None)
    );
    let indoor = parsed
        .rules(RuleSet::Ap(PowerClass::Indoor))
        .next()
        .ok_or(Error::Rule)?;
    assert_eq!(
        (indoor.start_mhz, indoor.end_mhz, indoor.psd_eirp),
        (5945, 6425, Some(10))
    );

    let mut mixed = rules;
    mixed[5] = 0x03a9_0010;
    assert_eq!(
        Event::parse(Message::parse(&event(&fixed, &mixed))?),
        Err(Error::Rule)
    );
    // Short, non-extended rules share tag 608 but have no PSD field.
    fixed[64] = 0;
    let short = [0x0260_000c, rules[1], rules[2], rules[3]];
    assert_eq!(
        Event::parse(Message::parse(&event(&fixed, &short))?),
        Err(Error::Rule)
    );
    Ok(())
}

#[test]
fn trailing_empty_arrays_preserve_the_first_complete_rule_inventory() -> Result<(), Error> {
    let (fixed, rules) = fixture();
    let bytes = event(&fixed, &rules);
    let expected = Event::parse(Message::parse(&bytes)?)?;
    let mut extended = bytes.clone();
    for _ in 0..4 {
        extended.extend(record(Tag::ARRAY_STRUCT, &[]));
        assert_eq!(Event::parse(Message::parse(&extended)?)?, expected);
    }
    extended.extend(record(Tag::ARRAY_STRUCT, &[]));
    assert_eq!(Event::parse(Message::parse(&extended)?), Err(Error::Event));

    let mut reordered = event(&fixed, &[]);
    reordered.extend(record(Tag::ARRAY_STRUCT, &rules));
    assert_eq!(Event::parse(Message::parse(&reordered)?), Err(Error::Event));
    let mut duplicate_fixed = bytes;
    duplicate_fixed.extend(record(Tag(938), &fixed));
    assert_eq!(
        Event::parse(Message::parse(&duplicate_fixed)?),
        Err(Error::Event)
    );
    Ok(())
}

#[test]
fn country_extensions_are_typed_and_cannot_replace_the_rule_array() -> Result<(), Error> {
    let (fixed, rules) = fixture();
    let bytes = event(&fixed, &rules);
    let expected = Event::parse(Message::parse(&bytes)?)?;
    let priority = (1062 << 16) | 4;
    let capabilities = (1249 << 16) | 4;
    let mut extended = bytes.clone();
    extended.extend(record(Tag::ARRAY_STRUCT, &[priority, 5500]));
    extended.extend(record(Tag::ARRAY_STRUCT, &[]));
    assert_eq!(Event::parse(Message::parse(&extended)?)?, expected);
    extended.extend(record(Tag::ARRAY_STRUCT, &[capabilities, 1]));
    extended.extend(record(Tag::ARRAY_STRUCT, &[]));
    let parsed = Event::parse(Message::parse(&extended)?)?;
    assert_eq!(parsed, expected);
    assert_eq!(
        parsed.rules(RuleSet::Ghz2).next().map(|rule| rule.power),
        Some(10)
    );

    // The positions are independent. Never pick up misplaced, truncated,
    // or unsupported constraints as the channel rules.
    for (slot, content) in [
        (0, &[capabilities, 1][..]),
        (0, &[priority]),
        (0, &[(1062 << 16) | 8, 5500, 1]),
        (1, &[(1111 << 16) | 4, (18 << 16) | 0x096c]),
        (2, &[capabilities, 2]),
        (2, &[capabilities, 0, capabilities, 1]),
        (3, &[(1250 << 16) | 0x14, 0, 1, 20, 80, 1]),
    ] {
        let mut malformed = bytes.clone();
        for _ in 0..slot {
            malformed.extend(record(Tag::ARRAY_STRUCT, &[]));
        }
        malformed.extend(record(Tag::ARRAY_STRUCT, content));
        assert!(Event::parse(Message::parse(&malformed)?).is_err());
    }
    Ok(())
}

#[test]
fn rejected_country_event_can_carry_no_rules() -> Result<(), Error> {
    let mut fixed = [0; 78];
    fixed[0] = 3;
    fixed[2] = u32::from_le_bytes(*b"PL\0\0");
    let bytes = event(&fixed, &[]);
    let rejected = Event::parse(Message::parse(&bytes)?)?;
    assert_eq!(rejected.status(), 3);
    assert_eq!(rejected.rules(RuleSet::Ghz2).count(), 0);
    fixed[0] = 0;
    assert_eq!(
        Event::parse(Message::parse(&event(&fixed, &[]))?),
        Err(Error::RuleCount)
    );
    Ok(())
}

const fn channel(number: u16, band: Band) -> ScanChannel {
    ScanChannel {
        channel: Channel { band, number },
        modulation: Modulation::He,
        passive: false,
        radar: false,
        max_power: 20,
        reg_power: 40,
        antenna_gain: 6,
    }
}

#[test]
fn scan_inventory_splits_at_credit_message_geometry_and_58_channels() -> Result<(), Error> {
    let channels: Vec<_> = (1..=233)
        .step_by(4)
        .map(|n| channel(n, Band::Ghz6))
        .collect();
    let list = ChannelList::new(RADIO, &channels)?;
    assert_eq!(list.len(), 59);
    for limit in [52, 79, 80, 1648, 65535] {
        let mut output = [0xcc; 1648];
        let mut offset = 0;
        while offset < list.len() {
            let batch = list.encode(offset, limit, &mut output)?;
            let count = (batch.bytes - 24) / 28;
            assert!(count > 0 && count <= 58 && batch.bytes <= limit);
            assert_eq!(batch.next, offset + count);
            assert_eq!(usize::from(output[8]), count);
            assert_eq!(output[12], u8::from(offset != 0));
            assert_eq!(
                usize::from(u16::from_le_bytes([output[20], output[21]])),
                count * 28 - 4
            );
            for (record, channel) in output[24..batch.bytes]
                .as_chunks::<28>()
                .0
                .iter()
                .zip(&channels[offset..batch.next])
            {
                assert_eq!(
                    u32::from_le_bytes([record[4], record[5], record[6], record[7]]) * 1000,
                    channel.channel.frequency_khz().ok_or(Error::Channel)?
                );
                assert_eq!(record[18] & 4 != 0, channel.channel.number % 16 == 5);
            }
            offset = batch.next;
        }
    }
    assert_eq!(list.encode(0, 51, &mut [0; 52]), Err(Error::Batch));
    assert_eq!(list.encode(0, 52, &mut [0; 51]), Err(Error::ShortOutput));
    assert_eq!(list.encode(59, 52, &mut [0; 52]), Err(Error::Batch));
    Ok(())
}

#[test]
fn scan_inventory_validates_entire_list_before_first_batch() -> Result<(), Error> {
    let mut ch = channel(36, Band::Ghz5);
    ch.radar = true;
    ch.max_power = -2;
    assert!(matches!(
        ChannelList::new(RADIO, &[]),
        Err(Error::EmptyList)
    ));
    assert!(matches!(
        ChannelList::new(RADIO, &[ch, ch]),
        Err(Error::Channel)
    ));
    let mut invalid = ch;
    invalid.max_power = 41;
    assert!(matches!(
        ChannelList::new(RADIO, &[ch, invalid]),
        Err(Error::Channel)
    ));
    let channels = [ch];
    let list = ChannelList::new(RADIO, &channels)?;
    let mut output = [0; 52];
    assert_eq!(list.encode(0, 52, &mut output)?.next, 1);
    assert_eq!(
        &output[40..44],
        &((1u32 << 7) | (1 << 10) | (1 << 17)).to_le_bytes()
    );
    assert_eq!(&output[44..48], &[0, 254, 40, 0]);
    assert_eq!(&output[48..52], &[6, 40, 0, 0]);
    Ok(())
}

fn rule(
    start: u32,
    end: u32,
    bandwidth: u32,
    power: u32,
    gain: u32,
    flags: u32,
    psd: Option<i8>,
) -> [u32; 5] {
    [
        0x03a9_0010,
        start | (end << 16),
        bandwidth | (power << 16) | (gain << 24),
        flags,
        psd.map_or(0, |p| 4 | (u32::from(p.to_le_bytes()[0]) << 16)),
    ]
}

#[test]
fn regulatory_policy_selects_ordered_rules_and_covers_every_subchannel() -> Result<(), Error> {
    use wireless_ath12k::regulatory_policy::Policy;
    let mut fixed = [0; 78];
    fixed[10] = 20;
    fixed[11] = 160;
    fixed[13] = 2;
    let mut rules = Vec::new();
    rules.extend(rule(5170, 5250, 80, 30, 6, 0, None));
    rules.extend(rule(5190, 5250, 40, 20, 2, 1 << 1, None));
    let bytes = event(&fixed, &rules);
    let parsed = Event::parse(Message::parse(&bytes)?)?;
    let limits = Policy::MONITOR
        .limits(parsed, Band::Ghz5, 5210, 80)
        .ok_or(Error::Rule)?;
    // The first complete covering rule wins; a later alternative is not
    // an independent power restriction or an extra NO_IR requirement.
    assert_eq!(limits.power_half_dbm, 60);
    assert_eq!(limits.antenna_half_dbi, 12);
    assert!(!limits.access.passive());
    assert!(limits.eht);
    assert!(
        Policy::MONITOR
            .limits(parsed, Band::Ghz5, 5250, 160)
            .is_none()
    );
    assert!(
        Policy::MONITOR
            .limits(parsed, Band::Ghz5, 5210, 320)
            .is_none()
    );

    rules.clear();
    rules.extend(rule(5170, 5210, 40, 30, 6, 0, None));
    rules.extend(rule(5210, 5250, 40, 24, 4, 1 << 3, None));
    let radar_bytes = event(&fixed, &rules);
    let radar_limits = Policy::MONITOR
        .limits(
            Event::parse(Message::parse(&radar_bytes)?)?,
            Band::Ghz5,
            5210,
            80,
        )
        .ok_or(Error::Rule)?;
    assert_eq!(radar_limits.power_half_dbm, 48);
    assert_eq!(radar_limits.antenna_half_dbi, 8);
    assert!(radar_limits.access.radar() && radar_limits.access.passive());
    assert!(!radar_limits.access.initiation_forbidden());
    // Shift one edge by one MHz: a single uncovered subchannel is fatal.
    fixed[13] = 2;
    rules.clear();
    rules.extend(rule(5170, 5210, 40, 30, 6, 0, None));
    rules.extend(rule(5211, 5250, 40, 24, 4, 0, None));
    let bytes = event(&fixed, &rules);
    let parsed = Event::parse(Message::parse(&bytes)?)?;
    assert!(
        Policy::MONITOR
            .limits(parsed, Band::Ghz5, 5210, 80)
            .is_none()
    );
    assert!(
        Policy::MONITOR
            .limits(parsed, Band::Ghz5, 5190, 40)
            .is_some()
    );
    Ok(())
}

#[test]
fn weather_radar_cac_is_limited_to_the_actual_etsi_interval() -> Result<(), Error> {
    use wireless_ath12k::regulatory_policy::Policy;
    let mut fixed = [0; 78];
    fixed[10] = 20;
    fixed[11] = 160;
    fixed[13] = 1;
    for region in [1, 2, 5] {
        fixed[6] = region;
        let bytes = event(&fixed, &rule(5470, 5730, 160, 30, 6, 1 << 3, None));
        let parsed = Event::parse(Message::parse(&bytes)?)?;
        let rules: Vec<_> = Policy::MONITOR.rules(parsed).collect();
        let geometry: Vec<_> = rules
            .iter()
            .map(|r| (r.start_khz, r.end_khz, r.cac_ms))
            .collect();
        if region == 2 {
            assert_eq!(
                geometry,
                [
                    (5_470_000, 5_590_000, 0),
                    (5_590_000, 5_650_000, 600_000),
                    (5_650_000, 5_730_000, 0)
                ]
            );
        } else {
            assert_eq!(geometry, [(5_470_000, 5_730_000, 0)]);
        }
        assert!(
            Policy::MONITOR
                .limits(parsed, Band::Ghz5, 5610, 80)
                .is_some()
        );
    }
    Ok(())
}

#[test]
fn regulatory_policy_keeps_all_nine_6ghz_power_classes_independent() -> Result<(), Error> {
    use wireless_ath12k::regulatory_policy::{Environment, Policy, SixGhz};
    let mut fixed = [0; 78];
    let mut rules = Vec::new();
    for (index, word) in COUNTS.into_iter().enumerate().skip(2) {
        fixed[word] = 1;
        let i = u32::try_from(index).map_err(|_| Error::Rule)?;
        rules.extend(rule(
            5925,
            7125,
            320,
            30 + i,
            6,
            0,
            Some(-10 + i8::try_from(index).map_err(|_| Error::Rule)?),
        ));
    }
    for (min, max) in [
        (35, 36),
        (33, 34),
        (37, 38),
        (47, 51),
        (48, 52),
        (39, 43),
        (40, 44),
        (55, 59),
        (56, 60),
    ] {
        fixed[min] = 20;
        fixed[max] = 320;
    }
    let bytes = event(&fixed, &rules);
    let parsed = Event::parse(Message::parse(&bytes)?)?;
    for (index, set) in SETS.into_iter().enumerate().skip(2) {
        let six_ghz = match set {
            RuleSet::Ap(power) => SixGhz::Ap(power),
            RuleSet::Client(power, client) => SixGhz::Client(power, client),
            _ => return Err(Error::Rule),
        };
        let policy = Policy {
            six_ghz,
            environment: Environment::Indoor,
        };
        let limits = policy
            .limits(parsed, Band::Ghz6, 6105, 320)
            .ok_or(Error::Rule)?;
        assert_eq!(
            limits.power_half_dbm,
            30 + 2 * i16::try_from(index).map_err(|_| Error::Rule)?
        );
        assert!(limits.eht && !limits.access.passive());
        let narrow = policy
            .limits(parsed, Band::Ghz6, 5955, 20)
            .ok_or(Error::Rule)?;
        assert_eq!(
            narrow.power_half_dbm,
            6 + 2 * i16::try_from(index).map_err(|_| Error::Rule)?
        );
    }
    let disabled = Policy {
        six_ghz: SixGhz::Disabled,
        environment: Environment::Unknown,
    };
    assert!(disabled.limits(parsed, Band::Ghz6, 5955, 20).is_none());
    Ok(())
}

#[test]
fn regulatory_policy_clamps_signed_psd_and_environment_and_modulation() -> Result<(), Error> {
    use wireless_ath12k::regulatory_policy::{Environment, Policy};
    let mut fixed = [0; 78];
    fixed[8] = 20;
    fixed[9] = 40;
    fixed[12] = 1;
    fixed[35] = 20;
    fixed[36] = 320;
    fixed[64] = 1;
    let low = rule(2402, 2494, 40, 20, 3, 1 << 6, None);
    let high = rule(5925, 7125, 320, 30, 6, 1 << 9, Some(-20));
    let mut rules = Vec::from(low);
    rules.extend(high);
    let bytes = event(&fixed, &rules);
    let parsed = Event::parse(Message::parse(&bytes)?)?;
    assert_eq!(
        Policy::MONITOR
            .limits(parsed, Band::Ghz2, 2412, 20)
            .ok_or(Error::Rule)?
            .modulation,
        Modulation::Cck
    );
    assert!(
        Policy::MONITOR
            .limits(parsed, Band::Ghz2, 2422, 40)
            .is_none()
    );
    let channel = ScanChannel {
        channel: Channel {
            band: Band::Ghz6,
            number: 1,
        },
        modulation: Modulation::He,
        passive: false,
        radar: false,
        max_power: 40,
        reg_power: 50,
        antenna_gain: 20,
    };
    let restricted = Policy::MONITOR
        .restrict_scan(parsed, channel)
        .ok_or(Error::Rule)?;
    assert_eq!(
        (
            restricted.max_power,
            restricted.reg_power,
            restricted.antenna_gain
        ),
        (-14, -14, 12)
    );
    assert!(restricted.passive);
    let indoor = Policy {
        environment: Environment::Indoor,
        ..Policy::MONITOR
    };
    assert!(
        !indoor
            .restrict_scan(parsed, channel)
            .ok_or(Error::Rule)?
            .passive
    );
    let outdoor = Policy {
        environment: Environment::Outdoor,
        ..Policy::MONITOR
    };
    let outdoor = outdoor.restrict_scan(parsed, channel).ok_or(Error::Rule)?;
    assert!(outdoor.passive);
    assert_eq!(outdoor.max_power, -14);
    assert!(
        indoor
            .restrict_scan(
                parsed,
                ScanChannel {
                    modulation: Modulation::Legacy,
                    ..channel
                }
            )
            .is_none()
    );
    fixed[7] = 1 << 6; // no EHT
    let bytes = event(&fixed, &rules);
    let parsed = Event::parse(Message::parse(&bytes)?)?;
    assert!(indoor.limits(parsed, Band::Ghz6, 6105, 320).is_none());
    assert!(
        !indoor
            .limits(parsed, Band::Ghz6, 6105, 160)
            .ok_or(Error::Rule)?
            .eht
    );
    fixed[7] = 1 << 5; // no HE
    let bytes = event(&fixed, &rules);
    let parsed = Event::parse(Message::parse(&bytes)?)?;
    assert!(indoor.restrict_scan(parsed, channel).is_none());
    Ok(())
}

#[test]
fn regulatory_policy_respects_explicit_width_flags() -> Result<(), Error> {
    use wireless_ath12k::regulatory_policy::Policy;
    let mut fixed = [0; 78];
    fixed[10] = 20;
    fixed[11] = 160;
    fixed[13] = 1;
    for (flags, max) in [
        (1, 0),
        (1 << 11, 0),
        (1 << 4, 20),
        (1 << 7, 40),
        (1 << 8, 80),
        (0, 160),
    ] {
        let bytes = event(&fixed, &rule(5170, 5330, 160, 30, 6, flags, None));
        let parsed = Event::parse(Message::parse(&bytes)?)?;
        for width in [20, 40, 80, 160] {
            assert_eq!(
                Policy::MONITOR
                    .limits(parsed, Band::Ghz5, 5250, width)
                    .is_some(),
                if flags == 1 << 11 {
                    width > 20
                } else {
                    width <= max
                }
            );
        }
    }
    Ok(())
}

#[path = "support/wave7_companion.rs"]
mod companion;
#[path = "support/radio_profile.rs"]
mod radio_fixture;

mod native_scan {
    use super::*;
    use wireless_ath12k::{
        radio_profile::BandProfile,
        regulatory_policy::{
            Environment, Policy, SixGhz,
            native::{Candidate, Evidence, Projection},
            wave7::Profile,
        },
    };
    use wireless_cfg80211::regulatory as rf;

    type Test = Result<(), String>;

    const fn mid_channel() -> Channel {
        Channel {
            band: Band::Ghz5,
            number: 36,
        }
    }

    fn radio(channel: Channel) -> rf::RadioChannel {
        rf::RadioChannel {
            channel,
            max_bw_khz: 320_000,
            ofdm_bw_khz: if channel.band == Band::Ghz6 {
                0
            } else {
                160_000
            },
            he_bw_khz: 160_000,
            eht_bw_khz: 320_000,
            restrictions: rf::Restrictions::NONE,
            features: if channel.band == Band::Ghz2 {
                rf::RadioFeatures::CCK
            } else {
                rf::RadioFeatures::NONE
            },
            radar_regions: rf::DfsRegions::NONE,
        }
    }

    fn host_rule(channel: Channel, class: rf::PowerClass) -> Result<rf::Rule, String> {
        let center = channel.frequency_khz().ok_or("frequency")?;
        Ok(rf::Rule {
            start_khz: center - 10_000,
            end_khz: center + 10_000,
            max_bw_khz: 20_000,
            auto_bw: false,
            classes: rf::Classes::one(class),
            restrictions: rf::Restrictions::NONE,
            limits: rf::Limits {
                eirp_mbm: Some(3000),
                antenna_gain_mbi: Some(600),
                ..rf::Limits::default()
            },
            cac_ms: 0,
            wmm: None,
        })
    }

    fn companion_host_rule(channel: Channel) -> Result<rf::Rule, String> {
        let edca = rf::Edca {
            cw_min: 7,
            cw_max: 15,
            cot: 125,
            aifsn: 1,
        };
        let wmm = rf::Wmm {
            client: [edca; 4],
            ap: [edca; 4],
        };
        // 200 mW is rounded down to 2301 mBm by the Linux regdb compiler.
        Ok(rf::Rule {
            start_khz: 5_150_000,
            end_khz: 5_250_000,
            max_bw_khz: 80_000,
            auto_bw: true,
            restrictions: rf::Restrictions::INDOOR,
            limits: rf::Limits {
                eirp_mbm: Some(2301),
                ..rf::Limits::default()
            },
            wmm: Some(wmm),
            ..host_rule(channel, rf::PowerClass::Legacy)?
        })
    }

    fn companion_country_event(rule: [u32; 5]) -> Vec<u8> {
        let mut fixed = [0; 78];
        fixed[2] = u32::from_le_bytes(*b"PL\0\0");
        fixed[3] = 1;
        fixed[10] = 20;
        fixed[11] = 160;
        fixed[13] = 1;
        event(&fixed, &rule)
    }

    fn check_companion_grant(
        policy: rf::Policy<'_>,
        request: rf::Request,
        wmm: Option<rf::Wmm>,
    ) -> Test {
        let dfs_slots = || vec![rf::DfsSlot::empty(); policy.channels.len()];
        let history = radio_fixture::check(
            rf::History::fresh(NonZeroU64::MIN, 0, dfs_slots()).map_err(|(error, _)| error),
        )?;
        let mut authority = radio_fixture::check(
            rf::Authority::start(
                rf::Resources {
                    history,
                    policy,
                    grants: [rf::GrantSlot::empty(); 1],
                    networks: [],
                },
                0,
            )
            .map_err(|(error, _)| error),
        )?;
        let grant = radio_fixture::check(authority.owner().request(request, 1))?;
        assert_eq!(grant.admission.conducted_mbm, Some(1400));
        assert_eq!(grant.admission.wmm, wmm);
        radio_fixture::check(authority.owner().release_after_drain(grant.ticket, None, 2))?;

        // A possible prior NOP on any single component, including a secondary,
        // blocks the entire grant even under current non-DFS rules.
        for row in policy.channels {
            let history = radio_fixture::check(
                rf::History::recover_unknown(
                    NonZeroU64::MIN,
                    rf::InstallationId::new([1; 16]).ok_or("installation")?,
                    0,
                    1_800_000,
                    dfs_slots(),
                    &[row.channel],
                )
                .map_err(|(error, _)| error),
            )?;
            let mut authority = radio_fixture::check(
                rf::Authority::start(
                    rf::Resources {
                        history,
                        policy,
                        grants: [rf::GrantSlot::empty(); 1],
                        networks: [],
                    },
                    0,
                )
                .map_err(|(error, _)| error),
            )?;
            assert!(matches!(
                authority.owner().request(request, 1),
                Err(rf::Error::Dfs)
            ));
        }
        Ok(())
    }

    #[test]
    fn companion_he80_requires_every_projected_row_and_a_live_full_width_grant() -> Test {
        let board = radio_fixture::check(Profile::parse_companion(
            &companion::he80_record(),
            companion::KEY,
        ))?;
        let radio = board.channels().collect::<Vec<_>>();
        let caps = radio_fixture::inventory_with_masks(0, true, companion::MASKS)?;
        let mut profile = radio_fixture::check(BandProfile::new(&caps, Band::Ghz5, true))?
            .ok_or("companion inventory")?;
        profile.he.as_mut().ok_or("HE")?.phy[0] |= 4;
        let board_rules = [board.rule()];
        let pl = companion_host_rule(board.operating().primary())?;
        let host = rf::HostScanPolicy {
            channels: &radio,
            kernel: rf::HostDomain::Managed(rf::Source::ordered(core::slice::from_ref(&pl))),
            board: rf::Source::constraints(&board_rules),
            environment: rf::Environment::Indoor,
            dfs_region: rf::DfsRegion::Etsi,
        };
        let selection = Policy {
            environment: board.environment(),
            six_ghz: SixGhz::Disabled,
        };
        let bytes = companion_country_event(rule(5170, 5250, 80, 23, 0, 1 << 9, None));
        let event = parse(&bytes)?;
        let mut rows = Vec::new();
        for row in &radio {
            let candidates = Candidate::for_channel(&profile, host, selection, row.channel, |m| {
                board.evidence(row.channel, m)
            })
            .collect::<Vec<_>>();
            let projected = Candidate::project(&candidates, event).ok_or("component")?;
            rows.push(projected);
        }
        let channel = board.operating();
        let request =
            |rows: &[Projection]| Projection::ap_request_from(rows, channel, rf::Phy::He, 1400);
        let full = request(&rows).ok_or("missing HE80 request")?;
        assert_eq!(full.channel.center_khz(), 5_210_000);
        assert_eq!(full.channel.width(), rf::Width::Mhz80);
        assert!(request(&rows[..3]).is_none());
        assert!(request(&rows[1..]).is_none());
        assert!(Projection::ap_request_from(&rows, channel, rf::Phy::Ofdm, 1400).is_none());
        let mut duplicate = rows.clone();
        duplicate[2] = duplicate[1];
        assert!(request(&duplicate).is_none());
        let firmware = selection.rules(event).collect::<Vec<_>>();
        let policy = rf::Policy {
            channels: &radio,
            kernel: host.kernel,
            firmware: rf::Source::ordered(&firmware),
            board: host.board,
            environment: host.environment,
            dfs_region: host.dfs_region,
            expires_ms: 1400,
            nop_ms: 1_800_000,
            pre_cac_ms: 2_000,
            afc: None,
        };
        check_companion_grant(policy, full, pl.wmm)
    }

    #[test]
    fn companion_ap_program_intersects_polish_environment_and_calibrated_power() -> Test {
        let board = radio_fixture::check(Profile::parse_companion(
            &companion::record(),
            companion::KEY,
        ))?;
        let channel = board.channel().channel;
        let radio = [board.channel()];
        let caps = radio_fixture::inventory_with_masks(0, true, companion::MASKS)?;
        let profile = radio_fixture::check(BandProfile::new(&caps, Band::Ghz5, true))?
            .ok_or("companion inventory")?;
        let board_rules = [board.rule()];
        let pl = companion_host_rule(channel)?;
        let prepare = |pl, environment| {
            let kernel = [pl];
            let host = rf::HostScanPolicy {
                channels: &radio,
                kernel: rf::HostDomain::Managed(rf::Source::ordered(&kernel)),
                board: rf::Source::constraints(&board_rules),
                environment,
                dfs_region: rf::DfsRegion::Etsi,
            };
            let policy = Policy {
                environment: environment_from_host(environment),
                six_ghz: SixGhz::Disabled,
            };
            Candidate::for_channel(&profile, host, policy, channel, |m| {
                board.evidence(channel, m)
            })
            .collect::<Vec<_>>()
        };
        let candidates = prepare(pl, rf::Environment::Indoor);
        assert_eq!(candidates.len(), 4);
        let geometry = radio_fixture::check(rf::ChannelDef::new(
            channel,
            rf::Width::Mhz20,
            5_180_000,
            None,
            0,
        ))?;
        for power in [23, 24] {
            let bytes = companion_country_event(rule(5170, 5250, 80, power, 0, 1 << 9, None));
            let firmware = parse(&bytes)?;
            let projection =
                Candidate::project(&candidates, firmware).ok_or("companion scan projection")?;
            let row = projection.row();
            assert!(!row.radar && !row.passive);
            assert_eq!(row.modulation, Modulation::He);
            assert_eq!(
                (row.reg_power, row.max_power, row.antenna_gain),
                (46, 28, 0)
            );
            let request = projection
                .ap_request(geometry, board.ap_phy(), 1400)
                .ok_or("companion AP request")?;
            let selection = Policy {
                environment: board.environment(),
                six_ghz: SixGhz::Disabled,
            };
            assert_eq!(selection.restrict_scan(firmware, row), Some(row));
            let firmware: Vec<_> = selection.rules(firmware).collect();
            let policy = rf::Policy {
                channels: &radio,
                kernel: rf::HostDomain::Managed(rf::Source::ordered(core::slice::from_ref(&pl))),
                firmware: rf::Source::ordered(&firmware),
                board: rf::Source::constraints(&board_rules),
                environment: rf::Environment::Indoor,
                dfs_region: rf::DfsRegion::Etsi,
                expires_ms: 1400,
                nop_ms: 1_800_000,
                pre_cac_ms: 2_000,
                afc: None,
            };
            check_companion_grant(policy, request, pl.wmm)?;
        }
        for firmware in [
            rule(5150, 5250, 80, 22, 0, 0, None),
            rule(5150, 5250, 80, 23, 1, 0, None),
            rule(5150, 5250, 80, 23, 0, 0, Some(13)),
        ] {
            assert!(
                Candidate::project(&candidates, parse(&companion_country_event(firmware))?)
                    .is_none()
            );
        }
        let lower = rf::Rule {
            limits: rf::Limits {
                eirp_mbm: Some(2200),
                ..pl.limits
            },
            ..pl
        };
        assert!(prepare(lower, rf::Environment::Indoor).is_empty());
        for environment in [rf::Environment::Unknown, rf::Environment::Outdoor] {
            let unavailable = prepare(pl, environment);
            let firmware = rule(5150, 5250, 80, 23, 0, 0, None);
            assert!(
                Candidate::project(&unavailable, parse(&companion_country_event(firmware))?)
                    .is_none_or(|projection| projection.row().passive)
            );
        }
        Ok(())
    }

    const fn environment_from_host(environment: rf::Environment) -> Environment {
        match environment {
            rf::Environment::Indoor => Environment::Indoor,
            rf::Environment::Outdoor => Environment::Outdoor,
            rf::Environment::Unknown => Environment::Unknown,
        }
    }

    fn board_rule(base: rf::Rule) -> rf::Rule {
        rf::Rule {
            limits: rf::Limits {
                conducted_mbm: Some(2200),
                ..rf::Limits::default()
            },
            ..base
        }
    }

    const fn evidence(modulation: Modulation) -> rf::PowerEvidence {
        match modulation {
            Modulation::Legacy => rf::PowerEvidence::Measured {
                eirp_gain: 500,
                antenna_gain: 400,
                spectral_spreading: 800,
            },
            _ => rf::PowerEvidence::Measured {
                eirp_gain: 300,
                antenna_gain: 300,
                spectral_spreading: 1300,
            },
        }
    }

    fn parse(bytes: &[u8]) -> Result<Event<'_>, String> {
        Event::parse(Message::parse(bytes).map_err(|e| format!("{e:?}"))?)
            .map_err(|e| format!("{e:?}"))
    }

    fn check_ap_waveforms(
        profile: &BandProfile,
        host: rf::HostScanPolicy<'_>,
        policy: Policy,
        parsed: Event<'_>,
        geometry: rf::ChannelDef,
        projection: wireless_ath12k::regulatory_policy::native::Projection,
    ) -> Test {
        let channel = mid_channel();
        let row = projection.row();
        let request = projection
            .ap_request(geometry, rf::Phy::He, 1000)
            .ok_or("20MHz AP waveform proof")?;
        assert_eq!(request.channel, geometry);
        let legacy = rf::ChannelDef::new(channel, rf::Width::Legacy20, 5_180_000, None, 0)
            .map_err(|error| format!("{error:?}"))?;
        assert!(projection.ap_request(legacy, rf::Phy::Cck, 1000).is_none());
        assert!(projection.ap_request(geometry, rf::Phy::He, 0).is_none());
        let scan_only: Vec<_> = Candidate::for_channel(profile, host, policy, channel, |m| {
            Some(if m == Modulation::Legacy {
                Evidence::ScanOnly(evidence(m))
            } else {
                Evidence::AllTx(evidence(m))
            })
        })
        .collect();
        let scan_only = Candidate::project(&scan_only, parsed).ok_or("scan-only row")?;
        assert_eq!(scan_only.row(), row);
        assert_eq!(scan_only.ap_power(), None);
        assert!(scan_only.ap_request(geometry, rf::Phy::He, 1000).is_none());
        assert_eq!(request.power, Some(evidence(Modulation::Legacy)));
        assert_eq!(
            request.operation,
            rf::Operation::Initiate(rf::PowerClass::Legacy)
        );
        assert!(
            projection
                .ap_request(geometry, rf::Phy::Eht, 1000)
                .is_none()
        );
        let wider = rf::ChannelDef::new(channel, rf::Width::Mhz40, 5_190_000, None, 0)
            .map_err(|error| format!("{error:?}"))?;
        assert!(projection.ap_request(wider, rf::Phy::He, 1000).is_none());
        let other = rf::ChannelDef::new(
            Channel {
                number: 40,
                ..channel
            },
            rf::Width::Mhz20,
            5_200_000,
            None,
            0,
        )
        .map_err(|error| format!("{error:?}"))?;
        assert!(projection.ap_request(other, rf::Phy::He, 1000).is_none());
        Ok(())
    }

    #[test]
    fn native_program_intersects_every_enabled_waveform_and_actual_signed_psd() -> Test {
        let channel = mid_channel();
        let caps = radio_fixture::inventory(0, true)?;
        let profile = radio_fixture::check(BandProfile::new(&caps, Band::Ghz5, true))?
            .ok_or("5GHz profile")?;
        let radio = [radio(channel)];
        let kernel = [host_rule(channel, rf::PowerClass::Legacy)?];
        let board = [board_rule(kernel[0])];
        let host = rf::HostScanPolicy {
            channels: &radio,
            kernel: wireless_cfg80211::regulatory::HostDomain::Managed(rf::Source::ordered(
                &kernel,
            )),
            board: rf::Source::constraints(&board),
            environment: rf::Environment::Indoor,
            dfs_region: rf::DfsRegion::Etsi,
        };
        let policy = Policy {
            environment: Environment::Indoor,
            ..Policy::MONITOR
        };
        let candidates: Vec<_> = Candidate::for_channel(&profile, host, policy, channel, |m| {
            Some(Evidence::AllTx(evidence(m)))
        })
        .collect();
        let mut fixed = [0; 78];
        fixed[10] = 20;
        fixed[11] = 160;
        fixed[13] = 1;
        let rules = rule(5170, 5250, 80, 24, 6, 0, Some(10));
        let bytes = event(&fixed, &rules);
        let parsed = parse(&bytes)?;
        let projection = Candidate::project(&candidates, parsed).ok_or("scan row")?;
        let row = projection.row();
        assert_eq!(projection.ap_power(), Some(evidence(Modulation::Legacy)));
        let geometry = rf::ChannelDef::new(channel, rf::Width::Mhz20, 5_180_000, None, 0)
            .map_err(|error| format!("{error:?}"))?;
        check_ap_waveforms(&profile, host, policy, parsed, geometry, projection)?;
        // Legacy waveform is the limiting waveform despite advertising HE:
        // min(24 dBm, 10 dBm/MHz + 8 dB spreading) - 5 dB gain = 13 dBm.
        assert_eq!(row.modulation, Modulation::He);
        assert_eq!(
            (row.reg_power, row.max_power, row.antenna_gain),
            (36, 26, 12)
        );
        assert!(!row.passive && !row.radar);
        // Existing transport validation must accept the exact stricter row.
        assert_eq!(policy.restrict_scan(parsed, row), Some(row));

        // HE suppression uses the same original lower waveform evidence.
        fixed[7] = 1 << 5;
        let radar = rule(5170, 5250, 80, 24, 6, 1 << 3, Some(10));
        let bytes = event(&fixed, &radar);
        let projection = Candidate::project(&candidates, parse(&bytes)?).ok_or("radar row")?;
        let row = projection.row();
        assert_eq!(projection.ap_power(), Some(evidence(Modulation::Legacy)));
        assert!(projection.ap_request(geometry, rf::Phy::He, 1000).is_none());
        assert!(
            projection
                .ap_request(geometry, rf::Phy::Ofdm, 1000)
                .is_some()
        );
        assert_eq!(row.modulation, Modulation::Vht);
        assert_eq!((row.reg_power, row.max_power), (36, 26));
        assert!(row.passive && row.radar);

        // A missing lower mode's evidence cannot enable a higher mode.
        let missing: Vec<_> = Candidate::for_channel(&profile, host, policy, channel, |m| {
            (m != Modulation::Legacy).then(|| Evidence::AllTx(evidence(m)))
        })
        .collect();
        assert!(Candidate::project(&missing, parsed).is_none());
        assert!(Candidate::project(&candidates[1..], parsed).is_none());

        // No real board ceiling, no program candidate.
        let incomplete = rf::HostScanPolicy {
            board: rf::Source::constraints(&[]),
            ..host
        };
        assert_eq!(
            Candidate::for_channel(&profile, incomplete, policy, channel, |m| Some(
                Evidence::AllTx(evidence(m))
            ))
            .count(),
            0
        );
        Ok(())
    }

    #[test]
    fn native_6ghz_scan_selects_exact_class_and_indoor_evidence() -> Test {
        let channel = Channel {
            band: Band::Ghz6,
            number: 1,
        };
        let caps = radio_fixture::inventory(0, true)?;
        let profile = radio_fixture::check(BandProfile::new(&caps, Band::Ghz6, true))?
            .ok_or("6GHz profile")?;
        let radio = [radio(channel)];
        let kernel = [rf::Rule {
            restrictions: rf::Restrictions::INDOOR,
            ..host_rule(channel, rf::PowerClass::Lpi)?
        }];
        let board = [board_rule(kernel[0])];
        let host = rf::HostScanPolicy {
            channels: &radio,
            kernel: wireless_cfg80211::regulatory::HostDomain::Managed(rf::Source::ordered(
                &kernel,
            )),
            board: rf::Source::constraints(&board),
            environment: rf::Environment::Unknown,
            dfs_region: rf::DfsRegion::Etsi,
        };
        let policy = Policy::MONITOR;
        let candidates: Vec<_> = Candidate::for_channel(&profile, host, policy, channel, |m| {
            Some(Evidence::AllTx(evidence(m)))
        })
        .collect();
        let mut fixed = [0; 78];
        fixed[35] = 20;
        fixed[36] = 320;
        fixed[64] = 1;
        fixed[33] = 20;
        fixed[34] = 320;
        fixed[63] = 1;
        let mut rules = Vec::from(rule(5925, 7125, 320, 24, 6, 1 << 9, Some(-10)));
        rules.extend(rule(5925, 7125, 320, 36, 6, 0, None));
        let bytes = event(&fixed, &rules);
        let parsed = parse(&bytes)?;
        let projection = Candidate::project(&candidates, parsed).ok_or("LPI row")?;
        let row = projection.row();
        let geometry = rf::ChannelDef::new(channel, rf::Width::Mhz20, 5_955_000, None, 0)
            .map_err(|error| format!("{error:?}"))?;
        assert!(projection.ap_request(geometry, rf::Phy::He, 1000).is_none());
        assert_eq!(row.modulation, Modulation::He);
        assert_eq!((row.reg_power, row.max_power), (6, 0));
        assert!(row.passive);
        let standard = Policy {
            six_ghz: SixGhz::Ap(PowerClass::Standard),
            ..policy
        };
        assert_eq!(
            Candidate::for_channel(&profile, host, standard, channel, |m| Some(
                Evidence::AllTx(evidence(m))
            ))
            .count(),
            0
        );
        let indoor = rf::HostScanPolicy {
            environment: rf::Environment::Indoor,
            ..host
        };
        let policy = Policy {
            environment: Environment::Indoor,
            ..policy
        };
        let candidates: Vec<_> = Candidate::for_channel(&profile, indoor, policy, channel, |m| {
            Some(Evidence::AllTx(evidence(m)))
        })
        .collect();
        let projection = Candidate::project(&candidates, parsed).ok_or("indoor LPI row")?;
        let row = projection.row();
        let request = projection
            .ap_request(geometry, rf::Phy::He, 1000)
            .ok_or("indoor AP request")?;
        assert_eq!(
            request.operation,
            rf::Operation::Initiate(rf::PowerClass::Lpi)
        );
        assert!(
            projection
                .ap_request(geometry, rf::Phy::Ofdm, 1000)
                .is_none()
        );
        assert!(!row.passive);

        check_self_managed_lpi(&profile, indoor, policy, channel, parsed)
    }

    fn check_self_managed_lpi(
        profile: &BandProfile,
        indoor: rf::HostScanPolicy<'_>,
        policy: Policy,
        channel: Channel,
        parsed: Event<'_>,
    ) -> Test {
        // A self-managed firmware radio does not get the global world
        // domain's absent 6 GHz band imposed on it. Board-only preflight
        // retains conducted evidence; the real event supplies EIRP/PSD.
        let self_managed = rf::HostScanPolicy {
            kernel: rf::HostDomain::SelfManaged,
            ..indoor
        };
        let candidates: Vec<_> =
            Candidate::for_channel(profile, self_managed, policy, channel, |m| {
                Some(Evidence::AllTx(evidence(m)))
            })
            .collect();
        let row = Candidate::project(&candidates, parsed)
            .ok_or("self-managed LPI row")?
            .row();
        assert_eq!((row.reg_power, row.max_power), (6, 0));
        assert!(!row.passive);
        let no_firmware_class = Policy {
            six_ghz: SixGhz::Ap(PowerClass::VeryLow),
            ..policy
        };
        let candidates: Vec<_> =
            Candidate::for_channel(profile, self_managed, no_firmware_class, channel, |m| {
                Some(Evidence::AllTx(evidence(m)))
            })
            .collect();
        assert!(Candidate::project(&candidates, parsed).is_none());
        Ok(())
    }
}
