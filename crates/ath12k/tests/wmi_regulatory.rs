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
    duplicate.extend(record(Tag::ARRAY_STRUCT, &[]));
    assert_eq!(Event::parse(Message::parse(&duplicate)?), Err(Error::Event));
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
