// SPDX-License-Identifier: GPL-2.0-only
//! TPC telemetry uses synthetic records for the pinned ath12k and QSDK layouts.

use wireless_ath12k::{
    wmi::Tag,
    wmi_tpc::{self, Assembler, Error, RequestType},
};

const PDEV: u32 = 3;

fn word(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn tlv(out: &mut Vec<u8>, tag: Tag, value: &[u8]) {
    out.extend_from_slice(&u16::try_from(value.len()).unwrap_or(u16::MAX).to_le_bytes());
    out.extend_from_slice(&tag.0.to_le_bytes());
    out.extend_from_slice(value);
}
fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn event(
    index: u32,
    terminal: bool,
    nested_items: &[(Tag, Vec<u8>)],
    raw_tag: Tag,
    raw: &[u8],
) -> Vec<u8> {
    let mut out = vec![0x0f, 0x60, 1, 0]; // WMI event ID 0x1600f
    let mut fixed = Vec::new();
    word(&mut fixed, PDEV);
    word(&mut fixed, u32::from(terminal));
    word(&mut fixed, index);
    tlv(&mut out, Tag::HALPHY_CTRL_PATH_EVENT_FIXED_PARAM, &fixed);
    let mut nested = Vec::new();
    for (tag, value) in nested_items {
        tlv(&mut nested, *tag, value);
    }
    tlv(&mut out, Tag::ARRAY_STRUCT, &nested);
    tlv(&mut out, raw_tag, raw);
    out
}

fn initial() -> Vec<u8> {
    let cfg = words(&[1, 5180, 7, 0, 40, 4, 18, 30, 2, 1, 0, 0]);
    let reg = words(&[0, 4, 2, 1, 1, 1]); // 2 signed i16 entries
    event(
        0,
        false,
        &[
            (Tag::TPC_STATS_CONFIG_EVENT, cfg),
            (Tag::TPC_STATS_REG_PWR_ALLOWED, reg),
        ],
        Tag::ARRAY_I16,
        &[8, 0, 9, 0],
    )
}
fn rates(index: u32) -> Vec<u8> {
    let meta = words(&[index, 4]);
    let (a, b) = if index == 0 { (1, 2) } else { (3, 4) };
    event(
        index + 1,
        false,
        &[(Tag::TPC_STATS_RATES_ARRAY, meta)],
        Tag::ARRAY_I16,
        &[a, 0, b, 0],
    )
}
fn ctl() -> Vec<u8> {
    let meta = words(&[0, 4, 1, 1, 1, 1, 1, 4]);
    event(
        3,
        true,
        &[(Tag::TPC_STATS_CTL_PWR_TABLE_EVENT, meta)],
        Tag::ARRAY_BYTE,
        &[4, 5, 6, 7],
    )
}

fn record(tag: Tag, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    tlv(&mut out, tag, value);
    out
}

fn qsdk_event(index: u32, terminal: u32, slots: [&[u8]; 7]) -> Vec<u8> {
    let mut out = words(&[0x1600f]);
    tlv(
        &mut out,
        Tag::HALPHY_CTRL_PATH_EVENT_FIXED_PARAM,
        &words(&[0, terminal, index, PDEV]),
    );
    for (tag, value) in [
        Tag::ARRAY_STRUCT,
        Tag::ARRAY_STRUCT,
        Tag::ARRAY_I16,
        Tag::ARRAY_STRUCT,
        Tag::ARRAY_I16,
        Tag::ARRAY_STRUCT,
        Tag::ARRAY_BYTE,
    ]
    .into_iter()
    .zip(slots)
    {
        tlv(&mut out, tag, value);
    }
    out
}

fn qsdk_config() -> Vec<u8> {
    record(
        Tag::TPC_STATS_CONFIG_EVENT,
        &words(&[55, 2412, 7, 0, 40, 4, 56, 588, 2, 1, 0, 0, 0xabcd]),
    )
}

fn qsdk_reg() -> Vec<u8> {
    record(Tag::TPC_STATS_REG_PWR_ALLOWED, &words(&[0, 4, 2, 1, 1, 1]))
}

#[test]
fn qsdk_separate_slots_assemble_a_complete_report() -> Result<(), Error> {
    let mut a = Assembler::new(PDEV, RequestType::Su);
    let init = qsdk_event(
        0,
        0,
        [
            &qsdk_config(),
            &qsdk_reg(),
            &[56, 0, 52, 0],
            &[],
            &[],
            &[],
            &[],
        ],
    );
    assert_eq!(a.push(&init), Ok(None));
    for (index, len) in [(0, 4_u32), (1, 458)] {
        let rates = record(Tag::TPC_STATS_RATES_ARRAY, &words(&[index, len]));
        let mut values = vec![
            0;
            usize::try_from(len)
                .map_err(|_| Error::Capacity)?
                .next_multiple_of(4)
        ];
        values[..4].copy_from_slice(&[55, 0, 48, 0]);
        let event = qsdk_event(index + 1, 0, [&[], &[], &[], &rates, &values, &[], &[]]);
        assert_eq!(a.push(&event), Ok(None));
    }
    let ctl = record(
        Tag::TPC_STATS_CTL_PWR_TABLE_EVENT,
        &words(&[0, 4, 1, 1, 1, 1, 1, 4]),
    );
    let terminal = qsdk_event(3, 0x100, [&[], &[], &[], &[], &[], &ctl, &[54, 53, 52, 51]]);
    let report = a.push(&terminal)?.ok_or(Error::Coverage)?;
    assert_eq!(report.config.channel_mhz, 2412);
    assert_eq!(report.config.power_limit, 56);
    assert_eq!(report.config.tx_chains, 2);
    assert_eq!(&report.reg_power[..report.reg_power_len], &[56, 52]);
    assert_eq!(&report.rates1[..report.rates1_len], &[55, 48]);
    assert_eq!(report.rates2_len, 229);
    assert_eq!(&report.rates2[..2], &[55, 48]);
    assert_eq!(&report.ctl[..report.ctl_len], &[54, 53, 52, 51]);
    Ok(())
}

#[test]
fn a_qsdk_report_rejects_compact_continuation_and_a_wrong_padding_length() {
    let mut a = Assembler::new(PDEV, RequestType::Su);
    let init = qsdk_event(
        0,
        0,
        [
            &qsdk_config(),
            &qsdk_reg(),
            &[56, 0, 52, 0],
            &[],
            &[],
            &[],
            &[],
        ],
    );
    assert_eq!(a.push(&init), Ok(None));
    assert_eq!(a.push(&rates(0)), Err(Error::Layout));

    let rates = record(Tag::TPC_STATS_RATES_ARRAY, &words(&[0, 458]));
    let event = qsdk_event(1, 0, [&[], &[], &[], &rates, &[0; 462], &[], &[]]);
    assert_eq!(a.push(&event), Err(Error::Coverage));
}

#[test]
fn qsdk_rejects_mixed_lengths_and_wrong_or_extra_slots() {
    let config = qsdk_config();
    let reg = qsdk_reg();
    let raw = [56, 0, 52, 0];
    let mut short_config = config.clone();
    short_config.truncate(short_config.len() - 4);
    short_config[..2].copy_from_slice(&48_u16.to_le_bytes());
    let mut duplicate_config = config.clone();
    duplicate_config.extend_from_slice(&config);

    for (slots, expected) in [
        (
            [&short_config[..], &reg, &raw[..], &[][..], &[], &[], &[]],
            Error::Record,
        ),
        ([&reg, &config, &raw, &[], &[], &[], &[]], Error::Record),
        (
            [&duplicate_config, &reg, &raw, &[], &[], &[], &[]],
            Error::Record,
        ),
        ([&config, &reg, &raw, &[], &raw, &[], &[]], Error::Coverage),
        ([&config, &reg, &[], &[], &raw, &[], &[]], Error::Coverage),
    ] {
        let event = qsdk_event(0, 0, slots);
        assert_eq!(
            Assembler::new(PDEV, RequestType::Su).push(&event),
            Err(expected)
        );
    }

    let mut event = qsdk_event(0, 0, [&config, &reg, &raw, &[], &[], &[], &[]]);
    tlv(&mut event, Tag::ARRAY_BYTE, &[]);
    assert_eq!(
        Assembler::new(PDEV, RequestType::Su).push(&event),
        Err(Error::Coverage)
    );
}

#[test]
fn qsdk_checks_request_id_and_pdev_in_their_original_slots() {
    let response = qsdk_event(
        0,
        0,
        [
            &qsdk_config(),
            &qsdk_reg(),
            &[56, 0, 52, 0],
            &[],
            &[],
            &[],
            &[],
        ],
    );
    let mut a = Assembler::new(PDEV + 1, RequestType::Su);
    assert_eq!(
        a.push(&response),
        Err(Error::WrongPdev {
            expected: PDEV + 1,
            received: PDEV,
        })
    );
    let mut response = response;
    response[8..12].copy_from_slice(&1_u32.to_le_bytes());
    assert_eq!(
        Assembler::new(PDEV, RequestType::Su).push(&response),
        Err(Error::WrongRequest)
    );
}

#[test]
fn command_matches_pinned_host_request_and_report_assembles() -> Result<(), String> {
    let query = wmi_tpc::query(PDEV, RequestType::MuBeamformed);
    assert_eq!(
        query.as_slice(),
        words(&[
            0x16012,
            0x0442_0010,
            1,
            0,
            1,
            3,
            0x0010_0004,
            PDEV,
            0x0010_0000,
            0x0013_0000
        ])
    );

    let mut a = Assembler::new(PDEV, RequestType::MuBeamformed);
    assert_eq!(a.push(&initial()), Ok(None));
    assert_eq!(a.push(&rates(0)), Ok(None));
    assert_eq!(a.push(&rates(1)), Ok(None));
    let report = a
        .push(&ctl())
        .map_err(|e| format!("{e:?}"))?
        .ok_or("not terminal")?;
    assert_eq!(report.config.channel_mhz, 5180);
    assert_eq!(&report.reg_power[..report.reg_power_len], &[8, 9]);
    assert_eq!(&report.rates1[..report.rates1_len], &[1, 2]);
    assert_eq!(&report.rates2[..report.rates2_len], &[3, 4]);
    assert_eq!(&report.ctl[..report.ctl_len], &[4, 5, 6, 7]);
    assert_eq!(a.push(&ctl()), Err(Error::Complete));
    Ok(())
}

#[test]
fn rejects_wrong_pdev_order_terminal_unknowns_and_lengths() {
    let mut unrelated = initial();
    unrelated[..4].copy_from_slice(&0x16004_u32.to_le_bytes());
    assert_eq!(
        Assembler::new(PDEV, RequestType::Su).push(&unrelated),
        Err(Error::WrongMessage)
    );
    let mut wrong = initial();
    wrong[8..12].copy_from_slice(&9u32.to_le_bytes());
    assert_eq!(
        Assembler::new(PDEV, RequestType::Su).push(&wrong),
        Err(Error::WrongPdev {
            expected: PDEV,
            received: 9
        })
    );
    let mut a = Assembler::new(PDEV, RequestType::Su);
    assert!(matches!(a.push(&rates(0)), Err(Error::Sequence { .. })));
    let mut bad = initial();
    // Terminal is not permitted before the fourth segment.
    bad[12..16].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        Assembler::new(PDEV, RequestType::Su).push(&bad),
        Err(Error::Terminal)
    );
    let unknown = event(0, false, &[(Tag(0x7fff), vec![])], Tag::ARRAY_I16, &[1, 0]);
    assert_eq!(
        Assembler::new(PDEV, RequestType::Su).push(&unknown),
        Err(Error::UnknownField(Tag(0x7fff)))
    );
    let mut malformed = initial();
    malformed.pop();
    assert!(
        Assembler::new(PDEV, RequestType::Su)
            .push(&malformed)
            .is_err()
    );
}

#[test]
fn rejects_missing_and_dimension_mismatch() {
    let no_cfg = event(0, false, &[], Tag::ARRAY_I16, &[1, 0]);
    assert_eq!(
        Assembler::new(PDEV, RequestType::Su).push(&no_cfg),
        Err(Error::Coverage)
    );
    let cfg = words(&[0; 12]);
    let bad_reg = words(&[0, 2, 2, 1, 1, 1]); // says 2 bytes, dimensions imply 2 i16s
    let bad = event(
        0,
        false,
        &[
            (Tag::TPC_STATS_CONFIG_EVENT, cfg),
            (Tag::TPC_STATS_REG_PWR_ALLOWED, bad_reg),
        ],
        Tag::ARRAY_I16,
        &[1, 0],
    );
    assert_eq!(
        Assembler::new(PDEV, RequestType::Su).push(&bad),
        Err(Error::Dimensions)
    );
}
