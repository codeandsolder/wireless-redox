// SPDX-License-Identifier: GPL-2.0-only
//! TPC telemetry uses synthetic wire records matching pinned ath12k structs.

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
    let mut out = vec![4, 0x60, 1, 0]; // WMI event ID 0x16004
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

#[test]
fn command_matches_pinned_host_request_and_report_assembles() -> Result<(), String> {
    let query = wmi_tpc::query(PDEV, RequestType::MuBeamformed);
    assert_eq!(
        u32::from_le_bytes(query[0..4].try_into().map_err(|_| "header")?),
        0x16004
    );
    assert_eq!(
        u32::from_le_bytes(query[8..12].try_into().map_err(|_| "mask")?),
        1
    );
    assert_eq!(
        u32::from_le_bytes(query[12..16].try_into().map_err(|_| "request id")?),
        0
    );
    assert_eq!(
        u32::from_le_bytes(query[16..20].try_into().map_err(|_| "action")?),
        1
    );
    assert_eq!(
        u32::from_le_bytes(query[20..24].try_into().map_err(|_| "subid")?),
        3
    );
    assert_eq!(
        u32::from_le_bytes(query[28..32].try_into().map_err(|_| "pdev")?),
        PDEV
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
