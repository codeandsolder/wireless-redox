// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::{
    channel::Band,
    element::ElementError,
    rnr::{Error, Records, find_partner},
};

fn ie(payload: &[u8], out: &mut Vec<u8>) -> Result<(), std::num::TryFromIntError> {
    out.extend([201, u8::try_from(payload.len())?]);
    out.extend_from_slice(payload);
    Ok(())
}

#[test]
fn groups_and_unknown_records_are_exactly_borrowed() -> Result<(), Box<dyn std::error::Error>> {
    let mut ies = vec![0, 1, b'x', 201, 0];
    ie(&[0x1e, 2, 131, 5, 1, 2, 3, 4, 0x33, 0, 137, 9], &mut ies)?;
    ies.extend([1, 1, 0xff]);
    ie(&[0, 7, 81, 11, 0, 2, 1, 2, 3, 4, 5], &mut ies)?;
    let records = Records::new(&ies)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(records.len(), 7);
    assert_eq!(records[0].group.kind(), 2);
    assert_eq!(records[0].group.count(), 2);
    assert!(records[0].group.filtered());
    assert!(records[0].group.colocated());
    assert_eq!(records[0].bytes, &[1, 2]);
    assert_eq!(records[0].bytes.as_ptr(), ies[11..].as_ptr());
    assert_eq!(records[1].bytes, &[3, 4]);
    assert!(records[0].partner().is_none());
    assert!(records[2..6].iter().all(|r| r.bytes.is_empty()));
    assert_eq!(
        records[6].tbtt().ok_or("missing TBTT")?.bssid,
        [2, 1, 2, 3, 4, 5]
    );
    assert_eq!(
        records[6].group.channel().ok_or("channel")?.band,
        Band::Ghz2
    );
    Ok(())
}

#[test]
fn every_count_length_boundary_is_checked_before_exposing_group()
-> Result<(), Box<dyn std::error::Error>> {
    for count in 1_u8..=16 {
        for length in 0_u8..=u8::MAX {
            let extent = usize::from(count) * usize::from(length);
            let mut payload = vec![(count - 1) << 4, length, 131, 5];
            if extent <= 251 {
                payload.resize(4 + extent, 0);
                let mut ies = Vec::new();
                ie(&payload, &mut ies)?;
                assert_eq!(Records::new(&ies).count(), usize::from(count));
                assert!(Records::new(&ies).all(|r| r.is_ok()));
            }
            if extent != 0 {
                payload.resize(4 + (extent - 1).min(251), 0);
                let mut ies = Vec::new();
                ie(&payload, &mut ies)?;
                let mut records = Records::new(&ies);
                assert_eq!(records.next(), Some(Err(Error::Records)));
                assert_eq!(records.next(), None);
            }
        }
    }
    Ok(())
}

#[test]
fn exact_tbtt_fields_and_mld_bitfields() -> Result<(), Box<dyn std::error::Error>> {
    let full = [
        7, 2, 1, 2, 3, 4, 5, 0x78, 0x56, 0x34, 0x12, 4, 0x80, 9, 0xab, 0x3c,
    ];
    for length in 0..=20 {
        let mut payload = vec![0, u8::try_from(length)?, 137, 5];
        payload.extend_from_slice(&full[..length.min(full.len())]);
        payload.resize(4 + length, 0x55);
        let mut ies = Vec::new();
        ie(&payload, &mut ies)?;
        let record = Records::new(&ies)
            .next()
            .ok_or("record")?
            .map_err(|e| format!("{e:?}"))?;
        let tbtt = record.tbtt();
        assert_eq!(tbtt.is_some(), matches!(length, 7..=9 | 11..));
        if let Some(tbtt) = tbtt {
            assert_eq!(tbtt.offset, 7);
            assert_eq!(tbtt.bssid, [2, 1, 2, 3, 4, 5]);
            assert_eq!(tbtt.short_ssid, (length >= 11).then_some(0x1234_5678));
            assert_eq!(tbtt.mld.is_some(), length >= 16);
        }
        let partner = record.partner();
        assert_eq!(partner.is_some(), length >= 16);
        if let Some(partner) = partner {
            assert_eq!(partner.mld.id, 9);
            assert_eq!(partner.mld.link_id(), 11);
            assert_eq!(partner.mld.change_count(), 0xca);
            assert!(partner.mld.updates_included());
            assert!(partner.mld.disabled());
            assert!(partner.bss.ok_or("BSS evidence")?.nontransmitted);
            assert_eq!(
                partner
                    .channel()
                    .and_then(wireless_ieee80211::channel::Channel::frequency_khz),
                Some(5_975_000)
            );
        }
    }
    Ok(())
}

#[test]
fn lookup_merges_only_compatible_evidence_and_checks_entire_stream()
-> Result<(), Box<dyn std::error::Error>> {
    let mut ies = Vec::new();
    ie(&[1, 3, 131, 5, 3, 0x25, 0x20], &mut ies)?;
    ie(
        &[
            0, 16, 131, 5, 7, 2, 1, 2, 3, 4, 5, 0, 0, 0, 0, 8, 127, 3, 0x25, 0x20,
        ],
        &mut ies,
    )?;
    let found = find_partner(&ies, 3, 5)
        .map_err(|e| format!("{e:?}"))?
        .ok_or("partner")?;
    assert!(found.bss.is_some());
    assert!(found.mld.disabled());
    assert_eq!(found.mld.change_count(), 2);
    assert_eq!(find_partner(&ies, 3, 7), Ok(None));
    let mut malformed = ies.clone();
    ie(&[1, 3, 131, 5, 3], &mut malformed)?;
    assert_eq!(find_partner(&malformed, 3, 5), Err(Error::Records));
    malformed = ies.clone();
    malformed.extend([0, 5, 1]);
    assert_eq!(
        find_partner(&malformed, 3, 5),
        Err(Error::Element(ElementError::TruncatedPayload))
    );
    ie(&[1, 3, 131, 9, 3, 0x25, 0x20], &mut ies)?;
    assert_eq!(find_partner(&ies, 3, 5), Err(Error::Ambiguous));
    Ok(())
}

#[test]
fn unknown_operating_classes_and_bad_channel_numbers_stay_unknown()
-> Result<(), Box<dyn std::error::Error>> {
    for (class, number, expected) in [
        (81, 14, Some(2_484_000)),
        (112, 184, Some(4_920_000)),
        (131, 2, Some(5_935_000)),
        (136, 2, None),
        (180, 6, Some(69_120_000)),
        (180, 7, None),
        (81, 0, None),
        (131, 255, None),
    ] {
        let ies = [201, 7, 1, 3, class, number, 0, 0, 0];
        let found = find_partner(&ies, 0, 0)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("partner")?;
        assert_eq!(
            found
                .channel()
                .and_then(wireless_ieee80211::channel::Channel::frequency_khz),
            expected
        );
    }
    Ok(())
}
