// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    monitor_status::{Discard, Event, Tlv},
    monitor_telemetry::{
        self as telemetry, COMMON_PHY, Completed, Error, RSSI, START, Sample, State, TIMING,
        USER_PHY, USER_STATS, USER_STATS_EXT, User,
    },
};

fn bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

const fn tlv(tag: u16, user: u8, value: &[u8]) -> Tlv<'_> {
    Tlv {
        header: 0,
        tag,
        declared: 0,
        user,
        value,
    }
}

fn feed(
    cursor: &mut State,
    users: &mut [User; telemetry::USERS],
    ppdu: u32,
    tag: u16,
    user: u8,
    value: &[u8],
) {
    assert!(
        cursor
            .observe(
                users,
                Event::Tlv {
                    ppdu,
                    tlv: tlv(tag, user, value)
                }
            )
            .is_none()
    );
}

fn stats_fixture() -> Vec<u8> {
    bytes(&[
        0,
        0,
        0x0567_8123,
        0x0120_1abc,
        0x1234_5678,
        0xabcd_0000,
        0xdead_beef,
        0x1111,
        0x2222,
        0x1234_5678,
        0x8765_4321,
        0x1234,
        0xfedc_0123,
        0,
        0,
        0,
        0,
        0xf123_4567,
        0,
        0x0fed_cba9,
        0,
        0,
        0x5678,
        0,
    ])
}

#[test]
fn independent_users_and_out_of_order_bitmap_extensions() -> Result<(), String> {
    let mut cursor = State::default();
    let mut users = Box::<[User; telemetry::USERS]>::try_from(
        vec![User::default(); telemetry::USERS].into_boxed_slice(),
    )
    .unwrap_or_else(|_| unreachable!());
    let ppdu = 0x8765_4321;
    assert!(cursor.observe(&mut users, Event::Begin(ppdu)).is_none());
    feed(
        &mut cursor,
        &mut users,
        ppdu,
        START,
        0,
        &bytes(&[
            0xface_4321,
            0x143c_0024,
            0x0123_4567,
            0x89ab_cdef,
            0x7654_3210,
            0,
        ]),
    );
    let ext = bytes(&[0, 2, 3, 4, 5, 6, 7, 0]);
    feed(&mut cursor, &mut users, ppdu, USER_STATS_EXT, 63, &ext);
    let stats = stats_fixture();
    feed(&mut cursor, &mut users, ppdu, USER_STATS, 63, &stats);
    feed(
        &mut cursor,
        &mut users,
        ppdu,
        USER_STATS,
        1,
        &bytes(&[0; 24]),
    );
    let phy = bytes(&[
        0xfabc_4321,
        0x7805_aa6d,
        0x4321_f701,
        0x3f20_1102,
        1,
        2,
        3,
        4,
    ]);
    feed(&mut cursor, &mut users, ppdu, USER_PHY, 63, &phy);
    let Some(Completed::Report(report)) = cursor.observe(&mut users, Event::Complete(ppdu)) else {
        return Err("missing report".into());
    };
    assert_eq!(report.ppdu, ppdu);
    let start = report.common.start.ok_or("start")?;
    assert_eq!(
        (
            start.phy_id,
            start.channel,
            start.frequency,
            start.timestamp
        ),
        (0x4321, 36, 5180, 0x89ab_cdef_0123_4567)
    );
    assert_eq!(start.rxframe_assert_timestamp, 0x7654_3210);
    let user = report.users.get(63).ok_or("user")?;
    let stats = user.stats.ok_or("stats")?;
    assert_eq!(
        (stats.peer, stats.device, stats.fcs_ok, stats.fcs_error),
        (0x123, 2, 0x2bc, 0x567)
    );
    assert_eq!(stats.frame_control, Some(0x1234));
    assert_eq!(stats.qos_control, Some(0xabcd));
    assert_eq!(stats.ht_control, None);
    assert_eq!(
        (stats.bitmap, user.bitmap_ext),
        ([0x1111, 0x2222], Some([2, 3, 4, 5, 6, 7]))
    );
    assert_eq!(
        (stats.good_bytes, stats.bad_bytes),
        (0x0123_4567, 0x01ed_cba9)
    );
    let phy = user.phy.ok_or("phy")?;
    assert_eq!((phy.mcs, phy.nss, phy.gi, phy.bandwidth), (13, 8, 2, 5));
    assert_eq!(
        phy.ru.map(|ru| (ru.kind, ru.start)),
        [(1, 2), (2, 17), (3, 32), (4, 63)]
    );
    let other = report.users.get(1).ok_or("other")?;
    assert!(other.stats.is_some());
    assert_eq!(other.bitmap_ext, None);
    assert_eq!(other.phy, None);
    assert_eq!(report.users.first(), Some(&User::default()));
    Ok(())
}

#[test]
fn malformed_telemetry_is_local_and_discard_clears_pending_users() {
    let mut cursor = State::default();
    let mut users = Box::<[User; telemetry::USERS]>::try_from(
        vec![User::default(); telemetry::USERS].into_boxed_slice(),
    )
    .unwrap_or_else(|_| unreachable!());
    assert!(cursor.observe(&mut users, Event::Begin(1)).is_none());
    feed(&mut cursor, &mut users, 1, USER_STATS, 2, &[0; 95]);
    feed(&mut cursor, &mut users, 1, START, 0, &[0; 24]);
    assert_eq!(
        cursor.observe(&mut users, Event::Complete(1)),
        Some(Completed::Invalid {
            ppdu: 1,
            reason: Error::Length(USER_STATS)
        })
    );
    assert!(cursor.observe(&mut users, Event::Begin(2)).is_none());
    feed(&mut cursor, &mut users, 2, USER_STATS_EXT, 1, &[0; 32]);
    assert!(
        cursor
            .observe(
                &mut users,
                Event::Discard {
                    ppdu: 2,
                    reason: Discard::Truncated
                }
            )
            .is_none()
    );
    assert!(cursor.observe(&mut users, Event::Begin(3)).is_none());
    let empty = Box::<[User; telemetry::USERS]>::try_from(
        vec![User::default(); telemetry::USERS].into_boxed_slice(),
    )
    .unwrap_or_else(|_| unreachable!());
    let expected = telemetry::Report {
        ppdu: 3,
        common: &telemetry::Common::default(),
        users: &empty,
    };
    assert_eq!(
        cursor.observe(&mut users, Event::Complete(3)),
        Some(Completed::Report(expected))
    );
    assert!(cursor.observe(&mut users, Event::Begin(4)).is_none());
    feed(&mut cursor, &mut users, 4, START, 0, &[0; 24]);
    feed(&mut cursor, &mut users, 4, START, 0, &[1; 24]);
    assert_eq!(
        cursor.observe(&mut users, Event::Complete(4)),
        Some(Completed::Invalid {
            ppdu: 4,
            reason: Error::Conflict(START)
        })
    );
}

#[test]
fn checked_common_metadata_and_every_short_record() {
    for (tag, size) in [
        (START, 24),
        (RSSI, 168),
        (TIMING, 112),
        (COMMON_PHY, 16),
        (telemetry::HE_SIG_A_TB, 8),
        (telemetry::HE_SIG_B1, 4),
        (telemetry::HE_SIG_B2_MU, 4),
        (telemetry::HE_SIG_B2_OFDMA, 4),
        (USER_PHY, 32),
        (USER_STATS, 96),
        (USER_STATS_EXT, 32),
    ] {
        for len in 0..size {
            assert_eq!(
                telemetry::decode(tlv(tag, 0, &vec![0; len])),
                Err(Error::Length(tag))
            );
        }
        assert!(telemetry::decode(tlv(tag, 63, &vec![0; size])).is_ok());
        assert_eq!(
            telemetry::decode(tlv(tag, 64, &vec![0; size])),
            Err(Error::User(64))
        );
    }
    let mut rssi = [0; 42];
    rssi[0] = 0x85;
    rssi[41] = 0xb6;
    assert_eq!(
        telemetry::decode(tlv(RSSI, 0, &bytes(&rssi))),
        Ok(Some(Sample::Rssi(telemetry::Rssi {
            reception: 5,
            bandwidth: 4,
            combined: 182
        })))
    );
    let mut timing = [0; 28];
    timing[0] = 0x89ab_cdef;
    timing[1] = 0x1234_5678;
    timing[9] = 0xfedc_ba98;
    assert_eq!(
        telemetry::decode(tlv(TIMING, 0, &bytes(&timing))),
        Ok(Some(Sample::Timing(telemetry::Timing {
            wb_timestamp: 0x1234_5678_89ab_cdef,
            duration: 0xdc_ba98
        })))
    );
    assert_eq!(
        telemetry::decode(tlv(COMMON_PHY, 0, &bytes(&[0, 0, 0x000e_0000, 0]))),
        Ok(Some(Sample::CommonPhy(telemetry::CommonPhy {
            cp: 2,
            ltf: 3
        })))
    );
    assert_eq!(telemetry::decode(tlv(511, 0, &[])), Ok(None));
}

#[test]
fn eht_aggregates_cross_buffers_and_defer_usig_until_complete() -> Result<(), String> {
    use wireless_ath12k::{
        monitor_eht::{self, Format},
        monitor_status::DUMMY,
    };
    let mut state = State::default();
    let mut users = Box::<[User; telemetry::USERS]>::try_from(
        vec![User::default(); telemetry::USERS].into_boxed_slice(),
    )
    .unwrap_or_else(|_| unreachable!());
    let ppdu = 0x1234_5678;
    assert!(state.observe(&mut users, Event::Begin(ppdu)).is_none());
    let first = bytes(&[0x1a5d, 0x1234_5678, 0xdead_beef]);
    let second = bytes(&[0x1a5c, 0x5678_9abc]);
    feed(
        &mut state,
        &mut users,
        ppdu,
        monitor_eht::TAG,
        63,
        &first[..5],
    );
    feed(&mut state, &mut users, ppdu, DUMMY, 0, &[]);
    feed(
        &mut state,
        &mut users,
        ppdu,
        monitor_eht::TAG,
        63,
        &first[5..],
    );
    feed(&mut state, &mut users, ppdu, monitor_eht::TAG, 7, &second);
    feed(
        &mut state,
        &mut users,
        ppdu,
        telemetry::USIG,
        0,
        &bytes(&[0, 2]),
    );
    let Some(Completed::Report(report)) = state.observe(&mut users, Event::Complete(ppdu)) else {
        return Err("missing report".into());
    };
    let a = report.users[63].eht_sig.ok_or("first EHT user")?;
    let b = report.users[7].eht_sig.ok_or("second EHT user")?;
    assert_eq!(a.raw.bytes(), first);
    assert_eq!(b.raw.bytes(), second);
    let a = a.signal.ok_or("first signal")?;
    let b = b.signal.ok_or("second signal")?;
    assert_eq!(a.common.format, Format::MuMimo);
    assert_eq!(a.user_word, Some(0x1234_5678));
    assert_eq!(b.user_word, Some(0x5678_9abc));
    let common = report.common.signals.eht.ok_or("common signal")?;
    assert_eq!(common, a.common.intersection(b.common));
    assert_eq!(common.known & 2, 0);
    assert!(report.users[0].eht_sig.is_none());
    Ok(())
}

#[test]
fn malformed_and_unsupported_eht_metadata_are_ppdu_local() -> Result<(), String> {
    use wireless_ath12k::monitor_eht::{self, Error as EhtError};
    let mut state = State::default();
    let mut users = Box::<[User; telemetry::USERS]>::try_from(
        vec![User::default(); telemetry::USERS].into_boxed_slice(),
    )
    .unwrap_or_else(|_| unreachable!());
    for (ppdu, data, usig, expected) in [
        (1, &[0; 129][..], [0, 2], Error::Eht(EhtError::Overflow)),
        (2, &[0; 7][..], [0, 2], Error::Eht(EhtError::Length)),
    ] {
        assert!(state.observe(&mut users, Event::Begin(ppdu)).is_none());
        feed(&mut state, &mut users, ppdu, monitor_eht::TAG, 0, data);
        feed(
            &mut state,
            &mut users,
            ppdu,
            telemetry::USIG,
            0,
            &bytes(&usig),
        );
        assert_eq!(
            state.observe(&mut users, Event::Complete(ppdu)),
            Some(Completed::Invalid {
                ppdu,
                reason: expected
            })
        );
    }
    assert!(state.observe(&mut users, Event::Begin(3)).is_none());
    feed(&mut state, &mut users, 3, monitor_eht::TAG, 0, &[0; 128]);
    assert!(
        state
            .observe(
                &mut users,
                Event::Discard {
                    ppdu: 3,
                    reason: Discard::Truncated
                }
            )
            .is_none()
    );
    assert!(state.observe(&mut users, Event::Begin(4)).is_none());
    feed(&mut state, &mut users, 4, monitor_eht::TAG, 0, &[0xff; 3]);
    feed(
        &mut state,
        &mut users,
        4,
        telemetry::USIG,
        0,
        &bytes(&[1, 0]),
    );
    let Some(Completed::Report(report)) = state.observe(&mut users, Event::Complete(4)) else {
        return Err("unsupported PHY version must retain the original aggregate".into());
    };
    assert!(report.common.signals.eht.is_none());
    assert_eq!(report.users[0].eht_sig.map(|v| v.signal), Some(None));
    assert_eq!(
        report.users[0].eht_sig.map(|v| v.raw.bytes().len()),
        Some(3)
    );
    Ok(())
}

#[test]
fn he_b_records_and_common_allocation_remain_independent() -> Result<(), String> {
    let mut state = State::default();
    let mut users = Box::<[User; telemetry::USERS]>::try_from(
        vec![User::default(); telemetry::USERS].into_boxed_slice(),
    )
    .unwrap_or_else(|_| unreachable!());
    assert!(state.observe(&mut users, Event::Begin(8)).is_none());
    feed(
        &mut state,
        &mut users,
        8,
        telemetry::HE_SIG_B1,
        63,
        &bytes(&[0x8000_0042]),
    );
    feed(
        &mut state,
        &mut users,
        8,
        telemetry::HE_SIG_B2_MU,
        63,
        &bytes(&[0x9000_0001, 0x203]),
    );
    feed(
        &mut state,
        &mut users,
        8,
        telemetry::HE_SIG_B2_OFDMA,
        2,
        &bytes(&[0x8000_0002]),
    );
    feed(
        &mut state,
        &mut users,
        8,
        telemetry::HE_SIG_A_MU,
        0,
        &bytes(&[0, 0x8000_0000]),
    );
    let Some(Completed::Report(report)) = state.observe(&mut users, Event::Complete(8)) else {
        return Err("missing HE report".into());
    };
    assert_eq!(report.common.signals.he_b1_20mhz, Some(0x42));
    assert_eq!(
        report.users[63].he_b2_mu.ok_or("MU record")?.extension,
        Some(0x203)
    );
    assert!(report.users[63].he_b2_ofdma.is_none());
    assert_eq!(
        report.users[2].he_b2_ofdma.ok_or("OFDMA record")?.extension,
        None
    );
    assert!(report.users[2].he_b2_mu.is_none());
    assert!(state.observe(&mut users, Event::Begin(9)).is_none());
    let Some(Completed::Report(report)) = state.observe(&mut users, Event::Complete(9)) else {
        return Err("missing empty HE report".into());
    };
    assert_eq!(report.common.signals.he_b1_20mhz, None);
    assert_eq!(report.users[63].he_b1.records(), []);
    assert!(report.users[63].he_b2_mu.is_none());
    Ok(())
}
