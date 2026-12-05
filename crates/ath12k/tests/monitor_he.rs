// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    monitor_he::{SignalB, allocation_20mhz, metadata},
    monitor_telemetry::{Coding, Common, CommonPhy, Ru, Signals, User, UserPhy},
};
use wireless_ieee80211::radiotap::Phy;

const INTEGRITY: u32 = 1 << 31;
const EMPTY: Ru = Ru { kind: 15, start: 0 };

const fn phy(reception: u32, bandwidth: u32, ru: [Ru; 4]) -> UserPhy {
    UserPhy {
        phy_id: 1,
        rssi: 0,
        packet_type: 4,
        reception,
        mcs: 5,
        gi: 0,
        ranging: false,
        stream_bitmap: 3,
        bandwidth,
        dl_user: 0,
        content_channel: false,
        nss: 2,
        stream_offset: 0,
        coding: Coding {
            stbc: false,
            dcm: false,
            ldpc: true,
        },
        ru,
        fd_rssi: [0; 4],
    }
}

fn he_fields(phy: UserPhy, signals: Signals, user: &User) -> ([u16; 6], Option<[u8; 12]>) {
    let Some(Phy::He { data, mu }) = metadata(
        phy,
        Common {
            signals,
            ..Common::default()
        },
        user,
    ) else {
        unreachable!("valid HE fixture")
    };
    (data, mu)
}

#[test]
fn su_and_extended_su_training_and_allocation() {
    let user = User::default();
    for (cp, (gi, ltf)) in [(0, 1), (0, 2), (1, 2), (2, 3)].into_iter().enumerate() {
        let cp = u32::try_from(cp).unwrap_or_default();
        let phy = UserPhy {
            gi: [0, 2, 3][gi],
            ..phy(0, 2, [EMPTY; 4])
        };
        let a = 1
            | (1 << 1)
            | (1 << 2)
            | (5 << 3)
            | (42 << 8)
            | (9 << 15)
            | (2 << 19)
            | (cp << 21)
            | (1 << 23);
        let b = INTEGRITY | 0x35 | (1 << 7) | (1 << 8) | (1 << 10) | (2 << 11) | (1 << 13);
        let (data, mu) = he_fields(
            phy,
            Signals {
                he_su: Some([a, b]),
                ..Signals::default()
            },
            &user,
        );
        assert!(mu.is_none());
        assert_eq!(
            data,
            [
                0xc7fc,
                0x007e,
                0x65ea,
                9,
                0xa000
                    | 0x4000
                    | 0x100
                    | (u16::try_from(gi).unwrap_or_default() << 4)
                    | (ltf << 6)
                    | 2,
                0x3502
            ]
        );
    }
    for (bw, ru_size, offset) in [(0, 7, 0), (1, 6, 1)] {
        let (data, _) = he_fields(
            phy(0, 0, [EMPTY; 4]),
            Signals {
                he_su: Some([
                    1 | (5 << 3) | (bw << 19) | (1 << 23),
                    INTEGRITY | (1 << 26) | (1 << 7),
                ]),
                ..Signals::default()
            },
            &user,
        );
        assert_eq!(data[0] & 3, 1);
        assert_eq!(data[4] & 15, ru_size);
        assert_eq!(data[1] & 0x7f00, 0x4000 | offset << 8);
    }
    assert!(
        metadata(
            phy(0, 0, [EMPTY; 4]),
            Common {
                signals: Signals {
                    he_su: Some([1, 0]),
                    ..Signals::default()
                },
                ..Common::default()
            },
            &user
        )
        .is_none()
    );
}

#[test]
fn mu_bandwidth_puncturing_and_zero_based_sig_b_symbols() {
    let user = User::default();
    for (bw, (width, puncture)) in [
        (0, 0),
        (1, 0),
        (2, 0),
        (3, 0),
        (2, 1),
        (2, 2),
        (3, 1),
        (3, 2),
    ]
    .into_iter()
    .enumerate()
    {
        for symbols in 0..16 {
            let a = (5 << 1)
                | (1 << 4)
                | (17 << 5)
                | (9 << 11)
                | (u32::try_from(bw).unwrap_or_default() << 15)
                | (symbols << 18)
                | (1 << 23);
            let b = INTEGRITY | (1 << 8) | (1 << 11);
            let (data, extra) = he_fields(
                phy(2, width, [Ru { kind: 5, start: 0 }, EMPTY, EMPTY, EMPTY]),
                Signals {
                    he_mu: Some([a, b]),
                    he_b1_20mhz: Some(0x99),
                    ..Signals::default()
                },
                &user,
            );
            let extra = extra.unwrap_or_default();
            assert_eq!(data[2] & 0x80, 0, "SIG-B MCS bit is not UL/DL");
            assert_eq!(data[3], 9);
            assert_eq!(data[4] & 15, 7);
            assert_eq!(
                u16::from_le_bytes([extra[0], extra[1]]),
                0xc075 | if bw == 0 { 0x100 } else { 0 }
            );
            assert_eq!(
                u16::from_le_bytes([extra[2], extra[3]]),
                0x0404
                    | u16::try_from(width).unwrap_or_default()
                    | (u16::try_from(symbols).unwrap_or_default() << 4)
                    | puncture << 8
            );
            assert_eq!(extra[4], if bw == 0 { 0x99 } else { 0 });
            assert_eq!(&extra[5..], &[0; 7]);
        }
    }
}

#[test]
fn independently_qualified_mu_and_ofdma_users() {
    let signals = Signals {
        he_mu: Some([(1 << 15) | (1 << 23), INTEGRITY]),
        ..Signals::default()
    };
    let mu_phy = phy(1, 1, [EMPTY; 4]);
    let raw = INTEGRITY | 0x17a | (5 << 15) | (1 << 20) | (1 << 28);
    let mut user = User {
        he_b2_mu: Some(SignalB {
            raw,
            extension: Some(0x102),
        }),
        ..User::default()
    };
    let (data, _) = he_fields(mu_phy, signals, &user);
    assert_eq!(data[3] >> 4, 0x17a);
    assert_ne!(data[0] & 0x800, 0);
    // Bit 31 is integrity; never use it as the highest NSTS bit.
    for bad in [
        raw ^ INTEGRITY,
        raw ^ (1 << 28),
        raw ^ (1 << 15),
        raw ^ (1 << 20),
    ] {
        user.he_b2_mu = Some(SignalB {
            raw: bad,
            extension: None,
        });
        let (data, _) = he_fields(mu_phy, signals, &user);
        assert_eq!(data[0] & 0x800, 0);
        assert_eq!(data[3] >> 4, 0);
    }
    let raw = INTEGRITY | 0x3aa | (1 << 11) | (1 << 14) | (5 << 15) | (1 << 20);
    user.he_b2_ofdma = Some(SignalB {
        raw,
        extension: Some(0x203),
    });
    let (data, _) = he_fields(
        phy(2, 3, [EMPTY, Ru { kind: 3, start: 7 }, EMPTY, EMPTY]),
        signals,
        &user,
    );
    assert_eq!(data[3] >> 4, 0x3aa);
    assert_eq!(data[1] & 0xff11, 0x4710);
    assert_eq!(data[4] & 0x400f, 0x4006);
}

#[test]
fn trigger_signal_and_conflicting_training() {
    let user = User::default();
    let common = Common {
        signals: Signals {
            he_tb: Some([(43 << 1) | (0x1234 << 7) | (3 << 24), INTEGRITY | 0x77]),
            ..Signals::default()
        },
        phy: Some(CommonPhy { cp: 2, ltf: 2 }),
        ..Common::default()
    };
    let Some(Phy::He { data, mu }) = metadata(
        phy(5, 3, [Ru { kind: 6, start: 1 }, EMPTY, EMPTY, EMPTY]),
        common,
        &user,
    ) else {
        unreachable!()
    };
    assert!(mu.is_none());
    assert_eq!(data, [0x7ef7, 0x4142, 0x25ab, 0x1234, 0xc8, 0x7702]);
    assert_eq!(data[5] & 0xe0, 0);
    let (data, _) = he_fields(
        phy(1, 0, [EMPTY; 4]),
        Signals {
            he_mu: Some([3 << 23, INTEGRITY]),
            ..Signals::default()
        },
        &user,
    );
    assert_eq!(data[1] & 2, 0);
    assert_eq!(data[4] & 0xf0, 0xc0);
}

#[test]
fn b1_observations_do_not_guess_a_wideband_placement() {
    let mut users = [User::default(); 2];
    users[0].he_b1.push(INTEGRITY | 0x42);
    users[1].he_b1.push(0x57); // CRC failure.
    assert_eq!(allocation_20mhz(&users), Some(0x42));
    users[1].he_b1.push(INTEGRITY | 0x42);
    assert_eq!(allocation_20mhz(&users), Some(0x42));
    users[1].he_b1.push(INTEGRITY | 0x43);
    assert_eq!(allocation_20mhz(&users), None);
    for v in 0..10 {
        users[0].he_b1.push(INTEGRITY | v);
    }
    assert!(users[0].he_b1.overflowed());
    assert_eq!(users[0].he_b1.records().len(), 8);
}
