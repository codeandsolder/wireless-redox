// SPDX-License-Identifier: GPL-2.0-only
use wireless_cfg80211::regulatory::{Edca, Wmm};
use wireless_mt7925::edca::{Error, Negotiated, Params};

type Test = Result<(), Error>;

// Independent WMM wire fixture: shuffled ACI records, ACM for VI and VO,
// ECW zero for voice, explicit nonzero 16-bit TXOP in 32 us units.
const WMM: [u8; 26] = [
    221, 24, 0, 0x50, 0xf2, 2, 1, 1, 0x8d, 0, 0x72, 0x20, 0x34, 0x12, 0x27, 0xa4, 0, 0, 0x52, 0x43,
    94, 0, 0x03, 0xa4, 0, 0,
];

#[test]
fn parameter_set_programs_each_actual_aci() -> Test {
    let n = Negotiated::from_ies(&WMM, true, false)?;
    assert_eq!(n.parameter_set, Some(13));
    assert_eq!(n.scheduler().admission_required, 0xf0);
    assert_eq!(
        n.queues.voice,
        Params {
            aifs: 2,
            cw_min: 0,
            cw_max: 3,
            txop: 0x1234
        }
    );
    assert_eq!(n.queues.background.aifs, 7);
    let bytes = n.queues.encode(2)?;
    assert_eq!(&bytes[..4], &[2, 0, 0, 0]);
    assert_eq!(&bytes[4..16], &[0, 0, 12, 0, 0, 15, 4, 10, 0, 0, 3, 0]);
    assert_eq!(&bytes[16..28], &[0, 0, 12, 0, 1, 15, 4, 10, 0, 0, 7, 0]);
    assert_eq!(&bytes[28..40], &[0, 0, 12, 0, 2, 15, 3, 4, 94, 0, 2, 0]);
    assert_eq!(&bytes[40..], &[0, 0, 12, 0, 3, 15, 0, 2, 0x34, 0x12, 2, 0]);
    Ok(())
}

#[test]
fn missing_tables_use_explicit_phy_defaults_and_legacy_dcf() -> Test {
    let info = [221, 7, 0, 0x50, 0xf2, 2, 0, 1, 0];
    let n = Negotiated::from_ies(&info, true, true)?;
    assert_eq!(n.parameter_set, None);
    assert_eq!(n.queues.best_effort.cw_min, 31);
    assert_eq!(n.queues.video.txop, 188);
    assert_eq!(n.queues.voice.txop, 102);
    let n = Negotiated::from_ies(&[], true, false)?;
    assert_eq!(n.queues.best_effort.cw_min, 15);
    assert_eq!(n.queues.video.txop, 94);
    assert_eq!(n.queues.voice.txop, 47);
    let n = Negotiated::from_ies(&WMM, false, false)?;
    assert_eq!(n.admission_required, 0);
    assert_eq!(n.queues.best_effort, n.queues.voice);
    assert_eq!(n.queues.voice.txop, 0);
    assert_eq!(n.queues.voice.aifs, 2);
    Ok(())
}

#[test]
fn duplicate_ac_conflicting_tables_and_malformed_ie_are_rejected() -> Test {
    let mut standard = vec![12, 18];
    standard.extend_from_slice(&WMM[8..]);
    let original = Negotiated::from_ies(&WMM, true, false)?;
    assert_eq!(Negotiated::from_ies(&standard, true, false)?, original);
    let mut both = WMM.to_vec();
    both.extend_from_slice(&standard);
    assert_eq!(Negotiated::from_ies(&both, true, false)?, original);
    both[34] ^= 1;
    assert_eq!(
        Negotiated::from_ies(&both, true, false),
        Err(Error::Element)
    );
    for (offset, value) in [(7, 2), (10, 0x71), (11, 0x12), (14, 0x67)] {
        let mut malformed = WMM;
        malformed[offset] = value;
        assert_eq!(
            Negotiated::from_ies(&malformed, true, false),
            Err(Error::Element)
        );
    }
    assert_eq!(
        Negotiated::from_ies(&WMM[..25], true, false),
        Err(Error::Element)
    );
    let mut duplicate = WMM.to_vec();
    duplicate.extend(WMM);
    assert_eq!(
        Negotiated::from_ies(&duplicate, true, false),
        Err(Error::Element)
    );
    Ok(())
}

#[test]
fn all_waveform_limits_constrain_hardware_without_losing_acm() -> Test {
    let mut n = Negotiated::from_ies(&WMM, true, false)?;
    let limit = Edca {
        cw_min: 15,
        cw_max: 31,
        cot: 10,
        aifsn: 4,
    };
    let other = Edca {
        cw_min: 31,
        cw_max: 63,
        cot: 5,
        aifsn: 6,
    };
    n.constrain(Wmm {
        client: [limit; 4],
        ap: [other; 4],
    });
    n.constrain(Wmm {
        client: [other, limit, limit, limit],
        ap: [limit; 4],
    });
    assert_eq!(n.scheduler().admission_required, 0xf0);
    assert_eq!(
        n.queues.voice,
        Params {
            aifs: 6,
            cw_min: 31,
            cw_max: 63,
            txop: 5
        }
    );
    assert_eq!(
        n.queues.video,
        Params {
            aifs: 4,
            cw_min: 15,
            cw_max: 31,
            txop: 10
        }
    );
    assert_eq!(n.queues.background.txop, 0);
    assert_eq!(n.queues.encode(0)?[46..51], [5, 6, 5, 0, 6]);
    Ok(())
}
