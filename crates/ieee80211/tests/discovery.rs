// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::discovery::{Error, Kind, Observation, Ssid};

fn advertisement(subtype: u8, ies: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 36];
    bytes[0] = subtype << 4;
    bytes[4..10].copy_from_slice(&[255; 6]);
    bytes[10..16].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    bytes[16..22].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    bytes[24..32].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    bytes[32..34].copy_from_slice(&100u16.to_le_bytes());
    bytes[34..36].copy_from_slice(&0x431u16.to_le_bytes());
    bytes.extend(ies);
    bytes
}

#[test]
fn discovery_preserves_ie_stream_and_distinguishes_hidden_ssids() -> Result<(), Error> {
    for subtype in [5, 8] {
        let bytes = advertisement(subtype, &[0, 3, b'a', b'b', b'c', 221, 2, 0xff, 0x01]);
        let observed = Observation::parse(&bytes)?;
        assert_eq!(
            observed.kind,
            if subtype == 5 {
                Kind::ProbeResponse
            } else {
                Kind::Beacon
            }
        );
        assert_eq!(observed.timestamp, 0x1122_3344_5566_7788);
        assert_eq!(observed.interval_tu, 100);
        assert_eq!(observed.capability, 0x431);
        assert_eq!(observed.ssid, Ssid::Named(b"abc"));
        assert_eq!(observed.ies, &bytes[36..]);
        // IBSS transmitters need not equal the BSSID.
        assert_ne!(observed.bssid, observed.transmitter);
    }
    for ies in [&[0, 0][..], &[0, 3, 0, 0, 0][..]] {
        assert_eq!(
            Observation::parse(&advertisement(8, ies))?.ssid,
            Ssid::Hidden
        );
    }
    assert_eq!(
        Observation::parse(&advertisement(8, &[]))?.ssid,
        Ssid::Missing
    );
    assert_eq!(
        Observation::parse(&advertisement(8, &[0, 2, 0, b'x']))?.ssid,
        Ssid::Named(&[0, b'x'])
    );
    Ok(())
}

#[test]
fn malformed_or_non_discovery_frames_are_rejected() {
    for subtype in [0, 1, 4, 10, 11, 12, 13] {
        assert_eq!(
            Observation::parse(&advertisement(subtype, &[])).err(),
            Some(Error::InvalidFrame)
        );
    }
    let bytes = advertisement(8, &[0, 0, 0, 0]);
    assert_eq!(Observation::parse(&bytes).err(), Some(Error::DuplicateSsid));
    let bytes = advertisement(8, &[0, 3, b'x']);
    assert!(matches!(Observation::parse(&bytes), Err(Error::Element(_))));
    let mut bytes = advertisement(8, &[]);
    bytes[1] = 0x40;
    assert_eq!(Observation::parse(&bytes).err(), Some(Error::InvalidFrame));
    bytes[1] = 0;
    bytes[16] = 3;
    assert_eq!(
        Observation::parse(&bytes).err(),
        Some(Error::InvalidAddress)
    );
}
