// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    rx_compact::Metadata,
    rx_decap::{self, Admission, Error, Format},
};
use wireless_ieee80211::{
    msdu::{BRIDGE_TUNNEL, RFC1042},
    scatter::Span,
};
use wireless_mac80211::{rx_data::Role, rx_fragments::raw::Cipher};

const DESTINATION: [u8; 6] = [2, 1, 2, 3, 4, 5];
const SOURCE: [u8; 6] = [2, 6, 7, 8, 9, 10];
const BSSID: [u8; 6] = [2, 11, 12, 13, 14, 15];
const ADMISSION: Admission = Admission {
    peer_id: 123,
    transmitter: SOURCE,
    role: Role::AccessPoint,
    local: BSSID,
    four_address: false,
    direct_link_peer: false,
    authorized: true,
    verified_cipher: Cipher::Open,
};

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}
fn wireless_header(protected: bool, aggregate: bool) -> [u8; 26] {
    let mut bytes = [0; 26];
    let fc = 0x0188u16 | (u16::from(protected) << 14);
    bytes[..2].copy_from_slice(&fc.to_le_bytes());
    bytes[4..10].copy_from_slice(&BSSID);
    bytes[10..16].copy_from_slice(&SOURCE);
    bytes[16..22].copy_from_slice(&DESTINATION);
    bytes[22..24].copy_from_slice(&0x1230u16.to_le_bytes());
    bytes[24] = 7 | (u8::from(aggregate) << 7);
    bytes
}
fn descriptor(format: u8, length: usize, cipher: u8, aggregate: bool) -> Result<[u8; 128], String> {
    let mut bytes = [0; 128];
    bytes[10..12].copy_from_slice(&((7u16 << 3) | (3 << 12) | (1 << 2)).to_le_bytes());
    bytes[16..20].copy_from_slice(
        &u32::try_from(length)
            .map_err(|error| format!("{error:?}"))?
            .to_le_bytes(),
    );
    bytes[20..24].copy_from_slice(
        &((u32::from(format) << 8) | (1 << 10) | (1 << 12) | (1 << 19) | (1 << 21)).to_le_bytes(),
    );
    bytes[47] = 128;
    bytes[68..72].copy_from_slice(&(u32::from(cipher) << 2).to_le_bytes());
    bytes[82..84].copy_from_slice(&123u16.to_le_bytes());
    bytes[84..88].copy_from_slice(&((0x123u32 << 20) | 0x2df).to_le_bytes());
    let header = wireless_header(cipher != 7, aggregate);
    bytes[96..120].copy_from_slice(&header[..24]);
    bytes[126..128].copy_from_slice(&header[24..26]);
    Ok(bytes)
}
fn llc(prefix: [u8; 6], protocol: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = prefix.to_vec();
    bytes.extend_from_slice(&protocol.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}
fn eth(protocol: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = DESTINATION.to_vec();
    bytes.extend_from_slice(&SOURCE);
    bytes.extend_from_slice(&protocol.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn four_hardware_formats_produce_identical_ethernet_for_every_split() -> Result<(), String> {
    let payload = b"native wireless payload";
    let snap = llc(RFC1042, 0x0800, payload);
    for (code, format) in [
        (0, Format::Raw),
        (1, Format::NativeWifi),
        (2, Format::EthernetII),
        (3, Format::Ethernet8023),
    ] {
        let frame = match format {
            Format::Raw => {
                let mut bytes = wireless_header(false, false).to_vec();
                bytes.extend_from_slice(&snap);
                bytes.extend_from_slice(&[0; 4]);
                bytes
            }
            Format::NativeWifi => {
                let mut bytes = wireless_header(false, false)[..24].to_vec();
                bytes[0] &= !0x80;
                bytes.extend_from_slice(&snap);
                bytes
            }
            Format::EthernetII => eth(0x0800, payload),
            Format::Ethernet8023 => eth(
                u16::try_from(snap.len()).map_err(|error| format!("{error:?}"))?,
                &snap,
            ),
        };
        let desc = descriptor(code, frame.len(), 7, false)?;
        let metadata = check(Metadata::decode(&desc, &desc))?;
        for split in 0..=frame.len() {
            let slices = [&frame[..split], &[][..], &frame[split..]];
            let received = check(rx_decap::normalize(
                metadata,
                check(Span::new(&slices))?,
                ADMISSION,
            ))?;
            assert_eq!(received.format, format);
            assert_eq!(received.checksum_verified, code >= 2);
            let (header, body) = check(received.single_ethernet())?;
            assert_eq!(header.destination, DESTINATION);
            assert_eq!(header.source, SOURCE);
            assert_eq!(header.protocol, 0x0800);
            assert_eq!(
                body.chunks().flatten().copied().collect::<Vec<_>>(),
                payload
            );
        }
    }
    Ok(())
}

#[test]
fn raw_cipher_overhead_is_removed_only_after_admission() -> Result<(), String> {
    for (code, cipher) in [
        (2, Cipher::Tkip),
        (4, Cipher::TkipMichael),
        (6, Cipher::Ccmp128),
        (8, Cipher::Ccmp256),
        (9, Cipher::Gcmp128),
        (10, Cipher::Gcmp256),
    ] {
        let mut frame = wireless_header(true, false).to_vec();
        frame.resize(frame.len() + cipher.iv(), 0xa5);
        frame.extend_from_slice(&llc(RFC1042, 0x0800, b"payload"));
        frame.resize(
            frame.len() + cipher.trailer() + if cipher == Cipher::TkipMichael { 8 } else { 0 },
            0x5a,
        );
        let desc = descriptor(0, frame.len(), code, false)?;
        let metadata = check(Metadata::decode(&desc, &desc))?;
        let slices = [frame.as_slice()];
        let span = check(Span::new(&slices))?;
        assert_eq!(
            rx_decap::normalize(metadata, span, ADMISSION),
            Err(Error::WrongCipher)
        );
        let admission = Admission {
            verified_cipher: cipher,
            ..ADMISSION
        };
        let received = check(rx_decap::normalize(metadata, span, admission))?;
        let (_, body) = check(received.single_ethernet())?;
        assert_eq!(body.read::<7>(0), Ok(*b"payload"));
        let mut invalid = desc;
        invalid[45] |= 4;
        assert_eq!(
            rx_decap::normalize(
                check(Metadata::decode(&invalid, &invalid))?,
                span,
                admission
            ),
            Err(Error::Unauthenticated)
        );
    }
    Ok(())
}

#[test]
fn controlled_port_and_non_tunnel_llc_are_preserved() -> Result<(), String> {
    for (prefix, protocol, expected) in [
        (RFC1042, 0x80f3, 11),
        (RFC1042, 0x8137, 11),
        (BRIDGE_TUNNEL, 0x80f3, 0x80f3),
        (RFC1042, 0x888e, 0x888e),
    ] {
        let snap = llc(prefix, protocol, b"abc");
        let frame = eth(11, &snap);
        let desc = descriptor(3, frame.len(), 7, false)?;
        let metadata = check(Metadata::decode(&desc, &desc))?;
        let slices = [frame.as_slice()];
        let span = check(Span::new(&slices))?;
        let (header, body) =
            check(check(rx_decap::normalize(metadata, span, ADMISSION))?.single_ethernet())?;
        assert_eq!(header.protocol, expected);
        assert_eq!(body.len(), if expected == 11 { 11 } else { 3 });
        let denied = Admission {
            authorized: false,
            ..ADMISSION
        };
        assert_eq!(
            rx_decap::normalize(metadata, span, denied).is_ok(),
            expected == 0x888e
        );
    }
    Ok(())
}

#[test]
fn hardware_deaggregated_frames_follow_native_mac_address_policy() -> Result<(), String> {
    let mut frame = eth(0x0800, b"payload");
    frame[0] = 4; // AP allows a different subframe destination.
    let desc = descriptor(2, frame.len(), 7, true)?;
    let metadata = check(Metadata::decode(&desc, &desc))?;
    let slices = [frame.as_slice()];
    assert!(rx_decap::normalize(metadata, check(Span::new(&slices))?, ADMISSION).is_ok());
    frame[6] = 4; // But the source must match the transmitting station.
    let slices = [frame.as_slice()];
    assert_eq!(
        rx_decap::normalize(metadata, check(Span::new(&slices))?, ADMISSION),
        Err(Error::InvalidEthernet)
    );
    Ok(())
}
