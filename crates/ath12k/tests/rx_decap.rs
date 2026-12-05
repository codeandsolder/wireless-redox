// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    rx_compact::Metadata,
    rx_decap::{self, Admission, Error, Format},
};
use wireless_ieee80211::{
    msdu::{BRIDGE_TUNNEL, RFC1042},
    scatter::Span,
};
use wireless_mac80211::{
    rx_data::{AggregateFormat, DeliveryFrame, Role},
    rx_fragments::raw::Cipher,
};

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
    port: wireless_mac80211::rx_data::Port {
        authorized: true,
        protocol: 0x888e,
    },
    verified_cipher: Cipher::Open,
};

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}
fn single(
    received: rx_decap::Received<'_>,
) -> Result<(wireless_ieee80211::msdu::EthernetHeader, Span<'_>), String> {
    let mut frames = check(received.deliveries(AggregateFormat::Plain))?;
    let frame = check(frames.next().ok_or("missing frame")?)?;
    assert!(frames.next().is_none());
    match frame {
        DeliveryFrame::Ethernet(frame) => Ok((frame.header, frame.payload)),
        DeliveryFrame::Mesh(_) => Err("unexpected mesh".to_owned()),
    }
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
            let received = check(rx_decap::normalize_verified(
                metadata,
                check(Span::new(&slices))?,
                ADMISSION,
            ))?;
            assert_eq!(received.format, format);
            assert_eq!(received.checksum_verified, code >= 2);
            let (header, body) = single(received)?;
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
            rx_decap::normalize_verified(metadata, span, ADMISSION),
            Err(Error::WrongCipher)
        );
        let admission = Admission {
            verified_cipher: cipher,
            ..ADMISSION
        };
        let received = check(rx_decap::normalize_verified(metadata, span, admission))?;
        let (_, body) = single(received)?;
        assert_eq!(body.read::<7>(0), Ok(*b"payload"));
        let mut invalid = desc;
        invalid[45] |= 4;
        assert_eq!(
            rx_decap::normalize_verified(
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
        let (header, body) = single(check(rx_decap::normalize_verified(
            metadata, span, ADMISSION,
        ))?)?;
        assert_eq!(header.protocol, expected);
        assert_eq!(body.len(), if expected == 11 { 11 } else { 3 });
        for control_protocol in [0x888e, 0x80f3] {
            let denied = Admission {
                port: wireless_mac80211::rx_data::Port {
                    authorized: false,
                    protocol: control_protocol,
                },
                ..ADMISSION
            };
            assert_eq!(
                check(rx_decap::normalize_verified(metadata, span, denied))?
                    .deliveries(AggregateFormat::Plain)
                    .is_ok(),
                expected == control_protocol
            );
        }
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
    assert!(rx_decap::normalize_verified(metadata, check(Span::new(&slices))?, ADMISSION).is_ok());
    frame[6] = 4; // But the source must match the transmitting station.
    let slices = [frame.as_slice()];
    assert_eq!(
        rx_decap::normalize_verified(metadata, check(Span::new(&slices))?, ADMISSION),
        Err(Error::InvalidSubframeAddress)
    );
    Ok(())
}

fn append_subframe(
    bytes: &mut Vec<u8>,
    source: [u8; 6],
    protocol: u16,
    payload: &[u8],
    pad: bool,
) -> Result<(), String> {
    let snap = llc(RFC1042, protocol, payload);
    bytes.extend_from_slice(&DESTINATION);
    bytes.extend_from_slice(&source);
    bytes.extend_from_slice(
        &u16::try_from(snap.len())
            .map_err(|error| format!("{error:?}"))?
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&snap);
    if pad {
        // The aggregate begins immediately after the 26-byte QoS header.
        bytes.resize(26 + (bytes.len() - 26).next_multiple_of(4), 0);
    }
    Ok(())
}

#[test]
fn raw_aggregate_delivery_filters_each_subframe_and_never_partially_validates() -> Result<(), String>
{
    let mut frame = wireless_header(false, true).to_vec();
    append_subframe(&mut frame, SOURCE, 0x0800, b"ordinary", true)?;
    append_subframe(&mut frame, [4, 1, 2, 3, 4, 5], 0x888e, b"forged", true)?;
    append_subframe(&mut frame, SOURCE, 0x888e, b"control", false)?;
    frame.extend_from_slice(&[0; 4]);
    let desc = descriptor(0, frame.len(), 7, true)?;
    let metadata = check(Metadata::decode(&desc, &desc))?;
    for split in 0..=frame.len() {
        let slices = [&frame[..split], &[][..], &frame[split..]];
        let span = check(Span::new(&slices))?;
        for authorized in [false, true] {
            let admission = Admission {
                port: wireless_mac80211::rx_data::Port {
                    authorized,
                    protocol: 0x888e,
                },
                ..ADMISSION
            };
            let received = check(rx_decap::normalize_verified(metadata, span, admission))?;
            let delivery = check(received.deliveries(AggregateFormat::Plain))?;
            assert_eq!(
                delivery.layout(),
                Some(wireless_ieee80211::msdu::Layout::Plain)
            );
            let mut protocols = Vec::new();
            for frame in delivery {
                let DeliveryFrame::Ethernet(frame) = check(frame)? else {
                    return Err("unexpected mesh".to_owned());
                };
                assert_eq!(frame.header.source, SOURCE);
                if frame.header.protocol == 0x888e {
                    assert_eq!(frame.payload, Span::linear(b"control"));
                } else {
                    assert_eq!(frame.payload, Span::linear(b"ordinary"));
                }
                protocols.push(frame.header.protocol);
            }
            assert_eq!(
                protocols,
                if authorized {
                    vec![0x0800, 0x888e]
                } else {
                    vec![0x888e]
                }
            );
        }
    }
    // The final MSDU is truncated, but its original length field is retained.
    frame.remove(frame.len() - 5);
    let desc = descriptor(0, frame.len(), 7, true)?;
    let received = check(rx_decap::normalize_verified(
        check(Metadata::decode(&desc, &desc))?,
        Span::linear(&frame),
        ADMISSION,
    ))?;
    assert_eq!(
        received.deliveries(AggregateFormat::Plain).err(),
        Some(Error::Mac(wireless_mac80211::rx_data::Error::Wire(
            wireless_ieee80211::msdu::Error::TruncatedSubframe
        )))
    );
    Ok(())
}

#[test]
fn mesh_delivery_retains_forwarding_metadata_and_never_delivers_on_closed_port()
-> Result<(), String> {
    let mut frame = wireless_header(false, false).to_vec();
    frame[1] = 2; // From DS: mesh group addressing.
    frame[25] = 1;
    frame.extend_from_slice(&[1, 9, 0x78, 0x56, 0x34, 0x12]);
    frame.extend_from_slice(&SOURCE);
    frame.extend_from_slice(&llc(RFC1042, 0x0800, b"mesh payload"));
    frame.extend_from_slice(&[0; 4]);
    let mut desc = descriptor(0, frame.len(), 7, false)?;
    desc[10..12].copy_from_slice(&((7u16 << 3) | (3 << 12) | (1 << 14)).to_le_bytes());
    desc[22] |= 0x40; // mesh-control-present
    desc[96..120].copy_from_slice(&frame[..24]);
    desc[126..128].copy_from_slice(&frame[24..26]);
    let metadata = check(Metadata::decode(&desc, &desc))?;
    let admission = Admission {
        role: Role::Mesh,
        ..ADMISSION
    };
    for split in 0..=frame.len() {
        let slices = [&frame[..split], &frame[split..]];
        let span = check(Span::new(&slices))?;
        let received = check(rx_decap::normalize_verified(metadata, span, admission))?;
        let mut delivery = check(received.deliveries(AggregateFormat::DetectMesh))?;
        let DeliveryFrame::Mesh(subframe) = check(delivery.next().ok_or("missing mesh")?)? else {
            return Err("mesh bypassed forwarding".to_owned());
        };
        let mesh = subframe.mesh.ok_or("missing control")?;
        assert_eq!(mesh.ttl, 9);
        assert_eq!(mesh.sequence, 0x1234_5678);
        let eth = check(subframe.ethernet())?;
        assert_eq!(eth.header.source, SOURCE);
        assert_eq!(eth.payload, Span::linear(b"mesh payload"));
        assert!(delivery.next().is_none());
        let denied = Admission {
            port: wireless_mac80211::rx_data::Port {
                authorized: false,
                protocol: 0x888e,
            },
            ..admission
        };
        let received = check(rx_decap::normalize_verified(metadata, span, denied))?;
        assert_eq!(
            received.deliveries(AggregateFormat::DetectMesh).err(),
            Some(Error::Mac(wireless_mac80211::rx_data::Error::ClosedPort))
        );
    }
    Ok(())
}
