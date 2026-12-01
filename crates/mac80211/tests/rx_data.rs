// SPDX-License-Identifier: GPL-2.0-only

use wireless_ieee80211::{
    frame::Frame,
    msdu::{Error as WireError, Layout, MeshLength, RFC1042},
};
use wireless_mac80211::rx_data::{Admission, AggregateFormat, CipherClass, Data, Error, Role};

const A1: [u8; 6] = [2, 1, 1, 1, 1, 1];
const A2: [u8; 6] = [4, 2, 2, 2, 2, 2];
const A3: [u8; 6] = [6, 3, 3, 3, 3, 3];
const A4: [u8; 6] = [8, 4, 4, 4, 4, 4];
const GROUP: [u8; 6] = [1, 2, 3, 4, 5, 6];
const BODY: [u8; 11] = [0xaa, 0xaa, 3, 0, 0, 0, 8, 0, 1, 2, 3];
const ADMISSION: Admission = Admission {
    known_peer: true,
    four_address: false,
    direct_link_peer: false,
    cipher: CipherClass::Modern,
};

fn frame(subtype: u8, ds: u8, aggregate: bool, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 24];
    bytes[0] = 8 | (subtype << 4);
    bytes[1] = ds;
    bytes[4..10].copy_from_slice(&A1);
    bytes[10..16].copy_from_slice(&A2);
    bytes[16..22].copy_from_slice(&A3);
    if ds & 3 == 3 {
        bytes.extend_from_slice(&A4);
    }
    if subtype & 8 != 0 {
        bytes.extend_from_slice(&[if aggregate { 0x80 } else { 0 }, 0]);
    }
    bytes.extend_from_slice(body);
    bytes
}

fn data(bytes: &[u8], role: Role, local: [u8; 6], offset: usize) -> Result<Data<'_>, Error> {
    Data::parse(
        Frame::parse(bytes).map_err(|_| Error::Truncated)?,
        role,
        local,
        offset,
    )
}

fn subframe(
    bytes: &mut Vec<u8>,
    da: [u8; 6],
    sa: [u8; 6],
    body: &[u8],
    pad: bool,
) -> Result<(), Error> {
    let length = u16::try_from(body.len()).map_err(|_| Error::Wire(WireError::LengthOverflow))?;
    bytes.extend_from_slice(&da);
    bytes.extend_from_slice(&sa);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(body);
    if pad {
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }
    Ok(())
}

#[test]
fn all_data_subtypes_and_interface_distribution_modes() -> Result<(), Error> {
    for (role, mask) in [
        (Role::AccessPoint, 0b0010),
        (Role::ApVlan, 0b1010),
        (Role::P2pGo, 0b0010),
        (Role::Station, 0b1101),
        (Role::P2pClient, 0b0100),
        (Role::Mesh, 0b1100),
        (Role::AdHoc, 0b0001),
        (Role::Ocb, 0b0001),
        (Role::NanData, 0b0001),
    ] {
        for subtype in 0..16 {
            for ds in 0..4 {
                let bytes = frame(subtype, ds, false, &BODY);
                let result = data(&bytes, role, A4, 0);
                if subtype & 4 != 0 {
                    assert_eq!(result.err(), Some(Error::NoData));
                } else if mask & (1 << ds) == 0 {
                    assert_eq!(result.err(), Some(Error::InvalidDistribution));
                } else {
                    let parsed = result?;
                    if role != Role::Mesh {
                        let decoded = parsed.single()?.ethernet()?;
                        let (da, sa) = match ds {
                            0 => (A1, A2),
                            1 => (A3, A2),
                            2 => (A1, A3),
                            _ => (A3, A4),
                        };
                        assert_eq!(decoded.header.destination, da);
                        assert_eq!(decoded.header.source, sa);
                        assert_eq!(decoded.header.protocol, 0x0800);
                        assert_eq!(decoded.payload.contiguous(), Some([1, 2, 3].as_slice()));
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn reflection_and_explicit_payload_offset() -> Result<(), Error> {
    let mut body = vec![0; 8];
    body.extend_from_slice(&BODY);
    let mut bytes = frame(0, 2, false, &body);
    assert_eq!(
        data(&bytes, Role::Station, A4, 8)?
            .single()?
            .ethernet()?
            .payload
            .contiguous(),
        Some([1, 2, 3].as_slice())
    );
    assert_eq!(
        data(&bytes, Role::Station, A4, body.len() + 1).err(),
        Some(Error::Truncated)
    );
    bytes[4..10].copy_from_slice(&GROUP);
    assert_eq!(
        data(&bytes, Role::Station, A3, 8).err(),
        Some(Error::ReflectedMulticast)
    );
    assert!(data(&bytes, Role::Station, A4, 8).is_ok());
    Ok(())
}

#[test]
fn aggregate_address_checks_by_role() -> Result<(), Error> {
    let mut aggregate = Vec::new();
    subframe(&mut aggregate, A1, A2, &BODY, true)?;
    subframe(&mut aggregate, A3, A2, &BODY, true)?;
    subframe(&mut aggregate, GROUP, A2, &BODY, true)?;
    subframe(&mut aggregate, A1, A4, &BODY, true)?;
    subframe(&mut aggregate, A3, A4, &BODY, true)?;
    subframe(&mut aggregate, GROUP, A4, &BODY, false)?;

    let ap = frame(8, 1, true, &aggregate);
    let ap = data(&ap, Role::AccessPoint, A1, 0)?.aggregate(ADMISSION, AggregateFormat::Plain)?;
    assert_eq!(ap.subframe_count(), 6);
    assert_eq!(
        ap.subframes()
            .map(|frame| (frame.destination, frame.source))
            .collect::<Vec<_>>(),
        [(A1, A2), (A3, A2), (GROUP, A2)]
    );

    let station = frame(8, 2, true, &aggregate);
    let station =
        data(&station, Role::Station, A1, 0)?.aggregate(ADMISSION, AggregateFormat::Plain)?;
    assert_eq!(
        station
            .subframes()
            .map(|frame| (frame.destination, frame.source))
            .collect::<Vec<_>>(),
        [(A1, A2), (GROUP, A2), (A1, A4), (GROUP, A4)]
    );

    let direct = frame(8, 0, true, &aggregate);
    let direct = data(&direct, Role::Station, A1, 0)?.aggregate(
        Admission {
            direct_link_peer: true,
            ..ADMISSION
        },
        AggregateFormat::Plain,
    )?;
    assert_eq!(
        direct
            .subframes()
            .map(|frame| (frame.destination, frame.source))
            .collect::<Vec<_>>(),
        [(A1, A2), (GROUP, A2)]
    );

    let four = frame(8, 3, true, &aggregate);
    let parsed = data(&four, Role::Station, A1, 0)?;
    assert_eq!(
        parsed.aggregate(ADMISSION, AggregateFormat::Plain).err(),
        Some(Error::InvalidFourAddress)
    );
    let four = parsed.aggregate(
        Admission {
            four_address: true,
            ..ADMISSION
        },
        AggregateFormat::Plain,
    )?;
    assert_eq!(four.subframes().count(), 6);
    Ok(())
}

#[test]
fn aggregate_admission_and_transactional_validation() -> Result<(), Error> {
    let mut aggregate = Vec::new();
    subframe(&mut aggregate, A3, A2, &BODY, true)?;
    subframe(&mut aggregate, A4, A2, &BODY, false)?;
    let bytes = frame(8, 1, true, &aggregate);
    let parsed = data(&bytes, Role::AccessPoint, A1, 0)?;
    assert_eq!(parsed.single().err(), Some(Error::AggregateRequired));
    assert_eq!(
        parsed
            .aggregate(
                Admission {
                    known_peer: false,
                    ..ADMISSION
                },
                AggregateFormat::Plain
            )
            .err(),
        Some(Error::UnknownPeer)
    );
    assert_eq!(
        parsed
            .aggregate(
                Admission {
                    cipher: CipherClass::Legacy,
                    ..ADMISSION
                },
                AggregateFormat::Plain
            )
            .err(),
        Some(Error::LegacyCipher)
    );
    assert_eq!(
        parsed
            .aggregate(ADMISSION, AggregateFormat::Mesh(MeshLength::Included))
            .err(),
        Some(Error::UnexpectedMeshLayout)
    );
    let truncated = data(&bytes[..bytes.len() - 1], Role::AccessPoint, A1, 0)?;
    assert_eq!(
        truncated.aggregate(ADMISSION, AggregateFormat::Plain).err(),
        Some(Error::Wire(WireError::TruncatedSubframe))
    );
    let mut multicast = bytes.clone();
    multicast[4..10].copy_from_slice(&GROUP);
    assert_eq!(
        data(&multicast, Role::AccessPoint, A1, 0)?
            .aggregate(ADMISSION, AggregateFormat::Plain)
            .err(),
        Some(Error::MulticastReceiver)
    );
    let single = frame(8, 1, false, &BODY);
    assert_eq!(
        data(&single, Role::AccessPoint, A1, 0)?
            .aggregate(ADMISSION, AggregateFormat::Plain)
            .err(),
        Some(Error::SingleMsduRequired)
    );
    let mut injected = Vec::new();
    subframe(&mut injected, RFC1042, A4, &BODY, true)?;
    subframe(&mut injected, A3, A2, &BODY, false)?;
    let injected = frame(8, 1, true, &injected);
    assert_eq!(
        data(&injected, Role::AccessPoint, A1, 0)?
            .aggregate(ADMISSION, AggregateFormat::Plain)
            .err(),
        Some(Error::Wire(WireError::AggregationInjection))
    );
    Ok(())
}

#[test]
fn mesh_forwarding_metadata_retained_until_ethernet_delivery() -> Result<(), Error> {
    let mut mesh = vec![2, 9, 0x78, 0x56, 0x34, 0x12];
    mesh.extend_from_slice(&A1);
    mesh.extend_from_slice(&A2);
    mesh.extend_from_slice(&BODY);
    let bytes = frame(8, 3, false, &mesh);
    let single = data(&bytes, Role::Mesh, A4, 0)?.single()?;
    let control = single.mesh.ok_or(Error::Truncated)?;
    assert_eq!(control.ttl, 9);
    assert_eq!(control.sequence, 0x1234_5678);
    let decoded = single.ethernet()?;
    assert_eq!(decoded.header.destination, A1);
    assert_eq!(decoded.header.source, A2);
    assert_eq!(decoded.payload.contiguous(), Some([1, 2, 3].as_slice()));

    let mut aggregate = Vec::new();
    subframe(&mut aggregate, A3, A4, &mesh, false)?;
    let bytes = frame(8, 3, true, &aggregate);
    let parsed = data(&bytes, Role::Mesh, A4, 0)?;
    assert_eq!(
        parsed.aggregate(ADMISSION, AggregateFormat::Plain).err(),
        Some(Error::UnexpectedMeshLayout)
    );
    let decoded = parsed.aggregate(ADMISSION, AggregateFormat::DetectMesh)?;
    assert_eq!(decoded.layout(), Layout::Mesh(MeshLength::Included));
    assert_eq!(decoded.subframes().count(), 1);
    let first = decoded.subframes().next().ok_or(Error::Truncated)?;
    assert_eq!(first.mesh, Some(control));
    assert_eq!(first.ethernet()?.header.destination, A1);
    Ok(())
}
