// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ieee80211::channel::Band;
use wireless_mt7925::{
    capability::Capabilities,
    control::{self, Error, InitialPhy, Selectors, Sta},
    profile::{BandLimit, BandProfile, Limits, Modes, Profile, Role, Roles, Width},
    session::Epoch,
    station::{Operation, Outcome, Registry},
};

fn local(band: Band, width: Width, streams: u8, modes: Modes) -> Result<BandProfile, Error> {
    let mut bytes = vec![3, 0, 0, 0, 7, 0, 10, 0, 2, 1, 2, 3, 4, 5];
    bytes.extend([
        8, 0, 17, 0, 1, 1, 1, 3, 2, 1, 1, 1, 1, 1, 3, 1, 1, 24, 0, 5, 0, 1,
    ]);
    let caps = Capabilities::parse(&bytes).map_err(|_| Error::Geometry)?;
    Profile::new(
        caps,
        Limits {
            roles: Roles::one(Role::Station),
            bands: [Some(BandLimit {
                width,
                modes,
                power_dbm: 23,
            }); 3],
            streams,
            random_scan: true,
        },
    )
    .map_err(|_| Error::Geometry)?
    .bands()
    .find(|p| p.band() == band)
    .ok_or(Error::Geometry)
}

fn ie(bytes: &mut Vec<u8>, id: u8, body: &[u8]) -> Result<(), Error> {
    bytes.extend([id, u8::try_from(body.len()).map_err(|_| Error::Geometry)?]);
    bytes.extend(body);
    Ok(())
}

fn extension(bytes: &mut Vec<u8>, id: u8, body: &[u8]) -> Result<(), Error> {
    let mut payload = vec![id];
    payload.extend(body);
    ie(bytes, 255, &payload)
}

fn records(phy: InitialPhy) -> Result<Vec<(u16, Vec<u8>)>, Error> {
    let mut reg = Registry::new(Epoch {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    });
    let iface = reg.reserve_interface()?;
    let ticket = reg.begin(iface, Operation::Install)?;
    reg.complete(ticket, Outcome::Accepted)?;
    reg.activate(iface)?;
    let peer = reg.reserve_peer(
        iface,
        NonZeroU64::MIN,
        0,
        NonZeroU64::MIN.saturating_add(100),
    )?;
    let ticket = reg.begin(peer, Operation::Install)?;
    let mut output = [0; 512];
    let mut sta = Sta::new(
        reg.target(ticket)?,
        Selectors {
            own_mac: 0,
            radio: Some(0),
            wmm: 0,
            firmware_link: 0,
        },
        &mut output,
    )?;
    sta.basic(control::BasicStation {
        connection: control::Connection::InfrastructureAp,
        address: [2, 1, 2, 3, 4, 5],
        aid: 0,
        qos: phy.qos(),
        newly: true,
    })?;
    phy.encode(&mut sta)?;
    sta.state(control::StationState::None, None)?;
    sta.translation(control::Distribution::ToDs, true)?;
    let request = sta.finish()?;
    let mut bytes = &request.bytes()[8..];
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let header = bytes.get(..4).ok_or(Error::Geometry)?;
        let tag = u16::from_le_bytes([header[0], header[1]]);
        let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let body = bytes.get(4..size).ok_or(Error::Geometry)?;
        result.push((tag, body.to_vec()));
        bytes = bytes.get(size..).ok_or(Error::Geometry)?;
    }
    Ok(result)
}

fn record(records: &[(u16, Vec<u8>)], tag: u16) -> Result<&[u8], Error> {
    records
        .iter()
        .find(|(t, _)| *t == tag)
        .map(|(_, b)| b.as_slice())
        .ok_or(Error::Records)
}

#[test]
fn legacy_rates_and_basic_membership_are_band_relative() -> Result<(), Error> {
    let two = local(Band::Ghz2, Width::Mhz20, 1, Modes::ALL)?;
    let ies = [1, 4, 0x82, 4, 0x8b, 22, 50, 3, 12, 0x98, 108];
    let phy = InitialPhy::from_bss(two, &ies)?;
    assert_eq!(phy.peer().basic_rates, (1 << 0) | (1 << 2) | (1 << 6));
    assert_eq!(phy.rates(), 0x85f);
    assert_eq!(phy.modes(), [6, 0]);
    assert!(!phy.qos());
    let five = local(Band::Ghz5, Width::Mhz20, 1, Modes::ALL)?;
    let phy = InitialPhy::from_bss(five, &[1, 4, 0x8c, 18, 0xb0, 108])?;
    assert_eq!(phy.peer().basic_rates, 0x11);
    assert_eq!(phy.rates(), 0x93);
    let encoded = records(phy)?;
    assert_eq!(&record(&encoded, 0x15)?[..2], &[0x11, 0]);
    assert_eq!(&record(&encoded, 1)?[..2], &(0x93u16 << 6).to_le_bytes());
    assert!(InitialPhy::from_bss(five, &[1, 2, 0x8c, 0xff]).is_err()); // mandatory HT
    assert!(InitialPhy::from_bss(five, &[1, 2, 0x8c, 0x82]).is_err()); // basic CCK
    assert!(InitialPhy::from_bss(five, &[1, 1, 12, 1, 1, 24]).is_err());
    Ok(())
}

#[test]
fn negotiated_ht_vht_directions_and_firmware_records() -> Result<(), Error> {
    let five = local(Band::Ghz5, Width::Mhz80, 1, Modes::ALL)?;
    let mut ies = vec![1, 3, 0x8c, 0x98, 0xb0];
    let mut ht = [0; 26];
    ht[..2].copy_from_slice(&0x0fffu16.to_le_bytes());
    ht[2] = 3 | (4 << 2);
    ht[3..13].fill(0xff);
    ie(&mut ies, 45, &ht)?;
    let mut vht = [0; 12];
    vht[..4].copy_from_slice(&(0x3000_0062u32 | (6 << 23)).to_le_bytes());
    vht[4..6].copy_from_slice(&0xfff9u16.to_le_bytes()); // peer RX MCS8,9
    vht[8..10].copy_from_slice(&0xfff8u16.to_le_bytes()); // peer TX MCS7,9
    ie(&mut ies, 191, &vht)?;
    let phy = InitialPhy::from_bss(five, &ies)?;
    assert_eq!(phy.peer().modes, 0x38);
    assert_eq!(phy.peer().ampdu_exponent, 6);
    assert_eq!(phy.peer().ampdu_density, 4);
    assert_eq!(phy.modes(), [0x31, 0]);
    let encoded = records(phy)?;
    assert_eq!(
        &record(&encoded, 1)?[2..12],
        &[255, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(&record(&encoded, 10)?[4..8], &[0xfd, 0xff, 0xfc, 0xff]);
    assert!(phy.qos());
    let legacy = local(Band::Ghz5, Width::Mhz20, 1, Modes::LEGACY)?;
    let phy = InitialPhy::from_bss(legacy, &ies)?;
    assert_eq!(phy.peer().modes, 8);
    assert!(record(&records(phy)?, 10).is_err());
    Ok(())
}

#[test]
fn six_ghz_he_eht_intersection_and_truncated_optional_maps() -> Result<(), Error> {
    let six = local(Band::Ghz6, Width::Mhz160, 2, Modes::ALL)?;
    let mut ies = Vec::new();
    let mut he = [0; 25];
    he[6] = 0xc; // <=80 and 160
    he[17..19].copy_from_slice(&0xffaau16.to_le_bytes());
    he[19..21].copy_from_slice(&0xffaau16.to_le_bytes());
    he[21..23].copy_from_slice(&0xffa5u16.to_le_bytes());
    he[23..25].copy_from_slice(&0xffaau16.to_le_bytes());
    extension(&mut ies, 35, &he)?;
    extension(&mut ies, 59, &0x003bu16.to_le_bytes())?;
    let mut eht = [0; 20];
    eht[2] = 2; // peer 320 MHz, local 160
    eht[11..14].copy_from_slice(&[0x43, 0x32, 0x21]);
    eht[14..17].copy_from_slice(&[0x34, 0x23, 0x12]);
    eht[17..20].fill(0x44);
    extension(&mut ies, 108, &eht)?;
    let phy = InitialPhy::from_bss(six, &ies)?;
    assert_eq!(phy.modes(), [0xb1, 9]);
    assert_eq!(phy.peer().modes, 0xc8);
    assert_eq!(phy.peer().ampdu_exponent, 7);
    assert_eq!(phy.peer().ampdu_density, 3);
    let encoded = records(phy)?;
    assert_eq!(&record(&encoded, 0x19)?[18..22], &[0xfa, 0xff, 0xf5, 0xff]);
    assert_eq!(&record(&encoded, 0x17)?[..2], &[0x3b, 0]);
    assert_eq!(record(&encoded, 10)?, &[0; 12]);
    let eht = record(&encoded, 0x22)?;
    assert_eq!(eht[4] & 2, 0);
    assert_eq!(&eht[24..33], &[0x22, 0x22, 0x21, 0x22, 0x22, 0x12, 0, 0, 0]);
    let mut malformed = vec![];
    extension(&mut malformed, 35, &he[..21])?;
    assert!(InitialPhy::from_bss(six, &malformed).is_err());
    assert!(InitialPhy::from_bss(six, &[]).is_err());
    he[12] = 0x80; // PPE bit; no header
    let mut malformed = vec![];
    extension(&mut malformed, 35, &he)?;
    assert!(InitialPhy::from_bss(six, &malformed).is_err());
    Ok(())
}
