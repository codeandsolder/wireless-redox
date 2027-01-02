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
    assert_eq!(phy.receive_ba(true).mode, None);
    assert!(phy.transmit_ba().is_none());
    let five = local(Band::Ghz5, Width::Mhz20, 1, Modes::ALL)?;
    let phy = InitialPhy::from_bss(five, &[1, 4, 0x8c, 18, 0xb0, 108])?;
    assert_eq!(phy.peer().basic_rates, 0x11);
    assert_eq!(phy.rates(), 0x93);
    let encoded = records(phy)?;
    assert!(record(&encoded, 15).is_err());
    assert_eq!(&record(&encoded, 0x15)?[..2], &[0x11, 0]);
    assert_eq!(&record(&encoded, 1)?[..2], &(0x93u16 << 6).to_le_bytes());
    assert!(InitialPhy::from_bss(five, &[1, 2, 0x8c, 0xff]).is_err()); // mandatory HT
    assert!(InitialPhy::from_bss(five, &[1, 2, 0x8c, 0x82]).is_err()); // basic CCK
    assert!(InitialPhy::from_bss(five, &[1, 1, 12, 1, 1, 24]).is_err());
    Ok(())
}

#[test]
fn ht_amsdu_size_follows_the_receiver_on_two_ghz() -> Result<(), Error> {
    let local = local(Band::Ghz2, Width::Mhz20, 2, Modes::ALL)?;
    for (cap, size) in [(0_u16, 0), (0x0800, 1)] {
        let mut ies = vec![1, 3, 0x8c, 0x98, 0xb0];
        let mut ht = [0; 26];
        ht[..2].copy_from_slice(&cap.to_le_bytes());
        ht[3] = 0xff;
        ie(&mut ies, 45, &ht)?;
        let phy = InitialPhy::from_bss(local, &ies)?;
        assert!(phy.transmit_ba().is_some_and(|tx| tx.amsdu));
        assert_eq!(record(&records(phy)?, 15)?, &[8, size, 1, 0]);
    }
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
    let ba = phy.receive_ba(true);
    assert_eq!(
        ba.mode,
        Some(wireless_mac80211::rx_ba::AggregationMode::HtOrS1g)
    );
    assert_eq!(ba.max_window.get(), 64);
    let tx = phy.transmit_ba().ok_or(Error::Geometry)?;
    assert_eq!(tx.owner, wireless_mac80211::tx_ba::Owner::Host);
    assert_eq!(tx.advertised_window(), 64);
    assert!(tx.amsdu);
    assert!(ba.receive_amsdu && ba.admit && !ba.delayed_policy);
    assert_eq!(phy.peer().ampdu_exponent, 6);
    assert_eq!(phy.peer().ampdu_density, 4);
    assert_eq!(phy.modes(), [0x31, 0]);
    let encoded = records(phy)?;
    assert_eq!(record(&encoded, 15)?, &[8, 2, 1, 0]);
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
    eht[0] = 0x80; // The EHT MPDU bits have no meaning on 6 GHz.
    eht[2] = 2; // peer 320 MHz, local 160
    eht[11..14].copy_from_slice(&[0x43, 0x32, 0x21]);
    eht[14..17].copy_from_slice(&[0x34, 0x23, 0x12]);
    eht[17..20].fill(0x44);
    extension(&mut ies, 108, &eht)?;
    let phy = InitialPhy::from_bss(six, &ies)?;
    assert_eq!(phy.modes(), [0xb1, 9]);
    assert_eq!(phy.peer().modes, 0xc8);
    let ba = phy.receive_ba(false);
    assert_eq!(
        ba.mode,
        Some(wireless_mac80211::rx_ba::AggregationMode::Eht)
    );
    assert_eq!(ba.max_window.get(), 1024);
    let tx = phy.transmit_ba().ok_or(Error::Geometry)?;
    assert_eq!(tx.advertised_window(), 1024);
    assert!(!ba.admit);
    let he_only = local(
        Band::Ghz6,
        Width::Mhz160,
        2,
        Modes::LEGACY.with(wireless_mt7925::profile::Mode::He),
    )?;
    let he_phy = InitialPhy::from_bss(he_only, &ies)?;
    let ba = he_phy.receive_ba(true);
    let tx = he_phy.transmit_ba().ok_or(Error::Geometry)?;
    assert_eq!(tx.advertised_window(), 256);
    assert_eq!(ba.mode, Some(wireless_mac80211::rx_ba::AggregationMode::He));
    assert_eq!(ba.max_window.get(), 256);
    assert_eq!(phy.peer().ampdu_exponent, 7);
    assert_eq!(phy.peer().ampdu_density, 3);
    let encoded = records(phy)?;
    assert_eq!(&record(&encoded, 0x19)?[18..22], &[0xfa, 0xff, 0xf5, 0xff]);
    assert_eq!(&record(&encoded, 0x17)?[..2], &[0x3b, 0]);
    assert_eq!(record(&encoded, 15)?, &[8, 0, 1, 0]);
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

#[test]
fn association_offer_bounds_response_to_original_request_and_wire_maps() -> Result<(), Error> {
    use wireless_ieee80211::element::{ElementId, Elements};
    use wireless_mt7925::control::{AssociationOffer, OfferRequest};
    let five = local(Band::Ghz5, Width::Mhz160, 2, Modes::ALL)?;
    let mut ies = vec![1, 3, 0x8c, 0x98, 0xb0];
    let mut ht = [0; 26];
    ht[..2].copy_from_slice(&0x0fffu16.to_le_bytes());
    ht[3..5].fill(0xff);
    ie(&mut ies, 45, &ht)?;
    let mut vht = [0; 12];
    vht[..4].copy_from_slice(&0x3000_0066u32.to_le_bytes());
    vht[4..6].copy_from_slice(&0xfffau16.to_le_bytes());
    vht[8..10].copy_from_slice(&0xfffau16.to_le_bytes());
    ie(&mut ies, 191, &vht)?;
    let mut value = [0; 26];
    let mut mask = [0; 26];
    mask[0] = 0x42; // disable HT40 and SGI40
    mask[4] = 0xff; // remove second spatial stream
    value[3] = 0xff;
    let offer = AssociationOffer::select(
        five,
        OfferRequest {
            width: Width::Mhz20,
            streams: [2, 2],
            afc_client: None,
            disabled: 1 << 1, // VHT and subsequent generations disabled
            ht: Some((&value, &mask)),
            vht: None,
        },
        &ies,
    )?;
    let mut output = [0; 512];
    let extra = [48, 2, 1, 0, 221, 3, 1, 2, 3];
    let written = offer.write_ies(b"network", &extra, &mut output)?;
    let elements: Vec<_> = Elements::new(written)
        .collect::<Result<_, _>>()
        .map_err(|_| Error::Records)?;
    assert_eq!(
        elements.iter().map(|ie| ie.id).collect::<Vec<_>>(),
        [
            ElementId::Standard(0),
            ElementId::Standard(1),
            ElementId::Standard(48),
            ElementId::Standard(45),
            ElementId::Standard(221),
            ElementId::Standard(221),
        ]
    );
    assert_eq!(elements[0].payload, b"network");
    assert_eq!(elements[1].payload, &[12, 24, 48]);
    assert_eq!(elements[3].payload[0] & 0x42, 0);
    assert_eq!(&elements[3].payload[3..5], &[0xff, 0]);
    assert_eq!(elements[4].payload, &[0, 0x50, 0xf2, 2, 0, 1, 0]);
    assert_eq!(elements[5].payload, &[1, 2, 3]);
    // The AP may send VHT and more rates in the response. Neither may
    // become enabled merely because they are part of the boot inventory.
    ies[1] = 4;
    ies.insert(5, 108);
    let response = offer.response(&ies)?;
    assert_eq!(response.peer().modes, 0x18);
    assert_eq!(response.rates(), 0x15);
    let encoded = records(response)?;
    assert_eq!(&record(&encoded, 1)?[2..4], &[0xff, 0]);
    assert!(record(&encoded, 10).is_err());
    assert!(offer.write_ies(b"network", &[45, 0], &mut output).is_err());
    assert!(offer.write_ies(b"network", &extra, &mut [0; 12]).is_err());
    Ok(())
}

#[test]
fn six_ghz_offer_uses_station_mcs_formats_and_live_connectivity() -> Result<(), Error> {
    use wireless_ieee80211::element::{ElementId, Elements};
    use wireless_mt7925::control::{AssociationOffer, OfferRequest};
    let six = local(Band::Ghz6, Width::Mhz160, 2, Modes::ALL)?;
    let mut ap = Vec::new();
    let mut he = [0; 25];
    he[6] = 0xc;
    he[17..25].copy_from_slice(&[0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff]);
    extension(&mut ap, 35, &he)?;
    extension(&mut ap, 59, &0x003bu16.to_le_bytes())?;
    let mut eht = [0; 17];
    eht[11..].fill(0x22);
    extension(&mut ap, 108, &eht)?;
    for (width, expected) in [(Width::Mhz20, 4), (Width::Mhz40, 3), (Width::Mhz160, 6)] {
        let offer = AssociationOffer::select(
            six,
            OfferRequest {
                width,
                streams: [2, 2],
                disabled: 0,
                afc_client: Some(false),
                ht: None,
                vht: None,
            },
            &ap,
        )?;
        let mut bytes = [0; 256];
        let ies = offer.write_ies(b"six", &[], &mut bytes)?;
        let elements: Vec<_> = Elements::new(ies)
            .collect::<Result<_, _>>()
            .map_err(|_| Error::Records)?;
        let find = |id| {
            elements
                .iter()
                .find(|element| element.id == id)
                .map(|element| element.payload)
                .ok_or(Error::Records)
        };
        assert_eq!(find(ElementId::Extension(137))?, &[7]);
        let cap = find(ElementId::Extension(108))?;
        assert_eq!(cap.len(), 11 + expected);
        assert!(cap[11..].iter().all(|&map| map == 0x22));
        let he = find(ElementId::Extension(35))?;
        let mcs_len = if width == Width::Mhz160 { 8 } else { 4 };
        let ppe = match width {
            Width::Mhz160 => 7,
            Width::Mhz40 => 6,
            _ => 3,
        };
        assert_eq!(he.len(), 17 + mcs_len + ppe);
        assert!(offer.permitted(width, 0, Some(false)));
        assert!(!offer.permitted(width, 1 << 2, Some(false)));
        assert!(offer.permitted(width, 0, Some(true)));
        assert_eq!(offer.response(&ap)?.peer().modes, 0xc8);
    }
    Ok(())
}

#[test]
fn association_offer_uses_rlm_streams_and_preserves_fragmented_extras() -> Result<(), Error> {
    use wireless_ieee80211::element::{ElementId, Elements};
    use wireless_mt7925::control::{AssociationOffer, OfferRequest};
    let band = local(Band::Ghz5, Width::Mhz80, 2, Modes::ALL)?;
    let mut ap = vec![1, 3, 0x8c, 0x98, 0xb0];
    let mut ht = [0; 26];
    ht[..2].copy_from_slice(&0x0fffu16.to_le_bytes());
    ht[3..5].fill(0xff);
    ie(&mut ap, 45, &ht)?;
    let request = OfferRequest {
        width: Width::Mhz40,
        streams: [1, 1],
        disabled: 0,
        afc_client: None,
        ht: None,
        vht: None,
    };
    let offer = AssociationOffer::select(band, request, &ap)?;
    let mut extras = vec![127, 1, 2, 221, 255];
    extras.extend([0x42; 255]);
    extras.extend([242, 3, 0xaa, 0xbb, 0xcc]);
    let mut bytes = [0; 512];
    let encoded = offer.write_ies(b"test", &extras, &mut bytes)?;
    let mut elements = Elements::new(encoded);
    let mut ht_found = false;
    for element in elements.by_ref() {
        let element = element.map_err(|_| Error::Records)?;
        if element.id == ElementId::Standard(45) {
            assert_eq!(&element.payload[3..5], &[0xff, 0]);
            ht_found = true;
            break;
        }
    }
    assert!(ht_found);
    assert_eq!(
        elements
            .next()
            .transpose()
            .map_err(|_| Error::Records)?
            .ok_or(Error::Records)?
            .id,
        ElementId::Standard(127)
    );
    assert!(encoded.ends_with(&extras[3..]));
    assert!(
        AssociationOffer::select(
            band,
            OfferRequest {
                streams: [3, 3],
                ..request
            },
            &ap
        )
        .is_err()
    );
    let mut mask = [0; 26];
    mask[0] = 2;
    assert!(
        AssociationOffer::select(
            band,
            OfferRequest {
                ht: Some((&[0; 26], &mask)),
                ..request
            },
            &ap
        )
        .is_err()
    );
    Ok(())
}

// Original stock associated AP beacons captured on Wyse under the
// physical lease, 2026-12-10. The local profile fixture models the
// observed two-stream, 160 MHz hardware; no TX power is inferred.
#[test]
fn wave7_physical_advertisements_support_native_station_capabilities() -> Result<(), Error> {
    use wireless_ieee80211::{frame::Frame, management::Header};

    for (band, width, bytes) in [
        (
            Band::Ghz2,
            Width::Mhz20,
            include_bytes!("fixtures/wave7-2ghz-beacon.bin").as_slice(),
        ),
        (
            Band::Ghz6,
            Width::Mhz160,
            include_bytes!("fixtures/wave7-6ghz-beacon.bin").as_slice(),
        ),
    ] {
        let frame = Frame::parse(bytes).map_err(|_| Error::Geometry)?;
        let header = Header::parse(frame).map_err(|_| Error::Geometry)?;
        assert_eq!(header.control.subtype(), 8);
        let profile = local(band, Width::Mhz160, 2, Modes::ALL)?;
        let phy = InitialPhy::from_bss(profile, frame.body().get(12..).ok_or(Error::Geometry)?)?;
        assert!(phy.supports_width(width), "{band:?}: {phy:?}");
        assert!(phy.qos());
        assert_ne!(phy.rates(), 0);
        assert!(phy.receive_ba(true).mode.is_some());
        // The entire native STA record encoder must accept the observed
        // capability projection, rather than only the input parser.
        let encoded = records(phy)?;
        assert!(encoded.len() > 5);
    }
    Ok(())
}

// Original successful stock association responses (full RXD and MAC
// frame) paired with the corresponding AP's captured advertisements.
#[test]
fn wave7_physical_responses_qualify_the_original_native_offer() -> Result<(), Error> {
    use wireless_ieee80211::frame::Frame;
    use wireless_mac80211::mlme::wire::AssocResponse;
    use wireless_mt7925::{
        control::{AssociationOffer, OfferRequest},
        mac_rx,
    };

    for (band, width, beacon, received) in [
        (
            Band::Ghz2,
            Width::Mhz20,
            include_bytes!("fixtures/wave7-2ghz-beacon.bin").as_slice(),
            include_bytes!("fixtures/wave7-2ghz-assoc-rxd.bin").as_slice(),
        ),
        (
            Band::Ghz6,
            Width::Mhz160,
            include_bytes!("fixtures/wave7-6ghz-beacon.bin").as_slice(),
            include_bytes!("fixtures/wave7-6ghz-assoc-rxd.bin").as_slice(),
        ),
    ] {
        let beacon = Frame::parse(beacon).map_err(|_| Error::Geometry)?;
        let profile = local(band, Width::Mhz160, 2, Modes::ALL)?;
        let offer = AssociationOffer::select(
            profile,
            OfferRequest {
                width,
                streams: [2, 2],
                disabled: 0,
                afc_client: (band == Band::Ghz6).then_some(false),
                ht: None,
                vht: None,
            },
            beacon.body().get(12..).ok_or(Error::Geometry)?,
        )?;
        let rx = mac_rx::parse(core::iter::once(received)).map_err(|_| Error::Geometry)?;
        assert_eq!(rx.wlan, 1);
        assert!(rx.unicast());
        assert_eq!(rx.channel.band, band);
        let frame = Frame::parse(received.get(rx.offset..).ok_or(Error::Geometry)?)
            .map_err(|_| Error::Geometry)?;
        assert_eq!(frame.control().subtype(), 1);
        let response = AssocResponse::parse(frame.body()).map_err(|_| Error::Geometry)?;
        assert_eq!(response.status, 0);
        assert_eq!(response.aid.map(core::num::NonZeroU16::get), Some(1));
        let phy = offer.response(response.ies)?;
        assert!(phy.supports_width(width));
        assert!(phy.qos());
        assert_ne!(phy.rates(), 0);
        assert!(records(phy)?.len() > 5);
    }
    Ok(())
}
