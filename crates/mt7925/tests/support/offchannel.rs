use super::*;
use wireless_mt7925::{
    capability::Capabilities,
    offchannel::{self, Owner, Progress, ScanTarget, Termination},
    regulatory::Permit,
    roc::{self, Purpose},
    scan::{self, Filter, Ies},
    station::{Operation, Outcome, Registry},
    status::Station,
    tlv,
};

struct Fixture {
    radio: Regulatory,
    table: Table,
    caps: Capabilities,
    registry: Registry,
    stations: [Station; 3],
}

impl Fixture {
    fn new() -> Result<Self, String> {
        let image = image()?;
        let config = configure(&image, 1)?;
        let mut caps = config.capabilities;
        caps.chip = Some(caps.chip.unwrap_or(0) | 0x700);
        caps.phy.dbdc = 1;
        let mut channels = vec![
            host(Band::Ghz2, 1, 30),
            host(Band::Ghz2, 5, 20),
            host(Band::Ghz6, 1, 18),
            host(Band::Ghz6, 5, 16),
            host(Band::Ghz6, 9, 20),
            host(Band::Ghz6, 13, 22),
        ];
        channels.extend([36, 40, 44, 48, 52, 56, 60, 64].map(|n| host(Band::Ghz5, n, 40)));
        let policy = Policy {
            country: check(Country::new(*b"PL"))?,
            environment: Environment::Indoor,
            world_fallback: false,
            unii: 0x1f,
            eht: true,
            streams: 4,
            channels: &channels,
        };
        let mut radio = Regulatory::new(EPOCH);
        let mut table = Table::new();
        let mut link = RegulatoryLink::default();
        let mut session = Session::new(EPOCH);
        let mut rx = [0; 1024];
        let mut tx = [0; 8192];
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
        check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
        let mut registry = Registry::new(EPOCH);
        let mut stations = Vec::new();
        for _ in 0..3 {
            let station = check(registry.reserve_interface())?;
            let ticket = check(registry.begin(station, Operation::Install))?;
            check(registry.complete(ticket, Outcome::Accepted))?;
            check(registry.activate(station))?;
            stations.push(station);
        }
        Ok(Self {
            radio,
            table,
            caps,
            registry,
            stations: stations.try_into().map_err(|_| "station count")?,
        })
    }

    fn permit(
        &self,
        band: Band,
        primary: u16,
        center: u16,
        width: Bandwidth,
        usage: Usage,
    ) -> Result<Permit, String> {
        let phy = if band == Band::Ghz2 {
            Phy::Ofdm
        } else {
            Phy::He
        };
        check(self.radio.permit(
            &self.table,
            channel(band, primary, center, width),
            usage,
            phy,
        ))
    }

    const fn target(&self, deadline_ms: u64) -> ScanTarget {
        ScanTarget {
            station: self.stations[0],
            radio: 1,
            deadline_ms,
        }
    }
}

const fn event(id: u8, payload: &[u8]) -> Event<'_> {
    Event {
        ring: wireless_mt7925::pci::RingKind::RxMcu,
        id,
        extended_id: 0,
        sequence: 0,
        options: 6,
        source_destination: 0,
        payload,
    }
}

const fn scan_request<'a>(channels: &'a [Permit], ssids: &'a [&'a [u8]]) -> scan::Request<'a> {
    scan::Request {
        channels,
        ssids,
        dwell: scan::Dwell::Firmware,
        filter: Filter::Bssid([0xff; 6]),
        random_mac: None,
        ies: Ies {
            common: &[],
            ghz2: &[],
            ghz5: &[],
            ghz6: &[],
        },
    }
}

#[test]
fn scan_wire_inventory_and_filters() -> Result<(), String> {
    let f = Fixture::new()?;
    let channels = [
        f.permit(Band::Ghz2, 1, 1, Bandwidth::Mhz20, Usage::Initiate)?,
        f.permit(Band::Ghz5, 36, 36, Bandwidth::Mhz20, Usage::Initiate)?,
        f.permit(Band::Ghz6, 1, 1, Bandwidth::Mhz20, Usage::Initiate)?,
    ];
    let hints = [scan::Hint {
        bssid: [2, 3, 4, 5, 6, 7],
        channel: 1,
    }];
    let request = scan::Request {
        filter: Filter::Rnr(&hints),
        random_mac: Some([2, 1, 2, 3, 4, 5]),
        ies: Ies {
            common: &[1, 1, 0x82],
            ghz2: &[3, 1, 1],
            ghz5: &[],
            ghz6: &[255, 1, 35],
        },
        ..scan_request(&channels, &[b"", b"test"])
    };
    let mut output = [0xa5; 1024];
    let len = check(request.encode(&f.radio, 2, 1, 7, &mut output))?;
    assert_eq!(&output[..4], &[0x87, 2, 0, 0]);
    assert!(output[len..].iter().all(|byte| *byte == 0xa5));
    let (rec, rest) = check(tlv::split(&output[4..len]))?;
    assert_eq!(rec.tag, 1);
    assert_eq!(&rec.body[..3], &[1, 2, 0x29]);
    let (rec, rest) = check(tlv::split(rest))?;
    assert_eq!((rec.tag, rec.body.len()), (10, 364));
    assert_eq!(
        &rec.body[..12],
        &[4, 1, 0, 0, 4, 0, 0, 0, b't', b'e', b's', b't']
    );
    let (rec, rest) = check(tlv::split(rest))?;
    assert_eq!(rec.tag, 11);
    assert_eq!(&rec.body[..10], &[2, 3, 4, 5, 6, 7, 1, 10, 0, 10]);
    let (rec, rest) = check(tlv::split(rest))?;
    assert_eq!((rec.tag, rec.body.len()), (12, 132));
    assert_eq!(&rec.body[..10], &[4, 3, 0, 0, 1, 1, 2, 36, 3, 1]);
    let (rec, rest) = check(tlv::split(rest))?;
    assert_eq!(rec.tag, 14);
    assert_eq!(&rec.body[..6], &[2, 1, 2, 3, 4, 5]);
    let mut rest = rest;
    for (band, ie) in [(0, [1, 1, 0x82]), (1, [3, 1, 1]), (3, [255, 1, 35])] {
        let (rec, next) = check(tlv::split(rest))?;
        assert_eq!(rec.tag, 13);
        assert_eq!(&rec.body[..4], &[3, 0, band, 0]);
        assert_eq!(&rec.body[4..], &ie);
        rest = next;
    }
    assert_eq!(rest, []);
    assert_eq!(
        check(scan::cancel(2, 7))?,
        [7, 2, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0]
    );
    Ok(())
}

#[test]
fn passive_beacon_dwell_preserves_probe_and_sweep_timing() -> Result<(), String> {
    let f = Fixture::new()?;
    let channels = [
        f.permit(Band::Ghz5, 36, 36, Bandwidth::Mhz20, Usage::Initiate)?,
        f.permit(Band::Ghz5, 40, 40, Bandwidth::Mhz20, Usage::Listen)?,
    ];
    let mut output = [0xa5; 1024];
    let listen = scan_request(&channels[1..], &[]);
    let active = scan_request(&channels[..1], &[b""]);
    let sweep = scan_request(&channels, &[]);
    for request in [listen, active, sweep] {
        check(request.encode(&f.radio, 0, 0, 1, &mut output))?;
        assert_eq!(&output[12..16], &[0; 4]);
    }
    let beacon = scan::Request {
        dwell: scan::Dwell::PassiveBeacon,
        ..listen
    };
    check(beacon.encode(&f.radio, 0, 0, 1, &mut output))?;
    assert_eq!(&output[8..10], &[0, 0]); // passive, no probes
    assert_eq!(&output[12..16], &[120, 0, 120, 0]);
    for mut request in [active, sweep] {
        request.dwell = scan::Dwell::PassiveBeacon;
        output.fill(0xa5);
        assert_eq!(
            request.encode(&f.radio, 0, 0, 1, &mut output),
            Err(scan::Error::Geometry)
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));
    }
    Ok(())
}

#[test]
fn scan_rejects_unqualified_channels_and_malformed_ies() -> Result<(), String> {
    let f = Fixture::new()?;
    let active = f.permit(Band::Ghz5, 36, 36, Bandwidth::Mhz20, Usage::Initiate)?;
    let passive = f.permit(Band::Ghz5, 52, 52, Bandwidth::Mhz20, Usage::Listen)?;
    let mut output = [0xa5; 1024];
    let result = scan_request(&[active, passive], &[b""]).encode(&f.radio, 0, 0, 1, &mut output);
    assert_eq!(result, Err(scan::Error::Denied));
    let result = scan_request(&[active, active], &[]).encode(&f.radio, 0, 0, 1, &mut output);
    assert_eq!(result, Err(scan::Error::Geometry));
    let active_channels = [active];
    let request = scan::Request {
        ies: Ies {
            common: &[1, 3, 1],
            ..Ies {
                common: &[],
                ghz2: &[],
                ghz5: &[],
                ghz6: &[],
            }
        },
        ..scan_request(&active_channels, &[b""])
    };
    assert_eq!(
        request.encode(&f.radio, 0, 0, 1, &mut output),
        Err(scan::Error::Geometry)
    );
    assert!(output.iter().all(|byte| *byte == 0xa5));
    let len = check(scan_request(&[passive], &[]).encode(&f.radio, 0, 0, 1, &mut output))?;
    assert_eq!(output[8], 0);
    assert_eq!(output[9], 0);
    assert!(len > 500);
    Ok(())
}

#[test]
fn scan_early_completion_and_fence() -> Result<(), String> {
    let f = Fixture::new()?;
    let channels = [f.permit(Band::Ghz5, 52, 52, Bandwidth::Mhz20, Usage::Listen)?];
    let request = scan_request(&channels, &[]);
    let mut owner = Owner::new(EPOCH);
    let mut output = [0; 1024];
    let prepared = check(owner.prepare_scan(
        &f.registry,
        &f.radio,
        f.target(100),
        &request,
        0,
        &mut output,
    ))?;
    assert_eq!(
        owner.progress(&f.radio, 0),
        Progress::Starting(prepared.ticket)
    );
    assert_eq!(
        owner.scan_retirement_sequence(prepared.ticket),
        Err(offchannel::Error::State)
    );
    let done = [
        0x81, 0, 0, 0, 0, 0, 12, 0, 1, 7, 4, 0, 2, 0, 0, 0, 2, 0, 8, 0, 0, b'P', b'L', 0,
    ];
    let notice = check(owner.event(EPOCH, event(scan::EVENT, &done), 1))?;
    assert_eq!(notice.country, Some(*b"PL\0"));
    assert_eq!(notice.immediate, Some(prepared.ticket));
    let duplicate = check(owner.event(EPOCH, event(scan::EVENT, &done), 1))?;
    assert_eq!(duplicate.immediate, None);
    assert_eq!(
        owner.progress(&f.radio, 1),
        Progress::Starting(prepared.ticket)
    );
    assert_eq!(
        owner.release_after_fence(prepared.ticket),
        Err(offchannel::Error::State)
    );
    check(owner.start_result(prepared.ticket, Outcome::Accepted))?;
    assert_eq!(
        owner.progress(&f.radio, 2),
        Progress::Draining(prepared.ticket)
    );
    assert_eq!(
        check(owner.scan_retirement_sequence(prepared.ticket))?,
        0x81
    );
    assert!(owner.references(f.stations[0]));
    assert_eq!(
        owner.prepare_scan(
            &f.registry,
            &f.radio,
            f.target(100),
            &request,
            2,
            &mut output
        ),
        Err(offchannel::Error::Busy)
    );
    assert_eq!(
        check(owner.release_after_fence(prepared.ticket))?,
        Termination::ScanComplete
    );
    assert_eq!(owner.progress(&f.radio, 2), Progress::Idle);
    assert_eq!(
        owner.scan_retirement_sequence(prepared.ticket),
        Err(offchannel::Error::Stale)
    );
    let next = check(owner.prepare_scan(
        &f.registry,
        &f.radio,
        f.target(100),
        &request,
        2,
        &mut output,
    ))?;
    assert_ne!(next.ticket, prepared.ticket);
    assert_eq!(
        owner.start_result(prepared.ticket, Outcome::Accepted),
        Err(offchannel::Error::Stale)
    );
    check(owner.start_result(next.ticket, Outcome::Unpublished))?;
    assert_eq!(owner.progress(&f.radio, 2), Progress::Idle);
    Ok(())
}

// Actual Wyse capture 2026-12-08, firmware 20260813113118:
// first completed 2412 MHz scan, 84-byte MCU RX record, payload at 44.
const CAPTURE_FIRST: [u8; 40] = [
    0x97, 0, 0, 0, 0, 0, 12, 0, 1, 7, 4, 0, 2, 0, 0, 0, 1, 0, 8, 0, 1, 1, 1, 1, 2, 0, 16, 0, 1,
    b'P', b'L', 0, 1, 2, 5, 0, 0xcc, 0x0e, 0x2d, 0,
];
const CAPTURE_SECOND: [u8; 40] = [
    0x98, 0, 0, 0, 0, 0, 12, 0, 1, 7, 4, 0, 2, 0, 0, 0, 1, 0, 8, 0, 1, 1, 6, 1, 2, 0, 16, 0, 1,
    b'P', b'L', 0, 6, 2, 3, 0, 0x5d, 0x0f, 0x2d, 0,
];

#[test]
fn captured_scan_done_decodes_basic_record() -> Result<(), String> {
    let decoded = check(scan::completion(&CAPTURE_FIRST))?;
    assert_eq!(
        decoded.immediate,
        Some(scan::Immediate {
            sequence: 0x97,
            completed_channels: 1,
            state: 7,
            version: 4,
            pno_enabled: false,
            beacon_count: 2,
        })
    );
    assert_eq!(decoded.country, Some(*b"PL\0"));
    assert_eq!(
        scan::completion(&[0x97, 0, 0, 0, 0, 0, 4, 0]),
        Err(scan::Error::Geometry)
    );
    Ok(())
}

#[test]
fn captured_scan_done_identifies_only_its_original_wire_request() -> Result<(), String> {
    let f = Fixture::new()?;
    let channels = [f.permit(Band::Ghz5, 52, 52, Bandwidth::Mhz20, Usage::Listen)?];
    let request = scan_request(&channels, &[]);
    let mut owner = Owner::new(EPOCH);
    let mut output = [0; 1024];
    // The test uses the real capture's sequence values, not a regenerated
    // implementation-defined event. Definitely unpublished prior attempts
    // consume serials but cannot produce completion notifications.
    for _ in 0..22 {
        let start = check(owner.prepare_scan(
            &f.registry,
            &f.radio,
            f.target(100),
            &request,
            0,
            &mut output,
        ))?;
        check(owner.start_result(start.ticket, Outcome::Unpublished))?;
    }
    let first = check(owner.prepare_scan(
        &f.registry,
        &f.radio,
        f.target(100),
        &request,
        0,
        &mut output,
    ))?;
    assert_eq!(output[0], 0x97);
    // A future/other request event is not early terminal evidence.
    assert_eq!(
        check(owner.event(EPOCH, event(scan::EVENT, &CAPTURE_SECOND), 1))?.immediate,
        None
    );
    check(owner.start_result(first.ticket, Outcome::Accepted))?;
    assert_eq!(
        owner.progress(&f.radio, 2),
        Progress::Scanning(first.ticket)
    );
    let mut wrong_radio = CAPTURE_FIRST;
    wrong_radio[0] = 0x17;
    assert_eq!(
        check(owner.event(EPOCH, event(scan::EVENT, &wrong_radio), 2))?.immediate,
        None
    );
    assert_eq!(
        owner.progress(&f.radio, 2),
        Progress::Scanning(first.ticket)
    );
    assert_eq!(
        owner.event(
            EPOCH,
            Event {
                ring: wireless_mt7925::pci::RingKind::RxData,
                ..event(scan::EVENT, &CAPTURE_FIRST)
            },
            3
        ),
        Err(offchannel::Error::Target)
    );
    assert_eq!(
        owner.progress(&f.radio, 3),
        Progress::Scanning(first.ticket)
    );
    assert_eq!(
        check(owner.event(EPOCH, event(scan::EVENT, &CAPTURE_FIRST), 3))?.immediate,
        Some(first.ticket)
    );
    assert_eq!(
        owner.progress(&f.radio, 3),
        Progress::Draining(first.ticket)
    );
    assert_eq!(
        check(owner.release_after_fence(first.ticket))?,
        Termination::ScanComplete
    );
    let second = check(owner.prepare_scan(
        &f.registry,
        &f.radio,
        f.target(100),
        &request,
        4,
        &mut output,
    ))?;
    assert_eq!(output[0], 0x98);
    check(owner.start_result(second.ticket, Outcome::Accepted))?;
    assert_eq!(
        check(owner.event(EPOCH, event(scan::EVENT, &CAPTURE_FIRST), 5))?.immediate,
        None
    );
    assert_eq!(
        owner.progress(&f.radio, 5),
        Progress::Scanning(second.ticket)
    );
    assert_eq!(
        check(owner.event(EPOCH, event(scan::EVENT, &CAPTURE_SECOND), 6))?.immediate,
        Some(second.ticket)
    );
    assert_eq!(
        check(owner.release_after_fence(second.ticket))?,
        Termination::ScanComplete
    );
    Ok(())
}

#[test]
fn legacy_event_cannot_complete_unified_scan() -> Result<(), String> {
    let f = Fixture::new()?;
    let channels = [f.permit(Band::Ghz5, 52, 52, Bandwidth::Mhz20, Usage::Listen)?];
    let request = scan_request(&channels, &[]);
    let mut owner = Owner::new(EPOCH);
    let mut output = [0; 1024];
    let start = check(owner.prepare_scan(
        &f.registry,
        &f.radio,
        f.target(100),
        &request,
        0,
        &mut output,
    ))?;
    check(owner.start_result(start.ticket, Outcome::Accepted))?;
    let mut done = CAPTURE_FIRST;
    done[0] = output[0];
    let unified = event(scan::EVENT, &done);
    assert_eq!(
        check(owner.event(
            EPOCH,
            Event {
                options: 4,
                ..unified
            },
            1
        ))?
        .immediate,
        None
    );
    assert_eq!(
        owner.progress(&f.radio, 1),
        Progress::Scanning(start.ticket)
    );
    assert_eq!(
        check(owner.event(EPOCH, unified, 2))?.immediate,
        Some(start.ticket)
    );
    assert_eq!(
        owner.progress(&f.radio, 2),
        Progress::Draining(start.ticket)
    );
    Ok(())
}

#[test]
fn scan_cancel_retry_and_wrap() -> Result<(), String> {
    let f = Fixture::new()?;
    let channels = [f.permit(Band::Ghz5, 52, 52, Bandwidth::Mhz20, Usage::Listen)?];
    let request = scan_request(&channels, &[]);
    let mut owner = Owner::new(EPOCH);
    let mut output = [0; 1024];
    let mut previous = None;
    for serial in 1u16..=260 {
        let start = check(owner.prepare_scan(
            &f.registry,
            &f.radio,
            f.target(100),
            &request,
            0,
            &mut output,
        ))?;
        let seq = serial.to_le_bytes()[0] & 127;
        assert_eq!(output[0], seq | 128);
        assert_ne!(previous, Some(start.ticket));
        previous = Some(start.ticket);
        check(owner.start_result(start.ticket, Outcome::Accepted))?;
        assert_eq!(
            owner.progress(&f.radio, 99),
            Progress::Scanning(start.ticket)
        );
        assert_eq!(
            owner.progress(&f.radio, 100),
            Progress::StopRequired(start.ticket)
        );
        let stop = check(owner.prepare_stop(start.ticket, &mut output))?;
        assert_eq!(&output[..stop.len], &check(scan::cancel(0, seq))?);
        check(owner.stop_result(start.ticket, Outcome::Unpublished))?;
        assert_eq!(
            owner.progress(&f.radio, 1),
            Progress::StopRequired(start.ticket)
        );
        check(owner.prepare_stop(start.ticket, &mut output))?;
        check(owner.stop_result(start.ticket, Outcome::Accepted))?;
        assert_eq!(
            owner.progress(&f.radio, 100),
            Progress::Draining(start.ticket)
        );
        assert_eq!(
            check(owner.release_after_fence(start.ticket))?,
            Termination::ScanAborted
        );
    }
    Ok(())
}

fn grant(request: &[u8], index: usize, duration: u32, radio: u8) -> [u8; 24] {
    let req = &request[4 + index * 24..][..24];
    let mut event = [0; 24];
    event[4] = if index == 0 { 0 } else { 4 };
    event[6] = 20;
    event[8..10].copy_from_slice(&req[4..6]);
    event[11..17].copy_from_slice(&req[6..12]);
    event[17] = req[15];
    event[18] = radio;
    event[20..24].copy_from_slice(&duration.to_le_bytes());
    event
}

#[test]
fn roc_grants_bind_all_links_and_never_renew() -> Result<(), String> {
    let f = Fixture::new()?;
    let links = [
        roc::Link {
            station: f.stations[0],
            permit: f.permit(
                Band::Ghz5,
                40,
                42,
                Bandwidth::Mhz80,
                Usage::Client(Client::Legacy),
            )?,
        },
        roc::Link {
            station: f.stations[1],
            permit: f.permit(
                Band::Ghz6,
                5,
                7,
                Bandwidth::Mhz80,
                Usage::Client(Client::Lpi),
            )?,
        },
    ];
    let request = roc::Request {
        purpose: Purpose::Str,
        links: &links,
        duration_ms: 300,
    };
    let mut output = [0; roc::MAX_REQUEST];
    let mut owner = Owner::new(EPOCH);
    let start = check(owner.prepare_roc(&f.registry, &f.radio, f.caps, &request, 0, &mut output))?;
    assert_eq!(start.len, 52);
    assert_eq!(owner.next_deadline_ms(), Some(roc::GRANT_WAIT_MS));
    assert_eq!(
        &output[..28],
        &[
            0, 0, 0, 0, 0, 0, 24, 0, 0, 1, 40, 3, 2, 1, 42, 0, 1, 42, 0, 0, 44, 1, 0, 0, 0xfe, 0,
            1, 0
        ]
    );
    assert_eq!(&output[28..40], &[3, 0, 24, 0, 1, 1, 5, 3, 3, 1, 7, 0]);
    let first = grant(&output, 0, 300, 0);
    let second = grant(&output, 1, 200, 1);
    check(owner.event(EPOCH, event(roc::EVENT, &second), 5))?;
    assert_eq!(
        owner.progress(&f.radio, 5),
        Progress::Starting(start.ticket)
    );
    check(owner.start_result(start.ticket, Outcome::Accepted))?;
    assert_eq!(
        owner.progress(&f.radio, 10),
        Progress::AwaitGrant(start.ticket)
    );
    assert!(
        owner
            .lease(&f.registry, &f.radio, start.ticket, f.stations[1], 10)
            .is_none()
    );
    check(owner.event(EPOCH, event(roc::EVENT, &first), 10))?;
    assert_eq!(
        owner.progress(&f.radio, 10),
        Progress::Granted(start.ticket)
    );
    let lease = owner
        .lease(&f.registry, &f.radio, start.ticket, f.stations[1], 10)
        .ok_or("missing lease")?;
    assert_eq!(lease.radio, 1);
    assert!(lease.transmit);
    assert_eq!(lease.expires_ms, 205);
    assert_eq!(owner.next_deadline_ms(), Some(205));
    check(owner.event(EPOCH, event(roc::EVENT, &second), 100))?;
    assert_eq!(
        owner.progress(&f.radio, 205),
        Progress::StopRequired(start.ticket)
    );
    assert!(
        owner
            .lease(&f.registry, &f.radio, start.ticket, f.stations[0], 205)
            .is_none()
    );
    let stop = check(owner.prepare_stop(start.ticket, &mut output))?;
    assert_eq!(
        &output[..stop.len],
        &[0, 0, 0, 0, 1, 0, 12, 0, 0, 1, 0xff, 0, 0, 0, 0, 0]
    );
    check(owner.stop_result(start.ticket, Outcome::Accepted))?;
    assert!(owner.references(f.stations[1]));
    assert_eq!(
        check(owner.release_after_fence(start.ticket))?,
        Termination::RocReleased
    );
    assert!(!owner.references(f.stations[1]));
    Ok(())
}

#[test]
fn roc_rejects_late_conflicting_and_stale_grants() -> Result<(), String> {
    let mut f = Fixture::new()?;
    let links = [roc::Link {
        station: f.stations[0],
        permit: f.permit(Band::Ghz5, 52, 52, Bandwidth::Mhz20, Usage::Listen)?,
    }];
    let request = roc::Request {
        purpose: Purpose::Listen,
        links: &links,
        duration_ms: 500,
    };
    let mut output = [0; roc::MAX_REQUEST];
    let mut owner = Owner::new(EPOCH);
    for failure in 0..3 {
        let start =
            check(owner.prepare_roc(&f.registry, &f.radio, f.caps, &request, 0, &mut output))?;
        check(owner.start_result(start.ticket, Outcome::Accepted))?;
        let mut wrong = grant(&output, 0, 500, 0);
        wrong[9] = wrong[9].wrapping_add(1);
        check(owner.event(EPOCH, event(roc::EVENT, &wrong), 1))?;
        assert_eq!(
            owner.progress(&f.radio, 1),
            Progress::AwaitGrant(start.ticket)
        );
        let mut valid = grant(&output, 0, 500, 0);
        match failure {
            0 => check(owner.event(EPOCH, event(roc::EVENT, &valid), roc::GRANT_WAIT_MS))?,
            1 => {
                valid[11] = 36;
                check(owner.event(EPOCH, event(roc::EVENT, &valid), 1))?
            }
            _ => {
                check(owner.event(EPOCH, event(roc::EVENT, &valid), 1))?;
                let lease = owner
                    .lease(&f.registry, &f.radio, start.ticket, f.stations[0], 1)
                    .ok_or("missing lease")?;
                assert!(!lease.transmit);
                f.radio.close();
                offchannel::Notice::default()
            }
        };
        let now = if failure == 0 { roc::GRANT_WAIT_MS } else { 1 };
        assert_eq!(
            owner.progress(&f.radio, now),
            Progress::StopRequired(start.ticket)
        );
        check(owner.prepare_stop(start.ticket, &mut output))?;
        check(owner.stop_result(start.ticket, Outcome::Accepted))?;
        check(owner.release_after_fence(start.ticket))?;
    }
    assert_eq!(
        owner.prepare_roc(&f.registry, &f.radio, f.caps, &request, 0, &mut output),
        Err(offchannel::Error::Roc(roc::Error::Denied))
    );
    Ok(())
}

#[test]
fn three_link_hybrid_and_str_conflict() -> Result<(), String> {
    let f = Fixture::new()?;
    let links = [
        roc::Link {
            station: f.stations[0],
            permit: f.permit(Band::Ghz5, 36, 42, Bandwidth::Mhz80, Usage::Initiate)?,
        },
        roc::Link {
            station: f.stations[1],
            permit: f.permit(Band::Ghz6, 5, 7, Bandwidth::Mhz80, Usage::Initiate)?,
        },
        roc::Link {
            station: f.stations[2],
            permit: f.permit(Band::Ghz2, 1, 1, Bandwidth::Mhz20, Usage::Initiate)?,
        },
    ];
    let mut output = [0; roc::MAX_REQUEST];
    let mut owner = Owner::new(EPOCH);
    let request = roc::Request {
        purpose: Purpose::Hybrid,
        links: &links,
        duration_ms: 300,
    };
    let mut unsupported = f.caps;
    unsupported.chip = Some(0x100);
    assert_eq!(
        owner.prepare_roc(&f.registry, &f.radio, unsupported, &request, 0, &mut output),
        Err(offchannel::Error::Roc(roc::Error::Capability))
    );
    let duplicate = [links[0], links[0]];
    let invalid = roc::Request {
        purpose: Purpose::Mlsr,
        links: &duplicate,
        ..request
    };
    assert_eq!(
        owner.prepare_roc(&f.registry, &f.radio, f.caps, &invalid, 0, &mut output),
        Err(offchannel::Error::Roc(roc::Error::Geometry))
    );
    let start = check(owner.prepare_roc(&f.registry, &f.radio, f.caps, &request, 0, &mut output))?;
    assert_eq!(start.len, 76);
    assert_eq!((output[19], output[43], output[67]), (12, 12, 12));
    let first = grant(&output, 0, 300, 0);
    let second = grant(&output, 1, 250, 1);
    let third = grant(&output, 2, 200, 0);
    check(owner.start_result(start.ticket, Outcome::Accepted))?;
    let mut malformed = first.to_vec();
    malformed.extend([4, 0, 20, 0, 0]);
    assert!(matches!(
        owner.event(EPOCH, event(roc::EVENT, &malformed), 1),
        Err(offchannel::Error::Roc(_))
    ));
    assert_eq!(
        owner.progress(&f.radio, 1),
        Progress::AwaitGrant(start.ticket)
    );
    check(owner.event(EPOCH, event(roc::EVENT, &third), 2))?;
    check(owner.event(EPOCH, event(roc::EVENT, &second), 3))?;
    assert_eq!(
        owner.progress(&f.radio, 3),
        Progress::AwaitGrant(start.ticket)
    );
    check(owner.event(EPOCH, event(roc::EVENT, &first), 4))?;
    assert_eq!(owner.progress(&f.radio, 4), Progress::Granted(start.ticket));
    assert_eq!(owner.next_deadline_ms(), Some(202));
    check(owner.prepare_stop(start.ticket, &mut output))?;
    check(owner.stop_result(start.ticket, Outcome::Accepted))?;
    assert_eq!(
        check(owner.release_after_fence(start.ticket))?,
        Termination::RocReleased
    );
    let request = roc::Request {
        purpose: Purpose::Str,
        links: &links[..2],
        ..request
    };
    let start = check(owner.prepare_roc(&f.registry, &f.radio, f.caps, &request, 0, &mut output))?;
    check(owner.start_result(start.ticket, Outcome::Accepted))?;
    let first = grant(&output, 0, 300, 0);
    let second = grant(&output, 1, 300, 0);
    check(owner.event(EPOCH, event(roc::EVENT, &first), 1))?;
    check(owner.event(EPOCH, event(roc::EVENT, &second), 2))?;
    assert_eq!(
        owner.progress(&f.radio, 2),
        Progress::StopRequired(start.ticket)
    );
    assert!(
        owner
            .lease(&f.registry, &f.radio, start.ticket, f.stations[0], 2)
            .is_none()
    );
    Ok(())
}

mod scheduled_tests {
    use super::*;
    use wireless_mt7925::{
        offchannel::ScheduledTarget,
        scheduled::{self, Address, Match},
    };

    const fn plan(channels: &[Permit]) -> scheduled::Request<'_> {
        scheduled::Request {
            channels,
            ssids: &[b"", b"test"],
            matches: &[
                Match {
                    ssid: b"test",
                    rssi_dbm: -75,
                },
                Match {
                    ssid: b"",
                    rssi_dbm: i32::MIN,
                },
            ],
            intervals: &[10, 30, 65535],
            address: Address::FirmwareRandom,
            ies: Ies {
                common: &[],
                ghz2: &[1, 1, 0x82],
                ghz5: &[],
                ghz6: &[],
            },
        }
    }

    const fn target(f: &Fixture) -> ScheduledTarget {
        ScheduledTarget {
            station: f.stations[0],
            radio: 1,
        }
    }

    const RESULT: [u8; 8] = [0, 0, 0, 0, 3, 0, 4, 0];

    #[test]
    fn configuration_wire_and_limits() -> Result<(), String> {
        let f = Fixture::new()?;
        let permits = [
            f.permit(Band::Ghz2, 1, 1, Bandwidth::Mhz20, Usage::Initiate)?,
            f.permit(Band::Ghz5, 36, 36, Bandwidth::Mhz20, Usage::Initiate)?,
        ];
        let request = plan(&permits);
        let mut bytes = [0xa5; 2048];
        let len = check(request.encode(&f.radio, 2, 1, 127, &mut bytes))?;
        assert_eq!(&bytes[..4], &[255, 2, 0, 0]);
        assert!(bytes[len..].iter().all(|b| *b == 0xa5));
        let (r, rest) = check(tlv::split(&bytes[4..len]))?;
        assert_eq!(r.tag, 3);
        assert_eq!(r.body.len(), 24);
        assert_eq!(&r.body[..10], &[1, 0, 3, 1, 10, 0, 30, 0, 255, 255]);
        let (r, rest) = check(tlv::split(rest))?;
        assert_eq!(r.tag, 10);
        assert_eq!(r.body.len(), 364);
        assert_eq!(&r.body[..4], &[4, 2, 0, 0]);
        assert_eq!(&r.body[40..48], &[4, 0, 0, 0, b't', b'e', b's', b't']);
        let (r, rest) = check(tlv::split(rest))?;
        assert_eq!((r.tag, r.body.len()), (15, 644));
        assert_eq!(r.body[0], 2);
        assert_eq!(&r.body[4..8], &(-75_i32).to_le_bytes());
        assert_eq!(&r.body[8..12], b"test");
        assert_eq!(r.body[40], 4);
        assert_eq!(&r.body[44..48], &i32::MIN.to_le_bytes());
        let (r, rest) = check(tlv::split(rest))?;
        assert_eq!((r.tag, r.body.len()), (12, 132));
        assert_eq!(&r.body[..8], &[4, 2, 0, 0, 1, 1, 2, 36]);
        let (r, rest) = check(tlv::split(rest))?;
        assert_eq!(r.tag, 13);
        assert_eq!(r.body, &[3, 0, 1, 0, 1, 1, 0x82]);
        assert_eq!(rest, []);
        assert_eq!(
            scheduled::enable(true),
            [0, 0, 0, 0, 4, 0, 8, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            scheduled::enable(false),
            [0, 0, 0, 0, 4, 0, 8, 0, 1, 0, 0, 0]
        );

        bytes.fill(0xa5);
        for intervals in [&[] as &[u16], &[0], &[1; 11]] {
            assert_eq!(
                scheduled::Request {
                    intervals,
                    ..request
                }
                .encode(&f.radio, 0, 0, 0, &mut bytes),
                Err(scan::Error::Geometry)
            );
        }
        let passive = [f.permit(Band::Ghz5, 52, 52, Bandwidth::Mhz20, Usage::Listen)?];
        assert_eq!(
            scheduled::Request {
                channels: &passive,
                ssids: &[],
                ..request
            }
            .encode(&f.radio, 0, 0, 0, &mut bytes),
            Err(scan::Error::Denied)
        );
        assert_eq!(
            request.encode(&f.radio, 0, 0, 0, &mut bytes[..100]),
            Err(scan::Error::Output)
        );
        assert!(bytes.iter().all(|b| *b == 0xa5));
        Ok(())
    }

    #[test]
    fn large_probe_ie_streams_are_not_truncated() -> Result<(), String> {
        let f = Fixture::new()?;
        let permits = [f.permit(Band::Ghz2, 1, 1, Bandwidth::Mhz20, Usage::Initiate)?];
        let mut ies = [0; 512];
        for chunk in ies.as_chunks_mut::<256>().0 {
            chunk[0] = 221;
            chunk[1] = 254;
        }
        let mut bytes = [0; 8192];
        let request = scan::Request {
            ies: Ies {
                ghz2: &ies,
                ..Ies::default()
            },
            ..scan_request(&permits, &[b""])
        };
        let len = check(request.encode(&f.radio, 0, 0, 1, &mut bytes))?;
        assert_eq!(&bytes[len - ies.len()..len], &ies);
        let mut scheduled_ies = [0; 2304];
        for chunk in scheduled_ies.as_chunks_mut::<256>().0 {
            chunk[0] = 221;
            chunk[1] = 254;
        }
        let request = scheduled::Request {
            ies: Ies {
                ghz2: &scheduled_ies,
                ..Ies::default()
            },
            ..plan(&permits)
        };
        let len = check(request.encode(&f.radio, 0, 0, 1, &mut bytes))?;
        assert_eq!(&bytes[len - scheduled_ies.len()..len], &scheduled_ies);
        let invalid = scheduled::Request {
            ies: Ies {
                common: &ies,
                ..request.ies
            },
            ..request
        };
        assert_eq!(
            invalid.encode(&f.radio, 0, 0, 1, &mut bytes),
            Err(scan::Error::Geometry)
        );
        Ok(())
    }

    #[test]
    fn configuration_enable_retry_and_early_results() -> Result<(), String> {
        let f = Fixture::new()?;
        let permits = [f.permit(Band::Ghz2, 1, 1, Bandwidth::Mhz20, Usage::Initiate)?];
        let request = plan(&permits);
        let mut owner = Owner::new(EPOCH);
        let mut bytes = [0; 2048];
        let start = check(owner.prepare_scheduled(
            &f.registry,
            &f.radio,
            target(&f),
            &request,
            &mut bytes,
        ))?;
        assert_eq!(
            owner.progress(&f.radio, 0),
            Progress::Starting(start.ticket)
        );
        assert_eq!(
            owner.prepare_enable(start.ticket, &f.registry, &f.radio, &mut bytes),
            Err(offchannel::Error::State)
        );
        check(owner.start_result(start.ticket, Outcome::Accepted))?;
        assert_eq!(
            owner.progress(&f.radio, 0),
            Progress::Configured(start.ticket)
        );
        assert!(owner.references(f.stations[0]));
        assert_eq!(owner.next_deadline_ms(), None);
        assert_eq!(
            owner.prepare_scan(
                &f.registry,
                &f.radio,
                f.target(100),
                &scan_request(&permits, &[]),
                0,
                &mut bytes
            ),
            Err(offchannel::Error::Busy)
        );
        let enable = check(owner.prepare_enable(start.ticket, &f.registry, &f.radio, &mut bytes))?;
        assert_eq!(&bytes[..enable.len], &scheduled::enable(true));
        check(owner.enable_result(start.ticket, Outcome::Unpublished))?;
        assert_eq!(
            owner.progress(&f.radio, 0),
            Progress::Configured(start.ticket)
        );
        check(owner.prepare_enable(start.ticket, &f.registry, &f.radio, &mut bytes))?;
        assert_eq!(
            check(owner.event(EPOCH, event(scan::EVENT, &RESULT), 1))?.scheduled,
            None
        );
        assert!(!owner.take_scheduled(&f.registry, &f.radio, start.ticket));
        check(owner.enable_result(start.ticket, Outcome::Accepted))?;
        assert_eq!(
            owner.progress(&f.radio, 1),
            Progress::Scheduled(start.ticket)
        );
        assert!(owner.take_scheduled(&f.registry, &f.radio, start.ticket));
        assert!(!owner.take_scheduled(&f.registry, &f.radio, start.ticket));
        assert_eq!(
            check(owner.event(EPOCH, event(scan::EVENT, &RESULT), 2))?.scheduled,
            Some(start.ticket)
        );
        let stop = check(owner.prepare_stop(start.ticket, &mut bytes))?;
        assert_eq!(&bytes[..stop.len], &scheduled::enable(false));
        assert!(!owner.take_scheduled(&f.registry, &f.radio, start.ticket));
        check(owner.stop_result(start.ticket, Outcome::Unpublished))?;
        assert_eq!(
            owner.progress(&f.radio, 2),
            Progress::StopRequired(start.ticket)
        );
        check(owner.prepare_stop(start.ticket, &mut bytes))?;
        check(owner.stop_result(start.ticket, Outcome::Accepted))?;
        assert_eq!(
            check(owner.event(EPOCH, event(scan::EVENT, &RESULT), 3))?.scheduled,
            None
        );
        assert_eq!(
            check(owner.release_after_fence(start.ticket))?,
            Termination::ScheduledStopped
        );
        assert_eq!(owner.progress(&f.radio, 3), Progress::Idle);
        Ok(())
    }

    #[test]
    fn revocation_and_impossible_ordering() -> Result<(), String> {
        let mut f = Fixture::new()?;
        let permits = [f.permit(Band::Ghz2, 1, 1, Bandwidth::Mhz20, Usage::Initiate)?];
        let request = plan(&permits);
        let mut bytes = [0; 2048];
        for stage in 0..3 {
            let mut owner = Owner::new(EPOCH);
            let start = check(owner.prepare_scheduled(
                &f.registry,
                &f.radio,
                target(&f),
                &request,
                &mut bytes,
            ))?;
            if stage == 0 {
                check(owner.event(EPOCH, event(scan::EVENT, &RESULT), 1))?;
                check(owner.start_result(start.ticket, Outcome::Accepted))?;
                assert_eq!(owner.progress(&f.radio, 1), Progress::Faulted(start.ticket));
            } else {
                check(owner.start_result(start.ticket, Outcome::Accepted))?;
                if stage == 1 {
                    check(owner.prepare_enable(start.ticket, &f.registry, &f.radio, &mut bytes))?;
                    check(owner.event(EPOCH, event(scan::EVENT, &RESULT), 1))?;
                    check(owner.enable_result(start.ticket, Outcome::Unpublished))?;
                    assert_eq!(owner.progress(&f.radio, 1), Progress::Faulted(start.ticket));
                } else {
                    f.radio.close();
                    assert_eq!(
                        owner.progress(&f.radio, 1),
                        Progress::StopRequired(start.ticket)
                    );
                    assert_eq!(
                        owner.prepare_enable(start.ticket, &f.registry, &f.radio, &mut bytes),
                        Err(offchannel::Error::Scan(scan::Error::Denied))
                    );
                    check(owner.prepare_stop(start.ticket, &mut bytes))?;
                    check(owner.stop_result(start.ticket, Outcome::Unpublished))?;
                    assert_eq!(
                        owner.progress(&f.radio, 1),
                        Progress::StopRequired(start.ticket)
                    );
                    check(owner.prepare_stop(start.ticket, &mut bytes))?;
                    check(owner.stop_result(start.ticket, Outcome::Accepted))?;
                    assert_eq!(
                        check(owner.release_after_fence(start.ticket))?,
                        Termination::ScheduledStopped
                    );
                }
            }
        }
        Ok(())
    }
}

#[test]
fn full_inventory_scan_plan_is_not_truncated() -> Result<(), String> {
    let image = image_with_channel_flags(0x1f)?;
    let mut config = configure(&image, 1)?;
    // Exercise the unsigned host-policy path to cover the entire hardware
    // inventory, not the limited country fixture's signed CLC ranges.
    config.capabilities.chip = None;
    let mut channels = Vec::new();
    for (band, numbers) in [
        (Band::Ghz2, (1..=14).collect::<Vec<_>>()),
        (
            Band::Ghz5,
            (36..=64)
                .step_by(4)
                .chain((100..=144).step_by(4))
                .chain((149..=177).step_by(4))
                .collect(),
        ),
        (Band::Ghz6, (1..=233).step_by(4).collect()),
    ] {
        channels.extend(numbers.into_iter().map(|number| host(band, number, 20)));
    }
    assert_eq!(channels.len(), regulatory::MAX_CHANNELS);
    let policy = Policy {
        country: check(Country::new(*b"PL"))?,
        environment: Environment::Indoor,
        world_fallback: false,
        unii: 0x1f,
        eht: true,
        streams: 4,
        channels: &channels,
    };
    let mut radio = Regulatory::new(EPOCH);
    let mut table = Table::new();
    let mut link = RegulatoryLink::default();
    let mut session = Session::new(EPOCH);
    let mut rx = [0; 1024];
    let mut tx = [0; 8192];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
    let permits = channels
        .iter()
        .map(|entry| {
            let c = entry.channel;
            check(radio.permit(
                &table,
                channel(c.band, c.number, c.number, Bandwidth::Mhz20),
                Usage::Listen,
                Phy::He,
            ))
            .map_err(|error| format!("{c:?}: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let plan = check(scan::Plan::new(
        &radio,
        &permits,
        &[],
        [255; 6],
        None,
        Ies::default(),
    ))?;
    let batches = plan.collect::<Vec<_>>();
    assert_eq!(
        batches
            .iter()
            .map(|batch| batch.channels.len())
            .collect::<Vec<_>>(),
        [64, 37]
    );
    assert_eq!(
        batches
            .iter()
            .flat_map(|batch| batch.channels.iter().copied())
            .collect::<Vec<_>>(),
        permits
    );
    for batch in batches {
        check(batch.encode(&radio, 0, 0, 1, &mut tx))?;
    }
    let mut duplicate = permits.clone();
    duplicate[100] = duplicate[0];
    assert!(matches!(
        scan::Plan::new(&radio, &duplicate, &[], [255; 6], None, Ies::default()),
        Err(scan::Error::Geometry)
    ));
    Ok(())
}

#[test]
fn scan_plan_separates_passive_channels_and_rejects_stale_policy() -> Result<(), String> {
    let f = Fixture::new()?;
    let permits = [
        f.permit(Band::Ghz2, 1, 1, Bandwidth::Mhz20, Usage::Initiate)?,
        f.permit(Band::Ghz2, 5, 5, Bandwidth::Mhz20, Usage::Listen)?,
        f.permit(Band::Ghz5, 36, 36, Bandwidth::Mhz20, Usage::Listen)?,
        f.permit(Band::Ghz5, 40, 40, Bandwidth::Mhz20, Usage::Initiate)?,
    ];
    let ssids: &[&[u8]] = &[b"", b"test"];
    let ies = Ies {
        common: &[1, 1, 0x82],
        ..Ies::default()
    };
    let mac = Some([2, 1, 2, 3, 4, 5]);
    let mut plan = check(scan::Plan::new(
        &f.radio, &permits, ssids, [255; 6], mac, ies,
    ))?;
    for (index, count) in [1, 2, 1].into_iter().enumerate() {
        let batch = plan.next().ok_or("missing batch")?;
        assert_eq!(batch.channels.len(), count);
        assert_eq!(batch.ssids, if index == 1 { &[][..] } else { ssids });
        assert_eq!(batch.random_mac, if index == 1 { None } else { mac });
        assert_eq!(
            batch.ies.common,
            if index == 1 { &[][..] } else { ies.common }
        );
        check(batch.encode(&f.radio, 0, 0, 1, &mut [0; 1024]))?;
    }
    assert!(plan.next().is_none());
    let mut radio = f.radio;
    radio.close();
    assert!(matches!(
        scan::Plan::new(&radio, &permits, ssids, [255; 6], mac, ies),
        Err(scan::Error::Denied)
    ));
    Ok(())
}
