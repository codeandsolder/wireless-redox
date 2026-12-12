// SPDX-License-Identifier: GPL-2.0-only
use super::{
    Backend, HTC_PIPE, PIPE, check, initialize, vdev_create, vdev_packet, vdev_runtime,
    vdev_runtime_unprogrammed, vdev_start,
};
use wireless_ath12k::{
    ce_owner::{self, IoError, OwnerSlot, Tx},
    htc::{Endpoint, Header},
    regulatory,
    transport::{self, ControlPhase, Transport},
    wmi::MessageId,
    wmi_regulatory::{self, ChannelList, Country, Modulation, RuleSet, ScanChannel},
};
use wireless_ieee80211::channel::{Band, Channel};

pub fn event(
    endpoint: Endpoint,
    phy: u32,
    alpha2: [u8; 2],
    status: u32,
) -> Result<Vec<u8>, String> {
    let mut fixed = [0u32; 78];
    fixed[0] = status;
    fixed[1] = phy;
    fixed[2] = u32::from_le_bytes([alpha2[0], alpha2[1], 0, 0]);
    fixed[3] = 1;
    fixed[6] = 2; // ETSI
    fixed[10] = 20;
    fixed[11] = 160;
    let mut payload = MessageId::REG_CHAN_LIST_EXT.get().to_le_bytes().to_vec();
    payload.extend_from_slice(&0x03aa_0138u32.to_le_bytes());
    if status == 0 {
        fixed[13] = 1;
    }
    for value in fixed {
        payload.extend_from_slice(&value.to_le_bytes());
    }
    if status == 0 {
        payload.extend_from_slice(&0x0012_0014u32.to_le_bytes());
        for value in [
            0x03a9_0010,
            0x1388 | (0x170c << 16),
            0xa0 | (30 << 16) | (6 << 24),
            0,
            0,
        ] {
            payload.extend_from_slice(&u32::to_le_bytes(value));
        }
    }
    super::wmi_fixture::htc_event(endpoint, &payload)
}

pub const fn channel(number: u16) -> ScanChannel {
    ScanChannel {
        channel: Channel {
            band: Band::Ghz5,
            number,
        },
        modulation: Modulation::He,
        passive: false,
        radar: false,
        max_power: 24,
        reg_power: 30,
        antenna_gain: 6,
    }
}

pub fn credits(transport: &mut Transport, endpoint: Endpoint, count: u32) -> Result<(), String> {
    credits_on(transport, PIPE.boot, endpoint, count)
}

pub fn credits_on(
    transport: &mut Transport,
    boot: wireless_ath12k::transport::BootIdentity,
    endpoint: Endpoint,
    count: u32,
) -> Result<(), String> {
    let mut header = check(Header::tx(endpoint, 8, 0, false))?;
    header.flags = 2;
    header.control[0] = 8;
    let mut bytes = header.to_wire().to_vec();
    bytes.extend_from_slice(&[
        1,
        4,
        0,
        0,
        endpoint.get(),
        check(u8::try_from(count))?,
        0,
        0,
    ]);
    check(transport.receive(boot, 2, &bytes, None))?;
    Ok(())
}

fn country(alpha2: [u8; 2]) -> Result<Country, String> {
    check(Country::new(alpha2))
}

fn observe(
    transport: &mut Transport,
    endpoint: Endpoint,
    alpha2: [u8; 2],
) -> Result<regulatory::Revision, String> {
    let event = event(endpoint, 0, alpha2, 0)?;
    check(transport.receive(PIPE.boot, 2, &event, None))?;
    let rules = transport.regulatory_rules().ok_or("rules")?;
    assert_eq!(rules.event.alpha2(), alpha2);
    assert_eq!(rules.event.rules(RuleSet::Ghz5).count(), 1);
    Ok(rules.revision)
}

#[test]
fn boot_rules_are_retained_before_unified_ready_and_do_not_authorize_rf() -> Result<(), String> {
    let (mut transport, endpoint) = super::htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let bytes = event(endpoint, 0, *b"PL", 0)?;
    check(transport.receive(PIPE.boot, 2, &bytes, None))?;
    drop(bytes);
    assert!(transport.regulatory_rules().is_none());
    assert!(!transport.regulatory_programmed());
    // Complete actual startup on the same transport, preserving original CE event.
    let plan = super::wmi_fixture::live_plan(
        &mut transport,
        PIPE.boot,
        endpoint,
        wireless_ath12k::wmi_init::MemoryProfile::Low256,
    )?;
    let hardware = super::wmi_fixture::hardware(plan)?;
    let mut slots = [wireless_ath12k::rx_link::State::Vacant; 2];
    let idle = super::wmi_fixture::idle(&hardware, &mut slots)?;
    let lookup = super::wmi_fixture::lookup(&hardware)?;
    let cookies = super::programmed_cookies(&hardware)?;
    let init = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    check(transport.published(init.into_reservation(), None))?;
    check(transport.receive(PIPE.boot, 2, &super::wmi_fixture::ready(endpoint, 0)?, None))?;
    let rules = transport.regulatory_rules().ok_or("retained boot rules")?;
    assert_eq!(rules.event.alpha2(), *b"PL");
    assert_eq!(
        rules
            .event
            .rules(RuleSet::Ghz5)
            .next()
            .ok_or("rule")?
            .end_mhz,
        5900
    );
    assert!(!transport.regulatory_programmed());
    Ok(())
}

#[test]
fn country_response_requires_publication_exact_phy_country_and_boot() -> Result<(), String> {
    let (mut transport, endpoint) = vdev_runtime()?;
    let host = check(transport.revoke_regulatory(Some(country(*b"DE")?)))?;
    let cancelled = check(transport.prepare_country(host))?.ok_or("country")?;
    let old = cancelled.ticket();
    assert_eq!(transport.timeout(old), Err(transport::Error::ControlState));
    check(transport.cancel(cancelled.into_reservation(), None))?;
    assert_eq!(
        transport
            .regulatory_rules()
            .ok_or("old rules")?
            .event
            .alpha2(),
        *b"PL"
    );
    let frame = check(transport.prepare_country(host))?.ok_or("retry")?;
    let ticket = frame.ticket();
    assert_ne!(ticket, old);
    assert_eq!(
        &frame.bytes()[8..],
        &wmi_regulatory::initial_country(
            transport::Radio {
                boot: PIPE.boot,
                firmware_pdev: 42
            },
            wmi_regulatory::Selection::Alpha2(country(*b"DE")?)
        )
    );
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut tx = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let mut pending = [vdev_packet(frame, 1)?];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    assert_eq!(
        transport.country_state(ticket),
        regulatory::CountryState::Prepared
    );
    assert!(pending[0].is_some());
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert!(pending[0].is_none());
    assert_eq!(
        transport.country_state(ticket),
        regulatory::CountryState::Awaiting
    );
    backend.remote(4);
    check(tx.refresh(HTC_PIPE))?;
    assert_eq!(
        check(tx.complete(HTC_PIPE))?
            .ok_or("completed country packet")?
            .into_owner(),
        1
    );
    assert_eq!(transport.awaiting_control(), Some(ticket));
    assert_eq!(transport.timeout(old), Err(transport::Error::ControlState));
    let reply = event(endpoint, 0, *b"DE", 0)?;
    assert_eq!(
        transport.receive(super::STALE.boot, 2, &reply, None),
        Err(transport::Error::WrongBoot)
    );
    assert_eq!(
        transport.receive(PIPE.boot, 1, &reply, None),
        Err(transport::Error::WrongPipe)
    );
    check(transport.receive(PIPE.boot, 2, &reply, None))?;
    assert_eq!(transport.awaiting_control(), None);
    assert_eq!(
        transport.country_state(ticket),
        regulatory::CountryState::Accepted
    );
    assert_eq!(
        transport
            .regulatory_rules()
            .ok_or("new rules")?
            .event
            .alpha2(),
        *b"DE"
    );
    assert!(!transport.regulatory_programmed());
    assert!(check(transport.prepare_country(host))?.is_none());
    Ok(())
}

#[test]
fn ambiguous_country_event_or_timeout_faults_only_original_epoch() -> Result<(), String> {
    use regulatory::Error as RegError;
    for (published, phy, alpha2, status, expected) in [
        (false, 0, *b"DE", 0, RegError::Response),
        (true, 1, *b"DE", 0, RegError::Response),
        (true, 0, *b"FR", 0, RegError::Response),
        (
            true,
            0,
            *b"DE",
            3,
            RegError::Rejected(wmi_regulatory::Notice {
                phy: 0,
                alpha2: *b"DE",
                status: 3,
            }),
        ),
    ] {
        let (mut transport, endpoint) = vdev_runtime()?;
        let host = check(transport.revoke_regulatory(Some(country(*b"DE")?)))?;
        let frame = check(transport.prepare_country(host))?.ok_or("country")?;
        let mut pending = Some(frame.into_reservation());
        if published {
            check(transport.published(pending.take().ok_or("reservation")?, None))?;
        }
        let reply = event(endpoint, phy, alpha2, status)?;
        assert_eq!(
            transport.receive(PIPE.boot, 2, &reply, None),
            Err(transport::Error::RegulatoryState(expected))
        );
        assert_eq!(transport.control_phase(), ControlPhase::Faulted);
        assert!(transport.regulatory_rules().is_none());
        if let Some(reservation) = pending {
            check(transport.cancel(reservation, None))?;
        }
    }
    let (mut transport, endpoint) = vdev_runtime()?;
    let host = check(transport.revoke_regulatory(Some(country(*b"DE")?)))?;
    let frame = check(transport.prepare_country(host))?.ok_or("country")?;
    let ticket = frame.ticket();
    check(transport.published(frame.into_reservation(), None))?;
    check(transport.timeout(ticket))?;
    assert_eq!(
        transport.receive(PIPE.boot, 2, &event(endpoint, 0, *b"DE", 0)?, None),
        Err(transport::Error::ControlState)
    );
    Ok(())
}

#[test]
fn scan_program_only_advances_at_publication_and_revocation_rejects_stale_batches()
-> Result<(), String> {
    use regulatory::Error as RegError;
    let (mut transport, endpoint) = vdev_runtime_unprogrammed()?;
    let revision = observe(&mut transport, endpoint, *b"PL")?;
    let radio = transport.radio_ready().ok_or("radio")?.radio();
    let old_host = check(transport.revoke_regulatory(None))?;
    let channels: Vec<_> = (36..=64)
        .step_by(4)
        .chain((100..=144).step_by(4))
        .chain((149..=177).step_by(4))
        .map(channel)
        .collect();
    let list = check(ChannelList::new(radio, &channels))?;
    let host = check(transport.revoke_regulatory(None))?;
    assert!(matches!(
        transport.begin_scan_program(
            old_host,
            revision,
            wireless_ath12k::regulatory_policy::Policy::MONITOR,
            list
        ),
        Err(transport::Error::RegulatoryState(RegError::Stale))
    ));
    let program = check(transport.begin_scan_program(
        host,
        revision,
        wireless_ath12k::regulatory_policy::Policy::MONITOR,
        list,
    ))?;
    let mut output = [0; wmi_regulatory::MAX_SCAN_BYTES];
    let frame = check(transport.prepare_scan_batch(&program, &mut output))?.ok_or("batch")?;
    assert_eq!(check(transport.scan_progress(&program))?.next, 0);
    assert_eq!(output[12], 0);
    let reservation = frame.into_reservation();
    let host = check(transport.revoke_regulatory(None))?;
    let error = transport
        .published(reservation, None)
        .err()
        .ok_or("stale publication")?;
    assert_eq!(
        error.reason,
        transport::Error::RegulatoryState(RegError::Stale)
    );
    check(transport.cancel(error.reservation, None))?;
    assert!(transport.scan_progress(&program).is_err());
    let program = check(transport.begin_scan_program(
        host,
        revision,
        wireless_ath12k::regulatory_policy::Policy::MONITOR,
        list,
    ))?;
    // Hold all but one credit to force multiple batches.
    let mut held = Vec::new();
    while transport.available(endpoint) > 1 {
        held.push(check(transport.prepare(endpoint, &[0]))?);
    }
    while check(transport.scan_progress(&program))?.next < list.len() {
        let before = check(transport.scan_progress(&program))?.next;
        let frame = check(transport.prepare_scan_batch(&program, &mut output))?.ok_or("batch")?;
        assert_eq!(output[12], u8::from(before != 0));
        assert_eq!(check(transport.scan_progress(&program))?.next, before);
        let bytes = check(u16::try_from(frame.bytes() + 8))?;
        let reservation = frame.into_reservation();
        assert_eq!(reservation.credits(), 1);
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
        let mut tx = check(Tx::new(&mut Some((
            initialized,
            backend.clone(),
            &mut slots,
        ))))?;
        let mut pending = [Some(ce_owner::HtcSend {
            buffer: super::buffer(2, bytes)?.ok_or("buffer")?,
            reservation,
        })];
        backend.fail(true);
        assert_eq!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
            Err(IoError::Io("write"))
        );
        assert_eq!(check(transport.scan_progress(&program))?.next, before);
        assert!(!transport.regulatory_programmed());
        backend.fail(false);
        assert_eq!(
            check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
            1
        );
        backend.remote(4);
        check(tx.refresh(HTC_PIPE))?;
        assert!(check(tx.complete(HTC_PIPE))?.is_some());
        credits(&mut transport, endpoint, 1)?;
        assert_eq!(
            transport.regulatory_programmed(),
            check(transport.scan_progress(&program))?.next == list.len()
        );
    }
    assert!(check(transport.prepare_scan_batch(&program, &mut output))?.is_none());
    for reservation in held {
        check(transport.cancel(reservation, None))?;
    }
    Ok(())
}

#[test]
fn copied_program_identity_is_current_only_after_the_exact_list_is_published() -> Result<(), String>
{
    use wireless_ath12k::regulatory_policy::Policy;
    let (mut transport, endpoint) = vdev_runtime()?;
    let host = check(transport.revoke_regulatory(None))?;
    let revision = transport.regulatory_rules().ok_or("rules")?.revision;
    let radio = transport.radio_ready().ok_or("ready")?.radio();
    let channels = [channel(36)];
    let list = check(ChannelList::new(radio, &channels))?;
    let first = check(transport.begin_scan_program(host, revision, Policy::MONITOR, list))?;
    let identity = first.identity();
    assert_eq!(identity.radio(), radio);
    assert!(!transport.regulatory_current(identity));
    let mut scratch = [0; 52];
    let frame = check(transport.prepare_scan_batch(&first, &mut scratch))?.ok_or("scan")?;
    assert!(!transport.regulatory_current(identity));
    check(transport.published(frame.into_reservation(), None))?;
    assert!(transport.regulatory_current(identity));

    // Even an identical list/country and rule revision has a distinct
    // original publication. It cannot revive a previous copied receipt.
    let second = check(transport.begin_scan_program(host, revision, Policy::MONITOR, list))?;
    assert_ne!(second.identity(), identity);
    assert!(!transport.regulatory_current(identity));
    assert!(!transport.regulatory_current(second.identity()));
    let frame = check(transport.prepare_scan_batch(&second, &mut scratch))?.ok_or("scan")?;
    check(transport.published(frame.into_reservation(), None))?;
    assert!(transport.regulatory_current(second.identity()));
    assert!(!transport.regulatory_current(identity));
    check(transport.receive(PIPE.boot, 2, &event(endpoint, 0, *b"DE", 0)?, None))?;
    assert!(!transport.regulatory_current(second.identity()));
    Ok(())
}

#[test]
fn host_revocation_closes_prepared_vdev_and_raw_regulatory_bypass() -> Result<(), String> {
    use regulatory::Error as RegError;
    let (mut transport, endpoint) = vdev_runtime()?;
    let target = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(target), None))?;
    check(transport.published(create.into_reservation(), None))?;
    for id in [
        MessageId::SET_INIT_COUNTRY,
        MessageId::SET_CURRENT_COUNTRY,
        MessageId::SCAN_CHANNEL_LIST,
    ] {
        assert_eq!(
            transport.prepare(endpoint, &id.get().to_le_bytes()).err(),
            Some(transport::Error::ControlState)
        );
    }
    let start = check(transport.prepare_vdev(vdev_start(target), None))?;
    let host = check(transport.revoke_regulatory(Some(country(*b"DE")?)))?;
    assert!(!transport.regulatory_programmed());
    assert!(matches!(
        transport.prepare_country(host),
        Err(transport::Error::RegulatoryState(RegError::Busy))
    ));
    let error = transport
        .published(start.into_reservation(), None)
        .err()
        .ok_or("revoked start")?;
    assert_eq!(
        error.reason,
        transport::Error::RegulatoryState(RegError::NotProgrammed)
    );
    check(transport.cancel(error.reservation, None))?;
    assert!(matches!(
        transport.prepare_vdev(vdev_start(target), None),
        Err(transport::Error::RegulatoryState(RegError::NotProgrammed))
    ));
    let country = check(transport.prepare_country(host))?.ok_or("drained country")?;
    check(transport.cancel(country.into_reservation(), None))?;
    Ok(())
}

#[test]
fn superseded_published_country_is_retired_before_new_country() -> Result<(), String> {
    use wireless_ath12k::regulatory_policy::Policy;
    let (mut transport, endpoint) = vdev_runtime()?;
    let first = check(transport.revoke_regulatory(Some(country(*b"DE")?)))?;
    let frame = check(transport.prepare_country(first))?.ok_or("country")?;
    let ticket = frame.ticket();
    check(transport.published(frame.into_reservation(), None))?;
    let second = check(transport.revoke_regulatory(Some(country(*b"FR")?)))?;
    assert_eq!(
        transport.country_state(ticket),
        regulatory::CountryState::Awaiting
    );
    assert!(transport.prepare_country(second).is_err());
    check(transport.receive(PIPE.boot, 2, &event(endpoint, 0, *b"DE", 0)?, None))?;
    assert_eq!(
        transport.country_state(ticket),
        regulatory::CountryState::Accepted
    );
    let revision = transport.regulatory_rules().ok_or("rules")?.revision;
    let radio = transport.radio_ready().ok_or("ready")?.radio();
    let channels = [channel(36)];
    let list = check(ChannelList::new(radio, &channels))?;
    assert!(
        transport
            .begin_scan_program(first, revision, Policy::MONITOR, list)
            .is_err()
    );
    assert!(
        transport
            .begin_scan_program(second, revision, Policy::MONITOR, list)
            .is_err()
    );
    let frame = check(transport.prepare_country(second))?.ok_or("second country")?;
    check(transport.published(frame.into_reservation(), None))?;
    check(transport.receive(PIPE.boot, 2, &event(endpoint, 0, *b"FR", 0)?, None))?;
    let revision = transport.regulatory_rules().ok_or("FR rules")?.revision;
    let program = check(transport.begin_scan_program(second, revision, Policy::MONITOR, list))?;
    let mut scratch = [0; 52];
    let frame = check(transport.prepare_scan_batch(&program, &mut scratch))?.ok_or("scan")?;
    check(transport.published(frame.into_reservation(), None))?;
    assert!(transport.regulatory_programmed());
    Ok(())
}

#[test]
fn changed_rules_invalidate_unpublished_list_and_excess_power_is_rejected() -> Result<(), String> {
    use wireless_ath12k::regulatory_policy::Policy;
    let (mut transport, endpoint) = vdev_runtime()?;
    let host = check(transport.revoke_regulatory(None))?;
    let revision = transport.regulatory_rules().ok_or("rules")?.revision;
    let radio = transport.radio_ready().ok_or("ready")?.radio();
    let excess = [ScanChannel {
        reg_power: 80,
        ..channel(36)
    }];
    assert!(matches!(
        transport.begin_scan_program(
            host,
            revision,
            Policy::MONITOR,
            check(ChannelList::new(radio, &excess))?
        ),
        Err(transport::Error::RegulatoryState(
            regulatory::Error::ChannelPolicy
        ))
    ));
    let channels = [channel(36)];
    let program = check(transport.begin_scan_program(
        host,
        revision,
        Policy::MONITOR,
        check(ChannelList::new(radio, &channels))?,
    ))?;
    let mut scratch = [0; 52];
    let frame = check(transport.prepare_scan_batch(&program, &mut scratch))?.ok_or("scan")?;
    check(transport.receive(PIPE.boot, 2, &event(endpoint, 0, *b"DE", 0)?, None))?;
    let failed = transport
        .published(frame.into_reservation(), None)
        .err()
        .ok_or("stale")?;
    assert_eq!(
        failed.reason,
        transport::Error::RegulatoryState(regulatory::Error::Stale)
    );
    check(transport.cancel(failed.reservation, None))?;
    assert!(!transport.regulatory_programmed());
    assert!(transport.scan_progress(&program).is_err());
    Ok(())
}

fn scan_request(channels: &[u32]) -> wireless_ath12k::scan::Request<'_> {
    use wireless_ath12k::scan::{Dwell, Priority, Request};
    Request {
        priority: Priority::Low,
        dwell: Dwell::default(),
        flags: 0x10,
        probes: 2,
        channels,
        ssids: &[b"test"],
        bssids: &[[0xff; 6]],
        ies: &[],
        short_hints: &[],
        bssid_hints: &[],
    }
}

type ScanProgram = regulatory::Program<[ScanChannel; 2]>;

fn scan_ready() -> Result<(Transport, Endpoint, ScanProgram, transport::VifTarget), String> {
    let (mut transport, endpoint) = vdev_runtime_unprogrammed()?;
    let revision = observe(&mut transport, endpoint, *b"PL")?;
    let radio = transport.radio_ready().ok_or("radio")?.radio();
    let host = check(transport.revoke_regulatory(None))?;
    let channels = [
        channel(36),
        ScanChannel {
            passive: true,
            ..channel(40)
        },
    ];
    let program = check(transport.begin_scan_program(
        host,
        revision,
        wireless_ath12k::regulatory_policy::Policy::MONITOR,
        check(ChannelList::new(radio, channels))?,
    ))?;
    let mut output = [0; wmi_regulatory::MAX_SCAN_BYTES];
    let frame = check(transport.prepare_scan_batch(&program, &mut output))?.ok_or("batch")?;
    let reservation = frame.into_reservation();
    let count = reservation.credits();
    check(transport.published(reservation, None))?;
    credits(&mut transport, endpoint, count)?;
    let target = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(target), None))?;
    let reservation = create.into_reservation();
    let count = reservation.credits();
    check(transport.published(reservation, None))?;
    credits(&mut transport, endpoint, count)?;
    Ok((transport, endpoint, program, target))
}

fn scan_notice(
    endpoint: Endpoint,
    identity: wireless_ath12k::scan::Identity,
    kind: u32,
    reason: u32,
    frequency: u32,
) -> Result<Vec<u8>, String> {
    let mut payload = Vec::new();
    for word in [
        MessageId::SCAN.get(),
        0x0024_001c,
        kind,
        reason,
        frequency,
        identity.requestor(),
        identity.scan_id(),
        identity.target().vdev,
        42,
    ] {
        payload.extend_from_slice(&word.to_le_bytes());
    }
    super::wmi_fixture::htc_event(endpoint, &payload)
}

#[test]
fn hardware_scan_admission_rolls_back_without_rf_publication() -> Result<(), String> {
    use wireless_ath12k::{
        regulatory::Error as RegError,
        scan::{Error as ScanError, State},
    };
    let (mut transport, endpoint, program, target) = scan_ready()?;
    let mut output = [0; 1024];
    let available = transport.available(endpoint);
    for id in [MessageId::SCAN, MessageId::STOP_SCAN] {
        assert_eq!(
            transport.prepare(endpoint, &id.get().to_le_bytes()).err(),
            Some(transport::Error::ControlState)
        );
    }
    for request in [
        scan_request(&[5220]),
        wireless_ath12k::scan::Request {
            flags: 0x200,
            ..scan_request(&[5200])
        },
    ] {
        assert_eq!(
            transport
                .prepare_scan_start(target, &program, request, &mut output)
                .err(),
            Some(transport::Error::RegulatoryState(RegError::ChannelPolicy))
        );
    }
    assert_eq!(
        transport
            .prepare_scan_start(target, &program, scan_request(&[5180]), &mut [])
            .err(),
        Some(transport::Error::Scan(ScanError::ShortOutput))
    );
    assert_eq!(transport.scan_state(), None);
    assert_eq!(transport.available(endpoint), available);
    let mut held = Vec::new();
    while transport.available(endpoint) > 0 {
        held.push(check(transport.prepare(endpoint, &[0]))?);
    }
    assert!(matches!(
        transport.prepare_scan_start(target, &program, scan_request(&[5180]), &mut output),
        Err(transport::Error::NoCredits { .. })
    ));
    assert_eq!(transport.scan_state(), None);
    for reservation in held {
        check(transport.cancel(reservation, None))?;
    }
    let frame =
        check(transport.prepare_scan_start(target, &program, scan_request(&[5180]), &mut output))?;
    let identity = frame.ticket();
    assert_eq!(transport.scan_state(), Some((identity, State::Prepared)));
    assert_eq!(
        transport.scan_timeout(identity),
        Err(transport::Error::Scan(ScanError::WrongState))
    );
    let host = check(transport.revoke_regulatory(None))?;
    assert_eq!(
        transport.prepare_country(host).err(),
        Some(transport::Error::RegulatoryState(RegError::Busy))
    );
    let error = transport
        .published(frame.into_reservation(), None)
        .err()
        .ok_or("stale scan start")?;
    assert_eq!(
        error.reason,
        transport::Error::RegulatoryState(RegError::Stale)
    );
    check(transport.cancel(error.reservation, None))?;
    assert_eq!(transport.scan_state(), None);
    assert_eq!(transport.available(endpoint), available);
    Ok(())
}

#[test]
fn hardware_scan_ce_publication_and_terminal_stop_race() -> Result<(), String> {
    use wireless_ath12k::scan::{Error as ScanError, Receipt, State, Update};
    let (mut transport, endpoint, program, target) = scan_ready()?;
    let mut output = [0; 1024];
    let frame = check(transport.prepare_scan_start(
        target,
        &program,
        scan_request(&[5180, 5200]),
        &mut output,
    ))?;
    let identity = frame.ticket();
    let started = scan_notice(endpoint, identity, 1, 0, 0)?;
    assert_eq!(
        transport.receive(PIPE.boot, 2, &started, None),
        Err(transport::Error::Scan(ScanError::WrongState))
    );
    let bytes = check(u16::try_from(frame.bytes() + 8))?;
    let reservation = frame.into_reservation();
    let count = reservation.credits();
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut tx = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: super::buffer(2, bytes)?.ok_or("buffer")?,
        reservation,
    })];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(transport.scan_state(), Some((identity, State::Prepared)));
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert_eq!(transport.scan_state(), Some((identity, State::Starting)));
    backend.remote(4);
    check(tx.refresh(HTC_PIPE))?;
    assert!(check(tx.complete(HTC_PIPE))?.is_some());
    credits(&mut transport, endpoint, count)?;
    assert_eq!(
        transport.receive(super::STALE.boot, 2, &started, None),
        Err(transport::Error::WrongBoot)
    );
    assert!(
        matches!(check(transport.receive(PIPE.boot, 2, &started, None))?, transport::Inbound::Scan { receipt: Receipt { identity: observed, update: Update::Started }, .. } if observed == identity)
    );
    let stop = check(transport.prepare_scan_stop(identity))?;
    assert_eq!(transport.scan_state(), Some((identity, State::Running)));
    check(transport.cancel(stop.into_reservation(), None))?;
    assert_eq!(transport.scan_state(), Some((identity, State::Running)));
    let stop = check(transport.prepare_scan_stop(identity))?;
    let terminal = scan_notice(endpoint, identity, 2, 0, 0)?;
    assert!(
        matches!(check(transport.receive(PIPE.boot, 2, &terminal, None))?, transport::Inbound::Scan { receipt: Receipt { identity: observed, update: Update::Finished { success: true, .. } }, .. } if observed == identity)
    );
    let error = transport
        .published(stop.into_reservation(), None)
        .err()
        .ok_or("obsolete stop")?;
    assert_eq!(error.reason, transport::Error::Scan(ScanError::WrongScan));
    check(transport.cancel(error.reservation, None))?;
    assert_eq!(transport.scan_state(), None);
    let next =
        check(transport.prepare_scan_start(target, &program, scan_request(&[5180]), &mut output))?;
    assert_ne!(next.ticket(), identity);
    assert_eq!(
        transport.receive(PIPE.boot, 2, &terminal, None),
        Err(transport::Error::Scan(ScanError::WrongScan))
    );
    check(transport.cancel(next.into_reservation(), None))?;
    Ok(())
}

#[test]
fn hardware_scan_stop_and_timeout_preserve_exact_live_owner() -> Result<(), String> {
    use wireless_ath12k::{
        scan::{Error as ScanError, State, Update},
        vdev::Command,
    };
    let (mut transport, endpoint, program, target) = scan_ready()?;
    let mut output = [0; 1024];
    let frame =
        check(transport.prepare_scan_start(target, &program, scan_request(&[5180]), &mut output))?;
    let first = frame.ticket();
    let reservation = frame.into_reservation();
    let count = reservation.credits();
    check(transport.published(reservation, None))?;
    credits(&mut transport, endpoint, count)?;
    assert_eq!(
        transport.prepare_vdev(Command::Delete(target), None).err(),
        Some(transport::Error::Scan(ScanError::Busy))
    );
    let stop = check(transport.prepare_scan_stop(first))?;
    let reservation = stop.into_reservation();
    let count = reservation.credits();
    check(transport.published(reservation, None))?;
    credits(&mut transport, endpoint, count)?;
    assert_eq!(transport.scan_state(), Some((first, State::Stopping)));
    assert!(
        transport
            .prepare_scan_start(target, &program, scan_request(&[5180]), &mut output)
            .is_err()
    );
    let terminal = scan_notice(endpoint, first, 2, 0, 0)?;
    assert!(matches!(
        check(transport.receive(PIPE.boot, 2, &terminal, None))?,
        transport::Inbound::Scan {
            receipt: wireless_ath12k::scan::Receipt {
                update: Update::Finished { success: false, .. },
                ..
            },
            ..
        }
    ));
    let frame =
        check(transport.prepare_scan_start(target, &program, scan_request(&[5180]), &mut output))?;
    let next = frame.ticket();
    check(transport.published(frame.into_reservation(), None))?;
    assert_eq!(
        transport.scan_timeout(first),
        Err(transport::Error::Scan(ScanError::WrongScan))
    );
    check(transport.scan_timeout(next))?;
    assert_eq!(transport.control_phase(), ControlPhase::Faulted);
    assert_eq!(transport.scan_state(), Some((next, State::Starting)));
    Ok(())
}

pub fn radar(
    transport: &mut Transport,
    endpoint: Endpoint,
) -> Result<wireless_ath12k::wmi_dfs::Receipt, String> {
    let radio = transport.radio_ready().ok_or("radio")?.radio();
    let mut payload = Vec::new();
    for word in [
        MessageId::RADAR_DETECTED.get(),
        0x0254_0028,
        radio.firmware_pdev,
        3,
        5536,
        4,
        6,
        2,
        0x1234_5678,
        1,
        0xffff_fff3,
        0xffff_ff80,
    ] {
        payload.extend_from_slice(&word.to_le_bytes());
    }
    let frame = super::wmi_fixture::htc_event(endpoint, &payload)?;
    let transport::Inbound::Radar {
        receipt,
        observation,
        ..
    } = check(transport.receive(PIPE.boot, 2, &frame, None))?
    else {
        return Err("original radar".into());
    };
    assert_eq!(observation.radio, radio);
    Ok(receipt)
}

#[test]
fn radar_ingress_closes_prepared_rf_publication_without_losing_country_program()
-> Result<(), String> {
    use regulatory::Error as RegError;
    let (mut transport, endpoint, program, target) = scan_ready()?;
    let identity = program.identity();
    let frame = check(transport.prepare_vdev(vdev_start(target), None))?;
    let first = radar(&mut transport, endpoint)?;
    let second = radar(&mut transport, endpoint)?;
    assert!(transport.regulatory_current(identity));
    assert!(!transport.rf_programmed());
    let failure = transport
        .published(frame.into_reservation(), None)
        .err()
        .ok_or("radar gate")?;
    assert_eq!(
        failure.reason,
        transport::Error::RegulatoryState(RegError::NotProgrammed)
    );
    check(transport.cancel(failure.reservation, None))?;
    let mut output = [0; 1024];
    assert!(
        transport
            .prepare_scan_start(target, &program, scan_request(&[5180]), &mut output)
            .is_err()
    );
    check(transport.complete_radar(first))?;
    assert!(!transport.rf_programmed());
    assert!(transport.prepare_vdev(vdev_start(target), None).is_err());
    check(transport.complete_radar(second))?;
    assert!(transport.rf_programmed());
    // A handoff completed before the doorbell cannot revive an RF
    // reservation from before the radar observation.
    let old = check(transport.prepare_vdev(vdev_start(target), None))?;
    let receipt = radar(&mut transport, endpoint)?;
    check(transport.complete_radar(receipt))?;
    let failed = transport
        .published(old.into_reservation(), None)
        .err()
        .ok_or("revived VDEV")?;
    assert_eq!(
        failed.reason,
        transport::Error::RegulatoryState(RegError::Stale)
    );
    check(transport.cancel(failed.reservation, None))?;
    let scan =
        check(transport.prepare_scan_start(target, &program, scan_request(&[5180]), &mut output))?;
    let receipt = radar(&mut transport, endpoint)?;
    check(transport.complete_radar(receipt))?;
    let failed = transport
        .published(scan.into_reservation(), None)
        .err()
        .ok_or("prepared scan gate")?;
    assert_eq!(
        failed.reason,
        transport::Error::RegulatoryState(RegError::Stale)
    );
    check(transport.cancel(failed.reservation, None))?;
    // The country program remains valid. The upper RF owner independently
    // controls admission to the actually affected channel after completion.
    assert!(transport.regulatory_current(identity));
    Ok(())
}

#[test]
fn pending_radar_blocks_live_data_but_allows_original_vdev_stop() -> Result<(), String> {
    use wireless_ath12k::{
        vdev::Command,
        wmi_vdev::{DataFormat, Parameter, SetParam},
    };
    let (mut transport, endpoint, program, target) = scan_ready()?;
    let tx = check(transport.prepare_vdev(
        Command::SetParam(SetParam {
            target,
            parameter: Parameter::TxEncap(DataFormat::Ethernet),
        }),
        None,
    ))?;
    let reservation = tx.into_reservation();
    let count = reservation.credits();
    check(transport.published(reservation, None))?;
    credits(&mut transport, endpoint, count)?;
    super::publish_vdev_start(&mut transport, target, endpoint)?;
    super::beacon_owner::publish_fixture(&mut transport, target)?;
    super::publish_vdev_up(&mut transport, target)?;
    // An unaffected link can resume after the upper owner resolves a
    // report, but cannot reuse a previously staged physical route.
    super::with_peer_registry(|peers| {
        use wireless_ath12k::{
            htt::PeerMap,
            peer::LinkSpec,
            tx_bank::{self, Route},
            wmi_peer::Kind,
        };
        let config = check(transport.tx_config(target))?;
        let link = check(peers.reserve_single(LinkSpec {
            device: 0,
            pdev: 0,
            hardware_link: 0,
            logical_link: 0,
            ieee_link: 0,
            vif: target,
            address: config.address(),
        }))?
        .link();
        let create = check(peers.prepare_create(link, Kind::Default, &mut [0; 36]))?;
        check(peers.publication(create.ticket()))?.commit();
        check(peers.map_link(
            0,
            target.radio.boot,
            PeerMap {
                vdev: check(u8::try_from(target.vdev))?,
                peer: 11,
                address: config.address(),
                hardware: None,
            },
        ))?;
        check(peers.activate(link))?;
        let staged = check(Route::capture(peers, config, link))?;
        check(staged.validate(peers, config))?;
        let receipt = radar(&mut transport, endpoint)?;
        assert!(transport.tx_config(target).is_err());
        check(transport.complete_radar(receipt))?;
        let current = check(transport.tx_config(target))?;
        assert_eq!(
            staged.validate(peers, current),
            Err(tx_bank::Error::Foreign)
        );
        check(check(Route::capture(peers, current, link))?.validate(peers, current))?;
        Ok(())
    })?;
    let receipt = radar(&mut transport, endpoint)?;
    assert!(transport.tx_config(target).is_err());
    assert!(transport.regulatory_current(program.identity()));
    let down = check(transport.prepare_vdev(Command::Down(target), None))?;
    check(transport.published(down.into_reservation(), None))?;
    let stop = check(transport.prepare_vdev(Command::Stop(target), None))?;
    check(transport.published(stop.into_reservation(), None))?;
    let stopped = super::vdev_response(endpoint, MessageId::VDEV_STOPPED, 41, &[target.vdev])?;
    check(transport.receive(PIPE.boot, 2, &stopped, None))?;
    check(transport.complete_radar(receipt))?;
    assert!(transport.rf_programmed());
    assert!(transport.tx_config(target).is_err());
    Ok(())
}
