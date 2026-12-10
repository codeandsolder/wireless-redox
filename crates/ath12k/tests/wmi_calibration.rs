// SPDX-License-Identifier: GPL-2.0-only
//! Recovered stock/WBE Wave 7 calibration report and one-shot ownership.

use core::num::NonZeroU64;
use wireless_ath12k::{
    htc::{Endpoint, Ready, Service},
    transport::{BootIdentity, ControlPhase, Error, Inbound, Transport, TransportSlot},
    wmi_calibration::{self, Report, State, Status},
};

#[path = "support/calibration.rs"]
mod calibration_fixture;
use calibration_fixture::REPORT;

#[path = "support/cookie_hw.rs"]
mod cookie_fixture;
#[path = "support/htc.rs"]
mod htc_fixture;
#[expect(
    dead_code,
    reason = "reuse actual boot fixtures, not unrelated PHY exercises"
)]
#[path = "support/wmi_init.rs"]
mod wmi_fixture;

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const OLD_BOOT: BootIdentity = BootIdentity {
    generation: NonZeroU64::MIN.saturating_add(1),
    ..BOOT
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

#[test]
fn recovered_wire_and_unavailable_versions() -> Result<(), String> {
    assert_eq!(
        wmi_calibration::query(),
        [0x2a, 0x40, 0, 0, 4, 0, 0x73, 2, 0, 0, 0, 0]
    );
    let report = check(Report::parse(&REPORT))?;
    assert_eq!(report.status(), Status::Ok);
    let versions = report.versions().ok_or("versions")?;
    assert_eq!(versions.current_meta, 0x1234_5678);
    assert_eq!(versions.board, 0x8765_4321);
    assert_eq!(versions.mcn(), b"ACER");
    let mut event = REPORT;
    event[16..20].copy_from_slice(&0u32.to_le_bytes());
    let report = check(Report::parse(&event))?;
    assert_eq!(report.status(), Status::NotCalibrated);
    assert_eq!(report.versions(), None);
    event[16..20].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    event[20..39].fill(0xff);
    let report = check(Report::parse(&event))?;
    assert_eq!(report.status(), Status::NotOk(0xdead_beef));
    assert_eq!(
        report.versions().ok_or("failed check versions")?.mcn(),
        &[0xff; 19]
    );
    Ok(())
}

#[test]
fn malformed_or_ambiguous_fixed_records_are_not_reports() {
    for len in 0..REPORT.len() {
        assert!(Report::parse(&REPORT[..len]).is_err());
    }
    let mut legacy = REPORT;
    legacy[4] = 32;
    assert_eq!(
        Report::parse(&legacy[..40]),
        Err(wmi_calibration::Error::Record)
    );
    let mut duplicate = REPORT.to_vec();
    duplicate.extend_from_slice(&REPORT[4..]);
    assert_eq!(
        Report::parse(&duplicate),
        Err(wmi_calibration::Error::Record)
    );
    let mut wrong = REPORT;
    wrong[0] = 0x18;
    assert_eq!(Report::parse(&wrong), Err(wmi_calibration::Error::Message));
    wrong = REPORT;
    wrong[6] = 0x75;
    assert_eq!(Report::parse(&wrong), Err(wmi_calibration::Error::Record));
}

fn configured() -> Result<(Transport, Endpoint, Endpoint), String> {
    let mut slot = TransportSlot::EMPTY;
    let transport = check(slot.configure(
        BOOT,
        Ready {
            credits: 128,
            credit_size: 256,
            max_endpoints: 9,
            extended: None,
        },
        2,
        htc_fixture::configuration(3),
    ))?;
    let endpoint = check(htc_fixture::install(transport, BOOT, Service::WMI, 1, 2048))?;
    let other = check(htc_fixture::install(
        transport,
        BOOT,
        Service::WMI_MAC1,
        2,
        2048,
    ))?;
    check(htc_fixture::finish(transport, BOOT))?;
    Ok((
        slot.into_transport().ok_or("active transport")?,
        endpoint,
        other,
    ))
}

fn acknowledged(advertised: bool) -> Result<(Transport, Endpoint, Endpoint), String> {
    let (mut transport, endpoint, other) = configured()?;
    assert_eq!(transport.calibration_version(), None);
    assert!(transport.prepare_calibration_version().is_err());
    calibration_fixture::acknowledge(
        &mut transport,
        BOOT,
        endpoint,
        wireless_ath12k::ce_hw::Chip::Qcn6432,
        advertised,
    )?;
    Ok((transport, endpoint, other))
}

#[test]
fn one_query_only_after_publication_and_on_original_endpoint() -> Result<(), String> {
    let (mut transport, endpoint, other) = acknowledged(true)?;
    let frame = wmi_fixture::htc_event(endpoint, &REPORT)?;
    let other_frame = wmi_fixture::htc_event(other, &REPORT)?;
    let unexpected = Err(Error::CalibrationVersion(
        wmi_calibration::Error::Unexpected,
    ));
    assert_eq!(
        transport
            .calibration_version()
            .map(wmi_calibration::Snapshot::state),
        Some(State::NotSent)
    );
    assert_eq!(transport.receive(BOOT, 2, &frame, None), unexpected);
    assert_eq!(
        transport.prepare(endpoint, &wmi_calibration::query()).err(),
        Some(Error::ControlState)
    );
    let cancelled = check(transport.prepare_calibration_version())?.ok_or("query")?;
    assert_eq!(&cancelled.bytes()[8..], &wmi_calibration::query());
    assert_eq!(transport.receive(BOOT, 2, &frame, None), unexpected);
    check(transport.cancel(cancelled.into_reservation(), None))?;
    assert_eq!(
        transport
            .calibration_version()
            .map(wmi_calibration::Snapshot::state),
        Some(State::NotSent)
    );
    let published = check(transport.prepare_calibration_version())?.ok_or("query")?;
    let ticket = published.ticket();
    check(transport.published(published.into_reservation(), None))?;
    assert_eq!(
        transport
            .calibration_version()
            .map(wmi_calibration::Snapshot::state),
        Some(State::Awaiting(ticket))
    );
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    assert!(check(transport.prepare_calibration_version())?.is_none());
    assert_eq!(
        transport.receive(OLD_BOOT, 2, &frame, None),
        Err(Error::WrongBoot)
    );
    assert_eq!(
        transport.receive(BOOT, 1, &frame, None),
        Err(Error::WrongPipe)
    );
    assert_eq!(
        transport.receive(BOOT, 2, &other_frame, None),
        Err(Error::InvalidService)
    );
    let malformed = wmi_fixture::htc_event(endpoint, &REPORT[..43])?;
    assert!(transport.receive(BOOT, 2, &malformed, None).is_err());
    assert_eq!(
        transport
            .calibration_version()
            .map(wmi_calibration::Snapshot::state),
        Some(State::Awaiting(ticket))
    );
    // The optional response cannot own or block an unrelated publication.
    let dfs = check(transport.prepare_dfs_offload())?.ok_or("DFS command")?;
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    assert_eq!(
        check(transport.receive(BOOT, 2, &frame, None))?,
        Inbound::CalibrationVersion { poll_tx_pipe: 3 }
    );
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    let Some(State::Reported(observed)) = transport
        .calibration_version()
        .map(wmi_calibration::Snapshot::state)
    else {
        return Err("missing report".into());
    };
    assert_eq!(observed.boot(), BOOT);
    assert_eq!(observed.publication(), ticket);
    assert_eq!(observed.report(), check(Report::parse(&REPORT))?);
    check(transport.published(dfs.into_reservation(), None))?;
    assert_eq!(transport.receive(BOOT, 2, &frame, None), unexpected);
    assert_eq!(
        transport
            .calibration_version()
            .map(wmi_calibration::Snapshot::state),
        Some(State::Reported(observed))
    );
    assert!(check(transport.prepare_calibration_version())?.is_none());
    Ok(())
}

#[test]
fn unadvertised_service_never_sends_or_accepts_a_report() -> Result<(), String> {
    let (mut transport, endpoint, _) = acknowledged(false)?;
    assert_eq!(
        transport
            .calibration_version()
            .map(wmi_calibration::Snapshot::state),
        Some(State::NotAdvertised)
    );
    assert!(check(transport.prepare_calibration_version())?.is_none());
    assert_eq!(
        transport.receive(BOOT, 2, &wmi_fixture::htc_event(endpoint, &REPORT)?, None),
        Err(Error::CalibrationVersion(
            wmi_calibration::Error::Unexpected
        ))
    );
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    assert_eq!(
        transport
            .calibration_version()
            .map(wmi_calibration::Snapshot::state),
        Some(State::NotAdvertised)
    );
    Ok(())
}

#[test]
fn unavailable_credit_does_not_block_optional_query_or_claim_a_publication() -> Result<(), String> {
    let (mut transport, endpoint, _) = acknowledged(true)?;
    let credits = transport.available(endpoint);
    assert!(credits > 0);
    for _ in 0..credits {
        let reservation = check(transport.prepare(endpoint, &[0; 4]))?;
        check(transport.published(reservation, None))?;
    }
    assert_eq!(transport.available(endpoint), 0);
    assert!(check(transport.prepare_calibration_version())?.is_none());
    assert_eq!(
        transport
            .calibration_version()
            .map(wmi_calibration::Snapshot::state),
        Some(State::NotSent)
    );
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    Ok(())
}
