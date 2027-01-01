// SPDX-License-Identifier: GPL-2.0-only
//! Source-derived WLFW WMI ABI vectors through the negotiated HTC transport.

use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    htc::{Endpoint, Ready, Service},
    transport::{BootIdentity, Error, Inbound, Transport, TransportSlot, temperature::Reading},
};

#[expect(
    dead_code,
    reason = "use the boot handshake, not the calibration report fixture"
)]
#[path = "support/calibration.rs"]
mod calibration_fixture;
#[path = "support/cookie_hw.rs"]
mod cookie_fixture;
#[path = "support/htc.rs"]
mod htc_fixture;
#[expect(dead_code, reason = "only the firmware handshake is needed here")]
#[path = "support/wmi_init.rs"]
mod wmi_fixture;

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

// Independent C header values: group PDEV (4), command offset 16, event
// offset 8, TLV tags 342/343. Unlike the report the query starts with
// a zero reserved parameter, NOT the PDEV. These are not hardware captures.
const REQUEST: [u8; 16] = [16, 0x40, 0, 0, 8, 0, 0x56, 1, 0, 0, 0, 0, 42, 0, 0, 0];
const REPORT: [u8; 16] = [
    8, 0x40, 0, 0, 8, 0, 0x57, 1, 0xf3, 0xff, 0xff, 0xff, 42, 0, 0, 0,
];

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

fn connected() -> Result<(Transport, Endpoint, Endpoint), String> {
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
    check(htc_fixture::finish(transport, BOOT))?;
    let primary = transport
        .service_endpoint(Service::WMI)
        .ok_or("missing WMI")?;
    let other = transport
        .service_endpoint(Service::WMI_MAC1)
        .ok_or("missing WMI MAC1")?;
    Ok((
        slot.into_transport().ok_or("missing transport")?,
        primary,
        other,
    ))
}

#[test]
fn query_is_typed_but_observations_are_not_command_receipts() -> Result<(), String> {
    let (mut t, ep, _) = connected()?;
    assert_eq!(t.prepare_temperature().err(), Some(Error::RadioNotReady));
    let report = wmi_fixture::htc_event(ep, &REPORT)?;
    assert_eq!(t.receive(BOOT, 2, &report, None), Err(Error::RadioNotReady));
    calibration_fixture::acknowledge(&mut t, BOOT, ep, Chip::Qcn6432, false)?;
    let radio = t.radio_ready().ok_or("missing acknowledged radio")?.radio();
    assert_eq!(t.last_temperature(), None);
    assert_eq!(t.prepare(ep, &REQUEST).err(), Some(Error::ControlState));
    let credits = t.available(ep);
    let cancel = check(t.prepare_temperature())?;
    assert_eq!(&cancel.bytes()[8..], &REQUEST);
    assert_eq!(cancel.bytes()[0], ep.get());
    assert_eq!(t.available(ep), credits - 1);
    check(t.cancel(cancel.into_reservation(), None))?;
    assert_eq!(t.available(ep), credits);
    // Accept an unsolicited signed sample before publishing any request.
    assert!(
        matches!(check(t.receive(BOOT, 2, &report, None))?, Inbound::Service { endpoint, service: Service::WMI, payload, .. } if endpoint == ep && payload == REPORT)
    );
    let sample = Some(Reading {
        radio,
        celsius: -13,
    });
    assert_eq!(t.last_temperature(), sample);
    let frame = check(t.prepare_temperature())?;
    check(t.published(frame.into_reservation(), None))?;
    assert_eq!(t.last_temperature(), sample);
    let mut newer = REPORT;
    newer[8..12].copy_from_slice(&0_i32.to_le_bytes());
    check(t.receive(BOOT, 2, &wmi_fixture::htc_event(ep, &newer)?, None))?;
    assert_eq!(t.last_temperature(), Some(Reading { radio, celsius: 0 }));
    // The sample is independent of unrelated control transactions. Its
    // piggybacked CE credit is returned exactly once, not swallowed or doubled.
    let pending = check(t.prepare_htt_version(wireless_ath12k::htt::MetadataVersion::V2))?;
    let phase = t.control_phase();
    let before = t.available(ep);
    let mut credited = report;
    credited[1] = 2;
    credited[2..4].copy_from_slice(&24_u16.to_le_bytes());
    credited[4] = 8;
    credited.extend([1, 4, 0, 0, ep.get(), 1, 0, 0]);
    check(t.receive(BOOT, 2, &credited, None))?;
    assert_eq!(t.last_temperature(), sample);
    assert_eq!(t.available(ep), before + 1);
    assert_eq!(t.control_phase(), phase);
    let ticket = pending.ticket();
    check(t.published(pending.into_reservation(), None))?;
    check(t.timeout(ticket))?;
    assert_eq!(t.last_temperature(), None);
    Ok(())
}

#[test]
fn split_native_amsdu_requires_acknowledged_integrated_he_profile() -> Result<(), String> {
    use wireless_ath12k::wmi_vdev::{Channel, StartProfile, Streams};

    let profile = |frequency, mode| StartProfile {
        channel: Channel {
            primary_mhz: frequency,
            center_mhz: frequency,
            mode,
            flags: 0,
            max_power: 20,
            max_reg_power: 20,
            max_antenna_gain: 0,
        },
        streams: Streams::default(),
        he_ops: 0,
        cac_duration_ms: 0,
        regdomain: 0,
        punct_bitmap: u32::MAX,
    };
    let integrated = profile(2412, 21);
    let companion = profile(5180, 16);
    for (chip, supported_profile, other_profile, expected) in [
        (Chip::Ipq5332, integrated, companion, true),
        (Chip::Qcn6432, companion, integrated, false),
    ] {
        let (mut transport, endpoint, _) = connected()?;
        calibration_fixture::acknowledge(&mut transport, BOOT, endpoint, chip, false)?;
        let ready = transport
            .radio_ready()
            .ok_or("missing acknowledged radio")?;
        assert_eq!(ready.native_ap_amsdu(&supported_profile), expected);
        assert!(!ready.native_ap_amsdu(&other_profile));
    }
    Ok(())
}

#[test]
fn only_complete_reports_on_the_original_boot_pipe_endpoint_and_pdev_replace_sample()
-> Result<(), String> {
    let (mut t, ep, other) = connected()?;
    calibration_fixture::acknowledge(&mut t, BOOT, ep, Chip::Qcn6432, false)?;
    let mut extended = REPORT.to_vec();
    extended[4] = 12;
    extended.extend([1, 2, 3, 4, 1, 0, 0xff, 0x7f, 9]);
    check(t.receive(BOOT, 2, &wmi_fixture::htc_event(ep, &extended)?, None))?;
    let accepted = t.last_temperature().ok_or("extended sample")?;
    assert_eq!(accepted.celsius, -13);
    let mut value = REPORT;
    value[8..12].copy_from_slice(&100_i32.to_le_bytes());
    let report = wmi_fixture::htc_event(ep, &value)?;
    let stale = BootIdentity {
        generation: NonZeroU64::MIN.saturating_add(1),
        ..BOOT
    };
    assert_eq!(t.receive(stale, 2, &report, None), Err(Error::WrongBoot));
    assert_eq!(t.receive(BOOT, 1, &report, None), Err(Error::WrongPipe));
    assert_eq!(
        t.receive(BOOT, 2, &wmi_fixture::htc_event(other, &value)?, None),
        Err(Error::InvalidService)
    );
    let mut wrong_pdev = value;
    wrong_pdev[12] = 41;
    assert_eq!(
        t.receive(BOOT, 2, &wmi_fixture::htc_event(ep, &wrong_pdev)?, None),
        Err(Error::WrongRadioPlan)
    );
    let mut duplicate = value.to_vec();
    duplicate.extend_from_slice(&value[4..]);
    let mut partial = value.to_vec();
    partial.push(4);
    let mut short = value[..12].to_vec();
    short[4] = 4;
    for invalid in [
        duplicate.as_slice(),
        partial.as_slice(),
        short.as_slice(),
        &value[..4],
    ] {
        assert_eq!(
            t.receive(BOOT, 2, &wmi_fixture::htc_event(ep, invalid)?, None),
            Err(Error::TemperatureRecord)
        );
    }
    assert_eq!(t.last_temperature(), Some(accepted));
    Ok(())
}
