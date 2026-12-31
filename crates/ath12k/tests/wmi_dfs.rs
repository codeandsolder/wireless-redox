// SPDX-License-Identifier: GPL-2.0-only
//! Pinned firmware radar ABI and asynchronous original-radio event delivery.

use core::num::NonZeroU64;
use wireless_ath12k::{
    cookie_hw::{self, GroupLayout, Member, Table, Tables},
    htc::{Endpoint, Header, Ready, Service},
    htt::MetadataVersion,
    rx_link,
    transport::{self, BootIdentity, ControlPhase, Inbound, Radio, Transport, TransportSlot},
    wmi_dfs::{self, Observation, Radar},
    wmi_init::MemoryProfile,
};

#[path = "support/cookie_hw.rs"]
mod cookie_fixture;
#[path = "support/htc.rs"]
mod htc_fixture;
#[expect(
    dead_code,
    reason = "reuse the full boot fixture for the radar receive tests without unrelated hardware exercises"
)]
#[path = "support/wmi_init.rs"]
mod wmi_fixture;

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const OLD_BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN.saturating_add(1),
};

// Independently checked pinned C declarations: event 0xa001, tag 596,
// ten little-endian 32-bit words. Deliberately nontrivial signed fields.
const REPORT: [u8; 48] = [
    0x01, 0xa0, 0, 0, 40, 0, 0x54, 0x02, 42, 0, 0, 0, 3, 0, 0, 0, 0xa0, 0x15, 0, 0, 4, 0, 0, 0, 6,
    0, 0, 0, 2, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 1, 0, 0, 0, 0xf3, 0xff, 0xff, 0xff, 0x80, 0xff,
    0xff, 0xff,
];

const RADAR: Radar = Radar {
    pdev: 42,
    mode: 3,
    frequency: 5536,
    width: 4,
    detector: 6,
    segment: 2,
    timestamp: 0x1234_5678,
    chirp: 1,
    offset: -13,
    spectral_index: -128,
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

#[test]
fn radar_wire_prefix_and_unknown_extensions() -> Result<(), wmi_dfs::Error> {
    assert_eq!(Radar::parse(&REPORT)?, RADAR);
    let mut extended = REPORT.to_vec();
    extended[4] = 44;
    extended.extend([1, 2, 3, 4]);
    extended.extend([4, 0, 0xff, 0x7f, 9, 8, 7, 6]);
    assert_eq!(Radar::parse(&extended)?, RADAR);

    let mut absent = REPORT;
    absent[6] = 0x55;
    assert_eq!(Radar::parse(&absent), Err(wmi_dfs::Error::Record));
    let mut wrong_event = REPORT;
    wrong_event[0] = 2;
    assert_eq!(Radar::parse(&wrong_event), Err(wmi_dfs::Error::Message));
    let mut repeated = REPORT.to_vec();
    repeated.extend_from_slice(&REPORT[4..]);
    assert_eq!(Radar::parse(&repeated), Err(wmi_dfs::Error::Record));
    for len in 0..REPORT.len() {
        assert!(Radar::parse(&REPORT[..len]).is_err());
    }
    let mut short = REPORT;
    short[4] = 36;
    assert_eq!(Radar::parse(&short[..44]), Err(wmi_dfs::Error::Record));
    let mut truncated_extension = REPORT.to_vec();
    truncated_extension.extend([4, 0, 0xff, 0x7f, 9]);
    assert!(matches!(
        Radar::parse(&truncated_extension),
        Err(wmi_dfs::Error::Wire(_))
    ));
    Ok(())
}

struct CookieIo;
impl cookie_hw::Io for CookieIo {
    type Error = core::convert::Infallible;
    fn prepare_spt(&mut self, _: BootIdentity, _: cookie_hw::Page) -> Result<(), Self::Error> {
        Ok(())
    }
    fn publish_dma(&mut self, _: BootIdentity) -> Result<(), Self::Error> {
        Ok(())
    }
    fn write_ppt(
        &mut self,
        _: BootIdentity,
        entries: impl Iterator<Item = (u32, u32)>,
    ) -> Result<(), Self::Error> {
        for _ in entries {}
        Ok(())
    }
}

fn configured(boot: BootIdentity) -> Result<(Transport, Endpoint), String> {
    let mut slot = TransportSlot::EMPTY;
    let transport = check(slot.configure(
        boot,
        Ready {
            credits: 128,
            credit_size: 256,
            max_endpoints: 9,
            extended: None,
        },
        2,
        htc_fixture::configuration(3),
    ))?;
    let endpoint = check(htc_fixture::install(transport, boot, Service::WMI, 1, 2048))?;
    check(htc_fixture::finish(transport, boot))?;
    Ok((slot.into_transport().ok_or("active transport")?, endpoint))
}

fn acknowledged(boot: BootIdentity) -> Result<(Transport, Endpoint), String> {
    let (mut transport, endpoint) = configured(boot)?;
    let plan = wmi_fixture::live_plan(&mut transport, boot, endpoint, MemoryProfile::Low256)?;
    let hardware = wmi_fixture::hardware(plan)?;
    let mut links = [rx_link::State::Vacant; 2];
    let idle = wmi_fixture::idle(&hardware, &mut links)?;
    let lookup = wmi_fixture::lookup(&hardware)?;
    let layout = check(GroupLayout::new(&[Member {
        boot,
        profile: plan.profile(),
    }]))?;
    let pages = cookie_fixture::pages(layout.members().next().ok_or("member")?, 0, 1)?;
    let tables = [Table {
        cmem: hardware.cmem(),
        pages: &pages,
    }];
    let cookies = check(check(Tables::new(&layout, &tables))?.program(&mut CookieIo))?;
    let init = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    check(transport.published(init.into_reservation(), None))?;
    check(transport.receive(boot, 2, &wmi_fixture::ready(endpoint, 0)?, None))?;
    Ok((transport, endpoint))
}

fn with_credit(endpoint: Endpoint, payload: &[u8], credit: u8) -> Result<Vec<u8>, String> {
    let mut header = check(Header::tx(endpoint, payload.len() + 8, 0, false))?;
    header.flags = 2;
    header.control[0] = 8;
    let mut frame = header.to_wire().to_vec();
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&[1, 4, 0, 0, endpoint.get(), credit, 0, 0]);
    Ok(frame)
}

#[test]
fn actual_boot_and_pipe_routing_preserves_pending_control_and_credits() -> Result<(), String> {
    let (mut transport, endpoint) = acknowledged(BOOT)?;
    let radio = transport.radio_ready().ok_or("acknowledged radio")?.radio();
    assert_eq!(
        radio,
        Radio {
            boot: BOOT,
            firmware_pdev: 42
        }
    );
    let receipt = |event| match event {
        Inbound::Radar {
            observation,
            receipt,
            poll_tx_pipe: 3,
        } => {
            assert_eq!(
                observation,
                Observation {
                    radio,
                    radar: RADAR
                }
            );
            Ok(receipt)
        }
        _ => Err("expected original radar observation".to_owned()),
    };
    let frame = with_credit(endpoint, &REPORT, 2)?;
    let available = transport.available(endpoint);
    assert_eq!(
        transport.receive(OLD_BOOT, 2, &frame, None),
        Err(transport::Error::WrongBoot)
    );
    assert_eq!(
        transport.receive(BOOT, 1, &frame, None),
        Err(transport::Error::WrongPipe)
    );
    assert_eq!(transport.available(endpoint), available);
    let pending = check(transport.prepare_htt_version(MetadataVersion::V2))?;
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    let first = receipt(check(transport.receive(BOOT, 2, &frame, None))?)?;
    assert!(transport.radar_pending());
    assert_eq!(transport.available(endpoint), available + 2);
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    check(transport.published(pending.into_reservation(), None))?;
    assert_eq!(transport.control_phase(), ControlPhase::Awaiting);
    let frame = wmi_fixture::htc_event(endpoint, &REPORT)?;
    let second = receipt(check(transport.receive(BOOT, 2, &frame, None))?)?;
    assert!(first.serial() < second.serial());
    assert_eq!(
        transport.complete_radar(second),
        Err(transport::Error::Radar(wmi_dfs::Error::Receipt))
    );
    check(transport.complete_radar(first))?;
    assert!(transport.radar_pending());
    assert_eq!(
        transport.complete_radar(first),
        Err(transport::Error::Radar(wmi_dfs::Error::Receipt))
    );
    assert_eq!(transport.control_phase(), ControlPhase::Awaiting);
    check(transport.receive(BOOT, 5, &[0, 0, 3, 0], None))?;
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    let third = receipt(check(transport.receive(BOOT, 2, &frame, None))?)?;
    check(transport.complete_radar(second))?;
    assert!(transport.radar_pending());
    let (mut other, endpoint) = acknowledged(OLD_BOOT)?;
    let frame = wmi_fixture::htc_event(endpoint, &REPORT)?;
    let other_radio = Radio {
        boot: OLD_BOOT,
        firmware_pdev: 42,
    };
    let Inbound::Radar {
        observation,
        receipt: other_receipt,
        poll_tx_pipe: 3,
    } = check(other.receive(OLD_BOOT, 2, &frame, None))?
    else {
        return Err("other radar".into());
    };
    assert_eq!(
        observation,
        Observation {
            radio: other_radio,
            radar: RADAR
        }
    );
    assert_eq!(
        transport.complete_radar(other_receipt),
        Err(transport::Error::Radar(wmi_dfs::Error::Receipt))
    );
    assert!(transport.radar_pending());
    check(transport.complete_radar(third))?;
    assert!(!transport.radar_pending());
    assert!(other.radar_pending());
    check(other.complete_radar(other_receipt))?;
    assert!(!other.radar_pending());
    Ok(())
}

#[test]
fn ambiguous_active_radar_faults_the_epoch_instead_of_silently_discarding_it() -> Result<(), String>
{
    for case in 0..3 {
        let (mut transport, original) = acknowledged(BOOT)?;
        let mut report = REPORT;
        let endpoint = if case == 0 {
            transport
                .service_endpoint(Service::WMI_MAC1)
                .ok_or("second WMI")?
        } else {
            original
        };
        if case == 1 {
            report[8] = 41;
        }
        if case == 2 {
            report[4] = 44;
        }
        let frame = wmi_fixture::htc_event(endpoint, &report)?;
        let failure = transport.receive(BOOT, 2, &frame, None);
        match case {
            0 => assert_eq!(failure, Err(transport::Error::InvalidService)),
            1 => assert_eq!(failure, Err(transport::Error::Radar(wmi_dfs::Error::Radio))),
            _ => assert!(matches!(
                failure,
                Err(transport::Error::Radar(wmi_dfs::Error::Wire(_)))
            )),
        }
        assert_eq!(transport.control_phase(), ControlPhase::Faulted);
        assert!(transport.radio_ready().is_none());
        assert_eq!(
            transport.prepare(original, &[0; 4]).err(),
            Some(transport::Error::ControlState)
        );
    }
    let (mut transport, endpoint) = configured(BOOT)?;
    let frame = wmi_fixture::htc_event(endpoint, &REPORT)?;
    assert_eq!(
        transport.receive(BOOT, 2, &frame, None),
        Err(transport::Error::RadioNotReady)
    );
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    Ok(())
}

#[test]
fn offload_enable_uses_original_pdev_and_ce_publication_not_an_invented_ack() -> Result<(), String>
{
    let (mut transport, _) = configured(BOOT)?;
    assert_eq!(
        transport.prepare_dfs_offload().err(),
        Some(transport::Error::RadioNotReady)
    );
    let (mut transport, endpoint) = acknowledged(BOOT)?;
    let expected = [5, 0xa0, 0, 0, 4, 0, 0x50, 0x02, 42, 0, 0, 0];
    assert_eq!(
        transport.prepare(endpoint, &expected).err(),
        Some(transport::Error::ControlState)
    );
    let before = transport.available(endpoint);
    let first = check(transport.prepare_dfs_offload())?.ok_or("offload")?;
    assert_eq!(&first.bytes()[8..], &expected);
    assert_eq!(transport.dfs_offload_publication(), None);
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    check(transport.cancel(first.into_reservation(), None))?;
    assert_eq!(transport.available(endpoint), before);
    assert_eq!(transport.dfs_offload_publication(), None);
    let second = check(transport.prepare_dfs_offload())?.ok_or("retry")?;
    let ticket = second.ticket();
    check(transport.published(second.into_reservation(), None))?;
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    assert_eq!(transport.dfs_offload_publication(), Some(ticket));
    assert!(check(transport.prepare_dfs_offload())?.is_none());
    // Raw control cannot disable the detector behind the publication owner.
    for id in 1..=8 {
        let mut raw = expected;
        raw[0] = id;
        assert_eq!(
            transport.prepare(endpoint, &raw).err(),
            Some(transport::Error::ControlState)
        );
    }
    let (other, _) = acknowledged(OLD_BOOT)?;
    assert_eq!(other.dfs_offload_publication(), None);
    let mut invalid = REPORT;
    invalid[8] = 41;
    let frame = wmi_fixture::htc_event(endpoint, &invalid)?;
    assert!(transport.receive(BOOT, 2, &frame, None).is_err());
    assert_eq!(transport.dfs_offload_publication(), None);
    Ok(())
}
