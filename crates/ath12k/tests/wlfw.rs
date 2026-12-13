// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    ce_hw::Chip,
    firmware_boot::{Calibration, Grants, HostSettings, M3Loader, MemoryMode, Phase, Policy},
    platform_lifecycle::{Inventory, MAX_DEVICES},
    qmi::{Datagram, Header, Kind, MemoryGrant, MemoryType, MessageId},
    qmi_group::{Group, Member},
    qmi_session::{Endpoint, Identity, Ticket},
    startup_wait::{Expired, Wait, Waiting},
    transport::BootIdentity,
    wlfw::{Backlog, COMMAND_TIMEOUT_MS, Deferred, Error, Event, Lane, PublishError},
};

#[path = "support/board_raw.rs"]
mod board_raw;

static IPQ_BOARD: [u8; 0xf800] = board_raw::raw(1, 0x26);

const ORIGIN: Identity = Identity {
    boot: BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    incarnation: NonZeroU64::MIN,
    endpoint: Endpoint { node: 1, port: 3 },
};
const POLICY: Policy = Policy {
    calibration: Calibration::Optional,
    memory: MemoryMode::Dynamic,
    auxiliary: false,
    m3: M3Loader::Remoteproc,
    chip: Chip::Ipq5332,
};
const SUCCESS: &[u8] = &[2, 4, 0, 0, 0, 0, 0];
const PHY: &[u8] = &[2, 4, 0, 0, 0, 0, 0, 0x10, 1, 0, 1];
const MEMORY: &[u8] = &[1, 10, 0, 1, 0, 16, 0, 0, 1, 0, 0, 0, 0];
const HOST: HostSettings<'static> = HostSettings {
    memory_mode: 2,
    calibration_done: 0,
    internal_sleep_clock: false,
    features: None,
    platform_name: None,
};
type TestLane = Lane<Vec<u8>>;

fn check<T, E: core::fmt::Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}

const fn response(ticket: Ticket, payload: &[u8]) -> Datagram<'_> {
    Datagram {
        header: Header {
            kind: Kind::Response,
            ..ticket.header()
        },
        payload,
    }
}

const fn indication(message: MessageId, payload: &[u8]) -> Datagram<'_> {
    Datagram {
        header: Header {
            kind: Kind::Indication,
            transaction: 0,
            message,
        },
        payload,
    }
}

fn send(
    lane: &mut TestLane,
    command: (Ticket, usize),
    out: &[u8],
    now: u64,
) -> Result<Ticket, String> {
    let expected = lane.boot().identity();
    check(
        lane.publish(command.0, &out[..command.1], now, |origin, bytes| {
            assert_eq!(origin, expected);
            assert_eq!(
                Datagram::parse(bytes).map(|d| d.header),
                Ok(command.0.header())
            );
            Ok::<(), ()>(())
        }),
    )?;
    Ok(command.0)
}

#[test]
fn deadlines_are_bound_to_actual_current_publication() -> Result<(), String> {
    let mut lane = TestLane::new(ORIGIN, POLICY);
    let mut out = [0; 128];
    let command = check(lane.boot_mut().prepare_phy(&mut out))?;
    let first = send(&mut lane, command, &out, 100)?;
    assert_eq!(lane.deadline(), Some(100 + COMMAND_TIMEOUT_MS));
    assert!(matches!(
        check(lane.receive(ORIGIN, response(first, PHY), 200))?,
        Event::Response(None)
    ));
    let command = check(lane.boot_mut().prepare_registration(&mut out))?;
    let second = send(&mut lane, command, &out, 300)?;
    assert!(matches!(
        check(lane.receive(ORIGIN, response(first, PHY), 400))?,
        Event::Ignore
    ));
    check(lane.check_deadline(100 + COMMAND_TIMEOUT_MS))?;
    assert_eq!(lane.deadline(), Some(300 + COMMAND_TIMEOUT_MS));
    assert_eq!(
        lane.check_deadline(300 + COMMAND_TIMEOUT_MS),
        Err(Error::Timeout(second))
    );
    assert_eq!(lane.boot().phase(), Phase::Faulted);
    assert_eq!(lane.deadline(), None);
    assert!(matches!(
        lane.receive(ORIGIN, response(second, SUCCESS), 20_000),
        Err(Error::Identity)
    ));
    Ok(())
}

#[test]
fn uncertain_send_and_wrong_correlated_message_are_terminal() -> Result<(), String> {
    let mut lane = TestLane::new(ORIGIN, POLICY);
    let mut out = [0; 128];
    let (ticket, length) = check(lane.boot_mut().prepare_phy(&mut out))?;
    assert_eq!(
        lane.publish(ticket, &out[..length - 1], 0, |_, _| Ok::<(), ()>(())),
        Err(PublishError::Protocol(Error::Header))
    );
    assert_eq!(
        lane.publish(ticket, &out[..length], 0, |_, _| Err(42)),
        Err(PublishError::Socket {
            ticket,
            error: 42,
            fault: None
        })
    );
    assert_eq!(lane.boot().phase(), Phase::Faulted);

    let mut lane = TestLane::new(ORIGIN, POLICY);
    let command = check(lane.boot_mut().prepare_phy(&mut out))?;
    let ticket = send(&mut lane, command, &out, 0)?;
    let bad = Datagram {
        header: Header {
            message: MessageId::INDICATION_REGISTER,
            ..response(ticket, PHY).header
        },
        payload: PHY,
    };
    assert!(matches!(lane.receive(ORIGIN, bad, 1), Err(Error::Response)));
    assert_eq!(lane.boot().phase(), Phase::Faulted);
    Ok(())
}

fn host_pending(lane: &mut TestLane, out: &mut [u8]) -> Result<Ticket, String> {
    let origin = lane.boot().identity();
    let command = check(lane.boot_mut().prepare_phy(out))?;
    let ticket = send(lane, command, out, 0)?;
    check(lane.receive(origin, response(ticket, PHY), 1))?;
    let command = check(lane.boot_mut().prepare_registration(out))?;
    let ticket = send(lane, command, out, 2)?;
    check(lane.receive(origin, response(ticket, SUCCESS), 3))?;
    assert_eq!(lane.startup_wait(), Some(Waiting::PeerCapabilities));
    let mut slots = [None; MAX_DEVICES];
    slots[0] = Some(origin.boot);
    let physical = check(Inventory::new(&slots))?;
    let mut group = check(Group::new(
        0,
        &physical,
        &[Member {
            boot: origin.boot,
            chip_id: 0,
            wsi_index: 0,
            default_radios: NonZeroU8::MIN,
            firmware_mlo: Some(false),
            max_peers: 64,
        }],
        false,
    ))?;
    check(group.connect(origin))?;
    check(lane.boot().observe_group(&mut group))?;
    check(group.seal())?;
    let command = check(lane.boot_mut().prepare_host(&group, HOST, out))?;
    send(lane, command, out, 4)
}

#[test]
fn actual_qmi_receipts_advance_unsolicited_waits_but_duplicates_do_not() -> Result<(), String> {
    let mut lane = TestLane::new(ORIGIN, POLICY);
    let mut out = [0; 512];
    let mut wait = Wait::new(NonZeroU32::new(500).ok_or("invalid budget")?);
    let host = host_pending(&mut lane, &mut out)?;
    assert_eq!(lane.startup_wait(), None);
    assert_eq!(lane.deadline(), Some(4 + COMMAND_TIMEOUT_MS));
    check(lane.receive(ORIGIN, response(host, SUCCESS), 5))?;
    check(wait.observe(lane.startup_wait(), 5))?;
    assert_eq!(lane.startup_wait(), Some(Waiting::MemoryRequest));
    assert_eq!(wait.deadline(), Some(505));
    for now in [10, 200, 400] {
        assert!(matches!(
            check(lane.receive(ORIGIN, response(host, SUCCESS), now))?,
            Event::Ignore
        ));
        check(wait.observe(lane.startup_wait(), now))?;
        assert_eq!(wait.deadline(), Some(505));
    }
    let Event::Memory(token) =
        check(lane.receive(ORIGIN, indication(MessageId::REQUEST_MEMORY, MEMORY), 401))?
    else {
        return Err("missing original memory request".into());
    };
    let grant = MemoryGrant {
        address: 0x10_0000,
        size: 4096,
        kind: MemoryType::DDR,
        restore: 0,
    };
    let command = check(lane.boot_mut().prepare_memory(
        &token,
        Grants::Dynamic(&[grant]),
        &mut out,
    ))?;
    let ticket = send(&mut lane, command, &out, 402)?;
    check(wait.observe(lane.startup_wait(), 402))?;
    assert_eq!(wait.deadline(), None);
    assert_eq!(lane.deadline(), Some(402 + COMMAND_TIMEOUT_MS));
    check(lane.receive(ORIGIN, response(ticket, SUCCESS), 403))?;
    check(wait.observe(lane.startup_wait(), 403))?;
    assert_eq!(lane.startup_wait(), Some(Waiting::MemoryReady));
    assert_eq!(wait.deadline(), Some(903));
    // The old memory-request timer cannot fault this new actual wait.
    check(wait.observe(lane.startup_wait(), 505))?;
    assert_eq!(
        wait.observe(lane.startup_wait(), 903),
        Err(Expired {
            waiting: Waiting::MemoryReady,
            deadline_ms: 903,
        })
    );
    check(lane.close())?;
    assert_eq!(lane.startup_wait(), None);
    Ok(())
}

#[test]
fn early_indication_keeps_original_wire_bytes_and_does_not_block_reply() -> Result<(), String> {
    let mut lane = TestLane::new(ORIGIN, POLICY);
    let mut out = [0; 512];
    let host = host_pending(&mut lane, &mut out)?;
    let mut backlog = Backlog::new();
    let early = indication(MessageId::REQUEST_MEMORY, MEMORY);
    assert!(matches!(
        check(lane.receive(ORIGIN, early, 5))?,
        Event::Deferred
    ));
    check(backlog.push(check(Deferred::new(ORIGIN, early, early.payload.to_vec()))?))?;
    assert_eq!(lane.deadline(), Some(4 + COMMAND_TIMEOUT_MS));
    check(lane.receive(ORIGIN, response(host, SUCCESS), 6))?;
    let (origin, retained) = backlog.front().ok_or("lost early indication")?.datagram();
    assert_eq!(retained, early);
    let Event::Memory(token) = check(lane.receive(origin, retained, 7))? else {
        return Err("memory indication not replayed".into());
    };
    let grant = MemoryGrant {
        address: 0x0010_0000,
        size: 4096,
        kind: MemoryType::DDR,
        restore: 0,
    };
    let command = check(lane.boot_mut().prepare_memory(
        &token,
        Grants::Dynamic(&[grant]),
        &mut out,
    ))?;
    let ticket = send(&mut lane, command, &out, 8)?;
    assert!(backlog.pop().is_some());
    let ready = indication(MessageId::MEMORY_READY, &[]);
    assert!(matches!(
        check(lane.receive(ORIGIN, ready, 9))?,
        Event::Deferred
    ));
    check(backlog.push(check(Deferred::new(ORIGIN, ready, Vec::new()))?))?;
    check(lane.receive(ORIGIN, response(ticket, SUCCESS), 10))?;
    let (origin, retained) = backlog.front().ok_or("lost ready")?.datagram();
    assert!(matches!(
        check(lane.receive(origin, retained, 11))?,
        Event::Ready
    ));
    assert_eq!(lane.boot().phase(), Phase::Target);
    assert!(backlog.pop().is_some());
    assert!(backlog.front().is_none());
    Ok(())
}

#[test]
fn backlog_does_not_replace_duplicate_or_changed_payload() -> Result<(), String> {
    let early = indication(MessageId::REQUEST_MEMORY, MEMORY);
    assert!(matches!(
        Deferred::new(ORIGIN, early, vec![1]),
        Err(Error::Header)
    ));
    let mut queue = Backlog::new();
    check(queue.push(check(Deferred::new(ORIGIN, early, MEMORY.to_vec()))?))?;
    let duplicate = check(Deferred::new(ORIGIN, early, MEMORY.to_vec()))?;
    assert_eq!(queue.push(duplicate), Err(Error::Busy));
    for message in [MessageId::MEMORY_READY, MessageId::FIRMWARE_READY] {
        let ready = indication(message, &[]);
        check(queue.push(check(Deferred::new(ORIGIN, ready, Vec::new()))?))?;
    }
    for message in [
        MessageId::REQUEST_MEMORY,
        MessageId::MEMORY_READY,
        MessageId::FIRMWARE_READY,
    ] {
        let item = queue.pop().ok_or("missing retained indication")?;
        assert_eq!(item.datagram().1.header.message, message);
    }
    assert!(queue.pop().is_none());
    Ok(())
}

fn configured_lane(out: &mut [u8]) -> Result<TestLane, String> {
    configured_lane_for(ORIGIN, out)
}

fn configured_lane_for(origin: Identity, out: &mut [u8]) -> Result<TestLane, String> {
    use wireless_ath12k::{
        qmi_download::{BoardKind, File},
        qmi_target::Image,
    };
    let mut lane = TestLane::new(origin, POLICY);
    let host = host_pending(&mut lane, out)?;
    check(lane.receive(origin, response(host, SUCCESS), 5))?;
    let Event::Memory(token) =
        check(lane.receive(origin, indication(MessageId::REQUEST_MEMORY, MEMORY), 6))?
    else {
        return Err("missing memory request".into());
    };
    let grant = MemoryGrant {
        address: 0x10_0000,
        size: 4096,
        kind: MemoryType::DDR,
        restore: 0,
    };
    let command = check(
        lane.boot_mut()
            .prepare_memory(&token, Grants::Dynamic(&[grant]), out),
    )?;
    let ticket = send(&mut lane, command, out, 7)?;
    check(lane.receive(origin, response(ticket, SUCCESS), 8))?;
    check(lane.receive(origin, indication(MessageId::MEMORY_READY, &[]), 9))?;
    let command = check(lane.boot_mut().prepare_target(out))?;
    let ticket = send(&mut lane, command, out, 10)?;
    check(lane.receive(origin, response(ticket, SUCCESS), 11))?;
    for (kind, bytes) in [
        (BoardKind::Regdb, vec![1, 2, 3]),
        (BoardKind::Binary, IPQ_BOARD.to_vec()),
    ] {
        check(lane.boot_mut().start_file(File::Board {
            board_id: 0xff,
            kind,
            bytes,
        }))?;
        // Each transfer is fully acknowledged, including all raw board
        // segments. The simulated exchange takes place at one timestamp.
        while lane.boot().file_active() {
            let command = check(lane.boot_mut().prepare_file(out))?;
            let ticket = send(&mut lane, command, out, 12)?;
            check(lane.receive(origin, response(ticket, SUCCESS), 12))?;
        }
    }
    check(lane.boot_mut().skip_calibration())?;
    let command = check(lane.boot_mut().prepare_image(Image::RemoteprocM3, out))?;
    let ticket = send(&mut lane, command, out, 14)?;
    check(lane.receive(origin, response(ticket, SUCCESS), 15))?;
    assert_eq!(lane.startup_wait(), Some(Waiting::FirmwareReady));
    check(lane.receive(origin, indication(MessageId::FIRMWARE_READY, &[]), 16))?;
    assert_eq!(lane.startup_wait(), None);
    let command = check(lane.boot_mut().prepare_logging(true, out))?;
    let ticket = send(&mut lane, command, out, 17)?;
    check(lane.receive(origin, response(ticket, SUCCESS), 18))?;
    let command = check(lane.boot_mut().prepare_configuration(out))?;
    let ticket = send(&mut lane, command, out, 19)?;
    check(lane.receive(origin, response(ticket, SUCCESS), 20))?;
    assert_eq!(lane.boot().phase(), Phase::Mode);
    Ok(lane)
}

#[test]
fn retirement_never_publishes_an_unstarted_wlan() -> Result<(), String> {
    use wireless_ath12k::{
        qmi_download::MAX_DATAGRAM_BYTES, qmi_wlan::OperatingMode, wlfw::StopProgress,
    };
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let mut lane = configured_lane(&mut out)?;
    let (ticket, length) = check(
        lane.boot_mut()
            .prepare_start(OperatingMode::Normal, &mut out),
    )?;
    let mut sends = 0;
    assert_eq!(
        check(lane.stop(21, &mut out, |_, _| {
            sends += 1;
            Ok::<(), ()>(())
        }))?,
        StopProgress::Complete(wireless_ath12k::wlfw::StopOutcome::Unstarted)
    );
    assert_eq!(
        lane.publish(ticket, &out[..length], 22, |_, _| {
            sends += 1;
            Ok::<(), ()>(())
        }),
        Err(PublishError::Protocol(Error::Identity))
    );
    assert_eq!(sends, 0);
    Ok(())
}

#[test]
fn retirement_waits_for_exact_start_and_off_acknowledgments() -> Result<(), String> {
    use wireless_ath12k::{
        qmi_download::MAX_DATAGRAM_BYTES, qmi_wlan::OperatingMode, wlfw::StopProgress,
    };
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let mut lane = configured_lane(&mut out)?;
    let command = check(
        lane.boot_mut()
            .prepare_start(OperatingMode::Normal, &mut out),
    )?;
    let start = send(&mut lane, command, &out, 21)?;
    let mut wire = Vec::new();
    assert_eq!(
        check(lane.stop(22, &mut out, |_, bytes| {
            wire.extend_from_slice(bytes);
            Ok::<(), ()>(())
        }))?,
        StopProgress::Waiting
    );
    assert_eq!(wire, [] as [u8; 0]);
    assert_eq!(lane.deadline(), Some(21 + COMMAND_TIMEOUT_MS));
    assert!(matches!(
        lane.receive(ORIGIN, response(start, SUCCESS), 23),
        Err(Error::Identity)
    ));
    check(lane.receive_stopping(ORIGIN, indication(MessageId::REQUEST_MEMORY, MEMORY), 23))?;
    check(lane.receive_stopping(ORIGIN, response(start, SUCCESS), 24))?;
    assert_eq!(lane.boot().phase(), Phase::AwaitHif);
    assert_eq!(
        check(lane.stop(25, &mut out, |origin, bytes| {
            assert_eq!(origin, ORIGIN);
            wire.extend_from_slice(bytes);
            Ok::<(), ()>(())
        }))?,
        StopProgress::Waiting
    );
    let off = check(Datagram::parse(&wire))?;
    assert_eq!(off.header.message, MessageId::WLAN_MODE);
    assert_ne!(off.header.transaction, start.header().transaction);
    assert_eq!(off.payload, &[1, 4, 0, 4, 0, 0, 0, 0x10, 1, 0, 0]);
    let mut duplicate_sends = 0;
    check(lane.receive_stopping(ORIGIN, response(start, SUCCESS), 26))?;
    assert_eq!(
        check(lane.stop(27, &mut out, |_, _| {
            duplicate_sends += 1;
            Ok::<(), ()>(())
        }))?,
        StopProgress::Waiting
    );
    assert_eq!(lane.deadline(), Some(25 + COMMAND_TIMEOUT_MS));
    let ack = Datagram {
        header: Header {
            kind: Kind::Response,
            ..off.header
        },
        payload: SUCCESS,
    };
    let wrong = Identity {
        endpoint: Endpoint { node: 1, port: 4 },
        ..ORIGIN
    };
    assert_eq!(lane.receive_stopping(wrong, ack, 28), Err(Error::Identity));
    check(lane.receive_stopping(ORIGIN, ack, 29))?;
    let stopped = check(lane.stop(30, &mut out, |_, _| {
        duplicate_sends += 1;
        Ok::<(), ()>(())
    }))?;
    let StopProgress::Complete(wireless_ath12k::wlfw::StopOutcome::Off(off)) = stopped else {
        return Err("missing original WLAN OFF acknowledgement".into());
    };
    assert_eq!(off.identity(), ORIGIN);
    assert_eq!(off.chip(), lane.boot().policy().chip);
    assert_eq!(lane.boot().off(), Some(off));
    assert_eq!(check(lane.stop(31, &mut out, |_, _| Err(())))?, stopped);
    assert_eq!(duplicate_sends, 0);
    assert_eq!(lane.boot().phase(), Phase::Stopped);
    Ok(())
}

#[test]
fn uncertain_off_publication_cannot_be_retried_or_acknowledged() -> Result<(), String> {
    use wireless_ath12k::{qmi_download::MAX_DATAGRAM_BYTES, qmi_wlan::OperatingMode};
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let mut lane = configured_lane(&mut out)?;
    let command = check(
        lane.boot_mut()
            .prepare_start(OperatingMode::Normal, &mut out),
    )?;
    let start = send(&mut lane, command, &out, 21)?;
    check(lane.receive(ORIGIN, response(start, SUCCESS), 22))?;
    let error = lane.stop(23, &mut out, |_, _| Err(42));
    let Err(PublishError::Socket {
        ticket, error: 42, ..
    }) = error
    else {
        return Err(format!("unexpected stop result {error:?}"));
    };
    assert_eq!(
        lane.receive_stopping(ORIGIN, response(ticket, SUCCESS), 24),
        Err(Error::Identity)
    );
    let mut sends = 0;
    assert_eq!(
        lane.stop(25, &mut out, |_, _| {
            sends += 1;
            Ok::<(), ()>(())
        }),
        Err(PublishError::Protocol(Error::Identity))
    );
    assert_eq!(sends, 0);
    assert_eq!(lane.boot().phase(), Phase::Faulted);
    Ok(())
}

#[test]
fn retirement_preserves_published_start_deadline() -> Result<(), String> {
    use wireless_ath12k::{
        qmi_download::MAX_DATAGRAM_BYTES, qmi_wlan::OperatingMode, wlfw::StopProgress,
    };
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let mut lane = configured_lane(&mut out)?;
    let command = check(
        lane.boot_mut()
            .prepare_start(OperatingMode::Normal, &mut out),
    )?;
    let start = send(&mut lane, command, &out, 21)?;
    let mut sends = 0;
    let mut no_send = |_, _: &[u8]| {
        sends += 1;
        Ok::<(), ()>(())
    };
    let deadline = 21 + COMMAND_TIMEOUT_MS;
    assert_eq!(
        check(lane.stop(deadline - 1, &mut out, &mut no_send))?,
        StopProgress::Waiting
    );
    assert_eq!(
        lane.stop(deadline, &mut out, &mut no_send),
        Err(PublishError::Protocol(Error::Timeout(start)))
    );
    assert_eq!(
        lane.receive_stopping(ORIGIN, response(start, SUCCESS), deadline + 1),
        Err(Error::Identity)
    );
    assert_eq!(
        lane.stop(deadline + 2, &mut out, &mut no_send),
        Err(PublishError::Protocol(Error::Identity))
    );
    assert_eq!(sends, 0);
    Ok(())
}

#[path = "support/ce_fixture.rs"]
mod ce_fixture;

struct CeRegisters;

impl wireless_ath12k::srng_hw::Io for CeRegisters {
    type Error = core::convert::Infallible;
    fn write32(
        &mut self,
        _: wireless_ath12k::srng_hw::Register,
        _: u32,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn read32(&mut self, _: wireless_ath12k::srng_hw::Register) -> Result<u32, Self::Error> {
        Ok(0)
    }
    fn zero_dma(&mut self, _: wireless_ath12k::srng_hw::DmaRegion) -> Result<(), Self::Error> {
        Ok(())
    }
    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn running_lane(out: &mut [u8]) -> Result<TestLane, String> {
    running_lane_for(ORIGIN, out)
}

fn running_lane_for(origin: Identity, out: &mut [u8]) -> Result<TestLane, String> {
    use wireless_ath12k::{ce_hw, qmi_wlan::OperatingMode};
    let mut lane = configured_lane_for(origin, out)?;
    let command = check(lane.boot_mut().prepare_start(OperatingMode::Normal, out))?;
    let ticket = send(&mut lane, command, out, 21)?;
    check(lane.receive(origin, response(ticket, SUCCESS), 22))?;
    let setup = check(ce_fixture::device_setup(origin.boot, Chip::Ipq5332))?;
    let mut slots = core::array::from_fn(|_| None);
    let mut device =
        check(check(ce_hw::DevicePlan::new(&setup))?.initialize(&mut CeRegisters, &mut slots))?;
    for pipe in 0..ce_hw::PIPE_COUNT {
        let _ = check(device.take(check(u8::try_from(pipe))?))?;
    }
    let ready = check(device.confirm_hif_started())?;
    check(lane.boot_mut().confirm_hif(origin, ready))?;
    Ok(lane)
}

#[test]
fn original_joined_lane_drains_diagnostic_before_off() -> Result<(), String> {
    use wireless_ath12k::{
        qmi::diagnostic::{Command, MloEnable, MloRing, ReadResult, RegisterWord, Reply},
        qmi_download::MAX_DATAGRAM_BYTES,
    };
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let mut lane = running_lane(&mut out)?;
    let read = Command::Read(RegisterWord::new(0x00a3_c000).ok_or("register")?);
    assert_eq!(lane.diagnostic_origin(), Some(ORIGIN));
    let stale = Identity {
        incarnation: ORIGIN.incarnation.saturating_add(1),
        ..ORIGIN
    };
    assert_eq!(
        lane.begin_diagnostic(stale, read, 99, &mut out, |_, _| Err(42)),
        Err(PublishError::Protocol(Error::Identity))
    );
    assert_eq!(lane.diagnostic_origin(), Some(ORIGIN));
    let mut wire = Vec::new();
    let first = check(
        lane.begin_diagnostic(ORIGIN, read, 100, &mut out, |origin, bytes| {
            assert_eq!(origin, ORIGIN);
            wire.extend_from_slice(bytes);
            Ok::<(), ()>(())
        }),
    )?;
    let frame = check(Datagram::parse(&wire))?;
    assert_eq!(frame.header, first.header());
    assert_eq!(frame.header.message, MessageId::ATHDIAG_READ);
    assert_eq!(lane.deadline(), Some(100 + COMMAND_TIMEOUT_MS));
    assert_eq!(lane.diagnostic_origin(), None);
    assert_eq!(check(lane.diagnostic_reply(first, 101))?, None);
    // Stop and any replacement command must not consume the in-flight
    // diagnostic or allow the service to leave its original running phase.
    let no_send = |_, _: &[u8]| Err(42);
    assert_eq!(
        lane.stop(102, &mut out, no_send),
        Err(PublishError::Protocol(Error::Busy))
    );
    assert_eq!(
        lane.begin_diagnostic(ORIGIN, read, 103, &mut out, no_send),
        Err(PublishError::Protocol(Error::Busy))
    );
    let data = [2, 4, 0, 0, 0, 0, 0, 0x10, 6, 0, 4, 0, 1, 0, 0, 0];
    assert!(matches!(
        lane.receive(ORIGIN, response(first, &data), 104),
        Err(Error::Identity)
    ));
    let foreign = Identity {
        incarnation: ORIGIN.incarnation.saturating_add(1),
        ..ORIGIN
    };
    assert_eq!(
        lane.receive_stopping(foreign, response(first, &data), 105),
        Err(Error::Identity)
    );
    // An unsolicited indication cannot restart normal boot dispatch.
    check(lane.receive_stopping(ORIGIN, indication(MessageId::REQUEST_MEMORY, MEMORY), 106))?;
    check(lane.receive_stopping(ORIGIN, response(first, &data), 107))?;
    assert_eq!(lane.deadline(), None);
    assert_eq!(lane.diagnostic_origin(), None);
    assert_eq!(
        lane.stop(108, &mut out, no_send),
        Err(PublishError::Protocol(Error::Busy))
    );
    assert_eq!(
        check(lane.diagnostic_reply(first, 109))?,
        Some(Reply::Read(ReadResult::Word(1)))
    );
    assert_eq!(lane.diagnostic_origin(), Some(ORIGIN));

    let mut wire = Vec::new();
    let second = check(lane.begin_diagnostic(
        ORIGIN,
        Command::Mlo(MloEnable::new(MloRing::RxDmaOut1, 0x43, false).ok_or("ring")?),
        110,
        &mut out,
        |origin, bytes| {
            assert_eq!(origin, ORIGIN);
            wire.extend_from_slice(bytes);
            Ok::<(), ()>(())
        },
    ))?;
    assert_ne!(second.header().transaction, first.header().transaction);
    assert_eq!(
        check(Datagram::parse(&wire))?.header.message,
        MessageId::ATHDIAG_WRITE
    );
    check(lane.receive_stopping(ORIGIN, response(first, &data), 111))?;
    assert_eq!(lane.diagnostic_reply(first, 112), Err(Error::Identity));
    assert_eq!(check(lane.diagnostic_reply(second, 113))?, None);
    check(lane.receive_stopping(ORIGIN, response(second, SUCCESS), 114))?;
    assert!(matches!(
        check(lane.diagnostic_reply(second, 115))?,
        Some(Reply::Write(result)) if result.result == 0 && result.error == 0
    ));
    stop_after_diagnostic(&mut lane, &mut out, read)
}

fn stop_after_diagnostic(
    lane: &mut TestLane,
    out: &mut [u8],
    read: wireless_ath12k::qmi::diagnostic::Command,
) -> Result<(), String> {
    use wireless_ath12k::wlfw::{StopOutcome, StopProgress};
    let no_send = |_, _: &[u8]| Err(42);
    let mut wire = Vec::new();
    assert_eq!(
        check(lane.stop(116, out, |origin, bytes| {
            assert_eq!(origin, ORIGIN);
            wire.extend_from_slice(bytes);
            Ok::<(), ()>(())
        }))?,
        StopProgress::Waiting
    );
    let header = check(Datagram::parse(&wire))?.header;
    assert_eq!(header.message, MessageId::WLAN_MODE);
    assert_eq!(
        lane.begin_diagnostic(ORIGIN, read, 117, out, no_send),
        Err(PublishError::Protocol(Error::Busy))
    );
    check(lane.receive_stopping(
        ORIGIN,
        Datagram {
            header: Header {
                kind: Kind::Response,
                ..header
            },
            payload: SUCCESS,
        },
        118,
    ))?;
    assert!(matches!(
        check(lane.stop(119, out, no_send))?,
        StopProgress::Complete(StopOutcome::Off(off)) if off.identity() == ORIGIN
    ));
    assert!(
        lane.begin_diagnostic(ORIGIN, read, 120, out, no_send)
            .is_err()
    );
    Ok(())
}

#[test]
fn diagnostic_timeout_and_uncertain_send_preclude_further_commands() -> Result<(), String> {
    use wireless_ath12k::{
        qmi::diagnostic::{Command, RegisterWord},
        qmi_download::MAX_DATAGRAM_BYTES,
    };
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let read = Command::Read(RegisterWord::new(0x00a3_c000).ok_or("register")?);
    let mut lane = running_lane(&mut out)?;
    let ticket =
        check(lane.begin_diagnostic(ORIGIN, read, 100, &mut out, |_, _| Ok::<(), ()>(())))?;
    assert_eq!(
        lane.diagnostic_reply(ticket, 100 + COMMAND_TIMEOUT_MS),
        Err(Error::Timeout(ticket))
    );
    assert_eq!(lane.boot().phase(), Phase::Faulted);
    assert_eq!(
        lane.receive_stopping(ORIGIN, response(ticket, SUCCESS), 101 + COMMAND_TIMEOUT_MS),
        Err(Error::Identity)
    );
    let no_send = |_, _: &[u8]| Err(42);
    assert_eq!(
        lane.begin_diagnostic(ORIGIN, read, 102 + COMMAND_TIMEOUT_MS, &mut out, no_send),
        Err(PublishError::Protocol(Error::Identity))
    );
    assert_eq!(
        lane.stop(103 + COMMAND_TIMEOUT_MS, &mut out, no_send),
        Err(PublishError::Protocol(Error::Identity))
    );

    let mut lane = running_lane(&mut out)?;
    let Err(PublishError::Socket {
        ticket, error: 42, ..
    }) = lane.begin_diagnostic(ORIGIN, read, 100, &mut out, no_send)
    else {
        return Err("diagnostic send did not fault".into());
    };
    assert_eq!(lane.boot().phase(), Phase::Faulted);
    assert_eq!(lane.diagnostic_reply(ticket, 101), Err(Error::Identity));
    assert_eq!(
        lane.stop(102, &mut out, no_send),
        Err(PublishError::Protocol(Error::Identity))
    );
    Ok(())
}

#[test]
fn abandoned_diagnostic_cannot_hide_its_deadline_from_retirement() -> Result<(), String> {
    use wireless_ath12k::{
        qmi::diagnostic::{Command, RegisterWord},
        qmi_download::MAX_DATAGRAM_BYTES,
    };
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let read = Command::Read(RegisterWord::new(0x00a3_c000).ok_or("register")?);
    let mut lane = running_lane(&mut out)?;
    let ticket =
        check(lane.begin_diagnostic(ORIGIN, read, 100, &mut out, |_, _| Ok::<(), ()>(())))?;
    let no_send = |_, _: &[u8]| Err(42);
    assert_eq!(
        lane.stop(100 + COMMAND_TIMEOUT_MS - 1, &mut out, no_send),
        Err(PublishError::Protocol(Error::Busy))
    );
    assert_eq!(
        lane.stop(100 + COMMAND_TIMEOUT_MS, &mut out, no_send),
        Err(PublishError::Protocol(Error::Timeout(ticket)))
    );
    assert_eq!(lane.boot().phase(), Phase::Faulted);
    assert_eq!(lane.diagnostic_origin(), None);
    assert_eq!(
        lane.stop(101 + COMMAND_TIMEOUT_MS, &mut out, no_send),
        Err(PublishError::Protocol(Error::Identity))
    );
    Ok(())
}

#[test]
fn continuous_unrelated_qrtr_traffic_does_not_starve_original_qmi_publication() -> Result<(), String>
{
    use core::num::NonZeroUsize;
    use wireless_ath12k::{
        qrtr::{Discovery, Event as QrtrEvent, Instance},
        wlfw::{Pass, ReceiveProgress, drive_pass},
    };
    struct Service {
        discovery: Discovery,
        lane: TestLane,
        input: usize,
        sent: Vec<Ticket>,
    }
    impl Pass for Service {
        type Error = String;

        fn receive(&mut self) -> Result<ReceiveProgress, String> {
            if self.input == 0 {
                return Ok(ReceiveProgress::Empty);
            }
            self.input -= 1;
            // Traffic from a different QRTR endpoint is actually rejected
            // by the original discovery owner.
            let event = check(
                self.discovery
                    .receive(Endpoint { node: 9, port: 8 }, &[0xff]),
            )?;
            assert_eq!(event, QrtrEvent::Ignore);
            Ok(ReceiveProgress::Received)
        }

        fn advance(&mut self) -> Result<bool, String> {
            if self.lane.deadline().is_some() || self.lane.boot().phase() != Phase::Phy {
                return Ok(false);
            }
            let mut out = [0; 128];
            let command = check(self.lane.boot_mut().prepare_phy(&mut out))?;
            self.sent.push(send(&mut self.lane, command, &out, 100)?);
            Ok(true)
        }
    }
    let instance = check(Instance::wave7(Chip::Ipq5332, 1))?;
    let mut discovery = check(Discovery::new(ORIGIN.boot, ORIGIN.incarnation, 0, instance))?;
    check(discovery.lookup())?;
    // Complete actual service discovery before handing its exact lane to the
    // dispatcher; the unrelated traffic starts after the connection.
    let mut announcement = [0; 20];
    for (word, value) in announcement.as_chunks_mut::<4>().0.iter_mut().zip([
        4,
        wireless_ath12k::qmi::WLFW_SERVICE,
        instance.packed(),
        ORIGIN.endpoint.node,
        ORIGIN.endpoint.port,
    ]) {
        *word = value.to_le_bytes();
    }
    let ns = Endpoint {
        node: 0,
        port: wireless_ath12k::qrtr::CONTROL_PORT,
    };
    assert_eq!(
        check(discovery.receive(ns, &announcement))?,
        QrtrEvent::Ignore
    );
    announcement[4..].fill(0);
    assert_eq!(
        check(discovery.receive(ns, &announcement))?,
        QrtrEvent::Connected(ORIGIN)
    );
    let mut service = Service {
        discovery,
        lane: TestLane::new(ORIGIN, POLICY),
        input: 129,
        sent: Vec::new(),
    };
    let budget = NonZeroUsize::new(64).ok_or("budget")?;
    assert!(check(drive_pass(&mut service, budget))?);
    assert_eq!(service.input, 65);
    assert_eq!(service.sent.len(), 1);
    assert_eq!(service.lane.deadline(), Some(100 + COMMAND_TIMEOUT_MS));
    assert!(check(drive_pass(&mut service, budget))?);
    assert_eq!(service.input, 1);
    assert!(!check(drive_pass(&mut service, budget))?);
    assert_eq!(service.input, 0);
    assert_eq!(service.sent.len(), 1);
    Ok(())
}

#[test]
fn empty_socket_drives_pending_work_until_quiescent_and_stop_never_advances() -> Result<(), String>
{
    use core::num::NonZeroUsize;
    use wireless_ath12k::wlfw::{Pass, ReceiveProgress, drive_pass};

    struct Service {
        pending: u8,
        stopped: bool,
        progressed: u8,
    }
    impl Pass for Service {
        type Error = String;

        fn receive(&mut self) -> Result<ReceiveProgress, String> {
            Ok(if self.stopped {
                ReceiveProgress::Stopped
            } else {
                ReceiveProgress::Empty
            })
        }
        fn advance(&mut self) -> Result<bool, String> {
            if self.pending == 0 {
                return Ok(false);
            }
            self.pending -= 1;
            self.progressed += 1;
            Ok(true)
        }
    }
    let budget = NonZeroUsize::new(2).ok_or("budget")?;
    let mut service = Service {
        pending: 3,
        stopped: false,
        progressed: 0,
    };
    assert!(check(drive_pass(&mut service, budget))?);
    assert_eq!(service.progressed, 2);
    assert!(!check(drive_pass(&mut service, budget))?);
    assert_eq!(service.progressed, 3);
    service.pending = 1;
    service.stopped = true;
    assert!(!check(drive_pass(&mut service, budget))?);
    assert_eq!(service.pending, 1);
    assert_eq!(service.progressed, 3);
    Ok(())
}

// Exercise the paired owner using two complete independent WLFW startup
// lanes, not synthetic OFF values or a duplicate implementation of advance.
struct RetirementPairFixture {
    lanes: [TestLane; 2],
    wire: [Option<Header>; 2],
    out: Vec<u8>,
}

const PEER_ORIGIN: Identity = Identity {
    boot: BootIdentity {
        device: NonZeroU64::MIN.saturating_add(1),
        generation: NonZeroU64::MIN,
    },
    incarnation: NonZeroU64::MIN,
    endpoint: Endpoint { node: 1, port: 4 },
};

impl RetirementPairFixture {
    fn new() -> Result<Self, String> {
        let mut out = vec![0; wireless_ath12k::qmi_download::MAX_DATAGRAM_BYTES];
        let lanes = [
            running_lane_for(ORIGIN, &mut out)?,
            running_lane_for(PEER_ORIGIN, &mut out)?,
        ];
        Ok(Self {
            lanes,
            wire: [None; 2],
            out,
        })
    }

    fn publish(&mut self, member: usize, origin: Identity, deliver: bool) -> Result<(), String> {
        use wireless_ath12k::wlfw::StopProgress;
        let lane = &mut self.lanes[member];
        assert_eq!(lane.diagnostic_origin(), Some(origin));
        let frame = &mut self.wire[member];
        assert!(frame.is_none());
        let progress = check(lane.stop(116, &mut self.out, |actual, bytes| {
            assert_eq!(actual, origin);
            let datagram = Datagram::parse(bytes).map_err(|_| "invalid encoded OFF")?;
            assert_eq!(datagram.header.message, MessageId::WLAN_MODE);
            // Actual standard OFF request, mode 4, not a local flag.
            assert_eq!(&datagram.payload[..7], &[1, 4, 0, 4, 0, 0, 0]);
            *frame = Some(datagram.header);
            if deliver {
                Ok(())
            } else {
                Err("uncertain send")
            }
        }))?;
        assert_eq!(progress, StopProgress::Waiting);
        Ok(())
    }

    fn acknowledge(
        &mut self,
        member: usize,
        origin: Identity,
        accept: bool,
    ) -> Result<wireless_ath12k::firmware_boot::Off, String> {
        use wireless_ath12k::wlfw::{StopOutcome, StopProgress};
        // Both independently encoded requests must be on the wire already.
        assert!(self.wire.iter().all(Option::is_some));
        let lane = &mut self.lanes[member];
        let header = self.wire[member].ok_or("OFF not published")?;
        let payload = if accept {
            SUCCESS
        } else {
            &[2, 4, 0, 1, 0, 1, 0]
        };
        check(lane.receive_stopping(
            origin,
            Datagram {
                header: Header {
                    kind: Kind::Response,
                    ..header
                },
                payload,
            },
            117,
        ))?;
        let StopProgress::Complete(StopOutcome::Off(off)) =
            check(lane.stop(118, &mut self.out, |_, _| Err("duplicate OFF")))?
        else {
            return Err("missing OFF".into());
        };
        Ok(off)
    }
}

#[test]
fn paired_retirement_publishes_both_actual_off_commands_before_receiving() -> Result<(), String> {
    use core::cell::RefCell;
    use wireless_ath12k::wlfw::PairedStop;
    let fixture = RefCell::new(RetirementPairFixture::new()?);
    let members = [(ORIGIN, Chip::Ipq5332), (PEER_ORIGIN, Chip::Ipq5332)];
    let mut pair = PairedStop::new(members).ok_or("invalid pair")?;
    let off = check(pair.advance(
        |member, origin| fixture.borrow_mut().publish(member, origin, true),
        |member, origin| fixture.borrow_mut().acknowledge(member, origin, true),
    ))?;
    assert_eq!(
        off.map(wireless_ath12k::firmware_boot::Off::identity),
        [ORIGIN, PEER_ORIGIN]
    );
    assert_eq!(pair.receipts(), Some(off));
    assert_eq!(
        check(pair.advance(
            |_, _| Err("duplicate publication"),
            |_, _| Err("duplicate receipt")
        ))?,
        off
    );
    Ok(())
}

#[test]
fn paired_retirement_preserves_peer_receipt_after_rejected_off_without_resending()
-> Result<(), String> {
    use core::cell::RefCell;
    use wireless_ath12k::wlfw::{PairedStop, PairedStopError};
    let fixture = RefCell::new(RetirementPairFixture::new()?);
    let mut pair = PairedStop::new([(ORIGIN, Chip::Ipq5332), (PEER_ORIGIN, Chip::Ipq5332)])
        .ok_or("invalid pair")?;
    let result = pair.advance(
        |member, origin| fixture.borrow_mut().publish(member, origin, true),
        |member, origin| {
            fixture
                .borrow_mut()
                .acknowledge(member, origin, member == 1)
        },
    );
    assert!(matches!(
        result,
        Err(PairedStopError::Receive { member: 0, .. })
    ));
    assert_eq!(pair.receipts(), None);
    assert_eq!(pair.acknowledgement(0), None);
    assert_eq!(
        pair.acknowledgement(1)
            .map(wireless_ath12k::firmware_boot::Off::identity),
        Some(PEER_ORIGIN)
    );
    assert_eq!(
        pair.advance(
            |_, _| Err("duplicate publication"),
            |_, _| Err("duplicate receive")
        ),
        Err(PairedStopError::Incomplete)
    );
    Ok(())
}

#[test]
fn paired_retirement_uncertain_second_publication_never_manufactures_receipts() -> Result<(), String>
{
    use core::cell::RefCell;
    use wireless_ath12k::wlfw::{PairedStop, PairedStopError};
    let fixture = RefCell::new(RetirementPairFixture::new()?);
    let mut pair = PairedStop::new([(ORIGIN, Chip::Ipq5332), (PEER_ORIGIN, Chip::Ipq5332)])
        .ok_or("invalid pair")?;
    let result = pair.advance(
        |member, origin| fixture.borrow_mut().publish(member, origin, member == 0),
        |_, _| Err("unexpected receive".to_owned()),
    );
    assert!(matches!(
        result,
        Err(PairedStopError::Publish { member: 1, .. })
    ));
    assert!(pair.started());
    assert_eq!(pair.receipts(), None);
    assert_eq!(
        pair.advance(
            |_, _| Err("duplicate publication"),
            |_, _| Err("duplicate receive")
        ),
        Err(PairedStopError::Incomplete)
    );
    Ok(())
}

#[test]
fn paired_retirement_requires_distinct_physical_devices_and_endpoints() {
    use wireless_ath12k::wlfw::PairedStop;
    let mut peer = PEER_ORIGIN;
    peer.boot.device = ORIGIN.boot.device;
    peer.boot.generation = ORIGIN.boot.generation.saturating_add(1);
    assert!(PairedStop::new([(ORIGIN, Chip::Ipq5332), (peer, Chip::Qcn6432)]).is_none());
    peer = PEER_ORIGIN;
    peer.endpoint = ORIGIN.endpoint;
    assert!(PairedStop::new([(ORIGIN, Chip::Ipq5332), (peer, Chip::Qcn6432)]).is_none());
    assert!(PairedStop::new([(ORIGIN, Chip::Ipq5332), (PEER_ORIGIN, Chip::Qcn6432)]).is_some());
}
