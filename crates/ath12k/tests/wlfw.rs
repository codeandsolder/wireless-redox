// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU64};
use wireless_ath12k::{
    ce_hw::Chip,
    firmware_boot::{Calibration, Grants, HostSettings, M3Loader, MemoryMode, Phase, Policy},
    platform_lifecycle::{Inventory, MAX_DEVICES},
    qmi::{Datagram, Header, Kind, MemoryGrant, MemoryType, MessageId},
    qmi_group::{Group, Member},
    qmi_session::{Endpoint, Identity, Ticket},
    transport::BootIdentity,
    wlfw::{Backlog, COMMAND_TIMEOUT_MS, Deferred, Error, Event, Lane, PublishError},
};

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
    check(
        lane.publish(command.0, &out[..command.1], now, |origin, bytes| {
            assert_eq!(origin, ORIGIN);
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
    let command = check(lane.boot_mut().prepare_phy(out))?;
    let ticket = send(lane, command, out, 0)?;
    check(lane.receive(ORIGIN, response(ticket, PHY), 1))?;
    let command = check(lane.boot_mut().prepare_registration(out))?;
    let ticket = send(lane, command, out, 2)?;
    check(lane.receive(ORIGIN, response(ticket, SUCCESS), 3))?;
    let mut slots = [None; MAX_DEVICES];
    slots[0] = Some(ORIGIN.boot);
    let physical = check(Inventory::new(&slots))?;
    let mut group = check(Group::new(
        0,
        &physical,
        &[Member {
            boot: ORIGIN.boot,
            chip_id: 0,
            wsi_index: 0,
            default_radios: NonZeroU8::MIN,
            firmware_mlo: Some(false),
            max_peers: 64,
        }],
        false,
    ))?;
    check(group.connect(ORIGIN))?;
    check(lane.boot().observe_group(&mut group))?;
    check(group.seal())?;
    let command = check(lane.boot_mut().prepare_host(&group, HOST, out))?;
    send(lane, command, out, 4)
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
