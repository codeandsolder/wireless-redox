// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    transport::{BootIdentity, Radio, VifTarget},
    vdev::{Command, Completion, Error, Lane, Phase},
    wmi::{Message, MessageId, Tag},
    wmi_vdev::{
        self, Channel, Create, Event, Kind, Mbssid, MultiLink, Partner, Start, StartKind, Started,
        Streams, Subtype, Up,
    },
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const TARGET: VifTarget = VifTarget {
    radio: Radio {
        boot: BOOT,
        firmware_pdev: 2,
    },
    vdev: 7,
    incarnation: NonZeroU64::MIN,
};
const ADDRESS: [u8; 6] = [2, 1, 2, 3, 4, 5];
const MBSSID: Mbssid = Mbssid {
    flags: 1,
    transmitting_vdev: 0,
};
const CREATE: Create = Create {
    target: TARGET,
    kind: Kind::Ap,
    subtype: Subtype::None,
    address: ADDRESS,
    streams_2g: Streams { tx: 2, rx: 1 },
    streams_5g: Streams { tx: 3, rx: 4 },
    mbssid: MBSSID,
    stats_id: Some(5),
    mld: Some([2, 6, 7, 8, 9, 10]),
};
const START: Start<'static> = Start {
    target: TARGET,
    kind: StartKind::Initial {
        ssid: b"native",
        hidden: true,
        pmf: true,
        multi_link: None,
    },
    channel: Channel {
        primary_mhz: 6275,
        center_mhz: 6105,
        mode: 30,
        flags: 1 << 17,
        max_power: 24,
        max_reg_power: 30,
        max_antenna_gain: 6,
    },
    beacon_interval: 100,
    dtim_period: 2,
    beacon_tx_rate: 6,
    streams: Streams { tx: 2, rx: 3 },
    he_ops: 42,
    cac_duration_ms: 60_000,
    regdomain: 55,
    mbssid: MBSSID,
    punct_bitmap: 0x1234,
};
const UP: Up = Up {
    target: TARGET,
    aid: 0,
    bssid: ADDRESS,
    non_transmitting: None,
};
const STARTED: Started = Started {
    vdev: 7,
    requestor: 0,
    restart: false,
    status: 0,
    chain_mask: 3,
    smps_mode: 0,
    mac_or_pdev: 0,
    tx_streams: 2,
    rx_streams: 3,
    max_allowed_tx_power: 24,
};

fn install_beacon(lane: &mut Lane, buffer: &mut [u8]) -> Result<(), Error> {
    use wireless_ath12k::wmi_beacon::Template;
    use wireless_mac80211::ap::BeaconTemplate;
    let mut head = [0; 36];
    head[0] = 0x80;
    head[4..10].fill(255);
    head[10..16].copy_from_slice(&ADDRESS);
    head[16..22].copy_from_slice(&ADDRESS);
    head[32] = 100;
    let frame = BeaconTemplate::new(&head, &[]).map_err(|_| Error::BeaconRequired)?;
    let template = Template::new(TARGET, frame, &[5, 4, 0, 2, 0, 0])?;
    let beacon = lane.prepare(Command::Beacon(template), buffer)?;
    lane.publish(beacon.ticket)
}

#[test]
fn wire_geometry_and_padding() -> Result<(), wmi_vdev::Error> {
    let mut buffer = [0xaa; 248];
    assert_eq!(
        CREATE.write(&mut buffer[..103]),
        Err(wmi_vdev::Error::ShortOutput)
    );
    assert_eq!(buffer, [0xaa; 248]);
    let len = CREATE.write(&mut buffer)?;
    assert_eq!(len, 104);
    let message = Message::parse(&buffer[..len])?;
    assert_eq!(message.header.id, MessageId::VDEV_CREATE);
    let records: Vec<_> = message.tlvs.iter().collect();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].tag, Tag(86));
    assert_eq!(records[0].value.len(), 44);
    assert_eq!(&records[0].value[12..20], &[2, 1, 2, 3, 4, 5, 0, 0]);
    assert_eq!(records[1].nested()?.iter().count(), 2);
    assert_eq!(
        records[2]
            .nested()?
            .iter()
            .next()
            .ok_or(wmi_vdev::Error::InvalidEvent)?
            .value,
        &[2, 6, 7, 8, 9, 10, 0, 0]
    );
    assert!(buffer[len..].iter().all(|&byte| byte == 0xaa));
    let partners = [Partner {
        vdev: TARGET.vdev,
        hardware_link: 2,
        address: ADDRESS,
    }];
    let request = Start {
        kind: StartKind::Initial {
            ssid: b"native",
            hidden: true,
            pmf: true,
            multi_link: Some(MultiLink {
                association_link: true,
                multicast_link: false,
                link_add: true,
                partners: &partners,
            }),
        },
        ..START
    };
    let len = request.write(&mut buffer)?;
    assert_eq!(len, 188);
    let records: Vec<_> = Message::parse(&buffer[..len])?.tlvs.iter().collect();
    assert_eq!(records.len(), 5);
    assert_eq!(records[0].value.len(), 112);
    assert_eq!(&records[0].value[24..30], b"native");
    assert_eq!(
        records[1].words()?.collect::<Vec<_>>(),
        vec![6275, 6185, 6105, 0x0002_001e, 0x001e_1800, 0x1806]
    );
    assert_eq!(records[2].value, &[]);
    assert_eq!(
        records[3]
            .nested()?
            .iter()
            .next()
            .ok_or(wmi_vdev::Error::InvalidEvent)?
            .words()?
            .collect::<Vec<_>>(),
        vec![0x103]
    );
    assert_eq!(records[4].nested()?.iter().count(), 1);
    let len = Start {
        kind: StartKind::Restart,
        ..START
    }
    .write(&mut buffer)?;
    assert_eq!(len, 152);
    let msg = Message::parse(&buffer[..len])?;
    assert_eq!(msg.header.id, MessageId::VDEV_RESTART);
    let record = msg
        .tlvs
        .iter()
        .next()
        .ok_or(wmi_vdev::Error::InvalidEvent)?;
    assert_eq!(&record.value[16..24], &[8, 0, 0, 0, 0, 0, 0, 0]);
    assert!(record.value[24..56].iter().all(|&byte| byte == 0));
    Ok(())
}

#[test]
fn event_shape_and_extensions() -> Result<(), wmi_vdev::Error> {
    let mut bytes = [0; 52];
    bytes[..4].copy_from_slice(&MessageId::VDEV_STARTED.get().to_le_bytes());
    bytes[4..8].copy_from_slice(&(0x0028_u32 << 16 | 0x0028).to_le_bytes());
    for (dst, value) in bytes[8..48]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([7_u32, 0, 0, 0, 3, 0, 0, 2, 3, 24])
    {
        *dst = value.to_le_bytes();
    }
    bytes[48..].copy_from_slice(&(999_u32 << 16).to_le_bytes());
    assert_eq!(
        Event::parse(Message::parse(&bytes)?),
        Ok(Event::Started(STARTED))
    );
    bytes[16..20].copy_from_slice(&2_u32.to_le_bytes());
    assert_eq!(
        Event::parse(Message::parse(&bytes)?),
        Err(wmi_vdev::Error::InvalidEvent)
    );
    let stopped = [2, 0x50, 0, 0, 4, 0, 41, 0, 7, 0, 0, 0];
    assert_eq!(
        Event::parse(Message::parse(&stopped)?),
        Ok(Event::Stopped(7))
    );
    let mut duplicate = stopped.to_vec();
    duplicate.extend_from_slice(&stopped[4..]);
    assert_eq!(
        Event::parse(Message::parse(&duplicate)?),
        Err(wmi_vdev::Error::DuplicateEvent)
    );
    Ok(())
}

#[test]
fn lifetime_cancel_publish_correlate_and_delete() -> Result<(), Error> {
    let mut lane = Lane::new(TARGET);
    let mut buffer = [0; 248];
    let first = lane.prepare(Command::Create(CREATE), &mut buffer)?;
    assert_eq!(lane.phase(), Phase::Vacant);
    assert!(lane.busy());
    assert_eq!(
        lane.prepare(Command::Create(CREATE), &mut buffer),
        Err(Error::Busy)
    );
    lane.cancel(first.ticket)?;
    let create = lane.prepare(Command::Create(CREATE), &mut buffer)?;
    assert_eq!(lane.publish(first.ticket), Err(Error::WrongTicket));
    lane.publish(create.ticket)?;
    assert_eq!(lane.phase(), Phase::Created);
    let start = lane.prepare(Command::Start(START), &mut buffer)?;
    assert_eq!(
        lane.receive(BOOT, Event::Started(STARTED)),
        Err(Error::NotPublished)
    );
    lane.publish(start.ticket)?;
    assert_eq!(lane.cancel(start.ticket), Err(Error::AlreadyPublished));
    assert_eq!(
        lane.receive(
            BOOT,
            Event::Started(Started {
                restart: true,
                ..STARTED
            })
        ),
        Err(Error::WrongEvent)
    );
    assert_eq!(
        lane.receive(BOOT, Event::Started(Started { vdev: 8, ..STARTED })),
        Err(Error::WrongTarget)
    );
    assert_eq!(
        lane.receive(
            BootIdentity {
                generation: NonZeroU64::MAX,
                ..BOOT
            },
            Event::Started(STARTED)
        ),
        Err(Error::WrongTarget)
    );
    assert_eq!(
        lane.receive(BOOT, Event::Started(STARTED))?,
        Completion::Started(STARTED)
    );
    assert_eq!(lane.phase(), Phase::Started);
    install_beacon(&mut lane, &mut buffer)?;
    let up = lane.prepare(Command::Up(UP), &mut buffer)?;
    lane.publish(up.ticket)?;
    assert_eq!(lane.phase(), Phase::Up);
    let restart = lane.prepare(
        Command::Start(Start {
            kind: StartKind::Restart,
            ..START
        }),
        &mut buffer,
    )?;
    lane.publish(restart.ticket)?;
    let restarted = Started {
        restart: true,
        ..STARTED
    };
    assert_eq!(
        lane.receive(BOOT, Event::Started(restarted))?,
        Completion::Started(restarted)
    );
    assert_eq!(lane.phase(), Phase::Up);
    let down = lane.prepare(Command::Down(TARGET), &mut buffer)?;
    lane.publish(down.ticket)?;
    let stop = lane.prepare(Command::Stop(TARGET), &mut buffer)?;
    lane.publish(stop.ticket)?;
    assert_eq!(
        lane.receive(BOOT, Event::Deleted(7)),
        Err(Error::WrongEvent)
    );
    assert_eq!(lane.receive(BOOT, Event::Stopped(7))?, Completion::Stopped);
    let delete = lane.prepare(Command::Delete(TARGET), &mut buffer)?;
    lane.publish(delete.ticket)?;
    assert_eq!(lane.receive(BOOT, Event::Deleted(7))?, Completion::Deleted);
    assert_eq!(lane.phase(), Phase::Deleted);
    assert_eq!(
        lane.prepare(Command::Create(CREATE), &mut buffer),
        Err(Error::WrongPhase)
    );
    Ok(())
}

#[test]
fn failures_do_not_release_firmware_identity() -> Result<(), Error> {
    for timeout in [false, true] {
        let mut lane = Lane::new(TARGET);
        let mut buffer = [0; 248];
        let create = lane.prepare(Command::Create(CREATE), &mut buffer)?;
        lane.publish(create.ticket)?;
        let start = lane.prepare(Command::Start(START), &mut buffer)?;
        assert_eq!(lane.timeout(start.ticket), Err(Error::NotPublished));
        lane.publish(start.ticket)?;
        if timeout {
            lane.timeout(start.ticket)?;
        } else {
            let failed = Started {
                status: 3,
                ..STARTED
            };
            assert_eq!(
                lane.receive(BOOT, Event::Started(failed))?,
                Completion::StartFailed(failed)
            );
        }
        assert_eq!(lane.phase(), Phase::Faulted);
        assert_eq!(
            lane.receive(BOOT, Event::Started(STARTED)),
            Err(Error::WrongEvent)
        );
        assert_eq!(
            lane.prepare(Command::Delete(TARGET), &mut buffer),
            Err(Error::WrongPhase)
        );
    }
    Ok(())
}

#[test]
fn monitor_stop_before_down_and_refresh_up() -> Result<(), Error> {
    let mut lane = Lane::new(TARGET);
    let mut buffer = [0; 248];
    let create = lane.prepare(Command::Create(CREATE), &mut buffer)?;
    lane.publish(create.ticket)?;
    let start = lane.prepare(Command::Start(START), &mut buffer)?;
    lane.publish(start.ticket)?;
    lane.receive(BOOT, Event::Started(STARTED))?;
    install_beacon(&mut lane, &mut buffer)?;
    for _ in 0..2 {
        let up = lane.prepare(Command::Up(UP), &mut buffer)?;
        lane.publish(up.ticket)?;
    }
    let stop = lane.prepare(Command::Stop(TARGET), &mut buffer)?;
    lane.publish(stop.ticket)?;
    lane.receive(BOOT, Event::Stopped(TARGET.vdev))?;
    assert_eq!(lane.phase(), Phase::StoppedUp);
    assert_eq!(
        lane.prepare(Command::Delete(TARGET), &mut buffer),
        Err(Error::WrongPhase)
    );
    let down = lane.prepare(Command::Down(TARGET), &mut buffer)?;
    lane.publish(down.ticket)?;
    assert_eq!(lane.phase(), Phase::Created);
    Ok(())
}

#[test]
fn acknowledged_start_profile_is_not_a_prepared_or_published_intent() -> Result<(), Error> {
    let mut lane = Lane::new(TARGET);
    let mut buffer = [0; 248];
    let create = lane.prepare(Command::Create(CREATE), &mut buffer)?;
    lane.publish(create.ticket)?;
    let first = lane.prepare(Command::Start(START), &mut buffer)?;
    assert_eq!(lane.started(), None);
    lane.cancel(first.ticket)?;
    assert_eq!(lane.started(), None);
    let first = lane.prepare(Command::Start(START), &mut buffer)?;
    lane.publish(first.ticket)?;
    assert_eq!(lane.started(), None);
    lane.receive(BOOT, Event::Started(STARTED))?;
    assert_eq!(lane.started(), Some(START.profile()));
    install_beacon(&mut lane, &mut buffer)?;
    let up = lane.prepare(Command::Up(UP), &mut buffer)?;
    lane.publish(up.ticket)?;
    let changed = Start {
        channel: Channel {
            primary_mhz: 5180,
            center_mhz: 5210,
            mode: 18,
            ..START.channel
        },
        streams: Streams { tx: 1, rx: 1 },
        punct_bitmap: u32::MAX,
        kind: StartKind::Restart,
        ..START
    };
    let restart = lane.prepare(Command::Start(changed), &mut buffer)?;
    assert_eq!(lane.started(), Some(START.profile()));
    lane.cancel(restart.ticket)?;
    assert_eq!(lane.started(), Some(START.profile()));
    let restart = lane.prepare(Command::Start(changed), &mut buffer)?;
    lane.publish(restart.ticket)?;
    assert_eq!(lane.started(), Some(START.profile()));
    assert_eq!(
        lane.receive(BOOT, Event::Started(STARTED)),
        Err(Error::WrongEvent)
    );
    lane.receive(
        BOOT,
        Event::Started(Started {
            restart: true,
            ..STARTED
        }),
    )?;
    assert_eq!(lane.started(), Some(changed.profile()));
    let stop = lane.prepare(Command::Stop(TARGET), &mut buffer)?;
    lane.publish(stop.ticket)?;
    assert_eq!(lane.started(), Some(changed.profile()));
    lane.receive(BOOT, Event::Stopped(TARGET.vdev))?;
    assert_eq!(lane.started(), None);
    let down = lane.prepare(Command::Down(TARGET), &mut buffer)?;
    lane.publish(down.ticket)?;
    let start = lane.prepare(Command::Start(START), &mut buffer)?;
    lane.publish(start.ticket)?;
    lane.timeout(start.ticket)?;
    assert_eq!(lane.started(), None);
    assert_eq!(lane.phase(), Phase::Faulted);
    Ok(())
}

#[test]
fn off_air_reset_requires_the_exact_idle_published_create() -> Result<(), Error> {
    let mut lane = Lane::new(TARGET);
    let mut buffer = [0; 248];
    let create = Command::Create(Create {
        mld: None,
        ..CREATE
    });
    let pending = lane.prepare(create, &mut buffer)?;
    assert!(!lane.snapshot().recovery_test_ready(TARGET));
    lane.cancel(pending.ticket)?;
    assert!(!lane.snapshot().recovery_test_ready(TARGET));
    let pending = lane.prepare(create, &mut buffer)?;
    lane.publish(pending.ticket)?;
    assert!(lane.snapshot().recovery_test_ready(TARGET));
    assert!(
        !lane
            .snapshot()
            .recovery_test_ready(VifTarget { vdev: 8, ..TARGET })
    );
    let start = lane.prepare(Command::Start(START), &mut buffer)?;
    assert!(!lane.snapshot().recovery_test_ready(TARGET));
    lane.cancel(start.ticket)?;
    assert!(lane.snapshot().recovery_test_ready(TARGET));
    Ok(())
}
