// SPDX-License-Identifier: GPL-2.0-only
use core::{
    fmt::Debug,
    num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize},
};
use wireless_ieee80211::{
    block_ack::{AddRequest, Encoding, Parameters},
    frame::{DataHeader, Frame, FrameControl},
    msdu::RFC1042,
    qos::{QosControl, Tid},
    scatter::Span,
    sequence::SequenceControl,
};
use wireless_mac80211::{
    reorder::{Event, Slot},
    rx_ba::{self, AggregationMode, Capabilities, Decision},
    rx_data::{self, AggregateFormat, Cleartext, DeliveryFrame, Role},
    rx_fragments::{self, PacketNumber, Stored},
    rx_security::{self, Algorithm, Identity, Install, KeyTables, Keys, Outcome, Scope, Traffic},
};
use wireless_mt7925::{
    mac_rx::{self, Metadata},
    rx_admission::{
        self, Admitted, Assembly, Binding, DataPolicy, Error, Input, Limits, Link, Offload, Part,
        Policy, Progress, TkipMic,
    },
    rx_dispatch::{self, Software},
    rx_normalize::{Context, Format, Plan},
    session::Epoch,
    status::Station,
};

const LOCAL: [u8; 6] = [2, 1, 2, 3, 4, 5];
const PEER: [u8; 6] = [4, 6, 7, 8, 9, 10];
const SOURCE: [u8; 6] = [6, 11, 12, 13, 14, 15];
const GROUP: [u8; 6] = [1, 0, 0x5e, 1, 2, 3];
const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const LINK: Link = Link {
    interface_wlan: 19,
    station: Station {
        epoch: EPOCH,
        wlan: 3,
        incarnation: NonZeroU64::MIN,
    },
    peer: NonZeroU64::MIN,
    id: 0,
    lifetime: NonZeroU64::MIN.saturating_add(100),
    revision: NonZeroU64::MIN,
    addresses: Context {
        local: LOCAL,
        peer: PEER,
        bssid: PEER,
    },
};
const POLICY: Policy = Policy {
    role: Role::Station,
    four_address: false,
    direct_link_peer: false,
    admission: wireless_mac80211::mlme::Admission::Data,
    protocol: 0x888e,
    cleartext: Cleartext::Allowed,
    offload: Offload {
        translation: true,
        tkip: TkipMic::Unverified,
    },
};
const fn stamped(policy: Policy) -> DataPolicy {
    DataPolicy::new(policy, NonZeroU64::MIN)
}
const SCOPE: Scope = Scope::Pairwise { peer: LINK.peer };

fn check<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn pn(value: u64) -> Result<PacketNumber, String> {
    PacketNumber::new(value).ok_or_else(|| "packet number".to_owned())
}

fn install(keys: &mut Keys<Vec<u8>>, algorithm: Algorithm, index: u8) -> Result<Identity, String> {
    let mut material = Some(vec![0x35; algorithm.key_bytes()]);
    let mut retired = None;
    let Install::Program(operation) =
        check(keys.stage(index, algorithm, None, &mut material, &mut retired))?
    else {
        return Err("not a new key".into());
    };
    check(keys.finish_install(operation, Outcome::Accepted))?;
    Ok(operation.identity())
}

fn llc(protocol: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = RFC1042.to_vec();
    bytes.extend(protocol.to_be_bytes());
    bytes.extend(body);
    bytes
}

fn ethernet(destination: [u8; 6], source: [u8; 6], protocol: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = destination.to_vec();
    bytes.extend(source);
    bytes.extend(protocol.to_be_bytes());
    bytes.extend(body);
    bytes
}

fn subframe(
    destination: [u8; 6],
    source: [u8; 6],
    protocol: u16,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let bytes = llc(protocol, body);
    Ok(ethernet(
        destination,
        source,
        check(u16::try_from(bytes.len()))?,
        &bytes,
    ))
}

#[derive(Clone, Copy)]
struct Spec {
    control: u16,
    sequence: u16,
    qos: u16,
    cipher: u8,
    key: u8,
    number: u64,
    aggregate: u32,
    receiver: [u8; 6],
    translated: bool,
}

impl Spec {
    const fn native(sequence: u16, number: u64) -> Self {
        Self {
            control: 0x4288,
            sequence: sequence << 4,
            qos: 3,
            cipher: 4,
            key: 0,
            number,
            aggregate: 0,
            receiver: LOCAL,
            translated: false,
        }
    }

    fn header(self) -> Result<Vec<u8>, String> {
        let control = FrameControl::from_wire(self.control.to_le_bytes());
        let mut bytes = [0; 36];
        let length = check(
            DataHeader {
                control,
                duration: 0,
                receiver: self.receiver,
                transmitter: PEER,
                third: SOURCE,
                fourth: control.four_address().then_some(SOURCE),
                sequence: SequenceControl::from_wire(self.sequence.to_le_bytes()),
                qos: control
                    .qos_data()
                    .then_some(QosControl::from_wire(self.qos.to_le_bytes())),
                ht: (control.qos_data() && control.order()).then_some(0),
            }
            .encode(&mut bytes),
        )?;
        Ok(bytes[..length].to_vec())
    }

    fn packet(self, body: &[u8]) -> Result<Packet, String> {
        let group = u32::from(self.cipher != 0) | if self.translated { 8 } else { 0 };
        let fragmented = self.sequence & 15 != 0 || self.control & (1 << 10) != 0;
        let flags = (u32::from(self.translated) << 7)
            | (u32::from(self.cipher) << 16)
            | (u32::from(fragmented) << 27);
        let mut raw = [
            2_u32 << 27,
            group << 16 | u32::from(LINK.station.wlan) | (u32::from(self.key) << 21),
            flags,
            (36 << 8) | (u32::from(self.receiver[0] & 1 == 0) << 16) | (3 << 26),
            self.aggregate,
            0,
            0,
            0,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
        if self.translated {
            raw.extend(
                [
                    u32::from(self.control),
                    0,
                    u32::from(self.sequence) | (u32::from(self.qos) << 16),
                    0,
                ]
                .into_iter()
                .flat_map(u32::to_le_bytes),
            );
        }
        if self.cipher != 0 {
            raw.extend(&self.number.to_le_bytes()[..6]);
            raw.extend([0; 10]);
        }
        if !self.translated {
            raw.extend(self.header()?);
            if self.aggregate != 0 {
                raw.extend([0xde, 0xad]);
            }
        }
        raw.extend(body);
        let metadata = check(mac_rx::parse(raw.chunks(7)))?;
        let plan = check(Plan::build(&metadata, raw.chunks(7), Some(LINK.addresses)))?;
        let bytes = check(plan.chunks(raw.chunks(7)))?
            .flatten()
            .copied()
            .collect();
        Ok(Packet {
            metadata,
            format: plan.format(),
            bytes,
        })
    }
}

struct Packet {
    metadata: Metadata,
    format: Format,
    bytes: Vec<u8>,
}
impl Packet {
    fn input(&self) -> Input<'_> {
        Input {
            metadata: &self.metadata,
            format: self.format,
            bytes: Span::linear(&self.bytes),
            first_info: 0,
        }
    }

    fn part<'a, K>(
        &'a self,
        link: Link,
        policy: DataPolicy,
        keys: &KeyTables<'_, K>,
    ) -> Result<Part<'a>, String> {
        let input = self.input();
        let binding = check(rx_admission::capture(
            link.station.epoch,
            link,
            input,
            policy,
            keys,
        ))?;
        Ok(Part { binding, input })
    }
}

const fn table(keys: &mut Keys<Vec<u8>>) -> KeyTables<'_, Vec<u8>> {
    KeyTables {
        pairwise: Some(keys),
        group: None,
    }
}

fn traffic() -> Result<Traffic, String> {
    Ok(Traffic::Qos(Tid::new(3).ok_or("TID")?))
}

fn floor(
    tables: &KeyTables<'_, Vec<u8>>,
    identity: Identity,
) -> Result<Option<PacketNumber>, String> {
    check(check(tables.get(identity.scope))?.floor(identity, traffic()?))
}

fn payload(delivery: &mut Option<rx_data::Delivery<'_>>, protocol: u16) -> Result<Vec<u8>, String> {
    let delivery = delivery.as_mut().ok_or("missing delivery")?;
    let DeliveryFrame::Ethernet(frame) = check(delivery.next().ok_or("no frame")?)? else {
        return Err("not Ethernet".into());
    };
    assert_eq!(frame.header.protocol, protocol);
    assert!(delivery.next().is_none());
    Ok(frame.payload.chunks().flatten().copied().collect())
}

fn agreement() -> Result<rx_ba::Agreement, String> {
    let request = AddRequest {
        encoding: Encoding::Normal,
        dialog_token: 7,
        parameters: Parameters::from_wire(((8_u16 << 6) | (3 << 2) | 3).to_le_bytes()),
        timeout_tu: 200,
        start: SequenceControl::from_wire([0x10, 0]),
        elements: &[],
    };
    let capabilities = Capabilities {
        mode: Some(AggregationMode::He),
        max_window: NonZeroU16::new(8).ok_or("window")?,
        admit: true,
        delayed_policy: false,
        encoding: Encoding::Normal,
        receive_amsdu: true,
    };
    match check(rx_ba::negotiate(request, capabilities, None))? {
        Decision::Install(agreement) => Ok(agreement),
        _ => Err("not a new agreement".into()),
    }
}

#[derive(Debug)]
struct Ordered<'a>(Part<'a>);
impl rx_dispatch::Mpdu for Ordered<'_> {
    fn binding(&self) -> Binding {
        self.0.binding
    }
}

#[test]
fn station_wide_reorder_precedes_replay_and_rejects_stale_link_and_key() -> Result<(), String> {
    let policy = stamped(POLICY);
    let mut keys = Keys::new(SCOPE, false);
    let identity = install(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut tables = table(&mut keys);
    let a = Spec::native(1, 1).packet(&llc(0x0800, b"a"))?;
    let b = Spec::native(2, 2).packet(&llc(0x0800, b"b"))?;
    let a = a.part(LINK, policy, &tables)?;
    // A second link has a distinct WCID incarnation, but shares pairwise replay
    // and the Block Ack window. Use the same on-wire addresses for this fixture.
    let mut second = LINK;
    second.station.incarnation = NonZeroU64::new(2).ok_or("WCID incarnation")?;
    second.lifetime = LINK.lifetime.saturating_add(1);
    second.id = 1;
    let b = b.part(second, policy, &tables)?;
    assert_eq!(a.binding.block_ack_domain(), b.binding.block_ack_domain());
    assert_eq!(floor(&tables, identity)?, Some(pn(0)?));
    let slots = (0..8).map(|_| Slot::empty()).collect::<Vec<_>>();
    let mut lane = check(Software::new(
        LINK.peer,
        agreement()?,
        slots,
        NonZeroU32::new(1000).ok_or("clock")?,
        0,
    ))?;
    let mut events = Vec::new();
    check(lane.receive(Ordered(a), LINK, policy, &tables, 1, |event| {
        events.push(event);
    }))?;
    // Deliver first to activate the negotiated window, then observe reorder
    // across a gap on two links (sequence 4 before sequence 3).
    let c = Spec::native(3, 3).packet(&llc(0x0800, b"c"))?;
    let d = Spec::native(4, 4).packet(&llc(0x0800, b"d"))?;
    let c = c.part(LINK, policy, &tables)?;
    let d = d.part(second, policy, &tables)?;
    check(
        lane.receive(Ordered(b), second, policy, &tables, 2, |event| {
            events.push(event);
        }),
    )?;
    check(
        lane.receive(Ordered(d), second, policy, &tables, 3, |event| {
            events.push(event);
        }),
    )?;
    assert_eq!(events.len(), 2);
    assert!(lane.reorder_deadline().is_some());
    let deadline = lane.inactivity_deadline();
    let rejected = lane
        .receive(Ordered(c), second, policy, &tables, 4, |event| {
            events.push(event);
        })
        .err()
        .ok_or("stale link")?;
    assert_eq!(rejected.reason, rx_dispatch::Error::Admission(Error::Link));
    assert_eq!(lane.inactivity_deadline(), deadline);
    check(
        lane.receive(rejected.owner, LINK, policy, &tables, 5, |event| {
            events.push(event);
        }),
    )?;
    assert_eq!(floor(&tables, identity)?, Some(pn(0)?));
    verify_order(events, policy, &mut tables)?;
    assert_eq!(floor(&tables, identity)?, Some(pn(4)?));
    let keys = tables.pairwise.as_deref_mut().ok_or("table")?;
    let operation = check(keys.reprogram_quiesced(identity))?;
    check(keys.finish_install(operation, Outcome::Accepted))?;
    let rejected = lane
        .receive(Ordered(c), LINK, policy, &tables, 6, |_| {})
        .err()
        .ok_or("stale key")?;
    assert!(matches!(
        rejected.reason,
        rx_dispatch::Error::Admission(Error::Key(_))
    ));
    assert_eq!(rejected.owner.0.binding, c.binding);
    assert_eq!(
        check(tables.get(SCOPE))?
            .floor(identity, traffic()?)
            .map_err(|error| format!("{error:?}"))?,
        Some(pn(4)?)
    );
    let _storage = lane.teardown(|_| {});
    Ok(())
}

fn verify_order(
    events: Vec<Event<Ordered<'_>>>,
    policy: DataPolicy,
    tables: &mut KeyTables<'_, Vec<u8>>,
) -> Result<(), String> {
    let mut order = Vec::new();
    for event in events {
        let Event::Deliver {
            packet: Ordered(part),
            sequence,
            ..
        } = event
        else {
            return Err("unexpected discard".into());
        };
        let mut output = [None];
        let admitted = check(rx_admission::admit(
            &[part],
            part.binding.link(),
            policy,
            AggregateFormat::Plain,
            tables,
            &mut output,
        ))?;
        let Admitted::Protected(proof) = admitted else {
            return Err("open".into());
        };
        assert_eq!(
            proof.range(),
            (
                pn(u64::from(sequence.get()))?,
                pn(u64::from(sequence.get()))?
            )
        );
        order.push(sequence.get());
    }
    assert_eq!(order, [1, 2, 3, 4]);
    Ok(())
}

fn verify_split_assembly(
    first_part: &Part<'_>,
    middle_part: &Part<'_>,
    last_part: &Part<'_>,
    wrong_pn: &Part<'_>,
) -> Result<(), String> {
    let limits = Limits {
        parts: NonZeroU16::new(3).ok_or("parts")?,
        bytes: NonZeroU32::new(1024).ok_or("bytes")?,
    };
    let mut assembly = Assembly::new(limits);
    assert_eq!(
        assembly.push(middle_part.binding),
        Err(rx_admission::AssemblyError::Boundary)
    );
    assert_eq!(check(assembly.push(first_part.binding))?, Progress::Pending);
    assert_eq!(
        check(assembly.push(middle_part.binding))?,
        Progress::Pending
    );
    assert_eq!(
        assembly.push(wrong_pn.binding),
        Err(rx_admission::AssemblyError::Binding)
    );
    assert_eq!(assembly.parts(), 2);
    assert_eq!(check(assembly.push(last_part.binding))?, Progress::Ready);
    assert_eq!(
        assembly.push(last_part.binding),
        Err(rx_admission::AssemblyError::Complete)
    );
    assembly.clear();
    assert_eq!(assembly.parts(), 0);
    Ok(())
}

#[test]
fn split_mpdu_has_one_replay_commit_and_no_partial_output() -> Result<(), String> {
    let mut keys = Keys::new(SCOPE, false);
    let identity = install(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut tables = table(&mut keys);
    let spec = Spec {
        qos: 0x83,
        ..Spec::native(11, 7)
    };
    let first = Spec {
        aggregate: 3,
        ..spec
    }
    .packet(&subframe(LOCAL, SOURCE, 0x0800, b"first")?)?;
    let middle = Spec {
        aggregate: 2,
        ..spec
    }
    .packet(&subframe(LOCAL, SOURCE, 0x86dd, b"middle")?)?;
    let last = Spec {
        aggregate: 1,
        ..spec
    }
    .packet(&subframe(LOCAL, SOURCE, 0x888e, b"last")?)?;
    let bad_pn = Spec {
        aggregate: 1,
        number: 8,
        ..spec
    }
    .packet(&subframe(LOCAL, SOURCE, 0x888e, b"last")?)?;
    let malformed = Spec {
        aggregate: 1,
        ..spec
    }
    .packet(&[0; 12])?;
    let first_part = first.part(LINK, stamped(POLICY), &tables)?;
    let middle_part = middle.part(LINK, stamped(POLICY), &tables)?;
    let last_part = last.part(LINK, stamped(POLICY), &tables)?;
    let wrong_pn = bad_pn.part(LINK, stamped(POLICY), &tables)?;
    let broken_part = malformed.part(LINK, stamped(POLICY), &tables)?;
    verify_split_assembly(&first_part, &middle_part, &last_part, &wrong_pn)?;
    let mut out = [None, None, None];
    for parts in [
        [first_part, middle_part, wrong_pn],
        [first_part, middle_part, broken_part],
    ] {
        assert!(
            rx_admission::admit(
                &parts,
                LINK,
                stamped(POLICY),
                AggregateFormat::Plain,
                &mut tables,
                &mut out
            )
            .is_err()
        );
        assert!(out.iter().all(Option::is_none));
        assert_eq!(floor(&tables, identity)?, Some(pn(0)?));
    }
    assert!(
        rx_admission::admit(
            &[first_part],
            LINK,
            stamped(POLICY),
            AggregateFormat::Plain,
            &mut tables,
            &mut [None]
        )
        .is_err()
    );
    let Admitted::Protected(proof) = check(rx_admission::admit(
        &[first_part, middle_part, last_part],
        LINK,
        stamped(POLICY),
        AggregateFormat::Plain,
        &mut tables,
        &mut out,
    ))?
    else {
        return Err("open".into());
    };
    assert_eq!(proof.range(), (pn(7)?, pn(7)?));
    assert_eq!(payload(&mut out[0], 0x0800)?, b"first");
    assert_eq!(payload(&mut out[1], 0x86dd)?, b"middle");
    assert_eq!(payload(&mut out[2], 0x888e)?, b"last");
    assert_eq!(floor(&tables, identity)?, Some(pn(7)?));
    let mut out = [None, None, None];
    assert!(matches!(
        rx_admission::admit(
            &[first_part, middle_part, last_part],
            LINK,
            stamped(POLICY),
            AggregateFormat::Plain,
            &mut tables,
            &mut out
        ),
        Err(Error::Key(rx_security::Error::Replay))
    ));
    assert!(out.iter().all(Option::is_none));
    Ok(())
}

#[test]
fn protected_interface_wcid_receives_only_group_data_and_checks_the_gtk_floor() -> Result<(), String>
{
    let mut group = Keys::new(
        Scope::Group {
            peer: LINK.peer,
            link: LINK.lifetime,
        },
        true,
    );
    let gtk = install(&mut group, Algorithm::Ccmp128, 1)?;
    let mut tables = KeyTables {
        pairwise: None,
        group: Some(&mut group),
    };
    for (number, receiver, classification) in [(1, [0xff; 6], 2), (2, GROUP, 3)] {
        let mut packet = Spec {
            receiver,
            key: 1,
            translated: true,
            ..Spec::native(1, number)
        }
        .packet(&ethernet(receiver, SOURCE, 0x0800, b"group"))?;
        packet.metadata.wlan = LINK.interface_wlan;
        packet.metadata.address_type = classification;
        let part = packet.part(LINK, stamped(POLICY), &tables)?;
        assert_eq!(part.binding.link(), LINK);
        let mut out = [None];
        let _admitted = check(rx_admission::admit(
            &[part],
            LINK,
            stamped(POLICY),
            AggregateFormat::Plain,
            &mut tables,
            &mut out,
        ))?;
        assert_eq!(payload(&mut out[0], 0x0800)?, b"group");
        assert_eq!(floor(&tables, gtk)?, Some(pn(number)?));
        let mut out = [None];
        assert!(matches!(
            rx_admission::admit(
                &[part],
                LINK,
                stamped(POLICY),
                AggregateFormat::Plain,
                &mut tables,
                &mut out,
            ),
            Err(Error::Key(rx_security::Error::Replay))
        ));
        assert!(out[0].is_none());
        let other = Link {
            interface_wlan: 18,
            ..LINK
        };
        assert!(packet.part(other, stamped(POLICY), &tables).is_err());
        packet.metadata.address_type = 1;
        assert!(packet.part(LINK, stamped(POLICY), &tables).is_err());
        packet.metadata.address_type = classification;
        packet.metadata.security.decrypted = false;
        assert!(packet.part(LINK, stamped(POLICY), &tables).is_err());
    }
    Ok(())
}

#[test]
fn translated_frame_roles_port_and_group_key_scope() -> Result<(), String> {
    let mut pairwise = Keys::new(SCOPE, false);
    let pairwise_id = install(&mut pairwise, Algorithm::Ccmp128, 0)?;
    let group_scope = Scope::Group {
        peer: LINK.peer,
        link: LINK.lifetime,
    };
    let mut group = Keys::new(group_scope, true);
    let group_id = install(&mut group, Algorithm::Ccmp128, 1)?;
    let mut tables = KeyTables {
        pairwise: Some(&mut pairwise),
        group: Some(&mut group),
    };
    let spec = Spec {
        translated: true,
        ..Spec::native(1, 1)
    };
    let ip = spec.packet(&ethernet(LOCAL, SOURCE, 0x0800, b"ip"))?;
    let blocked = Policy {
        admission: wireless_mac80211::mlme::Admission::ControlPort,
        protocol: 0x888e,
        ..POLICY
    };
    let part = ip.part(LINK, stamped(blocked), &tables)?;
    assert!(part.checksum_verified(0x0800));
    assert!(!part.checksum_verified(0x888e));
    assert_eq!(
        part.binding
            .key_epoch()
            .map(rx_security::KeyEpoch::identity),
        Some(pairwise_id)
    );
    let mut out = [None];
    let Admitted::Protected(_) = check(rx_admission::admit(
        &[part],
        LINK,
        stamped(blocked),
        AggregateFormat::Plain,
        &mut tables,
        &mut out,
    ))?
    else {
        return Err("open".into());
    };
    assert!(out[0].is_none());
    assert_eq!(floor(&tables, pairwise_id)?, Some(pn(1)?));
    let eapol = Spec { number: 2, ..spec }.packet(&ethernet(LOCAL, SOURCE, 0x888e, b"eapol"))?;
    let part = eapol.part(LINK, stamped(blocked), &tables)?;
    let _admitted = check(rx_admission::admit(
        &[part],
        LINK,
        stamped(blocked),
        AggregateFormat::Plain,
        &mut tables,
        &mut out,
    ))?;
    assert_eq!(payload(&mut out[0], 0x888e)?, b"eapol");
    let group = Spec {
        receiver: GROUP,
        key: 1,
        number: 1,
        ..spec
    }
    .packet(&ethernet(GROUP, SOURCE, 0x0800, b"group"))?;
    let part = group.part(LINK, stamped(POLICY), &tables)?;
    assert_eq!(
        part.binding
            .key_epoch()
            .map(rx_security::KeyEpoch::identity),
        Some(group_id)
    );
    assert_eq!(part.binding.block_ack_domain(), None);
    let mut out = [None];
    let _admitted = check(rx_admission::admit(
        &[part],
        LINK,
        stamped(POLICY),
        AggregateFormat::Plain,
        &mut tables,
        &mut out,
    ))?;
    assert_eq!(payload(&mut out[0], 0x0800)?, b"group");
    assert_eq!(floor(&tables, group_id)?, Some(pn(1)?));
    assert_eq!(floor(&tables, pairwise_id)?, Some(pn(2)?));
    reject_translated_wrong_destination(spec, &mut tables, pairwise_id)
}

fn reject_translated_wrong_destination(
    spec: Spec,
    tables: &mut KeyTables<'_, Vec<u8>>,
    pairwise_id: Identity,
) -> Result<(), String> {
    let forged =
        Spec { number: 3, ..spec }.packet(&ethernet(SOURCE, PEER, 0x0800, b"wrong destination"))?;
    let part = forged.part(LINK, stamped(POLICY), tables)?;
    let mut out = [None];
    assert!(matches!(
        rx_admission::admit(
            &[part],
            LINK,
            stamped(POLICY),
            AggregateFormat::Plain,
            tables,
            &mut out
        ),
        Err(Error::Header)
    ));
    assert_eq!(floor(tables, pairwise_id)?, Some(pn(2)?));
    Ok(())
}

#[test]
fn translation_requires_programmed_offload() -> Result<(), String> {
    let packet = Spec {
        translated: true,
        ..Spec::native(1, 1)
    }
    .packet(&ethernet(LOCAL, SOURCE, 0x0800, b"ip"))?;
    let mut keys = Keys::new(SCOPE, false);
    let tables = table(&mut keys);
    let disabled = Policy {
        offload: Offload {
            translation: false,
            ..POLICY.offload
        },
        ..POLICY
    };
    assert_eq!(
        rx_admission::capture(EPOCH, LINK, packet.input(), stamped(disabled), &tables),
        Err(Error::Translation)
    );
    Ok(())
}

#[test]
fn first_fragment_reverse_translation_and_scatter_reassembly_commit_consecutive_pn()
-> Result<(), String> {
    let mut keys = Keys::new(SCOPE, false);
    let identity = install(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut tables = table(&mut keys);
    let spec = Spec::native(12, 21);
    let first = Spec {
        control: spec.control | 0x0400,
        translated: true,
        ..spec
    }
    .packet(&ethernet(LOCAL, SOURCE, 0x0800, b"first "))?;
    let last = Spec {
        sequence: spec.sequence | 1,
        number: 22,
        ..spec
    }
    .packet(b"last")?;
    let bad = Spec {
        sequence: spec.sequence | 1,
        number: 23,
        ..spec
    }
    .packet(b"last")?;
    let a = first.part(LINK, stamped(POLICY), &tables)?;
    let b = last.part(LINK, stamped(POLICY), &tables)?;
    let c = bad.part(LINK, stamped(POLICY), &tables)?;
    assert!(a.binding.fragmented());
    assert!(b.binding.fragmented());
    assert_eq!(a.binding.block_ack_domain(), None);
    let slots: [Option<Stored<Part<'_>>>; rx_fragments::FRAGMENTS] = core::array::from_fn(|_| None);
    let mut set = check(rx_fragments::OwnedSet::new(slots, 1024, NonZeroU64::MIN))?;
    assert_eq!(
        check(set.push(
            0,
            Stored {
                fragment: check(b.binding.fragment(b.input))?,
                owner: b
            }
        ))?,
        rx_fragments::Progress::Pending
    );
    assert_eq!(
        check(set.push(
            0,
            Stored {
                fragment: check(a.binding.fragment(a.input))?,
                owner: a
            }
        ))?,
        rx_fragments::Progress::Complete
    );
    let ordered: Vec<_> = set.fragments().map(|part| part.owner).collect();
    let mut scratch = [&[][..]; 8];
    assert!(matches!(
        rx_admission::admit_fragments(
            &[a, c],
            LINK,
            stamped(POLICY),
            &mut tables,
            1024,
            &mut scratch
        ),
        Err(Error::Fragment(rx_fragments::Error::ReplayMismatch))
    ));
    assert_eq!(floor(&tables, identity)?, Some(pn(0)?));
    let mut scratch = [&[][..]; 8];
    let mut admitted = check(rx_admission::admit_fragments(
        &ordered,
        LINK,
        stamped(POLICY),
        &mut tables,
        1024,
        &mut scratch,
    ))?;
    let Admitted::Protected(proof) = admitted.admitted else {
        return Err("open".into());
    };
    assert_eq!(proof.range(), (pn(21)?, pn(22)?));
    assert_eq!(payload(&mut admitted.delivery, 0x0800)?, b"first last");
    assert_eq!(floor(&tables, identity)?, Some(pn(22)?));
    Ok(())
}

#[test]
fn retained_tkip_michael_is_verified_before_replay() -> Result<(), String> {
    let mut keys = Keys::new(SCOPE, false);
    let identity = install(&mut keys, Algorithm::Tkip, 0)?;
    let mut tables = table(&mut keys);
    let spec = Spec {
        cipher: 2,
        ..Spec::native(7, 15)
    };
    let native = spec.header()?;
    let header = check(Frame::parse(&native))?;
    let mut body = llc(0x0800, b"authenticated body");
    let mic = check(rx_fragments::raw::michael_mic(
        [0x35; 8],
        header,
        Span::linear(&body),
    ))?;
    body.extend(mic);
    let policy = Policy {
        offload: Offload {
            tkip: TkipMic::Retained,
            ..POLICY.offload
        },
        ..POLICY
    };
    let mut corrupted = body.clone();
    corrupted[8] ^= 1;
    let wrong = spec.packet(&corrupted)?;
    let wrong = wrong.part(LINK, stamped(policy), &tables)?;
    let mut out = [None];
    let result = rx_admission::admit(
        &[wrong],
        LINK,
        stamped(policy),
        AggregateFormat::Plain,
        &mut tables,
        &mut out,
    );
    assert!(matches!(result, Err(Error::MichaelFailure(_))));
    assert!(out[0].is_none());
    assert_eq!(floor(&tables, identity)?, None);
    let good = spec.packet(&body)?;
    let good = good.part(LINK, stamped(policy), &tables)?;
    assert!(matches!(
        rx_admission::admit(
            &[good],
            LINK,
            stamped(POLICY),
            AggregateFormat::Plain,
            &mut tables,
            &mut out
        ),
        Err(Error::Changed)
    ));
    let _admitted = check(rx_admission::admit(
        &[good],
        LINK,
        stamped(policy),
        AggregateFormat::Plain,
        &mut tables,
        &mut out,
    ))?;
    assert_eq!(payload(&mut out[0], 0x0800)?, b"authenticated body");
    assert_eq!(floor(&tables, identity)?, Some(pn(15)?));
    Ok(())
}

#[test]
fn detached_normalized_owners_survive_ring_reuse() -> Result<(), String> {
    use wireless_mt7925::{descriptor::RxCompletion, rx, rx_normalize};
    let spec = Spec::native(1, 1);
    let header = spec.header()?;
    let data = llc(0x0800, b"detached original owners");
    let mut raw = [
        2_u32 << 27,
        u32::from(LINK.station.wlan) | 1 << 16,
        4 << 16,
        36 << 8 | 1 << 16,
        0,
        0,
        0,
        0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect::<Vec<_>>();
    raw.extend([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    raw.extend(&header);
    raw.extend(&data);
    let mut ring = check(rx::Assembler::new(
        [None, None, None, None],
        NonZeroUsize::new(1024).ok_or("limit")?,
    ))?;
    let ranges = [&raw[..20], &raw[20..48], &raw[48..60], &raw[60..]];
    for (index, bytes) in ranges.into_iter().enumerate() {
        check(ring.push(rx::Fragment {
            owner: bytes,
            completion: RxCompletion {
                len: check(u16::try_from(bytes.len()))?,
                last: index == 3,
                drop: false,
                info: 0,
            },
        }))?;
    }
    let mut frame = ring.take_ready().ok_or("ready")?;
    let frame_normalized = check(rx_normalize::Frame::parse(&mut frame, |_| None))?;
    assert_eq!(frame_normalized.owner_count(), 2);
    let owned = check(frame_normalized.detach([None, None]))?;
    drop(frame);
    assert!(ring.take_ready().is_none());
    let mut scratch = [&[][..]; 2];
    let span = check(owned.span(&mut scratch))?;
    assert_eq!(span.len(), header.len() + data.len());
    assert_eq!(
        span.read::<2>(0).map_err(|error| format!("{error:?}"))?,
        spec.control.to_le_bytes()
    );
    let expected = &raw[48..];
    let mut pos = 0;
    for chunk in span.chunks() {
        assert_eq!(chunk.as_ptr(), expected[pos..].as_ptr());
        pos += chunk.len();
    }
    assert_eq!(pos, expected.len());
    Ok(())
}

type PeerKey = Box<Keys<Vec<u8>>>;
type PeerLane<'a> = rx_dispatch::peer::Lane<Ordered<'a>, Vec<Slot<Ordered<'a>>>>;
type NativePeer<'a> = rx_dispatch::peer::Peer<
    PeerKey,
    Vec<Option<rx_dispatch::peer::LinkState<PeerKey>>>,
    Vec<PeerLane<'a>>,
>;

fn peer_owner<'a>(peer: NonZeroU64, pairwise: PeerKey) -> Result<NativePeer<'a>, String> {
    use rx_dispatch::peer::{LANES, LINKS, Lane, Peer};
    check(Peer::new(
        EPOCH,
        peer,
        pairwise,
        (0..LINKS).map(|_| None).collect(),
        (0..LANES).map(|_| Lane::Vacant).collect(),
    ))
}

fn attach(peer: &mut NativePeer<'_>, link: Link) -> Result<Link, String> {
    check(peer.attach(
        link,
        POLICY,
        Box::new(Keys::new(
            Scope::Group {
                peer: link.peer,
                link: link.lifetime,
            },
            true,
        )),
    ))?;
    check(peer.open(link.station))
}

fn second_link() -> Result<Link, String> {
    let mut second = LINK;
    second.station.wlan += 1;
    second.station.incarnation = NonZeroU64::new(2).ok_or("WCID incarnation")?;
    second.lifetime = LINK.lifetime.saturating_add(1);
    second.id = 1;
    Ok(second)
}

fn capture_for<'a>(
    owner: &mut NativePeer<'a>,
    packet: &'a Packet,
    station: Station,
) -> Result<Ordered<'a>, String> {
    owner
        .with_link(station, |link, policy, keys| {
            packet.part(link, policy, keys).map(Ordered)
        })
        .ok_or("link not admitted")?
}

fn lane<'a>(
    peer: NonZeroU64,
    agreement: rx_ba::Agreement,
    now: u64,
) -> Result<Software<Ordered<'a>, Vec<Slot<Ordered<'a>>>>, String> {
    check(Software::new(
        peer,
        agreement,
        (0..agreement.window().get())
            .map(|_| Slot::empty())
            .collect(),
        NonZeroU32::new(1000).ok_or("clock")?,
        now,
    ))
}

#[derive(Default)]
struct Releases {
    delivered: Vec<u16>,
    rejected: Vec<(u16, rx_dispatch::Error)>,
    discarded: Vec<u16>,
    inactive: Vec<rx_dispatch::peer::LaneTicket>,
    errors: Vec<Error>,
}

impl Releases {
    fn emit(&mut self, event: rx_dispatch::peer::Released<'_, Vec<u8>, Ordered<'_>>) {
        use rx_dispatch::peer::Released;
        match event {
            Released::Ready {
                packet: Ordered(part),
                link,
                policy,
                mut tables,
            } => {
                let mut output = [None];
                match rx_admission::admit(
                    &[part],
                    link,
                    policy,
                    AggregateFormat::Plain,
                    &mut tables,
                    &mut output,
                ) {
                    Ok(_) => self.delivered.push(part.binding.sequence().get()),
                    Err(error) => self.errors.push(error),
                }
            }
            Released::Rejected(rejected) => self
                .rejected
                .push((rejected.owner.0.binding.sequence().get(), rejected.reason)),
            Released::Discarded { packet, .. } => {
                self.discarded.push(packet.0.binding.sequence().get());
            }
            Released::Inactive { ticket, .. } => {
                if let Ok(ticket) = ticket {
                    self.inactive.push(ticket);
                }
            }
        }
    }
}

#[test]
fn live_peer_orders_two_links_and_revalidates_each_released_revision() -> Result<(), String> {
    let mut packets = (1..=7)
        .map(|n| Spec::native(n, u64::from(n)).packet(&llc(0x0800, b"data")))
        .collect::<Result<Vec<_>, _>>()?;
    let second = second_link()?;
    for index in [2, 3, 5] {
        packets[index].metadata.wlan = second.station.wlan;
    }
    let mut keys = Box::new(Keys::new(SCOPE, false));
    let identity = install(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut owner = peer_owner(LINK.peer, keys)?;
    let first = attach(&mut owner, LINK)?;
    let old_second = attach(&mut owner, second)?;
    let ba = agreement()?;
    let ticket = check(owner.close_lane(ba.tid(), drop))?;
    check(owner.install_lane(ticket, lane(first.peer, ba, 0)?, 0))?;
    let mut releases = Releases::default();

    let first_frame = capture_for(&mut owner, &packets[0], first.station)?;
    owner.receive(first_frame, 1, |_| true, |event| releases.emit(event));
    let stale_frame = capture_for(&mut owner, &packets[2], second.station)?;
    owner.receive(stale_frame, 2, |_| true, |event| releases.emit(event));
    assert_eq!(releases.delivered, [1]);
    assert!(owner.reorder_deadline().is_some());
    check(owner.close(second.station))?;
    assert!(owner.with_link(second.station, |_, _, _| ()).is_none());
    let reopened = check(owner.open(second.station))?;
    assert_ne!(old_second.revision, reopened.revision);
    let second_frame = capture_for(&mut owner, &packets[1], first.station)?;
    owner.receive(second_frame, 3, |_| true, |event| releases.emit(event));
    assert_eq!(releases.delivered, [1, 2]);
    assert_eq!(
        releases.rejected,
        [(3, rx_dispatch::Error::Admission(Error::Link))]
    );

    let fourth_frame = capture_for(&mut owner, &packets[3], second.station)?;
    owner.receive(fourth_frame, 4, |_| true, |event| releases.emit(event));
    assert_eq!(releases.delivered, [1, 2, 4]);
    let sixth_frame = capture_for(&mut owner, &packets[5], second.station)?;
    owner.receive(sixth_frame, 5, |_| true, |event| releases.emit(event));
    let deadline = owner.reorder_deadline().ok_or("missing gap deadline")?;
    owner.expire(deadline, |_| true, |event| releases.emit(event));
    assert_eq!(releases.delivered, [1, 2, 4, 6]);
    assert_eq!(
        owner
            .with_link(first.station, |_, _, tables| floor(tables, identity))
            .ok_or("first link")??,
        Some(pn(6)?)
    );
    assert_eq!(
        owner
            .with_link(second.station, |_, _, tables| floor(tables, identity))
            .ok_or("second link")??,
        Some(pn(6)?)
    );

    let inactive = owner
        .inactivity_deadline()
        .ok_or("missing inactivity deadline")?;
    owner.expire(inactive, |_| true, |event| releases.emit(event));
    assert_eq!(releases.inactive.len(), 1);
    let expired = releases.inactive[0];
    assert_eq!(owner.pending_lane(ba.tid()), Some(expired));
    let seventh_frame = capture_for(&mut owner, &packets[6], first.station)?;
    owner.receive(
        seventh_frame,
        inactive + 1,
        |_| true,
        |event| releases.emit(event),
    );
    assert_eq!(
        releases.rejected.last(),
        Some(&(7, rx_dispatch::Error::Closed))
    );
    assert!(owner.disable_lane(ticket).is_err());
    check(owner.disable_lane(expired))?;
    assert_eq!(owner.retired_lane(ba.tid()), Some(expired));
    let seventh_frame = capture_for(&mut owner, &packets[6], first.station)?;
    owner.receive(
        seventh_frame,
        inactive + 2,
        |_| true,
        |event| releases.emit(event),
    );
    assert_eq!(releases.delivered, [1, 2, 4, 6, 7]);
    assert_eq!(releases.errors, []);
    assert_eq!(releases.discarded, []);
    // The original timeout response is no longer authorized after a new
    // agreement, even when the parameters are identical.
    let next = check(owner.close_lane(ba.tid(), drop))?;
    assert_eq!(owner.retired_lane(ba.tid()), None);
    check(owner.install_lane(next, lane(first.peer, ba, inactive + 3)?, inactive + 3))?;
    assert_eq!(owner.active_agreement(ba.tid()), Some((next, ba)));
    assert_ne!(next, expired);
    Ok(())
}

#[test]
fn key_checkout_preserves_scope_and_blocks_only_the_affected_links() -> Result<(), String> {
    let mut keys = Box::new(Keys::new(SCOPE, false));
    let identity = install(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut owner = peer_owner(LINK.peer, keys)?;
    let first = attach(&mut owner, LINK)?;
    let second = attach(&mut owner, second_link()?)?;
    assert!(owner.take_key(SCOPE).is_err());
    check(owner.close(second.station))?;
    let group = Scope::Group {
        peer: second.peer,
        link: second.lifetime,
    };
    let mut lease = check(owner.take_key(group))?;
    assert_eq!(lease.scope(), group);
    assert!(owner.open(second.station).is_err());
    assert!(owner.detach(second.station).is_err());
    assert!(!owner.keys_returned());
    assert!(owner.with_link(first.station, |_, _, _| ()).is_some());
    assert!(owner.take_key(SCOPE).is_err());
    let group_identity = install(lease.keys(), Algorithm::Ccmp128, 1)?;
    check(owner.restore_key(lease))?;
    let live_second = check(owner.open(second.station))?;
    assert_ne!(live_second.revision, second.revision);
    assert_eq!(
        owner.with_link(second.station, |_, _, tables| tables
            .get(group)
            .ok()
            .and_then(|keys| keys.live(1))),
        Some(Some(group_identity))
    );
    assert_eq!(
        owner.with_link(first.station, |_, _, tables| tables.get(group).is_err()),
        Some(true)
    );
    check(owner.close(first.station))?;
    check(owner.close(second.station))?;
    let mut pairwise = check(owner.take_key(SCOPE))?;
    assert_eq!(pairwise.keys::<Vec<u8>>().live(0), Some(identity));
    assert!(owner.open(first.station).is_err());
    assert!(owner.open(second.station).is_err());
    assert!(owner.take_key(group).is_err());
    let other = NonZeroU64::new(99).ok_or("other peer")?;
    let mut unrelated = peer_owner(
        other,
        Box::new(Keys::new(Scope::Pairwise { peer: other }, false)),
    )?;
    let lease = unrelated
        .restore_key(pairwise)
        .err()
        .ok_or("wrong association accepted lease")?;
    check(owner.restore_key(lease))?;
    assert!(owner.keys_returned());
    check(owner.open(first.station))?;
    check(owner.open(second.station))?;
    assert_eq!(
        owner
            .with_link(first.station, |_, _, tables| floor(tables, identity))
            .ok_or("first")??,
        Some(pn(0)?)
    );
    Ok(())
}

#[test]
fn stale_ba_tickets_and_bar_cannot_release_new_association_state() -> Result<(), String> {
    use wireless_ieee80211::block_ack::TidRequest;
    let a = Spec::native(1, 1).packet(&llc(0x0800, b"a"))?;
    let c = Spec::native(3, 3).packet(&llc(0x0800, b"c"))?;
    let mut keys = Box::new(Keys::new(SCOPE, false));
    install(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut owner = peer_owner(LINK.peer, keys)?;
    let link = attach(&mut owner, LINK)?;
    let ba = agreement()?;
    let old = check(owner.close_lane(ba.tid(), drop))?;
    let next = check(owner.close_lane(ba.tid(), drop))?;
    let proposed = lane(link.peer, ba, 0)?;
    let proposed = owner
        .install_lane(old, proposed, 0)
        .err()
        .ok_or("stale ticket accepted")?;
    check(owner.install_lane(next, proposed, 0))?;
    assert_eq!(owner.active_agreement(ba.tid()), Some((next, ba)));
    let mut releases = Releases::default();
    let first = capture_for(&mut owner, &a, link.station)?;
    owner.receive(first, 1, |_| true, |event| releases.emit(event));
    let third = capture_for(&mut owner, &c, link.station)?;
    owner.receive(third, 2, |_| true, |event| releases.emit(event));
    let request = TidRequest {
        tid: ba.tid(),
        start: SequenceControl::from_wire([0x40, 0]),
    };
    let mut stale = link;
    stale.revision = NonZeroU64::new(link.revision.get() + 1).ok_or("revision")?;
    assert_eq!(
        owner.bar(stale, request, 3, |_| true, |event| releases.emit(event)),
        Err(rx_dispatch::Error::Admission(Error::Link))
    );
    assert_eq!(releases.delivered, [1]);
    check(owner.bar(link, request, 4, |_| true, |event| releases.emit(event)))?;
    assert_eq!(releases.delivered, [1, 3]);
    let replacement = check(owner.close_lane(ba.tid(), drop))?;
    assert!(owner.disable_lane(next).is_err());
    assert!(owner.active_agreement(ba.tid()).is_none());
    check(owner.install_lane(replacement, lane(link.peer, ba, 5)?, 5))?;
    assert_eq!(owner.active_agreement(ba.tid()), Some((replacement, ba)));
    assert_ne!(next, replacement);
    let final_ticket = check(owner.close_lane(ba.tid(), drop))?;
    check(owner.disable_lane(final_ticket))?;
    assert_eq!(releases.errors, []);
    Ok(())
}

#[test]
fn translated_delivery_uses_negotiated_control_port() -> Result<(), String> {
    let mut pairwise = Keys::new(SCOPE, false);
    let identity = install(&mut pairwise, Algorithm::Ccmp128, 0)?;
    let mut tables = table(&mut pairwise);
    let spec = Spec {
        translated: true,
        ..Spec::native(1, 1)
    };
    let custom = Policy {
        admission: wireless_mac80211::mlme::Admission::ControlPort,
        protocol: 0x88b5,
        ..POLICY
    };
    for (number, protocol) in [(1, 0x888e), (2, 0x88b5)] {
        let wire =
            Spec { number, ..spec }.packet(&ethernet(LOCAL, SOURCE, protocol, b"control"))?;
        let part = wire.part(LINK, stamped(custom), &tables)?;
        let mut delivery = [None];
        let _admitted = check(rx_admission::admit(
            &[part],
            LINK,
            stamped(custom),
            AggregateFormat::Plain,
            &mut tables,
            &mut delivery,
        ))?;
        if protocol == 0x88b5 {
            assert_eq!(payload(&mut delivery[0], protocol)?, b"control");
        } else {
            assert!(delivery[0].is_none());
        }
    }
    assert_eq!(floor(&tables, identity)?, Some(pn(2)?));
    Ok(())
}

#[test]
fn first_key_lease_blocks_capture_without_changing_live_link_revision() -> Result<(), String> {
    let mut owner = peer_owner(LINK.peer, Box::new(Keys::new(SCOPE, false)))?;
    let first = attach(&mut owner, LINK)?;
    let second = attach(&mut owner, second_link()?)?;
    let mut lease = check(owner.take_initial_key(SCOPE))?;
    assert!(lease.initial());
    assert!(owner.with_link(first.station, |_, _, _| ()).is_none());
    assert!(owner.with_link(second.station, |_, _, _| ()).is_none());
    let identity = install(lease.keys(), Algorithm::Ccmp128, 0)?;
    check(owner.restore_key(lease))?;
    assert_eq!(
        owner.with_link(first.station, |link, _, tables| (
            link,
            tables.get(SCOPE).ok().and_then(|keys| keys.live(0))
        )),
        Some((first, Some(identity)))
    );
    assert!(owner.take_initial_key(SCOPE).is_err());
    let group = Scope::Group {
        peer: first.peer,
        link: first.lifetime,
    };
    let mut group_lease = check(owner.take_initial_key(group))?;
    assert!(owner.with_link(first.station, |_, _, _| ()).is_none());
    assert!(owner.with_link(second.station, |_, _, _| ()).is_some());
    let group_identity = install(group_lease.keys(), Algorithm::Ccmp128, 1)?;
    check(owner.restore_key(group_lease))?;
    assert_eq!(
        owner.with_link(first.station, |link, _, tables| (
            link,
            tables.get(group).ok().and_then(|keys| keys.live(1))
        )),
        Some((first, Some(group_identity)))
    );
    assert!(owner.take_initial_key(group).is_err());
    assert!(owner.take_group_rotation(identity).is_err());
    let rotation = check(owner.take_group_rotation(group_identity))?;
    assert!(!rotation.initial());
    assert!(owner.with_link(first.station, |_, _, _| ()).is_none());
    assert!(owner.with_link(second.station, |_, _, _| ()).is_some());
    check(owner.restore_key(rotation))?;
    assert_eq!(
        owner.with_link(first.station, |link, _, _| link),
        Some(first)
    );
    Ok(())
}

#[test]
fn only_a_fresh_authenticated_group_frame_ends_receive_overlap() -> Result<(), String> {
    let scope = Scope::Group {
        peer: LINK.peer,
        link: LINK.lifetime,
    };
    let mut keys = Keys::new(scope, true);
    let old = install(&mut keys, Algorithm::Ccmp128, 1)?;
    let mut material = Some(vec![0x71; 16]);
    let Install::Program(update) = check(keys.stage(
        2,
        Algorithm::Ccmp128,
        Some(pn(12)?),
        &mut material,
        &mut None,
    ))?
    else {
        return Err("missing GTK update".into());
    };
    check(keys.finish_install(update, Outcome::Accepted))?;
    let mut tables = KeyTables {
        pairwise: None,
        group: Some(&mut keys),
    };
    for (index, number) in [(1, 6), (2, 12), (1, 7), (2, 13), (1, 8)] {
        let packet = Spec {
            receiver: GROUP,
            key: index,
            ..Spec::native(1, number)
        }
        .packet(&llc(0x0800, b"group"))?;
        let part = packet.part(LINK, stamped(POLICY), &tables);
        if number == 8 {
            assert!(part.is_err());
            continue;
        }
        let mut out = [None];
        let result = rx_admission::admit(
            &[part?],
            LINK,
            stamped(POLICY),
            AggregateFormat::Plain,
            &mut tables,
            &mut out,
        );
        if number == 12 {
            assert!(matches!(
                result,
                Err(Error::Key(rx_security::Error::Replay))
            ));
        } else {
            let _admitted = check(result)?;
            assert_eq!(payload(&mut out[0], 0x0800)?, b"group");
        }
    }
    assert_eq!(floor(&tables, old)?, Some(pn(7)?));
    assert_eq!(floor(&tables, update.identity())?, Some(pn(13)?));
    Ok(())
}

#[test]
fn data_port_revision_never_revives_old_rx_or_changes_management_link() -> Result<(), String> {
    let mut keys = Box::new(Keys::new(SCOPE, false));
    let identity = install(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut owner = peer_owner(LINK.peer, keys)?;
    let first = attach(&mut owner, LINK)?;
    let second = attach(&mut owner, second_link()?)?;
    let old = Spec::native(1, 1).packet(&llc(0x0800, b"old"))?;
    let old = capture_for(&mut owner, &old, first.station)?;
    let mut other = Spec::native(2, 2).packet(&llc(0x0800, b"other"))?;
    other.metadata.wlan = second.station.wlan;
    let other = capture_for(&mut owner, &other, second.station)?;
    let closed = Policy {
        admission: wireless_mac80211::mlme::Admission::ControlPort,
        ..POLICY
    };
    let mut wrong = second;
    wrong.revision = second.revision.saturating_add(100);
    assert!(
        owner
            .data_policy(&[(first, closed), (wrong, closed)])
            .is_err()
    );
    assert!(
        owner
            .data_policy(&[(first, closed), (first, closed)])
            .is_err()
    );
    assert_eq!(
        owner.with_link(first.station, |_, policy, _| policy.configuration()),
        Some(POLICY)
    );
    check(owner.data_policy(&[(first, closed), (second, POLICY)]))?;
    assert_eq!(
        owner.with_link(first.station, |link, _, _| link),
        Some(first)
    );
    let during = Spec::native(3, 3).packet(&llc(0x0800, b"during"))?;
    let during = capture_for(&mut owner, &during, first.station)?;
    check(owner.data_policy(&[(first, POLICY)]))?;
    let mut releases = Releases::default();
    owner.receive(old, 1, |_| true, |event| releases.emit(event));
    owner.receive(during, 2, |_| true, |event| releases.emit(event));
    assert_eq!(
        releases.rejected,
        [
            (1, rx_dispatch::Error::Admission(Error::Changed)),
            (3, rx_dispatch::Error::Admission(Error::Changed))
        ]
    );
    assert_eq!(
        owner
            .with_link(first.station, |_, _, tables| floor(tables, identity))
            .ok_or("link")??,
        Some(pn(0)?)
    );
    owner.receive(other, 3, |_| true, |event| releases.emit(event));
    assert_eq!(releases.delivered, [2]);
    let fresh = Spec::native(4, 4).packet(&llc(0x0800, b"fresh"))?;
    let fresh = capture_for(&mut owner, &fresh, first.station)?;
    // Idempotent acknowledgement does not mint a different incarnation.
    check(owner.data_policy(&[(first, POLICY)]))?;
    owner.receive(fresh, 4, |_| true, |event| releases.emit(event));
    assert_eq!(releases.delivered, [2, 4]);
    assert_eq!(
        owner.with_link(first.station, |link, _, _| link),
        Some(first)
    );
    assert_eq!(
        owner
            .with_link(first.station, |_, _, tables| floor(tables, identity))
            .ok_or("link")??,
        Some(pn(4)?)
    );
    Ok(())
}

#[test]
fn early_eapol_waits_for_the_original_association() -> Result<(), String> {
    use wireless_mac80211::mlme::Admission;
    let closed = stamped(Policy {
        admission: Admission::Closed,
        cleartext: Cleartext::Rejected,
        ..POLICY
    });
    let control = Policy {
        admission: Admission::ControlPort,
        cleartext: Cleartext::ControlPortOnly,
        ..POLICY
    };
    let opened = DataPolicy::new(control, LINK.revision.saturating_add(1));
    let mut keys = Keys::new(SCOPE, false);
    let mut tables = table(&mut keys);
    let spec = Spec {
        control: 0x0288,
        cipher: 0,
        ..Spec::native(1, 1)
    };
    let mut native = spec.packet(&llc(0x888e, b"handshake"))?;
    native.bytes[16..22].copy_from_slice(&PEER);
    let translated = Spec {
        translated: true,
        ..spec
    }
    .packet(&ethernet(LOCAL, PEER, 0x888e, b"handshake"))?;
    for wire in [native, translated] {
        let input = wire.input();
        let pending = || {
            check(rx_admission::PendingControl::new(
                EPOCH, LINK, input, closed, &tables,
            ))
        };
        assert_eq!(
            rx_admission::capture(EPOCH, LINK, input, closed, &tables),
            Err(Error::Mac(rx_data::Error::ClosedPort))
        );
        let replacement = Link {
            lifetime: LINK.lifetime.saturating_add(1),
            ..LINK
        };
        assert_eq!(
            pending()?.resume(replacement, input, opened, &tables),
            Err(Error::Changed)
        );
        for stale in [
            closed,
            DataPolicy::new(control, LINK.revision.saturating_add(2)),
            DataPolicy::new(POLICY, LINK.revision.saturating_add(1)),
        ] {
            assert_eq!(
                pending()?.resume(LINK, input, stale, &tables),
                Err(Error::Changed)
            );
        }
        let binding = check(pending()?.resume(LINK, input, opened, &tables))?;
        let mut output = [None];
        let _admitted = check(rx_admission::admit(
            &[Part { binding, input }],
            LINK,
            opened,
            AggregateFormat::Plain,
            &mut tables,
            &mut output,
        ))?;
        assert_eq!(payload(&mut output[0], 0x888e)?, b"handshake");
    }
    Ok(())
}

#[test]
fn closed_station_never_defers_ordinary_or_indirect_data() -> Result<(), String> {
    use wireless_mac80211::mlme::Admission;
    let mut keys = Keys::new(SCOPE, false);
    let tables = table(&mut keys);
    let closed = Policy {
        admission: Admission::Closed,
        cleartext: Cleartext::Rejected,
        ..POLICY
    };
    let spec = Spec {
        translated: true,
        control: 0x0288,
        cipher: 0,
        ..Spec::native(1, 1)
    };
    let eapol = ethernet(LOCAL, PEER, 0x888e, b"handshake");
    let defer = |wire: &Packet, policy| {
        rx_admission::PendingControl::new(EPOCH, LINK, wire.input(), policy, &tables)
    };
    for wire in [
        spec.packet(&ethernet(LOCAL, PEER, 0x0800, b"data"))?,
        spec.packet(&ethernet(LOCAL, SOURCE, 0x888e, b"other"))?,
        spec.packet(&ethernet(GROUP, PEER, 0x888e, b"group"))?,
        Spec {
            translated: true,
            ..Spec::native(1, 1)
        }
        .packet(&eapol)?,
        Spec { qos: 0x83, ..spec }.packet(&eapol)?,
        Spec {
            control: 0x0688,
            translated: false,
            ..spec
        }
        .packet(&llc(0x888e, b"part"))?,
    ] {
        assert!(defer(&wire, stamped(closed)).is_err());
    }
    let wire = spec.packet(&eapol)?;
    assert!(
        defer(
            &wire,
            DataPolicy::new(closed, LINK.revision.saturating_add(1))
        )
        .is_err()
    );
    assert!(
        defer(
            &wire,
            stamped(Policy {
                protocol: 0x88b5,
                ..closed
            })
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn management_only_link_cannot_admit_protected_control_port_data() -> Result<(), String> {
    use wireless_mac80211::mlme::Admission;
    let mut keys = Box::new(Keys::new(SCOPE, false));
    let identity = install(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut owner = peer_owner(LINK.peer, keys)?;
    let link = attach(&mut owner, LINK)?;
    let packet = Spec::native(1, 1).packet(&llc(0x888e, b"eapol"))?;
    let old = capture_for(&mut owner, &packet, link.station)?;
    let disabled = Policy {
        admission: Admission::Closed,
        ..POLICY
    };
    check(owner.data_policy(&[(link, disabled)]))?;
    assert_eq!(
        owner.with_link(link.station, |live, policy, tables| {
            assert_eq!(live, link);
            rx_admission::capture(EPOCH, live, packet.input(), policy, tables)
        }),
        Some(Err(Error::Mac(
            wireless_mac80211::rx_data::Error::ClosedPort
        )))
    );
    let control = Policy {
        admission: Admission::ControlPort,
        ..POLICY
    };
    check(owner.data_policy(&[(link, control)]))?;
    let fresh = capture_for(&mut owner, &packet, link.station)?;
    let mut releases = Releases::default();
    owner.receive(old, 1, |_| true, |event| releases.emit(event));
    assert_eq!(
        releases.rejected,
        [(1, rx_dispatch::Error::Admission(Error::Changed))]
    );
    assert_eq!(
        owner
            .with_link(link.station, |_, _, tables| floor(tables, identity))
            .ok_or("link")??,
        Some(pn(0)?)
    );
    owner.receive(fresh, 2, |_| true, |event| releases.emit(event));
    assert_eq!(releases.delivered, [1]);
    assert_eq!(
        owner
            .with_link(link.station, |_, _, tables| floor(tables, identity))
            .ok_or("link")??,
        Some(pn(1)?)
    );
    Ok(())
}
