// SPDX-License-Identifier: GPL-2.0-only
#[path = "support/mcu_rx.rs"]
mod mcu_rx;
use core::num::NonZeroU64;
use wireless_mac80211::{
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, Install, Keys, Phase, Scope, Traffic},
};
use wireless_mt7925::{
    key::{Admission, Batch, Binding, Error, Failure, Inventory, PAYLOAD_LEN},
    pci::RingKind,
    session::{Epoch, Session},
    station::{self, Registry},
    status::Station,
    transport::{Link, Observation, Publication, Received, SessionTransport},
};
const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const PEER: NonZeroU64 = NonZeroU64::MIN;
const ADDRESS: [u8; 6] = [2, 1, 2, 3, 4, 5];

fn active(registry: &mut Registry, station: Station) -> Result<(), Error> {
    let ticket = registry.begin(station, station::Operation::Install)?;
    registry.complete(ticket, station::Outcome::Accepted)?;
    registry.activate(station)?;
    Ok(())
}

fn peer(registry: &mut Registry, link: u8) -> Result<(Station, Binding), Error> {
    let interface = registry.reserve_interface()?;
    active(registry, interface)?;
    let station = registry.reserve_peer(
        interface,
        PEER,
        link,
        NonZeroU64::MIN.saturating_add(100 + u64::from(link)),
    )?;
    active(registry, station)?;
    let mut address = ADDRESS;
    address[5] = link;
    Ok((
        interface,
        Binding {
            station,
            address,
            bssid: address,
            own_mac: link,
        },
    ))
}

fn stage(
    keys: &mut Keys<Vec<u8>>,
    algorithm: Algorithm,
    index: u8,
) -> Result<wireless_mac80211::rx_security::Operation, Error> {
    let material = (0..algorithm.key_bytes())
        .map(|n| u8::try_from(n).map_err(|_| Error::Geometry))
        .collect::<Result<Vec<_>, _>>()?;
    let mut proposed = Some(material);
    match keys.stage(
        index,
        algorithm,
        PacketNumber::new(7),
        &mut proposed,
        &mut None,
    )? {
        Install::Program(operation) => Ok(operation),
        Install::Existing(_) => Err(Error::Inventory),
    }
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    Accepted,
    Unpublished(usize),
    Ambiguous(usize),
    Rejected(usize),
}
#[derive(Debug)]
struct Mock {
    ingress: mcu_rx::Fixture,
    mode: Mode,
    attempts: usize,
    payloads: Vec<[u8; PAYLOAD_LEN]>,
    reply: [u8; 52],
}
impl Mock {
    const fn new(mode: Mode) -> Self {
        Self {
            ingress: mcu_rx::Fixture::new(EPOCH),
            mode,
            attempts: 0,
            payloads: Vec::new(),
            reply: [0; 52],
        }
    }
}
impl Link for Mock {
    type Error = u8;
    fn publish(
        &mut self,
        ring: RingKind,
        header: &[u8],
        payload: &[u8],
    ) -> Result<wireless_mt7925::mcu_rx::Boundary, Publication<u8>> {
        assert_eq!(ring, RingKind::TxMcu);
        assert_eq!(header[34], 3);
        self.attempts += 1;
        if matches!(self.mode,Mode::Unpublished(n) if n==self.attempts) {
            return Err(Publication::Unpublished(1));
        }
        if matches!(self.mode,Mode::Ambiguous(n) if n==self.attempts) {
            return Err(Publication::Ambiguous(2));
        }
        self.payloads.push(
            payload
                .try_into()
                .map_err(|_| Publication::Unpublished(3))?,
        );
        self.reply = [0; 52];
        self.reply[36] = 1;
        self.reply[37] = header[39];
        self.reply[38] = 2;
        self.reply[44] = 3;
        self.reply[48] = u8::from(matches!(self.mode,Mode::Rejected(n) if n==self.attempts));
        Ok(self.ingress.boundary())
    }
    fn now_ms(&self) -> u64 {
        0
    }
    fn receive(&mut self, scratch: &mut [u8], _: u64) -> Result<Option<Received>, u8> {
        scratch[..52].copy_from_slice(&self.reply);
        Ok(Some(Received {
            origin: self.ingress.stamp(RingKind::RxMcu, 0).map_err(|_| 1_u8)?,
            len: 52,
        }))
    }
    fn event(&mut self, _: Observation<'_>) -> Result<(), u8> {
        Ok(())
    }
    fn flush_firmware(&mut self, _: u64) -> Result<(), u8> {
        Ok(())
    }
}
fn execute(
    batch: &Batch<'_>,
    keys: &mut Keys<Vec<u8>>,
    mock: &mut Mock,
    registry: &mut Registry,
) -> Result<(), Failure<u8>> {
    let mut session = Session::new(EPOCH);
    let mut reply = [0; 64];
    let mut scratch = [0xff; PAYLOAD_LEN];
    let mut transport = SessionTransport::new(&mut session, mock, &mut reply);
    let result = batch.execute(keys, &mut transport, &mut scratch);
    assert_eq!(scratch, [0; PAYLOAD_LEN]);
    result.and_then(|receipt| receipt.commit(registry).map_err(Failure::State))
}

#[test]
fn all_data_ciphers_program_exact_firmware_fields_and_retire_key() -> Result<(), Error> {
    for (algorithm, cipher, key_length) in [
        (Algorithm::Tkip, 2, 32),
        (Algorithm::Ccmp128, 4, 16),
        (Algorithm::Ccmp256, 10, 32),
        (Algorithm::Gcmp128, 11, 16),
        (Algorithm::Gcmp256, 12, 32),
    ] {
        let mut registry = Registry::new(EPOCH);
        let (_, binding) = peer(&mut registry, 0)?;
        registry.close(binding.station)?;
        let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
        let operation = stage(&mut keys, algorithm, 0)?;
        let mut mock = Mock::new(Mode::Accepted);
        assert_eq!(
            execute(
                &Batch::new(
                    &registry,
                    &keys,
                    operation,
                    &[binding],
                    &mut Inventory::new()
                )?,
                &mut keys,
                &mut mock,
                &mut registry
            ),
            Ok(())
        );
        assert_eq!(keys.live(0), Some(operation.identity()));
        let mut expected = [0; PAYLOAD_LEN];
        expected[..28].copy_from_slice(&[
            0, 1, 1, 0, 1, 0, 0, 0, 0x27, 0, 68, 0, 1, 1, 1, 0, 2, 1, 2, 3, 4, 0, 0, cipher, 0,
            key_length, 1, 1,
        ]);
        for (index, byte) in expected[28..28 + usize::from(key_length)]
            .iter_mut()
            .enumerate()
        {
            *byte = u8::try_from(index).map_err(|_| Error::Geometry)?;
        }
        if algorithm == Algorithm::Tkip {
            let (left, right) = expected[44..60].split_at_mut(8);
            left.swap_with_slice(right);
        }
        assert_eq!(mock.payloads, [expected]);
        let remove = keys.begin_remove(operation.identity())?;
        assert_eq!(
            execute(
                &Batch::new(&registry, &keys, remove, &[binding], &mut Inventory::new())?,
                &mut keys,
                &mut mock,
                &mut registry
            ),
            Ok(())
        );
        expected[12] = 0;
        expected[23..26].fill(0);
        expected[28..].fill(0);
        assert_eq!(mock.payloads[1], expected);
        assert_eq!(keys.phase(operation.identity())?, Phase::Retired);
    }
    Ok(())
}

#[test]
fn disconnect_removes_the_pairwise_key_after_closing_the_parent() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (parent, binding) = peer(&mut registry, 0)?;
    registry.close(binding.station)?;
    let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
    let install = stage(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut mock = Mock::new(Mode::Accepted);
    let mut storage = Inventory::new();
    let batch = Batch::new(&registry, &keys, install, &[binding], &mut storage)?;
    assert_eq!(execute(&batch, &mut keys, &mut mock, &mut registry), Ok(()));

    registry.close(parent)?;
    let remove = keys.begin_remove(install.identity())?;
    let batch = Batch::new(&registry, &keys, remove, &[binding], &mut storage)?;
    assert_eq!(execute(&batch, &mut keys, &mut mock, &mut registry), Ok(()));
    assert_eq!(keys.phase(install.identity())?, Phase::Retired);
    assert_eq!(registry.record(binding.station)?.data_key(), None);
    assert_eq!(mock.payloads.len(), 2);
    Ok(())
}

#[test]
fn complete_mlo_inventory_and_partial_failure() -> Result<(), Error> {
    for (mode, expected) in [
        (Mode::Accepted, Phase::Live),
        (Mode::Unpublished(1), Phase::Retryable),
        (Mode::Unpublished(2), Phase::Faulted),
        (Mode::Ambiguous(1), Phase::Faulted),
        (Mode::Rejected(1), Phase::Faulted),
        (Mode::Rejected(2), Phase::Faulted),
    ] {
        let mut registry = Registry::new(EPOCH);
        let (_, left) = peer(&mut registry, 0)?;
        let (_, right) = peer(&mut registry, 1)?;
        registry.close(left.station)?;
        registry.close(right.station)?;
        let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
        let operation = stage(&mut keys, Algorithm::Ccmp128, 0)?;
        assert!(matches!(
            Batch::new(&registry, &keys, operation, &[left], &mut Inventory::new()),
            Err(Error::Inventory)
        ));
        assert!(matches!(
            Batch::new(
                &registry,
                &keys,
                operation,
                &[left, left],
                &mut Inventory::new()
            ),
            Err(Error::Inventory)
        ));
        let mut mock = Mock::new(mode);
        let result = execute(
            &Batch::new(
                &registry,
                &keys,
                operation,
                &[right, left],
                &mut Inventory::new(),
            )?,
            &mut keys,
            &mut mock,
            &mut registry,
        );
        assert_eq!(result.is_ok(), expected == Phase::Live);
        assert_eq!(keys.phase(operation.identity())?, expected);
        if expected == Phase::Live {
            assert_eq!(mock.payloads.len(), 2);
            assert_eq!(mock.payloads[0][1], 1);
            assert_eq!(mock.payloads[1][1], 2);
            assert_eq!(
                keys.floor(operation.identity(), Traffic::NonQos)?,
                PacketNumber::new(7)
            );
        }
        let retry = keys.reprogram_quiesced(operation.identity())?;
        assert_eq!(keys.fresh_install(retry)?, expected == Phase::Retryable);
        if expected == Phase::Retryable {
            assert!(
                Batch::new(
                    &registry,
                    &keys,
                    retry,
                    &[left, right],
                    &mut Inventory::new()
                )
                .is_ok()
            );
        } else {
            assert!(matches!(
                Batch::new(
                    &registry,
                    &keys,
                    retry,
                    &[left, right],
                    &mut Inventory::new()
                ),
                Err(Error::Reinstall)
            ));
        }
    }
    Ok(())
}

#[test]
fn group_key_covers_interface_and_broadcast_alias() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (interface, binding) = peer(&mut registry, 0)?;
    let alias = registry.reserve_broadcast(interface)?;
    assert_eq!(
        registry.begin(alias, station::Operation::Install),
        Err(station::Error::Phase)
    );
    registry.close(binding.station)?;
    registry.close(interface)?;
    let install = registry.begin(alias, station::Operation::Install)?;
    assert_eq!(
        registry.cancel_close(interface),
        Err(station::Error::Dependents)
    );
    registry.complete(install, station::Outcome::Accepted)?;
    registry.cancel_close(interface)?;
    registry.activate(interface)?;
    registry.cancel_close(binding.station)?;
    registry.activate(binding.station)?;
    registry.activate(alias)?;
    registry.close(binding.station)?;
    registry.close(alias)?;
    registry.close(interface)?;
    // The WCID's private incarnation is not a valid shared GTK scope.
    let mut wrong = Keys::new(
        Scope::Group {
            peer: PEER,
            link: binding.station.incarnation,
        },
        true,
    );
    let wrong_operation = stage(&mut wrong, Algorithm::Gcmp128, 2)?;
    assert!(matches!(
        Batch::new(
            &registry,
            &wrong,
            wrong_operation,
            &[binding],
            &mut Inventory::new()
        ),
        Err(Error::Inventory)
    ));
    let mut keys = Keys::new(
        Scope::Group {
            peer: PEER,
            link: NonZeroU64::MIN.saturating_add(100),
        },
        true,
    );
    let operation = stage(&mut keys, Algorithm::Gcmp128, 2)?;
    let mut inventory = Inventory::new();
    let batch = Batch::new(&registry, &keys, operation, &[binding], &mut inventory)?;
    assert_eq!(batch.affected().count(), 3);
    let mut mock = Mock::new(Mode::Accepted);
    assert_eq!(execute(&batch, &mut keys, &mut mock, &mut registry), Ok(()));
    assert_eq!(mock.payloads.len(), 2);
    for (payload, station) in mock.payloads.iter().zip([alias, interface]) {
        assert_eq!(u16::from(payload[1]), station.wlan);
        assert_eq!(payload[5], 0xe);
        assert_eq!(&payload[12..16], &[1, 0, 0, 0]);
        assert_eq!(payload[24], 2);
    }
    Ok(())
}

#[test]
fn one_hardware_key_per_scope_and_no_reinstall() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (_, binding) = peer(&mut registry, 0)?;
    registry.close(binding.station)?;
    let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
    let operation = stage(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut mock = Mock::new(Mode::Accepted);
    assert_eq!(
        execute(
            &Batch::new(
                &registry,
                &keys,
                operation,
                &[binding],
                &mut Inventory::new()
            )?,
            &mut keys,
            &mut mock,
            &mut registry
        ),
        Ok(())
    );
    let mut proposed = Some(vec![0x42; 16]);
    let Install::Program(second) =
        keys.stage(1, Algorithm::Ccmp128, None, &mut proposed, &mut None)?
    else {
        return Err(Error::Inventory);
    };
    assert!(matches!(
        Batch::new(&registry, &keys, second, &[binding], &mut Inventory::new()),
        Err(Error::MultipleKeys)
    ));
    assert!(
        Batch::build(
            &registry,
            &keys,
            second,
            &[binding],
            &mut Inventory::new(),
            Admission::Rotate(operation.identity()),
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn rotate_receive_group_without_clearing_firmware_or_reprogramming_the_peer() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (interface, binding) = peer(&mut registry, 0)?;
    let peer_before = registry.record(binding.station)?;
    let mut keys = Keys::new(
        Scope::Group {
            peer: PEER,
            link: NonZeroU64::MIN.saturating_add(100),
        },
        true,
    );
    let mut inventory = Inventory::new();
    let mut mock = Mock::new(Mode::Accepted);
    let mut preceding = None;
    for (index, fill) in [(1, 0x11), (2, 0x22), (1, 0x33), (2, 0x44)] {
        let current = keys.current_receive_group();
        if let Some(key) = current {
            keys.end_receive_group_overlap(key)?;
            if let Some(previous) = preceding {
                assert_eq!(keys.phase(previous)?, Phase::Retired);
            }
        }
        let mut proposed = Some(vec![fill; 16]);
        let mut retired = None;
        let Install::Program(operation) =
            keys.stage(index, Algorithm::Ccmp128, None, &mut proposed, &mut retired)?
        else {
            return Err(Error::Inventory);
        };
        assert_eq!(retired.is_some(), preceding.is_some());
        if let Some(old) = current {
            assert!(
                Batch::initial(&registry, &keys, operation, &[binding], &mut inventory).is_err()
            );
            assert!(
                Batch::build(
                    &registry,
                    &keys,
                    operation,
                    &[binding],
                    &mut inventory,
                    Admission::Rotate(operation.identity()),
                )
                .is_err()
            );
            assert_eq!(keys.phase(old)?, Phase::Live);
        }
        let admission = current.map_or(Admission::Initial, Admission::Rotate);
        let batch = Batch::build(
            &registry,
            &keys,
            operation,
            &[binding],
            &mut inventory,
            admission,
        )?;
        assert_eq!(execute(&batch, &mut keys, &mut mock, &mut registry), Ok(()));
        let wire = mock.payloads.last().ok_or(Error::Inventory)?;
        assert_eq!(u16::from(wire[1]), interface.wlan);
        assert_eq!((wire[12], wire[24]), (1, index));
        assert_eq!(
            registry.record(interface)?.data_key(),
            Some(operation.identity())
        );
        assert_eq!(registry.record(binding.station)?, peer_before);
        if let Some(old) = current {
            assert_eq!(keys.live(old.index), Some(old));
            assert!(keys.end_receive_group_overlap(old).is_err());
        }
        assert_eq!(
            keys.stage(
                index,
                Algorithm::Ccmp128,
                None,
                &mut Some(vec![fill; 16]),
                &mut None
            )?,
            Install::Existing(operation.identity())
        );
        preceding = current;
    }
    registry.close(binding.station)?;
    registry.close(interface)?;
    let current = keys.current_receive_group().ok_or(Error::Inventory)?;
    keys.end_receive_group_overlap(current)?;
    let operation = keys.begin_remove(current)?;
    let batch = Batch::new(&registry, &keys, operation, &[binding], &mut inventory)?;
    assert_eq!(execute(&batch, &mut keys, &mut mock, &mut registry), Ok(()));
    assert_eq!(mock.payloads.len(), 5);
    assert_eq!(mock.payloads[4][12], 0);
    assert_eq!(registry.record(interface)?.data_key(), None);
    assert_eq!(keys.current_receive_group(), None);
    Ok(())
}

#[test]
fn local_transmit_group_quiesces_all_bss_peers() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (interface, left) = peer(&mut registry, 0)?;
    let right = registry.reserve_peer(
        interface,
        PEER.saturating_add(1),
        0,
        NonZeroU64::MIN.saturating_add(102),
    )?;
    active(&mut registry, right)?;
    registry.close(left.station)?;
    registry.close(right)?;
    registry.close(interface)?;
    let mut keys = Keys::new(
        Scope::Group {
            peer: interface.incarnation,
            link: interface.incarnation,
        },
        false,
    );
    let operation = stage(&mut keys, Algorithm::Ccmp128, 1)?;
    let binding = Binding {
        station: interface,
        address: ADDRESS,
        bssid: ADDRESS,
        own_mac: 0,
    };
    let mut inventory = Inventory::new();
    let batch = Batch::new(&registry, &keys, operation, &[binding], &mut inventory)?;
    assert_eq!(batch.affected().count(), 3);
    let mut mock = Mock::new(Mode::Accepted);
    assert_eq!(execute(&batch, &mut keys, &mut mock, &mut registry), Ok(()));
    assert_eq!(mock.payloads.len(), 1);
    assert_eq!(u16::from(mock.payloads[0][1]), interface.wlan);
    assert_eq!(&mock.payloads[0][12..16], &[1, 0, 0, 0]);
    Ok(())
}

#[test]
fn live_mlo_extension_programs_only_new_wcid_and_preserves_replay() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (_, left) = peer(&mut registry, 0)?;
    registry.close(left.station)?;
    let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
    let operation = stage(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut mock = Mock::new(Mode::Accepted);
    assert_eq!(
        execute(
            &Batch::new(&registry, &keys, operation, &[left], &mut Inventory::new())?,
            &mut keys,
            &mut mock,
            &mut registry
        ),
        Ok(())
    );
    let identity = operation.identity();
    let number = PacketNumber::new(100).ok_or(Error::Geometry)?;
    let replay = keys.preflight(identity, Traffic::NonQos, &[number])?;
    let old_proof = keys.commit_authenticated(replay)?;
    let interface = registry.reserve_interface()?;
    active(&mut registry, interface)?;
    let station = registry.reserve_peer(interface, PEER, 1, NonZeroU64::MIN.saturating_add(101))?;
    let ticket = registry.begin(station, station::Operation::Install)?;
    registry.complete(ticket, station::Outcome::Accepted)?;
    assert_eq!(registry.activate(station), Err(station::Error::Phase));
    let right = Binding {
        station,
        address: [2, 1, 2, 3, 4, 6],
        bssid: ADDRESS,
        own_mac: 1,
    };
    let extension = keys.begin_extension(identity)?;
    assert!(keys.check_proof(&old_proof).is_err());
    // An unpublished new-link command leaves the existing key live.
    let mut unpublished = Mock::new(Mode::Unpublished(1));
    assert!(
        execute(
            &Batch::new(
                &registry,
                &keys,
                extension,
                &[left, right],
                &mut Inventory::new()
            )?,
            &mut keys,
            &mut unpublished,
            &mut registry
        )
        .is_err()
    );
    assert_eq!(keys.live(0), Some(identity));
    assert_eq!(registry.record(station)?.data_key(), None);
    assert_eq!(registry.record(left.station)?.data_key(), Some(identity));
    assert_eq!(registry.activate(station), Err(station::Error::Phase));
    let extension = keys.begin_extension(identity)?;
    assert_eq!(
        execute(
            &Batch::new(
                &registry,
                &keys,
                extension,
                &[left, right],
                &mut Inventory::new()
            )?,
            &mut keys,
            &mut mock,
            &mut registry
        ),
        Ok(())
    );
    assert_eq!(mock.payloads.len(), 2);
    assert_eq!(u16::from(mock.payloads[1][1]), station.wlan);
    assert_eq!(keys.floor(identity, Traffic::NonQos)?, Some(number));
    assert_eq!(registry.record(station)?.data_key(), Some(identity));
    registry.activate(station)?;
    registry.cancel_close(left.station)?;
    registry.activate(left.station)?;
    // Retire one WCID without touching the surviving key or replay floor.
    registry.close(station)?;
    assert_eq!(
        registry.begin(station, station::Operation::Remove),
        Err(station::Error::Phase)
    );
    registry.close(left.station)?;
    let remove = registry.begin(station, station::Operation::Remove)?;
    registry.complete(remove, station::Outcome::Accepted)?;
    registry.release_after_fence(station)?;
    assert_eq!(registry.record(left.station)?.data_key(), Some(identity));
    assert_eq!(keys.floor(identity, Traffic::NonQos)?, Some(number));
    registry.cancel_close(left.station)?;
    registry.activate(left.station)?;
    Ok(())
}

#[test]
fn first_pairwise_install_preserves_live_wcid_and_rejects_rekey_fast_path() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (_, left) = peer(&mut registry, 0)?;
    let (_, right) = peer(&mut registry, 1)?;
    let original = [
        registry.record(left.station)?,
        registry.record(right.station)?,
    ];
    let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
    let operation = stage(&mut keys, Algorithm::Ccmp128, 0)?;
    let mut inventory = Inventory::new();
    let mut mock = Mock::new(Mode::Accepted);
    assert_eq!(
        execute(
            &Batch::initial(&registry, &keys, operation, &[right, left], &mut inventory)?,
            &mut keys,
            &mut mock,
            &mut registry,
        ),
        Ok(())
    );
    for before in original {
        let after = registry.record(before.station)?;
        assert_eq!(after.phase, station::Phase::Active);
        assert_eq!(after.activation(), before.activation());
        assert_eq!(after.data_key(), Some(operation.identity()));
    }
    assert_eq!(mock.payloads.len(), 2);
    assert_eq!(
        keys.floor(operation.identity(), Traffic::NonQos)?,
        PacketNumber::new(7)
    );
    let remove = keys.begin_remove(operation.identity())?;
    assert!(matches!(
        Batch::initial(&registry, &keys, remove, &[left, right], &mut inventory),
        Err(Error::Reinstall)
    ));
    Ok(())
}

#[test]
fn first_group_install_leaves_pairwise_owner_and_activation_unchanged() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (interface, binding) = peer(&mut registry, 0)?;
    let mut ptk = Keys::new(Scope::Pairwise { peer: PEER }, false);
    let mut inventory = Inventory::new();
    let op = stage(&mut ptk, Algorithm::Ccmp128, 0)?;
    let mut mock = Mock::new(Mode::Accepted);
    assert_eq!(
        execute(
            &Batch::initial(&registry, &ptk, op, &[binding], &mut inventory)?,
            &mut ptk,
            &mut mock,
            &mut registry
        ),
        Ok(())
    );
    let peer_before = registry.record(binding.station)?;
    let interface_before = registry.record(interface)?;
    let mut gtk = Keys::new(
        Scope::Group {
            peer: PEER,
            link: NonZeroU64::MIN.saturating_add(100),
        },
        true,
    );
    let group_op = stage(&mut gtk, Algorithm::Gcmp128, 2)?;
    // The device attributes group data to the parent WCID. Do not select
    // its child by address or by the presence of a pairwise key.
    let mut raw = [0_u32; 24];
    raw[0] = 2 << 27;
    raw[1] = u32::from(interface.wlan) | (1 << 16) | (2 << 21);
    raw[2] = 10 << 16;
    raw[3] = (1 << 8) | (2 << 16);
    raw[8] = 8;
    raw[12] = 0x4208;
    let bytes = raw
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    let mut metadata =
        wireless_mt7925::mac_rx::parse(bytes.chunks(7)).map_err(|_| Error::Geometry)?;
    let resolve = |registry: &Registry, metadata: &wireless_mt7925::mac_rx::Metadata| {
        wireless_mt7925::rx_admission::data_peer(registry, EPOCH, metadata)
    };
    assert_eq!(resolve(&registry, &metadata), None);
    assert_eq!(
        execute(
            &Batch::initial(&registry, &gtk, group_op, &[binding], &mut inventory)?,
            &mut gtk,
            &mut mock,
            &mut registry
        ),
        Ok(())
    );
    assert_eq!(registry.record(binding.station)?, peer_before);
    let after = registry.record(interface)?;
    assert_eq!(after.phase, station::Phase::Active);
    assert_eq!(after.activation(), interface_before.activation());
    assert_eq!(after.data_key(), Some(group_op.identity()));
    assert_eq!(mock.payloads.len(), 2);
    assert_eq!(resolve(&registry, &metadata), Some((binding.station, PEER)));
    metadata.address_type = 1;
    assert_eq!(resolve(&registry, &metadata), None);
    metadata.address_type = 3;
    registry.close(binding.station)?;
    assert_eq!(resolve(&registry, &metadata), None);
    Ok(())
}
