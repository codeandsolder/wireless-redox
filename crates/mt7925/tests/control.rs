// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU64};
use wireless_ieee80211::{
    channel::{Band, Channel},
    qos::Tid,
    sequence::Sequence,
};
use wireless_mt7925::{
    control::{
        self, Bandwidth, BasicBss, BasicStation, Bss, BssState, ChannelContext, Connection,
        Distribution, Error, PeerPhy, Plan, Selectors, Sta, StationState,
    },
    pci::RingKind,
    session::{Epoch, Event, Session},
    station::{Operation, Outcome, Phase, Registry},
    status::Station,
    transport::{Link, Publication, Received, SessionTransport},
};
const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const MAC: [u8; 6] = [2, 1, 2, 3, 4, 5];
const SELECTORS: Selectors = Selectors {
    own_mac: 0,
    radio: Some(0),
    wmm: 0,
    firmware_link: 0,
};

const fn basic(station: Station, state: BssState) -> BasicBss {
    BasicBss {
        connection: Connection::InfrastructureStation,
        state,
        broadcast: station,
        station,
        bssid: MAC,
        beacon_interval: 100,
        dtim_period: 2,
        phy_mode: [3, 4],
        non_ht_phy: 1,
    }
}

fn activate(registry: &mut Registry, station: Station) -> Result<(), Error> {
    let ticket = registry.begin(station, Operation::Install)?;
    registry.complete(ticket, Outcome::Accepted)?;
    registry.activate(station)?;
    Ok(())
}

#[test]
fn interface_layout_and_order() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let station = registry.reserve_interface()?;
    let ticket = registry.begin(station, Operation::Install)?;
    let target = registry.target(ticket)?;
    let mut dev = [0xff; 16];
    let mut bss = [0xff; 128];
    let device = control::device(target, SELECTORS, MAC, true, &mut dev)?;
    assert_eq!(
        device.bytes(),
        &[0, 0, 0, 0, 0, 0, 12, 0, 1, 0, 2, 1, 2, 3, 4, 5]
    );
    let mut writer = Bss::new(target, SELECTORS, &mut bss)?;
    writer.basic(&registry, basic(station, BssState::Disconnected))?;
    writer.channel(ChannelContext {
        control: Channel {
            band: Band::Ghz5,
            number: 36,
        },
        center: Channel {
            band: Band::Ghz5,
            number: 42,
        },
        second: None,
        width: Bandwidth::Mhz80,
        streams: [2, 2],
    })?;
    assert_eq!(writer.qos(true), Ok(()));
    assert_eq!(writer.qos(false), Err(Error::Records));
    let bss = writer.finish()?;
    assert_eq!(
        &bss.bytes()[..36],
        &[
            0, 0, 0, 0, 0, 0, 32, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0, 2, 1, 2, 3, 4, 5, 19, 0, 100, 0,
            2, 3, 19, 0, 1, 0, 4, 0
        ]
    );
    assert_eq!(
        &bss.bytes()[36..52],
        &[2, 0, 16, 0, 36, 42, 0, 2, 2, 2, 4, 1, 2, 0, 0, 0]
    );
    assert!(matches!(
        Plan::new(&registry, ticket, &[bss, device]),
        Err(Error::Records)
    ));
    let requests = [device, bss];
    Plan::new(&registry, ticket, &requests)?.validate(&registry)?;
    Ok(())
}

#[test]
fn station_records_and_membership() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let first = registry.reserve_interface()?;
    let second = registry.reserve_interface()?;
    activate(&mut registry, first)?;
    activate(&mut registry, second)?;
    let left = registry.reserve_peer(first, NonZeroU64::MIN, 0)?;
    let right = registry.reserve_peer(second, NonZeroU64::MIN, 1)?;
    activate(&mut registry, left)?;
    let ticket = registry.begin(right, Operation::Install)?;
    let target = registry.target(ticket)?;
    let mut bytes = [0xff; 256];
    let mut writer = Sta::new(target, SELECTORS, &mut bytes)?;
    writer.basic(BasicStation {
        connection: Connection::InfrastructureAp,
        address: MAC,
        aid: 42,
        qos: true,
        newly: true,
    })?;
    writer.phy(PeerPhy {
        band: Band::Ghz5,
        modes: 7,
        ampdu_exponent: 5,
        ampdu_density: 3,
    })?;
    writer.rates(Band::Ghz5, 0xff, None)?;
    writer.state(StationState::Associated, None)?;
    writer.translation(Distribution::ToDs, true)?;
    writer.mld(&registry, MAC, right, &[right, left])?;
    let request = writer.finish()?;
    assert_eq!(&request.bytes()[..8], &[1, 2, 6, 0, 1, 0, 0, 0]);
    assert_eq!(
        &request.bytes()[8..28],
        &[0, 0, 20, 0, 2, 0, 1, 0, 2, 1, 42, 0, 2, 1, 2, 3, 4, 5, 3, 0]
    );
    let mld = &request.bytes()[request.bytes().len() - 32..];
    assert_eq!(
        mld,
        &[
            0x20, 0, 32, 0, 2, 1, 2, 3, 4, 5, 2, 0, 1, 0, 2, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 1, 0,
            0, 0, 0, 0
        ]
    );
    let requests = [request];
    let plan = Plan::new(&registry, ticket, &requests)?;
    registry.close(left)?;
    let remove = registry.begin(left, Operation::Remove)?;
    registry.complete(remove, Outcome::Accepted)?;
    registry.release_after_fence(left)?;
    assert!(plan.validate(&registry).is_err());
    Ok(())
}

#[test]
fn ba_and_removal_records() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let interface = registry.reserve_interface()?;
    activate(&mut registry, interface)?;
    let station = registry.reserve_peer(interface, NonZeroU64::MIN, 0)?;
    activate(&mut registry, station)?;
    registry.close(station)?;
    let update = registry.begin(station, Operation::Update)?;
    let mut bytes = [0; 64];
    let mut writer = Sta::new(registry.target(update)?, SELECTORS, &mut bytes)?;
    writer.block_ack(control::BlockAck {
        tid: Tid::new(5).ok_or(Error::Geometry)?,
        direction: control::BaDirection::Recipient,
        start: Sequence::new(123),
        window: NonZeroU16::new(256).ok_or(Error::Geometry)?,
        amsdu: true,
        enabled: true,
    })?;
    assert_eq!(
        &writer.finish()?.bytes()[8..],
        &[6, 0, 16, 0, 5, 2, 1, 32, 123, 0, 0, 1, 0, 0, 0, 0]
    );
    registry.complete(update, Outcome::Unpublished)?;
    let remove = registry.begin(station, Operation::Remove)?;
    let mut writer = Sta::new(registry.target(remove)?, SELECTORS, &mut bytes)?;
    writer.remove()?;
    let request = writer.finish()?;
    assert_eq!(
        &request.bytes()[8..],
        &[0x25, 0, 8, 0, 0, 0, 0, 0, 0x23, 0, 4, 0]
    );
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum ResultMode {
    Success,
    Unpublished,
    Partial,
    Ambiguous,
    Rejected,
}

struct Mock {
    mode: ResultMode,
    count: usize,
    response: [u8; 52],
}
impl Link for Mock {
    type Error = u8;
    fn publish(&mut self, ring: RingKind, header: &[u8], _: &[u8]) -> Result<(), Publication<u8>> {
        assert_eq!(ring, RingKind::TxMcu);
        self.count += 1;
        if matches!(self.mode, ResultMode::Unpublished)
            || matches!(self.mode, ResultMode::Partial) && self.count == 2
        {
            return Err(Publication::Unpublished(1));
        }
        if matches!(self.mode, ResultMode::Ambiguous) {
            return Err(Publication::Ambiguous(2));
        }
        self.response = [0; 52];
        self.response[36] = 1;
        self.response[37] = header[39];
        self.response[38] = 2;
        self.response[44] = header[34];
        self.response[48] = u8::from(matches!(self.mode, ResultMode::Rejected));
        Ok(())
    }
    fn now_ms(&self) -> u64 {
        0
    }
    fn receive(&mut self, scratch: &mut [u8], _: u64) -> Result<Option<Received>, u8> {
        scratch[..52].copy_from_slice(&self.response);
        Ok(Some(Received {
            epoch: EPOCH,
            len: 52,
        }))
    }
    fn event(&mut self, _: Event<'_>) -> Result<(), u8> {
        Ok(())
    }
    fn flush_firmware(&mut self, _: u64) -> Result<(), u8> {
        Ok(())
    }
}

#[test]
fn batch_failure_classification() -> Result<(), Error> {
    for mode in [
        ResultMode::Success,
        ResultMode::Unpublished,
        ResultMode::Partial,
        ResultMode::Ambiguous,
        ResultMode::Rejected,
    ] {
        let mut registry = Registry::new(EPOCH);
        let station = registry.reserve_interface()?;
        let ticket = registry.begin(station, Operation::Install)?;
        let target = registry.target(ticket)?;
        let mut dev = [0; 16];
        let mut bss = [0; 64];
        let mut writer = Bss::new(target, SELECTORS, &mut bss)?;
        writer.basic(&registry, basic(station, BssState::Disconnected))?;
        let requests = [
            control::device(target, SELECTORS, MAC, true, &mut dev)?,
            writer.finish()?,
        ];
        let plan = Plan::new(&registry, ticket, &requests)?;
        let mut mock = Mock {
            mode,
            count: 0,
            response: [0; 52],
        };
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 64];
        let mut transport = SessionTransport::new(&mut session, &mut mock, &mut scratch);
        let outcome = plan
            .execute(&mut transport)
            .map_or_else(|failure| failure.outcome, |()| Outcome::Accepted);
        let expected = match mode {
            ResultMode::Success => Outcome::Accepted,
            ResultMode::Unpublished => Outcome::Unpublished,
            _ => Outcome::Failed,
        };
        assert_eq!(outcome, expected);
        plan.complete(&mut registry, outcome)?;
        assert_eq!(
            registry.record(station)?.phase,
            match expected {
                Outcome::Accepted => Phase::Prepared,
                Outcome::Unpublished => Phase::Reserved,
                Outcome::Failed => Phase::Faulted,
            }
        );
    }
    Ok(())
}

mod bss_policy {
    use super::*;
    use wireless_mt7925::pm::{BssCommand, Mode, Timing};

    fn install(
        registry: &mut Registry,
        connection: Connection,
        state: BssState,
    ) -> Result<Station, Error> {
        let station = registry.reserve_interface()?;
        let ticket = registry.begin(station, Operation::Install)?;
        let target = registry.target(ticket)?;
        let mut dev = [0; 16];
        let mut bss = [0; 64];
        let mut writer = Bss::new(target, SELECTORS, &mut bss)?;
        writer.basic(
            registry,
            BasicBss {
                connection,
                ..basic(station, state)
            },
        )?;
        let requests = [
            control::device(target, SELECTORS, MAC, true, &mut dev)?,
            writer.finish()?,
        ];
        let plan = Plan::new(registry, ticket, &requests)?;
        assert_eq!(execute(&plan, ResultMode::Success), Outcome::Accepted);
        plan.complete(registry, Outcome::Accepted)?;
        registry.activate(station)?;
        Ok(station)
    }

    fn execute(plan: &Plan<'_>, mode: ResultMode) -> Outcome {
        let mut mock = Mock {
            mode,
            count: 0,
            response: [0; 52],
        };
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 64];
        let mut transport = SessionTransport::new(&mut session, &mut mock, &mut scratch);
        plan.execute(&mut transport)
            .map_or_else(|failure| failure.outcome, |()| Outcome::Accepted)
    }

    const fn timing() -> Timing {
        Timing {
            beacon_interval: NonZeroU16::MIN,
            dtim_period: core::num::NonZeroU8::MIN,
        }
    }

    #[test]
    fn power_and_arp_wire_extents() -> Result<(), Error> {
        let mut bytes = [0xa5; 64];
        for bss in 0..4 {
            for (mode, wire) in [(Mode::Awake, 0), (Mode::Dynamic, 2)] {
                let len = BssCommand::PowerSave(mode)
                    .encode(bss, &mut bytes)
                    .map_err(|_| Error::Geometry)?;
                assert_eq!(&bytes[..len], &[bss, 0, 0, 0, 21, 0, 8, 0, wire, 0, 0, 0]);
            }
            let time = Timing {
                beacon_interval: NonZeroU16::MAX,
                dtim_period: core::num::NonZeroU8::MAX,
            };
            let len = BssCommand::BeaconTiming(time)
                .encode(bss, &mut bytes)
                .map_err(|_| Error::Geometry)?;
            assert_eq!(
                &bytes[..len],
                &[bss, 0, 0, 0, 22, 0, 12, 0, 255, 255, 255, 0, 0, 0, 0, 0]
            );
            let len = BssCommand::Disable
                .encode(bss, &mut bytes)
                .map_err(|_| Error::Geometry)?;
            assert_eq!(&bytes[..len], &[bss, 0, 0, 0, 27, 0, 4, 0]);
            let addresses = [
                [192, 168, 1, 1],
                [10, 0, 0, 42],
                [172, 16, 2, 3],
                [192, 0, 2, 1],
            ];
            for count in 0..=addresses.len() {
                bytes.fill(0xa5);
                let len = BssCommand::Arp(&addresses[..count])
                    .encode(bss, &mut bytes)
                    .map_err(|_| Error::Geometry)?;
                assert_eq!(len, 12 + 8 * count);
                assert_eq!(usize::from(bytes[6]), len - 4);
                assert_eq!(usize::from(bytes[9]), count);
                assert_eq!(bytes[8], 1);
                for (slot, address) in bytes[12..len].as_chunks::<8>().0.iter().zip(addresses) {
                    assert_eq!(&slot[..4], &address);
                    assert_eq!(&slot[4..], &[0; 4]);
                }
                assert!(bytes[len..].iter().all(|&b| b == 0xa5));
            }
        }
        bytes.fill(0xa5);
        assert!(BssCommand::Arp(&[[0; 4]; 5]).encode(0, &mut bytes).is_err());
        assert!(BssCommand::Disable.encode(4, &mut bytes).is_err());
        assert!(
            BssCommand::PowerSave(Mode::Dynamic)
                .encode(0, &mut bytes[..11])
                .is_err()
        );
        assert!(bytes.iter().all(|&b| b == 0xa5));
        Ok(())
    }

    #[test]
    fn only_confirmed_client_bss_can_enable_autonomous_power_save() -> Result<(), Error> {
        for (role, state, allowed) in [
            (Connection::InfrastructureStation, BssState::Connected, true),
            (Connection::P2pClient, BssState::Connected, true),
            (
                Connection::InfrastructureStation,
                BssState::Disconnected,
                false,
            ),
            (Connection::InfrastructureAp, BssState::Connected, false),
            (Connection::P2pGo, BssState::Connected, false),
            (Connection::AdHoc, BssState::Connected, false),
        ] {
            let mut registry = Registry::new(EPOCH);
            let station = install(&mut registry, role, state)?;
            let profile = registry
                .record(station)?
                .bss_profile()
                .ok_or(Error::Target)?;
            assert_eq!((profile.connection, profile.state), (role, state));
            assert_eq!(profile.revision().station(), station);
            assert_eq!(profile.revision().operation(), Operation::Install);
            registry.close(station)?;
            let ticket = registry.begin(station, Operation::Update)?;
            let target = registry.target(ticket)?;
            let mut output = [0; 64];
            assert_eq!(
                control::bss_power(
                    &registry,
                    target,
                    SELECTORS,
                    BssCommand::PowerSave(Mode::Dynamic),
                    &mut output
                )
                .is_ok(),
                allowed
            );
            assert_eq!(
                control::bss_power(
                    &registry,
                    target,
                    SELECTORS,
                    BssCommand::Arp(&[[10, 1, 2, 3]]),
                    &mut output
                )
                .is_ok(),
                allowed
            );
            if role == Connection::InfrastructureStation && state == BssState::Disconnected {
                assert!(
                    control::bss_power(
                        &registry,
                        target,
                        SELECTORS,
                        BssCommand::Arp(&[]),
                        &mut output
                    )
                    .is_ok()
                );
            }
        }
        // A manually activated record without a BASIC acknowledgment is not
        // a role authorization, even though its numeric BSS is live.
        let mut registry = Registry::new(EPOCH);
        let station = registry.reserve_interface()?;
        activate(&mut registry, station)?;
        registry.close(station)?;
        let ticket = registry.begin(station, Operation::Update)?;
        assert!(matches!(
            control::bss_power(
                &registry,
                registry.target(ticket)?,
                SELECTORS,
                BssCommand::Disable,
                &mut [0; 16]
            ),
            Err(Error::Target)
        ));
        Ok(())
    }

    #[test]
    fn profile_change_invalidates_prepared_autonomous_commands() -> Result<(), Error> {
        let mut registry = Registry::new(EPOCH);
        let station = install(
            &mut registry,
            Connection::InfrastructureStation,
            BssState::Connected,
        )?;
        registry.close(station)?;
        let ticket = registry.begin(station, Operation::Update)?;
        let target = registry.target(ticket)?;
        let mut pm = [0; 16];
        let mut bss = [0; 64];
        let request = control::bss_power(
            &registry,
            target,
            SELECTORS,
            BssCommand::PowerSave(Mode::Dynamic),
            &mut pm,
        )?;
        let mut writer = Bss::new(target, SELECTORS, &mut bss)?;
        writer.basic(
            &registry,
            BasicBss {
                bssid: [2, 8, 7, 6, 5, 4],
                ..basic(station, BssState::Connected)
            },
        )?;
        let same_state = writer.finish()?;
        assert!(matches!(
            Plan::new(&registry, ticket, &[same_state, request]),
            Err(Error::Target)
        ));
        let mut writer = Bss::new(target, SELECTORS, &mut bss)?;
        writer.basic(&registry, basic(station, BssState::Disconnected))?;
        let requests = [writer.finish()?, request];
        assert!(matches!(
            Plan::new(&registry, ticket, &requests),
            Err(Error::Target)
        ));
        let requests = [requests[0]];
        let plan = Plan::new(&registry, ticket, &requests)?;
        assert_eq!(execute(&plan, ResultMode::Success), Outcome::Accepted);
        plan.complete(&mut registry, Outcome::Accepted)?;
        registry.activate(station)?;
        registry.close(station)?;
        let ticket = registry.begin(station, Operation::Update)?;
        assert!(matches!(
            control::bss_power(
                &registry,
                registry.target(ticket)?,
                SELECTORS,
                BssCommand::PowerSave(Mode::Dynamic),
                &mut pm
            ),
            Err(Error::Target)
        ));
        Ok(())
    }

    #[test]
    fn power_batch_partial_failure_invalidates_bss_authority() -> Result<(), Error> {
        for mode in [
            ResultMode::Success,
            ResultMode::Unpublished,
            ResultMode::Partial,
            ResultMode::Rejected,
            ResultMode::Ambiguous,
        ] {
            let mut registry = Registry::new(EPOCH);
            let station = install(
                &mut registry,
                Connection::InfrastructureAp,
                BssState::Connected,
            )?;
            let before = registry.record(station)?.bss_profile();
            registry.close(station)?;
            let ticket = registry.begin(station, Operation::Update)?;
            let target = registry.target(ticket)?;
            let mut disable = [0; 16];
            let mut enable = [0; 16];
            let requests = [
                control::bss_power(
                    &registry,
                    target,
                    SELECTORS,
                    BssCommand::Disable,
                    &mut disable,
                )?,
                control::bss_power(
                    &registry,
                    target,
                    SELECTORS,
                    BssCommand::BeaconTiming(timing()),
                    &mut enable,
                )?,
            ];
            let plan = Plan::new(&registry, ticket, &requests)?;
            let outcome = execute(&plan, mode);
            plan.complete(&mut registry, outcome)?;
            assert_eq!(
                registry.record(station)?.bss_profile(),
                if outcome == Outcome::Failed {
                    None
                } else {
                    before
                }
            );
            assert_eq!(
                registry.record(station)?.phase,
                match outcome {
                    Outcome::Accepted => Phase::Reconfigured,
                    Outcome::Unpublished => Phase::Closing,
                    Outcome::Failed => Phase::Faulted,
                }
            );
        }
        Ok(())
    }

    #[test]
    fn peer_bss_updates_belong_to_original_interface() -> Result<(), Error> {
        let mut registry = Registry::new(EPOCH);
        let interface = install(
            &mut registry,
            Connection::InfrastructureStation,
            BssState::Disconnected,
        )?;
        let peer = registry.reserve_peer(interface, NonZeroU64::MIN, 0)?;
        activate(&mut registry, peer)?;
        for (state, outcome) in [
            (BssState::Connected, Outcome::Accepted),
            (BssState::Disconnected, Outcome::Failed),
        ] {
            registry.close(peer)?;
            let ticket = registry.begin(peer, Operation::Update)?;
            let target = registry.target(ticket)?;
            let mut bytes = [0; 64];
            let mut writer = Bss::new(target, SELECTORS, &mut bytes)?;
            writer.basic(
                &registry,
                BasicBss {
                    station: peer,
                    ..basic(interface, state)
                },
            )?;
            let requests = [writer.finish()?];
            let plan = Plan::new(&registry, ticket, &requests)?;
            plan.complete(&mut registry, outcome)?;
            assert_eq!(registry.record(peer)?.bss_profile(), None);
            let profile = registry.record(interface)?.bss_profile();
            if outcome == Outcome::Accepted {
                let profile = profile.ok_or(Error::Target)?;
                assert_eq!(
                    (profile.connection, profile.state),
                    (Connection::InfrastructureStation, state)
                );
                assert_eq!(profile.revision(), ticket);
            } else {
                assert_eq!(profile, None);
            }
            if outcome == Outcome::Accepted {
                registry.activate(peer)?;
            }
        }
        Ok(())
    }

    #[test]
    fn edca_aci_order_defaults_and_window_geometry() -> Result<(), Error> {
        use wireless_mt7925::edca::{self, Params, Queues};
        let queues = Queues {
            best_effort: Params {
                aifs: 3,
                cw_min: 0,
                cw_max: 0,
                txop: 0,
            },
            background: Params {
                aifs: 7,
                cw_min: 15,
                cw_max: 1023,
                txop: 1,
            },
            video: Params {
                aifs: 2,
                cw_min: 8,
                cw_max: 15,
                txop: 0x1234,
            },
            voice: Params {
                aifs: 1,
                cw_min: 3,
                cw_max: 65535,
                txop: 47,
            },
        };
        let bytes = queues.encode(3).map_err(|_| Error::Geometry)?;
        assert_eq!(&bytes[..4], &[3, 0, 0, 0]);
        assert_eq!(&bytes[4..16], &[0, 0, 12, 0, 0, 15, 5, 10, 0, 0, 3, 0]);
        assert_eq!(&bytes[16..28], &[0, 0, 12, 0, 1, 15, 4, 10, 1, 0, 7, 0]);
        assert_eq!(
            &bytes[28..40],
            &[0, 0, 12, 0, 2, 15, 4, 4, 0x34, 0x12, 2, 0]
        );
        assert_eq!(&bytes[40..], &[0, 0, 12, 0, 3, 15, 2, 16, 47, 0, 1, 0]);
        assert_eq!(queues.encode(4), Err(edca::Error::Target));
        for (min, max) in [(0, 3), (16, 7), (65535, 0)] {
            let reversed = Queues {
                voice: Params {
                    cw_min: min,
                    cw_max: max,
                    ..queues.voice
                },
                ..queues
            };
            assert_eq!(reversed.encode(0), Err(edca::Error::Window));
        }
        Ok(())
    }

    #[test]
    fn edca_install_order_and_exact_bss_reservation() -> Result<(), Error> {
        use wireless_mt7925::edca::{self, Queues};
        let mut registry = Registry::new(EPOCH);
        let station = registry.reserve_interface()?;
        let ticket = registry.begin(station, Operation::Install)?;
        let target = registry.target(ticket)?;
        let mut dev = [0; 16];
        let mut bss = [0; 64];
        let mut edca_bytes = [0xa5; 64];
        let mut writer = Bss::new(target, SELECTORS, &mut bss)?;
        writer.basic(&registry, basic(station, BssState::Disconnected))?;
        let bss = writer.finish()?;
        let device = control::device(target, SELECTORS, MAC, true, &mut dev)?;
        assert!(matches!(
            control::edca(target, SELECTORS, Queues::default(), &mut edca_bytes[..51]),
            Err(Error::Storage)
        ));
        assert_eq!(edca_bytes, [0xa5; 64]);
        let edca = control::edca(target, SELECTORS, Queues::default(), &mut edca_bytes)?;
        assert_eq!(edca.command(), edca::COMMAND);
        assert_eq!(edca.ticket(), ticket);
        assert_eq!(edca.bytes().len(), edca::BYTES);
        for requests in [
            [edca, device, bss],
            [device, edca, bss],
            [device, edca, edca],
        ] {
            assert!(matches!(
                Plan::new(&registry, ticket, &requests),
                Err(Error::Records)
            ));
        }
        let requests = [device, bss, edca];
        let plan = Plan::new(&registry, ticket, &requests)?;
        assert_eq!(execute(&plan, ResultMode::Success), Outcome::Accepted);
        plan.complete(&mut registry, Outcome::Accepted)?;
        registry.activate(station)?;
        assert!(plan.validate(&registry).is_err());
        assert_eq!(&edca_bytes[edca::BYTES..], &[0xa5; 12]);
        Ok(())
    }

    #[test]
    fn edca_update_requires_live_bss_and_preserves_or_faults_profile() -> Result<(), Error> {
        use wireless_mt7925::edca::Queues;
        for mode in [
            ResultMode::Success,
            ResultMode::Unpublished,
            ResultMode::Partial,
            ResultMode::Rejected,
            ResultMode::Ambiguous,
        ] {
            let mut registry = Registry::new(EPOCH);
            let station = install(
                &mut registry,
                Connection::InfrastructureAp,
                BssState::Connected,
            )?;
            let previous = registry.record(station)?.bss_profile();
            registry.close(station)?;
            let ticket = registry.begin(station, Operation::Update)?;
            let target = registry.target(ticket)?;
            let mut bss = [0; 64];
            let mut edca_bytes = [0; 52];
            let mut writer = Bss::new(target, SELECTORS, &mut bss)?;
            writer.qos(true)?;
            let qos = writer.finish()?;
            let edca = control::edca(target, SELECTORS, Queues::default(), &mut edca_bytes)?;
            let standalone = [edca];
            Plan::new(&registry, ticket, &standalone)?;
            assert!(matches!(
                Plan::new(&registry, ticket, &[edca, qos]),
                Err(Error::Records)
            ));
            assert!(matches!(
                Plan::new(&registry, ticket, &[qos, edca, edca]),
                Err(Error::Records)
            ));
            let requests = [qos, edca];
            let plan = Plan::new(&registry, ticket, &requests)?;
            let outcome = execute(&plan, mode);
            assert_eq!(
                outcome,
                match mode {
                    ResultMode::Success => Outcome::Accepted,
                    ResultMode::Unpublished => Outcome::Unpublished,
                    _ => Outcome::Failed,
                }
            );
            plan.complete(&mut registry, outcome)?;
            assert_eq!(
                registry.record(station)?.bss_profile(),
                if outcome == Outcome::Failed {
                    None
                } else {
                    previous
                }
            );
            assert_eq!(
                registry.record(station)?.phase,
                match outcome {
                    Outcome::Accepted => Phase::Reconfigured,
                    Outcome::Unpublished => Phase::Closing,
                    Outcome::Failed => Phase::Faulted,
                }
            );
        }
        let mut registry = Registry::new(EPOCH);
        let station = registry.reserve_interface()?;
        activate(&mut registry, station)?;
        registry.close(station)?;
        let ticket = registry.begin(station, Operation::Update)?;
        let mut bytes = [0; 52];
        let request = control::edca(
            registry.target(ticket)?,
            SELECTORS,
            Queues::default(),
            &mut bytes,
        )?;
        assert!(matches!(
            Plan::new(&registry, ticket, &[request]),
            Err(Error::Target)
        ));
        registry.complete(ticket, Outcome::Unpublished)?;
        let removal = registry.begin(station, Operation::Remove)?;
        assert!(matches!(
            control::edca(
                registry.target(removal)?,
                SELECTORS,
                Queues::default(),
                &mut bytes
            ),
            Err(Error::Target)
        ));
        Ok(())
    }
}
