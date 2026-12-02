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
        registry.complete(ticket, outcome)?;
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
