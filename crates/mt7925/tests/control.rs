// SPDX-License-Identifier: GPL-2.0-only
#[path = "support/mcu_rx.rs"]
mod mcu_rx;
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
    session::{Epoch, Session},
    station::{Operation, Outcome, Phase, Registry},
    status::Station,
    transport::{Link, Observation, Publication, Received, SessionTransport},
};
const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const MAC: [u8; 6] = [2, 1, 2, 3, 4, 5];
const LOCAL: [u8; 6] = [2, 0, 0, 0, 0, 9];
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
fn peer_removal_uses_acknowledged_bss_selectors_and_exact_ticket() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let interface = registry.reserve_interface()?;
    let ticket = registry.begin(interface, Operation::Install)?;
    let target = registry.target(ticket)?;
    let selectors = Selectors {
        own_mac: 17,
        radio: Some(1),
        wmm: 2,
        firmware_link: 0,
    };
    let mut dev = [0; 16];
    let mut bss = [0; 64];
    let device = control::device(target, selectors, MAC, true, &mut dev)?;
    let mut writer = Bss::new(target, selectors, &mut bss)?;
    writer.basic(&registry, basic(interface, BssState::Disconnected))?;
    let requests = [device, writer.finish()?];
    Plan::new(&registry, ticket, &requests)?.complete(&mut registry, Outcome::Accepted)?;
    registry.activate(interface)?;
    let peer = registry.reserve_peer(interface, NonZeroU64::MIN, 0, NonZeroU64::MIN)?;
    activate(&mut registry, peer)?;
    registry.close(peer)?;
    let removal = registry.begin(peer, Operation::Remove)?;
    let mut output = [0; 20];
    assert!(Sta::peer_removal(&registry, ticket, &mut output).is_err());
    let request = Sta::peer_removal(&registry, removal, &mut output)?;
    assert_eq!(request.ticket(), removal);
    assert_eq!(
        request.bytes(),
        &[
            0, 1, 2, 0, 1, 17, 0, 0, 0x25, 0, 8, 0, 0, 0, 0, 0, 0x23, 0, 4, 0
        ]
    );
    let requests = [request];
    Plan::new(&registry, removal, &requests)?.complete(&mut registry, Outcome::Accepted)?;
    let receipt = registry.removed(removal)?;
    assert_eq!(
        registry.removed_members(receipt)?.collect::<Vec<_>>(),
        vec![peer]
    );
    assert!(Sta::peer_removal(&registry, removal, &mut output).is_err());
    assert_eq!(
        registry.tx_bss(interface)?.ok_or(Error::Target)?.selectors,
        selectors
    );
    registry.release_removed_after_fence(receipt, peer)?;
    Ok(())
}

#[test]
fn station_records_and_membership() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let first = registry.reserve_interface()?;
    let second = registry.reserve_interface()?;
    activate(&mut registry, first)?;
    activate(&mut registry, second)?;
    let left = registry.reserve_peer(
        first,
        NonZeroU64::MIN,
        0,
        NonZeroU64::MIN.saturating_add(100),
    )?;
    let right = registry.reserve_peer(
        second,
        NonZeroU64::MIN,
        1,
        NonZeroU64::MIN.saturating_add(101),
    )?;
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
        basic_rates: 0x15,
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

// Exercise the real typed STA_REC_MLD and REMOVE plans, not a separately
// simulated group registry. Firmware groups are keyed by primary WCID.
fn install_group_link(
    registry: &mut Registry,
    station: Station,
    primary: Station,
    links: &[Station],
    outcome: Outcome,
) -> Result<(), Error> {
    let ticket = registry.begin(station, Operation::Install)?;
    let mut bytes = [0; 256];
    let mut writer = Sta::new(registry.target(ticket)?, SELECTORS, &mut bytes)?;
    writer.basic(BasicStation {
        connection: Connection::InfrastructureAp,
        address: MAC,
        aid: 42,
        qos: true,
        newly: true,
    })?;
    writer.phy(PeerPhy {
        band: Band::Ghz5,
        basic_rates: 0x15,
        modes: 7,
        ampdu_exponent: 5,
        ampdu_density: 3,
    })?;
    writer.rates(Band::Ghz5, 0xff, None)?;
    writer.state(StationState::Associated, None)?;
    writer.translation(Distribution::ToDs, true)?;
    writer.mld(registry, MAC, primary, links)?;
    let requests = [writer.finish()?];
    Plan::new(registry, ticket, &requests)?.complete(registry, outcome)?;
    if outcome == Outcome::Accepted {
        registry.activate(station)?;
    }
    Ok(())
}

fn remove_group_link(
    registry: &mut Registry,
    station: Station,
    outcome: Outcome,
) -> Result<wireless_mt7925::station::Ticket, Error> {
    let ticket = registry.begin(station, Operation::Remove)?;
    let mut bytes = [0; 64];
    let mut writer = Sta::new(registry.target(ticket)?, SELECTORS, &mut bytes)?;
    writer.remove()?;
    let requests = [writer.finish()?];
    let plan = Plan::new(registry, ticket, &requests)?;
    // The captured wire command executes MLD_OFF before REMOVE even
    // though its encoded TLVs appear in the opposite order.
    assert_eq!(
        &requests[0].bytes()[8..],
        &[0x25, 0, 8, 0, 0, 0, 0, 0, 0x23, 0, 4, 0]
    );
    plan.complete(registry, outcome)?;
    Ok(ticket)
}

#[test]
fn firmware_mld_removal_is_one_transaction() -> Result<(), Error> {
    for outcome in [Outcome::Accepted, Outcome::Unpublished, Outcome::Failed] {
        let mut registry = Registry::new(EPOCH);
        let mut peers = Vec::new();
        for link in 0..3 {
            let interface = registry.reserve_interface()?;
            activate(&mut registry, interface)?;
            peers.push(registry.reserve_peer(
                interface,
                NonZeroU64::MIN,
                link,
                NonZeroU64::MIN.saturating_add(u64::from(link) + 100),
            )?);
        }
        let left = peers[0];
        let right = peers[1];
        let independent = peers[2];
        install_group_link(&mut registry, left, left, &[left], Outcome::Accepted)?;
        install_group_link(
            &mut registry,
            right,
            left,
            &[left, right],
            Outcome::Accepted,
        )?;
        // This is the same host peer but a different, non-MLD firmware
        // record. The group operation must not affect its admission.
        activate(&mut registry, independent)?;
        registry.close(right)?;
        assert_eq!(
            registry.begin(right, Operation::Remove),
            Err(wireless_mt7925::station::Error::Phase)
        );
        assert_eq!(registry.record(left)?.phase, Phase::Active);
        assert_eq!(registry.record(right)?.phase, Phase::Closing);
        registry.close(left)?;
        let ticket = registry.begin(right, Operation::Remove)?;
        assert_eq!(registry.record(left)?.phase, Phase::Removing);
        assert_eq!(registry.record(right)?.phase, Phase::Removing);
        assert_eq!(
            registry.release_after_fence(left),
            Err(wireless_mt7925::station::Error::Phase)
        );
        assert_eq!(registry.record(independent)?.phase, Phase::Active);
        registry.complete(ticket, Outcome::Unpublished)?;
        let abandoned = ticket;
        let removal = remove_group_link(&mut registry, right, outcome)?;
        assert!(registry.removed(abandoned).is_err());
        let expected = match outcome {
            Outcome::Accepted => Phase::Retired,
            Outcome::Unpublished => Phase::Closing,
            Outcome::Failed => Phase::Faulted,
        };
        assert_eq!(registry.record(left)?.phase, expected);
        assert_eq!(registry.record(right)?.phase, expected);
        assert_eq!(registry.record(independent)?.phase, Phase::Active);
        if outcome == Outcome::Accepted {
            assert_group_receipt_survives_reuse(&mut registry, removal, left, right, independent)?;
        } else {
            assert!(registry.removed(removal).is_err());
            assert_eq!(
                registry.release_after_fence(left),
                Err(wireless_mt7925::station::Error::Phase)
            );
        }
    }
    Ok(())
}

#[test]
fn association_retirement_covers_all_groups_and_excludes_reused_wcids() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let mut parents = Vec::new();
    let mut peers = Vec::new();
    let peer = NonZeroU64::MIN;
    for link in 0..3 {
        let interface = registry.reserve_interface()?;
        activate(&mut registry, interface)?;
        parents.push(interface);
        peers.push(registry.reserve_peer(
            interface,
            peer,
            link,
            peer.saturating_add(u64::from(link) + 100),
        )?);
    }
    let [left, right, independent] = [peers[0], peers[1], peers[2]];
    install_group_link(&mut registry, left, left, &[left], Outcome::Accepted)?;
    install_group_link(
        &mut registry,
        right,
        left,
        &[left, right],
        Outcome::Accepted,
    )?;
    activate(&mut registry, independent)?;
    registry.close(left)?;
    registry.close(right)?;
    let group = remove_group_link(&mut registry, right, Outcome::Accepted)?;
    assert!(registry.removed_peer(parents[0], peer).is_err());
    registry.close(independent)?;
    let ticket = registry.begin(independent, Operation::Remove)?;
    assert!(registry.removed_peer(parents[0], peer).is_err());
    registry.complete(ticket, Outcome::Accepted)?;
    let receipt = registry.removed_peer(parents[0], peer)?;
    let group = registry.removed(group)?;
    let independent_removal = registry.removed(ticket)?;
    assert_eq!(registry.check_removed_peer_member(receipt, left)?, group);
    assert_eq!(registry.check_removed_peer_member(receipt, right)?, group);
    assert_eq!(
        registry.check_removed_peer_member(receipt, independent)?,
        independent_removal
    );
    registry.release_removed_after_fence(group, right)?;
    assert_ne!(registry.removed_peer(parents[0], peer)?, receipt);
    assert!(registry.check_removed_peer_member(receipt, right).is_err());
    let replacement = registry.reserve_peer(parents[1], peer, 1, peer.saturating_add(1000))?;
    assert_eq!(replacement.wlan, right.wlan);
    activate(&mut registry, replacement)?;
    registry.close(replacement)?;
    let new_removal = registry.begin(replacement, Operation::Remove)?;
    registry.complete(new_removal, Outcome::Accepted)?;
    assert!(
        registry
            .check_removed_peer_member(receipt, replacement)
            .is_err()
    );
    assert_eq!(
        registry.check_removed_peer_member(receipt, independent)?,
        independent_removal
    );
    assert_eq!(registry.check_removed_peer_member(receipt, left)?, group);
    let foreign = registry.reserve_peer(parents[1], peer.saturating_add(1), 0, peer)?;
    activate(&mut registry, foreign)?;
    registry.close(foreign)?;
    let removal = registry.begin(foreign, Operation::Remove)?;
    registry.complete(removal, Outcome::Accepted)?;
    assert!(
        registry
            .check_removed_peer_member(receipt, foreign)
            .is_err()
    );
    let mut other = Registry::new(Epoch {
        generation: NonZeroU64::MIN.saturating_add(1),
        ..EPOCH
    });
    let parent = other.reserve_interface()?;
    activate(&mut other, parent)?;
    let station = other.reserve_peer(parent, peer, 0, peer)?;
    activate(&mut other, station)?;
    other.close(station)?;
    let removal = other.begin(station, Operation::Remove)?;
    other.complete(removal, Outcome::Accepted)?;
    assert!(other.check_removed_peer_member(receipt, station).is_err());
    Ok(())
}

fn assert_group_receipt_survives_reuse(
    registry: &mut Registry,
    removal: wireless_mt7925::station::Ticket,
    left: Station,
    right: Station,
    independent: Station,
) -> Result<(), Error> {
    let removed = registry.removed(removal)?;
    assert_eq!(registry.removed_for(left)?, removed);
    assert_eq!(registry.removed_for(right)?, removed);
    assert_eq!(registry.record(left)?.mld_primary(), None);
    assert_eq!(registry.record(right)?.mld_primary(), None);
    assert_eq!(
        registry.removed_members(removed)?.collect::<Vec<_>>(),
        vec![left, right]
    );
    assert!(
        registry
            .release_removed_after_fence(removed, independent)
            .is_err()
    );
    // The original command target may be released first. The
    // remaining group must survive its numeric index being reused.
    registry.release_removed_after_fence(removed, right)?;
    let replacement = registry.reserve_peer(
        registry
            .record(independent)?
            .kind
            .parent()
            .ok_or(Error::Target)?,
        NonZeroU64::MIN.saturating_add(1000),
        0,
        NonZeroU64::MIN.saturating_add(1001),
    )?;
    assert_eq!(replacement.wlan, right.wlan);
    assert_ne!(replacement, right);
    assert_eq!(registry.removed_for(left)?, removed);
    assert!(registry.removed_for(replacement).is_err());
    assert_eq!(
        registry.removed_members(removed)?.collect::<Vec<_>>(),
        vec![left]
    );
    assert!(
        registry
            .release_removed_after_fence(removed, replacement)
            .is_err()
    );
    registry.release_removed_after_fence(removed, left)?;
    assert!(registry.removed_members(removed).is_err());
    Ok(())
}

#[test]
fn firmware_mld_primary_reference_blocks_independent_reuse() -> Result<(), Error> {
    for outcome in [Outcome::Accepted, Outcome::Failed] {
        let mut registry = Registry::new(EPOCH);
        let first = registry.reserve_interface()?;
        let second = registry.reserve_interface()?;
        activate(&mut registry, first)?;
        activate(&mut registry, second)?;
        let primary = registry.reserve_peer(
            first,
            NonZeroU64::MIN,
            0,
            NonZeroU64::MIN.saturating_add(100),
        )?;
        let member = registry.reserve_peer(
            second,
            NonZeroU64::MIN,
            1,
            NonZeroU64::MIN.saturating_add(101),
        )?;
        activate(&mut registry, primary)?;
        install_group_link(&mut registry, member, primary, &[primary, member], outcome)?;
        if outcome == Outcome::Failed {
            assert_eq!(registry.record(primary)?.phase, Phase::Faulted);
            assert!(registry.active(EPOCH, primary.wlan).is_none());
            assert!(registry.release_after_fence(primary).is_err());
            continue;
        }
        registry.close(primary)?;
        // The primary itself has not joined the firmware group; issuing
        // MLD_OFF against it cannot retire a different member's group.
        assert_eq!(
            registry.begin(primary, Operation::Remove),
            Err(wireless_mt7925::station::Error::Dependents)
        );
        if outcome == Outcome::Accepted {
            registry.close(member)?;
            remove_group_link(&mut registry, member, Outcome::Accepted)?;
            registry.release_after_fence(member)?;
            remove_group_link(&mut registry, primary, Outcome::Accepted)?;
            registry.release_after_fence(primary)?;
        }
    }
    Ok(())
}

#[test]
fn uncertain_mld_install_faults_existing_routing_owners_only() -> Result<(), Error> {
    for outcome in [Outcome::Accepted, Outcome::Unpublished, Outcome::Failed] {
        let mut registry = Registry::new(EPOCH);
        let mut peers = Vec::new();
        for link in 0..4 {
            let interface = registry.reserve_interface()?;
            activate(&mut registry, interface)?;
            peers.push(registry.reserve_peer(
                interface,
                NonZeroU64::MIN,
                link,
                NonZeroU64::MIN.saturating_add(u64::from(link) + 100),
            )?);
        }
        let primary = peers[0];
        let existing = peers[1];
        let added = peers[2];
        let independent = peers[3];
        install_group_link(
            &mut registry,
            primary,
            primary,
            &[primary],
            Outcome::Accepted,
        )?;
        install_group_link(
            &mut registry,
            existing,
            primary,
            &[primary, existing],
            Outcome::Accepted,
        )?;
        activate(&mut registry, independent)?;
        install_group_link(
            &mut registry,
            added,
            primary,
            &[primary, existing, added],
            outcome,
        )?;
        let phase = if outcome == Outcome::Failed {
            Phase::Faulted
        } else {
            Phase::Active
        };
        assert_eq!(registry.record(primary)?.phase, phase);
        assert_eq!(registry.record(existing)?.phase, phase);
        assert_eq!(registry.record(independent)?.phase, Phase::Active);
        assert!(registry.active(EPOCH, independent.wlan).is_some());
        if outcome == Outcome::Failed {
            assert!(registry.active(EPOCH, primary.wlan).is_none());
            assert!(registry.active(EPOCH, existing.wlan).is_none());
            assert!(registry.release_after_fence(existing).is_err());
        }
    }
    Ok(())
}

#[test]
fn ba_and_removal_records() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let interface = registry.reserve_interface()?;
    activate(&mut registry, interface)?;
    let station = registry.reserve_peer(
        interface,
        NonZeroU64::MIN,
        0,
        NonZeroU64::MIN.saturating_add(100),
    )?;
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
    ContentionRejected,
}

struct Mock {
    ingress: mcu_rx::Fixture,
    mode: ResultMode,
    attempts: Vec<(u8, Vec<u8>)>,
    response: [u8; 52],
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
        self.attempts.push((header[34], payload.to_vec()));
        if matches!(self.mode, ResultMode::Unpublished)
            || matches!(self.mode, ResultMode::Partial) && self.attempts.len() == 2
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
        self.response[48] = u8::from(
            matches!(self.mode, ResultMode::Rejected)
                || matches!(self.mode, ResultMode::ContentionRejected) && header[34] == 4,
        );
        Ok(self.ingress.boundary())
    }
    fn now_ms(&self) -> u64 {
        0
    }
    fn receive(&mut self, scratch: &mut [u8], _: u64) -> Result<Option<Received>, u8> {
        scratch[..52].copy_from_slice(&self.response);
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
            ingress: mcu_rx::Fixture::default(),
            mode,
            attempts: Vec::new(),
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
            ingress: mcu_rx::Fixture::default(),
            mode,
            attempts: Vec::new(),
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
    fn client_power_replacement_requires_original_disconnected_bss_and_no_retained_peer()
    -> Result<(), Error> {
        let mut registry = Registry::new(EPOCH);
        let global = registry.reserve_global()?;
        activate(&mut registry, global)?;
        let interface = install(
            &mut registry,
            Connection::InfrastructureStation,
            BssState::Disconnected,
        )?;
        registry.check_client_power_idle(global, interface)?;
        assert!(registry.check_client_power_idle(interface, global).is_err());
        let peer = registry.reserve_peer(interface, NonZeroU64::MIN, 0, NonZeroU64::MIN)?;
        assert!(registry.check_client_power_idle(global, interface).is_err());
        activate(&mut registry, peer)?;
        assert!(registry.check_client_power_idle(global, interface).is_err());
        registry.close(peer)?;
        let removing = registry.begin(peer, Operation::Remove)?;
        let mut storage = [0; 20];
        let request = Sta::peer_removal(&registry, removing, &mut storage)?;
        Plan::new(&registry, removing, &[request])?.complete(&mut registry, Outcome::Accepted)?;
        let receipt = registry.removed(removing)?;
        // A firmware ACK alone cannot make restoring a previous cap safe.
        assert!(registry.check_client_power_idle(global, interface).is_err());
        registry.release_removed_after_fence(receipt, peer)?;
        registry.check_client_power_idle(global, interface)?;
        let other = install(
            &mut registry,
            Connection::InfrastructureStation,
            BssState::Disconnected,
        )?;
        assert!(registry.check_client_power_idle(global, interface).is_err());
        assert!(registry.check_client_power_idle(global, other).is_err());
        Ok(())
    }

    #[test]
    fn connected_or_nonclient_bss_cannot_replace_client_power() -> Result<(), Error> {
        for (role, state) in [
            (Connection::InfrastructureStation, BssState::Connected),
            (Connection::InfrastructureAp, BssState::Disconnected),
        ] {
            let mut registry = Registry::new(EPOCH);
            let global = registry.reserve_global()?;
            activate(&mut registry, global)?;
            let interface = install(&mut registry, role, state)?;
            assert!(registry.check_client_power_idle(global, interface).is_err());
        }
        Ok(())
    }

    #[test]
    fn rf_revocation_allows_only_explicit_control_teardown() -> Result<(), Error> {
        let mut registry = Registry::new(EPOCH);
        let station = install(
            &mut registry,
            Connection::InfrastructureStation,
            BssState::Connected,
        )?;
        registry.close(station)?;
        let ticket = registry.begin(station, Operation::Update)?;
        let target = registry.target(ticket)?;
        for (command, requires_rf) in [
            (BssCommand::Disable, false),
            (BssCommand::Arp(&[]), false),
            (BssCommand::Arp(&[[192, 0, 2, 1]]), true),
            (BssCommand::PowerSave(Mode::Dynamic), true),
            (BssCommand::BeaconTiming(timing()), true),
        ] {
            let mut output = [0; 64];
            let request = control::bss_power(&registry, target, SELECTORS, command, &mut output)?;
            assert_eq!(
                Plan::new(&registry, ticket, &[request])?.requires_rf_admission(),
                requires_rf
            );
        }
        for (state, requires_rf) in [(BssState::Disconnected, false), (BssState::Connected, true)] {
            let mut output = [0; 64];
            let mut bss = Bss::new(target, SELECTORS, &mut output)?;
            bss.basic(&registry, basic(station, state))?;
            let requests = [bss.finish()?];
            assert_eq!(
                Plan::new(&registry, ticket, &requests)?.requires_rf_admission(),
                requires_rf
            );
        }
        for (state, requires_rf) in [
            (StationState::None, false),
            (StationState::Authenticated, true),
            (StationState::Associated, true),
        ] {
            let mut output = [0; 64];
            let mut sta = Sta::new(target, SELECTORS, &mut output)?;
            sta.state(state, None)?;
            let requests = [sta.finish()?];
            assert_eq!(
                Plan::new(&registry, ticket, &requests)?.requires_rf_admission(),
                requires_rf
            );
        }
        Ok(())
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
        let peer = registry.reserve_peer(
            interface,
            NonZeroU64::MIN,
            0,
            NonZeroU64::MIN.saturating_add(100),
        )?;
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
        assert_eq!(&bytes[4..16], &[0, 0, 12, 0, 0, 15, 0, 0, 0, 0, 3, 0]);
        assert_eq!(&bytes[16..28], &[0, 0, 12, 0, 1, 15, 4, 10, 1, 0, 7, 0]);
        assert_eq!(
            &bytes[28..40],
            &[0, 0, 12, 0, 2, 15, 4, 4, 0x34, 0x12, 2, 0]
        );
        assert_eq!(&bytes[40..], &[0, 0, 12, 0, 3, 15, 2, 16, 47, 0, 1, 0]);
        assert_eq!(queues.encode(4), Err(edca::Error::Target));
        for (min, max) in [(7, 3), (16, 7), (65535, 0)] {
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

    fn timing_update(
        registry: &mut Registry,
        station: Station,
        commands: &[BssCommand<'_>],
        mode: ResultMode,
    ) -> Result<Outcome, Error> {
        registry.close(station)?;
        let ticket = registry.begin(station, Operation::Update)?;
        let target = registry.target(ticket)?;
        let mut storage = vec![[0; 44]; commands.len()];
        let mut requests = Vec::new();
        for (command, output) in commands.iter().zip(&mut storage) {
            requests.push(control::bss_power(
                registry, target, SELECTORS, *command, output,
            )?);
        }
        let plan = Plan::new(registry, ticket, &requests)?;
        let outcome = execute(&plan, mode);
        plan.complete(registry, outcome)?;
        if outcome == Outcome::Accepted {
            registry.activate(station)?;
        } else if outcome == Outcome::Unpublished {
            registry.cancel_close(station)?;
            registry.activate(station)?;
        }
        Ok(outcome)
    }

    #[test]
    fn beacon_timing_evidence_is_transactional_and_revision_bound() -> Result<(), Error> {
        use wireless_mt7925::filter::{self, Receive};
        let mut registry = Registry::new(EPOCH);
        let station = install(
            &mut registry,
            Connection::InfrastructureStation,
            BssState::Connected,
        )?;
        assert_eq!(registry.record(station)?.beacon_timing(), None);
        assert!(filter::Plan::new(&registry, Receive::NORMAL, false, Some(station)).is_err());

        let commands = [BssCommand::BeaconTiming(timing())];
        assert_eq!(
            timing_update(&mut registry, station, &commands, ResultMode::Success)?,
            Outcome::Accepted
        );
        let first = registry
            .record(station)?
            .beacon_timing()
            .ok_or(Error::Target)?;
        assert_eq!(first.timing, timing());
        let plan = filter::Plan::new(&registry, Receive::NORMAL, false, Some(station))
            .map_err(|_| Error::Target)?;
        assert_eq!(
            timing_update(&mut registry, station, &commands, ResultMode::Unpublished)?,
            Outcome::Unpublished
        );
        assert_eq!(registry.record(station)?.beacon_timing(), Some(first));
        assert!(plan.validate(&registry).is_ok());

        assert_eq!(
            timing_update(&mut registry, station, &commands, ResultMode::Success)?,
            Outcome::Accepted
        );
        let second = registry
            .record(station)?
            .beacon_timing()
            .ok_or(Error::Target)?;
        assert_eq!(second.timing, first.timing);
        assert_ne!(second.revision, first.revision);
        assert_eq!(plan.validate(&registry), Err(filter::Error::Identity));
        let plan = filter::Plan::new(&registry, Receive::NORMAL, false, Some(station))
            .map_err(|_| Error::Target)?;
        assert_eq!(
            timing_update(
                &mut registry,
                station,
                &[BssCommand::Disable],
                ResultMode::Success
            )?,
            Outcome::Accepted
        );
        assert_eq!(registry.record(station)?.beacon_timing(), None);
        assert!(plan.validate(&registry).is_err());
        assert_eq!(
            timing_update(&mut registry, station, &commands, ResultMode::Success)?,
            Outcome::Accepted
        );
        let plan = filter::Plan::new(&registry, Receive::NORMAL, false, Some(station))
            .map_err(|_| Error::Target)?;
        registry.close(station)?;
        let ticket = registry.begin(station, Operation::Update)?;
        let mut bytes = [0; 64];
        let mut writer = Bss::new(registry.target(ticket)?, SELECTORS, &mut bytes)?;
        writer.basic(&registry, basic(station, BssState::Connected))?;
        let requests = [writer.finish()?];
        Plan::new(&registry, ticket, &requests)?.complete(&mut registry, Outcome::Accepted)?;
        registry.activate(station)?;
        assert_eq!(registry.record(station)?.beacon_timing(), None);
        assert!(plan.validate(&registry).is_err());
        Ok(())
    }

    #[test]
    fn beacon_timing_partial_updates_invalidate_authority() -> Result<(), Error> {
        for mode in [
            ResultMode::Partial,
            ResultMode::Ambiguous,
            ResultMode::Rejected,
        ] {
            let mut registry = Registry::new(EPOCH);
            let station = install(
                &mut registry,
                Connection::InfrastructureStation,
                BssState::Connected,
            )?;
            let commands = [BssCommand::Disable, BssCommand::BeaconTiming(timing())];
            assert_eq!(
                timing_update(&mut registry, station, &commands[1..], ResultMode::Success)?,
                Outcome::Accepted
            );
            assert!(registry.record(station)?.beacon_timing().is_some());
            assert_eq!(
                timing_update(&mut registry, station, &commands, mode)?,
                Outcome::Failed
            );
            let record = registry.record(station)?;
            assert_eq!(record.phase, Phase::Faulted);
            assert_eq!(record.bss_profile(), None);
            assert_eq!(record.beacon_timing(), None);
        }
        Ok(())
    }

    #[test]
    fn global_filter_rejects_conflicting_or_unqualified_beacon_owners() -> Result<(), Error> {
        use wireless_mt7925::filter::{self, Receive};
        for (role, state, qualified) in [
            (Connection::InfrastructureStation, BssState::Connected, true),
            (
                Connection::InfrastructureStation,
                BssState::Disconnected,
                false,
            ),
            (Connection::InfrastructureAp, BssState::Connected, false),
            (Connection::P2pClient, BssState::Connected, false),
        ] {
            let mut registry = Registry::new(EPOCH);
            let station = install(&mut registry, role, state)?;
            assert_eq!(
                timing_update(
                    &mut registry,
                    station,
                    &[BssCommand::BeaconTiming(timing())],
                    ResultMode::Success
                )?,
                Outcome::Accepted
            );
            assert_eq!(
                filter::Plan::new(&registry, Receive::NORMAL, false, Some(station)).is_ok(),
                qualified
            );
            assert_eq!(
                filter::Plan::new(&registry, Receive::NORMAL, true, Some(station)),
                Err(filter::Error::Conflict)
            );
            assert_eq!(
                filter::Plan::new(
                    &registry,
                    Receive {
                        other_bss: true,
                        ..Receive::NORMAL
                    },
                    false,
                    Some(station)
                ),
                Err(filter::Error::Conflict)
            );
            let other = registry.reserve_interface()?;
            if qualified {
                assert_eq!(
                    filter::Plan::new(&registry, Receive::NORMAL, false, Some(station)),
                    Err(filter::Error::Conflict)
                );
            }
            registry.cancel(other)?;
            registry.close(station)?;
            assert_eq!(
                filter::Plan::new(&registry, Receive::NORMAL, false, Some(station)),
                Err(filter::Error::Identity)
            );
        }
        Ok(())
    }

    const fn receive_flags(flags: u8) -> wireless_mt7925::filter::Receive {
        wireless_mt7925::filter::Receive {
            failed_fcs: flags & 1 != 0,
            control: flags & 2 != 0,
            other_bss: flags & 4 != 0,
        }
    }

    #[test]
    fn rx_filter_wire_modes_and_consumer_union() {
        use wireless_mt7925::filter::{self, Request};
        for a in 0..8 {
            for b in 0..8 {
                assert_eq!(
                    receive_flags(a).union(receive_flags(b)),
                    receive_flags(a | b)
                );
            }
            let receive = receive_flags(a);
            let mut expected = [0; filter::BYTES];
            expected[4] = 12;
            expected[6] = 68;
            expected[15] = 0x80;
            expected[12] = (u8::from(a & 1 != 0) << 2)
                | (u8::from(a & 2 != 0) << 5)
                | (u8::from(a & 4 != 0) << 6);
            assert_eq!(Request::Classes(receive).encode(), expected);
        }
        for (drop, op) in [(false, 2), (true, 1)] {
            let mut expected = [0; filter::BYTES];
            expected[4] = 12;
            expected[6] = 68;
            expected[8] = 1;
            expected[17] = 8;
            expected[20] = op;
            assert_eq!(Request::DropOtherBeacons(drop).encode(), expected);
        }
    }

    fn assert_filter_commands(mock: &mut Mock, expected: &[wireless_mt7925::filter::Request]) {
        assert_eq!(mock.attempts.len(), expected.len());
        for ((cid, payload), request) in mock.attempts.drain(..).zip(expected) {
            assert_eq!(cid, 8);
            assert_eq!(payload, request.encode());
        }
    }

    #[test]
    fn rx_filter_acknowledged_transitions_and_offchannel_clear() -> Result<(), Error> {
        use wireless_mt7925::filter::{self, Owner, Receive, Request};
        let mut registry = Registry::new(EPOCH);
        let station = install(
            &mut registry,
            Connection::InfrastructureStation,
            BssState::Connected,
        )?;
        timing_update(
            &mut registry,
            station,
            &[BssCommand::BeaconTiming(timing())],
            ResultMode::Success,
        )?;
        let mut owner = Owner::new(EPOCH);
        let mut mock = Mock {
            ingress: mcu_rx::Fixture::default(),
            mode: ResultMode::Success,
            attempts: Vec::new(),
            response: [0; 52],
        };
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 64];
        let normal = Receive::NORMAL;
        let clear = Request::DropOtherBeacons(false);
        let set = Request::DropOtherBeacons(true);
        assert!(owner.applied().is_none());
        owner
            .allow_other_beacons(&mut SessionTransport::new(
                &mut session,
                &mut mock,
                &mut scratch,
            ))
            .map_err(|_| Error::Target)?;
        assert_filter_commands(&mut mock, &[clear, Request::Classes(normal), clear]);
        let plan = filter::Plan::new(&registry, normal, false, Some(station))
            .map_err(|_| Error::Target)?;
        owner
            .apply(
                &mut SessionTransport::new(&mut session, &mut mock, &mut scratch),
                plan,
            )
            .map_err(|_| Error::Target)?;
        assert_filter_commands(&mut mock, &[set]);
        assert_eq!(
            owner
                .applied()
                .and_then(|applied| applied.beacon)
                .map(|beacon| beacon.station),
            Some(station)
        );
        owner
            .apply(
                &mut SessionTransport::new(&mut session, &mut mock, &mut scratch),
                plan,
            )
            .map_err(|_| Error::Target)?;
        assert_filter_commands(&mut mock, &[]);

        let receive = Receive {
            control: true,
            failed_fcs: true,
            ..normal
        };
        let plan = filter::Plan::new(&registry, receive, false, Some(station))
            .map_err(|_| Error::Target)?;
        owner
            .apply(
                &mut SessionTransport::new(&mut session, &mut mock, &mut scratch),
                plan,
            )
            .map_err(|_| Error::Target)?;
        assert_filter_commands(&mut mock, &[clear, Request::Classes(receive), set]);
        owner
            .allow_other_beacons(&mut SessionTransport::new(
                &mut session,
                &mut mock,
                &mut scratch,
            ))
            .map_err(|_| Error::Target)?;
        assert_filter_commands(&mut mock, &[clear]);
        assert_eq!(
            owner.applied(),
            Some(filter::Applied {
                receive,
                beacon: None
            })
        );
        assert!(registry.record(station)?.beacon_timing().is_some());
        owner
            .allow_other_beacons(&mut SessionTransport::new(
                &mut session,
                &mut mock,
                &mut scratch,
            ))
            .map_err(|_| Error::Target)?;
        assert_filter_commands(&mut mock, &[]);
        Ok(())
    }

    #[test]
    fn rx_filter_resume_replays_committed_receive_classes() -> Result<(), Error> {
        use wireless_mt7925::filter::{self, Owner, Request};
        let registry = Registry::new(EPOCH);
        let mut owner = Owner::new(EPOCH);
        let mut mock = Mock {
            ingress: mcu_rx::Fixture::default(),
            mode: ResultMode::Success,
            attempts: Vec::new(),
            response: [0; 52],
        };
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 64];
        let receive = receive_flags(7);
        let clear = Request::DropOtherBeacons(false);
        let plan = filter::Plan::new(&registry, receive, true, None).map_err(|_| Error::Target)?;
        owner
            .apply(
                &mut SessionTransport::new(&mut session, &mut mock, &mut scratch),
                plan,
            )
            .map_err(|_| Error::Target)?;
        assert_filter_commands(&mut mock, &[clear, Request::Classes(receive), clear]);
        owner.invalidate();
        assert_eq!(owner.applied(), None);
        owner
            .allow_other_beacons(&mut SessionTransport::new(
                &mut session,
                &mut mock,
                &mut scratch,
            ))
            .map_err(|_| Error::Target)?;
        assert_filter_commands(&mut mock, &[clear, Request::Classes(receive), clear]);
        assert_eq!(
            owner.applied(),
            Some(filter::Applied {
                receive,
                beacon: None
            })
        );
        Ok(())
    }

    #[test]
    fn rx_filter_failure_preserves_only_definitely_unmodified_state() -> Result<(), Error> {
        use wireless_mt7925::filter::{self, Owner, Receive, Request};
        let registry = Registry::new(EPOCH);
        let mut owner = Owner::new(EPOCH);
        let mut mock = Mock {
            ingress: mcu_rx::Fixture::default(),
            mode: ResultMode::Success,
            attempts: Vec::new(),
            response: [0; 52],
        };
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 64];
        let normal = Receive::NORMAL;
        let clear = Request::DropOtherBeacons(false);
        owner
            .allow_other_beacons(&mut SessionTransport::new(
                &mut session,
                &mut mock,
                &mut scratch,
            ))
            .map_err(|_| Error::Target)?;
        assert_filter_commands(&mut mock, &[clear, Request::Classes(normal), clear]);
        let known = owner.applied();
        let receive = receive_flags(7);
        let plan = filter::Plan::new(&registry, receive, true, None).map_err(|_| Error::Target)?;
        mock.mode = ResultMode::Unpublished;
        assert!(
            owner
                .apply(
                    &mut SessionTransport::new(&mut session, &mut mock, &mut scratch),
                    plan
                )
                .is_err()
        );
        assert_filter_commands(&mut mock, &[Request::Classes(receive)]);
        assert_eq!(owner.applied(), known);

        mock.mode = ResultMode::Partial;
        assert!(
            owner
                .apply(
                    &mut SessionTransport::new(&mut session, &mut mock, &mut scratch),
                    plan
                )
                .is_err()
        );
        assert_filter_commands(&mut mock, &[Request::Classes(receive), clear]);
        assert_eq!(owner.applied(), None);
        mock.mode = ResultMode::Success;
        owner
            .allow_other_beacons(&mut SessionTransport::new(
                &mut session,
                &mut mock,
                &mut scratch,
            ))
            .map_err(|_| Error::Target)?;
        assert_filter_commands(&mut mock, &[clear, Request::Classes(normal), clear]);
        assert_eq!(owner.applied(), known);

        mock.mode = ResultMode::Rejected;
        assert!(
            owner
                .apply(
                    &mut SessionTransport::new(&mut session, &mut mock, &mut scratch),
                    plan
                )
                .is_err()
        );
        assert_filter_commands(&mut mock, &[Request::Classes(receive)]);
        assert_eq!(owner.applied(), None);
        mock.mode = ResultMode::Ambiguous;
        assert!(
            owner
                .allow_other_beacons(&mut SessionTransport::new(
                    &mut session,
                    &mut mock,
                    &mut scratch
                ))
                .is_err()
        );
        assert_filter_commands(&mut mock, &[clear]);
        assert_eq!(owner.applied(), None);
        mock.mode = ResultMode::Success;
        assert_eq!(
            owner.allow_other_beacons(&mut SessionTransport::new(
                &mut session,
                &mut mock,
                &mut scratch
            )),
            Err(filter::Failure::Admission)
        );
        assert_filter_commands(&mut mock, &[]);
        Ok(())
    }
}

fn expected_ba_payload(station: Station, bss: u8, own_mac: u8, enabled: bool) -> (u8, Vec<u8>) {
    let [lo, hi] = station.wlan.to_le_bytes();
    (
        3,
        vec![
            bss,
            lo,
            1,
            0,
            1,
            own_mac,
            hi,
            0,
            6,
            0,
            16,
            0,
            5,
            2,
            1,
            u8::from(enabled) << 5,
            123,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
        ],
    )
}

#[test]
fn active_peer_ba_batch_requires_all_links_and_reports_partial_programming() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let first = registry.reserve_interface()?;
    let second = registry.reserve_interface()?;
    activate(&mut registry, first)?;
    activate(&mut registry, second)?;
    let left = registry.reserve_peer(
        first,
        NonZeroU64::MIN,
        0,
        NonZeroU64::MIN.saturating_add(100),
    )?;
    let right = registry.reserve_peer(
        second,
        NonZeroU64::MIN,
        1,
        NonZeroU64::MIN.saturating_add(101),
    )?;
    activate(&mut registry, left)?;
    activate(&mut registry, right)?;
    let links = [
        control::BaLink {
            station: right,
            own_mac: 4,
        },
        control::BaLink {
            station: left,
            own_mac: 3,
        },
    ];
    let mut ba = control::BlockAck {
        tid: Tid::new(5).ok_or(Error::Geometry)?,
        direction: control::BaDirection::Recipient,
        start: Sequence::new(123),
        window: NonZeroU16::new(256).ok_or(Error::Geometry)?,
        amsdu: true,
        enabled: true,
    };
    assert!(control::BaBatch::new(&registry, NonZeroU64::MIN, ba, &links[..1]).is_err());
    assert!(control::BaBatch::new(&registry, NonZeroU64::MIN, ba, &[links[0]; 2]).is_err());
    for enabled in [true, false] {
        ba.enabled = enabled;
        for mode in [
            ResultMode::Success,
            ResultMode::Unpublished,
            ResultMode::Partial,
            ResultMode::Ambiguous,
            ResultMode::Rejected,
        ] {
            let batch = control::BaBatch::new(&registry, NonZeroU64::MIN, ba, &links)?;
            let mut mock = Mock {
                ingress: mcu_rx::Fixture::default(),
                mode,
                attempts: Vec::new(),
                response: [0; 52],
            };
            let mut session = Session::new(EPOCH);
            let mut scratch = [0; 64];
            let mut transport = SessionTransport::new(&mut session, &mut mock, &mut scratch);
            let result = batch.execute(&mut transport);
            let expected = match mode {
                ResultMode::Success => Outcome::Accepted,
                ResultMode::Unpublished => Outcome::Unpublished,
                _ => Outcome::Failed,
            };
            assert_eq!(
                result.map_or_else(|failure| failure.outcome, |()| Outcome::Accepted),
                expected
            );
            assert_eq!(mock.attempts[0], expected_ba_payload(left, 0, 3, enabled));
            if matches!(mode, ResultMode::Success | ResultMode::Partial) {
                assert_eq!(mock.attempts[1], expected_ba_payload(right, 1, 4, enabled));
            }
            assert_eq!(registry.record(left)?.phase, Phase::Active);
            assert_eq!(registry.record(right)?.phase, Phase::Active);
        }
    }
    registry.close(right)?;
    assert!(control::BaBatch::new(&registry, NonZeroU64::MIN, ba, &links).is_err());
    Ok(())
}

const fn association_channel() -> ChannelContext {
    let channel = Channel {
        band: Band::Ghz5,
        number: 36,
    };
    ChannelContext {
        control: channel,
        center: channel,
        second: None,
        width: Bandwidth::Mhz20,
        streams: [2, 2],
    }
}

fn initial_peer() -> Result<control::InitialPeer, Error> {
    peer_configuration(&[1, 8, 0x8c, 18, 0x98, 36, 0xb0, 72, 96, 108])
}

fn peer_configuration(ies: &[u8]) -> Result<control::InitialPeer, Error> {
    use wireless_mt7925::{
        capability::Capabilities,
        profile::{BandLimit, Limits, Modes, Profile, Role, Roles, Width},
    };
    let mut bytes = vec![3, 0, 0, 0, 7, 0, 10, 0];
    bytes.extend(MAC);
    bytes.extend([
        8, 0, 17, 0, 1, 1, 1, 3, 2, 1, 1, 1, 1, 1, 3, 1, 1, 24, 0, 5, 0, 1,
    ]);
    let caps = Capabilities::parse(&bytes).map_err(|_| Error::Geometry)?;
    let local = Profile::new(
        caps,
        Limits {
            roles: Roles::one(Role::Station),
            bands: [Some(BandLimit {
                width: Width::Mhz160,
                modes: Modes::ALL,
                power_dbm: 23,
            }); 3],
            streams: 2,
            random_scan: true,
        },
    )
    .map_err(|_| Error::Geometry)?
    .bands()
    .find(|band| band.band() == Band::Ghz5)
    .ok_or(Error::Geometry)?;
    Ok(control::InitialPeer {
        address: MAC,
        interval: 100,
        dtim: 2,
        channel: association_channel(),
        phy: control::InitialPhy::from_bss(local, ies)?,
        edca: wireless_mt7925::edca::Negotiated::from_ies(ies, false, false)
            .map_err(|_| Error::Geometry)?,
    })
}

/// Start with actual acknowledged BSS and `STA_REC` commands, rather than
/// manufacturing a registry state which never went through the encoder.
fn unassociated_interface(registry: &mut Registry) -> Result<Station, Error> {
    let interface = registry.reserve_interface()?;
    let ticket = registry.begin(interface, Operation::Install)?;
    let target = registry.target(ticket)?;
    let mut device = [0; 16];
    let mut bss = [0; 128];
    let dev = control::device(target, SELECTORS, LOCAL, true, &mut device)?;
    let mut record = Bss::new(target, SELECTORS, &mut bss)?;
    record.basic(registry, basic(interface, BssState::Disconnected))?;
    Plan::new(registry, ticket, &[dev, record.finish()?])?.complete(registry, Outcome::Accepted)?;
    registry.activate(interface)?;
    Ok(interface)
}

fn unassociated_peer(registry: &mut Registry) -> Result<(Station, Station), Error> {
    let interface = unassociated_interface(registry)?;
    let peer = unassociated_peer_on(registry, interface)?;
    Ok((interface, peer))
}

fn unassociated_peer_on(registry: &mut Registry, interface: Station) -> Result<Station, Error> {
    let peer = registry.reserve_peer(
        interface,
        NonZeroU64::MIN,
        0,
        NonZeroU64::MIN.saturating_add(100),
    )?;
    let ticket = registry.begin(peer, Operation::Install)?;
    let initial = initial_peer()?;
    let target = registry.target(ticket)?;
    let mut bss_bytes = [0; 128];
    let mut sta_bytes = [0; 128];
    let mut edca = [0; 52];
    let requests = [
        initial.bss(registry, target, LOCAL, &mut bss_bytes)?,
        initial.station(registry, target, &mut sta_bytes)?,
        initial.contention(registry, target, &mut edca)?,
    ];
    let plan = Plan::new(registry, ticket, &requests)?;
    assert_eq!(
        execute_association(&plan, ResultMode::Success),
        Outcome::Accepted
    );
    plan.complete(registry, Outcome::Accepted)?;
    assert_eq!(
        registry.tx_bss(interface)?.ok_or(Error::Target)?.channel,
        Some(initial.channel)
    );
    let program = registry.record(peer)?.peer_program().ok_or(Error::Target)?;
    assert_eq!(program.address, initial.address);
    assert_eq!(program.state, StationState::None);
    assert_eq!(program.aid, 0);
    registry.activate(peer)?;
    Ok(peer)
}

#[test]
fn station_operating_mode_follows_peer_receive_map_and_selected_channel() -> Result<(), Error> {
    for (width, center, rx, tx, opmode) in [
        (Bandwidth::Mhz20, 36, 0xfa, 0xfe, 0x20),
        (Bandwidth::Mhz40, 38, 0xfe, 0xfa, 0x11),
        (Bandwidth::Mhz80, 42, 0xfa, 0xfe, 0x22),
        (Bandwidth::Mhz80, 42, 0xfe, 0xfa, 0x12),
    ] {
        let mut registry = Registry::new(EPOCH);
        let interface = unassociated_interface(&mut registry)?;
        let peer = registry.reserve_peer(
            interface,
            NonZeroU64::MIN,
            0,
            NonZeroU64::MIN.saturating_add(100),
        )?;
        let ticket = registry.begin(peer, Operation::Install)?;
        let target = registry.target(ticket)?;
        let mut ies = vec![1, 3, 0x8c, 0x98, 0xb0, 45, 26, 2, 0, 0, 0xff, 0xff];
        ies.extend([0; 21]);
        ies.extend([191, 12, 0, 0, 0, 0, rx, 0xff, 0, 0, tx, 0xff, 0, 0]);
        let mut initial = peer_configuration(&ies)?;
        initial.channel.width = width;
        initial.channel.center.number = center;
        let mut bss = [0; 192];
        let mut sta = [0; 512];
        let mut edca = [0; 52];
        let requests = [
            initial.bss(&registry, target, LOCAL, &mut bss)?,
            initial.station(&registry, target, &mut sta)?,
            initial.contention(&registry, target, &mut edca)?,
        ];
        // STATE v2 has a 12-byte body, with the operating mode after flags.
        let state = [7, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, opmode, 0, 0, 0];
        assert!(
            requests[1]
                .bytes()
                .windows(state.len())
                .any(|row| row == state)
        );
        Plan::new(&registry, ticket, &requests)?.complete(&mut registry, Outcome::Accepted)?;
        let program = registry.record(peer)?.peer_program().ok_or(Error::Target)?;
        assert_eq!(program.vht_opmode, Some(opmode));
        registry.activate(peer)?;
        let auth = registry.begin_advance(peer, StationState::Authenticated)?;
        let mut update = Sta::new(registry.target(auth)?, SELECTORS, &mut sta)?;
        update.state(StationState::Authenticated, None)?;
        assert!(Plan::new(&registry, auth, &[update.finish()?]).is_err());
        let mut update = Sta::new(registry.target(auth)?, SELECTORS, &mut sta)?;
        update.state(StationState::Authenticated, program.vht_opmode)?;
        Plan::new(&registry, auth, &[update.finish()?])?
            .complete(&mut registry, Outcome::Accepted)?;
    }
    Ok(())
}

#[test]
fn prepared_client_can_transmit_the_first_authentication_frame() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (interface, _) = unassociated_peer(&mut registry)?;
    let bss = registry.tx_bss_ref(interface)?.ok_or(Error::Target)?;
    assert_eq!(
        bss.membership,
        Some(control::BssMembership {
            mode: control::BssMode::Single,
            mac: LOCAL,
        })
    );
    let link = wireless_mt7925::mac_tx::Link::management(bss, initial_peer()?.phy.peer())
        .map_err(|_| Error::Target)?;
    assert!(!link.mld);
    assert_eq!(link.own_mac, SELECTORS.own_mac);
    Ok(())
}

#[test]
fn preparation_failure_retains_the_original_firmware_prefix() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let interface = unassociated_interface(&mut registry)?;
    let peer = registry.reserve_peer(
        interface,
        NonZeroU64::MIN,
        0,
        NonZeroU64::MIN.saturating_add(100),
    )?;
    let ticket = registry.begin(peer, Operation::Install)?;
    let target = registry.target(ticket)?;
    let mut bss_bytes = [0; 128];
    let mut sta_bytes = [0; 128];
    let initial = initial_peer()?;
    assert!(matches!(
        initial.bss(&registry, target, MAC, &mut bss_bytes),
        Err(Error::Target)
    ));
    assert!(
        control::InitialPeer {
            address: [0; 6],
            ..initial
        }
        .bss(&registry, target, LOCAL, &mut bss_bytes)
        .is_err()
    );
    assert!(
        control::InitialPeer {
            interval: 0,
            ..initial
        }
        .station(&registry, target, &mut sta_bytes)
        .is_err()
    );
    let mut edca = [0; 52];
    let requests = [
        initial.bss(&registry, target, LOCAL, &mut bss_bytes)?,
        initial.station(&registry, target, &mut sta_bytes)?,
        initial.contention(&registry, target, &mut edca)?,
    ];
    // The first firmware command still reaches the radio on a partial
    // failure. Its BSS_INFO_MLD must identify our interface, not the AP.
    assert_eq!(
        requests[0].bytes().get(44..64),
        Some(
            [
                26, 0, 20, 0, 255, 32, 2, 0, 0, 0, 0, 9, 255, 255, 0, 0, 0, 0, 0, 0
            ]
            .as_slice()
        )
    );
    let plan = Plan::new(&registry, ticket, &requests)?;
    let outcome = execute_association(&plan, ResultMode::Partial);
    assert_eq!(outcome, Outcome::Failed);
    plan.complete(&mut registry, outcome)?;
    assert_eq!(registry.record(peer)?.phase, Phase::Faulted);
    assert!(registry.tx_bss(interface)?.is_none());
    assert!(registry.cancel(peer).is_err());
    assert!(registry.activate(peer).is_err());
    assert!(
        registry
            .reserve_peer(
                interface,
                NonZeroU64::MIN,
                0,
                NonZeroU64::MIN.saturating_add(100)
            )
            .is_err()
    );
    Ok(())
}

fn reject_key_during_advance(registry: &Registry, peer: Station) -> Result<(), Error> {
    use wireless_mac80211::rx_security::{Algorithm, Install, Keys, Scope};
    use wireless_mt7925::key::{Batch, Binding, Inventory};
    let mut keys = Keys::new(
        Scope::Pairwise {
            peer: NonZeroU64::MIN,
        },
        false,
    );
    let mut material = Some([42u8; 16]);
    let Install::Program(operation) = keys
        .stage(0, Algorithm::Ccmp128, None, &mut material, &mut None)
        .map_err(|_| Error::Geometry)?
    else {
        return Err(Error::Target);
    };
    let mut inventory = Inventory::new();
    assert!(
        Batch::initial(
            registry,
            &keys,
            operation,
            &[Binding {
                station: peer,
                address: MAC,
                bssid: MAC,
                own_mac: 0
            }],
            &mut inventory
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn first_association_updates_original_wcid_and_bss_without_reactivation() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (interface, peer) = unassociated_peer(&mut registry)?;
    let peer_activation = registry.record(peer)?.activation();
    let interface_activation = registry.record(interface)?.activation();
    let old_bss = registry.record(interface)?.bss_profile();
    let auth = registry.begin_advance(peer, StationState::Authenticated)?;
    assert_eq!(
        registry
            .active(EPOCH, peer.wlan)
            .map(wireless_mt7925::station::Record::activation),
        Some(peer_activation)
    );
    assert!(registry.close(peer).is_err());
    assert!(
        registry
            .begin_advance(peer, StationState::Associated)
            .is_err()
    );
    reject_key_during_advance(&registry, peer)?;
    let mut bytes = [0; 256];
    let mut sta = Sta::new(registry.target(auth)?, SELECTORS, &mut bytes)?;
    sta.state(StationState::Authenticated, None)?;
    Plan::new(&registry, auth, &[sta.finish()?])?.complete(&mut registry, Outcome::Accepted)?;
    assert_eq!(
        registry
            .record(peer)?
            .peer_program()
            .map(|program| program.state),
        Some(StationState::Authenticated)
    );
    assert_eq!(registry.record(interface)?.bss_profile(), old_bss);
    assert!(
        registry
            .begin_advance(peer, StationState::Authenticated)
            .is_err()
    );

    let assoc = registry.begin_advance(peer, StationState::Associated)?;
    let target = registry.target(assoc)?;
    // An associated state alone cannot stand in for the actual BSS update.
    let mut sta = Sta::new(target, SELECTORS, &mut bytes)?;
    sta.state(StationState::Associated, None)?;
    let request = sta.finish()?;
    assert!(Plan::new(&registry, assoc, &[request]).is_err());
    let mut bss_bytes = [0; 128];
    // The AP negotiates a smaller legacy rate set in its association
    // response than in its original beacon. Firmware must receive that
    // exact result, on the same station and BSS.
    let response = peer_configuration(&[1, 3, 0x8c, 0x98, 0xb0])?;
    assert!(
        control::InitialPeer {
            address: [2, 0, 0, 0, 0, 8],
            ..response
        }
        .associated_station(&registry, target, 42, &mut bytes)
        .is_err()
    );
    assert!(response.station(&registry, target, &mut bytes).is_err());
    let mut edca = [0; 52];
    let requests = [
        response.associated_bss(&registry, target, &mut bss_bytes)?,
        response.associated_station(&registry, target, 42, &mut bytes)?,
        response.contention(&registry, target, &mut edca)?,
    ];
    assert!(Plan::new(&registry, assoc, &requests[..2]).is_err());
    assert_eq!(requests[1].association_id(), Some(42));
    // Legacy STAREC rate bits use the Connac OFDM offset (six).
    assert_eq!(&requests[1].bytes()[44..46], &(0x15u16 << 6).to_le_bytes());
    let plan = Plan::new(&registry, assoc, &requests)?;
    assert_eq!(
        execute_association(&plan, ResultMode::Success),
        Outcome::Accepted
    );
    plan.complete(&mut registry, Outcome::Accepted)?;
    let record = registry.active(EPOCH, peer.wlan).ok_or(Error::Target)?;
    assert_eq!(record.activation(), peer_activation);
    assert_eq!(record.peer_program().map(|program| program.aid), Some(42));
    assert_eq!(
        record.peer_program().map(|program| program.state),
        Some(StationState::Associated)
    );
    assert_eq!(
        registry.record(interface)?.activation(),
        interface_activation
    );
    let profile = registry
        .record(interface)?
        .bss_profile()
        .ok_or(Error::Target)?;
    assert_eq!(profile.state, BssState::Connected);
    assert_eq!(profile.revision(), assoc);
    assert_eq!(
        registry.tx_bss(interface)?.ok_or(Error::Target)?.edca,
        Some(response.edca.queues)
    );
    assert!(
        registry
            .begin_advance(peer, StationState::Associated)
            .is_err()
    );
    Ok(())
}

#[test]
fn deactivation_retains_exact_client_basic_and_never_reopens_admission() -> Result<(), Error> {
    for mode in [
        ResultMode::Success,
        ResultMode::Unpublished,
        ResultMode::Partial,
        ResultMode::Ambiguous,
        ResultMode::Rejected,
    ] {
        let expected_outcome = match mode {
            ResultMode::Success => Outcome::Accepted,
            ResultMode::Unpublished => Outcome::Unpublished,
            _ => Outcome::Failed,
        };
        let mut registry = Registry::new(EPOCH);
        let (interface, peer) = unassociated_peer(&mut registry)?;
        let original = associate_for_disconnect(&mut registry, peer)?;
        let previous = registry.tx_bss(interface)?.ok_or(Error::Target)?;
        assert!(registry.close(interface).is_err());
        registry.close(peer)?;
        registry.close(interface)?;
        let ticket = registry.begin(interface, Operation::Update)?;
        let mut output = [0; 36];
        assert!(control::deactivate_client(&registry, ticket, interface, &mut output).is_err());
        let request = control::deactivate_client(&registry, ticket, peer, &mut output)?;
        let mut expected = original;
        expected[8] = 0;
        expected[16] = 1;
        assert_eq!(request.bytes(), expected);
        let mut disable = [0; 8];
        let mut arp = [0; 12];
        let target = registry.target(ticket)?;
        let requests = [
            control::bss_power(
                &registry,
                target,
                previous.selectors,
                wireless_mt7925::pm::BssCommand::Disable,
                &mut disable,
            )?,
            control::bss_power(
                &registry,
                target,
                previous.selectors,
                wireless_mt7925::pm::BssCommand::Arp(&[]),
                &mut arp,
            )?,
            request,
        ];
        let plan = Plan::new(&registry, ticket, &requests)?;
        assert!(!plan.requires_rf_admission());
        assert!(plan.changes_bss());
        let outcome = execute_deactivation(&plan, mode, &requests);
        assert_eq!(outcome, expected_outcome);
        plan.complete(&mut registry, outcome)?;
        assert_eq!(registry.record(peer)?.phase, Phase::Closing);
        assert!(registry.active(EPOCH, interface.wlan).is_none());
        assert!(control::deactivate_client(&registry, ticket, peer, &mut output).is_err());
        match outcome {
            Outcome::Accepted => {
                let profile = registry
                    .record(interface)?
                    .bss_profile()
                    .ok_or(Error::Target)?;
                assert_eq!(profile.state, BssState::Inactive);
                assert_eq!(profile.revision(), ticket);
                assert_eq!(registry.record(interface)?.phase, Phase::Reconfigured);
                let current = registry.tx_bss(interface)?.ok_or(Error::Target)?;
                assert_eq!(current.channel, previous.channel);
                assert_eq!(current.selectors, previous.selectors);
                assert_eq!(current.broadcast, previous.broadcast);
                assert_eq!(current.edca, previous.edca);
                assert_eq!(current.basic_station(), peer);
                assert!(registry.activate(interface).is_err());
                // Now the original STA removal can run with the parent
                // still closed; the receipt does not reactivate it.
                let removal = registry.begin(peer, Operation::Remove)?;
                let mut sta_remove = [0; 20];
                let request = Sta::peer_removal(&registry, removal, &mut sta_remove)?;
                Plan::new(&registry, removal, &[request])?
                    .complete(&mut registry, Outcome::Accepted)?;
                assert!(registry.removed(removal).is_ok());
                assert!(registry.activate(interface).is_err());
                assert_eq!(registry.record(interface)?.phase, Phase::Reconfigured);
            }
            Outcome::Unpublished => {
                assert_eq!(registry.tx_bss(interface)?, Some(previous));
                assert_eq!(registry.record(interface)?.phase, Phase::Closing);
            }
            Outcome::Failed => {
                assert!(registry.tx_bss(interface)?.is_none());
                assert_eq!(registry.record(interface)?.phase, Phase::Faulted);
            }
        }
    }
    Ok(())
}

#[test]
fn deactivation_retires_a_preassociation_bss_without_reopening_it() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (interface, peer) = unassociated_peer(&mut registry)?;
    let previous = registry.tx_bss(interface)?.ok_or(Error::Target)?;
    assert_eq!(
        registry
            .record(interface)?
            .bss_profile()
            .ok_or(Error::Target)?
            .state,
        BssState::Disconnected,
    );
    registry.close(peer)?;
    registry.close(interface)?;
    let ticket = registry.begin(interface, Operation::Update)?;
    let mut output = [0; 36];
    let request = control::deactivate_client(&registry, ticket, peer, &mut output)?;
    assert_eq!(request.bytes()[8], 0);
    assert_eq!(request.bytes()[16], 1);
    let requests = [request];
    let plan = Plan::new(&registry, ticket, &requests)?;
    assert!(!plan.requires_rf_admission());
    plan.complete(&mut registry, Outcome::Accepted)?;
    let current = registry.tx_bss(interface)?.ok_or(Error::Target)?;
    assert_eq!(current.basic_station(), peer);
    assert_eq!(current.channel, previous.channel);
    assert_eq!(
        registry
            .record(interface)?
            .bss_profile()
            .ok_or(Error::Target)?
            .state,
        BssState::Inactive,
    );
    assert!(registry.activate(interface).is_err());
    let removal = registry.begin(peer, Operation::Remove)?;
    let mut bytes = [0; 20];
    let request = Sta::peer_removal(&registry, removal, &mut bytes)?;
    Plan::new(&registry, removal, &[request])?.complete(&mut registry, Outcome::Accepted)?;
    assert!(registry.removed(removal).is_ok());
    assert!(registry.activate(interface).is_err());
    Ok(())
}

fn associate_for_disconnect(registry: &mut Registry, peer: Station) -> Result<Vec<u8>, Error> {
    let interface = registry.interface(peer)?.0;
    let selectors = registry.tx_bss(interface)?.ok_or(Error::Target)?.selectors;
    let auth = registry.begin_advance(peer, StationState::Authenticated)?;
    let mut sta_bytes = [0; 256];
    let mut sta = Sta::new(registry.target(auth)?, selectors, &mut sta_bytes)?;
    sta.state(StationState::Authenticated, None)?;
    Plan::new(registry, auth, &[sta.finish()?])?.complete(registry, Outcome::Accepted)?;
    let assoc = registry.begin_advance(peer, StationState::Associated)?;
    let target = registry.target(assoc)?;
    let response = peer_configuration(&[1, 3, 0x8c, 0x98, 0xb0])?;
    let mut bss_bytes = [0; 128];
    let mut edca = [0; 52];
    let requests = [
        response.associated_bss(registry, target, &mut bss_bytes)?,
        response.associated_station(registry, target, 42, &mut sta_bytes)?,
        response.contention(registry, target, &mut edca)?,
    ];
    let original = requests[0].bytes()[..36].to_vec();
    Plan::new(registry, assoc, &requests)?.complete(registry, Outcome::Accepted)?;
    Ok(original)
}

fn execute_deactivation(
    plan: &Plan<'_>,
    mode: ResultMode,
    requests: &[control::Request<'_>],
) -> Outcome {
    let mut mock = Mock {
        ingress: mcu_rx::Fixture::default(),
        mode,
        attempts: Vec::new(),
        response: [0; 52],
    };
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 64];
    let mut transport = SessionTransport::new(&mut session, &mut mock, &mut scratch);
    let outcome = plan
        .execute(&mut transport)
        .map_or_else(|failure| failure.outcome, |()| Outcome::Accepted);
    let expected_ids: &[u8] = match mode {
        ResultMode::Success => &[2, 6, 2],
        ResultMode::Partial => &[2, 6],
        _ => &[2],
    };
    assert_eq!(
        mock.attempts
            .iter()
            .map(|(command, _)| *command)
            .collect::<Vec<_>>(),
        expected_ids
    );
    for ((_, payload), request) in mock.attempts.iter().zip(requests) {
        assert_eq!(payload.as_slice(), request.bytes());
    }
    outcome
}

fn execute_association(plan: &Plan<'_>, mode: ResultMode) -> Outcome {
    let mut mock = Mock {
        ingress: mcu_rx::Fixture::default(),
        mode,
        attempts: Vec::new(),
        response: [0; 52],
    };
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 64];
    let mut transport = SessionTransport::new(&mut session, &mut mock, &mut scratch);
    let outcome = plan
        .execute(&mut transport)
        .map_or_else(|failure| failure.outcome, |()| Outcome::Accepted);
    assert_eq!(
        mock.attempts
            .iter()
            .map(|(command, _)| *command)
            .collect::<Vec<_>>(),
        if matches!(mode, ResultMode::Partial) {
            &[2, 3][..]
        } else {
            &[2, 3, 4][..]
        }
    );
    outcome
}

#[test]
fn live_association_rejects_rebinding_and_retains_failed_firmware_prefix() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (interface, peer) = unassociated_peer(&mut registry)?;
    let original = registry.record(peer)?;
    let first = registry.begin_advance(peer, StationState::Associated)?;
    let target = registry.target(first)?;
    let mut sta_bytes = [0; 256];
    let mut bss_bytes = [0; 128];
    let mut sta = Sta::new(target, SELECTORS, &mut sta_bytes)?;
    sta.basic(BasicStation {
        connection: Connection::InfrastructureAp,
        address: [2, 1, 2, 3, 4, 6],
        aid: 42,
        qos: true,
        newly: false,
    })?;
    sta.state(StationState::Associated, None)?;
    let mut bss = Bss::new(target, SELECTORS, &mut bss_bytes)?;
    bss.basic(
        &registry,
        BasicBss {
            station: peer,
            ..basic(interface, BssState::Connected)
        },
    )?;
    bss.channel(association_channel())?;
    let bss = bss.finish()?;
    assert!(Plan::new(&registry, first, &[bss, sta.finish()?]).is_err());
    registry.complete(first, Outcome::Unpublished)?;
    assert_eq!(registry.record(peer)?, original);

    let second = registry.begin_advance(peer, StationState::Associated)?;
    assert_ne!(first, second);
    let target = registry.target(second)?;
    let mut sta = Sta::new(target, SELECTORS, &mut sta_bytes)?;
    sta.basic(BasicStation {
        connection: Connection::InfrastructureAp,
        address: MAC,
        aid: 42,
        qos: true,
        newly: false,
    })?;
    sta.phy(PeerPhy {
        band: Band::Ghz5,
        basic_rates: 0x15,
        modes: 2,
        ampdu_exponent: 0,
        ampdu_density: 0,
    })?;
    sta.rates(Band::Ghz5, 0xff, None)?;
    sta.state(StationState::Associated, None)?;
    let sta = sta.finish()?;
    let mut bss = Bss::new(target, SELECTORS, &mut bss_bytes)?;
    bss.basic(
        &registry,
        BasicBss {
            station: peer,
            bssid: [2, 1, 2, 3, 4, 6],
            ..basic(interface, BssState::Connected)
        },
    )?;
    bss.channel(association_channel())?;
    assert!(Plan::new(&registry, second, &[bss.finish()?, sta]).is_err());
    let mut bss = Bss::new(target, SELECTORS, &mut bss_bytes)?;
    bss.basic(
        &registry,
        BasicBss {
            station: peer,
            ..basic(interface, BssState::Connected)
        },
    )?;
    // The BSS acknowledgement followed by a failed STA_REC is ambiguous:
    // neither the old profile nor the WCID may be reused.
    bss.channel(association_channel())?;
    let mut edca_bytes = [0; 52];
    let edca = control::edca(
        target,
        SELECTORS,
        wireless_mt7925::edca::Queues::default(),
        &mut edca_bytes,
    )?;
    let requests = [bss.finish()?, sta, edca];
    let plan = Plan::new(&registry, second, &requests)?;
    let outcome = execute_association(&plan, ResultMode::Partial);
    assert_eq!(outcome, Outcome::Failed);
    plan.complete(&mut registry, outcome)?;
    assert_eq!(registry.record(peer)?.phase, Phase::Faulted);
    assert_eq!(registry.record(interface)?.bss_profile(), None);
    assert!(registry.active(EPOCH, peer.wlan).is_none());
    assert!(
        registry
            .begin_advance(peer, StationState::Associated)
            .is_err()
    );
    Ok(())
}

#[test]
fn rejected_contention_after_association_records_fences_bss_and_peer() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let (interface, peer) = unassociated_peer(&mut registry)?;
    let ticket = registry.begin_advance(peer, StationState::Authenticated)?;
    let mut sta_bytes = [0; 256];
    let mut auth = Sta::new(registry.target(ticket)?, SELECTORS, &mut sta_bytes)?;
    auth.state(StationState::Authenticated, None)?;
    Plan::new(&registry, ticket, &[auth.finish()?])?.complete(&mut registry, Outcome::Accepted)?;
    let ticket = registry.begin_advance(peer, StationState::Associated)?;
    let target = registry.target(ticket)?;
    let mut bss_bytes = [0; 128];
    let mut contention = [0; 52];
    let mut config = initial_peer()?;
    // Change the actual negotiated queue table relative to preparation.
    config.edca = wireless_mt7925::edca::Negotiated::defaults(true, false);
    let requests = [
        config.associated_bss(&registry, target, &mut bss_bytes)?,
        config.associated_station(&registry, target, 42, &mut sta_bytes)?,
        config.contention(&registry, target, &mut contention)?,
    ];
    assert!(Plan::new(&registry, ticket, &[requests[0], requests[2], requests[1]]).is_err());
    let plan = Plan::new(&registry, ticket, &requests)?;
    let outcome = execute_association(&plan, ResultMode::ContentionRejected);
    assert_eq!(outcome, Outcome::Failed);
    plan.complete(&mut registry, outcome)?;
    assert_eq!(registry.record(peer)?.phase, Phase::Faulted);
    assert_eq!(registry.record(interface)?.bss_profile(), None);
    assert!(registry.tx_bss(interface)?.is_none());
    assert!(registry.active(EPOCH, peer.wlan).is_none());
    Ok(())
}

#[path = "support/client_restore.rs"]
mod client_restore;
