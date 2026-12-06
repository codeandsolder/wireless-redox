// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use core::num::NonZeroU8;
use wireless_cfg80211::runtime::station::{ModeEvidence, Wake};
use wireless_mac80211::smps::{
    self, Admission, Capabilities, ChainProfile, ChainProfiles, Change, Demand, Features, Initial,
    Managed, Mode, Smps, Streams, Uplink, Width,
    wire::{Notification, Vht, VhtNss},
};

fn initial(gate: wireless_cfg80211::runtime::station::ModeGate) -> Test<Initial> {
    let streams = Streams::new(4).ok_or("streams")?;
    let caps = Capabilities {
        rx: streams,
        tx: streams,
        width: Width::Mhz160,
        features: Features::HT_SMPS.union(Features::VHT).union(Features::HE),
    };
    let mode = Mode {
        rx: streams,
        tx: streams,
        width: Width::Mhz20,
        smps: Smps::Off,
        uplink: Uplink::Enabled,
        er_su_disabled: false,
    };
    Ok(Initial {
        incarnation: nz(62)?,
        binding: gate.context().binding,
        addresses: gate.addresses(),
        role: smps::Role::Station,
        local_caps: caps,
        peer_caps: caps,
        chains: ChainProfiles {
            widths: [ChainProfile::DIRECT; 5],
        },
        local: mode,
        peer: mode,
        timeout_ms: NonZeroU32::new(100).ok_or("timeout")?,
    })
}

fn evidence() -> Test<ModeEvidence<'static>> {
    let four = NonZeroU8::new(4).ok_or("chains")?;
    let one = NonZeroU8::MIN;
    Ok(ModeEvidence {
        device: nz(61)?,
        multi_link: None,
        wake: Some(Wake::awake()),
        siblings: Demand {
            static_rx: one,
            dynamic_rx: one,
            tx: one,
            width: Width::Mhz20,
        },
        capacity: Demand {
            static_rx: four,
            dynamic_rx: four,
            tx: four,
            width: Width::Mhz160,
        },
        managed: Managed {
            power_save: false,
            tdls: false,
            eml_active: false,
        },
        service_preserved: true,
    })
}

fn reject_widening(
    authority: &mut smps::Authority,
    gate: wireless_cfg80211::runtime::station::ModeGate,
    streams: Streams,
) -> Test {
    let now = wireless_mac80211::telemetry::Stamp {
        clock: wireless_mac80211::telemetry::Clock {
            domain: nz(77)?,
            hz: nz(1000)?,
        },
        ticks: 6,
    };
    assert_eq!(
        authority.begin(
            Change::Vht {
                rx: streams,
                width: Width::Mhz80
            },
            gate.context(),
            now
        ),
        Err(smps::Error::Blocked)
    );
    Ok(())
}

#[test]
fn operating_mode_gate_uses_actual_mlme_grant_and_wake_at_every_publication() -> Test {
    let mut rf = rf_authority()?;
    let mut rf = rf.owner();
    let grant = grant(&mut rf, BSSID, 1)?;
    let mut inv = inventory()?;
    let mut reg = inv.registry();
    let (activation, link) = publish_link(&mut reg, &grant)?;
    let (sta, id) = connected(activation, link)?;
    let (_radio, _peer, route) = tx(&sta, id)?;
    let binding = check(LinkBinding::new(
        &reg,
        &mut rf,
        &sta,
        route,
        (activation, link),
        grant.ticket,
        5,
    ))?;
    let evidence = evidence()?;
    let gate = check(binding.mode_gate(&reg, &mut rf, &sta, route, evidence, 5))?;
    assert_eq!(gate.context().link_width, Width::Mhz20);
    assert_eq!(gate.context().capacity.width, Width::Mhz20);
    assert_eq!(gate.context().binding.scope.link, Some(link.lifetime()));
    assert_eq!(gate.context().binding.scope.peer, Some(nz(99)?));
    assert_eq!(gate.addresses().peer, BSSID);
    let initial = initial(gate)?;
    let streams = initial.local.tx;
    let mut authority = check(gate.initialize(initial))?;
    let selected = check(gate.selection(&authority, streams, None))?;
    assert_eq!(selected.mode.limit.width, Width::Mhz20);
    reject_widening(&mut authority, gate, streams)?;
    let asleep = check(binding.mode_gate(
        &reg,
        &mut rf,
        &sta,
        route,
        ModeEvidence {
            wake: None,
            ..evidence
        },
        6,
    ))?;
    assert_eq!(asleep.context().admission, Admission::Blocked);
    assert_eq!(
        asleep.validate(&authority, selected, streams, None),
        Err(Error::BUSY)
    );
    let service = check(binding.mode_gate(
        &reg,
        &mut rf,
        &sta,
        route,
        ModeEvidence {
            service_preserved: false,
            ..evidence
        },
        6,
    ))?;
    assert_eq!(
        service.validate(&authority, selected, streams, None),
        Err(Error::BUSY)
    );
    check(authority.observe(
        gate.context().binding,
        Notification::Vht(Vht {
            width: Width::Mhz20,
            nss: VhtNss::Receive(Streams::ONE),
        }),
    ))?;
    let fresh = check(binding.mode_gate(&reg, &mut rf, &sta, route, evidence, 7))?;
    assert_eq!(
        fresh.validate(&authority, selected, streams, None),
        Err(Error::STALE)
    );
    assert_eq!(
        check(fresh.selection(&authority, streams, None))?
            .mode
            .limit
            .streams,
        Streams::ONE
    );
    check(rf.revoke(grant.ticket, 8))?;
    assert!(
        binding
            .mode_gate(&reg, &mut rf, &sta, route, evidence, 9)
            .is_err()
    );
    Ok(())
}
