// SPDX-License-Identifier: GPL-2.0-only
//! Reuse exact association, action protection and TX admission for SMPS.
use super::*;
use wireless_mac80211::{
    smps::{
        self, Capabilities, Capacity, Feature, Features, Mode, PeerReport, Signal, Smps, Streams,
        Width,
    },
    telemetry::{Clock, Scope, Stamp},
};

#[test]
fn smps_admission_uses_live_peer_link_and_original_notification() -> Test {
    let mut radio = radio()?;
    let (mut sta, id, link, prep) = station(1, Security::Controlled)?;
    let mut peer = check(radio.register(
        &sta,
        id,
        POLICY,
        KeyOwner::Hardware,
        [runtime::SequenceSource::Device; 16],
    ))?;
    associate(&mut sta, id, link, prep)?;
    let source = RxLink {
        connection: id,
        id: 0,
        lifetime: link.lifetime,
    };
    let identity = smps::Identity {
        scope: Scope {
            device: nz(71)?,
            radio: nz(72)?,
            interface: Some(id.interface()),
            link: Some(link.lifetime),
            peer: Some(peer.lifetime()),
        },
        epoch: nz(80)?,
    };
    let stamp = Stamp {
        clock: Clock {
            domain: nz(90)?,
            hz: nz(1_000_000_000)?,
        },
        ticks: 10,
    };
    let two = Streams::new(2).ok_or("streams")?;
    let capacity = Capacity {
        max: [2, 2, 2, 0],
        wide: [0; 8],
    };
    let mut state = check(smps::Peer::new(
        identity,
        Capabilities {
            features: Features::NONE.with(Feature::Smps),
            rx: capacity,
            tx_nsts: capacity,
        },
        Mode {
            smps: Smps::Off,
            width: Width::W80,
            rx: two,
            no_ldpc: false,
            he: None,
        },
        stamp,
    ))?;
    assert_eq!(
        peer.operating_mode_limit(&sta, source, &state, Width::W80, two, false),
        Err(Error::Admission)
    );
    stage_key(&mut peer, 0x31)?;
    authorize(&peer, &mut sta, true, 12)?;
    let old = check(peer.operating_mode_limit(&sta, source, &state, Width::W80, two, false))?;
    assert_eq!(old.nss, two);
    let mut bytes = [0; 27];
    check(mlme::wire::write_header(
        &mut bytes,
        13,
        link.peer.bytes(),
        link.local.bytes(),
    ))?;
    bytes[16..22].copy_from_slice(&link.peer.bytes());
    bytes[24..].copy_from_slice(&[7, 1, 1]);
    let report = PeerReport {
        identity,
        serial: 1,
        stamp: Stamp { ticks: 20, ..stamp },
        signal: Signal::Smps(Smps::Static),
    };
    let frame = ba_admitted(&bytes)?;
    assert_eq!(
        peer.operating_mode_receive(
            &sta,
            source,
            &mut state,
            &frame,
            PeerReport {
                signal: Signal::Smps(Smps::Dynamic),
                ..report
            }
        ),
        Err(Error::Protocol)
    );
    assert_eq!(
        peer.operating_mode_receive(
            &sta,
            RxLink {
                lifetime: nz(999)?,
                ..source
            },
            &mut state,
            &frame,
            report
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        peer.operating_mode_receive(
            &sta,
            source,
            &mut state,
            &frame,
            PeerReport {
                identity: smps::Identity {
                    epoch: nz(999)?,
                    ..identity
                },
                ..report
            }
        ),
        Err(Error::OperatingMode(smps::Error::Stale))
    );
    assert!(state.current(old, two, false));
    // A protected action without an admitted proof must never mutate state.
    bytes[1] |= 0x40;
    assert_eq!(
        peer.operating_mode_receive(&sta, source, &mut state, &ba_admitted(&bytes)?, report),
        Err(Error::Protection)
    );
    bytes[1] &= !0x40;
    check(peer.operating_mode_receive(&sta, source, &mut state, &ba_admitted(&bytes)?, report))?;
    assert!(!state.current(old, two, false));
    let limited = check(peer.operating_mode_limit(&sta, source, &state, Width::W80, two, false))?;
    assert_eq!(limited.nss.get(), 1);
    authorize(&peer, &mut sta, false, 30)?;
    assert_eq!(
        peer.operating_mode_limit(&sta, source, &state, Width::W80, two, false),
        Err(Error::Admission)
    );
    check(sta.down(40))?;
    assert!(
        peer.operating_mode_receive(
            &sta,
            source,
            &mut state,
            &ba_admitted(&bytes)?,
            PeerReport {
                serial: 2,
                ..report
            }
        )
        .is_err()
    );
    Ok(())
}
