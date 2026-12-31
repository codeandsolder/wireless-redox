// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::ap_control::{Error, native::waveform};
use wireless_cfg80211::regulatory::{ChannelDef, Phy, Width};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::ap::BeaconTemplate;

fn ht() -> (Vec<u8>, Vec<u8>) {
    let mut head = vec![0; 36];
    head[0] = 0x80;
    head[32] = 100;
    head.extend([0, 3, b'l', b'a', b'b', 3, 1, 1, 45, 26]);
    head.extend([0; 26]);
    let mut tail = vec![61, 22, 1, 0];
    tail.extend([0; 20]);
    (head, tail)
}

fn check(head: &[u8], tail: &[u8]) -> Result<Phy, Error> {
    let def = ChannelDef::new(
        Channel {
            band: Band::Ghz2,
            number: 1,
        },
        Width::Mhz20,
        2_412_000,
        None,
        0,
    )
    .map_err(|_| Error::Unsupported)?;
    waveform(def, BeaconTemplate::new(head, tail)?)
}

#[test]
fn tim_split_disambiguates_ht_and_he() {
    let (head, mut tail) = ht();
    assert_eq!(check(&head, &tail), Ok(Phy::Ofdm));
    tail.extend([255, 22, 35]);
    tail.extend([0; 21]);
    assert_eq!(check(&head, &tail), Err(Error::Template));
    tail.extend([255, 7, 36, 0, 0, 0, 1, 0xfc, 0xff]);
    assert_eq!(check(&head, &tail), Ok(Phy::He));
    for tag in [59, 106, 107, 108] {
        let mut extra = tail.clone();
        extra.extend([255, 1, tag]);
        assert_eq!(check(&head, &extra), Err(Error::Unsupported));
    }
}

#[test]
fn inconsistent_beacons_do_not_select_a_fallback_waveform() {
    let (head, tail) = ht();
    for (index, value) in [(2, 6), (3, 1), (3, 4)] {
        let mut wrong = tail.clone();
        wrong[index] = value;
        assert_eq!(check(&head, &wrong), Err(Error::Template));
    }
    for suffix in [&[3, 1, 1][..], &[3, 1, 6], &tail, &[45, 0], &[255, 1, 36]] {
        let mut repeated = tail.clone();
        repeated.extend(suffix);
        assert_eq!(check(&head, &repeated), Err(Error::Template));
    }
    assert_eq!(check(&head, &[]), Err(Error::Template));
    assert_eq!(check(&head[..36], &[]), Err(Error::Unsupported));
}

#[test]
fn optional_he_fields_must_fit_their_own_elements() {
    let (head, mut tail) = ht();
    tail.extend([255, 8, 36, 0, 0x80, 0, 1, 0xfc, 0xff, 1]);
    let cap = tail.len();
    tail.extend([255, 24, 35]);
    let mut he = [0; 21];
    he[12] = 0x80;
    tail.extend(he);
    tail.extend([8, 0]);
    assert_eq!(check(&head, &tail), Ok(Phy::He));
    for (index, byte) in [(cap + 9, 8), (cap + 15, 0), (cap + 24, 0x78), (cap + 24, 0)] {
        let mut invalid = tail.clone();
        invalid[index] = byte;
        assert_eq!(check(&head, &invalid), Err(Error::Template));
    }
    tail[29] |= 2;
    assert_eq!(check(&head, &tail), Err(Error::Unsupported));
}

const RSNE: &[u8] = &[
    48, 26, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 8, 0xc0, 0, 0, 0, 0, 15,
    172, 6,
];

fn secure(head: &[u8], tail: &[u8]) -> Result<(), Error> {
    wireless_ath12k::ap_control::native::protected(BeaconTemplate::new(head, tail)?)
}

#[test]
fn require_exact_sae_ccmp_and_management_protection_across_tim() {
    let (mut head, mut tail) = ht();
    head[34] |= 0x10;
    assert_eq!(secure(&head, &tail), Err(Error::Template));
    head.extend(RSNE);
    assert_eq!(secure(&head, &tail), Ok(()));
    tail.extend(RSNE);
    assert_eq!(secure(&head, &tail), Err(Error::Template));
    head.truncate(head.len() - RSNE.len());
    assert_eq!(secure(&head, &tail), Ok(()));
    for (offset, value) in [(7, 2), (13, 2), (19, 2), (20, 0x80), (27, 11)] {
        let mut wrong = tail.clone();
        let base = wrong.len() - RSNE.len();
        wrong[base + offset] = value;
        assert_eq!(secure(&head, &wrong), Err(Error::Template));
    }
    head[34] = 0;
    assert_eq!(secure(&head, &tail), Err(Error::Template));
    head[34] = 0x10;
    head.extend([221, 4, 0, 0x50, 0xf2, 1]);
    assert_eq!(secure(&head, &tail), Err(Error::Template));
}

#[test]
fn host_managed_auxiliary_ies_do_not_request_probe_offload() -> Result<(), Error> {
    use wireless_ath12k::ap_control::native::host_ies;
    use wireless_cfg80211::dispatch::ap::Beacon;

    let (head, mut tail) = ht();
    let extras = &[127, 2, 1, 0, 244, 1, 0x20];
    tail.extend(extras);
    let frame = BeaconTemplate::new(&head, &tail)?;
    let mut beacon = Beacon {
        head: Some(&head),
        tail: Some(&tail),
        ies: Some(extras),
        probe_ies: Some(&[70, 5, 0, 0, 0, 0, 0]),
        assoc_ies: Some(extras),
        probe_response: None,
    };
    host_ies(beacon, frame)?;
    beacon.probe_response = Some(&[0x50]);
    assert_eq!(host_ies(beacon, frame), Err(Error::Unsupported));
    beacon.probe_response = None;
    beacon.ies = Some(&[127, 1, 0x01]);
    assert_eq!(host_ies(beacon, frame), Err(Error::Unsupported));
    beacon.ies = None;
    beacon.assoc_ies = Some(&[127, 3, 0]);
    assert_eq!(host_ies(beacon, frame), Err(Error::Template));
    Ok(())
}

#[test]
fn discovery_and_authenticated_host_ap_have_separate_roles_and_routes() {
    use wireless_ath12k::ap_control::native::Frontend::{Discovery, HostAp};
    use wireless_cfg80211::{
        dispatch::operations::implemented, inventory::capability::Role, nl80211::uapi as u,
    };

    let closed = Discovery.capabilities();
    assert!(closed.valid());
    assert_eq!(
        (closed.roles, closed.features, closed.extended),
        (0, 0, [0; 4])
    );
    let ap = HostAp.capabilities();
    assert!(ap.valid());
    assert_eq!(ap.roles, Role::Ap.bit());
    assert_eq!((ap.features, ap.max_links, ap.mlo_roles), (0, 1, 0));
    assert!(!ap.netns);
    assert_eq!(ap.extended, [(1 << 26) | (1 << 42) | (1 << 48), 0, 0, 0]);
    for cmd in 0..=u8::MAX {
        assert_eq!(
            Discovery.supports(cmd),
            matches!(cmd, u::NL80211_CMD_GET_WIPHY | u::NL80211_CMD_GET_INTERFACE)
        );
        if HostAp.supports(cmd) {
            assert!(implemented(cmd), "no dispatcher for command {cmd}");
        }
    }
    for cmd in [
        u::NL80211_CMD_REGISTER_BEACONS,
        u::NL80211_CMD_REGISTER_FRAME,
        u::NL80211_CMD_FRAME,
        u::NL80211_CMD_UNEXPECTED_FRAME,
        u::NL80211_CMD_START_AP,
        u::NL80211_CMD_CONTROL_PORT_FRAME,
        u::NL80211_CMD_GET_KEY,
        u::NL80211_CMD_GET_STATION,
    ] {
        assert!(HostAp.supports(cmd));
    }
    for cmd in [
        u::NL80211_CMD_TRIGGER_SCAN,
        u::NL80211_CMD_CONNECT,
        u::NL80211_CMD_CHANNEL_SWITCH,
        u::NL80211_CMD_SET_INTERFACE,
        u::NL80211_CMD_REMAIN_ON_CHANNEL,
    ] {
        assert!(!HostAp.supports(cmd));
    }
}
