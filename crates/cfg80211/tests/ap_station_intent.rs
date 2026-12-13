// SPDX-License-Identifier: GPL-2.0-only
use wireless_cfg80211::{
    dispatch::{
        Error,
        operations::{
            Peer, StationWme,
            ap_station::{Change, Intent, Phase},
        },
    },
    nl80211::uapi as u,
};
use wireless_mac80211::ap::{AccessCategories, power_save::MaxService};

const ADDRESS: [u8; 6] = [2, 1, 2, 3, 4, 5];
const AUTH: u32 = 1 << u::NL80211_STA_FLAG_AUTHENTICATED;
const ASSOC: u32 = 1 << u::NL80211_STA_FLAG_ASSOCIATED;
const AUTHORIZED: u32 = 1 << u::NL80211_STA_FLAG_AUTHORIZED;
const WME: u32 = 1 << u::NL80211_STA_FLAG_WME;
const MFP: u32 = 1 << u::NL80211_STA_FLAG_MFP;

fn request() -> Peer<'static> {
    Peer {
        address: Some(ADDRESS),
        ..Peer::default()
    }
}
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

#[test]
fn association_uses_retained_parameters_across_independent_messages() -> Result<(), String> {
    let station = check(Intent::new(ADDRESS))?;
    let retained = {
        let rates = vec![12, 24, 48, 108];
        let first = check(station.merge(Peer {
            aid: Some(17),
            listen_interval: Some(4),
            rates: Some(&rates),
            flags: Some((AUTH | WME, AUTH | WME)),
            ..request()
        }))?;
        assert_eq!(first.change, Change::Retain);
        first.intent
    };
    assert_eq!(retained.phase(), Phase::Authenticated);
    let retained = {
        let he = [0x34; 21];
        check(retained.merge(Peer {
            he: Some(&he),
            flags: Some((MFP, MFP)),
            wme: Some(StationWme {
                delivery: check(AccessCategories::new(5))?,
                max_service: MaxService::Four,
            }),
            ..request()
        }))?
        .intent
    };
    let associated = check(retained.merge(Peer {
        flags: Some((ASSOC | AUTHORIZED, ASSOC | AUTHORIZED)),
        ..request()
    }))?;
    assert_eq!(associated.change, Change::Associate);
    assert_eq!(associated.authorize, Some(true));
    let p = associated.intent.parameters();
    assert_eq!(p.address, Some(ADDRESS));
    assert_eq!(p.aid, Some(17));
    assert_eq!(p.listen_interval, Some(4));
    assert_eq!(p.rates, Some([12, 24, 48, 108].as_slice()));
    assert_eq!(p.he, Some([0x34; 21].as_slice()));
    assert_eq!(p.flag(u::NL80211_STA_FLAG_WME), Some(true));
    assert_eq!(p.flag(u::NL80211_STA_FLAG_MFP), Some(true));
    assert_eq!(p.flag(u::NL80211_STA_FLAG_AUTHORIZED), None);
    assert_eq!(p.wme.ok_or("lost WME")?.max_service, MaxService::Four);
    assert_eq!(retained.phase(), Phase::Authenticated);
    Ok(())
}

#[test]
fn invalid_updates_leave_the_original_intent_unchanged() -> Result<(), String> {
    let station = check(Intent::new(ADDRESS))?;
    for invalid in [
        Peer {
            address: Some([2; 6]),
            ..request()
        },
        Peer {
            flags: Some((ASSOC, ASSOC)),
            ..request()
        },
        Peer {
            flags: Some((AUTHORIZED, AUTHORIZED)),
            ..request()
        },
        Peer {
            flags: Some((AUTH | ASSOC, AUTH | ASSOC)),
            ..request()
        },
        Peer {
            aid: Some(2008),
            ..request()
        },
        Peer {
            ht: Some(&[0; 25]),
            ..request()
        },
        Peer {
            rates: Some(&[0; 33]),
            ..request()
        },
        Peer {
            mld_address: Some(ADDRESS),
            ..request()
        },
    ] {
        assert_eq!(station.merge(invalid).err(), Some(Error::INVALID));
    }
    assert_eq!(station.phase(), Phase::Reserved);
    assert_eq!(station.parameters().aid, None);
    assert_eq!(station.parameters().rates, None);
    Ok(())
}

#[test]
fn associated_station_authorization_and_reassociation_are_separate_operations() -> Result<(), String>
{
    let station = check(Intent::new(ADDRESS))?;
    let station = check(station.merge(Peer {
        aid: Some(1),
        listen_interval: Some(1),
        rates: Some(&[12, 24]),
        flags: Some((AUTH | ASSOC | WME, AUTH | ASSOC | WME)),
        ..request()
    }))?
    .intent;
    let close = check(station.merge(Peer {
        flags: Some((AUTHORIZED, 0)),
        ..request()
    }))?;
    assert_eq!(close.change, Change::Associated);
    assert_eq!(close.authorize, Some(false));
    assert_eq!(close.intent.phase(), Phase::Associated);
    assert_eq!(
        station
            .merge(Peer {
                rates: Some(&[12]),
                ..request()
            })
            .err(),
        Some(Error::INVALID)
    );
    assert_eq!(
        station
            .merge(Peer {
                flags: Some((MFP, MFP)),
                ..request()
            })
            .err(),
        Some(Error::INVALID)
    );
    let disassociated = check(station.merge(Peer {
        flags: Some((ASSOC | AUTHORIZED, 0)),
        ..request()
    }))?;
    assert_eq!(disassociated.change, Change::Disassociate);
    assert_eq!(disassociated.intent.phase(), Phase::Authenticated);
    let again = check(disassociated.intent.merge(Peer {
        flags: Some((ASSOC, ASSOC)),
        aid: Some(2),
        ..request()
    }))?;
    assert_eq!(again.change, Change::Associate);
    assert_eq!(again.intent.parameters().aid, Some(2));
    assert_eq!(again.intent.parameters().rates, Some([12, 24].as_slice()));
    Ok(())
}
