// SPDX-License-Identifier: GPL-2.0-only
//! Native dispatch behavior for the two historical discovery dump handlers.
#[path = "discovery_dump/fixture.rs"]
mod fixture;

use fixture::{NS, NS2, Selectors, Test, check, inventory, prepare};
use wireless_cfg80211::{
    dispatch::{DumpFilter, Error, Operation},
    nl80211::uapi as u,
};

#[test]
fn raw_index_precedence_and_namespace_visibility() -> Test {
    let mut inventory = inventory()?;
    let reg = inventory.registry();
    let selectors = Selectors {
        wiphy: Some(4),
        wdev: Some((2u64 << 32) | u64::from(u32::MAX)),
        ifindex: Some(10),
        split: true,
        malformed: false,
    };
    let bytes = selectors.message(u::NL80211_CMD_GET_WIPHY)?;
    for (ns, expected) in [(NS, 0), (NS2, 1)] {
        let Operation::DumpWiphy { filter, split } =
            check(prepare(&reg, ns, &bytes, true))?.operation
        else {
            return Err("dump".into());
        };
        assert_eq!(filter, DumpFilter::ExactIndex(expected));
        assert!(split);
        let selected = reg
            .visible_wiphys(ns)
            .filter(|id| filter.matches(id.index()))
            .map(wireless_cfg80211::inventory::WiphyId::index)
            .collect::<Vec<_>>();
        assert_eq!(selected, [expected]);
        // The same selectors are deliberately incompatible for single GET.
        assert!(prepare(&reg, ns, &bytes, false).is_err());
    }
    let bytes = Selectors {
        ifindex: Some(1),
        ..selectors
    }
    .message(u::NL80211_CMD_GET_INTERFACE)?;
    assert!(matches!(
        check(prepare(&reg, NS, &bytes, true))?.operation,
        Operation::DumpInterfaces(DumpFilter::ExactIndex(2))
    ));
    let bytes = Selectors {
        ifindex: Some(13),
        ..selectors
    }
    .message(u::NL80211_CMD_GET_INTERFACE)?;
    assert_eq!(
        prepare(&reg, NS, &bytes, true).err(),
        Some(Error::NO_DEVICE)
    );
    assert!(matches!(
        check(prepare(&reg, NS2, &bytes, true))?.operation,
        Operation::DumpInterfaces(DumpFilter::ExactIndex(1))
    ));
    Ok(())
}

#[test]
fn raw_unknown_and_signed_sentinel_are_not_lookup_errors() -> Test {
    let mut inventory = inventory()?;
    let reg = inventory.registry();
    for index in [42, i32::MAX as u32, 0x8000_0000, u32::MAX] {
        let selectors = Selectors {
            wiphy: Some(index),
            ..Selectors::default()
        };
        let wiphy = selectors.message(u::NL80211_CMD_GET_WIPHY)?;
        let iface = selectors.message(u::NL80211_CMD_GET_INTERFACE)?;
        let Operation::DumpWiphy { filter, .. } = check(prepare(&reg, NS, &wiphy, true))?.operation
        else {
            return Err("phy".into());
        };
        assert_eq!(filter, DumpFilter::ExactIndex(index));
        assert_eq!(
            reg.visible_wiphys(NS)
                .filter(|id| filter.matches(id.index()))
                .count(),
            0
        );
        let Operation::DumpInterfaces(filter) = check(prepare(&reg, NS, &iface, true))?.operation
        else {
            return Err("interface".into());
        };
        assert_eq!(
            filter,
            if index > i32::MAX as u32 {
                DumpFilter::All
            } else {
                DumpFilter::ExactIndex(index)
            }
        );
        assert_eq!(
            reg.visible_interfaces(NS)
                .filter(|v| filter.matches(v.id.wiphy().index()))
                .count(),
            if index > i32::MAX as u32 { 12 } else { 0 }
        );
        assert_eq!(
            prepare(&reg, NS, &wiphy, false).err(),
            Some(Error::NO_DEVICE)
        );
    }
    Ok(())
}

#[test]
fn malformed_table_discards_all_selectors_and_split() -> Test {
    let mut inventory = inventory()?;
    let reg = inventory.registry();
    for command in [u::NL80211_CMD_GET_WIPHY, u::NL80211_CMD_GET_INTERFACE] {
        let bytes = Selectors {
            wiphy: Some(4),
            wdev: Some(u64::MAX),
            ifindex: Some(99),
            split: true,
            malformed: true,
        }
        .message(command)?;
        let checked = check(prepare(&reg, NS, &bytes, true))?;
        assert!(checked.warning.is_none());
        assert!(matches!(
            checked.operation,
            Operation::DumpWiphy {
                filter: DumpFilter::All,
                split: false
            } | Operation::DumpInterfaces(DumpFilter::All)
        ));
    }
    for index in [0, 99, u32::MAX] {
        let bytes = Selectors {
            ifindex: Some(index),
            ..Selectors::default()
        }
        .message(u::NL80211_CMD_GET_WIPHY)?;
        assert_eq!(
            prepare(&reg, NS, &bytes, true).err(),
            Some(Error::NO_DEVICE)
        );
    }
    Ok(())
}

#[test]
fn existing_wireless_netdev_can_select_an_invisible_phy() -> Test {
    let mut inventory = inventory()?;
    let reg = inventory.registry();
    let bytes = Selectors {
        wiphy: Some(0),
        ifindex: Some(16),
        ..Selectors::default()
    }
    .message(u::NL80211_CMD_GET_WIPHY)?;
    assert!(matches!(
        check(prepare(&reg, NS, &bytes, true))?.operation,
        Operation::DumpWiphy {
            filter: DumpFilter::ExactIndex(42),
            ..
        }
    ));
    assert!(reg.visible_wiphys(NS).all(|id| id.index() != 42));
    assert!(
        reg.visible_interfaces(NS)
            .all(|view| view.id.wiphy().index() != 42)
    );
    Ok(())
}

#[test]
fn unfiltered_dumps_expose_only_the_requesting_namespace() -> Test {
    let mut inventory = inventory()?;
    let reg = inventory.registry();
    for (ns, expected_phys, expected_indices) in [
        (
            NS,
            &[0, 2, 3, 4][..],
            &[10, 11, 12, 14, 101, 102, 107, 108, 110, 111, 113, 114][..],
        ),
        (NS2, &[1][..], &[10, 13, 105][..]),
    ] {
        let wire = Selectors::default().message(u::NL80211_CMD_GET_WIPHY)?;
        let Operation::DumpWiphy { filter, split } =
            check(prepare(&reg, ns, &wire, true))?.operation
        else {
            return Err("wiphy dump not available".into());
        };
        assert!(!split);
        let mut phys = reg
            .visible_wiphys(ns)
            .filter(|id| filter.matches(id.index()))
            .map(wireless_cfg80211::inventory::WiphyId::index)
            .collect::<Vec<_>>();
        phys.sort_unstable();
        assert_eq!(phys, expected_phys);
        let wire = Selectors::default().message(u::NL80211_CMD_GET_INTERFACE)?;
        let Operation::DumpInterfaces(filter) = check(prepare(&reg, ns, &wire, true))?.operation
        else {
            return Err("interface dump not available".into());
        };
        let mut indices = reg
            .visible_interfaces(ns)
            .filter(|v| filter.matches(v.id.wiphy().index()))
            .filter_map(|v| v.spec.ifindex.map(core::num::NonZeroU32::get))
            .collect::<Vec<_>>();
        indices.sort_unstable();
        assert_eq!(indices, expected_indices);
    }
    Ok(())
}
