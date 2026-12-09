// SPDX-License-Identifier: GPL-2.0-only
//! Actual daemon journal recovery across different radio profiles.

use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::regulatory::{
    DfsSlot, DfsState,
    dfs_io::{Operation, RadioKey, Status},
};
use wireless_ieee80211::channel::{Band, Channel};

use super::{
    dfs_store::{Broker, Journal},
    reboot::{
        CAC, CHANNELS, FIRST_RADAR, NOP, SAVED, SECOND_RADAR, save_with_clock, seed_history,
        with_fresh_owner,
    },
};

const KEY: RadioKey = RadioKey([10; 16]);
const NEW: [Channel; 2] = [
    Channel {
        band: Band::Ghz6,
        number: 1,
    },
    Channel {
        band: Band::Ghz6,
        number: 5,
    },
];

pub(super) fn exercise(broker: &Arc<Broker>) -> Result {
    let before = broker.transact(Operation::Load, KEY, &[])?;
    if before.status == Status::Missing {
        with_fresh_owner(|owner| {
            seed_history(broker, KEY, owner)?;
            save_with_clock(broker, KEY, owner, SAVED, None)
        })?;
    } else if before.status != Status::Ok {
        return Err(EIO);
    }
    let radio = NonZeroU64::new(10).ok_or(EINVAL)?;
    // The old record contains three 5 GHz channels, none in this boot's
    // 6 GHz inventory. Allocate all five slots, including the two new
    // primaries, instead of treating valid old history as corrupt.
    let mut slots = KVVec::new();
    let slots = &mut slots;
    let (_journal, history) = Journal::recover(
        broker.clone(),
        KEY,
        radio,
        &NEW,
        &[],
        NOP,
        move |capacity| {
            if capacity != 5 {
                return Err(EINVAL);
            }
            slots.resize(capacity, DfsSlot::empty(), GFP_KERNEL)?;
            Ok(slots.as_mut_slice())
        },
    )?;
    let now = history.last_time();
    let expected = [
        Some((
            CHANNELS[0],
            DfsState::AvailableIndefinitely {
                observed_ms: CAC as u32,
            },
        )),
        Some((
            CHANNELS[1],
            DfsState::NonOccupancy {
                until_ms: now + NOP - (SAVED - FIRST_RADAR),
            },
        )),
        Some((
            CHANNELS[2],
            DfsState::NonOccupancy {
                until_ms: now + NOP - (SAVED - SECOND_RADAR),
            },
        )),
        None,
        None,
    ];
    if !history.dfs().iter().map(|slot| slot.state()).eq(expected) {
        return Err(EIO);
    }
    // An unknown-exposure list outside the physical inventory is a
    // caller error, even with no previous journal.
    if !matches!(
        Journal::recover(
            broker.clone(),
            RadioKey([11; 16]),
            radio,
            &NEW,
            &CHANNELS,
            NOP,
            |_| Ok([DfsSlot::empty(); 5])
        ),
        Err(EINVAL)
    ) {
        return Err(EINVAL);
    }
    pr_info!("DFS STORE RETAINED INVENTORY UNION PASS\n");
    Ok(())
}
