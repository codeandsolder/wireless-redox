// SPDX-License-Identifier: GPL-2.0-only
//! Independent set-based model of interface-combination admission.
extern crate std;

use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

impl<P: ProfileSource> Registry<'_, P> {
    fn model_usage(
        &self,
        wiphy: WiphyId,
        radio: Option<Physical>,
        projected: bool,
    ) -> Result<Usage, Error> {
        let links: Vec<_> = self
            .links
            .iter()
            .flatten()
            .filter(|l| l.id.interface.wiphy == wiphy && radio.is_none_or(|r| r == l.spec.radio))
            .collect();
        let mut usage = Usage::default();
        for interface in self.interfaces.iter().flatten() {
            if interface.id.wiphy == wiphy
                && interface.activity != Activity::Down
                && (radio.is_none_or(|r| r == interface.spec.radio)
                    || links.iter().any(|l| l.id.interface == interface.id))
            {
                let count = &mut usage.counts[interface.spec.role as usize];
                *count = count.checked_add(1).ok_or(Error::Storage)?;
            }
        }

        let mut contexts = BTreeMap::new();
        let mut regions = BTreeSet::new();
        let mut intervals = BTreeSet::new();
        let mut infrastructure = BTreeSet::new();
        let mut access_points = BTreeSet::new();
        for link in links {
            // Derive the projected snapshot without using Link::effective.
            let (channel, interval) = match (projected, link.staged) {
                (true, Some(config)) => (config.channel, config.beacon_interval),
                _ => (link.spec.channel, link.spec.beacon_interval),
            };
            if let Some(channel) = channel {
                let geometry = (channel.first, channel.second);
                if contexts
                    .insert(channel.context, geometry)
                    .is_some_and(|old| old != geometry)
                {
                    return Err(Error::Invalid);
                }
                if channel.radar_width != 0 {
                    regions.insert(channel.radar_region);
                    usage.radar_widths |= channel.radar_width;
                }
            }
            if link.id.number == LinkNumber::Legacy
                && let Some(interval) = interval
            {
                let interval = u32::from(interval);
                intervals.insert(interval);
                match self.interface(link.id.interface)?.spec.role {
                    Role::Station | Role::P2pClient => {
                        infrastructure.insert(interval);
                    }
                    Role::Ap | Role::P2pGo => {
                        access_points.insert(interval);
                    }
                    _ => {}
                }
            }
        }

        if regions.len() > 1 {
            return Err(Error::Invalid);
        }
        usage.channels = u32::try_from(contexts.len()).map_err(|_| Error::Storage)?;
        usage.radar_region = regions.first().copied().unwrap_or(0);
        // Definition of GCD, not the production Euclidean algorithm.
        usage.beacon_gcd = intervals
            .iter()
            .copied()
            .find(|&interval| interval != 0)
            .and_then(|smallest| {
                (1..=smallest)
                    .rev()
                    .find(|divisor| intervals.iter().all(|interval| interval % divisor == 0))
            })
            .unwrap_or(0);
        usage.beacon_different = intervals.len() > 1;
        usage.infra_different = !infrastructure.is_empty()
            && !access_points.is_empty()
            && infrastructure.union(&access_points).count() > 1;
        Ok(usage)
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap_or(NonZeroU64::MIN)
}

fn make_channel(key: u64, low: u32, radar: u8, region: u8) -> ChannelUse {
    ChannelUse {
        context: nz(key),
        first: FrequencyRange {
            low,
            high: low + 20_000,
        },
        second: None,
        radar_width: radar,
        radar_region: region,
    }
}

fn test_interface(n: usize, radio: Physical, random: &mut Rng) -> Result<Interface, Error> {
    let index = u32::from(n % 7 == 0);
    // Same wiphy index always has the same slot hint.
    let wiphy = WiphyId(index, Slot::new(index as usize)?);
    let id = InterfaceId {
        wiphy,
        local: NonZeroU32::new(u32::try_from(n + 1).map_err(|_| Error::Storage)?)
            .ok_or(Error::Storage)?,
        slot: Slot::new(n * 2)?,
    };
    let activity = match random.next(4) {
        0 => Activity::Starting,
        1 => Activity::Running,
        2 => Activity::Stopping,
        _ => Activity::Down,
    };
    let role = if n % 2 == 0 { Role::Ap } else { Role::Station };
    Ok(Interface {
        published: 1,
        id,
        spec: InterfaceSpec {
            role,
            ifindex: None,
            address: [2, 0, 0, 0, 0, 0],
            radio,
        },
        phase: Phase::Live,
        activity,
        activation: None,
        staged_index: None,
        reconfiguring: None,
        children: [None; LINK_COUNT as usize + 1],
    })
}

fn population(
    r: &mut Registry<'_, Profile<'_>>,
    count: usize,
    random: &mut Rng,
    invalid: bool,
) -> Result<(), Error> {
    let radios = [nz(1), nz(2)];
    for n in 0..count {
        let radio = radios[n % 2];
        let mut iface = test_interface(n, radio, random)?;
        let id = iface.id;
        let activity = iface.activity;
        if activity != Activity::Down {
            for j in 0..if n % 3 == 0 { 1 } else { 4 } {
                let number = if n % 3 == 0 {
                    LinkNumber::Legacy
                } else {
                    LinkNumber::Mld(j)
                };
                let idx = n * 5 + usize::from(j);
                let slot = Slot::new(idx)?;
                let key = random.next(64) + 1;
                // Distinct context identifiers can differ only in high bits.
                let key = if key % 3 == 0 { key | (1 << 61) } else { key };
                let base =
                    5_000_000 + u32::try_from(key & 63).map_err(|_| Error::Storage)? * 20_000;
                let low = if invalid && random.next(11) == 0 {
                    base + 5_000
                } else {
                    base
                };
                let channel = make_channel(
                    key,
                    low,
                    u8::from(key % 5 == 0),
                    if invalid && random.next(9) == 0 { 2 } else { 1 },
                );
                let staged_key = random.next(8) + 1;
                let staged = make_channel(
                    staged_key,
                    5_000_000 + u32::try_from(staged_key).map_err(|_| Error::Storage)? * 20_000,
                    0,
                    0,
                );
                let spec = LinkSpec {
                    number,
                    radio: if matches!(number, LinkNumber::Legacy) {
                        radio
                    } else {
                        radios[(n + usize::from(j)) % 2]
                    },
                    address: [2, 1, 0, 0, 0, j],
                    channel: (random.next(5) != 0).then_some(channel),
                    beacon_interval: Some(if random.next(3) == 0 { 200 } else { 100 }),
                };
                r.links[idx] = Some(Link {
                    id: LinkId {
                        interface: id,
                        number,
                        serial: nz(u64::try_from(idx + 1).map_err(|_| Error::Storage)?),
                        slot,
                    },
                    spec,
                    phase: match random.next(3) {
                        0 => Phase::Reserved,
                        1 => Phase::Live,
                        _ => Phase::Closing,
                    },
                    staged: (random.next(4) == 0).then_some(ChannelConfig {
                        channel: Some(staged),
                        beacon_interval: Some(300),
                    }),
                    next_context: None,
                });
                iface.children[number_slot(number).ok_or(Error::Invalid)?] = Some(slot);
            }
        }
        r.interfaces[id.slot.index()] = Some(iface);
    }
    Ok(())
}

fn compare(count: usize, seed: u64, invalid: bool) -> Result<(), Error> {
    let mut generations = Generations::default();
    let mut wiphys: [Option<Wiphy<Profile<'_>>>; 0] = [];
    let mut interfaces: Vec<_> = (0..count * 2).map(|_| None).collect();
    let mut links: Vec<_> = (0..count * 5).map(|_| None).collect();
    let mut r = Registry::new(&mut generations, &mut wiphys, &mut interfaces, &mut links)?;
    population(&mut r, count, &mut Rng(seed), invalid)?;
    for index in 0..2 {
        let w = WiphyId(index, Slot::new(index as usize)?);
        for projected in [false, true] {
            let order = slots::sort_contexts(r.links, w, projected)?;
            let scopes = [None, Some(nz(1)), Some(nz(2))];
            let optimized = scopes.map(|radio| r.usage(w, radio, projected, order));
            let reference = scopes.map(|radio| r.model_usage(w, radio, projected));
            assert_eq!(
                optimized, reference,
                "seed {seed}, wiphy {index}, projected {projected}"
            );
        }
    }
    Ok(())
}

#[test]
fn randomized_projection_matches_set_model() -> Result<(), Error> {
    for seed in 1..=128 {
        compare(48, seed, seed % 2 == 0)?;
    }
    Ok(())
}

#[test]
fn sparse_large_inventory_matches_set_model() -> Result<(), Error> {
    compare(1024, 17, false)
}
