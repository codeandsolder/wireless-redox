// SPDX-License-Identifier: GPL-2.0-only
//! Differential oracle retains the former full-scan admission algorithm.
extern crate std;

use super::*;
use std::{time::Instant, vec::Vec};

impl<P: ProfileSource> Registry<'_, P> {
    fn reference_usage(
        &self,
        wiphy: WiphyId,
        radio: Option<Physical>,
        projected: bool,
    ) -> Result<Usage, Error> {
        let mut usage = Usage::default();
        for i in self.interfaces.iter().flatten().filter(|i| {
            i.id.wiphy == wiphy
                && i.activity != Activity::Down
                && radio.is_none_or(|r| {
                    i.spec.radio == r
                        || self
                            .links
                            .iter()
                            .flatten()
                            .any(|l| l.id.interface == i.id && l.spec.radio == r)
                })
        }) {
            let count = &mut usage.counts[i.spec.role as usize];
            *count = count.checked_add(1).ok_or(Error::Storage)?;
        }
        let mut infra: Option<(u32, u32)> = None;
        let mut ap: Option<(u32, u32)> = None;
        for (index, l) in self
            .links
            .iter()
            .enumerate()
            .filter_map(|(n, l)| l.as_ref().map(|l| (n, l)))
        {
            if l.id.interface.wiphy != wiphy || radio.is_some_and(|r| l.spec.radio != r) {
                continue;
            }
            let spec = l.effective(projected);
            if let Some(channel) = spec.channel {
                let prior = self.links[..index]
                    .iter()
                    .flatten()
                    .filter(|p| {
                        p.id.interface.wiphy == wiphy && radio.is_none_or(|r| p.spec.radio == r)
                    })
                    .filter_map(|p| p.effective(projected).channel)
                    .find(|c| c.context == channel.context);
                if let Some(prior) = prior {
                    if prior.first != channel.first || prior.second != channel.second {
                        return Err(Error::Invalid);
                    }
                } else {
                    usage.channels = usage.channels.checked_add(1).ok_or(Error::Storage)?;
                }
                if channel.radar_width != 0 {
                    if usage.radar_widths != 0 && usage.radar_region != channel.radar_region {
                        return Err(Error::Invalid);
                    }
                    usage.radar_region = channel.radar_region;
                }
                usage.radar_widths |= channel.radar_width;
            }
            // Like cfg80211_calculate_bi_data, do not impose the legacy
            // beacon-interval GCD rule on explicit MLD links.
            if matches!(l.id.number, LinkNumber::Legacy)
                && let Some(bi) = spec.beacon_interval
            {
                let bi = u32::from(bi);
                let role = self.interface(l.id.interface)?.spec.role;
                usage.beacon_different |= usage.beacon_gcd != 0 && usage.beacon_gcd != bi;
                usage.beacon_gcd = gcd(usage.beacon_gcd, bi);
                match role {
                    Role::Station | Role::P2pClient => {
                        infra =
                            Some(infra.map_or((bi, bi), |(low, high)| (low.min(bi), high.max(bi))));
                    }
                    Role::Ap | Role::P2pGo => {
                        ap = Some(ap.map_or((bi, bi), |(low, high)| (low.min(bi), high.max(bi))));
                    }
                    _ => {}
                }
            }
        }
        if let (Some((il, ih)), Some((al, ah))) = (infra, ap) {
            usage.infra_different = il != ih || al != ah || il != al;
        }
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
                // Include high-bit differences so the final radix passes matter.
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

fn compare(count: usize, seed: u64, invalid: bool, measure: bool) -> Result<(), Error> {
    let mut generations = Generations::default();
    let mut wiphys: [Option<Wiphy<Profile<'_>>>; 0] = [];
    let mut interfaces: Vec<_> = (0..count * 2).map(|_| None).collect();
    let mut links: Vec<_> = (0..count * 5).map(|_| None).collect();
    let mut r = Registry::new(&mut generations, &mut wiphys, &mut interfaces, &mut links)?;
    population(&mut r, count, &mut Rng(seed), invalid)?;
    for index in 0..2 {
        let w = WiphyId(index, Slot::new(index as usize)?);
        for projected in [false, true] {
            let start = Instant::now();
            let order = slots::sort_contexts(r.links, w, projected)?;
            let scopes = [None, Some(nz(1)), Some(nz(2))];
            let optimized = scopes.map(|radio| r.usage(w, radio, projected, order));
            let fast = start.elapsed();
            let start = Instant::now();
            let reference = scopes.map(|radio| r.reference_usage(w, radio, projected));
            let slow = start.elapsed();
            assert_eq!(
                optimized, reference,
                "seed {seed}, wiphy {index}, projected {projected}"
            );
            if measure {
                std::eprintln!(
                    "{count} interfaces, wiphy {index}, projected {projected}: indexed {fast:?}, full scan {slow:?}"
                );
            }
            // Verify every relevant channel appears exactly once, in sorted
            // order, even after repeated projected/committed rebuilds.
            let expected = r
                .links
                .iter()
                .flatten()
                .filter(|l| l.id.interface.wiphy == w && l.effective(projected).channel.is_some())
                .count();
            let mut cursor = order;
            let mut visited = 0;
            let mut previous = 0;
            while let Some(slot) = cursor {
                let link = r.links[slot.index()].as_ref().ok_or(Error::Stale)?;
                let key = link
                    .effective(projected)
                    .channel
                    .ok_or(Error::Invalid)?
                    .context
                    .get();
                assert!(key >= previous);
                previous = key;
                visited += 1;
                assert!(visited <= expected);
                cursor = link.next_context;
            }
            assert_eq!(visited, expected);
        }
    }
    Ok(())
}

#[test]
fn randomized_projection_matches_full_scan() -> Result<(), Error> {
    for seed in 1..=128 {
        compare(48, seed, seed % 2 == 0, false)?;
    }
    Ok(())
}

#[test]
fn sparse_large_inventory_matches_full_scan() -> Result<(), Error> {
    compare(1024, 17, false, true)
}
