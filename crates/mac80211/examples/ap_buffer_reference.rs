// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic pressure and expiry traces for the pinned C reference.
use std::{
    io::{self, Write},
    num::{NonZeroU8, NonZeroU32, NonZeroU64},
};
use wireless_mac80211::ap::{
    Aid, BeaconIdentity, BeaconOwner, GroupOwner,
    buffer::{Class, Kind, Limits, OwnerSlot, PacketSlot, Pool, expired, expiry_ticks},
    lifecycle::{AccessPoint, ApLink, Association, Configuration, LinkId, Outcome, Role},
    power_save::Ac,
};

const GROUPS: usize = 4;
const STATIONS: usize = 6;
const ACS: [Ac; 4] = [Ac::Voice, Ac::Video, Ac::BestEffort, Ac::Background];

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

const fn random(r: &mut u32) -> u32 {
    *r ^= *r << 13;
    *r ^= *r >> 17;
    *r ^= *r << 5;
    *r
}

fn group(interface: NonZeroU64) -> Result<BeaconIdentity, String> {
    let links: [Option<ApLink<(), ()>>; 1] = [None];
    let mut ap = check(AccessPoint::new(interface, Role::Ap, [], links))?;
    let link = check(ap.add_link(LinkId::LEGACY))?;
    let link = check(ap.link_mut(link))?;
    let ticket = check(link.start(Configuration {
        channel: (),
        template: (),
        dtim_period: NonZeroU8::MIN,
        beacon_owner: BeaconOwner::Host,
        group_owner: GroupOwner::Host,
    }))?;
    check(link.publish(ticket))?;
    check(link.complete(ticket, Outcome::Applied))?;
    Ok(link.clock_mut().ok_or("clock")?.identity())
}

fn peers() -> Result<Vec<Association>, String> {
    let links: [Option<ApLink<(), ()>>; 0] = [];
    let mut ap = check(AccessPoint::new(
        NonZeroU64::MIN,
        Role::Ap,
        [None; STATIONS],
        links,
    ))?;
    (1..=STATIONS)
        .map(|id| {
            let aid = check(Aid::new(u16::try_from(id).map_err(|e| format!("{e:?}"))?))?;
            check(ap.associate(aid))
        })
        .collect()
}

fn pressure(output: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    let groups = (1..=GROUPS)
        .map(|id| group(NonZeroU64::new(id as u64).ok_or("interface")?))
        .collect::<Result<Vec<_>, _>>()?;
    let peers = peers()?;
    let mut rng = 0x9e37_79b9;
    for _ in 0..8192 {
        let group_counts = core::array::from_fn::<_, GROUPS, _>(|_| random(&mut rng) as usize % 7);
        let counts = core::array::from_fn::<_, STATIONS, _>(|_| {
            core::array::from_fn::<_, 4, _>(|_| random(&mut rng) as usize % 6)
        });
        let total = group_counts.iter().sum::<usize>() + counts.iter().flatten().sum::<usize>();
        let owners = (0..GROUPS + STATIONS)
            .map(|_| OwnerSlot::default())
            .collect::<Vec<_>>();
        let packets = (0..total.max(1))
            .map(|_| PacketSlot::default())
            .collect::<Vec<_>>();
        let mut pool = check(Pool::new(
            NonZeroU64::MIN,
            Limits {
                normal: total.max(1),
                filtered: 0,
            },
            owners,
            packets,
        ))?;
        for (i, &identity) in groups.iter().enumerate() {
            let owner = check(pool.register(Kind::Group(identity)))?;
            let q = check(pool.qualify(owner, Class::Group))?;
            for j in 0..group_counts[i] {
                check(pool.admit(q, i * 16 + j + 1, 0, &mut []))?;
            }
        }
        let mut target = None;
        for (i, &peer) in peers.iter().enumerate() {
            let owner = check(pool.register(Kind::Station(peer)))?;
            for (ac, category) in ACS.into_iter().enumerate() {
                let q = check(pool.qualify(owner, Class::Normal(category)))?;
                target.get_or_insert(q);
                for j in 0..counts[i][ac] {
                    check(pool.admit(q, 1000 + i * 100 + ac * 10 + j, 0, &mut []))?;
                }
            }
        }
        let mut removed = [const { None }; GROUPS + STATIONS];
        let count = check(pool.admit(target.ok_or("target")?, 999, 0, &mut removed))?;
        if pool.normal() != total + 1 - count {
            return Err("incorrect radio total".into());
        }
        write!(output, "P")?;
        for item in &removed[..count] {
            write!(output, " {}", item.as_ref().ok_or("victim")?.packet)?;
        }
        writeln!(output)?;
    }
    Ok(())
}

fn expiry(output: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = 0x4af2_a187;
    for i in 0..65_536 {
        let listen = u16::try_from(1 + random(&mut rng) % 1024)?;
        let beacon = u16::try_from(1 + random(&mut rng) % 4096)?;
        let hz = NonZeroU32::new([100, 250, 1000][i % 3]).ok_or("HZ")?;
        let timeout = expiry_ticks(listen, beacon, hz);
        let stamp = (u64::from(random(&mut rng)) << 32) | u64::from(random(&mut rng));
        let stamp = if i % 7 == 0 {
            u64::MAX - timeout / 2
        } else {
            stamp
        };
        let age = match i % 6 {
            0 => timeout,
            1 => timeout + 1,
            2 => timeout - 1,
            3 => u64::MAX - 12,
            4 => 0,
            _ => u64::from(random(&mut rng)),
        };
        writeln!(
            output,
            "E {}",
            u8::from(expired(stamp.wrapping_add(age), stamp, timeout))
        )?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    pressure(&mut output)?;
    expiry(&mut output)?;
    output.flush()?;
    Ok(())
}
