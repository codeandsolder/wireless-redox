// SPDX-License-Identifier: GPL-2.0-only
//! Emit ordinary TIM elements for comparison against the original C oracle.

use std::{
    io::{self, Write},
    num::NonZeroU8,
};
use wireless_mac80211::ap::{Aid, Tim};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = 0x9e37_79b9_u32;
    let mut output = io::BufWriter::new(io::stdout().lock());
    if std::env::args().nth(1).as_deref() == Some("ps") {
        return ps_reference(&mut output);
    }
    for i in 0..8192_u16 {
        let mut tim = Tim::new();
        let mut set = |aid| {
            if let Ok(aid) = Aid::new(aid) {
                tim.set(aid, true);
            }
        };
        if i < 2008 {
            set(i);
        } else if i < 4016 {
            set(i - 2008);
            set(2007);
        } else {
            for _ in 0..i % 48 {
                rng ^= rng << 13;
                rng ^= rng >> 17;
                rng ^= rng << 5;
                set(u16::try_from(1 + rng % 2007)?);
            }
        }
        let period = NonZeroU8::new(u8::try_from(1 + i % 255)?).ok_or("period")?;
        let previous = u8::try_from(i / 3 % u16::from(period.get()))?;
        let count = if i % 3 == 0 {
            previous
        } else if previous == 0 {
            period.get() - 1
        } else {
            previous - 1
        };
        let mut bytes = [0; 256];
        let encoded = tim
            .write(period, count, i % 2 != 0, &mut bytes)
            .map_err(|error| format!("{error:?}"))?;
        output.write_all(encoded)?;
    }
    output.flush()?;
    Ok(())
}

use wireless_mac80211::ap::{
    AccessCategories,
    lifecycle::{AccessPoint, ApLink, Role},
    power_save::{
        Ac, MaxService, PowerSaveOwner, Queue, QueueKind, Response, Station, StationPolicy, Trigger,
    },
};
type TraceQueues<'a> = [Queue<u8, &'a mut [Option<u8>; 3]>; 4];

fn queues(storage: &mut [[Option<u8>; 3]; 4]) -> Result<TraceQueues<'_>, String> {
    let [voice, video, best_effort, background] = storage;
    let queue = |slot| Queue::new(slot).map_err(|e| format!("{e:?}"));
    Ok([
        queue(voice)?,
        queue(video)?,
        queue(best_effort)?,
        queue(background)?,
    ])
}
const fn random(r: &mut u32) -> u32 {
    *r ^= *r << 13;
    *r ^= *r >> 17;
    *r ^= *r << 5;
    *r
}

// Actual C selection and MoreData policy are extracted from sta_info.c.
fn ps_reference(output: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = 0x9e37_79b9;
    let mut associations = [None; 1];
    let links: [Option<ApLink<(), ()>>; 0] = [];
    let mut ap = AccessPoint::new(
        std::num::NonZeroU64::MIN,
        Role::Ap,
        &mut associations,
        links,
    )
    .map_err(|e| format!("{e:?}"))?;
    let peer = ap
        .associate(Aid::new(1).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("{e:?}"))?;
    let categories = [Ac::Voice, Ac::Video, Ac::BestEffort, Ac::Background];
    for i in 0..16384_u16 {
        let delivery = u8::try_from((i >> 1) & 15)?;
        let poll = i & 1 == 0 || delivery == 0;
        let mode = [
            MaxService::Unlimited,
            MaxService::Two,
            MaxService::Four,
            MaxService::Six,
        ][usize::from((i >> 5) & 3)];
        let mut normal = [[None; 3]; 4];
        let mut filtered = [[None; 3]; 4];
        let policy = StationPolicy {
            sleep: PowerSaveOwner::Host,
            service: PowerSaveOwner::Host,
            tim: PowerSaveOwner::Host,
        };
        let mut sta = Station::new(
            peer,
            policy,
            AccessCategories::new(delivery).map_err(|e| format!("{e:?}"))?,
            mode,
            queues(&mut normal)?,
            queues(&mut filtered)?,
        );
        sta.set_asleep(peer, PowerSaveOwner::Host, true)
            .map_err(|e| format!("{e:?}"))?;
        let driver = if i % 3 == 0 {
            u16::try_from(random(&mut rng) & 255)?
        } else {
            0
        };
        let txq = if i % 7 == 0 {
            u16::try_from(random(&mut rng) & 255)?
        } else {
            0
        };
        sta.set_external(peer, driver, txq)
            .map_err(|e| format!("{e:?}"))?;
        for (index, ac) in categories.into_iter().enumerate() {
            for (kind_index, kind) in [QueueKind::Filtered, QueueKind::Buffered]
                .into_iter()
                .enumerate()
            {
                let count = random(&mut rng) % 4;
                for j in 0..count {
                    let id = 1 + u8::try_from(index * 8 + kind_index * 4)? + u8::try_from(j)?;
                    sta.buffer(ac, kind, id)
                        .map_err(|e| format!("packet {e}"))?;
                }
            }
        }
        let trigger = if poll {
            Trigger::Poll
        } else {
            Trigger::Uapsd(categories[usize::try_from(delivery.trailing_zeros())?])
        };
        let mut batch = [const { None }; 24];
        let service = sta
            .trigger(trigger, &mut batch)
            .map_err(|e| format!("{e:?}"))?;
        match service.response {
            Response::External {
                tids,
                limit,
                more_data,
            } => writeln!(output, "E {tids} {limit} {}", u8::from(more_data))?,
            Response::Host { count, more_data } => {
                write!(output, "H {count} {}", u8::from(more_data))?;
                for frame in &batch[..count] {
                    write!(output, " {}", frame.as_ref().ok_or("packet")?.packet())?;
                }
                writeln!(output)?;
            }
            Response::Null { tid } => writeln!(output, "N {tid}")?,
        }
    }
    Ok(())
}
