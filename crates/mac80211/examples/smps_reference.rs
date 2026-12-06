// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use std::io::{self, Write};
use wireless_mac80211::{
    smps::{
        Addresses, Admission, Authority, Binding, Capabilities, ChainProfile, ChainProfiles,
        Change, Completion, Context, Demand, Effect, Features, Initial, Managed, Mode, Request,
        Role, Smps, Streams, Uplink, Width,
        wire::{He, Notification, Vht},
    },
    telemetry::{Clock, Scope, Stamp},
};

type Test<T = ()> = Result<T, String>;
const ONE: NonZeroU64 = NonZeroU64::MIN;
const WIDTHS: [Width; 5] = [
    Width::Mhz20,
    Width::Mhz40,
    Width::Mhz80,
    Width::Mhz160,
    Width::Mhz320,
];
const MODES: [Smps; 3] = [Smps::Off, Smps::Static, Smps::Dynamic];
const PROFILES: ChainProfiles = ChainProfiles {
    widths: [ChainProfile::DIRECT; 5],
};
fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn streams(n: u8) -> Test<Streams> {
    Streams::new(n).ok_or_else(|| "streams".into())
}
fn mode(n: u8, width: Width, smps: Smps) -> Test<Mode> {
    Ok(Mode {
        rx: streams(n)?,
        tx: streams(8)?,
        width,
        smps,
        uplink: Uplink::Enabled,
        er_su_disabled: false,
    })
}
fn initial(capa: u8, role: Role, local: Mode, peer: Mode) -> Test<Initial> {
    let local_caps = Capabilities {
        rx: streams(8)?,
        tx: streams(8)?,
        width: Width::Mhz320,
        features: Features::HT_SMPS
            .union(Features::VHT)
            .union(Features::HE)
            .union(Features::UL_DATA_DISABLE_RX),
    };
    Ok(Initial {
        incarnation: ONE,
        binding: Binding {
            scope: Scope {
                device: ONE,
                radio: ONE,
                interface: Some(ONE),
                link: Some(ONE),
                peer: Some(ONE),
            },
            channel: ONE,
        },
        addresses: Addresses {
            local: [2, 0, 0, 0, 0, 1],
            peer: [2, 0, 0, 0, 0, 2],
            bssid: [2, 0, 0, 0, 0, 2],
        },
        role,
        local_caps,
        peer_caps: Capabilities {
            rx: streams(capa)?,
            ..local_caps
        },
        chains: PROFILES,
        local,
        peer,
        timeout_ms: NonZeroU32::new(100).ok_or("timeout")?,
    })
}
fn context(init: &Initial) -> Context {
    Context {
        binding: init.binding,
        admission: Admission::Awake,
        siblings: Demand {
            static_rx: NonZeroU8::MIN,
            dynamic_rx: NonZeroU8::MIN,
            tx: NonZeroU8::MIN,
            width: Width::Mhz20,
        },
        capacity: PROFILES.demand(init.local).join(PROFILES.demand(Mode {
            width: Width::Mhz320,
            ..init.local
        })),
        link_width: Width::Mhz320,
        managed: Managed {
            power_save: false,
            tdls: false,
            eml_active: false,
        },
    }
}
const fn time(ticks: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: ONE,
            hz: ONE,
        },
        ticks,
    }
}
fn wire(out: &mut impl Write) -> Test {
    for value in 0..=u8::MAX {
        let v = match Notification::action(&[7, 1, value]) {
            Ok(Notification::Smps(mode)) => i32::from(mode.uapi()),
            _ => -1,
        };
        checked(writeln!(out, "S {value} {v}"))?;
    }
    for mode in MODES {
        let bytes = checked(Notification::Smps(mode).action_body())?;
        checked(writeln!(out, "T {} {}", mode.uapi(), bytes[2]))?;
    }
    for ps in [false, true] {
        for tdls in [false, true] {
            checked(writeln!(
                out,
                "A {} {} {}",
                u8::from(ps),
                u8::from(tdls),
                Request::Automatic.resolve(ps, tdls).uapi()
            ))?;
        }
    }
    Ok(())
}
fn vht(out: &mut impl Write) -> Test {
    let local = mode(8, Width::Mhz320, Smps::Off)?;
    for capa in 1..=8 {
        for old in 1..=capa {
            for width in WIDTHS {
                let init = initial(capa, Role::Ap, local, mode(old, width, Smps::Off)?)?;
                for value in 0..=u8::MAX {
                    let mut a = checked(Authority::new(init))?;
                    let update = checked(a.observe(
                        init.binding,
                        Notification::Vht(checked(Vht::decode(value))?),
                    ))?;
                    let new = a.view().peer.value;
                    checked(writeln!(
                        out,
                        "V {capa} {old} {} {value} {} {} {}",
                        width as u8,
                        new.rx.get(),
                        new.width as u8,
                        u8::from(update.changed)
                    ))?;
                }
            }
        }
    }
    Ok(())
}
fn chains(out: &mut impl Write) -> Test {
    for m in MODES {
        for n in MODES {
            for a in 1..=8 {
                for b in 1..=8 {
                    let demand = PROFILES
                        .demand(mode(a, Width::Mhz80, m)?)
                        .join(PROFILES.demand(mode(b, Width::Mhz80, n)?));
                    checked(writeln!(
                        out,
                        "C {} {} {a} {b} {} {}",
                        m.uapi(),
                        n.uapi(),
                        demand.static_rx.get(),
                        demand.dynamic_rx.get()
                    ))?;
                }
            }
        }
    }
    Ok(())
}
fn complete(a: &mut Authority, effect: Effect, ctx: Context) -> Test<Effect> {
    let (ticket, result) = match effect {
        Effect::Chains(ticket, _) => (ticket, Completion::ChainsApplied),
        Effect::Notify(ticket, _) => (ticket, Completion::Acknowledged),
        _ => return Err("unexpected work".into()),
    };
    checked(a.authorize(ticket, ctx, time(0)))?;
    checked(a.complete(ticket, result, time(0)))
}
fn he(out: &mut impl Write) -> Test {
    for old in WIDTHS[..4].iter().copied() {
        for new in WIDTHS[..4].iter().copied() {
            let init = initial(
                8,
                Role::Station,
                mode(8, old, Smps::Off)?,
                mode(8, Width::Mhz320, Smps::Off)?,
            )?;
            let ctx = context(&init);
            let mut a = checked(Authority::new(init))?;
            let mut effect = checked(a.begin(
                Change::He(He {
                    rx: init.local.rx,
                    tx: init.local.tx,
                    width: new,
                    uplink: Uplink::Enabled,
                    er_su_disabled: false,
                    resound: false,
                }),
                ctx,
                time(0),
            ))?;
            let changed = effect != Effect::None;
            if matches!(effect, Effect::Chains(..)) {
                effect = complete(&mut a, effect, ctx)?;
            }
            let tx = checked(a.selection(ctx, streams(8)?))?.limit.width as u8;
            let rx = a.view().applied.ok_or("applied")?.value.width as u8;
            checked(write!(
                out,
                "H {} {} {} {tx} {rx}",
                old as u8,
                new as u8,
                u8::from(changed)
            ))?;
            if effect != Effect::None {
                effect = complete(&mut a, effect, ctx)?;
            }
            if effect != Effect::None {
                effect = complete(&mut a, effect, ctx)?;
            }
            if effect != Effect::None {
                return Err("extra work".into());
            }
            let tx = checked(a.selection(ctx, streams(8)?))?.limit.width as u8;
            let rx = a.view().applied.ok_or("applied")?.value.width as u8;
            checked(writeln!(out, " {tx} {rx}"))?;
        }
    }
    Ok(())
}
fn main() -> Test {
    let mut out = io::BufWriter::new(io::stdout().lock());
    wire(&mut out)?;
    vht(&mut out)?;
    chains(&mut out)?;
    he(&mut out)?;
    checked(out.flush())
}
