// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use wireless_mac80211::{
    smps::{
        Addresses, Admission, Authority, Binding, Capabilities, ChainProfile, ChainProfiles,
        Change, Completion, Context, Demand, Effect, Error, Features, Initial, Managed, Mode,
        Phase, Request, Role, Smps, Step, Streams, Ticket, Uplink, Width,
        wire::{He, Notification, Vht, VhtNss},
    },
    telemetry::{Clock, Scope, Stamp},
};

type Test<T = ()> = Result<T, String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn nz(n: u64) -> Test<NonZeroU64> {
    NonZeroU64::new(n).ok_or_else(|| "identity".into())
}
fn count(n: u8) -> Test<NonZeroU8> {
    NonZeroU8::new(n).ok_or_else(|| "chain count".into())
}
fn streams(n: u8) -> Test<Streams> {
    Streams::new(n).ok_or_else(|| "stream count".into())
}
fn time(ms: u64) -> Test<Stamp> {
    Ok(Stamp {
        clock: Clock {
            domain: nz(11)?,
            hz: nz(1000)?,
        },
        ticks: ms,
    })
}
fn mode(rx: u8, tx: u8, width: Width, smps: Smps) -> Test<Mode> {
    Ok(Mode {
        rx: streams(rx)?,
        tx: streams(tx)?,
        width,
        smps,
        uplink: Uplink::Enabled,
        er_su_disabled: false,
    })
}
const fn profiles() -> ChainProfiles {
    ChainProfiles {
        widths: [ChainProfile::DIRECT; 5],
    }
}
fn initial(role: Role, local: Mode, peer: Mode) -> Test<Initial> {
    let binding = Binding {
        scope: Scope {
            device: nz(1)?,
            radio: nz(2)?,
            interface: Some(nz(3)?),
            link: Some(nz(4)?),
            peer: Some(nz(5)?),
        },
        channel: nz(6)?,
    };
    let caps = Capabilities {
        rx: streams(4)?,
        tx: streams(4)?,
        width: Width::Mhz160,
        features: Features::HT_SMPS
            .union(Features::VHT)
            .union(Features::HE)
            .union(Features::UL_DATA_DISABLE_RX),
    };
    Ok(Initial {
        incarnation: nz(7)?,
        binding,
        addresses: Addresses {
            local: [2, 0, 0, 0, 0, 1],
            peer: [2, 0, 0, 0, 0, 2],
            bssid: [2, 0, 0, 0, 0, 2],
        },
        role,
        local_caps: caps,
        peer_caps: caps,
        chains: profiles(),
        local,
        peer,
        timeout_ms: NonZeroU32::new(100).ok_or("timeout")?,
    })
}
fn ctx(init: &Initial) -> Test<Context> {
    Ok(Context {
        binding: init.binding,
        admission: Admission::Awake,
        siblings: Demand {
            static_rx: count(1)?,
            dynamic_rx: count(1)?,
            tx: count(1)?,
            width: Width::Mhz20,
        },
        capacity: Demand {
            static_rx: count(8)?,
            dynamic_rx: count(8)?,
            tx: count(8)?,
            width: Width::Mhz160,
        },
        link_width: Width::Mhz160,
        managed: Managed {
            power_save: false,
            tdls: false,
            eml_active: false,
        },
    })
}
fn ticket(effect: Effect, expected: Step) -> Test<Ticket> {
    let ticket = match effect {
        Effect::Chains(ticket, _) | Effect::Notify(ticket, _) | Effect::Fence(ticket) => ticket,
        Effect::None => return Err("expected work".into()),
    };
    assert_eq!(ticket.step(), expected);
    Ok(ticket)
}
fn finish(
    a: &mut Authority,
    effect: Effect,
    step: Step,
    ctx: Context,
    ms: u64,
    result: Completion,
) -> Test<Effect> {
    let ticket = ticket(effect, step)?;
    check(a.authorize(ticket, ctx, time(ms)?))?;
    check(a.complete(ticket, result, time(ms + 1)?))
}

#[test]
fn smps_narrow_only_after_ack_and_widen_before_notify() -> Test {
    let m = mode(4, 2, Width::Mhz80, Smps::Off)?;
    let init = initial(Role::Station, m, m)?;
    let ctx = ctx(&init)?;
    let mut a = check(Authority::new(init))?;
    let effect = check(a.begin(Change::Smps(Request::Fixed(Smps::Static)), ctx, time(0)?))?;
    let t = ticket(effect, Step::Notify)?;
    assert_eq!(a.view().advertised.map(|v| v.value.smps), Some(Smps::Off));
    assert_eq!(a.view().requested.value.smps, Smps::Static);
    assert_eq!(a.view().applied.map(|v| v.value.static_rx.get()), Some(4));
    assert_eq!(
        a.complete(t, Completion::Acknowledged, time(1)?),
        Err(Error::Stale)
    );
    let effect = finish(
        &mut a,
        effect,
        Step::Notify,
        ctx,
        1,
        Completion::Acknowledged,
    )?;
    assert_eq!(
        a.view().advertised.map(|v| v.value.smps),
        Some(Smps::Static)
    );
    assert_eq!(a.view().applied.map(|v| v.value.static_rx.get()), Some(4));
    assert_eq!(
        a.complete(t, Completion::Acknowledged, time(3)?),
        Err(Error::Stale)
    );
    assert_eq!(
        finish(
            &mut a,
            effect,
            Step::Finalize,
            ctx,
            3,
            Completion::ChainsApplied
        )?,
        Effect::None
    );
    assert_eq!(a.view().applied.map(|v| v.value.static_rx.get()), Some(1));
    let effect = check(a.begin(Change::Smps(Request::Fixed(Smps::Off)), ctx, time(5)?))?;
    let effect = finish(
        &mut a,
        effect,
        Step::Prepare,
        ctx,
        5,
        Completion::ChainsApplied,
    )?;
    assert_eq!(
        a.view().advertised.map(|v| v.value.smps),
        Some(Smps::Static)
    );
    assert_eq!(a.view().applied.map(|v| v.value.static_rx.get()), Some(4));
    assert_eq!(
        finish(
            &mut a,
            effect,
            Step::Notify,
            ctx,
            7,
            Completion::Acknowledged
        )?,
        Effect::None
    );
    assert_eq!(a.view().advertised.map(|v| v.value.smps), Some(Smps::Off));
    Ok(())
}

#[test]
fn mixed_he_transition_preserves_shared_physical_chains_and_direction() -> Test {
    let m = mode(2, 4, Width::Mhz40, Smps::Dynamic)?;
    let mut init = initial(Role::Station, m, m)?;
    let profile = check(ChainProfile::new(
        [
            count(2)?,
            count(3)?,
            count(4)?,
            count(5)?,
            count(6)?,
            count(7)?,
            count(8)?,
            count(9)?,
        ],
        [
            count(2)?,
            count(3)?,
            count(4)?,
            count(5)?,
            count(6)?,
            count(7)?,
            count(8)?,
            count(9)?,
        ],
    ))?;
    init.chains.widths[Width::Mhz80 as usize] = profile;
    let mut ctx = ctx(&init)?;
    ctx.siblings = Demand {
        static_rx: count(3)?,
        dynamic_rx: count(6)?,
        tx: count(7)?,
        width: Width::Mhz80,
    };
    let mut a = check(Authority::new(init))?;
    let before = check(a.selection(ctx, streams(4)?))?;
    let he = He {
        rx: streams(4)?,
        tx: streams(1)?,
        width: Width::Mhz80,
        uplink: Uplink::NonDataOnly,
        er_su_disabled: true,
        resound: false,
    };
    let effect = check(a.begin(Change::He(he), ctx, time(0)?))?;
    let t = ticket(effect, Step::Prepare)?;
    let Effect::Chains(_, demand) = effect else {
        return Err("chains".into());
    };
    assert_eq!(
        (
            demand.static_rx.get(),
            demand.dynamic_rx.get(),
            demand.tx.get(),
            demand.width
        ),
        (2, 5, 4, Width::Mhz80)
    );
    assert_eq!(a.validate(before, ctx, streams(4)?), Err(Error::Stale));
    assert_eq!(
        check(a.selection(ctx, streams(4)?))?.limit.streams,
        Streams::ONE
    );
    let joined = check(a.authorize(t, ctx, time(1)?))?.ok_or("joined")?;
    assert_eq!(
        (
            joined.static_rx.get(),
            joined.dynamic_rx.get(),
            joined.tx.get()
        ),
        (3, 6, 7)
    );
    let effect = check(a.complete(t, Completion::ChainsApplied, time(2)?))?;
    let effect = finish(
        &mut a,
        effect,
        Step::Notify,
        ctx,
        3,
        Completion::Acknowledged,
    )?;
    assert_eq!(
        check(a.selection(ctx, streams(4)?))?.limit.uplink,
        Uplink::NonDataOnly
    );
    let t = ticket(effect, Step::Finalize)?;
    assert_eq!(check(a.authorize(t, ctx, time(5)?))?, Some(joined));
    assert_eq!(
        check(a.complete(t, Completion::ChainsApplied, time(6)?))?,
        Effect::None
    );
    let applied = a.view().applied.ok_or("applied")?;
    assert_eq!(
        (
            applied.value.static_rx.get(),
            applied.value.dynamic_rx.get(),
            applied.value.tx.get()
        ),
        (2, 5, 2)
    );
    Ok(())
}

#[test]
fn definite_nonpublication_rolls_back_but_lost_ack_retains_union() -> Test {
    let m = mode(4, 2, Width::Mhz80, Smps::Static)?;
    let init = initial(Role::Station, m, m)?;
    let ctx = ctx(&init)?;
    let mut a = check(Authority::new(init))?;
    let change = Change::Smps(Request::Fixed(Smps::Off));
    let effect = check(a.begin(change, ctx, time(0)?))?;
    let effect = finish(
        &mut a,
        effect,
        Step::Prepare,
        ctx,
        1,
        Completion::ChainsApplied,
    )?;
    let effect = finish(&mut a, effect, Step::Notify, ctx, 3, Completion::NotSent)?;
    assert_eq!(
        a.view().advertised.map(|v| v.value.smps),
        Some(Smps::Static)
    );
    assert_eq!(
        finish(
            &mut a,
            effect,
            Step::Rollback,
            ctx,
            5,
            Completion::ChainsApplied
        )?,
        Effect::None
    );
    assert_eq!(a.view().applied.map(|v| v.value.static_rx.get()), Some(1));
    let effect = check(a.begin(change, ctx, time(7)?))?;
    let effect = finish(
        &mut a,
        effect,
        Step::Prepare,
        ctx,
        7,
        Completion::ChainsApplied,
    )?;
    let old = ticket(effect, Step::Notify)?;
    let effect = finish(&mut a, effect, Step::Notify, ctx, 9, Completion::Uncertain)?;
    assert_eq!(a.view().phase, Phase::Fencing);
    assert_eq!(a.view().advertised, None);
    assert_eq!(a.retained_demand().map(|d| d.static_rx.get()), Some(4));
    assert_eq!(a.selection(ctx, streams(2)?), Err(Error::Closed));
    assert_eq!(
        a.complete(old, Completion::Acknowledged, time(12)?),
        Err(Error::Stale)
    );
    check(a.fenced(ticket(effect, Step::Fence)?))?;
    assert_eq!(a.view().phase, Phase::Closed);
    assert_eq!(a.begin(change, ctx, time(13)?), Err(Error::Closed));
    Ok(())
}

#[test]
fn stale_context_sleep_eml_and_policy_change_do_not_arm() -> Test {
    let m = mode(4, 2, Width::Mhz80, Smps::Static)?;
    let init = initial(Role::Station, m, m)?;
    let mut ctx = ctx(&init)?;
    ctx.managed.power_save = true;
    let mut a = check(Authority::new(init))?;
    let effect = check(a.begin(Change::Smps(Request::Automatic), ctx, time(0)?))?;
    let effect = finish(
        &mut a,
        effect,
        Step::Prepare,
        ctx,
        1,
        Completion::ChainsApplied,
    )?;
    let t = ticket(effect, Step::Notify)?;
    let mut stale = ctx;
    stale.binding.channel = nz(9)?;
    assert_eq!(a.authorize(t, stale, time(3)?), Err(Error::Stale));
    stale = ctx;
    stale.binding.scope.peer = Some(nz(9)?);
    assert_eq!(a.authorize(t, stale, time(3)?), Err(Error::Stale));
    stale = ctx;
    stale.admission = Admission::Blocked;
    assert_eq!(a.authorize(t, stale, time(3)?), Err(Error::Blocked));
    stale = ctx;
    stale.managed.eml_active = true;
    assert_eq!(a.authorize(t, stale, time(3)?), Err(Error::Blocked));
    stale = ctx;
    stale.managed.power_save = false;
    assert_eq!(a.authorize(t, stale, time(3)?), Err(Error::Blocked));
    let effect = check(a.cancel(t, time(3)?))?;
    assert_eq!(
        finish(
            &mut a,
            effect,
            Step::Rollback,
            ctx,
            3,
            Completion::ChainsApplied
        )?,
        Effect::None
    );
    assert_eq!(a.view().requested.value.smps, Smps::Static);
    Ok(())
}

#[test]
fn timeout_wrap_clock_and_retirement_reject_old_completions() -> Test {
    let m = mode(4, 2, Width::Mhz80, Smps::Static)?;
    let init = initial(Role::Station, m, m)?;
    let ctx = ctx(&init)?;
    let mut a = check(Authority::new(init))?;
    let start = u64::MAX - 10;
    let effect = check(a.begin(Change::Smps(Request::Fixed(Smps::Off)), ctx, time(start)?))?;
    let t = ticket(effect, Step::Prepare)?;
    check(a.authorize(t, ctx, time(start + 1)?))?;
    assert_eq!(
        a.complete(t, Completion::ChainsApplied, time(start)?),
        Err(Error::Clock)
    );
    let mut foreign = time(start + 2)?;
    foreign.clock.domain = nz(55)?;
    assert_eq!(
        a.complete(t, Completion::ChainsApplied, foreign),
        Err(Error::Clock)
    );
    assert_eq!(a.timeout(time(start.wrapping_add(99))?), Err(Error::Busy));
    assert_eq!(
        a.complete(t, Completion::ChainsApplied, time(start.wrapping_add(100))?),
        Err(Error::Timeout)
    );
    let effect = check(a.timeout(time(start.wrapping_add(100))?))?;
    assert_eq!(a.view().applied, None);
    assert_eq!(a.retained_demand().map(|d| d.static_rx.get()), Some(4));
    check(a.fenced(ticket(effect, Step::Fence)?))?;
    assert_eq!(
        a.complete(t, Completion::ChainsApplied, time(100)?),
        Err(Error::Stale)
    );
    let prior = check(Authority::new(init))?;
    let selection = check(prior.selection(ctx, streams(2)?))?;
    let mut recovered = init;
    recovered.incarnation = nz(87)?;
    let mut recovered = check(Authority::new(recovered))?;
    assert_eq!(
        recovered.validate(selection, ctx, streams(2)?),
        Err(Error::Stale)
    );
    let effect = check(recovered.begin(Change::Smps(Request::Fixed(Smps::Off)), ctx, time(100)?))?;
    let fresh = ticket(effect, Step::Prepare)?;
    assert_ne!(fresh.incarnation(), t.incarnation());
    assert_eq!(recovered.authorize(t, ctx, time(100)?), Err(Error::Stale));
    check(recovered.authorize(fresh, ctx, time(100)?))?;
    assert_eq!(
        recovered.complete(t, Completion::ChainsApplied, time(101)?),
        Err(Error::Stale)
    );
    let mut new = init;
    new.binding.scope.link = Some(nz(88)?);
    let mut new_owner = check(Authority::new(new))?;
    assert_eq!(
        new_owner.complete(t, Completion::ChainsApplied, time(100)?),
        Err(Error::Stale)
    );
    Ok(())
}

#[test]
fn peer_limits_and_uplink_are_directional_not_local_rx_state() -> Test {
    let m = mode(4, 4, Width::Mhz160, Smps::Off)?;
    let init = initial(Role::Ap, m, m)?;
    let ctx = ctx(&init)?;
    let mut a = check(Authority::new(init))?;
    let before = check(a.selection(ctx, streams(4)?))?;
    assert!(check(a.observe(init.binding, Notification::Smps(Smps::Static)))?.changed);
    assert_eq!(
        check(a.selection(ctx, streams(4)?))?.limit.streams,
        Streams::ONE
    );
    assert_eq!(a.view().applied.map(|d| d.value.static_rx.get()), Some(4));
    assert_eq!(a.validate(before, ctx, streams(4)?), Err(Error::Stale));
    check(a.observe(init.binding, Notification::Smps(Smps::Dynamic)))?;
    assert!(check(a.selection(ctx, streams(4)?))?.limit.rts_for_multiple);
    let invalid_nss = Notification::Vht(Vht {
        width: Width::Mhz40,
        nss: VhtNss::Receive(streams(8)?),
    });
    check(a.observe(init.binding, invalid_nss))?;
    let limit = check(a.selection(ctx, streams(4)?))?.limit;
    assert_eq!((limit.streams, limit.width), (streams(4)?, Width::Mhz40));
    let ignored = Notification::Vht(Vht {
        width: Width::Mhz20,
        nss: VhtNss::Beamforming(Streams::ONE),
    });
    assert!(!check(a.observe(init.binding, ignored))?.changed);
    let he = He {
        rx: streams(2)?,
        tx: streams(3)?,
        width: Width::Mhz80,
        uplink: Uplink::Disabled,
        er_su_disabled: true,
        resound: true,
    };
    let update = check(a.observe(init.binding, Notification::He(he)))?;
    assert!(update.changed && update.resound);
    let limit = check(a.selection(ctx, streams(4)?))?.limit;
    assert_eq!(
        (limit.streams, limit.peer_tx_nsts, limit.uplink, limit.width),
        (streams(2)?, streams(3)?, Uplink::Disabled, Width::Mhz80)
    );
    assert_eq!(a.view().requested.value, m);
    assert_eq!(
        a.begin(Change::Smps(Request::Automatic), ctx, time(0)?),
        Err(Error::Unsupported)
    );
    Ok(())
}

#[test]
fn exhaustive_wire_values_and_feature_validation() -> Test {
    let widths = [Width::Mhz20, Width::Mhz40, Width::Mhz80, Width::Mhz160];
    for value in 0..=u8::MAX {
        let smps = Notification::action(&[7, 1, value]);
        let mode = match value {
            0 => Some(Smps::Off),
            1 => Some(Smps::Static),
            3 => Some(Smps::Dynamic),
            _ => None,
        };
        if let Some(mode) = mode {
            let expected = Notification::Smps(mode);
            assert_eq!(smps, Ok(expected));
            assert_eq!(check(expected.action_body())?, [7, 1, value]);
        } else {
            assert_eq!(smps, Err(Error::Invalid));
        }
        let nss = streams(1 + ((value >> 4) & 7))?;
        let width = if value & 7 == 6 {
            Width::Mhz160
        } else {
            widths[usize::from(value & 3)]
        };
        let expected = Vht {
            width,
            nss: if value & 0x80 == 0 {
                VhtNss::Receive(nss)
            } else {
                VhtNss::Beamforming(nss)
            },
        };
        assert_eq!(Vht::decode(value), Ok(expected));
        let canonical_width = match width {
            Width::Mhz20 => 0,
            Width::Mhz40 => 1,
            Width::Mhz80 => 2,
            Width::Mhz160 => 6,
            Width::Mhz320 => return Err("invalid VHT fixture".into()),
        };
        assert_eq!(expected.encode(), Ok((value & 0xf0) | canonical_width));
    }
    for value in 0_u16..=0xfff {
        let [lo, hi] = value.to_le_bytes();
        let uplink = match value & 0x0820 {
            0 => Uplink::Enabled,
            0x0800 => Uplink::NonDataOnly,
            _ => Uplink::Disabled,
        };
        let expected = He {
            rx: streams((lo & 7) + 1)?,
            tx: streams(check(u8::try_from((value >> 6) & 7))? + 1)?,
            width: widths[usize::from((lo >> 3) & 3)],
            uplink,
            er_su_disabled: hi & 2 != 0,
            resound: hi & 4 != 0,
        };
        assert_eq!(He::decode(value), Ok(expected));
        let canonical = if uplink == Uplink::Disabled {
            value & !0x0800
        } else {
            value
        };
        assert_eq!(expected.encode(), Ok(canonical));
    }
    assert_eq!(He::decode(0x1000), Err(Error::Invalid));
    assert_eq!(Notification::action(&[7, 1]), Err(Error::Invalid));
    assert_eq!(Notification::action(&[21, 1, 0]), Err(Error::Invalid));
    let m = mode(2, 2, Width::Mhz80, Smps::Off)?;
    let mut init = initial(Role::Station, m, m)?;
    init.peer_caps.features = Features::VHT;
    let ctx = ctx(&init)?;
    let mut a = check(Authority::new(init))?;
    assert_eq!(
        a.begin(Change::Smps(Request::Automatic), ctx, time(0)?),
        Err(Error::Unsupported)
    );
    assert_eq!(
        a.begin(
            Change::Vht {
                rx: streams(8)?,
                width: Width::Mhz80
            },
            ctx,
            time(0)?
        ),
        Err(Error::Unsupported)
    );
    assert_eq!(
        a.begin(
            Change::Vht {
                rx: streams(2)?,
                width: Width::Mhz320
            },
            ctx,
            time(0)?
        ),
        Err(Error::Unsupported)
    );
    Ok(())
}

#[path = "smps/power.rs"]
mod power;
