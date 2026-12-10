// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};
use wireless_ieee80211::{phy::*, qos::Tid};
use wireless_mac80211::{
    rate_quality as rq, smps,
    telemetry::{Clock, Scope, Stamp, Unit},
    tx_mode::*,
    tx_scheduler::{self as tx, Ac},
};

type Test<T = ()> = core::result::Result<T, String>;
fn check<T, E: core::fmt::Debug>(r: core::result::Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
const fn nz(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(n) => n,
        None => NonZeroU64::MIN,
    }
}
const fn n32(n: u32) -> NonZeroU32 {
    match NonZeroU32::new(n) {
        Some(n) => n,
        None => NonZeroU32::MIN,
    }
}
const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: nz(1),
            hz: nz(1_000_000_000),
        },
        ticks,
    }
}
const MODES: Modes = Modes::ALL;
const POWER: PowerLimit = PowerLimit {
    total_nw: nz(1000),
    per_20_nw: nz(500),
    per_tone_pw: nz(100),
};
fn context(direction: Direction) -> Test<Context> {
    Ok(Context {
        identity: Identity {
            device: nz(2),
            radio: nz(3),
            interface: nz(4),
            channel: nz(5),
            chains: nz(6),
            geometry: nz(7),
            policy: nz(8),
        },
        now: stamp(10_000_000),
        channel: Channel {
            width: Bandwidth::M80,
            primary: 0,
            punctured: 0,
        },
        ac: Ac::BestEffort,
        direction,
        modes: MODES,
        authority: Authority::Host {
            controllable: MODES,
        },
        streams: smps::Streams::new(4).ok_or("streams")?,
        ppdu_limit_ns: nz(5_484_000),
        txop_limit_ns: nz(5_000_000),
        window_ns: nz(5_000_000),
        shared_downlink_power: (direction == Direction::Downlink).then_some(POWER),
        shared_downlink_aql: (direction == Direction::Downlink)
            .then_some(Credit::Limited(2_000_000)),
        policy: Policy {
            max_candidates: NonZeroUsize::new(16).ok_or("candidates")?,
            max_users: NonZeroUsize::new(8).ok_or("users")?,
            max_flows: NonZeroUsize::new(16).ok_or("flows")?,
            queue_age_ns: nz(500_000),
            bsr_age_ns: nz(500_000),
            rate_age_ns: nz(2_000_000),
            min_attempts: nz(20),
            min_rate_coverage_ns: nz(10_000),
            min_rate_margin: 10,
            spatial_age_ns: nz(1_000_000),
            starvation_ns: nz(1_000_000),
            urgent_ns: 500_000,
            service_age_ns: nz(1_000_000),
        },
    })
}
fn peer(ctx: &Context, id: u64) -> Test<Peer> {
    let scope = Scope {
        device: ctx.identity.device,
        radio: ctx.identity.radio,
        interface: Some(ctx.identity.interface),
        link: Some(nz(id + 100)),
        peer: Some(nz(id)),
    };
    Ok(Peer {
        scope,
        association: nz(id + 200),
        capability: nz(id + 300),
        selection: smps::Selection {
            incarnation: nz(id + 400),
            binding: smps::Binding {
                scope,
                channel: ctx.identity.channel,
            },
            revision: 1,
            limit: smps::TxLimit {
                streams: ctx.streams,
                width: smps::Width::Mhz80,
                rts_for_multiple: false,
                peer_tx_nsts: ctx.streams,
                uplink: smps::Uplink::Enabled,
                er_su_disabled: false,
            },
        },
        sounding_owner: None,
        modes: MODES,
        allowed_subchannels: NonZeroU16::new(15).ok_or("mask")?,
        power: POWER,
        downlink_aql: (ctx.direction == Direction::Downlink).then_some(Credit::Limited(1_000_000)),
    })
}
fn flow<'a>(ctx: &Context, peer: &'a Peer, id: u64) -> Test<Flow<'a>> {
    Ok(Flow {
        peer,
        tid: Tid::new(0).ok_or("tid")?,
        ac: ctx.ac,
        revision: nz(id),
        source: QueueSource::PeerBsr { report: nz(id) },
        at: stamp(9_900_000),
        mapping: Mapping::Legacy,
        admission: smps::Admission::Awake,
        available_bytes: 4096,
        available_mpdus: Some(8),
        eligible_since: Some(stamp(9_500_000)),
        last_service: None,
        deadline: None,
        window_ns: nz(2_000_000),
        service: None,
    })
}
fn local_flow<'a>(ctx: &Context, peer: &'a Peer, id: u64, queue: tx::QueueId) -> Test<Flow<'a>> {
    Ok(Flow {
        source: QueueSource::Local {
            id: queue,
            aql: Credit::Limited(300_000),
        },
        ..flow(ctx, peer, id)?
    })
}

const fn preamble(format: Format, count: u8, mode: LtfMode) -> Preamble {
    Preamble {
        format,
        ltf: Ltf::Modern {
            count,
            mode,
            midambles: 0,
        },
        signal_extension: false,
        packet_extension: PacketExtension::None,
    }
}
fn control() -> Test<Exchange> {
    let mut exchange = Exchange::default();
    let timing = check(Rate::Ofdm(Ofdm::M6).duration(
        32,
        Preamble {
            format: Format::Legacy,
            ltf: Ltf::None,
            signal_extension: false,
            packet_extension: PacketExtension::None,
        },
        DataField {
            coding: Coding::Bcc(1),
            stbc: false,
            qualified_symbols: None,
        },
    ))?;
    check(exchange.push(timing, 16_000))?;
    Ok(exchange)
}
fn candidate<'a>(ctx: &Context, users: &'a [User<'a>], mode: Mode, id: u64) -> Test<Candidate<'a>> {
    let uplink = ctx.direction == Direction::Uplink && mode != Mode::Su;
    Ok(Candidate {
        id: nz(id),
        identity: ctx.identity,
        layout: nz(20),
        mode,
        preamble: if uplink {
            preamble(Format::HeTb, 2, LtfMode::Two1600)
        } else if mode == Mode::Su {
            preamble(Format::HeSu, 1, LtfMode::Two800)
        } else {
            preamble(Format::HeMu(1), 2, LtfMode::Two800)
        },
        users,
        overhead: Overhead {
            access: check(DurationBounds::new(20_000, 30_000))?,
            protection: Protection::None,
            trigger: if uplink {
                control()?
            } else {
                Exchange::default()
            },
            response: control()?,
            sounding_now: Exchange::default(),
            amortized_sounding_ns: 0,
        },
    })
}
fn user<'a>(
    ctx: &Context,
    peer: &'a Peer,
    placement: Placement<'a>,
    power: &'a [u64],
    portions: &'a [Portion<'a>],
    mode: Mode,
) -> User<'a> {
    let allocation = match placement {
        Placement::Full => Allocation::Full(ctx.channel.width),
        Placement::Ru { shape, .. } => Allocation::Ru(shape),
    };
    User {
        peer,
        placement,
        rate: Rate::He {
            mcs: 5,
            nss: 1,
            allocation,
            gi: if ctx.direction == Direction::Uplink && mode != Mode::Su {
                Guard::Ns1600
            } else {
                Guard::Ns800
            },
            dcm: false,
        },
        data: DataField {
            coding: Coding::Ldpc,
            stbc: false,
            qualified_symbols: Some(30),
        },
        space_time_streams: smps::Streams::ONE,
        psdu: Psdu::Single(n32(500)),
        portions,
        power: Power {
            per_20_nw: power,
            peak_tone_pw: nz(70),
        },
        beamformed: false,
        sounding: None,
        spatial: None,
    }
}
fn prior_key(
    ctx: &Context,
    flow: &Flow<'_>,
    user: &User<'_>,
    candidate: &Candidate<'_>,
) -> Test<rq::Key> {
    // These are independently supplied observations for the fixture's
    // unpunctured 80 MHz HE MCS 5, NSS 1 transmissions. Do not generate the
    // evidence by asking the candidate validator what it expects.
    let (allocation, resource) = match user.placement {
        Placement::Full => (Allocation::Full(Bandwidth::M80), 0x1f_ffff_ffff),
        Placement::Ru {
            shape: Ru::R242,
            parts:
                [
                    Part {
                        size: BasicRu::R242,
                        ordinal: 0,
                    },
                ],
        } => (Allocation::Ru(Ru::R242), 0x1ff),
        Placement::Ru {
            shape: Ru::R242,
            parts:
                [
                    Part {
                        size: BasicRu::R242,
                        ordinal: 1,
                    },
                ],
        } => (Allocation::Ru(Ru::R242), 0x3fe00),
        Placement::Ru { .. } => return Err("unsupported observation fixture".into()),
    };
    let (format, gi) = match (ctx.direction, candidate.mode) {
        (_, Mode::Su) => (rq::Format::HeSu, 800),
        (Direction::Uplink, _) => (rq::Format::HeTrigger, 1600),
        (Direction::Downlink, _) => (rq::Format::HeMu, 800),
    };
    let mode = match candidate.mode {
        Mode::Su => rq::Mode::Su,
        Mode::Ofdma => rq::Mode::Ofdma,
        Mode::MuMimo => rq::Mode::MuMimo,
        Mode::Combined => rq::Mode::Combined,
    };
    let rate = rq::Rate {
        format: Some(format),
        phy: rq::Phy::He,
        index: rq::Index::Mcs(5),
        nss: Some(n32(1)),
        gi_ns: Some(n32(gi)),
        width_mhz: Some(n32(80)),
        allocation: Some(allocation),
        mode: Some(mode),
        ldpc: Some(true),
        stbc: Some(false),
        dcm: Some(false),
        beamformed: Some(user.beamformed),
    };
    let layout = RateContext {
        geometry: ctx.identity.geometry,
        layout: candidate.layout,
        resource: [resource, 0, 0, 0],
        association: user.peer.association,
        capability: user.peer.capability,
        mode_owner: user.peer.selection.incarnation,
        mode_revision: user.peer.selection.revision,
    };
    assert_eq!(expected_rate(ctx, candidate, user), Ok(rate));
    assert_eq!(
        RateContext::expected(
            ctx,
            candidate,
            user,
            check(ctx.channel.footprint(user.placement))?
        ),
        layout
    );
    Ok(rq::Key {
        scope: flow.peer.scope,
        traffic: rq::Traffic::Qos(flow.tid),
        direction: if ctx.direction == Direction::Uplink {
            rq::Direction::Rx
        } else {
            rq::Direction::Tx
        },
        channel: ctx.identity.channel,
        chains: rq::ChainDomain::Applied(ctx.identity.chains),
        sounding: user.sounding.map(|s| s.generation),
        layout: Some(layout),
        rate,
        size_class: rq::SizeClass::Range { min: 450, max: 450 },
    })
}

fn portion<'a>(flow: &Flow<'_>, index: usize, key: &'a rq::Key) -> Test<Portion<'a>> {
    Ok(Portion {
        flow: index,
        payload_bytes: n32(450),
        mpdus: n32(1),
        size_class: key.size_class,
        aql_charge_ns: matches!(flow.source, QueueSource::Local { .. }).then_some(nz(200_000)),
        quality: Quality::Prior {
            key,
            source: nz(2000),
            at: stamp(9_900_000),
            success: check(SuccessBounds::new(800, 900))?,
        },
    })
}
fn eval(
    ctx: &Context,
    flows: &[Flow<'_>],
    candidate: &Candidate<'_>,
) -> tx_mode_result::Result<Cost> {
    evaluate(
        ctx,
        flows,
        candidate,
        &mut Workspace {
            users: &mut [UserScratch::default(); 8],
            flows: &mut [FlowScratch::default(); 16],
        },
    )
}
// Avoid colliding with the PHY's Result/Error namespace.
mod tx_mode_result {
    pub type Result<T> = wireless_mac80211::tx_mode::Result<T>;
}
use wireless_mac80211::tx_mode::Error as Reject;

#[test]
fn shared_duration_and_authority() -> Test {
    let ctx = context(Direction::Uplink)?;
    let peers = [peer(&ctx, 30)?, peer(&ctx, 31)?];
    let flows = [flow(&ctx, &peers[0], 40)?, flow(&ctx, &peers[1], 41)?];
    let a = [Part {
        size: BasicRu::R242,
        ordinal: 0,
    }];
    let b = [Part {
        size: BasicRu::R242,
        ordinal: 1,
    }];
    let empty = candidate(&ctx, &[], Mode::Ofdma, 1)?;
    let ua = user(
        &ctx,
        &peers[0],
        Placement::Ru {
            shape: Ru::R242,
            parts: &a,
        },
        &[100, 0, 0, 0],
        &[],
        Mode::Ofdma,
    );
    let ub = user(
        &ctx,
        &peers[1],
        Placement::Ru {
            shape: Ru::R242,
            parts: &b,
        },
        &[0, 100, 0, 0],
        &[],
        Mode::Ofdma,
    );
    let ka = prior_key(&ctx, &flows[0], &ua, &empty)?;
    let kb = prior_key(&ctx, &flows[1], &ub, &empty)?;
    let pa = [portion(&flows[0], 0, &ka)?];
    let pb = [portion(&flows[1], 1, &kb)?];
    let users = [
        User {
            portions: &pa,
            ..ua
        },
        User {
            portions: &pb,
            ..ub
        },
    ];
    let proposal = candidate(&ctx, &users, Mode::Ofdma, 1)?;
    let cost = check(eval(&ctx, &flows, &proposal))?;
    assert_eq!(cost.resources, 2);
    assert_eq!(cost.peak_streams, 1);
    assert_eq!(cost.payload_bytes, 900);
    assert_eq!(cost.expected_lower_milli_bytes, 720_000);
    assert_eq!(cost.downlink_power_nw, None);
    // HE-TB: 40 us fixed preamble + 2 x 8 us LTF + 30 x 14.4 us data.
    // Trigger and response each occupy a 68 us OFDM frame + 16 us SIFS.
    assert_eq!(cost.ppdu.total_ns(), 488_000);
    assert_eq!(proposal.overhead.trigger.ns(), 84_000);
    assert_eq!(proposal.overhead.response.ns(), 84_000);
    assert_eq!(cost.occupied_ns, 656_000);
    assert_eq!(
        (cost.latency.lower(), cost.latency.upper()),
        (676_000, 686_000)
    );
    verify_incompatible_users(&ctx, &flows, proposal, &users);
    verify_authority(&ctx, &flows, proposal)
}

fn verify_incompatible_users(
    ctx: &Context,
    flows: &[Flow<'_>],
    proposal: Candidate<'_>,
    users: &[User<'_>; 2],
) {
    let broken = [
        users[0],
        User {
            data: DataField {
                qualified_symbols: Some(31),
                ..users[1].data
            },
            ..users[1]
        },
    ];
    assert_eq!(
        eval(
            ctx,
            flows,
            &Candidate {
                users: &broken,
                ..proposal
            }
        ),
        Err(Reject::Duration)
    );
    let overlap = [
        users[0],
        User {
            placement: users[0].placement,
            power: users[0].power,
            ..users[1]
        },
    ];
    assert_eq!(
        eval(
            ctx,
            flows,
            &Candidate {
                users: &overlap,
                ..proposal
            }
        ),
        Err(Reject::Spatial)
    );
    let wrong_power = [
        users[0],
        User {
            power: users[0].power,
            ..users[1]
        },
    ];
    assert_eq!(
        eval(
            ctx,
            flows,
            &Candidate {
                users: &wrong_power,
                ..proposal
            }
        ),
        Err(Reject::Power)
    );
    let partial = [Part {
        size: BasicRu::R106,
        ordinal: 0,
    }];
    let partial_user = User {
        placement: Placement::Ru {
            shape: Ru::R106,
            parts: &partial,
        },
        rate: Rate::He {
            mcs: 5,
            nss: 1,
            allocation: Allocation::Ru(Ru::R106),
            gi: Guard::Ns1600,
            dcm: false,
        },
        power: users[0].power,
        ..users[1]
    };
    assert_eq!(
        eval(
            ctx,
            flows,
            &Candidate {
                users: &[users[0], partial_user],
                ..proposal
            }
        ),
        Err(Reject::Geometry)
    );
}

fn verify_authority(ctx: &Context, flows: &[Flow<'_>], proposal: Candidate<'_>) -> Test {
    let mut ctx = *ctx;
    let candidates = [
        proposal,
        Candidate {
            id: nz(2),
            ..proposal
        },
    ];
    let mut workspace = Workspace {
        users: &mut [UserScratch::default(); 8],
        flows: &mut [FlowScratch::default(); 16],
    };
    let plan = check(select(&ctx, flows, &candidates, &mut workspace))?;
    let selected = plan.best_host.ok_or("host")?;
    let reversed = [candidates[1], candidates[0]];
    let reversed_plan = check(select(&ctx, flows, &reversed, &mut workspace))?;
    assert_eq!(
        reversed_plan.best_host.ok_or("reversed host")?.candidate.id,
        selected.candidate.id
    );
    let invalid = Candidate {
        id: nz(3),
        users: &[],
        ..proposal
    };
    let mixed = [invalid, proposal];
    let mixed_plan = check(select(&ctx, flows, &mixed, &mut workspace))?;
    assert_eq!(mixed_plan.rejected, 1);
    assert_eq!(
        mixed_plan
            .best_host
            .ok_or("valid alternative")?
            .candidate
            .id,
        proposal.id
    );
    verify_replay(&selected)?;
    ctx.authority = Authority::Firmware;
    let plan = check(select(&ctx, flows, &candidates, &mut workspace))?;
    assert_eq!(
        plan.best.ok_or("observe")?.disposition,
        Disposition::Observe
    );
    assert!(plan.best_host.is_none());
    assert!(matches!(
        select(&ctx, flows, &[proposal, proposal], &mut workspace),
        Err(Reject::Stale)
    ));
    Ok(())
}

fn verify_replay(plan: &Plan<'_>) -> Test {
    // Replay a correlated synthetic terminal report. Per-user airtime is
    // deliberately not used to reconstruct shared RF occupancy.
    let actual = Observation {
        identity: plan.context.identity,
        candidate: plan.candidate.id,
        layout: plan.candidate.layout,
        mode: plan.candidate.mode,
        direction: plan.context.direction,
        decision_at: plan.context.now,
        reported_at: stamp(12_000_000),
        attempted_payload_bytes: plan.cost.payload_bytes,
        occupied_ns: Some(nz(plan.cost.occupied_ns + 100)),
        latency_ns: Some(nz(plan.cost.latency.upper() + 1000)),
        delivered_payload_bytes: Some(750),
    };
    let compared = check(plan.compare(actual))?;
    assert_eq!(compared.occupied_error_ns, Some(100));
    assert_eq!(compared.latency, Some(Relative::Above));
    assert_eq!(compared.delivery, Some(Relative::Within));
    let unknown = Observation {
        occupied_ns: None,
        latency_ns: None,
        delivered_payload_bytes: None,
        ..actual
    };
    assert_eq!(
        check(plan.compare(unknown))?,
        Comparison {
            occupied_error_ns: None,
            latency: None,
            delivery: None
        }
    );
    assert_eq!(
        check(plan.compare(Observation {
            delivered_payload_bytes: Some(0),
            ..actual
        }))?
        .delivery,
        Some(Relative::Below)
    );
    assert_eq!(
        plan.compare(Observation {
            delivered_payload_bytes: Some(plan.cost.payload_bytes + 1),
            ..actual
        }),
        Err(Reject::Evidence)
    );
    assert_eq!(
        plan.compare(Observation {
            layout: nz(999),
            ..actual
        }),
        Err(Reject::Stale)
    );
    assert_eq!(
        plan.compare(Observation {
            reported_at: plan.context.now,
            ..actual
        }),
        Err(Reject::Evidence)
    );
    Ok(())
}

#[test]
fn uplink_spatial_group_and_training() -> Test {
    let ctx = context(Direction::Uplink)?;
    let peers = [peer(&ctx, 30)?, peer(&ctx, 31)?];
    let flows = [flow(&ctx, &peers[0], 40)?, flow(&ctx, &peers[1], 41)?];
    let placement = Placement::Full;
    let empty = candidate(&ctx, &[], Mode::MuMimo, 1)?;
    let group = SpatialGroup {
        id: nz(80),
        identity: ctx.identity,
        layout: empty.layout,
        footprint: check(ctx.channel.footprint(placement))?,
        direction: ctx.direction,
        at: stamp(9_900_000),
        members: &peers,
        streams: ctx.streams,
    };
    let ua = user(&ctx, &peers[0], placement, &[100; 4], &[], Mode::MuMimo);
    let ub = user(&ctx, &peers[1], placement, &[100; 4], &[], Mode::MuMimo);
    let ka = prior_key(&ctx, &flows[0], &ua, &empty)?;
    let kb = prior_key(&ctx, &flows[1], &ub, &empty)?;
    let pa = [portion(&flows[0], 0, &ka)?];
    let pb = [portion(&flows[1], 1, &kb)?];
    let users = [
        User {
            portions: &pa,
            spatial: Some(&group),
            ..ua
        },
        User {
            portions: &pb,
            spatial: Some(&group),
            ..ub
        },
    ];
    let proposal = candidate(&ctx, &users, Mode::MuMimo, 1)?;
    let cost = check(eval(&ctx, &flows, &proposal))?;
    assert_eq!((cost.resources, cost.peak_streams), (1, 2));
    assert_eq!(cost.downlink_power_nw, None);
    assert_eq!(
        eval(
            &ctx,
            &flows,
            &Candidate {
                preamble: preamble(Format::HeTb, 1, LtfMode::Two1600),
                ..proposal
            }
        ),
        Err(Reject::Spatial)
    );
    let stale = SpatialGroup {
        at: stamp(8_000_000),
        ..group
    };
    let stale_users = [
        User {
            spatial: Some(&stale),
            ..users[0]
        },
        User {
            spatial: Some(&stale),
            ..users[1]
        },
    ];
    assert_eq!(
        eval(
            &ctx,
            &flows,
            &Candidate {
                users: &stale_users,
                ..proposal
            }
        ),
        Err(Reject::Spatial)
    );
    Ok(())
}

fn queues() -> Test<[tx::QueueId; 3]> {
    let mut scheduler = check(tx::Scheduler::new(
        nz(10),
        tx::Policy {
            aql: true,
            tx_airtime: true,
            rx_airtime: true,
            threshold: 300,
            limits: [tx::Limits::new(100, 200).ok_or("limits")?; 4],
            weight: NonZeroU16::new(100).ok_or("weight")?,
            active_us: 100_000,
        },
        (0..4).map(|_| tx::OwnerSlot::default()).collect::<Vec<_>>(),
        (0..4).map(|_| tx::QueueSlot::default()).collect::<Vec<_>>(),
        (0..8)
            .map(|_| tx::PacketSlot::<u8>::default())
            .collect::<Vec<_>>(),
    ))?;
    let mut ids = Vec::new();
    for _ in 0..3 {
        let owner = check(scheduler.add_owner(tx::OwnerKind::Peer))?;
        ids.push(check(scheduler.add_queue(tx::QueueKey {
            owner,
            link: Some(0),
            traffic: tx::Traffic::Data(Tid::new(0).ok_or("tid")?),
        }))?);
    }
    ids.try_into().map_err(|_| "queue count".into())
}

#[test]
fn downlink_power_queues_and_fairness() -> Test {
    let ctx = context(Direction::Downlink)?;
    let peers = [peer(&ctx, 30)?, peer(&ctx, 31)?];
    let ids = queues()?;
    let flows = [
        Flow {
            source: QueueSource::Local {
                id: ids[0],
                aql: Credit::Limited(300_000),
            },
            ..flow(&ctx, &peers[0], 40)?
        },
        Flow {
            source: QueueSource::Local {
                id: ids[1],
                aql: Credit::Limited(300_000),
            },
            eligible_since: Some(stamp(8_000_000)),
            deadline: Some(stamp(10_800_000)),
            ..flow(&ctx, &peers[1], 41)?
        },
    ];
    let empty = candidate(&ctx, &[], Mode::Su, 1)?;
    let ua = user(&ctx, &peers[0], Placement::Full, &[200; 4], &[], Mode::Su);
    let ub = user(&ctx, &peers[1], Placement::Full, &[200; 4], &[], Mode::Su);
    let ka = prior_key(&ctx, &flows[0], &ua, &empty)?;
    let kb = prior_key(&ctx, &flows[1], &ub, &empty)?;
    let pa = [portion(&flows[0], 0, &ka)?];
    let pb = [portion(&flows[1], 1, &kb)?];
    let a = [User {
        portions: &pa,
        ..ua
    }];
    let b = [User {
        portions: &pb,
        ..ub
    }];
    let proposals = [
        candidate(&ctx, &a, Mode::Su, 1)?,
        candidate(&ctx, &b, Mode::Su, 2)?,
    ];
    let decision = check(select(
        &ctx,
        &flows,
        &proposals,
        &mut Workspace {
            users: &mut [UserScratch::default(); 2],
            flows: &mut [FlowScratch::default(); 2],
        },
    ))?;
    assert_eq!(decision.best.ok_or("plan")?.candidate.id, nz(2));
    assert_eq!(
        check(eval(&ctx, &flows, &proposals[0]))?.downlink_power_nw,
        Some(800)
    );
    let low = Context {
        shared_downlink_power: Some(PowerLimit {
            total_nw: nz(799),
            ..POWER
        }),
        ..ctx
    };
    assert_eq!(eval(&low, &flows, &proposals[0]), Err(Reject::Power));
    let blocked = [
        Flow {
            admission: smps::Admission::Blocked,
            ..flows[0]
        },
        flows[1],
    ];
    assert_eq!(eval(&ctx, &blocked, &proposals[0]), Err(Reject::Admission));
    let stale = [
        Flow {
            at: stamp(8_000_000),
            ..flows[0]
        },
        flows[1],
    ];
    assert_eq!(eval(&ctx, &stale, &proposals[0]), Err(Reject::Evidence));
    let credit = [
        Flow {
            source: QueueSource::Local {
                id: ids[0],
                aql: Credit::Limited(199_999),
            },
            ..flows[0]
        },
        flows[1],
    ];
    assert_eq!(eval(&ctx, &credit, &proposals[0]), Err(Reject::Queue));
    let window = [
        Flow {
            window_ns: nz(100),
            ..flows[0]
        },
        flows[1],
    ];
    assert_eq!(eval(&ctx, &window, &proposals[0]), Err(Reject::Queue));
    Ok(())
}

#[test]
fn measured_evidence_and_variable_mpdu_sizes() -> Test {
    let ctx = context(Direction::Uplink)?;
    let peer = peer(&ctx, 30)?;
    let flows = [flow(&ctx, &peer, 40)?];
    let empty = candidate(&ctx, &[], Mode::Su, 1)?;
    let ua = user(&ctx, &peer, Placement::Full, &[100; 4], &[], Mode::Su);
    let original = prior_key(&ctx, &flows[0], &ua, &empty)?;
    let base = portion(&flows[0], 0, &original)?;
    let mut key = original;
    let size_class = rq::SizeClass::Range { min: 100, max: 900 };
    key.size_class = size_class;
    let mut snapshot = rq::Snapshot {
        key,
        source: nz(2000),
        unit: Unit::Aggregate,
        last_end: stamp(9_900_000),
        intervals: 1,
        points: 0,
        history_truncated: false,
        metrics: rq::Metrics {
            success: Some(rq::Metric {
                value: rq::Fraction {
                    count: 50,
                    total: nz(100),
                },
                first_tick: 9_800_000,
                last_tick: 9_900_000,
                coverage_ns: 100_000,
                uncertainty_ns: Some(10),
            }),
            ..rq::Metrics::default()
        },
    };
    let mut aggregate = Aggregate::default();
    check(aggregate.push(150, 2000))?;
    check(aggregate.push(950, 2000))?;
    let psdu = Psdu::Aggregate {
        aggregate,
        final_delimiters: Some(1),
    };
    let cost_for = |snapshot: &rq::Snapshot| {
        let p = [Portion {
            payload_bytes: n32(1000),
            mpdus: n32(2),
            size_class,
            quality: Quality::Measured {
                snapshot,
                margin: 10,
            },
            ..base
        }];
        let users = [User {
            portions: &p,
            psdu,
            ..ua
        }];
        eval(
            &ctx,
            &flows,
            &Candidate {
                users: &users,
                ..empty
            },
        )
    };
    let cost = check(cost_for(&snapshot))?;
    assert_eq!(
        (
            cost.expected_lower_milli_bytes,
            cost.expected_upper_milli_bytes
        ),
        (98_000, 902_000)
    );
    verify_rate_evidence_identity(&snapshot, &cost_for)?;
    snapshot.metrics.success = snapshot.metrics.success.map(|m| rq::Metric {
        uncertainty_ns: None,
        ..m
    });
    assert_eq!(cost_for(&snapshot), Err(Reject::Evidence));
    snapshot.metrics.success = snapshot.metrics.success.map(|m| rq::Metric {
        uncertainty_ns: Some(10),
        first_tick: 6_000_000,
        ..m
    });
    assert_eq!(cost_for(&snapshot), Err(Reject::Evidence));
    Ok(())
}

fn verify_rate_evidence_identity(
    snapshot: &rq::Snapshot,
    cost_for: &impl Fn(&rq::Snapshot) -> tx_mode_result::Result<Cost>,
) -> Test {
    let key = snapshot.key;
    for wrong in [
        rq::Key {
            layout: None,
            ..key
        },
        rq::Key {
            direction: rq::Direction::Tx,
            ..key
        },
        rq::Key {
            channel: nz(999),
            ..key
        },
        rq::Key {
            chains: rq::ChainDomain::Applied(nz(999)),
            ..key
        },
        rq::Key {
            chains: rq::ChainDomain::FirmwareManaged {
                revision: nz(6),
                tx_streams: 8,
                rx_streams: 8,
            },
            ..key
        },
        rq::Key {
            scope: Scope {
                peer: Some(nz(999)),
                ..key.scope
            },
            ..key
        },
        rq::Key {
            rate: rq::Rate {
                gi_ns: Some(n32(1600)),
                ..key.rate
            },
            ..key
        },
        rq::Key {
            rate: rq::Rate {
                index: rq::Index::Mcs(6),
                ..key.rate
            },
            ..key
        },
        rq::Key {
            rate: rq::Rate {
                nss: Some(n32(2)),
                ..key.rate
            },
            ..key
        },
        rq::Key {
            rate: rq::Rate {
                beamformed: Some(true),
                ..key.rate
            },
            ..key
        },
        rq::Key {
            rate: rq::Rate {
                ldpc: Some(false),
                ..key.rate
            },
            ..key
        },
        rq::Key {
            rate: rq::Rate {
                allocation: Some(Allocation::Full(Bandwidth::M40)),
                ..key.rate
            },
            ..key
        },
    ] {
        let mut candidate = snapshot.clone();
        candidate.key = wrong;
        assert_eq!(cost_for(&candidate), Err(Reject::Evidence));
    }
    verify_layout_evidence_identity(snapshot, cost_for)
}

fn verify_layout_evidence_identity(
    snapshot: &rq::Snapshot,
    cost_for: &impl Fn(&rq::Snapshot) -> tx_mode_result::Result<Cost>,
) -> Test {
    let layout = snapshot.key.layout.ok_or("layout")?;
    for wrong in [
        RateContext {
            geometry: nz(999),
            ..layout
        },
        RateContext {
            layout: nz(999),
            ..layout
        },
        RateContext {
            resource: [0x1ff, 0, 0, 0],
            ..layout
        },
        RateContext {
            association: nz(999),
            ..layout
        },
        RateContext {
            capability: nz(999),
            ..layout
        },
        RateContext {
            mode_owner: nz(999),
            ..layout
        },
        RateContext {
            mode_revision: layout.mode_revision + 1,
            ..layout
        },
    ] {
        let mut candidate = snapshot.clone();
        candidate.key.layout = Some(wrong);
        assert_eq!(cost_for(&candidate), Err(Reject::Evidence));
    }
    Ok(())
}

#[test]
fn ru_ordinals_puncturing_and_mru_geometry() -> Test {
    for (width, count) in [
        (Bandwidth::M20, 9),
        (Bandwidth::M40, 18),
        (Bandwidth::M80, 37),
        (Bandwidth::M160, 74),
        (Bandwidth::M80Plus80, 74),
        (Bandwidth::M320, 148),
    ] {
        let channel = Channel {
            width,
            primary: 0,
            punctured: 0,
        };
        for ordinal in 0..=count {
            let parts = [Part {
                size: BasicRu::R26,
                ordinal,
            }];
            let result = channel.footprint(Placement::Ru {
                shape: Ru::R26,
                parts: &parts,
            });
            if ordinal == count {
                assert_eq!(result, Err(Reject::Geometry));
                continue;
            }
            let mask = check(result)?.subchannels(width);
            let expected = if count >= 37 {
                let block = ordinal / 37;
                match ordinal % 37 {
                    18 => 6 << (block * 4),
                    n => 1 << (block * 4 + (n - u8::from(n > 18)) / 9),
                }
            } else {
                1 << (ordinal / 9)
            };
            assert_eq!(mask, expected);
        }
    }
    let ch = Channel {
        width: Bandwidth::M80,
        primary: 0,
        punctured: 2,
    };
    let central = [Part {
        size: BasicRu::R26,
        ordinal: 18,
    }];
    assert_eq!(
        ch.footprint(Placement::Ru {
            shape: Ru::R26,
            parts: &central
        }),
        Err(Reject::Geometry)
    );
    assert_eq!(
        check(ch.footprint(Placement::Full))?.subchannels(ch.width),
        13
    );
    let parts = [
        Part {
            size: BasicRu::R52,
            ordinal: 0,
        },
        Part {
            size: BasicRu::R26,
            ordinal: 4,
        },
    ];
    assert_eq!(
        check(ch.footprint(Placement::Ru {
            shape: Ru::R52Plus26,
            parts: &parts
        }))?
        .subchannels(ch.width),
        1
    );
    let overlapping = [
        parts[0],
        Part {
            ordinal: 1,
            ..parts[1]
        },
    ];
    assert_eq!(
        ch.footprint(Placement::Ru {
            shape: Ru::R52Plus26,
            parts: &overlapping
        }),
        Err(Reject::Geometry)
    );
    Ok(())
}

#[test]
fn repeated_service_cost_reference() -> Test {
    for payload in 0..=1024_u64 {
        for quantum in 1..=64_u64 {
            for overhead in [0, 1, 13, 1000] {
                let count = (u128::from(payload) + u128::from(quantum) - 1) / u128::from(quantum);
                let cost = count * u128::from(quantum + overhead);
                let expected = (
                    u64::try_from(count).map_err(|e| e.to_string())?,
                    u64::try_from(cost).map_err(|e| e.to_string())?,
                );
                assert_eq!(
                    check(repeated_duration_cost(payload, nz(quantum), overhead))?,
                    expected
                );
            }
        }
    }
    assert_eq!(
        repeated_duration_cost(u64::MAX, nz(1), 1),
        Err(Reject::Overflow)
    );
    assert_eq!(
        repeated_duration_cost(0, nz(u64::MAX), u64::MAX),
        Ok((0, 0))
    );
    Ok(())
}

fn sounding(
    ctx: &Context,
    peer: &Peer,
    coverage: wireless_mac80211::beamforming::Coverage,
) -> Test<Sounding> {
    use wireless_mac80211::beamforming as bf;
    let identity = bf::Identity {
        scope: peer.scope,
        association: peer.association,
        capability: peer.capability,
        channel: ctx.identity.channel,
        owner: peer.sounding_owner.ok_or("owner")?,
    };
    let profile = check(bf::Profile::new(bf::ProfileSpec {
        format: bf::Format::He,
        feedback: bf::Feedback::Mu,
        columns: 1,
        rows: 2,
        width_mhz: 80,
        grouping: 16,
        fine_codebook: true,
        coverage,
        dialog: 1,
    }))?;
    let geometry = check(bf::Geometry::from_control(profile))?;
    let mut owner = check(bf::Owner::<Vec<u8>>::new(identity))?;
    let ticket = check(owner.begin(bf::Request {
        identity,
        geometry,
        started: stamp(9_800_000),
        timeout_ns: nz(100_000),
    }))?;
    owner
        .segment(
            ticket,
            check(bf::Control::new(profile, 0, true))?,
            vec![0; geometry.len()],
            stamp(9_810_000),
        )
        .map_err(|(e, _)| format!("{e:?}"))?;
    check(owner.status(ticket, bf::Status::Success, stamp(9_820_000)))?;
    check(owner.dma_retired(ticket))?;
    let mut refresh = check(bf::Refresh::new(
        identity,
        profile,
        bf::Authority::Host,
        bf::Limits {
            minimum_interval: nz(100),
            maximum_age: nz(1_000_000),
            initial_backoff: nz(100),
            maximum_backoff: nz(1000),
        },
    ))?;
    check(refresh.observe(&check(owner.finish(ticket))?, stamp(9_830_000)))?;
    Ok(Sounding {
        generation: nz(90),
        measurement: check(refresh.measurement(ctx.now, None))?.ok_or("measurement")?,
        coherence_ns: Some(nz(1_000_000)),
        minimum_snr_qdb: 0,
    })
}

#[test]
fn combined_downlink_and_exact_sounding_coverage() -> Test {
    let ctx = context(Direction::Downlink)?;
    let mut peers = [peer(&ctx, 30)?, peer(&ctx, 31)?, peer(&ctx, 32)?];
    for peer in &mut peers {
        peer.sounding_owner = peer.scope.peer;
    }
    let ids = queues()?;
    let flows = [
        local_flow(&ctx, &peers[0], 40, ids[0])?,
        local_flow(&ctx, &peers[1], 41, ids[1])?,
        local_flow(&ctx, &peers[2], 42, ids[2])?,
    ];
    let a = [Part {
        size: BasicRu::R242,
        ordinal: 0,
    }];
    let b = [Part {
        size: BasicRu::R242,
        ordinal: 1,
    }];
    let pa = Placement::Ru {
        shape: Ru::R242,
        parts: &a,
    };
    let pb = Placement::Ru {
        shape: Ru::R242,
        parts: &b,
    };
    let empty = candidate(&ctx, &[], Mode::Combined, 1)?;
    let group = SpatialGroup {
        id: nz(80),
        identity: ctx.identity,
        layout: empty.layout,
        footprint: check(ctx.channel.footprint(pa))?,
        direction: ctx.direction,
        at: stamp(9_900_000),
        members: &peers[..2],
        streams: ctx.streams,
    };
    let base = [
        steered(&ctx, &peers[0], pa, &group)?,
        steered(&ctx, &peers[1], pa, &group)?,
        user(&ctx, &peers[2], pb, &[0, 100, 0, 0], &[], Mode::Combined),
    ];
    let keys = [
        prior_key(&ctx, &flows[0], &base[0], &empty)?,
        prior_key(&ctx, &flows[1], &base[1], &empty)?,
        prior_key(&ctx, &flows[2], &base[2], &empty)?,
    ];
    let portions = [
        [portion(&flows[0], 0, &keys[0])?],
        [portion(&flows[1], 1, &keys[1])?],
        [portion(&flows[2], 2, &keys[2])?],
    ];
    let users = core::array::from_fn::<_, 3, _>(|i| User {
        portions: &portions[i],
        ..base[i]
    });
    let proposal = candidate(&ctx, &users, Mode::Combined, 1)?;
    verify_combined(&ctx, &flows, proposal, &users)
}

fn steered<'a>(
    ctx: &Context,
    peer: &'a Peer,
    placement: Placement<'a>,
    group: &'a SpatialGroup<'a>,
) -> Test<User<'a>> {
    let coverage = wireless_mac80211::beamforming::Coverage::He {
        start: 0,
        end: 8,
        disallowed: None,
    };
    Ok(User {
        sounding: Some(sounding(ctx, peer, coverage)?),
        beamformed: true,
        spatial: Some(group),
        power: Power {
            per_20_nw: &[100, 0, 0, 0],
            peak_tone_pw: nz(40),
        },
        ..user(ctx, peer, placement, &[100, 0, 0, 0], &[], Mode::Combined)
    })
}

fn verify_combined(
    ctx: &Context,
    flows: &[Flow<'_>],
    proposal: Candidate<'_>,
    users: &[User<'_>; 3],
) -> Test {
    use wireless_mac80211::beamforming::Coverage;
    let cost = check(eval(ctx, flows, &proposal))?;
    assert_eq!(
        (cost.resources, cost.peak_streams, cost.payload_bytes),
        (2, 2, 1350)
    );
    assert_eq!(cost.downlink_power_nw, Some(300));
    assert_eq!(cost.aql_charge_ns, Some(600_000));
    let exhausted = Context {
        shared_downlink_aql: Some(Credit::Limited(599_999)),
        ..*ctx
    };
    assert_eq!(eval(&exhausted, flows, &proposal), Err(Reject::Queue));
    let wrong = [
        User {
            sounding: users[1].sounding,
            ..users[0]
        },
        users[1],
        users[2],
    ];
    assert_eq!(
        eval(
            ctx,
            flows,
            &Candidate {
                users: &wrong,
                ..proposal
            }
        ),
        Err(Reject::Evidence)
    );
    let coverage = Coverage::He {
        start: 9,
        end: 17,
        disallowed: None,
    };
    let outside = [
        User {
            sounding: Some(sounding(ctx, users[0].peer, coverage)?),
            ..users[0]
        },
        users[1],
        users[2],
    ];
    assert_eq!(
        eval(
            ctx,
            flows,
            &Candidate {
                users: &outside,
                ..proposal
            }
        ),
        Err(Reject::Evidence)
    );
    let low = Context {
        shared_downlink_power: Some(PowerLimit {
            per_tone_pw: nz(79),
            ..POWER
        }),
        ..*ctx
    };
    assert_eq!(eval(&low, flows, &proposal), Err(Reject::Power));
    let low = Context {
        shared_downlink_power: Some(PowerLimit {
            per_20_nw: nz(199),
            ..POWER
        }),
        ..*ctx
    };
    assert_eq!(eval(&low, flows, &proposal), Err(Reject::Power));
    Ok(())
}

#[test]
fn directional_ttlm_receipt_and_queue_epoch() -> Test {
    use wireless_mac80211::tid_link as ttlm;
    let ctx = context(Direction::Uplink)?;
    let peer = peer(&ctx, 30)?;
    let link = ttlm::Link {
        incarnation: peer.scope.link.ok_or("link")?,
        clock: Clock {
            domain: nz(1000),
            hz: nz(1_000_000),
        },
    };
    let mut links = [None; 15];
    links[0] = Some(link);
    let mut mapping = check(ttlm::Authority::new(peer.association, &links))?;
    let eligible = check(mapping.eligibility(ttlm::Direction::Uplink, 0, &[]))?;
    let original = flow(&ctx, &peer, 40)?;
    let flow = Flow {
        mapping: Mapping::MultiLink {
            number: 0,
            revision: mapping.revision(),
            eligibility: &eligible,
        },
        ..original
    };
    let empty = candidate(&ctx, &[], Mode::Su, 1)?;
    let base = user(&ctx, &peer, Placement::Full, &[100; 4], &[], Mode::Su);
    let key = prior_key(&ctx, &flow, &base, &empty)?;
    let portions = [portion(&flow, 0, &key)?];
    let users = [User {
        portions: &portions,
        ..base
    }];
    let proposal = Candidate {
        users: &users,
        ..empty
    };
    assert!(eval(&ctx, &[flow], &proposal).is_ok());
    let opposite = check(mapping.eligibility(ttlm::Direction::Downlink, 0, &[]))?;
    let denied = Flow {
        mapping: Mapping::MultiLink {
            number: 0,
            revision: mapping.revision(),
            eligibility: &opposite,
        },
        ..flow
    };
    assert_eq!(eval(&ctx, &[denied], &proposal), Err(Reject::Admission));
    check(mapping.set_disabled(0, link.incarnation, true))?;
    let stale = Flow {
        mapping: Mapping::MultiLink {
            number: 0,
            revision: mapping.revision(),
            eligibility: &eligible,
        },
        ..flow
    };
    assert_eq!(eval(&ctx, &[stale], &proposal), Err(Reject::Admission));
    let fresh = check(mapping.eligibility(ttlm::Direction::Uplink, 0, &[]))?;
    let disabled = Flow {
        mapping: Mapping::MultiLink {
            number: 0,
            revision: mapping.revision(),
            eligibility: &fresh,
        },
        ..flow
    };
    assert_eq!(eval(&ctx, &[disabled], &proposal), Err(Reject::Admission));
    assert_eq!(
        eval(
            &ctx,
            &[Flow {
                at: stamp(8_000_000),
                ..original
            }],
            &proposal
        ),
        Err(Reject::Evidence)
    );
    Ok(())
}
