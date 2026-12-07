// SPDX-License-Identifier: GPL-2.0-only
//! Independent measured airtime fairness across link/TID queues.
use core::{
    fmt::Debug,
    num::{NonZeroU16, NonZeroU64},
};
use std::collections::VecDeque;
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::tx_scheduler::{
    Ac, Completion, Limits, OwnerId, OwnerKind, OwnerSlot, PacketSlot, Policy, QueueId, QueueKey,
    QueueSlot, Receipt, Scheduler, Selection, StopReason, Traffic,
};

type Test<T = ()> = Result<T, String>;
type Tx = Scheduler<u32, Vec<OwnerSlot>, Vec<QueueSlot>, Vec<PacketSlot<u32>>>;
const AC: Ac = Ac::BestEffort;

fn checked<T, E: Debug>(result: Result<T, E>) -> Test<T> {
    result.map_err(|e| format!("{e:?}"))
}

#[derive(Clone, Copy, Debug)]
struct Scenario<const N: usize> {
    queues: [u8; N],
    weights: [u16; N],
    costs: [u32; N],
    burst_round: bool,
    delay: usize,
    aql: bool,
}

#[derive(Debug)]
struct Flow {
    id: QueueId,
    owner: usize,
    cost: u32,
    next: u32,
    enabled: bool,
}

struct TrafficRun<const N: usize> {
    tx: Tx,
    owners: [OwnerId; N],
    flows: Vec<Flow>,
    pending: VecDeque<(Receipt, usize)>,
    measured: [u64; N],
    now: u64,
    round_open: bool,
    unmeasured_zero: bool,
    scenario: Scenario<N>,
}

fn select(tx: &mut Tx) -> Test<Option<QueueId>> {
    for _ in 0..4096 {
        match checked(tx.next_queue(AC))? {
            Selection::Ready(id) => return Ok(Some(id)),
            Selection::Blocked => return Ok(None),
            Selection::Retry => {}
        }
    }
    Err("bounded debt repayment did not converge".into())
}

impl<const N: usize> TrafficRun<N> {
    fn new(scenario: Scenario<N>) -> Test<Self> {
        Self::new_with_kinds(scenario, [OwnerKind::Peer; N])
    }

    fn new_with_kinds(scenario: Scenario<N>, kinds: [OwnerKind; N]) -> Test<Self> {
        let policy = Policy {
            aql: scenario.aql,
            tx_airtime: true,
            rx_airtime: false,
            threshold: 100_000,
            limits: [Limits::new(4096, 16384).ok_or("limits")?; 4],
            weight: NonZeroU16::new(512).ok_or("weight")?,
            active_us: 1_000_000,
        };
        let mut tx = checked(Scheduler::new(
            NonZeroU64::MIN,
            policy,
            (0..N).map(|_| OwnerSlot::default()).collect::<Vec<_>>(),
            (0..scenario
                .queues
                .iter()
                .map(|&count| usize::from(count))
                .sum::<usize>())
                .map(|_| QueueSlot::default())
                .collect::<Vec<_>>(),
            (0..64).map(|_| PacketSlot::default()).collect::<Vec<_>>(),
        ))?;
        let owners: [OwnerId; N] = kinds
            .into_iter()
            .map(|kind| checked(tx.add_owner(kind)))
            .collect::<Test<Vec<_>>>()?
            .try_into()
            .map_err(|_| "owner count")?;
        let mut flows = Vec::new();
        for (i, owner) in owners.into_iter().enumerate() {
            checked(tx.set_weight(owner, NonZeroU16::new(scenario.weights[i]).ok_or("weight")?))?;
            for q in 0..scenario.queues[i] {
                let id = checked(tx.add_queue(QueueKey {
                    owner,
                    link: Some(q / 2),
                    traffic: Traffic::Data(Tid::new(if q % 2 == 0 { 0 } else { 3 }).ok_or("TID")?),
                }))?;
                checked(tx.enqueue(id, 0, 0))?;
                flows.push(Flow {
                    id,
                    owner: i,
                    cost: scenario.costs[i] + u32::from(q % 3) * 113,
                    next: 0,
                    enabled: true,
                });
            }
        }
        Ok(Self {
            tx,
            owners,
            flows,
            pending: VecDeque::new(),
            measured: [0; N],
            now: 0,
            round_open: false,
            unmeasured_zero: false,
            scenario,
        })
    }

    fn complete_one(&mut self) -> Test<bool> {
        let Some((receipt, index)) = self.pending.pop_front() else {
            return Ok(false);
        };
        let flow = &self.flows[index];
        let outcome = if self.unmeasured_zero && flow.cost == 0 {
            Completion::Unmeasured
        } else {
            Completion::Measured(flow.cost)
        };
        checked(self.tx.complete(receipt, outcome, self.now))?;
        self.measured[flow.owner] += u64::from(flow.cost);
        Ok(true)
    }

    fn service(&mut self) -> Test<bool> {
        self.now += 1;
        if !self.round_open {
            self.round_open = self.tx.start_round(AC);
            if !self.round_open {
                checked(self.complete_one())?;
                return Ok(false);
            }
        }
        let Some(queue) = select(&mut self.tx)? else {
            self.round_open = false;
            checked(self.complete_one())?;
            return Ok(false);
        };
        let index = self
            .flows
            .iter()
            .position(|flow| flow.id == queue)
            .ok_or("foreign queue")?;
        let flow = &mut self.flows[index];
        assert!(flow.enabled, "stopped queue serviced");
        let (packet, ticket) = checked(self.tx.reserve(queue, |_| flow.cost))?.into_parts();
        assert_eq!(packet, flow.next, "lost or reordered packet");
        let receipt = checked(self.tx.prepare_publication(ticket))?;
        checked(self.tx.arm(receipt))?;
        flow.next += 1;
        checked(self.tx.enqueue(queue, flow.next, self.now))?;
        self.pending.push_back((receipt, index));
        if self.pending.len() >= self.scenario.delay.max(1) {
            checked(self.complete_one())?;
        }
        checked(self.tx.return_queue(queue, self.now))?;
        if !self.scenario.burst_round {
            self.round_open = false;
        }
        Ok(true)
    }

    fn run(&mut self, count: u32) -> Test<[u64; N]> {
        let before = self.measured;
        let served: Vec<_> = self.flows.iter().map(|flow| flow.next).collect();
        let mut progress = 0;
        for _ in 0..u64::from(count) * 100 {
            if self.service()? {
                progress += 1;
            }
            if progress == count {
                break;
            }
        }
        assert_eq!(
            progress, count,
            "backlogged traffic stalled: {:?}",
            self.scenario
        );
        while self.complete_one()? {}
        self.round_open = false;
        for (flow, start) in self.flows.iter().zip(served) {
            if flow.enabled {
                assert!(
                    flow.next - start >= 16,
                    "active link/TID starved: {flow:?}, {:?}",
                    self.scenario
                );
            } else {
                assert_eq!(flow.next, start, "stopped queue admitted traffic");
            }
        }
        for (i, owner) in self.owners.into_iter().enumerate() {
            let actual = checked(self.tx.airtime(owner, AC))?;
            assert_eq!(actual.tx_us, self.measured[i]);
            assert_eq!(actual.pending_us, 0);
        }
        assert_eq!(self.tx.total_pending_us(), 0);
        Ok(core::array::from_fn(|i| self.measured[i] - before[i]))
    }

    fn set_extra_links(&mut self, enabled: bool) -> Test {
        let mut first = true;
        for flow in self.flows.iter_mut().filter(|flow| flow.owner == 0) {
            if first {
                first = false;
                continue;
            }
            checked(
                self.tx
                    .stop_queue(flow.id, StopReason::Channel, !enabled, self.now),
            )?;
            flow.enabled = enabled;
        }
        self.round_open = false;
        Ok(())
    }
}

fn fair<const N: usize>(airtime: [u64; N], weights: [u16; N], scenario: Scenario<N>) {
    // Measured microseconds per unit weight, not queue count or packet count.
    // Allow a 4% finite-window margin (much larger than one PPDU at this extent).
    for i in 0..N {
        for j in i + 1..N {
            let a = u128::from(airtime[i]) * u128::from(weights[j]);
            let b = u128::from(airtime[j]) * u128::from(weights[i]);
            assert!(
                a.abs_diff(b) * 25 <= a.max(b),
                "weighted airtime {airtime:?}: {scenario:?}"
            );
        }
    }
}

#[test]
fn weighted_airtime_is_independent_of_active_link_and_tid_count() -> Test {
    for queues in [[1, 1], [2, 1], [4, 1], [1, 4], [6, 3]] {
        for (weights, costs) in [
            ([512, 512], [800, 800]),
            ([256, 768], [160, 2300]),
            ([1024, 256], [3000, 90]),
        ] {
            for burst_round in [false, true] {
                let scenario = Scenario {
                    queues,
                    weights,
                    costs,
                    burst_round,
                    delay: 0,
                    aql: false,
                };
                let mut run = TrafficRun::new(scenario)?;
                fair(run.run(8192)?, weights, scenario);
            }
        }
    }
    Ok(())
}

#[test]
fn measured_service_stays_weighted_with_delayed_completion_and_aql() -> Test {
    for queues in [[2, 1], [1, 4], [6, 3]] {
        for burst_round in [false, true] {
            for delay in [2, 8] {
                let scenario = Scenario {
                    queues,
                    weights: [512, 1024],
                    costs: [800, 1300],
                    burst_round,
                    delay,
                    aql: true,
                };
                let mut run = TrafficRun::new(scenario)?;
                fair(run.run(8192)?, scenario.weights, scenario);
            }
        }
    }
    Ok(())
}

#[test]
fn stopping_and_resuming_links_does_not_change_peer_weight() -> Test {
    for burst_round in [false, true] {
        let scenario = Scenario {
            queues: [6, 2],
            weights: [512, 512],
            costs: [800, 1300],
            burst_round,
            delay: 0,
            aql: false,
        };
        let mut run = TrafficRun::new(scenario)?;
        fair(run.run(8192)?, scenario.weights, scenario);
        run.set_extra_links(false)?;
        fair(run.run(8192)?, scenario.weights, scenario);
        run.set_extra_links(true)?;
        fair(run.run(8192)?, scenario.weights, scenario);
    }
    Ok(())
}

#[test]
fn externally_declined_head_does_not_strand_an_unserved_indebted_peer() -> Test {
    let scenario = Scenario {
        queues: [1, 1],
        weights: [128, 128],
        costs: [800, 800],
        burst_round: true,
        delay: 0,
        aql: false,
    };
    let mut run = TrafficRun::new(scenario)?;
    assert!(run.tx.start_round(AC));
    let first = select(&mut run.tx)?.ok_or("no first queue")?;
    let other = usize::from(run.flows[0].id == first);
    checked(run.tx.record_airtime(run.owners[other], AC, 5000, 0, 1))?;
    // No packet was admitted from the declined queue.
    checked(run.tx.return_queue(first, 1))?;
    assert_eq!(select(&mut run.tx)?, Some(run.flows[other].id));
    Ok(())
}

#[test]
fn unmetered_backlog_cannot_prevent_measured_peer_progress() -> Test {
    for kind in [OwnerKind::Peer, OwnerKind::Interface] {
        for burst_round in [false, true] {
            let scenario = Scenario {
                queues: [1, 1],
                weights: [512, 512],
                costs: [800, 0],
                burst_round,
                delay: 0,
                aql: false,
            };
            let mut run = TrafficRun::new_with_kinds(scenario, [OwnerKind::Peer, kind])?;
            let measured = run.run(8192)?;
            assert!(measured[0] > 800 * 256, "metered peer starved: {kind:?}");
            assert_eq!(measured[1], 0);
        }
    }
    Ok(())
}

#[test]
fn delayed_measurements_without_estimates_preserve_weighted_service() -> Test {
    for queues in [[2, 1], [1, 4], [6, 3]] {
        for burst_round in [false, true] {
            for delay in [2, 8, 24] {
                let scenario = Scenario {
                    queues,
                    weights: [512, 1024],
                    costs: [800, 1300],
                    burst_round,
                    delay,
                    aql: false,
                };
                let mut run = TrafficRun::new(scenario)?;
                fair(run.run(8192)?, scenario.weights, scenario);
            }
        }
    }
    Ok(())
}

#[test]
fn temporarily_unmeasured_delayed_peer_does_not_hold_credit_epoch() -> Test {
    for aql in [false, true] {
        for burst_round in [false, true] {
            let scenario = Scenario {
                queues: [2, 1],
                weights: [512, 512],
                costs: [800, 1200],
                burst_round,
                delay: 8,
                aql,
            };
            let mut run = TrafficRun::new(scenario)?;
            fair(run.run(8192)?, scenario.weights, scenario);
            run.unmeasured_zero = true;
            run.flows
                .iter_mut()
                .filter(|f| f.owner == 1)
                .for_each(|f| f.cost = 0);
            let measured = run.run(8192)?;
            assert!(measured[0] > 800 * 256, "measured peer starved");
            assert_eq!(measured[1], 0);
            run.flows
                .iter_mut()
                .filter(|f| f.owner == 1)
                .for_each(|f| f.cost = 1200);
            fair(run.run(8192)?, scenario.weights, scenario);
        }
    }
    Ok(())
}

#[test]
fn three_or_more_peers_share_measured_airtime_despite_different_link_counts() -> Test {
    for burst_round in [false, true] {
        for (delay, aql) in [(0, false), (8, true), (24, false)] {
            let scenario = Scenario {
                queues: [5, 2, 1, 8],
                weights: [256, 512, 1024, 768],
                costs: [160, 1700, 300, 2400],
                burst_round,
                delay,
                aql,
            };
            let mut run = TrafficRun::new(scenario)?;
            // With up to 24 delayed terminal receipts and a low-cost
            // high-share flow, use a long enough window to amortize
            // bounded initial and terminal in-flight airtime.
            fair(run.run(131_072)?, scenario.weights, scenario);
            // Change one owner's active link count without changing its
            // configured share, and change the weights of other owners.
            run.set_extra_links(false)?;
            let weights = [1024, 256, 768, 512];
            for (id, weight) in run.owners.into_iter().zip(weights) {
                checked(
                    run.tx
                        .set_weight(id, NonZeroU16::new(weight).ok_or("weight")?),
                )?;
            }
            fair(run.run(131_072)?, weights, scenario);
        }
    }
    Ok(())
}

#[test]
fn debt_only_backlog_resumes_without_one_retry_per_quantum() -> Test {
    for (weights, charges, first) in [
        ([1, 3], [3_000_000, 6_000_000], 1),
        ([1, 2], [u32::MAX, u32::MAX], 1),
        ([7, 2], [4_000_000, 3_000_000], 0),
        ([256, 512], [1_000_000, 1_000_000], 1),
    ] {
        for queues in [[1, 1], [4, 1], [1, 4]] {
            let scenario = Scenario {
                queues,
                weights,
                costs: [800, 1300],
                burst_round: true,
                delay: 0,
                aql: false,
            };
            let mut run = TrafficRun::new(scenario)?;
            // All peers are backlogged. Model accumulated measured airtime
            // while scheduling was paused, including long receive service.
            for (id, charge) in run.owners.into_iter().zip(charges) {
                checked(run.tx.record_airtime(id, AC, charge, 0, 1))?;
            }
            assert!(run.tx.start_round(AC));
            let mut chosen = None;
            // A driver retry is a workqueue wakeup, not free CPU time.
            // Millions of virtual rounds must not require millions of wakes.
            for _ in 0..2 {
                match checked(run.tx.next_queue(AC))? {
                    Selection::Ready(id) => {
                        chosen = Some(id);
                        break;
                    }
                    Selection::Retry => {}
                    Selection::Blocked => return Err("eligible backlog blocked".into()),
                }
            }
            let chosen = chosen.ok_or("debt repayment stalled backlogged radio")?;
            assert!(
                run.flows
                    .iter()
                    .any(|flow| flow.id == chosen && flow.owner == first),
                "incorrect weighted recovery order: {scenario:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn debt_fast_forward_preserves_pending_receipts_and_weighted_accounting() -> Test {
    let scenario = Scenario {
        queues: [1, 1],
        weights: [32, 128],
        costs: [800, 1300],
        burst_round: true,
        delay: 8,
        aql: true,
    };
    let mut run = TrafficRun::new(scenario)?;
    // Hold actual in-flight work for both peers. Channel stops make the
    // selected owner explicit, independent of scheduler list order.
    for i in 0..2 {
        let other = 1 - i;
        let queue = run.flows[i].id;
        let other_queue = run.flows[other].id;
        checked(run.tx.stop_queue(other_queue, StopReason::Channel, true, 1))?;
        assert!(run.tx.start_round(AC));
        assert_eq!(select(&mut run.tx)?, Some(queue));
        let (packet, ticket) = checked(run.tx.reserve(queue, |_| scenario.costs[i]))?.into_parts();
        assert_eq!(packet, 0);
        let receipt = checked(run.tx.prepare_publication(ticket))?;
        checked(run.tx.arm(receipt))?;
        run.flows[i].next = 1;
        checked(run.tx.enqueue(queue, 1, 1))?;
        run.pending.push_back((receipt, i));
        checked(run.tx.return_queue(queue, 1))?;
        checked(
            run.tx
                .stop_queue(other_queue, StopReason::Channel, false, 1),
        )?;
    }
    let pending = run.tx.total_pending_us();
    assert!(pending > 0);
    for (i, charge) in [100_000, 300_000].into_iter().enumerate() {
        checked(run.tx.record_airtime(run.owners[i], AC, charge, 0, 1))?;
        run.measured[i] += u64::from(charge);
    }
    assert!(run.tx.start_round(AC));
    let Selection::Ready(selected) = checked(run.tx.next_queue(AC))? else {
        return Err("all-debt backlog needlessly deferred".into());
    };
    assert_eq!(selected, run.flows[1].id);
    assert_eq!(run.tx.total_pending_us(), pending);
    checked(run.tx.return_queue(selected, 1))?;
    // The original terminal receipts remain valid and the historical
    // measured service still counts toward long-run weighted fairness.
    run.run(32_768)?;
    fair(run.measured, scenario.weights, scenario);
    Ok(())
}

#[test]
fn unmetered_backlog_does_not_force_one_wakeup_per_measured_debt_quantum() -> Test {
    for kind in [OwnerKind::Peer, OwnerKind::Interface] {
        let scenario = Scenario {
            queues: [2, 1],
            weights: [1, 1],
            costs: [800, 0],
            burst_round: true,
            delay: 0,
            aql: false,
        };
        let mut run = TrafficRun::new_with_kinds(scenario, [OwnerKind::Peer, kind])?;
        run.unmeasured_zero = true;
        // Exercise an already serviced unmetered queue alongside two
        // newly available, indebted measured TXQs in the same round.
        for flow in &run.flows[..2] {
            checked(run.tx.stop_queue(flow.id, StopReason::Channel, true, 0))?;
        }
        assert!(run.service()?);
        assert_eq!(run.flows[2].next, 1);
        for flow in &run.flows[..2] {
            checked(run.tx.stop_queue(flow.id, StopReason::Channel, false, 1))?;
        }
        checked(run.tx.record_airtime(run.owners[0], AC, 3_000_000, 0, 1))?;
        run.measured[0] = 3_000_000;
        let mut selected = None;
        for _ in 0..2 {
            match checked(run.tx.next_queue(AC))? {
                Selection::Ready(id) => {
                    selected = Some(id);
                    break;
                }
                Selection::Blocked => {
                    return Err(format!("unmetered {kind:?} blocked measured debt recovery"));
                }
                Selection::Retry => (),
            }
        }
        let selected = selected.ok_or("unmetered queue forced per-quantum debt retry")?;
        assert!(run.flows[..2].iter().any(|flow| flow.id == selected));
        checked(run.tx.return_queue(selected, 1))?;
    }
    Ok(())
}
