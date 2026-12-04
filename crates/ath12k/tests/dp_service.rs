// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    ce_hw::Chip,
    dp_service::{self, Error, Failure, Group, Io, Pending, Progress, Work, WorkError},
};

#[derive(Default)]
struct Fake {
    calls: Vec<(Work, u32)>,
    exception: Exception,
    tx: Pending,
    fail: Option<Work>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Exception {
    #[default]
    Normal,
    Saturated,
    Invalid,
    Deferred,
}

impl Io for Fake {
    type Error = ();
    fn service(&mut self, work: Work, limit: u32) -> Result<Progress, WorkError<()>> {
        self.calls.push((work, limit));
        if self.fail == Some(work) {
            return Err(WorkError {
                packets: 1,
                reason: (),
            });
        }
        let packets = match work {
            Work::Tx(_) => limit,
            Work::Exception if self.exception == Exception::Invalid => limit + 1,
            Work::Exception if self.exception == Exception::Saturated => limit,
            Work::Exception => 2,
            Work::RxRelease => 1,
            _ => 0,
        };
        Ok(Progress {
            packets,
            pending: if work == Work::Exception && self.exception == Exception::Deferred {
                Pending::Deferred
            } else if matches!(work, Work::Tx(_)) {
                self.tx
            } else {
                Pending::Idle
            },
        })
    }
}

fn group(chip: Chip, index: u8) -> Result<Group, String> {
    Group::new(chip, index).map_err(|error| format!("{error:?}"))
}

#[test]
fn chip_specific_groups_follow_hardware_masks() -> Result<(), String> {
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        let groups = (0..dp_service::GROUPS)
            .map(|id| group(chip, id))
            .collect::<Result<Vec<_>, _>>()?;
        for ring in 0..4 {
            let tx = groups
                .iter()
                .enumerate()
                .filter(|(_, group)| group.work().any(|work| work == Work::Tx(ring)))
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            let expected = if ring == 3 && chip == Chip::Qcn6432 {
                11
            } else {
                usize::from(ring)
            };
            assert_eq!(tx, [expected]);
        }
        assert_eq!(groups[8].work().collect::<Vec<_>>(), [Work::RxMonitor]);
        assert_eq!(groups[9].work().count(), 0);
        assert_eq!(groups[10].work().count(), 0);
        assert_eq!(groups[0].work().collect::<Vec<_>>(), [Work::Tx(0)]);
        assert_eq!(groups[1].work().collect::<Vec<_>>(), [Work::Tx(1)]);
        let common = groups[3].work().collect::<Vec<_>>();
        let mut expected = vec![Work::ReoStatus, Work::Exception, Work::RxRelease];
        if chip == Chip::Ipq5332 {
            expected.insert(0, Work::Tx(3));
        }
        expected.push(Work::Refill);
        assert_eq!(common, expected);
    }
    assert_eq!(Group::new(Chip::Ipq5332, 12), Err(Error::InvalidGroup));
    Ok(())
}

#[test]
fn zero_budget_only_services_tx_and_positive_budget_prioritizes_status() -> Result<(), String> {
    let group = group(Chip::Ipq5332, 3)?;
    let mut io = Fake {
        tx: Pending::Immediate,
        ..Fake::default()
    };
    let report = dp_service::poll(group, 0, &mut io);
    assert_eq!(io.calls, [(Work::Tx(3), 64)]);
    assert_eq!(
        (report.packets, report.pending, report.fault),
        (0, Pending::Immediate, None)
    );
    io.calls.clear();
    let report = dp_service::poll(group, 8, &mut io);
    assert_eq!(
        io.calls,
        [
            (Work::Tx(3), 8),
            (Work::ReoStatus, 8),
            (Work::Exception, 8),
            (Work::RxRelease, 6),
            (Work::Refill, 8)
        ]
    );
    assert_eq!(
        (report.packets, report.pending, report.fault),
        (3, Pending::Immediate, None)
    );
    Ok(())
}

#[test]
fn saturation_does_not_skip_status_or_refill() -> Result<(), String> {
    let group = group(Chip::Ipq5332, 3)?;
    let mut io = Fake {
        exception: Exception::Saturated,
        ..Fake::default()
    };
    let report = dp_service::poll(group, 4, &mut io);
    assert_eq!(
        io.calls,
        [
            (Work::Tx(3), 4),
            (Work::ReoStatus, 4),
            (Work::Exception, 4),
            (Work::Refill, 4)
        ]
    );
    assert_eq!(
        (report.packets, report.pending, report.fault),
        (4, Pending::Immediate, None)
    );
    io.exception = Exception::Invalid;
    assert_eq!(
        dp_service::poll(group, 4, &mut io).fault,
        Some(Failure::Policy(Error::InvalidProgress))
    );
    Ok(())
}

#[test]
fn deferred_work_and_completed_prefix_survive_later_worker_fault() -> Result<(), String> {
    use wireless_ath12k::dp_irq::Disposition;
    let group = group(Chip::Ipq5332, 3)?;
    let mut io = Fake {
        exception: Exception::Deferred,
        tx: Pending::Immediate,
        ..Fake::default()
    };
    let report = dp_service::poll(group, 8, &mut io);
    assert_eq!(report.packets, 3);
    assert_eq!(report.disposition(), Disposition::Defer);
    io.fail = Some(Work::RxRelease);
    let report = dp_service::poll(group, 8, &mut io);
    assert_eq!(report.packets, 3);
    assert_eq!(report.disposition(), Disposition::Fault);
    assert_eq!(
        report.fault,
        Some(Failure::Worker {
            work: Work::RxRelease,
            reason: ()
        })
    );
    Ok(())
}
