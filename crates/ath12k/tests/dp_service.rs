// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    ce_hw::Chip,
    dp_service::{self, Error, Failure, Group, Io, Progress, Work},
};

#[derive(Default)]
struct Fake {
    calls: Vec<(Work, u32)>,
    saturate: bool,
    tx_more: bool,
    invalid: bool,
}

impl Io for Fake {
    type Error = ();
    fn service(&mut self, work: Work, limit: u32) -> Result<Progress, ()> {
        self.calls.push((work, limit));
        let packets = match work {
            Work::Tx(_) => limit,
            Work::Exception if self.invalid => limit + 1,
            Work::Exception if self.saturate => limit,
            Work::Exception => 2,
            Work::RxRelease => 1,
            _ => 0,
        };
        Ok(Progress {
            packets,
            more: matches!(work, Work::Tx(_)) && self.tx_more,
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
        let common = groups[3].work().collect::<Vec<_>>();
        let mut expected = vec![Work::ReoStatus, Work::Exception, Work::RxRelease];
        if chip == Chip::Ipq5332 {
            expected.insert(0, Work::Tx(3));
            expected.push(Work::Refill);
        }
        assert_eq!(common, expected);
    }
    assert_eq!(Group::new(Chip::Ipq5332, 12), Err(Error::InvalidGroup));
    Ok(())
}

#[test]
fn zero_budget_only_services_tx_and_positive_budget_prioritizes_status() -> Result<(), String> {
    let group = group(Chip::Ipq5332, 3)?;
    let mut io = Fake {
        tx_more: true,
        ..Fake::default()
    };
    let report = dp_service::poll(group, 0, &mut io).map_err(|error| format!("{error:?}"))?;
    assert_eq!(io.calls, [(Work::Tx(3), 64)]);
    assert_eq!(
        (report.packets, report.napi_return, report.more),
        (0, 0, true)
    );
    io.calls.clear();
    let report = dp_service::poll(group, 8, &mut io).map_err(|error| format!("{error:?}"))?;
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
        (report.packets, report.napi_return, report.more),
        (3, 8, true)
    );
    Ok(())
}

#[test]
fn saturation_does_not_skip_status_or_refill() -> Result<(), String> {
    let group = group(Chip::Ipq5332, 3)?;
    let mut io = Fake {
        saturate: true,
        ..Fake::default()
    };
    let report = dp_service::poll(group, 4, &mut io).map_err(|error| format!("{error:?}"))?;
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
        (report.packets, report.napi_return, report.more),
        (4, 4, true)
    );
    io.invalid = true;
    assert_eq!(
        dp_service::poll(group, 4, &mut io),
        Err(Failure::Policy(Error::InvalidProgress))
    );
    Ok(())
}
