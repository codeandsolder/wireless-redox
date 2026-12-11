// SPDX-License-Identifier: GPL-2.0-only
use super::check;
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    platform_lifecycle::MAX_DEVICES,
    sawf::{self, Binding, ClassId, Qualification, Units},
    transport::BootIdentity,
};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::{
    service_policy::{
        Authority, Capacity, Contract, Delegation, EntryView, Flow, Observation, Operation, Policy,
        Resource, Slot, Targets,
    },
    telemetry::{Clock, Stamp},
};

type Test<T = ()> = Result<T, String>;
pub type Owner = Authority<Vec<Slot>>;
const ONE: NonZeroU64 = NonZeroU64::MIN;
const RESOURCE: Resource = Resource {
    device: ONE,
    domain: ONE,
};
pub fn nz(x: u32) -> Test<NonZeroU32> {
    NonZeroU32::new(x).ok_or_else(|| "zero".into())
}
pub fn id(x: u32) -> Test<ClassId> {
    ClassId::new(nz(x)?).ok_or_else(|| "class".into())
}
pub const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: ONE,
            hz: ONE.saturating_add(999_999),
        },
        ticks,
    }
}
pub fn qualification(boot: BootIdentity) -> Test<Qualification> {
    // Fixture-specific qualified scale evidence, not a production default.
    Ok(Qualification {
        boot,
        classes: true,
        queues: true,
        peer_latency: true,
        units: Units {
            class_rate_bps: nz(1000)?,
            peer_interval_us: nz(1000)?,
            peer_delay_us: nz(1000)?,
            peer_rate_bps: nz(1000)?,
            peer_burst_max: nz(65_535)?,
        },
    })
}
pub fn target() -> Test<Contract> {
    Contract::new(
        ONE.saturating_add(999_999),
        Targets {
            minimum_bps: 1_000_000,
            interval_us: Some(nz(10_000)?),
            burst_bytes: Some(nz(1500)?),
            delay_us: Some(nz(25_000)?),
        },
    )
    .ok_or_else(|| "contract".into())
}
pub fn admit(binding: Binding) -> Test<(Owner, Operation)> {
    let policy = Policy::new(nz(1000)?, nz(1_000_000)?, 250, 200, nz(5000)?).ok_or("policy")?;
    let mut owner = check(Authority::new(
        RESOURCE,
        ONE,
        stamp(0).clock,
        policy,
        (0..4).map(|_| Slot::default()).collect::<Vec<_>>(),
    ))?;
    check(owner.capacity(
        Capacity {
            resource: RESOURCE,
            at: stamp(100_000),
            available_us_per_second: Some(800_000),
        },
        stamp(100_000),
    ))?;
    let install = request(&mut owner, binding)?;
    Ok((owner, install))
}

pub fn request(owner: &mut Owner, binding: Binding) -> Test<Operation> {
    request_for(owner, binding, 5, 128)
}

pub fn request_for(owner: &mut Owner, binding: Binding, tid: u8, class: u32) -> Test<Operation> {
    request_at(owner, binding, tid, class, 100_000)
}

pub fn request_at(
    owner: &mut Owner,
    binding: Binding,
    tid: u8,
    class: u32,
    ticks: u64,
) -> Test<Operation> {
    let flow = Flow {
        interface: binding.interface,
        peer: binding.peer,
        tid: Tid::new(tid).ok_or("TID")?,
    };
    check(owner.request(
        flow,
        target()?,
        Delegation::Firmware {
            class: id(class)?.shared(),
        },
        Observation {
            resource: RESOURCE,
            flow,
            start: stamp(ticks - 100_000),
            end: stamp(ticks),
            acked_bytes: Some(125_000),
            airtime_us: Some(10_000),
            queued_bytes: 1500,
            oldest: Some(stamp(ticks - 1_000)),
            last_service: Some(stamp(ticks - 1_000)),
        },
        stamp(ticks),
    ))
}
pub fn entry(owner: &Owner, op: Operation) -> Test<EntryView> {
    check(owner.view(op.ticket()))
}

pub type ClassTable = sawf::class_owner::Table<
    Vec<sawf::class_owner::ClassSlot>,
    Vec<sawf::class_owner::ConsumerSlot>,
>;

pub fn class_table(identity: NonZeroU64, boot: BootIdentity) -> Test<ClassTable> {
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(boot);
    let inventory = check(wireless_ath12k::platform_lifecycle::Inventory::new(&boots))?;
    check(ClassTable::new(
        identity,
        qualification(boot)?,
        inventory,
        (0..sawf::class_owner::CLASS_COUNT)
            .map(|_| sawf::class_owner::ClassSlot::default())
            .collect(),
        (0..4)
            .map(|_| sawf::class_owner::ConsumerSlot::default())
            .collect(),
    ))
}
