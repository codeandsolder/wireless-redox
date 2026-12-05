// SPDX-License-Identifier: GPL-2.0-only
//! Admission and scheduling advice for optional per-peer/TID service contracts.
//!
//! This policy owns neither packets nor airtime completions. All observations
//! refer to original terminal payload/airtime evidence in one qualified
//! contention domain. Desired/accepted contracts are not performance promises.
//! The existing MAC scheduler retains eligibility, WMM, FIFO, BA, AQL and
//! fairness ownership. A firmware-delegated contract never enables competing
//! host service boosts. No vendor command or device support is inferred here.

mod authority;
mod model;

pub use authority::{
    Authority, EntryView, Error, Install, Operation, OperationKind, Phase, Removal, Slot, Ticket,
};
pub use model::{
    AIRTIME_PER_SECOND, Advice, Assessment, Capacity, Contract, Delegation, Flow, Metrics,
    Observation, Policy, Pressure, Resource, Targets,
};
