// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Tables: backports-7.2 ath12k/wifi7/ce.c; QCN6432 reuses them in Wave 7 patch 701.
//! Shared IPQ5332/QCN6432 copy-engine profile.

use crate::{
    ce_hw::Chip,
    qmi_wlan::{Configuration, Direction, ServicePipe, TargetPipe},
};

/// CE attribute requesting byte swapping.
pub const BYTE_SWAP: u32 = 2;
/// CE attribute disabling interrupt-driven completion.
pub const DISABLE_INTERRUPT: u32 = 8;

/// Host receive callback role for a configured CE pipe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receive {
    /// No receive protocol callback is assigned.
    None,
    /// Receive HTC traffic.
    Htc,
    /// Receive HTT traffic.
    Htt,
}

/// Host-side ring geometry and receive handling policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostPipe {
    /// Hardware CE attribute flags.
    pub flags: u32,
    /// Number of host transmit ring entries, or zero when absent.
    pub source_entries: u32,
    /// Maximum CE transfer extent in bytes.
    pub max_bytes: u32,
    /// Number of host receive-buffer and status entries, or zero when absent.
    pub destination_entries: u32,
    /// Receive protocol callback role.
    pub receive: Receive,
}

const fn target(
    number: u32,
    direction: Direction,
    entries: u32,
    max_bytes: u32,
    flags: u32,
) -> TargetPipe {
    TargetPipe {
        number,
        direction,
        entries,
        max_bytes,
        flags,
    }
}

const fn service(service: u32, direction: Direction, pipe: u32) -> ServicePipe {
    ServicePipe {
        service,
        direction,
        pipe,
    }
}

const fn host(
    flags: u32,
    source_entries: u32,
    max_bytes: u32,
    destination_entries: u32,
    receive: Receive,
) -> HostPipe {
    HostPipe {
        flags,
        source_entries,
        max_bytes,
        destination_entries,
        receive,
    }
}

/// Firmware-side CE configuration from the shared Wave 7 profile.
pub const TARGET: [TargetPipe; 12] = [
    target(0, Direction::OUT, 32, 2048, 0),
    target(1, Direction::IN, 32, 2048, 0),
    target(2, Direction::IN, 32, 2048, 0),
    target(3, Direction::OUT, 32, 2048, 0),
    target(4, Direction::OUT, 256, 256, DISABLE_INTERRUPT),
    target(5, Direction::IN, 32, 2048, 0),
    target(6, Direction::INOUT, 32, 16384, 0),
    target(7, Direction::OUT, 32, 2048, 0),
    target(8, Direction::INOUT, 32, 16384, 0),
    target(9, Direction::IN, 32, 2048, 0),
    target(10, Direction::NONE, 0, 0, 0),
    target(11, Direction::NONE, 0, 0, 0),
];

/// Firmware service-to-pipe mappings including the terminating entry.
pub const SERVICES: [ServicePipe; 19] = [
    service(0x104, Direction::OUT, 3),
    service(0x104, Direction::IN, 2),
    service(0x102, Direction::OUT, 3),
    service(0x102, Direction::IN, 2),
    service(0x101, Direction::OUT, 3),
    service(0x101, Direction::IN, 2),
    service(0x103, Direction::OUT, 3),
    service(0x103, Direction::IN, 2),
    service(0x100, Direction::OUT, 3),
    service(0x100, Direction::IN, 2),
    service(1, Direction::OUT, 0),
    service(1, Direction::IN, 1),
    service(0xfe00, Direction::OUT, 0),
    service(0xfe00, Direction::IN, 1),
    service(0x300, Direction::OUT, 4),
    service(0x300, Direction::IN, 1),
    service(0x600, Direction::IN, 5),
    service(0x107, Direction::IN, 9),
    service(0, Direction::NONE, 0),
];

/// Host-side pipe configuration indexed by physical CE number.
pub const HOST: [HostPipe; 12] = [
    host(0, 16, 2048, 0, Receive::None),
    host(0, 0, 2048, 512, Receive::Htc),
    host(0, 0, 2048, 128, Receive::Htc),
    host(0, 32, 2048, 0, Receive::None),
    host(DISABLE_INTERRUPT, 2048, 256, 0, Receive::None),
    host(0, 0, 2048, 512, Receive::Htt),
    host(DISABLE_INTERRUPT, 0, 0, 0, Receive::None),
    host(DISABLE_INTERRUPT, 0, 0, 0, Receive::None),
    host(DISABLE_INTERRUPT, 0, 0, 0, Receive::None),
    host(0, 0, 2048, 128, Receive::None),
    host(DISABLE_INTERRUPT, 0, 0, 0, Receive::None),
    host(DISABLE_INTERRUPT, 0, 0, 0, Receive::None),
];

/// WLAN configuration for the physical chip's declared table length.
/// IPQ5332 advertises the 18 actual mappings; QCN6432 includes the
/// terminating zero record as its nineteenth firmware entry.
#[must_use = "publish the actual chip's declared service table extent"]
pub const fn configuration(chip: Chip) -> Configuration<'static> {
    Configuration {
        target: &TARGET,
        services: match chip {
            Chip::Ipq5332 => SERVICES.split_at(SERVICES.len() - 1).0,
            Chip::Qcn6432 => &SERVICES,
        },
        shadow_v3: None,
    }
}
