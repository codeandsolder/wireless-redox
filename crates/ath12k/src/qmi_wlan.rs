// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire schema: ath12k/qmi.{c,h}, backports-7.2.
//! WLAN runtime configuration, distinct from the pre-memory INI download.

use crate::qmi::{Error, Header, Kind, MessageId, encode_fields};

/// Maximum number of target CE records in WLAN configuration.
pub const MAX_TARGET_PIPES: usize = 12;
/// Maximum number of service-to-pipe records in WLAN configuration.
pub const MAX_SERVICE_PIPES: usize = 24;
/// Maximum number of version-three shadow register records.
pub const MAX_SHADOW_V3: usize = 60;
/// Maximum encoded WLAN configuration datagram size.
pub const MAX_CONFIG_DATAGRAM: usize = 810;

// Retain the CE namespace, including the host-to-host direction (4)
// used by the hardware tables outside the QMI enum declaration.
/// Complete CE direction namespace, including the host-to-host value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Direction(pub u32);

impl Direction {
    /// No traffic direction assigned.
    pub const NONE: Self = Self(0);
    /// Target-to-host traffic.
    pub const IN: Self = Self(1);
    /// Host-to-target traffic.
    pub const OUT: Self = Self(2);
    /// Bidirectional traffic.
    pub const INOUT: Self = Self(3);
    /// Host-to-host traffic direction in the hardware tables.
    pub const HOST_TO_HOST: Self = Self(4);
}

/// Firmware-side CE pipe configuration record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TargetPipe {
    /// CE pipe number.
    pub number: u32,
    /// Pipe traffic direction.
    pub direction: Direction,
    /// Target ring entry count.
    pub entries: u32,
    /// Maximum transfer size in bytes.
    pub max_bytes: u32,
    /// Firmware CE attribute flags.
    pub flags: u32,
}

/// Firmware service routing record for one direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServicePipe {
    /// Firmware service identifier.
    pub service: u32,
    /// Traffic direction assigned to this route.
    pub direction: Direction,
    /// CE pipe number carrying the service.
    pub pipe: u32,
}

/// Firmware WLAN runtime configuration tables.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Configuration<'a> {
    /// Target-side CE pipe geometry.
    pub target: &'a [TargetPipe],
    /// Service routing records.
    pub services: &'a [ServicePipe],
    /// Optional version-three shadow register configuration.
    pub shadow_v3: Option<&'a [u32]>,
}

const fn request(transaction: u16, message: MessageId) -> Header {
    Header {
        kind: Kind::Request,
        transaction,
        message,
    }
}

fn words<const N: usize>(values: [u32; N], output: &mut [u8]) {
    let (chunks, _) = output.as_chunks_mut::<4>();
    for (value, chunk) in values.into_iter().zip(chunks) {
        *chunk = value.to_le_bytes();
    }
}

const fn array_len<T>(items: &[T], max: usize, stride: usize) -> Result<usize, Error> {
    if items.len() > max {
        return Err(Error::CountOutOfRange);
    }
    Ok(4 + stride * items.len())
}

fn write_array<'a, T, const N: usize>(
    output: &'a mut [u8],
    tag: u8,
    items: &[T],
    encode: impl Fn(&T, &mut [u8; N]),
) -> Result<&'a mut [u8], Error> {
    let payload_len = 1 + items.len() * N;
    let [lo, hi] = u16::try_from(payload_len)
        .map_err(|_| Error::PayloadTooLong)?
        .to_le_bytes();
    let count = u8::try_from(items.len()).map_err(|_| Error::CountOutOfRange)?;
    let (field, rest) = output.split_at_mut(3 + payload_len);
    field[..4].copy_from_slice(&[tag, lo, hi, count]);
    let (records, _) = field[4..].as_chunks_mut::<N>();
    for (item, record) in items.iter().zip(records) {
        encode(item, record);
    }
    Ok(rest)
}

impl Configuration<'_> {
    /// Encode the target CE/service tables and optional shadow registers.
    ///
    /// The firmware host-version literal is WIN, as in the original driver.
    /// An empty v3 shadow array is distinct from an omitted array. The hardware
    /// profile must supply the actual CE geometry; the codec never truncates.
    ///
    /// # Errors
    /// Rejects excessive array counts and undersized buffers before writing.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        let target_len = array_len(self.target, MAX_TARGET_PIPES, 20)?;
        let service_len = array_len(self.services, MAX_SERVICE_PIPES, 12)?;
        let v3_len = self
            .shadow_v3
            .map_or(Ok(0), |items| array_len(items, MAX_SHADOW_V3, 4))?;
        let payload_len = 6 + target_len + service_len + v3_len;
        let header = request(transaction, MessageId::WLAN_CONFIG).encode(payload_len)?;
        let total = 7 + payload_len;
        let bytes = output.get_mut(..total).ok_or(Error::BufferTooShort)?;
        bytes[..7].copy_from_slice(&header);
        bytes[7..13].copy_from_slice(b"\x10\x03\x00WIN");
        let body = write_array::<_, 20>(&mut bytes[13..], 0x11, self.target, |pipe, record| {
            words(
                [
                    pipe.number,
                    pipe.direction.0,
                    pipe.entries,
                    pipe.max_bytes,
                    pipe.flags,
                ],
                record,
            );
        })?;
        let body = write_array::<_, 12>(body, 0x12, self.services, |pipe, record| {
            words([pipe.service, pipe.direction.0, pipe.pipe], record);
        })?;
        if let Some(items) = self.shadow_v3 {
            write_array::<_, 4>(body, 0x17, items, |item, record| {
                *record = item.to_le_bytes();
            })?;
        }
        Ok(total)
    }
}

/// Encode `WLAN_INI` firmware logging, not the segmented INI file.
///
/// # Errors
/// Requires a sufficient output buffer.
pub fn logging(transaction: u16, enabled: bool, output: &mut [u8]) -> Result<usize, Error> {
    encode_fields(
        request(transaction, MessageId::WLAN_INI),
        &[(0x10, Some(&[u8::from(enabled)]))],
        output,
    )
}

/// Supported enabled WLAN operating modes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum OperatingMode {
    /// Normal WLAN operation.
    Normal = 0,
    /// Factory test operation.
    FactoryTest = 1,
}

/// WLAN mode command selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Enable the requested operating mode.
    On(OperatingMode),
    /// Disable WLAN operation; independent of the physical DMA fence.
    Off,
}

impl Mode {
    /// Encode the operating mode with the explicit disabled hardware debug flag.
    ///
    /// # Errors
    /// Requires a sufficient output buffer.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        let mode = match self {
            Self::On(mode) => mode as u32,
            Self::Off => 4,
        };
        encode_fields(
            request(transaction, MessageId::WLAN_MODE),
            &[(1, Some(&mode.to_le_bytes())), (0x10, Some(&[0]))],
            output,
        )
    }
}

/// Failure to resolve a service's CE routing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteError {
    /// Required service or traffic direction is absent.
    Missing,
    /// Multiple records specify the same direction for the service.
    DuplicateDirection,
    /// Pipe number cannot be represented or is outside the configured table.
    InvalidPipe,
    /// Route uses a direction unsupported for service traffic.
    InvalidDirection,
}

/// Resolved service route in host-relative directions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Route {
    /// Host transmit pipe, if advertised.
    pub tx: Option<u8>,
    /// Host receive pipe, if advertised.
    pub rx: Option<u8>,
}

impl Route {
    /// Resolve a service requiring both directions, as HTC does.
    ///
    /// # Errors
    /// One-way services cannot be used as bidirectional HTC endpoints.
    pub const fn paired(self) -> Result<(u8, u8), RouteError> {
        match (self.tx, self.rx) {
            (Some(tx), Some(rx)) => Ok((tx, rx)),
            _ => Err(RouteError::Missing),
        }
    }

    const fn set(slot: &mut Option<u8>, pipe: u8) -> Result<(), RouteError> {
        if slot.is_some() {
            return Err(RouteError::DuplicateDirection);
        }
        *slot = Some(pipe);
        Ok(())
    }
}

impl Configuration<'_> {
    /// Resolve the actual advertised service-to-pipe mapping.
    ///
    /// # Errors
    /// Rejects missing services, duplicate directional assignments,
    /// invalid target pipes and unsupported direction values.
    pub fn route(self, service: crate::htc::Service) -> Result<Route, RouteError> {
        let mut route = Route::default();
        for entry in self
            .services
            .iter()
            .filter(|entry| entry.service == u32::from(service.0))
        {
            if entry.direction == Direction::NONE {
                continue;
            }
            let pipe = u8::try_from(entry.pipe).map_err(|_| RouteError::InvalidPipe)?;
            let mut candidates = self
                .target
                .iter()
                .filter(|target| target.number == entry.pipe);
            let target = candidates.next().ok_or(RouteError::InvalidPipe)?;
            if candidates.next().is_some() || target.entries == 0 || target.max_bytes == 0 {
                return Err(RouteError::InvalidPipe);
            }
            let (tx, rx) = match entry.direction {
                Direction::OUT => (true, false),
                Direction::IN => (false, true),
                Direction::INOUT => (true, true),
                _ => return Err(RouteError::InvalidDirection),
            };
            if tx {
                if !matches!(target.direction, Direction::OUT | Direction::INOUT) {
                    return Err(RouteError::InvalidDirection);
                }
                Route::set(&mut route.tx, pipe)?;
            }
            if rx {
                if !matches!(target.direction, Direction::IN | Direction::INOUT) {
                    return Err(RouteError::InvalidDirection);
                }
                Route::set(&mut route.rx, pipe)?;
            }
        }
        if route == Route::default() {
            return Err(RouteError::Missing);
        }
        Ok(route)
    }
}
