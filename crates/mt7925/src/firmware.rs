// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2020 MediaTek Inc.
// Container layouts: mt76_connac_mcu.h; download protocol: mt76_connac_mcu.c.
//! Validated, borrowed MT7925 firmware containers and standard download protocol.
//!
//! The vendor firmware bytes are opaque. The parser checks container bounds
//! and the loader transfers the original bytes; neither authenticates nor
//! transforms them. Device firmware verification remains unchanged.

use crate::mcu::{Command, Destination, LegacyKind, Response};

// Qualified Wyse firmware SER dispatch and both full-width state words.
// e0064eba sets state 1; e006523e progresses through states 1/2/3 and
// clears both words. Normal PSE gate programming and event publication
// are suppressed during recovery. A reset is not proof of host retirement.
pub(crate) const RECOVERY_REGISTERS: [u32; 4] =
    [0x0221_bfbc, 0x0221_bfc0, 0x0223_009c, 0x0223_00c8];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecoveryFault {
    LayoutMismatch,
    Unavailable,
    Active,
}

pub(crate) fn classify_recovery(words: [u32; 4]) -> Option<RecoveryFault> {
    let [command, handler, state, progress] = words;
    if words.contains(&u32::MAX) {
        Some(RecoveryFault::Unavailable)
    } else if [command, handler] != [0x13, 0xe006_5404] {
        Some(RecoveryFault::LayoutMismatch)
    } else if state != 0 || progress != 0 {
        Some(RecoveryFault::Active)
    } else {
        None
    }
}

pub(crate) fn observe_recovery<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
) -> Result<Option<RecoveryFault>, E> {
    let mut words = [0; 4];
    for (word, address) in words.iter_mut().zip(RECOVERY_REGISTERS) {
        *word = read(address)?;
    }
    Ok(classify_recovery(words))
}

// The qualified WM message 1 handler enters e002924c, which sets
// byte GP+0x1d5c5 and clears it after synchronous timer callbacks.
// Its neighbors are separate firmware fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TimerDispatch {
    Idle,
    Active,
    LayoutMismatch,
    Unavailable,
}

pub(crate) fn observe_timer_dispatch<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
) -> Result<TimerDispatch, E> {
    let identity = [read(0x0221_43bc)?, read(0x0221_43c0)?];
    let flag = read(0x0222_fdc4)?;
    Ok(if identity.contains(&u32::MAX) || flag == u32::MAX {
        TimerDispatch::Unavailable
    } else if identity != [1, 0xe002_6e30] {
        TimerDispatch::LayoutMismatch
    } else {
        match flag.to_le_bytes()[1] {
            0 => TimerDispatch::Idle,
            1 => TimerDispatch::Active,
            _ => TimerDispatch::LayoutMismatch,
        }
    })
}

const RAM_TRAILER: usize = 36;
const RAM_REGION: usize = 40;
const PATCH_HEADER: usize = 96;
const PATCH_SECTION: usize = 64;
const NON_DOWNLOAD: u8 = 1 << 6;
const OVERRIDE: u8 = 1 << 5;
const NEED_REPLY: u32 = 1 << 31;
const CHUNK: usize = 4096;

/// Invalid vendor firmware container geometry or unsupported section metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageError {
    /// The fixed header or trailer is truncated.
    Header,
    /// The declared section table does not fit the container.
    Table,
    /// A region extent is unrepresentable or overlaps metadata or the image end.
    Extent,
    /// Patch section is not a supported information section.
    SectionType,
    /// Patch metadata specifies an unsupported download mode.
    UnsupportedMode,
    /// The image has no downloadable region or contains an empty one.
    EmptyDownload,
}

const fn le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

const fn be(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// One region from the vendor RAM image, including host-only CLC regions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RamRegion<'a> {
    /// Device-provided destination address for this region.
    pub address: u32,
    /// Raw RAM region feature flags, including host-only and entry override.
    pub features: u8,
    /// Vendor region type byte, retained for host metadata consumers.
    pub kind: u8,
    /// Original region payload borrowed from the image.
    pub bytes: &'a [u8],
}

impl RamRegion<'_> {
    /// Whether the region must be transmitted to the device.
    #[must_use = "host-only regions must not be sent over the firmware ring"]
    pub const fn downloadable(self) -> bool {
        self.features & NON_DOWNLOAD == 0
    }

    /// Whether the downloaded region provides the firmware entry address.
    #[must_use = "preserve the firmware-provided start address"]
    pub const fn overrides_entry(self) -> bool {
        self.downloadable() && self.features & OVERRIDE != 0
    }

    /// Encode the vendor feature flags into the MCU download mode.
    #[must_use = "forward the firmware download flags without changing the image"]
    pub fn mode(self) -> u32 {
        ram_mode(self.features)
    }
}

/// Validated RAM firmware with a table preceding its fixed trailer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ram<'a> {
    payload: &'a [u8],
    table: &'a [[u8; RAM_REGION]],
    trailer: &'a [u8; RAM_TRAILER],
    metadata: &'a [u8],
}

impl<'a> Ram<'a> {
    /// Validate every region and its full extent before any device request.
    ///
    /// # Errors
    /// Truncated trailer/table, truncated payload, or no downloadable bytes.
    pub fn parse(image: &'a [u8]) -> Result<Self, ImageError> {
        let trailer = image
            .last_chunk::<RAM_TRAILER>()
            .ok_or(ImageError::Header)?;
        let table_len = usize::from(trailer[2]) * RAM_REGION;
        let table_start = (image.len() - RAM_TRAILER)
            .checked_sub(table_len)
            .ok_or(ImageError::Table)?;
        let (payload, tail) = image.split_at(table_start);
        let (table, extra) = tail[..table_len].as_chunks::<RAM_REGION>();
        if !extra.is_empty() {
            return Err(ImageError::Table);
        }
        let mut rest = payload;
        let mut has_download = false;
        for row in table {
            let len = usize::try_from(le(row, 20)).map_err(|_| ImageError::Extent)?;
            let (_, remaining) = rest.split_at_checked(len).ok_or(ImageError::Extent)?;
            rest = remaining;
            if row[24] & NON_DOWNLOAD == 0 {
                if len == 0 {
                    return Err(ImageError::EmptyDownload);
                }
                has_download = true;
            }
        }
        if !has_download {
            return Err(ImageError::EmptyDownload);
        }
        Ok(Self {
            payload: &payload[..payload.len() - rest.len()],
            table,
            trailer,
            metadata: rest,
        })
    }

    /// Return the original fixed-length RAM image trailer.
    #[must_use = "retain the original trailer metadata"]
    pub const fn trailer(self) -> &'a [u8; RAM_TRAILER] {
        self.trailer
    }

    /// Data between the region payloads and the metadata table.
    #[must_use = "preserve unclaimed metadata rather than treating it as firmware data"]
    pub const fn trailing_metadata(self) -> &'a [u8] {
        self.metadata
    }

    /// Iterate over the validated region sequence, consuming no heap memory.
    pub fn regions(self) -> impl Iterator<Item = RamRegion<'a>> {
        self.table.iter().scan(self.payload, |remaining, row| {
            let len = usize::try_from(le(row, 20)).ok()?;
            let (bytes, rest) = remaining.split_at_checked(len)?;
            *remaining = rest;
            Some(RamRegion {
                address: le(row, 16),
                features: row[24],
                kind: row[25],
                bytes,
            })
        })
    }
}

/// One patch section. The bytes are the original vendor-supplied payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PatchRegion<'a> {
    /// Target address supplied by the patch section.
    pub address: u32,
    /// Original patch payload, excluding the container metadata.
    pub bytes: &'a [u8],
    /// Validated MCU download mode derived from patch metadata.
    pub mode: u32,
}

/// Validated patch image with its borrowed header and section table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Patch<'a> {
    image: &'a [u8],
    header: &'a [u8; PATCH_HEADER],
    table: &'a [[u8; PATCH_SECTION]],
}

fn patch_region<'a>(
    image: &'a [u8],
    row: &[u8; PATCH_SECTION],
    metadata_end: usize,
) -> Result<PatchRegion<'a>, ImageError> {
    if be(row, 0) & 0xffff != 2 {
        return Err(ImageError::SectionType);
    }
    let offset = usize::try_from(be(row, 4)).map_err(|_| ImageError::Extent)?;
    let len = usize::try_from(be(row, 16)).map_err(|_| ImageError::Extent)?;
    if len == 0 {
        return Err(ImageError::EmptyDownload);
    }
    if offset < metadata_end {
        return Err(ImageError::Extent);
    }
    let bytes = image
        .get(offset..)
        .and_then(|tail| tail.get(..len))
        .ok_or(ImageError::Extent)?;
    Ok(PatchRegion {
        address: be(row, 12),
        bytes,
        mode: patch_mode(be(row, 20))?,
    })
}

impl<'a> Patch<'a> {
    /// Validate all patch section types, extents and modes before acquiring
    /// the device patch semaphore.
    ///
    /// # Errors
    /// Invalid header/table, unsupported section type or mode, invalid extent.
    pub fn parse(image: &'a [u8]) -> Result<Self, ImageError> {
        let header = image
            .first_chunk::<PATCH_HEADER>()
            .ok_or(ImageError::Header)?;
        let count = usize::try_from(be(header, 44)).map_err(|_| ImageError::Table)?;
        if count == 0 {
            return Err(ImageError::EmptyDownload);
        }
        let table_end = count
            .checked_mul(PATCH_SECTION)
            .and_then(|size| size.checked_add(PATCH_HEADER))
            .ok_or(ImageError::Table)?;
        let (table, extra) = image
            .get(PATCH_HEADER..table_end)
            .ok_or(ImageError::Table)?
            .as_chunks::<PATCH_SECTION>();
        if !extra.is_empty() {
            return Err(ImageError::Table);
        }
        for row in table {
            patch_region(image, row, table_end)?;
        }
        Ok(Self {
            image,
            header,
            table,
        })
    }

    /// Return the original fixed patch header.
    #[must_use = "retain the original patch header"]
    pub const fn header(self) -> &'a [u8; PATCH_HEADER] {
        self.header
    }

    /// Iterate over the validated patch sections without copying payloads.
    pub fn regions(self) -> impl Iterator<Item = PatchRegion<'a>> {
        let metadata_end = PATCH_HEADER + self.table.len() * PATCH_SECTION;
        self.table
            .iter()
            .filter_map(move |row| patch_region(self.image, row, metadata_end).ok())
    }
}

fn ram_mode(features: u8) -> u32 {
    let mut mode = NEED_REPLY | u32::from(features & 6);
    if features & 1 != 0 {
        mode |= 9;
    }
    if features & (1 << 4) != 0 {
        mode |= 1 << 6;
    }
    mode
}

const fn patch_mode(metadata: u32) -> Result<u32, ImageError> {
    if metadata == u32::MAX {
        return Ok(NEED_REPLY);
    }
    match metadata >> 24 {
        0 => Ok(NEED_REPLY),
        1 => Ok(NEED_REPLY | 9 | ((metadata & 3) << 1)),
        2 => Ok(NEED_REPLY | 9 | (1 << 6)),
        _ => Err(ImageError::UnsupportedMode),
    }
}

const fn legacy(id: u8) -> Command {
    Command::Legacy {
        id,
        kind: LegacyKind::Basic,
        destination: Destination::Network,
    }
}

/// Synchronous adapter boundary for the standard MCU download protocol.
///
/// The implementation uses the serialized MCU session. Requests complete only
/// after a matching solicited response. Scatter uses the dedicated firmware
/// DMA ring, preserves byte order, and retains each backing mapping until
/// consumption. It must not report success for ambiguous publication.
pub trait Transport {
    /// Error reported by the serialized firmware transport.
    type Error;

    /// Send a command and wait for its matching response.
    ///
    /// # Errors
    /// Publication, timeout or transport/session failure.
    fn request(&mut self, command: Command, payload: &[u8]) -> Result<Response<'_>, Self::Error>;

    /// Publish raw firmware bytes in the firmware download ring.
    ///
    /// # Errors
    /// Backpressure that cannot be resolved, or failed publication.
    fn scatter(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;

    /// Fence consumption of all published firmware fragments before issuing
    /// the next command on the independently scheduled MCU command ring.
    ///
    /// # Errors
    /// Timeout or inability to establish the download-ring fence.
    fn flush_scatter(&mut self) -> Result<(), Self::Error>;
}

/// Protocol stage associated with a firmware loading failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Acquire or inspect the firmware patch semaphore.
    AcquirePatch,
    /// Initialize the target address, length, and mode of a region.
    InitRegion,
    /// Publish a raw fragment on the dedicated firmware ring.
    Scatter,
    /// Fence consumption of all published region fragments.
    FlushScatter,
    /// Send the patch finish request.
    FinishPatch,
    /// Release the acquired patch semaphore.
    ReleasePatch,
    /// Request start of the downloaded RAM firmware.
    StartRam,
}

/// Failure of a standard firmware download operation.
#[derive(Debug, Eq, PartialEq)]
pub enum Failure<E> {
    /// A transport operation failed at the recorded protocol stage.
    Transport {
        /// Failed download operation.
        step: Step,
        /// Transport-specific cause.
        error: E,
    },
    /// The received response kind did not match the command contract.
    UnexpectedResponse(Step),
    /// Firmware returned an unexpected patch status.
    Status {
        /// Command returning the unexpected status.
        step: Step,
        /// Raw firmware status byte.
        status: u8,
    },
    /// Region length cannot be represented in the command.
    Extent,
}

/// Preserve both the original failure and any failed semaphore cleanup.
#[derive(Debug, Eq, PartialEq)]
pub struct LoadError<E> {
    /// Original transfer or semaphore operation failure.
    pub primary: Failure<E>,
    /// Secondary failure while fencing fragments or releasing the semaphore.
    pub cleanup: Option<Failure<E>>,
}

/// Result of successfully completing the patch-loading operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatchOutcome {
    /// Firmware indicated that the patch had already been installed.
    AlreadyLoaded,
    /// The patch was transferred, finished, and its semaphore released.
    Downloaded,
}

fn request<T: Transport>(
    transport: &mut T,
    step: Step,
    command: Command,
    payload: &[u8],
) -> Result<(), Failure<T::Error>> {
    match transport
        .request(command, payload)
        .map_err(|error| Failure::Transport { step, error })?
    {
        Response::Data(_) => Ok(()),
        _ => Err(Failure::UnexpectedResponse(step)),
    }
}

fn patch_status<T: Transport>(
    transport: &mut T,
    step: Step,
    command: u8,
    payload: &[u8],
) -> Result<u8, Failure<T::Error>> {
    match transport
        .request(legacy(command), payload)
        .map_err(|error| Failure::Transport { step, error })?
    {
        Response::PatchStatus(status) => Ok(status),
        _ => Err(Failure::UnexpectedResponse(step)),
    }
}

fn send_region<T: Transport>(
    transport: &mut T,
    address: u32,
    mode: u32,
    bytes: &[u8],
) -> Result<(), Failure<T::Error>> {
    let len = u32::try_from(bytes.len()).map_err(|_| Failure::Extent)?;
    let mut payload = [0; 12];
    payload[..4].copy_from_slice(&address.to_le_bytes());
    payload[4..8].copy_from_slice(&len.to_le_bytes());
    payload[8..].copy_from_slice(&mode.to_le_bytes());
    let command = if matches!(address, 0x20_0000 | 0x90_0000 | 0xe000_2800) {
        5
    } else {
        1
    };
    request(transport, Step::InitRegion, legacy(command), &payload)?;
    for chunk in bytes.chunks(CHUNK) {
        transport
            .scatter(chunk)
            .map_err(|error| Failure::Transport {
                step: Step::Scatter,
                error,
            })?;
    }
    transport
        .flush_scatter()
        .map_err(|error| Failure::Transport {
            step: Step::FlushScatter,
            error,
        })
}

fn load_patch_sections<T: Transport>(
    transport: &mut T,
    patch: Patch<'_>,
) -> Result<(), Failure<T::Error>> {
    for region in patch.regions() {
        send_region(transport, region.address, region.mode, region.bytes)?;
    }
    let status = patch_status(transport, Step::FinishPatch, 7, &[0; 4])?;
    if status != 0 {
        return Err(Failure::Status {
            step: Step::FinishPatch,
            status,
        });
    }
    Ok(())
}

fn release_patch<T: Transport>(transport: &mut T) -> Result<(), Failure<T::Error>> {
    let status = patch_status(transport, Step::ReleasePatch, 0x10, &[0; 4])?;
    if status != 3 {
        return Err(Failure::Status {
            step: Step::ReleasePatch,
            status,
        });
    }
    Ok(())
}

const fn primary<E>(primary: Failure<E>) -> LoadError<E> {
    LoadError {
        primary,
        cleanup: None,
    }
}

/// Download a validated vendor patch through the standard firmware protocol.
///
/// # Errors
/// Acquisition, region transfer, patch finish or semaphore release failed.
/// The adapter must recover the device after an ambiguous transport failure.
pub fn load_patch<T: Transport>(
    transport: &mut T,
    patch: Patch<'_>,
) -> Result<PatchOutcome, LoadError<T::Error>> {
    let status =
        patch_status(transport, Step::AcquirePatch, 0x10, &1_u32.to_le_bytes()).map_err(primary)?;
    match status {
        1 => return Ok(PatchOutcome::AlreadyLoaded),
        2 => {}
        _ => {
            return Err(primary(Failure::Status {
                step: Step::AcquirePatch,
                status,
            }));
        }
    }
    let loaded = load_patch_sections(transport, patch);
    let release = if loaded.is_err() {
        transport
            .flush_scatter()
            .map_err(|error| Failure::Transport {
                step: Step::FlushScatter,
                error,
            })
            .and_then(|()| release_patch(transport))
    } else {
        release_patch(transport)
    };
    match (loaded, release) {
        (Ok(()), Ok(())) => Ok(PatchOutcome::Downloaded),
        (Ok(()), Err(error)) => Err(primary(error)),
        (Err(error), cleanup) => Err(LoadError {
            primary: error,
            cleanup: cleanup.err(),
        }),
    }
}

/// Download the WM image, skipping host-only regions, then start firmware.
///
/// # Errors
/// Region transfer or firmware start failed. The adapter still must poll
/// firmware-ready status before normal MCU commands are admitted.
pub fn load_ram<T: Transport>(transport: &mut T, ram: Ram<'_>) -> Result<(), Failure<T::Error>> {
    let mut entry = 0;
    for region in ram.regions().filter(|region| region.downloadable()) {
        if region.overrides_entry() {
            entry = region.address;
        }
        send_region(transport, region.address, region.mode(), region.bytes)?;
    }
    let mut payload = [0; 8];
    payload[..4].copy_from_slice(&u32::from(entry != 0).to_le_bytes());
    payload[4..].copy_from_slice(&entry.to_le_bytes());
    request(transport, Step::StartRam, legacy(2), &payload)
}
