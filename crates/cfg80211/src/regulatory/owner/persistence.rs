// SPDX-License-Identifier: GPL-2.0-only
//! Installation-bound DFS journal and ordered durable exposure handshake.
//!
//! The native platform owns the trusted file and its atomic replacement,
//! including fsync of the file and containing directory. The sole RF owner
//! generates the records; no userspace-provided positive CAC grant is accepted
//! from an ordinary netlink request. A single in-flight snapshot prevents an
//! older writer from erasing newer durable exposure. Power loss during a
//! monitoring session makes only its potentially exposed spectrum uncertain.

use core::num::NonZeroU64;
use wireless_ieee80211::channel::{Band, Channel};

use super::{Coverage, DfsSlot, DfsState, Error, History, Owner, PolicyProvider, spectral_overlap};
use crate::regulatory::geometry::valid_primary;

const MAGIC: &[u8; 8] = b"WRDFS\x01\0\0";
const HEADER: usize = 32;
const RECORD: usize = 48;
const MIN_NOP_MS: u64 = 1_800_000;

/// Stable physical installation identity, independent of OS, boot and firmware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstallationId([u8; 16]);

impl InstallationId {
    /// Stable identifier bytes.
    #[must_use = "use the original installation identity"]
    pub const fn bytes(self) -> [u8; 16] {
        self.0
    }

    /// Bind history to a platform-assigned installation identifier. Relocation
    /// requires an explicit new identifier, not automatic rotation on upgrade.
    #[must_use = "reject invalid installation identities"]
    pub fn new(bytes: [u8; 16]) -> Option<Self> {
        (bytes != [0; 16]).then_some(Self(bytes))
    }
}

/// Qualified UTC millisecond bounds at the supplied monotonic sample.
///
/// The platform must establish the bounds (RTC, synchronized clock,
/// etc.); an unset or unqualified wall clock supplies `None` instead.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockBounds {
    earliest_ms: u64,
    latest_ms: u64,
}

impl ClockBounds {
    /// Inclusive UTC bounds in milliseconds.
    #[must_use = "retain both limits of the qualified UTC interval"]
    pub const fn bounds(self) -> (u64, u64) {
        (self.earliest_ms, self.latest_ms)
    }

    /// Construct a nonempty interval, with zero reserved for unknown UTC.
    #[must_use = "reject invalid UTC evidence"]
    pub const fn new(earliest_ms: u64, latest_ms: u64) -> Option<Self> {
        if earliest_ms != 0 && earliest_ms <= latest_ms {
            Some(Self {
                earliest_ms,
                latest_ms,
            })
        } else {
            None
        }
    }
}

/// Exact in-flight snapshot. Only confirm after its bytes are durably
/// committed, and never write them again after confirming or aborting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DfsCheckpoint {
    radio: NonZeroU64,
    serial: u64,
    len: usize,
}

impl DfsCheckpoint {
    /// Number of initialized bytes to atomically replace in the journal.
    #[must_use = "write only the initialized snapshot bytes"]
    pub const fn encoded_len(self) -> usize {
        self.len
    }
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or(Error::Evidence)?
            .try_into()
            .map_err(|_| Error::Evidence)?,
    ))
}
fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or(Error::Evidence)?
            .try_into()
            .map_err(|_| Error::Evidence)?,
    ))
}
fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// CRC-32 detects torn/corrupted data, not malicious writers. The platform
// protects the file and installation identity at the privilege boundary.
fn crc(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes[..28].iter().chain(&bytes[HEADER..]) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn nonzero(value: u64) -> Option<u64> {
    NonZeroU64::new(value).map(NonZeroU64::get)
}
fn tighter(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}
fn utc_at(clock: Option<ClockBounds>, now: u64, time: u64) -> Option<u64> {
    let latest = clock?.latest_ms;
    let elapsed = now.abs_diff(time);
    // The sample bounds apply at now, not at a historical/future monotonic
    // instant. Include a conservative 1000 ppm rate tolerance (oscillator
    // plus Linux clock discipline) and one millisecond of quantization.
    let margin = elapsed.div_ceil(1000).checked_add(1)?;
    nonzero(if time >= now {
        latest.checked_add(elapsed)?.checked_add(margin)?
    } else {
        latest.checked_sub(elapsed.saturating_sub(margin))?
    })
}

#[derive(Clone, Copy, Debug)]
struct Saved {
    channel: Channel,
    observed_ms: u32,
    radar: bool,
    remaining_ms: u64,
    deadline_utc: Option<u64>,
    radar_utc: Option<u64>,
    exposure_ms: u64,
}

impl Saved {
    fn from_slot(
        slot: DfsSlot,
        channel: Channel,
        now: u64,
        clock: Option<ClockBounds>,
        exposure_ms: u64,
    ) -> Option<Self> {
        let (observed_ms, radar, remaining_ms, deadline_utc) = match slot.state {
            DfsState::AvailableIndefinitely { observed_ms } => (observed_ms, false, 0, None),
            DfsState::NonOccupancy { until_ms } => (
                0,
                true,
                until_ms.saturating_sub(now),
                tighter(slot.nop_utc_latest_ms, utc_at(clock, now, until_ms)),
            ),
            _ if exposure_ms != 0 => (0, false, 0, None),
            _ => return None,
        };
        Some(Self {
            channel,
            observed_ms,
            radar,
            remaining_ms,
            deadline_utc,
            radar_utc: tighter(
                slot.radar_utc_latest_ms,
                slot.radar_ms.and_then(|time| utc_at(clock, now, time)),
            ),
            exposure_ms,
        })
    }

    fn write(self, bytes: &mut [u8]) -> Result<(), Error> {
        bytes.fill(0);
        put32(
            bytes,
            0,
            self.channel.frequency_khz().ok_or(Error::Geometry)?,
        );
        bytes[4] = match self.channel.band {
            Band::Ghz2 => 2,
            Band::Ghz5 => 5,
            Band::Ghz6 => 6,
            _ => return Err(Error::Geometry),
        };
        bytes[5] = if self.radar {
            2
        } else {
            u8::from(self.observed_ms != 0)
        };
        put32(bytes, 8, self.observed_ms);
        put64(bytes, 16, self.remaining_ms);
        put64(bytes, 24, self.deadline_utc.unwrap_or(0));
        put64(bytes, 32, self.radar_utc.unwrap_or(0));
        put64(bytes, 40, self.exposure_ms);
        Ok(())
    }

    fn read(bytes: &[u8]) -> Result<Self, Error> {
        let band = match bytes[4] {
            2 => Band::Ghz2,
            5 => Band::Ghz5,
            6 => Band::Ghz6,
            _ => return Err(Error::Evidence),
        };
        let freq = u32_at(bytes, 0)?;
        if !valid_primary(band, freq) || bytes[6..8] != [0; 2] || bytes[12..16] != [0; 4] {
            return Err(Error::Evidence);
        }
        let saved = Self {
            channel: Channel::from_frequency_khz(band, freq).ok_or(Error::Evidence)?,
            observed_ms: u32_at(bytes, 8)?,
            radar: bytes[5] == 2,
            remaining_ms: u64_at(bytes, 16)?,
            deadline_utc: nonzero(u64_at(bytes, 24)?),
            radar_utc: nonzero(u64_at(bytes, 32)?),
            exposure_ms: u64_at(bytes, 40)?,
        };
        if (saved.exposure_ms != 0 && saved.exposure_ms < MIN_NOP_MS)
            || match bytes[5] {
                0 => saved.observed_ms != 0 || saved.exposure_ms == 0,
                1 => saved.observed_ms < 60_000,
                2 => saved.observed_ms != 0,
                _ => true,
            }
            || (!saved.radar
                && (saved.remaining_ms != 0
                    || saved.deadline_utc.is_some()
                    || saved.radar_utc.is_some()))
        {
            return Err(Error::Evidence);
        }
        Ok(saved)
    }

    fn restore(self, now: u64, clock: Option<ClockBounds>) -> DfsSlot {
        let exposed = self.exposure_ms != 0;
        let state = if exposed || self.radar {
            let known_remaining =
                self.deadline_utc
                    .zip(clock)
                    .map_or(self.remaining_ms, |(deadline, clock)| {
                        self.remaining_ms
                            .min(deadline.saturating_sub(clock.earliest_ms))
                    });
            DfsState::NonOccupancy {
                until_ms: now.saturating_add(known_remaining.max(self.exposure_ms)),
            }
        } else if self.observed_ms != 0 {
            DfsState::AvailableIndefinitely {
                observed_ms: self.observed_ms,
            }
        } else {
            DfsState::Usable
        };
        DfsSlot {
            channel: Some(self.channel),
            state,
            radar_ms: None,
            radar_utc_latest_ms: if exposed { None } else { self.radar_utc },
            nop_utc_latest_ms: if exposed { None } else { self.deadline_utc },
        }
    }
}

fn validated_records(bytes: &[u8]) -> Result<(InstallationId, &[[u8; RECORD]]), Error> {
    if bytes.len() < HEADER || &bytes[..8] != MAGIC || u32_at(bytes, 28)? != crc(bytes) {
        return Err(Error::Evidence);
    }
    let installation = InstallationId::new(bytes[8..24].try_into().map_err(|_| Error::Evidence)?)
        .ok_or(Error::Evidence)?;
    let count = usize::try_from(u32_at(bytes, 24)?).map_err(|_| Error::Capacity)?;
    if count
        .checked_mul(RECORD)
        .and_then(|len| len.checked_add(HEADER))
        != Some(bytes.len())
    {
        return Err(Error::Evidence);
    }
    let (records, _) = bytes[HEADER..].as_chunks::<RECORD>();
    for (index, record) in records.iter().enumerate() {
        let saved = Saved::read(record)?;
        for previous in &records[..index] {
            if Saved::read(previous)?.channel == saved.channel {
                return Err(Error::Evidence);
            }
        }
    }
    Ok((installation, records))
}

/// Validate a complete journal and return its installation identity.
/// # Errors
/// Invalid or damaged journal.
pub fn journal_installation(bytes: &[u8]) -> Result<InstallationId, Error> {
    validated_records(bytes).map(|(installation, _)| installation)
}

/// Encode an empty journal for explicit physical installation only.
/// # Errors
/// Insufficient output storage.
pub fn new_installation_journal(
    installation: InstallationId,
    bytes: &mut [u8],
) -> Result<usize, Error> {
    let header = bytes.get_mut(..HEADER).ok_or(Error::Capacity)?;
    header.fill(0);
    header[..8].copy_from_slice(MAGIC);
    header[8..24].copy_from_slice(&installation.0);
    let checksum = crc(header);
    put32(header, 28, checksum);
    Ok(HEADER)
}

impl<D: AsRef<[DfsSlot]>> History<D> {
    /// Capacity for the exact union of the complete physical inventory and
    /// retained journal channels. A previous profile may contain channels
    /// absent from today's physical capabilities or regulatory view.
    /// Missing history still requires room for every physical primary.
    /// # Errors
    /// Invalid or duplicate physical channels, malformed journal or overflow.
    pub fn recovery_capacity(physical: &[Channel], journal: Option<&[u8]>) -> Result<usize, Error> {
        if physical.iter().enumerate().any(|(i, channel)| {
            !channel
                .frequency_khz()
                .is_some_and(|freq| valid_primary(channel.band, freq))
                || physical[..i].contains(channel)
        }) {
            return Err(Error::Evidence);
        }
        let mut capacity = physical.len();
        if let Some(bytes) = journal {
            let (_, records) = validated_records(bytes)?;
            for record in records {
                if !physical.contains(&Saved::read(record)?.channel) {
                    capacity = capacity.checked_add(1).ok_or(Error::Capacity)?;
                }
            }
        }
        Ok(capacity)
    }
}

pub(super) fn restore_records(
    installation: InstallationId,
    now: u64,
    clock: Option<ClockBounds>,
    slots: &mut [DfsSlot],
    bytes: &[u8],
) -> Result<(), Error> {
    if slots.iter().any(|slot| slot.channel.is_some()) {
        return Err(Error::Busy);
    }
    let (saved_installation, records) = validated_records(bytes)?;
    if saved_installation != installation {
        return Err(Error::Evidence);
    }
    if records.len() > slots.len() {
        return Err(Error::Capacity);
    }
    for (slot, record) in slots.iter_mut().zip(records) {
        *slot = Saved::read(record)?.restore(now, clock);
    }
    Ok(())
}

impl<P: PolicyProvider> Owner<'_, P> {
    fn exposure(&self, channel: Channel) -> u64 {
        self.grants
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .filter(|record| {
                record.needs_exposure()
                    && (Coverage {
                        channel: record.grant.context.channel,
                        mask: u16::MAX,
                    })
                    .channels()
                    .any(|observed| spectral_overlap(channel, observed))
            })
            .map(|record| record.nop_ms.max(self.state.policy.policy().nop_ms))
            .max()
            .unwrap_or(0)
    }

    /// A DFS state change or new detector reservation needs a durable write.
    #[must_use = "schedule outstanding durable writes"]
    pub const fn dfs_checkpoint_needed(&self) -> bool {
        self.state.persistence_dirty
    }

    /// Maximum required output allocation for the current channel inventory.
    #[must_use = "allocate enough storage for the complete snapshot"]
    pub const fn dfs_checkpoint_capacity(&self) -> usize {
        HEADER.saturating_add(RECORD.saturating_mul(self.dfs.len()))
    }

    /// Serialize an immutable snapshot including all retained potential
    /// detector exposures, including revoking and prospective producers.
    /// No detector reservation becomes admissible until its marker is durable.
    /// `clock` describes UTC at `now`, not at the start of the boot.
    /// # Errors
    /// Pending write, wrong installation, insufficient storage or time rollback.
    pub fn begin_dfs_checkpoint(
        &mut self,
        installation: InstallationId,
        now: u64,
        clock: Option<ClockBounds>,
        bytes: &mut [u8],
    ) -> Result<DfsCheckpoint, Error> {
        self.advance(now)?;
        if self.state.pending_checkpoint.is_some() {
            return Err(Error::Busy);
        }
        if self
            .state
            .identity
            .installation
            .is_some_and(|old| old != installation)
        {
            return Err(Error::Evidence);
        }
        let header = bytes.get_mut(..HEADER).ok_or(Error::Capacity)?;
        header.fill(0);
        header[..8].copy_from_slice(MAGIC);
        header[8..24].copy_from_slice(&installation.0);
        let mut len = HEADER;
        for slot in self.dfs.iter().copied() {
            let Some(channel) = slot.channel else {
                continue;
            };
            let Some(saved) = Saved::from_slot(slot, channel, now, clock, self.exposure(channel))
            else {
                continue;
            };
            let end = len.checked_add(RECORD).ok_or(Error::Capacity)?;
            saved.write(bytes.get_mut(len..end).ok_or(Error::Capacity)?)?;
            len = end;
        }
        put32(
            bytes,
            24,
            u32::try_from((len - HEADER) / RECORD).map_err(|_| Error::Capacity)?,
        );
        let checksum = crc(&bytes[..len]);
        put32(bytes, 28, checksum);
        let serial = self
            .state
            .identity
            .serial
            .checked_add(1)
            .ok_or(Error::Time)?;
        self.state.identity.serial = serial;
        self.state.identity.installation = Some(installation);
        let checkpoint = DfsCheckpoint {
            radio: self.radio(),
            serial,
            len,
        };
        self.state.pending_checkpoint = Some(checkpoint);
        self.state.persistence_dirty = false;
        Ok(checkpoint)
    }

    /// Acknowledge the exact completed atomic durable write. A subsequent
    /// reservation has a higher serial and is not authorized by this write.
    /// Changes during the write remain dirty and require a subsequent write.
    /// # Errors
    /// Foreign or already consumed checkpoint.
    pub fn confirm_dfs_checkpoint(&mut self, checkpoint: DfsCheckpoint) -> Result<(), Error> {
        if self.state.pending_checkpoint != Some(checkpoint) {
            return Err(Error::Stale);
        }
        for record in self.grants.iter_mut().filter_map(|slot| slot.0.as_mut()) {
            if record.needs_exposure() && record.grant.ticket.serial.get() < checkpoint.serial {
                record.durable_exposure = true;
            }
        }
        self.state.pending_checkpoint = None;
        Ok(())
    }

    /// Retire a failed write only after the writer can no longer replace the
    /// file. Pending detector reservations remain closed.
    /// # Errors
    /// Foreign or already consumed checkpoint.
    pub fn abort_dfs_checkpoint(&mut self, checkpoint: DfsCheckpoint) -> Result<(), Error> {
        if self.state.pending_checkpoint != Some(checkpoint) {
            return Err(Error::Stale);
        }
        self.state.pending_checkpoint = None;
        self.state.persistence_dirty = true;
        Ok(())
    }

    /// Refine restored NOP deadlines when qualified wall-clock evidence becomes
    /// available. The previously persisted upper bound, not a new wall-clock
    /// timestamp for the old radar event, is used. No deadline is extended.
    /// # Errors
    /// Monotonic time rollback.
    pub fn reconcile_dfs_clock(&mut self, now: u64, clock: ClockBounds) -> Result<(), Error> {
        self.advance(now)?;
        for slot in &mut *self.dfs {
            if let (DfsState::NonOccupancy { until_ms }, Some(deadline)) =
                (slot.state, slot.nop_utc_latest_ms)
            {
                let refined =
                    until_ms.min(now.saturating_add(deadline.saturating_sub(clock.earliest_ms)));
                if refined != until_ms {
                    slot.state = DfsState::NonOccupancy { until_ms: refined };
                    self.state.persistence_dirty = true;
                }
            }
        }
        Ok(())
    }
}
