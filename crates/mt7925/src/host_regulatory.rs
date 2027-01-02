// SPDX-License-Identifier: GPL-2.0-only
//! Resolve a complete cfg80211 channel snapshot against the actual boot
//! profile and board/upper RF limits.
//!
//! A regulatory maximum antenna gain
//! is not a measured antenna gain; an AP country IE is not proof of the
//! device being indoors. Neither supplies missing board/SAR information.

use wireless_ieee80211::channel::{Band, Channel};

use crate::{
    clc::{Country, Environment},
    power::{Density, Rates},
    profile::{BandProfile, Profile, Width},
    regulatory::{self, Access, HostChannel, Policy, flags},
};

/// Original Linux channel values in the cfg80211 ABI's integral dB units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelSnapshot {
    /// Exact primary channel (validated against the original wiphy).
    pub channel: Channel,
    /// Original channel flags.
    pub flags: u32,
    /// Current effective power ceiling, dBm.
    pub power_dbm: i32,
    /// Regulatory EIRP ceiling, dBm.
    pub reg_power_dbm: i32,
    /// Regulatory maximum antenna gain, dBi (zero means unspecified).
    pub antenna_gain_dbi: i32,
    /// DFS state as copied from Linux (usable=0, unavailable=1, available=2).
    pub dfs_state: u32,
    /// PSD ceiling in dBm/MHz; only meaningful with the PSD flag.
    pub psd_dbm_mhz: i8,
}

/// Country/environment information copied with the original snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot<'a> {
    /// Original notifier country; None has no country authority.
    pub country: Option<[u8; 2]>,
    /// Country IE environment, not physical installation evidence.
    pub country_ie_environment: u8,
    /// Complete original wiphy channel snapshot.
    pub channels: &'a [ChannelSnapshot],
}

/// Host platform policy supplied by the actual board/installation owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Domain {
    /// Independently confirmed environment.
    pub environment: Environment,
    /// Explicit board/ACPI U-NII bitmap.
    pub unii: u8,
    /// Board/frontend permits EHT.
    pub eht: bool,
    /// Explicitly qualified world-domain fallback.
    pub world_fallback: bool,
}

/// Qualified channel-local board limits. The EIRP gain accounts for the
/// actual programmed power convention, including chain and array gain.
/// All power/gain quantities here use signed half-dB units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoardLimit<'a> {
    /// Strongest operation supported by the actual host RF frontend.
    /// This is a channel ceiling, not a station or CAC/association permit.
    pub access: Access,
    /// Board conducted-power ceiling.
    pub conducted: i8,
    /// SAR ceiling after platform evaluation.
    pub sar: i8,
    /// Configured user/thermal power ceiling.
    pub user: i8,
    /// Upper bound of individual antenna gain, not the regulatory limit.
    pub antenna_gain: i16,
    /// Upper bound of effective gain from programmed power to EIRP.
    pub eirp_gain: i16,
    /// Additional qualified per-rate conducted-power limits.
    pub rates: Option<&'a Rates>,
    /// Qualified lower bound of spectral spreading gain per rate
    /// (half-dB relative to power in any 1 MHz). None means no spreading
    /// credit: total power must fit the 1 MHz PSD ceiling.
    pub spreading: Option<&'a Rates>,
}

/// Independent antenna evidence or a pinned firmware controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Program<'a> {
    /// Explicit board, antenna and SAR bounds.
    Bounds(BoardLimit<'a>),
    /// Original two-chain HE20 controller for one installed Wyse radio.
    Stock(crate::board_policy::stock::Reference),
}

impl<'a> From<BoardLimit<'a>> for Program<'a> {
    fn from(bounds: BoardLimit<'a>) -> Self {
        Self::Bounds(bounds)
    }
}

/// Invalid or incomplete host snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Missing/invalid country or contradictory environment.
    Domain,
    /// Wrong, missing, duplicate or unadvertised primary channel.
    Inventory,
    /// Caller workspace length does not match the snapshot.
    Output,
}

/// Inactive workspace value. Resolve overwrites the entire used slice.
#[must_use = "use only after a successful complete resolution"]
pub const fn empty() -> HostChannel<'static> {
    HostChannel {
        channel: Channel {
            band: Band::Ghz2,
            number: 0,
        },
        flags: flags::DISABLED,
        width: Width::Mhz20,
        ofdm_width: Width::Mhz20,
        he_width: Width::Mhz20,
        access: Access::Listen,
        secondary_only: false,
        limit: -127,
        rates: None,
        density: None,
    }
}

fn environment(domain: Domain, hint: u8) -> Result<Environment, Error> {
    let hint = match hint {
        0 => Environment::Any,
        1 => Environment::Indoor,
        2 => Environment::Outdoor,
        _ => return Err(Error::Domain),
    };
    if domain.unii & !0x1f != 0
        || domain.world_fallback && domain.environment != Environment::Indoor
        || hint != Environment::Any
            && domain.environment != Environment::Any
            && hint != domain.environment
    {
        return Err(Error::Domain);
    }
    Ok(domain.environment)
}

fn access(snapshot: ChannelSnapshot, environment: Environment, board: Access) -> Access {
    let bits = snapshot.flags;
    if bits & (flags::DISABLED | flags::NO_20) != 0
        || bits & flags::INDOOR_ONLY != 0 && environment != Environment::Indoor
        || bits & flags::RADAR != 0 && !matches!(snapshot.dfs_state, 0 | 2)
    {
        return Access::Listen;
    }
    if bits & flags::NO_IR != 0
        || bits & flags::RADAR != 0 && snapshot.dfs_state != 2
        || snapshot.channel.band == Band::Ghz6
    {
        // A 6 GHz initiating operation needs a class-specific authority
        // (LPI/VLP/AFC and scan role). This Policy has only a generic
        // initiation class; client use still requires the exact AP class.
        return board.min(Access::Client);
    }
    board
}

fn resolve_channel(
    band: BandProfile,
    snapshot: ChannelSnapshot,
    environment: Environment,
    board: Option<Program<'_>>,
) -> HostChannel<'_> {
    let bits = snapshot.flags | band.flags();
    let mut resolved = HostChannel {
        channel: snapshot.channel,
        flags: bits,
        width: band.width(),
        ofdm_width: band.ofdm_width(),
        he_width: band.he_width(),
        ..empty()
    };
    let Some(board) = board else {
        return resolved;
    };
    let board = match board {
        Program::Bounds(bounds) => bounds,
        Program::Stock(reference) => {
            let calibration = reference.calibration;
            if reference.component(snapshot.channel)
                && environment == Environment::Indoor
                && snapshot.reg_power_dbm == calibration.reg_power_dbm
                && snapshot.antenna_gain_dbi == 6
                && bits & flags::PSD == 0
                && reference.matches_band(band)
                && access(snapshot, environment, Access::Client) == Access::Client
            {
                let cap = snapshot.power_dbm.min(band.power_dbm()).saturating_mul(2);
                if let Ok(limit) = i8::try_from(cap.min(i32::from(calibration.ceiling)))
                    && limit > -127
                {
                    resolved.access = Access::Client;
                    resolved.secondary_only = snapshot.channel != reference.primary();
                    resolved.limit = limit;
                    resolved.rates = Some(&calibration.rates);
                }
            }
            return resolved;
        }
    };
    if board.conducted == i8::MIN
        || board.sar == i8::MIN
        || board.user == i8::MIN
        || snapshot.antenna_gain_dbi != 0
            && i64::from(board.antenna_gain) > i64::from(snapshot.antenna_gain_dbi) * 2
    {
        return resolved;
    }
    let eirp = i64::from(snapshot.reg_power_dbm) * 2;
    let limit = (eirp - i64::from(board.eirp_gain))
        .min(i64::from(snapshot.power_dbm) * 2)
        .min(i64::from(band.power_dbm()) * 2)
        .min(i64::from(board.conducted))
        .min(i64::from(board.sar))
        .min(i64::from(board.user))
        .min(126);
    let Ok(limit) = i8::try_from(limit) else {
        return resolved;
    };
    if limit == i8::MIN {
        return resolved;
    }
    if bits & flags::PSD != 0 {
        let density = i16::from(snapshot.psd_dbm_mhz) * 2;
        let Some(density) = density
            .checked_sub(board.eirp_gain)
            .and_then(|limit| Density::new(limit, board.spreading))
        else {
            return resolved;
        };
        resolved.density = Some(density);
    }
    resolved.access = access(
        ChannelSnapshot {
            flags: bits,
            ..snapshot
        },
        environment,
        board.access,
    );
    resolved.limit = limit;
    resolved.rates = board.rates;
    resolved
}

/// Resolve every original primary exactly once into caller-owned storage.
///
/// Disabled channels remain in the snapshot; omitted/duplicate channels
/// cannot silently produce a partial policy. Missing board or unrepresentable
/// power evidence permits only reception, not a guessed transmit ceiling.
///
/// # Errors
/// Invalid country/environment, incomplete/foreign inventory or workspace.
pub fn resolve<'out, 'board: 'out, P: Into<Program<'board>>>(
    profile: Profile,
    domain: Domain,
    snapshot: Snapshot<'_>,
    mut board: impl FnMut(Channel) -> Option<P>,
    output: &'out mut [HostChannel<'board>],
) -> Result<Policy<'out>, Error> {
    let country =
        Country::new(snapshot.country.ok_or(Error::Domain)?).map_err(|_| Error::Domain)?;
    let environment = environment(domain, snapshot.country_ie_environment)?;
    let mut expected = 0_u128;
    for band in profile.bands() {
        for channel in band.channels() {
            expected |= 1_u128 << regulatory::primary_index(channel).ok_or(Error::Inventory)?;
        }
    }
    if output.len() != snapshot.channels.len() {
        return Err(Error::Output);
    }
    let mut seen = 0_u128;
    for (row, slot) in snapshot.channels.iter().copied().zip(output.iter_mut()) {
        let bit = 1_u128 << regulatory::primary_index(row.channel).ok_or(Error::Inventory)?;
        if expected & bit == 0 || seen & bit != 0 {
            return Err(Error::Inventory);
        }
        let band = profile
            .bands()
            .find(|band| band.band() == row.channel.band)
            .ok_or(Error::Inventory)?;
        let program = board(row.channel).map(Into::into);
        if matches!(program, Some(Program::Stock(_)))
            && (country.bytes() != *b"PL" || profile.streams() != 2 || profile.antenna_mask() != 3)
        {
            return Err(Error::Domain);
        }
        *slot = resolve_channel(band, row, environment, program);
        seen |= bit;
    }
    if seen != expected {
        return Err(Error::Inventory);
    }
    Ok(Policy {
        country,
        environment,
        world_fallback: domain.world_fallback,
        unii: domain.unii,
        eht: domain.eht,
        streams: profile.streams(),
        channels: output,
    })
}
