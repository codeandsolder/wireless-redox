// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire definitions from ath12k/wmi.h and wmi.c and Qualcomm WMI declarations.
//! Explicit firmware OBSS-PD profiles, radio-wide policy and publication order.
//!
//! The regulatory owner, VDEV registry and device power/transport owners retain
//! authority. A wire command, or even its transport completion, is not proof
//! that the detector or TXOP power restrictions have taken effect.

use crate::{
    transport::{Radio, VifTarget},
    wmi::Services,
};
use core::num::NonZeroU64;
use wireless_cfg80211::{
    regulatory::{Owner, PolicyProvider},
    spatial_reuse::{
        self as sr, Advertisement, AppliedPower, Budget, Group, Hardware, Identity, Offset, Range,
        Setting,
    },
};
use wireless_mac80211::telemetry::{Scope, Stamp};

/// WMI service for OBSS spatial reuse.
pub const OBSS_SERVICE: u16 = 162;
/// WMI service for absolute-dBm thresholds and SRG/SRP bitmap controls.
pub const SRG_SERVICE: u16 = 249;

/// Firmware wire or live authority rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Missing service or unqualified firmware semantics.
    Unsupported,
    /// The original boot, radio, VDEV, policy or cohort is no longer current.
    Identity,
    /// Invalid or conflicting group membership/enable maps.
    Bitmap,
    /// Threshold cannot be represented in the selected firmware units.
    Threshold,
    /// The enforced physical power would exceed the permitted bound.
    Power,
    /// Incorrect stage, stale receipt or an ambiguous publication.
    Transition,
    /// The original shared regulatory/spatial-reuse authority denied the setting.
    Authority(sr::Error),
}

impl From<sr::Error> for Error {
    fn from(error: sr::Error) -> Self {
        Self::Authority(error)
    }
}

/// Exact VDEV range layout and units; not inferred from a service bit.
///
/// The stock host encoder omits the PDEV word; the pinned Linux encoder
/// inserts a zero PDEV word and sends HE offsets. Older public firmware
/// declarations instead specify signed dBm. Select using target evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VdevAbi {
    /// Four payload words, HE offsets from -82 dBm.
    CompactOffsets,
    /// Four payload words, signed absolute dBm.
    CompactDbm,
    /// Five payload words, zero PDEV followed by the four offset words.
    ExtendedOffsets,
}

/// Threshold parameter convention independently qualified on this firmware.
/// The non-SRG relative convention additionally requires the actual reference
/// noise floor of the firmware detector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThresholdAbi {
    /// Service 249: signed absolute dBm in both threshold bytes.
    AbsoluteDbm,
    /// Legacy non-SRG-only threshold relative to the reference noise floor.
    NoiseRelative {
        /// Qualified firmware noise reference in dBm.
        noise_floor_dbm: i8,
    },
}

/// Explicit WMI profile selected by the hardware capability owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    /// Independently qualified VDEV range command, including layout and units.
    ///
    /// The radio threshold/bitmap services do not establish that the target
    /// registers the optional VDEV range command. A host encoder or TLV
    /// schema alone is not evidence that the target implements it.
    pub vdev: Option<VdevAbi>,
    /// Actual threshold parameter units.
    pub threshold: ThresholdAbi,
}

impl Profile {
    pub(crate) fn validate(self, services: &Services) -> Result<(), Error> {
        if !services.contains(OBSS_SERVICE)
            || services.contains(SRG_SERVICE) != matches!(self.threshold, ThresholdAbi::AbsoluteDbm)
        {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
}

/// Fixed-size WMI command, including the message header, without allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame {
    bytes: [u8; 28],
    len: usize,
}

impl Frame {
    fn words(words: &[u32]) -> Self {
        let mut bytes = [0; 28];
        for (dst, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        Self {
            bytes,
            len: words.len() * 4,
        }
    }

    /// Exact command bytes, excluding unused storage.
    #[must_use = "these are the exact bytes to send or compare"]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

const fn dbm(offset: Offset) -> i32 {
    offset.threshold_mbm() / 100
}

const fn signed_word(value: i32) -> u32 {
    u32::from_ne_bytes(value.to_ne_bytes())
}

/// Encode the VDEV-scoped configuration, or disable it with zero bounds.
/// This is a codec only; the range does not select independent class settings.
#[must_use = "encoding alone does not publish the command"]
pub fn vdev_range(abi: VdevAbi, target: VifTarget, range: Option<Range>) -> Frame {
    let field = |offset: Offset| match abi {
        VdevAbi::CompactDbm => signed_word(dbm(offset)),
        VdevAbi::CompactOffsets | VdevAbi::ExtendedOffsets => u32::from(offset.db()),
    };
    let (enable, min, max) = range.map_or((0, 0, 0), |r| (1, field(r.min()), field(r.max())));
    match abi {
        VdevAbi::ExtendedOffsets => {
            Frame::words(&[0x40001, 0x02ef_0014, 0, enable, min, max, target.vdev])
        }
        VdevAbi::CompactOffsets | VdevAbi::CompactDbm => {
            Frame::words(&[0x40001, 0x02ef_0010, enable, min, max, target.vdev])
        }
    }
}

/// VDEV type for the firmware's persistent default range, not a VDEV ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum DefaultKind {
    /// AP type.
    Ap = 1,
    /// Infrastructure STA type.
    Station = 2,
}

/// Encode the firmware default threshold range (signed dBm).
///
/// This is a codec, not authorization to install a future roaming default.
/// No current link grant authorizes an unknown future channel or association.
#[must_use = "encoding alone does not configure a default"]
pub fn default_range(kind: DefaultKind, range: Range) -> Frame {
    Frame::words(&[
        0x40002,
        0x02f6_000c,
        signed_word(dbm(range.min())),
        signed_word(dbm(range.max())),
        kind as u32,
    ])
}

/// Six distinct PDEV bitmap operations; membership is not permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bitmap {
    /// SRG BSS color membership.
    SrgColors(u64),
    /// SRG partial BSSID membership.
    SrgPartialBssids(u64),
    /// SRG BSS color enable map.
    SrgColorEnable(u64),
    /// SRG partial BSSID enable map.
    SrgBssidEnable(u64),
    /// Non-SRG BSS color enable map.
    NonSrgColorEnable(u64),
    /// Non-SRG partial BSSID enable map.
    NonSrgBssidEnable(u64),
}

impl Bitmap {
    /// Encode exact wire bits for the selected firmware PDEV.
    /// No implicit host-to-firmware PDEV conversion or class inversion.
    #[must_use = "encoding alone does not program the bitmap"]
    pub fn encode(self, radio: Radio) -> Frame {
        let (id, tag, bits) = match self {
            Self::SrgColors(bits) => (0x403b, 0x037b, bits),
            Self::SrgPartialBssids(bits) => (0x403c, 0x037c, bits),
            Self::SrgColorEnable(bits) => (0x403d, 0x0381, bits),
            Self::SrgBssidEnable(bits) => (0x403e, 0x0382, bits),
            Self::NonSrgColorEnable(bits) => (0x403f, 0x0383, bits),
            Self::NonSrgBssidEnable(bits) => (0x4040, 0x0384, bits),
        };
        let [lo0, lo1, lo2, lo3, hi0, hi1, hi2, hi3] = bits.to_le_bytes();
        Frame::words(&[
            id,
            (tag << 16) | 0x000c,
            radio.firmware_pdev,
            u32::from_le_bytes([lo0, lo1, lo2, lo3]),
            u32::from_le_bytes([hi0, hi1, hi2, hi3]),
        ])
    }
}

/// Independently selected receive enable masks and SRG membership.
/// Bit numbers are actual six-bit color or partial BSSID values.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Maps {
    /// Advertised SRG color membership.
    pub colors: u64,
    /// Advertised SRG partial BSSID membership.
    pub partial_bssids: u64,
    /// Allowed SRG colors (subset of membership).
    pub srg_colors: u64,
    /// Allowed SRG partial BSSIDs (subset of membership).
    pub srg_bssids: u64,
    /// Allowed non-SRG colors; firmware must classify SRG before applying.
    pub non_srg_colors: u64,
    /// Allowed non-SRG partial BSSIDs.
    pub non_srg_bssids: u64,
}

impl Maps {
    fn validate(self, ad: Advertisement, setting: Setting) -> Result<(), Error> {
        let membership = ad.parameters.and_then(sr::Parameters::srg);
        let (colors, bssids) = membership.map_or((0, 0), |s| (s.colors, s.partial_bssids));
        if self.colors != colors
            || self.partial_bssids != bssids
            || self.srg_colors & !self.colors != 0
            || self.srg_bssids & !self.partial_bssids != 0
            || (self.colors | self.srg_colors | self.non_srg_colors) & 1 != 0
            || (setting.srg.is_none() && (self.srg_colors | self.srg_bssids) != 0)
            || (setting.non_srg.is_none() && (self.non_srg_colors | self.non_srg_bssids) != 0)
        {
            return Err(Error::Bitmap);
        }
        Ok(())
    }

    fn commands(self, radio: Radio) -> [Frame; 6] {
        [
            Bitmap::SrgColors(self.colors).encode(radio),
            Bitmap::SrgPartialBssids(self.partial_bssids).encode(radio),
            Bitmap::SrgColorEnable(self.srg_colors).encode(radio),
            Bitmap::SrgBssidEnable(self.srg_bssids).encode(radio),
            Bitmap::NonSrgColorEnable(self.non_srg_colors).encode(radio),
            Bitmap::NonSrgBssidEnable(self.non_srg_bssids).encode(radio),
        ]
    }
}

/// Encode the target PDEV threshold parameter without granting RF authority.
/// # Errors
/// Returns an error for unsupported class combinations or unrepresentable units.
pub fn threshold(profile: Profile, radio: Radio, setting: Setting) -> Result<Frame, Error> {
    let mut value = 0;
    if setting.active() {
        let byte = |offset: Offset| {
            let number = match profile.threshold {
                ThresholdAbi::AbsoluteDbm => dbm(offset),
                ThresholdAbi::NoiseRelative { noise_floor_dbm } => {
                    let relative = dbm(offset) - i32::from(noise_floor_dbm);
                    if relative < 0 {
                        return Err(Error::Threshold);
                    }
                    relative
                }
            };
            i8::try_from(number)
                .map(|v| u32::from(v.to_ne_bytes()[0]))
                .map_err(|_| Error::Threshold)
        };
        if let Some(offset) = setting.non_srg {
            value |= (1 << 31) | byte(offset)?;
        }
        if let Some(offset) = setting.srg {
            if !matches!(profile.threshold, ThresholdAbi::AbsoluteDbm) {
                return Err(Error::Unsupported);
            }
            value |= (1 << 30) | (byte(offset)? << 8);
        }
        if matches!(profile.threshold, ThresholdAbi::AbsoluteDbm) {
            value |= 1 << 29;
        }
    }
    Ok(pdev_param(radio, 0xbc, value))
}

fn pdev_param(radio: Radio, parameter: u32, value: u32) -> Frame {
    Frame::words(&[0x4003, 0x0052_000c, radio.firmware_pdev, parameter, value])
}

/// The live firmware/RF join obtained from existing owners, not bare IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Acknowledged firmware VDEV incarnation.
    pub target: VifTarget,
    /// Shared RF/telemetry link incarnation from the same VDEV registry.
    pub scope: Scope,
}

/// Live link evidence sampled immediately before publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    /// Exact existing owner binding.
    pub binding: Binding,
    /// Current RF, policy and hardware revision.
    pub identity: Identity,
    /// Current qualified peer/AP advertisement.
    pub advertisement: Advertisement,
    /// Qualified detector and TXOP power hardware limits.
    pub hardware: Hardware,
    /// Actual enforced power, obtained from the physical power owner.
    pub power: AppliedPower,
}

/// Publication coordinates from existing owners.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    /// Current physical radio, including its boot identity.
    pub radio: Radio,
    /// Current acknowledged firmware service map for this boot.
    pub services: &'a Services,
    /// Independently qualified firmware wire profile.
    pub profile: Profile,
    /// Complete live TX-capable VDEV cohort, from the radio owner.
    pub live: &'a [Binding],
    /// Current shared monotonic timestamp.
    pub now: Stamp,
    /// Current RF owner's monotonic milliseconds.
    pub rf_now_ms: u64,
    /// Maximum age of the advertisement.
    pub max_age_ns: NonZeroU64,
}

impl Context<'_> {
    fn capability(self) -> Result<(), Error> {
        self.profile.validate(self.services)
    }

    fn budget<P: PolicyProvider>(
        self,
        owner: &mut Owner<'_, P>,
        link: &Link,
    ) -> Result<Budget, Error> {
        if link.binding.target.radio != self.radio
            || link.binding.scope != link.identity.scope
            || !self.live.contains(&link.binding)
        {
            return Err(Error::Identity);
        }
        Ok(Budget::new(
            owner,
            link.identity,
            link.advertisement,
            link.hardware,
            self.now,
            self.rf_now_ms,
            self.max_age_ns,
        )?)
    }
}

/// A checked ordered PDEV program, not a firmware application receipt.
///
/// Disable reuse before replacing maps; enable only after every prior
/// command has completed and current authorization/power has been rechecked.
/// On partial publication keep reuse disabled or fence/reset the radio.
#[derive(Debug)]
pub struct RadioProgram {
    radio: Radio,
    profile: Profile,
    setting: Setting,
    requested_maps: Maps,
    disable: Frame,
    maps: Option<[Frame; 6]>,
    controls: [Frame; 2],
    enable: Frame,
}

impl RadioProgram {
    /// Original boot/radio for routing and stale-command rejection.
    #[must_use = "the radio identifies the original authorization"]
    pub const fn radio(&self) -> Radio {
        self.radio
    }

    /// Disable, map updates, control parameters, then final threshold. This order must not be
    /// reordered or interpreted as an acknowledgement.
    pub fn frames(&self) -> impl Iterator<Item = &Frame> {
        core::iter::once(&self.disable)
            .chain(self.maps.iter().flatten())
            .chain(self.controls.iter())
            .chain(core::iter::once(&self.enable))
    }
}

/// Check all active VDEVs before preparing a radio-wide change.
///
/// The caller serializes the authoritative VDEV cohort, power and transport
/// owners; rebuild from fresh evidence immediately before publication and
/// again before the final enable. No single link can authorize the whole radio.
/// # Errors
/// Missing/stale/duplicate cohort members, unsupported firmware semantics,
/// illegal maps or threshold, or insufficient actual power constraints.
pub fn authorize_radio<P: PolicyProvider>(
    owner: &mut Owner<'_, P>,
    context: Context<'_>,
    links: &[Link],
    setting: Setting,
    maps: Maps,
) -> Result<RadioProgram, Error> {
    context.capability()?;
    if links.is_empty() || links.len() != context.live.len() {
        return Err(Error::Identity);
    }
    let srg = context.services.contains(SRG_SERVICE);
    if !srg && (setting.srg.is_some() || maps != Maps::default()) {
        return Err(Error::Unsupported);
    }
    let value15 = links[0]
        .advertisement
        .parameters
        .is_some_and(|p| p.control().value15_allowed());
    for (index, link) in links.iter().enumerate() {
        if link
            .advertisement
            .parameters
            .is_some_and(|p| p.control().value15_allowed())
            != value15
        {
            return Err(Error::Bitmap);
        }
        if links[..index].iter().any(|other| {
            other.binding.target.vdev == link.binding.target.vdev
                || other.binding.scope == link.binding.scope
        }) {
            return Err(Error::Identity);
        }
        let budget = context.budget(owner, link)?;
        let plan = budget.plan(setting)?;
        if !link.power.fits(&plan) {
            return Err(Error::Power);
        }
        if srg {
            maps.validate(link.advertisement, setting)?;
        }
    }
    let radio = context.radio;
    Ok(RadioProgram {
        radio,
        profile: context.profile,
        setting,
        requested_maps: maps,
        disable: threshold(context.profile, radio, Setting::OFF)?,
        maps: srg.then(|| maps.commands(radio)),
        controls: [
            pdev_param(radio, 0xbe, if setting.active() { 0xf } else { 0 }),
            pdev_param(radio, 0xc6, u32::from(value15)),
        ],
        enable: threshold(context.profile, radio, setting)?,
    })
}

/// Check an active VDEV range against every possible class threshold inside
/// that range, rather than only the endpoints or the advertised maximum.
///
/// The actual firmware's enabled classes must be independently qualified.
/// # Errors
/// Stale evidence, unsupported offsets/classes, infeasible or unenforced power.
pub fn authorize_vdev<'a, P: PolicyProvider>(
    owner: &mut Owner<'_, P>,
    context: Context<'a>,
    link: &Link,
    setting: Setting,
    range: Range,
) -> Result<AuthorizedCommand<'a>, Error> {
    context.capability()?;
    let abi = context.profile.vdev.ok_or(Error::Unsupported)?;
    if !setting.active() || (setting.srg.is_some() && !context.services.contains(SRG_SERVICE)) {
        return Err(Error::Unsupported);
    }
    let budget = context.budget(owner, link)?;
    for group in [Group::NonSrg, Group::Srg] {
        if let Some(selected) = setting.get(group) {
            if !range.contains(selected) {
                return Err(Error::Threshold);
            }
            for raw in range.min().db()..=range.max().db() {
                let offset = Offset::new(raw)?;
                let candidate = setting.with(group, Some(offset));
                if !link.power.fits(&budget.plan(candidate)?) {
                    return Err(Error::Power);
                }
            }
        }
    }
    Ok(AuthorizedCommand {
        radio: context.radio,
        profile: context.profile,
        frame: vdev_range(abi, link.binding.target, Some(range)),
        target: Some(link.binding.target),
        cohort: context.live,
        rf: true,
        ticket: None,
    })
}

/// Original transaction/stage and attempt; a cancelled attempt is never reused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StageTicket {
    radio: Radio,
    generation: NonZeroU64,
    attempt: NonZeroU64,
    index: u8,
}

/// Authorized command for the typed HTC admission path.
///
/// Private fields prevent constructing one from an arbitrary wire codec.
/// The physical owner must keep the original RF and power evidence current
/// through CE publication; these bytes do not acknowledge hardware application.
#[derive(Debug, Eq, PartialEq)]
pub struct AuthorizedCommand<'a> {
    pub(crate) radio: Radio,
    pub(crate) profile: Profile,
    pub(crate) frame: Frame,
    pub(crate) target: Option<VifTarget>,
    pub(crate) cohort: &'a [Binding],
    pub(crate) rf: bool,
    pub(crate) ticket: Option<StageTicket>,
}

impl AuthorizedCommand<'_> {
    /// Exact immutable encoded bytes.
    #[must_use = "these are the exact authorized bytes"]
    pub fn as_bytes(&self) -> &[u8] {
        self.frame.as_bytes()
    }

    pub(crate) const fn into_frame(self) -> Frame {
        self.frame
    }

    /// Original ordered-program attempt, if this belongs to a PDEV update.
    #[must_use = "the original receipt must identify the update attempt"]
    pub const fn ticket(&self) -> Option<StageTicket> {
        self.ticket
    }
}

/// Disable a radio even after its previous RF authorization expired.
/// # Errors
/// Missing service or incompatible profile.
pub fn disable_radio(context: Context<'_>) -> Result<AuthorizedCommand<'_>, Error> {
    context.capability()?;
    Ok(AuthorizedCommand {
        radio: context.radio,
        profile: context.profile,
        frame: threshold(context.profile, context.radio, Setting::OFF)?,
        target: None,
        cohort: &[],
        rf: false,
        ticket: None,
    })
}

/// Disable a VDEV after expiry or revocation; the transport checks its exact incarnation.
/// # Errors
/// Wrong physical radio, missing service or incompatible profile.
pub fn disable_vdev(
    context: Context<'_>,
    target: VifTarget,
) -> Result<AuthorizedCommand<'_>, Error> {
    context.capability()?;
    let abi = context.profile.vdev.ok_or(Error::Unsupported)?;
    if target.radio != context.radio {
        return Err(Error::Identity);
    }
    Ok(AuthorizedCommand {
        radio: context.radio,
        profile: context.profile,
        frame: vdev_range(abi, target, None),
        target: Some(target),
        cohort: &[],
        rf: false,
        ticket: None,
    })
}

/// State of the physical owner's ordered radio update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateState {
    /// Next command may be prepared.
    Ready,
    /// Command reserved, not yet published.
    Prepared,
    /// Published; ordered processing must be established before advancing.
    Awaiting,
    /// Entire sequence has been ordered, not necessarily physically confirmed.
    Complete,
    /// Ambiguous command or lost ordering; disable/fence/recover before retry.
    Faulted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Progress {
    Ready(u8),
    Prepared(StageTicket),
    Awaiting(StageTicket),
    Complete,
    Faulted,
}

/// Serialized ordered update owned alongside the real radio/power owner.
///
/// Only the original stage receipt can advance the sequence. A fresh grant
/// and complete current cohort are checked for every non-disable command;
/// the final enable is never prepared before the prior commands are ordered.
#[derive(Debug)]
pub struct RadioUpdate<C> {
    // Owned, immutable original RF/policy cohort. Storage belongs to the
    // caller (including heap-backed storage for the kernel adapter).
    original: C,
    radio: Radio,
    profile: Profile,
    setting: Setting,
    maps: Maps,
    controls: [Frame; 2],
    generation: NonZeroU64,
    attempt: u64,
    progress: Progress,
}

impl<C: AsRef<[Link]>> RadioUpdate<C> {
    /// Start a transaction and take ownership of its original RF/policy
    /// cohort. The physical owner assigns a never-reused generation for
    /// this radio boot. The storage may be an array, borrowed immutable
    /// snapshot, or an owned allocation; no fixed VDEV limit is imposed.
    ///
    /// # Errors
    /// The original cohort does not authorize the requested radio program.
    pub fn begin<P: PolicyProvider>(
        owner: &mut Owner<'_, P>,
        context: Context<'_>,
        original: C,
        setting: Setting,
        maps: Maps,
        generation: NonZeroU64,
    ) -> Result<Self, Error> {
        let program = authorize_radio(owner, context, original.as_ref(), setting, maps)?;
        Ok(Self {
            original,
            radio: program.radio,
            profile: program.profile,
            setting: program.setting,
            maps: program.requested_maps,
            controls: program.controls,
            generation,
            attempt: 0,
            progress: Progress::Ready(0),
        })
    }

    fn same_cohort(&self, links: &[Link]) -> bool {
        let original = self.original.as_ref();
        original.len() == links.len()
            && original.iter().all(|previous| {
                links.iter().any(|current| {
                    previous.binding == current.binding
                        && previous.identity == current.identity
                        && previous.advertisement.origin == current.advertisement.origin
                        && previous.advertisement.parameters == current.advertisement.parameters
                        && previous.hardware == current.hardware
                })
            })
    }

    /// Current ordering state, independent of actual applied RF settings.
    #[must_use = "the update state determines the permitted next operation"]
    pub const fn state(&self) -> UpdateState {
        match self.progress {
            Progress::Ready(_) => UpdateState::Ready,
            Progress::Prepared(_) => UpdateState::Prepared,
            Progress::Awaiting(_) => UpdateState::Awaiting,
            Progress::Complete => UpdateState::Complete,
            Progress::Faulted => UpdateState::Faulted,
        }
    }

    /// Prepare exactly the next stage against the current owners.
    ///
    /// The caller serializes the physical radio update and retains the
    /// applicable power/TX fence through publication and ordered processing.
    /// # Errors
    /// Stale radio/profile, illegal state, expired evidence or invalid policy.
    pub fn prepare<'a, P: PolicyProvider>(
        &'a mut self,
        owner: &mut Owner<'_, P>,
        context: Context<'a>,
        links: &[Link],
    ) -> Result<AuthorizedCommand<'a>, Error> {
        let Progress::Ready(index) = self.progress else {
            return Err(Error::Transition);
        };
        if context.radio != self.radio || context.profile != self.profile {
            return Err(Error::Identity);
        }
        let mut command = if index == 0 {
            disable_radio(context)?
        } else {
            // A new VDEV incarnation, RF grant, policy or capability needs
            // a new transaction, not the ordered receipts from an old one.
            // Re-observations and updated enforced power for the original
            // cohort remain eligible, subject to fresh authorization below.
            if !self.same_cohort(links) {
                return Err(Error::Identity);
            }
            let program = authorize_radio(owner, context, links, self.setting, self.maps)?;
            if program.controls != self.controls {
                return Err(Error::Identity);
            }
            let frame = *program
                .frames()
                .nth(usize::from(index))
                .ok_or(Error::Transition)?;
            AuthorizedCommand {
                radio: self.radio,
                profile: self.profile,
                frame,
                target: None,
                cohort: context.live,
                rf: true,
                ticket: None,
            }
        };
        let attempt = self
            .attempt
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Transition)?;
        let ticket = StageTicket {
            radio: self.radio,
            generation: self.generation,
            attempt,
            index,
        };
        self.attempt = attempt.get();
        self.progress = Progress::Prepared(ticket);
        command.ticket = Some(ticket);
        Ok(command)
    }

    /// Retire an unpublished attempt; the same stage may be retried.
    /// Any HTC reservation must have been cancelled before retiring the attempt.
    /// # Errors
    /// Wrong ticket or already published.
    pub fn cancel(&mut self, ticket: StageTicket) -> Result<(), Error> {
        if self.progress != Progress::Prepared(ticket) {
            return Err(Error::Transition);
        }
        self.progress = Progress::Ready(ticket.index);
        Ok(())
    }

    /// Record actual CE publication of the original attempt.
    /// # Errors
    /// Wrong ticket or no unpublished attempt.
    pub fn published(&mut self, ticket: StageTicket) -> Result<(), Error> {
        if self.progress != Progress::Prepared(ticket) {
            return Err(Error::Transition);
        }
        self.progress = Progress::Awaiting(ticket);
        Ok(())
    }

    /// Establish ordered firmware processing of the original command.
    ///
    /// This requires actual ordering evidence from the adapter (not merely
    /// DMA completion). The final stage still needs physical applied-state
    /// evidence before reporting an applied setting.
    /// # Errors
    /// Wrong or not-yet-published ticket.
    pub fn ordered(&mut self, ticket: StageTicket) -> Result<(), Error> {
        if self.progress != Progress::Awaiting(ticket) {
            return Err(Error::Transition);
        }
        let last = if matches!(self.profile.threshold, ThresholdAbi::AbsoluteDbm) {
            9
        } else {
            3
        };
        self.progress = if ticket.index == last {
            Progress::Complete
        } else {
            Progress::Ready(ticket.index + 1)
        };
        Ok(())
    }

    /// Stop this update on ambiguous publication or ordering loss.
    /// # Errors
    /// The receipt is not the current prepared or published attempt.
    pub fn fault(&mut self, ticket: StageTicket) -> Result<(), Error> {
        if !matches!(self.progress, Progress::Prepared(t) | Progress::Awaiting(t) if t == ticket) {
            return Err(Error::Transition);
        }
        self.progress = Progress::Faulted;
        Ok(())
    }
}

/// Whether an unrestricted WMI send would bypass spatial reuse ownership.
pub(crate) fn owns_command(payload: &[u8]) -> bool {
    let Some(header) = payload.first_chunk::<4>() else {
        return false;
    };
    match crate::wmi::Header::from_wire(*header).id.get() {
        0x40001 | 0x40002 | 0x403b..=0x4040 => true,
        0x4003 => payload
            .get(12..)
            .and_then(<[u8]>::first_chunk::<4>)
            .is_some_and(|word| matches!(u32::from_le_bytes(*word), 0xbc | 0xbe | 0xc6)),
        _ => false,
    }
}
