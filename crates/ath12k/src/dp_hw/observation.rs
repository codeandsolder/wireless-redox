// SPDX-License-Identifier: GPL-2.0-only
//! Common powered UMAC inventory readback for the original physical boot.
//!
//! The native host ring inventory and the idle link list are not the
//! entire firmware datapath. A readback is not a group DMA fence.

use super::{REO_BASE, RING_COUNT, RINGS, WBM_BASE, device};
use crate::{
    dp_idle,
    srng_hw::{self, Readback, Register},
    transport::BootIdentity,
};

/// An incomplete powered datapath observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// The common register geometry could not be represented.
    Geometry(srng_hw::Error),
    /// The original MMIO read failed.
    Read(srng_hw::ReadError<E>),
}

/// The original device's common host rings and WBM idle link list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    boot: BootIdentity,
    /// Common host SRNG readbacks in the native initialization order.
    pub rings: [Readback; RING_COUNT],
    /// WBM idle link-list SRNG, distinct from packet-ring cursors.
    pub idle: Readback,
    /// REO general-enable register, including aging enables.
    pub reo_enable: u32,
    /// WBM idle-list control, including its storage mode.
    pub idle_control: u32,
    /// WBM idle-list size register.
    pub idle_size: u32,
}

impl Observation {
    /// Read the native common ring inventory and the WBM idle link list
    /// while the original device remains powered.
    ///
    /// # Errors
    /// Rejects missing or inaccessible register words. The caller must
    /// serialize against reset and retain the original fixed UMAC mapping.
    #[inline(never)]
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        let mut rings = [Readback::default(); RING_COUNT];
        for (spec, ring) in RINGS.iter().zip(&mut rings) {
            *ring = spec
                .registers()
                .map_err(Error::Geometry)?
                .readback(&mut read)
                .map_err(Error::Read)?;
        }
        let idle = dp_idle::registers()
            .map_err(Error::Geometry)?
            .readback(&mut read)
            .map_err(Error::Read)?;
        let mut word = |register| {
            let value =
                read(register).map_err(|error| Error::Read(srng_hw::ReadError::Access(error)))?;
            if value == u32::MAX {
                return Err(Error::Read(srng_hw::ReadError::Unavailable(register)));
            }
            Ok(value)
        };
        Ok(Self {
            boot,
            rings,
            idle,
            reo_enable: word(device(REO_BASE))?,
            idle_control: word(device(WBM_BASE + 0x240))?,
            idle_size: word(device(WBM_BASE + 0x244))?,
        })
    }

    /// Original boot of this observation.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Bit mask of enabled common rings in the native inventory order.
    /// The separately represented idle ring is not part of this mask.
    #[must_use = "include the observed enabled directions or rings in ownership checks"]
    pub fn enabled(&self) -> u32 {
        self.rings
            .iter()
            .enumerate()
            .fold(0, |mask, (index, ring)| {
                mask | (u32::from(ring.enabled()) << index)
            })
    }
}

/// Original common UMAC idle controller configuration.
/// The normal request is distinct from its actual idle signals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdleControl {
    /// Normal idle request, inter-state delays and block masks.
    pub request: u32,
    /// Software request override register.
    pub request_override: u32,
    /// FSM enable, force-idle and wait state control.
    pub fsm: u32,
    /// Software acknowledgement override register.
    pub response_override: u32,
}

impl IdleControl {
    fn read<E>(read: &mut impl FnMut(Register) -> Result<u32, E>) -> Result<Self, Error<E>> {
        let mut word = |offset: u32| super::peer::word(read, 0x00a4_0000 + offset);
        Ok(Self {
            request: word(0xcc)?,
            request_override: word(0xd0)?,
            fsm: word(0xd4)?,
            response_override: word(0xe0)?,
        })
    }

    /// The observed request is asserted with no masks or software overrides.
    /// This describes the controller settings, not acknowledgement.
    #[must_use = "distinguish the normal request from software overrides"]
    pub const fn normal_request(self) -> bool {
        self.request & !0x0000_ffff == 0
            && self.request & 1 != 0
            && self.request_override == 0
            && self.fsm == 1
            && self.response_override == 0
    }
}

/// Raw common idle sequencer readback, qualified on Wave7 RTL 0x5c.
///
/// The state number and busy bit follow the exact QCA5332 and QCN6432
/// generated QSDK13 register layouts.
/// The state transition predicates and interface bit meanings are not
/// established; this observation does not authorize DMA reclamation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdleSequencer {
    /// Main state and generator busy flag.
    pub state: u32,
    /// Raw request/response interface word.
    pub interface: u32,
    /// Raw generator error status and software error-data field.
    pub error: u32,
}

impl IdleSequencer {
    /// Decode the state number when the register layout is valid.
    #[must_use = "reject reserved state bits before interpreting sequencer progress"]
    pub const fn main_state(self) -> Option<u8> {
        if self.state & !0x1f == 0 {
            Some((self.state & 0xf) as u8)
        } else {
            None
        }
    }

    /// The generator is busy, distinct from downstream idle indications.
    #[must_use = "distinguish an active sequencer from downstream idle indications"]
    pub const fn busy(self) -> Option<bool> {
        if self.state & !0x1f == 0 {
            Some(self.state & 0x10 != 0)
        } else {
            None
        }
    }

    /// Actual error status, excluding software error-data bits.
    #[must_use = "check actual sequencer errors rather than software error data"]
    pub const fn error_flags(self) -> Option<u8> {
        if self.error & !0x7df == 0 {
            Some((self.error & 0x1f) as u8)
        } else {
            None
        }
    }
}

/// Read-only sample of the common idle controller from one powered boot.
///
/// Configurations are read on both sides of the actual signal sample.
/// A sequential MMIO sample cannot prove an uninterrupted DMA fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdleObservation {
    boot: BootIdentity,
    /// RTL version of the common UMAC.
    pub rtl: u32,
    /// Controller configuration before reading status.
    pub before: IdleControl,
    /// Actual block idle signal bits: TQM, WBM, TCL, REO and MXI.
    pub signals: u32,
    /// Common WBM release, TQM, REO and TCL nonempty indications.
    pub nonempty: u32,
    /// WBM aggregate idle status.
    pub wbm_status: u32,
    /// WBM idle sequence state.
    pub wbm_sequence: u32,
    /// REO idle request cache and age-list flush configuration.
    pub reo_flush_control: u32,
    /// Raw common sequencer debug state and interface.
    pub sequencer: IdleSequencer,
    /// Controller configuration after reading status.
    pub after: IdleControl,
}

impl IdleObservation {
    /// Read the original controller without modifying hardware.
    ///
    /// # Errors
    /// An unavailable register or failed access rejects the observation.
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        use super::peer::word;
        let rtl = word(&mut read, 0x00a4_0014)?;
        let before = IdleControl::read(&mut read)?;
        let signals = word(&mut read, 0x00a4_00d8)?;
        let nonempty = word(&mut read, 0x00a4_00dc)?;
        let wbm_status = word(&mut read, WBM_BASE + 0x5c)?;
        let wbm_sequence = word(&mut read, WBM_BASE + 0x70)?;
        let reo_flush_control = word(&mut read, REO_BASE + 0x4c)?;
        let sequencer = IdleSequencer {
            state: word(&mut read, 0x00a4_2004)?,
            interface: word(&mut read, 0x00a4_2008)?,
            error: word(&mut read, 0x00a4_200c)?,
        };
        let after = IdleControl::read(&mut read)?;
        Ok(Self {
            boot,
            rtl,
            before,
            signals,
            nonempty,
            wbm_status,
            wbm_sequence,
            reo_flush_control,
            sequencer,
            after,
        })
    }

    /// The original incarnation of the physical radio.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Whether both control reads represent the same original, ordinary
    /// request on the observed Wave7 RTL. A lost gate or override never
    /// qualifies as a normal request.
    #[must_use = "require the original bracketed normal request to remain held"]
    pub fn normal_request_held(&self) -> bool {
        self.rtl == 0x5c
            && self.before == self.after
            && self.before.normal_request()
            && self.reo_flush_control == 3
    }

    /// Bits for blocks not reporting idle in the qualified signal word.
    /// Return None for an unqualified layout or reserved-bit readback.
    #[must_use = "distinguish absent block indications from an invalid register layout"]
    pub const fn missing_signals(&self) -> Option<u32> {
        if self.rtl == 0x5c && self.signals & !0x1f == 0 {
            Some(!self.signals & 0x1f)
        } else {
            None
        }
    }

    /// All five actual idle signals and the WBM aggregate and sequence
    /// indications observed with the normal request still held. This
    /// does not include peer endpoint state or independent fabric isolation.
    #[must_use = "check all sampled idle conditions without treating them as a fabric fence"]
    pub fn aggregate_idle_indicated(&self) -> bool {
        self.normal_request_held()
            && self.missing_signals() == Some(0)
            && self.sequencer.main_state().is_some()
            && self.sequencer.interface & !0x00ff_ffff == 0
            && self.sequencer.error_flags() == Some(0)
            && self.nonempty == 0
            && WbmIdleStatus::decode(self.wbm_status, self.wbm_sequence)
                .is_some_and(WbmIdleStatus::complete)
    }
}

/// Block-level idle diagnostics for the exact Wave7 register variants.
///
/// The QSDK13 QCA5332 and QCN6432 generated layouts differ in the REO
/// and TQM R1 register banks. These are sequential readbacks, not a
/// synchronization witness or a license to release DMA memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockIdleObservation {
    boot: BootIdentity,
    chip: crate::ce_hw::Chip,
    /// Common controller configuration before the sample.
    pub before: IdleControl,
    /// Common idle signals.
    pub signals: u32,
    /// Actual REO `SM_ALL_IDLE` word, not the owner-check address.
    pub reo_idle: u32,
    /// REO idle-sequence states, kept raw until state meanings are known.
    pub reo_states: [u32; 2],
    /// Local TQM debug request and completion.
    pub tqm_control: u32,
    /// Raw TQM common idle source vector.
    pub tqm_sources: u32,
    /// Raw TQM idle sequence log.
    pub tqm_sequence: u32,
    /// WBM aggregate idle status.
    pub wbm_status: u32,
    /// WBM idle sequence state.
    pub wbm_sequence: u32,
    /// Common controller configuration after the sample.
    pub after: IdleControl,
}

impl BlockIdleObservation {
    /// Read the actual chip-specific blocks with configuration brackets.
    ///
    /// # Errors
    /// An unavailable register or failed access rejects the observation.
    pub fn read<E>(
        boot: BootIdentity,
        chip: crate::ce_hw::Chip,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        use super::peer::word;
        let shift = match chip {
            crate::ce_hw::Chip::Ipq5332 => 0,
            crate::ce_hw::Chip::Qcn6432 => 8,
        };
        let before = IdleControl::read(&mut read)?;
        let signals = word(&mut read, 0x00a4_00d8)?;
        let reo_idle = word(&mut read, REO_BASE + 0x2058 + shift)?;
        let reo_states = [
            word(&mut read, REO_BASE + 0x20a0 + shift)?,
            word(&mut read, REO_BASE + 0x20a4 + shift)?,
        ];
        let tqm_control = word(&mut read, 0x00a3_e05c + shift)?;
        let tqm_sources = word(&mut read, 0x00a3_e074 + shift)?;
        let tqm_sequence = word(&mut read, 0x00a3_e0a0 + shift)?;
        let wbm_status = word(&mut read, WBM_BASE + 0x5c)?;
        let wbm_sequence = word(&mut read, WBM_BASE + 0x70)?;
        let after = IdleControl::read(&mut read)?;
        Ok(Self {
            boot,
            chip,
            before,
            signals,
            reo_idle,
            reo_states,
            tqm_control,
            tqm_sources,
            tqm_sequence,
            wbm_status,
            wbm_sequence,
            after,
        })
    }

    /// Original powered incarnation.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Chip whose exact register layout was read.
    #[must_use = "select the original chip register and routing layout"]
    pub const fn chip(&self) -> crate::ce_hw::Chip {
        self.chip
    }

    /// Decode the REO idle status only when no reserved bits are set.
    #[must_use = "reject reserved REO status bits before interpreting idle indications"]
    pub const fn reo_status(&self) -> Option<ReoIdleStatus> {
        if self.reo_idle & !7 == 0 {
            Some(ReoIdleStatus {
                all_states_idle: self.reo_idle & 1 != 0,
                in_idle: self.reo_idle & 2 != 0,
                entrance_not_empty: self.reo_idle & 4 != 0,
            })
        } else {
            None
        }
    }

    /// Decode the exact common TQM debug request and completion bits.
    #[must_use = "reject reserved bits in the original TQM debug word"]
    pub const fn tqm_debug(&self) -> Option<TqmIdleDebug> {
        if self.tqm_control & !3 != 0 {
            return None;
        }
        Some(TqmIdleDebug {
            requested: self.tqm_control & 2 != 0,
            done: self.tqm_control & 1 != 0,
        })
    }

    /// The two raw fifteen-bit sequence timers and the active index.
    /// Timer units and internal source-vector meanings are unqualified.
    #[must_use = "retain the original sequence timer fields"]
    pub const fn tqm_log(&self) -> Option<TqmIdleLog> {
        if self.tqm_sequence & !0x7fff_ffff != 0 {
            return None;
        }
        Some(TqmIdleLog {
            timers: [
                ((self.tqm_sequence >> 1) & 0x7fff) as u16,
                ((self.tqm_sequence >> 16) & 0x7fff) as u16,
            ],
            index: self.tqm_sequence & 1 != 0,
        })
    }

    /// Exact known register layouts, without implying any idle outcome.
    #[must_use = "separate valid negative observations from malformed status"]
    pub const fn valid_status(&self) -> bool {
        self.signals & !0x1f == 0
            && self.reo_status().is_some()
            && self.tqm_debug().is_some()
            && self.tqm_log().is_some()
            && self.wbm_status().is_some()
    }

    /// Decode WBM aggregate groups, not individual ring ownership.
    #[must_use = "reject malformed WBM status and sequence words"]
    pub const fn wbm_status(&self) -> Option<WbmIdleStatus> {
        WbmIdleStatus::decode(self.wbm_status, self.wbm_sequence)
    }
}

/// Exact local TQM debug request and completion, not aggregate idle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TqmIdleDebug {
    /// Local debug request.
    pub requested: bool,
    /// Local debug request completion.
    pub done: bool,
}

/// Decoded TQM sequence log; timer units are deliberately not inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TqmIdleLog {
    /// Raw timer 0 and timer 1.
    pub timers: [u16; 2],
    /// Original index bit.
    pub index: bool,
}

/// Decoded REO `SM_ALL_IDLE` register.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReoIdleStatus {
    /// Internal state-machine idle aggregate.
    pub all_states_idle: bool,
    /// REO idle sequence completed.
    pub in_idle: bool,
    /// Entrance is not empty.
    pub entrance_not_empty: bool,
}

/// Decoded WBM idle group and sequence indicators.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WbmIdleStatus {
    status: u32,
    sequence: u32,
}

impl WbmIdleStatus {
    /// Decode both exact Wave7 register layouts; reserved bits invalidate
    /// the sample rather than being silently masked.
    #[must_use = "reject reserved bits in either original WBM register"]
    pub const fn decode(status: u32, sequence: u32) -> Option<Self> {
        if status & !0x17_ffff == 0 && sequence & !0x3f == 0 {
            Some(Self { status, sequence })
        } else {
            None
        }
    }

    /// The aggregate, producer, consumer and application indicators agree
    /// with the completed sequence and empty release ring. This describes
    /// only the sampled state, not independent DMA isolation.
    #[must_use = "check every WBM aggregate and sequence condition without granting isolation"]
    pub const fn complete(self) -> bool {
        self.producer_rings_idle()
            && self.consumer_rings_idle()
            && self.application_idle()
            && self.all_idle()
            && self.in_idle()
            && !self.release_ring_not_empty()
    }

    /// Individual FIFO indicators not reporting idle. This excludes the
    /// four aggregate bits and reserved bits. The generated register
    /// names identify these FIFO signals, not every internal ring.
    #[must_use = "distinguish individual FIFO state from aggregate idle"]
    pub const fn fifo_not_idle_mask(self) -> u32 {
        !self.status & 0x17_0fff
    }

    /// All producer rings report idle.
    #[must_use = "check the independent producer aggregate"]
    pub const fn producer_rings_idle(self) -> bool {
        self.status & 0x1000 != 0
    }
    /// All consumer rings report idle.
    #[must_use = "check the independent consumer aggregate"]
    pub const fn consumer_rings_idle(self) -> bool {
        self.status & 0x2000 != 0
    }
    /// Application logic reports idle.
    #[must_use = "check the independent application logic aggregate"]
    pub const fn application_idle(self) -> bool {
        self.status & 0x4000 != 0
    }
    /// Overall WBM idle aggregate.
    #[must_use = "check the overall WBM idle aggregate"]
    pub const fn all_idle(self) -> bool {
        self.status & 0x8000 != 0
    }
    /// Idle sequence reached idle.
    #[must_use = "require the sampled sequence completion"]
    pub const fn in_idle(self) -> bool {
        self.sequence & 0x10 != 0
    }
    /// The release ring is not empty.
    #[must_use = "reject idle when the release ring reports nonempty"]
    pub const fn release_ring_not_empty(self) -> bool {
        self.sequence & 0x20 != 0
    }
}

/// Original powered REO queue-descriptor block information.
///
/// Both Wave7 variants expose the whole-cache block bit and four independent
/// address-block resources here. A block observation is neither cache-flush
/// completion nor a DMA fence; correlate it with the original command ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReoCacheBlock {
    boot: BootIdentity,
    word: u32,
}

impl ReoCacheBlock {
    /// Read the exact block-information register through the original mapping.
    ///
    /// # Errors
    /// An inaccessible or unavailable register rejects the sample.
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        Ok(Self {
            boot,
            word: super::peer::word(&mut read, REO_BASE + 0xd48)?,
        })
    }

    /// Original device boot.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Raw block-information word, including any unexpected reserved bits.
    #[must_use = "retain the original register readback including unexpected bits"]
    pub const fn raw(self) -> u32 {
        self.word
    }

    /// Whole-cache block indication, only for the documented register layout.
    #[must_use = "validate the whole-cache block bit in the qualified layout"]
    pub const fn entire_blocked(self) -> Option<bool> {
        if self.word & !0x1f == 0 {
            Some(self.word & 0x10 != 0)
        } else {
            None
        }
    }

    /// Exact address-resource-valid mask, independent of the whole-cache bit.
    #[must_use = "compare the original address-resource validity independently of whole-cache state"]
    pub const fn address_resources(self) -> Option<u32> {
        if self.word & !0x1f == 0 {
            Some(self.word & 0xf)
        } else {
            None
        }
    }

    /// Compare with the pre-command state. Require the same powered boot,
    /// a fresh whole-cache block and unchanged address-block resources.
    #[must_use = "require a fresh whole-cache block on the original boot and unchanged resources"]
    pub fn held_since(self, original: Self) -> bool {
        self.boot == original.boot
            && original.entire_blocked() == Some(false)
            && self.entire_blocked() == Some(true)
            && self.address_resources() == original.address_resources()
    }

    /// Require the original valid unblocked state on the same powered boot.
    #[must_use = "require the original valid unblocked register word on the same boot"]
    pub fn restored_to(self, original: Self) -> bool {
        self.boot == original.boot
            && original.entire_blocked() == Some(false)
            && self.word == original.word
    }
}
