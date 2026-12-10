// SPDX-License-Identifier: GPL-2.0-only
//! Connac3 per-BSS EDCA programming.
//!
//! The MCU command uses IEEE access-class indices (BE, BK, VI, VO),
//! not the LMAC queue indices used by TX descriptors.

use crate::{
    mcu::{Command, Operation},
    station,
};

/// Unified EDCA update command.
pub const COMMAND: Command = Command::Unified {
    id: 4,
    operation: Operation::Set,
};
/// Complete BSS header and four 12-byte access-class records.
pub const BYTES: usize = 52;

/// Host EDCA queue parameters, in the original contention-window units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Params {
    /// Arbitration interframe space, in slots.
    pub aifs: u8,
    /// Minimum contention window, including the valid zero window.
    pub cw_min: u16,
    /// Maximum contention window, including the valid zero window.
    pub cw_max: u16,
    /// Transmission opportunity in units of 32 microseconds.
    pub txop: u16,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            aifs: 2,
            cw_min: 15,
            cw_max: 1023,
            txop: 0,
        }
    }
}

/// Full EDCA configuration. Named categories avoid confusing Linux AC
/// order, IEEE access-class indices and hardware LMAC queue indices.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Queues {
    /// Best effort (IEEE ACI 0).
    pub best_effort: Params,
    /// Background (IEEE ACI 1).
    pub background: Params,
    /// Video (IEEE ACI 2).
    pub video: Params,
    /// Voice (IEEE ACI 3).
    pub voice: Params,
}

/// Invalid EDCA target or effective contention-window geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// BSS index outside the firmware inventory.
    Target,
    /// Effective minimum window exceeds the maximum.
    Window,
    /// Malformed or conflicting advertised parameter sets.
    Element,
}

// The wire contains the exponent, so a real CW=0 is exponent zero.
// Noncanonical host windows round up to the next representable value.
fn exponent(window: u16) -> Result<u8, Error> {
    u8::try_from(window.bit_width()).map_err(|_| Error::Window)
}

/// Complete selected contention parameters and associated admission policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Negotiated {
    /// Actual hardware queue parameters.
    pub queues: Queues,
    /// IEEE user-priority mask of access categories requiring admission.
    pub admission_required: u8,
    /// Advertised parameter-set count, absent for standard defaults.
    pub parameter_set: Option<u8>,
}

impl Negotiated {
    /// Standard infrastructure station defaults for absent parameter sets
    /// (DCF for non-QoS, EDCA otherwise).
    #[must_use = "apply the EDCA parameters to the station"]
    pub const fn defaults(qos: bool, dsss_only: bool) -> Self {
        let cw = if dsss_only { 31 } else { 15 };
        let base = Params {
            aifs: 2,
            cw_min: cw,
            cw_max: 1023,
            txop: 0,
        };
        let queues = if qos {
            Queues {
                best_effort: Params { aifs: 3, ..base },
                background: Params { aifs: 7, ..base },
                video: Params {
                    cw_min: cw / 2,
                    cw_max: cw,
                    txop: if dsss_only { 188 } else { 94 },
                    ..base
                },
                voice: Params {
                    cw_min: cw / 4,
                    cw_max: cw / 2,
                    txop: if dsss_only { 102 } else { 47 },
                    ..base
                },
            }
        } else {
            Queues {
                best_effort: base,
                background: base,
                video: base,
                voice: base,
            }
        };
        Self {
            queues,
            admission_required: 0,
            parameter_set: None,
        }
    }

    /// Parse ordinary EDCA and WMM Parameter elements from the exact
    /// association response. WMM Information is not a parameter table.
    /// Missing tables use the standard defaults; malformed or conflicting
    /// tables cannot authorize contention.
    /// # Errors
    /// Malformed IE stream, duplicate or conflicting parameters.
    pub fn from_ies(ies: &[u8], qos: bool, dsss_only: bool) -> Result<Self, Error> {
        use wireless_ieee80211::element::{ElementId, Elements};
        let mut standard = None;
        let mut wmm = None;
        for ie in Elements::new(ies) {
            let ie = ie.map_err(|_| Error::Element)?;
            let (slot, bytes) = match ie.id {
                ElementId::Standard(12) => (&mut standard, ie.payload),
                ElementId::Standard(221) if ie.payload.starts_with(&[0, 0x50, 0xf2, 2, 1]) => {
                    if ie.payload.get(5) != Some(&1) {
                        return Err(Error::Element);
                    }
                    (&mut wmm, ie.payload.get(6..).ok_or(Error::Element)?)
                }
                _ => continue,
            };
            if slot.replace(Self::parse(bytes)?).is_some() {
                return Err(Error::Element);
            }
        }
        if standard.zip(wmm).is_some_and(|(a, b)| a != b) {
            return Err(Error::Element);
        }
        if !qos {
            return Ok(Self::defaults(false, dsss_only));
        }
        Ok(standard
            .or(wmm)
            .unwrap_or_else(|| Self::defaults(true, dsss_only)))
    }

    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: &[u8; 18] = bytes.try_into().map_err(|_| Error::Element)?;
        let mut params = [Params::default(); 4];
        let mut seen = 0u8;
        let mut admission_required = 0;
        for record in bytes[2..].as_chunks::<4>().0 {
            let ac = (record[0] >> 5) & 3;
            let bit = 1u8 << ac;
            let aifs = record[0] & 15;
            let min = record[1] & 15;
            let max = record[1] >> 4;
            if seen & bit != 0 || aifs < 2 || min > max {
                return Err(Error::Element);
            }
            seen |= bit;
            if record[0] & 0x10 != 0 {
                admission_required |= [0x09, 0x06, 0x30, 0xc0][usize::from(ac)];
            }
            params[usize::from(ac)] = Params {
                aifs,
                cw_min: (1u16 << min) - 1,
                cw_max: (1u16 << max) - 1,
                txop: u16::from_le_bytes([record[2], record[3]]),
            };
        }
        let [best_effort, background, video, voice] = params;
        Ok(Self {
            queues: Queues {
                best_effort,
                background,
                video,
                voice,
            },
            admission_required,
            parameter_set: Some(bytes[0] & 15),
        })
    }

    /// Apply the strictest regulatory client EDCA limits from a live RF
    /// waveform. Calling this for every fallback intersects their bounds.
    pub fn constrain(&mut self, wmm: wireless_cfg80211::regulatory::Wmm) {
        for (params, limit) in [
            &mut self.queues.voice,
            &mut self.queues.video,
            &mut self.queues.best_effort,
            &mut self.queues.background,
        ]
        .into_iter()
        .zip(wmm.client)
        {
            params.aifs = params.aifs.max(limit.aifsn);
            params.cw_min = params.cw_min.max(limit.cw_min);
            params.cw_max = params.cw_max.max(limit.cw_max);
            params.txop = params.txop.min(limit.cot);
        }
    }

    /// Shared scheduler admission-control configuration.
    #[must_use = "apply the negotiated scheduling parameters"]
    pub const fn scheduler(self) -> wireless_mac80211::tx_scheduler::Wmm {
        wireless_mac80211::tx_scheduler::Wmm {
            admission_required: self.admission_required,
            admitted: [None; 4],
            reserved: None,
        }
    }
}

impl Params {
    fn normalized(self) -> Result<Self, Error> {
        if self.cw_min > self.cw_max || self.aifs == 0 || self.aifs > 15 {
            return Err(Error::Window);
        }
        let window = |n: u16| u16::try_from((1u32 << n.bit_width()) - 1).map_err(|_| Error::Window);
        Ok(Self {
            cw_min: window(self.cw_min)?,
            cw_max: window(self.cw_max)?,
            ..self
        })
    }
}

impl Queues {
    /// Canonicalize host windows to the precise firmware representation.
    /// # Errors
    /// Invalid AIFSN or reversed contention windows.
    pub fn normalized(self) -> Result<Self, Error> {
        Ok(Self {
            best_effort: self.best_effort.normalized()?,
            background: self.background.normalized()?,
            video: self.video.normalized()?,
            voice: self.voice.normalized()?,
        })
    }

    /// Encode every access class in firmware ACI order. All four records
    /// are present even when only one host queue's parameters changed.
    ///
    /// The reference maps noncanonical windows to the next representable
    /// window, including exponent zero for CW=0. A reversed
    /// effective window is rejected rather than sent to firmware.
    ///
    /// # Errors
    /// Invalid BSS or reversed effective contention window.
    pub fn encode(self, bss: u8) -> Result<[u8; BYTES], Error> {
        if bss >= station::BSS_COUNT {
            return Err(Error::Target);
        }
        let mut bytes = [0; BYTES];
        bytes[0] = bss;
        let canonical = self.normalized()?;
        let queues = [
            canonical.best_effort,
            canonical.background,
            canonical.video,
            canonical.voice,
        ];
        for ((record, params), aci) in bytes[4..]
            .as_chunks_mut::<12>()
            .0
            .iter_mut()
            .zip(queues)
            .zip(0_u8..)
        {
            let min = exponent(params.cw_min)?;
            let max = exponent(params.cw_max)?;
            if min > max || params.aifs == 0 || params.aifs > 15 {
                return Err(Error::Window);
            }
            let [lo, hi] = params.txop.to_le_bytes();
            *record = [0, 0, 12, 0, aci, 0x0f, min, max, lo, hi, params.aifs, 0];
        }
        Ok(bytes)
    }
}
