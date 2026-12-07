// SPDX-License-Identifier: GPL-2.0-only
//! Immutable Wave 7 TCL bank profiles for native AP and station data.
//!
//! The physical bank is shared by every descriptor referencing it, including
//! packets already consumed by TCL but not retired by WBM. Program all
//! AP/STA framing profiles once after firmware INIT, before NAPI starts;
//! never recycle or modify a bank within the same boot.

use crate::{
    srng_hw::{Register, Space},
    tcl::{Checksums, Classification, Encapsulation, Encryption, ExtensionMode, Search},
    transport::{BootIdentity, Radio, VifTarget},
    tx_packet::Policy,
    vdev::TxConfig,
    wmi_init,
    wmi_vdev::{DataFormat, Kind},
};

/// First TCL software bank register in the common UMAC aperture.
pub const BASE: u32 = 0x00a4_408c;
/// AP and STA each have raw, native Wi-Fi and Ethernet framing.
pub const COUNT: u8 = 6;
const MASK: u32 = (1 << 23) - 1;

/// A bank programming or packet qualification failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E = core::convert::Infallible> {
    /// Device register access failed.
    Io(E),
    /// Bank readback did not match the programmed fields.
    Readback,
    /// Firmware pdev or VDEV geometry cannot be represented.
    Geometry,
    /// This configuration is not from the original radio boot.
    Foreign,
    /// No native AP/STA data profile for this role or packet format.
    Profile,
}

/// Fixed-register access on the exact original device.
pub trait Io {
    /// Original register access error.
    type Error;
    /// Original physical epoch of this MMIO mapping.
    fn boot(&self) -> BootIdentity;
    /// Write one bank register.
    ///
    /// # Errors
    /// The original mapping rejects access.
    fn write(&mut self, register: Register, value: u32) -> Result<(), Self::Error>;
    /// Read back the programmed bank (also orders posted writes).
    ///
    /// # Errors
    /// The original mapping rejects access.
    fn read(&mut self, register: Register) -> Result<u32, Self::Error>;
}

const fn word(index: u8) -> u32 {
    let station = index >= 3;
    let format = index % 3;
    // Raw without per-packet crypto is explicitly OPEN. Protected raw
    // packets carry the exact cipher in an extension override.
    let encryption = if format == 0 {
        Encryption::Open as u32
    } else {
        0
    };
    (format as u32) << 1
        | encryption << 3
        | if station {
            (1 << 9) | (1 << 11)
        } else {
            1 << 10
        }
        | (1 << 14)
}

/// Boot-scoped witness for every physically programmed data profile.
/// No public constructor: a partial or failed programming pass cannot
/// mint qualified data descriptors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Table {
    radio: Radio,
    vdevs: u32,
}

impl Table {
    /// Program the complete immutable profile inventory once before data
    /// admission. Both target chips use the 48-bank common TCL profile.
    ///
    /// # Errors
    /// Invalid or foreign mapping, failed MMIO, or mismatched readback.
    pub fn initialize<I: Io>(plan: &wmi_init::Plan, io: &mut I) -> Result<Self, Error<I::Error>> {
        let pdev = u32::from(plan.radio().pdev());
        let vdevs = plan.resources().vdevs();
        if plan.boot() != io.boot() {
            return Err(Error::Foreign);
        }
        if pdev > 3 || vdevs == 0 || vdevs > 256 {
            return Err(Error::Geometry);
        }
        for index in 0..COUNT {
            let register = Register {
                space: Space::Device,
                offset: BASE + u32::from(index) * 4,
            };
            let value = word(index);
            io.write(register, value).map_err(Error::Io)?;
            if io.read(register).map_err(Error::Io)? & MASK != value {
                return Err(Error::Readback);
            }
        }
        Ok(Self {
            radio: Radio {
                boot: plan.boot(),
                firmware_pdev: pdev,
            },
            vdevs,
        })
    }

    /// The original radio that owns these immutable profiles.
    #[must_use = "compare the exact original radio before accepting a descriptor"]
    pub const fn radio(self) -> Radio {
        self.radio
    }

    /// Qualify a descriptor using committed VDEV configuration and exact
    /// per-packet metadata. Firmware-specific encapsulation exceptions are
    /// separate producers, not arbitrary overrides of a data VDEV's bank.
    ///
    /// # Errors
    /// Foreign VDEV, unsupported role, invalid TID/search fields, or raw
    /// packet requesting a non-raw checksum offload.
    pub fn qualify(self, config: TxConfig, packet: Packet) -> Result<Qualified, Error> {
        let target = config.target();
        if target.radio != self.radio {
            return Err(Error::Foreign);
        }
        if target.vdev >= self.vdevs
            || packet.tid > 15
            || packet.search.index >= 1 << 20
            || packet.search.hash > 15
        {
            return Err(Error::Geometry);
        }
        let bank = match config.kind() {
            Kind::Ap => 0,
            Kind::Station => 3,
            _ => return Err(Error::Profile),
        } + config.format() as u8;
        let mode = match (config.format(), packet.raw_encryption) {
            (DataFormat::Raw, Some(encryption)) if packet.checksums == Checksums::default() => {
                if encryption == Encryption::Open {
                    ExtensionMode::InheritBank
                } else {
                    ExtensionMode::Override {
                        encapsulation: Encapsulation::Raw,
                        encryption,
                    }
                }
            }
            (DataFormat::NativeWifi | DataFormat::Ethernet, None) => ExtensionMode::InheritBank,
            _ => return Err(Error::Profile),
        };
        let vdev = u8::try_from(target.vdev).map_err(|_| Error::Geometry)?;
        let pdev = u16::try_from(self.radio.firmware_pdev).map_err(|_| Error::Geometry)?;
        Ok(Qualified {
            config,
            policy: Policy {
                bank,
                metadata: 1 | (u16::from(vdev) << 3) | (pdev << 11),
                checksums: packet.checksums,
                to_firmware: false,
                classification: Classification {
                    tid: packet.tid,
                    overwrite_tid: true,
                    // Both target profiles have one local pdev (index zero).
                    // The firmware pdev selector is independent metadata.
                    pmac: 0,
                    vdev,
                    ..Classification::default()
                },
                search: packet.search,
            },
            mode,
        })
    }
}

/// Actual per-packet TX metadata selected by the native MAC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Packet {
    /// Qualified traffic identifier (including non-QoS selector).
    pub tid: u8,
    /// Requested checksum offloads on an original non-raw packet.
    pub checksums: Checksums,
    /// Exact AST search fields from the original peer binding.
    pub search: Search,
    /// Explicit raw encryption selector; absent for normal offloaded frames.
    pub raw_encryption: Option<Encryption>,
}

/// Original bank and VDEV evidence, retained through DMA preparation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Qualified {
    config: TxConfig,
    policy: Policy,
    mode: ExtensionMode,
}

impl Qualified {
    /// Actual original committed firmware VDEV.
    #[must_use = "revalidate the exact VDEV incarnation before the doorbell"]
    pub const fn config(self) -> TxConfig {
        self.config
    }

    /// Original target, not a recycled firmware index.
    #[must_use = "retain through physical retirement"]
    pub const fn target(self) -> VifTarget {
        self.config.target()
    }

    /// Complete TCL descriptor policy from this bank inventory.
    #[must_use = "use the actual immutable bank and metadata"]
    pub const fn policy(self) -> Policy {
        self.policy
    }

    /// Actual extension policy. Raw crypto cannot accidentally inherit the
    /// open bank; normal offload packets cannot override encapsulation.
    #[must_use = "apply the qualified original extension policy"]
    pub const fn mode(self) -> ExtensionMode {
        self.mode
    }
}
