// SPDX-License-Identifier: GPL-2.0-only
//! Immutable Wave 7 TCL bank profiles for native AP and station data.
//!
//! The physical bank is shared by every descriptor referencing it, including
//! packets already consumed by TCL but not retired by WBM. Program all
//! AP/STA framing profiles once after firmware INIT, before NAPI starts;
//! never recycle or modify a bank within the same boot.

use crate::{
    peer::{self, LinkId, Registry, Resolved},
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
    /// Missing, stale, unassociated or foreign peer mapping.
    Peer,
    /// Station BSS requires actual firmware hardware AST metadata.
    MissingAst,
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
    pub fn qualify(self, route: Route, packet: Packet) -> Result<Qualified, Error> {
        let config = route.config;
        let target = config.target();
        if target.radio != self.radio {
            return Err(Error::Foreign);
        }
        if target.vdev >= self.vdevs || packet.tid > 15 {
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
            route,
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
                search: route.search,
            },
            mode,
        })
    }

    /// Qualify a dynamic SAWF queue using an original host allocation.
    /// The actual descriptor selector is distinct from the original shared
    /// classified TID; the allocation owner qualified their relationship.
    ///
    /// # Errors
    /// Foreign route/association, mismatched original TID or invalid bank.
    pub fn qualify_dynamic(
        self,
        route: Route,
        packet: Packet,
        selection: crate::sawf::dynamic_owner::Selection,
    ) -> Result<Qualified, Error> {
        if selection.route() != (route.peer.boot, route.link(), route.revision)
            || selection.tid().get() != packet.tid
        {
            return Err(Error::Foreign);
        }
        let mut qualified = self.qualify(route, packet)?;
        let queue = selection.host_queue();
        let class = u16::try_from(selection.class().wire()).map_err(|_| Error::Geometry)?;
        qualified.policy.metadata = 0x1002 | class << 3;
        qualified.policy.classification.tid = queue % 8;
        qualified.policy.classification.flow = Some(crate::tcl::FlowOverride {
            pair: queue >> 4,
            udp: queue & 8 != 0,
        });
        Ok(qualified)
    }
}

/// Live original peer and committed VDEV evidence for baseline single-link
/// data.
///
/// The station bank uses its associated BSS AST, not the firmware
/// link-peer number. AP banks use destination-address lookup; the selected
/// remote or local self peer still owns upper admission and retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    config: TxConfig,
    peer: Resolved,
    revision: u64,
    search: Search,
}

impl Route {
    /// Capture the exact live route from the existing group peer registry.
    /// Caller supplies the selected upper peer's link incarnation, never
    /// a numeric AST index. Multilink and per-peer multicast overrides
    /// are separate policies and are not enabled by this baseline path.
    ///
    /// # Errors
    /// Wrong VDEV/BSS, stale or transitional link, unsupported topology,
    /// or missing hardware AST metadata for a station.
    pub fn capture(registry: &Registry<'_>, config: TxConfig, link: LinkId) -> Result<Self, Error> {
        let peer = registry.live_link(link).map_err(|_| Error::Peer)?;
        let revision = registry.tx_revision(link).map_err(|_| Error::Peer)?;
        if peer.spec.vif != config.target() || peer.mld.is_some() {
            return Err(Error::Foreign);
        }
        let associated = registry.associated(link).map_err(|_| Error::Peer)?;
        let search = match config.kind() {
            Kind::Station
                if associated
                    && peer.spec.address == config.bssid()
                    && peer.spec.address != config.address() =>
            {
                let ast = peer.peer.hardware.ok_or(Error::MissingAst)?;
                Search {
                    index: u32::from(ast.hardware_peer),
                    hash: ast.ast_hash.to_le_bytes()[0] & 15,
                    override_lookup: false,
                }
            }
            Kind::Ap if peer.spec.address == config.address() || associated => Search::default(),
            Kind::Station | Kind::Ap => return Err(Error::Peer),
            _ => return Err(Error::Profile),
        };
        Ok(Self {
            config,
            peer,
            revision,
            search,
        })
    }

    /// Revalidate the original evidence under group/transport serialization
    /// at the actual descriptor publication. The caller must retain both
    /// locks until the hardware doorbell and upper accounting commit.
    ///
    /// # Errors
    /// Any VDEV, peer, hardware mapping or control-operation change.
    pub fn validate(self, registry: &peer::Registry<'_>, actual: TxConfig) -> Result<(), Error> {
        if actual != self.config || Self::capture(registry, actual, self.peer.link)? != self {
            return Err(Error::Foreign);
        }
        Ok(())
    }

    /// The original committed VDEV for transport revalidation.
    #[must_use = "compare against the committed VDEV at publication"]
    pub const fn config(self) -> TxConfig {
        self.config
    }

    /// The original live link identity for terminal accounting.
    #[must_use = "retain through WBM completion or original fenced abort"]
    pub const fn link(self) -> LinkId {
        self.peer.link
    }
}

/// Actual per-packet TX metadata selected by the native MAC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Packet {
    /// Qualified traffic identifier (including non-QoS selector).
    pub tid: u8,
    /// Requested checksum offloads on an original non-raw packet.
    pub checksums: Checksums,
    /// Explicit raw encryption selector; absent for normal offloaded frames.
    pub raw_encryption: Option<Encryption>,
}

/// Original bank and VDEV evidence, retained through DMA preparation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Qualified {
    route: Route,
    policy: Policy,
    mode: ExtensionMode,
}

impl Qualified {
    /// Actual original committed firmware VDEV.
    #[must_use = "revalidate the exact VDEV incarnation before the doorbell"]
    pub const fn config(self) -> TxConfig {
        self.route.config
    }

    /// Original peer route, to revalidate under group and ingress locks.
    #[must_use = "hold the original route through physical publication"]
    pub const fn route(self) -> Route {
        self.route
    }

    /// Original target, not a recycled firmware index.
    #[must_use = "retain through physical retirement"]
    pub const fn target(self) -> VifTarget {
        self.route.config.target()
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
