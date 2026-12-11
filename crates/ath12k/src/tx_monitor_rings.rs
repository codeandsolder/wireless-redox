// SPDX-License-Identifier: GPL-2.0-only
//! Original coherent TX-monitor rings for the two single-PHY Wave7 devices.
//!
//! The stock `SRING_SETUP` handlers take explicit ring and coherent pointer
//! addresses. Keep this inventory distinct from RX monitor and UMAC
//! allocations. Physical geometry must not be rounded by firmware after
//! the host has allocated and bound its cursors.

use crate::{
    dp_hw, dp_lmac, dp_service,
    htt::{self, Addresses, Direction, Interrupt, RingId, RingSetup, Route, Swaps},
    ring_claim, ring_io,
    srng::{self, DestinationIo, Geometry, SourceIo},
    srng_hw::{self, DmaRegion, Io, Msi},
    transport::BootIdentity,
    tx_monitor::{self, Config, Filter},
    wmi_init,
};
use core::num::NonZeroU16;

/// Original ingress and destination descriptor size.
pub const ENTRY_BYTES: u32 = 16;
/// Four independently owned coherent pointer words.
pub const POINTER_BYTES: u32 = 16;
/// Original mapped monitor data buffer extent.
pub const BUFFER_BYTES: u16 = crate::rx_wire::RX_DMA_BYTES;

/// Physical monitor ring role, not the conditional HAL enumeration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Host supplies original mapped buffer descriptors.
    Source,
    /// Firmware/hardware returns original status windows.
    Destination,
}

impl Kind {
    const fn index(self) -> usize {
        match self {
            Self::Source => 0,
            Self::Destination => 1,
        }
    }

    /// The supported chips each have one active host-local PDEV.
    ///
    /// The HTT selector is one, irrespective of the discovered WMI PDEV
    /// number or the group-wide link identity.
    #[must_use = "use the original firmware ring selector"]
    pub const fn route(self) -> Route {
        let (id, direction) = match self {
            Self::Source => (RingId::TxMonitorHostBuffer, Direction::SoftwareToHardware),
            Self::Destination => (
                RingId::TxMonitorHostDestination,
                Direction::HardwareToSoftware,
            ),
        };
        Route {
            id,
            direction,
            pdev: 1,
        }
    }
}

/// Exact separately allocated coherent backing, without rounded extents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Memory {
    /// Full original source-ring allocation.
    pub source: DmaRegion,
    /// Full original destination-ring allocation.
    pub destination: DmaRegion,
    /// Independent four-word coherent pointer allocation.
    pub pointers: DmaRegion,
}

/// A previously allocated interrupt service group, or explicit polling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Notification {
    /// No destination MSI or interrupt moderation requested.
    Poll,
    /// The adapter will service this exact already allocated logical group.
    ///
    /// The native adapter remains responsible for attaching the monitor
    /// poll callback to the original interrupt owner before publication.
    Group(dp_service::Group),
}

/// Ring layout or allocation validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// UMAC and LMAC witnesses do not identify the same original inventory.
    WrongInventory,
    /// Ring count is not a representable power of two, or extent is inexact.
    Geometry,
    /// DMA extent or alignment validation failed.
    Hardware(srng_hw::Error),
    /// HTT ring setup encoding failed.
    Wire(htt::Error),
    /// Notification group belongs to the wrong chip.
    Interrupt,
    /// The initialized binding does not match the caller's original allocation.
    Claim(ring_claim::Error),
    /// Descriptor memory or coherent pointer words disagree with the plan.
    Allocation,
}

impl From<srng_hw::Error> for Error {
    fn from(error: srng_hw::Error) -> Self {
        Self::Hardware(error)
    }
}

impl From<htt::Error> for Error {
    fn from(error: htt::Error) -> Self {
        Self::Wire(error)
    }
}

/// Physical extent attested by the original backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Allocation {
    /// Complete original ring mapping.
    pub descriptors: DmaRegion,
    /// Remote pointer writeback word.
    pub remote: DmaRegion,
    /// Host publication pointer word.
    pub host: DmaRegion,
}

/// Exact validated ring geometry and pointer routing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ring {
    kind: Kind,
    allocation: Allocation,
    geometry: Geometry,
    setup: RingSetup,
}

impl Ring {
    /// Original ring role.
    #[must_use = "use the matching native ring direction"]
    pub const fn kind(self) -> Kind {
        self.kind
    }

    /// Exact coherent mapping extents used by the firmware and host.
    #[must_use = "bind the original descriptor and pointer mappings"]
    pub const fn allocation(self) -> Allocation {
        self.allocation
    }

    /// Exact shared SRNG cursor geometry, in hardware word units.
    #[must_use = "construct the cursor with the same geometry as HTT"]
    pub const fn geometry(self) -> Geometry {
        self.geometry
    }
}

/// Validate a physical ring count before allocating coherent backing.
///
/// # Errors
/// Counts must be powers of two, include a reserved empty slot, and fit
/// the original HTT ring-size word field.
pub fn geometry(entries: u32) -> Result<Geometry, Error> {
    if entries < 2 || !entries.is_power_of_two() {
        return Err(Error::Geometry);
    }
    htt::Geometry::new(entries, ENTRY_BYTES)?;
    Geometry::new(entries, ENTRY_BYTES).map_err(|_| Error::Geometry)
}

fn ring(
    kind: Kind,
    descriptors: DmaRegion,
    pointers: DmaRegion,
    msi: Option<Msi>,
    interrupt: Interrupt,
) -> Result<Ring, Error> {
    let entries = descriptors.bytes() / ENTRY_BYTES;
    if !descriptors.bytes().is_multiple_of(ENTRY_BYTES) {
        return Err(Error::Geometry);
    }
    let cursor = geometry(entries)?;
    if !descriptors.address().is_multiple_of(8) {
        return Err(srng_hw::Error::Address.into());
    }
    let offset = if kind == Kind::Source { 0 } else { 8 };
    let head = pointers.slice(offset, 4)?;
    let tail = pointers.slice(offset + 4, 4)?;
    let (host, remote) = if kind == Kind::Source {
        (head, tail)
    } else {
        (tail, head)
    };
    let (msi, msi_data) = msi.map_or((0, 0), |message| (message.address, message.data));
    let setup = RingSetup {
        route: kind.route(),
        geometry: htt::Geometry::new(entries, ENTRY_BYTES)?,
        addresses: Addresses {
            ring: descriptors.address(),
            head: head.address(),
            tail: tail.address(),
            msi,
            msi_data,
        },
        swaps: Swaps::default(),
        interrupt,
    };
    setup.encode()?;
    Ok(Ring {
        kind,
        allocation: Allocation {
            descriptors,
            remote,
            host,
        },
        geometry: cursor,
        setup,
    })
}

/// Complete preflight for a separate, one-PDEV TX monitor ring pair.
#[derive(Debug)]
pub struct Plan {
    init: wmi_init::Plan,
    rings: [Ring; 2],
}

impl Plan {
    /// Validate exact geometry and disjoint coherent backing.
    ///
    /// The original allocator supplies all additional DMA allocation
    /// extents (including CE, cookie pages, idle links and full LMAC
    /// allocations) that are not already represented by these witnesses.
    ///
    /// # Errors
    /// Mismatched original inventory, overlap, invalid geometry or routing.
    pub fn new(
        hardware: &dp_hw::Initialized,
        lmac: &dp_lmac::Initialized,
        memory: Memory,
        notification: Notification,
        additional_live: &[DmaRegion],
    ) -> Result<Self, Error> {
        if hardware.init() != lmac.init()
            || hardware.cmem() != lmac.cmem()
            || hardware.read_pointers() != lmac.read_pointers()
        {
            return Err(Error::WrongInventory);
        }
        if memory.pointers.bytes() != POINTER_BYTES {
            return Err(Error::Geometry);
        }
        if !memory.pointers.address().is_multiple_of(4) {
            return Err(srng_hw::Error::Address.into());
        }
        let regions = [memory.source, memory.destination, memory.pointers];
        for (index, region) in regions.iter().enumerate() {
            if regions[..index].iter().any(|other| region.overlaps(*other))
                || region.overlaps(hardware.read_pointers())
                || region.overlaps(lmac.write_pointers())
                || hardware
                    .regions()
                    .iter()
                    .any(|other| region.overlaps(*other))
                || lmac
                    .rings()
                    .iter()
                    .any(|other| region.overlaps(other.memory))
                || additional_live.iter().any(|other| region.overlaps(*other))
            {
                return Err(srng_hw::Error::Overlap.into());
            }
        }
        let (msi, interrupt) = match notification {
            Notification::Poll => (None, Interrupt::default()),
            Notification::Group(group) => {
                if group.chip() != hardware.init().chip() {
                    return Err(Error::Interrupt);
                }
                (
                    hardware.msi(group.index()),
                    Interrupt {
                        batch_entries: 1,
                        timer_us: 256,
                        ..Interrupt::default()
                    },
                )
            }
        };
        Ok(Self {
            init: *hardware.init(),
            rings: [
                ring(
                    Kind::Source,
                    memory.source,
                    memory.pointers,
                    None,
                    Interrupt::default(),
                )?,
                ring(
                    Kind::Destination,
                    memory.destination,
                    memory.pointers,
                    msi,
                    interrupt,
                )?,
            ],
        })
    }

    /// Planned immutable layout for the original allocator and backend.
    #[must_use = "bind the exact same allocations after initialization"]
    pub const fn ring(&self, kind: Kind) -> Ring {
        self.rings[kind.index()]
    }

    /// Zero every original descriptor and pointer extent before exposure.
    ///
    /// # Errors
    /// An actual adapter failure; no initialized witness escapes. The
    /// original allocation owner still retains all of its mappings.
    pub fn initialize<I: Io>(self, io: &mut I) -> Result<Workers, I::Error> {
        for ring in &self.rings {
            io.zero_dma(ring.allocation.descriptors)?;
            io.zero_dma(ring.allocation.remote)?;
            io.zero_dma(ring.allocation.host)?;
        }
        io.publish_dma()?;
        Ok(Workers {
            claims: ring_claim::Claims::new(self.init.boot()),
            plan: self,
        })
    }
}

/// A failure before a native worker was bound to its original ring.
#[derive(Debug, Eq, PartialEq)]
pub enum BindError<E> {
    /// Boot, allocation or duplicate ownership check failed.
    Inventory(Error),
    /// Exact original descriptor backend validation failed.
    Backend(ring_io::Error<E>),
}

/// Native source cursor over the original checked descriptor/pointer backend.
pub type SourceCursor<M, P> = srng::Source<ring_io::Source<M, P>>;
/// Native destination cursor over the original checked descriptor/pointer backend.
pub type DestinationCursor<M, P> = srng::Destination<ring_io::Destination<M, P>>;

/// Exclusive initialized ring inventory, retained by the physical device.
#[derive(Debug)]
pub struct Workers {
    plan: Plan,
    claims: ring_claim::Claims<2>,
}

impl Workers {
    /// Exact initialized layout for a candidate backend binding.
    #[must_use = "use the original initialized region and pointer words"]
    pub const fn ring(&self, kind: Kind) -> Ring {
        self.plan.ring(kind)
    }

    fn check(&self, boot: BootIdentity, kind: Kind, allocation: Allocation) -> Result<Ring, Error> {
        let ring = self.ring(kind);
        self.claims
            .check(
                boot,
                kind.index(),
                ring.allocation.descriptors,
                allocation.descriptors,
            )
            .map_err(Error::Claim)?;
        if allocation != ring.allocation {
            return Err(Error::Allocation);
        }
        Ok(ring)
    }

    /// Bind the original source cursor over the exact prepared DMA mapping.
    ///
    /// # Errors
    /// Rejected boot, allocation, duplicate or backend extent. The input
    /// retains both original resource owners on every rejected binding.
    pub fn bind_source<M: ring_io::Words, P: SourceIo>(
        &mut self,
        boot: BootIdentity,
        allocation: Allocation,
        input: &mut Option<(M, P)>,
    ) -> Result<SourceCursor<M, P>, BindError<M::Error>> {
        let ring = self
            .check(boot, Kind::Source, allocation)
            .map_err(BindError::Inventory)?;
        let backend = ring_io::Source::new(ring.geometry, input).map_err(BindError::Backend)?;
        if let Err(error) = self.claims.claim(
            boot,
            Kind::Source.index(),
            ring.allocation.descriptors,
            allocation.descriptors,
        ) {
            *input = Some(backend.into_parts());
            return Err(BindError::Inventory(Error::Claim(error)));
        }
        Ok(srng::Source::new(ring.geometry, backend))
    }

    /// Bind the original destination cursor over the exact prepared mapping.
    ///
    /// # Errors
    /// Rejected boot, allocation, duplicate or backend extent. The input
    /// retains both original resource owners on every rejected binding.
    pub fn bind_destination<M: ring_io::Words, P: DestinationIo>(
        &mut self,
        boot: BootIdentity,
        allocation: Allocation,
        input: &mut Option<(M, P)>,
    ) -> Result<DestinationCursor<M, P>, BindError<M::Error>> {
        let ring = self
            .check(boot, Kind::Destination, allocation)
            .map_err(BindError::Inventory)?;
        let backend =
            ring_io::Destination::new(ring.geometry, input).map_err(BindError::Backend)?;
        if let Err(error) = self.claims.claim(
            boot,
            Kind::Destination.index(),
            ring.allocation.descriptors,
            allocation.descriptors,
        ) {
            *input = Some(backend.into_parts());
            return Err(BindError::Inventory(Error::Claim(error)));
        }
        Ok(srng::Destination::new(ring.geometry, backend))
    }

    /// Both original exclusive workers must exist before preparing HTT.
    ///
    /// This does not prove that the workers still retain their allocations;
    /// the device owner must keep both alive through the physical fence.
    #[must_use = "publish only the complete original inventory"]
    pub fn ready(&self) -> Option<Ready<'_>> {
        self.claims.complete().then_some(Ready { plan: &self.plan })
    }
}

/// Borrowed complete initialized and exclusively bound inventory.
///
/// The transport must compare the exact original WMI plan and sequence
/// source then destination setup through its CE publication transaction.
/// This witness describes commands, not publication or firmware acceptance.
#[derive(Debug)]
pub struct Ready<'a> {
    plan: &'a Plan,
}

impl Ready<'_> {
    /// Original radio startup resource plan for transport admission.
    #[must_use = "compare against the acknowledged WMI radio plan"]
    pub const fn init(&self) -> &wmi_init::Plan {
        &self.plan.init
    }

    /// Exact ring setup payload, using only the original allocation.
    ///
    /// # Errors
    /// HTT wire validation failure.
    pub fn setup(&self, kind: Kind) -> Result<[u8; 52], htt::Error> {
        self.plan.ring(kind).setup.encode()
    }

    /// Exact metadata-only filter of the original destination route.
    ///
    /// # Errors
    /// HTT filter validation failure.
    pub fn filter(
        &self,
        selection: Filter,
    ) -> Result<[u8; tx_monitor::CONFIG_BYTES], tx_monitor::Error> {
        Config {
            route: self.plan.ring(Kind::Destination).setup.route,
            buffer_bytes: NonZeroU16::new(BUFFER_BYTES).ok_or(tx_monitor::Error::Buffer)?,
            filter: selection,
        }
        .encode()
    }
}
