// SPDX-License-Identifier: GPL-2.0-only
//! Shared original PPE owner fixture for DMA and HTC/CE ownership tests.

use super::quiescence;
use core::{
    fmt::Debug,
    num::{NonZeroU16, NonZeroU32, NonZeroU64},
};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};
use wireless_ath12k::{
    cookie::{ConversionPage, Directory},
    cookie_pool::{Layout, Slot},
    ppe_direct_switch::{
        AstPeer, AstSelection, Backend, Error, InitialIndices, OperationError, Owner, Port,
        PortSlot, RefillEntry, Ring, Rings, TxBinding, TxBuffer, TxPool, TxRecord, VP_COUNT,
    },
    srng_hw::DmaRegion,
    transport::{BootIdentity, VifTarget},
    wbm::Terminal,
};

#[path = "routing.rs"]
mod routing_fixture;

pub const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
pub const EDMA: BootIdentity = BootIdentity {
    device: NonZeroU64::MAX,
    generation: NonZeroU64::MIN,
};
pub const OLD: BootIdentity = BootIdentity {
    generation: NonZeroU64::MAX,
    ..BOOT
};

/// Convert the real operation result into a test diagnostic.
///
/// # Errors
/// The original error, formatted for the test runner.
pub fn check<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}
/// Construct one checked fixture DMA mapping.
///
/// # Errors
/// Unrepresentable address or extent.
pub fn region(address: u64, bytes: u32) -> Result<DmaRegion, String> {
    check(DmaRegion::new(address, bytes))
}
/// Construct disjoint WLAN and EDMA ring views for the original node.
///
/// # Errors
/// Invalid ring geometry or overlapping DMA extents.
pub fn rings() -> Result<Rings, String> {
    let reo = region(0x1000, 256)?;
    let tcl = region(0x2000, 128)?;
    check(Rings::new(
        check(Ring::shared(reo, reo, 8))?,
        check(Ring::shared(tcl, tcl, 4))?,
        check(Ring::release(region(0x3000, 128)?, 4))?,
        check(Ring::edma(region(0x4000, 128)?, 8))?,
        check(Ring::edma(region(0x5000, 64)?, 4))?,
        check(Ring::edma_aux(region(0x6000, 128)?, 4))?,
        check(Ring::edma_aux(region(0x6400, 256)?, 8))?,
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Register,
    Space(usize),
    AllocateBuffer(u16, NonZeroU16),
    Stage(usize, RefillEntry),
    Publish(usize),
    Start(u32, u32),
    Recover(NonZeroU64),
    Restart(NonZeroU64),
    Allocate(VifTarget),
    Install(Port, u32),
    Disable(Port),
    Drain(Port),
    Ast(
        Port,
        Option<wireless_ath12k::ppe_direct_switch::local_port::AstOverride>,
    ),
    Release(Port),
    Exchange,
    Poll,
    Stop,
    Fence,
    ReleaseAll,
    Drop,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    Register,
    Space,
    Stage,
    Publish,
    Start,
    Recover,
    Restart,
    Allocate,
    Install,
    Disable,
    Drain,
    Ast,
    Release,
    Exchange,
    Poll,
    Stop,
    Fence,
    ReleaseAll,
}
#[derive(Debug)]
pub struct Trace {
    pub events: Vec<Step>,
    pub fault: Option<Fault>,
    pub indices: InitialIndices,
    pub next: u8,
    pub shortage: bool,
    pub refill_limit: usize,
    pub allocation_limit: usize,
    pub allocated: usize,
    pub allocation_error: Option<usize>,
    pub terminals: VecDeque<Terminal>,
    pub nonterminals: usize,
    pub rx_completions: VecDeque<[u8; 16]>,
    pub drained: bool,
    pub ast_authorized: Option<AstPeer>,
    pub fenced: bool,
}
impl Default for Trace {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            fault: None,
            indices: InitialIndices {
                tcl_head: 2,
                reo_tail: 4,
            },
            next: 128,
            shortage: false,
            refill_limit: usize::MAX,
            allocation_limit: usize::MAX,
            allocated: 0,
            allocation_error: None,
            terminals: VecDeque::new(),
            nonterminals: 0,
            rx_completions: VecDeque::new(),
            drained: false,
            ast_authorized: None,
            fenced: false,
        }
    }
}
#[derive(Debug)]
pub struct Fake {
    pub rings: Rings,
    pub binding: TxBinding,
    pub trace: Rc<RefCell<Trace>>,
}
impl Fake {
    fn act(&self, step: Step, fault: Fault) -> Result<(), Fault> {
        let mut trace = self.trace.borrow_mut();
        trace.events.push(step);
        if trace.fault == Some(fault) {
            Err(fault)
        } else {
            Ok(())
        }
    }
}
impl Drop for Fake {
    fn drop(&mut self) {
        self.trace.borrow_mut().events.push(Step::Drop);
    }
}
impl Backend for Fake {
    type Error = Fault;
    type Context<'a> = ();
    fn boot(&self) -> BootIdentity {
        BOOT
    }
    fn edma_boot(&self) -> BootIdentity {
        EDMA
    }
    fn rings(&self) -> Option<&Rings> {
        Some(&self.rings)
    }
    fn tx_binding(&self) -> TxBinding {
        self.binding
    }
    fn register(&mut self) -> Result<InitialIndices, Fault> {
        self.act(Step::Register, Fault::Register)?;
        Ok(self.trace.borrow().indices)
    }
    fn refill_space(&mut self, maximum: usize) -> Result<usize, Fault> {
        self.act(Step::Space(maximum), Fault::Space)?;
        Ok(maximum.min(self.trace.borrow().refill_limit))
    }
    fn stage_refill(&mut self, offset: usize, entry: RefillEntry) -> Result<(), Fault> {
        self.act(Step::Stage(offset, entry), Fault::Stage)
    }
    fn publish_refill(&mut self, count: usize) -> Result<(), Fault> {
        self.act(Step::Publish(count), Fault::Publish)
    }
    fn start(&mut self, (): &mut (), tcl_head: u32, reo_tail: u32) -> Result<(), Fault> {
        self.act(Step::Start(tcl_head, reo_tail), Fault::Start)
    }
    fn allocate_port(&mut self, (): &mut (), vif: VifTarget) -> Result<Option<u8>, Fault> {
        self.act(Step::Allocate(vif), Fault::Allocate)?;
        let mut trace = self.trace.borrow_mut();
        if trace.shortage {
            return Ok(None);
        }
        let next = trace.next;
        trace.next = next.wrapping_add(1);
        Ok(Some(next))
    }
    fn install_port(
        &mut self,
        (): &mut (),
        port: wireless_ath12k::ppe_direct_switch::peer_route::RoutePort<'_>,
        word: u32,
    ) -> Result<(), Fault> {
        self.act(Step::Install(port.port(), word), Fault::Install)
    }
    fn disable_port(
        &mut self,
        (): &mut (),
        port: wireless_ath12k::ppe_direct_switch::peer_route::RoutePort<'_>,
    ) -> Result<(), Fault> {
        self.act(Step::Disable(port.port()), Fault::Disable)
    }
    fn port_drained(&mut self, (): &mut (), port: Port) -> Result<bool, Fault> {
        self.act(Step::Drain(port), Fault::Drain)?;
        Ok(self.trace.borrow().drained)
    }
    fn apply_ast(
        &mut self,
        (): &mut (),
        port: Port,
        selection: AstSelection,
    ) -> Result<bool, Fault> {
        let authorized = self.trace.borrow().ast_authorized;
        let (value, applied) = match selection {
            AstSelection::Clear => (None, true),
            AstSelection::Peer(peer) if Some(peer) == authorized => {
                (Some(peer.value().map_err(|_| Fault::Ast)?), true)
            }
            AstSelection::Peer(_) => (None, false),
        };
        assert!(self.trace.borrow().drained);
        self.act(Step::Ast(port, value), Fault::Ast)?;
        Ok(applied)
    }
    fn release_port(&mut self, (): &mut (), port: Port) -> Result<(), Fault> {
        self.act(Step::Release(port), Fault::Release)
    }
    fn exchange(&mut self, (): &mut ()) -> Result<(), Fault> {
        self.act(Step::Exchange, Fault::Exchange)
    }
    fn next_tx_record(&mut self, (): &mut ()) -> Result<TxRecord, Fault> {
        self.act(Step::Poll, Fault::Poll)?;
        let mut trace = self.trace.borrow_mut();
        if trace.nonterminals != 0 {
            trace.nonterminals -= 1;
            return Ok(TxRecord::Nonterminal);
        }
        Ok(trace
            .terminals
            .pop_front()
            .map_or(TxRecord::Empty, TxRecord::Terminal))
    }
    fn next_rx_completion(&mut self) -> Result<Option<[u8; 16]>, Fault> {
        self.act(Step::Poll, Fault::Poll)?;
        Ok(self.trace.borrow_mut().rx_completions.pop_front())
    }
    fn stop(
        &mut self,
        (): &mut (),
        _ports: wireless_ath12k::ppe_direct_switch::peer_route::ClosingPorts<'_>,
    ) -> Result<(), Fault> {
        self.act(Step::Stop, Fault::Stop)
    }
    fn fenced(&mut self, (): &mut ()) -> Result<bool, Fault> {
        self.act(Step::Fence, Fault::Fence)?;
        Ok(self.trace.borrow().fenced)
    }
    fn release_all(&mut self, (): &mut ()) -> Result<(), Fault> {
        assert!(self.trace.borrow().fenced);
        self.act(Step::ReleaseAll, Fault::ReleaseAll)
    }
}
impl wireless_ath12k::ppe_direct_switch::RecoveryBackend for Fake {
    fn recover(
        &mut self,
        (): &mut (),
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<InitialIndices, Fault> {
        self.act(Step::Recover(permit.serial()), Fault::Recover)?;
        Ok(self.trace.borrow().indices)
    }
    fn restart(
        &mut self,
        (): &mut (),
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<(), Fault> {
        self.act(Step::Restart(permit.serial()), Fault::Restart)
    }
}
impl wireless_ath12k::ppe_direct_switch::RefillBackend<&'static str> for Fake {
    fn allocate_tx(
        &mut self,
        offset: u16,
        length: NonZeroU16,
    ) -> Result<Option<TxBuffer<&'static str>>, Fault> {
        let mut trace = self.trace.borrow_mut();
        trace.events.push(Step::AllocateBuffer(offset, length));
        if trace.allocation_error == Some(trace.allocated) {
            return Err(Fault::Allocate);
        }
        if trace.allocated == trace.allocation_limit {
            return Ok(None);
        }
        let address = 0x7000 + (trace.allocated as u64) * 0x1000;
        trace.allocated += 1;
        let mut packet = buffer(address, "allocated").map_err(|_| Fault::Allocate)?;
        packet.offset = u32::from(offset);
        packet.length = length;
        Ok(Some(packet))
    }
}

pub type Packet = &'static str;
pub type TxSlots = Vec<Slot<TxBuffer<Packet>>>;
pub type PortSlots = Vec<PortSlot>;
pub type TestOwner = Owner<Fake, Packet, TxSlots, PortSlots>;
pub type Fixture = (TestOwner, Rc<RefCell<Trace>>);

/// Construct the dedicated original TX conversion range.
///
/// # Errors
/// Invalid conversion layout.
pub fn binding() -> Result<TxBinding, String> {
    Ok(TxBinding {
        layout: check(Layout::new(7, NonZeroU16::MIN, NonZeroU16::MIN))?,
        index: 0,
    })
}

/// Create the original empty dedicated TX pool for the fixture group.
///
/// # Errors
/// Invalid group, cookie layout or storage.
pub fn pool(binding: TxBinding) -> Result<TxPool<Packet, TxSlots>, String> {
    let mut storage = Some(
        (0..binding.layout.slots_per_pool())
            .map(|_| Slot::vacant())
            .collect::<Vec<_>>(),
    );
    check(TxPool::new(
        &check(quiescence::inventory(&[BOOT, PARTNER]))?,
        BOOT,
        EDMA,
        binding,
        &mut storage,
    ))
}

/// Allocate all vacant local VP slots.
#[must_use = "retain the complete original VP storage"]
pub fn ports() -> PortSlots {
    (0..VP_COUNT).map(|_| PortSlot::vacant()).collect()
}

/// Construct a complete private owner and its observable backend.
///
/// # Errors
/// Invalid original mapping, cookie range or VP storage.
///
/// # Panics
/// If a foreign boot is accepted or the original inputs are not transferred.
pub fn fixture(instance: NonZeroU64) -> Result<Fixture, String> {
    let trace = Rc::new(RefCell::new(Trace::default()));
    let binding = binding()?;
    let mut backend = Some(Fake {
        rings: rings()?,
        binding,
        trace: trace.clone(),
    });
    let mut tx = Some(pool(binding)?);
    let mut ports = Some(ports());
    assert_eq!(
        Owner::new(OLD, instance, &mut backend, &mut tx, &mut ports).err(),
        Some(Error::Identity)
    );
    let owner = check(Owner::new(
        BOOT,
        instance,
        &mut backend,
        &mut tx,
        &mut ports,
    ))?;
    assert!(backend.is_none() && tx.is_none() && ports.is_none());
    Ok((owner, trace))
}

/// Register and start the original fixture owner.
///
/// # Errors
/// Invalid group or backend registration/activation failure.
pub fn activate(owner: &mut TestOwner) -> Result<(), OperationError<Fault>> {
    let group = rx_group(BOOT, 0x20000).map_err(|_| OperationError::Local(Error::Geometry))?;
    owner.register(&group)?;
    owner.start(&mut ())
}

/// Create one original packet owner with the checked common DMA window.
///
/// # Errors
/// Invalid address, extent or packet length.
pub fn buffer(address: u64, packet: Packet) -> Result<TxBuffer<Packet>, String> {
    let mapped = region(address, 512)?;
    Ok(TxBuffer {
        region: mapped,
        ppe_region: mapped,
        offset: 130,
        length: NonZeroU16::new(382).ok_or("length")?,
        owner: packet,
    })
}

pub type RxGroup = wireless_ath12k::rx_route::Group<Directory<[ConversionPage; 1]>>;

pub const PARTNER: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN.saturating_add(1),
    generation: NonZeroU64::MIN,
};

/// Build the original sparse WLAN conversion inventory for both radios.
///
/// # Errors
/// Invalid mapping extent, conversion layout or group inventory.
pub fn rx_group(local: BootIdentity, partner_base: u64) -> Result<RxGroup, String> {
    use wireless_ath12k::rx_route::Device;
    let stride = NonZeroU32::new(8).ok_or("stride")?;
    let a = check(ConversionPage::new(
        20,
        NonZeroU64::new(0x10000).ok_or("base")?,
        stride,
    ))?;
    let b = check(ConversionPage::new(
        21,
        NonZeroU64::new(partner_base).ok_or("base")?,
        stride,
    ))?;
    check(routing_fixture::group(
        [
            Device {
                id: 0,
                directory: check(Directory::new(local, [a]))?,
            },
            Device {
                id: 1,
                directory: check(Directory::new(PARTNER, [b]))?,
            },
        ],
        [None; wireless_ath12k::rx_route::LINKS],
    ))
}
