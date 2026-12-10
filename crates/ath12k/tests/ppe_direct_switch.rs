// SPDX-License-Identifier: GPL-2.0-only

use core::{
    fmt::Debug,
    num::{NonZeroU16, NonZeroU32, NonZeroU64},
};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};
use wireless_ath12k::{
    cookie::{ConversionPage, Directory},
    cookie_pool::{self, Layout, Slot},
    ppe_direct_switch::{
        Backend, Error, InitialIndices, LendError, OperationError, Owner, Phase, Port, PortSlot,
        PpeToTcl, Profile, ReoToPpe, Ring, Rings, RouteMode, RouteRequest, TxBinding, TxBuffer,
        TxPool, VP_COUNT,
    },
    srng_hw::DmaRegion,
    transport::{BootIdentity, Radio, VifTarget},
    wbm::{Completion, Terminal},
    wmi_peer::Target,
};

#[path = "support/quiescence.rs"]
mod quiescence;

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const OLD: BootIdentity = BootIdentity {
    generation: NonZeroU64::MAX,
    ..BOOT
};
const VIF: VifTarget = VifTarget {
    radio: Radio {
        boot: BOOT,
        firmware_pdev: 2,
    },
    vdev: 9,
    incarnation: NonZeroU64::MIN,
};
const PROFILE: Profile = Profile {
    selector_low: 2,
    selector_high: 45,
    flags: 5,
    search: true,
};

fn check<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}
fn region(address: u64, bytes: u32) -> Result<DmaRegion, String> {
    check(DmaRegion::new(address, bytes))
}
fn rings() -> Result<Rings, String> {
    let reo = region(0x1000, 40)?;
    let tcl = region(0x2000, 24)?;
    check(Rings::new(
        check(Ring::shared(reo, reo, 5))?,
        check(Ring::shared(tcl, tcl, 3))?,
        check(Ring::release(region(0x3000, 128)?, 4))?,
    ))
}

#[test]
fn pinned_hal_descriptors_and_dma_window_boundaries() -> Result<(), String> {
    // HAL_REO_TO_PPE_RING_INFO0: max pool, three flags, 0x7f offset, 0x1234 bytes.
    let reo = ReoToPpe {
        address: 0x1234_5678,
        length: 0x1234,
        offset: 0x7f,
        pool: 31,
        flags: 7,
    };
    let raw = [0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x7f, 0xff];
    assert_eq!(check(reo.encode())?, raw);
    assert_eq!(check(ReoToPpe::decode(&raw))?, reo);
    assert_eq!(
        check(reo.data(region(0x1234_5678, 0x12b3)?))?,
        region(0x1234_56f7, 0x1234)?
    );
    assert!(reo.data(region(0x1234_5678, 0x12b2)?).is_err());
    assert!(reo.data(region(0x1234_5679, 0x12b3)?).is_err());
    assert_eq!(ReoToPpe { pool: 32, ..reo }.encode(), Err(Error::Wire));
    assert_eq!(ReoToPpe { flags: 8, ..reo }.encode(), Err(Error::Wire));
    // HAL_TCL_ENTRANCE_FROM_PPE: 14-bit length, L4/L3 checksums,
    // port, QDISC, multicast, continuation, valid toggle; reserved byte zero.
    let tcl = PpeToTcl {
        address: 0xffff_f000,
        length: 0x1234,
        checksums: 3,
        port: 15,
        flags: 13,
    };
    let raw = [0, 0xf0, 0xff, 0xff, 0x34, 0xd2, 0, 0xdf];
    assert_eq!(check(tcl.encode())?, raw);
    assert_eq!(check(PpeToTcl::decode(&raw))?, tcl);
    assert_eq!(
        PpeToTcl {
            length: 0x4000,
            ..tcl
        }
        .encode(),
        Err(Error::Wire)
    );
    assert_eq!(
        PpeToTcl {
            checksums: 4,
            ..tcl
        }
        .encode(),
        Err(Error::Wire)
    );
    assert_eq!(PpeToTcl { port: 16, ..tcl }.encode(), Err(Error::Wire));
    assert_eq!(PpeToTcl { flags: 16, ..tcl }.encode(), Err(Error::Wire));
    assert!(tcl.data(region(0xffff_f000, 0x2000)?).is_err());
    assert!(tcl.data(region(0xffff_f000, 0x1000)?).is_err());
    let last = PpeToTcl {
        length: 0x1000,
        ..tcl
    };
    assert_eq!(
        check(last.data(region(0xffff_f000, 0x1000)?))?,
        region(0xffff_f000, 0x1000)?
    );
    assert!(
        PpeToTcl { length: 0, ..last }
            .data(region(0xffff_f000, 0x1000)?)
            .is_err()
    );
    for length in 0..8 {
        assert_eq!(ReoToPpe::decode(&raw[..length]), Err(Error::Wire));
        assert_eq!(PpeToTcl::decode(&raw[..length]), Err(Error::Wire));
    }
    for bit in 0..8 {
        let mut malformed = raw;
        malformed[6] = 1 << bit;
        assert_eq!(PpeToTcl::decode(&malformed), Err(Error::Wire));
    }
    Ok(())
}

#[test]
fn ring_registration_requires_disjoint_exact_dma_views_and_checked_indices() -> Result<(), String> {
    let exact = region(0xffff_fff0, 16)?;
    assert!(Ring::shared(exact, exact, 2).is_ok());
    let crossing = region(0xffff_fff8, 16)?;
    assert_eq!(Ring::shared(crossing, crossing, 2), Err(Error::Geometry));
    assert_eq!(
        Ring::shared(exact, region(0x1000, 16)?, 2),
        Err(Error::Geometry)
    );
    assert_eq!(Ring::shared(exact, exact, 3), Err(Error::Geometry));
    let unaligned = region(0x1004, 16)?;
    assert_eq!(Ring::shared(unaligned, unaligned, 2), Err(Error::Geometry));
    let rings = rings()?;
    assert_eq!(
        Rings::new(rings.reo(), rings.reo(), rings.wbm()),
        Err(Error::Geometry)
    );
    assert_eq!(
        Rings::new(rings.wbm(), rings.tcl(), rings.reo()),
        Err(Error::Geometry)
    );
    for (ring, count, stride) in [
        (rings.reo(), 5, 2),
        (rings.tcl(), 3, 2),
        (rings.wbm(), 4, 8),
    ] {
        for index in 0..count {
            let words = u32::from(index) * stride;
            assert_eq!(check(ring.words(index))?, words);
            assert_eq!(check(ring.index(words))?, index);
            for offset in 1..stride {
                assert_eq!(ring.index(words + offset), Err(Error::Geometry));
            }
        }
        assert_eq!(ring.words(count), Err(Error::Geometry));
        assert_eq!(ring.index(u32::from(count) * stride), Err(Error::Geometry));
        assert_eq!(ring.index(u32::MAX), Err(Error::Geometry));
        assert_eq!(check(ring.words(0))?, 0);
    }
    Ok(())
}

#[test]
fn stock_vp_and_peer_route_command_golden_words() -> Result<(), String> {
    assert_eq!(check(PROFILE.word(VIF, 0x92, Some(3)))?, 0x2b09_b692);
    assert_eq!(PROFILE.word(VIF, 0x92, Some(8)), Err(Error::Wire));
    assert_eq!(PROFILE.word(VIF, 0x92, None), Err(Error::Wire));
    assert_eq!(
        Profile {
            selector_low: 4,
            ..PROFILE
        }
        .word(VIF, 0x92, Some(3)),
        Err(Error::Wire)
    );
    assert_eq!(
        Profile {
            selector_high: 64,
            ..PROFILE
        }
        .word(VIF, 0x92, Some(3)),
        Err(Error::Wire)
    );
    assert_eq!(
        Profile {
            flags: 8,
            ..PROFILE
        }
        .word(VIF, 0x92, Some(3)),
        Err(Error::Wire)
    );
    let target = Target {
        vif: VIF,
        address: [2, 0x11, 0x22, 0x33, 0x44, 0x55],
    };
    let request = RouteRequest {
        target,
        mode: RouteMode::EnabledWithFlowTag,
        service_code: 0x1234,
        priority_valid: true,
        source_info: 0x4567,
    };
    // Golden command/TLV from peer_ppe_ds_param_send_tlv, stock wifi_3_0.ko.
    let raw = [
        0x1f, 0x60, 0, 0, 0x1c, 0, 0xea, 3, 2, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0, 2, 0, 0, 0,
        0x34, 0x12, 0, 0, 1, 0, 0, 0, 0x67, 0x45, 0, 0, 9, 0, 0, 0,
    ];
    assert_eq!(check(request.encode())?, raw);
    for (mode, number) in [
        (RouteMode::Ordinary, 0),
        (RouteMode::EnabledWithoutFlowTag, 1),
    ] {
        let mut expected = raw;
        expected[16] = number;
        assert_eq!(check(RouteRequest { mode, ..request }.encode())?, expected);
    }
    for address in [[0; 6], [1, 0, 0, 0, 0, 0]] {
        assert_eq!(
            RouteRequest {
                target: Target { address, ..target },
                ..request
            }
            .encode(),
            Err(Error::Wire)
        );
    }
    assert_eq!(
        RouteRequest {
            target: Target {
                vif: VifTarget { vdev: 256, ..VIF },
                ..target
            },
            ..request
        }
        .encode(),
        Err(Error::Wire)
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Register,
    Start(u32, u32),
    Allocate(VifTarget),
    Install(Port, u32),
    Disable(Port),
    Drain(Port),
    Release(Port),
    Poll,
    Stop,
    Fence,
    ReleaseAll,
    Drop,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Register,
    Start,
    Allocate,
    Install,
    Disable,
    Drain,
    Release,
    Poll,
    Stop,
    Fence,
    ReleaseAll,
}
#[derive(Debug)]
struct Trace {
    events: Vec<Step>,
    fault: Option<Fault>,
    indices: InitialIndices,
    next: u8,
    shortage: bool,
    terminals: VecDeque<Terminal>,
    drained: bool,
    fenced: bool,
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
            terminals: VecDeque::new(),
            drained: false,
            fenced: false,
        }
    }
}
#[derive(Debug)]
struct Fake {
    rings: Rings,
    binding: TxBinding,
    trace: Rc<RefCell<Trace>>,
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
    fn boot(&self) -> BootIdentity {
        BOOT
    }
    fn rings(&self) -> Rings {
        self.rings
    }
    fn tx_binding(&self) -> TxBinding {
        self.binding
    }
    fn register(&mut self) -> Result<InitialIndices, Fault> {
        self.act(Step::Register, Fault::Register)?;
        Ok(self.trace.borrow().indices)
    }
    fn start(&mut self, tcl_head: u32, reo_tail: u32) -> Result<(), Fault> {
        self.act(Step::Start(tcl_head, reo_tail), Fault::Start)
    }
    fn allocate_port(&mut self, vif: VifTarget) -> Result<Option<u8>, Fault> {
        self.act(Step::Allocate(vif), Fault::Allocate)?;
        let mut trace = self.trace.borrow_mut();
        if trace.shortage {
            return Ok(None);
        }
        let next = trace.next;
        trace.next = next.wrapping_add(1);
        Ok(Some(next))
    }
    fn install_port(&mut self, port: Port, word: u32) -> Result<(), Fault> {
        self.act(Step::Install(port, word), Fault::Install)
    }
    fn disable_port(&mut self, port: Port) -> Result<(), Fault> {
        self.act(Step::Disable(port), Fault::Disable)
    }
    fn port_drained(&mut self, port: Port) -> Result<bool, Fault> {
        self.act(Step::Drain(port), Fault::Drain)?;
        Ok(self.trace.borrow().drained)
    }
    fn release_port(&mut self, port: Port) -> Result<(), Fault> {
        self.act(Step::Release(port), Fault::Release)
    }
    fn next_terminal(&mut self) -> Result<Option<Terminal>, Fault> {
        self.act(Step::Poll, Fault::Poll)?;
        Ok(self.trace.borrow_mut().terminals.pop_front())
    }
    fn stop(&mut self) -> Result<(), Fault> {
        self.act(Step::Stop, Fault::Stop)
    }
    fn fenced(&mut self) -> Result<bool, Fault> {
        self.act(Step::Fence, Fault::Fence)?;
        Ok(self.trace.borrow().fenced)
    }
    fn release_all(&mut self) -> Result<(), Fault> {
        assert!(self.trace.borrow().fenced);
        self.act(Step::ReleaseAll, Fault::ReleaseAll)
    }
}
type Packet = &'static str;
type TxSlots = Vec<Slot<TxBuffer<Packet>>>;
type PortSlots = Vec<PortSlot>;
type TestOwner = Owner<Fake, Packet, TxSlots, PortSlots>;
type Fixture = (TestOwner, Rc<RefCell<Trace>>);

fn binding() -> Result<TxBinding, String> {
    Ok(TxBinding {
        layout: check(Layout::new(7, NonZeroU16::MIN, NonZeroU16::MIN))?,
        index: 0,
    })
}

fn pool(binding: TxBinding) -> Result<TxPool<Packet, TxSlots>, String> {
    let mut storage = Some(
        (0..binding.layout.slots_per_pool())
            .map(|_| Slot::vacant())
            .collect::<Vec<_>>(),
    );
    check(TxPool::new(BOOT, binding, &mut storage))
}

fn ports() -> PortSlots {
    (0..VP_COUNT).map(|_| PortSlot::vacant()).collect()
}

fn fixture(instance: NonZeroU64) -> Result<Fixture, String> {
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

#[test]
fn allocation_exhaustion_detach_and_stale_vp_reuse() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(owner.start())?;
    assert_eq!(trace.borrow().events, [Step::Register, Step::Start(4, 8)]);
    let mut search_ports = Vec::new();
    for index in 0..8 {
        let port = check(owner.attach(VIF, PROFILE))?;
        assert_eq!(port.index(), index);
        assert_eq!(port.search(), Some(index));
        search_ports.push(port);
    }
    let count = trace.borrow().events.len();
    assert_eq!(
        owner.attach(VIF, PROFILE),
        Err(OperationError::Local(Error::Full))
    );
    assert_eq!(trace.borrow().events.len(), count);
    let no_search = Profile {
        search: false,
        flags: 0,
        ..PROFILE
    };
    trace.borrow_mut().shortage = true;
    assert_eq!(
        owner.attach(VIF, no_search),
        Err(OperationError::Local(Error::Full))
    );
    assert_eq!(owner.phase(), Phase::Running);
    trace.borrow_mut().shortage = false;
    for index in 8..32 {
        assert_eq!(check(owner.attach(VIF, no_search))?.index(), index);
    }
    assert_eq!(
        owner.attach(VIF, no_search),
        Err(OperationError::Local(Error::Full))
    );
    let old = search_ports[3];
    check(owner.detach(old))?;
    assert!(!owner.available(old));
    assert!(!check(owner.poll_detach(old))?);
    assert_eq!(
        owner.attach(VIF, PROFILE),
        Err(OperationError::Local(Error::Full))
    );
    trace.borrow_mut().drained = true;
    assert!(check(owner.poll_detach(old))?);
    assert_eq!(trace.borrow().events.last(), Some(&Step::Release(old)));
    trace.borrow_mut().next = old.ppe_vp(); // hardware reuses both identities
    let fresh = check(owner.attach(VIF, PROFILE))?;
    assert_eq!(
        (fresh.index(), fresh.search(), fresh.ppe_vp()),
        (old.index(), old.search(), old.ppe_vp())
    );
    assert_ne!(fresh, old);
    assert!(!owner.available(old));
    assert!(owner.available(fresh));
    assert_eq!(
        owner.detach(old),
        Err(OperationError::Local(Error::Identity))
    );
    let mut owner = Some(owner);
    assert_eq!(
        Owner::retire(&mut owner).err(),
        Some(OperationError::Local(Error::Phase))
    );
    let current = owner.as_mut().ok_or("lost owner")?;
    check(current.stop())?;
    assert!(!current.available(fresh));
    assert!(!check(current.poll_fence())?);
    assert_eq!(
        Owner::retire(&mut owner).err(),
        Some(OperationError::Local(Error::Phase))
    );
    trace.borrow_mut().fenced = true;
    assert!(check(owner.as_mut().ok_or("lost owner")?.poll_fence())?);
    drop(check(Owner::retire(&mut owner))?);
    assert_eq!(trace.borrow().events.last(), Some(&Step::Drop));
    assert!(owner.is_none());
    Ok(())
}

#[test]
fn partial_start_and_ambiguous_control_failures_retain_resources_until_fence() -> Result<(), String>
{
    for fault in [
        Fault::Register,
        Fault::Start,
        Fault::Allocate,
        Fault::Install,
        Fault::Disable,
        Fault::Drain,
        Fault::Release,
        Fault::Poll,
        Fault::Stop,
        Fault::Fence,
    ] {
        let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
        trace.borrow_mut().fault = Some(fault);
        let outcome = match fault {
            Fault::Register | Fault::Start => owner.start(),
            Fault::Allocate | Fault::Install => {
                check(owner.start())?;
                owner.attach(VIF, PROFILE).map(|_| ())
            }
            Fault::Disable | Fault::Drain | Fault::Release => {
                check(owner.start())?;
                let port = check(owner.attach(VIF, PROFILE))?;
                if fault == Fault::Disable {
                    owner.detach(port)
                } else {
                    check(owner.detach(port))?;
                    trace.borrow_mut().drained = true;
                    owner.poll_detach(port).map(|_| ())
                }
            }
            Fault::Poll => {
                check(owner.start())?;
                owner.poll_tx().map(|_| ())
            }
            Fault::ReleaseAll => return Err("retirement fault belongs to the fenced case".into()),
            Fault::Stop | Fault::Fence => {
                check(owner.start())?;
                if fault == Fault::Stop {
                    owner.stop()
                } else {
                    check(owner.stop())?;
                    owner.poll_fence().map(|_| ())
                }
            }
        };
        assert_eq!(outcome, Err(OperationError::Backend(fault)));
        assert_eq!(owner.phase(), Phase::Faulted);
        assert_eq!(
            owner.attach(VIF, PROFILE),
            Err(OperationError::Local(Error::Phase))
        );
        let mut owner = Some(owner);
        assert_eq!(
            Owner::retire(&mut owner).err(),
            Some(OperationError::Local(Error::Phase))
        );
        assert!(!trace.borrow().events.contains(&Step::Drop));
        trace.borrow_mut().fault = None;
        let current = owner.as_mut().ok_or("lost uncertain DMA owner")?;
        check(current.stop())?;
        assert!(!check(current.poll_fence())?);
        trace.borrow_mut().fenced = true;
        assert!(check(current.poll_fence())?);
        drop(check(Owner::retire(&mut owner))?);
        assert_eq!(trace.borrow().events.last(), Some(&Step::Drop));
    }
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    trace.borrow_mut().indices.tcl_head = 3;
    assert_eq!(owner.start(), Err(OperationError::Local(Error::Geometry)));
    assert_eq!(owner.phase(), Phase::Faulted);
    assert_eq!(trace.borrow().events, [Step::Register]);
    check(owner.stop())?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence())?);
    drop(check(Owner::retire(&mut Some(owner)))?);
    assert_eq!(trace.borrow().events.last(), Some(&Step::Drop));
    let (owner, trace) = fixture(NonZeroU64::MIN)?;
    drop(owner);
    assert_eq!(trace.borrow().events, [Step::Drop]);
    Ok(())
}

#[test]
fn tx_mapping_completion_and_dual_fence_use_existing_cookie_pool() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(owner.start())?;
    let port = check(owner.attach(VIF, PROFILE))?;
    let capacity = owner.tx_free();
    let mapped = region(0x7000, 512)?;
    let buffer = |packet| TxBuffer {
        port,
        region: mapped,
        ppe_region: mapped,
        owner: packet,
    };
    let invalid = TxBuffer {
        ppe_region: region(0x8000, 512)?,
        ..buffer("fallback")
    };
    let rejected = rejection(owner.lend_tx(port, invalid))?;
    assert_eq!(rejected.reason, cookie_pool::Error::InvalidGeometry);
    assert_eq!(rejected.owner.owner, "fallback");
    let lent = check(owner.lend_tx(port, buffer("completed")))?;
    assert_eq!(lent.address, 0x7000);
    let cookie = lent.identity.cookie;
    let page = check(ConversionPage::new(7, NonZeroU64::MIN, NonZeroU32::MIN))?;
    let directory = check(Directory::new(BOOT, [page]))?;
    let mut wire = [0; 32];
    wire[4..8].copy_from_slice(&(cookie.raw() << 12).to_le_bytes());
    wire[8] = 2; // REO is not a TX terminal source
    assert!(check(directory.terminal(BOOT, check(Completion::parse(&wire))?))?.is_none());
    assert_eq!(owner.tx_free(), capacity - 1);
    wire[8] = 0;
    check(owner.detach(port))?;
    trace.borrow_mut().drained = true;
    assert!(!check(owner.poll_detach(port))?);
    let terminal = check(directory.terminal(BOOT, check(Completion::parse(&wire))?))?
        .ok_or("missing terminal")?;
    trace.borrow_mut().terminals.push_back(terminal);
    let completion = check(owner.poll_tx())?.ok_or("missing completion")?;
    // The WBM entry has been consumed and the slot returned, but the
    // original host cleanup is still in flight.
    assert_eq!(owner.tx_free(), capacity);
    assert!(!check(owner.poll_detach(port))?);
    let mut cleaned = Some(completion.finish(|packet| {
        assert_eq!(packet.owner.owner, "completed");
    }));
    assert!(!check(owner.poll_detach(port))?);
    check(owner.finish_tx(&mut cleaned))?;
    assert!(cleaned.is_none());
    assert!(check(owner.poll_tx())?.is_none());
    let stale = rejection(owner.lend_tx(port, buffer("ordinary")))?;
    assert_eq!(stale.owner.owner, "ordinary");
    trace.borrow_mut().drained = true;
    assert!(check(owner.poll_detach(port))?);
    let reopened = check(owner.attach(VIF, PROFILE))?;
    let pending = TxBuffer {
        port: reopened,
        ..buffer("pending")
    };
    check(owner.lend_tx(reopened, pending))?;
    check(owner.stop())?;
    let wlan = check(quiescence::fenced(BOOT))?;
    let proof = wlan.quiesced().ok_or("missing WLAN proof")?;
    assert_eq!(
        owner.drain_tx(proof, |_| {}),
        Err(cookie_pool::Error::Inactive)
    );
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence())?);
    let old = check(quiescence::fenced(OLD))?;
    assert_eq!(
        owner.drain_tx(old.quiesced().ok_or("missing old proof")?, |_| {}),
        Err(cookie_pool::Error::WrongBoot)
    );
    let mut owner = Some(owner);
    assert_eq!(
        Owner::retire(&mut owner).err(),
        Some(OperationError::Local(Error::Phase))
    );
    assert!(!trace.borrow().events.contains(&Step::Drop));
    let current = owner.as_mut().ok_or("retained owner")?;
    let mut drained = Vec::new();
    check(current.drain_tx(proof, |packet| drained.push(packet.owner)))?;
    assert_eq!(drained, ["pending"]);
    assert_eq!(current.tx_free(), capacity);
    let retired = check(Owner::retire(&mut owner))?;
    let mut backend = Some(retired.backend);
    let mut tx = Some(retired.tx);
    let mut ports = Some(retired.ports);
    assert_eq!(
        Owner::new(
            BOOT,
            NonZeroU64::MIN.saturating_add(1),
            &mut backend,
            &mut tx,
            &mut ports
        )
        .err(),
        Some(Error::Storage)
    );
    assert!(backend.is_some() && tx.is_some() && ports.is_some());
    assert_instance_reuse(port)
}

fn assert_instance_reuse(port: Port) -> Result<(), String> {
    let (mut next, next_trace) = fixture(NonZeroU64::MIN.saturating_add(1))?;
    check(next.start())?;
    let replacement = check(next.attach(VIF, PROFILE))?;
    assert_eq!(replacement.index(), port.index());
    assert_eq!(replacement.ppe_vp(), port.ppe_vp());
    assert_ne!(replacement, port);
    assert!(!next.available(port));
    check(next.stop())?;
    next_trace.borrow_mut().fenced = true;
    assert!(check(next.poll_fence())?);
    Ok(())
}

fn rejection<T: Debug>(
    result: Result<wireless_ath12k::ppe_direct_switch::Lent, LendError<T>>,
) -> Result<cookie_pool::ReserveError<TxBuffer<T>>, String> {
    match result {
        Err(LendError::Rejected(rejection)) => Ok(rejection),
        other => Err(format!("expected ordinary rejection, got {other:?}")),
    }
}

#[test]
fn rejects_foreign_conversion_range_without_taking_original_resources() -> Result<(), String> {
    let trace = Rc::new(RefCell::new(Trace::default()));
    let expected = binding()?;
    let foreign = TxBinding {
        layout: check(Layout::new(8, NonZeroU16::MIN, NonZeroU16::MIN))?,
        index: 0,
    };
    let mut backend = Some(Fake {
        rings: rings()?,
        binding: expected,
        trace,
    });
    let mut tx = Some(pool(foreign)?);
    let mut ports = Some(ports());
    assert_eq!(
        Owner::new(BOOT, NonZeroU64::MIN, &mut backend, &mut tx, &mut ports).err(),
        Some(Error::Identity)
    );
    assert!(backend.is_some() && tx.is_some() && ports.is_some());
    tx = Some(pool(expected)?);
    let mut too_short = Some(vec![PortSlot::vacant()]);
    assert_eq!(
        Owner::new(BOOT, NonZeroU64::MIN, &mut backend, &mut tx, &mut too_short).err(),
        Some(Error::Storage)
    );
    assert!(backend.is_some() && tx.is_some() && too_short.is_some());
    drop(check(Owner::new(
        BOOT,
        NonZeroU64::MIN,
        &mut backend,
        &mut tx,
        &mut ports,
    ))?);
    Ok(())
}

#[test]
fn inconsistent_terminal_closes_admission_and_preserves_outstanding_owner() -> Result<(), String> {
    for internal_error in [true, false] {
        let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
        check(owner.start())?;
        let port = check(owner.attach(VIF, PROFILE))?;
        let mapped = region(0x7000, 512)?;
        let capacity = owner.tx_free();
        let lent = check(owner.lend_tx(
            port,
            TxBuffer {
                port,
                region: mapped,
                ppe_region: mapped,
                owner: "retained",
            },
        ))?;
        let page = check(ConversionPage::new(7, NonZeroU64::MIN, NonZeroU32::MIN))?;
        let directory = check(Directory::new(BOOT, [page]))?;
        let cookie = if internal_error {
            lent.identity.cookie
        } else {
            check(wireless_ath12k::cookie::Cookie::new(7, 1))?
        };
        let mut wire = [0; 32];
        wire[4..8].copy_from_slice(&(cookie.raw() << 12).to_le_bytes());
        if internal_error {
            wire[11] = 0x80;
        }
        let terminal = check(directory.terminal(BOOT, check(Completion::parse(&wire))?))?
            .ok_or("missing terminal")?;
        trace.borrow_mut().terminals.push_back(terminal);
        assert!(matches!(
            owner.poll_tx(),
            Err(OperationError::Completion(error))
            if error == if internal_error {
                cookie_pool::Error::OwnerUnavailable
            } else {
                cookie_pool::Error::NotPublished
            }
        ));
        assert_eq!(owner.phase(), Phase::Faulted);
        assert!(!owner.available(port));
        assert_eq!(owner.tx_free(), capacity - 1);
        check(owner.stop())?;
        trace.borrow_mut().fenced = true;
        assert!(check(owner.poll_fence())?);
        let mut owner = Some(owner);
        assert_eq!(
            Owner::retire(&mut owner).err(),
            Some(OperationError::Local(Error::Phase))
        );
        assert!(!trace.borrow().events.contains(&Step::Drop));
        let wlan = check(quiescence::fenced(BOOT))?;
        let mut drained = Vec::new();
        check(owner.as_mut().ok_or("lost owner")?.drain_tx(
            wlan.quiesced().ok_or("missing proof")?,
            |packet| {
                drained.push(packet.owner);
            },
        ))?;
        assert_eq!(drained, ["retained"]);
        drop(check(Owner::retire(&mut owner))?);
        assert_eq!(trace.borrow().events.last(), Some(&Step::Drop));
    }
    Ok(())
}

#[test]
fn clean_stop_reuses_original_pool_without_resetting_allocation_serials() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(owner.start())?;
    let port = check(owner.attach(VIF, PROFILE))?;
    let mapped = region(0x7000, 512)?;
    let first = check(owner.lend_tx(
        port,
        TxBuffer {
            port,
            region: mapped,
            ppe_region: mapped,
            owner: "first",
        },
    ))?;
    let page = check(ConversionPage::new(7, NonZeroU64::MIN, NonZeroU32::MIN))?;
    let directory = check(Directory::new(BOOT, [page]))?;
    let mut wire = [0; 32];
    wire[4..8].copy_from_slice(&(first.identity.cookie.raw() << 12).to_le_bytes());
    trace.borrow_mut().terminals.push_back(
        check(directory.terminal(BOOT, check(Completion::parse(&wire))?))?
            .ok_or("missing terminal")?,
    );
    let completion = check(owner.poll_tx())?.ok_or("missing first")?;
    let mut cleaned = Some(completion.finish(|packet| {
        assert_eq!(packet.owner.owner, "first");
    }));
    check(owner.finish_tx(&mut cleaned))?;
    check(owner.stop())?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence())?);
    let retired = check(Owner::retire(&mut Some(owner)))?;
    let mut backend = Some(retired.backend);
    let mut tx = Some(retired.tx);
    let mut ports = Some(retired.ports);
    let mut next = check(Owner::new(
        BOOT,
        NonZeroU64::MIN.saturating_add(1),
        &mut backend,
        &mut tx,
        &mut ports,
    ))?;
    check(next.start())?;
    let next_port = check(next.attach(VIF, PROFILE))?;
    assert!(!next.available(port));
    let second = check(next.lend_tx(
        next_port,
        TxBuffer {
            port: next_port,
            region: mapped,
            ppe_region: mapped,
            owner: "second",
        },
    ))?;
    assert!(second.identity.serial > first.identity.serial);
    assert_ne!(second.identity.cookie, first.identity.cookie);
    wire[4..8].copy_from_slice(&(second.identity.cookie.raw() << 12).to_le_bytes());
    trace.borrow_mut().terminals.push_back(
        check(directory.terminal(BOOT, check(Completion::parse(&wire))?))?
            .ok_or("missing second terminal")?,
    );
    let completion = check(next.poll_tx())?.ok_or("missing second")?;
    let mut cleaned = Some(completion.finish(|packet| {
        assert_eq!(packet.owner.owner, "second");
    }));
    check(next.finish_tx(&mut cleaned))?;
    check(next.stop())?;
    assert!(check(next.poll_fence())?);
    drop(check(Owner::retire(&mut Some(next)))?);
    Ok(())
}

#[test]
fn reset_drain_joins_unclaimed_packets_without_discarding_deferred_cleanup() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(owner.start())?;
    let port = check(owner.attach(VIF, PROFILE))?;
    let mapped = region(0x7000, 512)?;
    let first = check(owner.lend_tx(
        port,
        TxBuffer {
            port,
            region: mapped,
            ppe_region: mapped,
            owner: "completed",
        },
    ))?;
    let other = region(0x8000, 512)?;
    check(owner.lend_tx(
        port,
        TxBuffer {
            port,
            region: other,
            ppe_region: other,
            owner: "reset",
        },
    ))?;
    let page = check(ConversionPage::new(7, NonZeroU64::MIN, NonZeroU32::MIN))?;
    let directory = check(Directory::new(BOOT, [page]))?;
    let mut wire = [0; 32];
    wire[4..8].copy_from_slice(&(first.identity.cookie.raw() << 12).to_le_bytes());
    trace.borrow_mut().terminals.push_back(
        check(directory.terminal(BOOT, check(Completion::parse(&wire))?))?
            .ok_or("missing terminal")?,
    );
    let completion = check(owner.poll_tx())?.ok_or("missing completion")?;
    check(owner.stop())?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence())?);
    let reset = check(quiescence::fenced(BOOT))?;
    let mut drained = Vec::new();
    check(
        owner.drain_tx(reset.quiesced().ok_or("missing proof")?, |packet| {
            drained.push(packet.owner);
        }),
    )?;
    assert_eq!(drained, ["reset"]);
    assert!(!trace.borrow().events.contains(&Step::ReleaseAll));
    let mut owner = Some(owner);
    assert_eq!(
        Owner::retire(&mut owner).err(),
        Some(OperationError::Local(Error::Phase))
    );
    let mut cleaned = Some(completion.finish(|packet| {
        assert_eq!(packet.owner.owner, "completed");
    }));
    let (mut foreign, _) = fixture(NonZeroU64::MIN.saturating_add(1))?;
    assert_eq!(foreign.finish_tx(&mut cleaned), Err(Error::Identity));
    assert!(cleaned.is_some());
    check(owner.as_mut().ok_or("lost owner")?.finish_tx(&mut cleaned))?;
    assert!(cleaned.is_none());
    assert!(!trace.borrow().events.contains(&Step::ReleaseAll));
    trace.borrow_mut().fault = Some(Fault::ReleaseAll);
    assert_eq!(
        Owner::retire(&mut owner).err(),
        Some(OperationError::Backend(Fault::ReleaseAll))
    );
    assert_eq!(
        owner.as_ref().ok_or("lost fenced owner")?.phase(),
        Phase::Fenced
    );
    assert!(!trace.borrow().events.contains(&Step::Drop));
    trace.borrow_mut().fault = None;
    drop(check(Owner::retire(&mut owner))?);
    assert!(owner.is_none());
    assert!(
        trace
            .borrow()
            .events
            .ends_with(&[Step::ReleaseAll, Step::ReleaseAll, Step::Drop])
    );
    Ok(())
}

#[test]
fn stop_before_registration_requires_no_backend_fence_or_release() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(owner.stop())?;
    assert_eq!(owner.phase(), Phase::Closed);
    assert!(check(owner.poll_fence())?);
    assert_eq!(owner.start(), Err(OperationError::Local(Error::Phase)));
    assert!(trace.borrow().events.is_empty());
    drop(check(Owner::retire(&mut Some(owner)))?);
    assert_eq!(trace.borrow().events, [Step::Drop]);
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(owner.stop())?;
    drop(owner);
    assert_eq!(trace.borrow().events, [Step::Drop]);
    Ok(())
}
