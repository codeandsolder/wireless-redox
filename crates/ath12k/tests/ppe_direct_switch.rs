// SPDX-License-Identifier: GPL-2.0-only

use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::{cell::RefCell, rc::Rc};
use wireless_ath12k::{
    cookie::{ConversionPage, Directory},
    cookie_pool::{self, Layout},
    ppe_direct_switch::{
        AstPeer, AstProgress, AstSelection, DrainMode, Error, InitialIndices, OperationError,
        Owner, Phase, PortSlot, PpeToTcl, Profile, RefillEntry, Ring, Rings, RouteMode,
        RouteRequest, TxBinding, TxBuffer, TxPoll, VP_COUNT,
    },
    srng_hw::DmaRegion,
    transport::{BootIdentity, Radio, VifTarget},
    wbm::{Completion, Terminal},
    wmi_peer::Target,
};

#[path = "support/quiescence.rs"]
mod quiescence;

#[path = "support/umac_recovery_runner.rs"]
mod umac_recovery;

#[path = "support/ppe_owner_fixture.rs"]
pub mod ppe_owner_fixture;
use ppe_owner_fixture::{
    BOOT, EDMA, Fake, Fault, OLD, PARTNER, Packet, Step, TestOwner, Trace, activate, binding,
    buffer, check, fixture, pool, ports, region, rings, rx_group,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RingOperation {
    Write(u32, u32),
    Zero(DmaRegion),
    Seed(DmaRegion, u32),
    Publish,
}

#[derive(Default)]
struct WlanIo {
    operations: Vec<RingOperation>,
    fail_at: Option<usize>,
}

impl WlanIo {
    fn perform(&mut self, operation: RingOperation) -> Result<(), usize> {
        let index = self.operations.len();
        self.operations.push(operation);
        if self.fail_at == Some(index) {
            Err(index)
        } else {
            Ok(())
        }
    }

    fn register(&self, offset: u32) -> Option<u32> {
        self.operations
            .iter()
            .rev()
            .find_map(|operation| match operation {
                RingOperation::Write(register, value) if *register == offset => Some(*value),
                _ => None,
            })
    }
}

impl wireless_ath12k::srng_hw::Io for WlanIo {
    type Error = usize;

    fn write32(
        &mut self,
        register: wireless_ath12k::srng_hw::Register,
        value: u32,
    ) -> Result<(), usize> {
        assert_eq!(register.space, wireless_ath12k::srng_hw::Space::Device);
        self.perform(RingOperation::Write(register.offset, value))
    }

    fn read32(&mut self, _register: wireless_ath12k::srng_hw::Register) -> Result<u32, usize> {
        Err(usize::MAX)
    }

    fn zero_dma(&mut self, region: DmaRegion) -> Result<(), usize> {
        self.perform(RingOperation::Zero(region))
    }

    fn publish_dma(&mut self) -> Result<(), usize> {
        self.perform(RingOperation::Publish)
    }
}

impl wireless_ath12k::srng_hw::ExternalIo for WlanIo {
    fn seed_remote(&mut self, region: DmaRegion, offset_words: u32) -> Result<(), usize> {
        self.perform(RingOperation::Seed(region, offset_words))
    }
}

#[test]
fn original_wlan_ring_plan_preserves_external_backing_and_nonzero_indices() -> Result<(), String> {
    use wireless_ath12k::{ce_hw::Chip, ppe_direct_switch::WlanPlan};
    let rings = rings()?;
    let table = region(0x7000, 828)?;
    let initial = InitialIndices {
        tcl_head: 3,
        reo_tail: 7,
    };
    let plan = check(WlanPlan::new(Chip::Qcn6432, &rings, initial, table))?;
    let mut io = WlanIo::default();
    check(plan.initialize(&mut io))?;

    assert_ring_programming(&rings, table, &plan, &io)?;
    assert_zeroed_regions(&io, rings.wbm().region())?;
    assert_initialization_faults(&plan, &io);
    Ok(())
}

fn assert_ring_programming(
    rings: &Rings,
    table: DmaRegion,
    plan: &wireless_ath12k::ppe_direct_switch::WlanPlan<'_>,
    io: &WlanIo,
) -> Result<(), String> {
    use wireless_ath12k::{ppe_direct_switch::WlanRing, srng_hw::Direction};
    // Stock physical ring identities and the device-wide pointer table
    // are independent of the order in which the software allocates rings.
    let expected = [
        (
            WlanRing::Reo,
            10,
            Direction::Destination,
            0xa3_8938,
            0xa3_b090,
            56,
            rings.reo(),
        ),
        (
            WlanRing::Tcl,
            30,
            Direction::Source,
            0xa4_4c58,
            0xa4_6038,
            24,
            rings.tcl(),
        ),
        (
            WlanRing::Completion,
            134,
            Direction::Destination,
            0xa3_50d8,
            0xa3_70f8,
            0,
            rings.wbm(),
        ),
    ];
    for (role, id, direction, base, head, offset, ring) in expected {
        let parameters = check(plan.parameters(role))?;
        let remote = region(table.address() + 4 * u64::from(id), 4)?;
        assert_eq!((parameters.ring_id, parameters.direction), (id, direction));
        assert_eq!(
            (parameters.remote, parameters.ring),
            (remote, ring.region())
        );
        assert_eq!(
            io.register(base),
            Some(u32::try_from(ring.region().address()).map_err(|e| e.to_string())?)
        );
        assert_eq!(io.register(base + 4), Some(ring.geometry().words() << 8));
        assert_eq!(
            io.register(base + 8),
            Some(
                8 | if direction == Direction::Destination {
                    u32::from(id) << 8
                } else {
                    0
                }
            )
        );
        assert_eq!(io.register(base + 0x4c), Some(0)); // poll-only, no stale MSI
        assert_eq!(io.register(head), Some(offset));
        assert_eq!(io.register(head + 4), Some(offset));
        let remote_base = base
            + if direction == Direction::Source {
                0x1c
            } else {
                0x14
            };
        assert_eq!(
            io.register(remote_base),
            Some(u32::try_from(remote.address()).map_err(|e| e.to_string())?)
        );
        assert_eq!(io.register(remote_base + 4), Some(0));
        let enable = RingOperation::Write(
            base + 0x10,
            if direction == Direction::Source {
                0x42
            } else {
                0x40
            },
        );
        let enable_at = io
            .operations
            .iter()
            .position(|op| *op == enable)
            .ok_or("missing enable")?;
        assert_eq!(io.operations[enable_at - 1], RingOperation::Publish);
        let seed = if role == WlanRing::Completion {
            RingOperation::Zero(remote)
        } else {
            RingOperation::Seed(remote, offset)
        };
        assert_eq!(io.operations[enable_at - 2], seed);
    }
    Ok(())
}

fn assert_zeroed_regions(io: &WlanIo, completion: DmaRegion) -> Result<(), String> {
    let zeros = io
        .operations
        .iter()
        .filter_map(|op| match op {
            RingOperation::Zero(region) => Some(*region),
            _ => None,
        })
        .collect::<Vec<_>>();
    // CPU zeroes exactly the fresh WLAN-owned ring and its writeback
    // word, never an externally mapped primary descriptor page.
    assert_eq!(zeros, vec![completion, region(0x7000 + 134 * 4, 4)?]);

    Ok(())
}

fn assert_initialization_faults(
    plan: &wireless_ath12k::ppe_direct_switch::WlanPlan<'_>,
    io: &WlanIo,
) {
    // A failed operation may have reached hardware. Stop at that exact
    // prefix; no compensating pointer reset or backing reuse is inferred.
    for index in 0..io.operations.len() {
        let mut failing = WlanIo {
            fail_at: Some(index),
            ..WlanIo::default()
        };
        assert_eq!(
            plan.initialize(&mut failing),
            Err(wireless_ath12k::ppe_direct_switch::WlanInitError::Io(index))
        );
        assert_eq!(failing.operations, io.operations[..=index]);
    }
}

#[test]
fn wlan_plan_rejects_foreign_chip_and_invalid_pointer_inventory() -> Result<(), String> {
    use wireless_ath12k::{ce_hw::Chip, ppe_direct_switch::WlanPlan};
    let rings = rings()?;
    let initial = InitialIndices {
        tcl_head: 3,
        reo_tail: 7,
    };
    let table = region(0x7000, 828)?;
    assert!(matches!(
        WlanPlan::new(Chip::Ipq5332, &rings, initial, table),
        Err(Error::Identity)
    ));
    for invalid in [
        region(0x7000, 134 * 4)?,
        region(0x7001, 828)?,
        region(0x1f00, 828)?,
    ] {
        assert!(matches!(
            WlanPlan::new(Chip::Qcn6432, &rings, initial, invalid),
            Err(Error::Geometry)
        ));
    }
    for invalid in [
        InitialIndices {
            tcl_head: 4,
            ..initial
        },
        InitialIndices {
            reo_tail: 8,
            ..initial
        },
    ] {
        assert!(matches!(
            WlanPlan::new(Chip::Qcn6432, &rings, invalid, table),
            Err(Error::Geometry)
        ));
    }
    Ok(())
}

#[test]
fn pinned_full_primary_descriptors_and_dma_window_boundaries() -> Result<(), String> {
    // Independent full PPE RX primary wire fixture, based on the pinned
    // firmware masks checked by OpenWrt's test-ppe-ds-hal.py.
    let raw = [
        0x00, 0x00, 0x00, 0x10, 0x00, 0xe4, 0x55, 0x6d, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66,
        0x55, 0xcd, 0xab, 0x34, 0x12, 0x34, 0x12, 0xfe, 0xab, 0x80, 0x31, 0xef, 0xbe, 0x5a, 0xf1,
        0x21, 0x30,
    ];
    let tcl = check(PpeToTcl::parse(&raw))?;
    assert_eq!(tcl.address(), 0x1000_0000);
    assert_eq!(tcl.opaque(), 0x5566_7788_1122_3344);
    assert_eq!(tcl.source_destination(), (0xabcd, 0x1234));
    assert_eq!(tcl.service_code(), 0x155);
    assert_eq!(tcl.priority(), 11);
    assert_eq!(tcl.length(), 0x2_1234);
    assert_eq!(tcl.pool(), 63);
    assert_eq!(tcl.wifi_qos(), 0xab);
    assert_eq!(tcl.offset(), 0x180);
    assert_eq!(tcl.checksums(), 3);
    assert_eq!(tcl.port(), 15);
    assert!(tcl.valid_toggle() && tcl.continuation());
    assert_eq!(
        check(tcl.data(region(0x1000_0000, 0x2_13b4)?))?,
        region(0x1000_0180, 0x2_1234)?
    );
    assert_eq!(
        tcl.data(region(0x1000_0000, 0x2_13b3)?),
        Err(Error::Geometry)
    );
    assert_eq!(
        tcl.data(region(0x1000_0001, 0x2_13b4)?),
        Err(Error::Geometry)
    );
    for length in 0..32 {
        assert_eq!(PpeToTcl::parse(&raw[..length]), Err(Error::Wire));
    }
    for bit in [2, 128] {
        let mut malformed = raw;
        malformed[7] |= bit;
        assert_eq!(PpeToTcl::parse(&malformed), Err(Error::Wire));
    }
    let mut wide = raw;
    wide[4] = 1;
    let wide = check(PpeToTcl::parse(&wide))?;
    assert_eq!(wide.address(), 0x1_1000_0000);
    assert_eq!(
        wide.data(region(wide.address(), 0x2_13b4)?),
        Err(Error::Geometry)
    );
    let mut empty = raw;
    empty[20] = 0;
    empty[21] = 0;
    empty[22] &= !3;
    let empty = check(PpeToTcl::parse(&empty))?;
    assert_eq!(
        empty.data(region(0x1000_0000, 0x2_13b4)?),
        Err(Error::Geometry)
    );
    Ok(())
}

#[test]
fn ring_registration_requires_disjoint_exact_dma_views_and_checked_indices() -> Result<(), String> {
    let exact = region(0xffff_ffc0, 64)?;
    assert!(Ring::shared(exact, exact, 2).is_ok());
    let crossing = region(0xffff_ffe0, 64)?;
    assert_eq!(Ring::shared(crossing, crossing, 2), Err(Error::Geometry));
    assert_eq!(
        Ring::shared(exact, region(0x1000, 64)?, 2),
        Err(Error::Geometry)
    );
    let old = region(0x1000, 16)?;
    assert_eq!(Ring::shared(old, old, 2), Err(Error::Geometry));
    let non_power_of_two = region(0x1000, 96)?;
    assert_eq!(
        Ring::shared(non_power_of_two, non_power_of_two, 3),
        Err(Error::Geometry)
    );
    let unaligned = region(0x1004, 64)?;
    assert_eq!(Ring::shared(unaligned, unaligned, 2), Err(Error::Geometry));

    assert_eq!(Ring::edma(region(0x6000, 48)?, 3), Err(Error::Geometry));
    assert_eq!(Ring::edma(region(0x6008, 64)?, 4), Err(Error::Geometry));
    assert_eq!(
        Ring::edma(region(0xffff_fff0, 64)?, 4),
        Err(Error::Geometry)
    );
    assert_eq!(
        Ring::edma_aux(region(0x6008, 128)?, 4),
        Err(Error::Geometry)
    );
    assert_eq!(Ring::edma_aux(region(0x6000, 96)?, 3), Err(Error::Geometry));
    assert_eq!(
        Ring::edma_aux(region(0xffff_ffc0, 128)?, 4),
        Err(Error::Geometry)
    );
    let rings = rings()?;
    for (ring, count, stride) in [
        (rings.reo(), 8, 8),
        (rings.tcl(), 4, 8),
        (rings.wbm(), 4, 8),
        (rings.rxfill(), 8, 4),
        (rings.txcmpl(), 4, 4),
        (rings.rx_preheader(), 4, 8),
        (rings.tx_secondary(), 8, 8),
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
fn ring_inventory_rejects_role_swaps_auxiliary_count_mismatch_and_aliases() -> Result<(), String> {
    let rings = rings()?;
    let build = |reo, tcl, wbm, fill, cmpl, preheader, secondary| {
        Rings::new(reo, tcl, wbm, fill, cmpl, preheader, secondary)
    };
    let reo = rings.reo();
    let tcl = rings.tcl();
    let wbm = rings.wbm();
    let fill = rings.rxfill();
    let cmpl = rings.txcmpl();
    let pre = rings.rx_preheader();
    let sec = rings.tx_secondary();
    // Same physical stride does not make different producer classes interchangeable.
    assert_eq!(
        build(reo, wbm, tcl, fill, cmpl, pre, sec),
        Err(Error::Geometry)
    );
    assert_eq!(
        build(reo, tcl, wbm, fill, cmpl, tcl, sec),
        Err(Error::Geometry)
    );
    assert_eq!(
        build(reo, tcl, wbm, fill, cmpl, sec, pre),
        Err(Error::Geometry)
    );
    assert_eq!(
        build(reo, reo, wbm, fill, cmpl, sec, sec),
        Err(Error::Geometry)
    );
    assert_eq!(
        build(reo, tcl, wbm, fill, fill, pre, sec),
        Err(Error::Geometry)
    );
    let alias = check(Ring::edma(region(0x1000, 64)?, 4))?;
    assert_eq!(
        build(reo, tcl, wbm, fill, alias, pre, sec),
        Err(Error::Geometry)
    );
    let alias = check(Ring::edma_aux(region(0x4000, 128)?, 4))?;
    assert_eq!(
        build(reo, tcl, wbm, fill, cmpl, alias, sec),
        Err(Error::Geometry)
    );
    let alias = check(Ring::edma_aux(region(0x6000, 256)?, 8))?;
    assert_eq!(
        build(reo, tcl, wbm, fill, cmpl, pre, alias),
        Err(Error::Geometry)
    );
    // The WBM-only and EDMA-only IOVAs may be equal in independent domains.
    let same_iova = check(Ring::edma(region(0x3000, 128)?, 8))?;
    assert!(build(reo, tcl, wbm, same_iova, cmpl, pre, sec).is_ok());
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

fn vif(index: u8) -> VifTarget {
    VifTarget {
        vdev: u32::from(index),
        ..VIF
    }
}

#[test]
fn allocation_exhaustion_detach_and_stale_vp_reuse() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(activate(&mut owner))?;
    assert_eq!(trace.borrow().events, [Step::Register, Step::Start(16, 32)]);
    let mut search_ports = Vec::new();
    for index in 0..8 {
        let port = check(owner.attach(&mut (), vif(index), PROFILE))?;
        assert_eq!(port.index(), index);
        assert_eq!(port.search(), Some(index));
        search_ports.push(port);
    }
    let count = trace.borrow().events.len();
    assert_eq!(
        owner.attach(&mut (), vif(8), PROFILE),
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
        owner.attach(&mut (), vif(8), no_search),
        Err(OperationError::Local(Error::Full))
    );
    assert_eq!(owner.phase(), Phase::Running);
    trace.borrow_mut().shortage = false;
    for index in 8..32 {
        assert_eq!(
            check(owner.attach(&mut (), vif(index), no_search))?.index(),
            index
        );
    }
    assert_eq!(
        owner.attach(&mut (), vif(32), no_search),
        Err(OperationError::Local(Error::Full))
    );
    let old = search_ports[3];
    check(owner.detach(&mut (), old))?;
    assert!(!owner.available(old));
    assert!(!check(owner.poll_detach(&mut (), old))?);
    assert_eq!(
        owner.attach(&mut (), vif(32), PROFILE),
        Err(OperationError::Local(Error::Full))
    );
    trace.borrow_mut().drained = true;
    assert!(check(owner.poll_detach(&mut (), old))?);
    assert_eq!(trace.borrow().events.last(), Some(&Step::Release(old)));
    trace.borrow_mut().next = old.ppe_vp(); // hardware reuses both identities
    let fresh = check(owner.attach(&mut (), old.vif(), PROFILE))?;
    assert_eq!(
        (fresh.index(), fresh.search(), fresh.ppe_vp()),
        (old.index(), old.search(), old.ppe_vp())
    );
    assert_ne!(fresh, old);
    assert!(!owner.available(old));
    assert!(owner.available(fresh));
    assert_eq!(
        owner.detach(&mut (), old),
        Err(OperationError::Local(Error::Identity))
    );
    let mut owner = Some(owner);
    assert_eq!(
        Owner::retire(&mut owner, &mut ()).err(),
        Some(OperationError::Local(Error::Phase))
    );
    let current = owner.as_mut().ok_or("lost owner")?;
    check(current.stop(&mut ()))?;
    assert!(!current.available(fresh));
    assert!(!check(current.poll_fence(&mut ()))?);
    assert_eq!(
        Owner::retire(&mut owner, &mut ()).err(),
        Some(OperationError::Local(Error::Phase))
    );
    trace.borrow_mut().fenced = true;
    assert!(check(
        owner.as_mut().ok_or("lost owner")?.poll_fence(&mut ())
    )?);
    drop(check(Owner::retire(&mut owner, &mut ()))?);
    assert_eq!(trace.borrow().events.last(), Some(&Step::Drop));
    assert!(owner.is_none());
    Ok(())
}

mod ast_updates {
    use super::*;
    use wireless_ath12k::{
        htt::{PeerHardware, PeerMap},
        peer::{
            Generations, LinkId, LinkSlot, LinkSpec, MLD_COUNT, Registry, StationSlot, WireEvent,
        },
        platform_lifecycle::MAX_DEVICES,
        vdev::{Command, Lane, TxConfig},
        wmi_assoc::{Association, MAX_BYTES},
        wmi_peer::{self, Kind},
        wmi_vdev::{
            self, Channel, Create, DataFormat, Mbssid, Parameter, SetParam, Start, StartKind,
            Started, Streams, Subtype, Up,
        },
    };

    const HARDWARE: PeerHardware = PeerHardware {
        ast_hash: 0x912b,
        hardware_peer: 0x351,
    };

    fn with_registry(
        test: impl FnOnce(&mut Registry<'_>) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut generations = Generations::default();
        let mut stations = [StationSlot::default(); 4];
        let mut links = [LinkSlot::default(); 4];
        let mut by_link = [None; 128];
        let mut by_mld = [None; MLD_COUNT];
        let mut boots = [None; MAX_DEVICES];
        boots[0] = Some(BOOT);
        let mut registry = check(Registry::new(
            &mut generations,
            boots,
            128,
            &mut stations,
            &mut links,
            &mut by_link,
            &mut by_mld,
        ))?;
        test(&mut registry)
    }

    const fn address(target: VifTarget) -> [u8; 6] {
        [2, 1, 2, 3, 4, target.vdev.to_le_bytes()[0]]
    }

    fn publish(lane: &mut Lane, command: Command<'_>) -> Result<(), String> {
        let ticket = check(lane.prepare(command, &mut [0; 512]))?.ticket;
        check(lane.publish(ticket))
    }

    fn station_lane(target: VifTarget) -> Result<Lane, String> {
        let mut lane = Lane::new(target);
        let streams = Streams { tx: 2, rx: 2 };
        let mbssid = Mbssid {
            flags: 1,
            transmitting_vdev: 0,
        };
        publish(
            &mut lane,
            Command::Create(Create {
                target,
                kind: wmi_vdev::Kind::Station,
                subtype: Subtype::None,
                address: [2, 1, 2, 3, 5, 1],
                streams_2g: streams,
                streams_5g: streams,
                mbssid,
                stats_id: None,
                mld: None,
            }),
        )?;
        publish(
            &mut lane,
            Command::Start(Start {
                target,
                kind: StartKind::Initial {
                    ssid: b"native",
                    hidden: false,
                    pmf: true,
                    multi_link: None,
                },
                channel: Channel {
                    primary_mhz: 5180,
                    center_mhz: 5210,
                    mode: 18,
                    flags: 1 << 17,
                    max_power: 24,
                    max_reg_power: 30,
                    max_antenna_gain: 6,
                },
                beacon_interval: 100,
                dtim_period: 2,
                beacon_tx_rate: 6,
                streams,
                he_ops: 0,
                cac_duration_ms: 0,
                regdomain: 0,
                mbssid,
                punct_bitmap: u32::MAX,
            }),
        )?;
        check(lane.receive(
            BOOT,
            wmi_vdev::Event::Started(Started {
                vdev: target.vdev,
                requestor: 0,
                restart: false,
                status: 0,
                chain_mask: 3,
                smps_mode: 0,
                mac_or_pdev: 2,
                tx_streams: 2,
                rx_streams: 2,
                max_allowed_tx_power: 24,
            }),
        ))?;
        publish(
            &mut lane,
            Command::Up(Up {
                target,
                aid: 1,
                bssid: address(target),
                non_transmitting: None,
            }),
        )?;
        publish(
            &mut lane,
            Command::SetParam(SetParam {
                target,
                parameter: Parameter::TxEncap(DataFormat::Ethernet),
            }),
        )?;
        Ok(lane)
    }

    fn config(target: VifTarget) -> Result<TxConfig, String> {
        check(station_lane(target)?.tx_config())
    }

    fn reserve_peer(
        registry: &mut Registry<'_>,
        target: VifTarget,
        hardware: Option<PeerHardware>,
        associate: bool,
    ) -> Result<LinkId, String> {
        let address = address(target);
        let owner = check(registry.reserve_single(LinkSpec {
            device: 0,
            pdev: 0,
            hardware_link: 1,
            logical_link: 0,
            ieee_link: 0,
            vif: target,
            address,
        }))?;
        let link = owner.link();
        let command = check(registry.prepare_create(link, Kind::Default, &mut [0; 36]))?;
        check(registry.publication(command.ticket()))?.commit();
        check(registry.map_link(
            0,
            BOOT,
            PeerMap {
                vdev: target.vdev.to_le_bytes()[0],
                peer: u16::try_from(target.vdev).map_err(|_| "peer")?,
                address,
                hardware,
            },
        ))?;
        if associate {
            associate_peer(registry, target, link, address)?;
        }
        check(registry.activate(link))?;
        Ok(link)
    }

    fn associate_peer(
        registry: &mut Registry<'_>,
        target: VifTarget,
        link: LinkId,
        address: [u8; 6],
    ) -> Result<(), String> {
        let command = check(registry.prepare_associate(
            link,
            &Association {
                nss: 1,
                new_assoc: true,
                ..Association::default()
            },
            &mut [0; MAX_BYTES],
        ))?;
        check(registry.publication(command.ticket()))?.commit();
        check(registry.receive(
            BOOT,
            WireEvent::Wmi(wmi_peer::Event::Associated(wmi_peer::Address {
                vdev: target.vdev,
                peer: address,
            })),
        ))?;
        Ok(())
    }

    #[test]
    fn exact_peer_revision_and_port_retained_across_drain() -> Result<(), String> {
        with_registry(|registry| {
            let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
            check(activate(&mut owner))?;
            let port = check(owner.attach(&mut (), VIF, PROFILE))?;
            let link = reserve_peer(registry, VIF, Some(HARDWARE), true)?;
            let original = config(VIF)?;
            let peer = check(AstPeer::capture(registry, port, original, link))?;
            assert_eq!(peer.link(), link);
            assert!(peer.matches(registry, port, original));
            assert_eq!(
                peer.value(),
                wireless_ath12k::ppe_direct_switch::local_port::AstOverride::new(0x351, 11)
            );
            let other = check(owner.attach(&mut (), vif(8), PROFILE))?;
            assert!(!peer.matches(registry, other, original));
            assert_eq!(
                AstPeer::capture(registry, other, original, link),
                Err(Error::Identity)
            );
            let before = trace.borrow().events.len();
            assert_eq!(
                owner.begin_ast(&mut (), other, AstSelection::Peer(peer)),
                Err(OperationError::Local(Error::Identity))
            );
            assert_eq!(trace.borrow().events.len(), before);

            let first = check(owner.begin_ast(&mut (), port, AstSelection::Peer(peer)))?;
            assert!(!owner.available(port));
            assert!(owner.available(other));
            assert_eq!(owner.ast_selection(port), None);
            assert_eq!(trace.borrow().events.last(), Some(&Step::Disable(port)));
            assert_eq!(check(owner.poll_ast(&mut (), first))?, AstProgress::Pending);
            assert_eq!(trace.borrow().events.last(), Some(&Step::Drain(port)));
            assert_eq!(
                owner.begin_ast(&mut (), port, AstSelection::Clear),
                Err(OperationError::Local(Error::Phase))
            );
            assert_eq!(
                owner.poll_detach(&mut (), port),
                Err(OperationError::Local(Error::Identity))
            );
            // A new control operation invalidates the previously captured
            // revision, even if the numeric AST and peer map are unchanged.
            associate_peer(registry, VIF, link, [2, 1, 2, 3, 4, 9])?;
            assert!(!peer.matches(registry, port, original));
            trace.borrow_mut().drained = true;
            assert_eq!(
                check(owner.poll_ast(&mut (), first))?,
                AstProgress::Superseded
            );
            assert_eq!(trace.borrow().events.last(), Some(&Step::Ast(port, None)));
            assert!(!owner.available(port));
            assert_eq!(owner.ast_selection(port), None);
            let fresh = check(AstPeer::capture(registry, port, original, link))?;
            assert_ne!(fresh, peer);
            trace.borrow_mut().ast_authorized = Some(fresh);
            let second = check(owner.begin_ast(&mut (), port, AstSelection::Peer(fresh)))?;
            assert_ne!(first, second);
            let before = trace.borrow().events.len();
            assert_eq!(
                owner.poll_ast(&mut (), first),
                Err(OperationError::Local(Error::Identity))
            );
            assert_eq!(trace.borrow().events.len(), before);
            assert_eq!(
                check(owner.poll_ast(&mut (), second))?,
                AstProgress::Applied
            );
            assert_eq!(
                trace.borrow().events.last(),
                Some(&Step::Ast(port, Some(check(fresh.value())?)))
            );
            assert_eq!(owner.ast_selection(port), Some(AstSelection::Peer(fresh)));
            let third = check(owner.begin_ast(&mut (), port, AstSelection::Clear))?;
            assert_eq!(check(owner.poll_ast(&mut (), third))?, AstProgress::Applied);
            assert_eq!(owner.ast_selection(port), Some(AstSelection::Clear));

            let fourth = check(owner.begin_ast(&mut (), port, AstSelection::Peer(fresh)))?;
            check(owner.detach(&mut (), port))?;
            assert_eq!(
                owner.poll_ast(&mut (), fourth),
                Err(OperationError::Local(Error::Identity))
            );
            assert!(check(owner.poll_detach(&mut (), port))?);
            assert_eq!(trace.borrow().events.last(), Some(&Step::Release(port)));
            trace.borrow_mut().next = port.ppe_vp();
            let reused = check(owner.attach(&mut (), VIF, PROFILE))?;
            assert_ne!(reused, port);
            assert_eq!(
                owner.begin_ast(&mut (), reused, AstSelection::Peer(fresh)),
                Err(OperationError::Local(Error::Identity))
            );
            assert_eq!(owner.ast_selection(reused), Some(AstSelection::Clear));
            Ok(())
        })
    }

    #[test]
    fn committed_vdev_revision_and_bssid_qualify_ast() -> Result<(), String> {
        with_registry(|registry| {
            let (mut owner, _) = fixture(NonZeroU64::MIN)?;
            check(activate(&mut owner))?;
            let port = check(owner.attach(&mut (), VIF, PROFILE))?;
            let link = reserve_peer(registry, VIF, Some(HARDWARE), true)?;
            let mut lane = station_lane(VIF)?;
            let original = check(lane.tx_config())?;
            let fresh = check(AstPeer::capture(registry, port, original, link))?;
            // A committed VDEV revision changes independently of the peer.
            // Revalidate both before any hardware route publication.
            publish(
                &mut lane,
                Command::SetParam(SetParam {
                    target: VIF,
                    parameter: Parameter::TxEncap(DataFormat::NativeWifi),
                }),
            )?;
            let revised = check(lane.tx_config())?;
            assert_ne!(original, revised);
            assert!(!fresh.matches(registry, port, revised));
            assert_ne!(
                check(AstPeer::capture(registry, port, revised, link))?,
                fresh
            );
            // A different BSS on the same VDEV must not inherit the old AST.
            publish(&mut lane, Command::Down(VIF))?;
            publish(
                &mut lane,
                Command::Up(Up {
                    target: VIF,
                    aid: 1,
                    bssid: [2, 1, 2, 3, 4, 99],
                    non_transmitting: None,
                }),
            )?;
            let moved = check(lane.tx_config())?;
            assert_eq!(
                AstPeer::capture(registry, port, moved, link),
                Err(Error::Identity)
            );

            Ok(())
        })
    }

    #[test]
    fn unassociated_missing_ast_and_no_search_are_rejected() -> Result<(), String> {
        with_registry(|registry| {
            let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
            check(activate(&mut owner))?;
            let port = check(owner.attach(&mut (), vif(5), PROFILE))?;
            let link = reserve_peer(registry, vif(5), Some(HARDWARE), false)?;
            assert_eq!(
                AstPeer::capture(registry, port, config(vif(5))?, link),
                Err(Error::Identity)
            );
            let missing = check(owner.attach(&mut (), vif(6), PROFILE))?;
            let link = reserve_peer(registry, vif(6), None, true)?;
            assert_eq!(
                AstPeer::capture(registry, missing, config(vif(6))?, link),
                Err(Error::Missing)
            );
            let no_search = check(owner.attach(
                &mut (),
                vif(7),
                Profile {
                    search: false,
                    ..PROFILE
                },
            ))?;
            let link = reserve_peer(registry, vif(7), Some(HARDWARE), true)?;
            assert_eq!(
                AstPeer::capture(registry, no_search, config(vif(7))?, link),
                Err(Error::Identity)
            );
            let before = trace.borrow().events.len();
            assert_eq!(
                owner.begin_ast(&mut (), no_search, AstSelection::Clear),
                Err(OperationError::Local(Error::Identity))
            );
            assert_eq!(trace.borrow().events.len(), before);
            Ok(())
        })
    }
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
        Fault::Ast,
        Fault::Release,
        Fault::Exchange,
        Fault::Poll,
        Fault::Stop,
        Fault::Fence,
    ] {
        let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
        trace.borrow_mut().fault = Some(fault);
        let outcome = match fault {
            Fault::Register | Fault::Start => activate(&mut owner),
            Fault::Allocate | Fault::Install => {
                check(activate(&mut owner))?;
                owner.attach(&mut (), VIF, PROFILE).map(|_| ())
            }
            Fault::Disable | Fault::Drain | Fault::Release => {
                check(activate(&mut owner))?;
                let port = check(owner.attach(&mut (), VIF, PROFILE))?;
                if fault == Fault::Disable {
                    owner.detach(&mut (), port)
                } else {
                    check(owner.detach(&mut (), port))?;
                    trace.borrow_mut().drained = true;
                    owner.poll_detach(&mut (), port).map(|_| ())
                }
            }
            Fault::Ast => {
                check(activate(&mut owner))?;
                let port = check(owner.attach(&mut (), VIF, PROFILE))?;
                let ticket = check(owner.begin_ast(&mut (), port, AstSelection::Clear))?;
                trace.borrow_mut().drained = true;
                owner.poll_ast(&mut (), ticket).map(|_| ())
            }
            Fault::Exchange => {
                check(activate(&mut owner))?;
                owner.exchange(&mut ())
            }
            Fault::Poll => {
                check(activate(&mut owner))?;
                owner.poll_tx(&mut ()).map(|_| ())
            }
            Fault::Space
            | Fault::Stage
            | Fault::Publish
            | Fault::ReleaseAll
            | Fault::Recover
            | Fault::Restart => {
                return Err("retained recovery/retirement fault belongs to the fenced case".into());
            }
            Fault::Stop | Fault::Fence => {
                check(activate(&mut owner))?;
                if fault == Fault::Stop {
                    owner.stop(&mut ())
                } else {
                    check(owner.stop(&mut ()))?;
                    owner.poll_fence(&mut ()).map(|_| ())
                }
            }
        };
        assert_eq!(outcome, Err(OperationError::Backend(fault)));
        assert_eq!(owner.phase(), Phase::Faulted);
        assert_eq!(
            owner.attach(&mut (), VIF, PROFILE),
            Err(OperationError::Local(Error::Phase))
        );
        let mut owner = Some(owner);
        assert_eq!(
            Owner::retire(&mut owner, &mut ()).err(),
            Some(OperationError::Local(Error::Phase))
        );
        assert!(!trace.borrow().events.contains(&Step::Drop));
        trace.borrow_mut().fault = None;
        let current = owner.as_mut().ok_or("lost uncertain DMA owner")?;
        check(current.stop(&mut ()))?;
        assert!(!check(current.poll_fence(&mut ()))?);
        trace.borrow_mut().fenced = true;
        assert!(check(current.poll_fence(&mut ()))?);
        drop(check(Owner::retire(&mut owner, &mut ()))?);
        assert_eq!(trace.borrow().events.last(), Some(&Step::Drop));
    }
    Ok(())
}

#[test]
fn invalid_registration_geometry_retains_original_owner_until_fence() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    trace.borrow_mut().indices.tcl_head = 4;
    assert_eq!(
        owner.register(&rx_group(BOOT, 0x20000)?),
        Err(OperationError::Local(Error::Geometry))
    );
    assert_eq!(owner.phase(), Phase::Faulted);
    assert_eq!(trace.borrow().events, [Step::Register]);
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    assert_eq!(trace.borrow().events.last(), Some(&Step::Drop));
    let (owner, trace) = fixture(NonZeroU64::MIN)?;
    drop(owner);
    assert_eq!(trace.borrow().events, [Step::Drop]);
    Ok(())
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

fn staged(trace: &Rc<RefCell<Trace>>) -> Vec<RefillEntry> {
    trace
        .borrow()
        .events
        .iter()
        .filter_map(|step| match step {
            Step::Stage(_, entry) => Some(*entry),
            _ => None,
        })
        .collect()
}

fn terminal(entry: RefillEntry, internal_error: bool) -> Result<Terminal, String> {
    let page = check(ConversionPage::new(7, NonZeroU64::MIN, NonZeroU32::MIN))?;
    let directory = check(Directory::new(BOOT, [page]))?;
    let mut wire = [0; 32];
    wire[4..8].copy_from_slice(&(entry.identity().cookie.raw() << 12).to_le_bytes());
    if internal_error {
        wire[11] = 0x80;
    }
    check(directory.terminal(BOOT, check(Completion::parse(&wire))?))?
        .ok_or_else(|| "missing terminal".into())
}

#[test]
fn global_prefill_precedes_start_and_publishes_one_exact_batch() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    let capacity = owner.tx_free();
    let mut inputs = [
        Some(buffer(0x7000, "first")?),
        None,
        Some(buffer(0x8000, "second")?),
        Some(buffer(0x9000, "remaining")?),
    ];
    assert_eq!(
        owner.refill_tx(&mut inputs),
        Err(OperationError::Local(Error::Phase))
    );
    assert_eq!(
        owner.start(&mut ()),
        Err(OperationError::Local(Error::Phase))
    );
    check(owner.register(&rx_group(BOOT, 0x20000)?))?;
    assert_eq!(owner.phase(), Phase::Registered);
    assert_eq!(
        owner.attach(&mut (), VIF, PROFILE),
        Err(OperationError::Local(Error::Phase))
    );
    trace.borrow_mut().refill_limit = 2;
    assert_eq!(check(owner.refill_tx(&mut inputs))?, 2);
    assert!(inputs[..3].iter().all(Option::is_none));
    assert_eq!(inputs[3].as_ref().ok_or("unconsumed")?.owner, "remaining");
    assert_eq!(owner.tx_free(), capacity - 2);
    let entries = staged(&trace);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].words(), [0x7082, 382 << 16, 7 << 9, 0]);
    assert_eq!(entries[1].words(), [0x8082, 382 << 16, (7 << 9) | 1, 0]);
    assert_eq!(
        trace.borrow().events,
        [
            Step::Register,
            Step::Space(3),
            Step::Stage(0, entries[0]),
            Step::Stage(1, entries[1]),
            Step::Publish(2),
        ]
    );
    check(owner.start(&mut ()))?;
    assert_eq!(trace.borrow().events.last(), Some(&Step::Start(16, 32)));
    // A port can be attached and drained while unassigned RXFILL buffers
    // are still outstanding. Its route-specific fence remains mandatory.
    let port = check(owner.attach(&mut (), VIF, PROFILE))?;
    check(owner.detach(&mut (), port))?;
    assert!(!check(owner.poll_detach(&mut (), port))?);
    trace.borrow_mut().drained = true;
    assert!(check(owner.poll_detach(&mut (), port))?);
    assert_eq!(owner.tx_free(), capacity - 2);
    trace
        .borrow_mut()
        .terminals
        .push_back(terminal(entries[0], false)?);
    let TxPoll::Completed(complete) = check(owner.poll_tx(&mut ()))? else {
        return Err("missing completion".into());
    };
    let mut receipt = Some(complete.finish(|packet| assert_eq!(packet.owner.owner, "first")));
    check(owner.finish_packet(&mut receipt))?;
    assert!(matches!(check(owner.poll_tx(&mut ()))?, TxPoll::Empty));
    check(owner.stop(&mut ()))?;
    assert_eq!(
        owner.drain_tx(DrainMode::Restart, |_| {}),
        Err(cookie_pool::Error::Inactive)
    );
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    let mut drained = Vec::new();
    check(owner.drain_tx(DrainMode::Restart, |packet| drained.push(packet.owner)))?;
    assert_eq!(drained, ["second"]);
    assert_eq!(owner.tx_free(), capacity);
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    Ok(())
}

#[test]
fn invalid_refill_batch_leaves_every_input_unpublished() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(owner.register(&rx_group(BOOT, 0x20000)?))?;
    let capacity = owner.tx_free();
    for invalid in [
        TxBuffer {
            ppe_region: region(0x8000, 512)?,
            ..buffer(0x7000, "foreign")?
        },
        TxBuffer {
            offset: 131,
            ..buffer(0x7000, "outside")?
        },
        buffer(0x1000, "ring alias")?,
        buffer(0x4000, "EDMA refill alias")?,
        buffer(0x5000, "EDMA completion alias")?,
        buffer(0x6000, "EDMA preheader alias")?,
        buffer(0x6400, "EDMA secondary alias")?,
        buffer(1u64 << 32, "above DMA limit")?,
    ] {
        let mut batch = [Some(buffer(0x9000, "valid")?), Some(invalid)];
        assert_eq!(
            owner.refill_tx(&mut batch),
            Err(OperationError::Local(Error::Geometry))
        );
        assert!(batch.iter().all(Option::is_some));
        assert_eq!(owner.tx_free(), capacity);
        assert_eq!(staged(&trace), [] as [RefillEntry; 0]);
        assert_eq!(owner.phase(), Phase::Registered);
    }
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    Ok(())
}

#[test]
fn uncertain_refill_retains_exact_consumed_prefix_until_scoped_fence() -> Result<(), String> {
    for fault in [Fault::Space, Fault::Stage, Fault::Publish] {
        let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
        check(owner.register(&rx_group(BOOT, 0x20000)?))?;
        let mut inputs = [
            Some(buffer(0x7000, "first")?),
            Some(buffer(0x8000, "second")?),
        ];
        trace.borrow_mut().fault = Some(fault);
        assert_eq!(
            owner.refill_tx(&mut inputs),
            Err(OperationError::Backend(fault))
        );
        assert_eq!(owner.phase(), Phase::Faulted);
        let consumed = match fault {
            Fault::Space => 0,
            Fault::Stage => 1,
            Fault::Publish => 2,
            _ => return Err("unexpected fault".into()),
        };
        assert_eq!(
            inputs.iter().filter(|input| input.is_none()).count(),
            consumed
        );
        assert_eq!(
            owner.drain_tx(DrainMode::Restart, |_| {}),
            Err(cookie_pool::Error::Inactive)
        );
        trace.borrow_mut().fault = None;
        check(owner.stop(&mut ()))?;
        trace.borrow_mut().fenced = true;
        assert!(check(owner.poll_fence(&mut ()))?);
        let mut drained = Vec::new();
        check(owner.drain_tx(DrainMode::Restart, |packet| drained.push(packet.owner)))?;
        assert_eq!(drained, ["first", "second"][..consumed]);
        drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    }
    Ok(())
}

#[test]
fn inconsistent_terminal_closes_admission_and_retains_original_packet() -> Result<(), String> {
    for internal_error in [true, false] {
        let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
        check(activate(&mut owner))?;
        let capacity = owner.tx_free();
        let mut batch = [Some(buffer(0x7000, "retained")?)];
        assert_eq!(check(owner.refill_tx(&mut batch))?, 1);
        let entry = staged(&trace)[0];
        let terminal = if internal_error {
            terminal(entry, true)?
        } else {
            // Terminal names a vacant slot within the original range.
            let page = check(ConversionPage::new(7, NonZeroU64::MIN, NonZeroU32::MIN))?;
            let directory = check(Directory::new(BOOT, [page]))?;
            let mut wire = [0; 32];
            wire[4..8].copy_from_slice(&(((7 << 9) | 1u32) << 12).to_le_bytes());
            check(directory.terminal(BOOT, check(Completion::parse(&wire))?))?
                .ok_or("missing terminal")?
        };
        trace.borrow_mut().terminals.push_back(terminal);
        assert!(
            matches!(owner.poll_tx(&mut ()), Err(OperationError::Ownership(error))
            if error == if internal_error { cookie_pool::Error::OwnerUnavailable }
            else { cookie_pool::Error::NotPublished })
        );
        assert_eq!(owner.phase(), Phase::Faulted);
        assert_eq!(owner.tx_free(), capacity - 1);
        check(owner.stop(&mut ()))?;
        trace.borrow_mut().fenced = true;
        assert!(check(owner.poll_fence(&mut ()))?);
        let mut drained = Vec::new();
        check(owner.drain_tx(DrainMode::Restart, |packet| drained.push(packet.owner)))?;
        assert_eq!(drained, ["retained"]);
        drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    }
    Ok(())
}

#[test]
fn restart_drains_unused_prefill_without_recreating_cookie_epoch() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(owner.register(&rx_group(BOOT, 0x20000)?))?;
    let mut batch = [Some(buffer(0x7000, "unused")?)];
    assert_eq!(check(owner.refill_tx(&mut batch))?, 1);
    let first = staged(&trace)[0];
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    let mut drained = Vec::new();
    check(owner.drain_tx(DrainMode::Restart, |packet| drained.push(packet.owner)))?;
    assert_eq!(drained, ["unused"]);
    let retired = check(Owner::retire(&mut Some(owner), &mut ()))?;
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
    check(activate(&mut next))?;
    let mut batch = [Some(buffer(0x7000, "next")?)];
    assert_eq!(check(next.refill_tx(&mut batch))?, 1);
    let second = staged(&trace)[1];
    assert!(second.identity().serial > first.identity().serial);
    assert_ne!(second.identity().cookie, first.identity().cookie);
    trace
        .borrow_mut()
        .terminals
        .push_back(terminal(second, false)?);
    let TxPoll::Completed(complete) = check(next.poll_tx(&mut ()))? else {
        return Err("missing completion".into());
    };
    let mut receipt = Some(complete.finish(|packet| assert_eq!(packet.owner.owner, "next")));
    check(next.finish_packet(&mut receipt))?;
    check(next.stop(&mut ()))?;
    assert!(check(next.poll_fence(&mut ()))?);
    drop(check(Owner::retire(&mut Some(next), &mut ()))?);
    Ok(())
}

#[test]
fn reset_drain_joins_unclaimed_packets_without_discarding_deferred_cleanup() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(activate(&mut owner))?;
    let mut batch = [
        Some(buffer(0x7000, "completed")?),
        Some(buffer(0x8000, "reset")?),
    ];
    assert_eq!(check(owner.refill_tx(&mut batch))?, 2);
    let entry = staged(&trace)[0];
    trace
        .borrow_mut()
        .terminals
        .push_back(terminal(entry, false)?);
    let TxPoll::Completed(complete) = check(owner.poll_tx(&mut ()))? else {
        return Err("missing completion".into());
    };
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    let reset = check(quiescence::fenced_group(&[BOOT, PARTNER]))?;
    let stale = check(quiescence::fenced(OLD))?;
    assert_eq!(
        owner.drain_tx(DrainMode::Reset(stale.quiesced().ok_or("proof")?), |_| {}),
        Err(cookie_pool::Error::WrongBoot)
    );
    let mut drained = Vec::new();
    check(owner.drain_tx(
        DrainMode::Reset(reset.quiesced().ok_or("proof")?),
        |packet| drained.push(packet.owner),
    ))?;
    assert_eq!(drained, ["reset"]);
    let mut owner = Some(owner);
    assert_eq!(
        Owner::retire(&mut owner, &mut ()).err(),
        Some(OperationError::Local(Error::Phase))
    );
    assert!(!trace.borrow().events.contains(&Step::ReleaseAll));
    let mut receipt = Some(complete.finish(|packet| assert_eq!(packet.owner.owner, "completed")));
    let (mut foreign, _) = fixture(NonZeroU64::MIN.saturating_add(1))?;
    assert_eq!(foreign.finish_packet(&mut receipt), Err(Error::Identity));
    assert!(receipt.is_some());
    check(owner.as_mut().ok_or("owner")?.finish_packet(&mut receipt))?;
    assert!(receipt.is_none());
    trace.borrow_mut().fault = Some(Fault::ReleaseAll);
    assert_eq!(
        Owner::retire(&mut owner, &mut ()).err(),
        Some(OperationError::Backend(Fault::ReleaseAll))
    );
    assert_eq!(owner.as_ref().ok_or("fenced owner")?.phase(), Phase::Fenced);
    assert!(!trace.borrow().events.contains(&Step::Drop));
    trace.borrow_mut().fault = None;
    let retired = check(Owner::retire(&mut owner, &mut ()))?;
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
    drop(backend);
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
    check(owner.stop(&mut ()))?;
    assert_eq!(owner.phase(), Phase::Closed);
    assert!(check(owner.poll_fence(&mut ()))?);
    assert_eq!(
        owner.register(&rx_group(BOOT, 0x20000)?),
        Err(OperationError::Local(Error::Phase))
    );
    assert_eq!(trace.borrow().events, [] as [Step; 0]);
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    assert_eq!(trace.borrow().events, [Step::Drop]);
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(owner.stop(&mut ()))?;
    drop(owner);
    assert_eq!(trace.borrow().events, [Step::Drop]);
    Ok(())
}

type RxPool =
    wireless_ath12k::rx_owner::Pool<Packet, Vec<wireless_ath12k::rx_owner::OwnerSlot<Packet>>>;
fn rx_pool(boot: BootIdentity, page: u16) -> Result<RxPool, String> {
    use wireless_ath12k::{
        release_layout::WAVE7,
        rx_owner::{OwnerSlot, Pool},
    };
    check(Pool::new(
        boot,
        page,
        NonZeroU16::MIN,
        WAVE7.rx(),
        &mut Some((0..512).map(|_| OwnerSlot::vacant()).collect()),
    ))
}

struct RxIo;
impl wireless_ath12k::srng::RemoteIo for RxIo {
    fn read_remote(&mut self) -> u32 {
        0
    }
    fn acquire_remote(&mut self) {}
}
impl wireless_ath12k::srng::SourceIo for RxIo {
    fn publish_head(&mut self, _: u32) {}
}

fn post_rx(pool: &mut RxPool, edma: Option<BootIdentity>, packet: Packet) -> Result<(), String> {
    use wireless_ath12k::{
        rx_owner::Buffer,
        rx_wire::Window,
        srng::{Geometry, Source},
    };
    let mut buffer = Buffer::new(check(Window::new(0x9000))?, packet);
    if let Some(edma) = edma {
        check(buffer.bind_ppe(edma, region(0x9000, 2048)?))?;
    }
    let mut ring = Source::new(check(Geometry::new(4, 8))?, RxIo);
    let mut entries = [Some(buffer)];
    let posted = check(pool.refill(&mut ring, &mut entries, |_, _, _| Ok::<(), ()>(())))?;
    assert_eq!(posted.posted, 1);
    Ok(())
}

fn rx_record(converted: u32) -> [u8; 16] {
    let mut record = [0; 16];
    record[..4].copy_from_slice(&converted.to_le_bytes());
    record
}

#[test]
fn edma_converted_identity_returns_partner_page_and_joins_cleanup() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(activate(&mut owner))?;
    let group = rx_group(BOOT, 0x20000)?;
    let mut local = rx_pool(BOOT, 20)?;
    let mut partner = rx_pool(PARTNER, 21)?;
    post_rx(&mut local, Some(EDMA), "local")?;
    post_rx(&mut partner, Some(EDMA), "partner")?;

    trace
        .borrow_mut()
        .rx_completions
        .push_back(rx_record(0x20000));
    let returned = check(owner.poll_rx(&group, |completion| {
        assert_eq!(completion.origin().device, 1);
        assert_eq!(completion.origin().boot, PARTNER);
        assert_eq!(completion.origin().link, None);
        partner.claim_ppe(completion)
    }))?
    .ok_or("EDMA completion")?;
    assert_eq!(returned.identity().boot, PARTNER);
    assert_eq!(returned.identity().cookie.raw(), 21 << 9);
    assert_eq!(local.free(), 511);
    assert_eq!(partner.free(), 512);
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    let mut owner = Some(owner);
    assert_eq!(
        Owner::retire(&mut owner, &mut ()).err(),
        Some(OperationError::Local(Error::Phase))
    );
    let mut receipt = Some(returned.finish(|buffer| assert_eq!(buffer.into_owner(), "partner")));
    check(owner.as_mut().ok_or("owner")?.finish_packet(&mut receipt))?;
    assert!(receipt.is_none());
    drop(check(Owner::retire(&mut owner, &mut ()))?);

    // The local page was untouched. Retire only using its original
    // WLAN quiescence proof, not a partner's EDMA completion.
    let recovery = check(quiescence::fenced(BOOT))?;
    check(
        local.drain_all(recovery.quiesced().ok_or("proof")?, |buffer| {
            assert_eq!(buffer.into_owner(), "local");
        }),
    )?;
    Ok(())
}

#[test]
fn edma_completion_rejects_nonshared_or_foreign_mappings() -> Result<(), String> {
    use wireless_ath12k::rx_owner;
    for domain in [None, Some(OLD)] {
        let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
        check(activate(&mut owner))?;
        let group = rx_group(BOOT, 0x20000)?;
        let mut partner = rx_pool(PARTNER, 21)?;
        post_rx(&mut partner, domain, "retained")?;
        trace
            .borrow_mut()
            .rx_completions
            .push_back(rx_record(0x20000));
        let result = owner.poll_rx(&group, |completion| partner.claim_ppe(completion));
        assert_eq!(
            result.err(),
            Some(OperationError::RxOwnership(rx_owner::Error::Pool(
                cookie_pool::Error::OwnerUnavailable
            )))
        );
        assert_eq!(owner.phase(), Phase::Faulted);
        assert_eq!(partner.free(), 511);
        check(owner.stop(&mut ()))?;
        trace.borrow_mut().fenced = true;
        assert!(check(owner.poll_fence(&mut ()))?);
        let mut owner = Some(owner);
        assert_eq!(
            Owner::retire(&mut owner, &mut ()).err(),
            Some(OperationError::Local(Error::Phase))
        );
        let recovery = check(quiescence::fenced_group(&[BOOT, PARTNER]))?;
        check(
            partner.drain_all(recovery.quiesced().ok_or("proof")?, |buffer| {
                assert_eq!(buffer.into_owner(), "retained");
            }),
        )?;
        let owner_ref = owner.as_mut().ok_or("owner")?;
        assert_eq!(
            owner_ref.drain_tx(DrainMode::Restart, |_| {}),
            Err(cookie_pool::Error::Inactive)
        );
        check(owner_ref.drain_tx(
            DrainMode::Reset(recovery.quiesced().ok_or("proof")?),
            |_| {},
        ))?;
        assert_eq!(confirm_group(owner_ref, &[BOOT]), Err(Error::Identity));
        check(confirm_group(owner_ref, &[BOOT, PARTNER]))?;
        drop(check(Owner::retire(&mut owner, &mut ()))?);
    }
    Ok(())
}

#[test]
fn edma_conversion_is_not_a_raw_cookie_or_unaligned_identity() -> Result<(), String> {
    use wireless_ath12k::{cookie, rx_route};
    for (converted, upper, error) in [
        (
            21 << 9,
            0,
            rx_route::Error::Conversion(cookie::Error::UnknownConversion),
        ),
        (
            0x20001,
            0,
            rx_route::Error::Conversion(cookie::Error::UnknownConversion),
        ),
        (0x20000, 1, rx_route::Error::PpeConversionWidth),
    ] {
        let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
        check(activate(&mut owner))?;
        let group = rx_group(BOOT, 0x20000)?;
        let mut record = rx_record(converted);
        record[4] = upper;
        trace.borrow_mut().rx_completions.push_back(record);
        let mut called = false;
        let result = owner.poll_rx::<_, Packet>(&group, |_| {
            called = true;
            Err(wireless_ath12k::rx_owner::Error::MissingBuffer)
        });
        assert_eq!(result.err(), Some(OperationError::RxRoute(error)));
        assert!(!called);
        assert_eq!(owner.phase(), Phase::Faulted);
        check(owner.stop(&mut ()))?;
        trace.borrow_mut().fenced = true;
        assert!(check(owner.poll_fence(&mut ()))?);
        let mut owner = Some(owner);
        assert_eq!(
            Owner::retire(&mut owner, &mut ()).err(),
            Some(OperationError::Local(Error::Phase))
        );
        check(confirm_group(
            owner.as_mut().ok_or("owner")?,
            &[BOOT, PARTNER],
        ))?;
        drop(check(Owner::retire(&mut owner, &mut ()))?);
    }
    Ok(())
}

#[test]
fn edma_registration_and_poll_reject_foreign_or_wide_group_before_hardware_access()
-> Result<(), String> {
    use wireless_ath12k::rx_route;
    for (local, base, reason) in [
        (BOOT, 0x1_0001_0000, rx_route::Error::PpeConversionWidth),
        (OLD, 0x20000, rx_route::Error::UnknownRingBoot),
    ] {
        let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
        let invalid = rx_group(local, base)?;
        assert_eq!(
            owner.register(&invalid),
            Err(OperationError::RxRoute(reason))
        );
        assert_eq!(owner.phase(), Phase::Private);
        assert_eq!(trace.borrow().events, [] as [Step; 0]);
        check(activate(&mut owner))?;
        trace
            .borrow_mut()
            .rx_completions
            .push_back(rx_record(0x20000));
        assert_eq!(
            owner
                .poll_rx::<_, Packet>(&invalid, |_| Err(
                    wireless_ath12k::rx_owner::Error::MissingBuffer
                ))
                .err(),
            Some(OperationError::RxRoute(reason))
        );
        assert_eq!(trace.borrow().rx_completions.len(), 1);
        assert_eq!(owner.phase(), Phase::Running);
        check(owner.stop(&mut ()))?;
        trace.borrow_mut().fenced = true;
        assert!(check(owner.poll_fence(&mut ()))?);
        drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    }
    Ok(())
}

#[test]
fn group_fence_requires_physical_exclusion_and_prevents_scoped_restart() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(activate(&mut owner))?;
    let recovery = check(quiescence::fenced_group(&[BOOT, PARTNER]))?;
    let proof = recovery.quiesced().ok_or("group proof")?;
    let foreign = check(quiescence::fenced(BOOT))?;
    let foreign = foreign.quiesced().ok_or("foreign proof")?;
    assert_eq!(owner.seal_group(proof).err(), Some(Error::Phase));
    let mut batch = [Some(buffer(0x7000, "return")?)];
    assert_eq!(check(owner.refill_tx(&mut batch))?, 1);
    let entry = staged(&trace)[0];
    trace
        .borrow_mut()
        .terminals
        .push_back(terminal(entry, false)?);
    let TxPoll::Completed(complete) = check(owner.poll_tx(&mut ()))? else {
        return Err("missing completion".into());
    };
    check(owner.stop(&mut ()))?;
    assert!(!check(owner.poll_fence(&mut ()))?);
    assert_eq!(owner.seal_group(proof).err(), Some(Error::Phase));
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    // A held completion still owns a dual-mapped packet. It must join first.
    assert_eq!(owner.seal_group(proof).err(), Some(Error::Phase));
    let mut cleaned = Some(complete.finish(|packet| assert_eq!(packet.owner.owner, "return")));
    check(owner.finish_packet(&mut cleaned))?;
    assert_eq!(owner.seal_group(foreign).err(), Some(Error::Identity));
    let receipt = check(owner.seal_group(proof))?;
    assert_eq!(receipt.inventory(), proof.inventory());
    assert_eq!(receipt.boot(), BOOT);
    assert_eq!(receipt.edma(), EDMA);
    assert_eq!(owner.seal_group(proof).err(), Some(Error::Phase));
    assert_eq!(
        owner.drain_tx(DrainMode::Restart, |_| {}),
        Err(wireless_ath12k::cookie_pool::Error::Inactive)
    );
    check(owner.drain_tx(DrainMode::Reset(proof), |_| {}))?;
    let retired = check(Owner::retire(&mut Some(owner), &mut ()))?;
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
    Ok(())
}

#[test]
fn unowned_pool_seals_original_group_after_never_registered_or_scoped_retirement()
-> Result<(), String> {
    for registered in [false, true] {
        let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
        if registered {
            check(activate(&mut owner))?;
            check(owner.stop(&mut ()))?;
            trace.borrow_mut().fenced = true;
            assert!(check(owner.poll_fence(&mut ()))?);
            check(owner.drain_tx(DrainMode::Restart, |_| {}))?;
        }
        let retired = check(Owner::retire(&mut Some(owner), &mut ()))?;
        let mut tx = Some(retired.tx);
        let mut backend = Some(retired.backend);
        let mut ports = Some(retired.ports);
        let recovery = check(quiescence::fenced_group(&[BOOT, PARTNER]))?;
        let proof = recovery.quiesced().ok_or("proof")?;
        let foreign = check(quiescence::fenced(BOOT))?;
        let pool = tx.as_mut().ok_or("pool")?;
        assert_eq!(
            pool.seal_unowned(foreign.quiesced().ok_or("foreign")?)
                .err(),
            Some(Error::Identity)
        );
        let receipt = check(pool.seal_unowned(proof))?;
        assert_eq!(receipt.edma(), EDMA);
        assert_eq!(receipt.binding(), binding()?);
        assert_eq!(pool.seal_unowned(proof).err(), Some(Error::Phase));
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
    }
    Ok(())
}

#[test]
fn never_registered_group_node_can_seal_without_touching_hardware() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    let recovery = check(quiescence::fenced_group(&[BOOT, PARTNER]))?;
    let proof = recovery.quiesced().ok_or("proof")?;
    let receipt = check(owner.seal_group(proof))?;
    assert_eq!(receipt.boot(), BOOT);
    assert_eq!(owner.phase(), Phase::Closed);
    assert!(owner.register(&rx_group(BOOT, 0x20000)?).is_err());
    assert_eq!(trace.borrow().events, [] as [Step; 0]);
    let retired = check(Owner::retire(&mut Some(owner), &mut ()))?;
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
    Ok(())
}

fn confirm_group(owner: &mut TestOwner, boots: &[BootIdentity]) -> Result<(), Error> {
    group_release(boots, |proof| owner.confirm_group_drained(proof))
}

fn group_release(
    boots: &[BootIdentity],
    release: impl FnMut(&wireless_ath12k::platform_lifecycle::GroupDrained<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    use wireless_ath12k::platform_lifecycle::{
        DevicesDrained, GroupDrained, GroupShutdown, Inventory, Ops, Quiesced, Recovery, Shutdown,
    };
    struct Ack<F>(F);
    impl<F: FnMut(&GroupDrained<'_>) -> Result<(), Error>> Ops for Ack<F> {
        type Error = Error;
        fn shutdown(&mut self, _: BootIdentity, _: Shutdown) -> Result<(), Error> {
            Ok(())
        }
        fn join_producers(&mut self) -> Result<(), Error> {
            Ok(())
        }
        fn join_group_callbacks(&mut self) -> Result<(), Error> {
            Ok(())
        }
        fn shutdown_group(&mut self, _: &Inventory, _: GroupShutdown) -> Result<(), Error> {
            Ok(())
        }
        fn drain(&mut self, _: BootIdentity, _: &Quiesced) -> Result<(), Error> {
            Ok(())
        }
        fn drain_group(&mut self, _: &DevicesDrained<'_>) -> Result<(), Error> {
            Ok(())
        }
        fn release(&mut self, boot: BootIdentity, proof: &GroupDrained<'_>) -> Result<(), Error> {
            if boot == BOOT {
                (self.0)(proof)?;
            }
            Ok(())
        }
    }
    let inventory = quiescence::inventory(boots).map_err(|_| Error::Identity)?;
    let mut recovery = Recovery::new(&inventory);
    let mut ack = Ack(release);
    while recovery
        .advance(&mut ack)
        .map_err(|failure| failure.reason)?
        .is_some()
    {}
    Ok(())
}

#[test]
fn returned_pool_cannot_reenter_a_retired_group() -> Result<(), String> {
    // Includes a pool which was allocated but never exposed to hardware.
    let (owner, _) = fixture(NonZeroU64::MIN)?;
    let retired = check(Owner::retire(&mut Some(owner), &mut ()))?;
    let mut tx = Some(retired.tx);
    let mut backend = Some(retired.backend);
    let mut ports = Some(retired.ports);
    let expected = binding()?;
    let wrong = TxBinding {
        layout: check(Layout::new(8, NonZeroU16::MIN, NonZeroU16::MIN))?,
        index: 0,
    };
    check(group_release(&[BOOT, PARTNER], |proof| {
        let tx = tx.as_mut().ok_or(Error::Missing)?;
        assert_eq!(
            tx.retire_returned(OLD, expected, proof),
            Err(cookie_pool::Error::WrongBoot)
        );
        assert_eq!(
            tx.retire_returned(BOOT, wrong, proof),
            Err(cookie_pool::Error::WrongPool)
        );
        tx.retire_returned(BOOT, expected, proof)
            .map_err(|_| Error::Identity)
    }))?;
    assert_eq!(
        Owner::new(BOOT, NonZeroU64::MIN, &mut backend, &mut tx, &mut ports).err(),
        Some(Error::Storage)
    );
    assert!(backend.is_some() && tx.is_some() && ports.is_some());
    Ok(())
}

#[test]
fn shared_rx_mapping_must_match_exact_window_and_domain() -> Result<(), String> {
    use wireless_ath12k::{
        rx_owner::{Buffer, Error},
        rx_wire::Window,
    };
    let mut page = Buffer::new(check(Window::new(0x9000))?, "page");
    assert_eq!(
        page.bind_ppe(EDMA, region(0xa000, 2048)?),
        Err(Error::WrongMapping)
    );
    assert_eq!(
        page.bind_ppe(EDMA, region(0x9000, 1024)?),
        Err(Error::WrongMapping)
    );
    check(page.bind_ppe(EDMA, region(0x9000, 2048)?))?;
    assert_eq!(
        page.bind_ppe(OLD, region(0x9000, 2048)?),
        Err(Error::WrongMapping)
    );
    let mut above = Buffer::new(check(Window::new(1u64 << 32))?, "page");
    assert_eq!(
        above.bind_ppe(EDMA, region(1u64 << 32, 2048)?),
        Err(Error::WrongMapping)
    );
    Ok(())
}

#[test]
fn rejects_duplicate_vdev_until_fenced_and_physical_port_reply() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(activate(&mut owner))?;
    let port = check(owner.attach(&mut (), VIF, PROFILE))?;
    let replacement = VifTarget {
        incarnation: NonZeroU64::MAX,
        ..VIF
    };
    let count = trace.borrow().events.len();
    assert_eq!(
        owner.attach(&mut (), replacement, PROFILE),
        Err(OperationError::Local(Error::Identity))
    );
    assert_eq!(trace.borrow().events.len(), count);
    check(owner.detach(&mut (), port))?;
    let count = trace.borrow().events.len();
    assert_eq!(
        owner.attach(&mut (), replacement, PROFILE),
        Err(OperationError::Local(Error::Identity))
    );
    assert_eq!(trace.borrow().events.len(), count);
    trace.borrow_mut().drained = true;
    assert!(check(owner.poll_detach(&mut (), port))?);
    check(owner.attach(&mut (), replacement, PROFILE))?;
    trace.borrow_mut().next = 63;
    assert_eq!(
        owner.attach(&mut (), vif(33), PROFILE),
        Err(OperationError::Local(Error::Identity))
    );
    assert_eq!(owner.phase(), Phase::Faulted);
    assert_eq!(trace.borrow().events.last(), Some(&Step::Allocate(vif(33))));
    Ok(())
}

mod local_registers {
    use super::*;
    use std::collections::BTreeMap;
    use wireless_ath12k::{
        ppe_direct_switch::{local_port as local, wlan_control::Io},
        srng_hw::{Register, Space},
    };

    const VP: u32 = 0xa4_4194;
    const AST: u32 = 0xa4_4214;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Failure {
        Before,
        After,
        Lost,
    }

    #[derive(Default)]
    struct IoFixture {
        registers: BTreeMap<u32, u32>,
        accesses: usize,
        failure: Option<(usize, Failure)>,
    }

    impl IoFixture {
        fn seed() -> Self {
            Self {
                registers: (0..32)
                    .map(|i| (VP + 4 * i, 0x8000_0080 + i))
                    .chain((0..8).map(|i| (AST + 4 * i, 0xa000_0100 + i)))
                    .collect(),
                ..Self::default()
            }
        }

        const fn fail(&mut self, step: usize, failure: Failure) {
            self.accesses = 0;
            self.failure = Some((step, failure));
        }

        fn next(&mut self) -> Option<Failure> {
            let at = self.accesses;
            self.accesses += 1;
            if self.failure.is_some_and(|(step, _)| step == at) {
                self.failure.take().map(|(_, failure)| failure)
            } else {
                None
            }
        }
    }

    impl Io for IoFixture {
        type Error = Failure;

        fn read(&mut self, register: Register) -> Result<u32, Failure> {
            assert_eq!(register.space, Space::Device);
            if let Some(failure) = self.next() {
                return Err(failure);
            }
            self.registers
                .get(&register.offset)
                .copied()
                .ok_or(Failure::Before)
        }

        fn write(&mut self, register: Register, value: u32) -> Result<(), Failure> {
            assert_eq!(register.space, Space::Device);
            let failure = self.next();
            if failure == Some(Failure::Before) {
                return Err(Failure::Before);
            }
            if failure != Some(Failure::Lost) {
                *self
                    .registers
                    .get_mut(&register.offset)
                    .ok_or(Failure::Before)? = value;
            }
            if failure == Some(Failure::After) {
                Err(Failure::After)
            } else {
                Ok(())
            }
        }
    }

    fn slots() -> Vec<local::Slot> {
        (0..VP_COUNT).map(|_| local::Slot::vacant()).collect()
    }

    #[test]
    fn exact_slot_fields_ast_and_fenced_restore() -> Result<(), String> {
        let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
        check(activate(&mut owner))?;
        let first = check(owner.attach(&mut (), VIF, PROFILE))?;
        let second = check(owner.attach(&mut (), vif(22), PROFILE))?;
        let mut io = IoFixture::seed();
        let original = io.registers.clone();
        let mut slots = slots();
        let first_word = check(PROFILE.word(first.vif(), first.ppe_vp(), first.search()))?;
        let second_word = check(PROFILE.word(second.vif(), second.ppe_vp(), second.search()))?;
        let invalid = first_word ^ 1;
        assert_eq!(
            local::install(&mut slots, &mut io, first, invalid),
            Err(local::Error::State)
        );
        assert_eq!(io.accesses, 0);
        check(local::install(&mut slots, &mut io, first, first_word))?;
        check(local::install(&mut slots, &mut io, second, second_word))?;
        assert_eq!(io.registers[&VP], 0x8000_0000 | first_word);
        assert_eq!(io.registers[&(VP + 4)], 0x8000_0000 | second_word);
        assert_eq!(io.registers[&AST], 0xa000_0000);
        let ast = check(local::AstOverride::new(0xabcd, 13))?;
        assert_eq!(local::AstOverride::new(0, 16), Err(Error::Wire));
        check(local::set_ast(&mut slots, &mut io, first, Some(ast)))?;
        assert_eq!(io.registers[&AST], 0xa0d0_abcd);
        assert_eq!(io.registers[&(AST + 4)], 0xa000_0000);
        check(local::set_ast(&mut slots, &mut io, first, None))?;
        assert_eq!(io.registers[&AST], 0xa000_0000);

        // Only the exact original fenced incarnation can restore its slot.
        check(local::restore(&mut slots, &mut io, first))?;
        check(owner.detach(&mut (), first))?;
        trace.borrow_mut().drained = true;
        assert!(check(owner.poll_detach(&mut (), first))?);
        trace.borrow_mut().next = first.ppe_vp();
        let fresh = check(owner.attach(&mut (), first.vif(), PROFILE))?;
        check(local::install(&mut slots, &mut io, fresh, first_word))?;
        let accesses = io.accesses;
        assert_eq!(
            local::restore(&mut slots, &mut io, first),
            Err(local::Error::State)
        );
        assert_eq!(
            local::set_ast(&mut slots, &mut io, first, Some(ast)),
            Err(local::Error::State)
        );
        assert_eq!(io.accesses, accesses);
        check(local::restore_all(&mut slots, &mut io))?;
        assert!(local::empty(&slots));
        assert_eq!(io.registers, original);
        Ok(())
    }

    #[test]
    fn retained_vp_reconstruction_keeps_original_journal_and_clears_old_ast() -> Result<(), String>
    {
        let (mut owner, _) = fixture(NonZeroU64::MIN)?;
        check(activate(&mut owner))?;
        let port = check(owner.attach(&mut (), VIF, PROFILE))?;
        let word = check(PROFILE.word(port.vif(), port.ppe_vp(), port.search()))?;
        for failure in [
            None,
            Some(Failure::Before),
            Some(Failure::After),
            Some(Failure::Lost),
        ] {
            let mut io = IoFixture::seed();
            let original = io.registers.clone();
            let mut slots = slots();
            check(local::install(&mut slots, &mut io, port, word))?;
            check(local::set_ast(
                &mut slots,
                &mut io,
                port,
                Some(check(local::AstOverride::new(0x4567, 12))?),
            ))?;
            // Actual UMAC reset destroyed these fields; the original journal
            // and independently owned surrounding register bits survive.
            io.registers.insert(VP, 0x8000_0000);
            io.registers.insert(AST, 0xa000_ffff);
            if let Some(failure) = failure {
                io.fail(1, failure);
                assert!(local::recover_all(&mut slots, &mut io).is_err());
                assert_eq!(
                    local::recover_all(&mut slots, &mut io),
                    Err(local::Error::State)
                );
            } else {
                check(local::recover_all(&mut slots, &mut io))?;
                assert_eq!(io.registers[&VP], 0x8000_0000 | word);
                assert_eq!(io.registers[&AST], 0xa000_0000);
                assert!(!local::empty(&slots));
            }
            check(local::restore_all(&mut slots, &mut io))?;
            assert_eq!(io.registers, original);
        }
        Ok(())
    }

    #[test]
    fn partial_register_programming_retains_exact_restore_obligation() -> Result<(), String> {
        let (mut owner, _) = fixture(NonZeroU64::MIN)?;
        check(activate(&mut owner))?;
        let port = check(owner.attach(&mut (), VIF, PROFILE))?;
        let word = check(PROFILE.word(port.vif(), port.ppe_vp(), port.search()))?;
        for step in 0..8 {
            for failure in [Failure::Before, Failure::After, Failure::Lost] {
                let mut io = IoFixture::seed();
                let original = io.registers.clone();
                let mut slots = slots();
                io.fail(step, failure);
                assert!(local::install(&mut slots, &mut io, port, word).is_err());
                check(local::restore_all(&mut slots, &mut io))?;
                assert!(local::empty(&slots));
                assert_eq!(io.registers, original);
            }
        }
        for step in 0..6 {
            for failure in [Failure::Before, Failure::After, Failure::Lost] {
                let mut io = IoFixture::seed();
                let original = io.registers.clone();
                let mut slots = slots();
                check(local::install(&mut slots, &mut io, port, word))?;
                io.fail(step, failure);
                assert!(local::restore(&mut slots, &mut io, port).is_err());
                assert!(!local::empty(&slots));
                // No other owner is permitted to reuse this slot.
                assert_eq!(
                    local::install(&mut slots, &mut io, port, word),
                    Err(local::Error::State)
                );
                check(local::restore_all(&mut slots, &mut io))?;
                assert!(local::empty(&slots));
                assert_eq!(io.registers, original);
            }
        }
        Ok(())
    }

    #[test]
    fn ambiguous_ast_update_blocks_further_programming_until_restore() -> Result<(), String> {
        let (mut owner, _) = fixture(NonZeroU64::MIN)?;
        check(activate(&mut owner))?;
        let port = check(owner.attach(&mut (), VIF, PROFILE))?;
        let word = check(PROFILE.word(port.vif(), port.ppe_vp(), port.search()))?;
        let ast = check(local::AstOverride::new(0x4567, 12))?;
        for step in 0..4 {
            for failure in [Failure::Before, Failure::After, Failure::Lost] {
                let mut io = IoFixture::seed();
                let original = io.registers.clone();
                let mut slots = slots();
                check(local::install(&mut slots, &mut io, port, word))?;
                io.fail(step, failure);
                assert!(local::set_ast(&mut slots, &mut io, port, Some(ast)).is_err());
                assert_eq!(
                    local::set_ast(&mut slots, &mut io, port, None),
                    Err(local::Error::State)
                );
                check(local::restore_all(&mut slots, &mut io))?;
                assert_eq!(io.registers, original);
            }
        }
        Ok(())
    }
}

#[test]
fn allocated_refill_uses_original_capacity_and_publishes_clean_shortage_prefix()
-> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(owner.register(&rx_group(BOOT, 0x20000)?))?;
    let capacity = owner.tx_free();
    let mut scratch = [None, None, None, None];
    let length = NonZeroU16::new(382).ok_or("length")?;
    trace.borrow_mut().refill_limit = 3;
    trace.borrow_mut().allocation_limit = 2;
    let progress = check(owner.replenish(&mut scratch, 130, length))?;
    assert_eq!((progress.offered, progress.published), (3, 2));
    assert!(progress.shortage());
    assert!(scratch.iter().all(Option::is_none));
    assert_eq!(owner.tx_free(), capacity - 2);
    let entries = staged(&trace);
    assert_eq!(
        trace.borrow().events,
        [
            Step::Register,
            Step::Space(4),
            Step::AllocateBuffer(130, length),
            Step::AllocateBuffer(130, length),
            Step::AllocateBuffer(130, length),
            Step::Stage(0, entries[0]),
            Step::Stage(1, entries[1]),
            Step::Publish(2),
        ]
    );
    check(owner.start(&mut ()))?;
    check(owner.exchange(&mut ()))?;
    trace.borrow_mut().refill_limit = 0;
    let before = trace.borrow().allocated;
    let progress = check(owner.replenish(&mut scratch, 130, length))?;
    assert_eq!((progress.offered, progress.published), (0, 0));
    assert!(!progress.shortage());
    assert_eq!(trace.borrow().allocated, before);
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    check(owner.drain_tx(DrainMode::Restart, drop))?;
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    Ok(())
}

#[test]
fn allocated_refill_error_preserves_private_scratch_and_published_owners() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(owner.register(&rx_group(BOOT, 0x20000)?))?;
    let capacity = owner.tx_free();
    let length = NonZeroU16::new(382).ok_or("length")?;
    let mut scratch = [Some(buffer(0x7000, "private")?), None];
    let before = trace.borrow().events.len();
    assert_eq!(
        owner.replenish(&mut scratch, 130, length),
        Err(OperationError::Local(Error::Storage))
    );
    assert_eq!(trace.borrow().events.len(), before);
    scratch[0] = None;
    trace.borrow_mut().allocation_error = Some(1);
    assert_eq!(
        owner.replenish(&mut scratch, 130, length),
        Err(OperationError::Backend(Fault::Allocate))
    );
    assert!(scratch[0].is_some() && scratch[1].is_none());
    assert_eq!(owner.tx_free(), capacity);
    assert_eq!(staged(&trace), [] as [RefillEntry; 0]);
    assert_eq!(owner.phase(), Phase::Faulted);
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    Ok(())
}

#[test]
fn nonterminal_records_are_bounded_work_without_packet_transfer() -> Result<(), String> {
    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(activate(&mut owner))?;
    let capacity = owner.tx_free();
    let mut batch = [Some(buffer(0x7000, "original")?)];
    assert_eq!(check(owner.refill_tx(&mut batch))?, 1);
    let entry = staged(&trace)[0];
    trace.borrow_mut().nonterminals = 3;
    trace
        .borrow_mut()
        .terminals
        .push_back(terminal(entry, false)?);
    for remaining in (0..3).rev() {
        assert!(matches!(
            check(owner.poll_tx(&mut ()))?,
            TxPoll::Nonterminal
        ));
        assert_eq!(trace.borrow().nonterminals, remaining);
        assert_eq!(trace.borrow().terminals.len(), 1);
        assert_eq!(owner.tx_free(), capacity - 1);
    }
    let TxPoll::Completed(complete) = check(owner.poll_tx(&mut ()))? else {
        return Err("missing original terminal".into());
    };
    let mut receipt = Some(complete.finish(|packet| assert_eq!(packet.owner.owner, "original")));
    check(owner.finish_packet(&mut receipt))?;
    assert_eq!(owner.tx_free(), capacity);
    assert!(matches!(check(owner.poll_tx(&mut ()))?, TxPoll::Empty));
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    Ok(())
}

fn assert_retained_recovery_trace(trace: &Rc<RefCell<Trace>>) {
    let events = trace.borrow().events.clone();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Step::Recover(_)))
            .count(),
        2
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Step::Restart(_)))
            .count(),
        2
    );
    assert!(!events.iter().any(|e| matches!(
        e,
        Step::Register | Step::Start(..) | Step::Allocate(_) | Step::ReleaseAll
    )));
}

fn retire_recovered_node(mut owner: TestOwner) -> Result<(), String> {
    check(owner.stop(&mut ()))?;
    assert!(check(owner.poll_fence(&mut ()))?);
    check(owner.drain_tx(DrainMode::Restart, drop))?;
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    Ok(())
}

fn join_and_restore_retained_node(
    owner: &mut TestOwner,
    trace: &Rc<RefCell<Trace>>,
    permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
) -> Result<(), String> {
    let mut joined = 0;
    let mut retire = |_| {
        joined += 1;
        Ok(())
    };
    // Bound the old cohort scan; never create a second pool.
    assert!(!check(owner.reconcile_recovery_tx(
        &mut (),
        permit,
        1,
        &mut retire
    ))?);
    assert_eq!(owner.phase(), Phase::Fenced);
    assert!(owner.restore_recovery(&mut (), permit).is_err());
    assert!(check(owner.reconcile_recovery_tx(
        &mut (),
        permit,
        usize::MAX,
        &mut retire
    ))?);
    assert_eq!(joined, 1);
    assert_eq!(owner.phase(), Phase::Fenced);
    assert!(
        trace
            .borrow()
            .events
            .iter()
            .all(|e| !matches!(e, Step::Recover(serial) if *serial == permit.serial()))
    );
    assert_eq!(
        owner.refill_tx(&mut []),
        Err(OperationError::Local(Error::Phase))
    );
    check(owner.restore_recovery(&mut (), permit))?;
    Ok(())
}

#[test]
fn retained_ppe_recovery_joins_owners_and_waits_for_both_final_acks() -> Result<(), String> {
    use std::cell::Cell;
    use umac_recovery::{RecoveryEvent, run_recoveries_with_completion};
    use wireless_ath12k::htt::umac_recovery::Stage;

    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(activate(&mut owner))?;
    let search = check(owner.attach(&mut (), VIF, PROFILE))?;
    let ordinary = check(owner.attach(
        &mut (),
        vif(10),
        Profile {
            search: false,
            ..PROFILE
        },
    ))?;
    let mut batch = [Some(buffer(0x7000, "original")?)];
    assert_eq!(check(owner.refill_tx(&mut batch))?, 1);
    let mut prior = staged(&trace)[0].identity().serial;
    let mut completion = None;
    trace.borrow_mut().events.clear();
    run_recoveries_with_completion([BOOT, PARTNER], &Rc::new(Cell::new(0)), 2, |event| {
        match event {
            RecoveryEvent::Stage(permit) if permit.setup().boot() == BOOT => match permit.stage() {
                Stage::PreReset => {
                    check(owner.stop(&mut ()))?;
                    trace.borrow_mut().fenced = true;
                    assert!(check(owner.poll_fence(&mut ()))?);
                    assert_eq!(
                        owner.reconcile_recovery_tx(&mut (), permit, usize::MAX, |_| Ok(())),
                        Err(OperationError::Local(Error::Identity))
                    );
                }
                Stage::PostResetStart => {
                    join_and_restore_retained_node(&mut owner, &trace, permit)?;
                    assert_eq!(owner.phase(), Phase::Recovering);
                    assert_eq!(
                        owner.start(&mut ()),
                        Err(OperationError::Local(Error::Phase))
                    );
                    assert_eq!(
                        owner.reconcile_recovery_tx(&mut (), permit, usize::MAX, |_| Ok(())),
                        Err(OperationError::Local(Error::Phase))
                    );
                    assert_eq!(
                        owner.exchange(&mut ()),
                        Err(OperationError::Local(Error::Phase))
                    );
                    assert_eq!(
                        owner.restart(&mut (), permit),
                        Err(OperationError::Local(Error::Phase))
                    );
                    let mut batch = [Some(buffer(0x7000, "fresh")?)];
                    assert_eq!(check(owner.refill_tx(&mut batch))?, 1);
                    let entry = staged(&trace)
                        .last()
                        .copied()
                        .ok_or("missing fresh entry")?;
                    assert!(entry.identity().serial > prior);
                    prior = entry.identity().serial;
                }
                Stage::PostResetComplete => {
                    check(owner.restart(&mut (), permit))?;
                    assert_eq!(owner.phase(), Phase::RecoveryStarted);
                    assert_eq!(
                        owner.exchange(&mut ()),
                        Err(OperationError::Local(Error::Phase))
                    );
                    assert!(!owner.available(ordinary));
                    if let Some(old) = completion {
                        assert_eq!(owner.readmit(old), Err(Error::Identity));
                    }
                }
            },
            RecoveryEvent::Completed(done) => {
                check(owner.readmit(done))?;
                completion = Some(done);
                assert!(owner.available(ordinary));
                assert!(!owner.available(search));
                assert_eq!(owner.readmit(done), Err(Error::Phase));
            }
            RecoveryEvent::Stage(_) => {}
        }
        Ok(true)
    })?;
    assert_retained_recovery_trace(&trace);
    retire_recovered_node(owner)
}

#[test]
fn failed_retained_recovery_never_replays_even_after_a_new_fence() -> Result<(), String> {
    use std::cell::Cell;
    use umac_recovery::run_recoveries;
    use wireless_ath12k::htt::umac_recovery::Stage;

    for fault in [Fault::Recover, Fault::Restart] {
        let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
        check(activate(&mut owner))?;
        check(owner.stop(&mut ()))?;
        trace.borrow_mut().fenced = true;
        assert!(check(owner.poll_fence(&mut ()))?);
        run_recoveries([BOOT, PARTNER], &Rc::new(Cell::new(0)), 2, |permit| {
            if permit.setup().boot() != BOOT {
                return Ok(true);
            }
            if permit.stage() == Stage::PostResetStart {
                if permit.serial() != NonZeroU64::MIN {
                    assert_eq!(
                        owner.reconcile_recovery_tx(&mut (), permit, usize::MAX, |_| Ok(())),
                        Err(OperationError::Local(Error::Identity))
                    );
                } else if fault == Fault::Recover {
                    assert!(check(owner.reconcile_recovery_tx(
                        &mut (),
                        permit,
                        usize::MAX,
                        |_| Ok(())
                    ))?);
                    trace.borrow_mut().fault = Some(fault);
                    assert_eq!(
                        owner.restore_recovery(&mut (), permit),
                        Err(OperationError::Backend(fault))
                    );
                    assert_eq!(owner.phase(), Phase::Faulted);
                } else {
                    assert!(check(owner.reconcile_recovery_tx(
                        &mut (),
                        permit,
                        usize::MAX,
                        |_| Ok(())
                    ))?);
                    check(owner.restore_recovery(&mut (), permit))?;
                    let mut batch = [Some(buffer(0x7000, "fresh")?)];
                    assert_eq!(check(owner.refill_tx(&mut batch))?, 1);
                }
            }
            if permit.stage() == Stage::PostResetComplete
                && permit.serial() == NonZeroU64::MIN
                && fault == Fault::Restart
            {
                trace.borrow_mut().fault = Some(fault);
                assert_eq!(
                    owner.restart(&mut (), permit),
                    Err(OperationError::Backend(fault))
                );
                assert_eq!(owner.phase(), Phase::Faulted);
            }
            if owner.phase() == Phase::Faulted {
                trace.borrow_mut().fault = None;
                check(owner.stop(&mut ()))?;
                assert!(check(owner.poll_fence(&mut ()))?);
                check(owner.drain_tx(DrainMode::Restart, drop))?;
            }
            Ok(true)
        })?;
        let count = trace
            .borrow()
            .events
            .iter()
            .filter(|e| matches!(e, Step::Recover(_)))
            .count();
        assert_eq!(count, 1);
        drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    }
    Ok(())
}

#[test]
fn retained_tx_reconciliation_requires_fresh_fence_for_each_prefix() -> Result<(), String> {
    use std::cell::Cell;
    use umac_recovery::run_recoveries;
    use wireless_ath12k::htt::umac_recovery::Stage;

    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(activate(&mut owner))?;
    let capacity = owner.tx_free();
    let mut batch = [
        Some(buffer(0x7000, "first")?),
        Some(buffer(0x8000, "second")?),
    ];
    assert_eq!(check(owner.refill_tx(&mut batch))?, 2);
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    let mut retired = Vec::new();
    run_recoveries([BOOT, PARTNER], &Rc::new(Cell::new(0)), 1, |permit| {
        if permit.setup().boot() == BOOT && permit.stage() == Stage::PostResetStart {
            assert!(!check(owner.reconcile_recovery_tx(
                &mut (),
                permit,
                1,
                |buffer| {
                    retired.push(buffer.owner);
                    Ok(())
                }
            ))?);
            assert_eq!(retired, ["first"]);
            assert_eq!(owner.tx_free(), capacity - 1);
            // The real external fence was lost after the first prefix.
            trace.borrow_mut().fenced = false;
            assert_eq!(
                owner.reconcile_recovery_tx(&mut (), permit, usize::MAX, |buffer| {
                    retired.push(buffer.owner);
                    Err(buffer)
                }),
                Err(OperationError::Local(Error::Phase))
            );
            assert_eq!(owner.tx_free(), capacity - 1);
            assert_eq!(owner.phase(), Phase::Faulted);
            trace.borrow_mut().fenced = true;
            check(owner.stop(&mut ()))?;
            assert!(check(owner.poll_fence(&mut ()))?);
            assert_eq!(
                owner.reconcile_recovery_tx(&mut (), permit, usize::MAX, |buffer| {
                    retired.push(buffer.owner);
                    Err(buffer)
                }),
                Err(OperationError::Local(Error::Identity))
            );
        }
        Ok(true)
    })?;
    assert_eq!(
        owner.drain_tx(DrainMode::Restart, |packet| retired.push(packet.owner)),
        Err(wireless_ath12k::cookie_pool::Error::Inactive)
    );
    let recovery = check(quiescence::fenced_group(&[BOOT, PARTNER]))?;
    let proof = recovery.quiesced().ok_or("group proof")?;
    check(owner.drain_tx(DrainMode::Reset(proof), |packet| retired.push(packet.owner)))?;
    assert_eq!(retired, ["first", "second"]);
    assert!(
        !trace
            .borrow()
            .events
            .iter()
            .any(|e| matches!(e, Step::Recover(_)))
    );
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    Ok(())
}

#[test]
fn rejected_retained_tx_owner_stays_in_original_cookie_slot() -> Result<(), String> {
    use std::cell::Cell;
    use umac_recovery::run_recoveries;
    use wireless_ath12k::htt::umac_recovery::Stage;

    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(activate(&mut owner))?;
    let capacity = owner.tx_free();
    let mut batch = [
        Some(buffer(0x7000, "accepted")?),
        Some(buffer(0x8000, "rejected")?),
    ];
    assert_eq!(check(owner.refill_tx(&mut batch))?, 2);
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    let mut retired = Vec::new();
    run_recoveries([BOOT, PARTNER], &Rc::new(Cell::new(0)), 1, |permit| {
        if permit.setup().boot() == BOOT && permit.stage() == Stage::PostResetStart {
            assert_eq!(
                owner.reconcile_recovery_tx(&mut (), permit, usize::MAX, |buffer| {
                    if buffer.owner == "rejected" {
                        Err(buffer)
                    } else {
                        retired.push(buffer.owner);
                        Ok(())
                    }
                }),
                Err(OperationError::Ownership(
                    wireless_ath12k::cookie_pool::Error::RetirementRejected
                ))
            );
            assert_eq!(retired, ["accepted"]);
            assert_eq!(owner.tx_free(), capacity - 1);
            assert_eq!(owner.phase(), Phase::Faulted);
            check(owner.stop(&mut ()))?;
            assert!(check(owner.poll_fence(&mut ()))?);
            assert_eq!(
                owner.reconcile_recovery_tx(&mut (), permit, usize::MAX, |buffer| {
                    retired.push(buffer.owner);
                    Err(buffer)
                }),
                Err(OperationError::Local(Error::Identity))
            );
        }
        Ok(true)
    })?;
    assert_eq!(
        owner.drain_tx(DrainMode::Restart, |packet| retired.push(packet.owner)),
        Err(wireless_ath12k::cookie_pool::Error::Inactive)
    );
    let recovery = check(quiescence::fenced_group(&[BOOT, PARTNER]))?;
    let proof = recovery.quiesced().ok_or("group proof")?;
    check(owner.drain_tx(DrainMode::Reset(proof), |packet| retired.push(packet.owner)))?;
    assert_eq!(retired, ["accepted", "rejected"]);
    assert!(
        !trace
            .borrow()
            .events
            .iter()
            .any(|e| matches!(e, Step::Recover(_)))
    );
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    Ok(())
}

#[test]
fn retained_tx_join_does_not_authorize_later_restore_after_fence_loss() -> Result<(), String> {
    use std::cell::Cell;
    use umac_recovery::run_recoveries;
    use wireless_ath12k::htt::umac_recovery::Stage;

    let (mut owner, trace) = fixture(NonZeroU64::MIN)?;
    check(activate(&mut owner))?;
    let mut batch = [Some(buffer(0x7000, "original")?)];
    assert_eq!(check(owner.refill_tx(&mut batch))?, 1);
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    run_recoveries([BOOT, PARTNER], &Rc::new(Cell::new(0)), 1, |permit| {
        if permit.setup().boot() == BOOT && permit.stage() == Stage::PostResetStart {
            assert!(check(owner.reconcile_recovery_tx(
                &mut (),
                permit,
                usize::MAX,
                |_| Ok(())
            ))?);
            trace.borrow_mut().fenced = false;
            assert_eq!(
                owner.restore_recovery(&mut (), permit),
                Err(OperationError::Local(Error::Phase))
            );
            trace.borrow_mut().fenced = true;
            check(owner.stop(&mut ()))?;
            assert!(check(owner.poll_fence(&mut ()))?);
            assert_eq!(
                owner.restore_recovery(&mut (), permit),
                Err(OperationError::Local(Error::Identity))
            );
        }
        Ok(true)
    })?;
    assert!(
        trace
            .borrow()
            .events
            .iter()
            .all(|e| !matches!(e, Step::Recover(_)))
    );
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    Ok(())
}
