// SPDX-License-Identifier: GPL-2.0-only
//! Exercise the real startup, HTC reservation, CE publication, ordered
//! ingress and exchange owner with a captured WBE calibration response.
//! Only the platform registers, DMA storage and firmware peer are fixtures.

use core::num::{NonZeroU8, NonZeroU16, NonZeroU64};
use std::{cell::RefCell, rc::Rc};
use wireless_ath12k::{
    calibration_cache::{
        Context,
        exchange::{
            self, Progress,
            owner::{Error, Owner, Reserved},
        },
    },
    ce_hw::{self, Chip},
    ce_owner::{self, Buffer, CpuReceived, Identity, OwnerSlot, Rx, RxIo, StatusIo, Tx, TxIo},
    ce_wire::Window,
    cookie_hw::{self, GroupLayout, Member as CookieMember, Table, Tables},
    diagnostic_catalog::Profile,
    dp_lmac,
    dynamic_link::group_probe::GroupProbe,
    firmware_boot::{Boot, Calibration, Grants, HostSettings, M3Loader, MemoryMode, Policy},
    firmware_memory::{Bus, FixedLayout, Reservation, Reservations},
    htc::Service,
    htc_ingress::Ingress,
    htt::MetadataVersion,
    platform_lifecycle::{Inventory, MAX_DEVICES},
    qmi::{Datagram, Header, Kind, MemoryGrant, MemoryType, MessageId},
    qmi_download::{BoardKind, File, MAX_DATAGRAM_BYTES},
    qmi_group::{Group, Member},
    qmi_session,
    qmi_target::Image,
    qmi_wlan::OperatingMode,
    rx_link,
    srng::{DestinationIo, RemoteIo, Slot, SourceIo},
    srng_hw::{self, DmaRegion},
    transport::{self, BootIdentity, Radio, Transport, TransportSlot},
    wmi_init::{Decap, MemoryProfile},
};
use wireless_mac80211::telemetry::{Clock, Stamp};

#[path = "support/board_raw.rs"]
mod board_raw;

static IPQ_BOARD: [u8; 0xf800] = board_raw::raw(1, 0x26);

#[path = "support/ce_fixture.rs"]
mod ce_fixture;
#[path = "support/cookie_hw.rs"]
mod cookie_fixture;
#[expect(
    dead_code,
    reason = "use the original peer response fixture through boot-owned ingress"
)]
#[path = "support/htc.rs"]
mod htc_fixture;
#[expect(
    dead_code,
    reason = "reuse original startup fixtures without unrelated exercises"
)]
#[path = "support/wmi_init.rs"]
mod wmi_fixture;

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const OTHER: BootIdentity = BootIdentity {
    generation: NonZeroU64::MIN.saturating_add(1),
    ..BOOT
};
const ORIGIN: qmi_session::Identity = qmi_session::Identity {
    boot: BOOT,
    endpoint: qmi_session::Endpoint { node: 1, port: 3 },
    incarnation: NonZeroU64::MIN,
};
const GOOD: &[u8] = &[2, 4, 0, 0, 0, 0, 0];
const FIXTURE: &[u8; 1836] = include_bytes!("support/calibration-wbe-ipq5332.bin");

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

// A calibration-only or startup frame must never sample the manual
// uplink trigger clock. Check every dispatch, including rejected frames.
fn receive_calibration(
    ingress: &mut Ingress<Box<TransportSlot>>,
    group: &mut GroupProbe,
    packet: CpuReceived<Vec<u8>>,
) -> wireless_ath12k::htc_ingress::Received<Vec<u8>> {
    let sampled = core::cell::Cell::new(false);
    let received = ingress.receive(packet, None, group, || {
        sampled.set(true);
        Stamp {
            clock: Clock {
                domain: NonZeroU64::MIN,
                hz: NonZeroU64::MIN,
            },
            ticks: 0,
        }
    });
    assert!(
        !sampled.get(),
        "calibration ingress sampled an unrelated UL OFDMA clock"
    );
    received
}

const fn indication(message: MessageId, payload: &[u8]) -> Datagram<'_> {
    Datagram {
        header: Header {
            kind: Kind::Indication,
            transaction: 0,
            message,
        },
        payload,
    }
}

fn accept(
    boot: &mut Boot<&[u8]>,
    ticket: qmi_session::Ticket,
    payload: &[u8],
) -> Result<(), String> {
    check(boot.publish(ticket))?;
    check(boot.response(
        ORIGIN,
        Datagram {
            header: Header {
                kind: Kind::Response,
                ..ticket.header()
            },
            payload,
        },
    ))?;
    Ok(())
}

fn download_board(boot: &mut Boot<&'static [u8]>, scratch: &mut [u8]) -> Result<(), String> {
    for (kind, bytes) in [
        (BoardKind::Regdb, &[1, 2, 3][..]),
        (BoardKind::Binary, &IPQ_BOARD[..]),
    ] {
        check(boot.start_file(File::Board {
            board_id: 0xff,
            kind,
            bytes,
        }))?;
        while boot.file_active() {
            let (ticket, _) = check(boot.prepare_file(scratch))?;
            accept(boot, ticket, GOOD)?;
        }
    }
    Ok(())
}

fn firmware() -> Result<Boot<&'static [u8]>, String> {
    // The control peer acknowledges real typed boot requests. The same
    // process owns the memory grants and all original CE init witnesses.
    let mut boot = Boot::new(
        ORIGIN,
        Policy {
            calibration: Calibration::None,
            memory: MemoryMode::Fixed,
            auxiliary: false,
            m3: M3Loader::Remoteproc,
            chip: Chip::Ipq5332,
        },
    );
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(BOOT);
    let inventory = check(Inventory::new(&boots))?;
    let mut group = check(Group::new(
        0,
        &inventory,
        &[Member {
            boot: BOOT,
            chip_id: 1,
            wsi_index: 0,
            default_radios: NonZeroU8::MIN,
            firmware_mlo: Some(false),
            max_peers: 64,
        }],
        false,
    ))?;
    check(group.connect(ORIGIN))?;
    let mut scratch = vec![0; MAX_DATAGRAM_BYTES.max(2048)];
    let (ticket, _) = check(boot.prepare_phy(&mut scratch))?;
    accept(&mut boot, ticket, &[2, 4, 0, 0, 0, 0, 0, 0x10, 1, 0, 1])?;
    let (ticket, _) = check(boot.prepare_registration(&mut scratch))?;
    accept(&mut boot, ticket, GOOD)?;
    check(boot.observe_group(&mut group))?;
    check(group.seal())?;
    let (ticket, _) = check(boot.prepare_host(
        &group,
        HostSettings {
            memory_mode: 2,
            calibration_done: 0,
            internal_sleep_clock: false,
            features: None,
            platform_name: None,
        },
        &mut scratch,
    ))?;
    accept(&mut boot, ticket, GOOD)?;
    let memory = check(boot.memory_request(
        ORIGIN,
        indication(
            MessageId::REQUEST_MEMORY,
            &[1, 10, 0, 1, 0, 16, 0, 0, 1, 0, 0, 0, 0],
        ),
    ))?;
    let address = 0x10_0000;
    let layout = check(FixedLayout::new(
        memory.request(),
        Reservations {
            bus: Bus::HybridQ6,
            host_ddr: check(Reservation::new(address, 65536))?,
            bdf_address: NonZeroU64::new(address).ok_or("address")?,
            m3_dump: None,
            mlo_global: None,
        },
    ))?;
    let (ticket, _) = check(boot.prepare_memory(
        &memory,
        Grants::Fixed {
            layout,
            grants: &[MemoryGrant {
                address,
                size: 4096,
                kind: MemoryType::DDR,
                restore: 0,
            }],
        },
        &mut scratch,
    ))?;
    accept(&mut boot, ticket, GOOD)?;
    check(boot.ready_indication(ORIGIN, indication(MessageId::MEMORY_READY, &[])))?;
    let (ticket, _) = check(boot.prepare_target(&mut scratch))?;
    accept(&mut boot, ticket, GOOD)?;
    download_board(&mut boot, &mut scratch)?;
    let (ticket, _) = check(boot.prepare_image(Image::RemoteprocM3, &mut scratch))?;
    accept(&mut boot, ticket, GOOD)?;
    check(boot.ready_indication(ORIGIN, indication(MessageId::FIRMWARE_READY, &[])))?;
    let (ticket, _) = check(boot.prepare_logging(true, &mut scratch))?;
    accept(&mut boot, ticket, GOOD)?;
    let (ticket, _) = check(boot.prepare_configuration(&mut scratch))?;
    accept(&mut boot, ticket, GOOD)?;
    let (ticket, _) = check(boot.prepare_start(OperatingMode::Normal, &mut scratch))?;
    accept(&mut boot, ticket, GOOD)?;
    Ok(boot)
}

struct Registers;
impl srng_hw::Io for Registers {
    type Error = core::convert::Infallible;
    fn write32(&mut self, _: srng_hw::Register, _: u32) -> Result<(), Self::Error> {
        Ok(())
    }
    fn read32(&mut self, _: srng_hw::Register) -> Result<u32, Self::Error> {
        Ok(0)
    }
    fn zero_dma(&mut self, _: DmaRegion) -> Result<(), Self::Error> {
        Ok(())
    }
    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl cookie_hw::Io for Registers {
    type Error = core::convert::Infallible;
    fn prepare_spt(&mut self, _: BootIdentity, _: cookie_hw::Page) -> Result<(), Self::Error> {
        Ok(())
    }
    fn publish_dma(&mut self, _: BootIdentity) -> Result<(), Self::Error> {
        Ok(())
    }
    fn write_ppt(
        &mut self,
        _: BootIdentity,
        entries: impl Iterator<Item = (u32, u32)>,
    ) -> Result<(), Self::Error> {
        for _ in entries {}
        Ok(())
    }
}

#[derive(Debug, Default)]
struct Ring {
    remote: u32,
    published: Vec<u32>,
    fail: bool,
    length: u16,
}

#[derive(Clone, Debug, Default)]
struct BusIo(Rc<RefCell<Ring>>);
impl RemoteIo for BusIo {
    fn read_remote(&mut self) -> u32 {
        self.0.borrow().remote
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for BusIo {
    fn publish_head(&mut self, words: u32) {
        self.0.borrow_mut().published.push(words);
    }
}
impl DestinationIo for BusIo {
    fn publish_tail(&mut self, words: u32) {
        self.0.borrow_mut().published.push(words);
    }
}
impl TxIo for BusIo {
    type Error = &'static str;
    fn write_source(&mut self, _: Slot, _: &[u8; 12]) -> Result<(), Self::Error> {
        if self.0.borrow().fail {
            Err("descriptor write")
        } else {
            Ok(())
        }
    }
}
impl RxIo for BusIo {
    type Error = &'static str;
    fn write_destination(&mut self, _: Slot, _: [u8; 8]) -> Result<(), Self::Error> {
        Ok(())
    }
}
impl StatusIo for BusIo {
    type Error = &'static str;
    fn read_status(&mut self, _: Slot) -> Result<[u8; 16], Self::Error> {
        let mut bytes = [0; 16];
        bytes[..4]
            .copy_from_slice(&(0x200 | (u32::from(self.0.borrow().length) << 16)).to_le_bytes());
        Ok(bytes)
    }
    fn clear_length(&mut self, _: Slot, _: [u8; 4]) -> Result<(), Self::Error> {
        self.0.borrow_mut().length = 0;
        Ok(())
    }
}

type TxOwner = Tx<[u8; 40], BusIo, Vec<OwnerSlot<[u8; 40]>>>;
type RxOwner = Rx<Vec<u8>, BusIo, BusIo, Vec<OwnerSlot<Vec<u8>>>>;

struct Receive {
    owner: RxOwner,
    dest: BusIo,
    status: BusIo,
    next: u32,
}
impl Receive {
    fn new(initialized: ce_hw::InitializedRx) -> Result<Self, String> {
        let (dest, status) = (BusIo::default(), BusIo::default());
        let count = initialized.parameters().0.geometry.entries();
        let slots = (0..count).map(|_| OwnerSlot::default()).collect();
        let owner = check(Rx::new(&mut Some((
            initialized,
            dest.clone(),
            status.clone(),
            slots,
        ))))?;
        Ok(Self {
            owner,
            dest,
            status,
            next: 0,
        })
    }

    fn complete(&mut self, bytes: &[u8]) -> Result<CpuReceived<Vec<u8>>, String> {
        let id = self.owner.identity();
        let length = check(u16::try_from(bytes.len()))?;
        let mut dma = bytes.to_vec();
        // Nonzero padding distinguishes original completion extent from
        // the allocation extent. Neither HTC nor the owner may include it.
        dma.resize(2048, 0xa5);
        let window = check(Window::new(
            0x40_0000,
            NonZeroU16::new(2048).ok_or("window")?,
        ))?;
        assert!(check(
            self.owner.stage(id, &mut Some(Buffer::new(window, dma)))
        )?);
        assert_eq!(check(self.owner.publish(id))?, 1);
        self.next = (self.next + 1) % self.owner.entries();
        self.dest.0.borrow_mut().remote = self.next * 2;
        self.status.0.borrow_mut().remote = self.next * 4;
        self.status.0.borrow_mut().length = length;
        check(self.owner.refresh(id))?;
        let complete = check(self.owner.complete(id))?.ok_or("RX completion")?;
        assert_eq!(check(self.owner.release(id))?, 1);
        check(complete.sync(|owner, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(owner)))
    }
}

struct Harness {
    ingress: Ingress<Box<TransportSlot>>,
    group: GroupProbe,
    tx: TxOwner,
    tx_bus: BusIo,
    raw: Receive,
    htc: Receive,
    wmi: Receive,
}

impl Harness {
    fn new() -> Result<Self, String> {
        let mut boot = firmware()?;
        let setup = check(ce_fixture::device_setup(BOOT, Chip::Ipq5332))?;
        let mut slots = core::array::from_fn(|_| None);
        let mut device =
            check(check(ce_hw::DevicePlan::new(&setup))?.initialize(&mut Registers, &mut slots))?;
        let tx = check(device.take(4))?
            .and_then(|pipe| pipe.tx)
            .ok_or("HTT TX")?;
        let raw = check(device.take(5))?
            .and_then(|pipe| pipe.rx)
            .ok_or("raw HTT RX")?;
        let htc = check(device.take(1))?
            .and_then(|pipe| pipe.rx)
            .ok_or("HTC RX")?;
        let wmi = check(device.take(2))?
            .and_then(|pipe| pipe.rx)
            .ok_or("WMI RX")?;
        for pipe in 0..ce_hw::PIPE_COUNT {
            let _ = check(device.take(check(u8::try_from(pipe))?))?;
        }
        let tx_bus = BusIo::default();
        let slots = (0..tx.parameters().geometry.entries())
            .map(|_| OwnerSlot::default())
            .collect();
        let tx = check(Tx::new(&mut Some((tx, tx_bus.clone(), slots))))?;
        let mut h = Self {
            ingress: check(Ingress::new(BOOT, Box::new(TransportSlot::EMPTY)))?,
            group: GroupProbe::new(&check(Inventory::new(&[Some(BOOT), None, None]))?),
            tx,
            tx_bus,
            raw: Receive::new(raw)?,
            htc: Receive::new(htc)?,
            wmi: Receive::new(wmi)?,
        };
        check(boot.confirm_hif(ORIGIN, check(device.confirm_hif_started())?))?;
        // Original Ready and all required HTC connections. All RX events
        // go through the original bounded CE completion and ingress owner.
        let ready = [
            0, 2, 16, 0, 8, 0, 0, 0, 1, 0, 128, 0, 0, 1, 9, 0, 1, 4, 0, 0, 0, 3, 0, 0,
        ];
        let event = receive_calibration(&mut h.ingress, &mut h.group, h.htc.complete(&ready)?);
        check(event.result())?;
        assert!(check(h.ingress.activate(&mut boot, ORIGIN))?);
        // Model the completed startup CE doorbells; runtime calibration
        // uses the real ring submission below.
        for (service, endpoint) in [(Service::HTT, 8), (Service::WMI, 1)] {
            let pending = check(h.ingress.next_control())?.ok_or("connection")?;
            check(check(h.ingress.transport_mut())?.published(pending.into_reservation(), None))?;
            let reply = htc_fixture::response(service, endpoint, 2048);
            check(
                receive_calibration(&mut h.ingress, &mut h.group, h.htc.complete(&reply)?).result(),
            )?;
        }
        let setup = check(h.ingress.next_control())?.ok_or("setup")?;
        check(check(h.ingress.transport_mut())?.published(setup.into_reservation(), None))?;
        Ok(h)
    }

    fn transport(&mut self) -> Result<&mut Transport, String> {
        check(self.ingress.transport_mut())
    }

    fn acknowledge_radio(
        &mut self,
    ) -> Result<(wireless_ath12k::dp_hw::Initialized, cookie_hw::Programmed), String> {
        // The shared synthetic capability fixture normally advertises
        // PDEV 42; here advertise the physically observed target PDEV 1,
        // keeping the distinct hardware link field intact.
        let mut events = wmi_fixture::discovery_events()?;
        let positions = events[1]
            .windows(4)
            .enumerate()
            .filter_map(|(i, bytes)| (bytes == [42, 0, 1, 0]).then_some(i))
            .collect::<Vec<_>>();
        let [offset] = positions.as_slice() else {
            return Err("unique pdev/link field".into());
        };
        events[1][*offset] = 1;
        let endpoint = self
            .transport()?
            .service_endpoint(Service::WMI)
            .ok_or("WMI endpoint")?;
        for event in events {
            let frame = wmi_fixture::htc_event(endpoint, &event)?;
            check(
                receive_calibration(
                    &mut self.ingress,
                    &mut self.group,
                    self.wmi.complete(&frame)?,
                )
                .result(),
            )?;
        }
        let plan = check(self.transport()?.wmi_plan(
            Chip::Ipq5332,
            MemoryProfile::Low256,
            Decap::NativeWifi,
        ))?
        .ok_or("discovery")?;
        assert_eq!(plan.radio().pdev(), 1);
        let hardware = wmi_fixture::hardware(plan)?;
        let mut links = [rx_link::State::Vacant; 2];
        let idle = wmi_fixture::idle(&hardware, &mut links)?;
        let lookup = wmi_fixture::lookup(&hardware)?;
        let layout = check(GroupLayout::new(&[CookieMember {
            boot: BOOT,
            profile: plan.profile(),
        }]))?;
        let pages = cookie_fixture::pages(layout.members().next().ok_or("cookie member")?, 0, 1)?;
        let tables = [Table {
            cmem: hardware.cmem(),
            pages: &pages,
        }];
        let cookies = check(check(Tables::new(&layout, &tables))?.program(&mut Registers))?;
        let init = check(
            self.transport()?
                .prepare_init(&hardware, &idle, &lookup, &cookies),
        )?;
        check(self.transport()?.published(init.into_reservation(), None))?;
        let ready = wmi_fixture::ready(endpoint, 0)?;
        check(
            receive_calibration(
                &mut self.ingress,
                &mut self.group,
                self.wmi.complete(&ready)?,
            )
            .result(),
        )?;
        Ok((hardware, cookies))
    }

    fn negotiate_htt(&mut self) -> Result<(), String> {
        let version = check(self.transport()?.prepare_htt_version(MetadataVersion::V2))?;
        check(
            self.transport()?
                .published(version.into_reservation(), None),
        )?;
        check(
            receive_calibration(
                &mut self.ingress,
                &mut self.group,
                self.raw.complete(&[0, 0, 3, 0])?,
            )
            .result(),
        )?;
        Ok(())
    }

    fn publish_lmac(
        &mut self,
        hardware: &wireless_ath12k::dp_hw::Initialized,
        cookies: &cookie_hw::Programmed,
    ) -> Result<(), String> {
        let rings = check(
            check(dp_lmac::Plan::new(
                hardware,
                dp_lmac::Memory {
                    rings: [
                        check(DmaRegion::new(0x1010_0000, 32768))?,
                        check(DmaRegion::new(0x1012_0000, 65536))?,
                        check(DmaRegion::new(0x1014_0000, 129_472))?,
                    ],
                    write_pointers: check(DmaRegion::new(0x1016_0000, 256))?,
                },
            ))?
            .initialize(&mut Registers),
        )?;
        check(self.transport()?.begin_lmac(&rings, cookies))?;
        while let Some(frame) = check(self.transport()?.prepare_lmac())? {
            check(self.transport()?.published(frame.into_reservation(), None))?;
        }
        assert!(self.transport()?.lmac_published());
        Ok(())
    }

    fn runtime() -> Result<Self, String> {
        let mut h = Self::new()?;
        let (hardware, cookies) = h.acknowledge_radio()?;
        h.negotiate_htt()?;
        h.publish_lmac(&hardware, &cookies)?;
        Ok(h)
    }

    fn submit(
        &mut self,
        pending: &mut Option<ce_owner::HtcSend<[u8; 40]>>,
    ) -> Result<u32, ce_owner::IoError<&'static str>> {
        let transport = self
            .ingress
            .transport_mut()
            .map_err(|_| ce_owner::IoError::Io("ingress closed"))?;
        self.tx.submit_htc(
            self.tx.identity(),
            transport,
            core::slice::from_mut(pending),
            None,
        )
    }
}

const CONTEXT: Context = Context {
    radio: Radio {
        boot: BOOT,
        firmware_pdev: 1,
    },
    chip: Chip::Ipq5332,
    phy: None,
    board: None,
    configuration: None,
    calibration: None,
    stamp: Stamp {
        clock: Clock {
            domain: NonZeroU64::MIN,
            hz: NonZeroU64::MIN.saturating_add(999_999),
        },
        ticks: 10,
    },
};

fn map(reserved: Reserved) -> Result<ce_owner::HtcSend<[u8; 40]>, String> {
    assert_eq!(
        reserved.identity(),
        Identity {
            boot: BOOT,
            pipe: 4
        }
    );
    let bytes = reserved.bytes();
    assert_eq!(&bytes[8..12], &[0x10, 2, 52, 0]);
    assert!(bytes[12..32].iter().all(|&b| b == 0));
    assert_eq!(
        &bytes[32..],
        &reserved.ticket().cookie().get().to_le_bytes()
    );
    assert_eq!(bytes[0], 8);
    assert_eq!(&bytes[2..4], &32_u16.to_le_bytes());
    let window = check(Window::new(
        0x80_0000,
        NonZeroU16::new(40).ok_or("mapping")?,
    ))?;
    Ok(ce_owner::HtcSend {
        buffer: Buffer::new(window, bytes),
        reservation: reserved.into_reservation(),
    })
}

fn response(ticket: exchange::owner::Ticket) -> [u8; 1836] {
    // Preserve all physically observed bytes except the opaque request
    // cookie, which the synthetic target echoes from the original owner.
    let mut bytes = *FIXTURE;
    bytes[4..12].copy_from_slice(&ticket.cookie().get().to_le_bytes());
    bytes
}

#[test]
fn request_requires_original_acknowledged_radio_and_complete_startup() -> Result<(), String> {
    let mut h = Harness::new()?;
    let profile = check(Profile::from_digest(
        Chip::Ipq5332,
        "e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c",
    ))?;
    let mut owner = Owner::new(BOOT, profile, vec![0; 2048]);
    assert_eq!(
        owner.prepare_transport(h.transport()?, CONTEXT).err(),
        Some(Error::Transport(transport::Error::RadioNotReady))
    );
    let (hardware, cookies) = h.acknowledge_radio()?;
    assert_eq!(
        owner.prepare_transport(h.transport()?, CONTEXT).err(),
        Some(Error::Transport(transport::Error::HttNotReady))
    );
    h.negotiate_htt()?;
    assert_eq!(
        owner.prepare_transport(h.transport()?, CONTEXT).err(),
        Some(Error::Transport(transport::Error::LmacNotReady))
    );
    h.publish_lmac(&hardware, &cookies)?;
    assert_eq!(
        h.transport()?.radio_ready().ok_or("radio")?.radio(),
        CONTEXT.radio
    );
    for invalid in [
        Context {
            radio: Radio {
                firmware_pdev: 2,
                ..CONTEXT.radio
            },
            ..CONTEXT
        },
        Context {
            chip: Chip::Qcn6432,
            ..CONTEXT
        },
    ] {
        assert_eq!(
            owner.prepare_transport(h.transport()?, invalid).err(),
            Some(Error::Transport(transport::Error::WrongRadioPlan))
        );
    }
    let stale = Context {
        radio: Radio {
            boot: OTHER,
            ..CONTEXT.radio
        },
        ..CONTEXT
    };
    assert_eq!(
        owner.prepare_transport(h.transport()?, stale).err(),
        Some(Error::WrongBoot)
    );
    assert_eq!(owner.pending_radio(), None);

    Ok(())
}

fn cancel_after_descriptor_failure(
    h: &mut Harness,
    owner: &mut Owner<Vec<u8>>,
) -> Result<exchange::owner::Ticket, String> {
    let cancelled = check(owner.prepare_transport(h.transport()?, CONTEXT))?;
    let cancelled_ticket = cancelled.ticket();
    let mut pending = Some(map(cancelled)?);
    h.tx_bus.0.borrow_mut().fail = true;
    assert_eq!(
        h.submit(&mut pending),
        Err(ce_owner::IoError::Io("descriptor write"))
    );
    assert!(pending.is_some());
    assert_eq!(h.tx_bus.0.borrow().published, [] as [u32; 0]);
    assert_eq!(
        owner.report(cancelled_ticket).err(),
        Some(Error::Unpublished)
    );
    check(
        h.transport()?
            .cancel(pending.take().ok_or("pending")?.reservation, None),
    )?;
    check(owner.cancel_unpublished(cancelled_ticket))?;
    assert_eq!(owner.pending_radio(), None);

    Ok(cancelled_ticket)
}

#[test]
fn original_ce_publication_and_ingress_own_calibration_exchange() -> Result<(), String> {
    let mut h = Harness::runtime()?;
    let profile = check(Profile::from_digest(
        Chip::Ipq5332,
        "e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c",
    ))?;
    let mut owner = Owner::new(BOOT, profile, vec![0; 2048]);
    let cancelled_ticket = cancel_after_descriptor_failure(&mut h, &mut owner)?;
    let stale = Context {
        radio: Radio {
            boot: OTHER,
            ..CONTEXT.radio
        },
        ..CONTEXT
    };
    let reserved = check(owner.prepare_transport(h.transport()?, CONTEXT))?;
    let ticket = reserved.ticket();
    assert_ne!(ticket.cookie(), cancelled_ticket.cookie());
    let endpoint = h
        .transport()?
        .service_endpoint(Service::HTT)
        .ok_or("HTT endpoint")?;
    let credits = h.transport()?.available(endpoint);
    let mut pending = Some(map(reserved)?);
    h.tx_bus.0.borrow_mut().fail = false;
    assert_eq!(check(h.submit(&mut pending))?, 1);
    assert!(pending.is_none());
    assert_eq!(h.tx_bus.0.borrow().published, [4]);

    let old = receive_calibration(
        &mut h.ingress,
        &mut h.group,
        h.raw.complete(&response(cancelled_ticket))?,
    );
    assert_eq!(
        check(owner.observe_event(BOOT, CONTEXT, check(old.result())?, old.owner()))?,
        Progress::Unrelated
    );

    // A real WMI service cannot complete the HTT transaction, even if its
    // payload is byte-for-byte identical to the expected reply.
    let wmi_endpoint = h.transport()?.service_endpoint(Service::WMI).ok_or("WMI")?;
    let wmi = wmi_fixture::htc_event(wmi_endpoint, &response(ticket))?;
    let event = receive_calibration(&mut h.ingress, &mut h.group, h.wmi.complete(&wmi)?);
    assert_eq!(
        check(owner.observe_event(BOOT, CONTEXT, check(event.result())?, event.owner()))?,
        Progress::Unrelated
    );

    let now = Context {
        stamp: Stamp {
            ticks: 20,
            ..CONTEXT.stamp
        },
        ..CONTEXT
    };
    let event = receive_calibration(
        &mut h.ingress,
        &mut h.group,
        h.raw.complete(&response(ticket))?,
    );
    let event_kind = check(event.result())?;
    assert_eq!(
        check(owner.observe_event(OTHER, stale, event_kind, event.owner()))?,
        Progress::Unrelated
    );
    assert_eq!(
        check(owner.observe_event(BOOT, now, event_kind, event.owner()))?,
        Progress::Complete
    );
    // Actual CE doorbell already happened; ordered RX races its receipt.
    assert_eq!(owner.report(ticket).err(), Some(Error::Unpublished));
    check(owner.published(ticket))?;
    let report = check(owner.report(ticket))?;
    assert_eq!(report.context, now);
    assert_eq!(report.raw(), &FIXTURE[16..]);
    check(owner.retire(ticket))?;
    assert_eq!(h.transport()?.available(endpoint), credits);
    // DMA retirement remains independent of the statistics transaction.
    h.tx_bus.0.borrow_mut().remote = 4;
    assert_eq!(check(h.tx.refresh(h.tx.identity()))?, 1);
    let mapped = check(h.tx.complete(h.tx.identity()))?
        .ok_or("original TX owner")?
        .into_owner();
    assert_eq!(&mapped[32..], &ticket.cookie().get().to_le_bytes());
    Ok(())
}

#[test]
fn framed_htt_ingress_uses_only_original_extent_and_rejects_lost_packet() -> Result<(), String> {
    let mut h = Harness::runtime()?;
    let profile = check(Profile::from_digest(
        Chip::Ipq5332,
        "e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c",
    ))?;
    let mut owner = Owner::new(BOOT, profile, vec![0; 2048]);
    let reserved = check(owner.prepare_transport(h.transport()?, CONTEXT))?;
    let ticket = reserved.ticket();
    assert_eq!(check(h.submit(&mut Some(map(reserved)?)))?, 1);
    check(owner.published(ticket))?;
    let endpoint = h
        .transport()?
        .service_endpoint(Service::HTT)
        .ok_or("HTT endpoint")?;
    let frame = wmi_fixture::htc_event(endpoint, &response(ticket))?;
    let event = receive_calibration(&mut h.ingress, &mut h.group, h.htc.complete(&frame)?);
    let kind = check(event.result())?;
    assert_eq!(
        check(owner.observe_event(BOOT, CONTEXT, kind, event.owner()))?,
        Progress::Complete
    );
    assert_eq!(check(owner.report(ticket))?.raw(), &FIXTURE[16..]);
    // Losing an unrelated later extent after a complete original report
    // cannot retroactively invalidate that already validated snapshot.
    assert_eq!(
        owner.observe_event(BOOT, CONTEXT, kind, &event.owner()[..15]),
        Err(Error::Exchange(exchange::Error::Terminal))
    );
    assert_eq!(check(owner.report(ticket))?.raw(), &FIXTURE[16..]);
    check(owner.retire(ticket))?;
    h.tx_bus.0.borrow_mut().remote = 4;
    assert_eq!(check(h.tx.refresh(h.tx.identity()))?, 1);
    let _ = check(h.tx.complete(h.tx.identity()))?.ok_or("original TX owner")?;

    let reserved = check(owner.prepare_transport(h.transport()?, CONTEXT))?;
    let ticket = reserved.ticket();
    assert_eq!(check(h.submit(&mut Some(map(reserved)?)))?, 1);
    check(owner.published(ticket))?;
    let frame = wmi_fixture::htc_event(endpoint, &response(ticket))?;
    let event = receive_calibration(&mut h.ingress, &mut h.group, h.htc.complete(&frame)?);
    let kind = check(event.result())?;
    assert_eq!(
        owner.observe_event(BOOT, CONTEXT, kind, &event.owner()[..15]),
        Err(Error::InvalidExtent)
    );
    assert_eq!(
        owner.report(ticket).err(),
        Some(Error::Exchange(exchange::Error::Invalidated))
    );
    assert_eq!(
        owner.observe_event(BOOT, CONTEXT, kind, event.owner()),
        Err(Error::Exchange(exchange::Error::Terminal))
    );
    check(owner.retire(ticket))?;
    h.tx_bus.0.borrow_mut().remote = 8;
    assert_eq!(check(h.tx.refresh(h.tx.identity()))?, 1);
    let _ = check(h.tx.complete(h.tx.identity()))?.ok_or("original TX owner")?;
    Ok(())
}

#[test]
fn response_before_original_doorbell_cannot_be_published() -> Result<(), String> {
    let mut h = Harness::runtime()?;
    let profile = check(Profile::from_digest(
        Chip::Ipq5332,
        "e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c",
    ))?;
    let mut owner = Owner::new(BOOT, profile, vec![0; 2048]);
    let reserved = check(owner.prepare_transport(h.transport()?, CONTEXT))?;
    let ticket = reserved.ticket();
    let pending = map(reserved)?;
    check(owner.validate_publication(ticket))?;
    let event = receive_calibration(
        &mut h.ingress,
        &mut h.group,
        h.raw.complete(&response(ticket))?,
    );
    assert_eq!(
        check(owner.observe_event(BOOT, CONTEXT, check(event.result())?, event.owner()))?,
        Progress::Complete
    );
    assert_eq!(
        owner.validate_publication(ticket),
        Err(Error::PublicationConflict)
    );
    assert_eq!(h.tx_bus.0.borrow().published, [] as [u32; 0]);
    check(h.transport()?.cancel(pending.reservation, None))?;
    assert_eq!(
        owner.cancel_unpublished(ticket),
        Err(Error::PublicationConflict)
    );
    assert_eq!(owner.report(ticket).err(), Some(Error::Unpublished));
    check(owner.abandon(ticket))?;
    assert_eq!(owner.validate_publication(ticket), Err(Error::WrongTicket));
    Ok(())
}
