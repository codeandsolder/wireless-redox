// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    ce_hw::Chip,
    htc::Endpoint,
    transport::BootIdentity,
    wmi::{self, Message, MessageId, Tag, Tlv},
    wmi_init::{Decap, MemoryProfile, Plan, Startup},
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

/// Encode a TLV with raw byte payload, including list and padding fields.
/// # Errors
/// The payload length cannot be represented in the WMI TLV header.
pub fn tlv(tag: Tag, value: &[u8]) -> Result<Vec<u8>, String> {
    let mut buffer = vec![0; 4 + value.len()];
    check(Tlv { tag, value }.write(&mut buffer))?;
    Ok(buffer)
}

/// Encode a word-aligned WMI TLV record.
///
/// # Errors
/// The encoded TLV exceeds its wire-format length.
pub fn record(tag: Tag, words: &[u32]) -> Result<Vec<u8>, String> {
    tlv(
        tag,
        &words
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect::<Vec<_>>(),
    )
}

/// Concatenate encoded TLVs after the WMI event header.
#[must_use = "the encoded event must be passed to the test transport"]
pub fn event(id: MessageId, records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = wmi::Header { id, upper: 0 }.to_wire().to_vec();
    for record in records {
        out.extend_from_slice(record);
    }
    out
}

/// Build the default QCN6432 low-memory initialization plan.
///
/// # Errors
/// Discovery or resource planning rejects the fixture.
pub fn plan(boot: BootIdentity, endpoint: Endpoint) -> Result<Plan, String> {
    profile_plan(boot, endpoint, Chip::Qcn6432, MemoryProfile::Low256)
}

/// Build a plan for the selected hardware and memory profile.
///
/// # Errors
/// Discovery or resource planning rejects the fixture.
pub fn profile_plan(
    boot: BootIdentity,
    endpoint: Endpoint,
    chip: Chip,
    profile: MemoryProfile,
) -> Result<Plan, String> {
    profile_plan_with_link(boot, endpoint, chip, profile, 1)
}

/// Build a plan with the selected hardware link identifier.
///
/// # Errors
/// Discovery or resource planning rejects the fixture.
pub fn profile_plan_with_link(
    boot: BootIdentity,
    endpoint: Endpoint,
    chip: Chip,
    profile: MemoryProfile,
    link: u16,
) -> Result<Plan, String> {
    profile_plan_with_pdev(boot, endpoint, chip, profile, link, 42)
}

/// Drive the real startup parser with link and PDEV identities.
///
/// # Errors
/// A discovery record or resource plan is rejected.
pub fn profile_plan_with_pdev(
    boot: BootIdentity,
    endpoint: Endpoint,
    chip: Chip,
    profile: MemoryProfile,
    link: u16,
    pdev: u16,
) -> Result<Plan, String> {
    let mut startup = Startup::new(boot, endpoint);
    for bytes in discovery_events_with_pdev(link, pdev)? {
        check(startup.receive(boot, endpoint, check(Message::parse(&bytes))?))?;
    }
    check(startup.plan(chip, profile, Decap::NativeWifi))
}

/// Create the default service-ready discovery event pair.
///
/// # Errors
/// A TLV cannot be encoded.
pub fn discovery_events() -> Result<[Vec<u8>; 2], String> {
    discovery_events_with_link(1)
}

/// Create the discovery event pair for a hardware link.
///
/// # Errors
/// A TLV cannot be encoded.
pub fn discovery_events_with_link(link: u16) -> Result<[Vec<u8>; 2], String> {
    discovery_events_with_pdev(link, 42)
}

/// Create discovery events with explicit hardware link and PDEV.
///
/// # Errors
/// A TLV cannot be encoded.
pub fn discovery_events_with_pdev(link: u16, pdev: u16) -> Result<[Vec<u8>; 2], String> {
    let mut fields = [0; 32];
    fields[9] = 4;
    fields[14] = 30;
    let base = event(
        MessageId::SERVICE_READY,
        &[
            record(Tag::SERVICE_READY, &fields)?,
            record(Tag::ARRAY_U32, &[0; 32])?,
        ],
    );
    let mut phy = [0; 59];
    phy[1] = (u32::from(link) << 16) | u32::from(pdev);
    phy[4] = 3;
    phy[12] = 0x5;
    phy[13] = 0x1;
    phy[20] = 0x55;
    phy[21] = 0x15;
    let ext = event(
        MessageId::SERVICE_READY_EXT,
        &[
            record(Tag::SERVICE_READY_EXT, &[0; 19])?,
            record(Tag::SOC_MAC_PHY_HW_MODE_CAPS, &[1, 0])?,
            tlv(
                Tag::ARRAY_STRUCT,
                &record(Tag::HW_MODE_CAPABILITIES, &[0, 1, 7])?,
            )?,
            tlv(Tag::ARRAY_STRUCT, &record(Tag::MAC_PHY_CAPABILITIES, &phy)?)?,
            record(Tag::SOC_HAL_REG_CAPABILITIES, &[1])?,
            tlv(
                Tag::ARRAY_STRUCT,
                &record(
                    Tag::HAL_REG_CAPABILITIES_EXT,
                    &[0, 0, 0, 0, 0, 0, 2400, 2500, 5000, 7100],
                )?,
            )?,
        ],
    );
    Ok([base, ext])
}

/// Frame a firmware event on its actual HTC endpoint.
///
/// # Errors
/// The payload cannot be represented in the HTC header.
pub fn htc_event(endpoint: Endpoint, payload: &[u8]) -> Result<Vec<u8>, String> {
    let header = check(wireless_ath12k::htc::Header::tx(
        endpoint,
        payload.len(),
        0,
        false,
    ))?;
    let mut frame = header.to_wire().to_vec();
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Deliver the service-ready pair to the original transport.
///
/// # Errors
/// Event encoding or transport ingestion fails.
pub fn discover(
    transport: &mut wireless_ath12k::transport::Transport,
    boot: BootIdentity,
    endpoint: Endpoint,
) -> Result<(), String> {
    for payload in discovery_events()? {
        check(transport.receive(boot, 2, &htc_event(endpoint, &payload)?, None))?;
    }
    Ok(())
}

/// Obtain the initialization plan from the live transport.
///
/// # Errors
/// Discovery fails or the expected complete plan is absent.
pub fn live_plan(
    transport: &mut wireless_ath12k::transport::Transport,
    boot: BootIdentity,
    endpoint: Endpoint,
    profile: MemoryProfile,
) -> Result<Plan, String> {
    discover(transport, boot, endpoint)?;
    check(transport.wmi_plan(Chip::Qcn6432, profile, Decap::NativeWifi))?
        .ok_or_else(|| "complete discovery".into())
}

/// Obtain the live plan for a selected hardware link.
///
/// # Errors
/// Discovery fails or the expected complete plan is absent.
pub fn live_plan_on(
    transport: &mut wireless_ath12k::transport::Transport,
    boot: BootIdentity,
    endpoint: Endpoint,
    profile: MemoryProfile,
    hardware_link: u16,
) -> Result<Plan, String> {
    for payload in discovery_events_with_link(hardware_link)? {
        check(transport.receive(boot, 2, &htc_event(endpoint, &payload)?, None))?;
    }
    check(transport.wmi_plan(Chip::Qcn6432, profile, Decap::NativeWifi))?
        .ok_or_else(|| "complete discovery".into())
}

/// Create a READY event with the default peer capacity.
///
/// # Errors
/// WMI or HTC framing fails.
pub fn ready(endpoint: Endpoint, status: u32) -> Result<Vec<u8>, String> {
    ready_with_peers(endpoint, status, 137)
}

/// Create a READY event with explicit firmware status and capacity.
///
/// # Errors
/// WMI or HTC framing fails.
pub fn ready_with_peers(endpoint: Endpoint, status: u32, peers: u32) -> Result<Vec<u8>, String> {
    let mut fields = [0; 13];
    fields[6] = 0x4433_2202;
    fields[7] = 0x6655;
    fields[8] = status;
    fields[9] = 4;
    fields[11] = peers;
    let payload = event(MessageId::READY, &[record(Tag::READY, &fields)?]);
    let mut header = check(wireless_ath12k::htc::Header::tx(
        endpoint,
        payload.len() + 8,
        0,
        false,
    ))?;
    header.flags = 2;
    header.control[0] = 8;
    let mut bytes = header.to_wire().to_vec();
    bytes.extend_from_slice(&payload);
    bytes.extend_from_slice(&[1, 4, 0, 0, endpoint.get(), 2, 0, 0]);
    Ok(bytes)
}

/// Lay out non-overlapping test datapath DMA regions.
///
/// # Errors
/// An address extent, vector or geometry is invalid.
pub fn dp_memory(chip: Chip) -> Result<wireless_ath12k::dp_hw::Memory, String> {
    use wireless_ath12k::{
        dp_hw,
        srng_hw::{DmaRegion, Msi},
    };
    let mut rings = [check(DmaRegion::new(0x1000_0000, 0x20_0000))?; dp_hw::RING_COUNT];
    for (index, ring) in rings.iter_mut().enumerate() {
        let offset = check(u64::try_from(index))? * 0x20_0000;
        *ring = check(DmaRegion::new(0x3000_0000 + offset, 0x20_0000))?;
    }
    Ok(dp_hw::Memory {
        rings,
        read_pointers: check(DmaRegion::new(0x1004_0000, 1024))?,
        msi: (chip == Chip::Qcn6432).then_some(check(dp_hw::MsiVectors::new(&[1, 2, 3, 4].map(
            |data| Msi {
                address: 0x2000_0000,
                data,
            },
        )))?),
    })
}

/// Initialize the actual datapath plan in the test register backend.
///
/// # Errors
/// CMEM, ring planning or publication fails.
pub fn hardware(plan: Plan) -> Result<wireless_ath12k::dp_hw::Initialized, String> {
    use wireless_ath12k::{dp_hw, qmi_target::DeviceMemory};
    let cmem = check(dp_hw::Cmem::new(
        plan.boot(),
        DeviceMemory {
            start: 0x0010_0000,
            size: 8192,
        },
    ))?;
    publish(
        check(dp_hw::Plan::new(plan, cmem, &dp_memory(plan.chip())?))?,
        &mut Hardware,
    )
}

struct Hardware;

impl wireless_ath12k::srng_hw::Io for Hardware {
    type Error = core::convert::Infallible;
    fn write32(
        &mut self,
        _: wireless_ath12k::srng_hw::Register,
        _: u32,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn read32(&mut self, _: wireless_ath12k::srng_hw::Register) -> Result<u32, Self::Error> {
        Ok(0)
    }
    fn zero_dma(&mut self, _: wireless_ath12k::srng_hw::DmaRegion) -> Result<(), Self::Error> {
        Ok(())
    }
    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Initialize the idle-list owner using caller-owned link slots.
///
/// # Errors
/// Link-bank geometry, preparation or publication fails.
pub fn idle<'a>(
    hardware: &wireless_ath12k::dp_hw::Initialized,
    slots: &'a mut [wireless_ath12k::rx_link::State; 2],
) -> Result<wireless_ath12k::dp_idle::Initialized<&'a mut [wireless_ath12k::rx_link::State]>, String>
{
    use wireless_ath12k::{dp_idle, srng_hw::DmaRegion};
    let regions = [check(DmaRegion::new(0x7000_0000, 256))?];
    let plan = check(dp_idle::Plan::new(
        hardware,
        0,
        check(DmaRegion::new(0x7100_0000, 24))?,
        &regions,
    ))?;
    let mut storage = [const { None }; dp_idle::MAX_BANKS];
    storage[0] = Some(slots.as_mut_slice());
    check(prepare_idle(plan, &mut storage)?.initialize(&mut Hardware))
}

impl wireless_ath12k::dp_idle::Io for Hardware {
    fn write_entry(
        &mut self,
        _: wireless_ath12k::srng_hw::DmaRegion,
        _: [u8; 8],
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Initialize the retained REO lookup owner with test DMA tables.
///
/// # Errors
/// Lookup geometry or initialization fails.
pub fn lookup(
    hardware: &wireless_ath12k::dp_hw::Initialized,
) -> Result<
    wireless_ath12k::reo_lookup::Owner<Vec<Option<wireless_ath12k::reo_lookup::Entry>>>,
    String,
> {
    use wireless_ath12k::{reo_lookup, srng_hw::DmaRegion};
    let regions = [
        check(DmaRegion::new(0x7200_0000, reo_lookup::TABLE_BYTES))?,
        check(DmaRegion::new(0x7300_0000, reo_lookup::TABLE_BYTES))?,
    ];
    let mut owner = check(reo_lookup::Owner::new(
        hardware,
        regions,
        vec![None; reo_lookup::SLOTS],
    ))?;
    check(owner.initialize(&mut Hardware))?;
    Ok(owner)
}

impl wireless_ath12k::reo_lookup::Io for Hardware {
    fn write_entry(
        &mut self,
        _: wireless_ath12k::srng_hw::DmaRegion,
        _: [u32; 2],
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Publish the datapath plan through the supplied register backend.
///
/// # Errors
/// Initialization fails or no initialization receipt is produced.
pub fn publish<I: wireless_ath12k::srng_hw::Io>(
    plan: wireless_ath12k::dp_hw::Plan,
    io: &mut I,
) -> Result<wireless_ath12k::dp_hw::Initialized, String>
where
    I::Error: core::fmt::Debug,
{
    let mut output = None;
    check(plan.initialize(io, &mut output))?;
    output.ok_or_else(|| "missing UMAC initialization receipt".into())
}

/// Prepare idle-bank ownership from the supplied storage.
///
/// # Errors
/// Preparation fails or no prepared owner is produced.
pub fn prepare_idle<S: wireless_ath12k::rx_link::StateStorage>(
    plan: wireless_ath12k::dp_idle::Plan,
    slots: &mut [Option<S>; wireless_ath12k::dp_idle::MAX_BANKS],
) -> Result<wireless_ath12k::dp_idle::Prepared<S>, String> {
    let mut output = None;
    check(plan.prepare(slots, &mut output))?;
    output.ok_or_else(|| "missing idle preparation".into())
}
