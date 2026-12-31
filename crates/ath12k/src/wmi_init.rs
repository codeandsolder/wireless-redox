// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire definitions and profile policy from backports 7.2 ath12k/wmi.c,
// wifi7/wmi.c, hw.h, wifi7/hw.c, core.c and Wave 7 patches 701/702.
//! Select the physical radio and encode the Wave 7 WMI initialization command.

use crate::{
    ce_hw::Chip,
    htc::Endpoint,
    rx_wire::MetadataVersion,
    transport::BootIdentity,
    wmi::{Message, MessageId, Services, Tag},
    wmi_startup::{self, Base, EhtPhy, Extension, Extension2, Mode, Phy, PhyDetails, Regulatory},
};

/// Encoded Wave 7 initialization command size in bytes.
pub const INIT_BYTES: usize = 368;
/// Service identifier enabling extended country-code regulatory events.
pub const REG_CC_EXT: u16 = 281;
/// Service identifier enabling version 1A/1B peer metadata.
pub const PEER_METADATA_V1AB: u16 = 365;
/// Service identifier enabling WDS null-frame support.
pub const WDS_NULL_FRAME: u16 = 421;

/// Firmware capability selection or initialization preparation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Startup discovery or capability record validation failed.
    Discovery(wmi_startup::Error),
    /// No supported single-PHY hardware mode was advertised.
    NoMode,
    /// More than one capability record identifies the selected hardware mode.
    DuplicateMode,
    /// Selected mode lacks its matching PHY capability record.
    MissingPhy,
    /// Multiple PHY capability records match the same selected mode and PHY.
    DuplicatePhy,
    /// Selected PHY lacks its extended regulatory capability record.
    MissingRegulatory,
    /// Multiple regulatory records match the selected PHY.
    DuplicateRegulatory,
    /// Supported band bitmap cannot be represented by this hardware selection.
    UnsupportedBands,
    /// Advertised channel-frequency mapping has invalid bounds.
    InvalidFrequencyRange,
    /// Advertised RF chain geometry is invalid for the selected profile.
    InvalidChains,
    /// QMI memory mode is not recognized.
    UnsupportedMemoryMode(u8),
    /// Firmware requests host-memory chunks that the current command does not supply.
    HostMemoryRequired(u32),
    /// Required startup discovery extensions have not arrived.
    DiscoveryIncomplete,
}

impl From<wmi_startup::Error> for Error {
    fn from(error: wmi_startup::Error) -> Self {
        Self::Discovery(error)
    }
}

/// The memory profile announced to QMI, including the downstream 256 MiB mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryProfile {
    /// Default firmware memory profile.
    Default,
    /// Reduced 512 MiB memory profile.
    Low512,
    /// Reduced 256 MiB memory profile.
    Low256,
}

impl MemoryProfile {
    /// Decode the same numeric memory mode used during QMI boot.
    ///
    /// # Errors
    /// An unknown profile cannot be silently replaced by the default.
    pub const fn from_mode(mode: u8) -> Result<Self, Error> {
        match mode {
            0 => Ok(Self::Default),
            1 => Ok(Self::Low512),
            2 => Ok(Self::Low256),
            _ => Err(Error::UnsupportedMemoryMode(mode)),
        }
    }

    const fn limits(self) -> (u32, u32) {
        match self {
            // Both supported chips have max_client_single = 256.
            Self::Default => (17, 256),
            Self::Low512 | Self::Low256 => (9, 128),
        }
    }
}

/// Firmware receive decapsulation policy selected for initialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decap {
    /// Receive raw wireless frames.
    Raw,
    /// Receive hardware native Wi-Fi decapsulated frames.
    NativeWifi,
}

/// Physical per-band firmware inventory; this is not regulatory permission.
/// The upper capability record is shared by the 5 and 6 GHz bands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BandLimits {
    /// Inclusive center-frequency bounds in MHz.
    pub range: [u32; 2],
    /// Original maximum bandwidth selector (firmware representation).
    pub max_bw: u32,
    /// Supported TX chain mask.
    pub tx_chains: u32,
    /// Supported RX chain mask.
    pub rx_chains: u32,
}

impl BandLimits {
    /// Count actual advertised chains, including sparse masks.
    #[must_use = "use the selected band's actual chain counts"]
    pub fn streams(self) -> Option<crate::wmi_vdev::Streams> {
        let tx = u8::try_from(self.tx_chains.count_ones()).ok()?;
        let rx = u8::try_from(self.rx_chains.count_ones()).ok()?;
        (tx != 0 && rx != 0).then_some(crate::wmi_vdev::Streams { tx, rx })
    }

    /// Check a center frequency against this hardware range.
    #[must_use = "reject frequencies outside the selected PHY"]
    pub const fn contains(self, mhz: u32) -> bool {
        mhz >= self.range[0] && mhz <= self.range[1]
    }
}

/// The mode and band mapping selected from the firmware's advertised records.
/// Each Wave 7 device instance owns one PHY; group MLO spans device instances.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Radio {
    mode: u32,
    phy: u32,
    pdev: u16,
    hw_link: u16,
    frequency: [u32; 2],
    bands: [Option<BandLimits>; 2],
    domain: u32,
}

impl Radio {
    /// Select a known, physically compatible mode using the original mode
    /// preference order. Match capabilities by identifiers, not array offsets.
    ///
    /// # Errors
    /// Missing, ambiguous or incompatible mode/PHY/regulatory records.
    pub fn select(extension: &Extension<'_>) -> Result<Self, Error> {
        // Original WMI_HOST_HW_MODE_*_PRI order, highest preference first.
        let priority = [4, 1, 5, 3, 2, 0];
        let mut selected = None;
        for id in priority {
            let mut candidates = extension
                .modes
                .iter()
                .filter_map(|record| Mode::parse(record).ok().filter(|mode| mode.id == id));
            if let Some(mode) = candidates.next() {
                if candidates.next().is_some() {
                    return Err(Error::DuplicateMode);
                }
                if mode.phy_map.is_power_of_two() {
                    selected = Some(mode);
                    break;
                }
            }
        }
        let mode = selected.ok_or(Error::NoMode)?;
        let phy_id = mode.phy_map.trailing_zeros();
        let phy = matching_phy(extension, mode.id, phy_id)?;
        let regulatory = matching_regulatory(extension, phy_id)?;
        let bands = [
            (phy.supported_bands & 1 != 0).then_some(BandLimits {
                range: regulatory.range_2g,
                max_bw: phy.max_bw_2g,
                tx_chains: phy.tx_chain_2g,
                rx_chains: phy.rx_chain_2g,
            }),
            (phy.supported_bands & 2 != 0).then_some(BandLimits {
                range: regulatory.range_5g,
                max_bw: phy.max_bw_5g,
                tx_chains: phy.tx_chain_5g,
                rx_chains: phy.rx_chain_5g,
            }),
        ];
        if bands
            .iter()
            .flatten()
            .any(|band| band.range[0] == 0 || band.range[0] > band.range[1])
        {
            return Err(Error::InvalidFrequencyRange);
        }
        let frequency = match phy.supported_bands & 3 {
            1 => regulatory.range_2g,
            2 => regulatory.range_5g,
            3 => [regulatory.range_2g[0], regulatory.range_5g[1]],
            _ => return Err(Error::UnsupportedBands),
        };
        if frequency[0] == 0 || frequency[0] > frequency[1] {
            return Err(Error::InvalidFrequencyRange);
        }
        Ok(Self {
            mode: mode.id,
            phy: phy_id,
            pdev: phy.pdev,
            hw_link: phy.hw_link,
            frequency,
            bands,
            domain: regulatory.domain,
        })
    }

    /// Firmware hardware-mode identifier selected from capabilities.
    #[must_use = "retain the selected firmware hardware mode"]
    pub const fn mode(self) -> u32 {
        self.mode
    }

    /// PHY identifier selected within the firmware hardware mode.
    #[must_use = "route operations to this physical firmware PHY"]
    pub const fn phy(self) -> u32 {
        self.phy
    }

    /// Firmware physical-device identifier.
    #[must_use = "route commands to the selected firmware pdev"]
    pub const fn pdev(self) -> u16 {
        self.pdev
    }

    /// Hardware link identifier for datapath routing.
    #[must_use = "correlate hardware link identity with datapath metadata"]
    pub const fn hw_link(self) -> u16 {
        self.hw_link
    }

    /// Original per-PHY EEPROM domain, not the current cfg80211 country.
    #[must_use = "retain the original firmware regulatory inventory"]
    pub const fn domain(self) -> u32 {
        self.domain
    }

    /// Select the physical range for one Wi-Fi band, preserving gaps.
    #[must_use = "do not authorize frequencies from the combined INIT range"]
    pub fn band(self, band: wireless_ieee80211::channel::Band) -> Option<BandLimits> {
        use wireless_ieee80211::channel::Band;
        let (index, low, high) = match band {
            Band::Ghz2 => (0, 2400, 2500),
            Band::Ghz5 => (1, 4900, 5924),
            Band::Ghz6 => (1, 5925, 7125),
            _ => return None,
        };
        let mut limits = self.bands[index]?;
        limits.range = [limits.range[0].max(low), limits.range[1].min(high)];
        (limits.range[0] <= limits.range[1]).then_some(limits)
    }

    /// Selected firmware band-to-MAC frequency range, not a regulatory authorization.
    #[must_use = "retain the firmware band mapping, not a channel authorization"]
    pub const fn frequency(self) -> [u32; 2] {
        self.frequency
    }
}

fn matching_phy<'a>(extension: &Extension<'a>, mode: u32, phy: u32) -> Result<Phy<'a>, Error> {
    let mut matched = None;
    for record in extension.phys.iter() {
        let candidate = Phy::parse(record)?;
        if candidate.mode == mode && candidate.id == phy && matched.replace(candidate).is_some() {
            return Err(Error::DuplicatePhy);
        }
    }
    matched.ok_or(Error::MissingPhy)
}

fn matching_regulatory(extension: &Extension<'_>, phy: u32) -> Result<Regulatory, Error> {
    let mut matched = None;
    for record in extension.regulatory.iter() {
        let candidate = Regulatory::parse(record)?;
        if candidate.phy == phy && matched.replace(candidate).is_some() {
            return Err(Error::DuplicateRegulatory);
        }
    }
    matched.ok_or(Error::MissingRegulatory)
}

/// Host resource allocation parameters, with reserved fields emitted as zero.
/// The datapath must use the exact same negotiated metadata layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resources {
    vdevs: u32,
    peers: u32,
    chains: u32,
    decap: Decap,
    metadata: MetadataVersion,
    reg_cc_ext: bool,
    wds_null: bool,
}

impl Resources {
    /// Receive decapsulation policy of this exact resource plan.
    #[must_use = "use the same decapsulation policy throughout startup"]
    pub const fn decap(self) -> Decap {
        self.decap
    }

    /// Apply the QCN9274-family profile used by both supported Wave 7 chips.
    ///
    /// # Errors
    /// Refuses invalid RF chain counts and nonzero WMI host-memory requests
    /// until a matching physical host-memory allocator is connected. QMI
    /// firmware memory grants are separate and do not satisfy these requests.
    pub fn new(
        profile: MemoryProfile,
        decap: Decap,
        base: &Base,
        services: &Services,
    ) -> Result<Self, Error> {
        if base.num_mem_reqs != 0 {
            return Err(Error::HostMemoryRequired(base.num_mem_reqs));
        }
        if !(1..=8).contains(&base.num_rf_chains) {
            return Err(Error::InvalidChains);
        }
        let (vdevs, stations) = profile.limits();
        Ok(Self {
            vdevs,
            peers: stations + vdevs,
            chains: (1 << base.num_rf_chains) - 1,
            decap,
            metadata: if services.contains(PEER_METADATA_V1AB) {
                MetadataVersion::V1B
            } else {
                MetadataVersion::V0
            },
            reg_cc_ext: services.contains(REG_CC_EXT),
            wds_null: services.contains(WDS_NULL_FRAME),
        })
    }

    /// Receive metadata version configured for WMI/HTT agreement.
    #[must_use = "configure RX and HTT decoding with the same metadata format"]
    pub const fn metadata(self) -> MetadataVersion {
        self.metadata
    }

    /// Configured virtual-device capacity.
    #[must_use = "bound the virtual device allocator"]
    pub const fn vdevs(self) -> u32 {
        self.vdevs
    }

    /// Configured peer capacity including virtual-device self peers.
    #[must_use = "bound the peer allocator, including vdev self peers"]
    pub const fn peers(self) -> u32 {
        self.peers
    }

    const fn words(self) -> [u32; 72] {
        let decap = match self.decap {
            Decap::Raw => 0,
            Decap::NativeWifi => 1,
        };
        let metadata = match self.metadata {
            MetadataVersion::V0 => 0,
            MetadataVersion::V1 => 1,
            MetadataVersion::V1A => 2,
            MetadataVersion::V1B => 3,
        };
        let flags2 = (metadata << 4) | (1 << 9) | (1 << 18) | ((self.wds_null as u32) << 22);
        // Both Wave 7 radios use REO QREF lookup (downstream patch 730).
        let host_flags = ((self.reg_cc_ext as u32) << 4) | (1 << 12);
        [
            self.vdevs,
            self.peers,
            4,
            4,
            2,
            0,
            16, // Offload peers/reorder, keys, TIDs, AST skid.
            self.chains,
            self.chains,
            100,
            100,
            100,
            40, // RX priority timeouts.
            decap,
            4,
            3,
            3,
            8, // Scan, beacon miss and roam.
            12,
            64,
            2,
            1024,
            32,
            1,
            0,
            1,
            0,
            3,
            2500,
            0,
            0,
            0,
            17, // Fragment/TDLS and beacon offload incl. EMA.
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            (1 << 5) | (1 << 18), // flag1: BSS channel info, ACK RSSI.
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0x32,
            0,
            1,
            1000, // Peer map/unmap version and TWT.
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            flags2,
            host_flags,
            0,
            1,
            8, // EMA capacity and profile period.
        ]
    }
}

/// The original Wave 7 INIT command has one band-to-MAC record and an
/// empty host-memory array. The wire extent is independent of the profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Init {
    resources: Resources,
    radio: Radio,
}

impl Init {
    /// Prepare initialization from the selected resource and physical radio records.
    #[must_use = "initialize firmware with the selected resources and radio"]
    pub const fn new(resources: Resources, radio: Radio) -> Self {
        Self { resources, radio }
    }

    /// Encode the complete fixed-size Wave 7 WMI initialization command.
    #[must_use = "retain the complete wire command for HTC publication"]
    pub fn encode(self) -> [u8; INIT_BYTES] {
        let mut output = [0; INIT_BYTES];
        let prefix: [u32; 10] = [
            MessageId::INIT.get(),
            tlv_header(Tag::INIT, 28),
            0,
            0,
            0,
            0,
            0,
            0,
            0, // Host ABI and host-memory chunk count.
            tlv_header(Tag::RESOURCE_CONFIG, 288),
        ];
        let tail: [u32; 10] = [
            tlv_header(Tag::ARRAY_STRUCT, 0),
            tlv_header(Tag::PDEV_SET_HW_MODE, 12),
            0,
            self.radio.mode,
            1, // SOC pdev, selected mode, one band record.
            tlv_header(Tag::ARRAY_STRUCT, 16),
            tlv_header(Tag::PDEV_BAND_TO_MAC, 12),
            u32::from(self.radio.pdev),
            self.radio.frequency[0],
            self.radio.frequency[1],
        ];
        for (destination, source) in output
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(prefix.into_iter().chain(self.resources.words()).chain(tail))
        {
            *destination = source.to_le_bytes();
        }
        output
    }
}

const fn tlv_header(tag: Tag, bytes: u16) -> u32 {
    ((tag.0 as u32) << 16) | bytes as u32
}

/// Owned, boot-bound PHY inventory used by the native radio frontend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capabilities {
    /// Exact firmware boot.
    pub boot: BootIdentity,
    /// Selected physical radio.
    pub radio: Radio,
    /// Complete original first-extension PHY capabilities.
    pub phy: PhyDetails,
    /// Matching second-extension PHY capabilities, if supplied.
    pub eht: Option<EhtPhy>,
    /// Full original firmware service inventory for feature qualification.
    pub services: Services,
}

fn select_eht(radio: Radio, extension: &Extension2<'_>) -> Result<Option<EhtPhy>, Error> {
    let Some(records) = extension.phys else {
        return Ok(None);
    };
    let mut matched = None;
    for record in records.iter() {
        let phy = EhtPhy::parse(record)?;
        if phy.mode == radio.mode() && phy.phy == radio.phy() {
            if phy.pdev != radio.pdev() || phy.hw_link != radio.hw_link() {
                return Err(Error::MissingPhy);
            }
            if matched.replace(phy).is_some() {
                return Err(Error::DuplicatePhy);
            }
        }
    }
    Ok(matched)
}

/// Device-bound discovery snapshot. Keep the selected full capability
/// records here, not in every copied INIT plan or datapath ring owner.
#[derive(Debug)]
pub struct Startup {
    boot: BootIdentity,
    endpoint: Endpoint,
    discovery: wmi_startup::Discovery,
    base: Option<Base>,
    radio: Option<Radio>,
    details: Option<PhyDetails>,
    eht: Option<EhtPhy>,
}

/// Validated WMI initialization for exactly one boot and endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    chip: Chip,
    profile: MemoryProfile,
    pub(crate) boot: BootIdentity,
    pub(crate) endpoint: Endpoint,
    pub(crate) init: Init,
}

impl Plan {
    /// Original physical firmware boot for which initialization was prepared.
    #[must_use = "identify the original discovery epoch"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Physical chip selected for this initialization.
    #[must_use = "configure the physical hardware for the selected chip"]
    pub const fn chip(&self) -> Chip {
        self.chip
    }

    /// Memory profile governing the associated DMA resource geometry.
    #[must_use = "size datapath allocations with the same memory profile"]
    pub const fn profile(&self) -> MemoryProfile {
        self.profile
    }

    /// Exact firmware resource limits selected for this initialization.
    #[must_use = "configure the datapath before publishing INIT"]
    pub const fn resources(&self) -> Resources {
        self.init.resources
    }

    /// Selected physical radio and band mapping.
    #[must_use = "configure the selected physical radio"]
    pub const fn radio(&self) -> Radio {
        self.init.radio
    }

    /// Negotiated HTC endpoint for initialization publication.
    #[must_use = "route the initialized radio to its negotiated endpoint"]
    pub const fn endpoint(&self) -> Endpoint {
        self.endpoint
    }
}

impl Startup {
    /// Initialize startup discovery bound to the exact boot and WMI endpoint.
    #[must_use = "retain discovery for the whole firmware startup"]
    pub fn new(boot: BootIdentity, endpoint: Endpoint) -> Self {
        Self {
            boot,
            endpoint,
            discovery: wmi_startup::Discovery::new(boot, endpoint),
            base: None,
            radio: None,
            details: None,
            eht: None,
        }
    }

    /// Current discovery milestone for the original primary WMI endpoint.
    #[must_use = "wait for all required capabilities before allocating datapath resources"]
    pub const fn phase(&self) -> wmi_startup::Phase {
        self.discovery.phase()
    }

    /// Process the validated WMI receive event, retaining the selected radio.
    /// A failed hardware-mode selection closes this discovery epoch.
    ///
    /// # Errors
    /// Rejects stale origins, malformed or out-of-order discovery, and
    /// incompatible or ambiguous physical-radio capabilities.
    pub fn receive<'a>(
        &mut self,
        boot: BootIdentity,
        endpoint: Endpoint,
        message: Message<'a>,
    ) -> Result<wmi_startup::DiscoveryEvent<'a>, Error> {
        let event = self.discovery.receive(boot, endpoint, message)?;
        let result = match &event {
            wmi_startup::DiscoveryEvent::Base(base) => {
                self.base = Some(*base);
                Ok(())
            }
            wmi_startup::DiscoveryEvent::Extension(extension) => self.select(extension),
            wmi_startup::DiscoveryEvent::Extension2(extension) => self
                .radio
                .ok_or(Error::MissingPhy)
                .and_then(|radio| select_eht(radio, extension))
                .map(|eht| self.eht = eht),
            _ => Ok(()),
        };
        if let Err(error) = result {
            self.discovery.close();
            return Err(error);
        }
        Ok(event)
    }

    fn select(&mut self, extension: &Extension<'_>) -> Result<(), Error> {
        let radio = Radio::select(extension)?;
        let phy = matching_phy(extension, radio.mode(), radio.phy())?;
        self.details = Some(phy.details()?);
        self.radio = Some(radio);
        Ok(())
    }

    pub(crate) fn supports_service(&self, service: u16) -> bool {
        self.phase() == wmi_startup::Phase::Complete && self.discovery.services().contains(service)
    }

    pub(crate) fn selected_phy(&self) -> Option<u32> {
        self.radio.map(Radio::phy)
    }

    pub(crate) fn max_tx_power(&self) -> Option<u32> {
        (self.phase() == wmi_startup::Phase::Complete).then_some(self.base?.max_tx_power)
    }

    /// Return the original complete discovery inventory. This is hardware
    /// capability evidence, not a current regulatory authorization.
    #[must_use = "use only the original complete discovery inventory"]
    pub fn capabilities(&self) -> Option<Capabilities> {
        if self.phase() != wmi_startup::Phase::Complete {
            return None;
        }
        let services = self.discovery.services();
        Some(Capabilities {
            boot: self.boot,
            radio: self.radio?,
            phy: self.details?,
            eht: self.eht,
            services: *services,
        })
    }

    /// The plan is available only after every required capability event.
    /// The platform must complete HAL and REO datapath initialization with
    /// these exact resources before passing the plan to the transport.
    ///
    /// # Errors
    /// Rejects incomplete discovery and unsupported resource requirements.
    pub fn plan(&self, chip: Chip, profile: MemoryProfile, decap: Decap) -> Result<Plan, Error> {
        if self.discovery.phase() != wmi_startup::Phase::Complete {
            return Err(Error::DiscoveryIncomplete);
        }
        let base = self.base.as_ref().ok_or(Error::DiscoveryIncomplete)?;
        let radio = self.radio.ok_or(Error::DiscoveryIncomplete)?;
        let resources = Resources::new(profile, decap, base, self.discovery.services())?;
        Ok(Plan {
            chip,
            profile,
            boot: self.boot,
            endpoint: self.endpoint,
            init: Init::new(resources, radio),
        })
    }
}
