// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire layouts derived from ath12k/wmi.h and wmi.c.
//! Native WMI virtual-device commands and completion events.
//!
//! The channel is supplied by the regulatory owner; encoding is not
//! regulatory authorization. Commands use caller-owned buffers and include
//! the four-byte WMI message header. All reserved bytes are zeroed.

use wireless_ieee80211::channel::Band;

use crate::{
    transport::VifTarget,
    wmi::{self, Message, MessageId, Tag},
};

mod wmm;
pub use wmm::ApEdca;

const CREATE: MessageId = MessageId::VDEV_CREATE;
const START: MessageId = MessageId::VDEV_START;
const RESTART: MessageId = MessageId::VDEV_RESTART;
const ARRAY: Tag = Tag::ARRAY_STRUCT;
const CREATE_TAG: Tag = Tag(86);
const START_TAG: Tag = Tag(88);
const STREAM_TAG: Tag = Tag(411);
const CHANNEL_TAG: Tag = Tag(80);
const MLO_CREATE: Tag = Tag(983);
const MLO_START: Tag = Tag(982);
const PARTNER: Tag = Tag(967);
const MAX_PARTNERS: usize = 4;
/// Largest start command with all partner records, including WMI header.
pub const MAX_COMMAND_BYTES: usize = 168 + MAX_PARTNERS * 20;

pub(crate) const fn is_command(id: MessageId) -> bool {
    matches!(
        id,
        MessageId::VDEV_CREATE
            | MessageId::VDEV_DELETE
            | MessageId::VDEV_START
            | MessageId::VDEV_RESTART
            | MessageId::VDEV_UP
            | MessageId::VDEV_STOP
            | MessageId::VDEV_DOWN
            | MessageId::VDEV_SET_PARAM
            | MessageId::VDEV_SET_WMM_PARAMS
            | MessageId::BEACON_TEMPLATE
    )
}

pub(crate) const fn is_event(id: MessageId) -> bool {
    matches!(
        id,
        MessageId::VDEV_STARTED | MessageId::VDEV_STOPPED | MessageId::VDEV_DELETED
    )
}

/// Virtual device command encoding or firmware event decoding failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A required MAC address is not a valid unicast address.
    InvalidAddress,
    /// A command field or variable-length record is invalid.
    InvalidRequest,
    /// Output cannot hold the complete encoded command.
    ShortOutput,
    /// Message identifier is not a supported virtual device event.
    WrongMessage,
    /// Required firmware event record is absent.
    MissingEvent,
    /// Required firmware event record occurs more than once.
    DuplicateEvent,
    /// Firmware event record is malformed or too short.
    InvalidEvent,
    /// Common WMI wire validation failed.
    Wire(wmi::Error),
}

impl From<wmi::Error> for Error {
    fn from(error: wmi::Error) -> Self {
        Self::Wire(error)
    }
}

/// Firmware virtual device type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Kind {
    /// Access point.
    Ap = 1,
    /// Infrastructure station.
    Station = 2,
    /// Independent basic service set.
    Ibss = 3,
    /// Monitor interface.
    Monitor = 4,
}

/// Firmware virtual device subtype.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Subtype {
    /// No special subtype.
    None,
    /// Peer-to-peer discovery device.
    P2pDevice,
    /// Peer-to-peer client.
    P2pClient,
    /// Peer-to-peer group owner.
    P2pGo,
    /// Proxy station.
    ProxyStation,
    /// Non-standard mesh interface.
    MeshNon11s,
    /// IEEE 802.11s mesh interface.
    Mesh11s,
}

/// Spatial stream counts for one supported band.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Streams {
    /// Number of transmit spatial streams.
    pub tx: u8,
    /// Number of receive spatial streams.
    pub rx: u8,
}

/// Multiple-BSSID configuration for a virtual interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mbssid {
    /// Firmware multiple-BSSID configuration flags.
    pub flags: u32,
    /// Identifier of the transmitting virtual device.
    pub transmitting_vdev: u32,
}

/// Virtual device creation command parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Create {
    /// Host interface incarnation and firmware destination.
    pub target: VifTarget,
    /// Firmware interface type.
    pub kind: Kind,
    /// Firmware interface subtype.
    pub subtype: Subtype,
    /// Interface MAC address.
    pub address: [u8; 6],
    /// Spatial stream counts for the 2.4 GHz band.
    pub streams_2g: Streams,
    /// Spatial stream counts for the 5 GHz band.
    pub streams_5g: Streams,
    /// Multiple-BSSID configuration.
    pub mbssid: Mbssid,
    /// Optional firmware statistics identifier, below 48.
    pub stats_id: Option<u8>,
    /// Optional local multi-link device MAC address.
    pub mld: Option<[u8; 6]>,
}

fn unicast(address: [u8; 6]) -> bool {
    address[0] & 1 == 0 && address != [0; 6]
}

const fn tlv(tag: Tag, len: u16) -> u32 {
    ((tag.0 as u32) << 16) | len as u32
}

fn words(out: &mut [u8], values: &[u32]) {
    for (dst, value) in out.as_chunks_mut::<4>().0.iter_mut().zip(values) {
        *dst = value.to_le_bytes();
    }
}

fn output(dst: &mut [u8], len: usize) -> Result<&mut [u8], Error> {
    let (out, _) = dst.split_at_mut_checked(len).ok_or(Error::ShortOutput)?;
    out.fill(0);
    Ok(out)
}

impl Create {
    /// Encode creation, both band stream records and optional MLD address.
    /// # Errors
    /// Invalid unicast address, out-of-range statistics ID or short output.
    pub fn write(self, dst: &mut [u8]) -> Result<usize, Error> {
        if !unicast(self.address) || self.mld.is_some_and(|address| !unicast(address)) {
            return Err(Error::InvalidAddress);
        }
        if self.stats_id.is_some_and(|id| id >= 48) {
            return Err(Error::InvalidRequest);
        }
        let len = if self.mld.is_some() { 104 } else { 88 };
        let out = output(dst, len)?;
        words(
            out,
            &[
                CREATE.get(),
                tlv(CREATE_TAG, 44),
                self.target.vdev,
                self.kind as u32,
                self.subtype as u32,
            ],
        );
        out[20..26].copy_from_slice(&self.address);
        words(
            &mut out[28..],
            &[
                2,
                self.target.radio.firmware_pdev,
                self.mbssid.flags,
                self.mbssid.transmitting_vdev,
                u32::from(self.stats_id.is_some()),
                u32::from(self.stats_id.unwrap_or(u8::MAX)),
                tlv(ARRAY, 32),
                tlv(STREAM_TAG, 12),
                0,
                u32::from(self.streams_2g.tx),
                u32::from(self.streams_2g.rx),
                tlv(STREAM_TAG, 12),
                1,
                u32::from(self.streams_5g.tx),
                u32::from(self.streams_5g.rx),
            ],
        );
        if let Some(address) = self.mld {
            words(&mut out[88..], &[tlv(ARRAY, 12), tlv(MLO_CREATE, 8)]);
            out[96..102].copy_from_slice(&address);
        }
        Ok(len)
    }
}

/// The two channel-center representations differ for HE160/EHT160/EHT320.
/// `center_mhz` is the complete channel center, not the primary segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel {
    /// Primary channel frequency in MHz.
    pub primary_mhz: u32,
    /// Center frequency of the complete channel in MHz.
    pub center_mhz: u32,
    /// Firmware physical channel mode.
    pub mode: u8,
    /// WMI channel-information flags, excluding the low six mode bits.
    pub flags: u32,
    /// Maximum channel transmit power, in the firmware field units.
    pub max_power: u8,
    /// Regulatory maximum transmit power, in the firmware field units.
    pub max_reg_power: u8,
    /// Maximum antenna gain, in the firmware field units.
    pub max_antenna_gain: u8,
}

impl Channel {
    fn is_integrated_he20(self) -> bool {
        // MODE_11AX_HE20_2G in the stock WMI enum.
        self.mode == 21
            && self.primary_mhz == self.center_mhz
            && (2412..=2472).contains(&self.primary_mhz)
            && (self.primary_mhz - 2412).is_multiple_of(5)
    }

    fn record(self) -> Result<[u32; 7], Error> {
        const FLAGS: u32 = (1 << 6)
            | (1 << 7)
            | (1 << 8)
            | (1 << 10)
            | (1 << 11)
            | (1 << 12)
            | (1 << 16)
            | (1 << 17);
        if self.mode >= 33
            || self.flags & !FLAGS != 0
            || self.primary_mhz == 0
            || self.center_mhz == 0
        {
            return Err(Error::InvalidRequest);
        }
        let offset = match self.mode {
            20 | 28 => 40,
            30 => 80,
            _ => 0,
        };
        let (first, second) = if offset == 0 {
            (self.center_mhz, 0)
        } else {
            let first = if self.primary_mhz > self.center_mhz {
                self.center_mhz.checked_add(offset)
            } else {
                self.center_mhz.checked_sub(offset)
            }
            .ok_or(Error::InvalidRequest)?;
            (first, self.center_mhz)
        };
        Ok([
            tlv(CHANNEL_TAG, 24),
            self.primary_mhz,
            first,
            second,
            u32::from(self.mode) | self.flags,
            (u32::from(self.max_power) << 8) | (u32::from(self.max_reg_power) << 16),
            u32::from(self.max_antenna_gain) | (u32::from(self.max_power) << 8),
        ])
    }
}

/// Partner interface record for multi-link virtual device setup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Partner {
    /// Firmware-local partner virtual device identifier.
    pub vdev: u32,
    /// Hardware link identifier qualifying the partner device.
    pub hardware_link: u32,
    /// Partner link MAC address.
    pub address: [u8; 6],
}

/// Multi-link virtual device startup parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MultiLink<'a> {
    /// Whether this is the association link.
    pub association_link: bool,
    /// Whether this link carries multicast traffic.
    pub multicast_link: bool,
    /// Whether this startup adds a link to an existing group.
    pub link_add: bool,
    /// Partner interface records encoded with this command.
    pub partners: &'a [Partner],
}

impl MultiLink<'_> {
    fn validate(self) -> Result<u16, Error> {
        if self.partners.len() > MAX_PARTNERS {
            return Err(Error::InvalidRequest);
        }
        for (index, partner) in self.partners.iter().enumerate() {
            if !unicast(partner.address) {
                return Err(Error::InvalidAddress);
            }
            // VDEV IDs are local to a physical device; partner hardware
            // link IDs distinguish otherwise identical numeric VDEV IDs.
            if self.partners[..index]
                .iter()
                .any(|other| other.hardware_link == partner.hardware_link)
            {
                return Err(Error::InvalidRequest);
            }
        }
        u16::try_from(self.partners.len() * 20).map_err(|_| Error::InvalidRequest)
    }

    fn write(self, out: &mut [u8], partner_bytes: u16) {
        let flags = 1
            | (u32::from(self.association_link) << 1)
            | (u32::from(self.multicast_link) << 5)
            | (u32::from(self.link_add) << 8);
        words(
            out,
            &[
                tlv(ARRAY, 8),
                tlv(MLO_START, 4),
                flags,
                tlv(ARRAY, partner_bytes),
            ],
        );
        for (record, partner) in out[16..]
            .as_chunks_mut::<20>()
            .0
            .iter_mut()
            .zip(self.partners)
        {
            words(
                record,
                &[tlv(PARTNER, 16), partner.vdev, partner.hardware_link],
            );
            record[12..18].copy_from_slice(&partner.address);
        }
    }
}

/// Initial or restart variant of the channel configuration command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartKind<'a> {
    /// Initial startup, with network and optional multi-link configuration.
    Initial {
        /// Network identifier, at most 32 bytes.
        ssid: &'a [u8],
        /// Whether the network identifier is hidden.
        hidden: bool,
        /// Whether protected management frames are enabled.
        pmf: bool,
        /// Optional multi-link startup configuration.
        multi_link: Option<MultiLink<'a>>,
    },
    /// Restart using existing network configuration.
    Restart,
}

/// Virtual device channel startup or restart parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Start<'a> {
    /// Interface incarnation and firmware destination.
    pub target: VifTarget,
    /// Startup variant and its additional parameters.
    pub kind: StartKind<'a>,
    /// Physical channel configuration.
    pub channel: Channel,
    /// Beacon interval in time units.
    pub beacon_interval: u32,
    /// Delivery traffic indication message period in beacon intervals.
    pub dtim_period: u32,
    /// Firmware beacon transmission rate.
    pub beacon_tx_rate: u32,
    /// Spatial stream counts for the operating channel.
    pub streams: Streams,
    /// Firmware HE operation field.
    pub he_ops: u32,
    /// Channel availability check duration in milliseconds.
    pub cac_duration_ms: u32,
    /// Firmware regulatory domain identifier.
    pub regdomain: u32,
    /// Multiple-BSSID configuration.
    pub mbssid: Mbssid,
    /// Channel puncturing bitmap in firmware representation.
    pub punct_bitmap: u32,
}

/// Channel-affecting parameters of an acknowledged VDEV START/RESTART.
/// This records the accepted request, not a physical RF measurement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartProfile {
    /// Physical channel configuration.
    pub channel: Channel,
    /// Preferred spatial stream counts.
    pub streams: Streams,
    /// HE operation field.
    pub he_ops: u32,
    /// Channel availability check duration.
    pub cac_duration_ms: u32,
    /// Firmware regulatory domain.
    pub regdomain: u32,
    /// Firmware channel puncturing representation.
    pub punct_bitmap: u32,
}

impl StartProfile {
    pub(crate) const fn is_companion_he(self) -> bool {
        const CHANNEL_36_MHZ: u32 = 5180;
        const MODE_11AX_HE20: u8 = 16;
        const MODE_11AX_HE80: u8 = 18;
        const ALLOW_HE: u32 = 1 << 17;

        self.channel.primary_mhz == CHANNEL_36_MHZ
            && matches!(
                (self.channel.mode, self.channel.center_mhz),
                (MODE_11AX_HE20, CHANNEL_36_MHZ) | (MODE_11AX_HE80, 5210)
            )
            && self.channel.flags & !ALLOW_HE == 0
            && self.cac_duration_ms == 0
            && self.punct_bitmap == u32::MAX
            && i8::from_le_bytes([self.channel.max_power]) > 0
            && i8::from_le_bytes([self.channel.max_reg_power]) > 0
    }

    pub(crate) fn native_he_block_ack_band(self) -> Option<Band> {
        if self.channel.is_integrated_he20() {
            Some(Band::Ghz2)
        } else if self.is_companion_he() {
            Some(Band::Ghz5)
        } else {
            None
        }
    }
}

impl Start<'_> {
    /// Extract the channel-affecting portion of the request.
    #[must_use = "retain the request until the matching firmware response"]
    pub const fn profile(self) -> StartProfile {
        StartProfile {
            channel: self.channel,
            streams: self.streams,
            he_ops: self.he_ops,
            cac_duration_ms: self.cac_duration_ms,
            regdomain: self.regdomain,
            punct_bitmap: self.punct_bitmap,
        }
    }

    /// Encode start/restart, channel and optional Wi-Fi 7 partner-link array.
    /// # Errors
    /// Rejects invalid channel fields, SSID, partner geometry or short output.
    pub fn write(self, dst: &mut [u8]) -> Result<usize, Error> {
        let (message, ssid, flags, multi_link) = match self.kind {
            StartKind::Initial {
                ssid,
                hidden,
                pmf,
                multi_link,
            } => (
                START,
                ssid,
                8 | u32::from(hidden) | (u32::from(pmf) << 1),
                multi_link,
            ),
            StartKind::Restart => (RESTART, &[][..], 8, None),
        };
        if ssid.len() > 32 {
            return Err(Error::InvalidRequest);
        }
        let ssid_len = u32::try_from(ssid.len()).map_err(|_| Error::InvalidRequest)?;
        let channel = self.channel.record()?;
        let partner_bytes = multi_link.map(MultiLink::validate).transpose()?;
        let len = 152 + partner_bytes.map_or(0, |bytes| 16 + usize::from(bytes));
        let out = output(dst, len)?;
        words(
            out,
            &[
                message.get(),
                tlv(START_TAG, 112),
                self.target.vdev,
                0,
                self.beacon_interval,
                self.dtim_period,
                flags,
                ssid_len,
            ],
        );
        out[32..32 + ssid.len()].copy_from_slice(ssid);
        words(
            &mut out[64..],
            &[
                self.beacon_tx_rate,
                0,
                0,
                0,
                u32::from(self.streams.tx),
                u32::from(self.streams.rx),
                self.he_ops,
                self.cac_duration_ms,
                self.regdomain,
                0,
                self.mbssid.flags,
                self.mbssid.transmitting_vdev,
                0,
                self.punct_bitmap,
            ],
        );
        words(&mut out[120..], &channel);
        words(&mut out[148..], &[tlv(ARRAY, 0)]);
        if let (Some(mlo), Some(bytes)) = (multi_link, partner_bytes) {
            mlo.write(&mut out[152..], bytes);
        }
        Ok(len)
    }
}

/// Nontransmitting BSSID profile information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NonTransmitting {
    /// MAC address of the transmitting BSSID.
    pub transmitting_bssid: [u8; 6],
    /// Profile index of the nontransmitting BSSID.
    pub profile_index: u32,
    /// Firmware profile count field.
    pub profile_count: u32,
}

/// Firmware VDEV TX/RX framing selector (not a TCL descriptor selector).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DataFormat {
    /// Original wireless frame.
    Raw = 0,
    /// Native Wi-Fi hardware framing.
    NativeWifi = 1,
    /// Ethernet offload framing.
    Ethernet = 2,
}

impl From<crate::wmi_init::Decap> for DataFormat {
    fn from(decap: crate::wmi_init::Decap) -> Self {
        match decap {
            crate::wmi_init::Decap::Raw => Self::Raw,
            crate::wmi_init::Decap::NativeWifi => Self::NativeWifi,
        }
    }
}

/// Typed VDEV parameter values used by common interface configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Parameter {
    /// RTS threshold in bytes, or the firmware's disabled sentinel.
    RtsThreshold(u32),
    /// Configured number of spatial streams.
    SpatialStreams(core::num::NonZeroU8),
    /// TX encapsulation format.
    TxEncap(DataFormat),
    /// RX decapsulation format.
    RxDecap(DataFormat),
    /// Select the firmware's 256 MPDU block-ack mode for HE AP operation.
    HeBlockAck,
}

impl Parameter {
    const fn record(self) -> (u32, u32) {
        match self {
            Self::RtsThreshold(value) => (1, value),
            Self::SpatialStreams(value) => (34, value.get() as u32),
            Self::TxEncap(format) => (48, format as u32),
            Self::RxDecap(format) => (91, format as u32),
            // WMI_VDEV_PARAM_BA_MODE, WMI_BA_MODE_BUFFER_SIZE_256.
            Self::HeBlockAck => (0x7e, 3),
        }
    }
}

/// Publish one parameter for an exact interface incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetParam {
    /// Host interface incarnation and firmware destination.
    pub target: VifTarget,
    /// Typed firmware parameter and value.
    pub parameter: Parameter,
}

impl SetParam {
    /// Encode the fixed WMI parameter command including its message header.
    #[must_use = "publish the complete parameter command"]
    pub fn encode(self) -> [u8; 20] {
        let (id, value) = self.parameter.record();
        let mut out = [0; 20];
        words(
            &mut out,
            &[
                MessageId::VDEV_SET_PARAM.get(),
                tlv(Tag(95), 12),
                self.target.vdev,
                id,
                value,
            ],
        );
        out
    }
}

/// Parameters for bringing a virtual device up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Up {
    /// Interface incarnation and firmware destination.
    pub target: VifTarget,
    /// Association identifier.
    pub aid: u32,
    /// Basic service set identifier.
    pub bssid: [u8; 6],
    /// Optional nontransmitting BSSID profile.
    pub non_transmitting: Option<NonTransmitting>,
}

impl Up {
    /// Encode the association and optional nontransmitting BSSID profile.
    /// # Errors
    /// Invalid unicast BSSID.
    pub fn encode(self) -> Result<[u8; 40], Error> {
        if !unicast(self.bssid)
            || self
                .non_transmitting
                .is_some_and(|profile| !unicast(profile.transmitting_bssid))
        {
            return Err(Error::InvalidAddress);
        }
        let mut out = [0; 40];
        words(
            &mut out,
            &[
                MessageId::VDEV_UP.get(),
                tlv(Tag(92), 32),
                self.target.vdev,
                self.aid,
            ],
        );
        out[16..22].copy_from_slice(&self.bssid);
        if let Some(profile) = self.non_transmitting {
            out[24..30].copy_from_slice(&profile.transmitting_bssid);
            words(
                &mut out[32..],
                &[profile.profile_index, profile.profile_count],
            );
        }
        Ok(out)
    }
}

/// Fixed-size virtual device lifecycle commands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Simple {
    /// Bring the interface down.
    Down,
    /// Stop the interface.
    Stop,
    /// Delete the interface.
    Delete,
}

impl Simple {
    /// Encode the message identifier and virtual device record.
    #[must_use = "publish to the original VIF radio"]
    pub fn encode(self, target: VifTarget) -> [u8; 12] {
        let (message, tag) = match self {
            Self::Down => (MessageId::VDEV_DOWN, Tag(94)),
            Self::Stop => (MessageId::VDEV_STOP, Tag(93)),
            Self::Delete => (MessageId::VDEV_DELETE, Tag(87)),
        };
        let mut out = [0; 12];
        words(&mut out, &[message.get(), tlv(tag, 4), target.vdev]);
        out
    }
}

/// Decoded firmware start or restart response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Started {
    /// Firmware virtual device identifier.
    pub vdev: u32,
    /// Requestor identifier reported by firmware.
    pub requestor: u32,
    /// Whether the response acknowledges a restart.
    pub restart: bool,
    /// Firmware completion status.
    pub status: u32,
    /// Firmware-selected chain mask.
    pub chain_mask: u32,
    /// Spatial multiplexing power-save mode.
    pub smps_mode: u32,
    /// Firmware identifies this as MAC ID or pdev ID depending on target.
    pub mac_or_pdev: u32,
    /// Number of transmit spatial streams selected by firmware.
    pub tx_streams: u32,
    /// Number of receive spatial streams selected by firmware.
    pub rx_streams: u32,
    /// Maximum allowed transmit power reported by firmware.
    pub max_allowed_tx_power: u32,
}

/// Supported firmware virtual device lifecycle events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// Start or restart response with firmware status.
    Started(Started),
    /// Stop acknowledgement carrying the virtual device identifier.
    Stopped(u32),
    /// Deletion acknowledgement carrying the virtual device identifier.
    Deleted(u32),
}

impl Event {
    /// Parse a single required TLV, tolerating unknown extension TLVs.
    /// # Errors
    /// Wrong event ID, missing, duplicate, short or malformed record.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        let (tag, len) = match message.header.id {
            MessageId::VDEV_STARTED => (Tag(40), 40),
            MessageId::VDEV_STOPPED => (Tag(41), 4),
            MessageId::VDEV_DELETED => (Tag(450), 4),
            _ => return Err(Error::WrongMessage),
        };
        let mut records = message.tlvs.iter().filter(|record| record.tag == tag);
        let record = records.next().ok_or(Error::MissingEvent)?;
        if records.next().is_some() {
            return Err(Error::DuplicateEvent);
        }
        let prefix = record.value.get(..len).ok_or(Error::InvalidEvent)?;
        let mut words = prefix
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes);
        let vdev = words.next().ok_or(Error::InvalidEvent)?;
        match message.header.id {
            MessageId::VDEV_STOPPED => Ok(Self::Stopped(vdev)),
            MessageId::VDEV_DELETED => Ok(Self::Deleted(vdev)),
            _ => {
                let requestor = words.next().ok_or(Error::InvalidEvent)?;
                let restart = match words.next() {
                    Some(0) => false,
                    Some(1) => true,
                    _ => return Err(Error::InvalidEvent),
                };
                let mut next = || words.next().ok_or(Error::InvalidEvent);
                Ok(Self::Started(Started {
                    vdev,
                    requestor,
                    restart,
                    status: next()?,
                    chain_mask: next()?,
                    smps_mode: next()?,
                    mac_or_pdev: next()?,
                    tx_streams: next()?,
                    rx_streams: next()?,
                    max_allowed_tx_power: next()?,
                }))
            }
        }
    }
}
