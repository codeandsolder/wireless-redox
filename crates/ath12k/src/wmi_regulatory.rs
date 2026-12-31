// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire layouts derived from ath12k/wmi.h and wmi.c.
//! Country selection, extended regulatory rule events and scan-channel lists.
//!
//! These codecs preserve firmware data; neither a successful country reply
//! nor a scan-list CE publication alone authorizes RF operation.

use crate::{
    transport::Radio,
    wmi::{self, Message, MessageId, Tag, Tlvs},
};
use wireless_ieee80211::channel::{Band, Channel};

const CURRENT_COUNTRY: Tag = Tag(607);
const INIT_COUNTRY: Tag = Tag(647);
const SCAN_LIST: Tag = Tag(79);
const CHANNEL: Tag = Tag(80);
// IPQ5332 and QCN6432 firmware retain the original rule tag for the
// extended body. The legacy 12-byte body is never valid in this event.
const RULE_COMPAT: Tag = Tag(608);
const RULE: Tag = Tag(937);
const EXT_EVENT: Tag = Tag(938);
const FIXED_WORDS: usize = 78;
const RULE_BYTES: usize = 16;
const LIST_HEADER: usize = 24;
const CHANNEL_BYTES: usize = 28;
/// Original firmware limit per scan-channel-list command.
pub const MAX_BATCH: usize = 58;

/// Maximum encoded WMI scan-list command, including the message header.
pub const MAX_SCAN_BYTES: usize = LIST_HEADER + MAX_BATCH * CHANNEL_BYTES;
const MAX_RULE_BYTES: usize = (2 * 10 + 9 * 5) * (RULE_BYTES + 4);

/// Commands which must pass through the typed regulatory publication owner.
#[must_use = "prevent raw service sends from bypassing regulatory ownership"]
pub const fn is_command(id: MessageId) -> bool {
    matches!(
        id,
        MessageId::SET_INIT_COUNTRY | MessageId::SET_CURRENT_COUNTRY | MessageId::SCAN_CHANNEL_LIST
    )
}

/// Regulatory wire geometry or semantic validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Country selection is not representable as alpha2.
    Country,
    /// Unexpected event message identifier.
    WrongMessage,
    /// Missing, duplicate or malformed fixed event/array.
    Event,
    /// Rule counts exceed the supported firmware array layout.
    RuleCount,
    /// Invalid or truncated rule.
    Rule,
    /// Invalid or duplicate scan channel.
    Channel,
    /// No channels are available for this radio.
    EmptyList,
    /// Invalid batch offset or transport capacity.
    Batch,
    /// Insufficient output storage.
    ShortOutput,
    /// Common WMI wire validation failure.
    Wire(wmi::Error),
}

impl From<wmi::Error> for Error {
    fn from(error: wmi::Error) -> Self {
        Self::Wire(error)
    }
}

/// Validated country alpha2 (or the world code `00`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Country([u8; 2]);

impl Country {
    /// Validate uppercase alpha2 or the world domain.
    /// # Errors
    /// Rejects other byte sequences.
    pub fn new(alpha2: [u8; 2]) -> Result<Self, Error> {
        if alpha2 == *b"00" || alpha2.iter().all(u8::is_ascii_uppercase) {
            Ok(Self(alpha2))
        } else {
            Err(Error::Country)
        }
    }

    /// Original two bytes, without an implicit environment suffix.
    #[must_use = "retain the country identity for response correlation"]
    pub const fn alpha2(self) -> [u8; 2] {
        self.0
    }
}

/// Initial-country selector used by the firmware hardware profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    /// Country alpha2; the environment/reserved bytes are zero.
    Alpha2(Country),
    /// Numeric firmware country code.
    CountryCode(u16),
    /// Numeric firmware regulatory domain.
    Domain(u16),
}

/// Encode the initial country command including the WMI message header.
#[must_use = "submit only to the original radio's WMI endpoint"]
pub fn initial_country(radio: Radio, selection: Selection) -> [u8; 20] {
    let (kind, value) = match selection {
        Selection::Alpha2(country) => (0, alpha_word(country)),
        Selection::CountryCode(code) => (1, u32::from(code)),
        Selection::Domain(domain) => (2, u32::from(domain)),
    };
    words([
        MessageId::SET_INIT_COUNTRY.get(),
        tlv(INIT_COUNTRY, 12),
        radio.firmware_pdev,
        kind,
        value,
    ])
}

/// Encode the current country command (hardware profiles supporting it).
#[must_use = "submit only to the original radio's WMI endpoint"]
pub fn current_country(radio: Radio, country: Country) -> [u8; 16] {
    words([
        MessageId::SET_CURRENT_COUNTRY.get(),
        tlv(CURRENT_COUNTRY, 8),
        radio.firmware_pdev,
        alpha_word(country),
    ])
}

const fn alpha_word(country: Country) -> u32 {
    let [a, b] = country.alpha2();
    u32::from_le_bytes([a, b, 0, 0])
}

const fn tlv(tag: Tag, len: u16) -> u32 {
    (tag.0 as u32) << 16 | len as u32
}

fn words<const N: usize, const B: usize>(input: [u32; N]) -> [u8; B] {
    let mut out = [0; B];
    for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(input) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// 6 GHz AP power class, in rule-array order (not fixed-header order).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PowerClass {
    /// Low-power indoor.
    Indoor,
    /// Standard power.
    Standard,
    /// Very low power.
    VeryLow,
}

/// 6 GHz client class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ClientClass {
    /// Default client.
    Default,
    /// Subordinate client.
    Subordinate,
}

/// Independent regulatory rule set in the extended event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleSet {
    /// 2.4 GHz rules.
    Ghz2,
    /// 5 GHz rules (excluding redundant 6 GHz entries).
    Ghz5,
    /// 6 GHz AP rules for the selected power class.
    Ap(PowerClass),
    /// 6 GHz client rules for the selected power and client classes.
    Client(PowerClass, ClientClass),
}

impl RuleSet {
    const fn index(self) -> usize {
        match self {
            Self::Ghz2 => 0,
            Self::Ghz5 => 1,
            Self::Ap(power) => 2 + power as usize,
            Self::Client(power, client) => 5 + 2 * power as usize + client as usize,
        }
    }

    const fn width_indexes(self) -> (usize, usize) {
        match self {
            Self::Ghz2 => (8, 9),
            Self::Ghz5 => (10, 11),
            Self::Ap(PowerClass::Indoor) => (35, 36),
            Self::Ap(PowerClass::Standard) => (33, 34),
            Self::Ap(PowerClass::VeryLow) => (37, 38),
            Self::Client(power, client) => {
                let base = match power {
                    PowerClass::Indoor => 47,
                    PowerClass::Standard => 39,
                    PowerClass::VeryLow => 55,
                };
                (base + client as usize, base + 4 + client as usize)
            }
        }
    }
}

/// Original regulatory rule, retaining raw firmware flags and PSD value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rule {
    /// Lower frequency edge in MHz.
    pub start_mhz: u16,
    /// Upper frequency edge in MHz.
    pub end_mhz: u16,
    /// Maximum bandwidth in MHz.
    pub max_bw_mhz: u16,
    /// Regulatory power in firmware dBm units.
    pub power: u8,
    /// Antenna gain in firmware dBi units.
    pub antenna_gain: u8,
    /// Original firmware rule flags.
    pub flags: u16,
    /// Original PSD EIRP word when the firmware marks PSD present.
    pub psd_eirp: Option<u16>,
}

impl Rule {
    fn decode(value: &[u8]) -> Option<Self> {
        let value = <&[u8; RULE_BYTES]>::try_from(value).ok()?;
        let rule = Self {
            start_mhz: u16::from_le_bytes([value[0], value[1]]),
            end_mhz: u16::from_le_bytes([value[2], value[3]]),
            max_bw_mhz: u16::from_le_bytes([value[4], value[5]]),
            power: value[6],
            antenna_gain: value[7],
            flags: u16::from_le_bytes([value[8], value[9]]),
            // QSDK sets bit 0, including in the observed Wave7 country
            // event. The Linux REG_RULE_PSD_INFO definition uses bit 2.
            // Either indication carries the restriction.
            psd_eirp: (value[12] & 0b0101 != 0)
                .then_some(u16::from_le_bytes([value[14], value[15]])),
        };
        (rule.start_mhz < rule.end_mhz && rule.max_bw_mhz != 0).then_some(rule)
    }
}

/// Value-only identity/status from a validated firmware event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Notice {
    /// Original firmware PHY identifier.
    pub phy: u32,
    /// Original firmware alpha2.
    pub alpha2: [u8; 2],
    /// Firmware status code (zero is success).
    pub status: u32,
}

/// A validated extended regulatory event.
///
/// The original fixed header and rules are borrowed, allowing an ingress owner to retain exactly the
/// required data without an allocation or large stack copy in the parser.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event<'a> {
    fixed: &'a [[u8; 4]; FIXED_WORDS],
    rules: Tlvs<'a>,
    counts: [u8; 11],
}

// QSDK WMITLV_TABLE_WMI_REG_CHAN_LIST_CC_EXT_EVENTID. ARRAY_STRUCT is
// a repeated container tag. Its position determines the field, even when
// the firmware supplies a zero-length placeholder. Only the first array
// carries the rules described by the fixed counts.
fn fields(message: Message<'_>) -> Result<(&[u8], Tlvs<'_>), Error> {
    let mut records = message.tlvs.iter();
    let header = records
        .next()
        .filter(|r| r.tag == EXT_EVENT)
        .ok_or(Error::Event)?;
    let mut array = || match records.next() {
        Some(record) if record.tag == Tag::ARRAY_STRUCT => {
            Tlvs::parse(record.value).map_err(Error::from)
        }
        Some(_) => Err(Error::Event),
        None => Tlvs::parse(&[]).map_err(Error::from),
    };
    let rules = array()?;
    // Channel preference does not change the grant. Reject unmodelled
    // per-frequency FCC power limits and extra 6 GHz metadata. C2C is
    // not advertised or applied by this driver.
    let priority = array()?;
    let fcc = array()?;
    let capabilities = array()?;
    let metadata = array()?;
    if priority
        .iter()
        .any(|r| r.tag != Tag(1062) || r.value.len() != 4)
        || fcc.iter().next().is_some()
        || capabilities.iter().count() > 1
        || capabilities
            .iter()
            .any(|r| r.tag != Tag(1249) || !matches!(r.value, [0 | 1, 0, 0, 0]))
        || metadata.iter().next().is_some()
        || records.next().is_some()
    {
        return Err(Error::Event);
    }
    Ok((header.value, rules))
}

impl<'a> Event<'a> {
    /// Decode the fixed EXT header and validate the entire original rule array.
    /// A failed firmware country update may have no rules; preserve status.
    /// # Errors
    /// Rejects malformed headers, unrepresentable counts and incomplete rules.
    pub fn parse(message: Message<'a>) -> Result<Self, Error> {
        if message.header.id != MessageId::REG_CHAN_LIST_EXT {
            return Err(Error::WrongMessage);
        }
        let (header, rules) = fields(message)?;
        let (words, tail) = header.as_chunks::<4>();
        if !tail.is_empty() {
            return Err(Error::Event);
        }
        let fixed = words.first_chunk::<FIXED_WORDS>().ok_or(Error::Event)?;
        let field = |i: usize| u32::from_le_bytes(fixed[i]);
        // Header stores SP before LPI in bandwidth/count arrays, while
        // the nested rules follow the AP enum order (LPI, SP, VLP).
        let mut counts = [0; 11];
        for (index, word) in [12, 13, 64, 63, 65, 70, 71, 66, 67, 74, 75]
            .into_iter()
            .enumerate()
        {
            let count = field(word);
            let max = if index < 2 { 10 } else { 5 };
            if count > max {
                return Err(Error::RuleCount);
            }
            counts[index] = u8::try_from(count).map_err(|_| Error::RuleCount)?;
        }
        // Firmware reserves four client slots in the fixed record but
        // defines only two client classes in the rule stream.
        if [68, 69, 72, 73, 76, 77].into_iter().any(|i| field(i) != 0) {
            return Err(Error::RuleCount);
        }
        let total: usize = counts.iter().map(|&count| usize::from(count)).sum();
        if field(0) == 0 && total == 0 {
            return Err(Error::RuleCount);
        }
        if rules.iter().count() != total {
            return Err(Error::RuleCount);
        }
        let tag = rules.iter().next().map_or(RULE, |record| record.tag);
        if !matches!(tag, RULE | RULE_COMPAT)
            || rules
                .iter()
                .any(|record| record.tag != tag || Rule::decode(record.value).is_none())
        {
            return Err(Error::Rule);
        }
        Ok(Self {
            fixed,
            rules,
            counts,
        })
    }

    const fn field(&self, index: usize) -> u32 {
        u32::from_le_bytes(self.fixed[index])
    }

    /// Value-only event identity and outcome, usable after ingress unlock.
    #[must_use = "retain event identity separately from its packet"]
    pub const fn notice(&self) -> Notice {
        Notice {
            phy: self.phy(),
            alpha2: self.alpha2(),
            status: self.status(),
        }
    }

    /// Raw status code (zero is success).
    #[must_use = "check firmware success before accepting regulatory rules"]
    pub const fn status(&self) -> u32 {
        self.field(0)
    }
    /// Original firmware PHY identifier.
    #[must_use = "correlate to the selected firmware PHY"]
    pub const fn phy(&self) -> u32 {
        self.field(1)
    }
    /// Firmware alpha2, including values not usable as a host request.
    #[must_use = "correlate to the requested or boot country"]
    pub const fn alpha2(&self) -> [u8; 2] {
        [self.fixed[2][0], self.fixed[2][1]]
    }
    /// Number of PHYs advertised in the regulatory event.
    #[must_use = "validate the event's radio scope"]
    pub const fn phy_count(&self) -> u32 {
        self.field(3)
    }
    /// Firmware country identifier.
    #[must_use = "retain the original regulatory domain identity"]
    pub const fn country_id(&self) -> u32 {
        self.field(4)
    }
    /// Firmware domain code.
    #[must_use = "retain the original regulatory domain identity"]
    pub const fn domain(&self) -> u32 {
        self.field(5)
    }
    /// Raw firmware DFS region (not a Linux region enum).
    #[must_use = "apply the firmware DFS region mapping"]
    pub const fn dfs_region(&self) -> u32 {
        self.field(6)
    }

    /// Firmware DFS region projected to the Linux FCC/ETSI/JP enumeration.
    #[must_use = "apply the upper-5 GHz service restriction to firmware policy"]
    pub const fn linux_dfs_region(&self) -> u8 {
        match self.dfs_region() {
            1 | 4 => 1,
            2 | 5 => 2,
            3 | 6 => 3,
            _ => 0,
        }
    }

    /// Raw firmware PHY restriction bitmap.
    #[must_use = "retain the original PHY restrictions"]
    pub const fn phy_bitmap(&self) -> u32 {
        self.field(7)
    }
    /// Raw original fixed-header word, including firmware-reserved fields.
    #[must_use = "retain unfamiliar firmware metadata without reinterpretation"]
    pub fn raw_word(&self, index: usize) -> Option<u32> {
        self.fixed.get(index).copied().map(u32::from_le_bytes)
    }
    /// Original domain selector for the requested rule set.
    #[must_use = "retain the domain selector for each 6 GHz power class"]
    pub const fn domain_for(&self, set: RuleSet) -> u32 {
        let index = match set {
            RuleSet::Ghz2 | RuleSet::Ghz5 => 5,
            RuleSet::Ap(power) => 17 + power as usize,
            RuleSet::Client(power, client) => 20 + 4 * power as usize + client as usize,
        };
        self.field(index)
    }
    /// Original min/max bandwidth fields for the requested rule set.
    #[must_use = "apply the per-rule-set bandwidth limits"]
    pub const fn bandwidth(&self, set: RuleSet) -> [u32; 2] {
        let (min, max) = set.width_indexes();
        [self.field(min), self.field(max)]
    }
    /// Iterate only the requested rule set, retaining original ordering.
    /// Some firmware includes redundant 6 GHz rules in the 5 GHz array;
    /// remove them by frequency, even if not at the tail.
    pub fn rules(&self, set: RuleSet) -> impl Iterator<Item = Rule> + 'a + use<'a> {
        let index = set.index();
        let skip = self.counts[..index].iter().map(|&n| usize::from(n)).sum();
        self.rules
            .iter()
            .skip(skip)
            .take(usize::from(self.counts[index]))
            .filter_map(|record| Rule::decode(record.value))
            .filter(move |rule| set != RuleSet::Ghz5 || rule.start_mhz < 5925)
    }
}

/// Boot-local copy of the validated original rule inventory.
#[derive(Debug)]
pub(crate) struct Inventory {
    fixed: [[u8; 4]; FIXED_WORDS],
    rules: [u8; MAX_RULE_BYTES],
    len: usize,
    counts: [u8; 11],
}

impl Inventory {
    pub(crate) const fn new() -> Self {
        Self {
            fixed: [[0; 4]; FIXED_WORDS],
            rules: [0; MAX_RULE_BYTES],
            len: 0,
            counts: [0; 11],
        }
    }

    pub(crate) fn retain(&mut self, event: Event<'_>) {
        // Event validation bounds the count and exact size of every record.
        let bytes = event.rules.bytes();
        self.fixed.copy_from_slice(event.fixed);
        self.rules[..bytes.len()].copy_from_slice(bytes);
        self.len = bytes.len();
        self.counts = event.counts;
    }

    pub(crate) fn event(&self) -> Option<Event<'_>> {
        (self.len != 0).then_some(())?;
        Some(Event {
            fixed: &self.fixed,
            rules: Tlvs::parse(&self.rules[..self.len]).ok()?,
            counts: self.counts,
        })
    }

    pub(crate) const fn phy(&self) -> Option<u32> {
        if self.len == 0 {
            None
        } else {
            Some(u32::from_le_bytes(self.fixed[1]))
        }
    }

    pub(crate) const fn clear(&mut self) {
        self.len = 0;
    }
}

/// Highest allowed modulation in the scan-channel command.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Modulation {
    /// CCK-only operation (2.4 GHz).
    Cck,
    /// Legacy OFDM (and CCK where available).
    Legacy,
    /// HT.
    Ht,
    /// VHT.
    Vht,
    /// HE (the scan-list protocol has no separate EHT flag).
    He,
}

/// A 20 MHz channel already qualified by board, firmware and host policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanChannel {
    /// Band-qualified channel number.
    pub channel: Channel,
    /// Highest allowed modulation.
    pub modulation: Modulation,
    /// Passive/no-IR restriction.
    pub passive: bool,
    /// DFS restriction (also forces passive scanning).
    pub radar: bool,
    /// Maximum transmit power, half-dBm wire units.
    pub max_power: i8,
    /// Regulatory power, half-dBm wire units.
    pub reg_power: i8,
    /// Maximum antenna gain, half-dBi wire units.
    pub antenna_gain: u8,
}

impl ScanChannel {
    fn frequency(self) -> Option<u32> {
        let mhz = self.channel.frequency_khz()? / 1000;
        let valid = match self.channel.band {
            Band::Ghz2 => (2412..=2484).contains(&mhz),
            Band::Ghz5 => (4900..5925).contains(&mhz),
            Band::Ghz6 => (5935..=7115).contains(&mhz),
            _ => false,
        };
        (valid
            && self.max_power <= self.reg_power
            && (self.modulation != Modulation::Cck || self.channel.band == Band::Ghz2))
            .then_some(mhz)
    }
    fn encode(self) -> Result<[u8; CHANNEL_BYTES], Error> {
        let frequency = self.frequency().ok_or(Error::Channel)?;
        let mode = if self.modulation == Modulation::Cck {
            2
        } else {
            u32::from(self.channel.band == Band::Ghz2)
        };
        let modulation = match self.modulation {
            Modulation::Cck | Modulation::Legacy => 0,
            Modulation::Ht => 1 << 11,
            Modulation::Vht => 1 << 12,
            Modulation::He => 1 << 17,
        };
        let flags = mode
            | modulation
            | (u32::from(self.passive || self.radar) << 7)
            | (u32::from(self.radar) << 10)
            | (u32::from(self.channel.band == Band::Ghz6 && self.channel.number % 16 == 5) << 18);
        let max_power = self.max_power.to_le_bytes()[0];
        let reg_power = self.reg_power.to_le_bytes()[0];
        Ok(words([
            tlv(CHANNEL, 24),
            frequency,
            frequency,
            0,
            flags,
            u32::from_le_bytes([0, max_power, reg_power, 0]),
            u32::from_le_bytes([self.antenna_gain, reg_power, 0, 0]),
        ]))
    }
}

/// Complete validated scan-channel inventory for the original radio.
///
/// Own the storage (or a shared slice borrow). Its `AsRef` view must remain
/// the same immutable inventory while owned by this list.
#[derive(Clone, Copy, Debug)]
pub struct ChannelList<S> {
    radio: Radio,
    channels: S,
}

/// A single replace/append command's encoded extent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Batch {
    /// Encoded WMI payload length (including its four-byte message header).
    pub bytes: usize,
    /// Next channel offset; equal to the list length after the last batch.
    pub next: usize,
}

impl<S: AsRef<[ScanChannel]>> ChannelList<S> {
    /// Validate all channels before any batch can be published.
    /// # Errors
    /// Rejects empty, duplicate or invalid channel inventories.
    pub fn new(radio: Radio, channels: S) -> Result<Self, Error> {
        let slice = channels.as_ref();
        if slice.is_empty() {
            return Err(Error::EmptyList);
        }
        for (i, channel) in slice.iter().enumerate() {
            let frequency = channel.frequency().ok_or(Error::Channel)?;
            if slice[..i]
                .iter()
                .any(|other| other.frequency() == Some(frequency))
            {
                return Err(Error::Channel);
            }
        }
        Ok(Self { radio, channels })
    }
    pub(crate) fn channels(&self) -> &[ScanChannel] {
        self.channels.as_ref()
    }

    pub(crate) const fn radio(&self) -> Radio {
        self.radio
    }

    /// Number of qualified channels in this inventory.
    #[must_use = "track the complete replace/append sequence"]
    pub fn len(&self) -> usize {
        self.channels.as_ref().len()
    }
    /// A successfully validated inventory is never empty.
    #[must_use = "an empty regulatory inventory cannot be programmed"]
    pub fn is_empty(&self) -> bool {
        self.channels.as_ref().is_empty()
    }
    /// Encode the next bounded replace/append batch. Offset advances only
    /// when the caller's CE reservation is published. Transport capacity
    /// includes the WMI header; never assume the full firmware batch fits.
    /// # Errors
    /// Rejects invalid offsets, insufficient transport capacity or output.
    pub fn encode(&self, offset: usize, limit: usize, output: &mut [u8]) -> Result<Batch, Error> {
        let channels = self.channels.as_ref();
        let count = channels
            .len()
            .checked_sub(offset)
            .ok_or(Error::Batch)?
            .min(MAX_BATCH)
            .min(limit.saturating_sub(LIST_HEADER) / CHANNEL_BYTES);
        if count == 0 {
            return Err(Error::Batch);
        }
        let bytes = LIST_HEADER + count * CHANNEL_BYTES;
        let output = output.get_mut(..bytes).ok_or(Error::ShortOutput)?;
        let count_wire = u32::try_from(count).map_err(|_| Error::Batch)?;
        // ath12k_wmi_send_scan_chan_list_cmd passes the array byte count
        // to the command-header helper, which subtracts four. Preserve
        // this firmware-proven command dialect; it is not a generic TLV.
        let array_bytes = u16::try_from(count * CHANNEL_BYTES - 4).map_err(|_| Error::Batch)?;
        output[..LIST_HEADER].copy_from_slice(&words::<6, LIST_HEADER>([
            MessageId::SCAN_CHANNEL_LIST.get(),
            tlv(SCAN_LIST, 12),
            count_wire,
            u32::from(offset != 0),
            self.radio.firmware_pdev,
            tlv(Tag::ARRAY_STRUCT, array_bytes),
        ]));
        for (dst, channel) in output[LIST_HEADER..]
            .as_chunks_mut::<CHANNEL_BYTES>()
            .0
            .iter_mut()
            .zip(&channels[offset..offset + count])
        {
            dst.copy_from_slice(&channel.encode()?);
        }
        Ok(Batch {
            bytes,
            next: offset + count,
        })
    }
}
