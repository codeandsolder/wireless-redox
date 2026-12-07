// SPDX-License-Identifier: GPL-2.0-only
//! Qualcomm dynamic MU-EDCA proposals and the shared AP publication owner.
//!
//! The PDEV-scoped event has neither a VDEV nor a transaction ID. Its
//! original ingress and selected live AP link must therefore be supplied
//! by the existing firmware/radio and beacon owners. An event proposes
//! STA-advertised MU parameters, never proves hardware or beacon application.

use crate::{
    transport::{Radio, VifTarget},
    wmi::{self, Message, Tag},
};
use core::num::{NonZeroU8, NonZeroU64};
use wireless_mac80211::{
    mu_edca::{self, Control, Identity, Outcome, Record, ap},
    telemetry::Stamp,
    tx_scheduler::Ac,
};

/// T2H event identifier observed in stock and WBE firmware.
pub const EVENT_ID: u32 = 0x1d01e;
/// Fixed record tag (68-byte value).
pub const FIXED_TAG: Tag = Tag(0x032a);
/// Number of payload bytes, excluding the WMI and TLV headers.
pub const FIXED_LEN: usize = 68;
const WIRE_ORDER: [Ac; 4] = [Ac::BestEffort, Ac::Background, Ac::Video, Ac::Voice];

/// Wire, provenance or shared authority rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed WMI framing.
    Wire(wmi::Error),
    /// Not the qualified MU-EDCA event.
    Message,
    /// Missing, duplicate or wrong-sized fixed record.
    Fixed,
    /// Invalid MU-EDCA field.
    Parameter,
    /// Foreign or retired source, link, generation or serial.
    Stale,
    /// Incompatible or nonmonotonic clock.
    Clock,
    /// Feature not enabled or no qualified advertised table.
    Disabled,
    /// Shared AP transaction rejected.
    Shared(mu_edca::Error),
}

impl From<wmi::Error> for Error {
    fn from(error: wmi::Error) -> Self {
        Self::Wire(error)
    }
}

impl From<mu_edca::Error> for Error {
    fn from(error: mu_edca::Error) -> Self {
        match error {
            mu_edca::Error::Stale => Self::Stale,
            mu_edca::Error::Clock => Self::Clock,
            other => Self::Shared(other),
        }
    }
}

/// One firmware proposal for a single AC. There is no ACM, `QoS` Info,
/// local AP TXOP or ordinary contention field in this event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Values {
    /// Arbitration interframe space number.
    pub aifsn: u8,
    /// Minimum CW exponent.
    pub ecw_min: u8,
    /// Maximum CW exponent.
    pub ecw_max: u8,
    /// Timer in the advertised eight-TU units.
    pub timer: NonZeroU8,
}

impl Values {
    fn from_words(aifsn: u32, min: u32, max: u32, timer: u32) -> Result<Self, Error> {
        let narrow = |word| u8::try_from(word).map_err(|_| Error::Parameter);
        let timer = NonZeroU8::new(narrow(timer)?).ok_or(Error::Parameter)?;
        let value = Self {
            aifsn: narrow(aifsn)?,
            ecw_min: narrow(min)?,
            ecw_max: narrow(max)?,
            timer,
        };
        value.record(false)?;
        Ok(value)
    }

    fn record(self, acm: bool) -> Result<Record, Error> {
        Record::new(self.aifsn, self.ecw_min, self.ecw_max, acm, self.timer)
            .map_err(|_| Error::Parameter)
    }
}

/// Complete atomic firmware proposal, stored in the shared scheduler order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Feedback {
    pdev: u32,
    values: [Values; 4],
}

impl Feedback {
    /// Parse a checked WMI message, validating every AC before returning.
    /// The fixed record must have the observed exact layout. Unrelated
    /// extension records remain available in the original borrowed message.
    ///
    /// # Errors
    /// Wrong event, missing/duplicate/extended fixed layout or invalid fields.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        if message.header.id.get() != EVENT_ID {
            return Err(Error::Message);
        }
        let mut fixed = message.tlvs.iter().filter(|tlv| tlv.tag == FIXED_TAG);
        let value = fixed.next().ok_or(Error::Fixed)?.value;
        if fixed.next().is_some() || value.len() != FIXED_LEN {
            return Err(Error::Fixed);
        }
        let (words, tail) = value.as_chunks::<4>();
        if !tail.is_empty() {
            return Err(Error::Fixed);
        }
        let words = words.first_chunk::<17>().ok_or(Error::Fixed)?;
        let field = |index: usize| u32::from_le_bytes(words[index]);
        let mut values = [None; 4];
        for (index, ac) in WIRE_ORDER.into_iter().enumerate() {
            values[ac.index()] = Some(Values::from_words(
                field(1 + index),
                field(5 + index),
                field(9 + index),
                field(13 + index),
            )?);
        }
        let [Some(a), Some(b), Some(c), Some(d)] = values else {
            return Err(Error::Fixed);
        };
        Ok(Self {
            pdev: field(0),
            values: [a, b, c, d],
        })
    }

    /// Decode the complete event including its WMI message header.
    ///
    /// # Errors
    /// Malformed framing or unsupported/invalid fixed record.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Self::parse(Message::parse(bytes)?)
    }

    /// Raw firmware PDEV selector, not an array index or host PDEV number.
    #[must_use = "route through the exact negotiated radio mapping"]
    pub const fn pdev(self) -> u32 {
        self.pdev
    }

    /// Parameters in the specified shared AC, without synthetic ACM.
    #[must_use = "use the actual access category"]
    pub const fn value(self, ac: Ac) -> Values {
        self.values[ac.index()]
    }

    fn proposal(self, current: ap::Config) -> Result<ap::Config, Error> {
        let mut records = current.mu.ok_or(Error::Disabled)?;
        for (record, value) in records.iter_mut().zip(self.values) {
            *record = value.record(record.acm())?;
        }
        Ok(ap::Config {
            mu: Some(records),
            ..current
        })
    }
}

/// Exact live AP link selected by the existing radio/VIF and shared MAC
/// owners.
///
/// The VDEV is not part of the firmware feedback event. On an MLO
/// AP the routing owner supplies the actual affected link, not an MLD-wide
/// guessed VDEV, and may explicitly fan out one PDEV report to its eligible
/// AP links. Distinct scopes are not inferred from numeric firmware IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Original acknowledged radio and VDEV incarnation.
    pub vif: VifTarget,
    /// Original shared AP-link parameter owner.
    pub identity: Identity,
}

/// A feedback delivery bound by the ingress owner at receipt, not at
/// delayed processing.
///
/// The event has no wire serial, clock or base
/// generation: these must be established by the serialized host ingress.
/// The source must have been fenced before any re-use of a VDEV/radio
/// or change of controller ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Actual original boot/radio that delivered the WMI event.
    pub ingress: Radio,
    /// AP target and shared generation selected at receipt.
    pub binding: Binding,
    /// Last confirmed joined generation at receipt; None only for initial state.
    pub base: Option<u64>,
    /// Nonrepeating source serial, assigned at original ingress.
    pub serial: NonZeroU64,
    /// Original receipt time in the same clock as the AP owner.
    pub at: Stamp,
    /// Complete decoded event.
    pub feedback: Feedback,
}

/// Device-feedback adapter owning the existing shared AP authority, not a
/// second parameter controller.
///
/// It is constructed only for a qualified
/// device-managed AP link with an explicitly enabled MU table. The caller
/// must establish actual capability, exclusive device policy and link
/// ownership before construction. Host adaptation uses the shared host
/// authority instead, never this adapter concurrently.
#[derive(Debug)]
pub struct Owner {
    binding: Binding,
    authority: ap::Authority,
}

impl Owner {
    /// Bind an enabled AP link to the device proposal source. The initial
    /// configuration is not confirmed or advertised until a joined receipt.
    ///
    /// # Errors
    /// Disabled MU table or invalid shared AP configuration/identity.
    pub const fn new(binding: Binding, config: ap::Config, at: Stamp) -> Result<Self, Error> {
        if config.mu.is_none() {
            return Err(Error::Disabled);
        }
        let authority = match ap::Authority::new(binding.identity, Control::Device, config, at) {
            Ok(authority) => authority,
            Err(error) => return Err(Error::Shared(error)),
        };
        Ok(Self { binding, authority })
    }

    /// Confirmed joined beacon/physical generation, absent during uncertainty
    /// or outstanding work.
    #[must_use = "use only confirmed joined parameter state"]
    pub fn confirmed(&self) -> Option<(ap::Publication, Stamp)> {
        self.authority.confirmed()
    }

    /// Last committed policy, not proof of current hardware application.
    #[must_use = "retain local policy separately from feedback"]
    pub const fn config(&self) -> ap::Config {
        self.authority.config()
    }

    /// Reserve a single joined four-AC beacon/physical update, if needed.
    /// Preserve locally owned ACM, `QoS` Info flags and actual AP EDCA.
    /// Identical feedback on a confirmed generation consumes its source
    /// serial without reserving or publishing another generation.
    ///
    /// Only the first successful reservation or no-op consumes the event.
    /// A rejected physical transaction requires a new original observation.
    /// Do not queue and relabel stale reports with a newer base.
    ///
    /// # Errors
    /// Foreign provenance, stale/future/old feedback, invalid policy,
    /// outstanding transaction or uncertain/closed AP authority.
    pub fn begin(
        &mut self,
        observation: Observation,
        now: Stamp,
        max_age_ns: NonZeroU64,
    ) -> Result<Option<ap::Publication>, Error> {
        if observation.binding != self.binding
            || observation.ingress != self.binding.vif.radio
            || observation.feedback.pdev() != self.binding.vif.radio.firmware_pdev
        {
            return Err(Error::Stale);
        }
        let config = observation.feedback.proposal(self.authority.config())?;
        Ok(self.authority.begin_device(
            ap::Suggestion {
                identity: observation.binding.identity,
                base: observation.base,
                serial: observation.serial.get(),
                at: observation.at,
                config,
            },
            now,
            max_age_ns,
        )?)
    }

    /// Stage the configured AP baseline before any firmware feedback arrives.
    ///
    /// # Errors
    /// Already published, pending, closed, uncertain or invalid clock.
    pub fn begin_initial(&mut self, at: Stamp) -> Result<ap::Publication, Error> {
        Ok(self.authority.begin_initial(at)?)
    }

    /// Recheck the exact staged generation immediately before visibility.
    ///
    /// # Errors
    /// Wrong/closed generation or nonmonotonic clock.
    pub fn validate(&mut self, publication: ap::Publication, at: Stamp) -> Result<(), Error> {
        Ok(self.authority.validate(publication, at)?)
    }

    /// Finish only on the actual joined physical and immutable beacon
    /// receipt. Feedback, command acceptance or staging alone is not Applied.
    ///
    /// # Errors
    /// Wrong receipt or nonmonotonic clock.
    pub fn finish(
        &mut self,
        publication: ap::Publication,
        outcome: Outcome,
        at: Stamp,
    ) -> Result<(), Error> {
        Ok(self.authority.finish(publication, outcome, at)?)
    }

    /// Prevent new updates while joining original producers.
    pub const fn close(&mut self) {
        self.authority.close();
    }

    /// Retire this owner only after an actual joined producer fence.
    pub const fn fenced(&mut self) {
        self.authority.fenced();
    }
}
