// SPDX-License-Identifier: GPL-2.0-only
//! Firmware AP operations over the shared MAC lifecycle.
//!
//! One shared ticket spans all dependent WMI commands; no successful queue submission alone
//! opens data admission before the complete activation sequence.

use wireless_mac80211::ap::{
    BeaconOwner, BeaconTemplate, GroupOwner,
    lifecycle::{ApLink, Operation, Outcome, Retained, Ticket},
};

use wireless_ieee80211::{
    channel::Band,
    security::rsn::{ManagementProtection, Rsn},
};

use crate::{
    transport::{RadioReady, VifTarget},
    vdev::{self, Command, Completion, Receipt},
    wmi_beacon::Template,
    wmi_vdev::{Parameter, SetParam, Start, StartKind, StartProfile, Up},
};

pub mod native;

/// Immutable shared AP template owner.
pub trait TemplateSource {
    /// Borrow the original head/tail rather than a separately supplied copy.
    ///
    /// # Errors
    /// Malformed immutable template storage.
    fn beacon(&self) -> Result<BeaconTemplate<'_>, wireless_mac80211::ap::Error>;
}

impl TemplateSource for BeaconTemplate<'_> {
    fn beacon(&self) -> Result<BeaconTemplate<'_>, wireless_mac80211::ap::Error> {
        Ok(*self)
    }
}

/// A failed or stale cross-layer transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The exact original AP operation or VDEV no longer matches.
    Stale,
    /// A command reservation or firmware response is still outstanding.
    Busy,
    /// Unsupported offload or lifecycle contract.
    Unsupported,
    /// Incorrect parameters for the original shared template.
    Template,
    /// Firmware start failed; retain owners for recovery.
    Firmware,
    /// Shared AP lifecycle rejected the transition.
    Mac(wireless_mac80211::ap::Error),
    /// Firmware template encoding failed.
    Beacon(crate::wmi_beacon::Error),
}

impl From<wireless_mac80211::ap::Error> for Error {
    fn from(value: wireless_mac80211::ap::Error) -> Self {
        Self::Mac(value)
    }
}

impl From<crate::wmi_beacon::Error> for Error {
    fn from(value: crate::wmi_beacon::Error) -> Self {
        Self::Beacon(value)
    }
}

/// Next hardware operation or completion barrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Send initial `VDEV_START` and await its matching response.
    Start,
    /// Install the exact shared template.
    Beacon,
    /// Publish `VDEV_UP` only after template installation.
    Up,
    /// Publish the HE block-ack mode after UP and before opening the data gate.
    HeBlockAck,
    /// Close RF on the original VDEV.
    Down,
    /// Stop and await firmware acknowledgement.
    Stop,
    /// Drain host packet, remote peer, key and beacon consumers before down.
    Drain,
    /// The complete operation may retire its shared ticket.
    Complete,
    /// Uncertain hardware state; only recovery may reclaim the owners.
    Faulted,
}

impl Step {
    const fn operation(self) -> Option<vdev::Operation> {
        match self {
            Self::Start => Some(vdev::Operation::Start),
            Self::Beacon => Some(vdev::Operation::Beacon),
            Self::Up => Some(vdev::Operation::Up),
            Self::HeBlockAck => Some(vdev::Operation::HeBlockAck),
            Self::Down => Some(vdev::Operation::Down),
            Self::Stop => Some(vdev::Operation::Stop),
            Self::Drain | Self::Complete | Self::Faulted => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Flight {
    Prepared(vdev::Ticket),
    Awaiting(vdev::Ticket),
}

/// One original shared AP ticket across its dependent firmware operations.
#[derive(Debug)]
pub struct Transaction {
    target: VifTarget,
    shared: Ticket,
    step: Step,
    flight: Option<Flight>,
    published: bool,
    he_block_ack: Option<Band>,
}

impl Transaction {
    /// Adopt an already reserved shared MAC operation on the exact AP VDEV.
    ///
    /// # Errors
    /// Stale ticket, unsupported CSA or offload contract.
    pub fn new<C, T>(
        target: VifTarget,
        link: &ApLink<C, T>,
        ticket: Ticket,
    ) -> Result<Self, Error> {
        if link.pending_operation() != Some((ticket, false)) || ticket.link() != link.identity() {
            return Err(Error::Stale);
        }
        let config = link.active().ok_or(Error::Stale)?;
        // WMI status lacks an actual ordered DTIM/bitmap-control receipt.
        // Firmware must own both beaconing and group-addressed buffering.
        if config.beacon_owner != BeaconOwner::Firmware
            || config.group_owner != GroupOwner::Firmware
        {
            return Err(Error::Unsupported);
        }
        let step = match ticket.operation() {
            Operation::Start => Step::Start,
            Operation::Update => Step::Beacon,
            Operation::Stop => Step::Drain,
            Operation::Switch => return Err(Error::Unsupported),
        };
        Ok(Self {
            target,
            shared: ticket,
            step,
            flight: None,
            published: false,
            he_block_ack: None,
        })
    }

    /// Select the stock AP block-ack mode from the original native radio and
    /// qualified startup channel. Call before reserving `VDEV_START`.
    ///
    /// # Errors
    /// Start is already in flight or the resource plan belongs to another radio.
    pub fn configure_native_start(
        &mut self,
        ready: &RadioReady,
        profile: StartProfile,
    ) -> Result<(), Error> {
        if self.step != Step::Start || self.flight.is_some() {
            return Err(Error::Busy);
        }
        if self.target.radio != ready.radio() {
            return Err(Error::Stale);
        }
        // Stock OpenWrt patch 749 enables AP BA independently of HEOPS.
        // mac80211 leaves he_oper.params unset for the AP role.
        self.he_block_ack = ready
            .native_he_block_ack_band()
            .filter(|&band| profile.native_he_block_ack_band() == Some(band));
        Ok(())
    }

    /// Exact physical VDEV incarnation.
    #[must_use = "use only the original VDEV"]
    pub const fn target(&self) -> VifTarget {
        self.target
    }

    /// Exact shared lifecycle operation.
    #[must_use = "retain the original AP operation through retirement"]
    pub const fn operation(&self) -> Operation {
        self.shared.operation()
    }

    /// Next dependent stage.
    #[must_use = "do not open data admission before the complete operation"]
    pub const fn step(&self) -> Step {
        self.step
    }

    /// Exact outstanding firmware response, if any.
    #[must_use = "correlate timeout and firmware completion"]
    pub const fn awaiting(&self) -> Option<vdev::Ticket> {
        match self.flight {
            Some(Flight::Awaiting(ticket)) => Some(ticket),
            _ => None,
        }
    }

    /// Revalidate the shared operation under its owning serialization.
    ///
    /// # Errors
    /// A different or retired shared operation.
    pub fn validate<C, T>(&self, link: &ApLink<C, T>) -> Result<(), Error> {
        if link.pending_operation() != Some((self.shared, self.published)) {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn template<'a, C, T: TemplateSource>(
        &self,
        link: &'a ApLink<C, T>,
        tim: &'a [u8],
    ) -> Result<Template<'a>, Error> {
        let config = link.active().ok_or(Error::Stale)?;
        let owner = if self.shared.operation() == Operation::Update {
            link.replacement().ok_or(Error::Stale)?
        } else {
            &config.template
        };
        let template = Template::new(self.target, owner.beacon()?, tim)?;
        if template.period() != config.dtim_period {
            return Err(Error::Template);
        }
        Ok(template)
    }

    /// Obtain the actual dependent command, using only the shared owner for
    /// beacon bytes. START parameters come from the qualified RF authority.
    ///
    /// # Errors
    /// Stale/busy operation, unsupported stage or inconsistent timing.
    pub fn command<'a, C, T: TemplateSource>(
        &self,
        link: &'a ApLink<C, T>,
        start: Option<Start<'a>>,
        tim: &'a [u8],
    ) -> Result<Command<'a>, Error> {
        self.validate(link)?;
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        match self.step {
            Step::Start => {
                let start = start.ok_or(Error::Template)?;
                let template = self.template(link, tim)?;
                if start.target != self.target
                    || !matches!(
                        start.kind,
                        StartKind::Initial {
                            multi_link: None,
                            ..
                        }
                    )
                    || start.beacon_interval != u32::from(template.interval())
                    || start.dtim_period != u32::from(template.period().get())
                    || self.he_block_ack.is_some_and(|band| {
                        start.profile().native_he_block_ack_band() != Some(band)
                    })
                {
                    return Err(Error::Template);
                }
                Ok(Command::Start(start))
            }
            Step::Beacon => Ok(Command::Beacon(self.template(link, tim)?)),
            Step::Up => Ok(Command::Up(Up {
                target: self.target,
                aid: 0,
                bssid: self.template(link, tim)?.bssid(),
                non_transmitting: None,
            })),
            Step::HeBlockAck => Ok(Command::SetParam(SetParam {
                target: self.target,
                parameter: Parameter::HeBlockAck,
            })),
            Step::Down => Ok(Command::Down(self.target)),
            Step::Stop => Ok(Command::Stop(self.target)),
            _ => Err(Error::Busy),
        }
    }

    /// Retain the exact typed firmware command reservation.
    ///
    /// # Errors
    /// Another command is pending or the ticket is not for this step.
    pub fn prepared(&mut self, ticket: vdev::Ticket) -> Result<(), Error> {
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        if ticket.target() != self.target || Some(ticket.operation()) != self.step.operation() {
            return Err(Error::Stale);
        }
        self.flight = Some(Flight::Prepared(ticket));
        Ok(())
    }

    /// Cancel only the original unpublished firmware reservation.
    ///
    /// # Errors
    /// Ticket is stale or already visible to firmware.
    pub fn cancelled(&mut self, ticket: vdev::Ticket) -> Result<(), Error> {
        if self.flight != Some(Flight::Prepared(ticket)) {
            return Err(Error::Stale);
        }
        self.flight = None;
        Ok(())
    }

    /// Mark successful physical CE publication, not queue preparation.
    /// The shared ticket is published only on the first actual doorbell.
    ///
    /// # Errors
    /// A stale shared operation or unexpected hardware reservation.
    pub fn published<C, T>(
        &mut self,
        link: &mut ApLink<C, T>,
        ticket: vdev::Ticket,
    ) -> Result<(), Error> {
        self.validate(link)?;
        if self.flight != Some(Flight::Prepared(ticket)) {
            return Err(Error::Stale);
        }
        if !self.published {
            link.publish(self.shared)?;
            self.published = true;
        }
        match self.step {
            Step::Start | Step::Stop => {
                self.flight = Some(Flight::Awaiting(ticket));
                return Ok(());
            }
            Step::Beacon => {
                self.step = if self.shared.operation() == Operation::Start {
                    Step::Up
                } else {
                    Step::Complete
                };
            }
            Step::Up if self.he_block_ack.is_some() => self.step = Step::HeBlockAck,
            Step::Up | Step::HeBlockAck => self.step = Step::Complete,
            Step::Down => self.step = Step::Stop,
            _ => return Err(Error::Stale),
        }
        self.flight = None;
        Ok(())
    }

    /// Accept only the exact published firmware response.
    ///
    /// # Errors
    /// Unrelated receipt, wrong command or failed firmware start.
    pub fn receive(&mut self, receipt: Receipt) -> Result<(), Error> {
        if self.flight != Some(Flight::Awaiting(receipt.ticket)) {
            return Err(Error::Stale);
        }
        self.step = match (self.step, receipt.completion) {
            (Step::Start, Completion::Started(_)) => Step::Beacon,
            (Step::Stop, Completion::Stopped) => Step::Complete,
            (Step::Start, Completion::StartFailed(_)) => Step::Faulted,
            _ => return Err(Error::Stale),
        };
        self.flight = None;
        if self.step == Step::Faulted {
            return Err(Error::Firmware);
        }
        Ok(())
    }

    /// The caller has stopped and drained every original upper producer.
    /// Keep the VDEV running until peer/key retirement has completed.
    ///
    /// # Errors
    /// The operation is not awaiting the producer drain.
    pub fn drained(&mut self) -> Result<(), Error> {
        if self.step != Step::Drain || self.flight.is_some() {
            return Err(Error::Busy);
        }
        self.step = Step::Down;
        Ok(())
    }

    /// Retire the shared operation only after all of its dependent steps.
    ///
    /// # Errors
    /// The original shared operation is stale or hardware has not completed.
    pub fn complete<C, T>(&self, link: &mut ApLink<C, T>) -> Result<Retained<C, T>, Error> {
        let ticket = self.completion_ticket(link)?;
        Ok(link.complete(ticket, Outcome::Applied)?)
    }

    /// The original shared ticket is eligible to complete only after every
    /// dependent physical operation has acknowledged.
    ///
    /// # Errors
    /// Stale shared operation or incomplete physical operation.
    pub fn completion_ticket<C, T>(&self, link: &ApLink<C, T>) -> Result<Ticket, Error> {
        self.validate(link)?;
        if self.step != Step::Complete || self.flight.is_some() {
            return Err(Error::Busy);
        }
        Ok(self.shared)
    }

    /// Fail or cancel after returning any unpublished transport reservation.
    /// Once any command is visible, retain the shared owners for recovery.
    /// Stop may have already retired upper peers and keys before publication,
    /// so failure of a reserved stop must never restore data admission.
    ///
    /// # Errors
    /// Stale shared ticket or an unpublished command is still retained.
    pub fn fail<C, T>(&mut self, link: &mut ApLink<C, T>) -> Result<Retained<C, T>, Error> {
        self.validate(link)?;
        if matches!(self.flight, Some(Flight::Prepared(_))) {
            return Err(Error::Busy);
        }
        let retired = if self.shared.operation() == Operation::Stop {
            link.fault(self.shared)?
        } else if self.published {
            link.complete(self.shared, Outcome::Uncertain)?
        } else {
            link.cancel(self.shared)?
        };
        self.step = Step::Faulted;
        Ok(retired)
    }
}

/// Retained AP network identity, independent of the lifetime of the netlink request.
/// The RF profile is supplied by the live regulatory authority, not by userspace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartIntent {
    ssid: [u8; 32],
    len: u8,
    hidden: u32,
    security: Security,
    interval: u16,
    dtim: core::num::NonZeroU8,
}

/// BSS security derived from the exact beacon elements.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Security {
    /// Beacon capability privacy bit.
    pub privacy: bool,
    /// BSS management protection policy.
    pub pmf: ManagementProtection,
    /// RSN information element present.
    pub rsn: bool,
    /// Legacy WPA information element present.
    pub wpa: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Advertised<'a> {
    ssid: &'a [u8],
    rsn: Option<&'a [u8]>,
    wpa: Option<&'a [u8]>,
    security: Security,
}

/// Borrowed network and timing parameters from the original AP request.
#[derive(Clone, Copy, Debug)]
pub struct Network<'a> {
    /// Requested SSID; an omitted visible SSID is recovered from the beacon.
    pub ssid: Option<&'a [u8]>,
    /// nl80211 hidden SSID representation.
    pub hidden: u32,
    /// Beacon interval in TU.
    pub interval: u16,
    /// DTIM period.
    pub dtim: core::num::NonZeroU8,
}

impl StartIntent {
    /// Validate the single transmitting AP's original network and beacon identity.
    ///
    /// # Errors
    /// Malformed or inconsistent template, SSID, timing or unsupported MBSSID.
    pub fn new(
        target: VifTarget,
        address: [u8; 6],
        frame: BeaconTemplate<'_>,
        request: Network<'_>,
    ) -> Result<Self, Error> {
        let Network {
            ssid,
            hidden,
            interval,
            dtim,
        } = request;
        let advertised = Self::advertised(frame)?;
        let network = ssid.unwrap_or(advertised.ssid);
        if network.is_empty() || network.len() > 32 {
            return Err(Error::Template);
        }
        let mut bytes = [0; 32];
        bytes[..network.len()].copy_from_slice(network);
        let intent = Self {
            ssid: bytes,
            len: u8::try_from(network.len()).map_err(|_| Error::Template)?,
            hidden,
            security: advertised.security,
            interval,
            dtim,
        };
        intent.validate(target, address, frame)?;
        Ok(intent)
    }

    fn advertised(frame: BeaconTemplate<'_>) -> Result<Advertised<'_>, Error> {
        use wireless_ieee80211::element::{ElementId, Elements};
        let mut ssid = None;
        let mut rsn = None;
        let mut wpa = None;
        let mut pmf = ManagementProtection::Disabled;
        for element in Elements::new(&frame.head()[36..]).chain(Elements::new(frame.tail())) {
            let element = element.map_err(|_| Error::Template)?;
            match element.id {
                ElementId::Standard(0) => {
                    if ssid.replace(element.payload).is_some() {
                        return Err(Error::Template);
                    }
                }
                ElementId::Standard(48) => {
                    pmf = Rsn::parse(element.payload)
                        .and_then(Rsn::management_protection)
                        .map_err(|_| Error::Template)?;
                    if rsn.replace(element.payload).is_some() {
                        return Err(Error::Template);
                    }
                }
                ElementId::Standard(221) if element.payload.starts_with(&[0, 0x50, 0xf2, 1]) => {
                    Rsn::parse(&element.payload[4..]).map_err(|_| Error::Template)?;
                    if wpa.replace(element.payload).is_some() {
                        return Err(Error::Template);
                    }
                }
                ElementId::Standard(71) => return Err(Error::Unsupported),
                _ => {}
            }
        }
        Ok(Advertised {
            ssid: ssid.ok_or(Error::Template)?,
            rsn,
            wpa,
            security: Security {
                privacy: frame.head()[34] & 0x10 != 0,
                pmf,
                rsn: rsn.is_some(),
                wpa: wpa.is_some(),
            },
        })
    }

    /// Exact network name accepted at `START_AP`, including hidden profiles.
    #[must_use = "use the original network name for interface reports"]
    pub fn ssid(&self) -> &[u8] {
        &self.ssid[..usize::from(self.len)]
    }

    /// Advertised BSS management protection policy.
    #[must_use = "apply the negotiated management protection policy"]
    pub const fn management_protection(self) -> ManagementProtection {
        self.security.pmf
    }

    /// Original RSN/WPA presence and management protection.
    #[must_use = "qualify the original security contract"]
    pub const fn security(self) -> Security {
        self.security
    }

    /// The initial empty TIM for a newly started BSS.
    #[must_use = "encode the original initial TIM"]
    pub const fn initial_tim(self) -> [u8; 6] {
        [5, 4, 0, self.dtim.get(), 0, 0]
    }

    /// Validate an initial or replacement beacon against the retained BSS.
    /// Return the maximum required firmware scratch size, including a full TIM.
    ///
    /// # Errors
    /// Foreign BSSID, different timing/SSID, unsupported MBSSID or invalid geometry.
    pub fn validate(
        self,
        target: VifTarget,
        address: [u8; 6],
        frame: BeaconTemplate<'_>,
    ) -> Result<usize, Error> {
        let advertised = Self::advertised(frame)?;
        if advertised.security != self.security {
            return Err(Error::Template);
        }
        let network = self.ssid();
        let valid_ssid = match self.hidden {
            0 => advertised.ssid == network,
            1 => advertised.ssid.is_empty(),
            2 => {
                advertised.ssid.len() == network.len()
                    && advertised.ssid.iter().all(|byte| *byte == 0)
            }
            _ => false,
        };
        if !valid_ssid {
            return Err(Error::Template);
        }
        // The largest legal partial virtual bitmap is 251 octets.
        let mut tim = [0; 256];
        tim[..5].copy_from_slice(&[5, 254, 0, self.dtim.get(), 0]);
        let template = Template::new(target, frame, &tim)?;
        if template.bssid() != address || template.interval() != self.interval {
            return Err(Error::Template);
        }
        Ok(template.bytes()?)
    }

    /// Validate a replacement without altering the RSN/WPA suite negotiation.
    ///
    /// # Errors
    /// Invalid beacon or a security element change requiring a new BSS.
    pub fn validate_update(
        self,
        target: VifTarget,
        address: [u8; 6],
        current: BeaconTemplate<'_>,
        next: BeaconTemplate<'_>,
    ) -> Result<usize, Error> {
        let before = Self::advertised(current)?;
        let after = Self::advertised(next)?;
        if before.rsn != after.rsn || before.wpa != after.wpa {
            return Err(Error::Template);
        }
        self.validate(target, address, next)
    }

    /// Encode the initial firmware request using the currently qualified RF profile.
    #[must_use = "publish the original qualified firmware command"]
    pub fn command(&self, target: VifTarget, profile: crate::wmi_vdev::StartProfile) -> Start<'_> {
        Start {
            target,
            kind: StartKind::Initial {
                ssid: self.ssid(),
                hidden: self.hidden != 0,
                pmf: self.security.pmf.capable(),
                multi_link: None,
            },
            channel: profile.channel,
            beacon_interval: u32::from(self.interval),
            dtim_period: u32::from(self.dtim.get()),
            beacon_tx_rate: 0,
            streams: profile.streams,
            he_ops: profile.he_ops,
            cac_duration_ms: profile.cac_duration_ms,
            regdomain: profile.regdomain,
            mbssid: crate::wmi_vdev::Mbssid {
                flags: 1,
                transmitting_vdev: 0,
            },
            punct_bitmap: profile.punct_bitmap,
        }
    }
}
