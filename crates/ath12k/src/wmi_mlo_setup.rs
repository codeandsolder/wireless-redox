// SPDX-License-Identifier: GPL-2.0-only
//! Original hardware-group MLO setup and retirement, independently of VDEV/MLD association.
//!
//! The installed stock067 encoder uses the eight-byte setup fixed body,
//! not the longer fixed body in later QSDK headers. READY follows all
//! successful setup replies and the already programmed shared cookie tables.
use crate::{
    platform_lifecycle::{Inventory, MAX_DEVICES},
    transport::{BootIdentity, ControlTicket, Radio},
    wmi::{Header, Message, MessageId, Tag},
};

/// Original group startup or wire validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid or incomplete original physical/link inventory.
    Inventory,
    /// Wrong original boot, firmware PDEV or link.
    Foreign,
    /// Duplicate or premature group transition.
    State,
    /// Malformed group completion event.
    Wire,
    /// Firmware rejected the command; preserve its original status.
    Rejected(u32),
}

/// One local setup command, derived only from the complete group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Setup {
    radio: Radio,
    group: u8,
    partners: [u16; MAX_DEVICES],
    count: u8,
}

impl Setup {
    /// Original radio endpoint identity.
    #[must_use = "correlate setup publication with the original PDEV"]
    pub const fn radio(self) -> Radio {
        self.radio
    }

    /// Encode exact stock fixed and partner-ID TLVs, including WMI header.
    #[must_use = "publish only the encoded extent"]
    pub fn encode(self, output: &mut [u8; 32]) -> usize {
        let count = usize::from(self.count);
        let mut words = [0; 8];
        words[..5].copy_from_slice(&[
            MessageId::MLO_SETUP.get(),
            0x03c9_0008,
            u32::from(self.group),
            self.radio.firmware_pdev,
            0x0010_0000 | (u32::from(self.count) * 4),
        ]);
        for (word, partner) in words[5..].iter_mut().zip(self.partners) {
            *word = u32::from(partner);
        }
        for (bytes, word) in output.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        (5 + count) * 4
    }
}

/// Actual firmware completion for a published setup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    setup: Setup,
    ticket: ControlTicket,
    max_ml_peer_ids: u32,
}

impl Receipt {
    pub(crate) fn accept(
        setup: Setup,
        ticket: ControlTicket,
        payload: &[u8],
    ) -> Result<Self, Error> {
        let message = Message::parse(payload).map_err(|_| Error::Wire)?;
        if message.header.id != MessageId::MLO_SETUP_COMPLETE {
            return Err(Error::Wire);
        }
        let mut records = message.tlvs.iter();
        let fixed = records.next().ok_or(Error::Wire)?;
        if fixed.tag != Tag(0x3ca) || fixed.value.len() != 12 || records.next().is_some() {
            return Err(Error::Wire);
        }
        let mut words = fixed.words().map_err(|_| Error::Wire)?;
        let pdev = words.next().ok_or(Error::Wire)?;
        let status = words.next().ok_or(Error::Wire)?;
        let max_ml_peer_ids = words.next().ok_or(Error::Wire)?;
        if pdev != setup.radio.firmware_pdev {
            return Err(Error::Foreign);
        }
        if status != 0 {
            return Err(Error::Rejected(status));
        }
        Ok(Self {
            setup,
            ticket,
            max_ml_peer_ids,
        })
    }

    /// Original firmware-reported maximum group peer-ID namespace.
    #[must_use = "retain the actual firmware-reported group peer count"]
    pub const fn max_ml_peer_ids(self) -> u32 {
        self.max_ml_peer_ids
    }
}

/// READY permit minted only after every original setup receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ready(Receipt);

impl Ready {
    /// Original successfully configured local setup.
    #[must_use = "match the local setup receipt before READY publication"]
    pub const fn receipt(self) -> Receipt {
        self.0
    }

    /// Exact stock READY command body including WMI header.
    #[must_use = "publish the actual group READY command"]
    pub fn encode(self) -> [u8; 12] {
        let mut output = [0; 12];
        output[..4].copy_from_slice(
            &Header {
                id: MessageId::MLO_READY,
                upper: 0,
            }
            .to_wire(),
        );
        output[4..8].copy_from_slice(&0x03cb_0004_u32.to_le_bytes());
        output[8..].copy_from_slice(&self.0.setup.radio.firmware_pdev.to_le_bytes());
        output
    }
}

/// A READY command committed by the original CE publication path.
/// A group permit alone cannot construct this receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Published {
    permit: Ready,
    ticket: ControlTicket,
}

impl Published {
    pub(crate) const fn new(permit: Ready, ticket: ControlTicket) -> Self {
        Self { permit, ticket }
    }
}

/// Host-initiated teardown of an originally published local MLO READY.
/// This is not a request for partner UMAC reset or ERP standby.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Teardown(Published);

impl Teardown {
    pub(crate) const fn new(published: Published) -> Self {
        Self(published)
    }

    /// The original firmware radio, not an arbitrary PDEV selector.
    #[must_use = "route teardown to the original firmware radio"]
    pub const fn radio(self) -> Radio {
        self.0.permit.0.setup.radio
    }

    /// Exact stock067 host-initiated teardown fixed command.
    #[must_use = "publish the exact typed teardown command"]
    pub fn encode(self) -> [u8; 24] {
        let words = [
            MessageId::MLO_TEARDOWN.get(),
            0x03cc_0010,
            self.radio().firmware_pdev,
            1, // host initiated
            0, // no partner reset
            0, // no ERP standby
        ];
        let mut output = [0; 24];
        for (bytes, word) in output.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        output
    }
}

/// Correlated successful teardown response; no physical DMA-fence authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TeardownReceipt {
    command: Teardown,
    ticket: ControlTicket,
}

impl TeardownReceipt {
    pub(crate) fn accept(
        command: Teardown,
        ticket: ControlTicket,
        payload: &[u8],
    ) -> Result<Self, Error> {
        let message = Message::parse(payload).map_err(|_| Error::Wire)?;
        if message.header.id != MessageId::MLO_TEARDOWN_COMPLETE {
            return Err(Error::Wire);
        }
        let mut records = message.tlvs.iter();
        let fixed = records.next().ok_or(Error::Wire)?;
        if fixed.tag != Tag(0x3cd) || fixed.value.len() != 8 || records.next().is_some() {
            return Err(Error::Wire);
        }
        let mut words = fixed.words().map_err(|_| Error::Wire)?;
        let pdev = words.next().ok_or(Error::Wire)?;
        let status = words.next().ok_or(Error::Wire)?;
        if pdev != command.radio().firmware_pdev
            || ticket.boot() != command.radio().boot
            || ticket.sequence() <= command.0.ticket.sequence()
        {
            return Err(Error::Foreign);
        }
        if status != 0 {
            return Err(Error::Rejected(status));
        }
        Ok(Self { command, ticket })
    }

    /// Original one-shot local teardown publication ticket.
    #[must_use = "retain the original one-shot publication ticket"]
    pub const fn ticket(self) -> ControlTicket {
        self.ticket
    }
}

/// Actual shared startup barrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Wait for all original radio identities.
    Discover,
    /// Wait for all successful setup completions.
    Setup,
    /// Wait for every original READY publication.
    Ready,
    /// All original READY commands published, not a physical ring proof.
    Published,
}

/// One original QMI-sealed multi-radio group.
#[derive(Debug)]
pub struct Group {
    inventory: Inventory,
    id: u8,
    links: [Option<u16>; MAX_DEVICES],
    radios: [Option<Radio>; MAX_DEVICES],
    setup: [Option<Receipt>; MAX_DEVICES],
    ready: [bool; MAX_DEVICES],
}

impl Group {
    /// Bind the exact QMI-sealed hardware-link inventory.
    /// # Errors
    /// Missing, aliased or inconsistent links, or fewer than two members.
    pub fn new(
        inventory: &Inventory,
        group: u8,
        links: [Option<u16>; MAX_DEVICES],
    ) -> Result<Self, Error> {
        if links.iter().flatten().count() < 2 {
            return Err(Error::Inventory);
        }
        for (index, link) in links.iter().enumerate() {
            if link.is_some() != inventory.boots()[index].is_some()
                || link.is_some() && links[..index].contains(link)
            {
                return Err(Error::Inventory);
            }
        }
        Ok(Self {
            inventory: *inventory,
            id: group,
            links,
            radios: [None; MAX_DEVICES],
            setup: [None; MAX_DEVICES],
            ready: [false; MAX_DEVICES],
        })
    }

    fn index(&self, boot: BootIdentity) -> Result<usize, Error> {
        self.inventory
            .device_index(boot)
            .map(usize::from)
            .ok_or(Error::Foreign)
    }

    /// Observe the real firmware PDEV and hardware link after INIT/HTT.
    /// # Errors
    /// Foreign or duplicate identity, or a link contradicting QMI topology.
    pub fn observe(&mut self, radio: Radio, link: u16) -> Result<(), Error> {
        let index = self.index(radio.boot)?;
        if self.links[index] != Some(link) {
            return Err(Error::Foreign);
        }
        if self.radios[index].is_some() {
            return Err(Error::State);
        }
        self.radios[index] = Some(radio);
        Ok(())
    }

    /// Actual completed group milestones, not individual radio readiness.
    #[must_use = "gate READY and frontend publication on the whole group"]
    pub fn phase(&self) -> Phase {
        if self
            .links
            .iter()
            .zip(self.radios)
            .any(|(link, radio)| link.is_some() != radio.is_some())
        {
            Phase::Discover
        } else if self
            .links
            .iter()
            .zip(self.setup)
            .any(|(link, receipt)| link.is_some() != receipt.is_some())
        {
            Phase::Setup
        } else if self
            .links
            .iter()
            .zip(self.ready)
            .any(|(link, ready)| link.is_some() != ready)
        {
            Phase::Ready
        } else {
            Phase::Published
        }
    }

    /// Derive the exact local command from the complete original group.
    /// # Errors
    /// Incomplete or foreign inventory.
    pub fn command(&self, boot: BootIdentity) -> Result<Setup, Error> {
        if self.phase() == Phase::Discover {
            return Err(Error::State);
        }
        let index = self.index(boot)?;
        let radio = self.radios[index].ok_or(Error::Foreign)?;
        let mut partners = [0; MAX_DEVICES];
        let mut count = 0;
        for (slot, link) in self.links.iter().enumerate() {
            if slot != index
                && let Some(link) = link
            {
                partners[count] = *link;
                count += 1;
            }
        }
        Ok(Setup {
            radio,
            group: self.id,
            partners,
            count: u8::try_from(count).map_err(|_| Error::Inventory)?,
        })
    }

    /// Accept the actual original successful setup reply.
    /// # Errors
    /// Foreign, duplicate or contradictory setup.
    pub fn complete_setup(&mut self, receipt: Receipt) -> Result<(), Error> {
        let index = self.index(receipt.setup.radio.boot)?;
        if self.command(receipt.setup.radio.boot)? != receipt.setup || self.setup[index].is_some() {
            return Err(Error::State);
        }
        self.setup[index] = Some(receipt);
        Ok(())
    }

    /// READY only after the entire original cohort completed setup.
    /// # Errors
    /// Incomplete cohort, foreign or already-published local READY.
    pub fn ready(&self, boot: BootIdentity) -> Result<Ready, Error> {
        let index = self.index(boot)?;
        if self.phase() != Phase::Ready || self.ready[index] {
            return Err(Error::State);
        }
        self.setup[index].map(Ready).ok_or(Error::State)
    }

    /// Record the original CE publication of READY.
    /// # Errors
    /// Foreign or premature publication.
    pub fn published(&mut self, publication: Published) -> Result<(), Error> {
        let permit = publication.permit;
        let boot = permit.0.setup.radio.boot;
        if self.ready(boot)? != permit
            || publication.ticket.boot() != boot
            || publication.ticket.sequence() <= permit.0.ticket.sequence()
        {
            return Err(Error::Foreign);
        }
        let index = self.index(boot)?;
        self.ready[index] = true;
        Ok(())
    }
}
