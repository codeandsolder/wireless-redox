// SPDX-License-Identifier: GPL-2.0-only
//! Runtime device discovery and epoch-bound configuration.

use crate::{
    boot::{Boot, State},
    capability::{self, Capabilities},
    clc::{self, Clc},
    eeprom::{self, Encapsulation},
    firmware::Ram,
    mcu::{Command, Operation, Response},
    session::{Epoch, Reply},
    transport::{self, Link, SessionTransport},
};

/// Firmware power and regulatory command.
pub const POWER_LIMIT: Command = Command::Unified {
    id: 0x2c,
    operation: Operation::Set,
};

/// Failure while configuring a running device.
#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Firmware boot is not ready or belongs to a different epoch.
    NotReady,
    /// MCU transport failure.
    Transport(transport::Error<E>),
    /// Unexpected response dialect.
    Response,
    /// Firmware returned a nonzero result.
    Status(u32),
    /// Invalid NIC inventory.
    Capability(capability::Error),
    /// Invalid board inventory.
    Eeprom(eeprom::Error),
    /// Invalid vendor country/location tables.
    Clc(clc::Error),
}

/// Validated device inventory and borrowed vendor configuration.
#[derive(Clone, Copy, Debug)]
pub struct Config<'a> {
    epoch: Epoch,
    /// Reported device capabilities.
    pub capabilities: Capabilities,
    /// Board hardware selector, when a CLC region is present.
    pub board: Option<Encapsulation>,
    /// Selected vendor tables, if supplied in the RAM image.
    pub clc: Option<Clc<'a>>,
}

/// Owned device inventory, with the original firmware epoch and board.
#[derive(Clone, Copy, Debug)]
pub struct Inventory {
    epoch: Epoch,
    /// Reported device capabilities.
    pub capabilities: Capabilities,
    /// Board hardware selector when a CLC region is present.
    pub board: Option<Encapsulation>,
}

impl Inventory {
    /// Original firmware epoch which supplied the owned inventory.
    #[must_use = "validate the live inventory against its original device"]
    pub const fn epoch(self) -> Epoch {
        self.epoch
    }

    /// Recover the borrowed configuration from the original retained
    /// firmware image without reissuing capability or EEPROM commands.
    ///
    /// # Errors
    /// Vendor table geometry or board selection is inconsistent.
    pub fn configuration(self, ram: Ram<'_>) -> Result<Config<'_>, clc::Error> {
        let clc = if let Some(board) = self.board {
            Some(Clc::from_ram(ram, board)?.ok_or(clc::Error::Board)?)
        } else {
            if ram
                .regions()
                .any(|region| !region.downloadable() && region.kind == 2)
            {
                return Err(clc::Error::Board);
            }
            None
        };
        Ok(Config {
            epoch: self.epoch,
            capabilities: self.capabilities,
            board: self.board,
            clc,
        })
    }
}

impl<'a> Config<'a> {
    /// The firmware epoch that supplied this inventory.
    #[must_use = "use the validated protocol value"]
    pub const fn epoch(self) -> Epoch {
        self.epoch
    }

    /// Retain the discovered epoch and board independent of image borrows.
    #[must_use = "retain the original validated inventory"]
    pub const fn inventory(self) -> Inventory {
        Inventory {
            epoch: self.epoch,
            capabilities: self.capabilities,
            board: self.board,
        }
    }

    /// Discover a boot-ready device, validate its board tables, and select
    /// the existing eFuse EEPROM image. No regulatory policy is applied.
    ///
    /// # Errors
    /// Boot, transport, firmware status, inventory or CLC validation failure.
    pub fn configure<L: Link>(
        boot: &Boot,
        transport: &mut SessionTransport<'_, L>,
        ram: Ram<'a>,
    ) -> Result<Self, Error<L::Error>> {
        if boot.state() != State::Ready
            || boot.epoch() != Some(transport.epoch())
            || !transport.is_idle()
        {
            return Err(Error::NotReady);
        }
        let Response::Data(data) = transport
            .transact(
                capability::COMMAND,
                Reply::Event(capability::EVENT),
                &capability::REQUEST,
            )
            .map_err(Error::Transport)?
        else {
            return Err(Error::Response);
        };
        let capabilities = Capabilities::parse(data).map_err(Error::Capability)?;
        let (board, clc) = if ram.regions().any(|r| !r.downloadable() && r.kind == 2) {
            let Response::Data(data) = transport
                .transact(
                    eeprom::READ,
                    Reply::Event(eeprom::READ_EVENT),
                    &eeprom::read_request(eeprom::HARDWARE_TYPE),
                )
                .map_err(Error::Transport)?
            else {
                return Err(Error::Response);
            };
            let block = eeprom::Block::parse(data, eeprom::HARDWARE_TYPE).map_err(Error::Eeprom)?;
            let board = Encapsulation::from_hardware_type(
                block
                    .byte(eeprom::HARDWARE_TYPE)
                    .ok_or(Error::Eeprom(eeprom::Error::Address))?,
            );
            (Some(board), Clc::from_ram(ram, board).map_err(Error::Clc)?)
        } else {
            (None, None)
        };
        match transport
            .transact(
                eeprom::SELECT,
                Reply::UnifiedResult,
                &eeprom::SELECT_REQUEST,
            )
            .map_err(Error::Transport)?
        {
            Response::Status(0) => Ok(Self {
                epoch: transport.epoch(),
                capabilities,
                board,
                clc,
            }),
            Response::Status(status) => Err(Error::Status(status)),
            _ => Err(Error::Response),
        }
    }
}
