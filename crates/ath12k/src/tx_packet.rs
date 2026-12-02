// SPDX-License-Identifier: GPL-2.0-only
//! Ordinary packet scatter admission and hardware command preparation.

use core::num::{NonZeroU16, NonZeroU32};

use crate::{
    release_layout,
    tcl::{
        self, Checksums, Classification, Command, CommandBuffer, ExtensionMode, Mapping, Search,
    },
};

/// Ordinary TX packet admission or command preparation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Inconsistent packet length or unsupported scatter geometry.
    Geometry,
    /// Actual DMA mappings differ from admitted pieces.
    MappingMismatch,
    /// Invalid TCL wire fields or buffer representation.
    Wire(tcl::Error),
    /// Unknown or unsupported TCL release-ring mapping.
    Ring(release_layout::Error),
}

impl From<tcl::Error> for Error {
    fn from(error: tcl::Error) -> Self {
        Self::Wire(error)
    }
}

/// A checked non-GSO packet, retaining the original scatter lengths.
/// Empty linear heads are allowed; zero-length fragments are not.
#[derive(Debug)]
pub struct Admission<'a> {
    head: u32,
    fragments: &'a [u32],
    total: NonZeroU16,
}

impl<'a> Admission<'a> {
    /// Validate the complete shape before acquiring any streaming map.
    ///
    /// # Errors
    /// Rejects inconsistent lengths, empty packets, excessive packet
    /// length or more than six descriptor-addressable pieces.
    pub fn new(head: u32, fragments: &'a [u32], total: u32) -> Result<Self, Error> {
        let sum = fragments
            .iter()
            .try_fold(head, |sum, &length| {
                if length == 0 {
                    None
                } else {
                    sum.checked_add(length)
                }
            })
            .ok_or(Error::Geometry)?;
        if sum != total || fragments.len() + usize::from(head != 0) > tcl::EXTENSION_BUFFERS {
            return Err(Error::Geometry);
        }
        let total = u16::try_from(total)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(Error::Geometry)?;
        Ok(Self {
            head,
            fragments,
            total,
        })
    }

    /// Validated total packet length.
    #[must_use = "retain the original packet length for accounting"]
    pub const fn total(&self) -> NonZeroU16 {
        self.total
    }

    /// The kernel adapter maps the nonempty linear head, then each fragment.
    #[must_use = "map the original nonempty scatter pieces in order"]
    pub fn pieces(&self) -> impl Iterator<Item = (usize, NonZeroU32)> + '_ {
        core::iter::once(self.head)
            .chain(self.fragments.iter().copied())
            .enumerate()
            .filter_map(|(index, length)| NonZeroU32::new(length).map(|length| (index, length)))
    }

    /// Bind the actual original DMA maps, in admitted order.
    ///
    /// # Errors
    /// Rejects missing, additional or length-mismatched mappings.
    pub fn mapped(&self, mappings: &[Mapping], mode: ExtensionMode) -> Result<Payload, Error> {
        if mappings.len() != self.pieces().count()
            || self
                .pieces()
                .zip(mappings)
                .any(|((_, length), mapping)| length.get() != mapping.length())
        {
            return Err(Error::MappingMismatch);
        }
        let first = mappings.first().copied().ok_or(Error::MappingMismatch)?;
        if mappings.len() == 1 && mode == ExtensionMode::InheritBank {
            return Ok(Payload::Direct(CommandBuffer::Direct {
                mapping: first,
                packet_offset: 0,
                data_length: self.total,
            }));
        }
        let initial = first.buffer(0, NonZeroU16::MIN)?;
        let mut buffers = [initial; tcl::EXTENSION_BUFFERS];
        for (buffer, mapping) in buffers.iter_mut().zip(mappings) {
            let length = u16::try_from(mapping.length())
                .ok()
                .and_then(NonZeroU16::new)
                .ok_or(Error::Geometry)?;
            *buffer = mapping.buffer(0, length)?;
        }
        Ok(Payload::Extension(tcl::extension(
            &buffers[..mappings.len()],
            mode,
        )?))
    }
}

/// Direct or extension-based representation of an admitted packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Payload {
    /// Packet addressed directly by the TCL command.
    Direct(CommandBuffer),
    /// Encoded scatter extension requiring a separate mapping.
    Extension([u8; tcl::EXTENSION_BYTES]),
}

/// Policy from the live link/vdev owner, independent of DMA geometry.
/// The actual return manager always derives from the selected TCL ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Hardware bank selected for the live link.
    pub bank: u8,
    /// Firmware metadata field.
    pub metadata: u16,
    /// Independent checksum offload enables.
    pub checksums: Checksums,
    /// Route the packet to firmware.
    pub to_firmware: bool,
    /// Classification and routing fields.
    pub classification: Classification,
    /// Address-search fields.
    pub search: Search,
}

impl Policy {
    /// # Errors
    /// Rejects an unknown TCL queue or unrepresentable command fields.
    pub fn command(self, ring: u8, buffer: CommandBuffer) -> Result<Command, Error> {
        let command = Command {
            buffer,
            return_manager: release_layout::WAVE7.tx(ring).map_err(Error::Ring)?.manager,
            bank: self.bank,
            metadata: self.metadata,
            checksums: self.checksums,
            to_firmware: self.to_firmware,
            classification: self.classification,
            search: self.search,
        };
        // Validate every field before any cookie reservation.
        command.encode(crate::cookie::Cookie::from_raw(0).map_err(|_| Error::Geometry)?)?;
        Ok(command)
    }
}

impl Payload {
    /// # Errors
    /// Requires the exact extension extent for extension payloads and no
    /// extension map for direct payloads.
    pub fn buffer(self, extension: Option<Mapping>) -> Result<CommandBuffer, Error> {
        match (self, extension) {
            (Self::Direct(buffer), None) => Ok(buffer),
            (Self::Extension(_), Some(mapping))
                if mapping.length() == u32::from(tcl::EXTENSION_BYTES_U16) =>
            {
                let length = NonZeroU16::new(tcl::EXTENSION_BYTES_U16).ok_or(Error::Geometry)?;
                Ok(CommandBuffer::Extension(mapping.buffer(0, length)?))
            }
            _ => Err(Error::MappingMismatch),
        }
    }
}
