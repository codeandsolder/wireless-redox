// SPDX-License-Identifier: GPL-2.0-only
//! Canonical wiphy names and externally executed rename transactions.
//!
//! The reserved phyN namespace derives from Linux net/wireless/core.c.
//! A name is a byte string, not a Unicode identifier. Device-core slash
//! rewriting is rejected rather than letting sysfs and nl80211 disagree.

use super::{Error, Phase, ProfileSource, Registry, WiphyId};
use core::num::NonZeroU64;

/// Maximum Linux wiphy name length, excluding the terminating NUL.
const MAX_LEN: usize = 64;

/// An exact, NUL-terminated Linux device name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Name {
    bytes: [u8; MAX_LEN + 1],
    len: u8,
}

impl Name {
    /// Validate a requested name against its original wiphy index.
    ///
    /// # Errors
    /// Invalid sysfs component, length or reserved canonical phyN name.
    pub fn new(id: WiphyId, value: &[u8]) -> Result<Self, Error> {
        if value.is_empty()
            || value.len() > MAX_LEN
            || matches!(value, b"." | b"..")
            || value.iter().any(|b| matches!(b, 0 | b'/' | b'\n'))
        {
            return Err(Error::Invalid);
        }
        let default = Self::default_for(id);
        if let Some(decimal) = value.strip_prefix(b"phy")
            && !decimal.is_empty()
            && decimal.iter().all(u8::is_ascii_digit)
            && (decimal.len() == 1 || decimal.first() != Some(&b'0'))
            && value != default.bytes()
        {
            return Err(Error::Invalid);
        }
        let mut bytes = [0; MAX_LEN + 1];
        bytes
            .get_mut(..value.len())
            .ok_or(Error::Invalid)?
            .copy_from_slice(value);
        let len = u8::try_from(value.len()).map_err(|_| Error::Invalid)?;
        Ok(Self { bytes, len })
    }

    pub(super) fn default_for(id: WiphyId) -> Self {
        let mut bytes = [0; MAX_LEN + 1];
        let mut value = id.index();
        let mut reversed = [0; 10];
        let mut count = 0;
        for digit in &mut reversed {
            *digit = b'0' + u8::try_from(value % 10).unwrap_or_default();
            value /= 10;
            count += 1;
            if value == 0 {
                break;
            }
        }
        bytes[..3].copy_from_slice(b"phy");
        for (out, digit) in bytes.iter_mut().skip(3).zip(reversed[..count].iter().rev()) {
            *out = *digit;
        }
        Self {
            bytes,
            len: u8::try_from(3 + count).unwrap_or_default(),
        }
    }

    /// Exact name without the terminating NUL.
    #[must_use = "use the canonical name for nl80211"]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Exact C device name including the terminating NUL.
    #[must_use = "use the same canonical name for sysfs"]
    pub fn c_bytes(&self) -> &[u8] {
        &self.bytes[..=usize::from(self.len)]
    }
}

/// Reservation of a specific rename, retaining both names until completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rename {
    id: WiphyId,
    serial: NonZeroU64,
    old: Name,
    new: Name,
}

impl Rename {
    /// Original wiphy incarnation.
    #[must_use = "match the exact original wiphy device"]
    pub const fn id(self) -> WiphyId {
        self.id
    }

    /// Name to be projected into the actual Linux device.
    #[must_use = "execute only the reserved name"]
    pub const fn target(&self) -> &Name {
        &self.new
    }

    /// Name before the original device rename.
    #[must_use = "retain the original projection during rollback"]
    pub const fn original(&self) -> &Name {
        &self.old
    }
}

impl<P: ProfileSource> Registry<'_, P> {
    /// Name of the original reserved or live wiphy, not frontend metadata.
    ///
    /// # Errors
    /// Stale identity or unresolved external rename.
    pub fn wiphy_name(&self, id: WiphyId) -> Result<&Name, Error> {
        let w = self.wiphy(id)?;
        if w.rename.is_some_and(|ticket| w.name == ticket.old) {
            return Err(Error::Busy);
        }
        Ok(&w.name)
    }

    /// Reserve a globally unique name while the wiphy is still private.
    ///
    /// # Errors
    /// Invalid name, conflict, stale identity or nonreserved wiphy.
    pub fn name_reserved_wiphy(&mut self, id: WiphyId, bytes: &[u8]) -> Result<(), Error> {
        let name = Name::new(id, bytes)?;
        if self.wiphy(id)?.phase != Phase::Reserved {
            return Err(Error::State);
        }
        self.check_name(id, name)?;
        let slot = self.wi(id)?;
        self.wiphys[slot].as_mut().ok_or(Error::Stale)?.name = name;
        Ok(())
    }

    fn check_name(&self, id: WiphyId, name: Name) -> Result<(), Error> {
        if self.wiphys.iter().flatten().any(|w| {
            w.id != id
                && (w.name == name || w.rename.is_some_and(|r| r.new == name || r.old == name))
        }) {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Reserve a live rename before calling the external device mechanism.
    /// Both old and target names remain exclusively owned until completion.
    /// A no-op needs neither a device call nor a discovery notification.
    ///
    /// # Errors
    /// Invalid name, stale/foreign identity, collision or concurrent rename.
    pub fn begin_rename(&mut self, id: WiphyId, bytes: &[u8]) -> Result<Option<Rename>, Error> {
        let name = Name::new(id, bytes)?;
        let w = self.open_wiphy(id)?;
        if w.rename.is_some() {
            return Err(Error::Busy);
        }
        if w.name == name {
            return Ok(None);
        }
        let old = w.name;
        self.check_name(id, name)?;
        let slot = self.wi(id)?;
        let serial = self.generations.serial()?;
        let ticket = Rename {
            id,
            serial,
            old,
            new: name,
        };
        self.wiphys[slot].as_mut().ok_or(Error::Stale)?.rename = Some(ticket);
        // Interrupt readers before the physical projection changes.
        self.discovery_changed();
        Ok(Some(ticket))
    }

    /// Join the original device rename result. Success holds the reservation
    /// until notification has been attempted. A failed operation retains
    /// the original name. Stale completions cannot rename a newer owner.
    ///
    /// # Errors
    /// Stale receipt or unknown registration.
    pub fn finish_rename(&mut self, ticket: Rename, committed: bool) -> Result<(), Error> {
        let slot = self.wi(ticket.id)?;
        let w = self.wiphys[slot].as_mut().ok_or(Error::Stale)?;
        if w.rename != Some(ticket) || w.name != ticket.old {
            return Err(Error::Stale);
        }
        if committed {
            w.name = ticket.new;
        } else {
            w.rename = None;
        }
        self.discovery_changed();
        Ok(())
    }
}

impl<P: ProfileSource> Registry<'_, P> {
    /// Resolve the exact private registration in its original namespace.
    ///
    /// # Errors
    /// Stale, foreign or already published registration.
    pub fn reserved_wiphy_name(
        &self,
        namespace: super::Namespace,
        id: WiphyId,
    ) -> Result<Name, Error> {
        let w = self.wiphy(id)?;
        if w.namespace != namespace {
            return Err(Error::NotFound);
        }
        if w.phase != Phase::Reserved {
            return Err(Error::State);
        }
        Ok(w.name)
    }

    /// Check that the actual sysfs parent may be unregistered. All original
    /// interface registrations, including hidden ones, must have drained.
    ///
    /// # Errors
    /// Stale, live, or still owns interfaces.
    pub fn wiphy_detachable(&self, id: WiphyId, phase: Phase) -> Result<(), Error> {
        let w = self.wiphy(id)?;
        if !matches!(phase, Phase::Reserved | Phase::Closing) || w.phase != phase {
            return Err(Error::State);
        }
        if self.interfaces.iter().flatten().any(|i| i.id.wiphy == id) {
            return Err(Error::Busy);
        }
        Ok(())
    }
}

impl<P: ProfileSource> Registry<'_, P> {
    /// Whether this registration has an unresolved physical rename.
    #[must_use = "interrupt discovery while the physical name changes"]
    pub fn rename_pending(&self, id: WiphyId) -> bool {
        self.wiphy(id)
            .is_ok_and(|w| w.rename.is_some_and(|ticket| w.name == ticket.old))
    }
}

impl<P: ProfileSource> Registry<'_, P> {
    /// Match the committed original receipt, not just its name bytes.
    #[must_use = "continue only the original committed rename"]
    pub fn rename_committed(&self, ticket: Rename) -> bool {
        self.wiphy(ticket.id)
            .is_ok_and(|w| w.rename == Some(ticket) && w.name == ticket.new)
    }

    /// Release the exact successful rename after notification delivery was
    /// attempted. Until then no later rename, move or close may overtake it.
    ///
    /// # Errors
    /// Stale receipt or physical rename not committed.
    pub fn complete_rename_notification(&mut self, ticket: Rename) -> Result<(), Error> {
        let slot = self.wi(ticket.id)?;
        let w = self.wiphys[slot].as_mut().ok_or(Error::Stale)?;
        if w.rename != Some(ticket) || w.name != ticket.new {
            return Err(Error::Stale);
        }
        w.rename = None;
        Ok(())
    }
}
