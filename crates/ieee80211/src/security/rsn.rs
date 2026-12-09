// SPDX-License-Identifier: GPL-2.0-only
//! Borrowed RSN information element decoding. Suite selectors retain their
//! on-wire byte order; omitted trailing fields remain distinguishable from
//! explicitly advertised fields.

/// RSN element decoding failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unsupported RSN version.
    Version,
    /// A present field or counted list is incomplete.
    Truncated,
    /// Unexpected bytes after the final defined field.
    Trailing,
    /// Management protection is required but not advertised as capable.
    Protection,
}

/// Advertised management frame protection policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ManagementProtection {
    /// Management protection is not advertised.
    #[default]
    Disabled,
    /// Both protected and non-protected peers may associate.
    Capable,
    /// Every associated peer must negotiate management protection.
    Required,
}

impl ManagementProtection {
    /// Decode the MFPC and MFPR bits of the RSN capabilities word.
    ///
    /// # Errors
    /// MFPR without MFPC is inconsistent.
    pub const fn from_capabilities(capabilities: u16) -> Result<Self, Error> {
        match (capabilities >> 6) & 3 {
            0 => Ok(Self::Disabled),
            2 => Ok(Self::Capable),
            3 => Ok(Self::Required),
            _ => Err(Error::Protection),
        }
    }

    /// Whether this BSS supports protected management.
    #[must_use = "apply the original management protection capability"]
    pub const fn capable(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    /// Whether the original peer negotiation satisfies the BSS policy.
    #[must_use = "reject incompatible management protection negotiation"]
    pub const fn accepts(self, negotiated: bool) -> bool {
        match self {
            Self::Disabled => !negotiated,
            Self::Capable => true,
            Self::Required => negotiated,
        }
    }
}

/// Decoded RSN element payload (excluding element ID and length).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rsn<'a> {
    /// Explicit group cipher selector.
    pub group: Option<[u8; 4]>,
    /// Explicit pairwise selectors, in advertised preference order.
    pub pairwise: Option<&'a [[u8; 4]]>,
    /// Explicit authentication and key-management selectors.
    pub akms: Option<&'a [[u8; 4]]>,
    /// Explicit RSN capabilities.
    pub capabilities: Option<u16>,
    /// Explicit PMKID list, including an empty list.
    pub pmkids: Option<&'a [[u8; 16]]>,
    /// Explicit group management cipher selector.
    pub management_group: Option<[u8; 4]>,
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn fixed<const N: usize>(&mut self) -> Result<Option<[u8; N]>, Error> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let (value, rest) = self.0.split_first_chunk().ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(Some(*value))
    }

    fn word(&mut self) -> Result<Option<u16>, Error> {
        Ok(self.fixed()?.map(u16::from_le_bytes))
    }

    fn list<const N: usize>(&mut self) -> Result<Option<&'a [[u8; N]]>, Error> {
        let Some(count) = self.word()? else {
            return Ok(None);
        };
        let length = usize::from(count).checked_mul(N).ok_or(Error::Truncated)?;
        let (bytes, rest) = self.0.split_at_checked(length).ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(Some(bytes.as_chunks::<N>().0))
    }
}

impl<'a> Rsn<'a> {
    /// Decode a version-one RSN element with optional trailing fields.
    ///
    /// # Errors
    /// Missing or unsupported version, truncated field or invalid MFPC/MFPR.
    pub fn parse(payload: &'a [u8]) -> Result<Self, Error> {
        let mut cursor = Cursor(payload);
        if cursor.word()?.ok_or(Error::Truncated)? != 1 {
            return Err(Error::Version);
        }
        let group = cursor.fixed()?;
        let pairwise = cursor.list()?;
        let akms = cursor.list()?;
        let capabilities = cursor.word()?;
        let pmkids = cursor.list()?;
        let management_group = cursor.fixed()?;
        if !cursor.0.is_empty() {
            return Err(Error::Trailing);
        }
        let result = Self {
            group,
            pairwise,
            akms,
            capabilities,
            pmkids,
            management_group,
        };
        result.management_protection()?;
        Ok(result)
    }

    /// Decode the advertised management protection policy. Omission of
    /// capabilities is equivalent to zero capability bits.
    ///
    /// # Errors
    /// Invalid management protection capability combination.
    pub const fn management_protection(self) -> Result<ManagementProtection, Error> {
        ManagementProtection::from_capabilities(match self.capabilities {
            Some(bits) => bits,
            None => 0,
        })
    }
}
