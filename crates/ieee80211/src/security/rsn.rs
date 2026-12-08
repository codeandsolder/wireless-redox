// SPDX-License-Identifier: GPL-2.0-only
//! Borrowed RSN element, including the optional defaulted fields. Suite
//! selectors have network byte order; counts and capabilities are LE.
use crate::element::{ElementId, Elements};

/// Invalid RSN element.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed or duplicate information element.
    Elements,
    /// Unsupported RSN version.
    Version,
    /// Incomplete or inconsistent field geometry.
    Geometry,
}

const CCMP: [u8; 4] = [0, 0x0f, 0xac, 4];
const IEEE8021X: [u8; 4] = [0, 0x0f, 0xac, 1];
const BIP_CMAC: u32 = 0x000f_ac06;

/// Exact suite-selector list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Suites<'a>(&'a [u8]);

impl Suites<'_> {
    /// Iterate selectors in their original order.
    pub fn iter(self) -> impl Iterator<Item = u32> {
        self.0
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_be_bytes)
    }

    /// Check for an exact advertised selector.
    #[must_use = "the advertised suite determines security negotiation"]
    pub fn contains(self, suite: u32) -> bool {
        self.iter().any(|entry| entry == suite)
    }
}

/// Decoded RSNE policy, using the specified defaults for omitted fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rsn<'a> {
    /// Group data cipher.
    pub group: u32,
    /// Pairwise ciphers.
    pub pairwise: Suites<'a>,
    /// Authentication and key management selectors.
    pub akms: Suites<'a>,
    /// RSN capability flags.
    pub capabilities: u16,
    /// Complete PMKID list, as consecutive 16-octet identifiers.
    pub pmkids: &'a [u8],
    /// Group management cipher (default BIP-CMAC-128).
    pub management: u32,
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8], Error> {
    let (head, rest) = input.split_at_checked(len).ok_or(Error::Geometry)?;
    *input = rest;
    Ok(head)
}

fn count(input: &mut &[u8]) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(
        take(input, 2)?.try_into().map_err(|_| Error::Geometry)?,
    ))
}

fn selector(input: &mut &[u8]) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        take(input, 4)?.try_into().map_err(|_| Error::Geometry)?,
    ))
}

fn list<'a>(input: &mut &'a [u8], size: usize, empty: bool) -> Result<&'a [u8], Error> {
    let n = usize::from(count(input)?);
    if n == 0 && !empty {
        return Err(Error::Geometry);
    }
    take(input, n.checked_mul(size).ok_or(Error::Geometry)?)
}

impl<'a> Rsn<'a> {
    /// Parse one RSNE body, not its element header.
    /// # Errors
    /// Malformed fields, unknown version or conflicting capability bits.
    pub fn parse(mut input: &'a [u8]) -> Result<Self, Error> {
        if count(&mut input)? != 1 {
            return Err(Error::Version);
        }
        let mut rsn = Self {
            group: u32::from_be_bytes(CCMP),
            pairwise: Suites(&CCMP),
            akms: Suites(&IEEE8021X),
            capabilities: 0,
            pmkids: &[],
            management: BIP_CMAC,
        };
        if !input.is_empty() {
            rsn.group = selector(&mut input)?;
        }
        if !input.is_empty() {
            rsn.pairwise = Suites(list(&mut input, 4, false)?);
        }
        if !input.is_empty() {
            rsn.akms = Suites(list(&mut input, 4, false)?);
        }
        if !input.is_empty() {
            rsn.capabilities = count(&mut input)?;
        }
        if !input.is_empty() {
            rsn.pmkids = list(&mut input, 16, true)?;
        }
        if !input.is_empty() {
            rsn.management = selector(&mut input)?;
        }
        if !input.is_empty() || rsn.required() && !rsn.capable() {
            return Err(Error::Geometry);
        }
        Ok(rsn)
    }

    /// Find and decode the unique RSNE in a complete information-element stream.
    /// # Errors
    /// Malformed stream, invalid RSNE or duplicate RSNE.
    pub fn from_ies(ies: &'a [u8]) -> Result<Option<Self>, Error> {
        let mut rsn = None;
        for ie in Elements::new(ies) {
            let ie = ie.map_err(|_| Error::Elements)?;
            if ie.id == ElementId::Standard(48) {
                if rsn.is_some() {
                    return Err(Error::Elements);
                }
                rsn = Some(Self::parse(ie.payload)?);
            }
        }
        Ok(rsn)
    }

    /// Management frame protection capable (MFPC).
    #[must_use = "peer PMF capability constrains negotiation"]
    pub const fn capable(self) -> bool {
        self.capabilities & (1 << 7) != 0
    }

    /// Management frame protection required (MFPR).
    #[must_use = "required PMF must be enforced"]
    pub const fn required(self) -> bool {
        self.capabilities & (1 << 6) != 0
    }
}
