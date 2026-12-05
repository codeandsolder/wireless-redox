// SPDX-License-Identifier: GPL-2.0-only
//! Raw wire geometry shared by profile subelements and IE fragment runs.

use crate::element::{ElementError, ElementId, RawTlv, RawTlvs};

pub(super) const FRAGMENT: u8 = 242;

/// Checked IE geometry. Standalone fragment elements are ignored by the
/// original cfg80211 inheritance routine; they never become an independent IE.
pub(super) fn validate(bytes: &[u8]) -> Result<(), ElementError> {
    let mut elements = RawTlvs::new(bytes);
    while let Some(element) = elements.take()? {
        element.key()?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Group<'a> {
    pub(super) first: RawTlv<'a>,
    pub(super) bytes: &'a [u8],
    pub(super) key: ElementId,
}

/// Iterate a previously validated stream, retaining each contiguous
/// full-length element and its legal fragment suffix as one borrowed span.
#[derive(Clone, Debug)]
pub(super) struct Groups<'a>(RawTlvs<'a>);

impl<'a> Groups<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self(RawTlvs::new(bytes))
    }
}

impl<'a> Iterator for Groups<'a> {
    type Item = Group<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let start = self.0.rest;
            let first = self.0.take().ok()??;
            if first.tag == FRAGMENT {
                continue;
            }
            let key = first.key().ok()?;
            let mut last_len = first.payload.len();
            while last_len == 255 {
                let mut next = self.0;
                let Some(fragment) = next.take().ok()? else {
                    break;
                };
                if fragment.tag != FRAGMENT {
                    break;
                }
                self.0 = next;
                last_len = fragment.payload.len();
            }
            return Some(Group {
                first,
                bytes: &start[..start.len() - self.0.rest.len()],
                key,
            });
        }
    }
}
