// SPDX-License-Identifier: GPL-2.0-only
//! Checked zero-copy iteration over IEEE 802.11 information elements.
//!
//! Fragment elements remain separate; reassembly is a separate protocol operation.

/// Normal and extension information element identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ElementId {
    /// Ordinary one-byte information element identifier.
    Standard(u8),
    /// Extension element identified by its first payload octet.
    Extension(u8),
}

/// A borrowed information element; for extensions the discriminator is excluded
/// from the payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Element<'a> {
    /// Element identifier after interpreting the extension form.
    pub id: ElementId,
    /// Borrowed element payload excluding any extension identifier.
    pub payload: &'a [u8],
}

/// Malformed information-element geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ElementError {
    /// Fewer than two bytes remain for the element header.
    TruncatedHeader,
    /// Declared payload extends beyond the available bytes.
    TruncatedPayload,
    /// Extension element has no extension identifier octet.
    MissingExtensionId,
}

/// One raw one-byte type/length/value record, before extension-ID interpretation.
///
/// This framing is also used by nested IEEE 802.11 subelements, where tag 255
/// is not necessarily an extension discriminator. Reassembly and payload
/// validation remain the responsibility of the enclosing protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawTlv<'a> {
    /// Original type octet.
    pub tag: u8,
    /// Complete original record, including the two-byte header.
    pub bytes: &'a [u8],
    /// Original payload, including any extension discriminator.
    pub payload: &'a [u8],
}

impl<'a> RawTlv<'a> {
    /// Borrow and consume one complete record, or return None at end of input.
    ///
    /// # Errors
    /// Truncated header or payload; the input cursor is unchanged on failure.
    pub fn read(rest: &mut &'a [u8]) -> Result<Option<Self>, ElementError> {
        if rest.is_empty() {
            return Ok(None);
        }
        let (header, after) = rest
            .split_first_chunk::<2>()
            .ok_or(ElementError::TruncatedHeader)?;
        let (payload, tail) = after
            .split_at_checked(usize::from(header[1]))
            .ok_or(ElementError::TruncatedPayload)?;
        let bytes = &rest[..payload.len() + 2];
        *rest = tail;
        Ok(Some(Self {
            tag: header[0],
            bytes,
            payload,
        }))
    }

    pub(crate) fn key(self) -> Result<ElementId, ElementError> {
        if self.tag == 255 {
            self.payload
                .first()
                .copied()
                .map(ElementId::Extension)
                .ok_or(ElementError::MissingExtensionId)
        } else {
            Ok(ElementId::Standard(self.tag))
        }
    }
    fn element(self) -> Result<Element<'a>, ElementError> {
        let id = self.key()?;
        let payload = if self.tag == 255 {
            &self.payload[1..]
        } else {
            self.payload
        };
        Ok(Element { id, payload })
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RawTlvs<'a> {
    pub(crate) rest: &'a [u8],
}

impl<'a> RawTlvs<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(crate) fn take(&mut self) -> Result<Option<RawTlv<'a>>, ElementError> {
        RawTlv::read(&mut self.rest)
    }
}

impl<'a> Element<'a> {
    /// Borrow and consume one complete information element, interpreting the
    /// extension discriminator. Returns None at end of input.
    ///
    /// # Errors
    /// Truncated record or missing extension ID; the cursor is unchanged on
    /// failure.
    pub fn read(rest: &mut &'a [u8]) -> Result<Option<Self>, ElementError> {
        let mut tail = *rest;
        let element = RawTlv::read(&mut tail)?.map(RawTlv::element).transpose()?;
        *rest = tail;
        Ok(element)
    }
}

/// Fused, fallible information-element iterator.
#[derive(Clone, Debug)]
pub struct Elements<'a> {
    rest: &'a [u8],
}

impl<'a> Elements<'a> {
    /// Start iterating over a borrowed information-element stream.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }
}

impl<'a> Iterator for Elements<'a> {
    type Item = Result<Element<'a>, ElementError>;

    fn next(&mut self) -> Option<Self::Item> {
        match Element::read(&mut self.rest) {
            Ok(element) => element.map(Ok),
            Err(error) => {
                self.rest = &[];
                Some(Err(error))
            }
        }
    }
}

impl core::iter::FusedIterator for Elements<'_> {}

/// Encode a single information element into caller-provided storage.
///
/// # Errors
/// Returns an error if the identifier is not representable, the payload exceeds
/// the wire length field, or the destination is too short. The destination
/// is unchanged on every error; bytes after the encoded element are retained.
pub fn write_element<'a>(
    id: ElementId,
    payload: &[u8],
    destination: &'a mut [u8],
) -> Result<&'a mut [u8], WriteError> {
    let (tag, extension) = match id {
        ElementId::Standard(255) => return Err(WriteError::InvalidId),
        ElementId::Standard(tag) => (tag, None),
        ElementId::Extension(ext) => (255, Some(ext)),
    };
    let len = payload
        .len()
        .checked_add(usize::from(extension.is_some()))
        .and_then(|n| u8::try_from(n).ok())
        .ok_or(WriteError::PayloadTooLong)?;
    let (output, _) = destination
        .split_at_mut_checked(usize::from(len) + 2)
        .ok_or(WriteError::BufferTooShort)?;
    // Every fallible geometry check precedes the first write.
    let (header, rest) = output.split_at_mut(2);
    let (discriminator, body) = rest.split_at_mut(usize::from(extension.is_some()));
    header.copy_from_slice(&[tag, len]);
    if let Some(ext) = extension {
        discriminator[0] = ext;
    }
    body.copy_from_slice(payload);
    Ok(output)
}

/// Failure to encode an information element.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteError {
    /// Identifier cannot be represented in the requested element form.
    InvalidId,
    /// Encoded payload including any extension ID exceeds 255 bytes.
    PayloadTooLong,
    /// Destination lacks space for the complete element.
    BufferTooShort,
}
