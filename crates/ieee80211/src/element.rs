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

/// Fused, fallible information-element iterator.
#[derive(Clone, Debug)]
pub struct Elements<'a> {
    remaining: &'a [u8],
}

impl<'a> Elements<'a> {
    /// Start iterating over a borrowed information-element stream.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    fn parse_next(&mut self) -> Result<Element<'a>, ElementError> {
        let (header, rest) = self
            .remaining
            .split_first_chunk::<2>()
            .ok_or(ElementError::TruncatedHeader)?;
        let (payload, tail) = rest
            .split_at_checked(usize::from(header[1]))
            .ok_or(ElementError::TruncatedPayload)?;
        let element = if header[0] == 255 {
            let (&id, payload) = payload
                .split_first()
                .ok_or(ElementError::MissingExtensionId)?;
            Element {
                id: ElementId::Extension(id),
                payload,
            }
        } else {
            Element {
                id: ElementId::Standard(header[0]),
                payload,
            }
        };
        self.remaining = tail;
        Ok(element)
    }
}

impl<'a> Iterator for Elements<'a> {
    type Item = Result<Element<'a>, ElementError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        let result = self.parse_next();
        if result.is_err() {
            self.remaining = &[];
        }
        Some(result)
    }
}

impl core::iter::FusedIterator for Elements<'_> {}

/// Encode a single information element into caller-provided storage.
///
/// # Errors
/// Returns an error if the identifier is not representable, the payload exceeds
/// the wire length field, or the destination is too short.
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
    let (header, rest) = output
        .split_first_chunk_mut::<2>()
        .ok_or(WriteError::BufferTooShort)?;
    *header = [tag, len];
    let body = if let Some(ext) = extension {
        let (first, body) = rest.split_first_mut().ok_or(WriteError::BufferTooShort)?;
        *first = ext;
        body
    } else {
        rest
    };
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
