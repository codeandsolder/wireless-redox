// SPDX-License-Identifier: GPL-2.0-only
//! Connac MCU TLVs: little-endian tag and inclusive length, no implicit padding.

/// A validated record, borrowing its body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    /// Little-endian record type identifier.
    pub tag: u16,
    /// Borrowed body excluding the four-byte TLV header.
    pub body: &'a [u8],
}

/// A malformed or unrepresentable record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Input does not contain a complete tag and length.
    TruncatedHeader,
    /// Inclusive length is smaller than the header or exceeds the wire field.
    InvalidLength,
    /// Declared record length exceeds the available input bytes.
    TruncatedRecord,
    /// Caller-provided output cannot hold the complete encoded record.
    BufferTooShort,
}

/// Borrow one record and the remaining unconsumed bytes.
///
/// # Errors
/// The header or record is truncated, or length does not include the header.
pub fn split(input: &[u8]) -> Result<(Record<'_>, &[u8]), Error> {
    let header = input.first_chunk::<4>().ok_or(Error::TruncatedHeader)?;
    let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
    if len < 4 {
        return Err(Error::InvalidLength);
    }
    let (record, rest) = input.split_at_checked(len).ok_or(Error::TruncatedRecord)?;
    Ok((
        Record {
            tag: u16::from_le_bytes([header[0], header[1]]),
            body: &record[4..],
        },
        rest,
    ))
}

/// Validate an entire stream before a handler mutates device state.
///
/// # Errors
/// Any record has invalid geometry.
pub fn validate(mut input: &[u8]) -> Result<(), Error> {
    while !input.is_empty() {
        (_, input) = split(input)?;
    }
    Ok(())
}

/// Append one TLV to caller-owned storage, returning its exact written length.
/// A failed operation leaves all bytes unchanged.
///
/// # Errors
/// The record is too large for the wire length or output storage.
pub fn encode(tag: u16, body: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    let len = body.len().checked_add(4).ok_or(Error::InvalidLength)?;
    let wire_len = u16::try_from(len).map_err(|_| Error::InvalidLength)?;
    let record = output.get_mut(..len).ok_or(Error::BufferTooShort)?;
    record[..2].copy_from_slice(&tag.to_le_bytes());
    record[2..4].copy_from_slice(&wire_len.to_le_bytes());
    record[4..].copy_from_slice(body);
    Ok(len)
}
