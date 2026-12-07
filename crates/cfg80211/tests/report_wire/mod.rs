// SPDX-License-Identifier: GPL-2.0-only
//! Test-side Linux NLA wire reader; no dependency on the production decoder.
#[derive(Clone, Copy, Debug)]
pub struct Attr<'a> {
    pub raw: u16,
    pub payload: &'a [u8],
    pub offset: usize,
}

impl Attr<'_> {
    pub const fn kind(self) -> u16 {
        self.raw & 0x3fff
    }
}

pub type Test<T = ()> = Result<T, String>;

pub fn parse(mut bytes: &[u8], mut offset: usize) -> Test<Vec<Attr<'_>>> {
    let mut attrs = Vec::new();
    while !bytes.is_empty() {
        let (header, _) = bytes.split_first_chunk::<4>().ok_or("short NLA header")?;
        let [a, b, c, d] = *header;
        let length = usize::from(u16::from_ne_bytes([a, b]));
        let aligned = (length + 3) & !3;
        if length < 4 || aligned > bytes.len() {
            return Err(format!("invalid NLA extent {length} at {offset}"));
        }
        let (record, rest) = bytes.split_at(aligned);
        if record[length..].iter().any(|&b| b != 0) {
            return Err(format!("nonzero alignment padding at {offset}"));
        }
        attrs.push(Attr {
            raw: u16::from_ne_bytes([c, d]),
            payload: &record[4..length],
            offset: offset + 4,
        });
        bytes = rest;
        offset += aligned;
    }
    Ok(attrs)
}

pub fn one<'a>(attrs: &[Attr<'a>], kind: u16) -> Test<Attr<'a>> {
    let mut matches = attrs.iter().copied().filter(|a| a.kind() == kind);
    let attr = matches.next().ok_or_else(|| format!("missing {kind}"))?;
    if matches.next().is_some() {
        return Err(format!("duplicate {kind}"));
    }
    Ok(attr)
}

pub fn children(attr: Attr<'_>) -> Test<Vec<Attr<'_>>> {
    parse(attr.payload, attr.offset)
}

pub fn exact(attrs: &[Attr<'_>], kind: u16, expected: &[u8]) -> Test {
    let attr = one(attrs, kind)?;
    assert_eq!(attr.raw, kind);
    assert_eq!(attr.payload, expected, "attribute {kind}");
    Ok(())
}

pub fn absent(attrs: &[Attr<'_>], kind: u16) {
    assert!(!attrs.iter().any(|a| a.kind() == kind), "unexpected {kind}");
}
