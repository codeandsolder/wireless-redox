use crate::{
    catalog::Descriptor,
    identity::{decimal, hex, invalid},
};
use std::{fmt::Write as _, io};

const MAX_WORDS: usize = 256;

pub fn parse(input: &str) -> io::Result<Vec<u32>> {
    let mut words = Vec::new();
    for token in input.split_ascii_whitespace() {
        if words.len() >= MAX_WORDS {
            return Err(invalid("event word count exceeds limit"));
        }
        words.push(if let Some(value) = token.strip_prefix("0x") {
            hex(value)?
        } else {
            decimal(token)?
        });
    }
    Ok(words)
}

pub fn raw(words: &[u32]) -> String {
    let mut result = String::new();
    for (index, word) in words.iter().enumerate() {
        if index != 0 {
            result.push(' ');
        }
        let _ = write!(result, "0x{word:08x}");
    }
    result
}

pub fn views(descriptor: &Descriptor, words: &[u32]) -> (&'static str, String) {
    if usize::try_from(descriptor.argc).ok() != Some(words.len()) {
        return ("count-mismatch", String::new());
    }
    let Some(types) = &descriptor.types else {
        return ("embedded-raw", String::new());
    };
    if types.chars().count() != words.len() {
        return ("type-count-mismatch", String::new());
    }
    // Never pass a firmware printf string to a formatting API. The type
    // codes are preserved verbatim; signed and unsigned interpretations
    // are both shown as views, not claims about the target's printf ABI.
    let mut result = String::new();
    let mut unknown = false;
    for (index, (code, word)) in types.chars().zip(words).enumerate() {
        if index != 0 {
            result.push(' ');
        }
        if matches!(code, 'i' | 'I') {
            let signed = i32::from_ne_bytes(word.to_ne_bytes());
            let _ = write!(result, "{code}:u32={word},i32={signed}");
        } else {
            unknown = true;
            let _ = write!(result, "{code}:0x{word:08x}");
        }
    }
    (
        if unknown {
            "unknown-type-raw"
        } else {
            "typed-word-views"
        },
        result,
    )
}

pub fn escape(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => result.push_str("\\\\"),
            '\t' => result.push_str("\\t"),
            '\r' => result.push_str("\\r"),
            '\n' => result.push_str("\\n"),
            c if c.is_control() => {
                let _ = write!(result, "\\u{{{:x}}}", u32::from(c));
            }
            c => result.push(c),
        }
    }
    result
}
