//! Bounded, explicit reconstruction of the supported 32-bit integer subset.
//! The dictionary text is data, never a formatting API's format argument.

use std::{iter::Peekable, str::Chars};

const MAX_FIELD: usize = 1024;
const MAX_PREVIEW: usize = 64 * 1024;
const LEFT: u8 = 1;
const PLUS: u8 = 2;
const SPACE: u8 = 4;
const ALTERNATE: u8 = 8;
const ZERO: u8 = 16;

#[derive(Debug)]
struct Spec {
    flags: u8,
    width: usize,
    precision: Option<usize>,
    bits: u32,
    has_length: bool,
    conversion: char,
}

const fn signed(word: u32) -> i32 {
    i32::from_ne_bytes(word.to_ne_bytes())
}

fn number(chars: &mut Peekable<Chars<'_>>) -> Option<usize> {
    let mut value = 0usize;
    while let Some(digit) = chars.peek().and_then(|c| c.to_digit(10)) {
        chars.next()?;
        value = value
            .checked_mul(10)?
            .checked_add(usize::try_from(digit).ok()?)?;
        if value > MAX_FIELD {
            return None;
        }
    }
    Some(value)
}

fn field(chars: &mut Peekable<Chars<'_>>, words: &mut impl Iterator<Item = u32>) -> Option<i32> {
    if chars.next_if_eq(&'*').is_some() {
        let value = signed(words.next()?);
        if value.unsigned_abs() > u32::try_from(MAX_FIELD).ok()? {
            return None;
        }
        Some(value)
    } else {
        i32::try_from(number(chars)?).ok()
    }
}

fn spec(chars: &mut Peekable<Chars<'_>>, words: &mut impl Iterator<Item = u32>) -> Option<Spec> {
    let mut flags = 0;
    while let Some(flag) = chars.peek().and_then(|c| match c {
        '-' => Some(LEFT),
        '+' => Some(PLUS),
        ' ' => Some(SPACE),
        '#' => Some(ALTERNATE),
        '0' => Some(ZERO),
        _ => None,
    }) {
        chars.next()?;
        flags |= flag;
    }
    let width = field(chars, words)?;
    if width < 0 {
        flags |= LEFT;
    }
    let precision = if chars.next_if_eq(&'.').is_some() {
        usize::try_from(field(chars, words)?).ok()
    } else {
        None
    };
    // These are 32-bit Q6 descriptors. A 64-bit or floating-point
    // serialized argument layout is not established by the type string.
    let has_length = matches!(chars.peek(), Some('h' | 'l' | 'z' | 't'));
    let bits = match chars.peek() {
        Some('h') => {
            chars.next()?;
            if chars.next_if_eq(&'h').is_some() {
                8
            } else {
                16
            }
        }
        Some('l' | 'z' | 't') => {
            chars.next()?;
            32
        }
        _ => 32,
    };
    Some(Spec {
        flags,
        width: usize::try_from(width.unsigned_abs()).ok()?,
        precision,
        bits,
        has_length,
        conversion: chars.next()?,
    })
}

fn padding(out: &mut String, c: char, count: usize) {
    out.extend(std::iter::repeat_n(c, count));
}

fn integer(out: &mut String, spec: &Spec, word: u32) -> Option<()> {
    let mask = u32::MAX >> (32 - spec.bits);
    let value = word & mask;
    let (sign, magnitude) = if matches!(spec.conversion, 'd' | 'i') {
        let signed_value = signed(value << (32 - spec.bits)) >> (32 - spec.bits);
        let sign = if signed_value < 0 {
            "-"
        } else if spec.flags & PLUS != 0 {
            "+"
        } else if spec.flags & SPACE != 0 {
            " "
        } else {
            ""
        };
        (sign, signed_value.unsigned_abs())
    } else {
        ("", value)
    };
    let mut digits = if spec.precision == Some(0) && magnitude == 0 {
        String::new()
    } else {
        match spec.conversion {
            'd' | 'i' | 'u' => magnitude.to_string(),
            'o' => format!("{magnitude:o}"),
            'x' => format!("{magnitude:x}"),
            'X' => format!("{magnitude:X}"),
            _ => return None,
        }
    };
    let mut zeros = spec.precision.unwrap_or(0).saturating_sub(digits.len());
    let prefix = match (spec.conversion, spec.flags & ALTERNATE != 0, magnitude != 0) {
        ('x', true, true) => "0x",
        ('X', true, true) => "0X",
        ('o', true, _) if digits.is_empty() => {
            digits.push('0');
            ""
        }
        ('o', true, true) => {
            zeros = zeros.max(1);
            ""
        }
        _ => "",
    };
    let mut spaces = spec
        .width
        .saturating_sub(sign.len() + prefix.len() + zeros + digits.len());
    if spec.flags & (LEFT | ZERO) == ZERO && spec.precision.is_none() {
        zeros += spaces;
        spaces = 0;
    }
    if spec.flags & LEFT == 0 {
        padding(out, ' ', spaces);
    }
    out.push_str(sign);
    out.push_str(prefix);
    padding(out, '0', zeros);
    out.push_str(&digits);
    if spec.flags & LEFT != 0 {
        padding(out, ' ', spaces);
    }
    Some(())
}

fn symbolic(out: &mut String, spec: &Spec, word: u32) -> Option<()> {
    let value = match spec.conversion {
        'p' => format!("0x{word:08x}"),
        's' => format!("<string@0x{word:08x}>"),
        'c' => {
            let byte = word.to_le_bytes()[0];
            if byte.is_ascii_graphic() || byte == b' ' {
                char::from(byte).to_string()
            } else {
                format!("\\x{byte:02x}")
            }
        }
        _ => return None,
    };
    let spaces = spec.width.saturating_sub(value.len());
    if spec.flags & LEFT == 0 {
        padding(out, ' ', spaces);
    }
    out.push_str(&value);
    if spec.flags & LEFT != 0 {
        padding(out, ' ', spaces);
    }
    Some(())
}

/// Reconstruct only when the independent argument/type counts agree and
/// every conversion consumes an established 32-bit word. Pointer strings
/// are explicitly symbolic; nothing is dereferenced. Unknown conversions
/// (including %n, 64-bit and floating point) leave the whole preview absent.
pub fn preview(format: &str, values: &[u32]) -> Option<String> {
    let mut out = String::new();
    let mut chars = format.chars().peekable();
    let mut words = values.iter().copied();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
        } else if chars.next_if_eq(&'%').is_some() {
            out.push('%');
        } else {
            let spec = spec(&mut chars, &mut words)?;
            let word = words.next()?;
            match spec.conversion {
                'd' | 'i' | 'u' | 'o' | 'x' | 'X' => integer(&mut out, &spec, word)?,
                'p' | 's' | 'c' if !spec.has_length => symbolic(&mut out, &spec, word)?,
                _ => return None,
            }
        }
        if out.len() > MAX_PREVIEW {
            return None;
        }
    }
    if words.next().is_some() {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::preview;

    #[test]
    fn integer_flags_and_target_widths() {
        let cases: &[(&str, &[u32], &str)] = &[
            ("%d/%u/%x", &[u32::MAX; 3], "-1/4294967295/ffffffff"),
            ("%+08d", &[42], "+0000042"),
            ("%08d", &[u32::MAX], "-0000001"),
            ("%-#10x", &[42], "0x2a      "),
            ("%#010X", &[42], "0X0000002A"),
            ("%#.0o|%.0x|%.0d", &[0; 3], "0||"),
            ("%#.4o", &[8], "0010"),
            ("%#o", &[8], "010"),
            ("%5.3d", &[12], "  012"),
            ("%05.3d", &[12], "  012"),
            ("%hhd %hd %lu", &[255, 65535, u32::MAX], "-1 -1 4294967295"),
            ("%*.*d", &[u32::MAX - 5, 3, 5], "005   "),
            ("%.*u", &[u32::MAX, 1], "1"),
            (
                "%-5s %p %c %%",
                &[16, 32, 65],
                "<string@0x00000010> 0x00000020 A %",
            ),
            ("100%%", &[], "100%"),
        ];
        for (format, words, expected) in cases {
            assert_eq!(
                preview(format, words).as_deref(),
                Some(*expected),
                "{format}"
            );
        }
    }

    #[test]
    fn unsupported_and_unbounded_formats_never_guess() {
        for (format, words) in [
            ("%n", vec![0x1234]),
            ("%llx", vec![1, 2]),
            ("%f", vec![0]),
            ("%lc", vec![65]),
            ("%1$d", vec![1]),
            ("%999999999d", vec![1]),
            ("%*d", vec![u32::MAX / 2, 1]),
            ("%d %u", vec![1]),
            ("%d", vec![1, 2]),
            ("unfinished %", vec![]),
        ] {
            assert_eq!(preview(format, &words), None, "{format}");
        }
        let format = "%1024d".repeat(65);
        assert!(preview(&format, &[0; 65]).is_none());
    }
}
