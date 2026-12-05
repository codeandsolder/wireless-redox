use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
};

pub const MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_LINE: usize = 64 * 1024;

pub fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(invalid("input exceeds 64 MiB limit"));
    }
    Ok(bytes)
}

pub fn text(bytes: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(bytes).map_err(invalid_utf8)
}

fn invalid_utf8(error: std::str::Utf8Error) -> io::Error {
    invalid(error.to_string())
}

pub fn digest(value: &str) -> io::Result<&str> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(invalid("expected lowercase SHA-256"));
    }
    Ok(value)
}

pub fn sha256(bytes: &[u8]) -> io::Result<String> {
    // Hash the exact bytes that the parser consumes, rather than reopening
    // a path and racing a replacement. No firmware-controlled command or args.
    let mut child = Command::new("/usr/bin/sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result = child
        .stdin
        .take()
        .ok_or_else(|| invalid("missing hash stdin"))?
        .write_all(bytes);
    let output = child.wait_with_output()?;
    result?;
    if !output.status.success() {
        return Err(invalid("sha256sum failed"));
    }
    let hash = text(&output.stdout)?
        .strip_suffix("  -\n")
        .ok_or_else(|| invalid("unexpected sha256sum output"))?;
    Ok(digest(hash)?.to_owned())
}

pub fn verify_hash(bytes: &[u8], expected: &str, description: &str) -> io::Result<()> {
    let actual = sha256(bytes)?;
    if actual != digest(expected)? {
        return Err(invalid(format!(
            "{description} SHA-256 mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

pub fn decimal(value: &str) -> io::Result<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(format!("invalid decimal integer {value:?}")));
    }
    value
        .parse()
        .map_err(|_| invalid("decimal integer out of range"))
}

pub fn hex(value: &str) -> io::Result<u32> {
    if value.is_empty() || value.len() > 8 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid 32-bit hexadecimal integer"));
    }
    u32::from_str_radix(value, 16).map_err(|_| invalid("hexadecimal integer out of range"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    Dictionary,
    Embedded,
}

impl Evidence {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dictionary => "dictionary-validated",
            Self::Embedded => "structural-file-backed",
        }
    }

    pub const fn identifier(self) -> &'static str {
        match self {
            Self::Dictionary => "id",
            Self::Embedded => "ordinal",
        }
    }
}

#[derive(Debug)]
pub struct Binding<'a> {
    pub header: &'a str,
    pub image_hash: &'a str,
    pub dictionary_version: Option<u32>,
    pub dictionary_hash: Option<&'a str>,
    pub table: u32,
    pub evidence: Evidence,
    pub export_hash: &'a str,
}

impl<'a> Binding<'a> {
    pub fn parse(line: &'a str) -> io::Result<Self> {
        if line.len() > MAX_LINE {
            return Err(invalid("identity exceeds line limit"));
        }
        let fields: Vec<_> = line.split('\t').collect();
        let [
            tag,
            board,
            radio,
            version,
            image_hash,
            dict_version,
            dict_hash,
            table,
            evidence,
            export_hash,
        ] = fields.as_slice()
        else {
            return Err(invalid("identity requires ten tab-separated fields"));
        };
        if *tag != "identity-v1"
            || [board, radio, version]
                .iter()
                .any(|v| v.is_empty() || v.chars().any(char::is_control))
        {
            return Err(invalid("invalid capture identity"));
        }
        let (evidence, dictionary_version, dictionary_hash) = match *evidence {
            "dictionary-validated" => (
                Evidence::Dictionary,
                Some(decimal(dict_version)?),
                Some(digest(dict_hash)?),
            ),
            "structural-file-backed" if dict_version.is_empty() && dict_hash.is_empty() => {
                (Evidence::Embedded, None, None)
            }
            _ => return Err(invalid("invalid or inconsistent evidence mode")),
        };
        Ok(Self {
            header: line,
            image_hash: digest(image_hash)?,
            dictionary_version,
            dictionary_hash,
            table: hex(table)?,
            evidence,
            export_hash: digest(export_hash)?,
        })
    }
}
