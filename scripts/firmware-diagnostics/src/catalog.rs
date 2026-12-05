use crate::identity::{Binding, Evidence, MAX_LINE, decimal, hex, invalid};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    io,
};

const MAX_RECORDS: usize = 131_072;
const EXPORT_HEADER: &str = "table\tdescriptor\tdictionary_version\tdictionary_sha256\tordinal\tsource\tline\tformat_pointer\tsource_pointer\targument_count\targument_types\tformat\treference\tfunction_entry\tfunction_name\treference_kind\ttable_evidence";

#[derive(Debug, PartialEq, Eq)]
struct Definition {
    source: String,
    line: u32,
    types: String,
    format: String,
}

#[derive(Debug)]
pub struct Dictionary {
    pub version: u32,
    definitions: BTreeMap<u32, Definition>,
}

// Character.isWhitespace semantics used by the Java importer. In particular
// NBSP, narrow NBSP and figure space are not stripped from dictionary text.
const fn java_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00a0}' | '\u{2007}' | '\u{202f}'))
        || matches!(c, '\u{001c}'..='\u{001f}')
}

fn record(line: &str) -> io::Result<Option<(u32, Definition)>> {
    let Some((id, rest)) = line.split_once(',') else {
        return Ok(None);
    };
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let Some((types, rest)) = rest.split_once(',') else {
        return Ok(None);
    };
    let Some(rest) = rest.strip_prefix('[') else {
        return Ok(None);
    };
    let (location, format) = rest
        .split_once(']')
        .ok_or_else(|| invalid("missing dictionary location terminator"))?;
    let (source, line) = location
        .rsplit_once(':')
        .ok_or_else(|| invalid("missing dictionary source line"))?;
    let source = source.trim_matches(java_whitespace);
    if source.is_empty() {
        return Err(invalid("empty dictionary source"));
    }
    Ok(Some((
        decimal(id)?,
        Definition {
            source: source.to_owned(),
            line: decimal(line.trim_matches(java_whitespace))?,
            types: types.to_owned(),
            format: format.strip_prefix(' ').unwrap_or(format).to_owned(),
        },
    )))
}

fn finish(
    definitions: &mut BTreeMap<u32, Definition>,
    entry: Option<(u32, Definition)>,
) -> io::Result<()> {
    if let Some((id, mut definition)) = entry {
        definition
            .format
            .truncate(definition.format.trim_end_matches(java_whitespace).len());
        if definitions.len() >= MAX_RECORDS {
            return Err(invalid("dictionary record limit exceeded"));
        }
        match definitions.entry(id) {
            Entry::Vacant(slot) => {
                slot.insert(definition);
            }
            Entry::Occupied(_) => return Err(invalid(format!("duplicate dictionary ID {id}"))),
        }
    }
    Ok(())
}

impl Dictionary {
    pub fn parse(input: &str) -> io::Result<Self> {
        let normalized = input.replace("\r\n", "\n").replace('\r', "\n");
        let mut lines = normalized.lines();
        let version = decimal(
            lines
                .next()
                .and_then(|line| line.strip_prefix("VERSION:"))
                .ok_or_else(|| invalid("missing dictionary version"))?,
        )?;
        let mut definitions = BTreeMap::new();
        let mut current: Option<(u32, Definition)> = None;
        for line in lines {
            if line.len() > MAX_LINE {
                return Err(invalid("dictionary line exceeds limit"));
            }
            if let Some(entry) = record(line)? {
                finish(&mut definitions, current.replace(entry))?;
            } else if let Some((_, definition)) = &mut current {
                if definition
                    .format
                    .len()
                    .saturating_add(line.len())
                    .saturating_add(1)
                    > MAX_LINE
                {
                    return Err(invalid("dictionary continuation exceeds limit"));
                }
                definition.format.push('\n');
                definition.format.push_str(line);
            } else if !line.chars().all(java_whitespace) {
                return Err(invalid("unexpected text before first dictionary record"));
            }
        }
        finish(&mut definitions, current)?;
        if definitions.is_empty() {
            return Err(invalid("empty dictionary"));
        }
        Ok(Self {
            version,
            definitions,
        })
    }
}

fn unescape(value: &str) -> io::Result<String> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' {
            match chars.next() {
                Some('\\') => '\\',
                Some('t') => '\t',
                Some('r') => '\r',
                Some('n') => '\n',
                _ => return Err(invalid("invalid Ghidra TSV escape")),
            }
        } else {
            c
        });
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub address: u32,
    pub format_pointer: u32,
    pub source_pointer: u32,
    pub argc: u32,
    pub source: String,
    pub line: u32,
    pub types: Option<String>,
    pub format: String,
}

#[derive(Debug)]
pub struct Catalog {
    pub descriptors: BTreeMap<u32, Descriptor>,
}

fn parse_row(
    line: &str,
    binding: &Binding<'_>,
    dictionary: Option<&Dictionary>,
) -> io::Result<Option<(u32, Descriptor)>> {
    if line.len() > MAX_LINE {
        return Err(invalid("descriptor row exceeds limit"));
    }
    let fields: Vec<_> = line.split('\t').collect();
    let [
        table,
        address,
        version,
        hash,
        ordinal,
        source,
        source_line,
        format_pointer,
        source_pointer,
        argc,
        types,
        format,
        _,
        _,
        _,
        _,
        evidence,
    ] = fields.as_slice()
    else {
        return Err(invalid("invalid Ghidra descriptor row"));
    };
    if hex(table)? != binding.table {
        return Ok(None);
    }
    let id = decimal(ordinal)?;
    let address = hex(address)?;
    if id
        .checked_mul(16)
        .and_then(|offset| binding.table.checked_add(offset))
        != Some(address)
    {
        return Err(invalid(format!("descriptor address mismatch at {id}")));
    }
    if *evidence != binding.evidence.label() {
        return Err(invalid("table evidence mismatch"));
    }
    let types = match binding.evidence {
        Evidence::Dictionary => {
            if Some(decimal(version)?) != binding.dictionary_version
                || Some(*hash) != binding.dictionary_hash
            {
                return Err(invalid("export dictionary identity mismatch"));
            }
            Some(unescape(types)?)
        }
        Evidence::Embedded if version.is_empty() && hash.is_empty() && types.is_empty() => None,
        Evidence::Embedded => {
            return Err(invalid("embedded export claims dictionary metadata"));
        }
    };
    let descriptor = Descriptor {
        address,
        format_pointer: hex(format_pointer)?,
        source_pointer: hex(source_pointer)?,
        argc: decimal(argc)?,
        source: unescape(source)?,
        line: decimal(source_line)?,
        types,
        format: unescape(format)?,
    };
    if let Some(dictionary) = dictionary {
        let definition = dictionary
            .definitions
            .get(&id)
            .ok_or_else(|| invalid(format!("unknown dictionary ID {id} in export")))?;
        if descriptor.source != definition.source
            || descriptor.line != definition.line
            || descriptor.types.as_deref() != Some(definition.types.as_str())
            || descriptor.format != definition.format
        {
            return Err(invalid(format!("dictionary definition mismatch at {id}")));
        }
    }
    Ok(Some((id, descriptor)))
}

impl Catalog {
    pub fn parse(
        input: &str,
        binding: &Binding<'_>,
        dictionary: Option<&Dictionary>,
    ) -> io::Result<Self> {
        if dictionary.map(|d| d.version) != binding.dictionary_version {
            return Err(invalid("dictionary version mismatch"));
        }
        let mut lines = input.lines();
        if lines.next() != Some(EXPORT_HEADER) {
            return Err(invalid("expected current Ghidra descriptor TSV header"));
        }
        let mut descriptors = BTreeMap::new();
        for line in lines {
            let Some((id, descriptor)) = parse_row(line, binding, dictionary)? else {
                continue;
            };
            if descriptors.len() >= MAX_RECORDS && !descriptors.contains_key(&id) {
                return Err(invalid("descriptor limit exceeded"));
            }
            match descriptors.entry(id) {
                Entry::Vacant(slot) => {
                    slot.insert(descriptor);
                }
                Entry::Occupied(slot) if slot.get() == &descriptor => {}
                Entry::Occupied(_) => {
                    return Err(invalid(format!("conflicting descriptor rows at {id}")));
                }
            }
        }
        if descriptors.is_empty() {
            return Err(invalid("selected table is empty"));
        }
        if let Some(dictionary) = dictionary {
            if descriptors.len() != dictionary.definitions.len() {
                return Err(invalid("incomplete dictionary-validated export"));
            }
        } else if descriptors
            .keys()
            .copied()
            .ne(0..u32::try_from(descriptors.len())
                .map_err(|_| invalid("descriptor count overflow"))?)
        {
            return Err(invalid(
                "embedded descriptor ordinals are not contiguous from zero",
            ));
        }
        Ok(Self { descriptors })
    }
}
