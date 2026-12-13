//! Offline, identity-qualified WLAN firmware diagnostics.

mod catalog;
mod format;
mod hmlo;
mod identity;
mod words;

use catalog::{Catalog, Dictionary};
use identity::{Binding, Evidence, MAX_LINE, decimal, invalid, read, text, verify_hash};
use std::{
    env,
    io::{self, Write},
    path::Path,
};

const USAGE: &str = "wireless-fw-diagnostics verify BINDING IMAGE DICTIONARY|- EXPORT\nwireless-fw-diagnostics decode BINDING IMAGE DICTIONARY|- EXPORT CAPTURE";

fn load(
    binding: &Binding<'_>,
    image: &Path,
    dictionary: &Path,
    export: &Path,
) -> io::Result<Catalog> {
    verify_hash(&read(image)?, binding.image_hash, "firmware image")?;
    let dictionary = match binding.dictionary_hash {
        Some(hash) => {
            if dictionary == Path::new("-") {
                return Err(invalid("dictionary required"));
            }
            let bytes = read(dictionary)?;
            verify_hash(&bytes, hash, "dictionary")?;
            Some(Dictionary::parse(text(&bytes)?)?)
        }
        None if dictionary == Path::new("-") => None,
        None => return Err(invalid("embedded mode must not supply a dictionary")),
    };
    let bytes = read(export)?;
    verify_hash(&bytes, binding.export_hash, "descriptor export")?;
    Catalog::parse(text(&bytes)?, binding, dictionary.as_ref())
}

fn verify(binding: &Binding<'_>, catalog: &Catalog, mut out: impl Write) -> io::Result<()> {
    let mismatches = catalog
        .descriptors
        .values()
        .filter(|row| {
            row.types
                .as_ref()
                .is_some_and(|types| usize::try_from(row.argc).ok() != Some(types.chars().count()))
        })
        .count();
    writeln!(out, "{}", binding.header)?;
    writeln!(out, "descriptors\t{}", catalog.descriptors.len())?;
    writeln!(
        out,
        "argument_type_count_mismatches\t{}",
        if binding.evidence == Evidence::Dictionary {
            mismatches.to_string()
        } else {
            "not-applicable".to_owned()
        }
    )
}

fn decode(
    binding: &Binding<'_>,
    catalog: &Catalog,
    capture: &str,
    mut out: impl Write,
) -> io::Result<()> {
    let mut lines = capture.lines();
    if lines.next() != Some(binding.header) {
        return Err(invalid("capture identity does not match verified binding"));
    }
    if lines.next()
        != Some(match binding.evidence {
            Evidence::Dictionary => "id\twords",
            Evidence::Embedded => "ordinal\twords",
        })
    {
        return Err(invalid("capture identifier kind does not match evidence"));
    }
    writeln!(out, "{}", binding.header)?;
    writeln!(
        out,
        "{}\tstatus\tsource\tline\tdescriptor\tformat_pointer\tsource_pointer\targument_count\targument_types\tformat\traw_words\tword_views\tpreview_status\tpreview",
        binding.evidence.identifier()
    )?;
    let mut budget = identity::MAX_BYTES;
    for line in lines {
        if line.len() > MAX_LINE {
            return Err(invalid("capture row exceeds limit"));
        }
        let (id, args) = line
            .split_once('\t')
            .ok_or_else(|| invalid("invalid capture event"))?;
        let id = decimal(id)?;
        let words = words::parse(args)?;
        let raw = words::raw(&words);
        let row = catalog.descriptors.get(&id).map_or_else(
            || {
            format!(
                "{id}\tunknown-{}\t\t\t\t\t\t\t\t\t{raw}\t\tunresolved\t",
                binding.evidence.identifier()
            )
            },
            |descriptor| {
            let (status, views) = words::views(descriptor, &words);
            let preview = if status == "typed-word-views" {
                format::preview(&descriptor.format, &words)
            } else {
                None
            };
            let preview_status = if preview.is_some() {
                "32-bit-preview"
            } else {
                "unresolved"
            };
            format!(
                "{id}\t{status}\t{}\t{}\t{:08x}\t{:08x}\t{:08x}\t{}\t{}\t{}\t{raw}\t{}\t{preview_status}\t{}",
                words::escape(&descriptor.source),
                descriptor.line,
                descriptor.address,
                descriptor.format_pointer,
                descriptor.source_pointer,
                descriptor.argc,
                words::escape(descriptor.types.as_deref().unwrap_or_default()),
                words::escape(&descriptor.format),
                words::escape(&views),
                words::escape(preview.as_deref().unwrap_or_default())
            )
            },
        );
        budget = budget
            .checked_sub(row.len() as u64 + 1)
            .ok_or_else(|| invalid("decoded output exceeds 64 MiB limit"))?;
        writeln!(out, "{row}")?;
    }
    Ok(())
}

fn run() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if let [mode, rest @ ..] = args.as_slice()
        && mode == "hmlo"
    {
        let mut out = io::BufWriter::new(io::stdout().lock());
        hmlo::run(rest, &mut out)?;
        return out.flush();
    }
    let (binding_path, image, dictionary, export, capture) = match args.as_slice() {
        [mode, binding, image, dictionary, export] if mode == "verify" => {
            (binding, image, dictionary, export, None)
        }
        [mode, binding, image, dictionary, export, capture] if mode == "decode" => {
            (binding, image, dictionary, export, Some(capture))
        }
        _ => return Err(invalid(USAGE)),
    };
    let binding_bytes = read(Path::new(binding_path))?;
    let mut lines = text(&binding_bytes)?.lines();
    let binding = Binding::parse(lines.next().ok_or_else(|| invalid("empty binding"))?)?;
    if lines.next().is_some() {
        return Err(invalid("binding must contain exactly one identity line"));
    }
    let catalog = load(
        &binding,
        Path::new(image),
        Path::new(dictionary),
        Path::new(export),
    )?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    if let Some(capture) = capture {
        let bytes = read(Path::new(capture))?;
        decode(&binding, &catalog, text(&bytes)?, &mut out)?;
    } else {
        verify(&binding, &catalog, &mut out)?;
    }
    out.flush()
}

fn main() -> std::process::ExitCode {
    if let Err(error) = run() {
        eprintln!(
            "firmware diagnostics: {}",
            words::escape(&error.to_string())
        );
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
