//! CLI tests using only synthetic, redistributable firmware and dictionary bytes.

use std::{
    error::Error,
    fs, io,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

type TestResult = Result<(), Box<dyn Error>>;
static SERIAL: AtomicU64 = AtomicU64::new(0);
const HEADER: &str = "table\tdescriptor\tdictionary_version\tdictionary_sha256\tordinal\tsource\tline\tformat_pointer\tsource_pointer\targument_count\targument_types\tformat\treference\tfunction_entry\tfunction_name\treference_kind\ttable_evidence\n";
const DICTIONARY: &str = "VERSION:7\r\n\r\n0,iI,[ sample.c : 10 ] value=%d mask=%#08x \r\n continuation\r\n1,i,[ sample.c : 11 ] mismatch=%d\r\n2,I,[ sample.c : 12 ] blocked=%n\r\n3,,[ sample.c : 13 ] literal 100%%\r\n4,Z,[ sample.c : 14 ] unknown=%x\r\n";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        loop {
            let path = std::env::temp_dir().join(format!(
                "wireless-fw-diagnostics-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
    }

    fn put(&self, name: &str, content: impl AsRef<[u8]>) -> io::Result<()> {
        fs::write(self.0.join(name), content)
    }

    fn hash(&self, name: &str) -> Result<String, Box<dyn Error>> {
        let output = Command::new("/usr/bin/sha256sum")
            .arg(self.0.join(name))
            .output()?;
        assert!(output.status.success());
        let hash = std::str::from_utf8(&output.stdout)?
            .split_ascii_whitespace()
            .next()
            .ok_or("missing hash")?;
        Ok(hash.to_owned())
    }

    fn binding(&self, embedded: bool) -> Result<String, Box<dyn Error>> {
        let image = self.hash("image")?;
        let export = self.hash("export")?;
        let mode = if embedded {
            "\t\t1000\tstructural-file-backed".to_owned()
        } else {
            format!("7\t{}\t1000\tdictionary-validated", self.hash("dict")?)
        };
        let line = format!("identity-v1\tboard\tradio\tbuild\t{image}\t{mode}\t{export}");
        self.put("binding", format!("{line}\n"))?;
        Ok(line)
    }

    fn invoke(&self, mode: &str, dictionary: &str, capture: bool) -> io::Result<Output> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_wireless-fw-diagnostics"));
        command
            .current_dir(&self.0)
            .args([mode, "binding", "image", dictionary, "export"]);
        if capture {
            command.arg("capture");
        }
        command.output()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn export_row(hash: &str, id: u32, argc: u32, types: &str, format: &str) -> String {
    format!(
        "1000\t{:x}\t7\t{hash}\t{id}\tsample.c\t{}\t2000\t3000\t{argc}\t{types}\t{format}\t\t\t\t\tdictionary-validated\n",
        0x1000 + id * 16,
        10 + id,
    )
}

fn setup() -> Result<(Scratch, String, String), Box<dyn Error>> {
    let dir = Scratch::new()?;
    dir.put("image", [0x41, 0x42, 0x43, 0, 0xff])?;
    dir.put("dict", DICTIONARY)?;
    let hash = dir.hash("dict")?;
    let mut export = HEADER.to_owned();
    for (id, count, types, format) in [
        (0, 2, "iI", "value=%d mask=%#08x \\n continuation"),
        (1, 2, "i", "mismatch=%d"),
        (2, 1, "I", "blocked=%n"),
        (3, 0, "", "literal 100%%"),
        (4, 1, "Z", "unknown=%x"),
    ] {
        export.push_str(&export_row(&hash, id, count, types, format));
    }
    // Multiple Ghidra references to one descriptor do not multiply records.
    export.push_str(&export_row(
        &hash,
        0,
        2,
        "iI",
        "value=%d mask=%#08x \\n continuation",
    ));
    dir.put("export", &export)?;
    let binding = dir.binding(false)?;
    Ok((dir, binding, export))
}

fn success(output: Output) -> Result<String, Box<dyn Error>> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn failure(output: &Output, diagnostic: &str) {
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(diagnostic),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn dictionary_decode_preserves_counts_raw_values_and_unsafe_formats() -> TestResult {
    let (dir, binding, _) = setup()?;
    let verified = success(dir.invoke("verify", "dict", false)?)?;
    assert!(verified.contains("descriptors\t5\n"));
    assert!(verified.contains("argument_type_count_mismatches\t1\n"));
    dir.put(
        "capture",
        format!(
            "{binding}\nid\twords\n0\t0xffffffff 42\n1\t1 2\n2\t0x1234\n3\t\n4\t1\n99\t123\n0\t1\n"
        ),
    )?;
    let decoded = success(dir.invoke("decode", "dict", true)?)?;
    let rows: Vec<_> = decoded
        .lines()
        .skip(2)
        .map(|row| row.split('\t').collect::<Vec<_>>())
        .collect();
    assert_eq!(rows.len(), 7);
    for row in &rows {
        assert_eq!(row.len(), 14, "{row:?}");
    }
    assert_eq!(rows[0][13], "value=-1 mask=0x00002a \\n continuation");
    assert_eq!(rows[0][10], "0xffffffff 0x0000002a");
    assert_eq!(rows[1][1], "type-count-mismatch");
    assert_eq!(rows[2][12], "unresolved");
    assert_eq!(rows[2][9], "blocked=%n");
    assert_eq!(rows[3][13], "literal 100%");
    assert_eq!(rows[4][1], "unknown-type-raw");
    assert_eq!(rows[5][1], "unknown-id");
    assert_eq!(rows[5][10], "0x0000007b");
    assert_eq!(rows[6][1], "count-mismatch");
    Ok(())
}

#[test]
fn hash_and_identity_mismatch_fail_before_decode() -> TestResult {
    let (dir, binding, _) = setup()?;
    dir.put(
        "capture",
        format!(
            "{}\nid\twords\n0\t1 2\n",
            binding.replace("\tradio\t", "\tother-radio\t")
        ),
    )?;
    failure(&dir.invoke("decode", "dict", true)?, "capture identity");
    dir.put("capture", format!("{binding}\nordinal\twords\n0\t1 2\n"))?;
    failure(&dir.invoke("decode", "dict", true)?, "identifier kind");
    dir.put("dict-other", DICTIONARY.replace("sample.c", "other.c"))?;
    failure(
        &dir.invoke("verify", "dict-other", false)?,
        "dictionary SHA-256 mismatch",
    );
    dir.put("image", b"changed")?;
    failure(
        &dir.invoke("verify", "dict", false)?,
        "firmware image SHA-256 mismatch",
    );
    Ok(())
}

#[test]
fn rehashed_corrupt_export_is_still_rejected() -> TestResult {
    let (dir, _, export) = setup()?;
    let hash = dir.hash("dict")?;
    dir.put(
        "export",
        format!(
            "{export}{}",
            export_row(&hash, 0, 3, "iI", "value=%d mask=%#08x \\n continuation")
        ),
    )?;
    dir.binding(false)?;
    failure(
        &dir.invoke("verify", "dict", false)?,
        "conflicting descriptor",
    );
    dir.put("export", export.replace("sample.c", "bad.c"))?;
    dir.binding(false)?;
    failure(
        &dir.invoke("verify", "dict", false)?,
        "dictionary definition mismatch",
    );
    dir.put(
        "export",
        export
            .lines()
            .filter(|line| !line.contains("\t4\tsample.c\t"))
            .collect::<Vec<_>>()
            .join("\n"),
    )?;
    dir.binding(false)?;
    failure(
        &dir.invoke("verify", "dict", false)?,
        "incomplete dictionary",
    );
    Ok(())
}

#[test]
fn embedded_ordinals_do_not_inherit_dictionary_types() -> TestResult {
    let dir = Scratch::new()?;
    dir.put("image", b"synthetic embedded")?;
    let row = "1000\t1000\t\t\t0\tembedded.c\t1\t2000\t3000\t1\t\tvalue=%d\t\t\t\t\tstructural-file-backed\n";
    dir.put("export", format!("{HEADER}{row}"))?;
    let binding = dir.binding(true)?;
    let verified = success(dir.invoke("verify", "-", false)?)?;
    assert!(verified.contains("descriptors\t1\n"));
    dir.put(
        "capture",
        format!("{binding}\nordinal\twords\n0\t0xffffffff\n1\t3\n"),
    )?;
    let decoded = success(dir.invoke("decode", "-", true)?)?;
    assert!(decoded.contains("0\tembedded-raw\t"));
    assert!(decoded.contains("1\tunknown-ordinal\t"));
    assert!(!decoded.contains("32-bit-preview"));
    dir.put("capture", format!("{binding}\nid\twords\n0\t1\n"))?;
    failure(&dir.invoke("decode", "-", true)?, "identifier kind");
    dir.put(
        "export",
        format!(
            "{HEADER}{}",
            row.replace("\t1000\t\t\t0\t", "\t1010\t\t\t1\t")
        ),
    )?;
    dir.binding(true)?;
    failure(&dir.invoke("verify", "-", false)?, "not contiguous");
    Ok(())
}
