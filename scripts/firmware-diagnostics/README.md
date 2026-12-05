# Qualcomm WLAN diagnostic decoder

Host-only Rust executable, included in the repository's ordinary workspace
lint and test gate. It consumes the current 17-column
`ImportQualcommWlanDebug.java` report from
[ghidra-wwan-modem-tools](https://github.com/codeandsolder/ghidra-wwan-modem-tools),
not ELF or executable imports. No firmware or capture is included in this
repository. Linux GNU coreutils `/usr/bin/sha256sum` hashes the exact buffered
bytes via stdin; the parser has no third-party Cargo dependencies.

## Input and workflow

1. Export the descriptor table using the existing Ghidra importer with the
   matching Data.msc, or with its explicit `--embedded` mode.
2. From the trusted extraction record create a single-line binding TSV.
   Use actual tab characters and the exact SHA-256 digests of the image that
   Ghidra imported, dictionary, and report. Record the board, radio and build
   rather than guessing from the dictionary version.
3. Verify the complete selected table before interpreting normalized records:

   ```sh
   cargo run --locked -p wireless-fw-diagnostics -- verify binding.tsv image.bin Data.msc descriptors.tsv
   cargo run --locked -p wireless-fw-diagnostics -- decode binding.tsv image.bin Data.msc descriptors.tsv capture.tsv
   ```

   Use `-` instead of Data.msc for structural-file-backed embedded tables.
   Run with the configured repository managed compiler wrapper.

The binding's fields, in order (one record, no column heading):

```text
identity-v1    board    radio    firmware-version    image-sha256    dictionary-version    dictionary-sha256    table-hex    evidence    export-sha256
```

The example above is spaced for readability; the actual delimiter is TAB.
Evidence is either `dictionary-validated` or `structural-file-backed`.
Embedded mode requires empty dictionary version/hash fields. Hashes are
lowercase 64-character hexadecimal strings. The table base is the same
hexadecimal address (without 0x) as in the report.

A normalized capture begins with the **identical binding line**, then a
header `id<TAB>words` (dictionary evidence) or `ordinal<TAB>words` (embedded
evidence). Each subsequent line is a decimal identifier, TAB, and a
space-separated sequence of unsigned 32-bit words in decimal or 0x-prefixed
hex. Zero arguments require the TAB and an empty word field. The transport
extractor must independently establish the identifier and word boundaries;
this command does not claim to parse arbitrary live DIAG/QDSS packets.
Embedded ordinals are structural indices, **not established firmware log IDs**.

The binding is a trusted provenance assertion made by the extraction
operator, not an authenticated firmware signature or proof that a live
capture belongs to an image. Verification detects changed inputs, mismatched
metadata and descriptors, but cannot independently attest the origin of a
capture or prove that a newly self-authored binding is accurate. Use a
reviewed archived binding, not one synthesized from arbitrary files after
the fact. See [the recorded capability evidence](../../docs/firmware-capabilities.md).

## Output and limits

Verification checks exact file hashes, the dictionary version, complete
selected ID set, descriptor address arithmetic, source, line, type string
and format against every dictionary record. Multiple reference rows are
deduplicated only when descriptor fields agree. A conflicting row or missing
record rejects the input. Embedded evidence requires empty type information
and contiguous ordinals. Firmware descriptor argument count is independent
of the dictionary's type-character count.

Decode emits TSV with the binding first, then identifier, status, source,
line, descriptor/string pointers, independent argument count, argument types,
original format, raw 32-bit words, numeric views, preview status and preview.
Strings use escaped tab/CR/LF/backslash and control characters. Unknown IDs,
unknown type codes and count disagreements retain raw words rather than
dropping or shifting arguments. For matching dictionary counts, known i/I
codes receive both signed and unsigned 32-bit views.

A bounded 32-bit integer preview handles C-style signed/unsigned decimal,
hex/octal, flags, width, precision, dynamic width/precision, hh/h/l/z/t
widths, percent escapes and symbolic pointers/strings/characters. It is
explicitly a reconstruction for the observed 32-bit target, not a byte-for-byte
emulator of the proprietary firmware formatter. It never dereferences a
pointer or passes the format to a host formatting API. Unestablished 64-bit,
floating, wide-character, positional or other conversions (including %n),
argument-count disagreement, unknown types and overlarge fields leave the
preview unresolved. The original format and raw words remain in the row.

Inputs are limited to 64 MiB apiece, lines and reconstructed messages to
64 KiB, unique table entries to 131,072, words per event to 256, width and
precision to 1024, and decoded rows to a 64 MiB output budget. A malformed
input or exhausted budget returns nonzero. Discard partial stdout on error.
No firmware loading, hardware access, key extraction or changes are involved.

## Tests

```sh
cargo test --locked -p wireless-fw-diagnostics
```

The tests use synthetic image/dictionary/report/capture bytes only; they
exercise multiline CRLF input, duplicate reference rows, inconsistent
argument counts, foreign dictionary with equal version, image/capture
identity, rehashed malformed report, embedded ordinals, unknown identifiers,
integer reconstruction, and unresolved dangerous or unsupported conversions.
