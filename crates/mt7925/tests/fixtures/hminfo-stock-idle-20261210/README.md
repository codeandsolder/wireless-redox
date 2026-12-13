Exact stock Wyse MT7925 diagnostic RX packets, captured 2026-12-10.
Each file retains the original 380-byte MCU packet preceded by its
little-endian u32 extent. Expected transaction sequence was independently
captured from the stock response parser's fourth argument (not the
response's own sequence). Exact request order:

| Probe | Original expected sequence |
| --- | ---: |
| test 0 | 11 |
| hminfo 0 | 12 |
| hminfo 1 0 | 13 |
| hminfo 1 1 | 14 |
| hminfo 1 2 | 15 |
| hminfo 2 | 1 |
| hminfo 3 | 2 |
| hminfo 4 | 3 |

Wyse stock kernel 7.4.0-rc1-2-cachyos-rc, WM 20260813113118;
six BTF input digests and both uncompressed firmware disk digests
matched. All eight captures reported one record, 380 bytes, zero
invalid/read/output errors. Station replies have data_size=0 but
retain the original query text in unused storage. Do not interpret
that tail as a station observation.

Stock firmware format evidence only, not a native producer-fence
or active association proof. See docs/qualification/features/215-mt7925-live.md.
See also docs/qualification/features/215-portable-diagnostics.md.
