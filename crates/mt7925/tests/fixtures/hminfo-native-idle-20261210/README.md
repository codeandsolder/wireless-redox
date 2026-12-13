Exact native receive-only Wyse diagnostic replies, captured 2026-12-10.
The eight original 380-byte MCU packets were byte-identical across two
separate physical firmware reset/bind lifetimes within one Linux boot.
Each has its original little-endian u32 extent prefix. The sequence
and admission serial were supplied independently by the original native
serialized host ticket and physical mailbox origin:

| Probe | Sequence | Mailbox serial | Host ticket serial |
| --- | ---: | ---: | ---: |
| test 0 | 9 | 85 | 399 |
| hminfo 0 | 10 | 86 | 400 |
| hminfo 1 0 | 11 | 87 | 401 |
| hminfo 1 1 | 12 | 88 | 402 |
| hminfo 1 2 | 13 | 89 | 403 |
| hminfo 2 | 14 | 90 | 404 |
| hminfo 3 | 15 | 91 | 405 |
| hminfo 4 | 1 | 92 | 406 |

Every reply originated on RxMcu. Device identities 1 and 2, generation
1 each, clock domain matching the device identity, 1 GHz monotonic
clock. Both retirements had zero fault/rejection/terminal counts.
No associated BSS existed; no RF transmit installation or policy
permission was installed. Native supported-link mask, current/last
plan and beacon offsets were all zero, unlike stock after association
history. Retained raw captures and exact boot/retirement receipts:
docs/qualification/features/215-mt7925-live.md.
See also docs/qualification/features/215-portable-diagnostics.md.
