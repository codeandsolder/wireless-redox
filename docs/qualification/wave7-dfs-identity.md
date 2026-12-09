# Stable Wave7 physical DFS journal identity

Wave7 exposes a zero Qualcomm SoC serial number, and the two physical
radios may use the same firmware PDEV number. Neither is a unique
persistent radio key. Runtime MACs, interface IDs, RF bands, firmware
versions and boot epochs are deliberately excluded.

The board's named factory MTD partition (0:art) starts with two distinct
globally administered unicast MAC addresses. A read-only leased hardware
check using BCH-8 ECC on the running Wave7 verified all 12 bytes against
the private original 2026-10-28 factory backup. The addresses survived
firmware upgrades; no flash or RF configuration was changed.

The adapter checks the board compatible string and reads the exact
factory record through the Linux MTD reference API. Complete corrected
reads (including EUCLEAN) are accepted; uncorrectable, incomplete,
invalid, zero, multicast, locally administered or duplicated addresses
do not establish identity. The MTD reference is released on every path.

The 16-byte key consists of W7, format version 1, physical chip
discriminator (IPQ5332 = 0, QCN6432 = 1), and the original 12 bytes.
Use the chip identity of the qualified physical member, not the current
band or WMI PDEV. Missing identity is not evidence of relocation or a
new installation. Keep the installation ID in the journal and preserve
the live journal across reinstall. No real factory addresses are
included in source fixtures.

The portable tests exercise the actual key parser with synthetic board
records. The isolated ARM64 module compiles and links the actual target
OF/MTD interface and can read both keys without binding either radio.
Loading it requires the native target Rust kernel; the currently running
stock image does not supply that ABI. The prior physical factory-record
comparison is not a native module-load qualification.
