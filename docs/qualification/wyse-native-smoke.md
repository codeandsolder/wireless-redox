# Wyse native MT7925 physical smoke (#363)

Independent discovery-only qualification following #353 and #359. The
prepared native kernel must match the prior physical image and relative
ABI receipts. Build the production driver from the current source
revision using the original managed Kbuild wrapper, never the diagnostic
module or legacy wireless stack. Check actual stack metadata and modpost.
No scan, association, throughput, or RF transmit qualification is implied.

With a physical Wyse lease and available independent reset, use
`scripts/physical-wireless/wyse-smoke.sh` actions verify-stock, boot,
verify-native, exercise, restore, then verify-stock. Supply the retained
qualified kernel basis and a dedicated scratch directory; exercise also
requires the actual built module. The harness verifies the original
root and ESP, stock hashes, candidate image/config/initramfs/entry, new
boot identity, wired route, actual PCI and subsystem, vendor firmware
byte identity, and module dependencies resolved against the qualified
installed module inventory. No persistent boot selector or stock
driver files are changed.

The native production module must bind the real PCI function, acknowledge
firmware boot/regulatory transaction, publish the actual parented
wiphy and support discovery through iw. Explicit unbind, bind again,
and final unload require fresh successful retirement receipts and no
retained owner, class device or nl80211 family. Load dependencies in
qualified order, retire only those introduced by the test. A failed
or quarantined owner must never be forcibly unloaded. Restore via
normal reboot into the permanent stock entry and verify wired
connectivity and original mt7925e binding.

Initial current-main build: 381b342c166986f43685a3a6dd4cb17efa538f78,
prepared x86 basis after relocation, 160.19 s, ABI hashes unchanged,
module SHA256 3a58cd9321c36985c9dac8a94e0329de01695634f3e6bc0ea5b0909061c227b7.
Stack maxima 1848/888/1688 B vs 2048 limit, zero objtool warnings;
modpost retains nonallocated .stack_sizes warning. Actual module
depends on libarc4, qualified installed payload SHA256
cd748b83cacad4930a05b97f021d6a5d486e5a151e8c1c36cb6cd35216c82b4a.
Physical bind is not yet demonstrated.

## First physical probe and wire correction

One-shot native boot returned over wired SSH at 06:17:35 CET. Both
installed firmware images matched the exact previously qualified
uncompressed hashes. The original module loaded its actual libarc4
dependency, enabled PCI and performed the secondary-bus reset, but
failed in Discover / Setup / Configuration / Eeprom(Geometry). It
retired with faulted false, PCI remained unbound, and nl80211 and both
test-loaded modules were removed. The failure reproduced with a
temporary bounded solicited MCU reply trace.

The pinned source drivers/net/wireless/mediatek/mt76/mt7925/mcu.c,
mt7925_mcu_read_eeprom, sends tag 1 with length 28, and its reply struct
contains a 4-byte prefix, tag/len, 40 metadata bytes, and 32 data bytes.
The actual firmware 20260813113118 returned an RX descriptor of 44 bytes,
event ID 0x48, sequence 13, and an 80-byte body. The reply tag is **2**,
inclusive length 76, address 0xa70, valid 1. Data starts at body offset
48: the first byte (0xa70) is 0x82 and the second (0xa71, the requested
hardware type) is 0, selecting board 0. The previous native parser and
synthetic tests incorrectly reused request tag 1; the session also did
not constrain the event ID. The actual literal payload now supplies the
positive parser regression, with all truncated prefixes, wrong address,
invalid validity and request-tag negative cases. The end-to-end
configuration fixtures now model event 0x48 and response tag 2.
Temporary trace instrumentation was removed before the fix build.

The corrected EEPROM parser passed 54 focused tests (two ignored vendor
fixtures) and strict Clippy. Its physical module
3a7d2d018c25ee14c1562ca74aadfc56c0022b17845f6aad3711149eb3638fcf
passed EEPROM discovery, then failed signed regulatory reply geometry.
Retirement was clean again. A second temporary trace captured event
0x98, sequence 3, at 264 bytes including the 44-byte RX descriptor.
The 220-byte body has a 28-byte header, tag zero, length 192 counting
only the rule array, six rules, DFS selector 2, and six 32-byte rows.
The request uses tag 6; the reply does not. The exact captured rows
are preserved in the regression, including raw zero EIRP fields and
flags 0x40800, 0x40890 and 0x40880. No EIRP units or transmit
permission are inferred. The corrected parser checks the count, byte
extent, tag, each row and solicited event identity; malformed lengths,
tags, counts, frequencies and trailing data are rejected. The temporary
trace has again been removed.
