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

## Physical acceptance — 2026-12-08 06:35 CET

With both wire corrections, source 5732fa0, actual production module
95318874bfa17944ede7ceca2e88c6f45301fdce1c7874933832d28ef76e0a5a
passed managed x86 Kbuild, ABI verification, stack frames
1848/888/1688 bytes (2048-byte limit), zero objtool warnings, 55
focused tests (two ignored vendor fixtures), and strict Clippy.
The first successful probe exposed two smoke-harness assumptions:
the wiphy class directory lies between PCI device and phy, and a
bound driver holds a module reference. Check the actual device
symlink; explicitly unbind before unload, including failure cleanup.
A manual checked unbind/unload first succeeded, then the corrected
harness completed the entire cycle without intervention.

Physical PCI 0000:02:00.0 bound to wireless_mt7925_native; phy0
reported HT/VHT/HE/EHT and two-stream capabilities over all three
bands via actual iw. The discovery-only frontend exposes get_wiphy
and get_interface, no transmit permission. Explicit unbind removed
the phy and retired device without faults. Rebind created phy1,
and a second firmware boot and receive-only regulatory transaction
were acknowledged. Second explicit unbind, module unload, class
removal and nl80211 disappearance all passed. Both retirement
receipts: MCU 0, other RX 0, rejected 0, terminal 0, faulted false.
Wired carrier and SSH persisted. No scan, association, TX or data
qualification was attempted.

Normal reboot restored stock 7.4.0-rc1-2-cachyos-rc, original
mt7925e binding, original permanent stock selector and exact firmware
hashes. Stock verification passed at 06:37:01 CET; hardware lease
released. No manual power cycle or forced unload was used.

Evidence retained once under qualification-20261205-genl/
wyse-native-6.18.64-13a2e57e/physical-mt7925-363-5732fa0, alongside
the qualified kernel ABI. The exact qualified module is retained
for downstream physical qualification; all other compilation
outputs are disposable. Exercise receipt SHA256:
c71facc4c2d08c34f61c166ee4fe1f6ba272dc2f2b73800967c4a723dde2340f.
Stock verification receipt SHA256:
f697f7b485ff97fe5a610821870ff650b054ee7528f21669b9917fe2de9e06ce.
