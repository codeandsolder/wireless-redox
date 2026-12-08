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
