# Manual uplink OFDMA — native stack ownership qualification

## Kernel baseline repair (2026-12-10)

The original #336 wire implementation returned an entire prepared peer
array and transaction by value. Arm constructed another complete copy
only to compare its member snapshots. ARM64 Linux 6.18.64 Kbuild with
compiler-emitted stack sizes reported 2272 bytes for Request::prepare,
3152 bytes for Transaction::arm and 2112 bytes for Transaction::reserve
(2048-byte per-frame ceiling).

Candidate cf485310f701e428e5ca6dd1f6ede2558ede8eff changes the storage
contract: allocate/embed Transaction::EMPTY once in the original
process-context runtime owner, reserve into that retained slot, validate
and write each member independently, and compare the small encoded
header and member snapshots individually at arm. No full-size duplicate
transaction or peer array is built on the hot path. The retired slot
retains its last command generation, rejects non-increasing generation
reuse and rejects replacement before real ingress retirement. An original
peer's TX revision is retained and rechecked at arm and each observation,
so completed reassociation cannot revive stale admission despite equal
numeric peer mapping.

Actual verification with pinned nightly-2026-12-03 and managed sccache:

- cargo test -p wireless-ath12k --test ul_ofdma: 9 passed.
- cargo clippy -p wireless-ath12k --test ul_ofdma -- -D warnings: passed.
- Original OpenWrt ARM64 Linux 6.18.64 Kbuild, managed C and Rust wrappers,
  KRUSTFLAGS=-Zemit-stack-sizes, wireless_ath12k.o: passed.
- kernel/probe/check-stack.sh 2048 on the complete emitted object:
  754 functions; maximum frame 1952 bytes; passed.
- UL OFDMA Transaction::arm 720 bytes; Transaction::reserve 688 bytes.
  The former aggregate Request::prepare no longer exists.

The baseline stack repair should be admitted for implementation-only
publication separately from the physical feature gate. #252 is still
gated by #311; this document does not qualify firmware trigger behavior,
actual negotiated admission, original service publication or radio
measurements. Retain the original physical feature acceptance criteria.

## Reconciled baseline repair and generic command ownership

Recovered 17e83b66; cc28552b combines retained slot and peer revision
ownership with composition 6005812e streaming validation. All current
admission checks precede snapshot comparison, including MU rate and RU
constraints absent from the wire. Retired slots reject non-increasing
generations; completed reassociation invalidates reserved and active
observations. Ten trigger tests, strict Clippy and actual ARM64 portable
stack gate passed: 759 functions/max1952 B, arm688 B, reserve448 B,
streaming validation736/672 B. Narrow #405 can publish cc28552b separately.

6e211621 denies both manual trigger IDs on every generic WMI endpoint
before credit or sequence reservation. Exact SU/MU wire shape and upper
header byte regression preserves unrelated generic traffic. Final 21
hosted tests, strict targeted all-feature Clippy after documentation-only
a69847e7 and actual ARM64 portable stack gate passed. No trigger enabled.
Evidence: coordinator-20261205/admissions/wave7-ulofdma-20261210-1855.
Composition handoffs #355 issuecomment-7595510162 and 7595968901.
Physical #252 qualification remains #311-gated.

## Typed HTC/CE publication and original ingress ownership (2026-12-10)

#405 independently published at e16236cf; current implementation recovered
the expired worker's 38c9fd3b, ab1b5830 and 2bb68b12, reconciled with
published calibration/main in e78cb281, and retained its two uncommitted
ingress/test changes at b12e8c26. Exact original patch and prior logs
are preserved in the admission receipt. The expired checkout and its
regenerable artifacts were removed after checkpoint verification.

The boot-owned Transport retains one manual UL trigger slot. It validates
the original acknowledged AP, primary WMI service, RF channel geometry,
service advertisement, regulatory program and VDEV revision. A dedicated
CE submission revalidates the original request and peer TX revisions
under the shared peer/transport serialization at the actual doorbell.
Generic WMI prepare and generic CE/published paths reject these commands.
Mapping failure or descriptor write failure retains or cancels the exact
reservation; CE completion returns DMA ownership, not firmware ingress
ownership. The clock callback samples host monotonic nanoseconds only
at successful descriptor publication. Synchronized CE ingress correlates
feedback and RX independently before delivery with original VIF and
generation; stale reports cannot acquire a new generation.

At c4f52866, a rejected optional UL OFDMA report retains the original
HTC TX pipe to service returned credits. Regulatory or VDEV admission
revocation stops published observations and retains Drain until a true
producer/ingress fence; unpublished mapped commands can still cancel.
Reassociation detected during original ingress also transitions to
Drain. New scan and monitor capture cannot replace a live trigger owner.
Ordinary firmware scheduling is unchanged; no experimental caller has
been enabled.

144 hosted regressions (108 CE/owner, 15 firmware boot, 11 transport,
10 trigger) and strict targeted all-feature Clippy passed. Actual ARM64
Kbuild for both portable and adapter objects passed; 790 portable frames,
max1952 B (2048 B PASS), 1229 adapter frames, max2208 B (only pre-existing
rx_skb::admit_packets). Transport prepare 1168 B, validate 1104 B,
observe 1552 B; ingress correlation 576 B; CE submission 832 B.
Verified receipts and original expired-worker patch:
coordinator-20261205/admissions/wave7-ulofdma-20261210-2049.
Read-only merge-tree with composition 1ff07780 shows overlap conflicts
in ul_ofdma.rs, tests/ce_owner.rs and kernel/adapter/htc.rs; retain
typed publication, revocation and original ingress dispatch while
preserving composition recovery/calibration changes. Current main
b13ad4cf merges without conflicts.

The implementation gate is independent of physical #425. An actual
upper experimental scheduler must retain current RF/queue/BA/TWT and
peer authorization through submission, and establish genuine producer
exclusion and ordered ingress join before retirement; do not activate
manual triggers from ordinary firmware scheduling or treat a receipt
as a hardware fence. #425 retains the physical acceptance criteria
and depends on #311 and this implementation. No physical transmission
or hardware mode enable in this interval.

## TWT coexistence and publication recovery (2026-12-10)

Serial job 000000219 rejected the merge against 34abd95e (new TWT
implementation), before validation. Recovered via the campaign command
and reconciled the three overlapping files at 3037badc. Both typed
command families retain their original admission, CE publication,
credit ownership and ingress results. Common hosted initialization
fixtures now preserve TWT's caller-supplied transport and UL OFDMA's
advertised-service variation without duplicating setup. The expanded
regression passed 178 cases (120 CE/owner, 15 boot, 11 spatial reuse,
11 transport, 11 TWT, 10 trigger); strict targeted all-feature Clippy
passed. Actual ARM64 portable and adapter objects compiled: 824 portable
frames max1952 B (2048 B PASS), 1260 adapter frames max2208 B (only
the pre-existing RX admission frame).

At 2aa05e81 a mixed synchronized-CE ingress regression delivers an
original typed TWT ACK while a manual trigger is active, preserves the
original packet extent and TWT observation, does not sample the trigger
clock, and keeps its exact generation and phase. All six manual trigger
integration tests passed. Import-placement lint corrected at a96f05be;
final strict Clippy passed. Verified receipts:
coordinator-20261205/admissions/wave7-ulofdma-20261210-2141.
No experimental scheduler enabled; #425 physical gate unchanged.

## Echo/calibration coexistence and final bounded adapter (2026-12-10)

Serial job 000000227 failed its merge after independent WMI echo and
calibration publication. The recovered transaction retains both typed
reservations and independent synchronized ingress outcomes; unrelated
calibration/startup events must never sample the manual trigger clock.
The focused all-feature strict lint and 188 hosted regressions passed
at dc948829 (including calibration and echo). Exact main-reconciled
0c7d013a7037232b30fc20de10b9e14e4df988e0 passed ARM64 Linux 6.18.64
Kbuild for portable and adapter objects, with 859 portable frames
(max 1952 B) and 1296 adapter frames (max 2032 B), both below 2048 B.
The earlier oversized RX admission frame is removed by published
main commit 1ac19063, not a local workaround. Original firmware
scheduler remains untouched; no manual triggers enabled. Physical
acceptance remains #425. Compact logs/sha256 receipts on Asus under
quality/ulofdma-recovery-20261210-2302.
