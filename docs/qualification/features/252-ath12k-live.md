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
