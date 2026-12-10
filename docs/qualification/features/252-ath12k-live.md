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
