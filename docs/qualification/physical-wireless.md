# Physical wireless qualification (#275, #246)

The comparison is between concrete driver/firmware/kernel/configuration
combinations. A passing shared-stack build, loopback test, inventory or
management connection is not a physical wireless result.

## Testbed and exclusive access

Run the harness on Asus. Wave 7 is reached over the separate wired SSH
alias `wave7-openwrt`; Wyse through Acer's `wyse-eth` alias. Use the
Asus 2.5 GbE interface enp4s0f4u2u4 (192.168.76.2) as the wired iperf
endpoint: Wave has no installed iperf3 binary. Both Asus and Wyse have
iperf 3.22. The second Asus Ethernet connection is not the measured path.
No test changes firmware, modules, management Ethernet, routing rules
or permanent network configuration.

Before any RF configuration or traffic, coordinate exclusive access
with #265, #266, #246 and #275. Obtain an explicit lease receipt naming
the owner, both devices, permitted operations and expiry. The harness
copies that receipt and locks its local evidence root; it cannot infer
exclusive access on another host. Do not start a run after the lease
expires.

## Match the test configuration

Use one single-link AP and one associated station, fixed channel/width,
same country, SSID/security, firmware, physical position and antenna
configuration for every compared driver combination. Record AP and
station MAC/BSSID, channel, width, configured power, negotiated rates,
kernel release, module identity, firmware and config hashes. Test 6 GHz
160 MHz when supported; if a separate 2.4 GHz baseline is required,
qualify it independently, not as a substitute for a 6 GHz comparison.
Neither MLO nor unsupported bandwidth is silently accepted.

The initial Wave7-MLO-Lab AP has 2.4 GHz channel 1 / 20 MHz and 6 GHz
channel 5 / 160 MHz. Wyse's wlp2s0 is disconnected. Under the exclusive
lease, create a temporary single-link test AP on the existing radio
and LAN bridge; use a temporary Wyse connection with a fixed unused
192.168.76.x address (verify absence of conflicts), no default route,
no DNS, and the expected BSSID. Preserve wired management. Snapshot
the original wireless configuration hash, any pending UCI changes
and active station profile before changing anything. Do not overwrite
another worker's staged configuration. Keep a rollback receipt:
remove only the test profile/AP and its staged changes, restore original
AP and station state, verify original hashes, association state and
both management paths. If a rollback requires privileges, use the
authorized root path rather than silently bypassing the binding checks.

The measurement script does not create an AP, activate a station,
change IP addresses, or alter firewall rules; configuration/restoration
belongs to the lease holder. An existing correctly configured single
link can be measured without altering it. If the wired server firewall
blocks the test, obtain permission for a narrowly scoped temporary
rule and remove it afterward.

## Harness

Evidence root:
`/home/jan/build/wireless-redox/quality/physical-qualification-20261206`.

```sh
scripts/physical-wireless/measure.sh inventory "$evidence_root"
scripts/physical-wireless/self-test.sh "$existing_worker_scratch"
# Only after exclusive access and exact single-link setup:
scripts/physical-wireless/measure.sh run "$evidence_root" "$lease_receipt" \
    "$ap_if" wlp2s0 "$bssid" 5975 160 SAE CCMP CCMP yes \
    "$sta_ipv4" enp4s0f4u2u4 192.168.76.2 30 1 3 55275
```

The example frequency and width describe a proposed 6 GHz run, not a
measurement. Repeat with a declared parallel stream count if desired;
keep all settings constant within each A/B pair. TCP forward and reverse
runs use the same local server port serially, with one-shot server,
bounded client/server lifetime and cleanup of the owned process.
Both client and server bind source address and device.

Every run requires exact address assignment, route device/source,
expected single-link BSSID/frequency/width and AP station identity
before and after each direction. The client JSON socket endpoints must
match the intended source/destination. Each endpoint's peer byte
counter must advance in the intended direction by at least 90% of
delivered application bytes; missing, duplicate, decreasing or
unrepresentable counters fail proof. This is corroborating path
evidence, not a precise MAC-byte/application-byte equality requirement.
The source-bound ping samples idle latency immediately before and
after each transfer; these are not loaded-latency samples. Capture
station retry/error/rate statistics, interface stats, /proc/stat and
interrupts at both ends and AP, and iperf CPU and retransmissions.
Raw before/after system counters span the observation overhead as
well as the transfer. Store both iperf JSON outputs and preserve each
repetition in summary.json rather than selecting the best run.
The run also requires explicit expected AKM, pairwise/group AES ciphers,
and negotiated PMF yes/no. Before and after every transfer, it checks
both peers for authentication, association and authorization and the
station supplicant for COMPLETED with the exact peer, address, frequency
and negotiated cipher suite. The station must expose its existing
privileged wpa_cli status interface. Only whitelisted non-secret fields
are retained. If the peer owner reports a boot-relative association
timestamp, it must remain unchanged across the transfer; missing
timestamps are recorded as null. These state observations corroborate, but are not an
over-the-air cryptographic attestation of every packet. See
[encrypted-measurement.md](encrypted-measurement.md) for the evidence contract.

The check subcommand takes the common arguments through PMF and writes
status=checked after the same link, peer and security snapshot. It needs
no IP configuration and does not start iperf. It is not a throughput or RF traffic acceptance.

Only a fully validated run writes status=measured; otherwise status
remains incomplete. The inventory stores on-disk firmware/module hashes
and available boot messages, which do not by themselves prove the
currently loaded image bytes.

## Qualification receipt

The helper self-test checks malformed arguments, mismatched routing and
address assignment, MLO and wrong channel rejection, stale/missing/
ambiguous peer counters, incorrect JSON endpoint/error rejection and
real bidirectional interface-bound loopback iperf lifecycle. The
read-only live inventory succeeded on both devices on 2026-12-06.
An actual RF baseline requires the coordinated lease and single-link
setup; the initial read-only inventory and local test are not that
baseline. Native acceptance remains #246.

### Measured 2026-12-06 C reference

The Wave7 preset is `scripts/physical-wireless/wave7-baseline.sh`.
Invoke it with OUTPUT_ROOT LEASE_RECEIPT check or OUTPUT_ROOT
LEASE_RECEIPT run UNUSED_STA_IPV4. The check mode configures and restores
the same single-link association with both IP families disabled; no
station IPv4 address or throughput firewall rule is required.
Use the recorded exclusive lease and an unused IPv4 address. A root
operator adds and removes only the scoped TCP/55275 input rule for
the test station and designated wired interface. No persistent firewall
changes. The script stages UCI changes, clones a temporary NM profile,
waits for the recreated single-link AP, runs measurement and restores
the original AP/profile under an exit trap. Run report.sh against a
completed measured run for per-sample throughput, sampled aggregate CPU
busy time, ping statistics, retry/error deltas and direction summaries.

Actual 6 GHz channel 5 / EHT160, SAE/PMF, 2 spatial streams,
Wave7 C ath12k and Wyse C mt7925 (existing modified mt7925-common).
Asus wired link verified 2500 Mb/s. Three 30-second single-stream
repetitions per direction, receiver Mb/s:

| Repetition | Upload | Download | Upload TCP retransmits | Download TCP retransmits |
| --- | ---: | ---: | ---: | ---: |
| 1 | 942.186 | 868.875 | 0 | 0 |
| 2 | 928.926 | 690.436 | 0 | 352 |
| 3 | 942.844 | 863.418 | 0 | 0 |
| Median | 942.186 | 863.418 | | |

Median idle RTT 6.1625 / 5.8375 ms (upload/download observation
windows). Median sampled busy time: Wyse 16.6484 / 14.1682%,
Wave 22.9974 / 27.2504%, Asus 19.6112 / 17.2288%. The CPU windows
include collection overhead; not CPU cost per byte. All six path
proofs passed. The original MLO config hash was restored, the
temporary connection and firewall rule removed, and both wired
management paths verified. No native driver acceptance claimed.

Raw receipts retained on Asus under the evidence root:
`run-20261206T214652Z-VfnflljR` (status=measured, report.json) and
`setup-20261206T214642Z-ch455B4w` (status=measured-and-restored).
Use the exact measured kernel/firmware and effective RF settings
for subsequent A/B. The evidence includes module/firmware hashes
on disk, not a byte-for-byte attestation of the running image.
