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
    "$ap_if" wlp2s0 "$sta_ipv4" enp4s0f4u2u4 192.168.76.2 \
    "$bssid" 5975 160 30 1 3 55275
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
