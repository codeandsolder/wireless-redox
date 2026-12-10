# Encrypted physical link and throughput evidence (#399)

## Integration contract

Matching addresses, routes, association and byte counters alone cannot
distinguish an open link from a completed protected connection. Every
physical throughput run now declares the exact expected negotiated AKM,
pairwise and group data ciphers, and MFP status. The common link snapshot
checks:

- Exact AP address, single-link channel/width, original station address and
  station association BSSID/frequency.
- Exactly the requested peer and interface in each endpoint's iw station
  reply; authenticated, associated and authorized must all be explicitly
  true. The MFP flag on each endpoint must equal the declared expectation.
- Station wpa_cli status must report COMPLETED with the same BSSID,
  station address, frequency, AKM and pairwise/group cipher tokens.
  Only modern AES CCMP/GCMP (including 256-bit variants) are admitted;
  NONE, WPA-NONE and dynamic-WEP IEEE8021X are not protected expectations.
  The existing privileged read-only station control socket is used;
  only the explicitly whitelisted non-secret status fields are retained.
- When available, each endpoint's association-at-boottime timestamp is
  retained as the exact reported decimal string; malformed/duplicate
  fields are rejected, and absence is represented by null.

The run repeats the link snapshot before and after each direction,
requires unchanged security/observed association timestamps, and retains
the existing exact address, route, wired server binding, peer counters and
iperf endpoint proof. Each result includes the verified security
observation with observed_before_and_after=true. No missing flag,
partial handshake, different negotiated suite, or unknown cipher is
silently accepted. Missing association timestamps do not prove
continuous peer incarnation; state observations do not constitute a
cryptographic attestation of every over-the-air MPDU. Native module
identity, traffic and recovery acceptance remain #311/#312/#246.

The check subcommand performs the same physical link/security snapshot
without requiring IP addresses, routes, an iperf server, or traffic.
It returns status=checked, never measured. The stock Wave7 preset
accepts check (temporary station profile with both IP families disabled)
or run UNUSED_STA_IPV4 (the original matched six-transfer baseline).
Both modes restore the original AP configuration, remove the temporary
station profile and verify wired management. No plaintext credentials
are included in the new security evidence.

## Reproduction

From the repository on Asus, under the campaign's exclusive Wave7/Wyse
lease, with the original idle lab AP and station:

```sh
scripts/physical-wireless/wave7-baseline.sh "$evidence_root" "$lease_receipt" check
```

For the matched stock throughput preset, use run and a verified unused
station IPv4 address; arrange the existing narrowly scoped root firewall
rule first. General measurement commands and argument order are documented
in [physical-wireless.md](physical-wireless.md). The previous argument
contract is intentionally replaced, not accepted as a compatibility mode.

## Physical qualification

On 2026-12-10, 06:37:49–06:38:10 Warsaw, atomic Wave7/Wyse lease,
stock Wave7 OpenWrt 6.18.64 and stock Wyse 7.4.0-rc1-2-cachyos-rc.
Actual matched 5975 MHz/160 MHz association completed on the temporary
single-link AP phy31.1-ap0, BSSID 32:5a:6f:5a:bb:16, station
28:2e:89:bb:b9:8a. Both kernel peer reports explicitly indicated
authorized/authenticated/associated/MFP=yes. Actual supplicant status:
COMPLETED, key_mgmt=SAE, pairwise_cipher=CCMP, group_cipher=CCMP, pmf=2,
mgmt_group_cipher=BIP. No IPv4/IPv6 address assigned to the station;
eno1 remained the original wired management interface. Status checked,
setup checked-and-restored. Exact /etc/config/wireless SHA-256 before
and after 063f67239835cc23eec6dac8202138c6f3ff53488e939b0a9c9805d6b2635671;
original two-link AP and disconnected station restored. Lease released.

Evidence root:
`/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/encrypted-measurement-20261210`

- `check-20261210T053801Z-UAgSigip`: live security receipt and module/
  firmware inventory; measured script hashes measure.sh
  265099813c5143688684c323c76856e32fe662186b7a4cd866c5e96287bac302,
  security.sh ef86f3f566cec99140c28eee28e9e44914c6dd71fd4133c61661c7dafa6eadb6.
  Parent source 3f0a5a43; the hashes identify the actual pre-commit scripts.
- `setup-20261210T053749Z-Me1qJIx8`: lease, actual configuration and
  association, address-free activation, rollback and wired management.
- `wyse-supplicant-access.txt`: actual privileged control PONG and
  DISCONNECTED observation, correctly rejected by the new predicate.

The final association-timestamp extraction is additionally verified
against the physical check receipt and the retained 2026-12-06 stock
throughput baseline (all 24 AP/STA security observations accepted and
all 12 before/after peer timestamp pairs present and unchanged).
The actual check above preceded the optional timestamp extraction; the
final parser and JSON extension use these same captured observations.
A second RF setup was not performed while #354 held Wave7.

## Focused regression

Expanded self-test includes negotiated cipher expectations, exact peer
and interface, required/disabled MFP, missing/duplicate/false flags,
missing/duplicate/mismatched supplicant fields, disconnected/partial
handshake, open cipher, malformed/duplicate/absent association timestamp,
and the existing inventory, route and counter negatives. Real
interface-bound bidirectional loopback traffic remains qualified.
Bash syntax and ShellCheck with source resolution passed.

Full physical throughput was not rerun: the new check mode is physically
qualified without address or firewall changes; full throughput requires
the existing root-scoped firewall allowance and unused-address probe.
The Asus management identity cannot open an ARP raw socket, and the
cold-storage SentinelX exec policy disallows root SSH. No permissions or
firewall settings were changed.
