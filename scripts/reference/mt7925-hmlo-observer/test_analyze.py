"""Explicit hypothetical acquisition scenarios, independent of host archives."""
import copy
import unittest

from analyze import View, paired, STORE, METRIC_ADDRESSES, BSS_BASE

def idle():
    # Deliberately hypothetical fixture: all stations inactive, empty
    # counters, known fixed BSS geometry, neutral ratio bytes.
    words = dict.fromkeys(METRIC_ADDRESSES, 0)
    words[0x02221c54] = 100 << 24
    words[0x02221c58] = 100 | (100 << 8)
    return View(
        dict.fromkeys(range(20), (0, 0, 0, 0)),
        {i: (BSS_BASE + 0x10c*i, 0, 0, 0, 0) for i in range(5)},
        words,
    )


def row(view, slot, bss, wlan, raw_rf, gate):
    """Build a hypothetical active peer with independently specified BSS."""
    pointer, active, own, _, group = view.bss[bss]
    # The BSS own-station selector must not equal the peer slot.
    view.bss[bss] = (pointer, active, own & 0xffff, raw_rf,
                     (group & 0xff00ffff) | (gate << 16))
    view.stations[slot] = (pointer, (wlan << 16) | 1, 0, 0)


def serialize(view):
    out = []
    for key, words in view.stations.items():
        out.append(f"STA {key} " + " ".join(f"{word:08x}" for word in words))
    for key, words in view.bss.items():
        out.append(f"BSS {key} " + " ".join(f"{word:08x}" for word in words))
    for key, word in view.words.items():
        out.append(f"METRIC {key:08x} {word:08x}")
    return "\n".join(out)


class Provenance(unittest.TestCase):
    def setUp(self):
        self.view = idle()

    def test_empty_inventory_has_no_candidate_despite_matching_stamps(self):
        result = self.view.describe()
        self.assertEqual(result["collection_generation"], 0)
        self.assertEqual([b["visible_candidates"] for b in result["bands"]], [[], [], []])
        self.assertEqual([b["ratio_byte"] for b in result["bands"]], [100, 100, 100])
        self.assertTrue(all(b["stamp_equals_collection"] for b in result["bands"]))
        self.assertFalse(result["ownership_qualified"])

    def test_later_unqualified_peer_overwrites_metadata_without_proving_measurement(self):
        # Same-band peers: first is eligible, later is excluded by BSS group
        # gate. The observed metadata and matching stamp could belong to
        # different iterations of the original firmware scan.
        row(self.view, 1, 0, 7, 2407000, 1)
        row(self.view, 3, 1, 13, 2407000, 0xff)
        self.view.words[0x02249cdc] = 9
        self.view.words[STORE+0x30] = 9
        self.view.words[STORE+0x20] = 3 << 16
        self.view.words[STORE+0x28] = 13
        self.view.words[STORE+0x9c] = 2407000
        # The independent rate scan is enabled even for the group-excluded
        # later candidate; no last-eligible stamp is implied.
        self.view.words[0x02249cd0] |= 0x100
        result = self.view.describe()
        band = result["bands"][0]
        self.assertEqual(band["predicted_formatter_first"]["wlan"], 7)
        self.assertEqual(band["predicted_last_metadata"]["wlan"], 13)
        self.assertEqual(band["predicted_last_eligible"]["wlan"], 7)
        self.assertEqual(band["conditional_last_rate_candidate"]["wlan"], 13)
        self.assertTrue(band["metadata_matches_predicted_last"])
        self.assertTrue(band["stamp_equals_collection"])
        self.assertTrue(band["predicted_metadata_eligible_disagree"])
        self.assertFalse(result["ownership_qualified"])

    def test_distinct_eligible_peers_can_make_formatter_first_different(self):
        row(self.view, 1, 0, 7, 5000000, 1)
        row(self.view, 3, 1, 13, 5002500, 1)
        # Mode 6 admits band 1/2, not band 0.
        self.view.words[0x02249ccc] = (self.view.words[0x02249ccc] & ~0xff00) | 0x0600
        result = self.view.describe()["bands"][1]
        self.assertEqual(result["predicted_formatter_first"]["wlan"], 7)
        self.assertEqual(result["predicted_last_eligible"]["wlan"], 13)
        self.assertTrue(result["predicted_first_last_eligible_disagree"])

    def test_unresolved_pointer_blocks_prediction_not_raw_observation(self):
        row(self.view, 1, 0, 7, 2407000, 1)
        self.view.stations[3] = (0x02270000, (13 << 16) | 1, 0, 0)
        result = self.view.describe()
        self.assertEqual(result["unresolved_active_bss_pointers"], [{"slot": 3, "bss_pointer": "02270000"}])
        self.assertEqual(len(result["bands"][0]["visible_candidates"]), 1)
        self.assertIsNone(result["bands"][0]["predicted_formatter_first"])
        self.assertIsNone(result["bands"][0]["predicted_last_eligible"])

    def test_equal_identity_does_not_hide_changed_rate_or_claim_provenance(self):
        other = copy.deepcopy(self.view)
        other.words[STORE+0x54] = 412
        other.stations[0] = (*other.stations[0][:2], 123, 456)
        first, reverse = serialize(self.view), serialize(other)
        result = paired(f"SAMPLE 100 200 changed\n{first}\nSECOND\n{reverse}\n")
        self.assertTrue(result["inventory_words_equal"])
        self.assertFalse(result["metric_words_equal"])
        self.assertFalse(result["rate_input_words_equal"])
        self.assertEqual(result["views"][1]["bands"][0]["formatter_tput"], 412)
        self.assertFalse(result["ownership_qualified"])
        with self.assertRaises(ValueError):
            paired(f"SAMPLE 100 200 equal\n{first}\nSECOND\n{reverse}\n")
        with self.assertRaises(ValueError):
            paired(f"SAMPLE 100 200 changed\n{first}\nSECOND\n{reverse}\n{reverse.splitlines()[0]}\n")


class OriginalPhysicalProvenance(unittest.TestCase):
    def observation(self, name):
        from pathlib import Path
        return paired(Path(__file__).with_name("fixtures").joinpath(name + ".txt").read_text())

    def test_single_link_traffic_remains_excluded_from_hmlo_collection(self):
        for view in self.observation("single-traffic")["views"]:
            self.assertEqual(view["collection_generation"], 0)
            candidate, = view["bands"][0]["visible_candidates"]
            self.assertEqual((candidate["slot"], candidate["wlan"], candidate["bss"]), (1, 1, 0))
            self.assertEqual(candidate["group_gate"], 0xff)
            self.assertFalse(candidate["collector_eligible"])
            self.assertTrue(all(not any(b["counter_baseline_words"]) for b in view["bands"]))

    def test_mlo_rate_inputs_can_change_inside_a_pair(self):
        pair = self.observation("mlo-changing-rate-input")
        self.assertTrue(pair["inventory_words_equal"])
        self.assertFalse(pair["rate_input_words_equal"])
        self.assertTrue(pair["metric_words_equal"])
        self.assertFalse(pair["ownership_qualified"])

    def test_active_mlo_measurements_survive_disconnect_without_an_owner(self):
        for view in self.observation("mlo-settled")["views"]:
            self.assertGreater(view["collection_generation"], 0)
            self.assertEqual(view["post_collection_rate_scan_gate"], 1)
            for i, identity in [(0, (2, 2, 1)), (2, (1, 1, 0))]:
                candidate, = view["bands"][i]["visible_candidates"]
                self.assertEqual((candidate["slot"], candidate["wlan"], candidate["bss"]), identity)
                self.assertEqual(candidate["group_gate"], 0)
                self.assertTrue(any(view["bands"][i]["counter_baseline_words"]))
            self.assertLess(view["bands"][0]["generation_stamp"], view["collection_generation"])
            self.assertEqual(view["bands"][2]["generation_stamp"], view["collection_generation"])
        for view in self.observation("mlo-disconnected")["views"]:
            self.assertEqual(view["timer_enabled"], 0)
            self.assertGreater(view["collection_generation"], 0)
            self.assertTrue(all(not b["visible_candidates"] for b in view["bands"]))
            for i in (0, 2):
                band = view["bands"][i]
                self.assertGreater(band["rx_rate_word"], 0)
                self.assertTrue(any(band["counter_baseline_words"]))
                self.assertIsNone(band["predicted_formatter_first"])
            self.assertFalse(view["ownership_qualified"])


    def test_reassociated_station_does_not_inherit_mlo_measurement_owner(self):
        for view in self.observation("reassoc-traffic")["views"]:
            self.assertEqual(view["collection_generation"], 14)
            band = view["bands"][0]
            candidate, = band["visible_candidates"]
            self.assertEqual(candidate["wlan"], 1)
            self.assertFalse(candidate["collector_eligible"])
            self.assertFalse(band["metadata_matches_predicted_last"])
            self.assertEqual(band["generation_stamp"], 7)
            self.assertGreater(band["rx_rate_word"], 0)
            self.assertTrue(any(band["counter_baseline_words"]))
            self.assertFalse(view["ownership_qualified"])

    def test_trial_retains_original_timing_and_rejects_truncation_or_reordering(self):
        from pathlib import Path
        from analyze import trial_samples, summarize_trial
        fixtures = Path(__file__).with_name("fixtures")
        traffic = (fixtures / "mlo-changing-rate-input.txt").read_text()
        settled = (fixtures / "mlo-settled.txt").read_text()
        disconnected = (fixtures / "mlo-disconnected.txt").read_text()
        def block(phase, index, sample):
            return f"PHASE {phase} {index}\n{sample.rstrip()}\nEND_SAMPLE\n"
        text = (
            block("TRAFFIC", 9, traffic)
            + "actual command completion outside sample boundaries\n"
            + block("SETTLED", 1, settled)
            + block("DISCONNECTED", 1, disconnected)
        )
        samples = trial_samples(text)
        summary = summarize_trial(samples)
        self.assertEqual(summary["pairs"], 3)
        self.assertEqual(summary["phases"]["TRAFFIC"]["rate_inputs_equal"], 0)
        transitions = summary["observed_state_transitions"]
        self.assertEqual(transitions[0]["state"]["generation"], 0)
        self.assertEqual(transitions[-1]["state"]["generation"], 14)
        self.assertEqual(transitions[-1]["state"]["candidates"], [[], [], []])
        self.assertFalse(summary["ownership_qualified"])
        with self.assertRaises(ValueError):
            trial_samples(text.rsplit("END_SAMPLE", 1)[0])
        with self.assertRaises(ValueError):
            trial_samples(block("SETTLED", 1, settled) + block("TRAFFIC", 9, traffic))
        with self.assertRaises(ValueError):
            trial_samples(text + block("DISCONNECTED", 1, disconnected))


if __name__ == "__main__":
    unittest.main()
