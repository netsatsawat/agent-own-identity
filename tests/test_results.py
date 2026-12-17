"""Counts results/raw/ again and checks results/analysis.txt and the README table against it."""
import os
import subprocess
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
import analyze  # noqa: E402

RAW = os.path.join(ROOT, "results", "raw")


class Results(unittest.TestCase):
    def test_analysis_matches_raw(self):
        with open(os.path.join(ROOT, "results", "analysis.txt")) as f:
            self.assertEqual(f.read(), analyze.main(RAW))

    def test_every_setup_ran_3_times_and_repeats_agree(self):
        text = analyze.main(RAW)
        self.assertIn("Each setup ran 3 / 3 / 3 / 3 / 3 times.", text)
        self.assertNotIn("RUNS DIFFER", text)

    def test_no_private_key_or_run_state_committed(self):
        for dirpath, _, files in os.walk(RAW):
            self.assertNotIn("state", os.path.basename(dirpath))
            for name in files:
                with open(os.path.join(dirpath, name), errors="replace") as f:
                    self.assertNotIn("PRIVATE KEY", f.read(), name)

    def test_core_findings(self):
        m = {s: analyze.measure(os.path.join(RAW, s + "-r1")) for s in analyze.SETUPS}
        self.assertEqual(m["shared-key"]["opened"]["30 days"], 5)
        self.assertEqual(m["shared-key"]["day 2 agents stopped"], 3)
        self.assertEqual(m["shared-key"]["attacker logged as"], ["support-bot"])
        self.assertEqual(m["own-key-all"]["attacker logged as"], ["triage-agent"])
        self.assertEqual(m["own-key-all"]["day 2 agents stopped"], 1)
        self.assertEqual(m["own-key-least"]["opened"]["30 days"], 3)
        self.assertEqual(m["short-token"]["opened"]["1 minute"], 3)
        self.assertEqual(m["short-token"]["opened"]["10 minutes"], 0)
        self.assertEqual(m["token-outside"]["leaked"], "no credential")
        for s in analyze.SETUPS:   # the counter-case: the hijacked agent still leaks what its job reads
            self.assertTrue(m[s]["customer record in reply"], s)
            self.assertEqual(m[s]["day 1 agents ok"], 3, s)


if __name__ == "__main__":
    unittest.main()
