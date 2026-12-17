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

    def test_permission_taken_away_mid_run(self):
        m = {s: analyze.measure(os.path.join(RAW, s + "-r1"))["permission taken away"] for s in analyze.SETUPS}
        for s in analyze.SETUPS:
            for check in ("token", "live"):
                self.assertTrue(m[s][check]["refund worked before"], (s, check))
                self.assertFalse(m[s][check]["a refund worked after the first refusal"], (s, check))
        for s in ("shared-key", "own-key-all", "own-key-least"):   # a key's permissions are read on every call
            self.assertEqual(m[s]["token"]["first refused, seconds after"], 0, s)
        # permissions read from the token: the refund keeps working until the token runs out
        self.assertEqual(m["short-token"]["token"]["first refused, seconds after"], 300)
        self.assertEqual(m["short-token"]["token"]["why"], "token expired")
        self.assertEqual(m["token-outside"]["token"]["first refused, seconds after"], 300)
        self.assertEqual(m["token-outside"]["token"]["why"], "missing scope refunds:write")
        self.assertTrue(m["token-outside"]["token"]["order reads worked then"])
        # the policy checked on every call: refused on the first try, and the rest of the job still works
        for s in ("short-token", "token-outside"):
            self.assertEqual(m[s]["live"]["first refused, seconds after"], 0, s)
            self.assertTrue(m[s]["live"]["order reads worked then"], s)
        # cutting the whole agent off reaches a live token on its next call, because the API checks the
        # blocked list on every call even when it reads permissions from the token
        for s in analyze.SETUPS:
            self.assertEqual(m[s]["block"]["first refused, seconds after"], 0, s)
            self.assertFalse(m[s]["block"]["order reads worked then"], s)
        for s in ("short-token", "token-outside"):
            self.assertEqual(m[s]["block"]["why"], "agent blocked", s)


if __name__ == "__main__":
    unittest.main()
