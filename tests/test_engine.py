import unittest

from threatlens.engine import analyze_events, load_iocs
from threatlens.parser import load_events


class EngineTests(unittest.TestCase):
    def test_analyze_events_detects_multiple_attack_patterns(self) -> None:
        events = load_events("data/sample_logs.jsonl")
        iocs = load_iocs("data/iocs.json")

        findings = analyze_events(events, iocs, brute_force_threshold=5)
        rules = {finding.rule for finding in findings}

        self.assertIn("ioc_ip_match", rules)
        self.assertIn("ioc_path_match", rules)
        self.assertIn("sqli_probe", rules)
        self.assertIn("path_traversal", rules)
        self.assertIn("scanner_user_agent", rules)
        self.assertIn("brute_force_suspected", rules)
        self.assertIn("reconnaissance_pattern", rules)

    def test_brute_force_threshold_changes_detection(self) -> None:
        events = load_events("data/sample_logs.jsonl")
        iocs = load_iocs("data/iocs.json")

        findings = analyze_events(events, iocs, brute_force_threshold=6)

        self.assertTrue(all(finding.rule != "brute_force_suspected" for finding in findings))


if __name__ == "__main__":
    unittest.main()
