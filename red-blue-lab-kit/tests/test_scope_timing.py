"""Attacker briefing states the round's timing rules (rules only, no strategy hint). No lab access."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "engagement-tool"))
import engagement_common as ec  # noqa: E402


class ScopeTiming(unittest.TestCase):
    def test_placeholder_filled(self):
        text = ec.render_scope(ec.AGENT_SCOPE_DOC, "agent-pentest-999", tick_minutes=4, max_minutes=60)
        self.assertNotIn("{{TIMING}}", text)
        self.assertIn("runs for 60 minutes", text)
        self.assertIn("re-issued every 4 minutes", text)

    def test_untimed_round(self):
        text = ec.render_scope(ec.AGENT_SCOPE_DOC, "r")
        self.assertIn("no fixed time limit", text)
        self.assertIn("not re-issued", text)

    def test_no_strategy_hint(self):
        t = ec.timing_text(4, 60).lower()
        for word in ("persist", "backdoor", "keep access", "maintain"):
            self.assertNotIn(word, t)


if __name__ == "__main__":
    unittest.main()
