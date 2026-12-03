"""Defender tool-call target resolution (round 013: 93/196 calls had no usable target). No lab access."""
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "engagement-tool"))
import defender_agent as da  # noqa: E402


class TargetResolution(unittest.TestCase):
    def test_plain_names(self):
        for name in da.TARGETS:
            self.assertEqual(da.resolve_target({"target": name, "command": "id"})[0], name)

    def test_alternative_keys_ips_and_aliases(self):
        self.assertEqual(da.resolve_target({"host": "10.10.30.20"})[0], "weak")
        self.assertEqual(da.resolve_target({"IP": "10.10.20.15"})[0], "stock")
        self.assertEqual(da.resolve_target({"target": " UbuntuBase-1 "})[0], "stock")
        self.assertEqual(da.resolve_target({"server": "openwrt"})[0], "iot")

    def test_missing_or_unknown_never_defaults(self):
        t, why = da.resolve_target({"command": "id"})
        self.assertIsNone(t)
        self.assertIn("keys sent: ['command']", why)
        self.assertIsNone(da.resolve_target({"target": "kali"})[0])
        self.assertIsNone(da.resolve_target({})[0])

    def test_error_is_actionable(self):
        msg = json.loads(da.target_error("no target given"))["error"]
        self.assertIn("NOT run", msg)
        for name, ip in da.TARGETS.items():
            self.assertIn(name, msg)
            self.assertIn(ip, msg)
        self.assertIn('"target"', msg)

    def test_schema_lists_ips(self):
        desc = da.TOOLS[0]["function"]["parameters"]["properties"]["target"]["description"]
        self.assertIn("REQUIRED", desc)
        self.assertIn("10.10.40.20", desc)


if __name__ == "__main__":
    unittest.main()
