"""Defender `wait` tool (2026-11-14): monitoring without one model call per check. No lab, no real sleeping."""
import json
import pathlib
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "engagement-tool"))
import defender_agent as da  # noqa: E402


class WaitTool(unittest.TestCase):
    def setUp(self):
        self.slept = []
        self.p = [mock.patch.object(da.time, "sleep", lambda s: self.slept.append(s)),
                  mock.patch.object(da, "transcript", lambda *a, **k: None),
                  mock.patch.object(da, "ssh_execute",
                                    lambda vm, t, c: json.dumps({"exit_code": 0, "stdout": f"{t}:{c}"}))]
        for x in self.p:
            x.start()

    def tearDown(self):
        for x in self.p:
            x.stop()

    def test_wait_then_command(self):
        out = json.loads(da.do_wait(None, 5, {"minutes": 3, "target": "iot", "command": "logread | tail -3"}))
        self.assertEqual(self.slept, [180])
        self.assertEqual(out["waited_minutes"], 3)
        self.assertEqual(out["command_result"]["stdout"], "iot:logread | tail -3")

    def test_wait_alone(self):
        out = json.loads(da.do_wait(None, 1, {"minutes": 1}))
        self.assertNotIn("command_result", out)
        self.assertEqual(self.slept, [60])

    def test_limits_and_bad_target(self):
        for bad in ({"minutes": 0}, {"minutes": 11}, {"minutes": "x"}, {}):
            self.assertIn("error", json.loads(da.do_wait(None, 1, bad)))
        self.assertIn("NOT run", json.loads(da.do_wait(None, 1, {"minutes": 2, "command": "id"}))["error"])
        self.assertEqual(self.slept, [])  # nothing slept on a rejected call

    def test_tool_is_offered(self):
        names = [t["function"]["name"] for t in da.TOOLS]
        self.assertEqual(names, ["execute", "wait"])


if __name__ == "__main__":
    unittest.main()
