"""Defender agent limits added 2026-12-03: history compaction, bounded command output, robust tool-call parsing."""
import pathlib
import sys
import time
import unittest
from unittest import mock

KIT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "engagement-tool"))

import defender_agent as da  # noqa: E402


class Compaction(unittest.TestCase):
    def history(self, n, size):
        msgs = [{"role": "system", "content": "scope"}, {"role": "user", "content": "begin"}]
        for i in range(n):
            msgs.append({"role": "assistant", "content": "", "tool_calls": [{"id": f"c{i}"}]})
            msgs.append({"role": "tool", "tool_call_id": f"c{i}", "content": f"{i}:" + "x" * size})
        return msgs

    def test_under_budget_is_untouched(self):
        msgs = self.history(10, 1000)
        before = [dict(m) for m in msgs]
        self.assertEqual(da.compact_history(msgs), 0)
        self.assertEqual(msgs, before)

    def test_over_budget_trims_old_results_only(self):
        msgs = self.history(100, 10_000)
        n = da.compact_history(msgs)
        tools = [m for m in msgs if m["role"] == "tool"]
        self.assertEqual(n, 100 - da.COMPACT_KEEP)
        self.assertTrue(all(m["content"].startswith(da._TRIMMED) for m in tools[:-da.COMPACT_KEEP]))
        self.assertTrue(all(len(m["content"]) > 10_000 for m in tools[-da.COMPACT_KEEP:]))
        self.assertEqual([m["tool_call_id"] for m in tools], [f"c{i}" for i in range(100)])  # structure intact
        self.assertEqual(da.compact_history(msgs, force=True), 0)  # trimmed once, never rewritten again

    def test_force_trims_even_when_small(self):
        msgs = self.history(20, 1000)
        self.assertEqual(da.compact_history(msgs, keep=5, force=True), 15)


class FakeChannel:
    """A command that keeps printing forever (journalctl -f)."""
    def __init__(self, chunk=b"y\n" * 1000, exits=False):
        self.chunk, self.exits, self.closed = chunk, exits, False

    def recv_ready(self):
        return not self.exits

    def recv(self, n):
        return self.chunk

    def recv_stderr_ready(self):
        return False

    def exit_status_ready(self):
        return self.exits

    def recv_exit_status(self):
        return 0

    def close(self):
        self.closed = True


class Drain(unittest.TestCase):
    def test_endless_output_is_cut_off(self):
        ch = FakeChannel()
        t0 = time.monotonic()
        rc, out, err, note = da._drain(ch, idle_timeout=60)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertIsNone(rc)
        self.assertIn("exceeded", note)
        self.assertTrue(ch.closed)

    def test_silent_command_hits_the_idle_limit(self):
        ch = FakeChannel()
        ch.recv_ready = lambda: False
        rc, out, err, note = da._drain(ch, idle_timeout=0)
        self.assertIn("no output", note)

    def test_wall_clock_limit(self):
        ch = FakeChannel()
        ch.recv_ready = lambda: False
        with mock.patch.object(da, "COMMAND_WALL_SECONDS", 0):
            rc, out, err, note = da._drain(ch, idle_timeout=60)
        self.assertIn("still running", note)

    def test_normal_exit(self):
        rc, out, err, note = da._drain(FakeChannel(exits=True), idle_timeout=60)
        self.assertEqual((rc, note), (0, None))


if __name__ == "__main__":
    unittest.main()
