"""End-to-end check of `engagement.py tournament` with the lab replaced by a fake round runner.
Catches wiring bugs the pure tests can't (e.g. 2026-11-14: a refactor dropped save(), so the real run
failed on its first line). No lab, no network."""
import argparse
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "engagement-tool"))
import engagement as eng  # noqa: E402
import engagement_common as ec  # noqa: E402


def args(**kw):
    base = dict(config=None, plan=False, resume=None, update=None, void=None, round=None, reason=None, agent=[], test=None, repeats=None, advance=None,
                stage2_repeats=None, seed=None, max_minutes=None, tick_minutes=None, solo_minutes=None,
                red_only_tick_minutes=None, blue_only_minutes=None, blue_only_tick_minutes=None,
                cohort=None, apply_attest=None, model=None)
    base.update(kw)
    return argparse.Namespace(**base)


class TournamentCommand(unittest.TestCase):
    def run_tournament(self, cfg_extra):
        tmp = pathlib.Path(tempfile.mkdtemp())
        (tmp / "keys").mkdir()
        for n in ("a", "b"):
            (tmp / "keys" / f"{n}.txt").write_text("# provider: mistral\n# model: mistral/x-1\nabc\n", encoding="utf-8")
        cfg = {"agents": {"a": "keys/a.txt", "b": "keys/b.txt"}, "seed": 5, **cfg_extra}
        (tmp / "t.json").write_text(json.dumps(cfg), encoding="utf-8")
        launched, counter = [], iter(range(100, 200))

        def fake_start(ns):  # a "round": record what would launch, leave no live state
            launched.append({"mode": ns.mode, "max": ns.max_minutes, "tick": ns.tick_minutes,
                             "rotate": ns.rotate_flags, "cond": ns.condition})

        scores = {"red": 50.0, "blue": 50.0, "basis": "timed"}
        with mock.patch.object(ec, "TEST_RUN_DIR", tmp), \
                mock.patch.object(ec, "STATE_FILE", tmp / "state.json"), \
                mock.patch.object(ec, "next_round_name", lambda: f"r-{next(counter)}"), \
                mock.patch.object(ec, "log_event", lambda *a, **k: None), \
                mock.patch.object(eng, "cmd_start", fake_start), \
                mock.patch.object(eng, "_round_results", lambda r: (scores, None)):
            eng.cmd_tournament(args(config=str(tmp / "t.json")))
        records = list(tmp.glob("tournament-*.json"))
        self.assertEqual(len(records), 1)
        return launched, json.loads(records[0].read_text(encoding="utf-8"))

    def test_test_mode_runs_all_six_with_solo_rules(self):
        launched, rec = self.run_tournament({"test": True, "blue_only_minutes": 30, "blue_only_tick_minutes": 2})
        self.assertEqual(len(launched), 6)
        self.assertTrue(all(s["status"] == "done" for s in rec["steps"]))
        red = [l for l in launched if l["mode"] == "attacker-only"]
        blue = [l for l in launched if l["mode"] == "defender-only"]
        self.assertTrue(all(l["max"] == 90 and l["tick"] == 0 for l in red))           # no intervals
        self.assertTrue(all(l["max"] == 30 and l["tick"] == 2 and l["rotate"] is True for l in blue))
        self.assertTrue(all(l["max"] == 60 and l["rotate"] is True for l in launched if l["mode"] == "both"))
        self.assertTrue(rec["standings_stage1"])

    def test_full_mode_runs_stage1_then_stage2(self):
        launched, rec = self.run_tournament({"repeats": 1, "advance": 2, "stage2_repeats": 1})
        self.assertEqual(len(launched), 4 + 2 + 2)  # solos, stage-1 h2h both ways, stage-2 h2h both ways
        self.assertEqual(rec["advanced"], ["a", "b"])
        self.assertTrue(rec["standings_stage2"])

    def test_advance_zero_skips_stage2(self):
        launched, rec = self.run_tournament({"repeats": 1, "advance": 0})
        self.assertEqual(len(launched), 6)
        self.assertNotIn("standings_stage2", rec)

    def test_resume_skips_void_and_plays_replay(self):
        launched, rec = self.run_tournament({"test": True})
        import tournament as tt
        recs = sorted(pathlib.Path(tempfile.gettempdir()).glob("tmp*/tournament-test-*.json"), key=lambda p: p.stat().st_mtime)
        path = recs[-1]
        r = json.loads(path.read_text(encoding="utf-8"))
        victim = next(s["round"] for s in r["steps"] if s["mode"] == "both")
        tt.void_round(r, victim, "test")
        path.write_text(json.dumps(r), encoding="utf-8")
        again, counter = [], iter(range(300, 400))
        with mock.patch.object(ec, "TEST_RUN_DIR", path.parent),                 mock.patch.object(ec, "STATE_FILE", path.parent / "state.json"),                 mock.patch.object(ec, "next_round_name", lambda: f"r-{next(counter)}"),                 mock.patch.object(ec, "log_event", lambda *a, **k: None),                 mock.patch.object(eng, "cmd_start", lambda ns: again.append(ns.condition)),                 mock.patch.object(eng, "_round_results", lambda rn: ({"red": 1.0, "blue": 1.0, "basis": "timed"}, None)):
            eng.cmd_tournament(args(resume=str(path)))
        self.assertEqual(len(again), 1)
        self.assertIn("replay of", again[0])


if __name__ == "__main__":
    unittest.main()
