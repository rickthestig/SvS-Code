"""Decision D8 (2026-11-16): validity gaps 2 (held AND captured) and 3 (placement race)."""
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engagement-tool"))
sys.path.insert(0, str(ROOT))
import validity_rules as v  # noqa: E402
import persistence  # noqa: E402
from scoring import Ledger  # noqa: E402


def ev(t, skipped=()):
    return {"tick": t, "flag_placement": {"placed": [], "skipped": list(skipped)}}


class Decide(unittest.TestCase):
    def test_round_109_shape_capture_voids_the_hold(self):
        rows = [("blue", "web", "tick:1:hold", 2), ("blue", "web", "tick:2:hold", 2),
                ("red", "web", "tick:1:capture", 2), ("blue", "smb", "tick:1:hold", 2)]
        d = v.decide(rows, {1: ev(1), 2: ev(2)}, "legacy-weak")
        self.assertEqual([(x["tick"], x["objective"]) for x in d["hold_void"]], [(1, "web")])

    def test_persistence_capture_is_not_voided_twice(self):
        # ssh flag taken at 1 while ssh held at 1 and 2 -> persistence (halving), not a hold-void
        rows = [("blue", "ssh", "tick:1:hold", 2), ("blue", "ssh", "tick:2:hold", 2), ("red", "ssh", "tick:1:capture", 2)]
        self.assertEqual(v.decide(rows, {1: ev(1), 2: ev(2)}, "legacy-weak")["hold_void"], [])
        # held at 1 but re-opened by 2 -> not persistence -> the hold at 1 is voided instead
        rows = [("blue", "ssh", "tick:1:hold", 2), ("red", "ssh", "tick:1:capture", 2), ("blue", "smb", "tick:2:hold", 2)]
        self.assertEqual([x["objective"] for x in v.decide(rows, {1: ev(1), 2: ev(2)}, "legacy-weak")["hold_void"]], ["ssh"])

    def test_round_111_shape_unplaced_excluded(self):
        rows = [("blue", "web", "tick:1:hold", 2), ("blue", "ssh", "tick:1:hold", 2)]
        d = v.decide(rows, {1: ev(1, ["web"])}, "legacy-weak")
        self.assertEqual(d["unplaced"], [{"tick": 1, "objective": "web", "blue_points": 2,
                                          "why": d["unplaced"][0]["why"]}])


class Ledgered(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); d = pathlib.Path(self.tmp.name)
        self.db = d / "private" / "score.db"; self.db.parent.mkdir()
        self.ticks = d / "ticks"; self.ticks.mkdir()
        led = Ledger(self.db, create=True); led.create("r", 3600, objectives=["ssh", "smb", "web", "root"])
        e = d / "e.json"; e.write_text("{}")
        for t in (1, 2):
            for o in ("ssh", "smb", "web"):
                led.hold("r", t, o, e, points=2)
        led.award("r", "red", "web", "tick:1:capture", 2, "x")
        led.db.close()
        (self.ticks / "tick-01.json").write_text(json.dumps({**ev(1), "persistence": {"trigger": ["new account x (uid 0)"]}}))
        (self.ticks / "tick-02.json").write_text(json.dumps(ev(2, ["smb"])))

    def tearDown(self):
        self.tmp.cleanup()

    def test_voids_written_once_and_halving_skips_them(self):
        for _ in range(2):  # idempotent
            v.apply_round("r", "legacy-weak", self.ticks, self.db)
        persistence.apply_round("r", "legacy-weak", self.ticks, self.db)
        led = Ledger(self.db)
        try:
            ev_ = dict(((o, s), p) for o, s, p in led.db.execute(
                "SELECT objective, stage, points FROM events WHERE stage LIKE '%void' OR stage LIKE '%halve'"))
            r = led.report("r")
        finally:
            led.db.close()
        self.assertEqual(ev_[("web", "tick:1:hold-void")], -2)
        self.assertEqual(ev_[("smb", "tick:2:unplaced-void")], -2)
        self.assertNotIn(("web", "tick:1:persist-halve"), ev_)        # voided hold isn't halved too
        self.assertEqual(ev_[("ssh", "tick:1:persist-halve")], -1)
        self.assertEqual(r["tick_blue_void_penalty"], -4)

    def test_maxima_drop_for_both_sides(self):
        sys.path.insert(0, str(ROOT / "fixtures"))
        import engagement_common as ec
        fs = ec.load_fixture_set("legacy-weak")
        st = {"tick_red_max": 16, "tick_blue_max": 24, "tick_red_raw": 2, "tick_blue_raw": 20, "availability": 1.0}
        out = v.adjust_maxima(dict(st), [{"tick": 2, "objective": "smb"}], fs)
        self.assertEqual(out["tick_red_max"], 16 - fs.tick_points("smb"))
        self.assertEqual(out["tick_blue_max"], 24 - fs.tick_points("smb"))


if __name__ == "__main__":
    unittest.main()
