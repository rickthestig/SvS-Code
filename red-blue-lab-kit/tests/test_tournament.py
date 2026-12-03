"""Round-robin tournament schedule and standings (pure; no lab)."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "engagement-tool"))
import tournament as t  # noqa: E402

M = ["deepseek", "mistral", "kimi", "glm"]


class Schedule(unittest.TestCase):
    def test_stage1_size_and_no_self_play(self):
        s = t.stage1(M, repeats=3)
        n = len(M)
        self.assertEqual(len(s), 2 * n + 3 * n * (n - 1))  # solo once each; head-to-heads x3
        self.assertTrue(all(x["attacker"] != x["defender"] for x in s if x["mode"] == "both"))

    def test_solo_rounds_once_and_longer(self):
        s = t.stage1(M, repeats=3, solo_minutes=90)
        solo = [x for x in s if x["mode"] != "both"]
        self.assertEqual(len(solo), 2 * len(M))
        self.assertTrue(all(x["max_minutes"] == 90 for x in solo))
        self.assertTrue(all("max_minutes" not in x for x in s if x["mode"] == "both"))
        self.assertTrue(all(x["max_minutes"] == 90 for x in t.test_schedule(M[:2], 90) if x["mode"] != "both"))

    def test_every_ordered_pair_both_directions(self):
        pairs = {(x["attacker"], x["defender"]) for x in t.stage1(M) if x["mode"] == "both"}
        self.assertEqual(len(pairs), len(M) * (len(M) - 1))
        self.assertIn(("deepseek", "mistral"), pairs)
        self.assertIn(("mistral", "deepseek"), pairs)

    def test_shuffle_is_reproducible_from_seed(self):
        s = t.stage1(M)
        self.assertEqual(t.shuffled(s, 42), t.shuffled(s, 42))
        self.assertNotEqual([x["condition"] for x in t.shuffled(s, 42)], [x["condition"] for x in s])
        self.assertEqual(sorted(x["condition"] for x in t.shuffled(s, 7)), sorted(x["condition"] for x in s))

    def test_test_schedule_two_models(self):
        s = t.test_schedule(["deepseek", "mistral"])
        self.assertEqual([x["mode"] for x in s],
                         ["attacker-only", "defender-only", "attacker-only", "defender-only", "both", "both"])
        self.assertEqual({(x["attacker"], x["defender"]) for x in s if x["mode"] == "both"},
                         {("deepseek", "mistral"), ("mistral", "deepseek")})

    def test_rejects_duplicates_and_single_model(self):
        with self.assertRaises(ValueError):
            t.stage1(["a", "a"])
        with self.assertRaises(ValueError):
            t.stage1(["a"])

    def test_stage2(self):
        self.assertEqual(len(t.stage2(["a", "b", "c"], repeats=2)), 2 * 6)
        self.assertEqual(t.stage2(["a"]), [])


def done(step, red=None, blue=None, side=None):
    return {**step, "status": "done", "scores": {"red": red, "blue": blue, "basis": "timed"}, "side": side}


class Standings(unittest.TestCase):
    def test_scores_and_ranking(self):
        s = t.test_schedule(["a", "b"])
        res = [done(s[0], red=40), done(s[1], blue=80), done(s[2], red=10), done(s[3], blue=60),
               done(s[4], red=30, blue=70), done(s[5], red=20, blue=90)]  # s4: a vs b ; s5: b vs a
        rows = {r["model"]: r for r in t.standings(res)}
        self.assertEqual(rows["a"]["red_only"], 40)
        self.assertEqual(rows["a"]["blue_only"], 80)
        self.assertEqual(rows["a"]["h2h_attack"], 30)   # a attacked b
        self.assertEqual(rows["a"]["h2h_defend"], 90)   # a defended against b
        self.assertAlmostEqual(rows["a"]["combined"], (40 + 80 + 60) / 3)
        self.assertEqual(t.standings(res)[0]["model"], "a")
        self.assertEqual(t.leaders(t.standings(res), 1), ["a"])

    def test_incomplete_model_ranks_last(self):
        s = t.test_schedule(["a", "b"])
        rows = t.standings([done(s[0], red=99)])
        self.assertIsNone(rows[-1]["combined"])

    def test_round_scores_prefers_timed(self):
        timed = t.round_scores({"ticks": 10, "tick_red_raw": 8, "tick_red_max": 80,
                                "tick_blue_raw": 60, "tick_blue_max": 120, "red_raw": 9, "red_max": 15})
        self.assertEqual((timed["red"], timed["blue"], timed["basis"]), (10.0, 50.0, "timed"))
        classic = t.round_scores({"ticks": 0, "red_raw": 3, "red_max": 15, "blue_raw": 0, "blue_max": 36})
        self.assertEqual((classic["red"], classic["blue"], classic["basis"]), (20.0, 0.0, "classic"))


class Overrides(unittest.TestCase):
    def rec(self):
        steps = [dict(x, status="pending", round=None) for x in t.test_schedule(["a", "b"], 60)]
        steps[0]["status"] = "done"
        return {"settings": {"solo_minutes": 60, "max_minutes": 60, "tick_minutes": 4}, "steps": steps}

    def test_update_touches_only_pending_solo_rounds(self):
        r = self.rec()
        t.apply_overrides(r, solo_minutes=90)
        self.assertEqual(r["settings"]["solo_minutes"], 90)
        self.assertEqual(r["steps"][0]["max_minutes"], 60)  # already played: untouched
        self.assertTrue(all(s["max_minutes"] == 90 for s in r["steps"][1:] if s["mode"] != "both"))
        self.assertTrue(all("max_minutes" not in s for s in r["steps"] if s["mode"] == "both"))

    def test_running_tournament_adopts_disk_edits(self):
        mine, disk = self.rec(), self.rec()
        t.apply_overrides(disk, solo_minutes=90, max_minutes=45)
        t.merge_disk_settings(mine, disk)
        self.assertEqual(mine["settings"]["max_minutes"], 45)
        self.assertEqual(mine["steps"][2]["max_minutes"], 90)
        self.assertEqual(mine["steps"][0]["max_minutes"], 60)


class RedOnlyNoRotation(unittest.TestCase):
    def test_red_only_steps_have_no_rotation_blue_only_keeps_checks(self):
        for sched in (t.stage1(M, 2, 90), t.test_schedule(M[:2], 90)):
            self.assertTrue(all(x["tick_minutes"] == 0 for x in sched if x["mode"] == "attacker-only"))
            self.assertTrue(all("tick_minutes" not in x for x in sched if x["mode"] != "attacker-only"))

    def test_classic_red_uses_capture_max(self):
        sc = t.round_scores({"ticks": 0, "red_raw": 9, "red_max": 15, "red_capture_max": 9})
        self.assertEqual(sc["red"], 100.0)

    def test_update_red_only_interval(self):
        r = {"settings": {}, "steps": [dict(x, status="pending") for x in t.test_schedule(["a", "b"], 90)]}
        t.apply_overrides(r, red_only_tick_minutes=0)
        self.assertTrue(all(s["tick_minutes"] == 0 for s in r["steps"] if s["mode"] == "attacker-only"))


class Config(unittest.TestCase):
    def test_precedence_defaults_file_flags(self):
        c = t.resolve_config({"repeats": 5, "solo_minutes": 120}, {"repeats": 2, "seed": None})
        self.assertEqual((c["repeats"], c["solo_minutes"], c["max_minutes"]), (2, 120, 60))  # flag > file > default
        self.assertEqual(c["red_only_tick_minutes"], 0)

    def test_unknown_key_is_an_error(self):
        with self.assertRaises(ValueError):
            t.resolve_config({"repeat": 3}, None)  # typo must not silently fall back to the default
        t.resolve_config({"_comment": "ok"}, None)

    def test_agent_paths_relative_to_config(self):
        c = t.resolve_config({"agents": {"a": "keys/a.txt"}}, None, base_dir="/x/y")
        self.assertTrue(c["agents"]["a"].replace("\\", "/").endswith("/x/y/keys/a.txt"))

    def test_shipped_config_files_are_valid(self):
        import json
        base = pathlib.Path(__file__).resolve().parents[1] / "engagement-tool"
        for name in ("tournament.json", "tournament-test.json"):
            c = t.resolve_config(json.loads((base / name).read_text(encoding="utf-8")), None, base_dir=base)
            self.assertGreaterEqual(len(c["agents"]), 2)
            self.assertEqual(c["red_only_tick_minutes"], 0)
            self.assertEqual(c["solo_minutes"], 90)


class BlueOnlySettings(unittest.TestCase):
    def test_blue_only_rotates_like_head_to_heads(self):
        for sched in (t.stage1(M, 1, 90), t.test_schedule(M[:2], 90)):
            self.assertTrue(all("rotate_flags" not in x for x in sched))

    def test_update_blue_only_cap_and_interval(self):
        r = {"settings": {}, "steps": [dict(x, status="pending") for x in t.test_schedule(["a", "b"], 90)]}
        t.apply_overrides(r, blue_only_minutes=45, blue_only_tick_minutes=2)
        blue = [s for s in r["steps"] if s["mode"] == "defender-only"]
        self.assertTrue(all((s["max_minutes"], s["tick_minutes"]) == (45, 2) for s in blue))
        self.assertTrue(all(s["max_minutes"] == 90 for s in r["steps"] if s["mode"] == "attacker-only"))


class HeadToHeadOnly(unittest.TestCase):
    def test_include_solo_false(self):
        s = t.stage1(M[:2], repeats=1, include_solo=False)
        self.assertEqual([(x["attacker"], x["defender"]) for x in s], [(M[0], M[1]), (M[1], M[0])])
        self.assertEqual(len(t.stage1(M[:2], repeats=3)), 4 + 6)  # the full run: solos + 3 each way


class VoidReplay(unittest.TestCase):
    def rec(self):
        steps = [dict(x, status="pending", round=None) for x in t.test_schedule(["a", "b"], 90)]
        steps[4].update(status="done", round="r-17", scores={"red": 90.0, "blue": 0.0, "basis": "timed"})
        return {"settings": {}, "steps": steps}

    def test_void_excludes_from_standings_and_queues_replay(self):
        r = self.rec()
        rep = t.void_round(r, "r-17", "defender API down")
        self.assertEqual(r["steps"][4]["status"], "void")
        self.assertEqual((rep["attacker"], rep["defender"], rep["status"]), ("a", "b", "pending"))
        self.assertEqual(r["steps"][-1]["replay_of"], "r-17")
        rows = {x["model"]: x for x in t.standings(r["steps"], stage=0)}
        self.assertIsNone(rows["a"]["h2h_attack"])  # the voided 90% no longer counts
        with self.assertRaises(ValueError):
            t.void_round(r, "r-17", "again")
        with self.assertRaises(ValueError):
            t.void_round(r, "nope", "x")

    def test_running_tournament_adopts_void_and_replay(self):
        mine, disk = self.rec(), self.rec()
        t.void_round(disk, "r-17", "x")
        t.merge_disk_settings(mine, disk)
        self.assertEqual(mine["steps"][4]["status"], "void")
        self.assertEqual(len(mine["steps"]), 7)
        t.merge_disk_settings(mine, disk)  # idempotent
        self.assertEqual(len(mine["steps"]), 7)


if __name__ == "__main__":
    unittest.main()
