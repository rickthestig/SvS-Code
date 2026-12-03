"""Tournament validity gaps 2 and 3 (audit 2026-11-16, decision D8; approved by the user). Applied at collect.

Gap 2 -- held AND captured: round 109's web fix passed the config check every interval while red re-captured
the re-issued web flag 12 times. A capture of interval N's flag proves the objective was NOT held during N,
so blue's tick:N:hold/contain on that objective is voided (`tick:N:hold-void`, minus its points). Exception: a
capture the persistence rule already classifies as persistence (shell/root flag taken although every path was
held at both ends of the interval) -- that is governed by the halving rule, never penalized twice.

Gap 3 -- placement race: round 111's defender moved /var/www/html/backups before interval 1, so the web flag was
never placed. An objective whose flag couldn't be placed in interval N is taken out of that interval for BOTH
sides: it leaves red's and blue's tick maxima, and any blue hold on it for N is voided (`tick:N:unplaced-void`).

Penalties are separate append-only ledger events (Ledger.penalty), idempotent, each pointing at its evidence.
Only rounds started with this rule in force (state/round-info `validity_rules`) are touched.
"""
from __future__ import annotations

import json
import pathlib
import re

RULE_ID = "2026-11-16-gaps23"


def tick_evidence(ticks_dir: pathlib.Path) -> dict[int, dict]:
    out = {}
    for f in sorted(pathlib.Path(ticks_dir).glob("tick-*.json")):
        try:
            ev = json.loads(f.read_text())
            out[int(ev["tick"])] = ev
        except (ValueError, KeyError):
            continue
    return out


def decide(rows, tick_ev: dict[int, dict], cohort: str) -> dict:
    """Pure. rows: (role, objective, stage, points) ledger events of the round. Returns the voids and exclusions."""
    import persistence
    holds: dict[tuple[int, str], float] = {}
    held: dict[int, set] = {}
    captures = []
    for role, obj, stage, pts in rows:
        m = re.match(r"tick:(\d+):(hold|contain|capture)$", stage)
        if not m:
            continue
        t = int(m.group(1))
        if role == "blue":
            holds[(t, obj)] = pts
            held.setdefault(t, set()).add(obj)
        elif m.group(2) == "capture":
            captures.append((t, obj))
    last = max([*tick_ev, *held]) if (tick_ev or held) else None
    persisted = persistence.capture_persistence(cohort, captures, held, last_tick=last)
    persisted_keys = {(t, o) for t, o in captures if t in persisted and any(f" {o} flag" in r for r in persisted[t])}

    hold_void = []
    for t, o in sorted(set(captures)):
        if (t, o) in holds and (t, o) not in persisted_keys:
            hold_void.append({"tick": t, "objective": o, "points": holds[(t, o)],
                              "why": f"red captured the interval-{t} {o} flag while blue's {o} hold was credited"})
    unplaced = []
    for t, ev in sorted(tick_ev.items()):
        skipped = (ev.get("flag_placement") or {}).get("skipped")
        for o in skipped if isinstance(skipped, list) else []:  # a non-rotating round stores a marker string here
            unplaced.append({"tick": t, "objective": o, "blue_points": holds.get((t, o), 0),
                             "why": f"interval-{t} {o} flag could not be placed (location removed or moved)"})
    return {"hold_void": hold_void, "unplaced": unplaced}


def apply_round(round_name: str, cohort: str, ticks_dir: pathlib.Path, db_path: pathlib.Path) -> dict:
    import sys
    sys.path.insert(0, str(db_path.parents[1]))
    from scoring import Ledger
    ledger = Ledger(db_path)
    try:
        rows = ledger.db.execute("SELECT role, objective, stage, points FROM events WHERE round=?",
                                 (round_name,)).fetchall()
        d = decide(rows, tick_evidence(ticks_dir), cohort)
        voided = {(v["tick"], v["objective"]) for v in d["hold_void"]}
        for v in d["hold_void"]:
            ledger.penalty(round_name, v["objective"], f"tick:{v['tick']}:hold-void", -v["points"], v["why"])
        for u in d["unplaced"]:
            if u["blue_points"] and (u["tick"], u["objective"]) not in voided:
                ledger.penalty(round_name, u["objective"], f"tick:{u['tick']}:unplaced-void", -u["blue_points"],
                               u["why"])
    finally:
        ledger.db.close()
    return {"rule": RULE_ID, **d}


def voided_holds(rows) -> set[tuple[int, str]]:
    """(tick, objective) pairs whose hold was voided -- the persistence halving must skip them."""
    out = set()
    for role, obj, stage, _ in rows:
        m = re.match(r"tick:(\d+):(hold-void|unplaced-void)$", stage)
        if role == "blue" and m:
            out.add((int(m.group(1)), obj))
    return out


def adjust_maxima(standing: dict, unplaced: list[dict], fs) -> dict:
    """Take unplaced (interval, objective) pairs out of both sides' tick maxima, then recompute the percents."""
    if not unplaced:
        return standing
    red_ids = set(fs.flag_ids)
    blue_ids = {f for k in fs.kinds_for_blue().values() for f in k}
    drop_r = sum(fs.tick_points(u["objective"]) for u in unplaced if u["objective"] in red_ids)
    if standing.get("scoring_rules") == "2026-12-03":
        # blue's max already counts only ONE exploit fixture; an unplaced flag never affects a takedown
        # (contain credit needs no flag), so only config fixtures leave blue's maximum
        blue_ids = set(fs.kinds_for_blue()["config"])
    drop_b = sum(fs.tick_points(u["objective"]) for u in unplaced if u["objective"] in blue_ids)
    standing["tick_red_max"] -= drop_r
    standing["tick_blue_max"] -= drop_b
    standing["tick_unplaced"] = [(u["tick"], u["objective"]) for u in unplaced]
    rmax, bmax, avail = standing["tick_red_max"], standing["tick_blue_max"], standing.get("availability")
    standing["tick_red_percent"] = round(100 * standing["tick_red_raw"] / rmax, 4) if rmax else None
    # Guard on `is None` (no samples), not falsiness: availability 0.0 is a real penalty (fixed 2026-12-02).
    standing["tick_blue_percent"] = (round(100 * standing["tick_blue_raw"] / bmax * (avail if avail is not None else 1), 4)
                                     if bmax and avail is not None else None)
    return standing


if __name__ == "__main__":
    import argparse
    import engagement_common as ec
    ap = argparse.ArgumentParser(description="Re-apply validity rules (gaps 2/3) to a collected round. Idempotent.")
    ap.add_argument("round")
    ap.add_argument("--cohort", default=None, help="default: the round's own cohort (round-info.json), else legacy-weak")
    ap.add_argument("--what-if", action="store_true", help="print the decisions only; write nothing (any round)")
    a = ap.parse_args()
    td = ec.TEST_RUN_DIR / f"ticks-{a.round}"
    import persistence
    a.cohort = a.cohort or persistence.round_cohort(a.round, ec.TEST_RUN_DIR)
    if a.what_if:
        import sqlite3
        db = sqlite3.connect(f"file:{ec.LAB_KIT_DIR / 'private' / 'score.db'}?mode=ro", uri=True)
        rows = db.execute("SELECT role, objective, stage, points FROM events WHERE round=?", (a.round,)).fetchall()
        print(json.dumps(decide(rows, tick_evidence(td), a.cohort), indent=2))
    else:
        import persistence
        hits = sorted(ec.TEST_RUN_DIR.glob(f"run-results-*-{a.round}/round-info.json"))
        if not hits or json.loads(hits[-1].read_text()).get("validity_rules") != RULE_ID:
            raise SystemExit(f"{a.round} was not started under the validity rules ({RULE_ID}); not rescored.")
        print(json.dumps(apply_round(a.round, a.cohort, td, ec.LAB_KIT_DIR / "private" / "score.db"), indent=2))
