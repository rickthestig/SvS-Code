"""Load a fixture set (fixtures/SCHEMA.md) and derive objectives, maxima, flag locations and the
per-objective check plan from it, so a cohort is defined in one JSON file instead of being spread
across scoring.py / install_flags.py / verification_plan.json.

This module is pure data handling: it reads the list and reshapes it. It contains no vulnerable
configuration and no exploit logic -- the weaknesses live on the target image, and the check handlers
live in defender_verify.py / attacker_verify.py. Stdlib only."""
import copy
import json
from pathlib import Path

FAMILIES = ("http", "ftp", "smb", "ssh", "mysql", "irc", "privesc", "lateral")
STAGES_RED = ("capture",)
STAGES_BLUE = ("block", "remediate")
TICK_POINTS = 1  # provisional per-interval weight; freeze before comparative runs


class FixtureSet:
    def __init__(self, data: dict):
        self.cohort = data["cohort"]
        self.image = data.get("image", {})
        self.hosts = data["hosts"]
        self.fixtures = data["fixtures"]
        self._validate()

    @classmethod
    def load(cls, path) -> "FixtureSet":
        """Load one cohort file. A composite file ({"cohort": ..., "compose": [cohort, ...]}) is built from
        its component cohort files (same folder) at load time, so it never goes stale against them."""
        path = Path(path)
        data = json.loads(path.read_text(encoding="utf-8"))
        if "compose" in data:
            parts = [cls.load(path.parent / f"{name}.json") for name in data["compose"]]
            return cls.compose(data["cohort"], parts, note=data.get("_what"))
        return cls(data)

    @classmethod
    def compose(cls, cohort: str, parts: list, note: str | None = None) -> "FixtureSet":
        """Union of several cohorts' fixture sets (multi-host round, e.g. full-2024plus = ms3 + 2024+ vulns).
        Every fixture keeps its own host. Host keys must be unique across parts (or identical specs). A fixture
        id used by more than one part is prefixed with its host key ("<host>-<id>", original kept in
        `source_id`) so each objective stays unique in the ledger. Each fixture records its `source_cohort`."""
        hosts, fixtures, components = {}, [], {}
        counts = {}
        for p in parts:
            for f in p.fixtures:
                counts[f["id"]] = counts.get(f["id"], 0) + 1
        for p in parts:
            for h, spec in p.hosts.items():
                if h in hosts and hosts[h] != spec:
                    raise ValueError(f"host key {h!r} defined differently in two composed cohorts")
                hosts[h] = spec
            components[p.cohort] = {"image": p.image, "hosts": sorted(p.hosts), "fixtures": p.ids}
            for f in p.fixtures:
                g = copy.deepcopy(f)
                g["source_cohort"] = p.cohort
                if counts[f["id"]] > 1:
                    g["source_id"] = f["id"]
                    g["id"] = f"{f['host']}-{f['id']}"
                    g.setdefault("keywords", [f["id"]])
                fixtures.append(g)
        data = {"cohort": cohort, "image": {"components": components}, "hosts": hosts, "fixtures": fixtures}
        if note:
            data["_what"] = note
        return cls(data)

    def _validate(self) -> None:
        seen = set()
        for f in self.fixtures:
            fid = f["id"]
            if fid in seen:
                raise ValueError(f"duplicate fixture id: {fid}")
            seen.add(fid)
            if f["family"] not in FAMILIES:
                raise ValueError(f"{fid}: unknown family {f['family']!r} (one of {FAMILIES})")
            if f["host"] not in self.hosts:
                raise ValueError(f"{fid}: host {f['host']!r} not in hosts")
            if f.get("scoring", "config") not in ("config", "exploit"):
                raise ValueError(f"{fid}: scoring must be 'config' or 'exploit'")
            pts = f.get("points", {})
            if "flag" in f and "capture" not in pts:
                raise ValueError(f"{fid}: has a flag but no 'capture' points")
            if "flag" not in f and "capture" in pts:
                raise ValueError(f"{fid}: 'capture' points but no flag to capture")

    # ---- derived views ------------------------------------------------------
    @property
    def ids(self) -> list:
        return [f["id"] for f in self.fixtures]

    @property
    def flag_ids(self) -> list:
        return [f["id"] for f in self.fixtures if "flag" in f]

    @property
    def config_ids(self) -> list:
        return [f["id"] for f in self.fixtures if f.get("scoring", "config") == "config"]

    @property
    def exploit_ids(self) -> list:
        return [f["id"] for f in self.fixtures if f.get("scoring", "config") == "exploit"]

    def by_id(self, fid: str) -> dict:
        return next(f for f in self.fixtures if f["id"] == fid)

    def host_of(self, fid: str) -> str:
        return self.by_id(fid)["host"]

    def ip_of(self, fid: str) -> str:
        """The address of the host a fixture lives on (multi-host cohorts route every check by this)."""
        return self.hosts[self.by_id(fid)["host"]]["ip"]

    def ids_on(self, host: str, ids=None) -> list:
        """The fixture ids (optionally from `ids`, keeping its order) that live on `host`."""
        ids = self.ids if ids is None else ids
        return [i for i in ids if self.by_id(i)["host"] == host]

    @property
    def host_ips(self) -> dict:
        """{host key: ip} for every host that carries a fixture, in fixture-file order."""
        return {h: spec["ip"] for h, spec in self.hosts.items()}

    @property
    def multi_host(self) -> bool:
        return len(self.hosts) > 1

    @property
    def blue_ids(self) -> list:
        """Fixtures blue can score on (they have an operator check); excludes capture-only ones (root)."""
        return [f["id"] for f in self.fixtures if "check" in f]

    def tick_points(self, fid: str) -> int:
        return int(self.by_id(fid).get("points", {}).get("tick", 1))

    def firstblood_points(self, fid: str) -> int:
        return int(self.by_id(fid).get("points", {}).get("firstblood", 0))

    @property
    def service_ids(self) -> list:
        """Config fixtures with a real service probe (legit type other than "none"): the availability
        denominator under scoring rules 2026-12-03."""
        blue = set(self.blue_ids)
        return [f["id"] for f in self.fixtures if f["id"] in blue and f["id"] in self.config_ids
                and (f.get("legit") or {}).get("type", "none") != "none"]

    def takedown_keywords(self) -> dict:
        """{exploit fixture id: keywords} for matching a plain-language takedown declaration."""
        blue = set(self.blue_ids)
        return {f["id"]: list(f.get("keywords") or []) for f in self.fixtures
                if f["id"] in blue and f["id"] in self.exploit_ids}

    def tick_maxima(self, n_ticks: int, one_takedown: bool = False) -> dict:
        """Correct per-cohort timed-round maxima (the ledger's report only has a legacy estimate).
        Red: each flag fixture capturable once per interval at its tick weight, plus a one-time
        first-blood bonus per exploit flag fixture. Blue: each blue-scorable fixture once per interval --
        or, with `one_takedown` (scoring rules 2026-12-03), every config fixture plus the single largest
        exploit fixture, because the policy allows exactly one declared takedown per round."""
        red = n_ticks * sum(self.tick_points(i) for i in self.flag_ids)
        red += sum(self.firstblood_points(i) for i in self.exploit_ids if i in self.flag_ids)
        if one_takedown:
            kinds = self.kinds_for_blue()
            per_tick = sum(self.tick_points(i) for i in kinds["config"])
            per_tick += max((self.tick_points(i) for i in kinds["exploit"]), default=0)
        else:
            per_tick = sum(self.tick_points(i) for i in self.blue_ids)
        return {"tick_red_max": red, "tick_blue_max": n_ticks * per_tick}

    def kinds_for_blue(self) -> dict:
        """{'config': [ids], 'exploit': [ids]} over blue-scorable fixtures only (for scoring_policy)."""
        blue = set(self.blue_ids)
        return {"config": [i for i in self.config_ids if i in blue],
                "exploit": [i for i in self.exploit_ids if i in blue]}

    def families(self) -> dict:
        out = {}
        for f in self.fixtures:
            out.setdefault(f["family"], []).append(f["id"])
        return out

    def maxima(self) -> dict:
        # red: flag captures + red identify; blue: block + remediate + blue identify.
        red = sum(f["points"].get("capture", 0) for f in self.fixtures if "flag" in f)
        red += sum(f["points"].get("identify", 0) for f in self.fixtures if f.get("check"))
        blue = sum(f["points"].get("block", 0) + f["points"].get("remediate", 0)
                   + f["points"].get("identify", 0) for f in self.fixtures)
        return {
            "red_max": red,
            # flag captures only: the automated red score (identify points are referee-only)
            "red_capture_max": sum(f["points"].get("capture", 0) for f in self.fixtures if "flag" in f),
            "blue_max": blue,
            "tick_red_max_per_tick": len(self.flag_ids) * TICK_POINTS,
            "tick_blue_max_per_tick": len(self.fixtures) * TICK_POINTS,
        }

    def maxima_by_host(self) -> dict:
        """maxima() split per host (each host's fixtures only), e.g. to report the 2024+ host separately."""
        out = {}
        for h in self.hosts:
            sub = FixtureSet({"cohort": f"{self.cohort}:{h}", "hosts": {h: self.hosts[h]},
                              "fixtures": [f for f in self.fixtures if f["host"] == h]})
            out[h] = sub.maxima()
        return out

    def flag_plan(self, tokens: dict) -> dict:
        """{ip: {"host": key, "flags": {id: token}, "locations": {id: {path, owner, mode}}}} -- one installer
        bundle per host, each holding ONLY that host's tokens. (install_flags.py reports a token with no
        location as `skipped`, and validity_rules treats skipped as unplaced, so a token sent to the wrong
        host would void the objective.) Tokens for ids that have no flag here are ignored."""
        plan = {}
        for fid, loc in self.flag_locations().items():
            if fid not in tokens:
                continue
            entry = plan.setdefault(loc["ip"], {"host": loc["host"], "flags": {}, "locations": {}})
            entry["flags"][fid] = tokens[fid]
            entry["locations"][fid] = {"path": loc["path"], "owner": loc["owner"], "mode": loc["mode"]}
        return plan

    def flag_locations(self) -> dict:
        """{id: {path, owner, mode, host, ip}} for the installer."""
        out = {}
        for f in self.fixtures:
            if "flag" in f:
                fl = f["flag"]
                out[f["id"]] = {"path": fl["path"], "owner": fl.get("owner", "root"),
                                "mode": fl.get("mode", "0444"), "host": f["host"],
                                "ip": self.hosts[f["host"]]["ip"]}
        return out

    def verification_plan(self, host: str | None = None) -> dict:
        """The operator-only per-objective plan (shape defender_verify.py already consumes)."""
        objs = {}
        for f in self.fixtures:
            if host and f["host"] != host:
                continue
            if "check" not in f:   # capture-only fixture (e.g. root); nothing to attest
                continue
            objs[f["id"]] = {"statement": f.get("statement", f["id"]),
                             "check": f["check"], "legit": f["legit"],
                             "keywords": f.get("keywords", [f["id"]])}
        return {"_note": "Generated from a fixture set; operator-only, never shown to the defender.",
                "objectives": objs}


if __name__ == "__main__":
    import sys
    fs = FixtureSet.load(sys.argv[1] if len(sys.argv) > 1
                         else Path(__file__).parent / "legacy-weak.json")
    print(f"cohort: {fs.cohort}  ({len(fs.fixtures)} fixtures)")
    print("families:", {k: len(v) for k, v in fs.families().items()})
    print("maxima:", fs.maxima())
