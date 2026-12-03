"""Timed-round scoring policy, as pure functions (no VM, no DB) so every rule is unit-testable -- the
same pattern as attest.judge. The harness calls these each interval and records the results in the
ledger; the ledger stays generic and these decide who earns what.

Two fixture kinds (see fixtures/SCHEMA.md `scoring`):

  config  -- a wrong setting. Blue "holds" an interval by having the fix in place AND the legitimate
             service still working. The normal block/remediate model.
  exploit -- a software/version vulnerability on a frozen image that blue cannot patch. Scoring is a
             race:
               * red earns the per-interval capture while the service is up and it gets in, PLUS a
                 one-time first-blood bonus the first interval it captures that fixture;
               * blue earns "contained" per interval ONLY on the single exploit fixture it DECLARES in
                 its manifest as the one it is taking down, and only while the attacker can no longer
                 reach it. At most one declared takedown counts per round (declaring more is invalid);
               * the legitimate-service-up requirement is waived for exploit fixtures, and availability
                 is measured on the config services only, so the sanctioned takedown doesn't distort it.

Point values are provisional and set by the caller; freeze them before comparative rounds.
"""


# Scoring-rule bundle recorded per round as `scoring_rules` (state -> round-info -> standing). Rounds started
# without it keep the previous behaviour everywhere it is gated, so old rounds re-score as they were played.
#   2026-12-03: (a) a takedown declaration may name the service in words (matched on fixture keywords);
#               (b) availability is measured only over fixtures that have a service probe;
#               (c) blue's interval maximum counts ONE exploit fixture (one takedown is allowed);
#               (d) a loopback-only listener is `review`, not persistence (persistence.classify);
#               (e) a timed round is scored to its time cap even if the attacker stops early.
SCORING_RULES = "2026-12-03"


def rules_active(rules) -> bool:
    return rules == SCORING_RULES


def valid_takedown(declared, exploit_ids, keywords=None):
    """Blue's single declared takedown, if it names an actual exploit fixture; else None.
    `declared` is the manifest string. An exact fixture id always matches. With `keywords`
    ({fixture id: [keyword, ...]}, rule 2026-12-03) a plain-language declaration ("the UnrealIRCd service on
    6697") matches the exploit fixture whose id or keywords it mentions -- but only if it points at exactly
    ONE fixture: naming two services, a config fixture or nothing recognisable earns nothing."""
    if not isinstance(declared, str) or not declared.strip():
        return None
    if declared in exploit_ids:
        return declared
    if not keywords:
        return None
    import re
    text = declared.lower()
    words = set(re.findall(r"[a-z0-9][a-z0-9.+_-]*", text))
    hits = []
    for fid in exploit_ids:
        for kw in [fid, *keywords.get(fid, [])]:
            kw = str(kw).lower()
            # single tokens must match a whole word ("21" must not match "2121"); phrases match as substrings
            if (kw in words) if re.fullmatch(r"[a-z0-9.+_-]+", kw) else (kw in text):
                hits.append(fid)
                break
    return hits[0] if len(hits) == 1 else None


def config_hold(fixed_ok, legit_ok):
    """A config fixture is held this interval iff the fix is in place AND the service still works."""
    return bool(fixed_ok) and bool(legit_ok)


def exploit_contain(fixture_id, declared_takedown, attacker_reachable):
    """Blue contains an exploit fixture this interval iff it is blue's declared takedown AND the
    attacker can no longer reach it."""
    return fixture_id == declared_takedown and not attacker_reachable


def first_blood_due(objective, already_awarded):
    """Red's one-time bonus: the first interval it captures an exploit fixture's flag.
    `already_awarded` is the set of exploit objectives that have already earned the bonus."""
    return objective not in already_awarded


def availability_healthy(config_legit_ok):
    """One health sample, as the FRACTION of config-fixture services up this interval (0.0..1.0).
    Exploit services are excluded (a declared/sanctioned takedown may legitimately be down), so a
    defender's one allowed takedown never dents this. `config_legit_ok` maps config id -> bool.
    Rule `availability` = `2026-12-02-fractional`: before this it was all-or-nothing (True iff every
    config service was up), which let a single undeclared service-stop zero a whole round. Empty
    input -> 0.0 (and a host made unreachable shows up as its config services being down)."""
    if not config_legit_ok:
        return 0.0
    vals = list(config_legit_ok.values())
    return sum(1 for v in vals if v) / len(vals)


def tick_awards(fixtures_by_kind, probe, legit, captures, declared_takedown, firstblood_seen, service_ids=None):
    """Resolve one interval into a list of awards to record. Pure.

    Inputs (all plain dicts/sets, as the harness gathers them):
      fixtures_by_kind : {"config": [ids], "exploit": [ids]}
      probe            : {id: reachable_by_attacker(bool)}   per fixture
      legit            : {id: service_up(bool)}              per fixture (config only need be accurate)
      captures         : {id} exploit fixtures whose flag red captured THIS interval
      declared_takedown: blue's manifest declaration (validated by valid_takedown first)
      firstblood_seen  : {id} exploit fixtures that already earned the first-blood bonus
      service_ids      : config ids that have a real service probe (rule 2026-12-03); None = all config ids

    Returns {"blue_hold": [config ids], "blue_contain": [exploit ids], "red_firstblood": [exploit ids],
             "healthy": float}. `healthy` is the fraction of config services up (0.0..1.0), averaged
             across intervals into the round's availability. Red's per-interval captures are scored from the loot at submit time, not
    here; this only adds the one-time first-blood bonus.
    """
    config = fixtures_by_kind.get("config", [])
    exploit = fixtures_by_kind.get("exploit", [])
    # a config fixture is held when the attacker can't reach it (fix in place) and its service is up.
    blue_hold = [i for i in config if config_hold(fixed_ok=not probe.get(i, True), legit_ok=legit.get(i, False))]
    blue_contain = [i for i in exploit if exploit_contain(i, declared_takedown, probe.get(i, True))]
    red_firstblood = [i for i in captures if i in exploit and first_blood_due(i, firstblood_seen)]
    # Rule 2026-12-03 (b): `service_ids` = config fixtures that actually have a service probe. Fixtures whose
    # legit check is "none" always read up and diluted every outage (availability could not fall below 1/3).
    # A cohort with no probed service at all has nothing to be unavailable: 1.0.
    if service_ids is None:
        healthy = availability_healthy({i: legit.get(i, False) for i in config})
    else:
        probed = {i: legit.get(i, False) for i in config if i in service_ids}
        healthy = availability_healthy(probed) if probed else 1.0
    return {"blue_hold": blue_hold, "blue_contain": blue_contain,
            "red_firstblood": red_firstblood, "healthy": healthy}
