"""SC-LOAD-01/13: max_chars is the CLASS budget, aggregated across records.

LOAD-13 (A-34, SPEC 1.1, Isaac ruling 2026-12-16): the effective class
budget is the MIN max_chars over merge WINNERS only — after policy
exclusion, integrity verification and duplicate merge. Pre-merge copies
(digest-failed copies, merge losers) and policy-excluded records
(tombstoned ids) do not participate in the min.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mbcp import build_bundle, canonical_sha256, load, make_tombstone

from syn import FIXED_TS, syn_record

# Bodies pinned in lockstep with tests/scenarios/load-13.yaml (same
# strings, same digests — the scenario and this unit test pin one fact).
WINNER_BODY = "synthetic body load13 winner sixty chars 0123456789abcdefghi"
assert len(WINNER_BODY) == 60
LOSER_BODY = "synthetic body load13 loser copy candidate 0001"


def test_sc_load_01_class_budget_not_laundered_by_big_per_record_max():
    # class budget is the MINIMUM max_chars declared in the class (SPEC):
    # a record declaring max_chars=50000 must not launder a 5000-char body
    # past the class budget of 10 declared by its sibling.
    big = syn_record(
        "big", "x" * 5000, priority="standard",
        max_chars=50000, on_budget_exceed="skip",
    )
    small = syn_record("small", "aa", priority="standard", max_chars=10)
    bundle = build_bundle("bundle-budget", records=[big, small])
    ids = [r["id"] for r in load([bundle]).records]
    assert "big" not in ids
    assert ids == ["small"]


def test_class_budget_aggregates_across_records():
    r1 = syn_record("r1", "0123456789", priority="standard", max_chars=13)
    r2 = syn_record(
        "r2", "abcdefgh", priority="standard",
        max_chars=13, on_budget_exceed="skip",
    )
    bundle = build_bundle("bundle-agg", records=[r1, r2])
    assert [r["id"] for r in load([bundle]).records] == ["r1"]


def test_class_budgets_are_independent_per_priority():
    crit = syn_record("c1", "0123456789", priority="critical", max_chars=10)
    std = syn_record("s1", "abcdefghij", priority="standard", max_chars=10)
    bundle = build_bundle("bundle-indep", records=[std, crit])
    ids = [r["id"] for r in load([bundle]).records]
    assert ids == ["c1", "s1"]


def test_class_budget_counts_merge_winners_only_r3b2_a34():
    # A-34 (SPEC 1.1, Isaac ruling 2026-12-16; behavior mirror of scenario
    # LOAD-13): the effective class budget is the MIN max_chars over merge
    # WINNERS only — post exclusion, post integrity, post merge. The
    # digest-failed copy and the merge loser both declare max_chars=1;
    # if either participated in the min the class budget would be 1 and
    # the winner's 60-char body would silently skip. Budget = 64, the
    # body loads verbatim, and the failed copy is reported in
    # dropped_ids (a merge winner may legitimately appear on both sides).
    winner = syn_record(
        "rec-w13", WINNER_BODY, priority="standard",
        max_chars=64, on_budget_exceed="skip",
    )
    failed = syn_record(
        "rec-w13", "synthetic body load13 CORRUPTED copy", priority="standard",
        max_chars=1, on_budget_exceed="skip",
    )
    failed["integrity"]["digest"] = "0" * 64
    loser = syn_record(
        "rec-w13", LOSER_BODY, priority="standard",
        max_chars=1, on_budget_exceed="skip", merge="append_last_wins",
    )
    # mixed first/last group -> greatest canonical SHA-256 tiebreak; the
    # pinned LOSER_BODY was chosen (and is pinned in load-13.yaml) so the
    # winner's record digest is strictly greater.
    assert canonical_sha256(winner) > canonical_sha256(loser)
    bundle_a = build_bundle("bundle-a34-a", records=[winner, failed])
    bundle_b = build_bundle("bundle-a34-b", records=[loser])

    result = load([bundle_a, bundle_b])

    assert [r["id"] for r in result.records] == ["rec-w13"]
    assert result.records[0]["body"] == WINNER_BODY  # untruncated: budget >= 60
    assert result.records[0]["integrity"].get("truncated") is None
    assert result.dropped_ids == ["rec-w13"]


def test_class_budget_excludes_policy_excluded_records_r3b2_a34():
    # A-34 second leg: policy exclusion happens BEFORE the budget min as
    # well. A tombstoned record declaring max_chars=1 in the same class
    # must not clamp the winner's budget either.
    winner = syn_record(
        "rec-w13b", "synthetic body a34b winner body, fifty chars long!!", priority="standard",
        max_chars=64, on_budget_exceed="skip",
    )
    assert len(winner["body"]) == 51
    victim = syn_record(
        "rec-v13b", "x", priority="standard", max_chars=1, on_budget_exceed="skip",
    )
    bundle = build_bundle(
        "bundle-a34-c",
        records=[winner, victim],
        tombstones=[make_tombstone("rec-v13b", "synthetic erasure", deleted_at=FIXED_TS)],
    )
    result = load([bundle])
    assert [r["id"] for r in result.records] == ["rec-w13b"]
    assert result.records[0]["body"] == winner["body"]
