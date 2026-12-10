"""Smoke test for the vendored He candidate vectors (A1, 2026-12-10).

Honesty framing (He 2026-10-24 CG post, public-ai-agent-memory-interop/2026Oct/0052):
both ``copied-consensus.json`` and ``incomplete-search.json`` are
structurally well-formed evidence documents. They are NOT native MBCP
bundle manifests; ``docs/interop/he_fixtures_mapping_20261210.md`` defines
the scope-level adapter used here (each He claim becomes an MBCP record
via ``mbcp.make_record`` + ``mbcp.build_bundle``, carrying the verbatim
claim and fixture-level evidence under ``provenance``).

The fact asserted below is precisely "well-formed, so the MBCP loader
PASSes" — NOT that MBCP catches either case. MBCP's load path checks
record structure and body digests only; it has no field or check for
observation independence (``derived_from`` / ``root_authentication``) or
recorded search coverage (``search.coverage``), so three copies of one
observation and a 1-of-26-partition search both load with zero drops and
no unobservable/inconclusive signal. Loader PASS != conformance proof;
the value of these fixtures to MBCP is exposing the two scope-level gaps
(and ambiguity A-45), not rejection.
"""

import json
from pathlib import Path

from mbcp import LoadValidationError, build_bundle, load, make_record

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "interop" / "he_fixtures"


def _load_fixture(name):
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _map_he_fixture_to_bundle(name):
    """Scope-level adapter: He evidence document -> one MBCP bundle.

    ``claims[].value`` is serialized into ``body`` (so the record's body
    digest covers it); the verbatim claim and the remaining evidence
    blocks ride in ``provenance`` (an open object in both build- and
    load-path record schemas). Nothing here enforces He's semantics.
    """
    doc = _load_fixture(name)
    fixture_meta = {
        key: doc[key]
        for key in (
            "profile",
            "proposition",
            "search",
            "verifiers",
            "binding",
            "lifecycle",
            "conclusion",
        )
    }
    records = [
        make_record(
            claim["id"],
            "he-evidence-claim",
            json.dumps(claim["value"]),
            owner="interop-he-fixtures",
            source=claim["source"],
            created=doc["lifecycle"]["observed_at"],
        )
        for claim in doc["claims"]
    ]
    for record, claim in zip(records, doc["claims"]):
        record["provenance"]["he_claim"] = claim
        record["provenance"]["he_evidence"] = fixture_meta
    return build_bundle(f"he-{name.removesuffix('.json')}", records)


def _assert_fixture_loads_cleanly(name):
    doc = _load_fixture(name)
    bundle = _map_he_fixture_to_bundle(name)
    result = load([bundle])
    assert result.dropped_ids == []
    assert [r["id"] for r in result.records] == [c["id"] for c in doc["claims"]]
    for loaded, claim in zip(result.records, doc["claims"]):
        # Verbatim retention of the exact distinctions MBCP does not adjudicate.
        assert loaded["provenance"]["he_claim"] == claim
        assert loaded["provenance"]["he_evidence"]["search"] == doc["search"]


def test_he_copied_consensus_maps_and_loads_cleanly():
    # Three agreeing claims (observation-1 <- copy-1 <- copy-2) all load;
    # MBCP never collapses them to one root or flags copied consensus.
    doc = _load_fixture("copied-consensus.json")
    assert [c["derived_from"] for c in doc["claims"]] == [
        [],
        ["observation-1"],
        ["copy-1"],
    ]
    _assert_fixture_loads_cleanly("copied-consensus.json")


def test_he_incomplete_search_maps_and_loads_cleanly():
    # 1 of 26 partitions queried (coverage="partial") still loads cleanly;
    # MBCP has no concept of recorded search coverage to flag it.
    doc = _load_fixture("incomplete-search.json")
    assert doc["search"]["coverage"] == "partial"
    assert doc["search"]["queried"] < doc["search"]["total_known"]
    _assert_fixture_loads_cleanly("incomplete-search.json")


def test_he_raw_fixtures_are_not_native_mbcp_manifests():
    # Scope-level boundary: the vendored JSON is He's evidence shape, not an
    # MBCP manifest — passing it raw must fail structural validation.
    for name in ("copied-consensus.json", "incomplete-search.json"):
        raw = _load_fixture(name)
        try:
            load([raw])
        except LoadValidationError:
            pass
        else:
            raise AssertionError(f"{name} unexpectedly accepted as raw MBCP manifest")
