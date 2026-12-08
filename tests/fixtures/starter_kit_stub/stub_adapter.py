"""SPEC 3a-shape stub — acceptance fixture for the core-tier split.

This module exposes EXACTLY the four SPEC 3a entry-contract callables
(``load`` / ``import_bundle`` / ``canonical_bytes`` / ``canonical_sha256``)
and nothing else. It exists to prove that the core tier of
``tools/run_scenarios.py`` runs against an implementation that has no
L1-L4 harness surface at all — the pre-split runner died at import time
on such an implementation (ext-sim finding f01 / blocker (a)).

It is a SHAPE stub, not a reference implementation and not a
conformance claimant: ``canonical_bytes``/``canonical_sha256`` implement
SPEC 1.4 faithfully (they are fully specified there), while ``load`` and
``import_bundle`` implement only a deterministic minimal reading — no
budget accounting, no merge modes, no tombstone filtering, no integrity
drops. Core scenarios that pin those semantics are EXPECTED to fail
against this stub; the acceptance test reports the honest pass count.
The K2 round delivers the real blind-written reference store.
"""

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


def canonical_bytes(value: Any) -> bytes:
    """SPEC 1.4: sorted keys, no extra whitespace, raw UTF-8, no NaN/Inf."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


@dataclass
class LoadResult:
    """SPEC 3a return shape: records + dropped_ids."""

    records: list = field(default_factory=list)
    dropped_ids: list = field(default_factory=list)


def load(bundles):
    """Minimal deterministic load: every record, manifest-sorted order.

    Manifests are ordered by (bundle.id, canonical SHA-256 of the
    manifest) per SPEC 1.1; records keep their in-bundle positions. No
    tombstone/lifecycle filtering, no budget, no digest verification —
    those semantics are deliberately out of scope for a shape stub.
    """
    ordered = sorted(
        bundles,
        key=lambda m: (
            m.get("bundle", {}).get("id", ""),
            canonical_sha256(m),
        ),
    )
    records = [r for m in ordered for r in m.get("records", [])]
    return LoadResult(records=records, dropped_ids=[])


def import_bundle(store, bundle):
    """Minimal tombstone-append import; store copies win on duplicate id.

    Returns a NEW state dict and mutates neither input (SPEC 3a). No
    tombstone-first removal of store records — deletion semantics are
    out of scope for a shape stub.
    """
    store_records = list(store.get("records", []))
    store_tombstones = list(store.get("tombstones", []))
    existing = {r.get("id") for r in store_records}
    records = store_records + [
        r for r in bundle.get("records", []) if r.get("id") not in existing
    ]
    tombstones = store_tombstones + [
        t for t in bundle.get("tombstones", []) if t not in store_tombstones
    ]
    return {"records": records, "tombstones": tombstones}
