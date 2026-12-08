"""Starter kit adapter — SHAPE DEMO of the SPEC 3a entry contract.

This module shows the exact call/return shapes an implementation's
adapter module must expose (PROTOCOL.md §2): ``load`` returning a
LoadResult with ``records`` + ``dropped_ids``, ``import_bundle``
returning a new ``{"records", "tombstones"}`` state dict without
mutating its inputs, and the two canonicalization callables.

It is NOT a reference implementation and NOT a conformance claimant:
``load`` / ``import_bundle`` implement a deliberately minimal reading —
no budget accounting, no merge modes, no tombstone filtering, no
integrity drops — so most core scenarios fail against it, honestly.
``canonical_bytes`` / ``canonical_sha256`` do implement SPEC 1.4
faithfully (that section is fully specified). The blind-written
reference store is K2 scope; recognized conformance requires the full
suite plus a registry Evidence Pack (PROTOCOL.md §8).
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
    manifest) per SPEC 1.1; records keep their in-bundle positions.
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
    """Minimal import: store copies win on duplicate id; tombstones append."""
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
