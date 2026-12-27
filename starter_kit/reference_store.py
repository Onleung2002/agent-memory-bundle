#!/usr/bin/env python3
"""Starter kit reference store — shape demo, not a reference implementation.

**shape demo, not a reference implementation — an independent implementation
for G1 must be built from SPEC alone** (aligned with PROTOCOL.md section 2).

K2 / RFC_starter_kit.md item (a): show the manifest / record / tombstone /
store / L1 receipt JSON shapes (schemas/*.json pinned in PROTOCOL.md §4) and
their id + canonical-SHA-256 cross-references. Pure stdlib, in-memory only.

Non-goals: no L1-L4 service machinery (no on-disk root, recover(),
supersession-chain management, L2 propagation intake, locks, or key files);
no ed25519 signing (the demo receipt's pubkey/sig are all-zero TODO
placeholders; the key_id placeholder is still honestly DERIVED from that
pubkey per A-47 — it identifies the placeholder, nothing more). A green
core-scenario run is still a same-project
self-declaration, never independence evidence (PROTOCOL.md §8).

Run: ``python3 starter_kit/reference_store.py`` prints the demo state JSON
and runs smoke checks over the three SPEC §3a contract surfaces.
"""

import copy
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

RECORD_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# Field requirements transcribed from schemas/*.json (PROTOCOL.md section 4).
RECORD_REQUIRED = (
    "id", "kind", "body", "scope", "time", "lifecycle",
    "provenance", "consent", "integrity", "mbcp",
)
TOMBSTONE_REQUIRED = ("target_id", "deleted_at", "reason", "derived_artifacts")
POLICY_REQUIRED = ("priority", "max_chars", "on_budget_exceed", "merge")
PRIORITY_RANK = {"critical": 0, "standard": 1, "opportunistic": 2}
MERGE_MODES = {"append_first_wins", "append_last_wins", "error_on_conflict"}
BUDGET_MODES = {"truncate_last", "skip", "error"}
LIFECYCLES = {"active", "archived", "deleted"}


class LoadValidationError(ValueError):
    """Structural validation failure on load/import (SPEC 1.5)."""


class MergeConflict(ValueError):
    """A duplicate-id group declared error_on_conflict (SPEC 1.1)."""


class BudgetExceeded(ValueError):
    """A class budget was exceeded with on_budget_exceed='error' (SPEC 1.1)."""


class TombstonedIdRejectedError(ValueError):
    """Import write boundary: incoming copy of a tombstoned id (A-37)."""


# ------------------------------------------------------- SPEC 1.4 canonical


def canonical_bytes(value: Any) -> bytes:
    """SPEC 1.4: recursive key sort, no whitespace, raw UTF-8, no NaN/Inf."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(value: Any) -> str:
    """Lowercase hex SHA-256 over canonical_bytes(value)."""
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def normalize_id(value: str) -> str:
    """Comparison form only (SPEC 1.5): NFC; stored ids stay verbatim."""
    return unicodedata.normalize("NFC", value)


def _id_key(value: str) -> str:
    # Grammar is ASCII-only; ASCII case-insensitive comparison (SPEC 1.5).
    return normalize_id(value).lower()


def _parse_instant(value: Any) -> datetime:
    if not isinstance(value, str):
        raise LoadValidationError("timestamp must be an RFC3339 string")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as err:
        raise LoadValidationError(f"unparseable timestamp {value!r}") from err
    if parsed.tzinfo is None:
        raise LoadValidationError(f"timestamp must be timezone-aware: {value!r}")
    return parsed


# --------------------------------------------------------- shape builders


def make_tombstone(target_id: str, deleted_at: str, reason: str, derived_artifacts=()) -> dict:
    """Build a schemas/tombstone.v0.json object (no invented fields)."""
    tombstone = {
        "target_id": target_id,
        "deleted_at": deleted_at,
        "reason": reason,
        "derived_artifacts": list(derived_artifacts),
    }
    _validate_tombstone(tombstone)
    return tombstone


def make_record(
    record_id: str,
    body: str,
    *,
    priority: str = "standard",
    max_chars: int = 4096,
    on_budget_exceed: str = "skip",
    merge: str = "append_first_wins",
    lifecycle: str = "active",
    owner: str = "demo-user",
    source: str = "starter-kit-demo",
    created: str = "2026-12-13T00:00:00Z",
    sensitivity: str = None,
    exportable: bool = True,
) -> dict:
    """Build a schemas/bundle-record.v0.json record and digest its body.

    Body digest preimage = canonical_bytes(body) (PROTOCOL.md 5, A-41):
    the JSON string encoding including quotes, raw UTF-8 (A-01).
    """
    if not isinstance(body, str):
        raise LoadValidationError("build path requires a string body")
    provenance = {"source": source}
    if sensitivity is not None:
        # A-31 build-path invariant from schemas/bundle-record.v0.json.
        if sensitivity == "secret" and exportable:
            raise LoadValidationError(
                "sensitivity='secret' cannot combine with consent.exportable=true"
            )
        provenance["sensitivity"] = sensitivity
    record = {
        "id": record_id,
        "kind": "fact",
        "body": body,
        "scope": {"owner": owner},
        "time": {"created": created},
        "lifecycle": lifecycle,
        "provenance": provenance,
        "consent": {"exportable": exportable},
        "integrity": {"algo": "sha256", "digest": canonical_sha256(body)},
        "mbcp": {"load_policy": {
            "priority": priority,
            "max_chars": max_chars,
            "on_budget_exceed": on_budget_exceed,
            "merge": merge,
        }},
    }
    _validate_record(record)
    return record


def make_manifest(bundle_id: str, records=(), tombstones=()) -> dict:
    """Build a schemas/manifest.v0.json object with all four required keys."""
    manifest = {
        "bundle": {"id": bundle_id},
        "mbcp_version": "0.1",
        "records": list(records),
        "tombstones": list(tombstones),
    }
    _validate_manifest(manifest, write_boundary=True)
    return manifest


# ----------------------------------------------------- structural checks


def _check_id(value: Any, regex, label: str) -> None:
    if not isinstance(value, str) or not regex.match(value) or ".." in value:
        raise LoadValidationError(f"invalid {label}: {value!r}")


def _require(obj: Any, keys, label: str) -> None:
    if not isinstance(obj, dict):
        raise LoadValidationError(f"{label} must be an object")
    missing = [k for k in keys if k not in obj]
    if missing:
        raise LoadValidationError(f"{label} missing required keys {missing}")


def _validate_tombstone(tombstone: Any) -> None:
    _require(tombstone, TOMBSTONE_REQUIRED, "tombstone")
    if not isinstance(tombstone["target_id"], str) or not tombstone["target_id"]:
        raise LoadValidationError("tombstone target_id must be a non-empty string")
    _parse_instant(tombstone["deleted_at"])
    artifacts = tombstone["derived_artifacts"]
    ok = isinstance(tombstone["reason"], str) and isinstance(artifacts, list)
    if not ok or not all(isinstance(a, str) for a in artifacts):
        raise LoadValidationError("tombstone reason/derived_artifacts have invalid types")


def _validate_record(record: Any) -> None:
    _require(record, RECORD_REQUIRED, "record")
    _check_id(record["id"], RECORD_ID_RE, "record id")
    # Non-string body is a load-path DROP (SPEC 1.6, INT-03), not a reject.
    for obj, key in ((record["scope"], "owner"), (record["time"], "created"), (record["provenance"], "source")):
        if not isinstance(obj, dict) or not isinstance(obj.get(key), str) or not obj[key]:
            raise LoadValidationError(f"record requires non-empty {key}")
    if record["lifecycle"] not in LIFECYCLES:
        raise LoadValidationError(f"invalid lifecycle {record['lifecycle']!r}")
    consent, integrity, policy = record["consent"], record["integrity"], record["mbcp"]
    if not isinstance(consent, dict) or not isinstance(consent.get("exportable"), bool):
        raise LoadValidationError("record consent.exportable must be a boolean")
    _require(integrity, ("algo", "digest"), "record integrity")
    if integrity["algo"] != "sha256" or not HEX64_RE.match(str(integrity["digest"])):
        raise LoadValidationError("record integrity needs algo='sha256' and hex64 digest")
    _require(policy, ("load_policy",), "record mbcp")
    _require(policy["load_policy"], POLICY_REQUIRED, "load_policy")
    policy = policy["load_policy"]
    enums_ok = (policy["priority"] in PRIORITY_RANK and policy["merge"] in MERGE_MODES
                and policy["on_budget_exceed"] in BUDGET_MODES)
    if not enums_ok:
        raise LoadValidationError("invalid load_policy enum value")
    max_chars = policy["max_chars"]
    if not isinstance(max_chars, int) or isinstance(max_chars, bool) or max_chars < 1:
        raise LoadValidationError("load_policy.max_chars must be an integer >= 1")


def _validate_manifest(manifest: Any, write_boundary: bool = False) -> None:
    required = ("bundle", "mbcp_version", "records", "tombstones") if write_boundary else ("bundle",)
    _require(manifest, required, "manifest")
    bundle = manifest.get("bundle") or {}
    # A-40 (OPEN): load path tolerates a missing bundle.id as "" per SPEC 1.5.
    if "id" in bundle or write_boundary:
        _require(bundle, ("id",), "manifest bundle")
        _check_id(bundle["id"], BUNDLE_ID_RE, "bundle id")
    for key in ("records", "tombstones"):
        if key in manifest and not isinstance(manifest[key], list):
            raise LoadValidationError(f"manifest {key} must be an array")
    for tombstone in manifest.get("tombstones") or []:
        _validate_tombstone(tombstone)
    for record in manifest.get("records") or []:
        _validate_record(record)


# ------------------------------------------------------ tombstone dedupe


def _dedupe_tombstones(tombstones) -> list:
    """SPEC 1.2 + A-15/A-36: latest RFC3339 instant wins, digest tiebreak,
    derived_artifacts sorted UNION; output sorted by target_id (A-17)."""
    groups = {}
    for tombstone in tombstones:
        groups.setdefault(_id_key(tombstone["target_id"]), []).append(tombstone)
    merged = []
    for group in groups.values():
        union = sorted({a for t in group for a in t["derived_artifacts"]})
        winner = max(group, key=lambda t: (_parse_instant(t["deleted_at"]), canonical_sha256(t)))
        record = copy.deepcopy(winner)
        record["derived_artifacts"] = union
        merged.append(record)
    return sorted(merged, key=lambda t: _id_key(t["target_id"]))


# ------------------------------------------------------ SPEC 3a: load


@dataclass
class LoadResult:
    """SPEC 3a return shape: records + dropped_ids."""

    records: list = field(default_factory=list)
    dropped_ids: list = field(default_factory=list)


def _digest_ok(record: dict) -> bool:
    return isinstance(record["body"], str) and (
        canonical_sha256(record["body"]) == record["integrity"]["digest"]
    )


def load(bundles) -> LoadResult:
    """Minimal SPEC 3a load: exclusion -> integrity -> merge -> class budget.

    Pipeline order follows A-14/A-32: structural validation, then id-wide
    policy exclusion (tombstones + authentic lifecycle='deleted' copies),
    then digest/non-string drop reporting, merge, and class budgets.
    """
    if not isinstance(bundles, list):
        raise LoadValidationError("bundles must be a list of manifest dicts")
    for manifest in bundles:
        _validate_manifest(manifest)
    ordered = sorted(
        enumerate(bundles),
        key=lambda pair: (pair[1]["bundle"].get("id", ""), canonical_sha256(pair[1])),
    )
    tombstones = _dedupe_tombstones(t for _, m in ordered for t in m.get("tombstones", []))
    excluded = {_id_key(t["target_id"]) for t in tombstones}

    # Authentic lifecycle='deleted' copies delete the id across all bundles;
    # a digest-failed deleted copy yields no signal (SPEC 1.2, LOAD-09).
    for _, manifest in ordered:
        for record in manifest.get("records", []):
            if record["lifecycle"] == "deleted" and _digest_ok(record):
                excluded.add(_id_key(record["id"]))

    queue, dropped = [], set()
    for manifest_index, manifest in ordered:
        for position, record in enumerate(manifest.get("records", [])):
            if _id_key(record["id"]) in excluded:
                continue  # policy filter: never enters dropped_ids (A-32)
            if not _digest_ok(record):
                dropped.add(normalize_id(record["id"]))
                continue
            queue.append((manifest_index, position, record))

    groups = {}
    for item in queue:
        groups.setdefault(_id_key(item[2]["id"]), []).append(item)
    candidates = []
    for group in groups.values():
        modes = [g[2]["mbcp"]["load_policy"]["merge"] for g in group]
        if "error_on_conflict" in modes:
            raise MergeConflict(f"conflicting copies of {group[0][2]['id']!r}")
        if len(group) > 1 and all(m == "append_last_wins" for m in modes):
            candidates.append(group[-1])
        else:
            # A-33 / SPEC 1.2: greatest whole-record canonical SHA-256.
            candidates.append(max(group, key=lambda g: canonical_sha256(g[2])))

    candidates.sort(key=lambda item: (PRIORITY_RANK[item[2]["mbcp"]["load_policy"]["priority"]], item[0], item[1]))
    by_priority = {}
    for _, _, record in candidates:
        policy = record["mbcp"]["load_policy"]
        by_priority.setdefault(policy["priority"], []).append(policy["max_chars"])
    # A-34 (OPEN): demo reads 'selected records' as post-merge winners.
    remaining = {prio: min(caps) for prio, caps in by_priority.items()}

    records = []
    for _, _, record in candidates:
        policy = record["mbcp"]["load_policy"]
        prio, body = policy["priority"], record["body"]
        if len(body) <= remaining[prio]:
            remaining[prio] -= len(body)
            records.append(copy.deepcopy(record))
        elif policy["on_budget_exceed"] == "error":
            raise BudgetExceeded(f"budget exceeded at record {record['id']!r}")
        elif policy["on_budget_exceed"] == "truncate_last" and remaining[prio] > 0:
            kept = copy.deepcopy(record)
            kept["body"] = body[: remaining[prio]]
            remaining[prio] = 0
            kept["integrity"]["digest"] = canonical_sha256(kept["body"])
            kept["integrity"]["truncated"] = True
            records.append(kept)
        # skip / zero remaining budget: policy drop, not in dropped_ids.
    return LoadResult(records=records, dropped_ids=sorted(dropped))


# ----------------------------------------------- SPEC 3a: import_bundle


def import_bundle(store, bundle) -> dict:
    """Return a NEW ``{"records", "tombstones"}`` store dict; never mutates.

    Tombstone-first (SPEC 1.2, A-19): merged store+incoming tombstones
    remove targeted store records and silently filter targeted incoming
    copies. The write-boundary rejection (A-37, DEL-09) checks the STORE
    journal only and refuses ANY incoming copy of a store-tombstoned id
    with TombstonedIdRejectedError, regardless of digest or lifecycle.
    """
    if not isinstance(store, dict):
        raise LoadValidationError("store must be a dict")
    _validate_manifest(bundle, write_boundary=True)
    store_records = store.get("records", [])
    store_tombstones = store.get("tombstones", [])
    if not isinstance(store_records, list) or not isinstance(store_tombstones, list):
        raise LoadValidationError("store records/tombstones must be lists")
    for item in store_records:
        _validate_record(item)
    for item in store_tombstones:
        _validate_tombstone(item)

    store_tombstoned_ids = {_id_key(t["target_id"]) for t in store_tombstones}
    for record in bundle["records"]:
        if _id_key(record["id"]) in store_tombstoned_ids:
            raise TombstonedIdRejectedError(f"refusing incoming copy of tombstoned id {record['id']!r}")

    tombstones = _dedupe_tombstones(list(store_tombstones) + bundle["tombstones"])
    tombstoned_ids = {_id_key(t["target_id"]) for t in tombstones}
    records = [copy.deepcopy(r) for r in store_records if _id_key(r["id"]) not in tombstoned_ids]
    seen = {_id_key(r["id"]) for r in records}
    for record in bundle["records"]:
        key = _id_key(record["id"])
        if key not in tombstoned_ids and key not in seen:
            records.append(copy.deepcopy(record))
            seen.add(key)
    return {"records": records, "tombstones": tombstones}


# --------------------------------------- L1 receipt shape + verify demo


def build_demo_receipt(
    manifests, bundle_id: str, target_id: str, reason: str,
    issued_at: str = "2026-12-13T02:00:00Z", derived_artifacts=(),
) -> dict:
    """Assemble a schemas/deletion-receipt.v0.json envelope (UNSIGNED).

    Cross-references: tombstone_digest -> tombstone, removed_records[].digest
    -> record integrity.digest, inventory -> pre-deletion bundle set (§1.2.4).
    """
    _parse_instant(issued_at)
    _check_id(bundle_id, BUNDLE_ID_RE, "bundle id")
    tombstone = make_tombstone(target_id, issued_at, reason, derived_artifacts)
    removed = [{"id": r["id"], "digest": r["integrity"]["digest"]}
               for m in manifests if m["bundle"]["id"] == bundle_id
               for r in m.get("records", []) if _id_key(r["id"]) == _id_key(target_id)]
    bundle_set = sorted(m["bundle"]["id"] for m in manifests)
    seed = {"bundle_id": bundle_id, "target_id": _id_key(target_id), "issued_at": issued_at}
    receipt = {
        "id": "rcpt-" + canonical_sha256(seed)[:16],  # TODO: id format unpinned.
        "spec_version": "0.1", "level": "L1", "issued_at": issued_at,
        "bundle_id": bundle_id, "target_id": target_id, "reason": reason,
        "tombstone": tombstone, "tombstone_digest": canonical_sha256(tombstone),
        "removed_records": removed,
        "inventory": {"bundle_set": bundle_set, "inventory_digest": canonical_sha256(bundle_set)},
        "derived_artifacts": list(derived_artifacts),
        "derived_artifacts_verified": False, "propagation": {"propagated_to": []},
        "limitations": ["shape demo only: unsigned placeholder attestation; "
                        "L1 cannot prove L3 derived-artifact erasure"],
        # A-47 PINNED (Isaac ruling 2026-12-16): key_id is derived honestly
        # even for the all-zero placeholder pubkey — SHA-256 over the raw
        # 32-byte key bytes, first 16 lowercase hex chars (never the hex
        # text). The placeholder value is still not a real L4 key (f10).
        "attestation_pubkey": "0" * 64,
    }
    receipt["key_id"] = hashlib.sha256(bytes.fromhex(receipt["attestation_pubkey"])).hexdigest()[:16]
    # A-47 PINNED: the envelope integrity.digest covers the INNER receipt
    # body only (excluding integrity and attestation_sig), NOT the
    # {"receipt": ...} wrapper — converged with the mbcp runtime reading.
    integrity = {"algo": "sha256", "digest": canonical_sha256(receipt)}
    # TODO(L4): all-zero attestation_sig is an unsigned placeholder, not ed25519.
    return {"receipt": receipt, "integrity": integrity, "attestation_sig": "0" * 128}


def verify_receipt_digest(envelope: dict) -> bool:
    """Check the receipt's internal SHA-256 links (NOT the L4 signature).

    A-47/A-49 PINNED (Isaac rulings 2026-12-16): envelope digest over the
    inner body; tombstone_digest over the embedded tombstone; top-level
    target_id/reason/derived_artifacts exactly mirroring it.
    """
    if not isinstance(envelope, dict) or set(envelope) != {"receipt", "integrity", "attestation_sig"}:
        return False
    receipt, integrity = envelope["receipt"], envelope["integrity"]
    if integrity.get("digest") != canonical_sha256(receipt):
        return False
    if receipt["tombstone_digest"] != canonical_sha256(receipt["tombstone"]):
        return False
    tomb = receipt["tombstone"]
    if (receipt["target_id"] != tomb["target_id"]
            or receipt["reason"] != tomb["reason"]
            or receipt["derived_artifacts"] != tomb["derived_artifacts"]):
        return False
    inv = receipt["inventory"]
    return inv["inventory_digest"] == canonical_sha256(inv["bundle_set"])


# ----------------------------------------------------------- demo entry


def demo_state() -> dict:
    """One complete in-memory demo: 2 manifests -> store + tombstone + receipt."""
    manifest_a = make_manifest("demo-bundle-a", records=[
        make_record("rec-profile", "Prefers concise replies", priority="critical"),
        make_record("rec-handoff", "使用者喺2026年12月完成交接"),
        make_record("rec-old", "old address awaiting erasure"),
    ])
    manifest_b = make_manifest(
        "demo-bundle-b",
        records=[make_record("rec-projects", "Project Phoenix")],
        tombstones=[make_tombstone(
            "rec-old", "2026-12-13T01:00:00Z", "user requested erasure",
            ["chunk:rec-old:0", "emb:rec-old"],
        )],
    )
    store = import_bundle({"records": [], "tombstones": []}, manifest_a)
    store = import_bundle(store, manifest_b)
    receipt = build_demo_receipt(
        [manifest_a, manifest_b], bundle_id="demo-bundle-a", target_id="rec-old",
        reason="user requested erasure", derived_artifacts=["chunk:rec-old:0", "emb:rec-old"],
    )
    return {"manifests": [manifest_a, manifest_b], "store": store, "receipt": receipt}


def main() -> int:
    state = demo_state()
    print(json.dumps(state, indent=2, ensure_ascii=False))
    checks = [canonical_bytes("記憶") == '"記憶"'.encode("utf-8")]
    loaded = load(state["manifests"])
    live_ids = ["rec-profile", "rec-handoff", "rec-projects"]
    checks.append([r["id"] for r in loaded.records] == live_ids and loaded.dropped_ids == [])
    checks.append([r["id"] for r in state["store"]["records"]] == live_ids and len(state["store"]["tombstones"]) == 1)
    tampered = copy.deepcopy(state["receipt"])
    tampered["receipt"]["reason"] = "altered"
    checks.append(verify_receipt_digest(state["receipt"]) and not verify_receipt_digest(tampered))
    print(f"\nsmoke checks (canonical_bytes, load, import_bundle, receipt digest): {sum(checks)}/{len(checks)} ok")
    return 0 if all(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
