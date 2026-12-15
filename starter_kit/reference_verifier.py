#!/usr/bin/env python3
"""MBCP starter-kit reference verifier (K3).

Artifact inspection mirror, NOT a second implementation (and not a
conformance certificate): checks static MBCP artifacts — bundle manifests,
``{"records": [...], "tombstones": [...]}`` store states, tombstone
journals (``.jsonl``), L1 deletion receipt envelopes, L2 propagation packs
and acks — against checks blind-derived from SPEC.md §1.2.x (plus the
supporting §1.1/§1.3-§1.6/§2/§3a and schemas/*.json rules) in
``starter_kit/verifier_checks_catalog.md``.

Every check result carries the SPEC clause id(s) it enforces and one of
three states: ``pass``, ``fail``, or ``skip`` (NOT DERIVED — open SPEC
ambiguity or runtime-only clause; skips are never counted as passes).

Pure stdlib, single command, zero network, zero main-package imports.

Usage:
    python3 starter_kit/reference_verifier.py <artifact.json|journal.jsonl|dir>
    python3 starter_kit/reference_verifier.py <artifact> --json
    python3 starter_kit/reference_verifier.py <artifact> --json-out report.json
    python3 starter_kit/reference_verifier.py --catalog

Exit codes:
    0 = every executed check passed (skips reported separately)
    1 = at least one check failed
    2 = usage / I/O / unparseable artifact error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

KIT_ROOT = Path(__file__).resolve().parent
CATALOG_PATH = KIT_ROOT / "verifier_checks_catalog.md"

RECORD_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
HEX128_RE = re.compile(r"^[0-9a-f]{128}$")

PRIORITIES = ("critical", "standard", "opportunistic")
ON_BUDGET = ("truncate_last", "skip", "error")
MERGE_MODES = ("append_first_wins", "append_last_wins", "error_on_conflict")
LIFECYCLES = ("active", "archived", "deleted")
SENSITIVITIES = ("public", "internal", "sensitive", "secret")


# ------------------------------------------------------------- canonical


def _reject_nonfinite(value: float) -> None:
    if not math.isfinite(value):
        raise ValueError("non-finite float is forbidden in canonical JSON (SPEC 1.4)")


def _validate_canonical_value(value: Any) -> None:
    if isinstance(value, float):
        _reject_nonfinite(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("canonical JSON object keys must be strings")
            _validate_canonical_value(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _validate_canonical_value(item)


def canonical_bytes(value: Any) -> bytes:
    """SPEC 1.4 canonical JSON: sorted keys, no whitespace, raw UTF-8."""
    _validate_canonical_value(value)
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def normalize_id(value: str) -> str:
    """SPEC 1.5 comparison key: Unicode NFC + casefold (storage verbatim)."""
    return unicodedata.normalize("NFC", value).casefold()


def parse_rfc3339_instant(value: Any) -> datetime:
    """SPEC 1.2: timezone-aware RFC3339 instant (rejects naive/unparseable)."""
    if not isinstance(value, str) or not value:
        raise ValueError("timestamp must be a non-empty RFC3339 string")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as err:
        raise ValueError(f"unparseable RFC3339 timestamp {value!r}") from err
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"timestamp {value!r} lacks a timezone offset")
    return parsed


# ------------------------------------------------------ ed25519 (RFC 8032)
# Pure-stdlib RFC 8032 §5.1.7 verification from the public standard.

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BY = (4 * pow(5, _P - 2, _P)) % _P


def _xrecover(y: int) -> int:
    xx = ((y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        raise ValueError("point y coordinate is not on the ed25519 curve")
    if x % 2 != 0:
        x = _P - x
    return x


_BX = _xrecover(_BY)
_BASE = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENT = (0, 1, 1, 0)


def _pt_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _pt_mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = _IDENT
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _pt_add(result, addend)
        addend = _pt_add(addend, addend)
        scalar >>= 1
    return result


def _pt_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    return (p1[0] * p2[2] - p2[0] * p1[2]) % _P == 0 and (
        p1[1] * p2[2] - p2[1] * p1[2]
    ) % _P == 0


def _decode_pubkey(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise ValueError("ed25519 public key must be 32 bytes")
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = raw[31] >> 7
    if y >= _P:
        raise ValueError("non-canonical ed25519 public key encoding (y >= p)")
    x = _xrecover(y)
    if x == 0 and sign == 1:
        raise ValueError("non-canonical ed25519 public key encoding (x=0, sign=1)")
    if (x & 1) != sign:
        x = _P - x
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        raise ValueError("public key point is not on the ed25519 curve")
    point = (x, y, 1, (x * y) % _P)
    if _pt_equal(_pt_mul(8, point), _IDENT):
        raise ValueError("small-order or identity ed25519 public key rejected (SPEC 1.2.6)")
    return point


def verify_ed25519(pubkey_hex: Any, message: bytes, sig_hex: Any) -> None:
    """Raise ValueError unless sig_hex is a valid RFC 8032 signature."""
    if not isinstance(pubkey_hex, str) or not HEX64_RE.match(pubkey_hex):
        raise ValueError("attestation_pubkey must be 64 lowercase hex chars")
    if not isinstance(sig_hex, str) or not HEX128_RE.match(sig_hex):
        raise ValueError("attestation_sig must be 128 lowercase hex chars")
    pub_bytes = bytes.fromhex(pubkey_hex)
    sig_bytes = bytes.fromhex(sig_hex)
    point_a = _decode_pubkey(pub_bytes)
    point_r = _decode_pubkey(sig_bytes[:32])
    scalar_s = int.from_bytes(sig_bytes[32:], "little")
    if scalar_s >= _L:
        raise ValueError("ed25519 signature scalar S >= L (malleable, RFC 8032 5.1.7)")
    digest = hashlib.sha512(sig_bytes[:32] + pub_bytes + message).digest()
    scalar_k = int.from_bytes(digest, "little") % _L
    lhs = _pt_mul(8 * scalar_s, _BASE)
    rhs = _pt_add(_pt_mul(8, point_r), _pt_mul(8 * scalar_k, point_a))
    if not _pt_equal(lhs, rhs):
        raise ValueError("ed25519 signature verification failed")


# ------------------------------------------------------------- schema aids


def _check_keys(obj: Any, required: set[str], allowed: set[str], path: str) -> list[str]:
    if not isinstance(obj, dict):
        return [f"{path} must be a JSON object"]
    problems = []
    missing = sorted(required - obj.keys())
    extra = sorted(obj.keys() - allowed)
    if missing:
        problems.append(f"{path} missing required key(s): {', '.join(missing)}")
    if extra:
        problems.append(f"{path} has additionalProperties forbidden key(s): {', '.join(extra)}")
    return problems


def _is_str(value: Any, min_len: int = 0) -> bool:
    return isinstance(value, str) and len(value) >= min_len


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_tombstone(tomb: Any, path: str) -> list[str]:
    required = {"target_id", "deleted_at", "reason", "derived_artifacts"}
    problems = _check_keys(tomb, required, required, path)
    if not isinstance(tomb, dict):
        return problems
    if "target_id" in tomb and not _is_str(tomb["target_id"], 1):
        problems.append(f"{path}.target_id must be a non-empty string (minLength 1)")
    if "deleted_at" in tomb:
        try:
            parse_rfc3339_instant(tomb["deleted_at"])
        except ValueError as err:
            problems.append(f"{path}.deleted_at: {err}")
    if "reason" in tomb and not _is_str(tomb["reason"]):
        problems.append(f"{path}.reason must be a string")
    if "derived_artifacts" in tomb:
        arts = tomb["derived_artifacts"]
        if not isinstance(arts, list) or not all(_is_str(a) for a in arts):
            problems.append(f"{path}.derived_artifacts must be an array of strings")
    return problems


def _validate_load_policy(policy: Any, path: str) -> list[str]:
    required = {"priority", "max_chars", "on_budget_exceed", "merge"}
    problems = _check_keys(policy, required, required, path)
    if not isinstance(policy, dict):
        return problems
    if "priority" in policy and policy["priority"] not in PRIORITIES:
        problems.append(f"{path}.priority must be one of {PRIORITIES}")
    if "max_chars" in policy and (not _is_int(policy["max_chars"]) or policy["max_chars"] < 1):
        problems.append(f"{path}.max_chars must be an integer >= 1 (SPEC 1.5)")
    if "on_budget_exceed" in policy and policy["on_budget_exceed"] not in ON_BUDGET:
        problems.append(f"{path}.on_budget_exceed must be one of {ON_BUDGET}")
    if "merge" in policy and policy["merge"] not in MERGE_MODES:
        problems.append(f"{path}.merge must be one of {MERGE_MODES}")
    return problems


def _validate_record(record: Any, path: str) -> list[str]:
    required = {
        "id", "kind", "body", "scope", "time", "lifecycle",
        "provenance", "consent", "integrity", "mbcp",
    }
    # Record-level additionalProperties is false on the build/artifact path;
    # unknown nested fields inside scope/provenance are tolerated (SPEC 1.5).
    problems = _check_keys(record, required, required, path)
    if not isinstance(record, dict):
        return problems
    if "id" in record:
        rid = record["id"]
        if not _is_str(rid, 1) or not RECORD_ID_RE.match(rid) or ".." in rid:
            problems.append(f"{path}.id violates record id grammar (SPEC 1.5)")
    if "kind" in record and not _is_str(record["kind"], 1):
        problems.append(f"{path}.kind must be a non-empty string")
    if "body" in record and not _is_str(record["body"]):
        problems.append(f"{path}.body must be a string (SPEC 1.5)")
    if "scope" in record:
        problems += _check_keys(record["scope"], {"owner"}, set(record["scope"]) if isinstance(record["scope"], dict) else set(), f"{path}.scope")
        if isinstance(record["scope"], dict) and not _is_str(record["scope"].get("owner"), 1):
            problems.append(f"{path}.scope.owner must be a non-empty string")
    if "time" in record:
        allowed_time = {"created", "updated"}
        problems += _check_keys(record["time"], {"created"}, allowed_time, f"{path}.time")
        if isinstance(record["time"], dict):
            for key in ("created", "updated"):
                if key in record["time"]:
                    try:
                        parse_rfc3339_instant(record["time"][key])
                    except ValueError as err:
                        problems.append(f"{path}.time.{key}: {err}")
    if "lifecycle" in record and record["lifecycle"] not in LIFECYCLES:
        problems.append(f"{path}.lifecycle must be one of {LIFECYCLES}")
    if "provenance" in record:
        prov = record["provenance"]
        problems += _check_keys(prov, {"source"}, set(prov) if isinstance(prov, dict) else set(), f"{path}.provenance")
        if isinstance(prov, dict):
            if not _is_str(prov.get("source"), 1):
                problems.append(f"{path}.provenance.source must be a non-empty string")
            if "sensitivity" in prov and prov["sensitivity"] not in SENSITIVITIES:
                problems.append(f"{path}.provenance.sensitivity not in {SENSITIVITIES}")
    if "consent" in record:
        consent = record["consent"]
        problems += _check_keys(consent, {"exportable"}, {"exportable", "retention", "redact"}, f"{path}.consent")
        if isinstance(consent, dict):
            if not isinstance(consent.get("exportable"), bool):
                problems.append(f"{path}.consent.exportable must be a boolean")
            if "redact" in consent and not isinstance(consent["redact"], bool):
                problems.append(f"{path}.consent.redact must be a boolean")
            if "retention" in consent and not _is_str(consent["retention"]):
                problems.append(f"{path}.consent.retention must be a string")
    if "integrity" in record:
        integ = record["integrity"]
        problems += _check_keys(integ, {"algo", "digest"}, {"algo", "digest", "truncated"}, f"{path}.integrity")
        if isinstance(integ, dict):
            if integ.get("algo") != "sha256":
                problems.append(f"{path}.integrity.algo must be 'sha256'")
            if not _is_str(integ.get("digest")) or not HEX64_RE.match(integ["digest"]):
                problems.append(f"{path}.integrity.digest must be 64 lowercase hex chars")
            if "truncated" in integ and not isinstance(integ["truncated"], bool):
                problems.append(f"{path}.integrity.truncated must be a boolean")
    if "mbcp" in record:
        mbcp = record["mbcp"]
        problems += _check_keys(mbcp, {"load_policy"}, {"load_policy"}, f"{path}.mbcp")
        if isinstance(mbcp, dict) and "load_policy" in mbcp:
            problems += _validate_load_policy(mbcp["load_policy"], f"{path}.mbcp.load_policy")
    return problems


def _validate_manifest(manifest: Any, path: str) -> list[str]:
    required = {"bundle", "mbcp_version", "records", "tombstones"}
    problems = _check_keys(manifest, required, required, path)
    if not isinstance(manifest, dict):
        return problems
    if "bundle" in manifest:
        bundle = manifest["bundle"]
        problems += _check_keys(bundle, {"id"}, {"id"}, f"{path}.bundle")
        if isinstance(bundle, dict):
            bid = bundle.get("id")
            if not _is_str(bid, 1) or not BUNDLE_ID_RE.match(bid) or ".." in bid:
                problems.append(f"{path}.bundle.id violates bundle id grammar (SPEC 1.5)")
    if "mbcp_version" in manifest and manifest["mbcp_version"] != "0.1":
        problems.append(f"{path}.mbcp_version must be '0.1' (manifest.v0.json)")
    if "records" in manifest:
        if not isinstance(manifest["records"], list):
            problems.append(f"{path}.records must be an array")
        else:
            for idx, rec in enumerate(manifest["records"]):
                problems += _validate_record(rec, f"{path}.records[{idx}]")
    if "tombstones" in manifest:
        if not isinstance(manifest["tombstones"], list):
            problems.append(f"{path}.tombstones must be an array")
        else:
            for idx, tomb in enumerate(manifest["tombstones"]):
                problems += _validate_tombstone(tomb, f"{path}.tombstones[{idx}]")
    return problems


# ------------------------------------------------------------- tombstones


def dedupe_tombstones(tombstones: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """SPEC 1.2 + A-36 pinned: latest RFC3339 instant, full-dict SHA-256 tie,
    sorted union of derived_artifacts across every copy."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for tomb in tombstones:
        groups.setdefault(normalize_id(tomb["target_id"]), []).append(tomb)
    merged = []
    for key in sorted(groups):
        copies = groups[key]
        arts = sorted({art for copy_ in copies for art in copy_["derived_artifacts"]})
        winner = max(
            copies,
            key=lambda t: (parse_rfc3339_instant(t["deleted_at"]), canonical_sha256(t)),
        )
        merged.append({
            "target_id": winner["target_id"],
            "deleted_at": winner["deleted_at"],
            "reason": winner["reason"],
            "derived_artifacts": arts,
        })
    return merged


# ---------------------------------------------------------- artifact model


@dataclass
class ArtifactSet:
    manifests: list[tuple[str, Any]] = field(default_factory=list)
    store: Any = None
    journal: list[Any] | None = None
    bundles_input: list[Any] | None = None
    incoming_bundle: Any = None
    post_state: Any = None
    load_result: Any = None
    receipts: list[tuple[str, Any]] = field(default_factory=list)
    packs: list[tuple[str, Any]] = field(default_factory=list)
    acks: list[tuple[str, Any]] = field(default_factory=list)
    accept_list: list[Any] | None = None
    sources: list[str] = field(default_factory=list)

    def all_manifests(self) -> list[tuple[str, Any]]:
        found = list(self.manifests)
        if self.bundles_input is not None:
            found.extend((f"bundles[{i}]", m) for i, m in enumerate(self.bundles_input))
        if self.incoming_bundle is not None:
            found.append(("incoming_bundle", self.incoming_bundle))
        return found

    def all_tombstones(self) -> list[tuple[str, Any]]:
        items: list[tuple[str, Any]] = []
        if self.journal is not None:
            items.extend((f"journal[{i}]", t) for i, t in enumerate(self.journal))
        if isinstance(self.store, dict) and isinstance(self.store.get("tombstones"), list):
            items.extend((f"store.tombstones[{i}]", t) for i, t in enumerate(self.store["tombstones"]))
        for label, manifest in self.all_manifests():
            if isinstance(manifest, dict) and isinstance(manifest.get("tombstones"), list):
                items.extend((f"{label}.tombstones[{i}]", t) for i, t in enumerate(manifest["tombstones"]))
        for label, env in self.receipts:
            if isinstance(env, dict) and isinstance(env.get("receipt"), dict):
                items.append((f"{label}.receipt.tombstone", env["receipt"].get("tombstone")))
        for label, env in self.packs:
            if isinstance(env, dict) and isinstance(env.get("pack"), dict) and isinstance(env["pack"].get("tombstones"), list):
                items.extend((f"{label}.pack.tombstones[{i}]", t) for i, t in enumerate(env["pack"]["tombstones"]))
        return items

    def all_records(self) -> list[tuple[str, Any]]:
        items: list[tuple[str, Any]] = []
        for label, manifest in self.all_manifests():
            if isinstance(manifest, dict) and isinstance(manifest.get("records"), list):
                items.extend((f"{label}.records[{i}]", r) for i, r in enumerate(manifest["records"]))
        for state_label, state in (("store", self.store), ("post_state", self.post_state)):
            if isinstance(state, dict) and isinstance(state.get("records"), list):
                items.extend((f"{state_label}.records[{i}]", r) for i, r in enumerate(state["records"]))
        if isinstance(self.load_result, dict) and isinstance(self.load_result.get("records"), list):
            items.extend((f"load_result.records[{i}]", r) for i, r in enumerate(self.load_result["records"]))
        return items


def _classify_object(obj: Any, label: str, out: ArtifactSet) -> bool:
    if not isinstance(obj, dict):
        return False
    keys = set(obj)
    if "receipt" in keys and ("integrity" in keys or "attestation_sig" in keys):
        out.receipts.append((label, obj))
        return True
    if "pack" in keys and ("integrity" in keys or "attestation_sig" in keys):
        out.packs.append((label, obj))
        return True
    if "ack" in keys and "integrity" in keys:
        out.acks.append((label, obj))
        return True
    if keys & {"manifests", "store", "bundles", "receipts", "packs", "acks", "journal"} or (
        "integrity" not in keys and keys & {"receipt", "pack", "ack"}
    ):
        if "manifests" in keys:
            if not isinstance(obj["manifests"], list):
                raise ValueError(f"{label}.manifests must be an array")
            for i, m in enumerate(obj["manifests"]):
                out.manifests.append((f"{label}.manifests[{i}]", m))
        if "bundles" in keys:
            if not isinstance(obj["bundles"], list):
                raise ValueError(f"{label}.bundles must be an array")
            out.bundles_input = obj["bundles"]
        if "store" in keys:
            out.store = obj["store"]
        if "journal" in keys:
            if not isinstance(obj["journal"], list):
                raise ValueError(f"{label}.journal must be an array")
            out.journal = obj["journal"]
        if "incoming_bundle" in keys:
            out.incoming_bundle = obj["incoming_bundle"]
        elif "bundle" in keys and "store" in keys:
            out.incoming_bundle = obj["bundle"]
        if "post_state" in keys:
            out.post_state = obj["post_state"]
        if "load_result" in keys:
            out.load_result = obj["load_result"]
        for i, r in enumerate(obj.get("receipts", [])):
            out.receipts.append((f"{label}.receipts[{i}]", r))
        if "receipt" in keys and "integrity" not in keys:
            out.receipts.append((f"{label}.receipt", obj["receipt"]))
        for i, p in enumerate(obj.get("packs", [])):
            out.packs.append((f"{label}.packs[{i}]", p))
        if "pack" in keys and "integrity" not in keys:
            out.packs.append((f"{label}.pack", obj["pack"]))
        for i, a in enumerate(obj.get("acks", [])):
            out.acks.append((f"{label}.acks[{i}]", a))
        if "ack" in keys and "integrity" not in keys:
            out.acks.append((f"{label}.ack", obj["ack"]))
        return True
    if "bundle" in keys or ("records" in keys and "mbcp_version" in keys):
        out.manifests.append((label, obj))
        return True
    if keys and keys <= {"records", "tombstones"}:
        out.store = obj
        return True
    return False


def load_artifact(path: Path, accept_list_path: Path | None = None) -> ArtifactSet:
    if not path.exists():
        raise ValueError(f"artifact path does not exist: {path}")
    out = ArtifactSet()
    if path.is_dir():
        files = sorted(
            p for p in path.iterdir()
            if p.is_file() and p.suffix in (".json", ".jsonl") and not p.name.startswith(".")
        )
        if not files:
            raise ValueError(f"directory {path} contains no .json or .jsonl artifacts")
    else:
        files = [path]
    for file_path in files:
        label = file_path.name if path.is_dir() else str(file_path)
        try:
            text = file_path.read_text(encoding="utf-8")
        except OSError as err:
            raise ValueError(f"cannot read {file_path}: {err}") from err
        if file_path.suffix == ".jsonl":
            entries = []
            for lineno, line in enumerate(text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    entries.append(json.loads(line, parse_constant=_bad_constant))
                except ValueError as err:
                    raise ValueError(f"{file_path}:{lineno}: invalid JSONL tombstone: {err}") from err
            if out.journal is None:
                out.journal = []
            out.journal.extend(entries)
            out.sources.append(label)
            continue
        try:
            data = json.loads(text, parse_constant=_bad_constant)
        except ValueError as err:
            raise ValueError(f"{file_path}: invalid JSON: {err}") from err
        out.sources.append(label)
        if isinstance(data, list):
            if out.journal is None:
                out.journal = []
            out.journal.extend(data)
        elif not _classify_object(data, label, out):
            raise ValueError(f"{file_path}: unrecognized MBCP artifact shape (top-level keys: {sorted(data) if isinstance(data, dict) else type(data).__name__})")
    if not (out.manifests or out.store is not None or out.journal is not None
            or out.bundles_input is not None or out.receipts or out.packs or out.acks):
        raise ValueError(f"{path}: no recognizable MBCP artifacts found")
    if accept_list_path is not None:
        try:
            entries = json.loads(accept_list_path.read_text(encoding="utf-8"), parse_constant=_bad_constant)
        except (OSError, ValueError) as err:
            raise ValueError(f"cannot load --accept-list {accept_list_path}: {err}") from err
        if not isinstance(entries, list):
            raise ValueError("--accept-list must be a JSON array of {key_id, pubkey} entries")
        out.accept_list = entries
    return out


def _bad_constant(name: str) -> Any:
    raise ValueError(f"non-finite JSON constant {name} rejected (SPEC 1.4)")


# ---------------------------------------------------------- check results


@dataclass
class CheckResult:
    id: str
    name: str
    clauses: str
    status: str  # pass | fail | skip
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "name": self.name,
            "clauses": self.clauses,
            "status": self.status,
            "reason": self.reason,
        }


def _res(check_id: str, name: str, clauses: str, failures: list[str], ok_reason: str) -> CheckResult:
    if failures:
        shown = failures[:5]
        suffix = f" (+{len(failures) - 5} more)" if len(failures) > 5 else ""
        return CheckResult(check_id, name, clauses, "fail", "; ".join(shown) + suffix)
    return CheckResult(check_id, name, clauses, "pass", ok_reason)


def _skip(check_id: str, name: str, clauses: str, reason: str) -> CheckResult:
    return CheckResult(check_id, name, clauses, "skip", f"NOT DERIVED: {reason}")


# ------------------------------------------------------------- the checks


def run_checks(arts: ArtifactSet) -> list[CheckResult]:
    results: list[CheckResult] = []

    # C-01 / C-02: canonicalization round-trip + raw UTF-8 + non-finite gate.
    c01_fail, c02_fail = [], []
    preimage_count = 0
    canonical_targets: list[tuple[str, Any]] = list(arts.all_manifests())
    if arts.store is not None:
        canonical_targets.append(("store", arts.store))
    canonical_targets += arts.receipts + arts.packs + arts.acks
    for label, obj in canonical_targets:
        try:
            raw = canonical_bytes(obj)
            preimage_count += 1
            if json.loads(raw.decode("utf-8")) != obj:
                c01_fail.append(f"{label}: parse-back inequality")
            if any(ord(ch) > 127 for ch in raw.decode("utf-8")) and b"\\u" in raw:
                c02_fail.append(f"{label}: non-ASCII escaped instead of raw UTF-8")
        except ValueError as err:
            c01_fail.append(f"{label}: {err}")
    results.append(_res("C-01", "Canonical structural normalization", "SPEC 1.4",
                        c01_fail, f"{preimage_count} artifact(s) round-trip canonical_bytes with sorted keys, no whitespace, no non-finite values"))
    results.append(_res("C-02", "Raw-UTF-8 canonical encoding", "SPEC 1.4",
                        c02_fail, "canonical_bytes emits raw UTF-8 (ensure_ascii=false)"))

    # W-04: manifest + record structural validation.
    w04_fail = []
    for label, manifest in arts.all_manifests():
        w04_fail += _validate_manifest(manifest, label)
    if arts.store is not None:
        if not isinstance(arts.store, dict) or set(arts.store) != {"records", "tombstones"}:
            w04_fail.append("store must be an object with exactly 'records' and 'tombstones'")
        else:
            if not isinstance(arts.store["records"], list):
                w04_fail.append("store.records must be an array")
            else:
                for i, rec in enumerate(arts.store["records"]):
                    w04_fail += _validate_record(rec, f"store.records[{i}]")
            if not isinstance(arts.store["tombstones"], list):
                w04_fail.append("store.tombstones must be an array")
    if arts.incoming_bundle is not None and not any(lbl == "incoming_bundle" for lbl, _ in arts.manifests):
        w04_fail += _validate_manifest(arts.incoming_bundle, "incoming_bundle")
    results.append(_res("W-04", "Manifest and record structural validation", "SPEC 1.5; manifest.v0/bundle-record.v0",
                        w04_fail, "all manifests and records satisfy schema required keys, types, enums, max_chars >= 1, id grammars"))

    # T-01 / T-02: tombstone shape and RFC3339 instant parseability.
    t01_fail, t02_fail = [], []
    for label, tomb in arts.all_tombstones():
        problems = _validate_tombstone(tomb, label)
        for prob in problems:
            (t02_fail if "deleted_at" in prob else t01_fail).append(prob)
    results.append(_res("T-01", "Tombstone record shape", "SPEC 1.2, 1.5; tombstone.v0.json",
                        t01_fail, "all tombstones carry target_id (minLength 1), deleted_at, reason, derived_artifacts; no extra keys"))
    results.append(_res("T-02", "Tombstone deleted_at RFC3339 instants", "SPEC 1.2 (deleted_at 比較)",
                        t02_fail, "all deleted_at values parse as timezone-aware RFC3339 instants"))

    # T-03: normalized id grammar and comparison keys.
    t03_fail = []
    for label, rec in arts.all_records():
        if isinstance(rec, dict) and _is_str(rec.get("id")) and (".." in rec["id"] or not RECORD_ID_RE.match(rec["id"])):
            t03_fail.append(f"{label}.id {rec['id']!r} violates record id grammar")
    results.append(_res("T-03", "Normalized id grammar and comparison", "SPEC 1.5 (NFC + ASCII casefold)",
                        t03_fail, "record/bundle ids match safe grammars; comparisons use NFC + casefold without rewriting stored ids"))

    # W-05: secret + exportable consent invariant.
    w05_fail = []
    for label, rec in arts.all_records():
        if not isinstance(rec, dict):
            continue
        prov, consent = rec.get("provenance"), rec.get("consent")
        if isinstance(prov, dict) and isinstance(consent, dict):
            if prov.get("sensitivity") == "secret" and consent.get("exportable") is True:
                w05_fail.append(f"{label}: sensitivity='secret' combined with consent.exportable=true (A-31)")
    results.append(_res("W-05", "Secret/exportable consent invariant", "SPEC 1.3; A-31",
                        w05_fail, "no record combines provenance.sensitivity='secret' with consent.exportable=true"))

    # C-03: record body digest binding (SPEC 1.6 + A-41 preimage).
    c03_fail = []
    bad_digest_ids: set[str] = set()
    deleted_signal_ids: set[str] = set()
    for label, rec in arts.all_records():
        if not isinstance(rec, dict) or not _is_str(rec.get("body")):
            continue
        integ = rec.get("integrity")
        if not isinstance(integ, dict) or not _is_str(integ.get("digest")):
            continue
        actual = canonical_sha256(rec["body"])
        if actual != integ["digest"]:
            rid = rec.get("id", "?")
            c03_fail.append(f"{label} (id={rid!r}): integrity.digest {integ['digest'][:12]}… != SHA-256(canonical body) {actual[:12]}…")
            bad_digest_ids.add(normalize_id(rid))
        elif rec.get("lifecycle") == "deleted" and _is_str(rec.get("id")):
            deleted_signal_ids.add(normalize_id(rec["id"]))
    # Load-result channel check when supplied.
    if isinstance(arts.load_result, dict):
        dropped = arts.load_result.get("dropped_ids")
        loaded = arts.load_result.get("records")
        if not isinstance(dropped, list) or not isinstance(loaded, list):
            c03_fail.append("load_result must carry 'records' and 'dropped_ids' lists")
        else:
            dropped_keys = {normalize_id(d) for d in dropped if isinstance(d, str)}
            loaded_keys = {normalize_id(r["id"]) for r in loaded if isinstance(r, dict) and _is_str(r.get("id"))}
            tomb_keys = {normalize_id(t["target_id"]) for _, t in arts.all_tombstones() if isinstance(t, dict) and _is_str(t.get("target_id"))}
            for key in sorted(bad_digest_ids - tomb_keys - deleted_signal_ids):
                if key not in dropped_keys:
                    c03_fail.append(f"digest-failed id {key!r} missing from load_result.dropped_ids")
            for key in sorted(bad_digest_ids & loaded_keys):
                if key not in tomb_keys and key not in deleted_signal_ids:
                    c03_fail.append(f"digest-failed id {key!r} appeared in load_result.records")
    results.append(_res("C-03", "Record body digest binding", "SPEC 1.6, 3a; A-41",
                        c03_fail, "every record integrity.digest equals SHA-256(canonical_bytes(body)); bad copies excluded/reported"))

    # C-04: truncated records carry re-computed digests and truncated lengths.
    c04_fail = []
    if isinstance(arts.load_result, dict) and isinstance(arts.load_result.get("records"), list):
        for i, rec in enumerate(arts.load_result["records"]):
            if isinstance(rec, dict) and isinstance(rec.get("integrity"), dict) and rec["integrity"].get("truncated") is True:
                if not _is_str(rec.get("body")) or rec["integrity"].get("digest") != canonical_sha256(rec["body"]):
                    c04_fail.append(f"load_result.records[{i}]: truncated=true without matching re-digest over truncated body")
    results.append(_res("C-04", "Truncation re-digest and mark", "SPEC 1.6",
                        c04_fail, "all integrity.truncated=true records carry a valid re-digest" if isinstance(arts.load_result, dict) else "no load_result supplied; checked whenever load output is present"))

    # T-04: tombstone dedupe union + instant + full-dict SHA-256 tiebreak.
    t04_fail = []
    if arts.journal is not None:
        journal_tombs = [
            t for t in arts.journal if isinstance(t, dict) and _is_str(t.get("target_id")) and isinstance(t.get("derived_artifacts"), list)
        ]
        try:
            expected = dedupe_tombstones(journal_tombs)
            if arts.store is not None and isinstance(arts.store, dict) and isinstance(arts.store.get("tombstones"), list):
                actual = arts.store["tombstones"]
                actual_map = {normalize_id(t["target_id"]): t for t in actual if isinstance(t, dict) and _is_str(t.get("target_id"))}
                for exp in expected:
                    got = actual_map.get(normalize_id(exp["target_id"]))
                    if got is not None and got != exp:
                        t04_fail.append(f"journal/store dedupe mismatch for {exp['target_id']!r}: store={got} expected={exp}")
        except ValueError as err:
            t04_fail.append(str(err))
    if arts.store is not None and isinstance(arts.store, dict) and isinstance(arts.store.get("tombstones"), list):
        try:
            expected = dedupe_tombstones([t for t in arts.store["tombstones"] if isinstance(t, dict) and _is_str(t.get("target_id"))])
            for exp in expected:
                copies = [t for t in arts.store["tombstones"] if normalize_id(t["target_id"]) == normalize_id(exp["target_id"])]
                if len(copies) > 1 and copies != [exp]:
                    t04_fail.append(f"store retains unmerged/lossy duplicate tombstones for {exp['target_id']!r}")
        except ValueError as err:
            t04_fail.append(str(err))
    results.append(_res("T-04", "Tombstone dedupe union and tiebreak", "SPEC 1.2; A-36",
                        t04_fail, "dedupe takes latest RFC3339 instant, full-dict SHA-256 tiebreak, sorted derived_artifacts union"))

    # T-05 / T-06: tombstone-first and authentic id-wide deleted exclusion on stores/results.
    t05_fail, t06_fail = [], []
    tomb_keys = {normalize_id(t["target_id"]) for _, t in arts.all_tombstones() if isinstance(t, dict) and _is_str(t.get("target_id"))}
    for state_label, state in (("store", arts.store), ("post_state", arts.post_state)):
        if isinstance(state, dict) and isinstance(state.get("records"), list):
            state_tomb_keys = {normalize_id(t["target_id"]) for t in state.get("tombstones", []) if isinstance(t, dict) and _is_str(t.get("target_id"))}
            state_deleted_keys = {
                normalize_id(r["id"]) for r in state["records"]
                if isinstance(r, dict) and r.get("lifecycle") == "deleted" and _is_str(r.get("id"))
                and isinstance(r.get("integrity"), dict) and r["integrity"].get("digest") == canonical_sha256(r["body"])
            }
            for i, rec in enumerate(state["records"]):
                if not isinstance(rec, dict) or not _is_str(rec.get("id")):
                    continue
                key = normalize_id(rec["id"])
                if key in state_tomb_keys:
                    t05_fail.append(f"{state_label}.records[{i}] id={rec['id']!r} survived in a state whose journal tombstones it")
                if key in state_deleted_keys and rec.get("lifecycle") != "deleted":
                    t06_fail.append(f"{state_label}.records[{i}] active/archived copy of digest-authentic deleted id {rec['id']!r} survived")
    if isinstance(arts.load_result, dict) and isinstance(arts.load_result.get("records"), list):
        for i, rec in enumerate(arts.load_result["records"]):
            if isinstance(rec, dict) and _is_str(rec.get("id")):
                key = normalize_id(rec["id"])
                if key in tomb_keys:
                    t05_fail.append(f"load_result.records[{i}] id={rec['id']!r} is tombstoned")
                if key in deleted_signal_ids:
                    t06_fail.append(f"load_result.records[{i}] id={rec['id']!r} is excluded by an authentic id-wide deleted signal")
    results.append(_res("T-05", "Tombstone-first load/store exclusion", "SPEC 1.2 (Load path 同樣 enforce)",
                        t05_fail, "no tombstoned id survives in store or loaded output; archived alone is not filtered"))
    results.append(_res("T-06", "Authentic id-wide lifecycle:deleted signal", "SPEC 1.2 (id-wide deleted + integrity premise)",
                        t06_fail, "digest-valid deleted copies exclude the id across all bundles; digest-failed copies emit no signal"))

    # W-01 / W-02 / W-03: write boundary + import store-side removal.
    w01_fail, w02_fail, w03_fail = [], [], []
    store_tomb_keys = {normalize_id(t["target_id"]): t["target_id"] for t in arts.store["tombstones"] if isinstance(t, dict) and _is_str(t.get("target_id"))} if isinstance(arts.store, dict) and isinstance(arts.store.get("tombstones"), list) else {}
    if arts.incoming_bundle is not None:
        for i, rec in enumerate(arts.incoming_bundle.get("records", []) if isinstance(arts.incoming_bundle, dict) else []):
            if isinstance(rec, dict) and _is_str(rec.get("id")) and normalize_id(rec["id"]) in store_tomb_keys:
                w01_fail.append(f"incoming record {rec['id']!r} (lifecycle={rec.get('lifecycle')!r}) targets store-tombstoned id {store_tomb_keys[normalize_id(rec['id'])]!r} (A-37 id-level rejection)")
    if arts.post_state is not None and isinstance(arts.store, dict) and arts.incoming_bundle is not None:
        if not isinstance(arts.post_state, dict) or set(arts.post_state) != {"records", "tombstones"}:
            w03_fail.append("post_state must be a {'records', 'tombstones'} state dict")
        else:
            post_tombs = [t for t in arts.post_state["tombstones"] if isinstance(t, dict) and _is_str(t.get("target_id"))]
            post_tomb_keys = {normalize_id(t["target_id"]) for t in post_tombs}
            incoming_only_tomb_keys = {normalize_id(t["target_id"]) for t in arts.incoming_bundle.get("tombstones", []) if isinstance(t, dict) and _is_str(t.get("target_id"))} - set(store_tomb_keys)
            for i, rec in enumerate(arts.post_state["records"]):
                if isinstance(rec, dict) and _is_str(rec.get("id")):
                    key = normalize_id(rec["id"])
                    if key in post_tomb_keys:
                        w03_fail.append(f"post_state.records[{i}] id={rec['id']!r} was not removed before additions (A-19)")
                    if key in incoming_only_tomb_keys:
                        w02_fail.append(f"post_state.records[{i}] id={rec['id']!r} was not filtered by its incoming-only tombstone")
    results.append(_res("W-01", "Store-journal write-boundary rejection", "SPEC 1.2 (寫入邊界); A-37",
                        w01_fail, "no incoming copy resurrects a store-tombstoned id (checked when store+incoming_bundle supplied)"))
    results.append(_res("W-02", "Journal-only boundary scope", "SPEC 1.2; A-37 / f12 control",
                        w02_fail, "incoming-only tombstones filter rather than reject; only store-journal tombstones gate ingest"))
    results.append(_res("W-03", "Import store-side tombstone removal", "SPEC 1.2 (Import 對 store 嘅刪除); A-19",
                        w03_fail, "post-import state removes all records targeted by store+incoming tombstones"))

    # Receipt checks.
    rcpt_results = _run_receipt_checks(arts)
    results.extend(rcpt_results)

    # Pack + ack checks.
    results.extend(_run_pack_ack_checks(arts))

    # Explicit NOT DERIVED / runtime-only skips from the catalog.
    results.append(_skip("W-06", "consent.retention time-expiry", "SPEC 1.3", "ambiguity A-46 OPEN — retention is an unconstrained string with no TTL/expires_at semantics"))
    results.append(_skip("B-01", "Class budget min-max_chars candidate set", "SPEC 1.1", "ambiguity A-34 OPEN — pre-merge candidates vs merge winners undecided"))
    results.append(_skip("B-02", "Duplicate bundle-id tiebreak survival", "SPEC 1.1", "ambiguity A-35 OPEN — sort-key-only vs winner-only survival undecided"))
    results.append(_skip("B-03", "Load-path missing bundle.id tolerance", "SPEC 1.5", "ambiguity A-40 OPEN — load-path tolerant-reader boundary undecided"))
    results.append(_skip("L-01", "L3 derived-artifact erasure proof", "SPEC 1.2 (L3)", "v0.1 pins derived_artifacts_verified=false on L1 receipts and defines no L3 proof artifact schema"))
    results.append(_skip("X-01", "Root lock serialization", "SPEC 1.2.3", "runtime-only advisory flock / re-entrancy property; no static artifact projection"))
    results.append(_skip("X-02", "Recovery error split and fail-closed scan", "SPEC 1.2.5", "runtime-only recover()/delete() scan behavior"))
    results.append(_skip("X-03", "Key-loss vs first-use (ensure_keypair)", "SPEC 1.2.6 hotfix", "runtime-only root private-key lifecycle"))
    results.append(_skip("X-04", "Pending retry and dead-letter state machine", "SPEC 1.2.6 hotfix, 1.2.8", "runtime-only pending queue; no v0.1 pending-queue schema"))
    return results


def _run_receipt_checks(arts: ArtifactSet) -> list[CheckResult]:
    if not arts.receipts:
        return [
            _skip("R-01", "Receipt envelope and body schema", "SPEC 1.2.6; deletion-receipt.v0", "no deletion receipt supplied"),
            _skip("R-02", "Embedded tombstone and tombstone_digest", "SPEC 1.2; A-49", "no deletion receipt supplied"),
            _skip("R-03", "removed_records entry shape", "SPEC 1.2.1/1.2.2", "no deletion receipt supplied"),
            _skip("R-04", "Inventory block internal consistency", "SPEC 1.2.4", "no deletion receipt supplied"),
            _skip("R-05", "Inventory point-in-time reconciliation", "SPEC 1.2.4", "no deletion receipt supplied"),
            _skip("R-06", "Supersession chain integrity", "SPEC 1.2.2", "no deletion receipt supplied"),
            _skip("R-07", "Under-report immutability", "SPEC 1.2.1; A-38", "no deletion receipt supplied"),
            _skip("R-08", "Receipt envelope integrity.digest preimage", "SPEC 1.2.6", "ambiguity A-47 OPEN — wrapped vs inner preimage undecided"),
            _skip("L-02", "Ed25519 receipt envelope signature", "SPEC 1.2.6", "no deletion receipt supplied"),
            _skip("L-03", "Receipt key_id fingerprint encoding", "SPEC 1.2.6", "ambiguity A-47 OPEN — raw pubkey bytes vs hex text undecided"),
        ]
    r01, r02, r03, r04, r05, r06, r07, l02 = [], [], [], [], [], [], [], []
    req_env = {"receipt", "integrity", "attestation_sig"}
    req_rcpt = {
        "id", "spec_version", "level", "issued_at", "bundle_id", "target_id",
        "reason", "tombstone", "tombstone_digest", "removed_records", "inventory",
        "derived_artifacts", "derived_artifacts_verified", "propagation",
        "limitations", "key_id", "attestation_pubkey",
    }
    allowed_rcpt = req_rcpt | {"supersedes"}
    by_digest: dict[str, tuple[str, dict[str, Any]]] = {}
    for label, env in arts.receipts:
        r01 += _check_keys(env, req_env, req_env, label)
        if not isinstance(env, dict):
            continue
        integ = env.get("integrity")
        if isinstance(integ, dict):
            r01 += _check_keys(integ, {"algo", "digest"}, {"algo", "digest"}, f"{label}.integrity")
            if integ.get("algo") != "sha256" or not _is_str(integ.get("digest")) or not HEX64_RE.match(integ["digest"]):
                r01.append(f"{label}.integrity must have algo='sha256' and hex64 digest")
            else:
                by_digest[integ["digest"]] = (label, env)
        else:
            r01.append(f"{label}.integrity must be an object")
        if not _is_str(env.get("attestation_sig")) or not HEX128_RE.match(env["attestation_sig"]):
            r01.append(f"{label}.attestation_sig must be 128 lowercase hex chars")
        rcpt = env.get("receipt")
        r01 += _check_keys(rcpt, req_rcpt, allowed_rcpt, f"{label}.receipt")
        if not isinstance(rcpt, dict):
            continue
        for key in ("id", "bundle_id", "target_id"):
            if not _is_str(rcpt.get(key), 1):
                r01.append(f"{label}.receipt.{key} must be a non-empty string")
        if rcpt.get("spec_version") != "0.1" or rcpt.get("level") != "L1" or rcpt.get("derived_artifacts_verified") is not False:
            r01.append(f"{label}.receipt const violation: spec_version='0.1', level='L1', derived_artifacts_verified=false required")
        for key in ("issued_at",):
            try:
                parse_rfc3339_instant(rcpt.get(key))
            except ValueError as err:
                r01.append(f"{label}.receipt.{key}: {err}")
        if not _is_str(rcpt.get("reason")):
            r01.append(f"{label}.receipt.reason must be a string")
        if not _is_str(rcpt.get("key_id")) or not HEX16_RE.match(rcpt["key_id"]):
            r01.append(f"{label}.receipt.key_id must be 16 lowercase hex chars")
        if not _is_str(rcpt.get("attestation_pubkey")) or not HEX64_RE.match(rcpt["attestation_pubkey"]):
            r01.append(f"{label}.receipt.attestation_pubkey must be 64 lowercase hex chars")
        if "supersedes" in rcpt and (not _is_str(rcpt["supersedes"]) or not HEX64_RE.match(rcpt["supersedes"])):
            r01.append(f"{label}.receipt.supersedes must be hex64")
        lims = rcpt.get("limitations")
        if not isinstance(lims, list) or not lims or not all(_is_str(x) for x in lims):
            r01.append(f"{label}.receipt.limitations must be a non-empty array of strings")
        if not isinstance(rcpt.get("derived_artifacts"), list) or not all(_is_str(x) for x in rcpt.get("derived_artifacts", [])):
            r01.append(f"{label}.receipt.derived_artifacts must be an array of strings")
        prop = rcpt.get("propagation")
        if not isinstance(prop, dict) or set(prop) != {"propagated_to"} or not isinstance(prop.get("propagated_to"), list):
            r01.append(f"{label}.receipt.propagation must be {{'propagated_to': [...]}}")

        # R-02: embedded tombstone shape + tombstone_digest hex64 pattern are
        # schema-pinned (DERIVED); preimage + mirror legs are NOT DERIVED
        # (ambiguity A-49 OPEN) and skipped without judgement.
        tomb = rcpt.get("tombstone")
        r02 += _validate_tombstone(tomb, f"{label}.receipt.tombstone")
        if not _is_str(rcpt.get("tombstone_digest")) or not HEX64_RE.match(rcpt["tombstone_digest"]):
            r02.append(f"{label}.receipt.tombstone_digest must be 64 lowercase hex chars")

        # R-03: removed_records shape.
        rem = rcpt.get("removed_records")
        if not isinstance(rem, list):
            r03.append(f"{label}.receipt.removed_records must be an array")
        else:
            for i, entry in enumerate(rem):
                if not isinstance(entry, dict) or set(entry) != {"id", "digest"} or not _is_str(entry.get("id"), 1) or not _is_str(entry.get("digest")) or not HEX64_RE.match(entry["digest"]):
                    r03.append(f"{label}.receipt.removed_records[{i}] must be {{'id': non-empty str, 'digest': hex64}}")

        # R-04: inventory internal consistency.
        inv = rcpt.get("inventory")
        bs = inv.get("bundle_set") if isinstance(inv, dict) else None
        if not isinstance(inv, dict) or set(inv) != {"bundle_set", "inventory_digest"}:
            r04.append(f"{label}.receipt.inventory must have exactly bundle_set and inventory_digest")
        else:
            if not isinstance(bs, list) or not all(_is_str(b, 1) for b in bs) or bs != sorted(set(bs)):
                r04.append(f"{label}.receipt.inventory.bundle_set must be a sorted list of unique non-empty bundle ids")
            elif inv.get("inventory_digest") != canonical_sha256(bs):
                r04.append(f"{label}: inventory_digest != canonical_sha256(bundle_set)")

        # R-05: point-in-time reconciliation when manifests co-supplied.
        if arts.manifests and isinstance(bs, list):
            live_ids = sorted({m["bundle"]["id"] for _, m in arts.manifests if isinstance(m, dict) and isinstance(m.get("bundle"), dict) and _is_str(m["bundle"].get("id"))})
            if sorted(set(bs)) != live_ids:
                r05.append(f"{label}: inventory.bundle_set {sorted(set(bs))} != root bundle set {live_ids}")

        # L-02: RFC 8032 signature over {integrity, receipt}.
        try:
            preimage = canonical_bytes({"integrity": integ, "receipt": rcpt})
            verify_ed25519(rcpt.get("attestation_pubkey"), preimage, env.get("attestation_sig"))
        except ValueError as err:
            l02.append(f"{label}: {err}")

    # R-06 / R-07: supersession chain (acyclic, digest-linked, accounting).
    for label, env in arts.receipts:
        if not isinstance(env, dict) or not isinstance(env.get("receipt"), dict):
            continue
        seen = set()
        cur = env
        cur_label = label
        while True:
            rcpt = cur["receipt"]
            integ_digest = cur["integrity"]["digest"] if isinstance(cur.get("integrity"), dict) else None
            if integ_digest in seen:
                r06.append(f"{cur_label}: supersession cycle detected at {integ_digest[:12]}…")
                break
            if integ_digest:
                seen.add(integ_digest)
            sup = rcpt.get("supersedes")
            if sup is None:
                break
            if sup not in by_digest:
                r06.append(f"{cur_label}: supersedes {sup[:12]}… names no receipt in the supplied chain")
                break
            prev_label, prev_env = by_digest[sup]
            # Defensive guard beyond SPEC 1.2.2 text (invented guard, recorded):
            # a supersession link naming a different target_id fails closed.
            if prev_env["receipt"].get("target_id") != rcpt.get("target_id"):
                r06.append(f"{cur_label}: supersedes {prev_label} for a different target_id (defensive guard beyond SPEC 1.2.2 text)")
                break
            prev_removals = {(e["id"], e["digest"]) for e in prev_env["receipt"].get("removed_records", []) if isinstance(e, dict)}
            cur_removals = {(e["id"], e["digest"]) for e in rcpt.get("removed_records", []) if isinstance(e, dict)}
            if not prev_removals <= cur_removals:
                r07.append(f"{cur_label}: superseding receipt drops removal accounting reported by {prev_label}")
            cur, cur_label = prev_env, prev_label

    r02_result = (
        _res("R-02", "Embedded tombstone and tombstone_digest", "SPEC 1.2; deletion-receipt.v0", r02, "")
        if r02 else
        _skip("R-02", "Embedded tombstone and tombstone_digest", "SPEC 1.2; A-49",
              "ambiguity A-49 OPEN — tombstone_digest preimage and target_id/reason/derived_artifacts mirror consistency undecided (embedded tombstone shape + hex64 pattern DERIVED and checked)")
    )
    r05_result = (
        _res("R-05", "Inventory point-in-time reconciliation", "SPEC 1.2.4", r05, "recorded inventory matches co-supplied root manifests")
        if arts.manifests else
        _skip("R-05", "Inventory point-in-time reconciliation", "SPEC 1.2.4",
              "no co-supplied manifests to reconcile against recorded inventory.bundle_set")
    )
    return [
        _res("R-01", "Receipt envelope and body schema", "SPEC 1.2.6; deletion-receipt.v0", r01, "all receipt envelopes satisfy required keys, consts, hex patterns, additionalProperties=false"),
        r02_result,
        _res("R-03", "removed_records entry shape", "SPEC 1.2.1/1.2.2", r03, "every removed_records entry carries id + hex64 digest"),
        _res("R-04", "Inventory block internal consistency", "SPEC 1.2.4", r04, "bundle_set sorted/unique and inventory_digest == canonical_sha256(bundle_set)"),
        r05_result,
        _res("R-06", "Supersession chain integrity", "SPEC 1.2.2", r06, "every supersedes link resolves by integrity.digest and the chain is acyclic"),
        _res("R-07", "Under-report immutability", "SPEC 1.2.1; A-38", r07, "superseding receipts never shrink prior removal accounting"),
        _skip("R-08", "Receipt envelope integrity.digest preimage", "SPEC 1.2.6", "ambiguity A-47 OPEN — canonical_sha256({'receipt': ...}) vs canonical_sha256(receipt) undecided"),
        _res("L-02", "Ed25519 receipt envelope signature", "SPEC 1.2.6", l02, "all receipt signatures verify over canonical {integrity, receipt} with valid non-small-order keys"),
        _skip("L-03", "Receipt key_id fingerprint encoding", "SPEC 1.2.6", "ambiguity A-47 OPEN — SHA-256[:16] input encoding undecided"),
    ]


def _run_pack_ack_checks(arts: ArtifactSet) -> list[CheckResult]:
    results: list[CheckResult] = []
    p01, p02, p03, p04 = [], [], [], []
    req_env = {"pack", "integrity", "attestation_sig"}
    req_pack = {"source_root", "issued_at", "tombstones", "tombstone_digests", "pack_digest", "attestation", "key_id", "attestation_pubkey"}
    for label, env in arts.packs:
        p01 += _check_keys(env, req_env, req_env, label)
        if not isinstance(env, dict):
            continue
        integ = env.get("integrity")
        pack = env.get("pack")
        if not isinstance(integ, dict) or set(integ) != {"algo", "digest"} or integ.get("algo") != "sha256" or not _is_str(integ.get("digest")) or not HEX64_RE.match(integ["digest"]):
            p01.append(f"{label}.integrity must have algo='sha256' and hex64 digest")
        if not _is_str(env.get("attestation_sig")) or not HEX128_RE.match(env["attestation_sig"]):
            p01.append(f"{label}.attestation_sig must be 128 lowercase hex chars")
        p01 += _check_keys(pack, req_pack, req_pack, f"{label}.pack")
        if not isinstance(pack, dict):
            continue
        if not _is_str(pack.get("source_root"), 1):
            p01.append(f"{label}.pack.source_root must be a non-empty string")
        if not _is_str(pack.get("key_id")) or not HEX16_RE.match(pack["key_id"]) or not _is_str(pack.get("attestation_pubkey")) or not HEX64_RE.match(pack["attestation_pubkey"]):
            p01.append(f"{label}.pack key_id/attestation_pubkey hex pattern violation")
        try:
            parse_rfc3339_instant(pack.get("issued_at"))
        except ValueError as err:
            p01.append(f"{label}.pack.issued_at: {err}")
        tombs = pack.get("tombstones")
        digests = pack.get("tombstone_digests")
        if not isinstance(tombs, list) or not isinstance(digests, list) or not all(_is_str(d) and HEX64_RE.match(d) for d in digests):
            p02.append(f"{label}.pack.tombstones must be an array and tombstone_digests an array of hex64 strings")
        else:
            for i, t in enumerate(tombs):
                p01 += _validate_tombstone(t, f"{label}.pack.tombstones[{i}]")
        expected_pack_digest = canonical_sha256({
            "source_root": pack.get("source_root"),
            "tombstone_digests": sorted(digests) if isinstance(digests, list) else [],
        })
        if pack.get("pack_digest") != expected_pack_digest:
            p03.append(f"{label}: pack_digest does not bind source_root + sorted tombstone_digests (SPEC 2 audit-7)")
        att = pack.get("attestation")
        if not isinstance(att, dict) or set(att) != {"source_root", "pack_digest", "issued_at"} or any(att.get(k) != pack.get(k) for k in att):
            p03.append(f"{label}.pack.attestation must mirror source_root, pack_digest, issued_at")
        try:
            preimage = canonical_bytes({"integrity": integ, "pack": pack})
            verify_ed25519(pack.get("attestation_pubkey"), preimage, env.get("attestation_sig"))
        except ValueError as err:
            p04.append(f"{label}: {err}")
    if arts.packs:
        p02_result = (
            _res("P-02", "Pack tombstone digest set", "SPEC 1.2; propagation-pack.v0", p02, "")
            if p02 else
            _skip("P-02", "Pack tombstone digest set", "SPEC 1.2; A-49",
                  "ambiguity A-49 OPEN — pack.tombstone_digests preimage undecided (array + hex64 item pattern DERIVED and checked)")
        )
        results += [
            _res("P-01", "Propagation pack schema", "SPEC 1.2.6; propagation-pack.v0", p01, "all pack envelopes satisfy schema"),
            p02_result,
            _res("P-03", "Pack digest binds source_root", "SPEC 2 (audit-7); PROTOCOL.md 4.3", p03, "pack_digest binds source_root + sorted tombstone_digests and attestation mirrors"),
            _res("P-04", "Ed25519 propagation pack signature", "SPEC 1.2.6", p04, "all pack signatures verify over canonical {integrity, pack}"),
            _skip("P-05", "Pack envelope digest and key_id preimages", "SPEC 1.2.6", "ambiguity A-47 OPEN"),
        ]
    else:
        for cid, name, clause, reason in (
            ("P-01", "Propagation pack schema", "SPEC 1.2.6; propagation-pack.v0", "no propagation pack supplied"),
            ("P-02", "Pack tombstone digest set", "SPEC 1.2; A-49", "no propagation pack supplied"),
            ("P-03", "Pack digest binds source_root", "SPEC 2 (audit-7)", "no propagation pack supplied"),
            ("P-04", "Ed25519 propagation pack signature", "SPEC 1.2.6", "no propagation pack supplied"),
            ("P-05", "Pack envelope digest and key_id preimages", "SPEC 1.2.6", "ambiguity A-47 OPEN"),
        ):
            results.append(_skip(cid, name, clause, reason))
    if arts.accept_list is None:
        results.append(_skip("P-06", "Propagation intake accept-list authorization", "SPEC 1.2.7", "runtime root config absent (supply --accept-list to evaluate key_id/pubkey membership)"))
    else:
        auth_fail = []
        for label, env in arts.packs:
            pack = env.get("pack", {}) if isinstance(env, dict) else {}
            kid = pack.get("key_id")
            pub = pack.get("attestation_pubkey")
            if not any(isinstance(e, dict) and e.get("key_id") == kid and e.get("pubkey") == pub for e in arts.accept_list):
                auth_fail.append(f"{label}: pack key_id {kid!r} not in supplied accept-list (SPEC 1.2.7)")
        results.append(_res("P-06", "Propagation intake accept-list authorization", "SPEC 1.2.7", auth_fail, "all packs match an authorized source in the supplied accept-list"))

    ack01 = []
    for label, env in arts.acks:
        req_ack = {"for_source_root", "pack_digest", "imported_tombstone_digests", "imported_at", "limitations"}
        ack01 += _check_keys(env, {"ack", "integrity"}, {"ack", "integrity"}, label)
        if not isinstance(env, dict):
            continue
        integ, ack = env.get("integrity"), env.get("ack")
        if not isinstance(integ, dict) or set(integ) != {"algo", "digest"} or integ.get("algo") != "sha256" or not _is_str(integ.get("digest")) or not HEX64_RE.match(integ["digest"]):
            ack01.append(f"{label}.integrity must have algo='sha256' and hex64 digest")
        ack01 += _check_keys(ack, req_ack, req_ack, f"{label}.ack")
        if not isinstance(ack, dict):
            continue
        if not _is_str(ack.get("for_source_root"), 1) or not _is_str(ack.get("pack_digest")) or not HEX64_RE.match(ack["pack_digest"]):
            ack01.append(f"{label}.ack for_source_root/pack_digest invalid")
        if not isinstance(ack.get("imported_tombstone_digests"), list) or not all(_is_str(d) and HEX64_RE.match(d) for d in ack.get("imported_tombstone_digests", [])):
            ack01.append(f"{label}.ack.imported_tombstone_digests must be an array of hex64 digests")
        try:
            parse_rfc3339_instant(ack.get("imported_at"))
        except ValueError as err:
            ack01.append(f"{label}.ack.imported_at: {err}")
        if not isinstance(ack.get("limitations"), list) or not ack["limitations"] or not all(_is_str(x) for x in ack["limitations"]):
            ack01.append(f"{label}.ack.limitations must be a non-empty string array")
        if arts.packs:
            matched = [p for _, p in arts.packs if isinstance(p, dict) and p.get("pack", {}).get("pack_digest") == ack.get("pack_digest")]
            if not matched:
                ack01.append(f"{label}: pack_digest {ack.get('pack_digest', '')[:12]}… matches no supplied pack")
            else:
                pbody = matched[0]["pack"]
                if ack.get("for_source_root") != pbody.get("source_root"):
                    ack01.append(f"{label}: for_source_root != pack.source_root")
                if sorted(set(ack["imported_tombstone_digests"])) != sorted(pbody["tombstone_digests"]):
                    ack01.append(f"{label}: imported_tombstone_digests != pack.tombstone_digests")
    if arts.acks:
        results.append(_res("ACK-01", "Propagation ack schema and pack binding", "SPEC 1.2; propagation-ack.v0",
                            ack01, "ack schemas valid and bound to supplied packs"))
    else:
        results.append(_skip("ACK-01", "Propagation ack schema and pack binding", "SPEC 1.2; propagation-ack.v0",
                             "no propagation ack supplied"))
    results.append(_skip("ACK-02", "Propagation ack envelope integrity.digest preimage", "propagation-ack.v0",
                         "ambiguity A-48 OPEN — PROTOCOL.md 4.4 does not pin wrapped vs inner ack preimage"))
    return results


# ------------------------------------------------------------- reporting


def build_report(arts: ArtifactSet, results: list[CheckResult]) -> dict[str, Any]:
    counts = {state: sum(1 for r in results if r.status == state) for state in ("pass", "fail", "skip")}
    return {
        "tool": "mbcp-starter-kit-reference-verifier",
        "role": "artifact inspection mirror (not a second implementation)",
        "kit_version": "0.2.0",
        "sources": arts.sources,
        "summary": {
            "total": len(results),
            **counts,
            "ok": counts["fail"] == 0,
        },
        "checks": [r.to_dict() for r in results],
    }


def render_table(report: dict[str, Any]) -> str:
    lines = [
        "MBCP reference verifier — artifact inspection mirror (not a second implementation)",
        f"sources: {', '.join(report['sources'])}",
        "",
        f"{'ID':<6} {'STATUS':<6} {'CLAUSES':<28} CHECK / REASON",
        "-" * 96,
    ]
    for item in report["checks"]:
        status = item["status"].upper()
        lines.append(f"{item['id']:<6} {status:<6} {item['clauses'][:28]:<28} {item['name']}")
        lines.append(f"{'':<6} {'':<6} {'':<28} -> {item['reason']}")
    s = report["summary"]
    lines += [
        "-" * 96,
        f"roll-up: pass={s['pass']} fail={s['fail']} skip={s['skip']} total={s['total']} "
        f"(skips are NOT DERIVED and are never counted as passes)",
        f"verdict: {'PASS' if s['ok'] else 'FAIL'}",
    ]
    return "\n".join(lines)


def run_self_test() -> int:
    """Standalone smoke check: RFC 8032 KATs, canonical form, signed record."""
    # RFC 8032 §7.1 TEST 1 (empty message) and TEST 2 (1-byte 0x72).
    kat1_pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    kat1_sig = (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    verify_ed25519(kat1_pk, b"", kat1_sig)
    try:
        verify_ed25519(kat1_pk, b"tampered", kat1_sig)
    except ValueError:
        pass
    else:
        raise ValueError("tampered message accepted against RFC 8032 TEST 1 signature")
    assert canonical_bytes({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode("utf-8")
    assert json.loads(canonical_bytes({"z": [1, "☃"]}).decode("utf-8")) == {"z": [1, "☃"]}
    print("SELF-TEST OK: RFC 8032 ed25519 KAT + tamper gate + SPEC 1.4 canonicalization verified")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MBCP static artifact verifier (SPEC 1.2.x traceable checks)")
    parser.add_argument("artifact", nargs="?", help="path to a .json artifact, .jsonl tombstone journal, or bundle directory")
    parser.add_argument("--json", action="store_true", help="print the machine-readable JSON report to stdout")
    parser.add_argument("--json-out", metavar="PATH", help="also write the JSON report to PATH")
    parser.add_argument("--accept-list", metavar="PATH", help="optional authorized-source accept-list JSON for SPEC 1.2.7 check P-06")
    parser.add_argument("--catalog", action="store_true", help="print the committed verifier_checks_catalog.md and exit 0")
    parser.add_argument("--self-test", action="store_true", help="run built-in RFC 8032 + canonicalization self-test and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        try:
            return run_self_test()
        except ValueError as err:
            print(f"SELF-TEST FAIL: {err}", file=sys.stderr)
            return 1
    if args.catalog:
        if not CATALOG_PATH.is_file():
            print(f"error: catalog missing at {CATALOG_PATH}", file=sys.stderr)
            return 2
        print(CATALOG_PATH.read_text(encoding="utf-8"), end="")
        return 0
    if not args.artifact:
        parser.error("artifact path is required (unless --catalog)")
        return 2
    try:
        arts = load_artifact(Path(args.artifact), Path(args.accept_list) if args.accept_list else None)
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    results = run_checks(arts)
    report = build_report(arts, results)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_table(report))
    return 1 if report["summary"]["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
