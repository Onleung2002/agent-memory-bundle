"""Bundle build/validate + deterministic cross-bundle load_policy adjudication."""

import calendar
import copy
import hashlib
import math
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from . import _schema
from ._schema import parse_rfc3339
from .canonical import canonical_bytes, canonical_sha256, normalize_id, utc_now

MBCP_VERSION = "0.1"

PRIORITY_ORDER = {"critical": 0, "standard": 1, "opportunistic": 2}
_MERGE_MODES = {"append_first_wins", "append_last_wins", "error_on_conflict"}
_BUDGET_MODES = {"truncate_last", "skip", "error"}
_LIFECYCLES = {"active", "archived", "deleted"}
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")

# ---------------------------------------------------------------------------
# SPEC 1.2.9 / 1.2.11 vocabularies (R3-b3 runtime enforcement). The schemas
# carry the same enums; these sets drive the load-path (tolerant-reader)
# checks and the cross-field rules the schemas explicitly delegate to
# runtime ("Cross-field enforcement is runtime scope (R3-b3)").
# ---------------------------------------------------------------------------
ERASURE_CLASSES = {
    "logical_tombstone",
    "access_withdrawal",
    "cryptographic_erasure",
    "media_destruction",
}
# Per-class required erasure_preconditions fields (SPEC 1.2.9). A declared
# class whose block is missing a required field is internally inconsistent
# and is rejected typed — the §1.2.10 downgrade applies to UNVERIFIED
# (but well-formed) preconditions, never to contradictory declarations.
ERASURE_PRECONDITION_FIELDS = {
    "logical_tombstone": (),
    "access_withdrawal": ("key_material_retained",),
    "cryptographic_erasure": (
        "dek_destruction",
        "dek_random_and_independent_of_root_key",
        "surviving_plaintext_copies",
    ),
    "media_destruction": (
        "method",
        "technique",
        "tool",
        "verification_method",
        "validated_by",
        "sanitization_record_ref",
    ),
}
_ERASURE_PRECONDITION_KNOWN = frozenset(
    field
    for fields in ERASURE_PRECONDITION_FIELDS.values()
    for field in fields
)
_SURVIVING_PLAINTEXT_COPIES = {"none", "backups_only", "grantee_hands", "unknown"}
_MEDIA_METHODS = {"clear", "purge", "destroy"}
ACTOR_ROLES = {"requester", "authorizer", "executor", "witness"}
ACTOR_BASES = {
    "consent_withdrawal",
    "legal_obligation",
    "legal_claims",
    "not_necessary",
    "illegality",
    "child_data",
    "objection",
    "retention_expiry",
    "policy_evaluation",
    "correction",
}
# SPEC 1.2.11: subject-initiated bases (GDPR Art. 17(1)(a)/(c)/(f) flavour)
# require a requester or authorizer actor to be recorded.
SUBJECT_INITIATED_BASES = {"consent_withdrawal", "objection", "not_necessary"}
_REQUEST_REF_SOURCES = {
    "dsar",
    "controller_instruction",
    "policy_engine",
    "court_order",
    "regulator",
}
_WITNESS_REF_TYPES = {"rfc3161_tsa", "registry_record", "public_erasure_list"}

# SPEC 1.3.1 retention_window vocabularies.
RETENTION_TRIGGER_TYPES = {
    "record_created",
    "last_review",
    "last_modified",
    "bundle_issued",
    "external_date",
    "metadata_ref",
}
RETENTION_DURATION_UNITS = {"days", "weeks", "months", "years"}
RETENTION_DEADLINE_TYPES = {
    "absolute_date",
    "relative_offset",
    "event_driven",
    "statutory_external",
}
RETENTION_DISPOSITIONS = {
    "erase",
    "destroy",
    "review",
    "transfer",
    "retain_permanently",
    "retain_on_hold",
}
# Dispositions that expect a disposal action by the confirmation deadline;
# the retain_* dispositions expect retention, so they can never be "overdue".
_ACTION_DISPOSITIONS = {"erase", "destroy", "review", "transfer"}
# Trigger types whose `ref` field is the load-bearing pointer (a date or a
# metadata reference); the others derive the base time from the bundle.
_REF_REQUIRED_TRIGGERS = {"external_date", "metadata_ref"}
# Bundle-id grammar (adversarial audit §4, SPEC-level ruling): a bundle id
# is a safe filename component — no characters that _safe_id() would have
# to rewrite (which made distinct ids collide on one file), no "..".
BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# Record-id grammar (SPEC 1.5, v0.1 audit §12 tightening): same shape as
# the bundle-id grammar, max 128, ".." rejected. JUDGMENT CALL (worker,
# Round C1): the class additionally permits ':' because the shipped
# chatgpt importer's record ids are "chatgpt:<conversation-id>" and
# importers/ is outside this batch's change set — enforcing the literal
# SPEC class would break 25+ suite pins with no legal in-scope fix. CJK,
# spaces, slashes and every other non-ASCII/control character are
# rejected on both paths; the ':' residual is reported for a future
# importer id-scheme migration.
RECORD_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

_RECORD_SCHEMA = None
_MANIFEST_SCHEMA = None
_TOMBSTONE_SCHEMA = None


class BudgetExceeded(ValueError):
    """Raised when a priority class exceeds its max_chars budget
    and the record's on_budget_exceed policy is "error"."""


class MergeConflict(ValueError):
    """Raised when duplicate record ids collide and any copy declares
    merge = "error_on_conflict"."""


class LoadValidationError(ValueError):
    """Raised when load() input is structurally malformed (bad types,
    missing required fields, bogus digest format). Unknown EXTRA fields
    are not an error: they pass through and are retained (SPEC P3)."""


@dataclass
class LoadResult:
    """Deterministic load() result (v0.2 API amendment 1, SPEC §3a).

    Two named fields, both part of the cross-implementation contract
    (A-04): ``records`` and ``dropped_ids`` are the cross-implementation
    contract (verbatim records in deterministic order; sorted,
    deduplicated, NFC/ASCII-case-normalized ids dropped for
    integrity/validity failure — digest mismatch, or a non-string body
    on the load path). Policy filtering (tombstones, authentic
    lifecycle="deleted" signals, budget skip, truncate_last with nothing
    left) is NOT reported here; see load() for the exact semantics.

    The third field, ``warnings`` (R3-b3, SPEC 3.1 enforcement point 3),
    is ADDITIVE with a default: the binary ``records``/``dropped_ids``
    contract is unchanged (§1.2.10). It carries human-readable,
    deterministic load-time warnings — currently retention_window
    overdue notices, populated only when the caller injects ``now``
    (no wall-clock reads in load(); a warning never adds or removes a
    record).
    """
    records: list = field(default_factory=list)
    dropped_ids: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


def _record_schema():
    global _RECORD_SCHEMA
    if _RECORD_SCHEMA is None:
        _RECORD_SCHEMA = _schema.load_schema("bundle-record.v0")
    return _RECORD_SCHEMA


def _manifest_schema():
    global _MANIFEST_SCHEMA
    if _MANIFEST_SCHEMA is None:
        _MANIFEST_SCHEMA = _schema.load_schema("manifest.v0")
    return _MANIFEST_SCHEMA


def _tombstone_schema():
    global _TOMBSTONE_SCHEMA
    if _TOMBSTONE_SCHEMA is None:
        _TOMBSTONE_SCHEMA = _schema.load_schema("tombstone.v0")
    return _TOMBSTONE_SCHEMA


def _reject_hostile_values(value, path="$", error_cls=None):
    """Reject hostile-but-parseable JSON values anywhere in ``value``.

    Adversarial audit §11: a conforming JSON document can carry lone
    surrogates (``"\\ud800"`` — legal per RFC 8259, NOT encodable UTF-8)
    and ``NaN``/``Infinity`` floats (accepted by ``json.loads``). Both
    crash ``canonical_bytes`` with UNTYPED errors (UnicodeEncodeError /
    ValueError) deep in the deletion path — after durable mutations, in
    the worst case permanently wedging the whole service root. Reject
    them here, at the boundary, as typed validation errors.

    ``error_cls`` defaults to :class:`LoadValidationError`; the build
    path passes ``_schema.ValidationError`` for equivalent strictness.
    """
    if error_cls is None:
        error_cls = LoadValidationError
    if isinstance(value, str):
        try:
            value.encode("utf-8", "strict")
        except UnicodeEncodeError as err:
            raise error_cls(
                f"{path}: string is not encodable UTF-8 (lone surrogate): {err}"
            ) from err
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise error_cls(
                f"{path}: non-finite number {value!r} is not canonical JSON"
            )
        return
    if isinstance(value, dict):
        for key, item in value.items():
            _reject_hostile_values(key, f"{path}.<key>", error_cls)
            _reject_hostile_values(item, f"{path}.{key}", error_cls)
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _reject_hostile_values(item, f"{path}[{index}]", error_cls)


def _check_bundle_id_grammar(bundle_id, error_cls=None):
    """Enforce the bundle-id grammar on both validation paths.

    The JSON Schema pattern pins ``^[A-Za-z0-9._-]{1,64}$``; ``..`` is
    rejected here (the minimal validator has no ``not`` keyword). The
    deletion service relies on this: ``_safe_id()`` must be injective
    over grammar-valid ids or two bundles would share one file.
    """
    if error_cls is None:
        error_cls = LoadValidationError
    if (
        not isinstance(bundle_id, str)
        or not BUNDLE_ID_RE.match(bundle_id)
        or ".." in bundle_id
    ):
        raise error_cls(
            f"$.bundle.id: bundle id must match ^[A-Za-z0-9._-]{{1,64}}$ "
            f"and must not contain '..', got {bundle_id!r}"
        )


def _check_record_id_grammar(record_id, path, error_cls=None):
    """Enforce the record-id grammar (SPEC 1.5, audit §12) on both paths.

    Same rule as the bundle-id grammar with a 128-char bound; ``..`` is
    rejected here (the minimal validator has no ``not`` keyword). The
    character class mirrors the schemas' record-id pattern (which see —
    it additionally permits ':' for the shipped importers' prefixed ids,
    a documented Round C1 judgment call).
    """
    if error_cls is None:
        error_cls = LoadValidationError
    if (
        not isinstance(record_id, str)
        or not RECORD_ID_RE.match(record_id)
        or ".." in record_id
    ):
        raise error_cls(
            f"{path}.id: record id must match ^[A-Za-z0-9._:-]{{1,128}}$ "
            f"and must not contain '..', got {record_id!r}"
        )


def check_sensitivity_invariant(record):
    """Machine-checkable invariant (BACKLOG M2 #6, Isaac ruling 2026-11-06).

    ``provenance.sensitivity == "secret"`` combined with
    ``consent.exportable is True`` is REJECTED on the build path: a secret
    record must never be marked exportable. Deterministic — pure function of
    the record, raises ValueError naming the violated rule. Records with no
    sensitivity field (or any non-secret value) pass. This is the mbcp-layer
    single source of truth; importers/_common.py delegates here.
    """
    provenance = record.get("provenance")
    consent = record.get("consent")
    if (
        isinstance(provenance, dict)
        and provenance.get("sensitivity") == "secret"
        and isinstance(consent, dict)
        and consent.get("exportable") is True
    ):
        raise ValueError(
            "invariant violation: provenance.sensitivity='secret' must not be "
            "combined with consent.exportable=true (Isaac ruling 2026-11-06, "
            "BACKLOG M2 #6)"
        )
    return record


def validate_record(record):
    _schema.validate(record, _record_schema())
    _reject_hostile_values(record, "$", _schema.ValidationError)
    _check_record_id_grammar(record["id"], "$", _schema.ValidationError)
    return check_sensitivity_invariant(record)


def validate_tombstone(tombstone):
    _schema.validate(tombstone, _tombstone_schema())
    _reject_hostile_values(tombstone, "$", _schema.ValidationError)
    _check_deleted_at_rfc3339(tombstone["deleted_at"], "$.tombstones[].deleted_at")
    # R3-b3 (SPEC 1.2.9/1.2.11): schema shapes + the runtime cross-field
    # rules (per-class preconditions, executor uniqueness, ...).
    _check_erasure_class_block(tombstone, "$.tombstones[]", _schema.ValidationError)
    return tombstone


def validate_bundle(manifest):
    _schema.validate(manifest, _manifest_schema())
    _reject_hostile_values(manifest, "$", _schema.ValidationError)
    _check_bundle_id_grammar(manifest["bundle"]["id"], _schema.ValidationError)
    for i, record in enumerate(manifest["records"]):
        _check_record_id_grammar(
            record["id"], f"$.records[{i}]", _schema.ValidationError
        )
    _validate_manifest_retention(manifest, _schema.ValidationError)
    return manifest


def _validate_manifest_retention(manifest, error_cls):
    """Manifest-level retention_window + automated-policy enforcement
    (SPEC 1.3.1 / 1.2.11), shared by the build path here and the load
    path in check_manifest_on_load.

    - the window's structural + internal-consistency checks;
    - every tombstone's runtime block checks (actors, erasure class) —
      the manifest schema validates their shapes via $ref, the cross-
      field rules are runtime scope;
    - automated policy execution (any tombstone actor with the
      ``policy_evaluation`` basis) MUST cite the obligation:
      ``retention_window.obligation_ref`` is required.
    """
    window = manifest.get("retention_window")
    if window is not None:
        _check_retention_window(window, "$.retention_window", error_cls)
    for i, tombstone in enumerate(manifest.get("tombstones", [])):
        _check_erasure_class_block(
            tombstone, f"$.tombstones[{i}]", error_cls
        )
    if _has_policy_evaluation_actor(manifest.get("tombstones", [])):
        obligation = (window or {}).get("obligation_ref")
        if not _nonempty_str(obligation):
            raise error_cls(
                "$.retention_window: automated policy execution "
                "(actor basis 'policy_evaluation') requires "
                "retention_window.obligation_ref citing the schedule/"
                "obligation basis (SPEC 1.2.11 / 1.3.1)"
            )


def make_record(
    record_id,
    kind,
    body,
    owner,
    *,
    source="synthetic",
    created=None,
    lifecycle="active",
    retention=None,
    exportable=True,
    sensitivity=None,
    priority="standard",
    max_chars=4096,
    on_budget_exceed="skip",
    merge="append_first_wins",
):
    """Build a conforming record dict. Integrity digest is the SHA-256 of
    the canonical body.

    ``sensitivity`` (optional) is recorded in ``provenance.sensitivity``;
    the sensitivity invariant is enforced here on the build path:
    ``sensitivity="secret"`` with ``exportable=True`` raises ValueError.
    """
    consent = {"exportable": exportable}
    if retention is not None:
        consent["retention"] = retention
    provenance = {"source": source}
    if sensitivity is not None:
        provenance["sensitivity"] = sensitivity
    record = {
        "id": record_id,
        "kind": kind,
        "body": body,
        "scope": {"owner": owner},
        "time": {"created": created or utc_now()},
        "lifecycle": lifecycle,
        "provenance": provenance,
        "consent": consent,
        "integrity": {
            "algo": "sha256",
            "digest": hashlib.sha256(canonical_bytes(body)).hexdigest(),
        },
        "mbcp": {
            "load_policy": {
                "priority": priority,
                "max_chars": max_chars,
                "on_budget_exceed": on_budget_exceed,
                "merge": merge,
            }
        },
    }
    return check_sensitivity_invariant(validate_record(record))


def make_tombstone(
    target_id,
    reason,
    *,
    deleted_at=None,
    derived_artifacts=(),
    erasure_class=None,
    erasure_preconditions=None,
    actors=None,
    change_reason=None,
    journal_pos=None,
    witness_refs=None,
):
    """Build a conforming tombstone dict.

    The optional SPEC 1.2.9 / 1.2.11 blocks are additive: absent stays
    fully backward-compatible; present values are runtime-checked
    (per-class preconditions, exactly-one executor, ...). ``erasure_class``
    is the EXECUTING ROOT's declaration channel — clients must not assert
    a class on the operator's behalf, and the verify path only adopts a
    class bound inside a root-signed artifact.
    """
    tombstone = {
        "target_id": target_id,
        "deleted_at": deleted_at or utc_now(),
        "reason": reason,
        "derived_artifacts": list(derived_artifacts),
    }
    for key, value in (
        ("erasure_class", erasure_class),
        ("erasure_preconditions", erasure_preconditions),
        ("actors", actors),
        ("change_reason", change_reason),
        ("journal_pos", journal_pos),
        ("witness_refs", witness_refs),
    ):
        if value is not None:
            tombstone[key] = value
    return validate_tombstone(tombstone)


def build_bundle(bundle_id, records=(), tombstones=(), *, mbcp_version=MBCP_VERSION):
    """Build and validate a manifest dict.

    Every record is checked against the build-path sensitivity invariant
    (BACKLOG M2 #6): a bundle containing a secret record marked exportable
    cannot be built. The load path (``load``/``check_record_on_load``) stays
    a tolerant reader for records already on disk (SPEC 1.5) and does NOT
    enforce this invariant.
    """
    records = list(records)
    for record in records:
        check_sensitivity_invariant(record)
    manifest = {
        "bundle": {"id": bundle_id},
        "mbcp_version": mbcp_version,
        "records": records,
        "tombstones": list(tombstones),
    }
    return validate_bundle(manifest)


# ---------------------------------------------------------------------------
# load-time structural validation (SPEC 1.5)
#
# Tolerant by design: unknown EXTRA fields anywhere in a record pass through
# and are retained (unknown-field retention, SPEC P3). Malformed STRUCTURE
# (missing required fields, wrong types, invalid enum values, bogus digest
# format) raises LoadValidationError — never a bare KeyError/TypeError.
# ---------------------------------------------------------------------------


def _err(path, msg):
    return LoadValidationError(f"{path}: {msg}")


def _check(cond, path, msg):
    if not cond:
        raise _err(path, msg)


def _check_str(obj, key, path, *, min_len=0, required=True):
    if key not in obj:
        _check(not required, path, f"missing required property {key!r}")
        return None
    value = obj[key]
    _check(isinstance(value, str), f"{path}.{key}", "expected string")
    _check(len(value) >= min_len, f"{path}.{key}", f"shorter than {min_len}")
    return value


def _check_dict(obj, key, path, *, required=True):
    if key not in obj:
        _check(not required, path, f"missing required property {key!r}")
        return None
    value = obj[key]
    _check(isinstance(value, dict), f"{path}.{key}", "expected object")
    return value


def _check_deleted_at_rfc3339(value, path):
    """A-15 (SPEC 1.2): ``deleted_at`` must parse as RFC3339 WITH timezone
    info — ``Z`` or a numeric ``±HH:MM`` offset. Naive timestamps (no
    offset) and unparseable strings are rejected. Shared by the build path
    (validate_tombstone) and the load path (check_tombstone_on_load).
    """
    try:
        parsed = parse_rfc3339(value)
    except (ValueError, AttributeError):
        raise _err(
            path,
            "deleted_at must be a parseable RFC3339 timestamp "
            "(e.g. '2026-06-01T00:00:00Z')",
        )
    if parsed.tzinfo is None:
        raise _err(
            path,
            "deleted_at must carry timezone info ('Z' or a numeric offset); "
            "naive timestamps are rejected",
        )
    return value


def _check_rfc3339_timestamp(value, path, error_cls=None):
    """RFC3339-with-timezone check shared by the retention_window fields
    (SPEC 1.3.1). Naive timestamps and unparseable strings are rejected
    typed, same discipline as A-15 ``deleted_at``."""
    if error_cls is None:
        error_cls = LoadValidationError
    try:
        parsed = parse_rfc3339(value)
    except (ValueError, AttributeError):
        raise error_cls(
            f"{path}: must be a parseable RFC3339 timestamp "
            "(e.g. '2026-06-01T00:00:00Z'), got {value!r}"
        )
    if parsed.tzinfo is None:
        raise error_cls(
            f"{path}: must carry timezone info ('Z' or a numeric offset); "
            "naive timestamps are rejected"
        )
    return value


def _check_erasure_class_block(obj, path, error_cls=None):
    """Runtime checks for the SPEC 1.2.9 / 1.2.11 optional blocks on a
    tombstone-shaped or receipt-body-shaped dict.

    The schemas already pin shapes, enums, patterns and
    ``additionalProperties: false`` on the build paths; this checker
    adds what the schemas explicitly delegate to runtime ("Cross-field
    enforcement is runtime scope (R3-b3)"):

    - ``erasure_class``: an invalid value is rejected typed (the enum
      check also runs on the load path, where the tolerant reader
      validates every schema-known optional field it encounters —
      absence stays fully backward-compatible).
    - per-class ``erasure_preconditions`` (SPEC 1.2.9): a declared class
      whose required precondition fields are missing from the block is
      internally inconsistent and is rejected typed; a precondition
      claim that contradicts the declared class (e.g.
      ``dek_destruction: false`` under ``cryptographic_erasure``) is
      likewise rejected. The §1.2.10 downgrade applies to WELL-FORMED
      preconditions that were never independently verified — it never
      launders a contradictory declaration. An orphan block (no
      ``erasure_class``) is schema-valid and is left untouched: with no
      declared class there is nothing to be inconsistent with.
    - ``actors`` (SPEC 1.2.11): a present block MUST name exactly one
      ``executor`` (zero or more than one is rejected typed); a
      subject-initiated basis (consent_withdrawal / objection /
      not_necessary) requires a ``requester`` or ``authorizer`` actor.
      The L2+ executor↔signing-key binding is context-dependent and is
      enforced where the signing key is known (receipt build/verify,
      pack intake) — not here.
    - ``journal_pos`` / ``witness_refs`` / ``change_reason``: shape and
      enum typed checks (load path included), so carrying them is never
      an error but malforming them is.
    """
    if error_cls is None:
        error_cls = LoadValidationError

    def bad(msg):
        raise error_cls(f"{path}: {msg}")

    cls = obj.get("erasure_class")
    if cls is not None and cls not in ERASURE_CLASSES:
        bad(f"erasure_class must be one of {sorted(ERASURE_CLASSES)}, got {cls!r}")
    pre = obj.get("erasure_preconditions")
    if pre is not None:
        if not isinstance(pre, dict):
            bad("erasure_preconditions must be an object")
        unknown = set(pre) - _ERASURE_PRECONDITION_KNOWN
        if unknown:
            bad(f"erasure_preconditions has unknown fields {sorted(unknown)}")
        if "key_material_retained" in pre and pre["key_material_retained"] is not True:
            bad("erasure_preconditions.key_material_retained must be true")
        for field_name in ("dek_destruction", "dek_random_and_independent_of_root_key"):
            if field_name in pre and not isinstance(pre[field_name], bool):
                bad(f"erasure_preconditions.{field_name} must be a boolean")
        if (
            "surviving_plaintext_copies" in pre
            and pre["surviving_plaintext_copies"] not in _SURVIVING_PLAINTEXT_COPIES
        ):
            bad(
                "erasure_preconditions.surviving_plaintext_copies must be one of "
                f"{sorted(_SURVIVING_PLAINTEXT_COPIES)}"
            )
        if "method" in pre and pre["method"] not in _MEDIA_METHODS:
            bad(f"erasure_preconditions.method must be one of {sorted(_MEDIA_METHODS)}")
        for field_name in (
            "technique",
            "tool",
            "verification_method",
            "validated_by",
            "sanitization_record_ref",
        ):
            if field_name in pre and not _nonempty_str(pre[field_name]):
                bad(f"erasure_preconditions.{field_name} must be a non-empty string")
    if cls is not None:
        required = ERASURE_PRECONDITION_FIELDS[cls]
        if required:
            if pre is None:
                bad(
                    f"erasure_class {cls!r} requires an erasure_preconditions "
                    f"block with {list(required)} (SPEC 1.2.9)"
                )
            missing = [field_name for field_name in required if field_name not in pre]
            if missing:
                bad(
                    f"erasure_class {cls!r} requires erasure_preconditions "
                    f"fields {missing} (SPEC 1.2.9)"
                )
            if cls == "cryptographic_erasure":
                if pre["dek_destruction"] is not True:
                    bad(
                        "erasure_class 'cryptographic_erasure' with "
                        "dek_destruction=false is internally inconsistent "
                        "(SPEC 1.2.9: at most access_withdrawal)"
                    )
                if pre["dek_random_and_independent_of_root_key"] is not True:
                    bad(
                        "erasure_class 'cryptographic_erasure' with "
                        "dek_random_and_independent_of_root_key=false is "
                        "internally inconsistent (SPEC 1.2.9)"
                    )
    actors = obj.get("actors")
    if actors is not None:
        if not isinstance(actors, list):
            bad("actors must be an array")
        executors = 0
        roles = set()
        bases = set()
        for index, actor in enumerate(actors):
            actor_path = f"{path}.actors[{index}]"
            _check_actor(actor, actor_path, error_cls)
            if actor["role"] == "executor":
                executors += 1
            roles.add(actor["role"])
            bases.add(actor["basis"])
        if executors != 1:
            bad(
                f"actors must contain exactly one executor, got {executors} "
                "(SPEC 1.2.11)"
            )
        change_reason = obj.get("change_reason")
        if isinstance(change_reason, dict):
            bases.add(change_reason.get("code"))
        if bases & SUBJECT_INITIATED_BASES and not (
            {"requester", "authorizer"} & roles
        ):
            bad(
                "a subject-initiated basis (consent_withdrawal / objection / "
                "not_necessary) requires a requester or authorizer actor "
                "(SPEC 1.2.11)"
            )
    else:
        change_reason = obj.get("change_reason")
        if (
            isinstance(change_reason, dict)
            and change_reason.get("code") in SUBJECT_INITIATED_BASES
        ):
            bad(
                f"change_reason.code {change_reason.get('code')!r} is "
                "subject-initiated but no actors block names a requester or "
                "authorizer (SPEC 1.2.11)"
            )
    change_reason = obj.get("change_reason")
    if change_reason is not None:
        if not isinstance(change_reason, dict):
            bad("change_reason must be an object")
        if change_reason.get("code") not in ACTOR_BASES:
            bad(
                f"change_reason.code must be one of {sorted(ACTOR_BASES)}, "
                f"got {change_reason.get('code')!r}"
            )
        if not isinstance(change_reason.get("text"), str):
            bad("change_reason.text must be a string")
    journal_pos = obj.get("journal_pos")
    if journal_pos is not None:
        if not isinstance(journal_pos, dict):
            bad("journal_pos must be an object")
        line = journal_pos.get("line")
        if not isinstance(line, int) or isinstance(line, bool) or line < 1:
            bad("journal_pos.line must be an integer >= 1")
        for field_name in ("prev_digest", "chain_digest"):
            value = journal_pos.get(field_name)
            if not isinstance(value, str) or _DIGEST_RE.match(value) is None:
                bad(f"journal_pos.{field_name} must be 64 lowercase hex chars")
    witness_refs = obj.get("witness_refs")
    if witness_refs is not None:
        if not isinstance(witness_refs, list):
            bad("witness_refs must be an array")
        for index, ref in enumerate(witness_refs):
            if not isinstance(ref, dict):
                bad(f"witness_refs[{index}] must be an object")
            if ref.get("type") not in _WITNESS_REF_TYPES:
                bad(
                    f"witness_refs[{index}].type must be one of "
                    f"{sorted(_WITNESS_REF_TYPES)}"
                )
            if not _nonempty_str(ref.get("ref")):
                bad(f"witness_refs[{index}].ref must be a non-empty string")
    return obj


def _nonempty_str(value):
    return isinstance(value, str) and len(value) >= 1


def _check_actor(actor, path, error_cls):
    """One actor entry (SPEC 1.2.11 shape); see _check_erasure_class_block."""

    def bad(msg):
        raise error_cls(f"{path}: {msg}")

    if not isinstance(actor, dict):
        bad("expected object")
    if actor.get("role") not in ACTOR_ROLES:
        bad(f"role must be one of {sorted(ACTOR_ROLES)}, got {actor.get('role')!r}")
    who = actor.get("who")
    if not isinstance(who, dict):
        bad("who must be an object")
    if not _nonempty_str(who.get("key_id")):
        bad("who.key_id must be a non-empty string")
    for field_name in ("did", "name"):
        if field_name in who and not _nonempty_str(who[field_name]):
            bad(f"who.{field_name} must be a non-empty string")
    on_behalf_of = actor.get("on_behalf_of")
    if on_behalf_of is not None:
        if not isinstance(on_behalf_of, dict):
            bad("on_behalf_of must be an object")
        if not _nonempty_str(on_behalf_of.get("key_id")):
            bad("on_behalf_of.key_id must be a non-empty string")
        if "did" in on_behalf_of and not _nonempty_str(on_behalf_of["did"]):
            bad("on_behalf_of.did must be a non-empty string")
    if actor.get("basis") not in ACTOR_BASES:
        bad(
            f"basis must be one of {sorted(ACTOR_BASES)}, "
            f"got {actor.get('basis')!r}"
        )
    request_ref = actor.get("request_ref")
    if request_ref is not None:
        if not isinstance(request_ref, dict):
            bad("request_ref must be an object")
        digest = request_ref.get("digest")
        if not isinstance(digest, str) or _DIGEST_RE.match(digest) is None:
            bad("request_ref.digest must be 64 lowercase hex chars")
        if not _nonempty_str(request_ref.get("artifact_ref")):
            bad("request_ref.artifact_ref must be a non-empty string")
        if request_ref.get("source") not in _REQUEST_REF_SOURCES:
            bad(
                f"request_ref.source must be one of "
                f"{sorted(_REQUEST_REF_SOURCES)}"
            )
    act_chain = actor.get("act_chain")
    if act_chain is not None:
        if not isinstance(act_chain, list):
            bad("act_chain must be an array")
        for index, nested in enumerate(act_chain):
            _check_actor(nested, f"{path}.act_chain[{index}]", error_cls)


def _has_policy_evaluation_actor(tombstones):
    """True when any tombstone in the list declares an actor with the
    automated-execution basis (SPEC 1.2.11): such a deletion must cite
    the §1.3.1 obligation via retention_window.obligation_ref."""
    for tombstone in tombstones:
        for actor in tombstone.get("actors") or []:
            if actor.get("basis") == "policy_evaluation":
                return True
    return False


def _check_retention_window(window, path="$.retention_window", error_cls=None):
    """Structural + internal-consistency checks for a manifest-level
    retention_window (SPEC 1.3.1), for the paths that do not run the
    schema (load) and for the cross-field rules the schema cannot
    express (both paths):

    - enums and field types (mirrors the schema; the load path has no
      schema to lean on);
    - duration internal consistency: ``none: true`` means NO RETENTION
      PERIOD and must not carry a number/unit; ``none: false`` requires
      a positive integer number and a unit;
    - trigger consistency: ``external_date`` / ``metadata_ref`` need a
      non-empty ``ref`` (the load-bearing pointer);
    - deadline_type consistency: ``absolute_date`` must carry the
      absolute date as ``due_date``; ``statutory_external`` must cite
      ``statutory_ref``. ``relative_offset`` computes its due_date from
      trigger + duration (see retention_due_date) and may legitimately
      be unfixed until first apply.
    """
    if error_cls is None:
        error_cls = LoadValidationError

    def bad(msg):
        raise error_cls(f"{path}: {msg}")

    if not isinstance(window, dict):
        bad("retention_window must be an object")
    for key in ("trigger", "duration", "deadline_type", "disposition"):
        if key not in window:
            bad(f"missing required property {key!r}")
    trigger = window["trigger"]
    if not isinstance(trigger, dict):
        bad("trigger must be an object")
    if trigger.get("type") not in RETENTION_TRIGGER_TYPES:
        bad(
            f"trigger.type must be one of {sorted(RETENTION_TRIGGER_TYPES)}, "
            f"got {trigger.get('type')!r}"
        )
    ref = trigger.get("ref")
    if "ref" in trigger and not _nonempty_str(ref):
        bad("trigger.ref must be a non-empty string")
    if trigger["type"] in _REF_REQUIRED_TRIGGERS and not _nonempty_str(ref):
        bad(
            f"trigger.type {trigger['type']!r} requires a non-empty "
            "trigger.ref (SPEC 1.3.1)"
        )
    duration = window["duration"]
    if not isinstance(duration, dict):
        bad("duration must be an object")
    for key in ("number", "unit", "none"):
        if key not in duration:
            bad(f"duration missing required property {key!r}")
    none = duration["none"]
    if not isinstance(none, bool):
        bad("duration.none must be a boolean")
    number = duration["number"]
    unit = duration["unit"]
    if none:
        if number is not None or unit is not None:
            bad(
                "duration.none=true means NO RETENTION PERIOD and must "
                "not carry a number/unit (SPEC 1.3.1 internal consistency)"
            )
    else:
        if not isinstance(number, int) or isinstance(number, bool) or number < 1:
            bad("duration.number must be an integer >= 1 when none=false")
        if unit not in RETENTION_DURATION_UNITS:
            bad(
                f"duration.unit must be one of "
                f"{sorted(RETENTION_DURATION_UNITS)} when none=false"
            )
    if window["deadline_type"] not in RETENTION_DEADLINE_TYPES:
        bad(
            f"deadline_type must be one of {sorted(RETENTION_DEADLINE_TYPES)}, "
            f"got {window['deadline_type']!r}"
        )
    if window["deadline_type"] == "absolute_date" and not _nonempty_str(
        window.get("due_date")
    ):
        bad(
            "deadline_type 'absolute_date' requires the absolute date as "
            "due_date (SPEC 1.3.1 internal consistency)"
        )
    statutory_ref = window.get("statutory_ref")
    if "statutory_ref" in window and not _nonempty_str(statutory_ref):
        bad("statutory_ref must be a non-empty string")
    if window["deadline_type"] == "statutory_external" and not _nonempty_str(
        statutory_ref
    ):
        bad(
            "deadline_type 'statutory_external' requires statutory_ref "
            "(SPEC 1.3.1 internal consistency)"
        )
    if window["disposition"] not in RETENTION_DISPOSITIONS:
        bad(
            f"disposition must be one of {sorted(RETENTION_DISPOSITIONS)}, "
            f"got {window['disposition']!r}"
        )
    obligation_ref = window.get("obligation_ref")
    if "obligation_ref" in window and not _nonempty_str(obligation_ref):
        bad("obligation_ref must be a non-empty string")
    hold = window.get("hold")
    if hold is not None:
        if not isinstance(hold, dict):
            bad("hold must be an object")
        if not isinstance(hold.get("active"), bool):
            bad("hold.active must be a boolean")
        if not _nonempty_str(hold.get("mandate")):
            bad("hold.mandate must be a non-empty string")
        lifted_by = hold.get("lifted_by")
        if lifted_by is not None and (
            not isinstance(lifted_by, str) or _DIGEST_RE.match(lifted_by) is None
        ):
            bad("hold.lifted_by must be 64 lowercase hex chars")
    confirmation_period = window.get("confirmation_period")
    if confirmation_period is not None:
        if not isinstance(confirmation_period, dict):
            bad("confirmation_period must be an object")
        period_number = confirmation_period.get("number")
        if (
            not isinstance(period_number, int)
            or isinstance(period_number, bool)
            or period_number < 1
        ):
            bad("confirmation_period.number must be an integer >= 1")
        if confirmation_period.get("unit") not in RETENTION_DURATION_UNITS:
            bad(
                f"confirmation_period.unit must be one of "
                f"{sorted(RETENTION_DURATION_UNITS)}"
            )
    for key in ("due_date", "confirmation_due_date", "overdue_since"):
        if window.get(key) is not None:
            _check_rfc3339_timestamp(window[key], f"{path}.{key}", error_cls)
    overdue_alerts = window.get("overdue_alerts")
    if overdue_alerts is not None:
        if not isinstance(overdue_alerts, list):
            bad("overdue_alerts must be an array")
        for index, alert in enumerate(overdue_alerts):
            _check_rfc3339_timestamp(alert, f"{path}.overdue_alerts[{index}]", error_cls)
    return window


def _parse_rfc3339(value):
    """Parse an RFC3339 timestamp to an aware datetime; ValueError typed."""
    if not isinstance(value, str):
        raise ValueError(f"expected an RFC3339 string, got {type(value).__name__}")
    dt = parse_rfc3339(value)
    if dt.tzinfo is None:
        raise ValueError("naive timestamp without timezone info")
    return dt


def _shift_months(dt, months):
    """Calendar month arithmetic with day clamping (deterministic):
    2026-01-31 + 1 month -> 2026-02-28; leap years clamp Feb 29 -> Feb 28."""
    total = dt.year * 12 + (dt.month - 1) + months
    year, month_index = divmod(total, 12)
    month = month_index + 1
    day = min(dt.day, calendar.monthrange(year, month)[1])
    return dt.replace(year=year, month=month, day=day)


def _retention_offset(dt, number, unit):
    if unit == "days":
        return dt + timedelta(days=number)
    if unit == "weeks":
        return dt + timedelta(weeks=number)
    if unit == "months":
        return _shift_months(dt, number)
    # years
    return _shift_months(dt, 12 * number)


def retention_due_date(window, *, base_time):
    """SPEC 1.3.1: compute ``due_date`` from ``trigger + duration``
    relative to ``base_time`` (an injected RFC3339 instant — no
    wall-clock reads anywhere in this module).

    Returns None when no relative due date is derivable: ``none: true``
    (NO RETENTION PERIOD) or a deadline_type other than
    ``relative_offset`` (absolute_date carries its due_date directly;
    event_driven / statutory_external resolve through external
    references). Computed values are emitted as whole-second UTC 'Z',
    the same convention as ``utc_now()``. Raises ValueError when
    ``base_time`` is unparseable — callers surface that typed.
    """
    duration = window["duration"]
    if duration.get("none") is True:
        return None
    number = duration.get("number")
    unit = duration.get("unit")
    if (
        not isinstance(number, int)
        or isinstance(number, bool)
        or number < 1
        or unit not in RETENTION_DURATION_UNITS
    ):
        return None
    base = _parse_rfc3339(base_time)
    result = _retention_offset(base, number, unit)
    return result.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def retention_overdue(window, now):
    """SPEC 3.1 enforcement points 3/4: is this schedule overdue?

    Overdue means: ``now`` is strictly past ``confirmation_due_date``,
    the disposition expects a disposal action (erase/destroy/review/
    transfer — the retain_* dispositions expect retention), and no hold
    is active (a held record is retained under obligation, not overdue).
    Returns ``(overdue, confirmation_due_date)``; a malformed/missing
    due date yields (False, None) — the validation gates reject
    malformed schedules typed long before this comparison matters.
    """
    if window.get("disposition") not in _ACTION_DISPOSITIONS:
        return False, None
    hold = window.get("hold")
    if isinstance(hold, dict) and hold.get("active") is True:
        return False, None
    due = window.get("confirmation_due_date")
    if not due:
        return False, None
    try:
        due_dt = _parse_rfc3339(due)
        now_dt = _parse_rfc3339(now)
    except ValueError:
        return False, None
    return now_dt > due_dt, due


def verify_retention_window(window, *, base_time=None, now=None):
    """SPEC 3.1 verification face for one retention_window schedule.

    - structural + internal-consistency problems (typed, as strings);
    - due_date recomputed from ``trigger + duration`` when the caller
      injects ``base_time`` for a ``relative_offset`` schedule: match ->
      ``evidence_grade = "recomputed"``; declared-only or mismatched ->
      ``"declared"`` (a mismatch is also a problem — verification is
      fail-closed, but the producer's declared value is never rewritten);
    - ``confirmation_due_date`` recomputed as due_date +
      confirmation_period and compared the same way;
    - overdue evaluation when ``now`` is injected (pure comparison;
      never mutates the schedule — mutation is the checkpoint's job).

    ``ok`` covers structural validity AND recomputation matches; the
    schedule itself is never modified here.
    """
    problems = []
    empty = {
        "ok": False,
        "problems": problems,
        "due_date": None,
        "recomputed_due_date": None,
        "due_date_match": None,
        "confirmation_due_date": None,
        "evidence_grade": None,
        "overdue": False,
        "overdue_since": None,
        "overdue_alerts": [],
    }
    try:
        _check_retention_window(window)
    except LoadValidationError as err:
        problems.append(str(err))
        return empty
    due = window.get("due_date")
    recomputed = None
    match = None
    grade = "declared"
    if window.get("deadline_type") == "relative_offset" and base_time is not None:
        try:
            recomputed = retention_due_date(window, base_time=base_time)
        except ValueError as err:
            problems.append(
                f"$.retention_window: cannot recompute due_date from "
                f"base_time: {err}"
            )
        if recomputed is not None:
            if due is None:
                grade = "recomputed"
                due = recomputed
                match = True
            elif due == recomputed:
                grade = "recomputed"
                match = True
            else:
                match = False
                problems.append(
                    f"$.retention_window.due_date: declared {due!r} does not "
                    f"match the value recomputed from trigger + duration "
                    f"({recomputed!r}) — evidence_grade stays 'declared' "
                    "(SPEC 3.1)"
                )
    confirmation_due = window.get("confirmation_due_date")
    if due is not None and window.get("confirmation_period") is not None:
        period = window["confirmation_period"]
        try:
            recomputed_conf = _retention_offset(
                _parse_rfc3339(due), period["number"], period["unit"]
            ).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, KeyError, TypeError) as err:
            recomputed_conf = None
            problems.append(
                f"$.retention_window.confirmation_due_date: cannot "
                f"recompute from due_date + confirmation_period: {err}"
            )
        if recomputed_conf is not None:
            if confirmation_due is None:
                confirmation_due = recomputed_conf
            elif confirmation_due != recomputed_conf:
                problems.append(
                    f"$.retention_window.confirmation_due_date: declared "
                    f"{confirmation_due!r} does not match the recomputed "
                    f"value ({recomputed_conf!r}) (SPEC 3.1)"
                )
    overdue = False
    if now is not None and confirmation_due is not None:
        probe = dict(window)
        probe["confirmation_due_date"] = confirmation_due
        overdue, _ = retention_overdue(probe, now)
    return {
        "ok": not problems,
        "problems": problems,
        "due_date": due,
        "recomputed_due_date": recomputed,
        "due_date_match": match,
        "confirmation_due_date": confirmation_due,
        "evidence_grade": grade,
        "overdue": overdue,
        "overdue_since": window.get("overdue_since") or (
            confirmation_due if overdue else None
        ),
        "overdue_alerts": list(window.get("overdue_alerts") or []),
    }


def apply_retention_window(window, *, base_time):
    """SPEC 3.1 point 2 / 1.3.1 fixed-on-apply face for one retention_window.

    Computes and applies an unfixed ``relative_offset`` ``due_date`` from
    ``base_time`` (an injected RFC3339 instant — never a wall-clock read)
    and fills a missing ``confirmation_due_date`` from the (fixed)
    ``due_date + confirmation_period``. Returns ``(fixed_copy,
    schedule_digest)`` where ``schedule_digest`` is ``canonical_sha256``
    of the fixed window — the value a receipt's ``schedule_digest`` pins.

    Once ``due_date`` is set it is FIXED: a later apply with a different
    ``base_time`` never rewrites an already-applied ``due_date`` (the
    schedule is fixed-on-apply), so re-applying is idempotent and the
    digest stays stable. The caller's dict is never mutated. Malformed
    windows raise ``LoadValidationError``; an unparseable ``base_time``
    on an unfixed relative schedule is surfaced typed as
    ``LoadValidationError`` as well.
    """
    fixed = copy.deepcopy(window)
    _check_retention_window(fixed)
    if fixed.get("deadline_type") == "relative_offset" and fixed.get("due_date") is None:
        try:
            due = retention_due_date(fixed, base_time=base_time)
        except ValueError as err:
            raise LoadValidationError(
                f"$.retention_window: cannot compute due_date from "
                f"base_time: {err}"
            ) from err
        if due is not None:
            fixed["due_date"] = due
    due = fixed.get("due_date")
    if due is not None and fixed.get("confirmation_period") is not None:
        if fixed.get("confirmation_due_date") is None:
            period = fixed["confirmation_period"]
            try:
                conf = _retention_offset(
                    _parse_rfc3339(due), period["number"], period["unit"]
                ).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            except (ValueError, KeyError, TypeError) as err:
                raise LoadValidationError(
                    f"$.retention_window.confirmation_due_date: cannot "
                    f"compute from due_date + confirmation_period: {err}"
                ) from err
            fixed["confirmation_due_date"] = conf
    _check_retention_window(fixed)
    return fixed, canonical_sha256(fixed)


def check_record_on_load(record, path="$.records[]"):
    """Structurally validate a record for load; raise LoadValidationError.

    Tolerant-reader scope (SPEC 1.5): this checks STRUCTURE only. It does
    NOT enforce the build-path sensitivity invariant (secret + exportable)
    — that invariant is enforced by make_record/validate_record/build_bundle
    and must not silently turn the load path into a validator; records that
    were already on disk keep loading.
    """
    _check(isinstance(record, dict), path, "expected object")
    _check_str(record, "id", path, min_len=1)
    # SPEC 1.5 (audit §12): record ids carry the id grammar on the load
    # path too (build path: validate_record/validate_bundle).
    _check_record_id_grammar(record["id"], path)
    _check_str(record, "kind", path, min_len=1)
    # A-07 (SPEC 1.6): a non-string body is NOT malformed structure on the
    # load path — the record is DROPPED silently later in load(), not
    # rejected. Only a MISSING body is a validation error here; the build
    # path (validate_record) still rejects non-string bodies outright.
    _check("body" in record, path, "missing required property 'body'")
    scope = _check_dict(record, "scope", path)
    _check_str(scope, "owner", f"{path}.scope", min_len=1)
    time_ = _check_dict(record, "time", path)
    _check_str(time_, "created", f"{path}.time", min_len=1)
    _check(
        record.get("lifecycle") in _LIFECYCLES,
        f"{path}.lifecycle",
        f"expected one of {sorted(_LIFECYCLES)}",
    )
    provenance = _check_dict(record, "provenance", path)
    _check_str(provenance, "source", f"{path}.provenance", min_len=1)
    consent = _check_dict(record, "consent", path)
    _check(
        isinstance(consent.get("exportable"), bool),
        f"{path}.consent.exportable",
        "expected boolean",
    )
    integrity = _check_dict(record, "integrity", path)
    _check(
        integrity.get("algo") == "sha256",
        f"{path}.integrity.algo",
        "expected 'sha256'",
    )
    digest = integrity.get("digest")
    _check(
        isinstance(digest, str) and _DIGEST_RE.match(digest) is not None,
        f"{path}.integrity.digest",
        "expected 64 lowercase hex chars",
    )
    mbcp = _check_dict(record, "mbcp", path)
    policy = _check_dict(mbcp, "load_policy", f"{path}.mbcp")
    _check(
        policy.get("priority") in PRIORITY_ORDER,
        f"{path}.mbcp.load_policy.priority",
        f"expected one of {sorted(PRIORITY_ORDER)}",
    )
    max_chars = policy.get("max_chars")
    # SPEC 1.5 (audit §8 tightening): max_chars is a floor of 1 on BOTH
    # paths — 0 would zero out the whole priority class (a hostile record
    # silently kills every critical memory in the class).
    _check(
        isinstance(max_chars, int) and not isinstance(max_chars, bool)
        and max_chars >= 1,
        f"{path}.mbcp.load_policy.max_chars",
        "expected integer >= 1",
    )
    _check(
        policy.get("on_budget_exceed") in _BUDGET_MODES,
        f"{path}.mbcp.load_policy.on_budget_exceed",
        f"expected one of {sorted(_BUDGET_MODES)}",
    )
    _check(
        policy.get("merge") in _MERGE_MODES,
        f"{path}.mbcp.load_policy.merge",
        f"expected one of {sorted(_MERGE_MODES)}",
    )
    return record


def check_tombstone_on_load(tombstone, path="$.tombstones[]"):
    _check(isinstance(tombstone, dict), path, "expected object")
    _check_str(tombstone, "target_id", path, min_len=1)
    _check_str(tombstone, "deleted_at", path, min_len=1)
    _check_deleted_at_rfc3339(tombstone["deleted_at"], f"{path}.deleted_at")
    _check_str(tombstone, "reason", path)
    artifacts = tombstone.get("derived_artifacts")
    _check(
        isinstance(artifacts, list)
        and all(isinstance(a, str) for a in artifacts),
        f"{path}.derived_artifacts",
        "expected array of strings",
    )
    # R3-b3 (SPEC 1.2.9/1.2.11): the optional blocks are schema-known, so
    # the tolerant reader validates any value they carry (bad enums /
    # shapes / cross-field inconsistencies are typed rejects) while their
    # ABSENCE stays fully backward-compatible — and VALID data (e.g. a
    # well-formed journal_pos) must never be refused at this layer.
    _check_erasure_class_block(tombstone, path)
    return tombstone


def check_manifest_on_load(manifest):
    _check(isinstance(manifest, dict), "$", "expected manifest object")
    # audit §11: hostile-but-parseable values (lone surrogates, NaN /
    # Infinity floats) are rejected HERE, as LoadValidationError, before
    # any canonical_bytes call — never an unwrapped UnicodeEncodeError /
    # ValueError from inside the loader or the deletion path.
    _reject_hostile_values(manifest)
    bundle = _check_dict(manifest, "bundle", "$")
    _check_str(bundle, "id", "$.bundle", min_len=1)
    # audit §4: the same bundle-id grammar as the build path / schema.
    _check_bundle_id_grammar(bundle["id"])
    records = manifest.get("records", [])
    _check(isinstance(records, list), "$.records", "expected array")
    tombstones = manifest.get("tombstones", [])
    _check(isinstance(tombstones, list), "$.tombstones", "expected array")
    for i, record in enumerate(records):
        check_record_on_load(record, f"$.records[{i}]")
    for i, tombstone in enumerate(tombstones):
        check_tombstone_on_load(tombstone, f"$.tombstones[{i}]")
    _validate_manifest_retention(manifest, LoadValidationError)
    return manifest


def _policy(record):
    return record["mbcp"]["load_policy"]


def _size_of(record):
    body = record["body"]
    if isinstance(body, str):
        return len(body)
    return len(canonical_bytes(body))


def _digest_ok(record):
    """Verify integrity.digest against the body (SPEC 1.6)."""
    digest = hashlib.sha256(canonical_bytes(record["body"])).hexdigest()
    return digest == record["integrity"]["digest"]


def _resolve_duplicates(entries):
    """Merge records sharing an id, deterministically.

    ``entries`` is a list of (record, sort_key) already in deterministic
    order. Returns a list of (record, sort_key) winners.

    Groups are keyed by the NFC-normalized id (SPEC 1.5, audit §12); the
    winning record keeps its verbatim id.

    Merge modes (SPEC 1.1): ``error_on_conflict`` anywhere in the group
    raises MergeConflict; if ALL copies declare ``append_last_wins`` the
    last copy wins. EVERY other group — uniform ``append_first_wins`` or
    mixed first/last, i.e. every case the old code resolved by bundle-id
    order first-wins — resolves by the duplicate tiebreak (SPEC 1.2,
    v0.1 audit §9 tightening): the winner is the copy with the GREATEST
    canonical SHA-256 of the record, fully order-independent. Declared
    modes (error / unanimous last) keep precedence over the tiebreak.
    """
    groups = {}
    order = []
    for record, key in entries:
        rid = normalize_id(record["id"])
        if rid not in groups:
            groups[rid] = []
            order.append(rid)
        groups[rid].append((record, key))

    winners = []
    for rid in order:
        group = groups[rid]
        if len(group) == 1:
            winners.append(group[0])
            continue
        modes = {_policy(r)["merge"] for r, _ in group}
        if "error_on_conflict" in modes:
            raise MergeConflict(
                f"record id {rid!r} appears in {len(group)} bundles "
                "with merge='error_on_conflict'"
            )
        if modes == {"append_last_wins"}:
            winners.append(group[-1])
            continue
        winners.append(max(group, key=lambda rk: canonical_sha256(rk[0])))
    return winners


def load(bundles, *, now=None):
    """Deterministic cross-bundle load.

    Same set of bundles + same consumer version -> byte-identical result
    (``LoadResult.records`` and ``LoadResult.dropped_ids``; ``warnings``
    likewise deterministic given the same injected ``now``):

    0. every manifest/record/tombstone is structurally validated
       (LoadValidationError on malformed input; unknown extra fields pass
       through and are retained)
    1. integrity digests are verified; records whose digest does not match
       their body are dropped (SPEC 1.6). Per the v0.2 dropped-ids
       amendment, dropped-ids are reported, not silently discarded: every
       record dropped for integrity/validity failure (digest mismatch, or
       a non-string body on the load path)
       has its normalized id listed in ``LoadResult.dropped_ids``
       (sorted, deduplicated, NFC/ASCII-case-normalized). A record id can
       legitimately appear on BOTH sides — a merge winner in ``records``
       and a digest-failed copy in ``dropped_ids`` — meaning "one copy of
       this id loaded, another was refused". Policy filtering is NOT
       reported: ids excluded by tombstones or by an authentic
       lifecycle="deleted" signal, records skipped by
       load_policy.on_budget_exceed="skip", and records dropped because
       truncate_last had no budget left are expected load_policy
       outcomes, not integrity failures, and never enter ``dropped_ids``.
       The dropped-ids channel is a report channel only: a dropped record
       stays dropped — no interception, quarantine, rebuild, or retry is
       provided.
    2. id-wide deletion pre-pass (SPEC 1.2): the ids targeted by ALL
       tombstones from ALL bundles PLUS the ids of records with
       lifecycle="deleted" that PASS their integrity digest check (audit
       §10: the id-wide signal requires an authentic copy) from ALL
       bundles are gathered BEFORE any record is emitted. A record
       carrying such an id is excluded entirely — even an active (or
       archived) copy of the same id in another bundle cannot load.
       lifecycle="deleted" is thus an id-wide deletion signal, treated
       exactly like a tombstone; lifecycle="archived" is unaffected
    3. manifests are ordered by (bundle id, canonical SHA-256 of the
       manifest) — duplicate bundle ids get a content-digest tiebreak, so
       the result never depends on input order (SPEC 1.4)
    4. duplicate ids merged: merge modes rule (error_on_conflict anywhere
       -> MergeConflict; unanimous append_last_wins -> last); every other
       group resolves by the duplicate tiebreak — greatest canonical
       SHA-256 of the record wins (SPEC 1.2, audit §9)
    5. ordered by priority (critical > standard > opportunistic), then the
       deterministic manifest position as stable tie-break
    6. max_chars is the CLASS budget: the effective budget of a priority
       class is the MINIMUM max_chars declared by any loaded record of
       that class, consumed cumulatively; over-budget records follow
       load_policy.on_budget_exceed. truncate_last re-digests the
       truncated body and marks integrity.truncated = true (SPEC 1.6).

    ``now`` (R3-b3, SPEC 3.1 enforcement point 3): optional injected RFC3339
    instant enabling the load-time retention warning channel. When given,
    every manifest carrying an overdue retention_window (now past
    confirmation_due_date with a disposal-expected disposition and no
    active hold) contributes one deterministic warning string to
    ``LoadResult.warnings``. Warnings NEVER change record inclusion —
    the binary contract is untouched. When None, no time-based checks run
    (no wall-clock reads in load()).

    Returns a LoadResult(records, dropped_ids, warnings); raises
    LoadValidationError / MergeConflict / BudgetExceeded as before.
    """
    manifests = [check_manifest_on_load(m) for m in bundles]
    # deterministic order, content-digest tiebreak for duplicate bundle ids
    manifests.sort(key=lambda m: (m["bundle"]["id"], canonical_sha256(m)))

    # SPEC 1.2 id-wide deletion pre-pass, applied BEFORE any record is
    # emitted. Two equivalent deletion signals, gathered across ALL input
    # manifests: explicit tombstones, and records whose lifecycle is
    # "deleted" (an id-wide deletion signal, not merely a per-record
    # filter). Every copy of a targeted id — active, archived, deleted —
    # in ANY bundle is excluded from the result, so a bundle holding an
    # active copy of an id deleted elsewhere can never resurrect it.
    #
    # Integrity premise (SPEC 1.2, v0.1 audit §10 tightening, Isaac ruling
    # 2026-11-08 — SUPERSEDES the earlier "signal survives digest-drop"
    # reading): only a lifecycle="deleted" copy that PASSES its integrity
    # digest check produces the id-wide signal. An unauthenticated
    # deleted-lifecycle copy produces NO signal and is dropped like any
    # digest-failed record — so a tampered "deleted" copy can neither
    # exclude a live id nor, through exclusion, hide its own forgery.
    # Both signal sets are NFC-normalized before comparison (SPEC 1.5).
    tombstoned = set()
    for manifest in manifests:
        for tombstone in manifest.get("tombstones", []):
            tombstoned.add(normalize_id(tombstone["target_id"]))
    deleted_ids = set()
    for manifest in manifests:
        for record in manifest.get("records", []):
            if record.get("lifecycle") == "deleted" and _digest_ok(record):
                deleted_ids.add(normalize_id(record["id"]))
    excluded = tombstoned | deleted_ids

    entries = []
    dropped = set()
    for manifest_index, manifest in enumerate(manifests):
        for index, record in enumerate(manifest.get("records", [])):
            if normalize_id(record["id"]) in excluded:
                continue
            # A-07 (SPEC 1.6): non-string body -> drop, no exception; the
            # id is reported in dropped_ids (v0.2 API amendment 1).
            if not isinstance(record["body"], str):
                dropped.add(normalize_id(record["id"]))
                continue
            if not _digest_ok(record):
                dropped.add(normalize_id(record["id"]))
                continue
            entries.append((record, (manifest_index, index)))

    winners = _resolve_duplicates(entries)

    budgets = {}
    for record, _ in winners:
        priority = _policy(record)["priority"]
        declared = _policy(record)["max_chars"]
        budgets[priority] = min(declared, budgets.get(priority, declared))

    keyed = [
        (PRIORITY_ORDER[_policy(record)["priority"]], key, record)
        for record, key in winners
    ]
    keyed.sort(key=lambda t: (t[0], t[1]))

    budget_used = defaultdict(int)
    loaded = []
    for _, _, record in keyed:
        policy = _policy(record)
        priority = policy["priority"]
        remaining = budgets[priority] - budget_used[priority]
        size = _size_of(record)
        if size <= remaining:
            loaded.append(record)
            budget_used[priority] += size
            continue
        mode = policy["on_budget_exceed"]
        if mode == "error":
            raise BudgetExceeded(
                f"record {record['id']!r} ({size} chars) exceeds remaining "
                f"budget {remaining} for class {priority!r}"
            )
        if mode == "skip":
            continue
        # truncate_last: keep the record with its body cut to the remaining
        # budget, re-digested and marked; if nothing remains (or the body
        # is not a string) the record drops out entirely.
        if remaining <= 0 or not isinstance(record["body"], str):
            continue
        truncated = copy.deepcopy(record)
        truncated["body"] = truncated["body"][:remaining]
        truncated["integrity"]["digest"] = hashlib.sha256(
            canonical_bytes(truncated["body"])
        ).hexdigest()
        truncated["integrity"]["truncated"] = True
        loaded.append(truncated)
        budget_used[priority] += remaining

    # SPEC 3.1 enforcement point 3: load-time retention warnings. The
    # manifests list is already in deterministic sorted order, so the
    # warning order is deterministic. A warning never adds or removes a
    # record — the binary records/dropped_ids contract is unchanged.
    warnings = []
    if now is not None:
        for manifest in manifests:
            window = manifest.get("retention_window")
            if not isinstance(window, dict):
                continue
            overdue, due = retention_overdue(window, now)
            if overdue:
                warnings.append(
                    f"bundle {manifest['bundle']['id']!r}: retention_window "
                    f"overdue (confirmation_due_date {due} is before now "
                    f"{now}; disposition "
                    f"{window.get('disposition')!r} expects action); "
                    "records are loaded unchanged (SPEC 3.1 load-time "
                    "warning)"
                )
    return LoadResult(records=loaded, dropped_ids=sorted(dropped), warnings=warnings)


def load_bytes(bundles):
    """Canonical bytes of the deterministic load result (records only —
    the canonical consumer contract; dropped_ids is a report channel and
    does not change what load_bytes has always serialized)."""
    return canonical_bytes(load(bundles).records)
