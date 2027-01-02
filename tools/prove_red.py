#!/usr/bin/env python3
"""prove_red.py — one-command proof that this repo's own checks go red.

Every pinned rule in this repo is only worth as much as the suite's
ability to FAIL when the rule is broken. This tool makes that
failure mode public and rerunnable: for each case it applies one exact,
reviewed source mutation to the working tree, runs the smallest test
command that is supposed to catch it, and asserts the command exits
non-zero (RED). A mutation that leaves the command green is reported
STAYED GREEN and fails the whole run — a mutation the suite cannot see
is a pin gap, and hiding it would make this tool a decoration.

The output is self-reported and bound to the stated commit: it shows
that at <commit>, these N mutations each turn a named check red. It
does not re-verify anything about the outside world or about any
deployment; the protection surface itself is the suite plus the
registry Evidence Pack.

Environment/dependency notes:

- ``--run`` always uses the stdlib loader (identical pattern to
  ``tools/run_tests.py``'s non-pytest branch). On a machine with pytest
  installed the normal suite runs via pytest while these per-case
  commands still use the stdlib loader — none of the case-target test
  files use pytest-specific features, by house convention.
- The per-case honesty ("this command is green without the mutation")
  is not re-checked here per run; it holds because every case spec
  points into ``tests/test_*.py``, which the normal suite collects in
  full — a constant-fail spec could not survive the normal suite being
  green. Keep new case specs inside ``tests/``.

Safety contract (refuses to run otherwise):

- the working tree must be clean (``git status --porcelain`` empty)
  before the first case, and is re-checked after the last one;
- each mutation is an exact text replacement that must match its target
  exactly once; after patching, the old text must be gone and the new
  text present (a replacement that missed is an error, never a silent
  no-op "mutation");
- restore happens in a ``finally`` per case and only ever names that
  case's own files (never a blanket tree restore, so unrelated edits
  elsewhere can not be swept away);
- bytecode isolation: every subprocess runs with
  ``PYTHONDONTWRITEBYTECODE=1`` and the ``__pycache__`` entries of each
  patched file are purged before and after patching (and after
  restore). A stale bytecode cache whose (mtime, size) header
  coincidentally matches the mutated source — two same-size mutations
  of one file inside the same clock second, as seen on CI runners
  2026-12-19 — must never let the interpreter execute pre-mutation
  bytecode and mask a mutation as STAYED GREEN;
- every command runs with the repository root as cwd; pure stdlib.

Usage:
    python3 tools/prove_red.py              # run every case
    python3 tools/prove_red.py --only SUB   # run cases whose name contains SUB
    python3 tools/prove_red.py --list       # print the case table

Internal (used as the per-case "command that must fail"):
    python3 tools/prove_red.py --run tests/test_x.py::test_a [...]

``--run`` executes named zero-argument test functions with the same
module-loading rules as tools/run_tests.py's stdlib fallback. Exit 0 =
all passed, 1 = at least one raised, 2 = harness error (missing test,
import failure) — a 2 is reported as ERROR, not RED, so a deleted pin
can never masquerade as a caught mutation.

Receipt (last line): prove-red v1 commit=<HEAD sha> cases=N red=N stayed_green=0
Exit 0 if and only if every case went RED.
"""

import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SELF = Path(__file__).resolve()

# ---------------------------------------------------------------- cases
# Each case: (name, patches, command specs).
# - patches: list of (repo-relative path, exact old text, exact new text).
#   Every old text must occur exactly once in its file.
# - specs: test targets "tests/test_x.py::test_name" run via --run; the
#   command must exit non-zero for the case to count as RED.
# - post: optional argv run after patching (must exit 0) — used where the
#   honest form of the mutation includes regenerating a derived file.
# - also_restore: extra tracked files the post step rewrites; restored
#   together with the patched files in the case's finally.

CASES = [
    {
        "name": "consent-secret-exportable-flip",
        # _check_secret_exportable: secret + exportable must be rejected.
        "patches": [
            (
                "mbcp/bundle.py",
                '        and consent.get("exportable") is True\n',
                '        and consent.get("exportable") is False\n',
            )
        ],
        "specs": [
            "tests/test_sensitivity_invariant.py::test_make_record_rejects_secret_exportable",
            "tests/test_sensitivity_invariant.py::test_build_bundle_rejects_secret_exportable_record",
        ],
    },
    {
        "name": "merge-dedupe-tiebreak-reversed",
        # Mixed-mode dedupe resolves by record digest via max(); min()
        # silently picks the other winner.
        "patches": [
            (
                "mbcp/bundle.py",
                "        winners.append(max(group, key=lambda rk: canonical_sha256(rk[0])))\n",
                "        winners.append(min(group, key=lambda rk: canonical_sha256(rk[0])))\n",
            )
        ],
        "specs": [
            "tests/test_merge_modes.py::test_sc_merge_01_mixed_first_and_last_resolves_by_record_digest",
            "tests/test_merge_modes.py::test_sc_merge_01_attack_stale_aaa_bundle_cannot_win_by_name",
        ],
    },
    {
        "name": "parse-gate-float-branch-disabled",
        # _reject_hostile_values: non-finite floats must be rejected typed.
        "patches": [
            (
                "mbcp/bundle.py",
                "    if isinstance(value, float):\n"
                "        if not math.isfinite(value):\n",
                "    if isinstance(value, float):\n"
                "        if False and not math.isfinite(value):\n",
            )
        ],
        "specs": [
            "tests/test_hotfix_m3.py::test_nan_float_rejected_typed_on_load",
        ],
    },
    {
        "name": "pack-digest-drops-source-root",
        # pack digest binds source_root + tombstone digests; dropping the
        # root makes two roots' packs collide (ack-attribution hole).
        "patches": [
            (
                "mbcp/propagation.py",
                "        pack_digest = canonical_sha256({\n"
                '            "source_root": source_root,\n'
                '            "tombstone_digests": digests,\n'
                "        })\n",
                "        pack_digest = canonical_sha256({\n"
                '            "tombstone_digests": digests,\n'
                "        })\n",
            )
        ],
        "specs": [
            "tests/test_propagation.py::test_same_tombstone_set_from_two_roots_is_different_packs",
        ],
    },
    {
        "name": "ed25519-malleability-scalar-check-off",
        # RFC 8032 5.1.7 step 1: S must decode into [0, L).
        "patches": [
            (
                "mbcp/_ed25519.py",
                "    if S >= _l:\n",
                "    if False and S >= _l:\n",
            )
        ],
        "specs": [
            "tests/test_ed25519.py::test_malleated_signature_scalars_are_rejected",
        ],
    },
    {
        "name": "ed25519-decode-small-order-check-off",
        # R3-b1 (SPEC 1.2.6): _decode_point must reject [8]P == identity
        # (identity + all 7 non-identity small-order points) on both A and R.
        "patches": [
            (
                "mbcp/_ed25519.py",
                "    if _scalarmult(P, 8) == [0, 1]:\n",
                "    if False and _scalarmult(P, 8) == [0, 1]:\n",
            )
        ],
        "specs": [
            "tests/test_ed25519_hardening.py::test_decode_point_rejects_all_small_order_and_identity_encodings",
            "tests/test_ed25519_hardening.py::test_checkvalid_rejects_small_order_and_identity_pubkeys",
            "tests/test_ed25519_hardening.py::test_checkvalid_rejects_small_order_and_identity_r",
        ],
    },
    {
        "name": "ed25519-decode-noncanonical-y-check-off",
        # RFC 8032 5.1.3: y must be < q even when y mod q is on the curve.
        "patches": [
            (
                "mbcp/_ed25519.py",
                "    if y >= _q:\n",
                "    if False and y >= _q:\n",
            )
        ],
        "specs": [
            "tests/test_ed25519_hardening.py::test_decode_point_rejects_noncanonical_y_and_x_zero_sign",
            "tests/test_ed25519_hardening.py::test_checkvalid_rejects_noncanonical_and_offcurve_points_in_a_and_r",
        ],
    },
    {
        "name": "ed25519-decode-noncanonical-x-zero-sign-off",
        # RFC 8032 5.1.3: x == 0 with sign bit 1 has no canonical encoding.
        # NOTE: removing this check is behaviour-neutral (x == 0 implies
        # y = +-1, both small-order, so the small-order branch still
        # rejects); the surviving pin is the canonical-branch diagnostic
        # string, which is why only that test is listed here.
        "patches": [
            (
                "mbcp/_ed25519.py",
                "    if x == 0 and sign == 1:\n",
                "    if False and x == 0 and sign == 1:\n",
            )
        ],
        "specs": [
            "tests/test_ed25519_hardening.py::test_decode_point_rejects_noncanonical_y_and_x_zero_sign",
        ],
    },
    {
        "name": "ed25519-cofactored-equation-reverted-to-cofactorless",
        # RFC 8032 5.1.7 / R3-b1 route (i): dropping the cofactor 8 leaves
        # order-8L points diverging from the cofactored group equation.
        "patches": [
            (
                "mbcp/_ed25519.py",
                "    return _scalarmult(_B, 8 * S) == _edwards_add(\n"
                "        _scalarmult(R, 8), _scalarmult(A, 8 * h)\n"
                "    )\n",
                "    return _scalarmult(_B, S) == _edwards_add(R, _scalarmult(A, h))\n",
            )
        ],
        "specs": [
            "tests/test_ed25519_hardening.py::test_checkvalid_uses_cofactored_equation_on_order_8l_point",
        ],
    },
    {
        "name": "journal-first-write-order-inverted",
        # Tombstone durability: the journal append must land BEFORE the
        # manifest rewrite, or a crash can lose the deletion evidence.
        "patches": [
            (
                "mbcp/deletion.py",
                "        if not any(t == tombstone for t in journal_entries):\n"
                "            self._append_journal(tombstone)\n"
                "\n"
                "        # 2. durable evidence of WHAT is removed (the digests), so a retry\n",
                "        # 2. durable evidence of WHAT is removed (the digests), so a retry\n",
            ),
            (
                "mbcp/deletion.py",
                "            validate_bundle(manifest)\n"
                "            _atomic_write(path, canonical_bytes(manifest))\n"
                "\n"
                "        # 4. verify actual absence before claiming success.\n",
                "            validate_bundle(manifest)\n"
                "            _atomic_write(path, canonical_bytes(manifest))\n"
                "\n"
                "        if not any(t == tombstone for t in journal_entries):\n"
                "            self._append_journal(tombstone)\n"
                "\n"
                "        # 4. verify actual absence before claiming success.\n",
            ),
        ],
        "specs": [
            "tests/test_deletion_durability.py::test_journal_fsync_happens_before_manifest_rewrite",
            "tests/test_deletion_l1.py::test_tombstone_is_durable_before_manifest_rewrite",
        ],
    },
    {
        "name": "put-bundle-tombstone-boundary-removed",
        # Write boundary: any copy of a journal-tombstoned id is rejected
        # at ingest, id-level.
        "patches": [
            (
                "mbcp/deletion.py",
                '        for record in manifest["records"]:\n'
                '            if normalize_id(record["id"]) in tombstoned_ids:\n'
                "                raise TombstonedIdRejectedError(\n"
                '                    f"record id {record[\'id\']!r} is tombstoned in the "\n'
                '                    "journal; refusing to ingest a copy of a deleted id "\n'
                '                    "(SPEC 1.2 write boundary, audit §6)"\n'
                "                )\n",
                "",
            )
        ],
        "specs": [
            "tests/test_deletion_l1.py::test_put_bundle_rejects_any_copy_of_tombstoned_id",
            "tests/test_roundc3.py::test_put_bundle_rejects_case_variant_of_tombstoned_id",
        ],
    },
    {
        "name": "receipt-chain-tail-reversed",
        # _latest_receipt: the chain tail is the NEWEST verifying
        # candidate (pool[-1] after sort), never the oldest.
        "patches": [
            (
                "mbcp/deletion.py",
                "        return pool[-1]\n",
                "        return pool[0]\n",
            )
        ],
        "specs": [
            "tests/test_mbcp_mini_pins.py::test_latest_receipt_returns_newest_verifying_candidate",
            "tests/test_mbcp_mini_pins.py::test_latest_receipt_equal_issued_at_tiebreaks_to_greatest_id",
        ],
    },
    {
        "name": "evidence-removals-sort-reversed",
        # The durable removal-evidence file lists removals in canonical
        # sorted order — byte-level, not set-equal.
        "patches": [
            (
                "mbcp/deletion.py",
                '        data["removals"].sort(\n'
                '            key=lambda e: (e["bundle_id"], e["record_id"], e["digest"])\n'
                "        )\n",
                '        data["removals"].sort(\n'
                '            key=lambda e: (e["bundle_id"], e["record_id"], e["digest"]),\n'
                "            reverse=True,\n"
                "        )\n",
            )
        ],
        "specs": [
            "tests/test_mbcp_mini_pins.py::test_evidence_removals_written_in_canonical_sorted_order",
        ],
    },
    {
        "name": "core-tier-api-surface-widened",
        # The core tier's import surface is exactly the SPEC 3a four;
        # smuggling a harness name in must break the sandbox run.
        "patches": [
            (
                "tools/run_scenarios.py",
                'CORE_API = ("load", "import_bundle", "canonical_bytes", "canonical_sha256")\n',
                'CORE_API = ("load", "import_bundle", "canonical_bytes", "canonical_sha256", "L1DeletionService")\n',
            )
        ],
        "specs": [
            "tests/test_starter_kit.py::test_sc_kit_10_core_tier_runs_in_sandbox_without_harness_surface",
        ],
    },
    {
        "name": "unknown-op-tier-fail-open",
        # An op the runner does not know is a typed contract error
        # (fail-closed), never silently assigned to a tier.
        "patches": [
            (
                "tools/run_scenarios.py",
                "    want = OP_TIER.get(op)\n",
                '    want = OP_TIER.get(op, "core")\n',
            )
        ],
        "specs": [
            "tests/test_starter_kit.py::test_sc_kit_15_missing_or_mismatched_level_rejected",
        ],
    },
    {
        "name": "vector-meta-check-disabled",
        # Round C: every curated conformance vector must carry the
        # declared metadata block; a runner that skips the meta check
        # lets an undeclared vector into the suite (must be RED).
        "patches": [
            (
                "tools/run_scenarios.py",
                "    if require_meta:\n"
                "        _check_vector_meta(path, scenario)\n",
                "    if False:\n"
                "        _check_vector_meta(path, scenario)\n",
            )
        ],
        "specs": [
            "tests/test_vector_meta.py::test_runner_fails_loud_without_meta",
            "tests/test_vector_meta.py::test_all_vectors_carry_complete_meta",
        ],
    },
    {
        "name": "scenario-level-defaults-to-core",
        # Every scenario must DECLARE its level; a missing level is a
        # contract error, not a default.
        "patches": [
            (
                "tools/run_scenarios.py",
                '    level = scenario.get("level")\n',
                '    level = scenario.get("level", "core")\n',
            )
        ],
        "specs": [
            "tests/test_starter_kit.py::test_sc_kit_15_missing_or_mismatched_level_rejected",
        ],
    },
    {
        "name": "baseline-stale-declaration-branch-removed",
        # A baseline entry whose scenario now passes is a stale
        # declaration and must fail the self-check.
        "patches": [
            (
                "starter_kit/run_selfcheck.py",
                "        elif sid in declared:\n"
                '            status = "stale-declaration"\n'
                "            baseline_problems.append(\n"
                '                f"baseline declares {sid!r} but the scenario passed "\n'
                '                "(stale baseline entry)"\n'
                "            )\n"
                "        else:\n",
                "        else:\n",
            )
        ],
        "specs": [
            "tests/test_starter_kit.py::test_sc_kit_24_baseline_stale_declaration_fails",
        ],
    },
    {
        "name": "baseline-unknown-id-check-removed",
        # A baseline entry naming a scenario id outside the suite must
        # fail the self-check.
        "patches": [
            (
                "starter_kit/run_selfcheck.py",
                "    for sid in declared:\n"
                "        if sid not in suite_ids:\n"
                "            baseline_problems.append(\n"
                '                f"baseline entry names unknown scenario id {sid!r}"\n'
                "            )\n",
                "",
            )
        ],
        "specs": [
            "tests/test_starter_kit.py::test_sc_kit_25_baseline_unknown_id_fails",
        ],
    },
    {
        "name": "badge-eligibility-ignores-declared-failures",
        # badge-eligible requires zero failures AND zero declared
        # known-failures.
        "patches": [
            (
                "starter_kit/run_selfcheck.py",
                "    eligible = ok and declared_failed == 0\n",
                "    eligible = ok\n",
            )
        ],
        "specs": [
            "tests/test_starter_kit.py::test_sc_kit_22_baseline_declared_failures_green_not_badge_eligible",
        ],
    },
    {
        "name": "snapshot-drift-check-count-only",
        # Snapshot verification recomputes per-file digests; a count-only
        # comparison lets content drift through.
        "patches": [
            (
                "starter_kit/run_selfcheck.py",
                "    if files != recorded:\n"
                "        raise ContractError(\n"
                '            "scenario snapshot drift: starter_kit/scenarios/ does not match "\n'
                '            "KIT_MANIFEST.json (recompute with build_manifest.py or restore "\n'
                '            "the pinned snapshot)"\n'
                "        )\n"
                "    if _combined_digest(files) != snapshot.get(\"combined_digest\"):\n"
                "        raise ContractError(\n"
                '            "scenario snapshot combined digest mismatch against "\n'
                '            "KIT_MANIFEST.json"\n'
                "        )\n",
                "    if len(files) != len(recorded):\n"
                "        raise ContractError(\n"
                '            "scenario snapshot drift: starter_kit/scenarios/ does not match "\n'
                '            "KIT_MANIFEST.json (recompute with build_manifest.py or restore "\n'
                '            "the pinned snapshot)"\n'
                "        )\n",
            )
        ],
        "specs": [
            "tests/test_starter_kit.py::test_sc_kit_32_snapshot_drift_rejected_fire_check",
        ],
    },
    {
        "name": "banned-word-needle-weakened",
        # The banned-word pin's needles are themselves pinned: a needle
        # typo'd to a form that matches nothing must trip the fire check.
        "patches": [
            (
                "tests/test_starter_kit_pins.py",
                '    "forgery" + "-proof",\n',
                '    "forgery" + "-prof",\n',
            )
        ],
        "specs": [
            "tests/test_starter_kit_pins.py::test_sc_kit_04_banned_word_pin_fires_on_injected_violation",
        ],
    },
    {
        "name": "manifest-spec-commit-anchored-to-head",
        # KIT_MANIFEST spec_commit is anchored to the last SPEC.md commit,
        # not HEAD. Honest form of the attack: change the anchor AND
        # regenerate the manifest with the mutated tool.
        # Caveat: at a HEAD whose tip IS the last SPEC.md-touching commit
        # the two anchors coincide and this case cannot bite; that state
        # is visible in the receipt's commit field.
        "patches": [
            (
                "starter_kit/build_manifest.py",
                '        ["git", "log", "-1", "--format=%H", "--", "SPEC.md"],\n',
                '        ["git", "rev-parse", "HEAD"],\n',
            )
        ],
        "post": [sys.executable, "starter_kit/build_manifest.py"],
        "also_restore": ["starter_kit/KIT_MANIFEST.json"],
        "specs": [
            "tests/test_starter_kit.py::test_sc_kit_30_manifest_cross_check_recomputed_from_tree",
        ],
    },
    {
        "name": "verifier-record-digest-check-disabled",
        # SPEC 1.6: a 1-byte body edit must fail C-03.
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                '        if actual != integ["digest"]:\n',
                '        if False and actual != integ["digest"]:\n',
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_06_k2_negative_fixtures_interface_consistency",
        ],
    },
    {
        "name": "verifier-canonical-ensure-ascii-true",
        # SPEC 1.4: raw UTF-8, never \uXXXX escapes.
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                '    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)\n',
                '    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)\n',
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_02_canonical_form_sorts_keys_raw_utf8_and_rejects_nonfinite",
        ],
    },
    {
        "name": "verifier-canonical-sort-keys-off",
        # SPEC 1.4: object keys sorted recursively.
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                '    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)\n',
                '    text = json.dumps(value, sort_keys=False, separators=(",", ":"), ensure_ascii=False)\n',
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_02_canonical_form_sorts_keys_raw_utf8_and_rejects_nonfinite",
        ],
    },
    {
        "name": "verifier-write-boundary-casefold-disabled",
        # SPEC 1.2 + A-37: store-journal tombstoned id comparison is case-insensitive.
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                '            if isinstance(rec, dict) and _is_str(rec.get("id")) and normalize_id(rec["id"]) in store_tomb_keys:\n',
                '            if isinstance(rec, dict) and _is_str(rec.get("id")) and rec["id"] in store_tomb_keys:\n',
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_06_k2_negative_fixtures_interface_consistency",
            "tests/test_reference_verifier.py::test_rv_08_write_boundary_casefold_and_store_survivor_rejected",
        ],
    },
    {
        "name": "verifier-tombstone-dedupe-union-dropped",
        # SPEC 1.2: derived_artifacts is the sorted union across all copies.
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                '        arts = sorted({art for copy_ in copies for art in copy_["derived_artifacts"]})\n',
                '        arts = []\n',
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_07_tombstone_dedupe_instant_tiebreak_and_union",
        ],
    },
    {
        "name": "verifier-tombstone-tiebreak-string-order",
        # SPEC 1.2: deleted_at compares as RFC3339 instants, never strings.
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                '            key=lambda t: (parse_rfc3339_instant(t["deleted_at"]), canonical_sha256(t)),\n',
                '            key=lambda t: (t["deleted_at"], canonical_sha256(t)),\n',
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_07_tombstone_dedupe_instant_tiebreak_and_union",
        ],
    },
    {
        "name": "verifier-receipt-tombstone-digest-pattern-unchecked",
        # deletion-receipt.v0: receipt.tombstone_digest hex64 pattern is the
        # DERIVED leg of R-02 (the preimage/mirror leg is A-49 OPEN skip).
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                '        if not _is_str(rcpt.get("tombstone_digest")) or not HEX64_RE.match(rcpt["tombstone_digest"]):\n',
                '        if False and (not _is_str(rcpt.get("tombstone_digest")) or not HEX64_RE.match(rcpt["tombstone_digest"])):\n',
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_09_receipt_tombstone_and_inventory_digest_gates",
        ],
    },
    {
        "name": "verifier-inventory-digest-unchecked",
        # SPEC 1.2.4: inventory_digest binds the sorted bundle_set.
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                '            elif inv.get("inventory_digest") != canonical_sha256(bs):\n',
                '            elif False and inv.get("inventory_digest") != canonical_sha256(bs):\n',
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_09_receipt_tombstone_and_inventory_digest_gates",
        ],
    },
    {
        "name": "verifier-pack-digest-drops-source-root",
        # SPEC 2 audit-7: pack_digest must bind source_root + sorted digests.
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                '        expected_pack_digest = canonical_sha256({\n'
                '            "source_root": pack.get("source_root"),\n'
                '            "tombstone_digests": sorted(digests) if isinstance(digests, list) else [],\n'
                '        })\n',
                '        expected_pack_digest = canonical_sha256({\n'
                '            "tombstone_digests": sorted(digests) if isinstance(digests, list) else [],\n'
                '        })\n',
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_11_propagation_pack_binds_source_root_and_ack",
        ],
    },
    {
        "name": "verifier-ed25519-scalar-check-off",
        # RFC 8032 5.1.7 step 1: S must be < L (malleability gate).
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                "    if scalar_s >= _L:\n",
                "    if False and scalar_s >= _L:\n",
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_03_ed25519_rfc8032_kat_and_malleability_rejected",
        ],
    },
    {
        "name": "verifier-consent-secret-exportable-allowed",
        # SPEC 1.3 + A-31: secret must not combine with exportable=true.
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                '            if prov.get("sensitivity") == "secret" and consent.get("exportable") is True:\n',
                '            if prov.get("sensitivity") == "secret" and consent.get("exportable") is False:\n',
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_06_k2_negative_fixtures_interface_consistency",
        ],
    },
    {
        "name": "verifier-supersession-broken-link-accepted",
        # SPEC 1.2.2: supersedes must point to a real matching receipt digest.
        "patches": [
            (
                "starter_kit/reference_verifier.py",
                "            if sup not in by_digest:\n",
                "            if False and sup not in by_digest:\n",
            )
        ],
        "specs": [
            "tests/test_reference_verifier.py::test_rv_10_receipt_supersession_chain_and_under_report",
        ],
    },
    {
        "name": "class-budget-counts-pre-merge-copies",
        # R3-b2 A-34 (SPEC 1.1): the class budget min is over merge
        # WINNERS only — counting every surviving (pre-merge) copy lets a
        # digest-failed copy or a merge loser declaring max_chars=1 clamp
        # the whole class budget and silently skip the real winner.
        "patches": [
            (
                "mbcp/bundle.py",
                "    winners = _resolve_duplicates(entries)\n"
                "\n"
                "    budgets = {}\n"
                "    for record, _ in winners:\n",
                "    winners = _resolve_duplicates(entries)\n"
                "\n"
                "    budgets = {}\n"
                "    for record, _ in entries:\n",
            )
        ],
        "specs": [
            "tests/test_load_budget.py::test_class_budget_counts_merge_winners_only_r3b2_a34",
        ],
    },
    {
        "name": "duplicate-bundle-id-evicts-lower-digest",
        # R3-b2 A-35 (SPEC 1.1): manifests sharing a bundle.id ALL load;
        # the content digest is only the ordering key. Keeping just the
        # greatest-digest manifest per id loses the other manifests'
        # records.
        "patches": [
            (
                "mbcp/bundle.py",
                '    manifests.sort(key=lambda m: (m["bundle"]["id"], canonical_sha256(m)))\n',
                '    manifests = sorted(manifests, key=lambda m: (m["bundle"]["id"], canonical_sha256(m)))\n'
                "    _by_id = {}\n"
                "    for _m in manifests:\n"
                '        _by_id[_m["bundle"]["id"]] = _m\n'
                '    manifests = [m for m in manifests if m is _by_id[m["bundle"]["id"]]]\n',
            )
        ],
        "specs": [
            "tests/test_load_determinism.py::test_all_duplicate_bundle_id_manifests_load_r3b2_a35",
        ],
    },
    {
        "name": "receipt-top-level-mirror-checks-removed",
        # R3-b2 A-49 (SPEC 1.2.6): the receipt's TOP-LEVEL target_id /
        # reason / derived_artifacts must EXACTLY mirror the embedded
        # tombstone. With all three checks gone, a re-signed top-level
        # field forgery (self-digest recomputed, service key, embedded
        # tombstone untouched) verifies ok — field-level forgery is
        # invisible. (The pack-side leg of A-49 — tombstone_digests must
        # arrive pre-sorted — is pinned by
        # pack-tombstone-digests-silent-sort-restored below, landed once
        # the R3-b2 maintainer ruling (a) reshaped the _reversed_pack
        # fixture to feed a pre-sorted digest list.)
        "patches": [
            (
                "mbcp/deletion.py",
                '        if body["target_id"] != body["tombstone"]["target_id"]:\n'
                '            problems.append("receipt target_id does not match the embedded tombstone")\n'
                '        if body["reason"] != body["tombstone"]["reason"]:\n'
                '            problems.append("receipt reason does not match the embedded tombstone")\n'
                '        if body["derived_artifacts"] != body["tombstone"]["derived_artifacts"]:\n'
                "            problems.append(\n"
                '                "receipt derived_artifacts do not match the embedded tombstone"\n'
                "            )\n",
                "",
            )
        ],
        "specs": [
            "tests/test_deletion_durability.py::test_verify_receipt_rejects_top_level_mirror_mismatch_r3b2_a49",
        ],
    },
    {
        "name": "pack-tombstone-digests-silent-sort-restored",
        # R3-b2 A-49 (SPEC 1.2.6): pack tombstone_digests must ARRIVE
        # pre-sorted — restoring the old verifier-side silent sort lets a
        # fully self-consistent pack with a mis-ordered digest list
        # (pack_digest still binds the sorted list, integrity redone,
        # re-signed with the source keypair) import cleanly, hiding
        # non-canonical producers.
        "patches": [
            (
                "mbcp/propagation.py",
                '    listed = body["tombstone_digests"]\n',
                '    listed = sorted(body["tombstone_digests"])\n',
            )
        ],
        "specs": [
            "tests/test_propagation.py::test_import_rejects_unsorted_tombstone_digests_r3b2_a49",
        ],
    },
    # ------------------------------------------------------------------
    # R3-b3 (SPEC 1.2.9 / 1.2.11 / 1.3.1 / 3.1)
    # ------------------------------------------------------------------
    {
        "name": "retention-hold-gate-removed",
        # SPEC 3.1 enforcement point 1: hold.active == true must refuse
        # deletion (a held record is never destroyed). Patch size: the
        # gate is one exact condition line in _enforce_retention_boundary.
        "patches": [
            (
                "mbcp/deletion.py",
                '        if isinstance(hold, dict) and hold.get("active") is True:\n',
                '        if False and isinstance(hold, dict) and hold.get("active") is True:\n',
            )
        ],
        "specs": [
            "tests/test_retention_window.py::test_delete_refused_under_active_hold_and_permanent_retention",
        ],
    },
    {
        "name": "actor-executor-uniqueness-removed",
        # SPEC 1.2.11: a present actors block MUST name exactly one
        # executor. >1 keeps the multi-executor reject but admits
        # executor-less blocks. Patch size: one condition line.
        "patches": [
            (
                "mbcp/bundle.py",
                "        if executors != 1:\n",
                "        if executors > 1:\n",
            )
        ],
        "specs": [
            "tests/test_actors_block.py::test_actors_must_contain_exactly_one_executor",
        ],
    },
    {
        "name": "retention-due-date-recompute-removed",
        # SPEC 3.1 verification face: due_date recomputed from
        # trigger + duration and matching must yield evidence_grade
        # "recomputed"; declared-only is "declared". Disabling the whole
        # recompute branch makes a matching schedule report "declared"
        # (declared 照過). Patch size: one guard line.
        "patches": [
            (
                "mbcp/bundle.py",
                "        if recomputed is not None:\n",
                "        if False and recomputed is not None:\n",
            )
        ],
        "specs": [
            "tests/test_retention_window.py::test_verify_recomputes_due_date_match_grade",
        ],
    },
    {
        "name": "journal-replay-void-mapping-removed",
        # SPEC 1.2.11 rollback rejection: a journal that fails monotonic
        # replay must mark the tombstone-set-dependent property void.
        # This is the PROPERTY-layer mapping (never a load-level reject):
        # without it a rollback silently disappears from the report.
        # Patch size: one elif condition line.
        "patches": [
            (
                "mbcp/deletion.py",
                '            elif not replay["ok"]:\n',
                '            elif False and not replay["ok"]:\n',
            )
        ],
        "specs": [
            "tests/test_journal_replay.py::test_property_report_rollback_marks_tombstone_properties_void",
        ],
    },
    {
        "name": "journal-pos-load-overreject",
        # Layer-discipline direction (b): a well-formed journal_pos is
        # ordinary data on the LOAD path (rollback rejection is a
        # property-level verdict, never a load-level rejection).
        # Over-rejecting journal_pos at load must turn red. Patch size:
        # a three-line insert after the block check.
        "patches": [
            (
                "mbcp/bundle.py",
                "    _check_erasure_class_block(tombstone, path)\n"
                "    return tombstone\n",
                "    _check_erasure_class_block(tombstone, path)\n"
                '    if tombstone.get("journal_pos") is not None:\n'
                '        raise LoadValidationError(f"{path}: journal_pos rejected at load")\n'
                "    return tombstone\n",
            )
        ],
        "specs": [
            "tests/test_journal_replay.py::test_load_accepts_journal_pos_carrying_data",
        ],
    },
    {
        "name": "rfc3339-fraction-pad-removed",
        # Cross-version RFC3339 helper: removing the 6-digit fraction pad
        # breaks 1-digit fractions on Python 3.10 (fromisoformat rejects
        # them) and feeds an unpadded string to fromisoformat on 3.11+.
        "patches": [
            (
                "mbcp/_schema.py",
                '    if not isinstance(value, str) or not _DATE_TIME_RE.match(value):\n        raise ValueError(f"not an RFC3339 date-time: {value!r}")\n    if "." not in value:\n        return datetime.fromisoformat(value.replace("Z", "+00:00"))\n    head, rest = value.split(".", 1)\n    tz = "+00:00" if rest.endswith("Z") else rest[-6:]\n    frac = rest[:-1] if rest.endswith("Z") else rest[:-6]\n    if len(frac) < 6:\n        frac = frac.ljust(6, "0")\n        return datetime.fromisoformat(f"{head}.{frac}{tz}")\n    base = datetime.fromisoformat(f"{head}{tz}")\n    micros = (int(frac) * 1_000_000) // (10 ** len(frac))\n    return base + timedelta(microseconds=micros)\n',
                '    return datetime.fromisoformat(value.replace("Z", "+00:00"))\n',
            )
        ],
        "specs": [
            "tests/test_rfc3339_parse.py::test_pad_removed_mutation_goes_red_kat",
        ],
    },
    {
        "name": "retention-apply-checkpoint-skip-fix",
        # SPEC 3.1 point 2 apply leg: checkpoint must apply _apply_retention_window
        # before overdue evaluation, not pass the unfixed window through.
        "patches": [
            (
                "mbcp/deletion.py",
                "                    fixed_window, _ = _apply_retention_window(\n"
                "                        window, base_time=base_time\n"
                "                    )\n",
                "                    fixed_window, _ = dict(window), canonical_sha256(window)\n",
            )
        ],
        "specs": [
            "tests/test_retention_apply.py::test_checkpoint_overdue_uses_newly_applied_confirmation_due",
            "tests/test_retention_apply.py::test_checkpoint_apply_fixes_due_and_binds_delete_receipt_digest",
        ],
    },
    {
        "name": "retention-apply-fixed-once-due-rewritten",
        # Fixed-on-apply: an already-applied due_date must not be recomputed
        # and overwritten by a later base_time.
        "patches": [
            (
                "mbcp/bundle.py",
                '    if fixed.get("deadline_type") == "relative_offset" and fixed.get("due_date") is None:\n',
                '    if fixed.get("deadline_type") == "relative_offset":\n',
            )
        ],
        "specs": [
            "tests/test_retention_apply.py::test_fixed_once_is_never_rewritten_by_later_base_time",
        ],
    },
    {
        "name": "g1-doc-expectation-tampered",
        # Registry v0.2 piece 1: the G1 doc-consistency check is itself a
        # silent-failure position — if the onboarding doc's declared
        # selfcheck expectation drifts, failures pass as documented truth.
        # Tampering the expectation MUST go red.
        "patches": [
            (
                "docs/G1_ONBOARDING.md",
                "**如實預期：呢個 command 會 exit 1**",
                "**如實預期：呢個 command 會 exit 0**",
            )
        ],
        "specs": [
            "tests/test_g1_doc_consistency.py::test_g1_selfcheck_expectation_matches_reality",
        ],
    },
    {
        "name": "docs-number-guard-fail-open",
        # The docs-number guard check_docs() is a gate over every
        # published suite count; making it return early turns every
        # count drift into a silent pass. Self-test MUST go red.
        "patches": [
            (
                "tests/test_docs_numbers_guard.py",
                "    total = unit + scenarios\n    errors = []\n",
                "    total = unit + scenarios\n    return []\n    errors = []\n",
            )
        ],
        "specs": [
            "tests/test_docs_numbers_guard.py::test_docs_numbers_guard_self_test_fires_on_doctored_copies",
        ],
    },
    {
        "name": "receipt-field-pair-check-off",
        # The per-case receipt line's field pair
        # (rule_removed=/case_must_go_red=) is the machine-readable
        # binding Zhao's grid consumes; dropping it silently breaks the
        # receipt contract while the run still says red. MUST go red.
        "patches": [
            (
                "tools/prove_red.py",
                'print(f"rule_removed={case[\'name\']} case_must_go_red={specs}")',
                "pass  # field pair disabled",
            )
        ],
        "specs": [
            "tests/test_prove_red.py::test_sc_pr_01_clean_tree_full_run_all_red_receipt_matches_case_table",
        ],
    },
    {
        "name": "coverage-gate-fail-open",
        # The requirement-coverage gate (Registry v0.2 piece 1) must be
        # fail-closed: an errors>0 run exiting 0 would let every future
        # S/S+ coverage hole pass silently. MUST go red.
        "patches": [
            (
                "tools/check_coverage.py",
                "    return (1 if errors else 0), errors\n\n\ndef main",
                "    return 0, errors\n\n\ndef main",
            )
        ],
        "specs": [
            "tests/test_coverage_gate.py::test_gate_fails_on_unknown_check_id",
            "tests/test_coverage_gate.py::test_gate_fails_on_unchecked_s_requirement",
        ],
    },
]


# ------------------------------------------------------------ run mode


def _run_specs(specs):
    """Execute zero-argument test functions; 0 pass / 1 fail / 2 harness."""
    sys.path.insert(0, str(REPO_ROOT))
    sys.path.insert(0, str(REPO_ROOT / "tests"))
    import importlib.util
    import inspect
    import traceback

    modules = {}
    failed = 0
    for spec in specs:
        file_part, _, name = spec.partition("::")
        if not name:
            print(f"harness error: spec {spec!r} is not file::test_name")
            return 2
        path = REPO_ROOT / file_part
        if not path.is_file():
            print(f"harness error: test file not found: {file_part}")
            return 2
        if file_part not in modules:
            mod_spec = importlib.util.spec_from_file_location(path.stem, path)
            module = importlib.util.module_from_spec(mod_spec)
            # register before exec (same rationale as tools/run_tests.py)
            sys.modules[mod_spec.name] = module
            try:
                mod_spec.loader.exec_module(module)
            except Exception:  # noqa: BLE001
                print(f"harness error: importing {file_part} raised:")
                traceback.print_exc()
                return 2
            modules[file_part] = module
        fn = getattr(modules[file_part], name, None)
        if not callable(fn):
            print(f"harness error: {spec} names no callable test")
            return 2
        if len(inspect.signature(fn).parameters) != 0:
            # a parameterized spec would TypeError -> FAIL -> a fabricated
            # RED. The stdlib suite skips such tests, so it cannot hide
            # there; refuse it here instead (harness error, never RED).
            print(f"harness error: {spec} is not a zero-argument test")
            return 2
        try:
            fn()
            print(f"PASS {spec}")
        except Exception:  # noqa: BLE001
            failed += 1
            print(f"FAIL {spec}")
            traceback.print_exc()
    return 1 if failed else 0


# ---------------------------------------------------------- prove mode


def _probe_env():
    """Env for every probe subprocess: bytecode caching off.

    The interpreter must never satisfy a later import from a .pyc whose
    header happens to match the mutated source's (mtime, size) while its
    code predates the mutation (CI 2026-12-19: two same-size mutations of
    one file inside the same clock second produced exactly that).
    """
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _purge_pycache(files):
    """Delete __pycache__ entries for the given (source) paths."""
    for path in files:
        target = REPO_ROOT / path
        cache = target.parent / "__pycache__"
        if not cache.is_dir():
            continue
        for pyc in cache.glob(target.stem + ".*.pyc"):
            try:
                pyc.unlink()
            except OSError:
                pass


def _git(*args):
    return subprocess.run(
        ["git", *args], cwd=REPO_ROOT, capture_output=True, text=True
    )


def _porcelain():
    out = _git("status", "--porcelain")
    if out.returncode != 0:
        raise SystemExit(f"error: git status failed: {out.stderr.strip()}")
    return out.stdout


def _apply_patch(path, old, new):
    target = REPO_ROOT / path
    _purge_pycache([path])
    text = target.read_text(encoding="utf-8")
    count = text.count(old)
    if count != 1:
        raise RuntimeError(
            f"anchor for {path} matched {count} times (expected exactly 1); "
            "the source moved — re-anchor this case before trusting it"
        )
    patched = text.replace(old, new, 1)
    if old in patched or new not in patched:
        raise RuntimeError(f"patch verification failed for {path}")
    target.write_text(patched, encoding="utf-8")
    _purge_pycache([path])


def _restore(files):
    out = _git("restore", "--", *files)
    if out.returncode != 0:
        print(
            f"FATAL: git restore of {files} failed: {out.stderr.strip()}\n"
            "the working tree may still hold a mutation — inspect it now",
            file=sys.stderr,
        )
        raise SystemExit(3)
    _purge_pycache(files)


def _run_case(case):
    """Returns 'red' | 'stayed_green' | 'error'."""
    files = [p for p, _old, _new in case["patches"]]
    restore = files + [f for f in case.get("also_restore", []) if f not in files]
    try:
        for path, old, new in case["patches"]:
            _apply_patch(path, old, new)
        post = case.get("post")
        if post is not None:
            proc = subprocess.run(
                post,
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                env=_probe_env(),
            )
            if proc.returncode != 0:
                print(
                    f"  post step failed ({proc.returncode}): "
                    + (proc.stderr or proc.stdout).strip()[-500:]
                )
                return "error"
        cmd = [sys.executable, str(SELF), "--run", *case["specs"]]
        proc = subprocess.run(
            cmd,
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            env=_probe_env(),
        )
        if proc.returncode == 0:
            print("  command stayed green; output tail:")
            for line in (proc.stdout + proc.stderr).splitlines()[-15:]:
                print(f"    {line}")
            return "stayed_green"
        if proc.returncode == 1:
            return "red"
        print(
            f"  harness error (exit {proc.returncode}) — not a caught "
            "mutation; output tail:"
        )
        for line in (proc.stdout + proc.stderr).splitlines()[-15:]:
            print(f"    {line}")
        return "error"
    except RuntimeError as err:
        print(f"  {err}")
        return "error"
    finally:
        _restore(restore)


def _head_sha():
    out = _git("rev-parse", "HEAD")
    return out.stdout.strip()


def prove(only=None):
    if _porcelain().strip():
        print(
            "error: working tree is not clean (git status --porcelain is "
            "non-empty).\nprove_red mutates tracked source files in place "
            "and restores them per case; it refuses to run on a dirty tree "
            "so a restore can never be confused with your own edits.",
            file=sys.stderr,
        )
        return 2

    cases = [
        c for c in CASES if only is None or only in c["name"]
    ]
    if not cases:
        print(f"error: no case matches --only {only!r}", file=sys.stderr)
        return 2

    _purge_pycache(
        sorted({p for c in cases for p, _o, _n in c["patches"]})
    )

    red = stayed = errors = 0
    for case in cases:
        status = _run_case(case)
        if status == "red":
            red += 1
            print(f"RED {case['name']}")
        elif status == "stayed_green":
            stayed += 1
            print(f"STAYED GREEN {case['name']}")
        else:
            errors += 1
            print(f"ERROR {case['name']}")
        # Declared field pair surfaced in the per-case receipt line
        # (on-list promise, 2027-01-02, Re: Use-case catalogue working
        # draft 2 — Zhao's grid consumes the rule->case binding; one
        # exact rule removed per case, and the case id(s) that MUST go
        # red when it is removed). Zero behavior change: the rule->case
        # binding is exactly the CASES table, now explicit in output.
        specs = ",".join(case.get("specs", []))
        print(f"rule_removed={case['name']} case_must_go_red={specs}")

    dirty = _porcelain().strip()
    if dirty:
        print(
            "FATAL: working tree is dirty after the run — a restore did "
            f"not land:\n{dirty}",
            file=sys.stderr,
        )
        return 3

    print(
        f"prove-red v1 commit={_head_sha()} cases={len(cases)} "
        f"red={red} stayed_green={stayed}"
    )
    if errors:
        print(f"({errors} case(s) errored — not counted as red)", file=sys.stderr)
    return 0 if stayed == 0 and errors == 0 else 1


def _list_cases():
    for case in CASES:
        targets = ", ".join(case["specs"])
        print(f"{case['name']}")
        for path, _old, _new in case["patches"]:
            print(f"    patch  {path}")
        print(f"    caught-by  {targets}")
    print(f"{len(CASES)} cases")
    return 0


def main(argv):
    if argv and argv[0] == "--run":
        return _run_specs(argv[1:])
    if argv == ["--list"]:
        return _list_cases()
    only = None
    if argv:
        if len(argv) == 2 and argv[0] == "--only":
            only = argv[1]
        else:
            print(__doc__, file=sys.stderr)
            return 2
    return prove(only=only)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
