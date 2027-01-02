# Silent-failure register (Registry v0.2, piece 1 — P9)

Every position where a failure could pass silently — runner, oracle,
guard, verifier, core rule — must be listed here together with the
prove-red case that pins it ("a suite can only fail a build that can
fail", PCP #121; Lucas's reverse audit of fail-open classes is the
taxonomic origin). Machine-checked: `tools/check_coverage.py` verifies
that every `PR:` case exists and that **every prove-red case is cited by
some position** — a red case outside the register is drift, and so is a
position without one.

Status values: **pinned** = the red case exists in tools/prove_red.py
CASES and is enforced by the suite; **documented-gap** = position
identified but not yet pinnable in-repo (must be honest, and the gate
accepts the value explicitly — it cannot be used to smuggle a missing
case past the uncited-case check).

| SF | Position (failure mode if rule removed) | Layer | Red case | Status |
|---|---|---|---|---|
| SF-001 | SPEC 1.2.11: a present actors block MUST name exactly one | core (mbcp/) | PR:actor-executor-uniqueness-removed | pinned |
| SF-002 | R3-b2 A-34 (SPEC 1.1): the class budget min is over merge | core (mbcp/) | PR:class-budget-counts-pre-merge-copies | pinned |
| SF-003 | _check_secret_exportable: secret + exportable must be rejected. | core (mbcp/) | PR:consent-secret-exportable-flip | pinned |
| SF-004 | R3-b2 A-35 (SPEC 1.1): manifests sharing a bundle.id ALL load; | core (mbcp/) | PR:duplicate-bundle-id-evicts-lower-digest | pinned |
| SF-005 | RFC 8032 5.1.7 / R3-b1 route (i): dropping the cofactor 8 leaves | core (mbcp/) | PR:ed25519-cofactored-equation-reverted-to-cofactorless | pinned |
| SF-006 | RFC 8032 5.1.3: x == 0 with sign bit 1 has no canonical encoding. | core (mbcp/) | PR:ed25519-decode-noncanonical-x-zero-sign-off | pinned |
| SF-007 | RFC 8032 5.1.3: y must be < q even when y mod q is on the curve. | core (mbcp/) | PR:ed25519-decode-noncanonical-y-check-off | pinned |
| SF-008 | R3-b1 (SPEC 1.2.6): _decode_point must reject [8]P == identity | core (mbcp/) | PR:ed25519-decode-small-order-check-off | pinned |
| SF-009 | RFC 8032 5.1.7 step 1: S must decode into [0, L). | core (mbcp/) | PR:ed25519-malleability-scalar-check-off | pinned |
| SF-010 | The durable removal-evidence file lists removals in canonical | core (mbcp/) | PR:evidence-removals-sort-reversed | pinned |
| SF-011 | Tombstone durability: the journal append must land BEFORE the | core (mbcp/) | PR:journal-first-write-order-inverted | pinned |
| SF-012 | Layer-discipline direction (b): a well-formed journal_pos is | core (mbcp/) | PR:journal-pos-load-overreject | pinned |
| SF-013 | SPEC 1.2.11 rollback rejection: a journal that fails monotonic | core (mbcp/) | PR:journal-replay-void-mapping-removed | pinned |
| SF-014 | Mixed-mode dedupe resolves by record digest via max(); min() | core (mbcp/) | PR:merge-dedupe-tiebreak-reversed | pinned |
| SF-015 | pack digest binds source_root + tombstone digests; dropping the | core (mbcp/) | PR:pack-digest-drops-source-root | pinned |
| SF-016 | R3-b2 A-49 (SPEC 1.2.6): pack tombstone_digests must ARRIVE | core (mbcp/) | PR:pack-tombstone-digests-silent-sort-restored | pinned |
| SF-017 | _reject_hostile_values: non-finite floats must be rejected typed. | core (mbcp/) | PR:parse-gate-float-branch-disabled | pinned |
| SF-018 | Write boundary: any copy of a journal-tombstoned id is rejected | core (mbcp/) | PR:put-bundle-tombstone-boundary-removed | pinned |
| SF-019 | _latest_receipt: the chain tail is the NEWEST verifying | core (mbcp/) | PR:receipt-chain-tail-reversed | pinned |
| SF-020 | R3-b2 A-49 (SPEC 1.2.6): the receipt's TOP-LEVEL target_id / | core (mbcp/) | PR:receipt-top-level-mirror-checks-removed | pinned |
| SF-021 | SPEC 3.1 point 2 apply leg: checkpoint must apply _apply_retention_window | core (mbcp/) | PR:retention-apply-checkpoint-skip-fix | pinned |
| SF-022 | Fixed-on-apply: an already-applied due_date must not be recomputed | core (mbcp/) | PR:retention-apply-fixed-once-due-rewritten | pinned |
| SF-023 | SPEC 3.1 verification face: due_date recomputed from | core (mbcp/) | PR:retention-due-date-recompute-removed | pinned |
| SF-024 | SPEC 3.1 enforcement point 1: hold.active == true must refuse | core (mbcp/) | PR:retention-hold-gate-removed | pinned |
| SF-025 | Cross-version RFC3339 helper: removing the 6-digit fraction pad | core (mbcp/) | PR:rfc3339-fraction-pad-removed | pinned |
| SF-026 | The core tier's import surface is exactly the SPEC 3a four; | runner (run_scenarios) | PR:core-tier-api-surface-widened | pinned |
| SF-027 | Every scenario must DECLARE its level; a missing level is a | runner (run_scenarios) | PR:scenario-level-defaults-to-core | pinned |
| SF-028 | An op the runner does not know is a typed contract error | runner (run_scenarios) | PR:unknown-op-tier-fail-open | pinned |
| SF-029 | Round C: every curated conformance vector must carry the | runner (run_scenarios) | PR:vector-meta-check-disabled | pinned |
| SF-030 | badge-eligible requires zero failures AND zero declared | verifier (starter_kit) | PR:badge-eligibility-ignores-declared-failures | pinned |
| SF-031 | A baseline entry whose scenario now passes is a stale | verifier (starter_kit) | PR:baseline-stale-declaration-branch-removed | pinned |
| SF-032 | A baseline entry naming a scenario id outside the suite must | verifier (starter_kit) | PR:baseline-unknown-id-check-removed | pinned |
| SF-033 | KIT_MANIFEST spec_commit is anchored to the last SPEC.md commit, | verifier (starter_kit) | PR:manifest-spec-commit-anchored-to-head | pinned |
| SF-034 | Snapshot verification recomputes per-file digests; a count-only | verifier (starter_kit) | PR:snapshot-drift-check-count-only | pinned |
| SF-035 | SPEC 1.4: raw UTF-8, never \uXXXX escapes. | verifier (starter_kit) | PR:verifier-canonical-ensure-ascii-true | pinned |
| SF-036 | SPEC 1.4: object keys sorted recursively. | verifier (starter_kit) | PR:verifier-canonical-sort-keys-off | pinned |
| SF-037 | SPEC 1.3 + A-31: secret must not combine with exportable=true. | verifier (starter_kit) | PR:verifier-consent-secret-exportable-allowed | pinned |
| SF-038 | RFC 8032 5.1.7 step 1: S must be < L (malleability gate). | verifier (starter_kit) | PR:verifier-ed25519-scalar-check-off | pinned |
| SF-039 | SPEC 1.2.4: inventory_digest binds the sorted bundle_set. | verifier (starter_kit) | PR:verifier-inventory-digest-unchecked | pinned |
| SF-040 | SPEC 2 audit-7: pack_digest must bind source_root + sorted digests. | verifier (starter_kit) | PR:verifier-pack-digest-drops-source-root | pinned |
| SF-041 | deletion-receipt.v0: receipt.tombstone_digest hex64 pattern is the | verifier (starter_kit) | PR:verifier-receipt-tombstone-digest-pattern-unchecked | pinned |
| SF-042 | SPEC 1.6: a 1-byte body edit must fail C-03. | verifier (starter_kit) | PR:verifier-record-digest-check-disabled | pinned |
| SF-043 | SPEC 1.2.2: supersedes must point to a real matching receipt digest. | verifier (starter_kit) | PR:verifier-supersession-broken-link-accepted | pinned |
| SF-044 | SPEC 1.2: derived_artifacts is the sorted union across all copies. | verifier (starter_kit) | PR:verifier-tombstone-dedupe-union-dropped | pinned |
| SF-045 | SPEC 1.2: deleted_at compares as RFC3339 instants, never strings. | verifier (starter_kit) | PR:verifier-tombstone-tiebreak-string-order | pinned |
| SF-046 | SPEC 1.2 + A-37: store-journal tombstoned id comparison is case-insensitive. | verifier (starter_kit) | PR:verifier-write-boundary-casefold-disabled | pinned |
| SF-047 | The requirement-coverage gate (Registry v0.2 piece 1) must be | tools/gate | PR:coverage-gate-fail-open | pinned |
| SF-048 | The per-case receipt line's field pair | tools/gate | PR:receipt-field-pair-check-off | pinned |
| SF-049 | The banned-word pin's needles are themselves pinned: a needle | guard/test harness | PR:banned-word-needle-weakened | pinned |
| SF-050 | The docs-number guard check_docs() is a gate over every | guard/test harness | PR:docs-number-guard-fail-open | pinned |
| SF-051 | Registry v0.2 piece 1: the G1 doc-consistency check is itself a | docs contract | PR:g1-doc-expectation-tampered | pinned |

## Provenance

- Generated from `tools/prove_red.py` CASES (machine-derived positions,
  2027-01-02, Registry v0.2 piece 1). New positions are added with their
  red case in the same round; the coverage gate enforces bidirectional
  completeness (no uncited red case, no case-less position).
