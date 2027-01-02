# Requirement register (Registry v0.2, piece 1 — P9)

Machine-checked by `tools/check_coverage.py` (wired into CI as the
requirement-coverage gate). Format and rule follow the PCP coverage
convention (conformance README, issue #121): a requirement marked **S**
or **S+** with no check fails the gate; a check citing an id that does
not exist fails the gate; every curated vector must be cited by some
row (no orphan vectors).

## Check-type taxonomy (PCP by verification cost, mapped to MBCP)

- **S** — single black-box vector check, load-path (no write).
- **S+** — write-path vector check (delete / import / propagation /
  checkpoint / retention-apply).
- **A** — in-repo-only check (unit pins, guards, verifier catalog,
  prove-red harness). Does **not** gate coverage — same boundary as
  PCP's A/M/R declaration-only types. MBCP v0.1 is fully offline and
  automated, so it has **no M or R rows**; if a SHOULD-grade
  human-factor clause ever enters the SPEC it must be declared here
  rather than silently omitted.

## Rows (clause anchors = vector `meta.for_check`, machine-derived)

| REQ | SPEC clause | Type | Checks |
|---|---|---|---|
| REQ-001 | §1.1 A-33 mixed merge modes | S | SC:MERGE-01 |
| REQ-002 | §1.1 A-34 class budget winners-only | S | SC:LOAD-13 |
| REQ-003 | §1.1 A-35 both-manifests | S | SC:LOAD-14 |
| REQ-004 | §1.1 A-35 duplicate tiebreak | S | SC:LOAD-02 |
| REQ-005 | §1.1 budget consumption order | S | SC:LOAD-04 |
| REQ-006 | §1.1 class budget | S | SC:LOAD-01 |
| REQ-007 | §1.1 dropped_ids determinism | S | SC:LOAD-11 |
| REQ-008 | §1.1 dropped_ids determinism (reversed) | S | SC:LOAD-12 |
| REQ-009 | §1.1 merge + reporting | S | SC:LOAD-08 |
| REQ-010 | §1.2 cross-bundle deletion signal | S+ | SC:DEL-02 |
| REQ-011 | §1.2 import removal | S+ | SC:DEL-05 |
| REQ-012 | §1.2 lifecycle=deleted | S+ | SC:DEL-03 |
| REQ-013 | §1.2 propagation resurrection | S+ | SC:PRP-01 |
| REQ-014 | §1.2 signal authenticity | S | SC:LOAD-09 |
| REQ-015 | §1.2 tiebreak philosophy (content digest) | S+ | SC:DEL-06 |
| REQ-016 | §1.2 tombstone dedupe (A-49 lineage) | S+ | SC:DEL-04 |
| REQ-017 | §1.2 tombstone-first | S+ | SC:DEL-01 |
| REQ-018 | §1.2 tombstoned ≠ dropped | S | SC:LOAD-10 |
| REQ-019 | §1.2 write boundary (v0.1 audit §6) | S+ | SC:DEL-09 |
| REQ-020 | §1.2.11 A-45 five-state | S+ | SC:EPR-01 |
| REQ-021 | §1.2.11 journal_pos replay (B5, R3-b3) | S+ | SC:EPR-02 |
| REQ-022 | §1.2.6 inventory binding | S+ | SC:DEL-10 |
| REQ-023 | §1.2.6 multi-generation artifacts | S+ | SC:DEL-08 |
| REQ-024 | §1.2.6 receipt supersession | S+ | SC:DEL-07 |
| REQ-025 | §1.2.7 L4 signature | S+ | SC:PRP-02 |
| REQ-026 | §1.2.7 fail-closed intake | S+ | SC:PRP-03 |
| REQ-027 | §1.2.7 unknown key_id | S+ | SC:PRP-04 |
| REQ-028 | §1.3 hold | S+ | SC:RET-02 |
| REQ-029 | §1.3.1/§3.1 overdue | S+ | SC:RET-03 |
| REQ-030 | §1.4 canonical UTF-8 | S | SC:LOAD-03 |
| REQ-031 | §1.5 A-40 bundle.id hard | S | SC:LOAD-15 |
| REQ-032 | §1.5 A-40 tolerance | S | SC:LOAD-16 |
| REQ-033 | §1.5 attacker-chosen names | S | SC:LOAD-06 |
| REQ-034 | §1.6 body type | S | SC:INT-03 |
| REQ-035 | §1.6 dropped_ids channel | S | SC:LOAD-07 |
| REQ-036 | §1.6 integrity digest | S | SC:INT-01 |
| REQ-037 | §1.6 truncation | S | SC:INT-02 |
| REQ-038 | §3.1 retention recompute | S+ | SC:RET-01 |
| REQ-039 | §3a A-44 queue≠id order (R3-c) | S+ | SC:PRP-05 |
| REQ-040 | §3a/§1.1 A-44 reading_a (unit pin 2026-12-30) | S | SC:LOAD-05 |
## In-repo-only areas (A rows, declared not gated)

| REQ | Area | Checks |
|---|---|---|
| REQ-901 | §1.2 typed error contract (typed failure codes, fail-closed) | UT:tests/test_parse_gate_pins.py::test_parse_gate_rejects_nan_infinity_typed, UT:tests/test_roundb_hotfix.py::test_authorize_source_rejects_noncanonical_encoding_typed, PR:unknown-op-tier-fail-open |
| REQ-902 | §1.4 canonical bytes + digest determinism | UT:tests/test_roundtrip.py::test_canonical_bytes_identical_twice_in_process, UT:tests/test_canonical_kat.py::test_m1_bundle_canonical_bytes_and_digest_kat, PR:verifier-canonical-sort-keys-off |
| REQ-903 | §1.2.6/§1.2.7 receipt + pack schema validation | UT:tests/test_roundtrip.py::test_manifest_validates_against_schema, UT:tests/test_deletion_durability.py::test_verify_receipt_rejects_schema_invalid_receipt_with_valid_self_digest, PR:receipt-chain-tail-reversed |
| REQ-904 | docs-number guard (README/RESULTS/ACB/G1 counts match reality) | UT:tests/test_docs_numbers_guard.py::test_docs_numbers_guard_self_test_fires_on_doctored_copies |
| REQ-905 | G1_ONBOARDING doc expectations vs real selfcheck run | UT:tests/test_g1_doc_consistency.py::test_g1_selfcheck_expectation_matches_reality |
| REQ-906 | prove-red receipt binding (rule_removed/case_must_go_red vs CASES) | UT:tests/test_prove_red.py::test_sc_pr_01_clean_tree_full_run_all_red_receipt_matches_case_table |
| REQ-907 | requirement coverage gate itself (fail-closed) | UT:tests/test_coverage_gate.py::test_gate_fails_on_unknown_check_id |
| REQ-908 | silent-failure register completeness (every position has a red case) | UT:tests/test_coverage_gate.py::test_every_silent_failure_position_has_red_case |

## Scope note (honest boundary)

This register enumerates the requirement surface **declared by the 40
curated conformance vectors** (one row per `meta.for_check` clause —
the vector set is the profile's declared conformance surface) plus the
in-repo-only A areas above. Normative clauses exercised only incidentally
by unit tests are not separately enumerated in v0.2 piece 1; extending
the register is piece 2 (Registry v0.2 拆件二), not silent drift here.

## History

- 2027-01-02: register created (Registry v0.2 piece 1, P9 coverage
  gate), rows machine-derived from `tests/scenarios/*.yaml` meta.
