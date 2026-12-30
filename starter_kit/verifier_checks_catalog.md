# K3 Reference Verifier — Check Catalog (blind-derived before code)

Blind-writing declaration: derived exclusively from `SPEC.md` (§1.2.x and
supporting §1.1/§1.3–§1.6/§2/§3a), `schemas/*.json`,
`starter_kit/PROTOCOL.md`, `starter_kit/FRICTION_LOG.md` (f09–f14), and
`docs/SPEC_AMBIGUITIES_V0P1.md`. Zero `mbcp/` source contact, zero
`/tmp/ext-sim-workspace/` contact, zero reuse of `reference_store.py`
internal design decisions (only its schema-pinned JSON output shape is an
accepted input format).

**Role boundary:** `reference_verifier.py` is an **artifact inspection
mirror, not a second implementation** (it does not compete for the G1
independent-implementation role). It checks static MBCP artifacts —
bundle manifests, `{"records": [...], "tombstones": [...]}` store states,
tombstone journals (`.jsonl`), L1 deletion receipt envelopes, L2
propagation packs and acks — against rules traceable to SPEC clauses.

## Status legend

- **DERIVED** — enforceable black-box from SPEC text + schemas; failure
  sets exit status 1.
- **NOT DERIVED (ambiguity A-xx OPEN)** — the SPEC leaves two or more
  readings open; the check is listed and reported as **SKIP** at run time
  (never silently passed, never counted in the pass roll-up).
- **NOT DERIVED (runtime-only / no v0.1 artifact schema)** — the clause
  governs process behavior (locks, retry queues, key files) or lacks a
  pinned artifact field; reported as **SKIP** with the reason.

Summary: **42 checks** — **36 DERIVED**, **6 NOT DERIVED (SKIP)**.

R3-c conversion note (2026-12-27): ten former SKIP legs became DERIVED
once their ambiguities were PINNED — A-34/A-35/A-40/A-46/A-47/A-48/A-49
(Isaac rulings 2026-12-16, normative text commit `5421f16`; PROTOCOL.md
§4.1/§4.3/§4.4). Each converted row below carries its judgment basis
(SPEC clause + ruling). The six remaining skips are runtime-only clauses
(X-01–X-04), the L3 no-proof-schema gap (L-01), and the conditionally
supplied accept-list (P-06).

## 1. Canonicalization and integrity foundation (supporting §1.2 digest chain)

| ID | Check | SPEC clause | Target artifact / field | One-sentence check logic | Status |
|---|---|---|---|---|---|
| C-01 | Canonical structural normalization | §1.4 | every digest/signature preimage | Object keys sorted recursively in UTF-8 code-point order, no extra whitespace, non-finite floats rejected, values verbatim (parse-back equality). | DERIVED |
| C-02 | Raw-UTF-8 canonical encoding | §1.4 | string values in preimages | Non-ASCII characters are emitted directly as UTF-8 (`ensure_ascii=false` semantics), never `\uXXXX` escapes. This is a canonical-form self-check of the encoding produced from parsed values: escapes emitted by an upstream producer's JSON serializer are unobservable after JSON parse, and a literal `\u` sequence inside non-ASCII text is not an escape, so this check does not establish the producer's original wire encoding. | DERIVED |
| C-03 | Record body digest binding | §1.6, §3a (A-12/A-41 pinned) | `records[].integrity.digest` vs `records[].body` | Digest equals lowercase hex SHA-256 of `canonical_bytes(body)` (JSON string encoding including quotes); mismatching copies are excluded from active output and reported in `dropped_ids` when a load result is supplied. | DERIVED |
| C-04 | Truncation re-digest and mark | §1.6 | loaded output `records[].integrity.{digest,truncated}` | In a supplied load result, a record marked `integrity.truncated=true` carries the recomputed canonical digest of its truncated body. | DERIVED (requires load-output context) |

## 2. Tombstone record and dedupe (SPEC §1.2)

| ID | Check | SPEC clause | Target artifact / field | One-sentence check logic | Status |
|---|---|---|---|---|---|
| T-01 | Tombstone record shape | §1.2, §1.5; `tombstone.v0.json` | bundle/store/journal tombstones | Requires `target_id` (minLength 1), `deleted_at` (date-time), `reason` (string), `derived_artifacts` (string array), with `additionalProperties: false`. | DERIVED |
| T-02 | `deleted_at` RFC3339 instant ordering | §1.2 (`deleted_at` 比較, A-15 pinned) | `deleted_at` | Parses as a timezone-aware RFC3339 instant; dedupe orders by instant (e.g. `00:00:00+08:00` < `00:00:00Z`), never string order; unparseable timestamps fail. | DERIVED |
| T-03 | Normalized id comparison | §1.5 id grammar + NFC/casefold rule | `target_id` vs `record.id`, `bundle.id` | Record ids match `^[A-Za-z0-9._:-]{1,128}$` without `..`; bundle ids match `^[A-Za-z0-9._-]{1,64}$` without `..`; all id comparisons use NFC + ASCII casefold while storage stays verbatim. | DERIVED |
| T-04 | Tombstone dedupe union and tiebreak | §1.2 (Tombstone dedupe, Dedupe tie, A-36 pinned) | duplicate `target_id` tombstones | `deleted_at`/`reason` come from the latest instant, ties go to the greatest canonical SHA-256 of the ENTIRE tombstone dict, and `derived_artifacts` is the sorted union across all copies. | DERIVED |
| T-05 | Tombstone-first load exclusion | §1.2 (Load path 同樣 enforce) | loaded records vs tombstoned ids | No record whose normalized id is targeted by a tombstone appears in loaded output from any bundle; `archived` alone is retained and is not a deletion signal. | DERIVED (requires load-output/merged view) |
| T-06 | Authentic id-wide `lifecycle:"deleted"` signal | §1.2 (id-wide signal + integrity premise) | all bundles' records | A digest-valid `lifecycle:"deleted"` copy excludes that normalized id across all bundles (active and archived copies alike); a digest-failed `deleted` copy emits no deletion signal. | DERIVED (requires load-output/merged view) |

## 3. Write boundary, import semantics, and record schema (SPEC §1.2, §1.3, §1.5)

| ID | Check | SPEC clause | Target artifact / field | One-sentence check logic | Status |
|---|---|---|---|---|---|
| W-01 | Store-journal write-boundary rejection | §1.2 (寫入邊界, A-37 pinned) | `store.tombstones` vs incoming `records` | Rejects with a typed error naming the id any incoming record copy (any lifecycle, any digest, case-variant id) whose normalized id is already tombstoned in the STORE journal. | DERIVED |
| W-02 | Journal-only boundary scope | §1.2, A-37 pinned (f12/F2 control) | incoming-only tombstone + same-id record | A bundle carrying both a tombstone and a record for an id absent from the store journal is accepted and filtered tombstone-first, not rejected. | DERIVED |
| W-03 | Import store-side tombstone removal | §1.2 (Import 對 store 嘅刪除, A-19 pinned) | store + incoming bundle + post-import state | When a post-import state is supplied alongside the pre-import store and incoming bundle, no record targeted by store or incoming tombstones survives in the post-import state. | DERIVED (requires store+bundle+result triple) |
| W-04 | Manifest and record structural validation | §1.5; `manifest.v0.json`, `bundle-record.v0.json`; A-40 PINNED | manifests and records | Enforces required keys (manifest's 4 keys on build/store/incoming artifacts, record's 10 keys, `load_policy`'s 4 keys), types, enums, `max_chars >= 1`, and `integrity.algo == "sha256"`. A-F1 fix (maintainer ruling 2026-12-26): load-path `bundles_input` mirrors the A-40 tolerant reader — only `bundle.id` is required, missing `mbcp_version`/`records`/`tombstones` are tolerated (schema-known keys stay allowed when present), consistent with B-03. | DERIVED |
| W-05 | Secret/exportable consent invariant | §1.3, A-31; `bundle-record.v0.json` | `provenance.sensitivity` × `consent.exportable` | `provenance.sensitivity == "secret"` must not combine with `consent.exportable == true`. | DERIVED |
| W-06 | `consent.retention` time-expiry / grant validity | §1.3, §1.3.1; A-46 | `consent.retention` × manifest `retention_window` | v1 makes NO temporal judgement on the opaque UMP `consent.retention` string (no `expires_at`/grant-validity field); every supplied manifest-level `retention_window` block must satisfy schemas/manifest.v0.json (trigger/duration/deadline_type/disposition/hold shapes). | DERIVED (A-46 PINNED, ruling 2026-12-16, commit `5421f16`)  B-F2 fix (maintainer ruling 2026-12-26): the mirror also enforces `duration.number >= 1` under `none=false`, aligned with the schema minimum and the runtime gate (mbcp/bundle.py). |

## 4. Load-budget ambiguity edges (SPEC §1.1 / §1.5)

| ID | Check | SPEC clause | Target artifact / field | One-sentence check logic | Status |
|---|---|---|---|---|---|
| B-01 | Class budget min-`max_chars` candidate set | §1.1; A-34 | merge winners × load output | The effective class budget is the min `max_chars` over merge WINNERS only (post policy-exclusion / digest-validation / per-id merge); with bundles + load_result supplied, per-class loaded body totals must fit those winner-only budgets. | DERIVED (A-34 PINNED, ruling 2026-12-16, commit `5421f16`; requires bundles+load_result, else SKIP) |
| B-02 | Duplicate bundle-id tiebreak survival | §1.1; A-35 | manifests sharing `bundle.id` × load output | All duplicate-bundle-id manifests participate in load (content digest is a sort key only, never an elimination key); with bundles + load_result supplied, every loaded record must BE the cross-manifest merge winner for its id (pre-merge elimination would surface as a loser surviving in output). | DERIVED (A-35 PINNED, ruling 2026-12-16, commit `5421f16`; requires bundles+load_result, else SKIP) |
| B-03 | Load-path `bundle.id` requirement | §1.5; A-40 | load-path manifests | A load-path manifest missing `bundle.id` (or carrying an invalid one) is rejected — the empty string is not an accepted sort key; a missing `mbcp_version` is tolerated on the load path. | DERIVED (A-40 PINNED, ruling 2026-12-16, commit `5421f16`; requires load-path bundles, else SKIP) |

## 5. L1 deletion receipt: envelope, tombstone, inventory, supersession (SPEC §1.2.1, §1.2.2, §1.2.4)

| ID | Check | SPEC clause | Target artifact / field | One-sentence check logic | Status |
|---|---|---|---|---|---|
| R-01 | Receipt envelope and body schema | §1.2.6; `deletion-receipt.v0.json` (PROTOCOL.md §4.1) | receipt envelope | Enforces required `receipt`/`integrity`/`attestation_sig`, 17 required receipt keys (+ optional `supersedes`), `additionalProperties: false`, consts (`spec_version="0.1"`, `level="L1"`, `derived_artifacts_verified=false`), hex patterns, and `limitations` minItems 1. | DERIVED |
| R-02 | Embedded tombstone and `tombstone_digest` | §1.2; `deletion-receipt.v0.json`; A-49 | `receipt.tombstone`, `receipt.tombstone_digest` | Embedded tombstone passes T-01/T-02, `tombstone_digest == canonical_sha256(receipt.tombstone)`, and top-level `target_id`/`reason`/`derived_artifacts` exactly mirror the embedded tombstone. | DERIVED (A-49 PINNED, ruling 2026-12-16, commit `5421f16`) |
| R-03 | `removed_records` entry shape | §1.2.1/§1.2.2; `deletion-receipt.v0.json` | `receipt.removed_records[]` | Each removed-record entry carries `id` (minLength 1) and `digest` (lowercase hex64); matching against pre-deletion copies requires a supplied snapshot. | DERIVED |
| R-04 | Inventory block internal consistency | §1.2.4; PROTOCOL.md §4.1 | `receipt.inventory.{bundle_set,inventory_digest}` | `bundle_set` is a sorted list of unique non-empty bundle ids and `inventory_digest == canonical_sha256(bundle_set)`. | DERIVED |
| R-05 | Inventory point-in-time reconciliation | §1.2.4 (`check_inventory=True`) | `receipt.inventory.bundle_set` vs root bundle ids | Compares the recorded pre-deletion set against the co-supplied root manifest set (naming added and missing ids); store growth after issuance is not falsified. | DERIVED (requires co-supplied manifests; otherwise SKIP) |
| R-06 | Supersession chain integrity | §1.2.2 | `receipt.supersedes` chain | Every `supersedes` references an existing receipt's `integrity.digest` and the chain is acyclic; a missing/mismatched link fails closed. (Recorded defensive guard beyond SPEC text: cross-`target_id` links are also rejected.) | DERIVED |
| R-07 | Under-report immutability (no self-healing) | §1.2.1, A-38 pinned | receipt chain | In a supplied receipt chain, each superseding receipt's `removed_records` (id, digest) set covers the prior receipt's removal accounting, so under-report cannot be self-healed by shrinking a re-issued receipt. | DERIVED (requires receipt chain) |
| R-08 | Receipt envelope `integrity.digest` preimage | §1.2.6; PROTOCOL.md §4.1; A-47 | envelope `integrity.digest` | Envelope `integrity.digest == canonical_sha256(receipt)` over the INNER `receipt` body only (excluding `integrity` and `attestation_sig`), NOT the `{"receipt": ...}` wrapper. | DERIVED (A-47 PINNED, ruling 2026-12-16, commit `5421f16`) |

## 6. L3 derived-artifact erasure and L4 cryptographic attestation (SPEC §1.2.6)

| ID | Check | SPEC clause | Target artifact / field | One-sentence check logic | Status |
|---|---|---|---|---|---|
| L-01 | L3 derived-artifact erasure proof | §1.2 (L3); `deletion-receipt.v0.json` | `derived_artifacts`, `derived_artifacts_verified` | L1 receipts pin `derived_artifacts_verified: false` and v0.1 defines no L3 erasure-proof artifact schema, so L3 cannot be proven from artifacts. | NOT DERIVED (no v0.1 L3 proof schema) — SKIP |
| L-02 | Ed25519 receipt envelope signature | §1.2.6; PROTOCOL.md §4.1 | `attestation_sig`, `attestation_pubkey` | Verifies RFC 8032 ed25519 signature over canonical `{"integrity": ..., "receipt": ...}` against `bytes.fromhex(attestation_pubkey)`, rejecting non-canonical/identity/small-order pubkeys and `S >= L`; missing or mismatched signatures fail closed. | DERIVED |
| L-03 | `key_id` fingerprint input encoding | §1.2.6; PROTOCOL.md §4.1; A-47 | `receipt.key_id` | `key_id == SHA-256(raw 32-byte attestation_pubkey)[:16]` lowercase hex — the hash input is the raw key bytes, NOT the 64-char hex text. | DERIVED (A-47 PINNED, ruling 2026-12-16, commit `5421f16`) |

## 7. L2 propagation pack and ack (SPEC §1.2.6, §1.2.7, §2)

| ID | Check | SPEC clause | Target artifact / field | One-sentence check logic | Status |
|---|---|---|---|---|---|
| P-01 | Propagation pack schema | §1.2.6; `propagation-pack.v0.json` (PROTOCOL.md §4.3) | pack envelope | Enforces required `pack`/`integrity`/`attestation_sig`, 8 required pack keys, `additionalProperties: false`, hex patterns, and tombstone item shapes. | DERIVED |
| P-02 | Pack tombstone digest set | §1.2; `propagation-pack.v0.json`; A-49 | `pack.tombstones`, `pack.tombstone_digests` | `tombstone_digests` is the PRE-SORTED list (verifier-side sorting would silently repair non-canonical producers) of `canonical_sha256(tombstone)` over each `pack.tombstones` item. | DERIVED (A-49 PINNED, ruling 2026-12-16, commit `5421f16`) |
| P-03 | Pack digest binds `source_root` | §2 (audit-7 tightening); PROTOCOL.md §4.3 | `pack.pack_digest`, `pack.attestation` | `pack_digest == canonical_sha256({"source_root": ..., "tombstone_digests": sorted(...)})` and `attestation.{source_root,pack_digest,issued_at}` mirror the pack body. | DERIVED |
| P-04 | Ed25519 propagation pack signature | §1.2.6; PROTOCOL.md §4.3 | `attestation_sig`, `attestation_pubkey` | Verifies RFC 8032 ed25519 signature over canonical `{"integrity": ..., "pack": ...}` with the same keypoint/scalar checks as L-02 (intake verifies before the digest gate). | DERIVED |
| P-05 | Pack envelope `integrity.digest` and `key_id` | §1.2.6; PROTOCOL.md §4.3; A-47 | `integrity.digest`, `key_id` | Envelope `integrity.digest == canonical_sha256(pack)` over the INNER `pack` body and `key_id == SHA-256(raw 32-byte attestation_pubkey)[:16]` — same preimages as R-08/L-03. | DERIVED (A-47 PINNED, ruling 2026-12-16, commit `5421f16`) |
| P-06 | Propagation intake accept-list authorization | §1.2.7 | destination root accept-list | Unconfigured accept-list or unknown `key_id` must fail closed; standalone artifacts carry no destination root config unless `--accept-list` is supplied. | NOT DERIVED without `--accept-list` (runtime root config) — SKIP; DERIVED when supplied |
| ACK-01 | Propagation ack schema and pack binding | §1.2; `propagation-ack.v0.json` (PROTOCOL.md §4.4) | ack envelope + co-supplied pack | Enforces required ack keys and, when a pack is co-supplied, `for_source_root == pack.source_root`, `pack_digest == pack.pack_digest`, and `imported_tombstone_digests` set-equal to `pack.tombstone_digests`. | DERIVED |
| ACK-02 | Propagation ack envelope `integrity.digest` preimage | §1.2.7; PROTOCOL.md §4.4; A-48 | ack envelope `integrity.digest` | Envelope `integrity.digest == canonical_sha256(ack)` over the INNER `ack` body (excluding `integrity`), NOT the `{"ack": ...}` wrapper; the ack remains an unsigned digest-chain-only artifact. | DERIVED (A-48 PINNED, ruling 2026-12-16, commit `5421f16`) |

## 8. Runtime-only §1.2.x clauses (no static artifact projection)

| ID | Check | SPEC clause | Target artifact / field | One-sentence check logic | Status |
|---|---|---|---|---|---|
| X-01 | Root lock serialization | §1.2.3 | `<root>/.mbcp.lock` | Advisory `flock` exclusion and same-thread re-entrancy are process-concurrency properties with no static artifact projection. | NOT DERIVED (runtime-only) — SKIP |
| X-02 | Recovery error split and fail-closed scan | §1.2.5 | `recover()` / `delete()` scan | Counting unreadable manifests (`OSError`/`KeyError`) versus typed-raising on malformed JSON is runtime behavior. | NOT DERIVED (runtime-only) — SKIP |
| X-03 | Key-loss vs first-use (`ensure_keypair` / rotation) | §1.2.6 (Round B hotfix) | root `.mbcp.key` lifecycle | Detecting a missing private key in a non-empty root requires observing root filesystem state across calls. | NOT DERIVED (runtime-only) — SKIP |
| X-04 | Pending retry and dead-letter state machine | §1.2.6 (hotfix), §1.2.8 | pending propagation queue | Retry counts, `next_attempt_at`, dead-letter terminality, and signed-only retry have no v0.1 artifact schema. | NOT DERIVED (runtime-only) — SKIP |
