# MBCP Starter Kit — PROTOCOL.md

Kit consumer authority for the MBCP second-implementation starter kit
(RFC R1, Isaac ruling 2026-11-23 Q1–Q6; K1 round).

## 0. Authority chain

1. **SPEC.md** — the profile specification: normative semantics
   (load policy, tombstones, deletion levels, canonicalization, the
   §3a public API contract, §3 expect compare semantics).
2. **schemas/*.json + this document** — implementation-detail
   authority. The SPEC header sentence names schemas/, tests/ and
   starter_kit/PROTOCOL.md as the authority for implementation detail;
   this document pins the artifact shapes an external implementation
   must produce, transcribed from the schema files (§4 below).
3. **KIT_MANIFEST.json** — the versioned pin of this kit: SPEC commit
   anchor, scenario snapshot digests, protocol version (§7).

Where this document and a schema file disagree, the schema file wins
for field shapes and this document must be corrected; where SPEC.md and
either disagree, SPEC.md wins and the discrepancy must be reported
(see FRICTION_LOG.md for the ones already found).

## 1. Conformance tiers and runner import surfaces (normative)

The scenario suite is split into two tiers by the top-level `level`
field every scenario file carries (SPEC §3 R1 amendment):

- **core tier** (`"level": "core"`) — scenarios whose whole run needs
  only the SPEC §3a entry contract. Normative import surface, exactly
  four callables: `load`, `import_bundle`, `canonical_bytes`,
  `canonical_sha256`. An implementation exposing only these four MUST
  be able to run every core scenario; the core tier must never require
  anything else. The kit's self-check subset is the core tier; the
  correspondence between runner tiers and the SPEC §2 P0–P3
  evidence levels is NOT pinned by this document (a level-mapping
  table is R3 RFC scope).
- **harness tier** (`"level": "harness"`) — scenarios exercising the
  L1–L4 reference surface: `L1DeletionService`, `authorize_source`,
  `export_propagation_pack`, `import_propagation_pack`,
  `read_propagation_journal`, `generate_keypair`, and `mbcp.attestation.key_id_for_pubkey`. The
  harness tier is OPTIONAL for external implementations and is NOT part
  of the §3a entry contract; it validates the reference
  implementation's L1–L4 behaviour. Badge-level (P2) evidence runs the
  full suite, both tiers.

The reference runner (`tools/run_scenarios.py`) implements this split:
`--tier core|harness|all`, `--adapter <module-or-.py-path>` for form
(i) entry, and lazy harness-surface resolution so the runner module
imports cleanly with no implementation package present at all.

## 2. Entry contract form (i): Python adapter module (primary)

The implementation provides a Python module exposing the four SPEC §3a
callables with the §3a signatures:

- `load(bundles) -> LoadResult` — input: list of manifest dicts.
  Returns a `LoadResult` with two named fields: `records` (list of
  record dicts, verbatim including unknown fields, truncation applied,
  deterministic order per SPEC §1.1) and `dropped_ids` (sorted, deduped,
  NFC-normalized list of record ids dropped on integrity grounds —
  digest verification failure, including a `lifecycle:"deleted"` copy
  whose digest fails, and non-string bodies). Policy filtering
  (tombstone / lifecycle deletion / budget skip / truncate_last with no
  remaining budget) is NOT reported in `dropped_ids`. Structural errors
  raise `LoadValidationError`; merge conflicts raise `MergeConflict`;
  budget errors raise `BudgetExceeded`.
- `import_bundle(store, bundle) -> {"records": [...], "tombstones": [...]}`
  — returns a NEW state dict; mutates neither `store` nor `bundle`.
- `canonical_bytes(value) -> bytes` — SPEC §1.4 canonical form.
- `canonical_sha256(value) -> str` — lowercase hex SHA-256 of the
  canonical bytes.

`starter_kit/adapter_demo.py` shows the exact call/return shapes. It is
a SHAPE DEMO, not a reference implementation: its `load` /
`import_bundle` implement a deliberately minimal reading with no
budget, merge, tombstone or integrity semantics. The blind-written
reference store is K2 scope.

## 3. Entry contract form (ii): subprocess JSON protocol

Status: **defined in K1** (this section is the normative definition,
pinned via KIT_MANIFEST.json); runner support for driving an external
program over this protocol lands in a later round. Form (i) is the
implemented path in kit 0.1.0.

- Name/version: `mbcp-starter-kit-subprocess-json`, version `0.1`.
- Transport: the runner spawns the implementation program once per run.
  Requests and responses are JSON Lines: one JSON object per line on
  stdin (requests) and stdout (responses), strictly sequential — the
  runner sends one request and reads one response before sending the
  next. stderr is diagnostic only.
- Request: `{"id": <int>, "fn": "load" | "import_bundle" |
  "canonical_bytes" | "canonical_sha256", "args": [<JSON values>]}`
  with arguments in the §3a signature order.
- Success response: `{"id": <int>, "ok": true, "result": <JSON value>}`.
- Error response: `{"id": <int>, "ok": false, "error": {"type":
  "<exception class name>", "message": "<string>"}}`. Typed errors
  (`LoadValidationError`, `MergeConflict`, `BudgetExceeded`) MUST be
  conveyed with their class name in `type` so the scenario `expect.error`
  comparison (SPEC §3) works unchanged.
- Result encodings: `load` → `{"records": [...], "dropped_ids": [...]}`
  (the LoadResult fields as one JSON object); `import_bundle` →
  `{"records": [...], "tombstones": [...]}`; `canonical_sha256` → hex
  string; `canonical_bytes` → JSON string of the bytes decoded as
  UTF-8 (canonical bytes are always valid UTF-8 per SPEC §1.4); the
  runner re-encodes as UTF-8.
- Protocol violations (unparseable line, mismatched `id`, unknown
  `fn`, extra output on stdout) abort the run as a contract error, not
  a scenario failure.
- Shutdown: after the last response the runner closes stdin; the
  program MUST exit with status 0.

## 4. Normative schema pins (transcribed from schemas/*.json)

Field names, types, required lists and value constraints below are
transcribed from the schema files, which remain the authority. Prose
`description` texts are deliberately NOT copied here (they live in the
schema files); nothing below invents fields.

### 4.1 Deletion receipt envelope — schemas/deletion-receipt.v0.json

Envelope: `type: object`, `additionalProperties: false`,
required = `["receipt", "integrity", "attestation_sig"]`.

- `attestation_sig`: string, pattern `^[0-9a-f]{128}$` — deterministic
  ed25519 signature over the canonical bytes of the envelope WITHOUT
  the `attestation_sig` field (SPEC §1.2.6).
- `integrity`: object, `additionalProperties: false`, required =
  `["algo", "digest"]`; `algo`: const `"sha256"`; `digest`: string,
  pattern `^[0-9a-f]{64}$` — **preimage pinned (A-47, Isaac ruling
  2026-12-16)**: `canonical_sha256(receipt)` over the INNER `receipt`
  body only (excluding `integrity` and `attestation_sig`), NOT the
  outer `{"receipt": ...}` wrapper.
- `receipt`: object, `additionalProperties: false`, required =
  `["id", "spec_version", "level", "issued_at", "bundle_id",
  "target_id", "reason", "tombstone", "tombstone_digest",
  "removed_records", "inventory", "derived_artifacts",
  "derived_artifacts_verified", "propagation", "limitations",
  "key_id", "attestation_pubkey"]`.
  - `id`: string, minLength 1
  - `spec_version`: const `"0.1"`
  - `level`: enum `["L1"]`
  - `issued_at`: string, format date-time
  - `bundle_id`: string, minLength 1
  - `target_id`: string, minLength 1 — MUST exactly mirror
    `receipt.tombstone.target_id` (A-49)
  - `reason`: string — MUST exactly mirror `receipt.tombstone.reason` (A-49)
  - `tombstone`: the tombstone object of §4.2
  - `tombstone_digest`: string, pattern `^[0-9a-f]{64}$` — **preimage
    pinned (A-49, Isaac ruling 2026-12-16)**:
    `canonical_sha256(receipt.tombstone)` over the embedded full
    tombstone dict
  - `removed_records`: array of objects, `additionalProperties: false`,
    required `["id", "digest"]`; `id`: string minLength 1; `digest`:
    string, pattern `^[0-9a-f]{64}$`
  - `inventory`: object, `additionalProperties: false`, required =
    `["bundle_set", "inventory_digest"]`; `bundle_set`: array of
    strings (minLength 1); `inventory_digest`: string, pattern
    `^[0-9a-f]{64}$` — the sorted list of ALL bundle ids in the service
    root immediately before the deletion and the canonical SHA-256 of
    that sorted list (SPEC §1.2.4)
  - `derived_artifacts`: array of strings — MUST exactly mirror
    `receipt.tombstone.derived_artifacts` (A-49)
  - `derived_artifacts_verified`: const `false` (L1 cannot prove L3)
  - `propagation`: object, `additionalProperties: false`, required =
    `["propagated_to"]`; `propagated_to`: array of strings
  - `key_id`: string, pattern `^[0-9a-f]{16}$` — **pinned (A-47, Isaac
    ruling 2026-12-16)**: first 16 lowercase hex chars of SHA-256 over
    the raw 32-byte `attestation_pubkey` bytes (NOT the 64-char hex
    string)
  - `attestation_pubkey`: string, pattern `^[0-9a-f]{64}$`
  - `supersedes` (optional): string, pattern `^[0-9a-f]{64}$` — the
    `integrity.digest` of the superseded receipt (SPEC §1.2.2)
  - `limitations`: array of strings, minItems 1
  - R3 additive optional fields (v0 schema optional; SPEC §1.2.9,
    §1.2.11, §1.3.1): `erasure_class` (`logical_tombstone` |
    `access_withdrawal` | `cryptographic_erasure` | `media_destruction`),
    `erasure_preconditions` (object), `actors` (array of actor objects),
    `change_reason` (`{code, text}`), `superseded_by` (`{target_id,
    receipt_id}`), `journal_pos` (`{line, prev_digest, chain_digest}`),
    `witness_refs` (array of `{type, ref}`), `schedule_digest` (hex64).

### 4.2 Tombstone record and journal form — schemas/tombstone.v0.json

Tombstone: `type: object`, `additionalProperties: false`, required =
`["target_id", "deleted_at", "reason", "derived_artifacts"]`.

- `target_id`: string, minLength 1
- `deleted_at`: string, format date-time
- `reason`: string
- `derived_artifacts`: array of strings
- R3 additive optional fields (SPEC §1.2.9, §1.2.11): `erasure_class`,
  `erasure_preconditions`, `actors`, `change_reason`, `journal_pos`,
  `witness_refs` (same shapes and enums as §4.1).

Journal form (stated by the K1 brief; the schema files pin the record
shape only): the tombstone journal is `tombstones.jsonl` — append-only,
one tombstone record (the object above) per line, fsynced on write;
recovery events are recorded in `recovery.jsonl`.

### 4.3 Propagation pack — schemas/propagation-pack.v0.json

Envelope: `type: object`, `additionalProperties: false`, required =
`["pack", "integrity", "attestation_sig"]`; `attestation_sig` and
`integrity` as in §4.1, with envelope `integrity.digest` pinned (A-47)
to `canonical_sha256(pack)` over the INNER `pack` body only (excluding
`integrity` and `attestation_sig`), NOT the `{"pack": ...}` wrapper.

- `pack`: object, `additionalProperties: false`, required =
  `["source_root", "issued_at", "tombstones", "tombstone_digests",
  "pack_digest", "attestation", "key_id", "attestation_pubkey"]`.
  - `source_root`: string, minLength 1
  - `issued_at`: string, format date-time
  - `tombstones`: array of tombstone objects (§4.2)
  - `tombstone_digests`: array of strings, pattern `^[0-9a-f]{64}$` —
    **pinned (A-49)**: MUST itself be the sorted list of
    `canonical_sha256(tombstone)` for each item in `pack.tombstones`
  - `pack_digest`: string, pattern `^[0-9a-f]{64}$` — canonical
    SHA-256 of `{"source_root": "...", "tombstone_digests": [<sorted
    digests>]}`: the digest binds the source root AND the tombstone set
    (SPEC §2 audit-7 tightening), so the same tombstone set from
    different roots yields different packs and different ack paths
  - `key_id`: string, pattern `^[0-9a-f]{16}$` — raw 32-byte
    `attestation_pubkey` SHA-256[:16] lowercase hex (A-47, as in §4.1)
  - `attestation_pubkey`: string, pattern `^[0-9a-f]{64}$`
  - `attestation`: object, `additionalProperties: false`, required =
    `["source_root", "pack_digest", "issued_at"]` (`source_root`:
    string minLength 1; `pack_digest`: hex64; `issued_at`: date-time)
  - `erasure_class` (optional): same enum as §4.1 (SPEC §1.2.9)

### 4.4 Propagation ack — schemas/propagation-ack.v0.json (mentioned)

The ack schema exists alongside the pack schema. Envelope required =
`["ack", "integrity"]`; `ack` required = `["for_source_root",
"pack_digest", "imported_tombstone_digests", "imported_at",
"limitations"]`. Digest-chain integrity only. **Envelope
`integrity.digest` preimage pinned (A-48, Isaac ruling 2026-12-16)**:
`canonical_sha256(ack)` over the INNER `ack` body only (excluding
`integrity`), NOT the `{"ack": ...}` wrapper. The ack remains an
unsigned digest-chain-only artifact, not independent third-party
signed evidence (SPEC §1.2.7).

### 4.5 Tombstone journal hash chain（normative；Isaac 裁決 2026-12-23, R3-b3 Q1）

The tombstone journal (`tombstones.jsonl`, §4.2) carries a per-line
hash chain so third parties can replay the journal, detect rollback,
and anchor line order without trusting wall-clock timestamps alone
(SPEC §1.2.11 `journal_pos` / witness_refs). The convention is
normative — the genesis constant and the preimage formula are pinned
as literal values in `tests/test_journal_replay.py::
test_chain_convention_kat_constants_pinned` (M-1 style) and MUST NOT
change silently:

- **Genesis**：the first journal line's `journal_pos.prev_digest` is
  the SHA-256 of the empty byte string:
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
- **Chain formula**：for journal line *i* (1-based),
  `chain_digest_i = canonical_sha256({"prev_digest": prev,
  "tombstone": <the tombstone dict with journal_pos REMOVED>})`,
  where `prev` is line *i−1*'s `chain_digest` (or the genesis constant
  for line 1). The preimage tombstone MUST be stripped of any
  `journal_pos` block before hashing — chaining over a dict that
  contains its own chain field would be circular.
- **`journal_pos` shape**：`{"line": <int 1-based>, "prev_digest":
  <hex64>, "chain_digest": <hex64>}`; a line whose `prev_digest` does
  not equal the previous line's `chain_digest`, or whose
  `chain_digest` does not recompute, is a rollback/tamper signal: the
  affected tombstone set fails monotonic replay and the corresponding
  erasure property verdicts MUST be recorded `void` (SPEC §1.2.10),
  never `pass`.
- **Fail-closed instrumentation**：a tombstone whose `journal_pos` is
  present but incomplete (missing `prev_digest`/`chain_digest`, wrong
  `line`, unparseable hex) MUST NOT be silently treated as
  uninstrumented — partial instrumentation is rejected the same way as
  a broken chain. Absolute time remains anchored externally (RFC 3161
  TSA token via `witness_refs`); the chain proves order and integrity,
  not time.

## 5. Pinned ambiguity readings (K1)

Each entry is the ADOPTED READING of a SPEC ambiguity
(docs/SPEC_AMBIGUITIES_V0P1.md), pinned because a scenario fixture
value backs it. Status flips for these five entries are recorded in
that file; all other ext-sim entries stay OPEN.

- **A-33 — mixed merge modes winner** (SPEC §1.1 vs §1.2 tightening).
  Adopted reading, backed by fixture values in merge-01 (comment:
  winner is the copy with body `from b`, record digest `21cf...` >
  `2195...`) and load-06 (comment: fresh copy wins over the
  bundle-name-advantaged stale copy): any declared `error_on_conflict`
  raises `MergeConflict`; otherwise, UNLESS every copy declares
  `append_last_wins` (then the last wins), the winner is the copy with
  the greatest canonical SHA-256 over the WHOLE record dict —
  order-independent.
- **A-36 — tombstone dedupe tie preimage** (SPEC §1.2). Adopted
  reading, backed by fixture values in del-06 (comment: copy-alpha =
  `ee7a10a5...`, copy-beta = `f6f1fbee...`, both computed over the full
  tombstone dict; copy-beta wins despite being listed second): the
  tiebreak preimage is the canonical SHA-256 of the ENTIRE tombstone
  dict.
- **A-37 — import write boundary** (SPEC §1.2). Adopted reading,
  backed by the del-09 fixture comment: `import_bundle` refuses ANY
  incoming copy of an id the store journal has tombstoned — id-level,
  regardless of digest — with a typed error naming the id.
- **A-38 — `recover()` removal semantics** (SPEC §1.2.1). Adopted
  reading, backed by the del-07 fixture: recover() PHYSICALLY removes
  the bundle copies whose digests the receipt does not report and
  persists an evidence generation, so `verify_receipt(first)` stays
  `ok:false` permanently (fail-closed; no healing of the old receipt).
- **A-41 — "SHA-256 of canonical body" preimage** (SPEC §1.6). Adopted
  reading, backed by the load-03 fixture comment and the 46 fixture
  digest values: the preimage is `canonical_bytes(body)` — the JSON
  string encoding INCLUDING the quotes, with raw-UTF-8
  (`ensure_ascii=false`) semantics — never the raw body bytes.

## 6. Expected-failures baseline (SPEC §3 R1)

An implementation may ship a versioned `EXPECTED_FAILURES.json`:

```json
{
  "implementation": "<name>",
  "expected_failures": [
    {"scenario": "<scenario id>", "reason": "<one sentence>", "date": "<YYYY-MM-DD>"}
  ]
}
```

The kit runner (`run_selfcheck.py --expected-failures FILE`) checks the
baseline in BOTH directions: a baseline entry naming an id that is not
in the suite = fail; a suite failure with no declaration = fail; a
declared entry whose scenario actually passes = fail (stale baseline).
Declared-and-failing scenarios are reported as declared known-failures
under the label **"self-check (with declared known-failures)"** — never
as unqualified passes. Baselines do not apply to badge claims: a P2
(badge-level) claim requires the full-suite P2 subset with zero
declared failures; the kit report therefore carries separate
"self-check (with declared known-failures)" and "badge-eligible"
fields.

## 7. Versioning and pins (KIT_MANIFEST.json)

- **Kit semver**: major = contract callable signatures or scenario
  compare-semantics change (follows a SPEC revision); minor = additive
  (new fixtures, scenarios, protocol fields); patch = text/tooling
  fixes. Current: **0.3.0**.
- **SPEC anchor**: `spec_commit` is the last commit touching SPEC.md
  (`git log -1 --format=%H -- SPEC.md`), computed by
  `build_manifest.py` — never hand-filled, and deliberately NOT HEAD:
  unrelated later commits do not stale the pin, while any SPEC-touching
  commit does (kit upgrades are opt-in by design).
- **Scenario snapshot**: the kit's `scenarios/` directory is a
  hash-pinned copy of the core-tier scenarios. Per file: SHA-256 of
  the file bytes. Combined digest: SHA-256 of the UTF-8 string formed
  by the lines `<filename>:<file-sha256-hex>` sorted by filename and
  joined with `\n` (no trailing newline). Both are recorded in
  KIT_MANIFEST.json and recomputed by `run_selfcheck.py` before a run
  (mismatch = contract error) and by the repo cross-check test.
- **spec_version consistency**: every snapshot scenario's
  `spec_version` must equal the manifest's `spec_version` (`0.1`).
- **Protocol pin**: the manifest records the form-(ii) protocol name
  and version plus the SHA-256 of this PROTOCOL.md.

## 8. Honesty clauses (binding on kit wording)

- Starter kit self-check is a **self-declaration tool, not a
  conformance proof**. Recognized status requires a full suite run
  record plus a registry Evidence Pack (GOVERNANCE vocabulary:
  Conformance Report / Evidence Pack; upgrade path self-declaration →
  verifier-attested → cryptographically-signed).
- The kit and the MBCP main implementation are same-project artifacts.
  The kit therefore cannot produce independence evidence for any
  implementation, including the reference one; G1 external
  implementations must come from outside this project.
- Baseline-assisted results are always labelled "self-check (with
  declared known-failures)", never presented as unqualified passes.
- The seven banned capability-claim word forms of GOVERNANCE principle
  2 are pinned out of this whole tree by a CI grep pin
  (tests/test_starter_kit_pins.py, with fire checks); this document
  deliberately does not list them.
