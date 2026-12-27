# Starter Kit Friction Log (K1 round 2026-12-08; K2 round 2026-12-13)

Format follows docs/ext_sim_report_20261207.md §5: numbered entries,
category in parentheses, what was unclear and what was done instead.
Blind-writing discipline: everything under starter_kit/ was derived
from SPEC.md + scenarios + schemas/*.json + the K1 brief only.

- **f01（spec-text tension，已上報唔係靜默釘死）**: SPEC §3 R1
  amendment enumerates the scenario `level` field as `"P0" | "P1" |
  "P2" | "P3"`, but the A-42 disposition ruling (per the K1 brief)
  splits the runner into tiers named **core / harness** and defines
  the level judgment rule in those terms ("core = runnable on the four
  §3a callables alone; harness = needs the L1–L4 contract surface").
  Followed the brief: `level` values are `core`/`harness`. The SPEC §3
  enumeration text is now stale relative to the ruling — needs a
  controller SPEC touch (workers may not edit SPEC clauses; only the
  header sentence was in scope this round).
- **f02（manifest self-reference）**: `spec_commit` anchors "the last
  commit touching SPEC.md", but the K1 header-sentence edit touches
  SPEC.md in the same round — a single commit would make the manifest
  stale at birth (its anchor would be the pre-edit commit, while the
  post-commit truth is the K1 commit itself; amending cannot fix a
  self-hash). Resolved structurally: two commits — (1) SPEC header +
  ambiguity status flips, (2) everything else including the manifest
  built against commit (1). Cross-check test recomputes and stays
  green until the next SPEC touch, which is the intended pin semantics.
- **f03（schema prose vs wording pin）**: the `description` prose of
  schemas/deletion-receipt.v0.json contains a GOVERNANCE-principle-2
  restricted word form, so transcribing schema prose verbatim into
  PROTOCOL.md would trip the kit's own banned-word pin. PROTOCOL.md
  §4 therefore transcribes field names / types / required lists /
  value constraints only and leaves prose in the schema files (which
  stay the authority).
- **f04（journal form source）**: the `tombstones.jsonl` append-only /
  one-record-per-line / fsynced journal form and `recovery.jsonl` are
  stated by the K1 brief, not by schemas/*.json (the schemas pin the
  tombstone record shape only) and not by SPEC clause text. PROTOCOL.md
  §4.2 marks the journal-form paragraph as brief-sourced.
- **f05（truncated compare order）**: SPEC §3 says `truncated` is an
  exact ORDERED compare but does not name the collection order of the
  actual side. The kit runner collects ids marked
  `integrity.truncated` in output order and compares ordered; this is
  equivalent to the reference runner's per-record mark check on every
  fixture (verified: kit runner 23/23 against the reference
  implementation).
- **f06（unknown-op fail-closed）**: the op→tier mapping
  (load/import→core, supersede/regen/propagate→harness) hard-codes the
  five ops that exist today. A future op with no mapping is a contract
  error (exit 2) in both runners rather than a silent default — a
  deliberate fail-closed choice so a new op cannot slip into the wrong
  tier unlabelled.
- **f07（stub honesty）**: the §3a-shape stub
  (tests/fixtures/starter_kit_stub/) passes 1/23 core scenarios
  (LOAD-03, the canonical-bytes scenario — its `canonical_bytes` is
  faithful). The other 22 fail on semantics the stub deliberately does
  not implement (budget/merge/tombstone/integrity). Reported as-is;
  making the stub semantics-complete is K2 reference-store scope, not
  K1.
- **f08（SPEC header authority chain）**: the header sentence fix
  ("schemas/、tests/ 及 starter_kit/PROTOCOL.md") repairs the ext-sim
  blocker (b) inside the repo, but an external sandbox that receives
  only SPEC.md still cannot see schemas/ — the kit answers this by
  transcribing the normative shapes into PROTOCOL.md §4 (which ships
  with the kit), not by pretending the schema files travel with SPEC.
- **f09（store container shape unpinned，K2 round 2026-12-13）**:
  `schemas/*.json` pin manifests, records, tombstones, and receipts,
  but no schema pins the in-memory `store` dict passed to
  `import_bundle(store, bundle)` (SPEC §3a) or how a standalone journal
  relates to it. `reference_store.py` keeps the exact §3a return shape
  `{"records": [...], "tombstones": [...]}` and derives receipt
  `inventory.bundle_set` from the pre-deletion manifest list instead of
  inventing extra store keys.
- **f10（unsigned L4 attestation placeholder，K2 round）**:
  `schemas/deletion-receipt.v0.json` requires `attestation_sig` (hex128
  ed25519), `attestation_pubkey` (hex64), and `key_id` (hex16). Python's
  stdlib has no ed25519 and L4 signing is harness-tier, so the demo
  emits all-zero placeholders and verifies only the internal SHA-256
  links (`verify_receipt_digest`). No signature validity is claimed.
- **f11（`key_id` fingerprint input encoding，K2 round）**: PROTOCOL.md
  §4.1 / the receipt schema describe `key_id` as `SHA-256[:16]` of
  `attestation_pubkey`, which is itself a 64-char lowercase hex string —
  leaving whether the hash input is the raw 32-byte key or the ASCII
  hex text unspecified (they produce different fingerprints). Demo uses
  all-zero placeholders and leaves derivation TODO under A-47.
- **f12（tombstone write-boundary scope，K2 round）**: SPEC §1.2 + A-37
  pin `TombstonedIdRejectedError` for *incoming record copies* of a
  tombstoned id (DEL-09). Tombstones naming an absent record id (DEL-02,
  LOAD-02) or a duplicate `target_id` (DEL-04, DEL-06) are accepted and
  merged (sorted `derived_artifacts` union), NOT rejected. The negative
  fixtures therefore test resurrection rejection + missing required
  tombstone keys, with a control test pinning unknown-target/duplicate
  acceptance so nobody "fixes" acceptance into rejection by mistake.
- **f13（no time-based grant / expiry field in schemas，K2 round）**:
  the K2 brief lists an "expired grant" negative class. All 7 schemas
  were checked: `consent` has `retention` (unconstrained string),
  `exportable` (bool), and `redact` (bool); timestamps (`created`,
  `issued_at`, `deleted_at`) carry no TTL/grace-window semantics, and
  key rotation is explicitly deferred (SPEC §1.2.6). With no `expires_at`
  or grant-validity field, inventing one was refused; logged as A-46
  (OPEN, pending R3 RFC) and substituted with the schema-pinned A-31
  secret/exportable invariant fixture.
- **f14（receipt `id` format arbitrary pick，K2 round 2026-12-13）**:
  `schemas/deletion-receipt.v0.json` requires `receipt.id` (non-empty
  string) but no blind source (SPEC, PROTOCOL.md, or the schema) pins
  its format. `reference_store.py` picked `"rcpt-" + sha[:16]`
  (SHA-256 over a demo seed) arbitrarily as a local placeholder, marked
  `# TODO: id format unpinned.` in the code. This choice is demo-local
  and does NOT constitute a cross-implementation norm; pinning the
  receipt-id format is deferred to R3 alongside A-47.
- **f15（kit semver bump vs hardcoded 0.1.0 pins outside K3 scope，K3
  round 2026-12-14）**: the K3 brief requires a kit semver bump in
  `KIT_MANIFEST.json` / `build_manifest.py` (additive K3 files ->
  minor bump `0.1.0` -> `0.2.0` per PROTOCOL.md §7), while also
  restricting edits to the K3 file list ("other files zero diff").
  However `starter_kit/run_selfcheck.py:51` (`KIT_VERSION = "0.1.0"`,
  enforced at lines 311-317) and
  `tests/test_starter_kit.py:374` (`assert manifest["kit_version"] ==
  "0.1.0"`) hardcode `0.1.0`. Bumping `build_manifest.py` to `0.2.0`
  and regenerating the manifest therefore turns those runner self-check
  paths red until the controller updates those two out-of-scope pins
  (and any `kit_version` literal in docs/baselines). Done instead:
  bumped `build_manifest.py` to `0.2.0`, regenerated the manifest
  mechanically, added `artifacts` SHA-256 pins for
  `README.md` / `reference_verifier.py` / `verifier_checks_catalog.md`,
  and left `run_selfcheck.py` + `test_starter_kit.py` untouched per the
  file-scope rule; `test_rv_06` exercises the K1 baseline engine on a
  temp kit copy without `KIT_MANIFEST.json` so the baseline logic stays
  covered.
- **f16（unsigned demo placeholder vs SPEC 1.2.6 keypoint gate，K3
  round）**: `reference_store.py` emits all-zero `attestation_sig` and
  all-zero `attestation_pubkey` (f10). The verifier implements RFC 8032
  verification plus SPEC §1.2.6 keypoint validation, so the K2 demo
  state fails `L-02` ("small-order or identity ed25519 public key
  rejected") while passing every other executed check (21 pass / 1 fail
  / 20 skip). A placeholder is not a valid L4 signature, so `L-02` is
  NOT downgraded to skip; the clean-sample test builds and signs a real
  RFC 8032 receipt/pack instead. Envelope `integrity.digest` and
  `key_id` encoding remain `NOT DERIVED (A-47 OPEN)` skips.
  **Erratum (2026-12-14 micro-fix)**: the original entry misreported the
  roll-up as `21 pass / 1 fail / 20 skip`; the pre-fix K2 demo run was
  `22 pass / 1 fail / 19 skip`. After the A-49 downgrade moved `R-02`
  from pass to skip (the demo carries no pack, so `P-02` was already a
  no-pack skip), the post-fix K2 demo roll-up is `21 pass / 1 fail /
  20 skip`.
- **f17（NEG-DIGEST-03 vs A-47 OPEN，K3 round）**: K2 fixture
  `NEG-DIGEST-03` expects a 1-byte edit to `receipt.reason` to fail
  envelope `integrity.digest` (`verify_receipt_digest`), but A-47
  explicitly leaves whether `integrity.digest` hashes `{"receipt": ...}`
  or the inner `receipt` undecided. Per the K3 brief, the verifier must
  not embed an undecided reading: `R-08` (and `P-05`) is reported as
  `NOT DERIVED (A-47 OPEN)` skip. On a signed receipt the tamper is
  still rejected by `L-02` (the ed25519 signature covers
  `{integrity, receipt}`); on an unsigned placeholder receipt no digest
  check fires. This is the exact K2xK3 interface gap caused by A-47,
  reported openly rather than silently picking `reading_a`. The same
  gap on the unsigned ack envelope is filed as **A-48** (`ACK-02` skip).
- **f18（load/import output context needed for full §1.2 projection，
  K3 round）**: static manifests alone may legitimately carry both a
  tombstone and a record for the same id (f12 control: accepted at
  ingest, filtered at load). Full projection checks (`T-05`/`T-06`
  loaded-output exclusion, `C-04` truncated re-digest accounting,
  `W-03` post-import store-side removal) therefore evaluate whenever a
  `store`, `post_state`, or `load_result` artifact is supplied, and
  otherwise report what context was absent. Runtime-only clauses
  (§1.2.3 flock serialization, §1.2.5 recovery scan error split,
  §1.2.6 key-loss/rotation lifecycle, §1.2.8 pending retry queue) and
  L3 derived-artifact erasure (no v0.1 proof schema;
  `derived_artifacts_verified` is const false) are likewise reported as
  NOT DERIVED skips, giving 14 skips out of 42 catalog checks. (Updated
  2026-12-14 micro-fix: 16 skips out of 42 on the clean signed sample
  after `R-02`/`P-02` preimage legs became `A-49 OPEN` skips; see f16.)
- **f19（A-47/A-48/A-49 convergence，R3-c round 2026-12-27）**: the K2
  demo (`reference_store.py`) and the K3 known-vector fixtures
  (`tests/test_reference_verifier.py::_sign_envelope` / `_make_ack`)
  emitted the `{"receipt": ...}` / `{"ack": ...}` wrapper digest and a
  hardcoded zero `key_id`, diverging from the mbcp runtime and from
  PROTOCOL.md §4.1/§4.3/§4.4 (all three pins are Isaac rulings
  2026-12-16). Converged everywhere to the pinned readings: envelope
  `integrity.digest` over the INNER body, `key_id` = SHA-256(raw 32-byte
  pubkey)[:16] (the demo derives it honestly even from the all-zero
  placeholder pubkey — it names the placeholder, nothing more),
  `tombstone_digest` = `canonical_sha256(embedded tombstone)`, top-level
  `target_id`/`reason`/`derived_artifacts` exact mirror, and
  `tombstone_digests` pre-sorted by canonical SHA-256. The demo roll-up
  moves from `21 pass / 1 fail / 20 skip` to `25 pass / 1 fail /
  16 skip`; the only failure remains the honest L-02 all-zero
  placeholder signature (f16). This resolves f11 and f17; no mbcp
  runtime change was made or needed.
- **f20（B-01/B-02/B-03/W-06 DERIVED conversion, R3-c round
  2026-12-27）**: A-34/A-35/A-40/A-46 were PINNED (Isaac rulings
  2026-12-16, normative text commit `5421f16`) but the catalog still
  reported the four checks as OPEN skips. They now enforce:
  `B-01` recomputes the per-class budget as min `max_chars` over merge
  winners only (needs co-supplied bundles + load_result); `B-02`
  verifies every loaded record IS the cross-manifest merge winner
  (duplicate bundle.id manifests all participate); `B-03` rejects
  load-path manifests without a valid `bundle.id`; `W-06` makes no
  temporal judgement on the opaque `consent.retention` string and
  schema-validates manifest-level `retention_window` blocks instead.
  Summary moves to **42 checks — 36 DERIVED, 6 NOT DERIVED (SKIP)**
  (X-01..X-04 runtime-only, L-01 no v0.1 L3 proof schema, P-06
  conditional on a supplied accept-list).
- **f21（kit snapshot vs repo core tier, R3-c note）**: the kit
  scenario snapshot (`starter_kit/scenarios/`, 27 files) still matches
  the repo core tier byte for byte after R3-b2/R3-b3 (sc_kit_31 green);
  the new PRP-05 propagation scenario is harness tier and does not
  enter the core snapshot, so no snapshot regen was required for it.
  The KIT_MANIFEST.json regeneration in this round covers kit_version
  0.3.0 plus the reference_verifier.py / verifier_checks_catalog.md /
  PROTOCOL.md hash pins.
