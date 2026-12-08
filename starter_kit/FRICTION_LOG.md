# Starter Kit Friction Log (K1 round, 2026-12-08)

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
