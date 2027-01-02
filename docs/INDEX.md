# docs/INDEX.md — reading order

46 markdown files live in this repo. Three routes, pick by intent.

## The 5-minute route (decider / evaluator / journalist)

Start here if you only have five minutes:

1. **README.md** — the 30-second version is the first block; then
   "Use cases" and "How MBCP differs".
2. **docs/conformance/RESULTS.md** — TL;DR line at the top, then the
   "本頁結果" table (current suite state), then rerun commands.
3. **SECURITY.md** — "誠實嘅威脅模型" (honest threat model): what the
   artifacts do not claim.
4. **docs/HONESTY_OPEN_ITEMS.md** — what is still open, in project's
   own words.

TL;DR of the whole project: a 603-case deterministic suite (4 Python
versions verified) that grades agent-memory implementations on
portable loads and provable deletion; zero independent external
implementations have passed the full suite so far (G1 target:
two by 2027-01-31).

## The implementer route (conformance target)

Day one:

1. **docs/G1_ONBOARDING.md** — one page: clone → selfcheck → full
   suite → run record. Read the exit-code expectation in §2 first
   (the demo selfcheck exits 1 on purpose).
2. **SPEC.md** — especially §1 (semantic rulings), §3a (public API
   contract: `load` / `import_bundle` / `canonical_bytes` /
   `canonical_sha256`). English abstract at the top; body is
   bilingual, normative text cites section numbers.
3. **starter_kit/README.md** + **starter_kit/PROTOCOL.md** — the
   subprocess JSON protocol and selfcheck/badge rules.
4. **starter_kit/verifier_checks_catalog.md** — every check the
   reference verifier runs, with SPEC clause pins.
5. Write your adapter against the scenarios in `tests/scenarios/*.yaml`
   (do not read `mbcp/` source — conformance means independence), then
   file a report: **docs/conformance/RESULTS.md** §External
   reproductions format; governance in **CONTRIBUTING.md**.

Deeper references when you hit them: **docs/SPEC_AMBIGUITIES_V0P1.md**
(every ambiguity and its ruling), **starter_kit/FRICTION_LOG.md**
(honest failure log), **fixtures/README.md** (negative fixtures).

## The evaluator/audit route (trust but verify)

1. **docs/conformance/RESULTS.md** — history table + rerun commands;
   every historical number is re-checkable at its stated commit.
2. **docs/conformance/receipts_manifest.md** — external receipts
   byte-frozen with SHA-256.
3. **docs/conformance/requirement_register.md** — requirement↔check
   coverage table (machine-gated by tools/check_coverage.py in CI).
4. **docs/conformance/silent_failures.md** — every fail-open position
   paired with its prove-red case.
5. **GOVERNANCE.md** — why "certified" is a banned word here.
6. **docs/BACKLOG.md** — every deferred item and ruling, dated.
7. **docs/REGISTRY.md** + **docs/registry/** — conformance records
   (self-declaration only; verify-attested means a verification
   session, not third-party accreditation).
8. **docs/USE_CASE_EMPLOYMENT_TRANSITION.md** — the worked scenario
   behind the design.

## Everything else (history / internal round logs)

Audits: docs/AUDIT_2026-11-08.md, docs/AUDIT2_2026-11-11.md,
docs/ext_sim_report_20261207.md.
RFCs: docs/RFC_*.md (erasure semantics, starter kit, anchor tool,
L2 reissuance, self-host, a21 dropped ids).
Milestones: docs/MILESTONE_M2/M3/M4.md.
Interop: docs/interop/he_fixtures_mapping_20261210.md.
Meta: docs/W3C_INTRO_POST.md, docs/MAINTAINER_INVITE.md,
CHANGES.md, HANDOVER.md, anchor/README.md, deploy/README.md,
importers/README.md, fixtures/deliberate_violation/README.md.
3. **GOVERNANCE.md** — why "certified" is a banned word here.
4. **docs/BACKLOG.md** — every deferred item and ruling, dated.
5. **docs/REGISTRY.md** + **docs/registry/** — conformance records
   (self-declaration only; verify-attested means a verification
   session, not third-party accreditation).
6. **docs/USE_CASE_EMPLOYMENT_TRANSITION.md** — the worked scenario
   behind the design.

## Everything else (history / internal round logs)

Audits: docs/AUDIT_2026-11-08.md, docs/AUDIT2_2026-11-11.md,
docs/ext_sim_report_20261207.md.
RFCs: docs/RFC_*.md (erasure semantics, starter kit, anchor tool,
L2 reissuance, self-host, a21 dropped ids).
Milestones: docs/MILESTONE_M2/M3/M4.md.
Interop: docs/interop/he_fixtures_mapping_20261210.md.
Meta: docs/W3C_INTRO_POST.md, docs/MAINTAINER_INVITE.md,
CHANGES.md, HANDOVER.md, anchor/README.md, deploy/README.md,
importers/README.md, fixtures/deliberate_violation/README.md.
