# External receipts manifest (SHA-pinned)

Every externally-visible receipt this project cites is pinned in-repo:
the excerpt files under `receipts/` are byte-frozen evidence copies with
SHA-256 recorded here, so a dead upstream link can never silently
sever the evidence chain (see RESULTS.md §External reproductions and
the 2026-12-30 moat red-team analysis, Top-5 item 1).

| id | artifact | sha256 (UTF-8 bytes) | source | collected | evidences |
|---|---|---|---|---|---|
| R-001 | `receipts/R001_issue26_context_0024.txt` | `2a20e23236aa5a7b657ff039a48df09c3c5f8696b61547b93ba6964c69282bf4` | W3C list archive 2026Dec/0024 | 2026-12-30 | fg-tida-paris-2026 repo + Issue #26 existed 2026-12-09 (standing re-run request); context for RESULTS External row 2 |
| R-002 | `receipts/R002_mutual_run_a7110bb.txt` | `e24070431a81a8f32aa0cf5cfcb321cc8f0bec73822ae761969e809b54954f30` | W3C list archive 2026Dec/0041 | 2026-12-30 | maintainer's contemporaneous on-list record of the mutual run: MBCP suite @ `a7110bb` re-run externally, 30/30 scenarios, exit 0 (RESULTS External row 1) |
| R-003 | RESULTS.md §External reproductions row 1 (verbatim, as of 2026-12-30) | `ROW1_SHA_PLACEHOLDER` | in-repo | 2026-12-30 | the annotated reproduction record itself |
| R-004 | RESULTS.md §External reproductions row 2 (verbatim, as of 2026-12-30) | `ROW2_SHA_PLACEHOLDER` | in-repo | 2026-12-30 | the annotated archived receipt itself |

Rules:
- Receipts are historical records, never re-written: a correction is a
  new row here + a RESULTS annotation, never an edit to a collected
  excerpt file.
- `a7110bb` and the inventory numbers it implies are independently
  checkable in-repo (`git checkout a7110bb && python3 tools/test_inventory.py`).
- New external receipts enter this table with their excerpt file and
  sha256 at collection time.
- Self-reported run receipts (prove-red) carry a declared field pair
  per case: `rule_removed=<removed-rule name> case_must_go_red=<case
  id(s)>` — one exact rule removed per case, bound to the case id(s)
  that MUST go red when it is removed. Field pair adopted per the
  2027-01-02 on-list exchange (Re: Use-case catalogue, working draft
  2; Zhao's synthetic grid consumes the rule->case binding) and pinned
  in tests/test_prove_red.py against the CASES table.
