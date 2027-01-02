# agent-memory-bundle — MBCP

> MBCP (Memory Bundle Conformance Profile) is an executable test suite that answers one question about an AI agent's memory: **does it do what it claims — especially when you delete something?** You get 603 machine-checkable cases and a four-function public API (`load`, `import_bundle`, `canonical_bytes`, `canonical_sha256`). Point it at your own implementation: either it reproduces the same deterministic results, or it fails and tells you which case failed. We don't ship a memory format and we don't ship an agent — we're the examiner. Honest status: v0.1 draft (not frozen), results are self-reported runs on a stated commit, no accreditation exists yet, and signed evidence arrives with L4. Zero dependencies: `python3 tools/run_scenarios.py`.

Three terms used everywhere below: a **record** is one memory item with a digest; a **bundle** is a versioned container of records (plus tombstones and receipts); a **tombstone** is the deletion marker that starts the provable-deletion chain.

![mbcp suite](docs/conformance/badge.svg) — deterministic suite results: [docs/conformance/RESULTS.md](docs/conformance/RESULTS.md) (self-reported runs on the stated commit)

## Use cases

- **Compliance / DPO**: when a data subject invokes erasure (GDPR Art. 17), point the suite at your memory stores and get machine-checkable receipts that show the deletion signal reached every bundle — replayable evidence, not screenshots.
- **Framework developers**: before you claim "our memory is portable", run the 603-case suite against your own implementation; the conformance failures tell you exactly which semantics you got wrong (load ordering, merge ties, budget pressure).
- **Multi-agent middleware**: when memory moves between agents or vendors, MBCP grades whether loads stay deterministic under reordering and whether deletions propagate — the two failure modes that silently corrupt shared memory. Worked example: [docs/USE_CASE_EMPLOYMENT_TRANSITION.md](docs/USE_CASE_EMPLOYMENT_TRANSITION.md).

> **English.** MBCP is a neutral, UMP-compatible conformance profile for agent memory: a machine-checkable spec, an executable test suite, and deletion-evidence tooling. We don't build memory formats or agent runtimes — we build the examiner.
>
> **Try it:** pure Python 3.11+ stdlib, zero dependencies:
> ```bash
> python3 tools/run_tests.py        # 574 unit tests
> python3 tools/run_scenarios.py    # 40 conformance scenarios
> ```
> What makes it different: **provable deletion** (tombstone-first semantics, crash-safe receipts, cross-root propagation — GDPR Art.17-grade evidence, not a tombstone flag), **deterministic cross-bundle load** (budgeted, order-independent, digest-tie-broken), and a **suite that is itself the product** (rerunnable against any conforming implementation). Honest limits up front: artifacts are digest-chain-integrity only until L4 signing — see [SECURITY.md](SECURITY.md).

> **MBCP = Memory Bundle Conformance Profile** — 一個 UMP-compatible 嘅中立 conformance profile + 可執行測試套件 + 刪除可證（GDPR Art.17）evidence tooling + importers。
> 我哋唔造記憶格式，唔造 agent runtime——我哋做**考官**。

## How MBCP differs

- **vs PCP (Portable Context Protocol)**: PCP specifies a protocol between live servers; MBCP specifies bundle-level semantics and grades any implementation with a rerunnable suite. We read PCP's erasure requirements and cite them where they inform ours. (Second-hand summary — re-check the PCP spec text before quoting this comparison externally.)
- **vs ACB / agmi**: report-format alignment only, not adoption — our L1–L4 deletion tiers are unrelated to any external conformance ladder using similar labels.
- **vs writing your own unit tests**: our checks are pinned to SPEC clause ids, and `tools/prove_red.py` re-runs them against deliberately broken source (46 mutations, all must turn red) — a green suite that cannot fail proves nothing.
- **vs a "tombstone flag"**: a flag proves a marker was written; MBCP's receipts prove reach (which bundles received the deletion signal) with an append-only journal and digest chain.

## 權威性聲明（"not a vendor format"）

- 本 spec 唔重複定義 UMP（Universal Memory Protocol）；本 spec 係 **UMP 之上嘅 conformance profile**，補足 UMP 未定義嘅三個窿：①跨 bundle deterministic load budget／合併語意 ②刪除可證（proof-of-reach，唔只係 tombstone flag）③可重跑嘅中立測試套件。
- 與 Agent Skills（progressive disclosure）嘅關係：skills 管 per-repo 漸進載入；MBCP 管**跨 bundle** 嘅載入裁決。兩者互補唔重疊。
- 本 project 無 vendor 席位；governance 見 [GOVERNANCE.md](GOVERNANCE.md)。

## Quickstart

純 Python 3.11+ stdlib，零第三方依賴：

```bash
git clone https://github.com/Onleung2002/agent-memory-bundle.git
cd agent-memory-bundle
python3 tools/run_tests.py         # 574 unit tests (~5 min on 4-core)
python3 tools/run_scenarios.py     # 40 conformance scenarios (~15 s)
```

- 讀 [SPEC.md](SPEC.md)——尤其 §1（語意裁決）、§3a（公開 API 契約：`load` / `import_bundle` / `canonical_bytes`）。
- 對住 `tests/scenarios/*.yaml` 寫你自己嘅實作（**唔參考 `mbcp/` 源碼**——conformance 嘅意義在於獨立實作）。
- 提交 implementation report 入 conformance registry；流程見 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 現狀（v0.1，未凍結）

> **Status you can quote**: 603/614 passing, self-reported on the stated commit, rerunnable by anyone. **Zero independent external implementations have passed the full suite so far** — G1 (2027-01-31) targets two. Until then the spec stays v0.1 and unfrozen.

- ✅ M1：bundle schema + canonical + deterministic load/merge
- ✅ M2：ChatGPT/Hermes importers + L1 刪除服務（tombstone-first、crash recovery、truthful receipts）
- ✅ M3：SPEC 精確化（31 條歧義閂）+ L2 跨 root propagation（pack/ack/journal）+ receipt supersession chain
- ⏳ M4：L4 簽名（ed25519）、conformance registry、handover 完整流
- Milestone 詳情：[docs/MILESTONE_M2.md](docs/MILESTONE_M2.md)、[docs/MILESTONE_M3.md](docs/MILESTONE_M3.md)
- ✅ RFC-A：external anchor tool（`anchor/`）——deletion receipt digest 嘅第三方 RFC3161 timestamp 錨定（std-lib 提交 + openssl 驗證），設計 doc [docs/RFC_anchor_tool.md](docs/RFC_anchor_tool.md)、用法見 [anchor/README.md](anchor/README.md)

MBCP’s L1–L4 refer to deletion tiers (in-bundle deletion, cross-bundle tombstone propagation, erasure proof, erasure receipt) as defined in SPEC.md §1.2; they are unrelated to any external conformance ladder using similar labels (e.g. agmi’s L0–L4). (see docs/conformance/RESULTS.md §Reporting alignment)

## 誠實嘅限制（讀完先用）

- 本 project 嘅 artifact（receipt、pack、ack）目前提供 **digest-chain integrity only**——無簽名前，tamper-evidence 建基於 root writer 自己唔偽造，**唔係防偽保證**（L4 ed25519 進行中，見 [SECURITY.md](SECURITY.md)）。
- 「刪除可證」係 machine-checkable 收據語意，唔係法律意見；GDPR Art.17 適用性由你嘅 DPO/律師判斷。
- Machine unlearning（runtime 記憶體、衍生快取、模型權重）唔喺本 spec 範圍（SPEC §5）。

## Kill Criteria（寫死；CI 依此判 GO/NO-GO）

1. 12 個月內 **<2 個非自家 producer** 通過 L0 round-trip → 格式前提不成立，轉純 importer/刪除取證工具（退路本身有價）。
2. 任何主流 runtime 開放原生 state export 或 MCP 加 memory primitive → 放棄格式所有權，轉 migration/evidence 層。
3. CSA 出 memory supplement / Vanta 出 MEM test pack → 轉做其 verifier 網絡或「刪除取證」深水 niche。
4. 2028 年 <15 付費 logo 且 ACV <$40k → 商業模型不成立。

新嚟實作者：由 [docs/G1_ONBOARDING.md](docs/G1_ONBOARDING.md) 一頁開始（clean clone → selfcheck → 全套三命令 → run record）。

## Proving the checks go red

A green suite only means something if the same suite can go red when a pinned rule is broken. `tools/prove_red.py` makes that failure mode rerunnable by anyone:

```bash
python3 tools/prove_red.py
```

For each case it applies one exact source mutation to a clean working tree (consent-rule flip, merge tie-break reversal, tombstone journal write-order inversion, ed25519 malleability scalar check, kit badge-eligibility loosening, and more), runs the smallest test command expected to catch it, and asserts the command fails. A mutation the suite cannot see is printed `STAYED GREEN` and fails the run — the tool refuses to run on a dirty tree and restores every mutated file per case. The last line is a receipt bound to the stated commit: `prove-red v1 commit=<sha> cases=N red=N stayed_green=0`. Note: if the process is hard-killed (SIGKILL/power loss) mid-case, the in-flight mutation may remain applied in the working tree (`finally` cannot run) — check `git status` and restore only the file named by the last case; a subsequent run refuses to start on a dirty tree rather than guessing.

What this shows: at the stated commit, this repo's own pinned checks go red on these specific mutations — self-reported, rerunnable by you against any checkout. What it does not show: a red-proof re-verifies nothing about the outside world or about any deployment; the actual protection surface is the suite itself plus the registry Evidence Pack, and this tool is not a substitute for either.

## 開發紀律

- Test-first：未過測試唔算完成；**test-count guard**——任何 commit 令測試數目下跌而無對應 spec 修訂 = CI fail。
- 每季用「故意失敗 candidate」驗證個 gate 真會 fail（防 skipped/neutral check 假綠）。
- Fixtures 只用 synthetic/公開 corpus——本 project 講 consent，唔可以自己漏 PII。
- Spec 保持 v0.1 直至 **≥2 個獨立實作**通過同一 suite 先凍結。
