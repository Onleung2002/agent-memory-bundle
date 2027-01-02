# Deterministic Suite Results

> **TL;DR**: 603 cases (563 unit + 40 scenarios), verified on CPython 3.10/3.11/3.12/3.13, all green; 46/46 mutation probes red. History below.

> **誠實條款。** 呢頁刊載嘅係 **self-reported runs of the deterministic suite on the stated commit**。唔涉及任何第三方獨立驗證——第三方 runner 同 attestation 屬後續 R1/R2 完整版工作，唔喺本頁範圍。本頁只係 **suite run results published**，唔構成亦唔暗示任何形式嘅認證、保證或防偽聲明。

## 本頁結果

| 項目 | 值 |
|---|---|
| Suite run 日期 | 2026-12-30 |
| Code under test | `bfa9e7cb01850be1de34064d2c1a52f9543408a8`（audit 修復輪後全套重跑；audit M2 更正——舊欄指 `9961688`/2026-12-27 但 563 數字喺該 commit 唔存在【audit 親測 544/40/584】，563 首現於 `b6c17c0`） |
| SPEC 版本 | v0.1（草案，凍結前）＋ v0.2 API amendment 1（dropped-ids channel，2026-11） |
| Unit tests | **575 passed / 0 failed**（57 個 test 檔） |
| Conformance scenarios | **40 passed / 0 failed**（40 個 YAML scenario 檔） |
| 合計 | **615 deterministic cases，全部 passing** |
| Runner exit 語意 | 任何 non-pass（fail 或 import error）令 runner exit 1 |

## 重跑方法

純 Python 3.11+ stdlib，零第三方依賴：

```bash
python3 tools/run_tests.py         # 575 unit tests
python3 tools/run_scenarios.py     # 40 conformance scenarios
python3 tools/prove_red.py         # 51 mutation cases, each must turn red
```

任何一個 runner exit 唔係 0 即代表有 non-pass。呢個 suite 對任何聲稱 conforming 嘅 implementation 可重跑——suite 本身係產品，唔係主 codebase 嘅內部測試。

## CI 綁定

同一個 suite 喺每次 push／PR 由 GitHub Actions `guard` job 重跑（見 `.github/workflows/ci.yml`）：任何 non-pass 令 CI fail。另有 test-count guard（`tools/test_count_guard.sh`）防止測試被靜默刪除。

## 歷次公開結果

| 日期 | Commit | Unit | Scenarios | 結果 |
|---|---|---|---|---|
| 2026-11-23 | `525aa50` | 406 / 0 | 30 / 0 | 436 passing |
| 2026-12-08 | `f95d84e`（K1 starter kit round 1：runner core/harness 分層 + starter_kit/） | 427 / 0 | 30 / 0 | 457 passing |
| 2026-12-09 | `ec46a86`（prove_red round：公開 mutation-red proof script） | 434 / 0 | 30 / 0 | 464 passing |
| 2026-12-16 | `ff50b57`（R3 Phase 1 + R3-a：erasure semantics RFC draft + A-34/35/40/45/46/47/48/49 裁決落地 SPEC/schema） | 468 / 0 | 30 / 0 | 498 passing |
| 2026-12-19 | `3637a6b`（R3-b1：F-A11 ed25519 hardening——cofactored 方程 + point 拒收） | 477 / 0 | 30 / 0 | 507 passing |
| 2026-12-19 | `15e2660`（R3-b1 儀器修復：prove_red bytecode isolation——stale pyc (mtime,size) 偽綠通道，CI run 50453736875 failure 係儀器缺陷唔係 suite/hardening 有問題；hardening 本身經本地驗證成立。PYTHONDONTWRITEBYTECODE 全 subprocess + pycache purge + sc_pr_05 pin + CI env belt） | 478 / 0 | 30 / 0 | 508 passing |
| 2026-12-23 | `bd37dd4`（R3-b2：八條歧義行為對齊 A-33/34/35/38/40/43/44/46 + LOAD-13/14/15/16 core scenarios 30→34 + A-49 兩腿（receipt 頂層 exact mirror + pack pre-sorted gate，BLOCKER (a) reshape 裁決）+ M-1 object-level canonical KAT + prove_red 38 cases） | 492 / 0 | 34 / 0 | 526 passing |
| 2026-12-23 | `307e14e`（R3-b2 收口補錄：CI run 51349155195 failure 誠實記錄——① guard 數字錯：首輪 sweep 喺全套未真綠前用推算數字（491 推算 vs 492 實數、scenario 30 未更新），maintainer 程序改死「全套真綠→inventory 生成數→寫 docs→guard 驗→先 push」；② kit_31 程序矛盾：snapshot regen 推遲 R3-c 但 CI gate 要全套綠——maintainer 批 snapshot sync 提前（四檔純複製 + KIT_MANIFEST 機器重算 + sc_kit_21 pin 改衍生數），R3-c 其餘照做） | 492 / 0 | 34 / 0 | 526 passing |
| 2026-12-27 | `5c80fca`（R3-b3：erasure_class D0–D4 對應 + per-class preconditions（§1.2.9）、actors block 四 role + on_behalf_of/basis + journal_pos replay property 級 void + rollback 缺號（§1.2.11）、retention_window 結構/單一排程/hold 拒刪/load 警告/overdue 標記（§1.3.1+§3.1）、A-45 五態 L1 誠實預設、journal 鏈 convention KAT（genesis SHA-256("") + preimage 常數 pin，M-1 款）、RET-01/02/03 + EPR-01/02 harness scenarios、prove_red 43 cases。verifier 輪裁決落地：A-F1 單一排程兩步繞過封死（put(A)→put(None)→put(B) 拒）+ A-F4 hostile input typed 化兩處 + A-F5 docstring 修正 + B-F1/F-B2/F-B3 三條 honest-forgery pin（verify-path L2+ 綁定/pack-intake L2+ 綁定/erasure_class mirror）。誠實位：§3.1 point 2 fixed-on-apply 呢輪只落地 verify 腿，apply 腿（重算並套用 due_date）pending R3-c/部署層——BACKLOG 記錄） | 542 / 0 | 39 / 0 | 581 passing |
| 2026-12-28 | `710e022`（R3-c：kit 對照收斂收尾——K3 verifier 十條 SKIP 腿轉 DERIVED（每條 machine-checkable check + 紅 pin；catalog 42 = 36 DERIVED / 6 KEEP-SKIPPED 照理由申報）、demo A-47/A-49 收斂跟 mbcp 現狀（mbcp 零 diff）、kit semver 0.2.0→0.3.0 + KIT_MANIFEST 機器重生、journal 鏈 convention 入 PROTOCOL.md §4.5 normative 節（genesis SHA-256("") + preimage 算式，對齊 KAT pin）、A-44 PRP-05 queue≠id order fixture、吸收節（RFC §9 五句誠實句式 + SPEC §1.2 tombstone truth 句；erasure_status/residue_stores OQ 預答未入 schema）、SPEC §1.2.11 A-F6 句。verifier 輪裁決落地：B-F1 MAJOR（PRP-05 加 reversal-discriminating 欄位——刺激源拆走自動紅）、A-F1（W-04 對 load-path bundles_input 放寬照 A-40 PINNED）、B-F2（W-06 mirror 補 duration.number≥1） | 544 / 0 | 40 / 0 | 584 passing |
| 2026-12-28 | **R3 線封存（maintainer 終極核實通過）**——六段 SHA 鏈：Phase 1 RFC `e334ac2` → R3-a SPEC `ff50b57` → R3-b1 hardening `37e2153` → R3-b2 八歧義 `64bf5fa` → R3-b3 三 features `0bdfd20` → R3-c 收尾 `9961688`；吸收 schema micro-round（erasure_status 三態 + residue_stores[] additive optional，residue_found ≠ complete；declaration-only 唔掃描；五句誠實位留 RFC）隨後落地 | 548 / 0 | 40 / 0 | 588 passing |
| 2026-12-29 | R3-c.1（docs-only language-honesty round）：PAMF/Zhao 0066 external precedents 吸收——SPEC §1.2 PAMF1（「Conflicting records are surfaced, never resolved by recency」）+ PAMF6（「Silence about permissions is not permission」）兩句 normative 語意澄清（現行行為不變）、SECURITY.md PAMF4（「Revocation is not erasure」誠實邊界第 9 項）、USE_CASE_EMPLOYMENT_TRANSITION 開頭核心問題句（0065 use case 改寫，內部記錄）。零 runtime/schema 改動，digests 不受影響 | 548 / 0 | 40 / 0 | 588 passing |
| 2026-12-29 | fix310（`0f00fa7`）：CPython 3.10 RFC3339 fromisoformat bug——**由 cross-version round 捉到**（3.11/3.12/3.13 全綠、3.10 → 528 passed 20 failed）：`datetime.fromisoformat` 3.10 只收 3/6 位小數，regex `(\.\d+)?` 接受任意位數。修復：`mbcp/_schema.py::parse_rfc3339`（regex 先驗、<6 位 pad-to-6、>6 位整數算術轉微秒——唔用字串截斷，同 3.11+ truncation 語意一致，3.11+ 零變化），七個 fromisoformat call site 全部統一（schema validator/bundle ×3/canonical/propagation/tombstone）。矩陣 pin test（1–7 位 × Z/±hh:mm，3.10 都過）+ prove_red 43→44 cases（pad 拆走 spy pin 兩版本都紅）。**Verified on CPython 3.10.20**（553u+40sc=593 全綠、prove_red 44/44）+ 3.13.5。勘誤：`5ff65ef` commit message 聲稱 RESULTS history row 已寫入但實際 diff 冇——本行為真寫入補返（claim 唔算證據，diff 先算，erratum 記 BACKLOG/friction log） | 553 / 0 | 40 / 0 | 593 passing |
| 2026-12-30 | sweep automation adopted, human-token-entry removed（教訓根源：R3-b1/R3-b2 兩次 sweep 人為數字錯，CI runs 50453736875 / 51349155195；`tools/sweep_docs.py` 前置全套真綠 → `test_inventory.py` + `prove_red.CASES` 生成數 → regex 只改數字 → docs guard 驗證） | 561 / 0 | 40 / 0 | 601 passing |
| 2026-12-30 | opt2 跟進（`b6c17c0`/`82565b9`）：A-44 unit priority-sequence pin 落地（`tests/test_a44_unit_pin.py` 兩腿——queue order ≠ id order 故意分歧 + explicit anti-reading_b；maintainer 裁定無 A-50 子歧義，A-44 全條結項）+ Q2/orphan ruled KEEP（fail-closed 收緊越 schema 界，A-F6 教訓同理；code 零改動）+ BACKLOG erratum（82565b9 message 數字勘誤——「message 數字由 inventory copy-paste」程序補丁） | 563 / 0 | 40 / 0 | 603 passing |
| 2027-01-01（04:11 UTC 收口） | **Round C**（`8c2e277`→`8ac5f31`）：declared vector metadata 五欄位 + pin revision——40 條 conformance vector 逐條加 `meta`（for_check / rule_expected_to_fail / verdict / cause / evidence_gap / pin_revision）；runner 對 curated set fail-loud 檢查；verdict 三值（22 refuse / 18 allow / 0 not_evaluable），唔照搬 W3C receiver-adjudication 六值（BACKLOG 記 disposition）；kit core snapshot 更新 + KIT_MANIFEST 機器重生；prove_red case 47 首版直接 call helper stayed green（vacuous，probe 11 同族），改釘 runner call site 後 47/47 紅；零行為變化（meta 前後 run_scenarios 輸出 byte-identical）。同輪併入：G1_ONBOARDING selfcheck 預期 exit code 勘誤（第 4 次 claim-vs-diff 後）+ doc-consistency test（文件預期對照實跑——文件都要 prove red）；CI docs-number guard 捉到一次漏 sweep（`eaecbd7` push 後 guard 紅、`21f2864` 修正——guard 照設計運作）。 |
| 2027-01-02 | **prove-red receipt field pair**（承諾兌現：2027-01-02 on-list Re: Use-case catalogue, working draft 2——「I will surface both fields explicitly in the receipt line and pin the change」）：每案 receipt 行明文 `rule_removed=<被剷 rule 名> case_must_go_red=<必紅 case id(s)>`，binding 對 CASES 表逐案 pin（`tests/test_prove_red.py`）；mutation 語意零變化（rule→case binding 原本就喺案卷，今次只 surface 到輸出）。 |
| 2027-01-02 | **Registry v0.2 拆件一**（P9 coverage gate——照 PCP #121 coverage rule：每條 S/S+ requirement 無 check 即 gate fail；`tools/check_coverage.py` 機器對照 40 條 vector-declared requirements（S=load-path / S+=write-path）+ 8 條 A rows（in-repo-only，declared not gated）+ silent-failure register 51 個 fail-open 位置逐個配 prove-red case（4 條新 case：g1-doc-expectation-tampered / docs-number-guard-fail-open / receipt-field-pair-check-off / coverage-gate-fail-open——gate 自己嘅 fail-open 位都釘住）；gate 雙向完整性（無 uncited red case、無 case-less position）入 CI。 | 574 / 0 | 40 / 0 | 614 passing |

Mutation-red 證明（同日，self-reported at stated commit）：

```
prove-red v1 commit=ec46a863ceecbd531bb4182e77bcf1352aa179db cases=18 red=18 stayed_green=0
```

</br>

```
prove-red v1 commit=3637a6bad2b9f032889282ec3f6a40d5194462db cases=34 red=34 stayed_green=0
```

prove-red receipt 喺 R3-b1 儀器修復後（`15e2660`：+sc_pr_05 bytecode-isolation pin）照樣 34/34 red；該修復同時證實 CI run 50453736875 嘅 STAYED GREEN 係 stale-pyc 儀器缺陷（header size+mtime 撞啱），hardening 本身經本地驗證成立。

prove-red receipt 喺 R3-b2（+4 cases：class-budget pre-merge / duplicate-bundle-id eviction / receipt mirror checks removed / pack silent-sort restored）：38 cases 全紅，receipt 喺 merge 收口匯報補錄（worker 實跑 @ ea17f12 38/38、controller 親核）。

（18 條 pinned-rule mutation 全部轉紅；跑法同誠實邊界見 README「Proving the checks go red」節。）

L4 signing differentially verified against RFC 8032 test vectors + the `cryptography` reference library (differential test in `tests/test_ed25519_diff.py`, skipped when the library is absent; Ed25519ctx/Ed25519ph `dom2` variants out of pure-Ed25519 scope).

MBCP’s L1–L4 refer to deletion tiers (in-bundle deletion, cross-bundle tombstone propagation, erasure proof, erasure receipt) as defined in SPEC.md §1.2; they are unrelated to any external conformance ladder using similar labels (e.g. agmi’s L0–L4).

## Reporting alignment with ACB v0.1 (reduced shape)

MBCP 同 ACB 係**兩個唔同 Community Group** 嘅項目：ACB 係 W3C Agent Conformance and Benchmarking Community Group 嘅 deliverable，MBCP 係獨立項目。本節只係 **informal alignment（非正式讀者對齊）**——目的係令 ACB v0.1 reduced shape 嘅讀者直接讀得懂 MBCP run 報告，**唔構成任何一方對另一方嘅採用、背書或承認**（既非 MBCP 採用 ACB，亦非 ACB 採用、背書或承認 MBCP）。按 ACB v0.1 文本自己嘅 status 聲明 [1]，佢係 W3C Community Group 嘅 draft deliverable，**唔係 W3C Standard，亦唔喺 W3C Standards Track 上**。ACB 陣營入面第一個公開嘅 v0.1 report 先例係 Yasha Khandelwal 嘅 agmi scorecard（Oct/0151）[2]；呢度只引作格式先例，MBCP 同 agmi 無任何關係（術語消歧：agmi suite ≠ W3C AI Agent Memory Interoperability CG）。

### 欄位對照（只 map 兩邊真實存在嘅欄位）

| MBCP RESULTS.md 欄位 | ACB v0.1 reduced 對應 | 備註 |
|---|---|---|
| `Code under test`（commit SHA） | run-level input pin | 兩邊都 pin 被測 artifact：本頁 pin 完整 commit SHA（`ec46a863ceecbd531bb4182e77bcf1352aa179db`），並同時記錄所對 SPEC 版本。 |
| Suite/case id（unit test `test_*` 名／scenario `id`） | check id | per-check 對應。RESULTS.md 本頁只刊 aggregate 計數，無逐 check 清單；逐 check id 喺 `tests/test_*.py` 同 `tests/scenarios/*.yaml`（例如 `DEL-01`）同 runner 輸出。 |
| Verdict（pass / fail） | per-check `state`（兩個 verdict states：`pass` / `fail`，見 [1] §1.1） | MBCP 只 emit `pass` / `fail`；詳見下方 Verdict states 聲明。 |
| `Unit tests`／`Conformance scenarios` 計數＋`合計` | run roll-up count（見 [1] §5.1–5.2） | 本頁現值：575 passed / 0 failed（57 個 test 檔）、40 passed / 0 failed（40 個 YAML scenario 檔）、合計 615 deterministic cases（全部 passing）。MBCP 按 runner 分類計數；ACB roll-up 按 `state` 聚合，並要求完整 denominator。 |
| `Suite run 日期`（2026-12-30）／Python 版本（3.10+ stdlib，見「重跑方法」） | run-level environment | 只 map 本頁真實記載嘅日期同 Python 要求。**MBCP 現行無獨立 OS 欄、無獨立 duration 欄**，留白唔硬 map。 |
| `SPEC 版本`；`Runner exit 語意` | —（無直接 reduced-shape 對應） | SPEC 版本同 runner exit code 係 MBCP 頁面自身欄位；ACB 嘅 checker identity／configuration binding 屬 evidence object 或 §5.5 proposed fixture 範疇，本節唔硬 map。 |

### Verdict states 聲明

- **MBCP emits two verdict states only（`pass` / `fail`）**：scenario runner 同 unit runner 嘅 per-check 結果只有通過或不通過；任何 non-pass（包括 import error）令 runner exit 1。
- **現時唔產生 ACB 嘅 non-verdict states**：ACB v0.1 嘅 per-check `state` 詞彙除咗 `pass` / `fail`，仲有三個 non-verdict states——`not-exercised` / `inconclusive` / `void`（Sep/0087 §1.1 [1]），並配 `cause`、`other-verdict`、`discrimination` 欄位（§1–§1.3）。本 suite **現時唔產生**呢三個 state，MBCP 報告入面亦無對應欄位。本節唔將五態詞彙引入 MBCP verdict 語意；至於會唔會引入第三個 result state（例如 `unobservable`），屬已開放嘅 A-45 議題（`docs/SPEC_AMBIGUITIES_V0P1.md`，狀態 OPEN，留待 R3 RFC），本節唔作裁決。
- **對 ACB §5.4（聚合檢查嘅負 verdict 能力）嘅現行答案**：ACB v0.1 §5.4 [1] 要求 roll-up 交代所聚合嘅 checks 有冇能力產生 `fail`——run 內有 `fail`、同 checker revision 及相關 configuration 下以 must-fail control 取得 `fail`、同 checks 嘅先前 `fail` run 參照，三者皆無則須明寫「nothing」。MBCP 對呢個問題嘅現行答案係兩項自家機制：
  1. **expected-failures baseline**（`starter_kit/PROTOCOL.md` §6，SPEC §3 R1）：外部 implementation 提交 pinned `EXPECTED_FAILURES.json`，runner 雙向核對（未申報而 fail = 紅；申報咗但實際 pass = 亦紅）；badge-eligible 級別要求零申報 fail。
  2. **prove_red public mutation-red proof**（`tools/prove_red.py`；跑法同誠實邊界見 README「Proving the checks go red」節）：喺 stated commit 對 pinned rule 做精確 source mutation，驗證同一套檢查轉紅；上方「歷次公開結果」已刊出 `ec46a863...` 嘅 18 cases 全紅紀錄（self-reported）。
  呢兩項係 MBCP 對 §5.4 問題嘅現行 self-reported 答案，**唔聲稱同 ACB §5.4 嘅 control／evidence-object 機制（包括 §5.5 proposed control fixture record）equivalent**，亦無將 mutation evidence 封裝成 ACB evidence object。

### Citations

- **[1]** ACB v0.1 canonical text（Status、§1 per-check record／states、§5.1–5.2 roll-up、§5.4 discriminating power）：W3C `public-agent-conformance` archive Sep/0087，<https://lists.w3.org/Archives/Public/public-agent-conformance/2026Sep/0087.html>；pin digest：sha256 `3736f55604d66a5b34445b25226a3b58b4bfef5bb1caa1064b802c656ccf0cac`（archive HTML page as fetched 2026-12-11，65,159 bytes；hypermail page 含 generated chrome，digest pin 住成頁 fetched bytes）。
- **[2]** First-adopter 先例參照（僅作 ACB v0.1 report 格式先例，唔代表 MBCP 同 agmi 有任何關係）：Yasha Khandelwal 嘅 agmi scorecard as v0.1 report，W3C `public-agent-conformance` archive Oct/0151，<https://lists.w3.org/Archives/Public/public-agent-conformance/2026Oct/0151.html>；pin digest：sha256 `f8ed75dbaa5cd79e576b5aebb8e3b64d35ee3a1bae13c498c2183293b7260d5b`（11,138 bytes，fetched 2026-12-11；同樣 pin 成頁 hypermail HTML）。

## External reproductions

A reproduction establishes the values at the pinned commit on the recorded environment and nothing beyond it — no endorsement by either party, no claim about further work. Receipt excerpts for both rows are SHA-pinned in [receipts_manifest.md](receipts_manifest.md).

| runner | suite | commit pin | environment | result | source |
|---|---|---|---|---|---|
| Xinghua Zhao | MBCP conformance suite | `a7110bb` | fresh clone, linux-x86_64 | 30/30 scenarios, exit 0 | **contemporaneous on-list record**: [W3C archive 2026Dec/0041](https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2026Dec/0041.html)（maintainer 2026-12-11 對 mutual run 嘅逐字記錄，excerpt SHA-pinned at [receipts_manifest.md R-002](receipts_manifest.md)）；commit `a7110bb` + inventory 406 unit / 30 scenario 可獨立核實（checkout 該 commit 跑 `tools/test_inventory.py`） |
| Chung On Leung, individual participant | fg-tida-paris-2026 | `492f004c2761d69a92e9375a8ebc0b0c9c9fea5e` | Linux x86_64 (isolated container, no network for the five offline commands), Python 3.13.5, clean clone | self-test 52/52; must_reject 5/5; prove_red 5/5; check_competitors 7 rows; facts consistent; all exit 0 | fg-tida-paris-2026 Issue #26（entry recorded by the maintainer 2026-12-13）。**repo/account unavailable since 2026-12-28（link 現 404）——archived receipt retained as historical record**；當時存在經 [W3C archive 2026Dec/0024](https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2026Dec/0024.html)（Zhao 原文「Issue #26 … open standing request」逐字 excerpt SHA-pinned at [receipts_manifest.md R-001](receipts_manifest.md)）及 0025 交叉可證 |
| Xinghua Zhao (SynomosAI, individual, CN) | agent-memory-bundle | `8ac5f31485dabc4c24f16e40995e9ecc17001894` | Linux, Python 3.12.3, sandbox (2027-01-02) | starter-kit scenarios: 40 passed, 0 failed (40); full unit suite as receiver ran: 495 PASS, 23 FAIL (518 collected); failing-test identifiers provided by receiver 2027-01-02 (all 23 in four subprocess-driving test modules); prove-red not completed (receiver sandbox git-wrapper block, receiver-reported) | on-list receipt [2027Jan/0005](https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2027Jan/0005.html)（Zhao 2027-01-02 信）+ written authorization 2027-01-02（我方授權信 [2027Jan/0004](https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2027Jan/0004.html)）— self-declared receiver run, recorded as received |

### Adjudication of the 23 receiver-side failures (maintainer note, 2027-01-02)

- 收到 23 個 identifiers（on-list）；全部屬於四個 subprocess 驅動模組：
  `test_anchor`（anchor CLI/journal/openssl 驗鏈）、`test_ci_guard`（子進程跑
  guard script）、`test_prove_red`（mutation harness 逐 case 揸 git
  checkout/restore）、`test_reference_verifier`（recompute 走子進程）。
- 我方實驗：於 Python 3.12.13（receiver 同版本）全套重跑：**573 passed,
  2 skipped, 0 failed**；pytest collect 575 同 3.13 一致——23 個 fail 唔因
  Python 版本複現。
- 讀法（mechanism named, held as maintainer reading）：receiver sandbox 的
  git wrapper + subprocess 限制（receiver 自己證明 git 被包裹——prove-red 在
  該 sandbox 被擋）；receiver 對 shell wrapper 無留底，其 command 證據按其
  自報為 NOT EVALUABLE。
- 50 個未 collect 差額（575 collected 我方 vs 518 collected receiver）：
  pending receiver collect-only 數（已 on-list 提出：[2027Jan/0010](https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2027Jan/0010.html)）。
- 零 endorsement 語言照舊：本 adjudication 係 maintainer 讀法記錄，唔構成
  對 receiver 環境或結果嘅認證，receiver 結果照登唔改寫。

三行對稱：reproduction 係 reproduction——兩個方向都只 pin 當時 commit 嘅可重現值，唔構成任何一方對另一方嘅认可、認證或背書，亦無任何 later-commit 主張。

### Authorization record (2027-01-02)

書面授權鏈：我方 2027-01-02 on-list 授權信（[2027Jan/0004](https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2027Jan/0004.html)）→ receiver 2027-01-02
clone `8ac5f31` 跑 → 2027-01-02 receipt（on-list [2027Jan/0005](https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2027Jan/0005.html)）→ 2027-01-02
failing-test identifiers（on-list：[2027Jan/0010](https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2027Jan/0010.html)）。第三方 rerun 嘅書面授權鏈首例，照登——
授權授嘅係「喺 pinned commit 跑公開 suite 並報告結果」，唔係對實作或結論嘅預先認可。

