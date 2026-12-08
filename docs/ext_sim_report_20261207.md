# External Implementation Simulation Report（2026-12-07）

- 性質：G1「兩個外部獨立實作」嘅第一手入場障礙數據。controller docs-only 收錄（2026-12-08，Isaac 指令），零 mbcp/ 改動、零 SPEC 條文改動。
- 用途：K1（starter kit Round 1）brief 嘅根據。歧義條目已開入 `docs/SPEC_AMBIGUITIES_V0P1.md`（A-33 起，全部 OPEN / pending K1）；blocker 收錄入 `docs/BACKLOG.md`「Ext sim 2026-12-07 findings」節。

## 1. 方法論

- **Sandbox 組成**：`/tmp/ext-sim-workspace/`——只有三樣輸入：`SPEC.md`、`scenarios/*.yaml`（30 條）、`run_scenarios.py`。模擬者認知來源**只有**呢三樣。
- **隔離措施**：模擬以外部獨立實作者身份進行，硬性鐵律下冇讀 `mbcp/` repo、`tests/test_*.py` 或任何 repo 檔案。
- **Isaac 核實步驟**：① sandbox 無污染核實；② implementation 零 source leak 核實；③ 30/30 親手重跑核實。（controller 複核 2026-12-08：sandbox runner 實跑 `30 passed, 0 failed (30 scenarios)` exit 0；`mbcp/` 10 modules `wc -l` 合計 1,563 行，與本報告數字一致。）
- **實作紀律申報（模擬者自報）**：讀 scenarios 之先寫實作（scenarios 係 sandbox 三樣之一，允許）；實作係 generic engine，無 hardcode 任何 scenario id/digest，fixtures 只用嚟 pin/驗證讀法。

## 2. 結果事實

- **30/30 scenarios 全綠**（runner 實跑兩次一致，byte-deterministic），exit code 0。1,563 行由零寫出（純 Python stdlib，`mbcp/` package 10 modules：canonical、ids、load、importer、errors、ed25519、attestation、service、propagation 等）。
- ed25519 為 hand-roll（RFC 8032）：test vector 1 自我捉錯一次（見 f06）。
- op 分佈：load 19（DEL-01/02/03、INT-01/02/03、LOAD-01..12、MERGE-01）、import 4（DEL-04/05/06/09）、supersede 2（DEL-07/10）、regen 1（DEL-08）、propagate 4（PRP-01..04）。
- 額外 probes 全過：order-independence（LOAD-02/LOAD-06/MERGE-01 bundles reverse、DEL-06 tombstones reverse → 同 winner，§1.1）；parse-back equality（§1.4，Cantonese/nested/bool/None 全過、NaN reject）；INT-01 `dropped_ids == ['rec-bad']`（runner 無 pin 但 §3a 要求）。

## 3. 核心結論（兩條 blocker）

- **(a) §3a 契約斷裂**：照 SPEC §3a「跨實作契約只有三個函數（`load` / `import_bundle` / `canonical_bytes`；+`canonical_sha256`）」實作嘅話，runner 首次 import 即 `ImportError`（runner 實際 import `L1DeletionService` / `authorize_source` / `export_propagation_pack` / `import_propagation_pack` / `read_propagation_journal` / `generate_keypair` + `mbcp.attestation.key_id_for_pubkey`）——0/30。30 條中 **11 條**需要 L1–L4 契約面（service root / ed25519 attestation / propagation pack / receipt supersession chain），但 SPEC 無 pin 佢哋嘅 schema。要跑綠唯一路徑係白盒讀 runner 源碼反推隱藏契約（`first["integrity"]["digest"]`、`retried["receipt"]["supersedes"]`、`pack["pack"]["tombstones"]`、`service.bundle_path()` 等 API 形狀全靠 runner code/docstring 反推），再自行估 SPEC 完全冇 pin 嘅 receipt/journal/pack schema。
- **(b) SPEC header 權威來源斷鏈**：SPEC header 話「實作細節以 `schemas/` + `tests/` 為準」，但外部 sandbox 呢啲檔案唔存在，而鐵律又禁止去 repo 搵——header 承諾嘅權威細節來源喺 sandbox 以外，斷鏈。K1 嘅 `starter_kit/PROTOCOL.md` / `KIT_MANIFEST.json`（RFC R1 批准嘅方案）正正係呢條嘅解法。

**誠實聲明**：simulator 同 MBCP 作者共享語言／文化／模型 bias——sim 綠**唔等於** G1 外部達標；但 sim 揭露嘅 SPEC 缺口（§3a 契約斷裂、權威來源斷鏈、12 條歧義）係真問題。另外，30/30 嘅達成方式包含白盒讀 runner 反推隱藏契約——**呢個正係 blocker 本身**：真外部實作者冇呢條路（或者有路但違反 G1 精神）。

## 4. SPEC 歧義全文（12 條；已開 A-33..A-44 入 SPEC_AMBIGUITIES_V0P1.md，全部 OPEN pending K1）

1. **§1.1 mixed merge modes vs §1.2 audit 收緊** — 同 id copies 無 unanimous `append_last_wins` 時點揀 winner。讀法 A（§1.1 字面）：mixed first/last groups 按 deterministic queue order「最先者勝」；讀法 B（§1.2 收緊 + MERGE-01/LOAD-06 comment）：除 unanimous `append_last_wins` 外一律 greatest canonical SHA-256（order-independent）。**sim 採 B**（scenario fixtures pin 死）。
2. **§1.1「入選 records」**（有效 class budget = min `max_chars` 嘅集合）未定義。A：所有 candidate copies（pre-merge，含 digest-failed）；B：merge winners only。**sim 採 B**（scenario 冇 pin 呢個 edge）。
3. **§1.1 duplicate bundle id「以內容 digest 決勝負」**。A：digest 祇係排序 key 一部分，兩個 manifest 都参与載入（order deterministic）；B：digest 決定邊個 manifest 存活，輸者 records 排除。LOAD-02 兩讀法結果相同。**sim 採 A**。
4. **§1.2 tombstone dedupe tie「canonical SHA-256 最大者勝」preimage 未指明**。A：整個 tombstone dict；B：部分欄位（target_id+deleted_at+reason）。**sim 採 A**（DEL-06 fixture 數值 `ee7a10a5…`/`f6f1fbee…` 驗證）。
5. **§1.2 寫入邊界**：SPEC 字面 `(id, integrity.digest)` pair 才拒收 vs DEL-09 scenario comment「id-level, regardless of digest」。**sim 採 id-level**（scenario pin；SPEC 字面較窄）。
6. **§1.2.1 `recover()`「移除 receipt 未報告嘅 digest」**。A：物理移除 bundle 內該 copies + 持久化 evidence generation（令 `verify_receipt(first)` 永久 `ok:false`）；B：只更新 accounting log 不動 bundles。**sim 採 A**（DEL-07 pin）。
7. **§1.5 record required fields 清單**：SPEC 講「缺 required fields → reject」但無清單（UMP 繼承，UMP 不在 sandbox 讀唔到）。A：UMP 全字段 required；B：最小集 `id/kind/body/lifecycle/integrity.digest` 其餘 tolerant。**sim 採 B**（load path tolerant reader 精神）；風險：malformed-record reject 無 scenario 覆蓋。
8. **§1.5 load path tolerant reader 邊界**：明文祇說 `records`/`tombstones` 缺 key 容忍成空 list；`bundle.id`/`mbcp_version` 缺失點算未講。A：缺失 → error；B：容忍（`bundle.id` 當 `""` 做 sort key）。**sim 採 B**。
9. **§1.6「SHA-256 of canonical body」preimage**。A：`canonical_bytes(body)`（JSON string encoding，含引號）——46 條 fixture digest 數值全中；B：raw UTF-8 body bytes。字面上兩讀法都「通」。**fixtures 選 A**。
10. **§3a 公開契約 vs runner**（最大矛盾，見 §3 結論 (a)）。A：以 §3a 為準 → 外部實作者做 4 函數，runner 啟動即 ImportError，0/30；B：以 runner 為準 → service root / ed25519 attestation / propagation pack / receipt supersession chain 整套 L1–L4 都要實做（30 條中 11 條需要）。**sim 採 B 才能跑綠**；SPEC 內部矛盾。
11. **§1.2.4/§1.2.6 receipt / journal / pack schema**：SPEC 定語義（inventory block、supersedes chain、`pack_digest` 計入 `source_root`）但完全無 field name / schema。A：自行設計（runner 只 pin 行為唔 pin schema）；B：等 starter kit `PROTOCOL.md`/`KIT_MANIFEST.json`（唔在 sandbox）。**sim 採 A**；`key_id` 導函數、journal/receipt 欄位名全屬自行設計。
12. **§3a/§1.1 output order**：載入結果 records 順序 = 預算消耗 queue order（critical→manifest key→position）？定義只講「順序 deterministic §1.1」。A：queue order 即 output order（LOAD-05 `[rec-y, rec-z]` pin）；B：output 按 id sorted。**sim 採 A**。

**附加細位**（未升格獨立 A 條目，sim 過程照採特定讀法）：`dropped_ids` sort/dedup 語義——NFC 後 code-point sorted、dedup on NFC string（scenario 全 ASCII lowercase 唔 pin）；id-wide deleted 訊號 × non-string body deleted copy（digest valid）是否仍發訊號——未 pin，採「digest authentic 即發訊號」；default `load_policy` 無明文——採 `standard/4096/skip/append_first_wins`；`..` 拒收——grammar 正則本身容許 `..`，需額外 substring 規則；pending retry 上限數值未定——採 5。

## 5. Friction 全文（f01–f13）

- **f01（環境／runner 結構）**：sandbox runner 結構契約隱藏——`REPO_ROOT = run_scenarios.py.parent.parent`、`SCENARIO_DIR = REPO_ROOT/tests/scenarios`。sandbox 畀嘅 `run_scenarios.py` 同 `scenarios/` 同級，直接 `python3 run_scenarios.py` 得「no scenarios found」；外部實者要自己搭 `tools/`+`tests/scenarios/`+`mbcp/` 結構先跑得起。
- **f02（SPEC 權威斷鏈）**：SPEC header 自稱「實作細節以 schemas/ + tests/ 為準」，但 sandbox 無該等檔案；hard rule 又禁止去 repo 搵 → 大量語義只能靠 scenario fixture 數值反推 pin 死。（= 結論 (b)。）
- **f03（隱性大工程）**：stdlib 無 ed25519 → hand-roll RFC 8032（self-test 過 RFC vector 1）；純 stdlib 約束下呢個係隱性大工程。
- **f04（覆蓋缺口）**：§1.2.3 lock、§1.2.5 recover skip/count、§1.2.8 pending retry/dead-letter、§1.2.6 keypoint validation 等語義無 scenario 覆蓋——照文實作但未經 scenario 驗證（單進程單線程）。
- **f05（覆蓋缺口）**：`MergeConflict` / `BudgetExceeded` / `LoadValidationError` 三條 typed error 路徑無 scenario 測（MERGE-01 標題提 error_on_conflict 但 fixture 無宣告），實作咗但未被驗證。
- **f06（實作 bug，非 SPEC 問題）**：ed25519 hand-roll `_dbl` 公式記錯（Z/T 顛倒產生 -2P），RFC 8032 test vector 1 self-test 即刻抓住 → 改用 complete unified addition（hwcd-4）做 doubling。
- **f07（實作 bug）**：`propagation.py` 漏 import `validate_pubkey` → PRP-01/02/04 `NameError`。
- **f08（環境摩擦，非 SPEC）**：`write_file` 被 `HERMES_WRITE_SAFE_ROOT` 擋 `/tmp`。
- **f09（環境摩擦，非 SPEC）**：terminal security scan 擋 nested `python3 -c` → 改用 script 檔。
- **f10（「我讀錯」風險位）**：record duplicate tiebreak preimage——初頭讀做 `integrity.digest` 較大者；LOAD-06 fixture（whole-record digest 下 fresh 贏、integrity-digest 下 stale 贏）證實係**整個 record dict** 嘅 canonical SHA-256。
- **f11（「我讀錯」風險位）**：tombstone tie preimage——DEL-06 fixture comment 數值（`ee7a10a5…`/`f6f1fbee…`）證實係 full tombstone dict。
- **f12（「我讀錯」風險位）**：`@inventory` preimage——DEL-10 fixture（`8044dea4…`）證實係 sorted bundle-id list。
- **f13（「我讀錯」風險位）**：canonical JSON——LOAD-03 Cantonese digest pin 死 `ensure_ascii=false` raw UTF-8。

**過程 fail 總數：0**（runner 層面無 fail 可分類）；以上 f06–f13 全部喺 development 階段被 fixture/self-test 捉住修正，唔構成最終 fail。

## 6. 「如果係真外部實作者，會喺邊步放棄」

**Runner 首次執行嘅 import 階段**。照 §3a 公開契約實做完四個函數，`python3 run_scenarios.py` 喺 `from mbcp import L1DeletionService, authorize_source, export_propagation_pack, …` 即刻 `ImportError`，0/30——而 §3a 明文話「其餘（build-path helpers）唔屬契約，各實作自由」。外部實作者無任何 SPEC 依據知道要實做 file-backed service root（flock lock / per-root keypair / journal / receipts）、ed25519 attestation、propagation pack、receipt supersession chain 等整套 L1–L4 語意。要繼續唯一路徑係白盒讀 runner 源碼反推隱藏契約，再估 SPEC 完全冇 pin 嘅 receipt/journal/pack schema。若 starter kit 連 runner 都唔畀（只有 SPEC），更早喺 SPEC header「實作細節以 schemas/ + tests/ 為準」但嗰啲檔案根本不存在嗰刻放棄。

## 7. 模擬 implementation 嘅位置同命運

- 位置：`/tmp/ext-sim-workspace/implementation/`（1,563 行 `mbcp/` package + sandbox runner 副本）。
- 命運：**唔入 repo**——一次性 spike 產物，入 repo 會同 K2 盲寫 reference store 撞角色（K2 reference store 必須由 SPEC 獨立盲寫，唔可以繼承 sim implementation 嘅自行設計 schema）。sandbox 喺 24 小時後自然清理，唔做備份。
- 免責（照模擬者申報）：service/journal/receipt/pack 嘅確體 schema（欄位名、檔案名、目錄結構）係自行設計——SPEC 祇定語意唔定 format，runner 祇 pin 行為唔 pin schema。
