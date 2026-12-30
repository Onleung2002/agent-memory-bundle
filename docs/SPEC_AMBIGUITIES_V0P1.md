# SPEC v0.1 歧義清單（P0 spike 產出，2026-11-06 收編）

來源：獨立第二實作 spike（GLM，物理隔離、零 source 盲寫，9/9 scenarios pass）。原報告：`/tmp/spike_glm/SPIKE_REPORT.md`。用途：M3 SPEC 精確化 pass 嘅 requirement 輸入。
狀態標記：**[PIN]** = 寫低現行行為（主 impl 與 spike 讀法一致，SPEC 修訂直接採納）｜**[裁決]** = Isaac 已裁決（2026-11-06）｜**[M3]** = 落 M3 實作項｜**[分歧]** = spike 與主 impl 讀法唔同，需 Isaac 裁決。

## 收編狀態（2026-11-14 更新，對照 docs/BACKLOG.md）

- **A-01 至 A-15：已收編**（M3 精確化 round 0 起：A-01/A-02 parse + compare mode 補句、A-05 suite 同步、A-07 分層處理，其餘 PIN 項全部 SPEC 補句落實）
- **A-16：已收編**——M4 Round C Batch 1（commit 88e515e）裁決 + 修復：duplicate tiebreak = canonical SHA-256（主 impl 改動 + 測試），order-independent
- **A-21 dropped-ids：已落地（v0.2 API amendment 1，merge 38dac64，2026-11-21；提早自 v0.2 排程，來源：外部 conformance 審查 James He 2026-11-16）**——SPEC §1.6 / §3a 已改寫（`load()` 契約改 `LoadResult(records, dropped_ids)`）；worker 0120c04 + verifier A/B（PASS-WITH-ADVISORIES，Isaac 批 merge 2026-11-21）。歷史註記：2026-11-14 controller audit 修正過先前收編表誤寫「M4 輪內已落」
- **仍然 OPEN（唔係本清單 A-xx 編號，記喺 BACKLOG）**：
  1. H3/H4/H5 spec-lag wording（supersession 兩觸發位、write-boundary id-level 措辭、receipt exact compare）——下次 SPEC touch 一齊修，清單見 `docs/HONESTY_OPEN_ITEMS.md`
  2. ADV-C1-1 / ADV-C3-2：legacy 非 ASCII id / 折疊 id quarantine + migration scan（A-3 availability 面）
  3. Registry v0.2：external record 驗證設計（fetchable repo_url + 拒 cite 本 repo commit）
  4. Blind-rewrite spike v2：major spec 修訂（Round A/B/C）後未重跑——G1 前應重複一次（M3 實證：一次捉 31 條歧義）

## Blocking（7）

- **A-01** [PIN] 非 ASCII 輸出：canonical JSON 用 raw UTF-8（`ensure_ascii=False`），唔用 `\uXXXX` escape。SPEC §1.4 補句。
- **A-02** [PIN] 同 class 預算消耗順序：priority class（critical>standard>opportunistic）→ manifest sort key `(bundle.id, canonical SHA-256)` → bundle 內位置。SPEC §1.1 補句。（INT-02 隱性釘死）
- **A-03** [裁決] truncated record 消耗 **truncated length**（即用晒剩餘預算；截斷後同 class 冇 record 可以再載入）。fail-closed：預算計「收貨幾多」唔計「原本有幾多」。SPEC §1.6 補句。
- **A-04** [PIN＋M3] **Public API contract**（§3 加「公開 API 契約」節，全套最重要）：`load(bundles) -> list[record dict]`（verbatim、含 unknown fields、截斷已套用、deterministic）；`import_bundle(store, bundle) -> {"records":[...], "tombstones":[...]}`（回傳新狀態，**唔 mutate 輸入**）；`canonical_bytes(x) -> bytes`、`canonical_sha256(x) -> hex str`。跨實作契約 = 呢三個函數 + scenario runner 語意；build-path 函數（make_record 等）唔係跨實作契約。[M3] `dropped-ids` 通道（A-21）做 v0.2 契約一部分。
- **A-05** [裁決] scenario `expect` 比對語意要明文：`record_ids` 精確有序；`bodies` 按 id；`digests_valid` = 所有輸出 record digest 驗證通過；`tombstones` = **只比對 scenario 檔明文 `compare:` 欄位清單入面嘅 keys**——唔接受隱性 subset match；DEL-04 要補 `deleted_at` 或明文 declare 比較欄位。suite 同步改。
- **A-06** [裁決] `max_chars` 單位 = **Unicode code points (Unicode scalar values)**，唔係 UTF-8 bytes / UTF-16 units。SPEC §1.1 明文寫出三個唔係。
- **A-07** [裁決] 非 string `body` 分層化解 §1.5/§1.6 矛盾：**build path reject**（§1.5）；**load path drop**（§1.6）＋ dropped-ids 通道（A-21 → M3）。

## Mild（12）

- **A-08** [PIN] class budget 最小值計法：計所有通過 tombstone/lifecycle/digest 過濾並完成 id-merge 嘅 candidate records（digest-dropped 唔計）。
- **A-09** [PIN] merge 嘅 first/last 參照 global 序列（manifest sort key → bundle 內 index），唔係 input order。LOAD-02/MERGE-01 證實。
- **A-10** [PIN] 同 id 跨 priority 嘅 duplicate：merged record 用 winner 嘅 `load_policy` 全套（priority/max_chars/on_budget_exceed）。
- **A-11** [PIN] merge 先於 budget：一個 id 只計一次預算。
- **A-12** [PIN] digest = SHA-256(canonical **body**)，唔係成個 record（fixture 14/15 驗證；第 15 個係 INT-01 故意 mismatch）。
- **A-13** [PIN] manifest tiebreak digest 計「as-loaded」成個 manifest（含 P3 unknown fields + records + tombstones）。
- **A-14** [PIN] load path 順序：結構驗證 → tombstone filter → lifecycle filter → digest 驗證（tombstoned + 壞 digest = 靜默過濾唔報錯）。
- **A-15** [PIN] tombstone dedupe 嘅 `deleted_at` 比較 = RFC3339 instant（aware datetime）；`+08:00` > 同刻 `Z`；unparseable → `LoadValidationError`。SPEC §1.2 補句。
- **A-16** [分歧→需裁決] `deleted_at` 相同（tie）時 dedupe 勝者：spike 揀 canonical SHA-256 最大者（完全 order-independent）；主 impl `_merge_tombstones` 係 input order 先到先得（`max()` 平手取先現者）。**建議：align 做 canonical-SHA-256 tiebreak**（§1.1 determinism 原則一致、L2/supersession 需要 order-independence；代價 = `_merge_tombstones` 一行改動 + 測試）。待 Isaac 裁。
- **A-17** [PIN] 輸出 tombstone 按 `target_id` 排序。
- **A-18** [PIN] `lifecycle:"deleted"` 喺 import path 保留唔剷（load 先 filter）。
- **A-19** [PIN] **import 會剷走 store 入被 tombstone（store＋incoming）針對嘅既有 records**——「先刪後加」涵蓋兩邊。L2 propagation pack 就建喺呢個語意上。SPEC §1.2 補句。
- **A-20** [PIN] store 與 incoming 同 id：store copy 勝（first wins），incoming duplicate 忽略。
- **A-21** [M3] digest-drop 靜默無通道：load result 加 dropped-ids（併入 A-04 API pin，v0.2）。**已落地（v0.2 amendment 1，merge 38dac64，2026-11-21）；詳見收編表節。**
- **A-22** [PIN] `on_budget_exceed:"error"`：`BudgetExceeded` 即刻 raise、load 中止。
- **A-23** [PIN] load path 結構驗證涵蓋 manifest 層（bundle.id/mbcp_version/arrays）同 tombstone 層；`mbcp_version` load 時唔對 `^0\.1$` 檢查（tolerant reader）。
- **A-24** [PIN] unknown-field retention 係全嵌套層級（`scope` 入面加 key 都保留）。

## Cosmetic（5）

- **A-25** [PIN] `max_chars: 0`：class 預算 0 → 全 class skip；truncate_last 冇剩餘 → drop。
- **A-26** [PIN] 空輸入（`load([])`、空 arrays）→ 空結果、唔報錯。
- **A-27** [PIN] exact fit（`len(body) == remaining`）正常載入、唔截斷、唔 mark。
- **A-28** [PIN] `truncate_last` = 保留 prefix（INT-02 證實；名字係暗示唔係定義）。
- **A-32** [PIN，v0.2 amendment 1 verify round 發現] **Policy exclusion precedes integrity reporting**：一個 id 同時被 authentic 政策排除（tombstone / `lifecycle:"deleted"` digest-valid copy）兼有 digest-failed copy 時，該 id **唔入** `dropped_ids`——政策過濾係 load 裁決第一步（SPEC §1.2 id-wide pre-pass 行先），被排除 id 嘅任何 copy（含 digest 壞 copy）唔進入 integrity 裁決候選集，唔會喺任何輸出 channel（含 dropped_ids）re-emerge（erasure completeness：刪除後嘅 id 唔准經偽造 copy 重現喺可觀測面）。Verifier quiz 證實 §1.6「全部列入」同 §3a「政策過濾唔入」字面張力由呢條釘死；reference impl 結構保證（excluded filter 行喺 digest check 之前）。conformance vector 撰寫註記（A2）：`dropped_ids` 嘅 NFC-normalize leg 喺可達 path 上不可觀測——load path id grammar ASCII-only（build/load 兩層 enforce），NFC 承諾係防禦性，vector 撰寫者勿為呢個 leg 構造 conformance case。
- **A-29** [PIN] scenario YAML = JSON-syntax 子集；非 JSON YAML 未定義（runner parse fail 可接受）。
- **A-30** [PIN] 例外契約只 pin `LoadValidationError`、`MergeConflict`（概念）、budget error 名（A-22 `BudgetExceeded`）；其餘訊息字串自由。
- **A-31** [PIN] `sensitivity=secret ⊼ exportable=true` build-path invariant：來源係 schema description + §1.3；build-path 強制（M2/M3 已實現於 `mbcp.validate_record` 層）。

## Ext sim 2026-12-07（13 PINNED（K1 round 2026-12-08：5；R3 Phase 2 2026-12-16：8）＋ 3 OPEN；origin：docs/ext_sim_report_20261207.md）

> 外部實作模擬（sandbox：SPEC + 30 scenarios + runner，零 mbcp/）揭出嘅歧義。每條全部 **OPEN**——sim 採用讀法只係模擬者嘅選擇（fixtures pin 到先至有約束力），唔代表已裁決；語意釘死等 K1（SPEC 修訂由 controller 出，唔准 worker 靜默釘）。

- **A-33** [PINNED，K1 round 2026-12-08] clause §1.1 mixed merge modes vs §1.2 audit 收緊——同 id copies 無 unanimous `append_last_wins` 時 winner 揀法。reading_a：mixed first/last groups 按 deterministic queue order 最先者勝；reading_b：除 unanimous `append_last_wins` 外一律 greatest canonical SHA-256（order-independent）。**採納 reading_b**（adopted reading, backed by fixture values：merge-01 comment——winner 係 body `from b` 嘅 copy，record digest `21cf...` > `2195...`；load-06 comment——fresh copy 贏 bundle-name 佔優嘅 stale copy）。Pin 落 `starter_kit/PROTOCOL.md` §5。
- **A-34** [PINNED，Isaac 裁決 2026-12-16（R3 Phase 2）] clause §1.1「入選 records」（有效 class budget = min `max_chars` 嘅集合）。裁決：採 reading_b——有效 class budget 只計經政策排除（tombstone / authentic `lifecycle:"deleted"`）、integrity digest 驗證及同 id merge 之後嘅 **merge winners**，pre-merge copies 同 digest-failed copies 唔參與 min 計算。SPEC 條文見 §1.1 Class budget（R3-a commit）。落差備註：`mbcp` 現行實作已採 reading_b；K3 verifier B-01 解 skip 同 LOAD-13 fixture 歸 R3-b/R3-c。
- **A-35** [PINNED，Isaac 裁決 2026-12-16（R3 Phase 2）] clause §1.1 duplicate bundle id「以內容 digest 決勝負」。裁決：採 reading_a——相同 `bundle.id` 嘅多個 manifests **全部參與載入**，canonical SHA-256 只做排序 key `(bundle.id, canonical SHA-256)`，同 id record 去留由 §1.2 duplicate tiebreak 裁決。SPEC 條文見 §1.1 Duplicate bundle id tiebreak（R3-a commit）。落差備註：`mbcp` 現行實作已採 reading_a；K3 verifier B-02 解 skip 同 LOAD-14 fixture 歸 R3-b/R3-c。
- **A-36** [PINNED，K1 round 2026-12-08] clause §1.2 tombstone dedupe tie「canonical SHA-256 最大者勝」preimage 未指明。reading_a：整個 tombstone dict；reading_b：部分欄位（target_id+deleted_at+reason）。**採納 reading_a**（adopted reading, backed by fixture values：del-06 comment——copy-alpha=`ee7a10a5...`、copy-beta=`f6f1fbee...`，兩者都係 full tombstone dict 嘅 canonical SHA-256；copy-beta 列第二位仍勝）。Pin 落 `starter_kit/PROTOCOL.md` §5。
- **A-37** [PINNED，K1 round 2026-12-08] clause §1.2 寫入邊界——SPEC 字面 `(id, integrity.digest)` pair 才拒收 vs DEL-09 scenario comment「id-level, regardless of digest」。reading_a：pair-level（SPEC 字面，較窄）；reading_b：id-level（scenario pin）。**採納 reading_b**（adopted reading, backed by fixture value：del-09 comment——`import_bundle` 對 store journal 已 tombstone 嘅 id 嘅**任何** incoming copy 都 typed reject，id-level、regardless of digest）。Pin 落 `starter_kit/PROTOCOL.md` §5。
- **A-38** [PINNED，K1 round 2026-12-08] clause §1.2.1 `recover()`「移除 receipt 未報告嘅 digest」。reading_a：物理移除 bundle 內該 copies + 持久化 evidence generation（`verify_receipt(first)` 永久 `ok:false`）；reading_b：只更新 accounting log 不動 bundles。**採納 reading_a**（adopted reading, backed by fixture value：del-07——resurrect 後 recover() 令 first receipt 永久 under-report，`verify_receipt(first)` 保持 `ok:false`，supersession chain tail 先係 `ok:true`）。Pin 落 `starter_kit/PROTOCOL.md` §5。
- **A-39** [OPEN，pending K1] clause §1.5 record required fields 清單（UMP 繼承，UMP 唔喺 sandbox 讀唔到）。reading_a：UMP 全字段 required；reading_b：最小集 `id/kind/body/lifecycle/integrity.digest` 其餘 tolerant。sim 採用：B；風險：malformed-record reject 無 scenario 覆蓋。處置：pending K1。
- **A-40** [PINNED，Isaac 裁決 2026-12-16（R3 Phase 2）] clause §1.5 load path tolerant reader 邊界。裁決：分欄位處理——manifest 缺 `bundle` 或 `bundle.id` → `LoadValidationError`（排序 key 必填，唔接受空字串 `""` 替代）；缺 `mbcp_version` → load path 容忍，build path 四 keys 仍全部必填。SPEC 條文見 §1.5（R3-a commit）。落差備註：`mbcp/bundle.py:481` 現行已對缺 `bundle.id` hard fail；`starter_kit/reference_store.py:235` load path 仍容忍缺 `bundle.id`，K3 verifier B-03 解 skip、LOAD-15/16 同 kit 收斂歸 R3-b/R3-c。
  > **Controller note 2026-12-13**（記錄修正，唔係裁決）：verifier K2 親核 `mbcp` 現行實做 `check_manifest_on_load` 對 missing `bundle.id` 係 `min_len=1` hard fail（即 reading_a）；「sim 採用：B」係 2026-12-07 sim report 嘅記錄，兩者並列如實——A-40 維持 OPEN pending RFC，本 note 唔釘語意。
- **A-41** [PINNED，K1 round 2026-12-08] clause §1.6「SHA-256 of canonical body」preimage。reading_a：`canonical_bytes(body)`（JSON string encoding 含引號，raw UTF-8 `ensure_ascii=false` 語意）；reading_b：raw UTF-8 body bytes。字面兩讀法都通。**採納 reading_a**（adopted reading, backed by fixture values：load-03 comment + 46 條 fixture digest 數值全中）。Pin 落 `starter_kit/PROTOCOL.md` §5。
- **A-42** [RESOLVED，Isaac 裁決 2026-12-08 揀 (ii) 分級入場；K1 round a314f6f 落地] clause §3a 公開契約 vs runner 實際 imports（最大矛盾；BACKLOG 列 K1 前置 blocker）。reading_a：以 §3a 為準 → 外部 impl 做四函數，runner 啟動即 ImportError，0/30；reading_b：以 runner 為準 → L1–L4 契約面（service root / ed25519 attestation / propagation pack / supersession chain）成套要實做（30 條中 11 條需要）。sim 採用：B 先能跑綠。處置：**已裁決已落地**——runner core tier 只 import §3a 四可呼叫、harness tier 獨立入口行 L1–L4；L1–L4 全套唔擴入 §3a（PROTOCOL.md normative pin + runner docstring）。
- **A-43** [OPEN，pending K1] clause §1.2.4/§1.2.6 receipt / journal / pack schema——SPEC 定語義（inventory block、supersedes chain、`pack_digest` 計入 `source_root`）但無 field name / schema。reading_a：自行設計（runner 只 pin 行為唔 pin schema）；reading_b：等 starter kit `PROTOCOL.md`/`KIT_MANIFEST.json`。sim 採用：A（`key_id` 導函數、欄位名全屬自行設計）。處置：pending K1（解法 = K1 PROTOCOL.md）。
- **A-44** [OPEN，pending K1] clause §3a/§1.1 output order——載入結果 records 順序。reading_a：預算消耗 queue order（critical→manifest key→position；LOAD-05 `[rec-y, rec-z]` pin——discriminating power 有限備註 2026-12-19：LOAD-05 存活 id 序同 queue order 巧合一致，scenario 層分唔開兩讀法，unit priority-sequence pin 先有牙）；reading_b：output 按 id sorted。sim 採用：A。處置：pending K1（K1/R3-c 開一條 queue order ≠ id order 嘅 fixture 先算真釘）。**進展記錄（2026-12-27 R3-c 收口，controller per maintainer A-F3 裁決）**：PRP-05 harness fixture 已落地（reversed re-signed pack applies identically——digest 常數 pin + B-F1 修復後 reversal-discriminating 欄位令刺激源拆走自動紅，verifier B probe 11 裁決）；propagation apply 對 queue order 唔敏感已釘。**Unit pin 落地 2026-12-30**：maintainer 裁定 A-44 已於 2026-12-16 Phase 2 定 reading_a，output order 無新子歧義（worker 查問嘅 output 序 vs apply 順序係同一 queue order 嘅兩面，唔開 A-50）——`tests/test_a44_unit_pin.py` 兩腿釘死（queue order ≠ id order + explicit anti-reading_b + manifest 內 position tiebreak；故意令 id 序同 queue 序分歧，補 LOAD-05 discriminating-power 缺口）。**A-44 全條結項（2026-12-30）。**
- **A-45** [PINNED，Isaac 裁決 2026-12-16（R3 Phase 2）] clause §1.6/§3a load/conformance result model 嘅缺失必需證據第三態（origin：He fixtures mapping 2026-12-10）。裁決：property 層採 ACB v0.1 五態（`pass | fail | not-exercised | inconclusive | void`）+ 非 pass/fail 態必填 `cause` + 四值 `evidence_grade`（`declared < recomputed < resolved < recomputed-opaque`）；凡必需證據欄位缺席（`unobservable`），該 property verdict MUST 記 `not-exercised` 或 `void` 並附 `cause`，MUST NOT 記 `pass`；`load()` 同 scenario runner 二元契約維持不變。SPEC 條文見 §1.2.10（P1–P7 同 v1 誠實預設）同 §3.1（R3-a commit）。落差備註：property report fixture 同 harness-tier runner 檢查歸 R3-b3。
- **A-46** [PINNED，Isaac 裁決 2026-12-16（R3 Phase 2）] clause §1.3 `consent.retention` 語意同時間授權/grant 過期（origin：K2 friction f13）。裁決：UMP `consent.retention` 維持原樣繼承嘅不透明來源標註，v1 唔對其字串做時間格式或過期裁決，亦唔加 `expires_at` / grant-validity 欄位；機讀期限由 manifest/bundle 層 optional `retention_window` 承載（single-live-schedule、fixed-on-apply `schedule_digest`）。SPEC 條文見 §1.3、§1.3.1 同 §3.1，schema 見 `schemas/manifest.v0.json`（R3-a commit）。落差備註：`delete()`/checkpoint/`load()` warn/`verify` enforcement 同 K3 W-06 重定範圍歸 R3-b3。
- **A-47** [PINNED，Isaac 裁決 2026-12-16（R3 Phase 2）] clause §1.2.6 receipt / pack envelope `integrity.digest` preimage 同 `key_id` 指紋輸入編碼（origin：K2 friction f11）。裁決：採 candidate option（甲）「照 `mbcp` 現狀釘」——receipt/pack envelope `integrity.digest` = `canonical_sha256(內層 receipt / pack body)`（不含 `integrity` 同 `attestation_sig`），`key_id` = `SHA-256(raw 32-byte attestation_pubkey)[:16]` 小寫 hex。SPEC 條文見 §1.2.6，PROTOCOL.md 見 §4.1/§4.3，schema descriptions 同步（R3-a commit）。落差備註：`mbcp` 現行已採呢個讀法；K2 demo（`starter_kit/reference_store.py` `build_demo_receipt` / `verify_receipt_digest`）同 K3 test fixture `_sign_envelope` 仍用 `{"receipt": ...}` wrapper 讀法，收斂歸 R3-c；known-vector fixture 同 K3 R-08/L-03/P-05 解 skip 歸 R3-b/R3-c。
- **A-48** [PINNED，Isaac 裁決 2026-12-16（R3 Phase 2）] unsigned propagation ack envelope `integrity.digest` preimage（origin：K3 friction f17/f18）。裁決：採 reading_b——ack envelope `integrity.digest` = `canonical_sha256(ack)`（內層 ack body，不含 `integrity`），ack 維持 unsigned digest-chain-only artifact。SPEC 條文見 §1.2.7，PROTOCOL.md 見 §4.4（R3-a commit）。落差備註：`mbcp/propagation.py` 現行已採 reading_b；K3 ACK-02 解 skip 同 known-vector ack fixture 歸 R3-b/R3-c。
- **A-49** [PINNED，Isaac 裁決 2026-12-16（R3 Phase 2）] `tombstone_digest` preimage、receipt 三欄 exact mirror 同 pack `tombstone_digests` preimage（origin：K3 verify 2026-12-14）。裁決：採 reading_a——receipt `tombstone_digest` MUST 等於 `canonical_sha256(receipt.tombstone)`，頂層 `target_id`/`reason`/`derived_artifacts` MUST 同 embedded tombstone 完全一致；pack `tombstone_digests` MUST 本身已係 `pack.tombstones` 各項 `canonical_sha256(tombstone)` 嘅 sorted list；M3 round-3 #3 自洽偽造誠實上限不變。SPEC 條文見 §1.2.6，PROTOCOL.md 見 §4.1/§4.3（R3-a commit）。落差備註：`mbcp` `verify_receipt` 未顯式比對頂層 `target_id` 同 `tombstone.target_id`，`_validate_pack` 對 `tombstone_digests` 先 sort 再比對（會接受未排序輸入）；DEL-12/PRP-05 同 K3 R-02/P-02 preimage/mirror 腿收斂歸 R3-b/R3-c。

**附加細位（未升格 A 條目，K1 一併考慮）**：`dropped_ids` sort/dedup（NFC 後 code-point sorted、dedup on NFC string；全 ASCII fixtures 唔 pin）；id-wide deleted 訊號 × non-string body deleted copy（digest valid）是否仍發訊號（未 pin，sim 採「digest authentic 即發訊號」）；default `load_policy` 無明文（sim 採 `standard/4096/skip/append_first_wins`）；`..` 拒收需 substring 規則（grammar 正則本身容許）；pending retry 上限數值未定（sim 採 5）。

## Fixture-resolved（寫返入 SPEC 免流失）

digest=canonical body（A-12）｜merge first/last 用 tiebreak 序（A-09）｜truncate 保留 prefix（A-28）｜load-path tombstone 跨 bundle（DEL-02）。

## Suite 同步（SPEC 修訂 commit 時一併，照 RFC §5 紀律）

新增 scenario：非 ASCII canonical（A-01）｜truncate 後有後續 record（A-03）｜import 剷 store 既有被針對 records（A-19）｜dedupe tie（A-16，裁決後）｜DEL-04 compare 欄位明文化（A-05）｜非 string body load drop（A-07/A-21）。
