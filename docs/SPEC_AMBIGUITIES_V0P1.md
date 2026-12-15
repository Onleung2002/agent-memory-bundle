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

## Ext sim 2026-12-07（5 PINNED（K1 round 2026-12-08）＋ 7 OPEN（pending RFC）；origin：docs/ext_sim_report_20261207.md）

> 外部實作模擬（sandbox：SPEC + 30 scenarios + runner，零 mbcp/）揭出嘅歧義。每條全部 **OPEN**——sim 採用讀法只係模擬者嘅選擇（fixtures pin 到先至有約束力），唔代表已裁決；語意釘死等 K1（SPEC 修訂由 controller 出，唔准 worker 靜默釘）。

- **A-33** [PINNED，K1 round 2026-12-08] clause §1.1 mixed merge modes vs §1.2 audit 收緊——同 id copies 無 unanimous `append_last_wins` 時 winner 揀法。reading_a：mixed first/last groups 按 deterministic queue order 最先者勝；reading_b：除 unanimous `append_last_wins` 外一律 greatest canonical SHA-256（order-independent）。**採納 reading_b**（adopted reading, backed by fixture values：merge-01 comment——winner 係 body `from b` 嘅 copy，record digest `21cf...` > `2195...`；load-06 comment——fresh copy 贏 bundle-name 佔優嘅 stale copy）。Pin 落 `starter_kit/PROTOCOL.md` §5。
- **A-34** [OPEN，pending K1] clause §1.1「入選 records」（有效 class budget = min `max_chars` 嘅集合）未定義。reading_a：所有 candidate copies（pre-merge，含 digest-failed）；reading_b：merge winners only。sim 採用：B（scenario 冇 pin 呢個 edge）。處置：pending K1。
- **A-35** [OPEN，pending K1] clause §1.1 duplicate bundle id「以內容 digest 決勝負」。reading_a：digest 祇係排序 key 一部分，兩個 manifest 都参与載入（order deterministic）；reading_b：digest 決定邊個 manifest 存活，輸者 records 排除。LOAD-02 兩讀法結果相同。sim 採用：A。處置：pending K1。
- **A-36** [PINNED，K1 round 2026-12-08] clause §1.2 tombstone dedupe tie「canonical SHA-256 最大者勝」preimage 未指明。reading_a：整個 tombstone dict；reading_b：部分欄位（target_id+deleted_at+reason）。**採納 reading_a**（adopted reading, backed by fixture values：del-06 comment——copy-alpha=`ee7a10a5...`、copy-beta=`f6f1fbee...`，兩者都係 full tombstone dict 嘅 canonical SHA-256；copy-beta 列第二位仍勝）。Pin 落 `starter_kit/PROTOCOL.md` §5。
- **A-37** [PINNED，K1 round 2026-12-08] clause §1.2 寫入邊界——SPEC 字面 `(id, integrity.digest)` pair 才拒收 vs DEL-09 scenario comment「id-level, regardless of digest」。reading_a：pair-level（SPEC 字面，較窄）；reading_b：id-level（scenario pin）。**採納 reading_b**（adopted reading, backed by fixture value：del-09 comment——`import_bundle` 對 store journal 已 tombstone 嘅 id 嘅**任何** incoming copy 都 typed reject，id-level、regardless of digest）。Pin 落 `starter_kit/PROTOCOL.md` §5。
- **A-38** [PINNED，K1 round 2026-12-08] clause §1.2.1 `recover()`「移除 receipt 未報告嘅 digest」。reading_a：物理移除 bundle 內該 copies + 持久化 evidence generation（`verify_receipt(first)` 永久 `ok:false`）；reading_b：只更新 accounting log 不動 bundles。**採納 reading_a**（adopted reading, backed by fixture value：del-07——resurrect 後 recover() 令 first receipt 永久 under-report，`verify_receipt(first)` 保持 `ok:false`，supersession chain tail 先係 `ok:true`）。Pin 落 `starter_kit/PROTOCOL.md` §5。
- **A-39** [OPEN，pending K1] clause §1.5 record required fields 清單（UMP 繼承，UMP 唔喺 sandbox 讀唔到）。reading_a：UMP 全字段 required；reading_b：最小集 `id/kind/body/lifecycle/integrity.digest` 其餘 tolerant。sim 採用：B；風險：malformed-record reject 無 scenario 覆蓋。處置：pending K1。
- **A-40** [OPEN，pending K1] clause §1.5 load path tolerant reader 邊界——`bundle.id`/`mbcp_version` 缺失點算未講。reading_a：缺失 → error；reading_b：容忍（`bundle.id` 當 `""` 做 sort key）。sim 採用：B。處置：pending K1。
  > **Controller note 2026-12-13**（記錄修正，唔係裁決）：verifier K2 親核 `mbcp` 現行實做 `check_manifest_on_load` 對 missing `bundle.id` 係 `min_len=1` hard fail（即 reading_a）；「sim 採用：B」係 2026-12-07 sim report 嘅記錄，兩者並列如實——A-40 維持 OPEN pending RFC，本 note 唔釘語意。
- **A-41** [PINNED，K1 round 2026-12-08] clause §1.6「SHA-256 of canonical body」preimage。reading_a：`canonical_bytes(body)`（JSON string encoding 含引號，raw UTF-8 `ensure_ascii=false` 語意）；reading_b：raw UTF-8 body bytes。字面兩讀法都通。**採納 reading_a**（adopted reading, backed by fixture values：load-03 comment + 46 條 fixture digest 數值全中）。Pin 落 `starter_kit/PROTOCOL.md` §5。
- **A-42** [RESOLVED，Isaac 裁決 2026-12-08 揀 (ii) 分級入場；K1 round a314f6f 落地] clause §3a 公開契約 vs runner 實際 imports（最大矛盾；BACKLOG 列 K1 前置 blocker）。reading_a：以 §3a 為準 → 外部 impl 做四函數，runner 啟動即 ImportError，0/30；reading_b：以 runner 為準 → L1–L4 契約面（service root / ed25519 attestation / propagation pack / supersession chain）成套要實做（30 條中 11 條需要）。sim 採用：B 先能跑綠。處置：**已裁決已落地**——runner core tier 只 import §3a 四可呼叫、harness tier 獨立入口行 L1–L4；L1–L4 全套唔擴入 §3a（PROTOCOL.md normative pin + runner docstring）。
- **A-43** [OPEN，pending K1] clause §1.2.4/§1.2.6 receipt / journal / pack schema——SPEC 定語義（inventory block、supersedes chain、`pack_digest` 計入 `source_root`）但無 field name / schema。reading_a：自行設計（runner 只 pin 行為唔 pin schema）；reading_b：等 starter kit `PROTOCOL.md`/`KIT_MANIFEST.json`。sim 採用：A（`key_id` 導函數、欄位名全屬自行設計）。處置：pending K1（解法 = K1 PROTOCOL.md）。
- **A-44** [OPEN，pending K1] clause §3a/§1.1 output order——載入結果 records 順序。reading_a：預算消耗 queue order（critical→manifest key→position；LOAD-05 `[rec-y, rec-z]` pin）；reading_b：output 按 id sorted。sim 採用：A。處置：pending K1。
- **A-45** [OPEN，R3 RFC 範圍；origin：He fixtures mapping 2026-12-10，`docs/interop/he_fixtures_mapping_20261210.md`] clause §1.6/§3a load/conformance result model 是否容許第三個 result state「unobservable」（He 2026-10-24 CG 原帖 `public-ai-agent-memory-interop/2026Oct/0052.html` 主張：a property can be verified, unverified, or **unobservable** when the field it depends on is not required to be present；只有 verified/unverified 兩態嘅 surface 會將缺失必需證據折入 verified/pass）。MBCP 現行 load path 只有 record-level 二元裁決（載入或 drop/`dropped_ids`），scenario runner 只有 per-scenario pass/fail；對 observation-independence（`derived_from`/`root_authentication`）同 recorded search coverage（`search.coverage`）呢類 MBCP 無欄位嘅證據屬性，loader 會照收 well-formed records。reading_a：維持二元，證據充分性屬 consumer policy、唔入 conformance result model；reading_b：喺 R3 RFC 引入第三 result state（例如 scenario/property 級 `unobservable`），避免「well-formed 所以 pass」隱藏缺失證據。狀態：**OPEN**——本 round 只開條目，唔釘死語意、唔改 runner/scenario schema，留待 R3 RFC 裁決。
- **A-46** [OPEN，pending R3 RFC；origin：K2 negative fixtures 2026-12-13，`starter_kit/FRICTION_LOG.md` f13] clause §1.3 consent 繼承 + `schemas/bundle-record.v0.json` `consent.retention` 語意——schema 將 `retention` 定為無約束 `string`（無 duration/date 格式、無 `expires_at` 或授權有效期欄位），SPEC 亦無時間授權/grant 過期概念。reading_a：`retention` 純屬來源保留標註，MBCP v0.1 不評估時間過期；reading_b：R3 RFC 定義 `retention` 格式（例如 ISO-8601 duration 或 absolute date-time）及過期裁決面。狀態：**OPEN**——K2 唔發明 `expires_at` 欄位，negative fixture 以 A-31 `secret ⊼ exportable=true` 不變式代替。
- **A-47** [OPEN，pending R3 RFC；origin：K2 reference store shape demo 2026-12-13，`starter_kit/FRICTION_LOG.md` f11] clause §1.2.6 + `deletion-receipt.v0` / `propagation-pack.v0` envelope `integrity.digest` preimage 及 `key_id` 指紋輸入編碼未明文化——PROTOCOL.md §4.1/§4.3 已 pin `attestation_sig` preimage（`{integrity, receipt}` / `{integrity, pack}` 去 sig）同 `pack_digest` preimage，但無明文 envelope `integrity.digest` 係 `canonical_sha256({"receipt": ...})` 定 `canonical_sha256(receipt)`，亦無明文 `key_id` 嘅 `SHA-256[:16]` 輸入係 raw 32-byte pubkey 定 64-char lowercase hex 字串。reading_a：envelope digest 計 `{"receipt": ...}` / `{"pack": ...}`（同簽名 preimage 對稱），`key_id` 計 raw pubkey bytes；reading_b：envelope digest 直計內層 body，`key_id` 計 hex 字串。狀態：**OPEN**——K2 shape demo 暫採 reading_a 並標 TODO，L4 驗證屬 harness tier，留待 R3 RFC 裁決。
- **A-48** [OPEN，pending R3 RFC；origin：K3 reference verifier 2026-12-14，`starter_kit/FRICTION_LOG.md` f17/f18] `schemas/propagation-ack.v0.json` / PROTOCOL.md §4.4 unsigned ack envelope `integrity.digest` preimage——A-47 涵蓋 signed receipt/pack envelope，但 ack（`{"ack": ..., "integrity": ...}`，無 `attestation_sig`）嘅 envelope `integrity.digest` 同樣無明文 preimage：reading_a：`canonical_sha256({"ack": ...})`（同 receipt/pack 外層 wrapper 對稱）；reading_b：`canonical_sha256(ack)`（直計內層 ack body）。狀態：**OPEN**——K3 verifier 將 ack envelope digest 檢查（ACK-02）標 `NOT DERIVED (A-48 OPEN)` skip，唔嵌入未裁決讀法。
- **A-49** [OPEN，pending R3 RFC；origin：K3 verify 2026-12-14] clause §1.2 + `deletion-receipt.v0` / `propagation-pack.v0`——`tombstone_digest` preimage（receipt 內嵌 tombstone 嘅 digest 計法）及 receipt 三欄 mirror 要求（`target_id`/`reason`/`derived_artifacts` 與 embedded tombstone 一致）+ pack `tombstone_digests` preimage 未明文化——SPEC 同 PROTOCOL.md §4.1/§4.3 只 pin `^[0-9a-f]{64}$` pattern，無明文 digest preimage 同 mirror 一致性要求（A-36 只 pin dedupe tiebreak preimage，唔涵蓋 receipt/pack 欄位）。reading_a：`canonical_sha256(embedded tombstone dict)` + mirror 一致性（慣例推定，A-36 延伸）；reading_b：只驗 hex64 pattern、唔 enforce preimage/mirror。狀態：**OPEN**——K3 verifier 將 R-02 / P-02 嘅 preimage/mirror leg 標 `NOT DERIVED (A-49 OPEN)` skip（保留 hex64 pattern 檢查），唔嵌入未裁決讀法，留待 R3 RFC 裁決。

**附加細位（未升格 A 條目，K1 一併考慮）**：`dropped_ids` sort/dedup（NFC 後 code-point sorted、dedup on NFC string；全 ASCII fixtures 唔 pin）；id-wide deleted 訊號 × non-string body deleted copy（digest valid）是否仍發訊號（未 pin，sim 採「digest authentic 即發訊號」）；default `load_policy` 無明文（sim 採 `standard/4096/skip/append_first_wins`）；`..` 拒收需 substring 規則（grammar 正則本身容許）；pending retry 上限數值未定（sim 採 5）。

## Fixture-resolved（寫返入 SPEC 免流失）

digest=canonical body（A-12）｜merge first/last 用 tiebreak 序（A-09）｜truncate 保留 prefix（A-28）｜load-path tombstone 跨 bundle（DEL-02）。

## Suite 同步（SPEC 修訂 commit 時一併，照 RFC §5 紀律）

新增 scenario：非 ASCII canonical（A-01）｜truncate 後有後續 record（A-03）｜import 剷 store 既有被針對 records（A-19）｜dedupe tie（A-16，裁決後）｜DEL-04 compare 欄位明文化（A-05）｜非 string body load drop（A-07/A-21）。
