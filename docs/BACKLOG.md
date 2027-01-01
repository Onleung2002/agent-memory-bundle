# MBCP Backlog（verifier advisories + 後續收緊）

## M1 verifier round 2 advisories（2026-11-05，未計入 fail）
1. **lifecycle=deleted 冇 id-wide 語意**：同 id 喺另一 bundle 仍 active 時，load 會返 active 版本（lifecycle 表達刪除有復活路徑）。收緊方案：lifecycle=deleted 視為 id-wide 刪除訊號，或 SPEC 明文限定用 tombstone 表達刪除。
2. **manifest 缺 records/tombstones 被容忍成 []**：SPEC 1.5 話缺 required fields 一律 reject——實作只 require bundle.id。收緊 schema validation。
3. **guard baseline 未生效**：origin/main 首個有效 baseline 係 merge 後（54 tests）——由 merge 開始 guard 先真正有約束力（self-test 已補救失效風險）。
4. **worktree 殘留**：guard --self-test 被中斷會留低 .git/worktrees 註冊（現 4 個殘留）。加 `git worktree prune`。

## M2 verifier advisories（2026-11-06，verifier=GLM via claude CLI；F1/F2 判 fail）
1. **L1 delete() 喺 known 分支要 crash-aware**：journal 有 tombstone 但 target record 仍在 bundle 時，要先完成 manifest rewrite（或調 recover()）先返 receipt；永遠唔可以返一個自己 verify_receipt=ok:False 嘅 receipt。crash 後 retry delete() 唔 recover() 會寫出 removed_records=[] 嘅假成功 receipt（mbcp/deletion.py known 分支）。
2. **journal tombstone 要分 bundle scope 或明文 id-wide 語意**：bundle A 刪咗 id X，service.delete("bundle-b", X, …) 而家會靜靜哋 skip manifest rewrite、掉咗 caller 嘅 derived_artifacts、照寫 receipt。要決定：per-bundle tombstone，或 SPEC 寫明 tombstone 係 id-wide 並喺 receipt 反映跨 bundle 狀態。
3. **receipt 證據要綁返 journal**：verify_receipt 只比對 deleted_at 字串；tombstone_digest（deletion.py 設咗從未讀）、tombstone.reason、derived_artifacts、removed_records[].digest 全部無綁定 → 偽造 receipt 重算 self-digest 就過。至少要驗 tombstone_digest/reason 對 journal；removed_records[].digest 要刪除時 hash 入 tombstone 或文檔寫明刪後不可驗。
4. **recovery 會洗白舊 receipt**：crash 後 recover() 一行，先前 verify_receipt=False 嘅 receipt 會變 True，無任何 recovery 痕跡。收緊方案：recovered receipt 加標記，或 journal 之外留 recovery log。
5. **durability 無測試**：journal os.fsync 冇任何測試 cover（mutation 移除 fsync 無 test 失敗）。加 fsync contract test（monkeypatch os.fsync，斷言 journal fd 喺 manifest write 之前有 fsync）。
6. **sensitivity 詞彙無喺 schema 落戶**：provenance.sensitivity（personal/private）係 importer 自創詞彙，schema 無 enum 約束。→ 本輪 fix 直接入 schema（見 M2 fix brief ②）。Isaac 裁決（2026-11-06）：詞彙 = {public, internal, sensitive, secret}；machine-checkable invariant：`sensitivity=secret` 而 `consent.exportable=true` → build-path reject（加測試）。 importer 現有 default（chatgpt=personal、hermes=private）要 remap 入新詞彙。
7. **per-file test inventory 無機器可查數**：worker 報稱 test count 同實際 def test_ 數有出入（chatgpt 16/實 17、hermes 17/實 16、deletion 20/實 21）。建議 tools/test_inventory.py 輸出 per-file 數，guard 一齊檢查。

## M2 verify round 2（2026-11-06，verifier=GLM；範圍 d081177..85aff37，verdict PASS-WITH-ADVISORIES；Isaac 裁決：非阻塞，LOW×4 留 M3）
1. **[MEDIUM-HIGH] sensitivity invariant 只喺 importer build path**：`check_sensitivity_invariant` 只由 `importers/_common.build_record` 呼叫；`mbcp.build_bundle → mbcp.load` 端到端接受 `sensitivity="secret"` + `consent.exportable=true`（verifier+controller 各自重現）。BACKLOG M2 #6「build-path reject」無限定 importer、SPEC §1.3 consent 違反=conformance fail → invariant 要搬入 `mbcp.validate_record`/`make_record`，加 load-path conformance test。→ round 3 scope。
2. **[MEDIUM] recover() 洗白未閂**：recover() 刪走 novel-digest stale copy 唔入 `evidence/`、唔出 receipt；舊 receipt recover 後變 ok:True 但 under-report（verifier+controller 重現）。BACKLOG 上版 #4 要求 recovery marker/recovery log 未實現。→ round 3 scope。
3. **[LOW] `require_tombstones` 只拒 None**：`tombstones=()` 靜默通過四個 entry point（重現）。要拒空容器+override flag，或文檔寫明 explicit-empty contract。
4. **[LOW] L1 service state 無簽名**：journal+evidence 係 root 內普通檔案，有寫入權限者可改到同偽造 receipt 一致——L1 receipt 只對無 root 寫入權嘅第三方 tamper-evident。保持 limitations 字眼，唔好跨 trust boundary 出示 L1 receipt。
5. **[LOW] re-delete 回傳舊 bundle 嘅 receipt**：target 已全部不存在時 `delete("bundle-b",…)` 回傳當初 bundle A 簽發嘅 receipt（bundle_id=A）。真話但語意易誤會；re-scope 或文檔說明。
6. **[LOW] guard/inventory 數文字唔數執行**：兩者都數 `def test_` 行；測試體被閹割（early return）計數照過。建議 inventory 總數同 runner 執行 pass 數交叉核對。
7. **[NIT] schema-gate test 涵蓋窄**：`test_verify_receipt_rejects_schema_invalid_…` 只試 `level`/`limitations`；加 `derived_artifacts_verified=true` 鎖死「L1 永不宣稱 L3」。

### spec-worthy（Isaac 裁決：只記 BACKLOG，唔入 SPEC）
- `evidence/<sha256(id)>.json` per-target removal evidence artifact（service-root layout 若對外要 RFC）
- `DeletionIncompleteError`（L1 contract 一部分，spec-worthy）
- L1 receipt 概念（SPEC 1.2 只定義 L4 receipt；L1 receipt + limitations + derived_artifacts_verified:false 係中間概念；若成為交換 artifact 要 RFC）

## M2 verify round 3（2026-11-06，verifier=GLM；commit 19c67d1 PASS；M2 全 range d081177..19c67d1 PASS-WITH-ADVISORIES）
1. **receipt re-issuance under semantics (i)**（design，fail-closed 非 defect）：recover() 刪走 receipt 未報嘅 digest 後，該 target 永遠無 receipt 可以 ok:True、`delete()` retry 永遠 DeletionIncompleteError——ok:True = 「accounting 埋所有已知 removal」成立，但無 API path 拿到新嘅可驗 attestation。re-issuance 需要 verify_receipt semantics 精化（supersession chain / claimed⊇evidence），係設計決定唔係 bugfix。→ 待 Isaac 裁決。
2. **schema-enum test 應該讀 schema 檔**：`test_vocabulary_values_match_schema_enum`（tests/test_sensitivity_invariant.py:190-197）拎 in-code tuple 比 hardcoded literal，從未讀 `schemas/bundle-record.v0.json`——enum 增項偵測唔到。改成 load schema JSON 斷言相等（`test_sensitivity_schema.py:32-33` 同病）。
3. **recover() error hygiene**：`mbcp/deletion.py:626-628` manifest `json.loads` 無 try/except，corrupt manifest 會炸 raw `JSONDecodeError` 而唔係 `DeletionError`（同 `_bundle_manifests` :241-249 唔一致；c33d806 已存在，非 round 3 引入）。
4. **[carried from round 2] raw mbcp `build_bundle(tombstones=())`**：importer 面已 required，mbcp 核心層未——決定 mbcp 層係咪都要 required，定文檔寫明 asymmetry 係 importer-scope。

## M3 precision verify（2026-11-07，verifier=GLM；040a0f2 + 3a17f53 PASS-WITH-ADVISORIES）
1. **A-15 未實現**（controller brief 漏，非 worker 錯）：SPEC §1.2 已寫「unparseable `deleted_at` → LoadValidationError」但 `check_tombstone_on_load` 只查非空字串、`_parse_ts` 靜默 fallback 字串比較——load 接受垃圾 timestamp（controller 重現）。要裁決：實現 parse 驗證，或修訂 SPEC 句子；`_parse_ts` fallback 同步處理。→ M3 主體 round 0。
2. **SPEC §3 補 `digests` compare mode**（controller 草案漏）：runner 已實現 per-id `digests: {id: hex}`（load-03 用緊），SPEC §3 compare-mode 清單冇佢——第三方實作讀 SPEC 唔會知 LOAD-03 比對語意。一行修訂。→ M3 主體 round 0。
3. **A-01 unit-level pin**：raw-UTF8 只有 scenario pin（unit 全 ASCII 盲區，ensure_ascii=True 時 149 unit 全綠）。加一條 unit test（斷言 CJK canonical bytes 無 `\u` escape）。
4. **Runner 硬化**：`_project` 對 missing compare key 會 KeyError 㷬成個 runner——應報 scenario fail 而唔係 crash。
5. **compare list 可加 `deleted_at`**：三個 import scenarios 冇驗 merged `deleted_at`（tied copies 字串形態可能唔同，屬判斷位）；del-06 同字串形態個案可以加。

## M3 round 0 verify（2026-11-08，verifier=GLM；8348817 + fdd5312 PASS）
1. **[LOW] load/build `deleted_at` grammar 不對稱**：load path 用裸 `fromisoformat`（接受 space-separator/basic-format，拒 RFC3339-legal 小寫 t/z），build path 用 schema regex（較嚴）。統一兩邊 grammar 或修 SPEC §1.2 句子。
2. **[INFO] `validate_tombstone` 內 `_check_deleted_at_rfc3339` 係 dead layer**（schema `format: date-time` 更嚴、先 fired）——加 layering 註解免日後 dead-code drift。

## M3 round 1 verify（2026-11-08，verifier=GLM；8de7e06 PASS-WITH-ADVISORIES，8 mutations 零 false-green）
1. **[advisory] digest-failed `lifecycle:"deleted"` 嘅 id-wide signal 無 test pin**：verifier 手工驗證語意正確（signal 喺 digest 驗證之前收集，digest 壞都排除該 id 全部 copies，fail-closed）；但未來「先驗 digest 先信 lifecycle」重構會靜默翻轉——建議加 unit test。
2. **[需 Isaac wording pin] SPEC §1.2「active copies…archived 唔受影響」有歧義**：strict-literal 讀法下被 deleted id 嘅 archived copies 仍會載入，但同句「處理同 tombstone 同等」+ 實證（tombstone 會排除 archived copies）支持 worker 實現嘅讀法（archived-of-deleted 都排除，已有 test pin）。建議 SPEC 加句：「archived 唔係刪除訊號；被 deleted id 嘅 archived copies 一樣被排除，同 tombstone」。
3. **[nit] `load()` docstring 步驟編號失實**：lifecycle scan 實際喺 digest 驗證之前（bundle.py:471-475 before :477），docstring 編號倒轉——reword。
4. **[勘誤] M1 advisory #2 前提部分錯**：manifest schema 自 M1（`a086cd0`）已 required 四 keys；真正缺口係「build/load 不對稱無明文」——今輪已用測試 pin 返（build 拒缺 key、load 容忍）。

## M3 round 2 verify（2026-11-08，verifier=GLM；5bacd97 PASS-WITH-ADVISORIES，6 mutations 零 false-green）
1. **[LOW] propagation.jsonl 每 re-import +1 acked line**：import 冇 pending-first、acked line 無條件 append（propagation.py:266）——同一 pack N 次 import 出 N 條 line。同 docstring「every intake attempt」一致，但 test 名 `no_new_journal_lines` 只量 L1 journal，易誤讀。→ 文檔 pin「attempts audit」或去重。
2. **[LOW] propagation.jsonl invalid-UTF-8 → bare UnicodeDecodeError**：`read_propagation_journal` 只包 JSONDecodeError（propagation.py:313）；L1 `journal_tombstones` 同款。→ bytes decode + typed error。
3. **[LOW] ack 檔案 read-back 無 integrity re-check**：no-op re-import 直接 `json.loads` on-disk ack（propagation.py:244），corrupt → JSONDecodeError leak；tampered → 原樣返回。writer-root 內信任模型（同 BACKLOG M2 #4）。→ read 時驗 integrity 或文檔寫明。
4. **[INFO] RFC UC2 ack 回傳腿未做**：ack 只喺 importing root，source root 無 pending→acked 路徑——minimal scope 內正確，記低免得日後當做咗。
5. **[INFO] manifest tombstones array 保留 import order**（content-equal、order 不同）；`load()`/records/acks 完全 order-independent——繼承 L1 journal-order 行為。
6. **[INFO] 誠實天花板**：digest-chain integrity only、零簽名（M4/L4）；自洽偽造會 import——已被 mutation-enforced 誠實條款 pin 住，任何對外文案必須維持呢個框架。
7. **[INFO] UC1 handover pack**（scope-filtered handover + intake attestation gate 完整流）未做——本輪只做 pack intake gate。

## M3 round 3 verify（2026-11-08，verifier=GLM；ce2d709 PASS-WITH-ADVISORIES，11 mutations 零 false-green）
1. **[LOW·inherited] fresh-path 同 id receipt overwrite**：deleted → resuscitated → deleted again 嘅 fresh path 產生同 receipt id（id preimage = {bundle_id, target_id, merged deleted_at}）→ `_atomic_write` 覆寫原 receipt file。M2 起已存在（verifier 於 ff8d6de 重現、controller 親手重現確認），round 3 冇引入；無 laundering（新 receipt accounting 更全、chain link 被覆寫會 fail-closed）。風險：caller 持有嘅第一個 receipt digest 靜默 dangling、audit trail 失去首份 bytes。→ M4 候選：fresh-path id preimage 加 tombstone_digest/nonce，或已存在 receipt 時行 supersession。**commit message「append-only」對呢條 path 唔準確——記錄跟事實。**
2. **[INFO] `_latest_receipt` 跨 target supersedes 汙染**：X 嘅 receipt 聲稱 supersedes Y 嘅 receipt → Y 嘅 tail 被 hide → Y retry 出 DeletionIncompleteError（availability 而唔係 integrity，fail-closed）。
3. **[誠實確認] receipt writer 偽造喺 L1/L2 不可偵測**（constructive 攻擊 ok:true）——artifacts 全程如實 disclaim（L4/M4 scope），零 overclaim。
4. **[語意裁定] chain walk 係向 origin 方向行**：tail 嘅 supersedes 指向 ancestor，ancestor file 冇咗 → broken chain ok:false（fail-closed 方向正確；恢復 = re-issue 新 chain）。

## Audit hotfix 輪（2026-11-08，獨立 audit=deepseek；d0dfa48+360f1e1+dbc8413，GLM verify）
1. **[已修] HIGH×2 + §4 + §11**：receipt accounting 綁 target 唔綁世代、delete() 全 return path self-verify、surrogate/NaN typed + wedge 消除、bundle.id grammar + collision refuse。詳見 docs/AUDIT_2026-11-08.md 逐項表。
2. **[已修] A-1 fresh-path id collision**：同 bundle resuscitate overwrite 路由 `_reissue_receipt`（supersession）；ATK1-3 pinned（含 ATK3 兩 mode + 恰好一個 tail）。
3. **[已 pin] A-5 parse gate**：8 條 NaN-literal pins；M4c mutation 紅×5。
4. **[已收编 C2，前提勘誤] A-2**：brief/舊 pin 嗰句「recover() broad except 靜默 skip」premise 係 stale——d0dfa48 起 recover 對 malformed 已 typed raise；舊 pin 係 **vacuous**（delete 先 raise → journal 空 → recover 冇讀毒檔；instrumented parent 核實）。真正 delta（151997d）= OSError/KeyError skip+count（`last_recovery_skipped_unreadable`）、TypeError typed wrap、delete-scan OSError typed、NaN pin 改 non-empty journal 語意。唔寫「C2 消滅 silent skip」。
5. **[backlog] A-3**：毒 manifest 塞住全 root deletes（fail-closed 正確）——SECURITY.md 補 availability 句。**[backlog] A-4**：`_safe_id` 尾底線摺疊 non-injective。
6. **[M4 Round C 待裁決]**：§3 lock/CAS、§5 L2 authorization+receipt、§7/§15 ack identity+pending、§13 bundle inventory、§14 numeric serialization——每條帶 audit 建議修法，見 AUDIT_2026-11-08.md。（§6/§8/§9/§10/§12 已 Batch 1 修復收編；§7 pack_digest 部分同輪修、ack identity 完整修法留 Round C Batch 2。）
7. **[已修] Round C Batch 1（88e515e）**：§6 寫入邊界拒收、§7 pack_digest 計 source_root、§8 max_chars≥1 兩邊堵、§9 duplicate tiebreak = canonical SHA-256、§10 lifecycle:deleted integrity 前提（語意反轉，Isaac 裁決）、§12 id grammar + NFC。**ADV-C1-1（backlog）**：legacy 非 ASCII id manifest 由可載入變 load-fail + recover-poison（A-3 面擴大）——要 quarantine/migrate 工具 + SPEC 句講明 rejection-closure ≠ NFC-comparison（raw layer NFC 仍 mutation-pinned）。**ADV-C1-2（backlog）**：hostile export metadata（session 檔名、conversation id 帶 `/`）而家 typed fail——fail-closed 正確，併入 id follow-up。**[`:` 裁定]**：SPEC grammar 修訂合法化 `:`（namespace prefix 正確形狀），唔做 importer id migration（會斷已持久化 tombstone 對應）。
8. **[程序] Audit 揭 M3 round-3 BACKLOG #1「無 laundering」判斷錯**（controller 當時 repro digest 相同 mask 咗問題）——該條已由今輪 HIGH#1 修復取代；記錄跟事實。

## M4 Round A verify（2026-11-08，registry；49a44fb+8c522a0 PASS-WITH-ADVISORIES）
1. **[registry v0.2 / Round C 分流] ADV-2 外部 record 驗證設計**：unresolvable spec_commit → schema-only（偽造數字過 pin）；更惡——偽造者可 cite 本 repo 真 commit 頂替。修法：`producer: external` 必須帶 fetchable `repo_url` + commit resolution 檢查（或明示 `count-verified: false`），並拒絕 cite 本 repo commit 嘅 external record。v0.1 可接受（registry 得一條 home record，PR review 層把關）。
2. **[已 pin] ADV-1**：`record_generated_at` 對 spec_commit git committer date（reg_06）；**[已 pin] ADV-3**：術語法 grep pin（reg_07——dual needle：`certificat-` 同 `certified`，後者唔包前者 root，M3 mutation 首跑揭 pin 自身漏「certified」）；**[已 pin] ADV-4**：所有 schemas `additionalProperties:false` meta-pin（reg_08）。三 mutation 重跑全紅。
3. **[已修] ADV-5**：REGISTRY.md「quoted verbatim」→「authorized English rendering」。
4. **[裁定記錄]**：worker reject controller 嘅 HEAD-coupling anti-drift 設計，GLM verifier ENDORSED（HEAD-coupled check 係 self-reference 死代碼；commit-coupled 令歷史記錄永遠可驗）——brief 設計錯、worker 修正對。

## M4 Round C Batch 2 verify（2026-11-10，151997d PASS-WITH-ADVISORIES，7/7 mutations 零 false-green）
1. **[已修] ADV-C2-1**：lock comment/commit message 嗰句「flock 同 process 兩個 fd 互斥唔生效」係錯（kernel probe：separate open() fd 會互斥；dup'd fd 共享）——設計必要性係 re-entrancy（同 thread nested 鎖會 self-block）唔係互斥失效。comment 已改正（kernel 語意寫啱）。
2. **[C2 決策] A-2 收法**：雙管（收窄 except + skip 計數可見），verifier instrumented parent 核實 vacuous-pin 勘誤屬實。
3. **[backlog] ADV-C2-3**：`put_bundle`/`export_propagation_pack` 繞過 root lock——non-target bundle mid-delete → receipt 出世就 inventory-divergent（自己 check_inventory=True fail）；target-copy mid-delete fail-closed。無 corruption/假 receipt，LOW-MEDIUM liveness/semantic wart。**Batch 3 收**（鎖 put_bundle 或 inventory 改 final re-read）。
4. **[backlog] ADV-C2-4**：`.mbcp.lock` 被 unlink while held → 之後嘅新 process 鎖新 inode，跨 process 互斥 void（inherent advisory-lock 屬性）；in-process gating 唔受影響。SPEC §1.2.3 已一句講明。
5. **[裁定]**：bare `build_receipt(inventory=None)` 記空 set severity = LOW（唔新增洗白路徑，unsigned-receipt 限制先前已有；inventory 嚴格只加證據）；pre-C2 receipts schema-invalid breaking by design，無 committed artifact 受影響。

## M4 Round C Batch 3 verify（2026-11-10，4a71609 PASS-WITH-ADVISORIES，mutation 全紅零 false-green）
1. **[已修] ADV-C2-3 正式標 closed**：put_bundle/export_propagation_pack 入 root lock；import_bundle 證實真 write-free（grep 零 file I/O）、record_pending_propagation 留鎖外（O_APPEND 一行，best-effort，verify_receipt 唔會查）——SPEC 1.2.3 修訂句已落。
2. **[已修] ADV-C3-1**：`_safe_id` docstring「distinct ids never collide」係 overclaim（second-preimage live 重現：`abc_` ↔ `abc--639ce2d59e09` 同檔名）——措辭改「collisions are typed-guarded, injectivity not claimed」，code 唔郁（safety = deterministic mapping + typed collision guard）。
3. **[backlog] ADV-C3-2**：legacy 折疊 id 舊檔名與 post-C3 put 並存無 collision（`bundle_inventory` set 塌縮重複 id；無資料損失）——要 coherence check 或 one-shot migration scan。
4. **[backlog] ADV-C3-3**（pre-existing）：crash-torn `propagation.jsonl` 永久毒（typed fail-closed 無 heal）；O_APPEND atomicity 係 Linux 保證唔係 strict POSIX——portability 措辭注意。
5. **[已 pin] ADV-C3-4**：跨 process flock 證據 pin（controller 親手寫 `tests/test_flock_cross_process.py`：兩真 OS process、barrier/Event 無 sleep、phase1 typed timeout + phase2 釋鎖後成功 + phase1 零寫入 residue；mutation（neutralize flock）乾淨捉到）。「SPEC 已聲稱嘅嘢 suite 必須有證據」。
6. **[裁定] delete-handle verbatim residual = LOW**：`get_bundle`/delete bundle_id 檔案定址保持 verbatim（case-variant = 唔同檔案），fail-closed；SPEC 1.5 comparison scope 本來就唔涵蓋 file addressing——spec-consistent，已在 §1.2.3 補句講明。

## M4 Round B audit2 hotfix verify（2026-11-13，a18f7d0 PASS-WITH-ADVISORIES，6/6 mutations load-bearing）
1. **[已修] W1 keypoint validation**：三層（authorize_source / load_keypair / attestation_problems embedded-pubkey gate）——L3 係 load-bearing（verifier 親手手寫 accept-list bypass L1 證明 config-time 驗證擋唔住手列入嘅 identity key）；identity-pubkey 零私鑰 chain attack 紅轉綠（victim record 倖存、journal 唔存在）；`checkvalid` byte-identical（minimal-diff 裁決）+ pin 斷言 raw 偽造 equation 層仍 True——誠實 scope 有測試背書。
2. **[已修] W2 key-loss fail-closed**：`KeyMaterialLostError`（receipts/journal 歷史存在即拒）；`rotate_keypair` 顯式 hatch（docstring「silently loses the tail」誠實）；**verifier 裁定 per-instance cache 可接受**（cached valid material 繼續簽 = availability-preserving 同 trust domain；key-loss 發現路徑 = restart 後新 instance）——BACKLOG LOW：per-signing-op stat 或 SECURITY.md 記 cache 語意。
3. **[已修] W5-W8**：DeletionError 入 except（契約「failure→line appended」全 typed 覆蓋）、acked line `.get("retry_count",0)`、schema 驗證入 signed-only gate（sig-first 保持）、dead-lettered 拒 re-enqueue——audit probe7 P4-P7 全紅轉綠。
4. **[裁定] H6 docstring-only 可接受**：SPEC 1.2.8 無 mandate eligibility gate；enforce 會爆 dead-letter pin（fixed injected now MAX+1 retries）；已 pin advisory 語意（`test_next_attempt_at_is_advisory_not_enforced`）——未來 enforce = visible deliberate change。
5. **[backlog] W3/W4/W9/H1**（audit 原判 LOW）：authorize_source untyped ValueError、record_pending 無鎖 append（唔係洗白通道）、build-path untyped crash、load_keypair wrong-length hex——全部 fail-closed 下游（verifier 再確認）。
6. **[backlog] H3/H4/H5 spec-lag**：supersession 兩觸發位（SPEC 1.2.2 話一個）、write-boundary id-level 措辭（SPEC 話 (id,digest) pairs）、receipt 層兩處 exact compare（conservative direction）——下次 SPEC touch 修。
7. **[backlog] verifier 新發現 ×2**：keypair cache 語意記 SECURITY.md 候選；L2 keypoint gate 對 self-consistent key 檔係 redundancy（無 seed 映射 small-order point）——保留作 cheap defense-in-depth，零動作。
8. **[記錄] I5**：mut3 下 alone-copy pin 唔 discriminating——強化建議（同 bundle 加第二條 active copy）收 BACKLOG；I6 = ADV-C2-4 重申（non-new）。

## 外部對接（2026-11-14，controller watch signal，Isaac 批准入 backlog）

- **[backlog] Vanta ATC MEM evidence-layer mapping**：Vanta ATC 65 controls 內有 MEM domain（memory write validation/provenance/expiry、integrity/tamper-evidence、access scoping）——MBCP receipt/digest/provenance 模式係 MEM-01/02 controls 嘅 evidence 層候選（低成本對接位）。唔即刻做 mapping 文件：無外部 demand 驅動前不動（兩刀 audit 已完成嘅對外聲明唔好自發加 code 使之過期）。有考官/客戶/審核 demand 先開。
- **[開放] draft-saihm-memory-protocol positioning**：W3C CG conformance deliverable 已 charter 化（v1.1 CFC 2026-11-02 收），normative reference = IETF `draft-saihm-memory-protocol`（tombstone/erasure-receipt/audit anchor——同 MBCP 正面重疊）。G1 前要 positioning 決策（對標/互補/組合）。Isaac 批：出小型對標 memo，唔動 code。**2026-11-14 裁決：P-A 對標共存**——MBCP =「portable cross-root deletion accountability profile」，主動切分 SAIHM（operator 內 erasure + 公開 audit log）；MBCP deletion receipt 可作 SAIHM FORGET receipt 嘅補充 evidence artifact；G1 outreach 補切分句；CG positioning post 喺 G1 前出。Memo：`research_notes/mbcp_saihm_positioning_memo_2026-11-14.md`（kb profile）。

## RFC-B Hermes self-host deployment verify（2026-11-15，9b6b795，verifier=GLM，verdict PASS-WITH-ADVISORIES；Isaac 裁決：F1/F2/F3 非阻塞照 merge，唔開 worker round）

- **交付**：`deploy/hermes_dispatcher.py` + config + cron + README + 30 tests（deploy/ 層，`mbcp/` 零改動）。merge 2202899（guard 355→385）。三項 adversarial 硬要求全部真實操作通過（真 bundle 生成、真 delete→receipt→verify_receipt、resurrection probe）。部署上線等 RFC-A merge 完同 cron 掛好先一齊第一次真跑（Isaac 指示）。
- **[advisory] F1（LOW）**：`delete` subcommand 刪走一筆但 MEMORY.md 仍含該 entry 時，該 profile 之後每個 daily run 都 fail（reappeared 預檢）直到 MEMORY.md 同步——刻意 fail-closed 但 README Delete 一節無寫運維後果。建議：README 補一句或 delete 輸出加 warning。
- **[advisory] F2（LOW）**：oversized-entry gate 只有 dispatcher 預檢，library `on_budget_exceed="skip"`（library 支援 `"error"` mode 唔用）——budget gate 缺 library 層後備。建議 make_record 改傳 `on_budget_exceed="error"`。
- **[advisory] F3（INFO）**：`test_reappeared_tombstoned_id_fails_closed` 分辨唔到 dispatcher 預檢同 library 後備；斷言加 `error_type == "DispatcherError"` 可令 dispatcher 側 mutation-visible。
- **[裁定] worker 詮釋 flag（B-Q1）**：config 檔 = 部署規則單一來源；profile 枚舉 = 磁碟現實（掃 profiles_root）——verifier 判 justified，接得住 B-Q1「config 唔 hardcode」原文。
- **[發現] RFC 文本落差 ×2**：① RFC §6「standard」唔係 library vocabulary（enum 淨係 {public,internal,sensitive,secret}；deploy 層映射 = marker-absent，Isaac endorsed）；② RFC §1「9 個 profile 各有 MEMORY.md」過時，實情 8 個（interior_design 空目錄）——RFC 文字由 controller 隨下個 docs commit 修。

## RFC-A external anchor tool verify（2026-11-15，6bb8788，verifier=GLM（照 house rule 以 endpoint `/v1/models` 實查為準——session 自報名牌「Opus」唔採；Isaac 接受此記錄法），verdict PASS-WITH-ADVISORIES；Isaac 裁決：F1 及 F-1..F-9 全部非阻塞照 merge，唔開 worker round）

- **交付**：`anchor/` 五模組（rfc3161.py stdlib DER、store.py immutable `evidence/anchors/` 版本遞增、tool.py submit/verify/status/retry-pending、canonical_replay.py 零 mbcp import + anti-drift pin）+ tests/test_anchor.py 31 tests + tests/test_anchor_banned_words.py（6 詞形 needle 拼合 + 注入 fire-check）。merge 975e0b7（guard origin/main 385→417，suite 393u+24sc 全綠，mbcp/SPEC/GOVERNANCE/BACKLOG/SECURITY 對 main 零 diff）。
- **真實操作證據**：controller 同 verifier 各自獨立 clone 對真 freetsa.org 提交真 token，四步 verify（anchor-binding / openssl token 驗證對 trust snapshot / canonical replay / verify_receipt ok:True）全綠；verifier 另做 trust snapshot out-of-band curl 核對 byte-identical（notAfter 2041）。三項 adversarial 硬要求全過，另加變體 D：攻擊者重綁 `token_sha256`（token+meta 齊改）→ step 1 openssl 簽名驗證仍然擋住——驗證鏈三層獨立 fail-closed。
- **F1（MEDIUM → 非阻塞；controller 勘誤，記錄跟事實）**：controller 初判「README openssl 命令例語法錯」；經兩個 verify thread 獨立重現互證，6bb8788 README 已係正確語法（`-in <tsr> -token_in`，逐字實跑 exit 0 / `Verification: OK`）——controller 嗰次係自己 probe 轉述錯誤，finding 撤回，worker 無違反「已核實命令先准入 code」。
- **[advisory] F-3（MINOR，最值得下一輪修）**：`--retry-pending` 無 per-digest dedupe——同 digest N 條 pending 事件一次 run 提交 N 次（實跑證實 versions=2）；immutable 版本語意下無害但係重複網絡提交。建議：retry 前按 digest 去重。
- **[advisory] F-1/F-2/F-8（LOW，README/註釋級）**：trust snapshot 喺 TSA POST 前寫入（失敗 submission 留低 snapshot，同 RFC §6 字面有張力）；unknown endpoint 無 `--trust-url` 記 `trust_chain_fetch_failed` 而非 `tsa_unreachable`（事件分類次序）；trust snapshot 以 host 為 key 非 RFC §4 字面 endpoint——README 補事件次序、snapshot 移後或註釋聲明偏差。
- **[advisory] F-4/F-5/F-6/F-7/F-9（LOW，robustness）**：status 對缺 `submitted_at` meta → tool.py:661 TypeError（controller 重現）；corrupt meta/壞 receipt traceback ungraceful；`/dev/stdin` 餵 openssl 之非 Linux 攜性未證；imprint regex 對 openssl `-text` 輸出格式隱性耦合；verify step 2 錯誤措辭係 submit 語境（「refusing to anchor」）。

## A-21 dropped-ids verify（2026-11-21，merge 38dac64，worker=Kimi 0120c04，verifier A/B=GLM glm-4.5（endpoint /v1/models 實查），verdict PASS-WITH-ADVISORIES；Isaac 批 merge 2026-11-21）

- **交付**：v0.2 API amendment 1——`load()` 回傳 `LoadResult(records, dropped_ids)`（RFC docs/RFC_a21_dropped_ids.md，Isaac Q1–Q5 批 2026-11-19）。suite 436（406u+30sc，guard 417→436）。verifier：A = S1–S15 PASS + 25 adversarial probes + 零 vacuous；B = 13/13 mutations 捉到零 false-green。controller 獨立重現：policy-exclusion 優先、load_bytes 邊界、spawn-mode flock pass。
- **A1（收編）**：SPEC 歧義角落釘死——policy exclusion precedes integrity reporting，落 `docs/SPEC_AMBIGUITIES_V0P1.md` **A-32**（連同 A2 NFC 防禦性承諾註記）。
- **[backlog] A3**：歷輪 mutation 清單無 reproducible 記錄（verifier B 如實申報：docs/tools 只有「N mutations 零 false-green」總結，冇逐項 mutation 錨點/patch 清單；佢要自己遞補 verify_receipt 簽名 mutation）——開一輪把 standing mutation 清單（含每項 file 錨點 + patch 內容）寫入 repo（如 `tools/mutations_standing.json`），令每輪 verify 真正可重跑。
- **[backlog] A4（nit，pre-existing）**：`load()` docstring 步驟編號（1. digest → 2. deletion pre-pass）同 code 實際次序（excluded 收集行先）唔對——本 commit 前已存在，可觀測行為一致，下次 mbcp/ touch 順手修。
- **[記錄] CI flake fix（controller-authored test-only，Isaac 指派）**：`test_flock_cross_process::test_cross_process_flock_exclusion_and_release` 喺 CI runner（spawn context）爆 `PicklingError: Can't pickle <function _child>`——root cause 係 `tools/run_tests.py` `spec_from_file_location` 載入 test 模組冇註冊 `sys.modules`，spawn pickle 靠 `__module__` 名 lookup 搵唔到。修復 = `_load_module` exec 前 `sys.modules[spec.name] = module`（一行 root-cause fix，spawn 模式本地實測 PASS）；pre-existing 環境問題，同 docs commits 無關（Isaac 親手診斷 2026-11-21）。
- **[記錄] branch protection bypass 註記（Isaac 指示）**：最近三次 docs-only push（c4b4f75 / 08a450e / 本輪）曾 bypass required check "guard"（remote 回「Bypassed rule violations」——docs-only commit 嘅正常 bypass 訊息），CI 事後補驗無實害；milestone 記錄一筆，唔好習慣化——docs push 後都要返嚟睇 CI 結果。

## R1 starter kit RFC（2026-11-23，docs/RFC_starter_kit.md；Isaac Q1–Q6 全照建議批 2026-11-23）

- **裁決摘要**：Q1 全包 (a)–(d)（(a) 縮細做形狀示範，唔做 full second implementation；落地序 (c)+(d)→(a)→(b)）；Q2 `starter_kit/` 獨立目錄 + 零-mbcp import CI pin（fire-check）+ worker 盲寫紀律三層全批；Q3-A Python adapter 主契約 + subprocess JSON protocol 正式 spec + scenario `level` 欄位批；Q3-B REST wrapper v1 唔做；Q4 expected-failures baseline（雙向核對 + P2 badge-eligible 零申報 fail）批；Q5 git tag + SPEC sha pin + snapshot hash + kit semver 批；Q6 self-declaration 措辭 + 七詞形禁詞 pin + baseline 措辭限制批。
- **SPEC §3/§3a 修訂（docs 前置，照 A-21 先例）**：scenario `level` 欄位（additive，K1 逐檔補標）、expected-failures baseline normative 措辭、§3a 入場契約形態（adapter 為主；subprocess JSON protocol schema 由 `starter_kit/PROTOCOL.md`（K1 交付）定義並 pin 入 KIT_MANIFEST；K1 落地前 adapter 為唯一已定義形態）。SPEC 修訂 clause → K1–K3 brief 對照：`level` 補標+runner 子集 = K1；PROTOCOL.md schema = K1；baseline runner 實現 = K1；negative fixtures = K2；reference store = K2；reference verifier = K3。
- **Round 結構（批）**：K1（runner 契約 + snapshot + P0 子集 + adapter 示範，目標 2026-12 月內）→ K2（reference store + negative fixtures）→ K3（reference verifier）；worker=Kimi / verifier=GLM / adversarial 照慣例。
- **[backlog] REST wrapper**：v1 唔做（Q3-B 裁決——subprocess JSON 已語言中立，REST 增益零而 lifecycle/故障面成本唔對稱）；有真實外部 impl 訴求先重開。
- **[記錄] 先例引用紀律**：Pebble / QUIC interop runner 兩條未 grounded，落對外文件前要 research 核實原文；MCP conformance / GoDaddy / Stonefold 已 grounded 可引用。

## Ext sim 2026-12-07 findings（controller docs-only 收錄 2026-12-08，Isaac 指令；全文 docs/ext_sim_report_20261207.md）

- **背景**：2026-12-07 外部實作模擬（隔離 sandbox：只有 SPEC.md + 30 scenarios + runner，零 mbcp/ source；Isaac 親手核實 sandbox 無污染 + implementation 零 leak + 30/30 重跑）。結果 30/30 全綠（1,563 行由零寫出，含手寫 RFC 8032 ed25519，test vector 自我捉錯一次）——但揭穿兩個對外部實作者嘅 blocker。controller 複核（2026-12-08）：sandbox runner 實跑 30/30 exit 0、`mbcp/` 10 modules 1,563 行，數字一致。
- **[K1 前置 blocker] §3a vs runner 契約矛盾**（ambiguity A-42）：照 §3a「三個函數」實作 → runner 首個 import 即 ImportError，0/30；30 條中 11 條需要 L1–L4 契約面但 SPEC 無 pin schema。**解法二選一（Isaac 裁決，唔好揀）**：(i) 修 §3a 契約面（把 L1–L4 契約面納入 §3a normative）；(ii) 收窄 runner imports（runner 對外 contract 只用三函數，L1–L4 語意改由 kit reference verifier / 獨立 runner 面 pin）。裁決前 K1 唔開工。
- **[記錄] SPEC header 權威來源斷鏈**：header 話「實作細節以 schemas/ + tests/ 為準」但外部 sandbox 呢啲檔案唔存在。K1 嘅 `starter_kit/PROTOCOL.md` / `KIT_MANIFEST.json` 係解法（RFC R1 已批）。
- **歧義收編**：12 條歧義開 A-33..A-44 入 `docs/SPEC_AMBIGUITIES_V0P1.md`，全部 OPEN / pending K1（sim 採用讀法唔代表已裁決）；附加細位 5 項隨節記錄。
- **模擬 implementation 命運**：`/tmp/ext-sim-workspace/implementation/`（1,563 行）係一次性 spike 產物，**唔入 repo**（入 repo 會同 K2 盲寫 reference store 撞角色）；sandbox 24 小時後自然清理，唔做備份。
- **誠實聲明（照 report）**：simulator 同 MBCP 作者共享語言/文化/模型 bias——sim 綠唔等於 G1 外部達標；但 sim 揭露嘅 SPEC 缺口係真問題。30/30 嘅達成方式包含白盒讀 runner 反推隱藏契約——呢個正係 blocker 本身。

## K1 starter kit round 1 verify（2026-12-08，commits 76d1883 + a314f6f + 963f389，worker=Kimi，verifier A/B=GLM via claude CLI，verdict PASS-WITH-ADVISORIES；Isaac 批 merge + 收口四步 + mbcp/ mini-round 加批 2026-12-08）

- **交付**：runner core/harness 分層（A-42 裁決 (ii)：core tier 只 import §3a 四可呼叫、harness tier 獨立入口行 L1–L4；op→tier fail-closed）＋ 30 檔 `level` 補標（23 core / 7 harness，op 分佈零偏離）＋ `starter_kit/`（PROTOCOL.md schema pin ×3 照 schemas/*.json 原文、5 條歧義 PINNED、subprocess JSON protocol 定義、run_selfcheck.py 雙向 baseline、23-scenario hash snapshot、KIT_MANIFEST git-derived pins、adapter 形狀示範、friction log）＋ §3a-only stub fixture + 21 tests。suite 436→457（427u+30sc）。
- **controller 核實**：全套 427/427 + 30/30 + guard 436→457 + self-test OK；stub acceptance 親跑（core tier 對 §3a-only stub 跑得起無 ImportError，1/23 如實報）；starter_kit 零 mbcp import、零禁詞；禁區檔案零 diff。
- **verifier A**（S1–S10 全 PASS，21/21 tests 無 vacuous）：schema pin 逐欄對 schema JSON 原文核對零偏差；歧義 flip 逐條 fixture 出處核對；manifest spec_commit 錨定 SPEC-touching commit（HEAD≠anchor 仍綠）。
- **verifier B**（mutations）：新 surface 10 個直接 mutations 全捉；standing 7 類中 5 類 caught；誠實 exhibit（完全自洽偽造通過）正確定位 digest-chain 天花板唔係 bug；overclaim grep 零 hit。
- **M1（SPEC enum 矛盾，controller docs touch 收口）**：SPEC §3 `level` 枚舉原寫 P0–P3，實作行 core/harness——worker friction-log f01 正確 escalation；controller 修訂枚舉句（P0–P3 對應留 R3 RFC 等級對照表）。
- **M2（baseline tier-外 edge，處置確認）**：worker 喺 PROTOCOL.md §6 pin 咗「baseline entry 指向 suite 外 id = fail」fail-closed（verifier quiz 實測 exit 1 BASELINE-PROBLEM）但冇 friction-log escalation——Isaac 確認 fail-closed 方向正確；unknown-op pin + harness-id 變體 test pin 歸入 mini-fix round 範圍（963f389）。
- **M3（PROTOCOL overstate，mini-fix 收口）**：「core tier = P0 self-check subset」equative 講法移除，改如實分層 + tier↔P0–P3 對應 NOT pinned（R3 RFC scope）。
- **F1/F4/N1（test 收口，mini-fix 963f389）**：unknown-op fail-closed fire test、import pin `.md` 注入 case、snapshot-drift assertion 收緊「scenario snapshot drift」。
- **[backlog] F2**（pre-existing mbcp/ 假綠，low-medium）：receipt chain-tail 選擇 `pool[-1]` → `pool[0]`（`mbcp/deletion.py:1315`）full suite 照綠——同一 target 多條 verifying receipt 嘅 supersession 順序無 test 釘（verifier 申報搵唔到 observable 觸發場景，false-green 判定基於 mutation 後全綠）。**mbcp/ mini-round 處理（Isaac 加批 2026-12-08：只加 test pins，mutation 後要紅；唔准掂實作邏輯）**。
- **[backlog] F3**（pre-existing，low）：evidence removals 排序反轉（`mbcp/deletion.py:787` sort 加 reverse）full suite 照綠——evidence 檔 canonical sorted 特性 unpinned（verify_receipt 對順序不敏感，行為冇 observable 變化）。**同一 mini-round 處理**。
- **[記錄] mini-fix 歸屬**：Kimi worker 完成五項 edits in-place 但 session 死喺 commit 前（log 0 bytes）；controller 核實（427/427 + 30/30）後代 commit 963f389，commit message 如實標注。
- **friction log 歸檔**：`starter_kit/FRICTION_LOG.md` f01–f08（f01 SPEC enum 卡位 = 本節 M1；f02 manifest self-reference = 兩-commit 結構；f03 schema prose 禁詞留 schema 檔；f04 journal 形態 brief-sourced 已標出處；f05 truncated 收集次序 23/23 等價實證；f06 未知 op fail-closed；f07 stub 1/23 如實；f08 sandbox 斷鏈修復範圍）。

## prove_red round（2026-12-09，worker=Kimi 8b66718 + controller mini-touch 9ebae8f，verifier=GLM，verdict PASS；Isaac 裁決三步收口 2026-12-09）

- **交付**：`tools/prove_red.py`（一條命令公開證明 pinned checks 有牙——18 cases：9 standing + F2/F3 + K1 新 pins；exact-replace + anchor 唯一性 assert + finally per-case restore + dirty-tree 拒行 + STAYED GREEN 誠實路徑 exit 1 + receipt 尾行）+ `tests/test_prove_red.py` self-tests（clean 全跑 / doctored pin→STAYED GREEN / dirty 拒行）+ README 對外段（含「證明唔到咩」）。inventory 433u+30sc=463。
- **controller micro-commit**：worker 留低一條 raw `def test_` literal 喺 doctored anchor string（inventory 多計一條 434→433）——85cf5ee test-only 修正，歸屬如實。
- **verifier PASS 證據**：無 fabricated-RED 通道（18 case 全真 suite 命令、23 specs AST 全 zero-arg、baseline-green 乾淨 tree 全綠實跑）；4 條 hand-redo 0↔1 flip；restore 安全（中途 ERROR case 17 RED + tree clean、SIGINT 安全）；STAYED GREEN 獨立重現；README 措辭全過。
- **mini-touch（9ebae8f，controller 代行照 micro-commit 先例）**：#1 README SIGKILL 殘留警告；#2 `--run` arity guard（`inspect.signature`，parameterized spec → harness error exit 2，封死 dormant fabricated-RED 通道）+ pin test_sc_pr_04 + fixture probe；#3/#4 docstring（pytest loader 分叉、baseline-green 依賴「specs 全喺 tests/ 被正 suite 收集」前提）。
- **[記錄] Zhao 設計 provenance 未核實**：「照 Zhao fg-tida-paris-2026 prove_red.py 設計」係 Isaac 指令轉述——verifier Could NOT verify（無該 repo 存取權）；功能正確性不受影響，落對外文件引用 Zhao 設計先例前要 research profile 核實原文（同 Pebble/QUIC 同一紀律）。

## R3 RFC scope 輸入（2026-12-08，origin：docs/ext_assessment/self_assessment_zhao_crosswalk_20261208.md）

MBCP × Zhao crosswalk 自評（5 S / 6 NS / 4 NA，照 Zhao 五軸方法；SAIHM 同方法 4/7/4）揭出嘅 R3 RFC（tombstone/deletion-receipt profile）具體欄位候選——以下全部**只係候選記錄，等 RFC 開筆裁決，唔釘死語意、唔構成 SPEC 修訂**：

1. **Per-operation erasure class 欄位**——§1.2 有 L1–L4 等級定義但無 per-operation class 欄位、receipt 冇聲明自己屬邊級（自評 R5b = NS）。加呢個欄位解 R5b（刪除類別可由 protocol surface 讀出）同 R8（已刪 vs 依法保留邊界）半步。
2. **Retention / deadline 語意**——全 SPEC 無 retention horizon / deadline / durability 欄位（R1 = NA，同 SAIHM 同樣嘅窿；R13 = NS「話到你幾時刪咗，話唔到你幾時要刪完」）。加 retention/deadline 語意解 R1/R13 半步。
3. **Tombstone actor/changer additive 欄位**——§1.2 tombstone 帶 reason/timestamp/deleted_at 但無 actor/changer（R3 = NS；R4 actor 歸因 = NA）。additive 欄位候選解 R3。

- **來源**：knowledge_base 研究線 2026-12-08 自評（maintainer-camp self-assessment，非獨立第三方；定位聲明見 assessment 檔頂部）。
- **背景**：R1/R4/R8/R11–R13 係 MBCP 同 SAIHM 兩個格式共同缺位（行業格式層共同缺位，唔係 MBCP 對 SAIHM 嘅 defect 差異）——正係 R3 RFC 應該企嘅位；R14（portability）由 NS 翻 S 係 MBCP 同 SAIHM 嘅關鍵分別（bundle 格式 + propagation pack 就係 export container）。
- **紀律**：三個候選幾多入 R3 RFC scope、措辭點寫，全部等 RFC 開筆時裁決；本節唔改任何 SPEC 條文。

## K3 verify findings backlog（Isaac 裁決 2026-12-14）

- **F-A11（R3，Isaac 加條）—— ed25519 hardening 分岔**：reference verifier 按 SPEC §1.2.6 做 small-order/identity/non-canonical pubkey 拒收（extended twisted-Edwards + cofactored 方程 `[8S]B == [8]R + [8k]A`）；mbcp 實做 docstring 自己聲明唔做呢層 hardening（affine + cofactorless `[S]B == R + [k]A`）。即係 reference verifier 比 reference implementation 更嚴：外部實作者照 mbcp 行為整，可能整出 verifier 會拒嘅 artifact。R3 時 mbcp 要麼補 hardening 收斂返 SPEC，要麼 SPEC/RESULTS 誠實記錄 divergence——唔准靜默。
- **F-A4（R3/跟進）**：C-02（escaped-JSON 檢查）作 artifact 檢查近乎空轉（producer 嘅 `\uXXXX` 喺 JSON parse 從不可觀測），且有 literal `\u` + 非 ASCII 誤報角——catalog 標明 canonical-form 自檢性質或降格。**結項 2026-12-29（opt2）**：已採「標明 canonical-form 自檢性質」——`starter_kit/verifier_checks_catalog.md` C-02 補一句（self-check of the encoding produced from parsed values；producer serializer escape 於 JSON parse 後不可觀測、literal `\u` 非 escape），`KIT_MANIFEST.json` 機器 regen，status 維持 DERIVED。
- **F-A7（跟進）**：T-04 store 分支 tombstones dedupe 前提、T-05/T-06 tombstone key set 來源（all_tombstones 含 receipt 內嵌/pack）超出 §1.2 條文字面 scope——作跨 artifact mirror 可接受，記錄在案。**KEEP 註明 + 2026-12-29 結項**：維持跨 artifact mirror 現狀，純記錄結項，零 code 改動。
- **F-A10（記錄）**：test fixture `_sign_envelope` 嵌 A-47 reading_a（wrapped preimage + raw-pubkey key_id）——verifier 對呢兩欄零檢查（skip）所以 inert，同 K2 demo「暫採 reading_a 標 TODO」先例一致。**KEEP 註明 + 2026-12-29 結項**：維持現狀純記錄結項，零 code 改動。

## K2 M-1 — kit-demo canonicalization pin gap（R3 optional，2026-12-13）

- Verifier B mutation probe：改 `starter_kit/reference_store.py` `canonical_bytes` separators（compact→spaced），全套 452u 時點**零偵測**——negative fixtures 嘅 digest preimage 全係 scalar string（separator 無效），object-level digest（bundle-order/tombstone tiebreak/receipt envelope）喺 mutation 下自洽。
- K1 `test_canonical_verbatim.py` pin 嘅係 mbcp package，唔係 kit demo。
- 裁決（Isaac 2026-12-13）：記 R3 optional 收窄項，唔加 prove_red case——fixture preimage 全 scalar 係結構性，開 case 而家冇 observable 對象；R3 改 schema 時先有得釘。收窄方向候選：record-level digest preimage fixture 或 explicit known-vector assertion。

## Docs-number guard advisories（2026-12-11 verify）

- F1（LOW）：guard 係 occurrence-checker 而非數字防火牆——未知格式嘅新增計數陳述會漏；badge `min_hits=1` 無上限（三處縮到一處正確都綠）。如收緊：badge `min_hits=3`（aria-label/title/text 各一）。等下輪 touch。
- F2（LOW）：guard 覆蓋面鎖死三檔（badge/README/RESULTS）——新面向檔案加計數唔會被捉。今日零實害；檔案清單擴充或 docstring 註明範圍，等下輪 touch。

## 工序教訓（worker 品質 pattern）
- Kimi 兩次都喺 YAML plain scalar 撞 `: `（step 名含 colon）→ CI 加 actionlint step 可即時捉（屬 SC-CI 類，下輪加）。
- Worker 自寫測試全部 white-box 假綠（18/18 過但核心 invariant 冇 enforce）→ 證明「寫+審唔同族」係必要唔係奢侈；mutation testing 應成為 verifier 標準手段（round 2 已用，效果好）。

## G0 disposition（2026-12-01，Isaac 裁決）
- **G0 = miss**（唔係延期、唔係達成）：2026-11-30 死線過，帳目 0/2——James He 11-19 明確婉拒（bandwidth）；後備 outreach（Dragoš / Blanchard / Zhao）零發出；Wright / Dragoš / Blanchard 首輪三信（11-14）零回覆。責任記錄：outreach 節奏唔夠快，唔搵藉口。
- **處置 (a) 降格**：接受 single-maintainer-period 延長（GOVERNANCE.md 現有單人期例外條款，條款文字零改動、狀態記錄已入 GOVERNANCE）；co-maintainer 線正式停止追蹤、唔設新死線；資源全數轉 **G1**（兩個外部獨立實作，2027-01-31）。


## R3 RFC Phase 1 verify 節（2026-12-16，worker b29395a + controller micro-commit，verifier=GLM A，verdict PASS-WITH-FINDINGS）

- **交付**：`docs/RFC_erasure_semantics.md`（496 行 draft：§1–§8 + Decision table 10 行 + Appendix A/B；erasure_class + ACB 五態 verdict / v1 retention_window / actors + journal_pos / A-34/35/40/45/46/47/48/49 disposition 提案 / F-A11 兩路對比 / M-1 optional）。Phase 1 docs-only：SPEC/schemas/mbcp/starter_kit/tests 零改動。Suite 498 = 468u+30sc 綠（worker 實跑；verifier 未重跑，docs-only）。
- **Verifier A**（GLM，read-only）：四大審計面全 PASS——citation（49 個 bracket [S#] 零 dangling、Appendix A 對 note byte-identical）、SPEC 錨點（drift #1–#6 逐項證實無誤報）、偷加裁決（PROPOSED 紀律完整）、禁詞（恰好 2 hits 全 Appendix A verbatim 來源標題：S55 / S59）。A-47 hybrid 現狀經獨立 code 核實屬實（`deletion.py` 內層 body + `attestation.py:154-159` raw bytes）。
- **Findings**：F-1 MINOR（Appendix B item 7 漏報 5 個未收錄 ID：S66/68/70/75/77——實為 15 個）+ F-2 MINOR（§6.2「8 條長訊息 KAT」失真：實況 5 條 §7.1 pure + 3 條 long-message = 合計 8）——**兩項均 controller 已獨立重現並已入 micro-commit 修正**；F-3–F-8 六條 INFO 如下，**唔改 draft**（照 F-A4 款）：
  - **F-3（INFO）**：draft:84/197「SPEC §1.2.6（receipt `limitations` 同簽名範圍）」anchor 部分失準——`limitations` 出處係 `schemas/deletion-receipt.v0.json` required 欄位 + `RFC_L2_REISSUANCE_L4.md` §6，唔係 §1.2.6（該節只講簽名範圍/key 管理/out-of-band anchor）。
  - **F-4（INFO）**：draft:39 [S59]（Inspeximus）掛喺 MBCP `anchor/` TSA 工具句子尾有誤導——note 用 S59 做 D2 先例（inspeximus receipts + `--expected-anchor`），anchor/ 工具由 BACKLOG RFC-A 節 grounding；§4.3:219 用法先準確。
  - **F-5（INFO）**：§8.2 item 14 兩處 citation 替換偏離 note 原引——「agmi drafts 2026-12」note 原引 [S65, S66]，draft 改引 [S13]（README 層，grounding 強度降）；「CG charter 2026-07-25」note 原引 [S61]，draft 加插 [S8]（SAIHM draft 本身唔 grounding charter）。
  - **F-6（INFO）**：§2/§3/§4 四項 drafting gloss（evidence_grade 強弱排序解讀 / load-warn 不改 record 去留 /「MUST 有且只有一個 executor」收緊 / `superseded_by` chain-walk 推導）——全部喺 PROPOSED 範圍，maintainer 裁決時知悉係 worker 加嘅細節。
  - **F-7（INFO）**：draft 內 code line 引用有 ±1–6 行漂移（`deletion.py:481` 實際 ~487 等），實質全對。
  - **F-8（INFO）**：研究 note 自身 Appendix A 尾註（note:385）與其 63 行表自相矛盾——來源缺陷非 draft 缺陷；draft 照錄表格冇抄尾註，處理正確。**research line 已於 2026-12-16 補 Appendix A supplement（15 個正文引用 ID 全齊）**。
- **Isaac 裁示（2026-12-16，全部已執行）**：① worker pushback #1 成立——note Appendix A 漏列係 research line 錯（ledger 本身 87 entries 齊），worker 守紀律冇代補屬正確；② A-47 draft 唔照 `mbcp` 現狀釘——hybrid reality 三現狀並列（mbcp 實做 / K2+K3 demo / 條文現文字）落 Decision table evidence 欄，建議讀法留白，「照現狀釘免 breaking migration」降做 candidate option，釘法留 Phase 2 maintainer 裁決（micro-commit E3/E4/E5/E6/E7 落地）；③ verbatim quote 照錄豁免接納（quote 唔係 claim）；NIST `certificate_ref` → `sanitization_record_ref` 改名記 bridge（worker 主動處置正確，等 maintainer 裁決確認）。
- **Controller 親核**：禁詞 grep 親跑（2 hits verbatim）、SPEC 錨點抽查（§1.2.2/§1.2.6/tolerant reader 對 HEAD 在場）、F-1/F-2 重現（未收錄 ID 集實算 = 15；`test_ed25519.py` 8 tests 印證 F-2 措辭）、commit stat 1 檔 docs-only。
- **Phase 2（等 maintainer）**：Decision table 10 行（A-34/35/40/45/46/47/48/49 + F-A11 路線 A/B + M-1）由 Isaac 出卷裁決；裁決後 SPEC 修訂 + worker round（mbcp + tests + fixtures + prove_red 新 cases）→ K4 對照 round。
- **Verifier 唔肯定位（如實記錄）**：evidence_grade 強弱排序方向未對 ACB 一手來源核實（[S5] CG mail）；Appendix A 各 URL live 內容未獨立重抓（以 note 為中繼）；suite 498 綠採 worker 申報未重跑；`derived_artifacts_verified` const-false 以旁證確認未逐字開 schema。


## R3-a verify 節（2026-12-16，worker=Kimi 5421f16+aa54afb，verifier=GLM B，verdict PASS-WITH-FINDINGS；Isaac 收口裁決已執行）

- **交付**：SPEC.md 修訂（§1.1 A-34/35、§1.2.6 A-47/49 preimage、§1.2.7 A-48 ack、新小節 §1.2.9 erasure_class / §1.2.10 verdict vocabulary / §1.2.11 actors+supersession+journal_pos、§1.3 A-46 + §1.3.1 retention_window、§1.5 A-40、§3.1 驗證面）+ 五 schema optional 擴展 + PROTOCOL §4.1–4.4 preimage pins + ledger 八條 OPEN→PINNED（13 PINNED + 3 OPEN）。F-A11 本輪零 SPEC/code 改動（收斂歸 R3-b1）。
- **Verifier B**（GLM）：六審計面全通過——normative 對裁決十條逐段核、schema↔SPEC 影子一致、PROTOCOL pins 逐字全中、ledger 四件套齊、節序無食 heading、落差清單 4/4 對 code 證實（K2 wrapper 讀法 `reference_store.py:442`、pack 未排序接受 `propagation.py:199-200`、kit 容忍缺 bundle.id `reference_store.py:236-241`、mbcp 零 diff）。
- **Findings 處置**：F-1 LOW（draft §4.2 record-level `supersedes {target_id, receipt_id}` 未 reshape）→ **Isaac 裁決照收**——「全採 §4」如實記錄為**部分採納**（裁決授權嘅係方向非逐字），保留 receipt 層 `supersedes: hex64`（§1.2.2 chain + 既有 receipts 不爆）、新增 optional `superseded_by {target_id, receipt_id}`、record 層更正語意散文承載；worker 非 breaking 自洽判斷成立。F-2 LOW（tombstone 層 `journal_pos`/`witness_refs` 影子走出 SPEC 條文）→ Isaac 裁決 SPEC §1.2.11 補「tombstone/receipt 可帶」，影子收返入條文。F-3 LOW（`hold.lifted_by` schema 冇 hex64 pattern）→ Isaac 裁決收緊 hex64（runtime 可解析性檢查歸 R3-b3）。F-4 INFO（F-A11 路線 A + M-1 裁決無 repo 記錄）→ 本節 + RFC Decision table 狀態由 controller 收口 docs 補記。F-5 INFO（`reference_store.py:238` 註解仍寫「A-40 (OPEN)」）→ R3-b/c 掂該檔時同步改（本輪 kit code 零 diff 係對）。F-6 INFO（`erasure_preconditions` $defs 四份 copy description 分岔）→ 日後收斂 shared 文字（下輪 schema touch 時）。F-7 INFO（§1.2.9 D1/D2 去數字改寫）→ 如實記錄屬合理落地適配（同 F-1 同類部分採納張力）。F-8 INFO（禁詞計數 4 vs 3）→ 兩邊都啱：worker 4 = 3 certif + 1 guarantee（SPEC:63 既有 verbatim），verifier 3 = certif needle；新增文字零命中雙向實錘。
- **M-1 裁定（Isaac 2026-12-16）**：object-level canonical KAT + tombstone/receipt preimage fixture 歸 R3-b2/R3-b3（test 輪）；KIT_MANIFEST 機器重算部分本輪收口執行（SPEC commit → build_manifest.py → regenerate commit，zero hand-fill）。
- **Suite**：worker 自報 466+2 manifest pin fail（`test_sc_kit_30` / `test_rv_14`——KIT_MANIFEST spec_commit anchor，regen 後回綠）；verifier 精確重跑該兩條證實 fail 性質係 anchor staleness 唔係回歸；controller regen 後全套實數為準。
- **R3-b/R3-c 待收斂落差**（worker §8 全單 + verifier 證實）：① A-47 K2 demo wrapper + key_id placeholder → R3-c；② A-49 verify_receipt 頂層 target_id 無顯式 mirror + pack 未排序接受 → R3-b2；③ A-40 kit load 容忍 → R3-c（LOAD-15/16 歸 R3-b2）；④ LOAD-13/14 + K3 B-01/B-02 → R3-b2/R3-c；⑤ A-45 property report surface → R3-b3；⑥ retention_window enforcement 全套 → R3-b3；⑦ erasure_class/actors/journal_pos/witness_refs 實作 → R3-b3；⑧ F-A11 hardening → R3-b1。

## R3-b1 verify 節（2026-12-19，worker=Kimi 3b55459+024a829，verifier=GLM A/B 雙 PASS-WITH-FINDINGS；Isaac 收口裁決已執行）

- **交付**：F-A11 路線 A——`mbcp/_ed25519.py` point hardening（`_decode_point` 拒 32-byte 長度 / `y>=q` / `x==0&&sign==1` / off-curve / `[8]P==identity` small-order+identity）+ **cofactored 方程** `[8][S]B == [8]R + [8][k]A` + typed `InvalidPointError(ValueError)`；`mbcp/attestation.py` 三層（authorize_source/load_keypair/attestation_problems）委派收斂 + `InvalidPointError`→`InvalidKeypointError` 轉譯；新 `tests/test_ed25519_hardening.py` 9 tests + 兩處 W1 re-pin（`test_roundb_hotfix.py`，授權內）+ prove_red 4 新 cases（30→34）。
- **方程選擇申報（worker pushback 第四度成立）**：maintainer 傾向 (ii) decode-side 拒收 + 保留 cofactorless，但 (ii) 嘅等價前提（decode 拒收後兩方程 observable-case 等價）**數學上不成立**——worker 提出 order-8L 反例（`A = B + T8` 帶非平凡 8-torsion、canonical、過 decode；cofactored 對所有 M 成立，cofactorless 僅 `8|h` 成立），按 brief「唔啱就轉 (i)」轉 full cofactored。Verifier A 獨立重推成立（random-point `[L]P` 路線求 order-8 生成元 + 20 mixed-order 探針 `[8]P==identity ⟺ P∈subgroup` + 200 訊息逐條 iff 斷言零反例）。行為等價性由 hardening test order-8L 條行為級釘死。
- **Verifier A**：六審計面 PASS——RFC 8032 §5.1.3/§5.1.7 逐項對照、等價否證獨立重做成立、三層收斂無 broad except 吞、向後兼容實證（44 crypto-adjacent tests 綠）、honesty framing、diff 最小（vendored 常數零改動逐 hunk 確認）。**F-1 LOW（honesty）**：「holder of the secret signed」對 cofactored 方程 overclaim（order-8L torsion key 無 seed 對應照過）→ Isaac 裁決 controller 補 docstring 誠實句（micro-commit 3637a6b）。F-2/F-3 INFO（fixture 枚舉來源驗唔到但實證更強；長度錯誤 plain ValueError 無 reachable 漏出）。
- **Verifier B**：手工 mutation 7 條（拆 `y>=q` 紅 2、拆 `x==0&&sign==1` 紅 1 字串級、拆 small-order 紅 4、方程返 cofactorless 紅 1、繼承改 Exception 紅 2 行為級、轉譯拆走紅 2、拆長度檢查綠=F-B3）+ worker 4 新 cases 重跑全紅 + vacuous-pass 全數非 vacuous（R 槽/order-8L 行為級實證；`y>=q` 非冗餘主張獨立證實——residue-3/18 點 decode 過且非 small-order）。**F-B1**（x==0&&sign==1 行為冗餘、唯一保護係診斷字串 pin，誠實披露唔係 gap）→ 如實記錄本節。**F-B2**（prove_red 該 case spec list 過度列舉）→ Isaac 裁決收窄（3637a6b）。**F-B3**（32-byte 長度檢查無 pin，全部 call site 預先驗長度，defensive）→ **R3-b2 補 pin**。
- **Re-pin 處置**：`test_roundb_hotfix.py` 兩處（order-2 decode 前提、identity raw checkvalid 前提）改 typed `InvalidPointError` 斷言，下游鏈路斷言逐行核對原樣保留（verifier B diff 逐行）。既有 fixture 零撞新規則（verifier A 實證路線確認）。
- **環境事故（記錄）**：verify-b worktree 審計中途被寫入 `reverse=True` mutation——證據 diff 逐字吻合 `prove_red.py` F3 case anchor，歸因為 prove_red F3 mutation case 喺還原競態/越界執行時被觀察到；兩 tree 歸零、結論不受影響。**Isaac 硬規則（2026-12-19 認可）**：prove_red / 任何自動 mutation 工具唔准同任何其他 worktree 平行跑，收口程序寫死。
- **Controller micro-commit**：`3637a6b`（F-1 docstring 誠實句 + F-B2 spec list 收窄 + 行為中性 NOTE）；docs sweep 468→477u/43 檔/498→507（本節同 commit）。
- **Suite**：477u + 30sc = 507 全綠（controller 實跑）；prove_red 34/34 red @ 3637a6b；guard ff50b57→HEAD 507 綠。

## R3-b1 儀器缺陷記錄（Isaac 指定 friction log 位，2026-12-19）

- **Root cause（CI run 50453736875 failure）**：stale pyc (mtime,size) header 偽綠通道——同一檔案兩條同樣 +10 bytes 嘅 mutation（malleability → small-order）喺同一秒內先後 patch，第一條 spec subprocess 重編譯寫出嘅 pyc header（T_m, S+10）同第二條 patch 後 source（T_s, S+10）撞啱，Python 判 cache valid 執行 pre-mutation bytecode → small-order mutation STAYED GREEN（33 條其餘全紅正常）。本地開發環境 `PYTHONDONTWRITEBYTECODE=1` 全域設定所以從未現形。
- **修復（`0d2efe4` + `15e2660`）**：prove_red 所有 subprocess 強制 `PYTHONDONTWRITEBYTECODE=1` + patched 檔案 `__pycache__` entries patch 前後 / restore 後 / 首 case 前 purge；`tests/test_prove_red.py` sc_pr_05 三腿 pin（channel / closure / tool path）；ci.yml guard job 級 env belt。**誠實位**：CI failure 係儀器缺陷，R3-b1 suite 同 hardening 本身經本地驗證成立（477u 全綠 + prove_red 34/34 紅）。
- **通病聲明**：呢個係一切「mutation → expect red」儀器嘅通病——第日任何新 mutation 儀器都要做 bytecode 隔離（同防 header 撞 size+mtime 嘅 belt），唔單止 prove_red。
- **process 教訓**：`Path.glob()` 返 generator 永遠 truthy——`assert not glob(...)` 永遠 fail，要用 `any()`/`list()`；sc_pr_05 首版 assert 中伏（`15e2660` 修正），儀器斷言要對 emptiness 而非對 generator object。


## R3-b2 verify 節（2026-12-23，worker=Kimi 3014bec+5445116+f9f03ef+704082b+ea17f12，verifier=GLM A/B 雙 PASS-WITH-FINDINGS；Isaac 收口裁決已執行）

- **交付**：八條歧義行為對齊（A-33/34/35/38/40/43/44/46——A-34/35/40 補行為 pins、A-46 補不作為負面 test、其餘重確認在場）+ LOAD-13/14/15/16 core scenarios（30→34）+ A-49 兩腿（verify_receipt 頂層 target_id exact mirror @3014bec；_validate_pack pre-sorted gate @ea17f12）+ M-1 object-level canonical KAT（tests/test_canonical_kat.py 四 tests，RFC 8032 TEST 1 seed，generate mode 在檔）+ prove_red 34→38 cases。
- **BLOCKER 處置（Isaac 裁決 (a) 2026-12-19）**：_reversed_pack fixture 靠舊 silent-sort 行為——reshape 為 tombstones array 保持反轉、digest list sorted、maintainer-approved 註明在檔（704082b）；order-independence 斷言零變（verifier A 逐 hunk 核實：test 函數 byte-identical，判定係「修正 fixture」唔係「湊綠」）。
- **Verifier A**：七審計面全過——八歧義逐鏈獨立讀 SPEC 判定 7/8 ✓、LOAD digest 獨立重算 6/6 全中、expect 有牙實測證明、A-49 兩腿逐字對 SPEC §1.2.6、reshape 合規、M-1 KAT 純 stdlib 交叉驗證全中、數目帳 +14u 吻合。**V-1 MINOR**（A-44 scenario 層 vacuous——34 條 scenario 喺 id-sort 下照 PASS，LOAD-05 存活 id 序同 queue order 巧合一致；unit priority pin 有牙；ledger 已補 discriminating power 備註 + K1/R3-c fixture 位）。**V-2 MINOR**（SPEC §1.1 L29 陳舊句 vs A-33——controller micro-commit e38a186 執齊）。V-3 INFO（class-budget probe 對 digest-failed 變體無牙，需改 entries 建構先造得出，test 三腿斷言無 false-green）。V-4 INFO（needle 名單 6 vs 7 詞形紀錄，diff 雙掃零命中）。
- **Verifier B**：8 probes 全做、零 HIGH/MEDIUM、零 false-green——(1) integrity 排除拆走→紅；(2) sort key id-only→紅 ×3；(3a) min_len=1 拆走→GREEN（grammar 層 defense-in-depth 冗餘，**F1 LOW** 記錄）；(3b) grammar {1,64}→{0,64}→unit 紅但 LOAD-15 PASS（**F2 LOW**：空字串 leg scenario 無 coverage，load-15 comment 已軟化）；(4) retention 格式 gate→紅；(5) 只拆 target_id mirror→紅（三腿各有獨立牙）；(6a) 拆 pre-sorted gate 留 backstop→GREEN（**F3 LOW**：pin 原只 assert type，named gate 間接保護——e38a186 補 "is not sorted" substring 斷言）；(6b) 靜默 sort→紅；(7) KAT hex 翻轉 ×3→紅（KAT 執行非裝飾）；(8) id-sort mutation→scenario 34/34 PASS（**F4 LOW** = A-44 缺口，同 V-1）+ unit priority pin 紅。全部還原，session 尾 prove_red 38/38 + porcelain clean 雙證。
- **F-1（R3-a 收口 F-5 同源）**：reference_store.py:238「A-40 (OPEN)」註解——A-40 已 PINNED，R3-c 掂 kit 檔時同步改。
- **Suite**：489u + 34sc（controller/verifier 雙跑一致）；prove_red 38/38 red @ ea17f12；預期紅 docs guard ×2 + kit_31 snapshot（23 vs 27 core，R3-c regen）。**收口數字勘誤**：早前建議 491u 係 worker 按 13 新 test 計（478+13）；實數 492（+14）——多出嗰條係 `test_class_budget_excludes_policy_excluded_records_r3b2_a34`（A-34 第二腿 policy-exclusion pin，worker report 有列但數目帳漏加）；以收口全套實數為準。


## R3-b3 OPEN QUESTIONS 裁決（Isaac 2026-12-23，7/7 批）

- **Q1 journal 鏈 convention（照收 + pin 要求已執行）**：genesis prev_digest = SHA-256(empty bytes)（e3b0c4…）、`chain_digest_i = canonical_sha256({"prev_digest": prev, "tombstone": <剔除 journal_pos 嘅 tombstone>})`、partial instrumentation fail-closed——convention 一經採用即 normative，KAT pin 落 `tests/test_journal_replay.py::test_chain_convention_kat_constants_pinned`（d35f273）。**R3-c 收入 starter_kit/PROTOCOL.md normative 節**。
- **Q2 orphan erasure_preconditions block 容忍（照收）**＋ fail-closed 收緊候選一條：日後 maintainer 可裁收緊（有 block 冇 class → 拒），而家唔准靜默改方向。
- Q3 logical_tombstone 帶 block 照收（批）。Q4 P6 witness-declared → inconclusive（批，唔係新 vocabulary）。Q5 load(now=None)+warnings additive（批，A-04 兩 named fields 原封）。Q6 新 API 唔經 mbcp/__init__ re-export（批，v0 API 面穩定優先）。Q7 overdue 定義 disposition∈{erase,destroy,review,transfer}、hold 壓過一切（批）。
- **E1 三方對照（schema↔SPEC↔code）零停手事件**：enum 值集/required/types 逐格一致（worker 三方對照表 verifier A 覆核中）。


## R3-c verifier 輪記錄（2026-12-27）

- **A-F2 防高估記錄（maintainer 裁決 4）**：B-01 主 red leg（pool 超載腿）對 A-34 兩讀法（merge winners vs pre-merge candidates）無鑑別力——pre-merge 讀法下同樣 fail。鑑別力由 discriminating pass leg（loser max_chars=1 唔入 pool，rv_15 disc_b01）獨立承擔。單睇 red leg 會高估覆蓋；組合（red + discriminating pass）先足夠。
- verifier A：PASS-WITH-FINDINGS（F-1 MEDIUM 已修＝A-F1；F-2/F-3/F-4 照記）。verifier B：PASS-WITH-FINDINGS（12 probes、11/12 紅、self-referential 獨立抽查 ×2 PASS；B-F1 MAJOR 已修＝reversal-discriminating 欄位；B-F2 LOW 已修）。
- probe 12 誠實注明：PROTOCOL §4.5 常數改動嘅紅來自 KIT_MANIFEST protocol_md_sha256 pin（間接有牙），KAT test 唔讀 PROTOCOL.md。


## 優化輪停手裁決落地（2026-12-30，maintainer ruling）

- **A-44 本體（opt2 worker 停手上報）**：裁定唔開新編號——A-44 已於 2026-12-16 Phase 2 裁 reading_a，output order 無新子歧義；unit pin 落地（`tests/test_a44_unit_pin.py` 兩腿，queue≠id + anti-reading_b）。ledger A-44 行結項。
- **Q2/orphan fail-closed（opt2 worker 停手上報）**：**maintainer ruled KEEP 2026-12-30, rationale: fail-closed 收緊會越 schema 界（schema 合法組合唔應被 load 拒收——stricter-than-schema 正係 A-F6 教訓反對嘅方向），留 schema 修訂時一併考慮**。code 零改動，tolerance pin `test_orphan_preconditions_block_without_class_is_tolerated` 照留。

## Sweep/commit-message erratum（2026-12-29，fix310 收口時捉到）

- **追加（2026-12-30，`82565b9` message 勘誤，Isaac 裁決）**：「message 唔算證據」教訓連 message 自己都犯——`82565b9` message 寫 sweep 前 561u/601，實際 `b6c17c0` +2 後係 563u/603。**程序補丁：commit message 內數字一律由 inventory 輸出 copy-paste，唔准人手打**（下次掂此檔順手入 friction log 正式節）。

- **教訓（Isaac 裁決）**：commit message 唔算證據，diff 先算——`5ff65ef` message 聲稱「RESULTS history row: CPython 3.10…」但實際 diff 對 RESULTS.md 只改數字，history row 冇寫入（grep 零命中）。同族先例：K2 `d063d6f` 勘誤。程序面：收口時每個「docs 提及 X」嘅 claim 要對 diff 逐項核實，唔可以信 message。
- **guard 擴面**：prove_red mutation-case 數字加入 docs-number guard inventory 面（RESULTS rerun 註釋 + README prose，機器從 prove_red.CASES len 對讀）——43→44 漂移類錯誤由 guard 接管。
- worker 數目帳 erratum：fix310 worker report 報 551u，inventory 生成數實為 553u（+2 erratum）——照 R3-b2 `test_class_budget_excludes_policy_excluded_records_r3b2_a34` erratum 同款，inventory tool 係唯一權威。

## 優化輪 opt2（worker 執行記錄 + 兩項停手上報，2026-12-29 裁決落地輪）

- **sweep 全自動化（已落地）**：`tools/sweep_docs.py` 前置跑 `run_tests.py` + `run_scenarios.py`（非零即拒跑，報 `sweep requires a fully green suite`），由 `test_inventory.py` subprocess + `prove_red.CASES` import 取權威數，regex 鎖數字位只改數字（缺 token fail loud 且全檔零寫入），改完直接調 docs-number guard check。三腿 pin：`tests/test_sweep_script.py`。CI `guard` job 改 matrix `ubuntu-latest`/`macos-latest` × Python `3.10`–`3.13`（`fail-fast: false`、`setup-python@v5`、`PYTHONDONTWRITEBYTECODE` 保留）；actionlint（linux_amd64 tarball）拆獨立 `lint` job 留 `ubuntu-latest`。
- **A-F2 apply 腿（§3.1 point 2 fixed-on-apply，已落地）**：`mbcp/bundle.py` 新增 `apply_retention_window(window, *, base_time)`（照 verify 腿邏輯重算 unfixed `relative_offset` due_date + 補計缺 `confirmation_due_date`，回傳 `(fixed_copy, schedule_digest)`；已套用 `due_date` 之後永不因新 `base_time` 改寫，呼叫方 dict 零 mutate）。`mbcp/deletion.py`：`put_bundle(..., base_time=...)` build 面可選套用（default `None` 保持原行為）、`retention_checkpoint` 先 apply 固定再對固定後 window 評估 overdue，entry 喺本次新固定時附 `schedule_digest`（等於 stored window 嘅 `canonical_sha256`）。pins：`tests/test_retention_apply.py`（5 tests）；prove_red 加 2 cases（44→46：`retention-apply-checkpoint-skip-fix`、`retention-apply-fixed-once-due-rewritten`）。
- **OPEN QUESTION（2b A-44 本體，照 brief 停手未釘）**：brief 要求 unit priority-sequence pin 釘 load output order，但 `docs/SPEC_AMBIGUITIES_V0P1.md:74` 明文記錄「**A-44 本體（load output order reading_a vs reading_b）維持 OPEN pending K1**」——reading_a = 預算消耗 queue order（critical→manifest key→position），reading_b = output 按 id sorted。SPEC §3a 只寫「順序 deterministic §1.1」，§1.1 明文釘嘅係**預算消耗順序**而非 output 序列讀法。兩讀法歧義確實未釘，照 brief「唔准靜默釘」冇加 pin。待 Isaac 裁 A-44 取 reading_a 定 reading_b 先可落 unit pin（現行 `load()` 行為係 reading_a queue order）。
- **停手上報（2d orphan preconditions fail-closed 未改，撞現行 test）**：現行 `tests/test_erasure_class.py::test_orphan_preconditions_block_without_class_is_tolerated` 明確斷言 `make_tombstone(..., erasure_preconditions=...)` 無 `erasure_class` 時**容忍**並保留 block（`_check_erasure_class_block` docstring 亦明寫 orphan 留 untouched）。觸發 brief「現行 test/fixture 撞舊容忍行為 → BACKLOG 記錄、唔准靜默改 fixture」＋「依賴容忍行為 → 停手上報」，故冇改 runtime、冇改該 test。補充定位：orphan 分支實際喺 `mbcp/bundle.py::_check_erasure_class_block`（build/load/receipt verify/pack intake 共用），唔係 brief 所指 `mbcp/deletion.py`；schema 層 orphan 亦合法（brief 禁 schema 改動）。待 Isaac 批：①撤改上述 tolerance pin 為 typed-reject pin；②改動面擴至 `mbcp/bundle.py`（及確認 load path 是否一齊拒收），先行得通。
- **A-F6 餘位**：結項 2026-12-29（R3-c SPEC §1.2.11 句已落地，code 照現狀）。
- **Q2 kit 形狀（結項註明 2026-12-29，零 code 改動）**：照 R1 Q1 裁決摘要（2026-11-23「R1 starter kit RFC」節：Q1 全包 (a)–(d)、(a) 縮細做形狀示範；Q2 `starter_kit/` 獨立目錄 + 零-mbcp import CI pin（fire-check）+ worker 盲寫紀律三層全批）結項，形狀示範同獨立目錄紀律已於 K1–K3 落地並在案。


## Audit 輪（2026-12-30，deleg_f3be4756 五 MAJOR 修復 + MINOR 記錄）

- **MAJOR 修復記錄**：M1 ACB「本頁現值」443→563/40/603（guard+sweep 擴面，ACB roll-up 四 pattern + G1 三 command comment 納入；doctored ACB/G1 驗證 guard 紅——M1 盲區封死）；M2 provenance 重跑 suite 記實際 HEAD（見 RESULTS 本頁結果行）；M3 G1 §2 如實重寫（selfcheck 預期：exit 0 報 24 failed/3 passed 係預期、L-02 唔喺 selfcheck 輸出、EXPECTED_FAILURES 空模板）+ 數字納 guard/sweep；M4 SPEC PAMF1 改「MBCP 原創 normative 句 informed by PAMF LinkedIn 原句（逐字列出）」、PAMF6 attribution 改 Zhao list 0066、SECURITY §9 改自己語句 + 兩條逐字原句標 informed by；M5 External reproductions 兩行重錨（Issue #26 標「repo/account unavailable since 2026-12-28、archived receipt retained」+ W3C 0024/0025 交叉；Zhao 行標「source email not located in public archive; claim retained per maintainer record」+ a7110bb/inventory 406/30 可獨立核實）。
- **m1（KEEP 記錄）**：最低版本三檔寫「3.11+」vs G1「3.10+」vs CI matrix 3.10–3.13——3.10 實測全綠（audit 親跑），「3.11+」係過時保守。修復方向：下輪掂 README/CONTRIBUTING 時統一寫 3.10+（CI matrix 係權威），唔開獨立 commit。
- **m2（記錄）**：RESULTS §CI 綁定「同一個 suite」措辭 overclaim——CI guard job 冇 prove_red。修復方向：RESULTS 措辭改「test-count guard + schema + run_tests + run_scenarios（prove_red 由本地收口跑）」，下輪順手。
- **m3（已修）**：歷史行日期偏移四行修正（見下）——日期欄定義 = commit date（歷史行記 commit 落地日），run date 喺行內文字另有記載。
- **m4（KEEP 記錄）**：sweep run_guard 用 REPO_ROOT guard 模組檢 --root 樹（repo 內無影響）＋README `N passing` min_hits=0 全檔替換將來可能改寫歷史句——記錄在案，sweep 已擴至 G1；README 歷史句風險留待有實際第二句時收窄 regex。
- **i3（順手修正）**：`tests/test_actors_block.py` A-F6 註釋「pending maintainer decision in R3-c」過時——SPEC 句已於 c0cda79 落地，註釋改「resolved by SPEC §1.2.11 clause (R3-c, c0cda79)」。


## Entry-barrier 輪 P2 歸屬（2026-12-30，research B 21 條）

- **Registry v0.2 — M7**：registry record 數字 regen（而家 224/19 vs badge 603；record 隨 v0.2 registry 流程一併重生）。
- **Registry v0.2 — L7**：registry record「verifier-attested」頂加 framing 句——attestation 係 verification session，唔係第三方 accreditation（terminology law 同款）。
- **G1 後 — L6**：docs/ 分 guides/ 與 history/ + SPEC 全文英譯（結構/翻譯工程）。
- **BACKLOG — L4/L5 記錄**：SECURITY.md 威脅模型段英譯（較大工程，下輪）；README 第一屏英文 persona 段已落（本輪），中文段下沉保留。

## Round C disposition（2026-12-31，vector metadata）

- verdict 用三值 enum（refuse/allow/not_evaluable），唔照搬 W3C 討論嘅
  receiver-adjudication 六值 priority vocabulary——MBCP vector 係 conformance
  vector，唔係 receiver adjudication；schema 對照記錄在案，日後如 receiver
  面需要六值，另開 registry 節評估。
- meta 檢查只綁 curated conformance set（tests/scenarios）：negative fixtures
  同 kit demo 目錄係對抗性/最小輸入，唔係 declared vector，唔要求 meta。
- 40 條 vector 逐條 authored：22 refuse / 18 allow / 0 not_evaluable；
  evidence_gap 填 3 條（load-05 scenario 鑑別力有限由 unit pin 補、
  load-11/12 只覆蓋兩個 ordering、prp-05 刺激源喺 runner 側由
  discriminating expect 欄位承擔）。
- prove_red case 47 pin 寫法第一版直接 call helper → stayed green
  （vacuous，R3-c probe 11 同族）；改釘 `_load_scenario` call site 後 47/47 紅。
