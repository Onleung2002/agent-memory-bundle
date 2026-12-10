# He fixtures mapping study（2026-12-10）

對象：James He 提交到 W3C AI Agent Memory Interoperability CG（2026-10-24，原帖 `https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2026Oct/0052.html`）嘅兩個候選 vectors：`copied-consensus.json` 同 `incomplete-search.json`（Memory Evidence Interoperability Profile v0.1）。Upstream pin：`a07ef9cf93cf66dda3ea90d124f6ba23fb3de267`（見 `interop/he_fixtures/PROVENANCE.md`）。

**地位**：外部候選 vectors，CG 未有 repo、仍係 scope-level 提議（He 原帖標題：*Absent evidence must not read as a pass*）。本文件係 scope-level mapping study，唔代表 CG 接納，亦唔改動 MBCP SPEC 或 loader 行為。

## 1. 誠實框架：loader PASS ≠ conformance 證明

兩個 fixture 經 scope-level adapter 裝入 MBCP bundle 後行 `mbcp.load`，**預期結果係兩個都 PASS（0 dropped_ids）**——smoke test `tests/test_he_fixtures_smoke.py` 如實斷言呢個事實。呢個正正係 He 指出嘅 failure mode：**只驗「現有欄位 well-formed」嘅 suite 會照收兩個案例**（nothing forged、digests valid、schema valid），因為缺失嘅係 MBCP 根本無欄位表達嘅證據屬性。呢兩個 fixture 對 MBCP 嘅價值喺 **scope-level gap 揭示**，唔喺拒收。

## 2. 欄位級 mapping（He fixture → MBCP bundle-record / manifest）

Adapter 做法（`tests/test_he_fixtures_smoke.py::_map_he_fixture_to_bundle`）：每個 `claims[i]` 映射成一個 MBCP record（`mbcp.make_record`），`claims[i].value` JSON-serialize 做 `body`，verbatim claim 同 fixture 級證據區塊放喺開放物件 `provenance`（`he_claim` / `he_evidence`）底下，再用 `mbcp.build_bundle` 組裝。

| He 欄位 / 結構 | MBCP 對應 | 備註 |
|---|---|---|
| `profile`（`"memory-evidence-profile-v0.1"`） | 無對應（保留喺 `provenance.he_evidence.profile`） | MBCP manifest 用 `mbcp_version: "0.1"` 標識 profile 版本，無外部 evidence profile 標記位 |
| `proposition` | 無對應（保留喺 `provenance.he_evidence.proposition`） | MBCP record 無「本記錄支持邊個命題」欄位；最接近係 `kind` + `body` |
| `claims[].id` | `record.id` | 兩例均合 `^[A-Za-z0-9._:-]{1,128}$` grammar |
| `claims[].value`（任意 JSON，兩例為 `true` / `false`） | `record.body`（JSON 字串） | MBCP build path `body` 必須係 string（見 friction F4） |
| `claims[].source` | `record.provenance.source` | 直接對應來源標籤（如 `sensor-alpha` / `cache-beta`） |
| `claims[].derived_from`（DAG 祖先后代） | **無對應**（Gap ①，見 §3） | MBCP record 無 derivation / ancestry 欄位 |
| `claims[].claim_digest`（`"sha256:<64hex>"`） | 無直接對應（`record.integrity.digest` 語意不同） | 見 friction F7：前綴格式 + 涵蓋範圍不同 |
| `claims[].root_authentication`（`status`/`issuer`/`key_id`/`method`） | **無對應**（Gap ①，見 §3） | MBCP L4 attestation 簽 receipt / propagation pack envelope，無 record 級 root-authentication 狀態機 |
| `search`（`scope` / `coverage` / `queried` / `total_known`） | **無對應**（Gap ②，見 §3） | MBCP load path 無 search scope / coverage 概念 |
| `verifiers[]`（`id` / `controller` / `controller_basis`） | 無對應 | MBCP `authorized_sources.json`（SPEC §1.2.7 accept-list）只 pin `(key_id, pubkey)`，無 controller 共同控制聲明 |
| `binding`（`proposition_digest` / `memory_object_digest` / `request_digest` / `action_digest`） | 部分對應：`memory_object_digest` ≈ `record.integrity.digest`；其餘無對應 | `proposition_digest` / `request_digest` / `action_digest` 無欄位 |
| `lifecycle.observed_at` | `record.time.created`（adapter 借用） | 語意有落差（見 friction F5） |
| `lifecycle.expires_at` / `nonce` | 無對應 | MBCP load 無 evidence expiry / replay nonce 檢查 |
| `lifecycle.revocation_status` | 無對應（`tombstones[]` 只係 deletion signal） | MBCP tombstone 針對 `target_id` 刪除，非 evidence 撤銷狀態機（`active/revoked/unknown`） |
| `conclusion`（`kind` / `strength` / `uncertainty` / `method` / `input_claims`） | 無對應（保留喺 `provenance.he_evidence.conclusion`） | `mbcp.load_policy` 只管 priority/budget/merge，無結論或信心語意 |
| 頂層信封 | MBCP manifest：`bundle.id` / `mbcp_version` / `records` / `tombstones` | 原始 He fixture 直接餵 `mbcp.load` 會 raise `LoadValidationError` |

## 3. 兩個結構性 gap（如實記錄）

### Gap ①：Observation independence（copied-consensus）

He 需要 `claims[].derived_from` + `claims[].root_authentication` 去分辨「一個 observation 嘅三份複製」同「三個獨立觀測」。`copied-consensus.json` 入面 `observation-1`（authenticated root）→ `copy-1`（derived）→ `copy-2`（derived），三條 claim 同意 `value=true`，但上游 validator 計出 `all_roots == {"observation-1"}`，故 `conclusion.strength = 0.4`。

MBCP bundle-record **無任何欄位**記錄祖先鏈或 root authentication；L4 ed25519 簽名（SPEC §1.2.6）證明「某把已授權私鑰簽過呢個 envelope」，唔證明三個已簽 cells 背後係三個獨立觀測。映射後三個 records 全部獨立載入，無 collapse、無 root ratio、無 flag。

### Gap ②：Recorded search coverage（incomplete-search）

He 需要 `search.coverage`（`complete`/`partial`/`unknown`）+ `queried`/`total_known` 去阻止 partial search 被讀成 absence。`incomplete-search.json` 只查咗 26 個 partitions 入面嘅 1 個（`queried=1, total_known=26, coverage="partial"`），所以上游結論係 `kind="inconclusive", strength=0.0`；上游 validator 規定 `absence` 結論必須 `coverage == "complete"` 且 `queried == total_known`。

MBCP load path **無 search coverage 概念**——loader 只按 `load_policy` 預算、tombstone/lifecycle 同 digest 裁決 records 去留，無從得知「未查到嘅範圍」。映射後 `result-1` 照樣載入，`partial` 同 `complete` 喺 MBCP 可觀測面完全同形。

**結論**：以上兩項均屬 **scope-level mapping only**——可以將欄位原樣搬入 `provenance` 保留，但 MBCP v0.1（含 L1–L4）無對應語意或裁決。

## 4. 第三 result state：`unobservable`（已開 A-45）

He 喺 CG 原帖主張 conformance 結果應有三態：**verified / unverified / unobservable**（當某屬性依賴嘅欄位唔係必備時，該屬性係 unobservable；只有兩態嘅 surface 會將佢折入 verified/pass）。

MBCP 現狀：load path 只有 record 級二元裁決（載入 vs integrity/validity drop 入 `dropped_ids`；政策過濾靜默）；scenario runner 只有 per-scenario `pass` / `fail`。已喺 `docs/SPEC_AMBIGUITIES_V0P1.md` 開 **A-45**（狀態 **OPEN**，註明 R3 RFC 範圍），記錄 reading_a（維持二元、證據充分性歸 consumer policy）同 reading_b（R3 RFC 引入第三 result state），本 round 唔釘死語意、唔改 runner。

## 5. Mapping friction 清單（7 條，餵 R3 RFC）

1. **F1 — 信封形狀不同**：He fixture 係獨立 evidence document（`profile/claims/search/...`），唔係 MBCP manifest；raw `mbcp.load([fixture])` 即 raise `LoadValidationError`，必須經 adapter 轉成 records + manifest。
2. **F2 — Record 頂層封閉 vs `provenance` 開放（兼 build/load 不對稱）**：`schemas/bundle-record.v0.json` 頂層 `additionalProperties: false`，build path 唔准加 `evidence_profile` 頂層擴展；唯有 `scope` 同 `provenance` 係 `additionalProperties: true`。而 load path（`check_record_on_load`）其實容忍未知頂層欄位（SPEC P3），同 build path 唔一致——adapter 為兩邊相容只能塞入 `provenance`。
3. **F3 — Body digest 覆蓋範圍與 L4 簽名範圍**：MBCP `integrity.digest = sha256(canonical_bytes(body))` 只綁 `body`（A-12/A-41）；若 ancestry / coverage 放喺 `provenance`，body digest 唔保護佢哋。L4 `mbcp.attestation` 簽嘅係 deletion receipt / propagation pack envelope，唔係 standalone load bundle——同 He `binding.proposition_digest` + `claim_digest` 嘅綁定對象唔同。
4. **F4 — 非字串 `value` 與字串 `body`**：He `claims[].value` 係任意 JSON；MBCP build path 要求 `body` 為 string，而 load path 遇非字串 `body` 會 drop 並列入 `dropped_ids`（A-07/A-21）。Adapter 要 JSON-serialize `value`，類型語意由消費者自行解讀。
5. **F5 — 時間與撤銷語意**：He `lifecycle.observed_at/expires_at` 只為 evidence cell 計時（上游 `stale-derived-status.json` 特別指出 restatement 無法令 root 老化），且要求 `expires_at > observed_at`、`revocation_status="active"` 先可出 decisive conclusion；MBCP 只有 `time.created/updated`，load 時無 expiry / nonce / revocation_status 檢查，tombstone 亦係 id-level 刪除而非 evidence 撤銷。
6. **F6 — 結論強度 vs 載入政策**：He `conclusion.kind`（`support/contradict/absence/inconclusive`）同 `strength`（0..1）係聲明嘅推論結果；MBCP `mbcp.load_policy` 只有 `priority/max_chars/on_budget_exceed/merge`，兩者屬唔同層次，無欄位對應。
7. **F7 — Digest 表示法與 placeholder**：He 用帶前綴嘅 `"sha256:<64hex>"`，MBCP 用裸 64 位小寫 hex（`^[0-9a-f]{64}$`）；且 He fixtures 入面嘅 `claim_digest` 係固定佔位值（`1111...`/`2222...`），上游 validator 只驗格式唔重算 claim 內容，而 MBCP load 會實際重算 `body` digest 並拒收不符者。

## 6. 重跑

```bash
python3 tools/run_tests.py   # 包含 tests/test_he_fixtures_smoke.py
```
