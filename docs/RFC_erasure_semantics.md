# RFC: R3 Erasure Semantics — Erasure Class · Retention/Deadline · Actor/Supersession（Phase 1 Draft）

**狀態**：DRAFT — Phase 1 worker 提案稿。**全部條文均為提案（PROPOSED），未經 maintainer 裁決；本稿對 `SPEC.md`、`schemas/`、`mbcp/`、`starter_kit/`、tests 零改動。**
**作者**：R3 worker（draft author）；日期：2026-12-16
**依據**：`/tmp/r3_research_note.md`（knowledge_base research line，2026-12-13）、`docs/BACKLOG.md`（R3 節 / K3 F-A11 / K2 M-1）、`docs/SPEC_AMBIGUITIES_V0P1.md`（A-34..A-49）、`docs/ext_assessment/self_assessment_zhao_crosswalk_20261208.md`、`docs/RFC_L2_REISSUANCE_L4.md`、`docs/interop/he_fixtures_mapping_20261210.md`。
**錨點核實**：**anchors verified as of `a5baf0b`**（HEAD of `main`）。研究 note 內嘅 repo 錨點原本對住 `f75149e` 寫；本稿已逐節對 `a5baf0b` 正文核實，出入記於附錄 B。
**術語紀律**：遵守 `GOVERNANCE.md` 原則 2——accreditation 之前所有產出叫 **Conformance Report / Evidence Pack**；措辭升級路徑 = self-declaration → verifier-attested → cryptographically-signed。本稿全文避用七詞形禁詞根（包括將 NIST SP 800-88r2 Appendix C 嘅 media disposition record 改稱 `sanitization_record_ref`，見 §2.2）。

---

## 1. Problem statement

### 1.1 Zhao crosswalk 揭出嘅格式缺口

MBCP camp 照 Xinghua Zhao crosswalk rev.1（2026-12-03）五軸方法做過一次 **maintainer-camp 自評**（明確唔係獨立第三方評定，利益關係已申報）：MBCP 5 S / 6 NS / 4 NA，同一方法下 SAIHM 4 S / 7 NS / 4 NA [S1, S3]（`docs/ext_assessment/self_assessment_zhao_crosswalk_20261208.md`；`docs/BACKLOG.md` §"R3 RFC scope 輸入"）。

基線優勢先講清楚：R2（更正後原值 digest 可定址）、R5（刪除已執行且觀察者可重構）、R6（刪除記錄保存）、R7（第三方自行核實 disposal）、R14（可攜性——bundle + propagation pack 就係 export container，同 SAIHM NS 嘅關鍵分別）均為 S。缺口集中喺以下行（全部係格式文字層判定，唔評部署）：

| Gap row | 現狀（SPEC 錨點 @ `a5baf0b`） | 判定 | 本 RFC 對應節 |
|---|---|---|---|
| R1（保存期限 horizon；MDR / GMP / AI Act 等） | SPEC 全篇無 retention horizon / deadline / durability 欄位（§1.2 tombstone 只有 `target_id`/`deleted_at`/`reason`/`derived_artifacts`；receipt 無 horizon） | NA | §3（[S3, S17, S18]） |
| R3（改動記 reason/changer/date；GMP 45(3)） | §1.2 tombstone 有 `reason` + `deleted_at`；§1.2.2 receipt 有 `supersedes`；**無 actor/changer 欄位** | NS | §4.1（[S3, S21]） |
| R4（授權人員歸因 + e-signature 歸因；GMP 46(2)/(4)） | §1.2.6 L4 用 per-root ed25519 keypair 簽 receipt；**root 級 key 唔等於 actor 級身分**，無 `on_behalf_of` 語意 | NA | §4.1（[S3, S37, S50, S54]） |
| R5b（刪除類別可由 protocol surface 讀出） | §1.2 有 L1–L4 等級定義，但**無 per-operation `erasure_class` 欄位**；receipt 無聲明自己屬邊類 | NS | §2.1–2.2（[S3, S8]） |
| R8（已刪 vs 依法保留邊界；GDPR Art. 17(3)） | §1.6 + A-32 將政策過濾同 integrity reporting 分離，但「retained-under-obligation / restricted processing」無一級狀態表示 | NS | §2.1 + §3.1 `hold`（[S3, S15, S37]） |
| R9（HIPAA 45 CFR 164.316(b)(2)(i) 六年保存） | 義務 attach 喺 documentation 而非 memory records（NA-not-out-of-scope）；格式無 horizon / statutory citation 欄位 | NA | §3.1 `statutory_ref`（[S3, S39]） |
| R10（PIPEDA 保存期限雙向 bounded） | 無 retention 值、上下界或 hold 形式 | NA | §3.1（[S3]） |
| R11（PIPL 19/47 法定理由 + 未准刪時受限處理） | 無 legal basis 欄位；無 `retain_on_hold` / storage-only 受限狀態 | NS | §3.1 `hold` + §4.1 `basis`（[S3, S21]） |
| R12（LGPD 16/37 保存四理由可讀） | 同 R11——act 可見，ground 不可見 | NS | §4.1 `basis` + `change_reason`（[S3]） |
| R13（GDPR 17(1) 不得不當延誤） | tombstone/receipt 有 `deleted_at`/`issued_at`，但**話到你幾時刪咗，話唔到你幾時要刪完** | NS | §3.1–3.2（[S3, S15]；ICO 時限見 §8.1 第 4 項） |

> **Anchor**：SPEC §1.2、§1.2.2、§1.2.6、§1.6（@ `a5baf0b` 已核實）；研究 note §0 / §1.6 / §4 [S1, S3, S4]。

### 1.2 自身 suite / 實作揭出嘅位：點解而家係 D1–D2，未係 D3 / D4

研究 note §1.6 嘅 D0–D4 proof-strength 綜合（PROPOSED synthesis，唔係現成標準）將 MBCP 現狀定位為：

- **而家係 D1（L1 attested deletion）**：executing root 用 signed receipt 聲明自己刪咗；獨立 verifier 只驗到簽名同自洽 digest chain（SPEC §1.2.6；ACB `declared` grade [S5]）。
- **有 out-of-band key anchor 時到 D2（L4 independently verifiable tombstone）**：簽名 receipt + registry record / export pubkey anchor（SPEC §1.2.6）+ 可列出 tombstone set；可選 RFC 3161 TSA 第三方時間見證（`anchor/` 工具，已對 freetsa.org 實跑驗證，見 `docs/BACKLOG.md` §"RFC-A external anchor tool verify"）[S59]。
- **未係 D3（publicly rebuildable erasure set）**：具體原因有四——(i) `tombstones.jsonl` 係 **per-root 本地檔案**，唔係任何觀察者可重建嘅公開 append-only log；(ii) journal 由 root writer 可寫，root lock（SPEC §1.2.3）只係 cooperating writers 之間嘅 advisory 序列化機制，**明文唔係 security boundary**；(iii) propagation pack 雖然可攜（R14 S），但冇公開 erasure list，亦冇 externally witnessable monotonic read-point；(iv) 跨 root 只做到 pack + ack（§1.2.7/§1.2.8），未形成 SAIHM §2.7 嗰種公開 erasure list [S8, S55]。
- **未係 D4（cryptographic / media-grade destruction）**：SPEC 無 cryptographic erasure（CE）或 media sanitization 語意；L3 未實作（`schemas/deletion-receipt.v0.json` `derived_artifacts_verified` 釘死 `false`）；UC4 行為殘留（model weights 入面嘅 learned behavior、摘要/衍生記憶重組）本來就喺機械證明範圍之外 [S25, S26, S40]（`docs/RFC_L2_REISSUANCE_L4.md` §6 UC3/UC4）。
- **Conformance 結果模型係二元**：`load()` 只有 record 級載入或 drop（`dropped_ids`），scenario runner 只有 pass/fail。He 兩個 fixture（`copied-consensus`、`incomplete-search`）經 adapter 裝入後 0 `dropped_ids` 照過，因為 MBCP 無欄位表達 observation independence（`derived_from`/`root_authentication`）同 search coverage（`search.coverage`）——缺失證據被「well-formed」掩蓋（A-45 OPEN；`docs/interop/he_fixtures_mapping_20261210.md` §1–§4）[S7]。
- **證據綁定同實作分岔**：BACKLOG M2 #3（receipt 證據同 journal 綁定不足，`tombstone_digest` 曾只寫唔讀）同 M3 round-3 #3（L1/L2 對自洽嘅 receipt-writer 偽造不可偵測，屬誠實天花板）；K2/K3 starter kit round 再揭出 A-34/35/40/46/47/48/49 七條語意空白令 reference verifier 要 skip，以及 F-A11 ed25519 hardening 分岔（§6）同 M-1 kit-demo canonical separator 零偵測（§7）。

> **Anchor**：SPEC §1.2（L1–L4）、§1.2.3、§1.2.6、§1.2.7、§1.2.8、§1.6（@ `a5baf0b` 已核實）；研究 note §0 / §1.6 / §4 [S5, S7, S8, S25, S26, S40, S55, S59]。

---

## 2. Erasure class taxonomy（對應研究 note R3-C1.1 / R3-C1.2）

> **本章全部為 PROPOSED wording（等 maintainer 裁決）。**

### 2.1 `erasure_class` 欄位（R3-C1.1）

**位置**：tombstone（`schemas/tombstone.v0.json`）、deletion receipt body（`schemas/deletion-receipt.v0.json`）同 propagation pack manifest/body（`schemas/propagation-pack.v0.json`）加 **additive optional** 欄位 `erasure_class`。Load path 係 tolerant reader（SPEC §1.5），舊 bundle 載入唔受影響；新欄位進入 build path / receipt schema 時先成為該 artifact 版本嘅必填或選填項（版本紀律見 `docs/RFC_L2_REISSUANCE_L4.md` §5）。

```yaml
erasure_class: logical_tombstone | access_withdrawal | cryptographic_erasure | media_destruction
```

**同 D0–D4 及 L1–L4 嘅關係**（照研究 note §1.6–§1.8 轉述，唔發明新語意）：

- `erasure_class` 命名嘅係 **executing root 採用嘅刪除機制類別**；D0–D4 係第三方可建立嘅 **證據強度**，兩者唔係同一條軸。例如 `logical_tombstone` 配 L1 receipt 係 D1；配 L4 簽名 + out-of-band key anchor 可以到 D2。
- `cryptographic_erasure` 同 `media_destruction` 對應 D4 嘅兩類技術路徑，但只有喺 §2.2 preconditions 成立並驗證時先支撑 D4 證據級別。
- D3（公開可重建 erasure set + monotonic read-point）係部署/見證選擇，唔係獨立 enum 值（研究 note §1.7(5)）。

**聲明紀律（SAIHM §2.7 / §4.4 紀律 [S8]）**：class 只能由 **executing root** 喺 artifact 內聲明；**clients / verifiers MUST NOT 代表 operator 斷言任何 erasure class**。Client 對外描述效果時只可以引述 root 聲明嘅 class 同其驗證狀態。

> **Anchor**：SPEC §1.2（L1–L4）、§1.2.6、§1.5（tolerant reader，@ `a5baf0b` 已核實）；研究 note R3-C1.1 [S3, S8, S40]。

### 2.2 Per-class preconditions

照 SAIHM §8.6 同 NIST SP 800-88r2 §3.2.2 / §4.5–4.6 / Appendix C 嘅紀律 [S8, S40]，PROPOSED 各 class 前置條件區塊如下：

| `erasure_class` | PROPOSED precondition 欄位 | 必要條件 / 語意 |
|---|---|---|
| `logical_tombstone` | （無額外區塊） | 只表示在帶（in-band）邏輯刪除標記；GDPR Art. 4(3) 嘅 marking/restriction 係合法嘅鄰近狀態，但唔等於物理或密碼學抹除 [S37]。 |
| `access_withdrawal` | `{key_material_retained: true}` | 已撤出服務存取，但可解密留存密文嘅 key material 仍保留；operator 仍可解密 [S8]。 |
| `cryptographic_erasure` | `{dek_destruction: bool, dek_random_and_independent_of_root_key: bool, surviving_plaintext_copies: none\|backups_only\|grantee_hands\|unknown}` + 固定聲明「holder/grantee-held plaintext is outside the executing root's control」 | 只有當 DEK 已銷毀、DEK 隨機且獨立於 root identity key、無可導出 DEK 嘅殘留秘密時先成立；否則最多只係 `access_withdrawal`（SAIHM §8.6 [S8]）。備份/託管副本除非 key management 能令其同樣失效，否則唔受 CE 覆蓋（NIST r2 §3.2.2 [S40]）。 |
| `media_destruction` | `{method: clear\|purge\|destroy, technique, tool, verification_method, validated_by, sanitization_record_ref}` | 對應 NIST r2 Clear / Purge / Destroy 三級對手模型，並區分 technique verification（§4.5.1）同 effectiveness validation（§4.5.2）[S23, S40]。`sanitization_record_ref` 指向逐介質記錄（型號/序號、方法、工具版本、驗證同確認人員簽署；對應 NIST Appendix C disposition record——原研究 note 欄位名含禁詞根，特此改名，等 maintainer 裁決）。 |

**降級規則（PROPOSED wording）**：驗證器只檢查 precondition 區塊嘅存在性同內部一致性；precondition 未經獨立證據證實時，**降嘅係 §2.3 嘅 `evidence_grade`，唔係篡改 root 聲明嘅 class**，並且 receipt `limitations` MUST 列明邊項 precondition 未核實。L4「第三方可驗」唔准滲透成「密碼學上無法復原」。

> **Anchor**：SPEC §1.2.6（receipt `limitations` 同簽名範圍）、§1.5（@ `a5baf0b` 已核實）；研究 note R3-C1.1 [S8, S23, S37, S40]。

### 2.3 Erasure-property verdict vocabulary（R3-C1.2；對應 §5 A-45）

**PROPOSED wording（等 maintainer 裁決）**：引入 ACB v0.1 形狀嘅 property-level 裁決區塊（用於第三方 erasure verification report / receipt verification summary），**唔借用 He 三態做字面直譯**，亦唔改動 `load()` 同 scenario runner 嘅二元契約 [S5, S7]。

- **Properties**（P1–P7）：P1 `served-absent`、P2 `tombstone-listed`、P3 `receipt-valid`、P4 `supersession-chain-intact`、P5 `derived-cleared`（L3）、P6 `anchor-current`（TSA / registry witness）、P7 `no-resurrection-under-restore`（agmi T10 analog：還原備份後重放 tombstone）。
- **每項 property 記錄**：
  - `verdict ∈ {pass, fail, not-exercised, inconclusive, void}`（ACB 五態 [S5]）
  - `cause`：`not-exercised` / `inconclusive` / `void` 必填（建議 `fail` 同附）；採 ACB 封閉詞彙，並保留 integrity-failure 同 availability-failure 嘅區分（研究 note §1.5 記錄嘅 `precondition-unsatisfiable`、integrity/availability failure seam 等）。
  - `evidence_grade ∈ {declared, recomputed, resolved, recomputed-opaque}`（排序強弱：`declared < recomputed < resolved < recomputed-opaque`；研究 note §1.5/§1.8）[S5]。
- **A-45 銜接規則**：凡某 property 依賴嘅必需證據欄位缺席（即 He 所稱 `unobservable`），該 property verdict **MUST 記為 `not-exercised` 或 `void` 並附 `cause`，MUST NOT 記為 `pass`**。
- **v1 receipt 誠實預設**：P5 = `not-exercised`（L3 未實作）；P6 = `not-exercised`（除非附有可驗 anchor）；P7 = `not-exercised`（除非實際執行過 restore-replay scenario）。

> **Anchor**：SPEC §1.2（L3/L4）、§1.6/§3a（二元 load/dropped_ids）、§3（scenario pass/fail）（@ `a5baf0b` 已核實）；研究 note R3-C1.2 [S5, S7]。

---

## 3. Retention + deadline（對應研究 note R3-C2.1）

> **本章全部為 PROPOSED wording（等 maintainer 裁決）。C2.2 / C2.3 明確列為 v2 / profile 級候選，唔入 v1。**

### 3.1 v1 最小 schema：`retention_window`（R3-C2.1）

**位置**：bundle / manifest 層（研究 note §2.2(1)：機讀、可攜，先解到 R1/R13 嘅格式級缺口）。設計借鑑 MoReq2010 單一生效排程（§8.2.10）、固定於套用時（R8.4.9）、每日到期計算（R8.4.14）同主動可追溯逾期警報（R8.4.15）[S21]，以及 ODCS/ODRL/XACML 嘅 period + trigger timestamp 共識 [S46, S47, S48]。

```yaml
retention_window:
  trigger:
    type: record_created | last_review | last_modified | bundle_issued | external_date | metadata_ref
    ref: <string, optional>               # metadata_ref / external_date 嘅來源指針
  duration:
    number: <int > 0 | null>
    unit: days | weeks | months | years | null
    none: <bool>                          # true = NO RETENTION PERIOD（MoReq R8.4.5）
  deadline_type: absolute_date | relative_offset | event_driven | statutory_external
  statutory_ref: <string, optional>       # 例："45 CFR 164.316(b)(2)(i)" [S39]
  disposition: erase | destroy | review | transfer | retain_permanently | retain_on_hold
  obligation_ref: <string, optional>      # 法定保存/刪除依據 id；連結 §4 actors[].basis
  hold:
    active: <bool>
    mandate: <string>                     # 暫停處置嘅法律或行政命令依據（MoReq §9）
    lifted_by: <receipt_id, optional>     # 解除 hold 嘅 residual 記錄（MoReq R8.4.21）
  confirmation_period: {number: <int>, unit: days | weeks | months | years}
  due_date: <rfc3339>                     # computed：由 trigger + duration 計出
  confirmation_due_date: <rfc3339>        # computed：處置確認期限
  overdue_since: <rfc3339, optional>
  overdue_alerts: [<rfc3339>, ...]
```

**同 brief 縮寫嘅對照**：`deadline_type` 四值對應 brief 嘅 `absolute|relative|event|statutory_external`，本稿採研究 note R3-C2.1 全名 `absolute_date|relative_offset|event_driven|statutory_external`，避免同單一 `due_date` 欄位混淆。ODRL 例子入面 duration literal 型別鬆散嘅粗糙邊（研究 note §2.1(e) [S28]）唔照抄——`duration` 強制 `{number, unit}` 結構。`hold` 係 R8「retained-under-obligation」同一級表示（GDPR Art. 17(3)(b)、PIPL 受限處理）[S15, S21]。

**單一排程紀律**：同一 id 同時只准有一個 live `retention_window`（MoReq §8.2.10）；第二個 live schedule 喺 build path 拒收，唔引入 ODRL 未定義嘅 duty-conflict 仲裁 [S21, S27]。

> **Anchor**：SPEC §1.2、§1.3、§1.5（build path strict / load path tolerant，@ `a5baf0b` 已核實）；研究 note R3-C2.1 / §2.2 [S15, S21, S27, S28, S39, S46, S47, S48]。

### 3.2 兩段式 enforcement 點同驗證

**第一段：運行時評估 / 執行（enforcement points）**（對應 XACML PEP-conjunction、UCON ongoing obligations、MoReq R8.4.14 [S21, S47, S87]）：

1. `delete()`：評估目標記錄嘅 schedule 到期/逾期狀態；若 `hold.active == true` 或 `disposition == retain_permanently`，write boundary 拒絕 tombstone/銷毀流程（MoReq R9.4.4：held record 絕不可銷毀 [S21]）。
2. Bundle build / checkpoint：評估 upcoming deadlines、重算 `due_date` / `confirmation_due_date`；`due_date` 一經計算並套用，schedule 即固定（fixed-on-apply），receipt 以 `schedule_digest` 指向當時生效版本（MoReq R8.4.9 / R8.4.24 [S21]）。
3. `load()`：對已逾期（`now > confirmation_due_date` 且未完成處置）嘅 bundle 發出警告（唔改變現有 record 去留，除非另有 tombstone）。
4. 逾期確認：超過 `confirmation_due_date` 未確認時記 `overdue_since` 同 `overdue_alerts`（proactive + traceable）。

**第二段：獨立驗證（verification）**（對應 NIST verification-vs-validation 分拆 [S40] 同 MoReq N12.5.8 secondary-source 檢查 [S21]）：

- Verifier 由 `trigger + duration` 重算 `due_date`，相符先俾 `evidence_grade = recomputed`；只信 producer 申報則為 `declared`。
- 檢查處置喺 `confirmation_due_date` 前執行，或已如實記錄逾期狀態。
- 檢查 `hold.active == true` 期間無銷毀；`lifted_by` 可解析至有效 receipt。
- 檢查 receipt 內 `schedule_digest` 同當時套用嘅固定排程一致（auditor 可重建「何時刪、依據邊份規則」）。
- 跨副本處置以 propagation pack 同 ack 對帳（§1.2.7/§1.2.8）作為 secondary-source 證據 [S21]。

### 3.3 延後至 v2 / profile 級嘅候選（唔入 v1）

- **R3-C2.2 `policy_ref`**：綁定 ODRL 2.2 / XACML 3.0 / ODCS SLA / natural-language policy fragment（`policy_digest`、`language`、`summary`、`evaluated_at`、`evaluation_result`、`conflict_resolution: single_schedule`）[S46, S47, S48]。
- **R3-C2.3 records-grade `disposition_schedule` + residual-record + confirmation**：MoReq R8.4.1/3/5 全套 code enums、`fixed_at`、`destroyed_ts`、`confirmed_by`、`alert_events`（channel/recipients_count）、`secondary_disposition[]`（逐 root 嘅 `pack_digest` + `acked`）[S21]。

> **Anchor**：SPEC §1.2.7、§1.2.8（@ `a5baf0b` 已核實）；研究 note R3-C2.2 / R3-C2.3 / §2.3 [S21, S46, S47, S48]。

---

## 4. Actor fields · Supersession · Journal replay（對應研究 note R3-C3.1 / R3-C3.2）

> **本章全部為 PROPOSED wording（等 maintainer 裁決）。**

### 4.1 `actors` 區塊同 `change_reason`（R3-C3.1）

**位置**：tombstone 同 deletion receipt 加 additive `actors` 區塊。分開 `who`（實際執行/操作者）同 `on_behalf_of`（授權/委託對象），呼應 FHIR R5 Provenance `agent.who` / `onBehalfOf` [S50]、PROV-O delegation [S52] 同 RFC 8693 `act` claim [S54]；L4 root keypair 只證明 root 簽過名，唔自動提供 actor 級身分（解 R3/R4）[S3]。

```yaml
actors:
  - role: requester | authorizer | executor | witness
    who: {key_id: <string>, did: <string, optional>, name: <string, optional>}
    on_behalf_of: {key_id: <string>, did: <string, optional>}   # optional
    basis: consent_withdrawal | legal_obligation | legal_claims | not_necessary |
           illegality | child_data | objection | retention_expiry | policy_evaluation | correction
    request_ref:                                                 # optional
      digest: <hex64>                   # 綁定外部請求 artifact（He request_digest / action_digest [S7]）
      artifact_ref: <string>
      source: dsar | controller_instruction | policy_engine | court_order | regulator
    act_chain: [<nested delegation>]    # optional，RFC 8693 act 鏈 [S54]
change_reason:
  code: <同上 basis enum>
  text: <string>                        # 自由文字原因；Zhao R3（GMP 45(3)）[S3]
```

`basis` 前六項對應 GDPR Art. 17(1)(a)–(f) 刪除理由 [S15]，並參考 DPV EU-GDPR module 嘅權利×法律基礎詞彙 [S57, S85]；後四項覆蓋到期、自動政策、更正同行政依據。

**Enforcement（PROPOSED）**：

- `actors` 入面 MUST 有且只有一個 `executor`，且 `who.key_id` 喺 L2+ 必須對應簽名 root key（經 registry / out-of-band anchor 綁定，SPEC §1.2.6/§1.2.7）。
- 當 `basis ∈ {consent_withdrawal, objection, not_necessary}`（資料主體主動發起）時，`requester` 或 `authorizer` 必填，`request_ref.digest` 可解析先俾高 `evidence_grade`（否則降為 `declared`）。
- 自動政策執行要求 `basis = policy_evaluation`、附 §3 排程/政策依據（完整 `policy_ref` 留待 v2/profile，見 §3.3），並喺 receipt `limitations` 記錄 GDPR Art. 22 式人工介入/申訴保障聲明 [S19]。
- 私隱聲明：任何公開見證 artifact 必須喺 `limitations` 提示 actor key 可觀測性風險（SAIHM §9.1 [S8]）。

> **Anchor**：SPEC §1.2、§1.2.6、§1.2.7（@ `a5baf0b` 已核實）；研究 note R3-C3.1 / §3.2 [S3, S7, S8, S15, S19, S45, S50, S52, S54, S57, S85]。

### 4.2 Record-level supersession links

現行 SPEC §1.2.2 嘅 `supersedes` 只係 **receipt → receipt** 鏈（且 §1.2.2 字面寫「只有一個觸發位」，實作有兩個觸發位，屬 `docs/HONESTY_OPEN_ITEMS.md` H3 待修措辭）。PROPOSED 將更正語意明確延伸到 **record 層**：更正 = 新 record + 舊 record tombstone，舊值以自身 digest 保持可定址（Zhao R2 S 嘅前提係無靜默覆寫）[S3]：

```yaml
supersedes: {target_id: <string>, receipt_id: <hex64>}     # optional；本 receipt 取代邊個 target 嘅邊份 receipt
superseded_by: {target_id: <string>, receipt_id: <hex64>}  # optional；向後指針（由 chain walk 推導或明記）
```

Chain 驗證沿用 SPEC §1.2.2：向 origin 方向逐跳核對存在性同 digest；斷鏈 → `ok:false`（fail-closed），歷史 receipt 保持 immutable。

> **Anchor**：SPEC §1.2.1、§1.2.2（@ `a5baf0b` 已核實）；研究 note R3-C3.1 / §3.2(5) [S3, S21]。

### 4.3 Append-only chain 第三方 replay：`journal_pos` 同 `witness_refs`（R3-C3.2）

**PROPOSED**：

- Receipt 加 `journal_pos: {line: <int>, prev_digest: <hex64>, chain_digest: <hex64>}`（`docs/RFC_L2_REISSUANCE_L4.md` §3.1 時鐘信任提案），令第三方可以重放 `tombstones.jsonl` 對帳順序，偵測回滾；絕對時間仍以 RFC 3161 TSA token 為外部時鐘錨 [S55, S59]。
- 加 `witness_refs: [{type: rfc3161_tsa | registry_record | public_erasure_list, ref: <string>}]`：TSA 路徑已有 `anchor/` 工具；`public_erasure_list` 係 SAIHM D3 模型嘅預留指針（部署選擇，非 v1 強制）[S8]。
- **Rollback rejection**：load path 若發現 tombstone set 未能通過 monotonic replay（`journal_pos` 缺號或 `chain_digest` 不符），相關 property 裁決 MUST 記為 `void`（§2.3），MUST NOT 記為 `pass`；restore-replay scenario（P7）成為 harness-tier suite 候選（agmi T10 [S12, S13]；safeguard.sh 還原後重放 runbook [S84]）。

> **Anchor**：SPEC §1.2.2、§1.2.3、§1.2.6（@ `a5baf0b` 已核實）；研究 note R3-C3.2 [S8, S12, S13, S51, S55, S59, S84]。

### 4.4 Digest preimages、`key_id` 編碼同 mirror 一致性（對應 §5 A-47 / A-48 / A-49）

SPEC §1.2.6 同 `starter_kit/PROTOCOL.md` §4.1/§4.3 已釘 `attestation_sig` preimage（去掉 sig 欄位嘅 canonical `{integrity, receipt}` / `{integrity, pack}`）同 `pack_digest` preimage（`{"source_root", "tombstone_digests"}`，SPEC §2 audit-7 註記），但以下四項喺 `a5baf0b` 仍未明文化。PROPOSED 候選措辭——**第 1、2 項（A-47 envelope digest / `key_id`）讀法留白待 maintainer 裁決，以下措辭係候選 option（甲）「照現狀釘」嘅措辭，唔係建議釘法**（逐條處置見 §5）：

1. **Envelope `integrity.digest`（A-47 / A-48）**：receipt、pack、ack 嘅 `integrity.digest` 一律 = **內層 body 嘅 canonical SHA-256**，即 `canonical_sha256(receipt)`、`canonical_sha256(pack)`、`canonical_sha256(ack)`（不含 `integrity` 同 `attestation_sig`）。現行 `mbcp`（`mbcp/deletion.py:481`、`mbcp/propagation.py:233,366,453,468`）正係咁計；若改為外層 wrapper `{"receipt": ...}` 會令既有 receipt digest 同 `anchor/` 錨定失效。
2. **`key_id` 指紋輸入（A-47）**：`key_id = SHA-256(raw 32-byte attestation_pubkey bytes)[:16]`（小寫 hex），對應 `mbcp/attestation.py:154-159` `key_id_for_pubkey`；唔係對 64-char hex 字串做 hash。
3. **Receipt `tombstone_digest` 同 mirror（A-49）**：`receipt.tombstone_digest == canonical_sha256(receipt.tombstone)`（同 A-36 PINNED 嘅完整 tombstone dict preimage 一致）；且 receipt 頂層 `target_id`、`reason`、`derived_artifacts` MUST 同 `receipt.tombstone` 內對應欄位**完全一致（exact，唔係 subset）**——呢句同時吸收 H5 措辭。
4. **Pack `tombstone_digests`（A-49）**：`pack.tombstone_digests` MUST 等於 `pack.tombstones` 每項 `canonical_sha256(tombstone)` 嘅 sorted list（`schemas/propagation-ack.v0.json` `imported_tombstone_digests` 描述同 `mbcp/propagation.py:203` 已採此義）。

**誠實邊界**：以上綁定令局部篡改同欄位不一致可偵測（回應 BACKLOG M2 #3 嘅格式層），但**唔改變 BACKLOG M3 round-3 #3 嘅誠實天花板**：喺冇外部 anchor / 私鑰嘅情況下，root writer 重算整套自洽 L1/L2 artifact 仍然不可偵測。

> **Anchor**：SPEC §1.2.2、§1.2.6、§2（pack_digest `source_root` 註記）、§1.4（@ `a5baf0b` 已核實）；研究 note §0 / §4（M2#3 / M3#3）+ repo `PROTOCOL.md` §4.1/§4.3/§4.4。

---

## 5. OPEN 歧義逐條 disposition 提案

> 範圍：**A-34、A-35、A-40、A-45、A-46、A-47、A-48、A-49** 共八條。A-33 / A-36 / A-37 / A-38 / A-41 已喺 K1 round PINNED（`starter_kit/PROTOCOL.md` §5），A-39 / A-43 / A-44 非本 brief 指定範圍，均不列入。
> **每條嘅建議讀法同 SPEC 措辭全部係 PROPOSED，唔係裁決；每條結尾等 maintainer 裁決。**

### A-34 — §1.1「入選 records」（有效 class budget = min `max_chars` 嘅集合）

- **現狀**：reading_a = 所有 pre-merge candidate copies（含 digest-failed）；reading_b = 只有 merge winners。Sim 採用 B（scenario 無 pin 此 edge）；A-08 [PIN] 已寫「通過 tombstone/lifecycle/digest 過濾並完成 id-merge 嘅 candidate records」。現行 `mbcp/bundle.py:659-665` 對 `winners` 取 min（即 reading_b）。K3 verifier B-01 標 `NOT DERIVED (A-34 OPEN)` skip。
- **建議釘邊個讀法（PROPOSED）**：**採 reading_b（merge winners only）**。
- **理由**：同 `mbcp` 現行實作、sim 選擇同 A-08 一致；避免一份輸咗 merge 或 digest 壞咗嘅 copy 用極細 `max_chars` 收緊成個 class 預算（預算騷擾面）。
- **對 SPEC 條文嘅具體措辭（PROPOSED wording，等 maintainer 裁決；SPEC §1.1 Class budget）**：
  > 「有效 class budget = 經政策排除（tombstone / authentic `lifecycle:"deleted"`）、integrity digest 驗證及同 id merge 之後嘅 **merge winners** 中，該 priority class 所有 records 嘅**最小** `max_chars`。Pre-merge copies 同 digest-failed copies 唔參與 min 計算。」
- **對 suite 嘅影響**：新增 core scenario（建議 `LOAD-13`）：同 class 一份 digest-failed copy 報 `max_chars: 1`，merge winner 報 `max_chars: 64` → 預算保持 64；另加「merge loser 報細預算」對照。Mutation 改為 pre-merge min 必紅；K3 B-01 轉 DERIVED。
- **等 maintainer 裁決。**

### A-35 — §1.1 duplicate bundle id「以內容 digest 決勝負」

- **現狀**：reading_a = digest 只係排序 key 一部分，兩個 manifests 都參與載入（順序 deterministic）；reading_b = digest 決定邊個 manifest 存活，輸者 records 排除。LOAD-02 兩讀法結果相同；sim 採用 A；`mbcp/bundle.py:612-614` 對所有 manifests 排序後**全部載入**（即 reading_a），但 SPEC 用詞「決勝負」引起 reading_b 聯想。K3 verifier B-02 skip。
- **建議釘邊個讀法（PROPOSED）**：**採 reading_a（content digest 只做排序 key，兩個 manifests 都參與載入）**。
- **理由**：符合 SPEC §1.1 自己寫嘅排序 key `(bundle.id, canonical SHA-256 of manifest)` 同 `mbcp` 行為；若淘汰輸者會靜默丟棄成個 manifest 嘅 records，同 record 層嘅 duplicate tiebreak（SPEC §1.2）職責重疊。
- **對 SPEC 條文嘅具體措辭（PROPOSED wording，等 maintainer 裁決；SPEC §1.1 Duplicate bundle id tiebreak）**：
  > 「相同 `bundle.id` 嘅多個 manifests **全部參與載入**，唔淘汰任何一方；canonical SHA-256 只用嚟同 `bundle.id` 組成 deterministic 排序 key `(bundle.id, canonical SHA-256)`（結果與 input 順序無關）。同 id record 嘅去留由 §1.2 duplicate tiebreak 裁決。」
- **對 suite 嘅影響**：新增 core scenario（建議 `LOAD-14`）：兩個同 `bundle.id` manifests 裝唔同 records → 兩邊 records 按 digest 序全部載入。Mutation 改為只載入高 digest manifest 必紅；K3 B-02 轉 DERIVED。
- **等 maintainer 裁決。**

### A-40 — §1.5 load path tolerant reader 缺 `bundle.id` / `mbcp_version` 邊界

- **現狀**：reading_a = 缺失 → error；reading_b = 容忍（`bundle.id` 當 `""` 做 sort key）。Sim 採用 B；但 Controller note（2026-12-13）核實 `mbcp/bundle.py:481` `check_manifest_on_load` 對缺 `bundle.id` 係 `min_len=1` hard fail（即 reading_a）；`starter_kit/reference_store.py:235` load path 同樣只要求 `bundle`。至於 `mbcp_version`，`mbcp` load path 唔檢查（A-23 [PIN] 亦只話唔對 `^0\.1$` 檢查），`reference_store.py:235` load path 亦唔要求。K3 verifier B-03 skip。
- **建議釘邊個讀法（PROPOSED）**：**分欄位處理——`bundle.id` 採 reading_a（缺失 → `LoadValidationError`）；`mbcp_version` 維持 load path 容忍、build path 必填**（唔採 `""` sort key）。
- **理由**：`bundle.id` 係強制排序 key `(bundle.id, ...)` 嘅一半，用 `""` 代替會憑空造出違反 bundle-id grammar（`^[A-Za-z0-9._-]{1,64}$`）嘅幽靈身分；`mbcp_version` 唔參與排序，兩個現存實作均已容忍其缺席。
- **對 SPEC 條文嘅具體措辭（PROPOSED wording，等 maintainer 裁決；SPEC §1.5）**：
  > 「Load path tolerant reader 邊界：manifest 缺 `bundle` 或 `bundle.id` → `LoadValidationError`（排序 key 必填，唔接受空字串替代）。缺 `mbcp_version` → load path 容忍；build path 四 keys 仍全部必填（不對稱屬明文設計）。」
- **對 suite 嘅影響**：新增 core scenario `LOAD-15`（缺 `bundle.id` → `expect.error = "LoadValidationError"`，現行 `tools/run_scenarios.py:241` 同 `starter_kit/run_selfcheck.py:168` 已支援）+ `LOAD-16`（缺 `mbcp_version` → 正常載入）。Mutation 放寬 `bundle.id` 檢查必紅；K3 B-03 轉 DERIVED。
- **等 maintainer 裁決。**

### A-45 — load / conformance result model 嘅第三態 `unobservable`

- **現狀**：OPEN，R3 範圍。reading_a = 維持二元（record load/drop、scenario pass/fail），證據充分性屬 consumer policy；reading_b = 引入第三 result state（如 property/scenario 級 `unobservable`）。Sim 未跑（2026-12-10 He fixtures mapping 後開條目），無 pin。K3 verifier 以 skip 表達未裁決語意（`reference_verifier.py` docstring：skips 唔計 pass）。
- **建議釘邊個讀法（PROPOSED）**：**採 reading_b 嘅目標，但落地喺 §2.3 嘅 erasure-property verdict 層（ACB 五態 + `cause` + `evidence_grade`），唔改 `load()` / runner 嘅二元契約**（見 §2.3）。
- **理由**：He 嘅重點係「缺失必需證據唔准折入 pass」[S7]；用 ACB v0.1 五態詞彙可以避免自創三態同 W3C CG conformance reporting 脫節（研究 note §4 open question 6 [S5]），同時唔令既有 30 條 scenarios 同 §3a 契約翻車。
- **對 SPEC 條文嘅具體措辭（PROPOSED wording，等 maintainer 裁決；新增 §1.2 property-report 條文）**：
  > 「凡驗證 erasure property（P1–P7）而所需證據欄位缺席時，該 property verdict MUST 記為 `not-exercised` 或 `void` 並附 `cause`，MUST NOT 記為 `pass`。Record-level `load()` 同 scenario runner 嘅二元裁決維持不變。」
- **對 suite 嘅影響**：新增 harness-tier property-report fixture（建議 `DEL-11` 或 K3 verifier report 測試）：對無 anchor 嘅 L1 receipt 驗證 → P5/P6/P7 = `not-exercised` 附 `cause`，絕唔出現 `pass`；runner scenario 本身仍 pass/fail。Mutation 將缺席證據映射做 `pass` 必紅。
- **等 maintainer 裁決。**

### A-46 — §1.3 `consent.retention` 語意同時間授權/grant 過期

- **現狀**：OPEN，origin K2 friction f13（sim 之後先開條目，sim 無採用讀法；無 pin）。`schemas/bundle-record.v0.json` 將 `consent.retention` 定為無約束 `string`，全 schemas 無 `expires_at` 或 grant-validity 欄位。reading_a = 純來源保留標註，v0.1 唔評估時間過期；reading_b = R3 定義 `retention` 格式（ISO-8601 duration 或 absolute date-time）同過期裁決面。K2 拒絕發明 `expires_at`，改用 A-31 invariant 做 negative fixture；K3 W-06 skip。
- **建議釘邊個讀法（PROPOSED）**：**採 reading_b 嘅機讀期限目標，但由 §3 新增嘅 `retention_window` 承載；UMP `consent.retention` 保持原樣繼承嘅不透明標註，v1 唔引入 `expires_at` / grant-expiry**（見 §3.1）。
- **理由**：SPEC §1.3 原樣繼承 UMP `consent{retention, exportable, redact}`；強行收緊繼承字串格式會破壞 UMP 相容性。獨立 `retention_window`（trigger + duration + `deadline_type` + `statutory_ref` + `disposition` + `hold`）先裝得下 R1/R9–R13 嘅完整語意。
- **對 SPEC 條文嘅具體措辭（PROPOSED wording，等 maintainer 裁決；SPEC §1.3）**：
  > 「UMP `consent.retention` 維持原樣繼承嘅來源標註，v1 唔對其字串做時間格式或過期裁決，亦唔新增 `expires_at` / grant-validity 欄位。機讀保存期限、到期評估同 hold 狀態由 manifest/bundle 層 `retention_window`（§3）表達。」
- **對 suite 嘅影響**：`consent.retention` 任意字串仍通過 load 嘅回歸 pin；新增 harness-tier `retention_window` 驗證 fixture（重算 `due_date` + active hold 拒絕銷毀 + 逾期記錄）；K3 W-06 改為檢查新區塊或明文標註 `consent.retention` 屬 non-goal。
- **等 maintainer 裁決。**

### A-47 — receipt / pack envelope `integrity.digest` preimage 同 `key_id` 指紋輸入編碼

- **現狀**：OPEN，origin K2 friction f11（sim 之後先開條目，sim 無採用讀法；PROTOCOL.md §4.1/§4.3 未 pin 呢兩項）。reading_a = envelope digest 計 `canonical_sha256({"receipt": ...})` / `canonical_sha256({"pack": ...})` + `key_id` 對 raw 32-byte pubkey bytes 做 `SHA-256[:16]`；reading_b = envelope digest 直計內層 body + `key_id` 對 64-char lowercase hex 字串做 hash。K2 demo 同 K3 test fixture `_sign_envelope` 暫採 reading_a 並標 TODO（BACKLOG F-A10）。**但 `mbcp` 現行實作係混合**：envelope digest 用內層 body（`deletion.py:481`、`propagation.py:233,366`，同 reading_b 嘅 digest 腿一致），而 `key_id_for_pubkey` 對 raw 32-byte pubkey bytes 做 hash（`attestation.py:154-159`，同 reading_a 嘅 key_id 腿一致）；`anchor/` 亦以 receipt canonical digest 為錨。K3 R-08 / L-03 / P-05 全部 skip。
- **建議釘邊個讀法（PROPOSED；maintainer 指示 2026-12-16 後留白）**：**留白——讀法由 maintainer 喺 Phase 2 裁決**。Hybrid reality（見本條「現狀」節）作為 Decision table 本條嘅 evidence 並列：`mbcp` 實做＝內層 body digest＋raw pubkey `key_id`；K2 demo / K3 `_sign_envelope`＝wrapper 讀法＋raw；條文現文字＝兩項均未明文。候選 option（甲）「照 `mbcp` 現狀釘」——免 breaking migration；候選 option（乙）外層 wrapper 完全對稱（digest 腿改 reading_a）——屬 breaking change：既有 receipts/packs/`anchor/` 錨定全部要重簽重錨。
- **理由**：簽名 preimage 同 envelope digest preimage 職責本來就唔同（前者綁 `{integrity, body}` 防竄改，後者做內容定址）；沿用內層 body digest 零遷移成本，`key_id` 對 raw bytes 做 hash 亦已經係 `mbcp` 同 `PROTOCOL.md` §4.1 嘅事實標準。
- **對 SPEC 條文嘅具體措辭（PROPOSED wording，等 maintainer 裁決；SPEC §1.2.6）**——以下為候選 option（甲）「照現狀釘」嘅措辭：
  > 「Receipt 同 propagation pack envelope 嘅 `integrity.digest` = `canonical_sha256(receipt)` / `canonical_sha256(pack)`（內層 body，不含 `integrity` 同 `attestation_sig`）。`key_id` = `SHA-256` 對 **raw 32-byte** `attestation_pubkey` 嘅輸出取首 16 位小寫 hex（唔係對 hex 字串做 hash）。」
- **對 suite 嘅影響**：新增 known-vector unit/harness fixture（receipt + pack 各一，釘死 `integrity.digest` 同 `key_id` 確切 hex 值）；收口 K2 demo / K3 `_sign_envelope` 嘅 TODO 同 F-A10；K3 R-08 / L-03 / P-05 轉 DERIVED。Mutation 翻轉任一 preimage 必紅。
- **等 maintainer 裁決。**

### A-48 — unsigned propagation ack envelope `integrity.digest` preimage

- **現狀**：OPEN，origin K3 friction f17/f18（sim 之後先開條目，sim 無採用讀法；無 pin）。ack 結構係 `{"ack": ..., "integrity": ...}`（無簽名）。reading_a = `canonical_sha256({"ack": ...})`（外層 wrapper 對稱）；reading_b = `canonical_sha256(ack)`（直計內層 ack body）。`mbcp/propagation.py:453,468` 現行採 reading_b。K3 verifier ACK-02 標 `NOT DERIVED (A-48 OPEN)` skip。
- **建議釘邊個讀法（PROPOSED）**：**採 reading_b（`canonical_sha256(ack)`）**（見 §4.4）。
- **理由**：同 §4.4 候選統一規則（第 1 項）一致——注意 A-47 讀法留白待裁，本條候選措辭同 option（甲）相容——並同 `mbcp/propagation.py` 現有 ack 檔案相容，避免無謂嘅 ack digest 斷代。
- **對 SPEC 條文嘅具體措辭（PROPOSED wording，等 maintainer 裁決；SPEC §1.2.7 / PROTOCOL.md §4.4）**：
  > 「Propagation ack envelope 嘅 `integrity.digest` = `canonical_sha256(ack)`（內層 ack body，不含 `integrity`）。Ack 仍然係 digest-chain-only unsigned artifact，唔構成獨立第三方簽名證據。」
- **對 suite 嘅影響**：known-vector ack fixture 釘死 `integrity.digest`；K3 ACK-02 轉 DERIVED；mutation 改用 wrapper preimage 必紅。
- **等 maintainer 裁決。**

### A-49 — `tombstone_digest` preimage、receipt 三欄 mirror 要求同 pack `tombstone_digests` preimage

- **現狀**：OPEN，origin K3 verify（micro-fix `1ef745b`；sim 之後先開條目，sim 無採用讀法；SPEC 同 PROTOCOL.md 只釘 `^[0-9a-f]{64}$` pattern，preimage/mirror 無 pin）。reading_a = `canonical_sha256(embedded tombstone dict)` + receipt `target_id`/`reason`/`derived_artifacts` 同 embedded tombstone 一致 + pack `tombstone_digests` 為 `pack.tombstones` 各項 canonical digest 嘅 sorted list；reading_b = 只驗 hex64 pattern，唔 enforce preimage/mirror。`mbcp/deletion.py:446` 已用 `canonical_sha256(tombstone)`，`mbcp/propagation.py:203` 已驗 pack digest list 對應 `pack.tombstones`，但 BACKLOG M2 #3 記錄過 `verify_receipt` 對 receipt 證據綁定不足。K3 R-02 / P-02 保留 hex64 pattern（DERIVED），preimage/mirror 腿 skip。
- **建議釘邊個讀法（PROPOSED）**：**採 reading_a**（見 §4.4）。
- **理由**：延伸 A-36 已 PINNED 嘅完整 tombstone dict canonical preimage；封住 receipt 摘要同內嵌 tombstone 分叉嘅缺口，喺格式層回應 M2 #3，同時保留 M3 #3「root writer 自洽偽造不可偵測」嘅誠實上限。
- **對 SPEC 條文嘅具體措辭（PROPOSED wording，等 maintainer 裁決；SPEC §1.2.6）**：
  > 「Receipt `tombstone_digest` MUST 等於 `canonical_sha256(receipt.tombstone)`，且 receipt 頂層 `target_id`、`reason`、`derived_artifacts` MUST 與 `receipt.tombstone` 對應欄位完全一致（exact，唔係 subset）。Pack `tombstone_digests` MUST 等於 `pack.tombstones` 每項 `canonical_sha256(tombstone)` 嘅 sorted list。」
- **對 suite 嘅影響**：新增 harness scenario（建議 `DEL-12` / `PRP-05`）：改 `receipt.reason` 而唔改 embedded tombstone（或反過來）→ typed reject；pack `tombstone_digests` 順序或內容不符 → typed reject；K3 R-02 / P-02 preimage/mirror 腿轉 DERIVED。Mutation 拆走 mirror 檢查必紅。
- **等 maintainer 裁決。**

---

## 6. F-A11 ed25519 hardening 分岔

> **本章全部為 PROPOSED 對比同建議，等 maintainer 裁決；本稿只讀 `mbcp/` 同 `starter_kit/`，零改動。**

### 6.1 事實基線（@ `a5baf0b`）

- SPEC §1.2.6 Round B hotfix 要求拒絕 small-order、identity、non-canonical pubkey（typed reject）。
- `mbcp/attestation.py` 嘅 `validate_keypoint_pubkey`（由 `load_keypair`、`authorize_source`、`attestation_problems` 三層呼叫）檢查：長度 32、`y < q`、on-curve、`[8]P == identity`（small-order/identity），然後先用 vendored `mbcp/_ed25519.py` 嘅 affine **cofactorless** 方程 `[S]B == R + [k]A`（含 `S < L` 檢查）驗簽。`_ed25519.py` 模組 docstring 自己聲明：直接呼叫 `checkvalid` 唔拒 small-order / non-canonical 點，對 `R` 亦只做 raw `_decode_point`，並明寫「do not treat this module as a general-purpose verifier」。M4 Round B 嘅 minimal-diff 裁決仲用 pin 鎖住 raw `checkvalid` 喺 equation 層對 identity 偽造返 `True`。
- `starter_kit/reference_verifier.py`（`_decode_pubkey` / `verify_ed25519`）用 extended twisted-Edwards 座標實作 RFC 8032 §5.1.7：對 pubkey **同簽名 `R`** 都拒 `y >= p`、`x=0, sign=1`、small-order/identity，並用 **cofactored** 方程 `[8S]B == [8]R + [8k]A`。
- 結果：**reference verifier 比 vendored primitive 更嚴**。外部實作者若照 `_ed25519.checkvalid` 直接實作，可能接受 verifier L-02 會拒嘅 artifact（例：帶 torsion 分量嘅 `R`、或非 canonical `R`）；就算行 `mbcp.attestation` gate，兩條驗證方程喺非標準 `R` 上仍有分歧空間。

> **Anchor**：SPEC §1.2.6（@ `a5baf0b` 已核實）；`docs/BACKLOG.md` §"K3 verify findings backlog" F-A11；研究 note §0（L4 trust model / W1）[S40] 以外嘅 repo 內部事實（無外部 [S#] 來源，如實標註）。

### 6.2 兩條路線成本 / 風險對比

| 維度 | 路線 A：`mbcp/` 補 hardening 收斂返 SPEC | 路線 B：SPEC / RESULTS 誠實記錄 divergence |
|---|---|---|
| 做法 | 收緊 `attestation.py` / `_ed25519.py`：對 `R` 同 pubkey 做完整 canonical + small-order 拒收，並統一 cofactored 方程（或書面論證保留 cofactorless 嘅邊界）；同步修訂 raw-equation pin | 喺 SPEC §1.2.6 / RESULTS / PROTOCOL 明文寫：`_ed25519` 係內部未硬化 primitive，L4 合規靠 `attestation.py` gate；外部實作不得直接抄 `checkvalid` |
| 成本 | 中：要改 crypto 相關模組 + 重跑 RFC 8032 §7.1 pure vectors（5 條）+ 3 條 cryptography 長訊息 KAT（合計 8 條 KAT vectors）+ S<L malleability pins、全 suite + `prove_red`；要 Isaac 批准推翻 M4 Round B「vendored core 唔郁」嘅 minimal-diff 裁決 | 低：純 docs round，零 code churn，唔動測試計數 |
| 風險 | 實作/審查風險集中喺密碼學原語；若測試 re-pin 唔嚴謹會引入新盲區 | 殘留風險：生態長期存在兩套驗證嚴格度；第三方照 `_ed25519` 寫仍會同 K3 verifier L-02 撞車 |
| 對 G1 外部實作嘅影響 | 一次過消滅分歧，外部照 SPEC 寫即同 reference verifier 對齊 | 外部實作者必須同時讀 SPEC + `_ed25519` docstring + attestation gate 先唔會踩坑 |

**建議（PROPOSED，唔係裁決）**：優先 **路線 A**（作為 R3 實作階段嘅 scoped hardening round，將 `R` canonical/small-order 檢查同方程選擇一次過對齊 RFC 8032 §5.1.7，並由 Isaac 明確批准修訂 raw-layer pin）；若 G1 前排期唔容許，**至少即刻行路線 B** 做誠實披露，並將路線 A 記入 G1 前必辦項——唔准靜默。**等 maintainer 裁決。**

---

## 7. M-1（canonical separators）R3 optional 收窄提案

> **本章屬 R3 optional 收窄項，唔係 R3 主線；全部為 PROPOSED，等 maintainer 裁決。**

- **事實基線**（`docs/BACKLOG.md` §"K2 M-1 — kit-demo canonicalization pin gap"，Isaac 2026-12-13 裁決）：Verifier B 將 `starter_kit/reference_store.py` `canonical_bytes` 嘅 separators 由 compact 改為 spaced，全套 452u 時點**零偵測**——K2 negative fixtures 嘅 digest preimage 全部係 scalar string（separator 對 scalar 無效），object-level digest（bundle 排序、tombstone tiebreak、receipt envelope）喺 mutation 下自洽。K1 `tests/test_canonical_verbatim.py` 釘嘅係 `mbcp` package，唔係 kit demo。Isaac 裁決：現階段唔加 `prove_red` case（無 observable 對象），留待 R3 改 schema 時收窄。
- **PROPOSED optional 收窄路線**（R3 schema 落地時一併做）：
  1. **Object-level canonical known-answer vector（KAT）**：喺 `starter_kit/` 加一條巢狀 object fixture（多 key、巢狀 array/object、非 ASCII 字串），斷言 `reference_store.py` 同 `reference_verifier.py` 輸出**逐字節相等嘅 compact UTF-8 bytes 同固定 hex64 SHA-256**（`separators=(",", ":")`、`sort_keys=True`、`ensure_ascii=False`）。Spaced-separator mutation 即刻紅。
  2. **Record/tombstone-level digest preimage fixture**：用 R3 新欄位（如帶 `erasure_class` / `retention_window` / `actors` 嘅 tombstone 或 receipt）做一條 digest preimage scenario/unit pin，釘死整個 object 嘅 `canonical_sha256` 期望值，而唔止 scalar string。
  3. **工序註記**：任何 `starter_kit/` 檔案改動都要用 `starter_kit/build_manifest.py` 機器重算 `KIT_MANIFEST.json` 嘅 artifact SHA-256 pins（照 K1–K3 先例）。
- **等 maintainer 裁決。**

---

## Decision table for maintainer（裁決總表，等 Isaac 裁決）

| ID | 兩讀法一句話 | 建議（全部 PROPOSED） | 影響面 |
|---|---|---|---|
| A-34 | Class budget min `max_chars` 計 pre-merge 所有 copies 定只計 merge winners？ | 只計 merge winners（reading_b） | SPEC §1.1 補句；新 `LOAD-13`；K3 B-01 解 skip |
| A-35 | 同 `bundle.id` manifests 係 digest 排序後全載入，定只留高 digest 嗰個？ | 只做排序 key、全部載入（reading_a） | SPEC §1.1「決勝負」改寫；新 `LOAD-14`；K3 B-02 解 skip |
| A-40 | Load path 缺 `bundle.id` / `mbcp_version` 報錯定容忍（`""` sort key）？ | 缺 `bundle.id` 報錯；缺 `mbcp_version` 容忍（分欄位） | SPEC §1.5 補邊界；新 `LOAD-15`/`LOAD-16`；K3 B-03 解 skip |
| A-45 | 維持二元 pass/fail，定引入缺失證據第三態 `unobservable`？ | Property 層採 ACB 五態 + `cause`（`not-exercised`/`void` 永不當 pass）；`load()`/runner 維持二元 | §2.3 新條文；harness property fixture；唔破壞 30 scenarios |
| A-46 | `consent.retention` 係純標註，定 R3 定格式同過期裁決？ | 新 `retention_window` 承載機讀期限；UMP `consent.retention` 保持不透明標註，唔加 `expires_at` | SPEC §1.3 + §3.1；manifest schema 擴展；K3 W-06 重定範圍 |
| A-47 | Receipt/pack envelope digest 計 wrapper 定內層 body？`key_id` 計 raw pubkey 定 hex 字串？ | **留白待裁**——hybrid reality 三現狀並列做 evidence（mbcp 實做＝內層 body digest＋raw pubkey；K2/K3 demo＝wrapper＋raw；條文＝未明文）；「照現狀釘」係 candidate option | SPEC §1.2.6 + PROTOCOL §4.1/§4.3；揀 wrapper 對稱 = breaking migration（重簽重錨）；K3 R-08/L-03/P-05 解 skip |
| A-48 | Unsigned ack envelope digest 計 `{"ack": ...}` 定 `ack`？ | 計內層 `ack`（reading_b） | SPEC §1.2.7 / PROTOCOL §4.4；K3 ACK-02 解 skip |
| A-49 | `tombstone_digest` / pack digest list 只驗 hex64，定驗 canonical preimage + mirror 一致？ | 驗 canonical preimage + exact mirror（reading_a） | SPEC §1.2.6；回應 M2#3 格式層；K3 R-02/P-02 解 skip；保留 M3#3 上限 |
| F-A11（§6） | `mbcp` 補 hardening 收斂 SPEC，定 SPEC/RESULTS 記 divergence？ | 優先 R3 scoped 路線 A（對齊 `R` 檢查同 §5.1.7）；排期唔夠即行路線 B 披露 | 若行 A：動 `_ed25519`/`attestation` + re-pin raw-layer test + 全 mutation 驗證 |
| M-1（§7） | Kit-demo separator mutation 零偵測，R3 收唔收窄？ | Optional：加 object-level canonical KAT + R3 新欄位 tombstone/receipt digest preimage fixture | 只喺 R3 改 schema 時做；需機器重算 `KIT_MANIFEST.json` |

---

## 8. 誠實限制（逐條照錄研究 note §5 語意 + 自審 bias 聲明）

### 8.1 未能檢索 / 無法獨立落地嘅來源（12 項）

1. **ISO/IEC 27040:2024 正文**：付費牆阻隔，只讀到 ANSI preview（TOC + foreword）[S41]。本文對 §10.6.1–10.6.7 嘅引用只到標題層（已對 preview TOC 核實），未讀條文正文。
2. **「W3C DCR」**：多輪定向搜尋後仍無法識別為任何 W3C retention/deadline 機讀交付物。已考慮並排除 OAuth Dynamic Client Registration（RFC 7591，無關）同 UNECE UNTP "dcr"（digital corporate record，無關）。可用嘅機讀期限先例係 ODCS / ODRL / XACML / MoReq2010 / FHIR 類（研究 note §2.1）。若 Isaac 原意指某份內部文件，研究 note 缺少該指針。
3. **W3C VC StatusList2021** [S58]：抓取後端兩次封鎖；revocation-bitstring 先例雖已登記，但**本 RFC 冇任何主張用到佢**。
4. **ICO erasure 網頁**（研究 note ledger S71，未收錄於 curated Appendix A，見附錄 B）：直接抓取被封鎖；內容經搜尋引擎摘錄取得（引用點：備份「beyond use」、一個月回覆期限、只適用於請求時持有嘅資料）。ICO Module 9 PDF [S83] 則有直接抓取。
5. **AMSB item 級內容**：只讀咗 AMG repo README [S10] 同 Discussion #198 [S11]。「AMSB/AMG 唔評分 deletion/retention」呢個缺席主張，依據係 Kossarev 嘅五層聲明（「none of the five layers covers deletion, retention or the architecture around the store」）加 AMSB 嘅 poisoning-lifecycle 評分範圍，並非逐行讀過 AMSB 題目清單。
6. **He 嘅 CG 原帖** [S7]：喺 context compaction 前讀過，並經 repo 內 mapping 文件（`docs/interop/he_fixtures_mapping_20261210.md`）轉述；歸因於 He 嘅引文均經該 mapping 文件嘅引用。
7. **XACML §7.18**：標題、glossary 同 worked-example obligation 文字已核實 [S47]；完整規範性 obligations/advice 散文未逐段 block-quote。
8. **DPV**：index 同 EU-GDPR module 頁面已抓取 [S57, S85]；個別術語 IRI（例如確切嘅 `dpv:RightToErasure` IRI）未單獨解析——只到 module 層級引用。
9. **BEMULA / AfterDeleteBench / MemScope**：只讀摘要 [S24, S25, S26]；未讀完整 PDF。引用嘅標題數字全部來自摘要。
10. **agmi 排行榜數字係不同計數口徑嘅日期快照**：31 rows（Zhao 2026-10-19 郵件 [S6]）、39 rows（同郵件「board now」）、38 rows（IETF draft -01 摘要，研究 note ledger S65，未收錄於 curated Appendix A）、46 rows / 29 stores（網站 2026-10-19 [S12]）。本 RFC 冇重跑任何量度；所有裁決（served/reported/refused）均為 maintainer 自報。
11. **GDPR 條文**：經 gdpr-info.eu 轉錄本 [S15, S16, S17, S18, S19, S37, S38, S86]；官方來源 EUR-Lex CELEX:32016R0679 [S20] 已登記但本 session 未重新抓取。CJEU 判詞則經 EUR-Lex 全文 [S79]。
12. **NIST SP 800-88 Rev.1 (2014)** 未重新抓取；現行版本 Rev.2（2025 年 9 月）[S40] 先係本稿引用依據。2026-11 合規筆記入面基於 r1 嘅錨點，喺 RFC 定稿前應改錨到 r2。

### 8.2 Ledger 工具衛生、在途文件狀態、提案同發現嘅界線（5 項）

13. **Ledger 錯誤登記（已披露）**：研究 note ledger 入面兩條 Curia / CELEX 條目（S63、S72）同時指向錯誤案件（C-131/14，一宗退休金案）；正確嘅 Google Spain 引用係 [S79]/[S80]（CELEX:62012CJ0131，ECLI:EU:C:2014:317）。另有一條錯誤 ICO 頁面登記（S64，copy-of-data），正確 erasure 頁面見第 4 項。更正條目採用新增而非刪除（ledger 為 append-only）。
14. **在途文件狀態警示（全部截至 2026-12-13）**：SAIHM 係個人 Internet-Draft（-03，2027-04-14 到期），唔係 RFC 或標準；CG charter 記錄 Independent Submission 審議已於 2026-07-25 結束而無 RFC 出版 [S8, S61]。ACB v0.1 係 CG report format，自我聲明「not a W3C Standard... not on the W3C Standards Track」[S5]。ODCS 處於 v3.2.0 並持續演進 [S48, S49]。agmi 嘅 IETF drafts（BPM -01 及 BMWG companion）係 2026-12 新出爐文件 [S13]。
15. **提案 vs 研究發現**：D0–D4 分類（§1.6）、三個 Q2 schema（§2.3）、兩個 Q3 條款（§3.3）同 gap-row → clause 對照表，全部係研究 note 為 RFC drafters 做嘅**綜合建構**——雖有引用先例支撐，本身並非現成標準；本 RFC 對佢哋嘅落地措辭同樣全部係 PROPOSED。
16. **範圍外 / 不聲稱事項（上）**：本 RFC 唔提供法律意見；冇量度任何實作；對 MBCP 部署行為零主張（所有 MBCP 陳述只到格式文字層，同自評文件紀律一致）。
17. **範圍外 / 不聲稱事項（下）**：檢索來源中從未出現憑證（無需遮蔽任何秘密）；先前 110-source 合規筆記（repo 外部，2026-11）只用嚟收集引用 URL，其關鍵主張已對一手來源重新落地。

### 8.3 自寫自審 bias 聲明同外審安排

- **Bias 聲明**：本 RFC 由 MBCP 項目內部 worker 撰寫，同 codebase 作者共享語言、技術文化同模型 bias；即使所有條文都對住 HEAD 原文核實，仍可能系統性低估外部實作者嘅理解成本（2026-12-07 外部模擬已示範過「白盒讀 runner 反推隱藏契約」嘅風險，見 `docs/ext_sim_report_20261207.md`）。
- **外審安排**：本稿係 Phase 1 worker draft，**Phase 2 先由 maintainer（Isaac）逐條裁決**；RFC 出爐並經 Phase 2 裁決後，應邀請 Xinghua Zhao 或 W3C AI Agent Memory Interop / Agent Conformance CG 嘅獨立參與者做外部 walkthrough 審閱（延續自評文件 B.5 嘅邀請承諾），先好對外引用。

---

## 9. 吸收節：erasure 保證邊界嘅五句誠實句式（Isaac 指定附加，2026-12-27）

> 本節係吸收輪嘅誠實位落地（對應 SPEC §1.2 tombstone truth 限制句）。
> 五句嘅 artifact 形狀（`erasure_status` / `residue_stores` 放位）屬
> OPEN QUESTION，worker 預答方向喺每句標注，**未經 maintainer 批准
> 唔入 schema / SPEC normative**。

1. **訊號傳播保證**：L2 propagation 保證刪除**訊號**到達所有已知引用
   bundle——pack 經簽名綁定 source root 同 tombstone set、intake
   fail-closed、ack 回執記錄導入 digest；呢個保證嘅對象係訊號，唔係
   內容。（形狀預答 ③：句式留喺本 RFC 誠實位，SPEC normative 只保留
   §1.2 嘅 tombstone truth 一句。）
2. **內容消失唔保證**：tombstone 同 L1 receipt **唔**證明內容由
   derived artifacts、備份、下游 derived stores 或者模型權重消失。
   L1 係 logical tombstone；內容層清除係 L3 範疇，v0.1 定義唔到
   proof schema（`derived_artifacts_verified=false` 係呢個限制嘅機讀
   表達，SPEC §1.2.10 P5 = `not-exercised`）。呢句同 SPEC §1.2
   「tombstone 證明刪除訊號到過，唔證明內容消失」係同一句嘢嘅
   SPEC/RFC 雙承載。
3. **Residue 申報義務**：已知殘留位置（derived artifact stores、
   backup schedules、下游副本）必須申報，唔准當 complete。申報通道
   預答 ②：receipt 頂層加 `residue_stores[]`（字串陣列），**只宣告
   唔掃描**——掃描同驗證屬 deployment 面，唔入 v0.1 scope；冇申報
   唔等於冇 residue，申報咗嘅先係已知殘留嘅誠實清單。
4. **三態判定基準**：`erasure_status ∈ {complete,
   pending_propagation, residue_found}`——有任何未確認 propagation
   目標 → `pending_propagation`；有任何申報咗嘅 residue →
   `residue_found`；**任何 residue 存在都唔得當 complete**（包括
   申報咗但未清除嘅）。形狀預答 ①：欄位放 deletion receipt 頂層
   （同 `tombstone_digest` 同層），同樣受 envelope digest 同 L4
   簽名綁定。
5. **責任邊界**：v0.1 artifact 承載嘅係**宣告**（訊號、意圖、已知
   殘留清單、機讀排程），唔係**事實主張**（實際清除、掃描結果、
   部署面執行）；後者屬 deployment/operator 責任，驗證者喺 property
   層用 ACB 五態同 `evidence_grade` 分級（§1.2.10 / A-45），
   證據缺席時 MUST 記 `not-exercised`/`void` 附 `cause`，MUST NOT
   記 `pass`。

---

## Appendix A — Curated citation table（逐字照錄研究 note Appendix A）

| ID | Source (what it grounds) | URL |
|---|---|---|
| S1 | Zhao crosswalk method + 15 rows (attachment) | https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2026Nov/att-0011/crosswalk-method-and-fifteen-rows.txt |
| S3 | Zhao crosswalk rev.1 2026-12-03 (R1–R14 determinations; B.4/B.5) | https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2026Dec/0000.html |
| S4 | Zhao retention use case (actor model; four must-remain properties) | https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2026Oct/0027.html |
| S5 | ACB v0.1 Agent Conformance Reporting Format (verdict states; evidence grades; RFC9162_SHA256) | https://lists.w3.org/Archives/Public/public-agent-conformance/2026Sep/0087.html |
| S6 | agmi scorecard as ACB v0.1 report (Khandelwal) | https://lists.w3.org/Archives/Public/public-agent-conformance/2026Oct/0151.html |
| S7 | He: unobservable third state + fixtures | https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2026Oct/0052.html |
| S8 | SAIHM Protocol draft -03 (§2.7 classes; §2.8 order; §4.4; §8.6; §9.1) | https://www.ietf.org/archive/id/draft-saihm-memory-protocol-03.txt |
| S9 | SAIHM standards tracks status | https://saihm.net/standards |
| S10 | OWASP Agent Memory Guard repo (AMG layers; AMSB scope) | https://github.com/OWASP/www-project-agent-memory-guard |
| S11 | AMG Discussion #198 (MAQS; deletion/retention out of five-layer scope) | https://github.com/OWASP/www-project-agent-memory-guard/discussions/198 |
| S12 | agmi scorecard board (46 rows/29 stores; verdict vocabulary) | https://agentmemoryintegrity.org/scorecard.html |
| S13 | agmi README (T1–T10; IETF linkage) | https://github.com/tech4biz-yasha/agent-memory-integrity |
| S15 | GDPR Art. 17 (transcription) | https://gdpr-info.eu/art-17-gdpr/ |
| S16 | GDPR Art. 19 | https://gdpr-info.eu/art-19-gdpr/ |
| S17 | GDPR Art. 5 | https://gdpr-info.eu/art-5-gdpr/ |
| S18 | GDPR Art. 30 | https://gdpr-info.eu/art-30-gdpr/ |
| S19 | GDPR Art. 22 | https://gdpr-info.eu/art-22-gdpr/ |
| S20 | GDPR official text (EUR-Lex CELEX:32016R0679) | https://eur-lex.europa.eu/eli/reg/2016/679/oj |
| S21 | MoReq2010 Vol.1 v1.1 (§1.4.4/1.4.6/1.4.7; §8; §9; §12.5.7; §14.4) | https://moreq.info/files/moreq2010_vol1_v1_1_en.pdf |
| S22 | MoReq2010 EU Publications Office record | https://op.europa.eu/en/publication-detail/-/publication/3e4c72c8-e802-4d73-bb1d-6cf3753d761c |
| S23 | IEEE 2883-2022 Sanitizing Storage | https://standards.ieee.org/ieee/2883/10277 |
| S24 | BEMULA benchmark (memory unlearning) | https://doi.org/10.48550/arxiv.2610.18052 |
| S25 | AfterDeleteBench (post-deletion persistence) | https://arxiv.org/abs/2610.31366 |
| S26 | MemScope: Deletion Is Not Forgetting (SSRN) | https://doi.org/10.2139/ssrn.7428966 |
| S27 | ODRLWS 2026 paper (conflicting ODRL duties gap) | https://www.w3.org/2026/ODRLWS/PP/02-BeyondPermit-HSBC.pdf |
| S28 | ODRL 2.1 Ontology (odrl:delete duty + P30D example) | https://www.w3.org/ns/odrl/2/ODRL21.html |
| S29 | Data Contract Specification (servicelevels.retention) | https://datacontract-specification.com |
| S30 | ver.cy wm-dat-004 data contract model (retentionStatement) | https://ver.cy/models/wm-dat-004-data-schema-data-contract/spec.yaml |
| S31 | ISO/IEC 27040:2024 catalogue page | https://www.iso.org/standard/80194.html |
| S37 | GDPR Art. 4 (definitions incl. 4(2) processing, 4(3) restriction-marking, 4(7)/(8) controller/processor) | https://gdpr-info.eu/art-4-gdpr/ |
| S38 | GDPR Art. 24 (controller responsibility) | https://gdpr-info.eu/art-24-gdpr/ |
| S39 | 45 CFR 164.316 (HIPAA 6-year documentation retention, (b)(2)(i)) | https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/section-164.316 |
| S40 | NIST SP 800-88 Rev.2 (Sept 2025) §3.1–3.2, §4.5–4.7, App. C | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r2.pdf |
| S41 | ISO/IEC 27040:2024 ANSI preview (TOC §10.6.1–10.6.7; foreword) | https://webstore.ansi.org/preview-pages/ISO/preview_ISO+IEC+27040-2024.pdf |
| S42 | ISO/IEC 27001:2022 full text (A.8.10, A.8.15–8.17, A.7.10) | https://archive.org/stream/iso-iec-27001-2022-standard/ISO%20IEC%2027001%202022%20Standard_djvu.txt |
| S43 | AICPA 2017 Trust Services Criteria (rev. PoF 2022) | https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022 |
| S44 | 2017 TSC PDF | https://assets.ctfassets.net/rb9cdnjh59cm/72xv4p67HVXKp6CjWmjkPk/1cdbfa19f6307e2720396b66a6194dc9/trust-services-criteria-updated-copyright.pdf |
| S45 | PwC viewpoint TSC table (C1.2, CC6.5, CC7.2, P4.2, P4.3 verbatim) | https://viewpoint.pwc.com/dt/us/en/aicpav2/tsp/tsp/tsp_trust_services/tsp_100/tsp-100-Trust-Services-Criteria-TSC.html |
| S46 | ODRL Model and Vocabulary 2.2 (W3C Rec 2018-02-15) | https://www.w3.org/TR/odrl-model/ |
| S47 | OASIS XACML 3.0 core spec (obligations; §7.18) | https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html |
| S48 | ODCS v3.2.0 SLA section (slaProperties.retention) | https://bitol-io.github.io/open-data-contract-standard/v3.2.0/service-level-agreement |
| S49 | ODCS landing page | https://bitol.io/odcs |
| S50 | HL7 FHIR R5 Provenance (agent who/onBehalfOf; entity role removal; §6.3.5.5) | https://www.hl7.org/fhir/provenance.html |
| S51 | HL7 FHIR R5 AuditEvent (RFC 3881 lineage; append-only; NIST SP 800-92) | https://www.hl7.org/fhir/auditevent.html |
| S52 | W3C PROV-O (Rec 2013-04-30) §3.1 | https://www.w3.org/TR/prov-o/ |
| S53 | RFC 3881 (§5.1.2 D=Delete; §5.2 participants) | https://www.rfc-editor.org/rfc/rfc3881 |
| S54 | RFC 8693 (§4.1 act claim; delegation chain) | https://www.rfc-editor.org/rfc/rfc8693 |
| S55 | RFC 9162 (Certificate Transparency v2.0; Merkle append-only log) | https://www.rfc-editor.org/rfc/rfc9162 |
| S56 | W3C Tracking Preference Expression (DNT), Group Note (WG concluded; no compliance semantics) | https://www.w3.org/TR/tracking-dnt/ |
| S57 | DPV v2.3 index (CG Final Report) | https://w3id.org/dpv |
| S58 | W3C Bitstring Status List v1.0 (fetch blocked — unused) | https://www.w3.org/TR/vc-status-list2021/ |
| S59 | Inspeximus erasure (DSAR-17; erasure-certificate; erasure-verify checks; UNAUDITED) | https://dancenitra.github.io/inspeximus/erasure.html |
| S60 | Chameleon Data deletion proof (crypto-shredding; DEK_ERASURE; JWKS/kid) | https://www.chameleon-data.com/solutions/deletion-proof |
| S61 | W3C AI Agent Memory Interop CG (charter v1.1; SAIHM positioning; IETF stream history) | https://www.w3.org/community/ai-agent-memory-interop/ |
| S62 | W3C Agent Conformance and Benchmarking CG (ACB status) | https://www.w3.org/community/agent-conformance/ |
| S79 | CJEU C-131/12 Google Spain (EUR-Lex, correct CELEX) | https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62012CJ0131 |
| S80 | CJEU C-131/12 PDF | https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62012CJ0131&format=PDF |
| S81 | OpenAPI 3.1.2 (no retention field; Specification Extensions) | https://spec.openapis.org/oas/v3.1.html |
| S83 | ICO Module 9 supporting notes (no legal definition of deletion/erasure; beyond-use) | https://ico.org.uk/media2/u3tjtppo/module-9-people-s-rights-part-2.pdf |
| S84 | Safeguard.sh (tombstone-replay-after-restore; erasure-request log apart from data) | https://safeguard.sh/resources/blog/deleting-personal-data-from-backups-gdpr-beyond-use |
| S85 | DPV EU-GDPR module (rights matrix; A17; justifications) | https://w3id.org/dpv/legal/eu/gdpr |
| S86 | GDPR Art. 28 (processor; 28(3)(a)/(h); 28(10)) | https://gdpr-info.eu/art-28-gdpr/ |
| S87 | Park & Sandhu, UCON (ACM TISSEC 2002) | https://doi.org/10.1145/984334.984339 |

---

## Appendix B — SPEC anchor 核實同 drift 記錄（research note `f75149e` → HEAD `a5baf0b`）

**anchors verified as of `a5baf0b`**。以 `git diff f75149e..a5baf0b -- SPEC.md schemas/` 同逐節 grep 核實，`schemas/` 零 diff；`SPEC.md` 有兩處改動，另有以下措辭/時間性 drift 要 flag：

1. **SPEC header（第 3 行）**：`f75149e` 寫「實作細節以 schemas/ + tests/ 為準」；`a5baf0b` 已加入 `starter_kit/PROTOCOL.md`（「實作細節以 schemas/、tests/ 及 starter_kit/PROTOCOL.md 為準」）。
2. **SPEC §3 `level` 枚舉（第 173 行）**：`f75149e` 寫 `"P0"|"P1"|"P2"|"P3"`；`a5baf0b` 已按 A-42 裁決 (ii)（K1 round）改為 `"core"|"harness"`，並明文「同 §2 P0–P3 等級嘅對應關係由等級對照表釘（R3 RFC scope，未開筆前 SPEC 唔預先釘）」。研究 note §4 提及嘅 R3 等級對照表仍屬未開筆範圍，本稿 §1–§7 冇擅自釘死。
3. **SPEC §1.2.2 supersession 觸發位數（第 57 行）**：`a5baf0b` 仍寫「只有一個觸發位」；實作有兩個觸發位（`docs/HONESTY_OPEN_ITEMS.md` H3；K3 F-A6 亦記錄 R-06 cross-target guard 超出 §1.2.2 字面）。本稿 §4.2 只標記 drift，留待下次 SPEC touch 一併修。
4. **SPEC §1.2 write-boundary 措辭（第 42 行）**：`a5baf0b` 字面仍寫 `(id, integrity.digest)` pair 拒收；A-37 已 PINNED 為 id-level（DEL-09），屬 H4 已知 spec-lag。
5. **`schemas/deletion-receipt.v0.json` `level` 欄位（第 45–47 行）**：研究 note §0 稱 `level` 為 `(const "L1")`；schema 實際用 `"enum": ["L1"]`（效果等同 const，但嚴格 JSON Schema 關鍵字係 `enum`）。L2–L4 receipt shape 仍未定義。
6. **研究 note §0 / §1.6 引用 BACKLOG M1 #1 嘅時態**：note 將「`lifecycle:"deleted"` 缺 id-wide 語意（RFC path）」列為 known internal gap / pre-pin；喺 `a5baf0b`，SPEC §1.2（第 38、43 行）已收緊為 id-wide 刪除訊號，且必須通過 integrity digest 驗證先產生訊號。本稿 §1.2 已按 HEAD 現狀陳述。
7. **研究 note Appendix A 原缺 15 個正文引用 ID（2026-12-16 勘誤擴充）**：note 正文引用而 curated Appendix A（63 行）未收錄嘅 ID 實為 15 個——S34、S35、S36、S63、S64、S65、S66、S68、S69、S70、S71、S72、S75、S77、S78（verifier A 指出本稿初版漏報 S66 / S68 / S70 / S75 / S77 五個）。本 RFC 附錄 A 照原表錄入、**無自行加新 [S#]**；凡涉及上述來源嘅限制（如 §8.1 第 4、10 項、§8.2 第 13 項），改用文字註明 ledger ID，避免產生無附錄對照嘅 `[S#]` 引用。**更新**：research line 已於 2026-12-16 補齊 note Appendix A supplement（15/15 齊，grounding status 不變）；本稿附錄 A 仍照 `b29395a` 當時舊版 63 行表錄入。
8. **NIST Appendix C 欄位命名**：研究 note R3-C1.1 嘅原欄位名（`certi`+`ficate_ref`）含 GOVERNANCE 禁詞根；本稿 §2.2 提議改名 `sanitization_record_ref`，等 maintainer 裁決。
