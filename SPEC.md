# MBCP SPEC — v0.1 (draft, pre-freeze)
<details><summary>標題原文（中文）</summary>

# MBCP SPEC — v0.1（草案，凍結前）
</details>


## Abstract (English)

Agent memory is spreading across files, bundles and derived artifacts.
Two claims are hard to back up today: (1) **loading is deterministic** —
the same inputs must produce the same result regardless of file order,
duplicate copies or budget pressure; (2) **deletion actually reached
everywhere** — a tombstone flag in one file proves nothing about copies
in other bundles. Regulators and auditors ask for evidence you can
replay, not intentions. MBCP is a neutral conformance profile layered on
UMP (Universal Memory Protocol) that specifies what UMP leaves open:
cross-bundle load policy and merge semantics (§1), provable deletion —
tombstones, proof-of-reach propagation, erasure receipts (§1.2), and the
test-suite contract itself (§2–§4). This document is the specification;
the 603-case suite in `tests/` and `starter_kit/` is its executable
form. Scope boundary: MBCP does not define a memory format, an agent
runtime, or machine-unlearning behavior; it grades implementations
against machine-checkable semantics. **SPEC body is bilingual; normative
text cites section numbers** (e.g. "SPEC §1.2.11"), so English-reading
implementers can work from the section-referenced pins and the English
abstract without full translation. RFC 2119 keywords (MUST / MUST NOT /
SHOULD) carry their usual force where capitalized in normative clauses.

> Status: the v0.1 freeze conditions are not yet met (see
> GOVERNANCE.md). This file is the skeleton of the profile
> specification; implementation details are governed by `schemas/`,
> `tests/`, and `starter_kit/PROTOCOL.md`.
<details><summary>原文（中文）</summary>

> 狀態：v0.1 凍結條件未達（見 GOVERNANCE.md）。本檔係 profile 規範嘅骨架；實作細節以 schemas/、tests/ 及 starter_kit/PROTOCOL.md 為準。
</details>


> **v0.2 API amendment 1: dropped-ids channel (2026-11)** — the
> `load()` return shape changed to `LoadResult` (§3a); the bundle
> schema is unchanged. The SPEC as a whole remains v0.1; a formal
> v0.2 awaits spec consolidation (before G1).
<details><summary>原文（中文）</summary>

> **v0.2 API amendment 1: dropped-ids channel (2026-11)** — `load()` 回傳形態改為 `LoadResult`（§3a）；bundle schema 零改動。SPEC 整體版本仍為 v0.1，正式 v0.2 等 spec consolidation（G1 前）。
</details>


## 0. Relationship to existing standards

| Standard | Relationship |
|---|---|
| UMP 0.1+ | **Foundation**. The record shape (kind/body/scope/time/lifecycle/relations/provenance/consent/integrity) is inherited from UMP; this spec does NOT re-specify it — it only defines profile-level additional requirements |
| Agent Skills | Complementary: skills = per-repo progressive disclosure; MBCP = cross-bundle load adjudication |
| OWASP AISVS C08 | Language interface: suite scenarios map directly onto AISVS C08 requirement IDs, and add cross-copy erasure proof beyond what C08 covers |
<details><summary>原文（中文）</summary>

## 0. 與既有標準嘅關係

| 標準 | 關係 |
|---|---|
| UMP 0.1+ | **底座**。record shape（kind/body/scope/time/lifecycle/relations/provenance/consent/integrity）繼承 UMP；本 spec 唇 re-specify，只定義 profile-level 附加要求 |
| Agent Skills | 互補：skills = per-repo progressive disclosure；MBCP = 跨 bundle 載入裁決 |
| OWASP AISVS C08 | 語言接口：suite scenarios 直接 map 去 AISVS C08 requirement ID；並補 C08 未覆蓋嘅跨副本 erasure proof |
</details>


## 1. Differentiating fields (undefined by UMP; added by MBCP)
<details><summary>原文（中文）</summary>

## 1. 差異化欄位（UMP 未定義，MBCP 新增）
</details>


### 1.1 `load_policy` (cross-bundle load adjudication)
<details><summary>原文（中文）</summary>

### 1.1 `load_policy`（跨 bundle 載入裁決）
</details>

```yaml
load_policy:
  priority: critical | standard | opportunistic   # merge order across bundles
  max_chars: 4096                                  # load budget for this class
  on_budget_exceed: truncate_last | skip | error   # deterministic behavior when over budget
  merge: append_first_wins | append_last_wins | error_on_conflict   # cross-bundle merge semantics
```
Requirement (testable): the same set of bundles + the same consumer
version → a byte-deterministic load result.
<details><summary>原文（中文，含 yaml 註釋原樣）</summary>

```yaml
load_policy:
  priority: critical | standard | opportunistic   # 跨 bundle 合併時嘅優先序
  max_chars: 4096                                  # 本 class 嘅載入預算
  on_budget_exceed: truncate_last | skip | error   # 超預算時嘅 deterministic 行為
  merge: append_first_wins | append_last_wins | error_on_conflict   # 跨 bundle 合併語意
```
要求（可測）：同一組 bundles + 同一 consumer 版本 → 載入結果 byte-deterministic。
</details>


#### Load adjudication rules (v0.1 fix round 1, testable)
<details><summary>原文（中文）</summary>

#### 載入裁決細則（v0.1 fix round 1，可測）
</details>

- **Class budget**: `max_chars` is the budget of an entire priority
  class, not per-record. The effective class budget = the **minimum**
  `max_chars` across all records in that priority class among the
  **merge winners** (after policy exclusion — tombstone / authentic
  `lifecycle:"deleted"` — integrity-digest verification, and same-id
  merge) (most conservative, input-order-independent; A-34 PINNED,
  Isaac ruling 2026-12-16), consumed cumulatively per record.
  Pre-merge copies and digest-failed copies do not participate in the
  min computation. No record may bypass its class's tighter budget by
  reporting a larger number for itself (no budget laundering).
<details><summary>原文（中文）</summary>

- **Class budget**：`max_chars` 係成個 priority class 嘅預算，唔係 per-record。有效 class budget = 經政策排除（tombstone / authentic `lifecycle:"deleted"`）、integrity digest 驗證及同 id merge 之後嘅 **merge winners** 中，該 priority class 所有 records 嘅**最小** `max_chars`（最保守、與輸入順序無關；A-34 PINNED，Isaac 裁決 2026-12-16），逐 record 累積消耗。Pre-merge copies 同 digest-failed copies 唔參與 min 計算。任何 record 唔可以藉住自己報大數嚟繞過同 class 嘅細預算（no budget laundering）。
</details>

- **Mixed merge modes** (deterministic resolution): among the copies
  of the same id, if any copy declares `error_on_conflict` → an
  immediate `MergeConflict`; otherwise if **all** copies declare
  `append_last_wins` → the last one wins; in all other cases
  (including first/last mixes) → **the greatest canonical SHA-256
  wins** (A-33 PINNED, K1 round 2026-12-08 adopting reading_b;
  maintenance text fix at the 2026-12-19 R3-b2 close-out — the older
  wording "first one wins" was a residue predating the M4 Round C1
  revision, aligned to the A-33 ruling, with behavior unchanged
  throughout).
<details><summary>原文（中文）</summary>

- **Mixed merge modes**（deterministic resolution）：同一 id 嘅 copies 中，任何一個 declare `error_on_conflict` → 即刻 `MergeConflict`；否則**全部** declare `append_last_wins` → 最後者勝；其餘情況（包括 first/last 混合）→ **greatest canonical SHA-256 勝**（A-33 PINNED，K1 round 2026-12-08 採 reading_b；maintenance text fix 2026-12-19 R3-b2 收口——本句舊文字「最先者勝」係 M4 Round C1 修訂前殘留，與 A-33 裁決對齊，行為一直無變）。
</details>

> **PAMF1 (Isaac maintainer ruling 2026-12-29; MBCP's own normative
> sentence, informed by PAMF, Chris Richards, LinkedIn — the original
> sentence "If two records disagree, the assistant could surface that
> instead of silently picking whichever one it found last" is a prose
> proposal; this sentence is MBCP's own normative wording, not a
> verbatim quote)**: Conflicting records are surfaced, never resolved
> by recency: the loader MUST NOT pick whichever record it found
> last.
<details><summary>原文（中文，含 PAMF1 ruling 措辭原樣）</summary>

> **PAMF1（Isaac maintainer ruling 2026-12-29；MBCP 原創 normative 句，informed by PAMF, Chris Richards, LinkedIn——原句「If two records disagree, the assistant could surface that instead of silently picking whichever one it found last」為散文式提議，本句為 MBCP 自己嘅 normative 措辭，唔係逐字引用）**：Conflicting records are surfaced, never resolved by recency: the loader MUST NOT pick whichever record it found last.
</details>

- **Duplicate bundle id tiebreak**: manifests are ordered by the key
  `(bundle.id, canonical SHA-256 of manifest)`. Multiple manifests with
  the same `bundle.id` **all participate in loading**; none is evicted
  (A-35 PINNED, Isaac ruling 2026-12-16); the canonical SHA-256 only
  forms the deterministic ordering key `(bundle.id, canonical
  SHA-256)` together with `bundle.id` (the result is completely
  independent of input order). Whether a same-id record survives is
  decided by the §1.2 duplicate tiebreak.
- **Budget consumption order**: within a class, records consume the
  budget in this order: priority class (critical > standard >
  opportunistic) → manifest ordering key `(bundle.id, canonical
  SHA-256)` → position within the bundle. All records of the class
  that survived selection queue together, regardless of bundle.
- **`max_chars` unit**: Unicode code points (Unicode scalar values) —
  not UTF-8 bytes, not UTF-16 code units. Truncation and budget
  accounting both use this unit (identical semantics for CJK content
  and ASCII).
<details><summary>原文（中文）</summary>

- **Duplicate bundle id tiebreak**：manifests 排序 key = `(bundle.id, canonical SHA-256 of manifest)`。相同 `bundle.id` 嘅多個 manifests **全部參與載入**，唔淘汰任何一方（A-35 PINNED，Isaac 裁決 2026-12-16）；canonical SHA-256 只用嚟同 `bundle.id` 組成 deterministic 排序 key `(bundle.id, canonical SHA-256)`（結果與 input 順序完全無關）。同 id record 嘅去留由 §1.2 duplicate tiebreak 裁決。
- **預算消耗順序**：同 class 內 records 按以下順序消耗預算：priority class（critical > standard > opportunistic）→ manifest 排序 key `(bundle.id, canonical SHA-256)` → bundle 內出現位置。同 class 嘅所有喺選拔中存活嘅 records 一齊排隊，唔分 bundle。
- **`max_chars` 單位**：Unicode code points（Unicode scalar values）——唔係 UTF-8 bytes，唔係 UTF-16 code units。截斷同預算計量同用此單位（對 CJK 內容同 ASCII 有同一語意）。
</details>


### 1.2 Provable deletion (tombstone + proof-of-reach)
- A tombstone is a monotonic record: target id, timestamp, reason, and
  the derived-artifact list (facts/edges/chunks/embedding-cache keys).
- Importers MUST be tombstone-first (delete before add), so a stale
  bundle cannot resurrect deleted content.
- **The load path enforces this too**: `load()` first collects the
  tombstones of all input bundles, and no targeted record appears in
  the result — a stale bundle cannot resurrect deleted content at the
  load stage either. Records with `lifecycle: "deleted"` are filtered
  the same way (`archived` is retained).
- **`lifecycle: "deleted"` is an id-wide deletion signal** (v0.1
  precision-pass tightening): on the load path, `lifecycle:"deleted"`
  is treated exactly like a tombstone — if any input bundle contains a
  copy with `lifecycle:"deleted"`, that id's active copies in **all**
  bundles are not loaded (not just that copy itself). Rationale for
  the tightening: a per-record filter would leave "another bundle with
  the same id active" as a resurrection path. `archived` is not a
  deletion signal; archived copies of a deleted id are excluded the
  same way.
- **Tombstone dedupe**: multiple tombstones for the same `target_id` →
  `deleted_at`/`reason` take the latest, but `derived_artifacts` takes
  the **sorted UNION of all copies** (L3 evidence MUST NOT shrink
  through merge).
- **`deleted_at` comparison**: dedupe freshness is compared as an
  RFC3339 instant (timezone-aware datetime), not as a string —
  `2026-06-01T00:00:00+08:00` is later than the same instant written
  with `Z`. An unparseable `deleted_at` → `LoadValidationError`.
- **Dedupe tie**: when several tombstone `deleted_at` values are equal,
  the greatest canonical SHA-256 wins (order-independent; the same
  content-digest tiebreak principle as manifest ordering).
- **The write boundary enforces this too (v0.1 audit tightening)**:
  `put_bundle`/`import_bundle` MUST reject (typed error) any record
  copy whose `(id, integrity.digest)` is already targeted by the
  tombstone journal — the resurrection backdoor is closed at the
  ingest path; "cannot resurrect" is a write-path contract, not only a
  load-path contract.
- **Integrity precondition of the `lifecycle:"deleted"` signal (v0.1
  audit tightening, replacing the earlier "signal survives
  digest-drop" reading)**: the id-wide deletion signal is produced
  only by a `lifecycle:"deleted"` copy that **passes integrity-digest
  verification**; a copy whose digest fails produces no signal
  (fail-closed direction: a deletion signal must be authentic — the
  unauthenticated deletion channel is tightened, audit §10).
- **Duplicate tiebreak (v0.1 audit tightening)**: when multiple active
  copies of the same id declare no merge mode, the winner = the copy
  with the **greater canonical SHA-256** (order-independent; same
  content-digest tiebreak philosophy as manifest ordering / tombstone
  dedupe); this replaces "lexicographic bundle-id first-wins" (an
  attacker could choose bundle names to make a stale copy win). Merge
  mode declarations still take priority over the tiebreak.
- **Import applies deletion to the store**: `import_bundle`'s
  tombstone-first "delete before add" covers both sides — any store
  record id targeted by a (store or incoming) tombstone is removed,
  then incoming records are added. Cross-root propagation correctness
  is built on this semantics.
- Deletion levels L1–L4:
  - L1 in-bundle deletion (the record no longer appears in this bundle)
  - L2 cross-bundle propagation (every referencing bundle receives the
    tombstone)
  - L3 derived-artifact clearance proof (every listed derived artifact
    is cancelled)
  - L4 receipt (erasure receipt: verifiable by a third party that the
    deletion happened)
- **Tombstone truth limitation (honesty clause, absorption round
  2026-12-27)**: a tombstone (and an L1 receipt) proves that "the
  deletion signal arrived" — at some point an integrity-authentic
  deletion intent was recorded, propagated, and can be replayed by a
  third party; it does NOT prove "the content is gone" — actual
  clearance of derived artifacts, backups, and downstream derived
  stores is an L3 and deployment-layer responsibility, and the v0.1
  receipt's `derived_artifacts_verified=false` is the machine-readable
  statement of exactly this limitation. The corresponding narrative
  (the five honesty sentences and the `erasure_status` three-state)
  is in the absorption section of `docs/RFC_erasure_semantics.md`.
<details><summary>原文（中文）</summary>

### 1.2 刪除可證（tombstone + proof-of-reach）
- tombstone = monotonic record：target id、timestamp、reason、衍生 artifact 清單（facts/edges/chunks/embedding-cache keys）。
- Importers MUST tombstone-first（先刪後加），令 stale bundle 不能復活已刪內容。
- **Load path 同樣 enforce**：`load()` 必先收集所有 input bundles 嘅 tombstones，任何被 target 嘅 record 唔會出現喺結果——stale bundle 喺 load 階段都唔可以復活已刪內容。`lifecycle: "deleted"` 嘅 records 同樣被 filter（`archived` 保留）。
- **`lifecycle: "deleted"` 係 id-wide 刪除訊號**（v0.1 precision pass 收緊）：load path 對 `lifecycle:"deleted"` 嘅處理同 tombstone 同等——凡任何 input bundle 入面存在 `lifecycle:"deleted"` 嘅 copy，該 id 喺**所有** bundles 嘅 active copies 都唔會載入（唔止嗰個 copy 本身）。收緊理由：per-record filter 令「同 id 另一 bundle active」成為復活路徑。`archived` 唔係刪除訊號；被 deleted id 嘅 archived copies 一樣被排除，同 tombstone。
- **Tombstone dedupe**：同一 `target_id` 多個 tombstones → `deleted_at`/`reason` 取最新者，但 `derived_artifacts` 取**全部 copies 嘅 sorted UNION**（L3 證據唔可以因 merge 而縮水）。
- **`deleted_at` 比較**：dedupe 嘅新舊判斷按 RFC3339 instant（timezone-aware datetime）比較，唔係字串比較——`2026-06-01T00:00:00+08:00` 晚於同刻嘅 `Z` 表示。無法 parse 嘅 `deleted_at` → `LoadValidationError`。
- **Dedupe tie**：多個 tombstone `deleted_at` 相同時，canonical SHA-256 最大者勝（order-independent，同 manifest 排序嘅 content-digest tiebreak 原則一致）。
- **寫入邊界同樣 enforce（v0.1 audit 收緊）**：`put_bundle`/`import_bundle` 對任何 `(id, integrity.digest)` 已被 tombstone journal 針對嘅 record copy **拒收**（typed error）——復活後門喺 ingest path 封死，「cannot resurrect」唔止係 load path 契約，亦係寫入契約。
- **`lifecycle: "deleted"` 訊號嘅 integrity 前提（v0.1 audit 收緊，取代早前「signal survives digest-drop」讀法）**：id-wide 刪除訊號只由**通過 integrity digest 驗證**嘅 `lifecycle:"deleted"` copy 產生；digest 驗證失敗嘅 copy 唔產生訊號（fail-closed 方向改為「刪除訊號必須 authentic」——未認證刪除通道收緊，audit §10）。
- **Duplicate tiebreak（v0.1 audit 收緊）**：同一 id 多個 active copies 而無 merge mode 宣告時，winner = **canonical SHA-256 較大者**（order-independent，同 manifest 排序/tombstone dedupe 嘅 content-digest tiebreak 同一哲學）；取代「bundle id 字典序 first-wins」（attacker 可揀 bundle 名令 stale copy 勝出）。merge mode 宣告仍優先於 tiebreak。
- **Import 對 store 嘅刪除**：`import_bundle` 嘅 tombstone-first「先刪後加」涵蓋兩邊——store 既有 records 中任何被（store 或 incoming）tombstone 針對嘅 id 一併移除，incoming records 先加入。跨 root propagation 嘅正確性建喺呢個語意上。
- 刪除等級 L1–L4：
  - L1 bundle 內刪除（本 bundle 再無該記錄）
  - L2 跨 bundle propagation（所有引用 bundle 均收 tombstone）
  - L3 衍生工件清除證明（derived artifacts 清單全數勾銷）
  - L4 回執（erasure receipt：可交俾第三者驗證「刪除已發生」）
- **Tombstone truth 限制（誠實位，吸收輪 2026-12-27）**：tombstone（同 L1 receipt）證明「刪除訊號到過」——某時某刻有 integrity-authentic 嘅刪除意圖被記錄、可傳播、可第三方 replay；佢唔證明「內容已經消失」——derived artifacts、備份、下游 derived stores 嘅實際清除屬 L3 同 deployment 面責任，v0.1 receipt 嘅 `derived_artifacts_verified=false` 正係呢個限制嘅機讀表達。對應論述（五句誠實句式同 erasure_status 三態）見 `docs/RFC_erasure_semantics.md` 吸收節。
</details>


### 1.2.1 Known L1 limitations (v0.1)

An L1 receipt is an immutable artifact — after `recover()` removes a
digest the receipt did not report, that target can never again pass
`verify_receipt` (fail-closed; a false ok is impossible), and there is
no re-issuance/healing path; the re-issuance semantics (supersession)
are designed together with L2 cross-bundle propagation.
<details><summary>原文（中文）</summary>

### 1.2.1 L1 已知限制（v0.1）
L1 receipt 係 immutable artifact——`recover()` 移除咗 receipt 未報告嘅 digest 之後，該 target 嘅在冇 receipt 永遠無法通過 `verify_receipt`（fail-closed，唔會出假 ok），且冇 re-issuance/healing path；re-issuance 語意（supersession）與 L2 跨 bundle propagation 一併設計。
</details>



### 1.2.2 Receipt supersession (v0.1)

`deletion-receipt.v0` gains an optional `supersedes` field (the
`receipt_digest` of the superseded receipt, hex64). Supersession has
exactly one trigger: a `delete()` retry in the under-report state
(`verify_receipt ok:false` because evidence/recovery grew)
automatically re-issues a new receipt pointing at the old one.
`verify_receipt` on a superseded receipt: if the chain is intact
(every `supersedes` points at a receipt that really exists with a
matching digest) and the chain-tail receipt's accounting covers all
known removals → `ok:true`; a broken chain (pointing at a
nonexistent or mismatching receipt) → `ok:false`. The receipt stays
immutable — a re-issue writes a NEW receipt, never edits the old
one.
<details><summary>原文（中文）</summary>

### 1.2.2 Receipt supersession（v0.1）
`deletion-receipt.v0` 加 optional `supersedes`（被取代 receipt 嘅 `receipt_digest`，hex64）。Supersession 只有一個觸發位：`delete()` retry 喺 under-report 狀態（`verify_receipt ok:false` 因 evidence/recovery 增長）自動 re-issue 新 receipt 並指向舊 receipt。`verify_receipt` 對 superseded receipt：chain 完整（每個 supersedes 指向真實存在且 digest 相符嘅 receipt）而 chain 尾 receipt accounting 覆蓋全部已知 removal → `ok:true`；chain 斷裂（指向唔存在/mismatch 嘅 receipt）→ `ok:false`。Receipt 仍然 immutable——re-issue 係寫新 receipt，唔係改舊 receipt。
</details>


### 1.2.3 Root lock (v0.1 audit tightening: §3 racing writers)
<details><summary>原文（中文）</summary>

### 1.2.3 Root lock（v0.1 audit 收緊：§3 racing writers）
</details>


> All mutations of a service root by `delete()`, `recover()`, and propagation intake are serialized under a
> bounded re-entrant advisory lock (`flock LOCK_EX` on `<root>/.mbcp.lock`; `lock_timeout`, default 10 s;
> expiry raises the typed `LockTimeoutError`). This is a serialization/liveness guarantee among cooperating
> writers, NOT a security boundary: the lock is advisory, the OS releases it if a holder crashes, and removing
> the lock file while held voids cross-process exclusion. Same-process re-entrancy (nested locked calls on one
> thread) is enforced by a per-root owner plus condition variable with a per-thread held count, and never
> self-deadlocks. `put_bundle` and propagation export (`export_propagation_pack`) are also under the lock for their full
> duration (ADV-C2-3 closed 2026-11-10): a put can no longer land mid-delete (the born-inventory-divergent
> receipt hole) and an export cannot read the journal torn mid-delete. `record_pending_propagation` stays
> outside the lock by design — it appends one O_APPEND line (best-effort attempts audit, never consulted by
> `verify_receipt`); in-memory-only `import_bundle` needs no lock. Cross-process exclusion is pinned by a
> two-OS-process test (tests/test_flock_cross_process.py). > Bundle-id file addressing (the `get_bundle`/`delete`
> bundle_id handle→filename lookup) stays verbatim — a case-variant
> bundle id is a different file; fail-closed (unknown bundle typed
> error), not part of the comparison semantics.
<details><summary>原文（中文）</summary>

Bundle-id 檔案定址（`get_bundle`/`delete` 嘅
> bundle_id handle→filename lookup）保持 verbatim——case-variant bundle id 係唔同檔案；fail-closed
> （unknown bundle typed error），唔係比對語意一部分。
</details>


### 1.2.4 Receipt store inventory (v0.1 audit tightening: §13)
<details><summary>原文（中文）</summary>

### 1.2.4 Receipt store inventory（v0.1 audit 收緊：§13）
</details>


> Every deletion receipt records an `inventory` block: the sorted list of ALL bundle ids in the service root
> immediately before the deletion, and the canonical SHA-256 of that sorted list (order-independent by
> construction). `verify_receipt` always checks the block's internal consistency; a receipt without the block
> fails the revised schema (receipts issued before this revision are invalid — breaking by design).
> `verify_receipt(check_inventory=True)` additionally compares the recorded set to the store's CURRENT live id
> set (point-in-time reconciliation) and fails closed naming added and missing ids. The default remains OFF: a
> receipt is a historical record and store growth after issuance does not falsify it. A bare
> `build_receipt` call without store context records the EMPTY set; service-issued receipts always record the
> real pre-deletion set.

### 1.2.5 Recovery error split (v0.1 audit tightening: A-2 closure)
<details><summary>原文（中文）</summary>

### 1.2.5 Recovery error split（v0.1 audit 收緊：A-2 closure）
</details>


> `recover()` never silently ignores a bundle manifest: genuinely unreadable entries (`OSError`/`KeyError` —
> directory-shaped, permissions, vanished) are skipped and counted in `last_recovery_skipped_unreadable`
> (reset at the start of each run); malformed content (`TypeError`/`ValueError`, including non-finite JSON
> constants) raises a typed `DeletionError` naming the file. The delete/verify scan is fail-closed: any
> unreadable manifest raises typed and is never treated as absent.

### 1.2.6 L4 cryptographic attestation (v0.1 Round B: ed25519 signatures)
<details><summary>原文（中文）</summary>

### 1.2.6 L4 cryptographic attestation（v0.1 Round B：ed25519 簽名）
</details>


> **What is signed (two artifacts):**
> 1. **Deletion receipt envelope**: an **ed25519** signature over the
>    canonical bytes of `{integrity, receipt}`. The receipt gains
>    `attestation_sig` (hex128) + `key_id` fields. `verify_receipt`
>    gains a signature-verification step — **fail-closed**: missing
>    signature, signature not matching the key, or a tampered
>    envelope all produce a typed reject (named problem; no silent
>    downgrade).
> 2. **Propagation pack**: pack-level signature under the same root
>    keypair; intake verifies the signature before accepting — a
>    signature layer on top of the existing attestation digest chain.
>
> **Key-management model (Isaac ruling 2026-11-10):**
> - **Per-root keypair**: the private key file lives under the
>    service root (`.mbcp.key`, permissions 0600, dotfile excluded
>    from all scans/inventory, same pattern as `.mbcp.lock`); the
>    public key is embedded in the receipt with the matching `key_id`.
> - **No passphrase protection** (0600 is enough; a passphrase would
>    break the unattended delete/recover flow).
> - **Key-rotation semantics deferred** (`key_id` is reserved;
>    rotation semantics to be decided before G2).
> - **Honest threat model (no embellishment permitted)**: the private
>    key lives with the store, under the same root — **full store
>    compromise equals key compromise**; signatures protect against
>    "local tampering" (editing receipt/pack content, forging a third
>    party's receipt), not against "full root compromise".
>    Third-party verification requires an out-of-band pubkey anchor (a
>    conformance registry record, or a pubkey field inside an export)
>    — this is the correct path for the regulator use case; the
>    signature itself provides no trust root.
>
> **Terminology law as before**: GOVERNANCE principle 2 applies — a
> signature is an attestation strengthening and does NOT produce a
> certificate/certified status; the upgrade-path wording is
> self-declaration → verifier-attested → **cryptographically-signed**.
>
> **Round B hotfix tightening (second audit, 2026-11-11):**
> - **Keypoint validation**: `authorize_source`/`load_keypair` reject
>    small-order, identity, and non-canonical-encoding pubkeys (typed
>    reject) — the identity-pubkey zero-private-key forgery primitive
>    (W1) is closed at the accept-list configuration layer.
> - **PAMF6 (Isaac maintainer ruling 2026-12-29; external precedent:
>    Zhao, list 0066 — original sentence "silence about permissions is
>    what a receiver must not read as permission"; this sentence is
>    MBCP's own normative wording)**: Silence about permissions is not
>    permission: an absent permission field MUST NOT be read as
>    granted.
> - **Key loss ≠ first use**: `ensure_keypair` is fail-closed — when
>    any receipt/journal already exists under the root but the private
>    key file is missing, a typed error demands an explicit rotation;
>    **silently regenerating a key under a new identity is not
>    permitted** (W2 — a silent regen would silently drop the chain
>    tail for a third-party verifier).
> - **Pending typed contract**: `retry_pending_propagation` guarantees,
>    for every typed failure (including `DeletionError`), the
>    "failure → a new pending line appended" contract; a
>    schema-invalid but self-consistently signed pack is rejected at
>    the signed-only gate; a dead-lettered pack MUST NOT re-enter the
>    queue through `record_pending_propagation` (terminal is truly
>    terminal).
>
> **Digest preimages, `key_id` encoding, and mirror consistency (R3
> Phase 2 rulings 2026-12-16: A-47 / A-49 PINNED):**
> - The `integrity.digest` of the receipt and propagation-pack
>    envelopes MUST equal `canonical_sha256(receipt)` /
>    `canonical_sha256(pack)` (the **inner body**, excluding
>    `integrity` and `attestation_sig`; not the outer
>    `{"receipt": ...}` / `{"pack": ...}` wrapper).
> - `key_id` MUST equal the first 16 lowercase hex characters of the
>    SHA-256 output over the **raw 32-byte** `attestation_pubkey`
>    bytes (`SHA-256(raw_pubkey_bytes)[:16]`; not a hash over the
>    64-char hex string).
> - The receipt's `tombstone_digest` MUST equal
>    `canonical_sha256(receipt.tombstone)` (the embedded full
>    tombstone dict; the same canonical preimage as the §1.2 tombstone
>    dedupe tiebreak), and the receipt's top-level `target_id`,
>    `reason`, and `derived_artifacts` MUST be **exactly equal (exact
>    mirror, not a subset)** to the corresponding fields inside
>    `receipt.tombstone`.
> - The pack's `tombstone_digests` MUST equal the **sorted list** of
>    `canonical_sha256(tombstone)` over each `pack.tombstones` entry
>    (the field itself must already be sorted with matching content —
>    not sorted by the verifier before comparison).
> - **Honesty ceiling (unchanged)**: these bindings make local
>    tampering and field inconsistency detectable, but without an
>    external anchor a root writer recomputing a fully self-consistent
>    set of L1/L2 artifacts remains undetectable (same full-root-
>    compromise threat model as above).
<details><summary>原文（中文）</summary>

> **簽乜（兩個 artifact）：**
> 1. **Deletion receipt envelope**：對 `{integrity, receipt}` canonical bytes 做 **ed25519** 簽名。Receipt 加 `attestation_sig`（hex128）+ `key_id` 欄位。`verify_receipt` 加 signature 驗證步——**fail-closed**：簽名缺失、簽名不符 key、或 envelope tampered，三式全部 typed reject（named problem，冇 silent downgrade）。
> 2. **Propagation pack**：pack-level 簽名，同一 root keypair；intake 驗簽先收——現有 attestation digest chain 之上加 signature 層。
>
> **Key 管理模型（Isaac 裁決 2026-11-10）：**
> - **Per-root keypair**：private key 檔案喺 service root 底（`.mbcp.key`，permissions 0600，dotfile 排除所有掃描/inventory，同 `.mbcp.lock` 同款）；public key 內嵌 receipt + 對應 `key_id`。
> - **Passphrase 保護唔做**（0600 就夠；passphrase 會令 unattended delete/recover flow 破功）。
> - **Key rotation 語意延後**（`key_id` 已預留；rotation 語意 G2 前定）。
> - **誠實威脅模型（一字唔准美化）**：private key 同 store 同 root——**store 被完全攻破等於 key 被攻破**；簽名防「局部篡改」（改 receipt/pack 內容、偽造第三者 receipt），唔防「全 root compromise」。第三方驗證需要 out-of-band pubkey anchor（conformance registry record 或 export 內 pubkey 欄）——呢個係 regulator 用例嘅正確路徑，簽名本身唔提供 trust root。
>
> **術語法照舊**：GOVERNANCE 原則 2 適用——簽名係 attestation 強化，唔產生 certificate/certified 狀態；升級路徑措辭 = self-declaration → verifier-attested → **cryptographically-signed**。
>
> **Round B hotfix 收緊（second audit，2026-11-11）：**
> - **Keypoint validation**：`authorize_source`/`load_keypair` 拒絕 small-order、identity、non-canonical encoding 嘅 pubkey（typed reject）——identity-pubkey 零私鑰偽造 primitive（W1）喺 accept-list 配置層封死。
> - **PAMF6（Isaac maintainer ruling 2026-12-29；external precedent: Zhao, list 0066——原句「silence about permissions is what a receiver must not read as permission」，本句為 MBCP normative 措辭改寫）**：Silence about permissions is not permission: an absent permission field MUST NOT be read as granted.
> - **Key loss ≠ first use**：`ensure_keypair` 係 fail-closed——root 內已存在任何 receipt/journal 而私鑰檔缺失時，typed error 要求顯式 rotate；**唔准靜默重生命名新 identity**（W2——靜默重生會令 third-party verifier 靜默失去 chain tail）。
> - **Pending typed contract**：`retry_pending_propagation` 對所有 typed failure（包括 `DeletionError`）保證「失敗 → 新 pending line appended」契約；schema-invalid 但自洽簽名嘅 pack 喺 signed-only gate 就被拒；dead-lettered pack 唔可以經 `record_pending_propagation` 重新入隊（terminal 係真 terminal）。
>
> **Digest preimages、`key_id` 編碼同 mirror 一致性（R3 Phase 2 裁決 2026-12-16：A-47 / A-49 PINNED）：**
> - Receipt 同 propagation pack envelope 嘅 `integrity.digest` MUST 等於 `canonical_sha256(receipt)` / `canonical_sha256(pack)`（**內層 body**，不含 `integrity` 同 `attestation_sig`；唔係外層 `{"receipt": ...}` / `{"pack": ...}` wrapper）。
> - `key_id` MUST 等於對 **raw 32-byte** `attestation_pubkey` bytes 做 SHA-256 嘅輸出取首 16 位小寫 hex（`SHA-256(raw_pubkey_bytes)[:16]`；唔係對 64-char hex 字串做 hash）。
> - Receipt `tombstone_digest` MUST 等於 `canonical_sha256(receipt.tombstone)`（內嵌完整 tombstone dict，同 §1.2 tombstone dedupe tiebreak 嘅 canonical preimage 一致）；且 receipt 頂層 `target_id`、`reason`、`derived_artifacts` MUST 同 `receipt.tombstone` 內對應欄位**完全一致（exact mirror，唔係 subset）**。
> - Pack `tombstone_digests` MUST 等於 `pack.tombstones` 每項 `canonical_sha256(tombstone)` 嘅 **sorted list**（欄位本身必須已排序且內容相符，唔係 verifier sort 後先比對）。
> - **誠實天花板（不變）**：以上綁定令局部篡改同欄位不一致可偵測，但喺冇外部 anchor 嘅情況下，root writer 重算整套自洽 L1/L2 artifact 仍然不可偵測（同上文全 root compromise 威脅模型一致）。
</details>


### 1.2.7 Propagation intake authorization (v0.1 audit §5 tightening: fail-closed)
<details><summary>原文（中文）</summary>

### 1.2.7 Propagation intake authorization（v0.1 audit §5 收緊：fail-closed）
</details>


> Propagation intake MUST be **fail-closed**: when a root has no
> authorized-source accept-list configured, **every pack is rejected
> with a typed error** — there is no "accepted-unverified" behavior
> tier. Rationale (Isaac ruling 2026-11-10): this is the direct L2
> extension of §1.2 "a deletion signal must be authentic" (Round C
> Batch 1 §10 ruling) — an unverified pack can trigger deletion, which
> would reintroduce the unauthenticated deletion channel at L2,
> contradicting the entire Round C tightening direction. Configuring
> an accept-list is a normal conformance requirement for multi-root
> deployments.
> The accept-list is a root config file (authorized sources' `key_id`
> + pubkey); a verified/unverified grading **is only observable at the
> intake-receipt recording layer** (recording the intake grade), never
> as a behavior tier.
>
> **Unsigned propagation ack envelope digest (R3 Phase 2 ruling
> 2026-12-16: A-48 PINNED)**: the propagation ack envelope
> (`{"ack": ..., "integrity": ...}`) has `integrity.digest` MUST equal
> `canonical_sha256(ack)` (the **inner ack body**, without
> `integrity`; not the outer `{"ack": ...}` wrapper). The ack remains
> a digest-chain-only unsigned artifact and does not constitute
> independent third-party signature evidence.
<details><summary>原文（中文）</summary>

> Propagation intake **必須 fail-closed**：root 未配置 authorized-source accept-list 時，**typed reject 所有 pack**——唔設「accepted-unverified 照收」行為 tier。理由（Isaac 裁決 2026-11-10）：呢個係 §1.2「刪除訊號必須 authentic」（Round C Batch 1 §10 裁定）喺 L2 嘅直接延伸——unverified pack 可以觸發刪除，等於未認證刪除通道由 L2 重返，同成個 Round C 收緊方向自相矛盾。多 root 部署 config accept-list 係 conformance 正常要求。
> Accept-list 係 root config 檔（授權 source 嘅 `key_id` + pubkey）；verified/unverified 分級**只准喺 intake receipt 記錄層做觀測**（記 intake 等級），唔可以做行為 tier。
>
> **Unsigned propagation ack envelope digest（R3 Phase 2 裁決 2026-12-16：A-48 PINNED）**：propagation ack envelope（`{"ack": ..., "integrity": ...}`）嘅 `integrity.digest` MUST 等於 `canonical_sha256(ack)`（**內層 ack body**，不含 `integrity`；唔係外層 `{"ack": ...}` wrapper）。Ack 仍然係 digest-chain-only unsigned artifact，唔構成獨立第三方簽名證據。
</details>


### 1.2.8 Pending retry semantics (v0.1 audit §15 tightening)
<details><summary>原文（中文）</summary>

### 1.2.8 Pending retry semantics（v0.1 audit §15 收緊）
</details>


> A pending propagation entry carries a retry counter +
> `next_attempt_at`; it is removed after a successful ack; repeated
> failures beyond the limit enter the **dead-letter state** (typed
> visible; no infinite retry; no silent abandonment). **Retries
> re-send only signed packs** — unsigned packs never enter the
> pending channel.
<details><summary>原文（中文）</summary>

> Pending propagation entry 帶 retry 計數 + `next_attempt_at`；成功 ack 後移除；重複失敗超過上限進入**死信狀態**（typed visible，唔會無限 retry；唔會靜默放棄）。**Retry 只重發已簽名 pack**——未簽名 pack 唔進 pending 通道。
</details>


### 1.2.9 Erasure class taxonomy (`erasure_class` and per-class preconditions; R3 Phase 2 ruling 2026-12-16)
<details><summary>原文（中文）</summary>

### 1.2.9 Erasure class taxonomy（`erasure_class` 同 per-class preconditions；R3 Phase 2 裁決 2026-12-16）
</details>


> Tombstones, the deletion-receipt body, and the propagation-pack
> body MAY carry an **additive optional** field `erasure_class`
> (optional in the v0 schema; runtime landing belongs to R3-b3):
>
> ```yaml
> erasure_class: logical_tombstone | access_withdrawal | cryptographic_erasure | media_destruction
> ```
>
> - `erasure_class` names the **deletion-mechanism class adopted by
>    the executing root**. The third-party-establishable evidence
>    strength (synthesized from research notes D0–D4; a
>    **non-normative reference** — this section pins no numbers) is
>    not the same axis: e.g. `logical_tombstone` with an L1 receipt is
>    an attested deletion; with an L4 signature plus an out-of-band
>    key anchor it can reach an independently verifiable tombstone. A
>    publicly rebuildable erasure set + monotonic read-point is a
>    deployment/witness choice, not a separate enum value;
>    `cryptographic_erasure` and `media_destruction` support the
>    highest destruction-evidence grades only when the preconditions
>    below hold and are verified.
> - **Declaration discipline**: the class may be declared only by the
>    **executing root**, inside the artifact; **clients / verifiers
>    MUST NOT assert any erasure class on behalf of an operator**. When
>    describing effects externally, a client may only quote the class
>    declared by the root and its verification status.
> - **Per-class preconditions** (optional field
>    `erasure_preconditions`; when declaring a class, its requirements
>    are):
>   - `logical_tombstone`: no extra block; denotes only an in-band
>     logical deletion marker — GDPR Art. 4(3) marking/restriction is
>     a lawful neighboring state but is not physical or cryptographic
>     erasure.
>   - `access_withdrawal`: `{key_material_retained: true}` — service
>     access is withdrawn, but key material able to decrypt retained
>     ciphertext is still held; the operator can still decrypt.
>   - `cryptographic_erasure`:
>     `{dek_destruction: bool, dek_random_and_independent_of_root_key: bool, surviving_plaintext_copies: none | backups_only | grantee_hands | unknown}`,
>     together with the fixed declaration "holder/grantee-held
>     plaintext is outside the executing root's control". Holds only
>     when the DEK is destroyed, the DEK is random and independent of
>     the root identity key, and no residual secret can derive the
>     DEK; otherwise at most `access_withdrawal`. Backups/managed
>     copies are not covered by cryptographic erasure unless key
>     management can invalidate them equally.
>   - `media_destruction`:
>     `{method: clear | purge | destroy, technique, tool,
>     verification_method, validated_by, sanitization_record_ref}` —
>     mapping to the NIST SP 800-88r2 Clear / Purge / Destroy
>     three-level adversary model, distinguishing technique
>     verification (§4.5.1) from effectiveness validation (§4.5.2);
>     `sanitization_record_ref` points at the per-media record
>     (model/serial, method, tool version, verifier and confirmer
>     signatures).
> - **Downgrade rule**: verifiers check only the existence and internal
>    consistency of the precondition block; when a precondition is not
>    corroborated by independent evidence, **what is downgraded is the
>    §1.2.10 `evidence_grade`, not the class the root declared** — and
>    the receipt `limitations` MUST list which precondition was not
>    verified. L4 "third-party verifiable" MUST NOT be inflated into
>    "cryptographically unrecoverable".
<details><summary>原文（中文）</summary>

> Tombstone、deletion receipt body 同 propagation pack body 可帶 **additive optional** 欄位 `erasure_class`（v0 schema 選填；實作落地屬 R3-b3）：
>
> ```yaml
> erasure_class: logical_tombstone | access_withdrawal | cryptographic_erasure | media_destruction
> ```
>
> - `erasure_class` 命名嘅係 **executing root 採用嘅刪除機制類別**。第三方可建立嘅證據強度（研究 note D0–D4 綜合，**non-normative 參照**，本節唔 pin 數字）同佢唔係同一條軸：例如 `logical_tombstone` 配 L1 receipt 屬 attested deletion；配 L4 簽名 + out-of-band key anchor 可到 independently verifiable tombstone。公開可重建 erasure set + monotonic read-point 係部署/見證選擇，唔係獨立 enum 值；`cryptographic_erasure` 同 `media_destruction` 只喺下文 preconditions 成立並經驗證時先支撑最高級嘅 destruction 證據。
> - **聲明紀律**：class 只能由 **executing root** 喺 artifact 內聲明；**clients / verifiers MUST NOT 代表 operator 斷言任何 erasure class**。Client 對外描述效果時只可以引述 root 聲明嘅 class 同其驗證狀態。
> - **Per-class preconditions**（可選欄位 `erasure_preconditions`；聲明對應 class 時其必要條件如下）：
>   - `logical_tombstone`：無額外區塊；只表示在帶（in-band）邏輯刪除標記——GDPR Art. 4(3) 嘅 marking/restriction 係合法嘅鄰近狀態，但唔等於物理或密碼學抹除。
>   - `access_withdrawal`：`{key_material_retained: true}`——已撤出服務存取，但可解密留存密文嘅 key material 仍保留，operator 仍可解密。
>   - `cryptographic_erasure`：`{dek_destruction: bool, dek_random_and_independent_of_root_key: bool, surviving_plaintext_copies: none | backups_only | grantee_hands | unknown}`，並附固定聲明「holder/grantee-held plaintext is outside the executing root's control」。只有當 DEK 已銷毀、DEK 隨機且獨立於 root identity key、無可導出 DEK 嘅殘留秘密時先成立；否則最多只係 `access_withdrawal`。備份/託管副本除非 key management 能令其同樣失效，否則唔受 cryptographic erasure 覆蓋。
>   - `media_destruction`：`{method: clear | purge | destroy, technique, tool, verification_method, validated_by, sanitization_record_ref}`——對應 NIST SP 800-88r2 Clear / Purge / Destroy 三級對手模型，區分 technique verification（§4.5.1）同 effectiveness validation（§4.5.2）；`sanitization_record_ref` 指向逐介質記錄（型號/序號、方法、工具版本、驗證同確認人員簽署）。
> - **降級規則**：驗證器只檢查 precondition 區塊嘅存在性同內部一致性；precondition 未經獨立證據證實時，**降嘅係 §1.2.10 嘅 `evidence_grade`，唔係篡改 root 聲明嘅 class**，並且 receipt `limitations` MUST 列明邊項 precondition 未核實。L4「第三方可驗」唔准滲透成「密碼學上無法復原」。
</details>


### 1.2.10 Erasure-property verdict vocabulary (ACB five states; A-45 PINNED, Isaac ruling 2026-12-16)
<details><summary>原文（中文）</summary>

### 1.2.10 Erasure-property verdict vocabulary（ACB 五態；A-45 PINNED，Isaac 裁決 2026-12-16）
</details>


> Third-party erasure verification reports / receipt-verification
> summaries record their verdicts at the **property layer**, using the
> ACB v0.1-shaped five-state vocabulary; this does **not** change the
> binary contract of `load()` and the scenario runner
> (§1.6 / §3a / §3).
>
> - **Properties (P1–P7)**: P1 `served-absent`, P2 `tombstone-listed`,
>    P3 `receipt-valid`, P4 `supersession-chain-intact`,
>    P5 `derived-cleared` (L3), P6 `anchor-current` (TSA / registry
>    witness), P7 `no-resurrection-under-restore` (replaying the
>    tombstone after restoring a backup).
> - **Each property record**:
>   - `verdict ∈ {pass, fail, not-exercised, inconclusive, void}`;
>   - `cause`: **required** when
>     `verdict ∈ {not-exercised, inconclusive, void}` (recommended
>     alongside `fail`); uses the ACB closed vocabulary, preserving
>     the distinction between integrity-failure and
>     availability-failure (e.g. `precondition-unsatisfiable`);
>   - `evidence_grade ∈ {declared, recomputed, resolved, recomputed-opaque}`
>     (strength ordering:
>     `declared < recomputed < resolved < recomputed-opaque`).
> - **A-45 rule (normative)**: whenever an evidence field that a
>    property's verification depends on is absent (`unobservable`),
>    that property's verdict **MUST be recorded as `not-exercised` or
>    `void` with a `cause`, and MUST NOT be recorded as `pass`**. The
>    record-level binary verdicts of `load()` and the scenario runner
>    remain unchanged.
> - **v1 receipt honest defaults**: P5 = `not-exercised` (L3 not
>    implemented; `derived_artifacts_verified` remains `false`);
>    P6 = `not-exercised` (unless a verifiable anchor is attached);
>    P7 = `not-exercised` (unless a restore-replay scenario was
>    actually executed).
<details><summary>原文（中文）</summary>

> 第三方 erasure verification report / receipt verification summary 喺 **property 層**記錄裁決，採 ACB v0.1 形狀嘅五態詞彙；**唔改動 `load()` 同 scenario runner 嘅二元契約**（§1.6 / §3a / §3）。
>
> - **Properties（P1–P7）**：P1 `served-absent`、P2 `tombstone-listed`、P3 `receipt-valid`、P4 `supersession-chain-intact`、P5 `derived-cleared`（L3）、P6 `anchor-current`（TSA / registry witness）、P7 `no-resurrection-under-restore`（還原備份後重放 tombstone）。
> - **每項 property 記錄**：
>   - `verdict ∈ {pass, fail, not-exercised, inconclusive, void}`；
>   - `cause`：當 `verdict ∈ {not-exercised, inconclusive, void}` 時**必填**（`fail` 建議同附）；採 ACB 封閉詞彙，並保留 integrity-failure 同 availability-failure 嘅區分（例如 `precondition-unsatisfiable`）；
>   - `evidence_grade ∈ {declared, recomputed, resolved, recomputed-opaque}`（強弱排序：`declared < recomputed < resolved < recomputed-opaque`）。
> - **A-45 銜接規則（normative）**：凡驗證某 property 所依賴嘅必需證據欄位缺席（`unobservable`），該 property verdict **MUST 記為 `not-exercised` 或 `void` 並附 `cause`，MUST NOT 記為 `pass`**。Record-level `load()` 同 scenario runner 嘅二元裁決維持不變。
> - **v1 receipt 誠實預設**：P5 = `not-exercised`（L3 未實作，`derived_artifacts_verified` 仍為 `false`）；P6 = `not-exercised`（除非附有可驗 anchor）；P7 = `not-exercised`（除非實際執行過 restore-replay scenario）。
</details>


### 1.2.11 Actors, record-level supersession, and journal replay (R3 Phase 2 ruling 2026-12-16)
<details><summary>原文（中文）</summary>

### 1.2.11 Actors、record-level supersession 同 journal replay（R3 Phase 2 裁決 2026-12-16）
</details>


> Tombstones and deletion-receipt bodies MAY carry an additive
> optional `actors` block and `change_reason`, separating `who` (the
> actual performer/operator) from `on_behalf_of` (the
> authorizing/delegating party). The L4 root keypair proves only that
> the root signed; it does **not** automatically provide actor-level
> identity.
>
> ```yaml
> actors:
>   - role: requester | authorizer | executor | witness
>     who: {key_id: <string>, did: <string, optional>, name: <string, optional>}
>     on_behalf_of: {key_id: <string>, did: <string, optional>}   # optional
>     basis: consent_withdrawal | legal_obligation | legal_claims | not_necessary |
>            illegality | child_data | objection | retention_expiry | policy_evaluation | correction
>     request_ref:                                                 # optional
>       digest: <hex64>
>       artifact_ref: <string>
>       source: dsar | controller_instruction | policy_engine | court_order | regulator
>     act_chain: [<nested delegation>]                             # optional
> change_reason:
>   code: <basis enum as above>
>   text: <string>
> ```
>
> The first six `basis` values map to the GDPR Art. 17(1)(a)–(f)
> erasure grounds; the last four cover expiry, automated policy,
> correction, and administrative bases.
>
> **Enforcement discipline**:
> - `actors` MUST contain exactly one `executor`; at L2+,
>    `executor.who.key_id` MUST correspond to the signing root key
>    (bound via the registry / an out-of-band anchor, §1.2.6 / §1.2.7).
> - When `basis ∈ {consent_withdrawal, objection, not_necessary}`
>    (initiated by the data subject), `requester` or `authorizer` is
>    required; a resolvable `request_ref.digest` earns the higher
>    `evidence_grade` (otherwise downgraded to `declared`).
> - **Subject-initiated determination includes
>    `change_reason.code` (A-F6, Isaac ruling 2026-12-26)**: the
>    data-subject-initiated determination is likewise carried by
>    `change_reason.code` — `change_reason.code ∈ {consent_withdrawal,
>    objection, not_necessary}` triggers the same
>    `requester`/`authorizer` requirement (treated the same as
>    `actors[].basis`); the `code` enum stays as-is, adding no
>    subject-initiated-specific codes (a tightening would be a
>    normative change, proposed separately), eliminating the
>    implementation-stricter-than-SPEC fork.
> - Automated policy execution requires `basis = policy_evaluation`,
>    plus the §1.3.1 `retention_window` schedule/obligation basis
>    (`obligation_ref`; a full `policy_ref` is a v2/profile candidate,
>    provisionally linked to `retention_window` in v1), and records a
>    GDPR Art. 22-style human-intervention/appeal statement in the
>    receipt `limitations`.
> - **Privacy note**: any publicly witnessed artifact MUST note the
>    actor-key observability risk in `limitations`.
>
> **Record-level supersession**: correction semantics = a new record +
> a tombstone on the old record, with the old value remaining
> addressable by its own digest (no silent overwrite). The receipt-layer
> `supersedes` (hex64, §1.2.2) is unchanged; the optional
> `superseded_by: {target_id: <string>, receipt_id: <hex64>}` is a
> backward pointer (derived from a chain walk, or stated explicitly).
> Chain validation follows §1.2.2: hop-by-hop toward the origin,
> checking existence and digest; a broken chain → `ok:false`
> (fail-closed); historical receipts stay immutable.
>
> **Third-party replay (`journal_pos` / `witness_refs`)**:
> tombstones/receipts MAY carry
> `journal_pos: {line: <int>, prev_digest: <hex64>, chain_digest: <hex64>}`,
> letting a third party replay the `tombstones.jsonl` reconciliation
> order and detect rollback (absolute time still anchors to the
> RFC 3161 TSA token as the external clock); and MAY carry
> `witness_refs: [{type: rfc3161_tsa | registry_record |
> public_erasure_list, ref: <string>}]` (`public_erasure_list` is a
> deployment choice, not mandated in v1). **Rollback rejection**: if
> the load/verify path finds a tombstone set failing monotonic replay
> (a missing `journal_pos` line number or a `chain_digest` mismatch),
> the affected property verdict MUST be recorded as `void` (§1.2.10)
> and MUST NOT be recorded as `pass`.
<details><summary>原文（中文）</summary>

> Tombstone 同 deletion receipt body 可帶 additive optional `actors` 區塊同 `change_reason`，分開 `who`（實際執行/操作者）同 `on_behalf_of`（授權/委託對象）。L4 root keypair 只證明 root 簽過名，**唔自動提供 actor 級身分**。
>
> ```yaml
> actors:
>   - role: requester | authorizer | executor | witness
>     who: {key_id: <string>, did: <string, optional>, name: <string, optional>}
>     on_behalf_of: {key_id: <string>, did: <string, optional>}   # optional
>     basis: consent_withdrawal | legal_obligation | legal_claims | not_necessary |
>            illegality | child_data | objection | retention_expiry | policy_evaluation | correction
>     request_ref:                                                 # optional
>       digest: <hex64>
>       artifact_ref: <string>
>       source: dsar | controller_instruction | policy_engine | court_order | regulator
>     act_chain: [<nested delegation>]                             # optional
> change_reason:
>   code: <同上 basis enum>
>   text: <string>
> ```
>
> `basis` 前六項對應 GDPR Art. 17(1)(a)–(f) 刪除理由；後四項覆蓋到期、自動政策、更正同行政依據。
>
> **Enforcement 紀律**：
> - `actors` 入面 MUST 有且只有一個 `executor`；喺 L2+，`executor.who.key_id` 必須對應簽名 root key（經 registry / out-of-band anchor 綁定，§1.2.6 / §1.2.7）。
> - 當 `basis ∈ {consent_withdrawal, objection, not_necessary}`（資料主體主動發起）時，`requester` 或 `authorizer` 必填；`request_ref.digest` 可解析先俾高 `evidence_grade`（否則降為 `declared`）。
> - **Subject-initiated 判定計入 `change_reason.code`（A-F6，Isaac 裁決 2026-12-26）**：資料主體主動發起嘅判定一併由 `change_reason.code` 計入——`change_reason.code ∈ {consent_withdrawal, objection, not_necessary}` 觸發同一個 `requester`/`authorizer` 必填要求（同 `actors[].basis` 同等對待）；`code` 枚舉維持現狀，唔新增 subject-initiated 專用碼（收緊屬 normative 變更，另行提案），消除實作嚴於 SPEC 嘅分岔。
> - 自動政策執行要求 `basis = policy_evaluation`，並附 §1.3.1 `retention_window` 嘅排程/義務依據（`obligation_ref`；完整 `policy_ref` 屬 v2/profile 候選，v1 以 `retention_window` 暫連），並喺 receipt `limitations` 記錄 GDPR Art. 22 式人工介入/申訴保障聲明。
> - **私隱聲明**：任何公開見證 artifact 必須喺 `limitations` 提示 actor key 可觀測性風險。
>
> **Record-level supersession**：更正語意 = 新 record + 舊 record tombstone，舊值以自身 digest 保持可定址（無靜默覆寫）。Receipt 層 `supersedes`（hex64，§1.2.2）維持不變；可選 `superseded_by: {target_id: <string>, receipt_id: <hex64>}` 係向後指針（由 chain walk 推導或明記）。Chain 驗證沿用 §1.2.2：向 origin 方向逐跳核對存在性同 digest；斷鏈 → `ok:false`（fail-closed），歷史 receipt 保持 immutable。
>
> **第三方 replay（`journal_pos` / `witness_refs`）**：tombstone/receipt 可帶 `journal_pos: {line: <int>, prev_digest: <hex64>, chain_digest: <hex64>}`，令第三方可以重放 `tombstones.jsonl` 對帳順序、偵測回滾（絕對時間仍以 RFC 3161 TSA token 為外部時鐘錨）；並可帶 `witness_refs: [{type: rfc3161_tsa | registry_record | public_erasure_list, ref: <string>}]`（`public_erasure_list` 係部署選擇，非 v1 強制）。**Rollback rejection**：load / verify path 若發現 tombstone set 未能通過 monotonic replay（`journal_pos` 缺號或 `chain_digest` 不符），相關 property 裁決 MUST 記為 `void`（§1.2.10），MUST NOT 記為 `pass`。
</details>


### 1.3 Consent inheritance (UMP) + cross-profile consistency

UMP's `consent{retention, exportable, redact}` is inherited verbatim;
MBCP adds one requirement: a consent violation = conformance failure
(a warning is not enough).

**Boundary of UMP `consent.retention` (A-46 PINNED, Isaac ruling
2026-12-16)**: `consent.retention` remains the verbatim, inherited
source-side retention annotation (an opaque string); v1 does **no**
time-format or expiry adjudication on that string and adds **no
`expires_at` / grant-validity field**. Machine-readable retention
periods, expiry evaluation, and hold state are expressed by the
manifest/bundle-level `retention_window` (§1.3.1).
<details><summary>原文（中文）</summary>

### 1.3 consent 繼承（UMP）+ 跨 profile 一致
UMP `consent{retention, exportable, redact}` 原樣繼承；MBCP 額外要求：consent 違反 = conformance fail（唔係 warning）。

**UMP `consent.retention` 邊界（A-46 PINNED，Isaac 裁決 2026-12-16）**：`consent.retention` 維持原樣繼承嘅來源保留標註（不透明 string），v1 **唔對其字串做時間格式或過期裁決**，亦**唔新增 `expires_at` / grant-validity 欄位**。機讀保存期限、到期評估同 hold 狀態由 manifest/bundle 層 `retention_window`（§1.3.1）表達。
</details>


### 1.3.1 `retention_window` (v1 manifest/bundle-level retention scheduling; Isaac ruling 2026-12-16)
<details><summary>原文（中文）</summary>

### 1.3.1 `retention_window`（v1 manifest/bundle 層保存期限排程；Isaac 裁決 2026-12-16）
</details>


> The manifest/bundle level MAY carry an additive optional
> `retention_window` (optional in the v0 schema; runtime evaluation
> and verification landed in R3-b3, see §3.1):
>
> ```yaml
> retention_window:
>   trigger:
>     type: record_created | last_review | last_modified | bundle_issued | external_date | metadata_ref
>     ref: <string, optional>
>   duration:
>     number: <int > 0 | null>
>     unit: days | weeks | months | years | null
>     none: <bool>                          # true = NO RETENTION PERIOD
>   deadline_type: absolute_date | relative_offset | event_driven | statutory_external
>   statutory_ref: <string, optional>
>   disposition: erase | destroy | review | transfer | retain_permanently | retain_on_hold
>   obligation_ref: <string, optional>
>   hold:
>     active: <bool>
>     mandate: <string>
>     lifted_by: <receipt_id, optional>
>   confirmation_period: {number: <int>, unit: days | weeks | months | years}
>   due_date: <rfc3339>                     # computed: derived from trigger + duration
>   confirmation_due_date: <rfc3339>        # computed: disposition-confirmation deadline
>   overdue_since: <rfc3339, optional>
>   overdue_alerts: [<rfc3339>, ...]
> ```
>
> - `deadline_type` uses the four full-value names (`absolute_date` /
>    `relative_offset` / `event_driven` / `statutory_external`) to
>    avoid confusion with the single `due_date` field; `duration` is a
>    mandatory `{number, unit, none}` structure (`none: true` = no
>    retention period). `hold` is the first-class representation of
>    "retained-under-obligation / restricted processing".
> - **Single-schedule discipline**: at most one live `retention_window`
>    per id at any time; a second live schedule is rejected at the
>    build path, with no undefined duty-conflict arbitration.
> - **Fixed-on-apply**: once `due_date` is computed and applied, the
>    schedule is fixed (fixed-on-apply); the receipt points at the
>    then-effective fixed schedule version via the optional
>    `schedule_digest` (hex64).
<details><summary>原文（中文）</summary>

> Manifest/bundle 層可帶 additive optional `retention_window`（v0 schema 選填；運行時評估同驗證落地屬 R3-b3，見 §3.1）：
>
> ```yaml
> retention_window:
>   trigger:
>     type: record_created | last_review | last_modified | bundle_issued | external_date | metadata_ref
>     ref: <string, optional>
>   duration:
>     number: <int > 0 | null>
>     unit: days | weeks | months | years | null
>     none: <bool>                          # true = NO RETENTION PERIOD
>   deadline_type: absolute_date | relative_offset | event_driven | statutory_external
>   statutory_ref: <string, optional>
>   disposition: erase | destroy | review | transfer | retain_permanently | retain_on_hold
>   obligation_ref: <string, optional>
>   hold:
>     active: <bool>
>     mandate: <string>
>     lifted_by: <receipt_id, optional>
>   confirmation_period: {number: <int>, unit: days | weeks | months | years}
>   due_date: <rfc3339>                     # computed：由 trigger + duration 計出
>   confirmation_due_date: <rfc3339>        # computed：處置確認期限
>   overdue_since: <rfc3339, optional>
>   overdue_alerts: [<rfc3339>, ...]
> ```
>
> - `deadline_type` 採四值全名（`absolute_date` / `relative_offset` / `event_driven` / `statutory_external`），避免同單一 `due_date` 欄位混淆；`duration` 強制 `{number, unit, none}` 結構（`none: true` 表示無保存期限）。`hold` 係「retained-under-obligation / restricted processing」嘅一級表示。
> - **單一排程紀律**：同一 id 同時只准有一個 live `retention_window`；第二個 live schedule 喺 build path 拒收，唔引入未定義嘅 duty-conflict 仲裁。
> - **Fixed-on-apply**：`due_date` 一經計算並套用，schedule 即固定（fixed-on-apply）；receipt 以可選 `schedule_digest`（hex64）指向當時生效嘅固定排程版本。
</details>


### 1.4 Canonicalization: normalize structure only, never values

- Canonical-form guarantees: object keys recursively sorted (UTF-8
  code-point byte order), no extraneous whitespace, NaN/Infinity
  rejected.
- **Values preserved verbatim**: user strings — including the
  sub-second precision and UTC offset of RFC3339 timestamps — are
  never rewritten. Canonicalization normalizes **structure** only;
  `json.loads(canonical_bytes(x)) == x` holds for all conforming
  values (parse-back equality; tested). Rewriting timestamps would
  destroy event-ordering information — lossy, and prohibited.
- **String encoding**: canonical JSON emits UTF-8 characters directly
  (`ensure_ascii=false` semantics); non-ASCII characters are not
  `\uXXXX`-escaped. Both encodings are legal JSON but produce
  different digests — for cross-implementation digest reconciliation
  (L2/L4), this sentence governs.
- The content-digest tiebreak for manifest ordering uses the SHA-256
  of this canonical form.
<details><summary>原文（中文）</summary>

### 1.4 Canonicalization：只 normalize 結構，唔 normalize 值
- Canonical form 保證：object keys 遞歸排序（UTF-8 code point byte order）、無多餘 whitespace、拒 NaN/Infinity。
- **值原樣保留（verbatim）**：user strings——包括 RFC3339 timestamps 嘅 sub-second precision 同 UTC offset——一律唔改寫。Canonicalization 只 normalize **結構**；`json.loads(canonical_bytes(x)) == x` 對所有 conforming values 成立（parse-back equality，有測試）。Timestamp 改寫會摧毀事件次序資訊，屬 lossy，禁止。
- **字串編碼**：canonical JSON 直接輸出 UTF-8 字元（`ensure_ascii=false` 語意），非 ASCII 字元唔做 `\uXXXX` escape。兩種編碼都係合法 JSON 但 digest 唔同——跨實作 digest 對帳（L2/L4）以本句為準。
- Manifest 排序嘅 content-digest tiebreak 用呢個 canonical form 嘅 SHA-256。
</details>

### 1.5 Load-time validation (SC-SCHEMA)

`load()` performs **structural** validation of the input:
- **Unknown extra fields → passthrough retained** (P3 unknown-field
  retention): any additional fields on a record are retained verbatim
  in the output.
- **Malformed structure → `LoadValidationError`** (not
  KeyError/TypeError): missing required fields, wrong types, illegal
  enum values, or an `integrity.digest` that is not 64 lowercase hex
  characters — all rejected.
- **Build-path manifest requirements / load-path boundary (A-40
  PINNED, Isaac ruling 2026-12-16)**: `build_bundle`/`validate_bundle`
  (build path) require the manifest to carry all four keys `bundle`,
  `mbcp_version`, `records`, `tombstones` (a missing key = build-path
  error; empty arrays are legal). The load path stays a tolerant
  reader, but the boundary is fixed per field: a manifest missing
  `bundle` or `bundle.id` → `LoadValidationError` (the ordering key is
  required; an empty string `""` substitute is not accepted); missing
  `mbcp_version` → tolerated on the load path; missing
  `records`/`tombstones` → tolerated as empty lists (P3). All four
  keys remain mandatory on the build path — the asymmetry is explicit
  design, not an omission.
- **`load_policy.max_chars` minimum 1 (v0.1 audit tightening)**: 0
  would zero out an entire priority class (one hostile record
  silently destroying all critical memory — an availability attack
  surface). The build path rejects 0/negative values; the load path
  rejects them too (`LoadValidationError`) — blocked on both sides,
  not relying on producer discipline.
- **Id grammar (v0.1 audit tightening; covers the record id)**:
  `record.id` and `bundle.id` share one grammar — record
  `^[A-Za-z0-9._:-]{1,128}$` (bundle 64:
  `^[A-Za-z0-9._-]{1,64}$`; `..` rejected). **`:` is explicitly legal
  (v0.1 ruling)**: importer namespace prefixes (`chatgpt:<conv-id>`,
  `hermes-sess:<id>`) are the correct shape for a source tag embedded
  in an id; `:` carries no traversal/NFC/filename risk (a record id
  never becomes a filename). **All id comparison first applies Unicode
  NFC normalization + ASCII case-insensitivity** (tombstone
  `target_id` vs record id, duplicate resolution, write boundary — the
  grammar allows only ASCII, so case variants are a pure-ASCII issue;
  v0.1 Batch 3 ruling closed the case-residue gap); ids are still
  stored verbatim (normalize/casefold is comparison semantics, never
  a rewrite).
- Strict schema validation (`additionalProperties: false`) applies
  only to the **build path** (`build_bundle`/`validate_*`); the load
  path is a tolerant reader.
<details><summary>原文（中文）</summary>

### 1.5 Load-time validation（SC-SCHEMA）
`load()` 對 input 做**結構性**驗證：
- **Unknown extra fields → passthrough retained**（P3 unknown-field retention）：record 任何額外欄位原樣保留喺輸出。
- **Malformed structure → `LoadValidationError`**（唔係 KeyError/TypeError）：缺 required fields、類型錯、enum 值唔合法、`integrity.digest` 唔係 64 位小寫 hex，一律 reject。
- **Build path manifest 必填 / Load path 邊界（A-40 PINNED，Isaac 裁決 2026-12-16）**：`build_bundle`/`validate_bundle`（build path）要求 manifest 帶齊 `bundle`、`mbcp_version`、`records`、`tombstones` 四個 keys（缺 key = build-path error；空 array 合法）。Load path 保持 tolerant reader，但邊界分欄位寫死：manifest 缺 `bundle` 或 `bundle.id` → `LoadValidationError`（排序 key 必填，唔接受空字串 `""` 替代）；缺 `mbcp_version` → load path 容忍；缺 `records`/`tombstones` → 容忍成空 list（P3）。Build path 四 keys 仍全部必填——不對稱係明文設計，唔係遺漏。
- **`load_policy.max_chars` 最少 1（v0.1 audit 收緊）**：0 會清零整個 priority class（一條 hostile record 靜默滅掉所有 critical 記憶，availability 攻擊面）。Build path 拒收 0/負值；load path 同樣拒收（`LoadValidationError`）——兩邊都堵，唔靠 producer 自律。
- **Id grammar（v0.1 audit 收緊，涵蓋 record id）**：`record.id` 與 `bundle.id` 同一 grammar——record `^[A-Za-z0-9._:-]{1,128}$`（bundle 64：`^[A-Za-z0-9._-]{1,64}$`；`..` 拒收）。**`:` 明文合法（v0.1 裁定）**：importer namespace prefix（`chatgpt:<conv-id>`、`hermes-sess:<id>`）係來源標識內嵌 id 嘅正確形狀；`:` 無 traversal/NFC/filename 風險（record id 唔會變檔名）。**所有 id 比對前先 Unicode NFC normalize + ASCII case-insensitive**（tombstone `target_id` vs record id、duplicate resolution、write boundary——grammar 只容 ASCII，case 變體係純 ASCII 問題；v0.1 Batch 3 裁定收埋 case 殘餘）；id 儲存仍然 verbatim（normalize/casefold 係比對語意，唔係改寫）。
- 嚴格 schema validation（`additionalProperties: false`）只用於 **build path**（`build_bundle`/`validate_*`）；load path 係 tolerant reader。
</details>


### 1.6 Integrity digest (SC-INT)

- `load()` verifies every record's `integrity.digest` (SHA-256 of the
  canonical body); **a digest mismatch → the record is dropped** (it
  is never loaded as-is).
- After `truncate_last` truncates a body: re-digest (the digest
  becomes the SHA-256 of the truncated body) **and mark**
  `integrity.truncated = true`. No remaining budget (or a non-string
  body) → the whole record is dropped. (The "non-string body" branch
  is unreachable after §1.5 validation and is kept as defensive
  semantics: if the load path ever relaxes validation, a non-string
  body is dropped, not rejected.)
- **Truncation budget accounting**: a truncated record consumes its
  post-truncation length (i.e. the class's entire remaining budget) —
  the budget counts "how much was accepted", not "how much existed",
  so after a truncation no further record of the class can load.
- The v0.1 digest-drop was silent (determined a v0.1 conformance
  defect; source: external conformance review by James He,
  2026-11-16); **v0.2 API amendment 1 (2026-11) introduced the
  dropped-ids channel**: record ids dropped for digest-verification
  failure (including a copy with `lifecycle:"deleted"` whose digest
  fails — it produces no deletion signal) and for a non-string body
  are all listed in `LoadResult.dropped_ids` (see §3a) — dropped-ids
  are reported, not silently discarded. Policy filtering (tombstone /
  lifecycle deletion / budget skip / truncate_last with no remaining
  budget) is not part of dropped-ids. Dropped-ids is a reporting
  channel, not an interception or reconstruction mechanism.
<details><summary>原文（中文）</summary>

### 1.6 Integrity digest（SC-INT）
- `load()` 驗證每個 record 嘅 `integrity.digest`（SHA-256 of canonical body）；**digest 唔 match → 該 record 被 drop**（唔會原樣載入）。
- `truncate_last` 截斷 body 之後：re-digest（digest 改為 truncated body 嘅 SHA-256）**兼 mark** `integrity.truncated = true`。冇剩餘預算（或 body 非 string）→ 成個 record drop。（「body 非 string」分支喺 §1.5 驗證後不可達，保留為防禦性語意：若未來 load path 放寬驗證，非 string body 嘅行為係 drop 唔係 reject。）
- **截斷預算計量**：truncated record 消耗嘅係截斷後長度（即用晒該 class 剩餘預算）——預算計「收貨幾多」唔計「原本有幾多」，截斷後同 class 冇再有多 record 可以載入。
- v0.1 digest-drop 為靜默（已釐定為 v0.1 conformance defect，來源：2026-11-16 外部 conformance 審查 James He）；**v0.2 API amendment 1（2026-11）落實 dropped-ids 通道**：digest 驗證失敗嘅 record（含 `lifecycle:"deleted"` 而 digest 失敗嘅 copy——佢唔產生刪除訊號）同 non-string body drop 嘅 id，全部列入 `LoadResult.dropped_ids`（見 §3a）——dropped-ids are reported, not silently discarded。政策過濾（tombstone / lifecycle 刪除 / budget skip / truncate_last 冇剩餘）唔屬 dropped-ids。dropped-ids 係報告通道，唔係攔截或重建機制。
</details>


## 2. Conformance levels (MBCP tiers)

> **v0.1 audit tightening note (2026-11-08, approved by Isaac)**: a
propagation pack's `pack_digest` includes the `source_root` (not only
the tombstone digest list) — the same tombstone set from two different
source roots is two different packs and MUST NOT collide into a single
ack (audit §7). Schema `propagation-pack.v0` updated in the same
change.

| Level | Requirements |
|---|---|
| P0 | UMP L0 (parse/emit) plus faithful execution of this spec's `load_policy` (deterministic round-trip) |
| P1 | P0 + tombstone-first import + L1/L2 deletion |
| P2 | P1 + L3/L4 (proof-of-reach + erasure receipt) = **badge tier** (deletion propagation is the assurance users and regulators actually test) |
| P3 | P2 + meta-validation (unknown-field retention) + all cross-bundle conflict fixtures passing |

<details><summary>原文（中文，翻譯前原樣保留）</summary>

## 2. Conformance 等級（MBCP 層）

> **v0.1 audit 收緊註記（2026-11-08，Isaac 批準）**：propagation pack 嘅 `pack_digest` 計入 `source_root`（唔只 tombstone digest list）——唔同 source root 嘅同一 tombstone set 係唔同 pack、唔可以撞同一 ack（audit §7）。schema `propagation-pack.v0` 同步。

| 級 | 要求 |
|---|---|
| P0 | UMP L0（parse/emit）+ 本 spec load_policy 忠實執行（deterministic round-trip） |
| P1 | P0 + tombstone-first import + L1/L2 刪除 |
| P2 | P1 + L3/L4（proof-of-reach + erasure receipt）= **badge 級**（刪除傳播係用戶同 regulator 真正會測嘅保證） |
| P3 | P2 + meta-validation（unknown-field retention）+ cross-bundle conflict fixtures 全過 |
</details>


## 3. The test suite (the suite is the product)

> **R1 starter-kit amendment (2026-11-23, Isaac approved Q1–Q6;
> origin: RFC_starter_kit.md)**: this section adds three normative
> items — the scenario `level` field, the expected-failures baseline,
> and the runner entry-contract shapes. The corresponding starter-kit
> worker rounds (K1–K3) landed them; before landing, the adapter
> module was the only defined entry shape (see §3a).

- Scenarios are versioned (`tests/scenarios/*.yaml`); each scenario:
  input bundles → deterministic expected outcome. Files use a
  JSON-syntax subset of YAML 1.2 (JSON ⊂ YAML 1.2), keeping the runner
  pure stdlib.
- The runner (`tools/run_scenarios.py`) **uses the public API only**
  (`mbcp.load` / `mbcp.import_bundle` / `mbcp.canonical_bytes`), with
  no white-box imports; it is re-runnable bidirectionally against any
  conforming implementation and emits a per-implementation report
  (fail set + scenario IDs).
- **Scenario expect-comparison semantics** (the compare mode of each
  field is stated explicitly in the scenario file; implicit
  conventions are not accepted):
  - `record_ids`: exact ordered comparison (list equality).
  - `bodies`: matched per id; each id's body must be exactly equal.
  - `digests_valid: true`: every output record's `integrity.digest`
    == SHA-256(canonical(output body)) (after truncation re-digest).
  - `digests`: per-id exact digest comparison — `{id: hex}`; the
    output `integrity.digest` of every listed id MUST be
    character-for-character equal (load-03 uses this to pin the
    raw-UTF8 canonical bytes).
  - `truncated`: exact ordered comparison.
  - `tombstones`: **only the keys listed in the scenario file's
    explicit `compare:` field are compared** (e.g.
    `compare: ["target_id","reason","derived_artifacts"]`) — keys not
    listed are not compared.
  - Fields absent from `expect` are never compared.
- **Test-count guard** (`tools/test_count_guard.sh`): the total count
  of tests = the number of `def test_` definitions in `tests/test_*.py`
  + the number of `tests/scenarios/*.yaml` files; a drop of this count
  between any two refs without a spec revision = CI failure.
  `--self-test` uses `fixtures/deliberate_violation/` to build a
  doctored tree with one test removed and proves the gate actually
  fires (protection against false green).
- **Scenario `level` field (R1 amendment; enum revised in the
  2026-12-08 K1 round, A-42 ruling (ii))**: every scenario file carries
  a top-level `level` field (`"core"` | `"harness"`) — the core tier is
  the scenario set whose whole run needs only the §3a entry contract
  (the runner imports nothing beyond the four §3a callables); the
  harness tier is the set requiring the L1–L4 contract surface
  (separate runner entry). **The mapping between this and the §2
  P0–P3 levels is pinned by the level crosswalk table (R3 RFC scope;
  the SPEC does not pre-pin it before that work starts).** This is an
  additive field — `level` is not part of the expect-comparison
  semantics; the K1 round (a314f6f) stamped it into every file
  (23 core / 7 harness).
- **Expected-failures baseline (R1 amendment)**: an external
  implementation MAY submit a versioned declaration list (each entry =
  scenario id + reason + date). The runner MUST check it
  bidirectionally: an undeclared failure = fail; **a declared entry
  that actually passes is also a fail** (protection against a stale
  baseline). The baseline MUST NOT apply to badge claims: an
  implementation claiming P2 (§2 badge tier) MUST have zero declared
  failures in its P2 subset. In the report, the baseline is worded
  "self-check (with declared known-failures)", never "passing".
- Quality metric: dual-model fail-set overlap (Kimi K3 generation /
  GLM independent verification); overlap = blind-spot alarm.

### 3.1 `retention_window` and the erasure-property verification face (R3-b3 landing scope)

> This section records the two-stage enforcement points of
> §1.2.9–§1.2.11 and §1.3.1, and the scenario/property-level
> verification face; the corresponding runtime and fixture
> implementations belong to R3-b3.
>
> **Stage one: runtime evaluation / execution (enforcement points)**
> 1. `delete()`: evaluates the target record's schedule expiry /
>    overdue state; if `hold.active == true` or
>    `disposition == retain_permanently`, the write boundary MUST
>    refuse the tombstone/destruction flow (a held record is never
>    destroyed).
> 2. Bundle build / checkpoint: evaluates upcoming deadlines and
>    recomputes `due_date` / `confirmation_due_date`; once `due_date`
>    is computed and applied, the schedule is fixed
>    (fixed-on-apply, §1.3.1), and the receipt points at the
>    then-effective version via `schedule_digest`.
> 3. `load()`: emits a warning for bundles past their confirmation
>    date (`now > confirmation_due_date` with disposition not
>    completed) (this does not change record retention unless a
>    tombstone applies separately).
> 4. Overdue confirmation: once `confirmation_due_date` passes without
>    confirmation, the system records `overdue_since` and
>    `overdue_alerts` (proactive + traceable).
>
> **Stage two: independent verification (verification)**
> - The verifier recomputes `due_date` from `trigger + duration`;
>   only a match earns `evidence_grade = recomputed`; trusting the
>   producer's declaration alone is `declared`.
> - Checks that disposition executed before `confirmation_due_date`,
>   or that the overdue state was honestly recorded.
> - Checks that no destruction happened while `hold.active == true`;
>   `lifted_by` resolves to a valid receipt.
> - Checks that the receipt's `schedule_digest` matches the fixed
>   schedule applied at the time.
> - Reconciles cross-copy disposition against propagation packs and
>   acks (§1.2.7 / §1.2.8) as secondary-source evidence.
>
> **Scenario / property-level verification face (R3-b3)**:
> harness-tier `retention_window` fixtures cover `due_date`
> recomputation, active-hold refusal of destruction, and overdue
> recording; erasure-property-report fixtures cover P1–P7 — for an L1
> receipt with no anchor, P5/P6/P7 MUST be `not-exercised` with a
> `cause` and MUST NOT read `pass` (§1.2.10); when a tombstone set
> fails monotonic replay, the affected property is `void` (§1.2.11).
> The scenario runner's own expect comparison remains binary
> pass/fail (§3).

### §3a Public API contract (cross-implementation contract)

The cross-implementation contract is exactly the functions below;
everything else (build-path helpers) is outside the contract and
implementations are free.

- `load(bundles) -> LoadResult`: input is a list of manifest dicts;
  returns a `LoadResult` dataclass with two named fields — `records`
  (a list of record dicts, verbatim with unknown fields, truncation
  applied, order deterministic per §1.1) and `dropped_ids` (a sorted,
  deduplicated, NFC-normalized id `list[str]`: record ids dropped for
  digest-verification failure — including a copy with
  `lifecycle:"deleted"` whose digest fails — and for a non-string
  body; when the same id has both a merge winner and a dropped copy,
  the id appears in both). **Dropped ids are reported, not silently
  discarded.** Policy filtering (tombstone / lifecycle deletion /
  budget skip / truncate_last with no remaining budget) does not enter
  `dropped_ids`. Structural errors → `LoadValidationError`; merge
  conflicts → `MergeConflict`; budget errors → `BudgetExceeded`.
- `import_bundle(store, bundle) -> {"records": [...],
  "tombstones": [...]}`: returns a **new** state dict; it MUST NOT
  mutate `store` or `bundle`; the store is a same-shaped dict.
- `canonical_bytes(value) -> bytes`; `canonical_sha256(value) -> str`
  (SHA-256 hex over the canonical bytes, lowercase).
- A scenario runner (`tools/run_scenarios.py` and any third-party
  runner) MAY only use these functions to adjudicate the inputs;
  expect-comparison semantics are in the section above.
- **Entry-contract shapes (R1 amendment)**: an external implementation
  connects to the runner through one of two legal shapes — (i) a
  Python adapter module (exposing the four callables above with the
  signatures of this section) as the primary contract; (ii) a
  subprocess JSON protocol (stdin/stdout JSON request-response,
  language-neutral) as a formally defined alternative. The protocol's
  JSON schema is defined by the starter kit (`starter_kit/PROTOCOL.md`,
  K1-round deliverable) and pinned in `KIT_MANIFEST.json`; before K1
  landed, (i) was the only defined shape. A REST wrapper is out of
  scope for v1 (RFC R1 Q3-B ruling).

<details><summary>原文（中文，翻譯前原樣保留；§3.2 已係英文，唔喺本 block）</summary>

## 3. 測試套件（suite 即產品）

> **R1 starter-kit 修訂（2026-11-23，Isaac 批 Q1–Q6；origin：RFC_starter_kit.md）**：本節新增三項 normative——scenario `level` 欄位、expected-failures baseline、runner 入場契約形態。對應 starter kit worker rounds（K1–K3）落地；未落地前 adapter module 為唯一已定義入場形態（見 §3a）。

- Scenarios versioned（`tests/scenarios/*.yaml`）；每個 scenario：input bundles → deterministic expected outcome。檔案係 YAML 1.2 嘅 JSON syntax 子集（JSON ⊂ YAML 1.2），令 runner 保持純 stdlib。
- Runner（`tools/run_scenarios.py`）**只用 public API**（`mbcp.load` / `mbcp.import_bundle` / `mbcp.canonical_bytes`），無 white-box imports；對任何 conforming 實作可雙向重跑；輸出 per-implementation report（fail set + scenario IDs）。
- **Scenario expect 比對語意**（每個欄位嘅 compare mode 喺 scenario 檔明文，唔接受隱式約定）：
  - `record_ids`：精確有序比對（list equality）。
  - `bodies`：按 id 對照；每個 id 嘅 body 精確相等。
  - `digests_valid: true`：所有輸出 records 嘅 `integrity.digest` == SHA-256(canonical(輸出 body))（截斷 re-digest 後）。
  - `digests`：per-id 精確 digest 比對——`{id: hex}`，每個列出 id 嘅輸出 `integrity.digest` 必須逐字元相等（load-03 用此鎖死 raw-UTF8 canonical bytes）。
  - `truncated`：精確有序比對。
  - `tombstones`：**只比對 scenario 檔明文 `compare:` 欄位清單入面嘅 keys**（例如 `compare: ["target_id","reason","derived_artifacts"]`）——未被列嘅 keys 唔比對。
  - 未喺 expect 出現嘅欄位一律唔比對。
- **Test-count guard**（`tools/test_count_guard.sh`）：count 全部測試 = `tests/test_*.py` 嘅 `def test_` 數目 + `tests/scenarios/*.yaml` 檔案數；任何 ref 之間數目下跌而無 spec 修訂 = CI fail。`--self-test` 用 `fixtures/deliberate_violation/` 整一個刪咗測試嘅 doctored tree，證明個 gate 真係會 fail（防假綠）。
- **Scenario `level` 欄位（R1 修訂；2026-12-08 K1 round 修訂枚舉，A-42 裁決 (ii) 落地）**：每個 scenario 檔帶 top-level `level` 欄位（`"core"` | `"harness"`）——core tier = 全程只需 §3a entry contract 嘅 scenario 集（runner 對 §3a 四可呼叫以外零 import）；harness tier = 需要 L1–L4 契約面嘅 scenario 集（獨立 runner 入口）。**同 §2 P0–P3 等級嘅對應關係由等級對照表釘（R3 RFC scope，未開筆前 SPEC 唔預先釘）**。呢個係 additive 欄位——`level` 唔屬 expect 比對語意範圍；K1 round（a314f6f）已逐檔補標（23 core / 7 harness）。
- **Expected-failures baseline（R1 修訂）**：外部實作可提交 versioned 申報清單（每項 = scenario id + reason + 日期）。Runner 必須雙向核對：未申報而 fail = fail；**申報咗但實際 pass 亦都 = fail**（防 stale baseline）。Baseline 唔適用於 badge 聲明：對外宣稱 P2（§2 badge 級）嘅實作，佢 P2 子集必須零申報 fail。Baseline 欄位喺報告措辭為「self-check (with declared known-failures)」，唔用「passing」。
- 品質指標：雙模型 fail-set 重疊度（Kimi K3 生成 / GLM 獨立驗證）；重疊 = 盲區警報。

### 3.1 `retention_window` 同 erasure property 驗證面（R3-b3 落地範圍）

> 本節記錄 §1.2.9–§1.2.11 同 §1.3.1 嘅兩段式 enforcement 點同 scenario/property 級驗證面；對應 runtime 同 fixture 實作屬 R3-b3。
>
> **第一段：運行時評估 / 執行（enforcement points）**
> 1. `delete()`：評估目標記錄嘅 schedule 到期/逾期狀態；若 `hold.active == true` 或 `disposition == retain_permanently`，write boundary 拒絕 tombstone/銷毀流程（held record 絕不可銷毀）。
> 2. Bundle build / checkpoint：評估 upcoming deadlines、重算 `due_date` / `confirmation_due_date`；`due_date` 一經計算並套用，schedule 即固定（fixed-on-apply，§1.3.1），receipt 以 `schedule_digest` 指向當時生效版本。
> 3. `load()`：對已逾期（`now > confirmation_due_date` 且未完成處置）嘅 bundle 發出警告（唔改變現有 record 去留，除非另有 tombstone）。
> 4. 逾期確認：超過 `confirmation_due_date` 未確認時記 `overdue_since` 同 `overdue_alerts`（proactive + traceable）。
>
> **第二段：獨立驗證（verification）**
> - Verifier 由 `trigger + duration` 重算 `due_date`，相符先俾 `evidence_grade = recomputed`；只信 producer 申報則為 `declared`。
> - 檢查處置喺 `confirmation_due_date` 前執行，或已如實記錄逾期狀態。
> - 檢查 `hold.active == true` 期間無銷毀；`lifted_by` 可解析至有效 receipt。
> - 檢查 receipt 內 `schedule_digest` 同當時套用嘅固定排程一致。
> - 跨副本處置以 propagation pack 同 ack 對帳（§1.2.7 / §1.2.8）作為 secondary-source 證據。
>
> **Scenario / property 級驗證面（R3-b3）**：harness-tier `retention_window` fixture 覆蓋重算 `due_date`、active hold 拒絕銷毀同逾期記錄；erasure property report fixture 覆蓋 P1–P7——對無 anchor 嘅 L1 receipt，P5/P6/P7 必須係 `not-exercised` 附 `cause`，絕唔出現 `pass`（§1.2.10）；tombstone set 未能通過 monotonic replay 時相關 property 為 `void`（§1.2.11）。Scenario runner 本身嘅 expect 比對仍為二元 pass/fail（§3）。

### §3a 公開 API 契約（cross-implementation contract）

跨實作契約只有三個函數；其餘（build-path helpers）唔屬契約，各實作自由。

- `load(bundles) -> LoadResult`：輸入 manifest dict list；回傳 `LoadResult` dataclass，兩個 named fields——`records`（record dict list，verbatim 含 unknown fields、截斷已套用、順序 deterministic §1.1）同 `dropped_ids`（sorted + dedup + NFC-normalized 嘅 id `list[str]`：digest 驗證失敗——含 `lifecycle:"deleted"` 而 digest 失敗嘅 copy——同 non-string body 而被 drop 嘅 record id；同 id 既有 merge winner 又有被 drop copy 時，該 id 兩邊都出現）。**dropped-ids are reported, not silently discarded。** 政策過濾（tombstone / lifecycle 刪除 / budget skip / truncate_last 冇剩餘）唔入 `dropped_ids`。結構錯 → `LoadValidationError`；merge 衝突 → `MergeConflict`；budget error → `BudgetExceeded`。
- `import_bundle(store, bundle) -> {"records": [...], "tombstones": [...]}`：回傳**新**狀態 dict，唔 mutate `store` 或 `bundle`；store 係同結構 dict。
- `canonical_bytes(value) -> bytes`；`canonical_sha256(value) -> str`（canonical bytes 之 SHA-256 hex，小寫）。
- Scenario runner（`tools/run_scenarios.py` 同任何第三方 runner）只可以用呢三個函數對 inputs 做裁決；expect 比對語意見上節。
- **入場契約形態（R1 修訂）**：外部實作接入 runner 有兩種合法形態——(i) Python adapter module（暴露上列四個可呼叫，簽名照本節）為主契約；(ii) subprocess JSON protocol（stdin/stdout JSON request-response，語言中立）為正式 alternative。Protocol 嘅 JSON schema 由 starter kit（`starter_kit/PROTOCOL.md`，K1 round 交付）定義並 pin 入 `KIT_MANIFEST.json`；K1 落地前 (i) 為唯一已定義形態。REST wrapper v1 唔做（RFC R1 Q3-B 裁決）。
</details>


### 3.2 Vector metadata（declared 五欄位 + pin revision；Round C，2026-12-31）

Every curated conformance vector (`tests/scenarios/*.yaml`) MUST declare a
top-level `meta` block with exactly these fields:

- `for_check` — the SPEC clause or pinned ruling the vector grades;
- `rule_expected_to_fail` — one sentence naming the rule that breaks if the
  vector goes red;
- `verdict` — one of `refuse` | `allow` | `not_evaluable`;
- `cause` — one sentence justifying the verdict;
- `evidence_gap` — `null`, or one sentence naming uncovered evidence surface;
- `pin_revision` — a positive integer, bumped whenever a spec change
  requires re-evaluation of the vector.

`cause` and `verdict` are deliberately separate: NOT EVALUABLE is not
REFUSE — missing evidence is never conflated with rejection semantics.
`not_evaluable` is the exception, not the rule; the suite treats a growth
of not-evaluable vectors as a honesty defect. The runner MUST fail loud
(refuse to run the vector) when the block is missing, incomplete, or
out of enum. Vocabulary informed by W3C list discussion on
public-ai-agent-memory-interop (verdict/cause separation); MBCP uses a
three-value verdict enum rather than a receiver-adjudication priority
vocabulary — disposition recorded in docs/BACKLOG.md. The runner-side
enforcement is pinned at the call site, not the helper
(tests/test_vector_meta.py; prove_red case `vector-meta-check-disabled`).

## 4. Importers (distribution wedge; not conformance evidence)

First three targets: ChatGPT export, Claude `/memories`, Letta `.af`.
After that: Hermes profiles (internal tooling), Mem0 dumps, plain
Markdown/AGENTS.md trees.
Requirement: every importer carries a sensitivity marking; a source
with no consent field gets the `consent: {exportable: false}` default
stamped at import time.
<details><summary>原文（中文）</summary>

## 4. Importers（分銷 wedge，唔算 conformance 證據）

首三 target：ChatGPT export、Claude `/memories`、Letta `.af`。之後：Hermes profiles（內部工具）、Mem0 dump、純 Markdown/AGENTS.md 樹。
要求：每個 importer 附 sensitivity 標記；無 consent 欄位嘅來源 → import 時打 `consent: {exportable: false}` 預設。
</details>


## 5. Non-goals

New JSON envelopes, new protocols, agent runtimes, vector databases,
general-purpose GRC, hosted multi-tenant SaaS (year one), and any
self-declared certification (see GOVERNANCE.md).

<details><summary>原文（中文）</summary>

## 5. Non-goals

新 JSON envelope、新 protocol、agent runtime、vector DB、一般 GRC、托管多租戶 SaaS（第一年）、自稱 certification（見 GOVERNANCE.md）。
</details>

