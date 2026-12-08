**Maintainer positioning statement (verbatim, Isaac 2026-12-08):** This is a maintainer-camp self-assessment using Xinghua Zhao's publicly documented crosswalk method (CG list, rev.1 2026-12-03, credited). It is NOT an independent assessment; it is published as a self-assessment open for independent review — corrections explicitly invited before it is cited as anything beyond a self-assessment.

---

# MBCP × Zhao Crosswalk 自評（15 行 worked rows，Zhao 方法論）

- 日期：2026-12-08。作者：knowledge_base（研究線）。方法：照 Xinghua Zhao「Proposal-a retention-and-erasure crosswalk」rev.1（2026-12-03，CG list）之方法——五軸（keeping/protecting/retaining/correcting/erasing）、anchor 到 SPEC 條文、S/NS/NA 只評格式文字唔評部署。
- 對象：MBCP SPEC v0.1（+ v0.2 API amendment 1）@ commit `f75149e`。所有 anchor 由 knowledge_base 對 SPEC 原文逐節核實（§1.1/§1.2/§1.2.1–1.2.8/§1.4/§1.5/§1.6/§3a/§5）。
- 目的：(1) CG 貢獻——證明「15 行單元」可跨格式施用；(2) R3 RFC scope 地基；(3) 後備 outreach 信附件。
- 誠實聲明：本文係格式層自評（self-assessment by the format's own maintainer camp），唔係獨立第三方評定；同 Zhao 評 SAIHM 唔同，利益關係要明示。每行嘅 determination 只講格式文字，唔講任何部署。

## B.1 方法（照 Zhao 四步）

1. Instrument test：只評有 dated paragraph + record horizon 嘅義務（照 Zhao 個 instrument set：MDR/QMSR/NMPA/GDPR/AI Act/HIPAA/PIPEDA/PIPL/LGPD）。
2. Axis decomposition：義務涉及兩軸就拆行。
3. Anchoring：每行 anchor 到 MBCP SPEC 具名條文。
4. Determination + read-point：第三方喺邊度讀到個事實。

## B.3 十五行

| # | 義務（instrument） | Anchor（MBCP SPEC） | Det. | Evidence read-point |
|---|---|---|---|---|
| R1 | 保存期限 horizon（MDR 10(8)；820.35；GMP 45(4)；AI Act 19(1)/26(6)） | 全 SPEC 無 retention horizon / deadline / durability 欄位（§1.2 tombstone 欄位=target id/timestamp/reason/derived_artifacts；receipts 無 horizon） | **NA** | 格式內無。**同 SAIHM 同樣嘅窿**——R3 RFC scope 輸入 |
| R2 | 更正後原值可辨（GMP 45(3) 原有信息清晰可辨） | §1.1 duplicate tiebreak 用 canonical SHA-256 over whole record（order-independent）；content-addressed：改動=tombstone 舊 + 新 record（B-Q5 語意），舊 record 仍以其 digest 可定址 | **S**（*僅限「無靜默覆寫」*） | 對 store/bundle 內任何 record 重算 digest，同 id 嘅歷史 copies 各自可定址。**注意：唔斷言持久到第七年——嗰個係 R1，NA** |
| R3 | 改動記 reason/changer/date（GMP 45(3)） | §1.2 tombstone 帶 `reason` + `timestamp` + `deleted_at`（RFC3339 比较）；receipt 有 `supersedes`（§1.2.2）；**但無 actor/changer 欄位** | **NS**（*reason+date 有，actor 無*） | tombstone/receipt 檢視——reason/date 可讀，changer 缺席係設計使然 |
| R4 | 經授權人員歸因 + e-signature 可歸因（GMP 46(2)/(4)） | §1.2.6 L4 attestation=ed25519 簽名 over receipt（root key）；無 holder-level 身分綁定、無 on-behalf-of 語意 | **NA** | 第二階引用 e-signature 法律未解；MBCP 嘅 keypair 係 root 級唔係 actor 級 |
| R5 | 刪除已執行且任何觀察者可重構（GDPR 17(1)） | §1.2 刪除等級 L1–L4；tombstone journal + `put_bundle`/`import_bundle` 寫入邊界拒收 tombstoned (id,digest)（§1.2「cannot resurrect 係寫入契約」）；load path 同樣 enforce（§1.2 load 必先收集 tombstones） | **S** | tombstones.jsonl（append-only）+ bundle 內 tombstone 清單；第三方可重構被刪集 |
| R5b | 刪除類別可由 protocol surface 讀出（GDPR 17(1)） | §1.2 有 L1–L4 刪除等級定義，但無 per-operation「class 欄位」；receipt 冇聲明自己屬邊級 | **NS** | 格式內無——等級係 spec 章節定義，唔係 per-operation 欄位 |
| R6 | 刪除記錄獲保存（GMP 46(2)） | §1.2.4 receipt store inventory（immutable receipts + inventory digest）；§1.2.1 receipt 係 immutable artifact，無 healing path | **S** | receipts 目錄 + inventory digest |
| R7 | 第三方自行核實 disposal（MDR 10(8)；820.35） | §1.2.6 L4 attestation：receipt 有 ed25519 `attestation_sig`；`verify_receipt`/`attestation_problems(envelope, body_field)` fail-closed——**第三方攞 receipt 對已公布 key 即可驗**（12-07 部署實測 9/9 PASS） | **S** | 攞 receipt，驗 attestation_sig——無需 operator 合作 |
| R8 | 已刪 vs 依法保留嘅邊界（GDPR 17(3)） | §1.6 + A-32：政策過濾（tombstone/lifecycle/budget）同 integrity reporting 分離——但「retained-under-obligation」呢個法律類別無欄位代表 | **NS** | receipt set——分離語意有（policy exclusion ≠ integrity reporting），但法律邊界唔可表示 |
| R9 | 文件保存六年（45 CFR 164.316(b)(2)(i)） | 同 Zhao 判 SAIHM：義務 attach 喺 documentation 唔係 memory records；MBCP 無 horizon 欄位 | **NA** | 格式內無（照 Zhao 嘅 NA-not-out-of-scope 論法） |
| R10 | 保存期限雙向 bounded 兼兩者寫明（PIPEDA 4.5） | 無 retention 值任何形式 | **NA** | 格式內無 |
| R11 | 刪除五法定理由 + 未准刪時受限處理（PIPL 19/47） | 無 legal basis 欄位；無「storage-only」受限狀態 | **NS** | receipt set——理由同受限狀態都唔可表示 |
| R12 | 保存須有四理由之一且理由可讀（LGPD 16/37） | 同 R11——無理由欄位 | **NS** | receipt set + tombstone——act 可見，ground 唔可見 |
| R13 | 刪除不得有不當延誤（GDPR 17(1)） | receipt/tombstone 有 `timestamp`/`deleted_at`，但無 deadline / breach 欄位 | **NS** | 格式話到你幾時刪咗，話唔到你幾時要刪完 |
| R14 | 可攜性：結構化、通用、機讀格式（GDPR 20(1)；PIPL 45；LGPD 18(V)） | §3a bundle 格式（manifest dict + records + tombstones，canonical JSON）；`import_bundle` 跨 store 語意；§1.2.7/1.2.8 cross-root propagation packs（L2）+ export_propagation_pack/import_propagation_pack；machine-readable container 由 scenario fixtures 具體化（30 檔 YAML JSON） | **S** | bundle 檔本身 + propagation pack——**呢行係 MBCP 同 SAIHM（NS）嘅關鍵分別** |

**統計：5 S / 6 NS / 4 NA**（SAIHM 同一方法：4 S / 7 NS / 4 NA）。

## B.4 讀法

- **R14 由 NS 翻 S 係 MBCP 嘅根本差異**：Zhao 對 SAIHM 嘅判定「retrievable, not portably exportable」喺 MBCP 唔成立——bundle 格式 + propagation pack 就係嗰個唔存在嘅 export container。
- **MBCP 同 SAIHM 共享四個真窿**：R1（horizon）、R4（actor 歸因）、R8（legal boundary）、R11–R13（grounds/deadline）。呢啲唔係 MBCP 嘅 defect 對 SAIHM 嘅 feature，係**成個行業格式層共同缺位**——正係 R3 RFC（tombstone/deletion-receipt profile）應該企嘅位：per-operation erasure class 欄位（解 R5b/R8 半步）、retention/deadline 語意（解 R1/R13 半步）。
- **R3 嘅 actor 欄位**：MBCP tombstone 冇 changer——additive 欄位候選（R3 RFC）。
- **Rollback 邊界（Zhao 嘅 deployment assumption）**：MBCP 嘅 tombstone journal + 寫入邊界拒收 = store 級嘅 monotonic 承諾——Boseon「還原舊備份唔翻生」場景喺 MBCP store 語意下被寫入契約擋住；但「fresh device 無本地歷史」要 propagation packs / 外部 trust reference——同 Boseon/Cesar 兩邊實驗觀察一致，係部署層要求，唔會喺呢個自評入面加分。

## B.5 限制

- 利益聲明：MBCP camp 自評，唔係獨立第三方；入 CG 前應該搵 Zhao（或任何 CG 參與者）獨立 walk 一遍。
- 所有 anchor 對 SPEC `f75149e` 核實；SPEC 係凍結前草案（v0.1 + amendment 1），條文可能變。
- 無 measurement、無 implementation verdict、無 compliance 判斷——全部格式文字層。
- 本文件引用 Zhao 方法論已獲佢公開發布（CG list），格式 credit 歸 Zhao；獨立行動前禮貌上應通知佢。
