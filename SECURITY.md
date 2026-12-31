# Security Policy

## 支援版本

- `main`（head）： actively maintained。
- 舊 milestone tag：best-effort。

## 報告漏洞

**唔好開 public issue。** email project maintainer（見 GOVERNANCE.md / repo owner），72 小時內確認、修復 timeline 視乎嚴重度。

## 誠實嘅威脅模型（請先讀，多數「發現」其實係已披露嘅設計邊界）

MBCP 嘅 artifact（deletion receipt、propagation pack、ack）而家有 **L4 ed25519 簽名**（receipt envelope + pack level，per-root keypair，private key `.mbcp.key` 0600）：簽名驗證 fail-closed，偽造 / 篡改 / 錯 key 全 typed reject。以下係簽名**仍然唔提供**嘅嘢（一字唔美化）：

1. **簽名防局部篡改，唔防全 root compromise**：private key 同 store 同 root——任何可以讀寫整個 root 嘅人（root writer / filesystem 權限者）可以攞到 key 並簽出自洽嘅 receipt / pack / ack。簽名嘅保證係「喺 key 唔被攻破嘅前提下，artifact 內容唔可以被局部改寫或偽造」；key_id fingerprint binding 令偷換 key 會被偵測，但 key 本身被偷 = 邊界內。呢個係已披露嘅 L1-L4 信任模型，唔係防偽承諾。
2. **Receipt「刪除證明」唔係第三方可驗證 erasure certificate**：第三方驗證需要 out-of-band pubkey anchor（conformance registry record / export 內 pubkey 欄）——簽名本身唔提供 trust root。GOVERNANCE 原則 2 適用：呢個唔係 certificate，係 cryptographically-signed attestation。
3. **跨 root propagation intake 係 fail-closed authorization**：無 authorized-source accept-list = typed reject 所有 pack（無 unverified tier）；但 accept-list 嘅配置係 operator 責任——錯配（例如誤列錯誤嘅 key）唔會被系統偵測。
4. **Machine unlearning 邊界**：tombstone/receipt 證明「bundle 層已刪」；runtime 記憶體、衍生快取、模型權重內容嘅實際抹除唔喺本 spec 範圍（SPEC §5 non-goals + RFC UC4）。
5. **歷史版本**：L4 落地（Round B）之前嘅 receipt/pack 係 digest-chain only、無簽名；舊 artifact 對新版 schema/驗證 fail-closed 拒收。
6. **Availability 限制（A-3）**：毒 manifest（invalid）會令受影響 service root 嘅所有 deletion 阻塞，直到人手處理（typed fail-closed、無自動 heal）。呢個係 availability 取捨，唔係保密性破口——仍然有效嘅 root 嘅 deletion receipt 唔受影響。
7. **簽名 key cache 語意（M4 Round B W2 裁決）**：每個 process instance 會 cache 載入時驗證過嘅 key material；cache 內有效 material 喺該 instance 生命週期內繼續簽（同一 trust domain 內 preserves availability）。Key 失蹤偵測喺**下一次** instance start 先發生：該次啟動若 receipts/journal 歷史存在而 key material 缺失，即拒載（`KeyMaterialLostError`）——唔會靜默簽發。
8. **External anchor（RFC-A，2026-11-15 merge）**：deletion receipts 可以由獨立 anchor 工具（`anchor/`，`mbcp/` 零改動）提交 RFC3161 TSA 攞第三方 timestamp；第三方淨用 openssl + MBCP 獨立 canonical replay 即可驗證 receipt 嘅存在時間與完整性證據。Timestamp 嘅信任根係該 TSA，唔係 MBCP——本工具提供嘅係 **third-party timestamped evidence**，唔係防篡改、防全 root 重造或 erasure 保證（完整誠實條款見 [anchor/README.md](anchor/README.md)）。9. **Revocation 嘅能力邊界（PAMF4 吸收，Isaac maintainer ruling 2026-12-29；MBCP 原創措辭，informed by PAMF exec summary, Chris Richards——原句「A shared format cannot enforce every permission, recover already-disclosed data or make agents correct.」；及 Chris Richards LinkedIn——原句「There's a limit to what revocation can do. Once someone has made their own copy, switching off access to my vault doesn't erase theirs.」）**：MBCP 嘅 tombstone/receipt 令收訊方喺下次同步時停止尊重舊資料，但收訊方已經攞走嘅 copy（拷貝、快取、備份）唔喺本格式能力範圍——revocation 訊號可以傳到，內容收回唔到。

以上唔係漏洞，係 spec 明文嘅邊界。真正嘅漏洞（例如：無效 pack 被 import、journal 損壞被靜默吞、crash 後出假 ok receipt、budget 繞過、malleable signature 被 accept）——請報告，我哋 fail-closed 哲學下呢啲全部係 bug。
