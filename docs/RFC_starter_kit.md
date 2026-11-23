# RFC — Second-Implementation Starter Kit（R1）

- 狀態：**已裁決（Isaac 2026-11-23，Q1–Q6 全照建議批）**。批准前零 code；SPEC §3/§3a 修訂已隨本 revision commit 落地，starter kit 實作行 K1–K3 worker rounds。
- 日期：2026-11-23。提出人：Isaac（指令 2026-11-22）。撰寫：controller（docs-only）。
- 目標 gate：G1 = 2027-01-31 前兩個外部獨立實作跑過 conformance suite。
- 誠實聲明：MCP conformance / GoDaddy / Stonefold 三條先例已 grounded 可引用；Pebble / QUIC interop runner 兩條未 grounded（Isaac 2026-11-23 裁決確認），落對外文件前要先交 research 核實原文。

## 0. 現狀基線（全部對住 main=525aa50 實核，唔係記憶）

- Suite 總數 **436** = 406 unit（`tests/test_*.py` `def test_` 行）+ 30 scenario（`tests/scenarios/*.yaml`）；guard = `tools/test_count_guard.sh`（origin 177→436 演進，`--self-test` 防假綠）。
- Scenario runner `tools/run_scenarios.py` **已經只用 public API**（`mbcp.load` / `mbcp.import_bundle` / `mbcp.canonical_bytes`，無 white-box imports）、純 stdlib、scenario 檔係 YAML 1.2 JSON 子集、每檔帶 `spec_version` 欄位（現值 `0.1`）——即係話「runner 可對住任何 conforming 實作雙向重跑」呢句 SPEC §3 已承諾嘅嘢，結構上已經有雛形。
- Public API 契約（SPEC §3a）只有三個函數 + `canonical_sha256`；store 係 plain dict，merge/tombstone/budget 語意全部喺 SPEC §1 有 normative 措辭。
- 全套 suite 實跑約 8 分鐘（L4 pure-Python ed25519 係主要成本）——starter kit 嘅 self-check 子集設計要計呢條數。
- 外部實作者入場成本（research 裁定嘅最大障礙）：由零讀 SPEC、起環境、跑 436 suite 要幾星期。G1 死線 2027-01-31，中間只有約兩季。

## 1. Q1 — Kit 形態：包啲乜

**建議：全包 (a)–(d)，但 (a) 降級做「reference store 縮細版」、(c) 大部分已存在，成本比表面低。逐項：**

- **(a) mock MBCP store（reference store）**：一個純 stdlib、只由 SPEC 推導嘅 in-memory 參考實作（實現三個契約函數）。理由：SPEC §3a 講明 store 係 plain dict，mock 嘅價值唔係「替身伺服器」而係**形狀示範**——外部實作者最貴嘅唔係寫邏輯，係估 store/manifest/tombstone 嘅實際 JSON 形狀。呢項唔追求 coverage，追求「讀完就知 data 長乜樣」。**唔建議做 full reference implementation**：一個完整第二實作會同 G1「外部獨立實作」嘅目的撞（kit 本身唔算外部實作，見 Q2）。
- **(b) reference verifier**：digest chain / tombstone / receipt 驗證器，可獨立跑、輸入係 artifact 檔案輸出係逐項 pass/fail 報告。理由：呢個係 kit 入面最高價值嘅一件——刪除可證（SPEC §1.2 系）係 MBCP 差異化核心，外部 impl 最需要一個唔依賴我哋 source 嘅第三方鏡仔嚟自查佢哋嘅 receipt/tombstone 產出。全部檢查項都可以由 SPEC §1.2.x 文字黑盒推導，唔需要讀 `mbcp/`。
- **(c) fixtures pack**：**大部分已經存在**——30 個 scenario 檔本身就係 versioned 輸入輸出對照。Kit 要做嘅係：① 將 scenario + expected 輸出打成 pinned snapshot（hash 釘死，見 Q5）；② **補 negative fixtures**（現有 scenarios 以 happy path + 語意裁決為主，invalid-input → typed error 嘅對照組要由 SPEC §1.5/§1.6 措辭推導新增，每個標明 SPEC 出處條款）。
- **(d) self-check runner**：外部 impl 提供自己嘅三函數實作，kit 對住佢跑 scenario 子集。理由：呢個就係「一行起動」嘅主體。子集分級照 SPEC §2 P0–P3 對應（P0 = parse/load_policy round-trip 子集，最先跑；badge 級 P2 子集最後）——外部 impl 由 P0 綠行到 P2 綠，進度可見，唔使一次過對住 436。

**落地順序建議**：(c) snapshot + (d) runner 契約先行（P0 子集即見效）→ (a) reference store → (b) reference verifier（要對 §1.2 全系逐條推導，工作量最大，但係 diff erentiation 對外展示位）。

## 2. Q2 — 同 G1 鐵律嘅邊界：用 kit ≠ 讀過 mbcp/

G1 規定外部實作唔准讀 `mbcp/` source。Kit 係我哋寫嘅 code，設計上用三層保證「用 kit」同「冇讀 mbcp/」唔矛盾：

1. **結構隔離**：kit 全部落獨立目錄（建議 `starter_kit/`，同 `anchor/` 平級先例——anchor 已經係「standalone、唔入 mbcp/」嘅 repo 內先例），kit code **零 `import mbcp`**。
2. **可機檢嘅隔離 pin**：照 anchor anti-drift pin 慣例，CI 加一條 grep pin——kit tree 內任何檔案出現 `import mbcp` / `from mbcp` 即 fail。寫 pin 照 house pattern 做 fire-check（注入真違規證明 pin 會響，防 vacuous）。
3. **產生過程都隔離**：寫 kit 嘅 worker 照 second-implementation spike 紀律——只獲發 SPEC + scenarios + schema copy，唔俾完整 clone。噉樣 kit 唔單止「運行時」唔依賴 mbcp/，連「作者讀過乜」都結構上封死，唔靠自覺。

**誠實殘餘要講明**：kit 同主 impl 係同一 project 出品，呢個正正係 kit 唔可以當 conformance 證明嘅原因（Q6），而唔係隔離失敗。Pebble 先例嘅可用性正正在此：test double 同被測實作同源係常態，重點係 double 唔能夠幫被測者出證明。

## 3. Q3 — Runner 契約：外部 impl 點入場

三個候選：

- **(i) Python adapter module**：外部 impl 交一個 `adapter.py`，暴露 `load` / `import_bundle` / `canonical_bytes` / `canonical_sha256` 四個可呼叫（簽名照 SPEC §3a）。Runner import 佢，其餘全套照行。
- **(ii) subprocess JSON protocol**：語言中立——外部 impl 交一個可執行 program，runner 經 stdin/stdout 行 JSON request/response（每個 request 對應一次契約函數調用，schema 隨 kit 發布）。
- **(iii) REST wrapper**：外部 impl 起 HTTP server，runner 打 API。

**建議：(i) 為主契約 + (ii) 為非 Python 語言嘅明文 protocol**。理由：兩個外部實作人（Blanchard / Wright）入場第一日最平嘅路徑係 (i)；但 GoDaddy 先例否決咗 CLI-only——所以 (ii) 要寫成**正式 protocol spec**（唔係「你自己谸個 CLI 出嚟我谸你點調用」），JSON schema 令任何語言都可以零框架入場。(iii) REST 最通用但成本不對稱：要 embed server、管 lifecycle、多一層網絡故障面，而佢對語言中立嘅增益相對 (ii) 係零（兩者都語言中立）——**v1 唔做 REST，列入 open question Q3-B 俾 Isaac 裁**，如果 Isaac 認為 REST 對目標實作者群係必要，(ii) 換 (iii) 契約文字唔使大改。

子集選擇契約：runner 接受 `--level P0|P1|P2|P3` 參數（或者 protocol 內同等欄位），對應 SPEC §2 等級嘅 scenario 子集——子集成員由 scenario 檔新加一個 `level` 欄位釘死（呢個係 scenario schema 嘅 additive 改動，唔破壞現有 30 檔）。

## 4. Q4 — Expected-failures baseline

**建議：加，照 MCP conformance 先例，但加兩個防偽齒輪。**

- 機制：外部 impl 喺自己 repo 提交一份 pinned 清單（例如 `EXPECTED_FAILURES.json`：每項 = scenario id + 一句 reason + 日期）。Runner 結果兩向核對：**未申報而 fail = 紅；申報咗但實際 pass = 亦都紅**（防止 stale baseline 攞彩）。
- 防偽齒輪：① baseline 只允許用喺**非 badge 聲明**——任何 impl 對外宣稱 P2（badge 級）時，佢 P2 子集零申報 fail 係必要條件，kit 報告明文分開「P0–P1 with baseline」同「P2 badge-eligible」兩欄；② baseline 檔要 versioned + 入佢哋自己嘅 public repo，審計時逐項對照。
- 點解唔硬門檻：G1 嘅目的係令兩個外部實作**肯開始**。硬門檻 + 幾星期入場成本 = 冇人入場；baseline 令「入場第一日已經有綠 CI、有可見進度」，而晉級路徑（清 baseline → badge-eligible）本身就係激減 fails 嘅路線圖。MCP 先例證明呢個唔會永久攞彩，因為申報 fail 係公開恥感而唔係免責。

## 5. Q5 — 版本同凍結

**建議：kit release = git tag；每個 tag 釘死三樣嘢：**

1. **SPEC revision pin**：tag message + kit 內 `KIT_MANIFEST.json` 記 SPEC repo 嘅 commit sha——kit 內嵌嘅 scenario/fixture snapshot 係嗰個 SPEC commit 時點嘅 hash 釘死副本，唔係 live symlink。外部 impl 嘅 CI pin 住 kit 版本，kit 升級係 opt-in，唔會突然紅。
2. **Kit semver**：major = 契約函數簽名 / scenario 比對語意改動（即跟 SPEC revision）；minor = additive（新 fixtures、新 scenario、新 protocol 欄位）；patch = 文字/工具修。外部 impl 升級 major 要重新 self-check 一輪先可以更新 badge 聲明。
3. **Scenario `spec_version` 對齐**：現有 scenario 檔已帶 `spec_version: 0.1`——kit manifest 將呢個欄位升格做正式 pin 對象，kit 內所有 scenario 嘅 `spec_version` 一致性做一條 kit 自檢。

## 6. Q6 — 誠實條款

- **核心措辭（kit README 頂置 + runner 輸出尾自帶）**：starter kit self-check = **self-declaration 工具**，唔係 conformance 證明。正式 recognized 狀態 = 完整 436 suite run 記錄 + registry Evidence Pack（照 GOVERNANCE 語彙：Conformance Report / Evidence Pack，升級路徑 self-declaration → verifier-attested）。
- **禁詞 pin**：照 `anchor/` 先例，kit tree 全掃七詞形（`certified` / `certification` / `tamper-proof` / `tamperproof` / `guarantee` / `guaranteed` / `forgery-proof`），needle 拼合 + fire-check。kit README 同 runner 輸出係對外 artifact 第一線，措辭唔准踩 GOVERNANCE 原則 2。
- **Baseline 唔俾做宣傳素材**：kit 報告入面 baseline pass 嘅欄位名用「self-check (with declared known-failures)」，唔用「passing」——避免外部 impl 攞住截圖出街變相 overclaim。

## 7. 發明項分流（gate 必列）

- **Implementation detail（RFC 內拍板即可）**：kit 目錄結構、runner CLI/protocol 參數形狀、fixtures snapshot 格式、KIT_MANIFEST 欄位。
- **Spec-worthy（要回 SPEC 修訂 commit，唔准 kit 靜默發明 normative 嘢）**：① scenario 檔 `level` 欄位成為正式 schema 欄位（§3 修訂）；② §3a 若 Q3 裁 (ii) subprocess protocol，protocol JSON schema 要入 SPEC 附錄或 kit spec 檔並喺 §3a 引用；③ EXPECTED_FAILURES 機制若跨 impl 通用化，§3 要加一段 normative 措辭。以上三項等 Isaac 裁 Q1–Q6 後由 controller 出 SPEC 修訂 commit（照 A-21 先例：docs 前置 → worker round）。

## 8. Open questions（全部已裁決 — Isaac 2026-11-23）

| # | 問題 | 建議 | 裁決 |
|---|---|---|---|
| Q1 | Kit 形態 | 全包 (a)–(d)；(a) 縮細做形狀示範、(c) 以 snapshot + negative fixtures 為主；落地順序 (c)+(d) → (a) → (b) | ✅ 照建議批（確認 (a) 唔做 full second implementation，同 G1 目的撞） |
| Q2 | 邊界 | `starter_kit/` 獨立目錄 + 零-mbcp import CI pin + 盲寫紀律 | ✅ 照建議批（三層全部批，誠實殘餘照寫） |
| Q3-A | 入場契約 | (i) Python adapter 為主 + (ii) subprocess JSON protocol 為正式 spec | ✅ 照建議批；scenario `level` 欄位（additive）批 |
| Q3-B | REST wrapper | v1 唔做 | ✅ 批唔做——(ii) 已語言中立，REST 增益零而成本唔對稱；BACKLOG 一行記錄，有真實外部 impl 訴求先重開 |
| Q4 | Baseline | 加 expected-failures（雙向核對 + badge 級零申報 fail） | ✅ 照建議批（含「self-check (with declared known-failures)」措辭） |
| Q5 | 版本 | git tag + SPEC sha pin + 內嵌 snapshot hash + kit semver | ✅ 照建議批（含 spec_version 一致性自檢） |
| Q6 | 誠實條款 | self-declaration 措辭 + 七詞形禁詞 pin + baseline 欄位措辭限制 | ✅ 照建議批 |

## 8a. 裁決記錄補充（2026-11-23）

- §7 spec-worthy 三項全批，照 A-21 先例 docs 前置：SPEC §3/§3a 修訂隨本 commit 落地（scenario `level` 欄位 §3 修訂、subprocess protocol schema 由 `starter_kit/PROTOCOL.md` 定義並喺 §3a 引用、EXPECTED_FAILURES normative 措辭 §3）。
- Round 結構 K1（runner 契約 + snapshot + P0 子集 + adapter 示範，目標 2026-12 月內）→ K2（reference store + negative fixtures）→ K3（reference verifier）；每 round 獨立 worker（Kimi）+ verifier（GLM）+ adversarial 照慣例。
- 先例引用紀律：Pebble / QUIC 兩條未 grounded，引用前要 research 核實（見 §0 誠實聲明）。
- 本文件個別文字勘誤（§1「最高最高價值」→「最高價值」、§2「唔靠自自覺」→「唔靠自覺」）隨 revision 順手修正，語意不變。

## 9. 同 G1 嘅時間關係

RFC 本週出、唔阻塞 G0（G0 目標 2026-11-30）同 Hermes self-host 工作流。批准後 round 結構建議照大 milestone 拆細慣例：Round K1（runner 契約 + snapshot + P0 子集 + adapter 示範）→ Round K2（reference store + negative fixtures）→ Round K3（reference verifier）——每 round 獨立 worker + cross-family verify + merge。K1 喺 2026-12 月內落地嘅話，外部實作者有成個 Q1 2027 做實作，G1 死線前有足夠緩衝；呢個排序唔拍死，等 Isaac 裁 RFC 時一併定。
