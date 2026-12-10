# He fixtures provenance（external candidate vectors）

本目錄收錄 James He 喺 W3C AI Agent Memory Interoperability Community Group（CG）提交嘅兩個外部候選測試向量，原樣 vendored（byte-identical，無 reformat / re-indent），供 scope-level mapping study 同 smoke test 使用。

## Pin 驗證（2026-12-10 實測）

- Upstream repo：`https://github.com/Silentpartnercoding/minority-prophet.git`
- Pinned commit（40-char full SHA）：`a07ef9cf93cf66dda3ea90d124f6ba23fb3de267`
- Upstream directory：`interop/memory-evidence-profile-v0.1/`
- Pin 驗證命令同 raw 輸出：

  ```text
  $ git -C /tmp/mp-clone rev-parse a07ef9cf93cf66dda3ea90d124f6ba23fb3de267
  a07ef9cf93cf66dda3ea90d124f6ba23fb3de267
  ```

  輸出同 pin 逐字全等（full 40-char 對比，唔係 short hash）。

## 來源與時間線

- He CG 原帖（2026-10-24，Sat, 24 Oct 2026 02:57:38 -0700）：
  `https://lists.w3.org/Archives/Public/public-ai-agent-memory-interop/2026Oct/0052.html`
  （Subject: `Re: Two conformance cases for portable memory: copied consensus, and partial search`；同帖引用 pinned tree URL 同上。）
- He 2026-12-09 回信（「We'll map them onto the profile next」）後，由本 repo A1 round（2026-12-10）執行 mapping。
- Upstream 目錄內 `README.md` 聲明該 profile 係「optional, vendor-neutral interoperability profile」，並附 `W3C-MEMORY-CROSSWALK.md`（明寫「A crosswalk, not a proposal」，left column 對應 CG 已公布 scope areas）。

## Scope-level 地位（措辭紅線）

呢兩個檔案係 **外部候選 vectors（candidate test vectors）**。提交時 W3C CG 未有 vector repo、未有 preferred vector format，仍屬 **scope-level 提議**（「Absent evidence must not read as a pass」catalogue entry 提議）。本目錄收錄同 mapping **唔代表** CG 已接納、已納入 CG 交付物，亦唔構成任何 conformance 認可；He 喺原帖承諾待 CG 有 repo 或 preferred vector format 時會再縮減成該格式。

## License 檢查

- 檢查 upstream repo root：`LICENSE` 存在，為 **Apache License, Version 2.0 (January 2004)**；同層另有 `NOTICE`。
- 檢查 fixtures 目錄（`interop/memory-evidence-profile-v0.1/`）：**冇**獨立 `LICENSE` / `COPYING` 檔，JSON 內亦無 per-file license header；root license 適用於該 repo 內容。
- He 喺 2026-10-24 CG 原帖另述明：以 unaffiliated individual 身份加入 CG 並已承諾 W3C Community Contributor License Agreement（CLA）。
- 按 Apache-2.0 §4(d)，照錄 upstream `NOTICE` 原文：

  ```text
  minority prophet
  Copyright 2026 James Siyuan He

  This product includes software developed by James Siyuan He and contributors.
  ```

## Byte-identity 校驗值（SHA-256）

| Vendored path | Upstream path | SHA-256 |
|---|---|---|
| `copied-consensus.json` | `interop/memory-evidence-profile-v0.1/copied-consensus.json` | `88e94acb887c016026d6b54909e13bc24003713dc31b6fd810f0dee71e2558ab` |
| `incomplete-search.json` | `interop/memory-evidence-profile-v0.1/incomplete-search.json` | `38e0975df54a164b778b037fbd54a711094a99cba1cff4a48d1a0844b3b3c3fc` |

Mapping 細節、兩個結構性 gap 同 friction 清單見 `docs/interop/he_fixtures_mapping_20261210.md`。
