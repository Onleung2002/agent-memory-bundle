# Deterministic Suite Results

> **誠實條款。** 呢頁刊載嘅係 **self-reported runs of the deterministic suite on the stated commit**。唔涉及任何第三方獨立驗證——第三方 runner 同 attestation 屬後續 R1/R2 完整版工作，唔喺本頁範圍。本頁只係 **suite run results published**，唔構成亦唔暗示任何形式嘅認證、保證或防偽聲明。

## 本頁結果

| 項目 | 值 |
|---|---|
| Suite run 日期 | 2026-12-09 |
| Code under test | `ec46a863ceecbd531bb4182e77bcf1352aa179db`（K1 starter kit round + prove_red round 之後） |
| SPEC 版本 | v0.1（草案，凍結前）＋ v0.2 API amendment 1（dropped-ids channel，2026-11） |
| Unit tests | **443 passed / 0 failed**（40 個 test 檔） |
| Conformance scenarios | **30 passed / 0 failed**（30 個 YAML scenario 檔） |
| 合計 | **473 deterministic cases，全部 passing** |
| Runner exit 語意 | 任何 non-pass（fail 或 import error）令 runner exit 1 |

## 重跑方法

純 Python 3.11+ stdlib，零第三方依賴：

```bash
python3 tools/run_tests.py         # 443 unit tests
python3 tools/run_scenarios.py     # 30 conformance scenarios
python3 tools/prove_red.py         # 18 mutation cases, each must turn red
```

任何一個 runner exit 唔係 0 即代表有 non-pass。呢個 suite 對任何聲稱 conforming 嘅 implementation 可重跑——suite 本身係產品，唔係主 codebase 嘅內部測試。

## CI 綁定

同一個 suite 喺每次 push／PR 由 GitHub Actions `guard` job 重跑（見 `.github/workflows/ci.yml`）：任何 non-pass 令 CI fail。另有 test-count guard（`tools/test_count_guard.sh`）防止測試被靜默刪除。

## 歷次公開結果

| 日期 | Commit | Unit | Scenarios | 結果 |
|---|---|---|---|---|
| 2026-11-23 | `525aa50` | 406 / 0 | 30 / 0 | 436 passing |
| 2026-12-08 | `f95d84e`（K1 starter kit round 1：runner core/harness 分層 + starter_kit/） | 427 / 0 | 30 / 0 | 457 passing |
| 2026-12-09 | `ec46a86`（prove_red round：公開 mutation-red proof script） | 434 / 0 | 30 / 0 | 464 passing |

Mutation-red 證明（同日，self-reported at stated commit）：

```
prove-red v1 commit=ec46a863ceecbd531bb4182e77bcf1352aa179db cases=18 red=18 stayed_green=0
```

（18 條 pinned-rule mutation 全部轉紅；跑法同誠實邊界見 README「Proving the checks go red」節。）

L4 signing differentially verified against RFC 8032 test vectors + the `cryptography` reference library (differential test in `tests/test_ed25519_diff.py`, skipped when the library is absent; Ed25519ctx/Ed25519ph `dom2` variants out of pure-Ed25519 scope).
