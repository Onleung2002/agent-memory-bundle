# Deterministic Suite Results

> **誠實條款。** 呢頁刊載嘅係 **self-reported runs of the deterministic suite on the stated commit**。唔涉及任何第三方獨立驗證——第三方 runner 同 attestation 屬後續 R1/R2 完整版工作，唔喺本頁範圍。本頁只係 **suite run results published**，唔構成亦唔暗示任何形式嘅認證、保證或防偽聲明。

## 本頁結果

| 項目 | 值 |
|---|---|
| Suite run 日期 | 2026-11-23 |
| Code under test | `525aa507603cf84738e9ad6af3ea82bc355a677a`（之後嘅 commit 全部 docs/CI packaging，不影響 suite） |
| SPEC 版本 | v0.1（草案，凍結前）＋ v0.2 API amendment 1（dropped-ids channel，2026-11） |
| Unit tests | **406 passed / 0 failed**（33 個 test 檔） |
| Conformance scenarios | **30 passed / 0 failed**（30 個 YAML scenario 檔） |
| 合計 | **436 deterministic cases，全部 passing** |
| Runner exit 語意 | 任何 non-pass（fail 或 import error）令 runner exit 1 |

## 重跑方法

純 Python 3.11+ stdlib，零第三方依賴：

```bash
python3 tools/run_tests.py         # 406 unit tests
python3 tools/run_scenarios.py     # 30 conformance scenarios
```

任何一個 runner exit 唔係 0 即代表有 non-pass。呢個 suite 對任何聲稱 conforming 嘅 implementation 可重跑——suite 本身係產品，唔係主 codebase 嘅內部測試。

## CI 綁定

同一個 suite 喺每次 push／PR 由 GitHub Actions `guard` job 重跑（見 `.github/workflows/ci.yml`）：任何 non-pass 令 CI fail。另有 test-count guard（`tools/test_count_guard.sh`）防止測試被靜默刪除。

## 歷次公開結果

| 日期 | Commit | Unit | Scenarios | 結果 |
|---|---|---|---|---|
| 2026-11-23 | `525aa50` | 406 / 0 | 30 / 0 | 436 passing |
