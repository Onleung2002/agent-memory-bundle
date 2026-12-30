# G1 入場包 — 一頁路線（外部實作者）

一頁由零到「跑得起、驗得過、報得出」。全套純 Python stdlib，無第三方依賴。

## 1. Clean clone

```bash
git clone https://github.com/Onleung2002/agent-memory-bundle.git
cd agent-memory-bundle
```

## 2. Starter kit selfcheck（P0→P2 badge subset）

```bash
python3 starter_kit/run_selfcheck.py --adapter starter_kit/adapter_demo.py
```

Demo adapter 有 **一條 known-fail（誠實位）**：`L-02`（placeholder key 唔係真 L4
ed25519 簽名，見 `starter_kit/FRICTION_LOG.md`）。預期輸出係
`EXPECTED_FAILURES.json` 申報嘅 fail 集合——demo 自檢綠 = 知道自己 fail 咩。
真實實作者：copy `starter_kit/EXPECTED_FAILURES.json` 申報格式，將自己的
fail 集合申報（P2 badge-eligible = 零未申報 fail）。

## 3. 全套三命令（conformance 面）

```bash
python3 tools/run_tests.py        # 553 unit tests
python3 tools/run_scenarios.py    # 40 conformance scenarios
python3 tools/prove_red.py        # 44 mutation cases, each must turn red
```

對任何自稱 conforming 嘅 implementation：將 `mbcp/` 換成你嘅 adapter，
同一套命令照跑。

## 4. 報 run record

照 `docs/conformance/RESULTS.md` §External reproductions 表格式（先例：
[fg-tida-paris-2026 Issue #26](https://github.com/zhaoxinghua09-cell/fg-tida-paris-2026/issues/26)）：

- 環境列：OS/arch、Python 版本、clean clone commit SHA
- 五命令清單：selfcheck + 三命令 + inventory（`python3 tools/test_inventory.py`），逐條 exit code
- prove_red receipt 行（`prove-red v1 commit=<sha> cases=N red=N stayed_green=0`）

## 5. 誠實位（開工前必讀）

- **Kit demo known-fail**：`L-02`——demo adapter 用 placeholder key，唔係真
  L4 簽名（`starter_kit/FRICTION_LOG.md` L-02 節）
- **A-40 load 容忍**：load-path `bundles_input` manifest 對
  `mbcp_version`/`records`/`tombstones` 缺失容忍（`bundle.id` 硬性必填）；
  build-path manifest 四 key 全必填（SPEC §3a A-40 PINNED 2026-12-16；
  W-04 mirror 2026-12-27 對齊）
- **Suite 係純 stdlib**，Python 3.10+：**verified on CPython 3.10.20 +
  3.13.5（linux-x86_64）；3.11/3.12 本地全綠親跑**——跨版本 CI matrix
  見 `.github/workflows/ci.yml`
- **Tombstone truth 限制**：tombstone 證明「刪除訊號到過」，唔證明內容消失
  （SECURITY.md 誠實威脅模型 §9：revocation is not erasure）
- 完整誠實條款：SPEC §1.2、`docs/RFC_erasure_semantics.md` §9 五句誠實位、
  `SECURITY.md`、`docs/HONESTY_OPEN_ITEMS.md`
