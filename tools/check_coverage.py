#!/usr/bin/env python3
"""Requirement-coverage gate (Registry v0.2 piece 1, P9).

Machine-checkable coverage rule, following the PCP convention (issue
#121, Lucas: "The strongest part is the coverage rule"):

  * every requirement row whose check-type is S or S+ must cite at
    least one check;
  * every check id cited must resolve to a real check in this repo:
      - SC:<id>      -> a curated conformance vector in tests/scenarios
                         whose scenario `id` matches;
      - UT:<file>::<fn> -> an existing unit test function;
      - PR:<name>    -> an existing prove-red case name in
                         tools/prove_red.py;
  * no orphan vectors: every curated scenario's meta.for_check clause
    must appear in the register (prevents register drift);
  * a check citing an id the register does not have is also a failure.

Check types follow the PCP taxonomy by verification cost:
  S  = single black-box vector check (load-path, no write);
  S+ = write-path vector check (delete/import/propagate/checkpoint);
  A  = in-repo-only check (unit pins, guards, verifier catalog) —
       does NOT gate coverage (PCP boundary: A/M/R are declared, not
       gated).

Exit codes: 0 = gate green; 1 = coverage violation; 2 = register
unreadable/malformed.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def set_repo_root(root: str | None = None) -> None:
    """Allow tests to point the gate at a temp copy of the tree."""
    global REPO, REGISTER, SCENARIOS, PROVE_RED, TESTS
    if root:
        REPO = Path(root).resolve()
    REGISTER = REPO / "docs" / "conformance" / "requirement_register.md"
    SCENARIOS = REPO / "tests" / "scenarios"
    PROVE_RED = REPO / "tools" / "prove_red.py"
    TESTS = REPO / "tests"


# Default (no-arg) initialization: CI invokes this tool bare, and the
# module-level constants above no longer exist — a NameError here would
# crash the gate itself (CI 53253929323 caught exactly that).
set_repo_root()

ROW_RE = re.compile(
    r"^\|\s*(?P<req>REQ-\d{3})\s*\|\s*(?P<clause>[^|]+?)\s*\|\s*"
    r"(?P<type>S\+?|A|M|R)\s*\|\s*(?P<checks>[^|]*?)\s*\|\s*$"
)

SF_RE = re.compile(
    r"^\|\s*(?P<sf>SF-\d{3})\s*\|\s*(?P<pos>[^|]+?)\s*\|\s*(?P<layer>[^|]+?)\s*\|\s*"
    r"(?P<red>PR:[^|]+?)\s*\|\s*(?P<status>[^|]+?)\s*\|\s*$"
)


def _silent_failures_path() -> Path:
    return REPO / "docs" / "conformance" / "silent_failures.md"


def _load_scenarios() -> tuple[dict[str, str], list[str]]:
    """Return {scenario_id: for_check clause} and the ordered id list."""
    ids: dict[str, str] = {}
    for path in sorted(SCENARIOS.glob("*.yaml")):
        data = json.loads(path.read_text(encoding="utf-8"))
        meta = data["meta"]
        ids[data["id"]] = meta["for_check"]
    return ids, list(ids)


def _load_prove_red_names() -> set[str]:
    src = PROVE_RED.read_text(encoding="utf-8")
    return set(re.findall(r'"name":\s*"([^"]+)"', src))


def _load_unit_tests() -> set[str]:
    found: set[str] = set()
    for path in sorted(TESTS.glob("test_*.py")):
        src = path.read_text(encoding="utf-8")
        for match in re.finditer(r"^def (test_\w+)", src, re.M):
            found.add(f"tests/{path.name}::{match.group(1)}")
    return found


def _resolve_check(check: str, scenarios: dict[str, str], pr: set[str],
                   ut: set[str]) -> str | None:
    """Return None if the check id resolves, else an error string."""
    if check.startswith("SC:"):
        sid = check[3:]
        if sid in scenarios:
            return None
        return f"unknown scenario id {sid!r}"
    if check.startswith("UT:"):
        if check[3:] in ut:
            return None
        return f"unknown unit test {check[3:]!r}"
    if check.startswith("PR:"):
        if check[3:] in pr:
            return None
        return f"unknown prove-red case {check[3:]!r}"
    return f"check id {check!r} must start with SC:/UT:/PR:"


def run_gate() -> tuple[int, list[str]]:
    errors: list[str] = []
    if not REGISTER.exists():
        return 2, [f"register not found: {REGISTER.relative_to(REPO)}"]
    text = REGISTER.read_text(encoding="utf-8")

    scenarios, ordered = _load_scenarios()
    pr_names = _load_prove_red_names()
    ut_names = _load_unit_tests()

    rows: list[tuple[str, str, str, list[str]]] = []
    seen: set[str] = set()
    for line in text.splitlines():
        match = ROW_RE.match(line)
        if not match:
            continue
        req = match.group("req")
        if req in seen:
            errors.append(f"{req}: duplicate row")
        seen.add(req)
        ctype = match.group("type")
        checks = [c.strip() for c in match.group("checks").split(",") if c.strip()]
        rows.append((req, match.group("clause"), ctype, checks))

    if not rows:
        return 2, ["no requirement rows parsed — register format changed?"]

    cited_scenarios: set[str] = set()
    for req, clause, ctype, checks in rows:
        if not re.fullmatch(r"§[^\s|]+(?:/[^\s|]+)?(?: [A-Za-z0-9 ()+\-.,']*)?", clause):
            # clause anchor must cite a SPEC section — keep it cheap, not a
            # full parser: just require the § prefix (checked below anyway).
            pass
        if not clause.startswith("§"):
            errors.append(f"{req}: clause anchor must start with '§' (got {clause!r})")
        if ctype in ("S", "S+") and not checks:
            errors.append(f"{req}: {ctype} requirement has no check — coverage gate fail")
        for check in checks:
            err = _resolve_check(check, scenarios, pr_names, ut_names)
            if err:
                errors.append(f"{req}: {err}")
            if check.startswith("SC:"):
                cited_scenarios.add(check[3:])

    # No orphan vectors: every curated scenario must be covered by the
    # register via SC: citation.
    for sid in ordered:
        if sid not in cited_scenarios:
            errors.append(
                f"orphan vector: scenario {sid} (for_check={scenarios[sid]!r}) "
                "is not cited by any register row"
            )

    # Silent-failure register phase: every listed position must cite a
    # real prove-red case, and every prove-red case must be cited by
    # some position (no orphan red cases, no silent positions).
    sf_path = _silent_failures_path()
    if not sf_path.exists():
        errors.append("silent_failures.md not found — silent-failure register missing")
    else:
        sf_text = sf_path.read_text(encoding="utf-8")
        sf_rows = [SF_RE.match(line) for line in sf_text.splitlines()]
        sf_rows = [m for m in sf_rows if m]
        if not sf_rows:
            errors.append("silent_failures.md: no SF rows parsed — format changed?")
        cited_red: set[str] = set()
        for m in sf_rows:
            red = m.group("red").strip()
            name = red[3:]
            cited_red.add(name)
            if name not in pr_names:
                errors.append(f"{m.group('sf')}: unknown prove-red case {name!r}")
            if m.group("status").strip().lower() not in ("pinned", "documented-gap"):
                errors.append(
                    f"{m.group('sf')}: status must be pinned or documented-gap "
                    f"(got {m.group('status')!r})"
                )
        for name in sorted(pr_names):
            if name not in cited_red:
                errors.append(
                    f"uncited prove-red case: {name} — every red case must be "
                    "listed as a silent-failure position or an A-row check"
                )

    return (1 if errors else 0), errors


def main() -> int:
    if len(sys.argv) > 1:
        set_repo_root(sys.argv[1])
    code, errors = run_gate()
    total_rows = sum(1 for line in REGISTER.read_text(encoding="utf-8").splitlines()
                     if ROW_RE.match(line)) if REGISTER.exists() else 0
    print(f"coverage-gate v1 rows={total_rows} errors={len(errors)}")
    for err in errors:
        print(f"FAIL {err}")
    if code == 0:
        print("coverage gate: PASS")
    return code


if __name__ == "__main__":
    sys.exit(main())
