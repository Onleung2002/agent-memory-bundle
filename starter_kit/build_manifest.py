#!/usr/bin/env python3
"""Regenerate starter_kit/KIT_MANIFEST.json (maintainer-side tool).

All git-derived values are COMPUTED, never hand-filled (RFC R1 Q5):

- spec_commit: the last commit touching SPEC.md
  (``git log -1 --format=%H -- SPEC.md``) — anchored to the SPEC
  revision, not to HEAD, so unrelated later commits do not stale the
  pin while any SPEC-touching commit does (kit upgrades are opt-in).
- scenario snapshot: per-file SHA-256 over starter_kit/scenarios/*.yaml
  plus a combined digest (SHA-256 of the sorted "<name>:<hash>" lines
  joined with newlines, no trailing newline).
- protocol pin: name/version of the form-(ii) subprocess JSON protocol
  plus the SHA-256 of PROTOCOL.md.
- spec_version consistency: every snapshot scenario must carry the same
  spec_version; it becomes the manifest's spec_version.

Run from anywhere:  python3 starter_kit/build_manifest.py
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent
REPO_ROOT = KIT_ROOT.parent
SCENARIO_DIR = KIT_ROOT / "scenarios"
MANIFEST_PATH = KIT_ROOT / "KIT_MANIFEST.json"
PROTOCOL_PATH = KIT_ROOT / "PROTOCOL.md"

KIT_VERSION = "0.2.0"
PROTOCOL_NAME = "mbcp-starter-kit-subprocess-json"
PROTOCOL_VERSION = "0.1"
ARTIFACT_FILES = ("README.md", "reference_verifier.py", "verifier_checks_catalog.md")


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _spec_commit():
    out = subprocess.run(
        ["git", "log", "-1", "--format=%H", "--", "SPEC.md"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    commit = out.stdout.strip()
    if not commit:
        raise SystemExit("error: no commit touching SPEC.md found")
    return commit


def _scenario_snapshot():
    files = {}
    versions = set()
    for path in sorted(SCENARIO_DIR.glob("*.yaml")):
        files[path.name] = _sha256_bytes(path.read_bytes())
        scenario = json.loads(path.read_text(encoding="utf-8"))
        versions.add(scenario.get("spec_version"))
    if not files:
        raise SystemExit(f"error: no scenarios in {SCENARIO_DIR}")
    if len(versions) != 1:
        raise SystemExit(
            f"error: snapshot spec_version values differ: {sorted(versions)}"
        )
    lines = "\n".join(f"{name}:{digest}" for name, digest in sorted(files.items()))
    return (
        {
            "algorithm": "sha256",
            "combined_digest": _sha256_bytes(lines.encode("utf-8")),
            "files": files,
        },
        versions.pop(),
    )


def build_manifest():
    snapshot, spec_version = _scenario_snapshot()
    return {
        "kit": "mbcp-starter-kit",
        "kit_version": KIT_VERSION,
        "spec_version": spec_version,
        "spec_commit": _spec_commit(),
        "tier": "core",
        "protocol": {
            "name": PROTOCOL_NAME,
            "version": PROTOCOL_VERSION,
            "defined_in": "starter_kit/PROTOCOL.md",
            "protocol_md_sha256": _sha256_bytes(PROTOCOL_PATH.read_bytes()),
        },
        "artifacts": {
            "algorithm": "sha256",
            "files": {
                name: _sha256_bytes((KIT_ROOT / name).read_bytes())
                for name in ARTIFACT_FILES
            },
        },
        "scenario_snapshot": snapshot,
        "generated_by": "starter_kit/build_manifest.py",
    }


def main():
    manifest = build_manifest()
    MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {MANIFEST_PATH}")
    print(f"  spec_commit {manifest['spec_commit']}")
    print(f"  spec_version {manifest['spec_version']}")
    print(f"  scenarios {len(manifest['scenario_snapshot']['files'])}")
    print(f"  combined {manifest['scenario_snapshot']['combined_digest']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
