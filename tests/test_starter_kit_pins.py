"""SC-KIT-01/02: grep pins over the starter_kit tree (RFC R1 Q2/Q6).

Two pins, both with fire checks (a pin that cannot fire is decoration):

1. Zero-implementation-import pin (Q2 structural isolation): no file in
   starter_kit/ may carry an import of the main implementation package.
   The kit is derived from SPEC + scenarios + schemas only; the pin
   makes that machine-checkable.
2. Banned-word pin (Q6, GOVERNANCE principle 2): the seven banned
   capability-claim word forms must never appear in the kit tree — it
   is the outward-facing artifact surface.

House pattern (as in test_anchor_banned_words): needles are assembled
indirectly so this file never carries the raw forms either. Fire checks
inject real violations into a COPY of the tree and prove the scanner
trips.
"""

import shutil
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
KIT_DIR = REPO_ROOT / "starter_kit"

# Indirect assembly — never write the raw needles in this file.
IMPORT_NEEDLES = (
    "import " + "mbcp",
    "from " + "mbcp",
)
WORD_NEEDLES = (
    "certi" + "fied",
    "certi" + "fication",
    "tamper" + "-proof",
    "tamper" + "proof",
    "guaran" + "tee",
    "guaran" + "teed",
    "forgery" + "-proof",
)


def scan_tree(root, needles):
    """Return [(path, lineno, needle)] for every needle hit in the tree."""
    hits = []
    for path in sorted(Path(root).rglob("*")):
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary or unreadable: not a claims-bearing file
        for lineno, line in enumerate(text.splitlines(), 1):
            for needle in needles:
                if needle in line:
                    hits.append((path, lineno, needle))
    return hits


def test_sc_kit_01_zero_implementation_import_pin_tree_clean():
    hits = scan_tree(KIT_DIR, IMPORT_NEEDLES)
    assert hits == [], (
        "implementation-package imports in the starter kit tree: "
        + "; ".join(f"{p}:{n}: {needle!r}" for p, n, needle in hits)
    )


def test_sc_kit_02_zero_import_pin_fires_on_injected_violation():
    injections = {
        IMPORT_NEEDLES[0]: "import " + "mbcp\n",
        IMPORT_NEEDLES[1]: "from " + "mbcp import load\n",
    }
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "starter_kit"
        shutil.copytree(KIT_DIR, copy)
        for idx, (needle, line) in enumerate(injections.items()):
            target = copy / f"injected_{idx}.py"
            target.write_text(f"# violation\n{line}", encoding="utf-8")
            hits = scan_tree(copy, IMPORT_NEEDLES)
            assert hits, f"pin did not fire on injected {needle!r}"
            assert any(needle == hit[2] for hit in hits), (
                f"pin fired but on the wrong needle for {needle!r}: {hits}"
            )
            target.unlink()
        # a .md file must not be a blind spot either: if the scanner
        # ever narrows its file-type coverage, this injection keeps the
        # import needle pinned on the markdown surface too.
        md_target = copy / "injected_md.md"
        md_target.write_text(
            "# doc\n" + IMPORT_NEEDLES[1] + " import load\n",
            encoding="utf-8",
        )
        hits = scan_tree(copy, IMPORT_NEEDLES)
        assert hits, "pin did not fire on an import needle in a .md file"
        assert any(IMPORT_NEEDLES[1] == hit[2] for hit in hits), (
            f"pin fired but on the wrong needle for the .md injection: {hits}"
        )
        md_target.unlink()
        assert scan_tree(copy, IMPORT_NEEDLES) == [], (
            "pin stayed lit after cleanup"
        )


def test_sc_kit_03_banned_word_pin_tree_clean():
    hits = scan_tree(KIT_DIR, WORD_NEEDLES)
    assert hits == [], (
        "banned capability-claim word forms in the starter kit tree: "
        + "; ".join(f"{p}:{n}: {needle!r}" for p, n, needle in hits)
    )


def test_sc_kit_04_banned_word_pin_fires_on_injected_violation():
    injections = {
        WORD_NEEDLES[0]: "this receipt was certi" + "fied by the kit",
        WORD_NEEDLES[1]: "a certi" + "fication is issued",
        WORD_NEEDLES[2]: "described as tamper" + "-proof storage",
        WORD_NEEDLES[3]: "described as tamper" + "proof storage",
        WORD_NEEDLES[4]: "we guaran" + "tee deletion",
        WORD_NEEDLES[5]: "deletion is guaran" + "teed",
        WORD_NEEDLES[6]: "a forgery" + "-proof receipt",
    }
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "starter_kit"
        shutil.copytree(KIT_DIR, copy)
        for idx, (needle, sentence) in enumerate(injections.items()):
            target = copy / f"injected_{idx}.md"
            target.write_text(f"# doc\n{sentence}\n", encoding="utf-8")
            hits = scan_tree(copy, WORD_NEEDLES)
            assert hits, f"pin did not fire on injected {needle!r}"
            assert any(needle == hit[2] for hit in hits), (
                f"pin fired but on the wrong needle for {needle!r}: {hits}"
            )
            target.unlink()
        assert scan_tree(copy, WORD_NEEDLES) == [], (
            "pin stayed lit after cleanup"
        )
