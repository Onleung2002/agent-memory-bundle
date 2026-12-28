"""K3 reference verifier acceptance + K2xK3 negative-fixture interface tests.

Pure stdlib, zero main-package imports (same blind-writing boundary as the
starter kit). Builds signed sample artifacts in memory using an RFC 8032
signer pinned against the RFC 8032 section 7.1 TEST 1 vector.
"""

import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER_PATH = REPO_ROOT / "starter_kit" / "reference_verifier.py"
CASES_PATH = REPO_ROOT / "tests" / "negative_fixtures" / "cases.json"
REFSTORE_PATH = REPO_ROOT / "starter_kit" / "reference_store.py"
SELFCHECK_PATH = REPO_ROOT / "starter_kit" / "run_selfcheck.py"
RUNNER_PATH = REPO_ROOT / "tools" / "run_scenarios.py"
STUB_PATH = REPO_ROOT / "tests" / "fixtures" / "starter_kit_stub" / "stub_adapter.py"

RFC8032_TEST1_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
RFC8032_TEST1_PK = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
RFC8032_TEST1_SIG = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


rv = _load_module("k3_reference_verifier", VERIFIER_PATH)


def _rfc8032_sign(seed_hex, message):
    """RFC 8032 section 5.1.6 deterministic signer for test fixtures only."""
    seed = bytes.fromhex(seed_hex)
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = rv._pt_mul(a, rv._BASE)
    x, y, z, _ = pub
    inv_z = pow(z, rv._P - 2, rv._P)
    x, y = (x * inv_z) % rv._P, (y * inv_z) % rv._P
    pub_bytes = (y | ((x & 1) << 255)).to_bytes(32, "little")
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % rv._L
    point_r = rv._pt_mul(r, rv._BASE)
    rx, ry, rz, _ = point_r
    inv_rz = pow(rz, rv._P - 2, rv._P)
    rx, ry = (rx * inv_rz) % rv._P, (ry * inv_rz) % rv._P
    r_bytes = (ry | ((rx & 1) << 255)).to_bytes(32, "little")
    k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + message).digest(), "little") % rv._L
    s = (r + k * a) % rv._L
    return pub_bytes.hex(), (r_bytes + s.to_bytes(32, "little")).hex()


def _make_record(record_id, body, lifecycle="active", priority="standard",
                 sensitivity=None, exportable=True, max_chars=4096, extra=None):
    rec = {
        "id": record_id,
        "kind": "fact",
        "body": body,
        "scope": {"owner": "demo-user"},
        "time": {"created": "2026-12-13T00:00:00Z"},
        "lifecycle": lifecycle,
        "provenance": {"source": "k3-test"},
        "consent": {"exportable": exportable},
        "integrity": {"algo": "sha256", "digest": rv.canonical_sha256(body)},
        "mbcp": {
            "load_policy": {
                "priority": priority,
                "max_chars": max_chars,
                "on_budget_exceed": "skip",
                "merge": "append_first_wins",
            }
        },
    }
    if sensitivity is not None:
        rec["provenance"]["sensitivity"] = sensitivity
    if extra:
        rec.update(extra)
    return rec


def _make_manifest(bundle_id, records=None, tombstones=None):
    return {
        "bundle": {"id": bundle_id},
        "mbcp_version": "0.1",
        "records": records if records is not None else [],
        "tombstones": tombstones if tombstones is not None else [],
    }


def _make_tombstone(target_id, deleted_at="2026-12-13T01:00:00Z", reason="erasure", arts=None):
    return {
        "target_id": target_id,
        "deleted_at": deleted_at,
        "reason": reason,
        "derived_artifacts": list(arts or []),
    }


def _sign_envelope(body_key, body, seed_hex=RFC8032_TEST1_SEED):
    # A-47 PINNED (Isaac ruling 2026-12-16): the envelope integrity.digest
    # hashes the INNER body (not the {body_key: body} wrapper) and key_id
    # hashes the RAW 32-byte pubkey — the known-vector fixture converged in
    # R3-c together with the K2 demo and the mbcp runtime reading.
    pub_hex = _rfc8032_sign(seed_hex, b"")[0]
    body["attestation_pubkey"] = pub_hex
    body["key_id"] = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:16]
    integrity = {"algo": "sha256", "digest": rv.canonical_sha256(body)}
    preimage = rv.canonical_bytes({body_key: body, "integrity": integrity})
    _, sig_hex = _rfc8032_sign(seed_hex, preimage)
    return {body_key: body, "integrity": integrity, "attestation_sig": sig_hex}


def _make_receipt(tombstone, removed_records, bundle_set, issued_at="2026-12-13T02:00:00Z",
                  supersedes=None, reason=None, derived=None):
    rcpt = {
        "id": "rcpt-" + rv.canonical_sha256({"t": tombstone, "at": issued_at})[:16],
        "spec_version": "0.1",
        "level": "L1",
        "issued_at": issued_at,
        "bundle_id": "demo-bundle-a",
        "target_id": tombstone["target_id"],
        "reason": tombstone["reason"] if reason is None else reason,
        "tombstone": tombstone,
        "tombstone_digest": rv.canonical_sha256(tombstone),
        "removed_records": removed_records,
        "inventory": {
            "bundle_set": sorted(bundle_set),
            "inventory_digest": rv.canonical_sha256(sorted(bundle_set)),
        },
        "derived_artifacts": list(tombstone["derived_artifacts"] if derived is None else derived),
        "derived_artifacts_verified": False,
        "propagation": {"propagated_to": []},
        "limitations": ["L1 shape sample; L3 derived-artifact erasure not proven"],
    }
    if supersedes is not None:
        rcpt["supersedes"] = supersedes
    return _sign_envelope("receipt", rcpt)


def _make_pack(source_root, tombstones, issued_at="2026-12-13T03:00:00Z"):
    digests = sorted(rv.canonical_sha256(t) for t in tombstones)
    pack_digest = rv.canonical_sha256({"source_root": source_root, "tombstone_digests": digests})
    pack = {
        "source_root": source_root,
        "issued_at": issued_at,
        "tombstones": tombstones,
        "tombstone_digests": digests,
        "pack_digest": pack_digest,
        "attestation": {"source_root": source_root, "pack_digest": pack_digest, "issued_at": issued_at},
    }
    return _sign_envelope("pack", pack)


def _make_ack(pack, imported_at="2026-12-13T03:05:00Z"):
    # A-48 PINNED (Isaac ruling 2026-12-16): the unsigned ack envelope
    # integrity.digest hashes the INNER ack body, not the {"ack": ...}
    # wrapper.
    ack = {
        "for_source_root": pack["pack"]["source_root"],
        "pack_digest": pack["pack"]["pack_digest"],
        "imported_tombstone_digests": pack["pack"]["tombstone_digests"],
        "imported_at": imported_at,
        "limitations": ["digest-chain binding only"],
    }
    return {"ack": ack, "integrity": {"algo": "sha256", "digest": rv.canonical_sha256(ack)}}


def _clean_sample():
    tomb = _make_tombstone("rec-old", arts=["chunk:rec-old:0", "emb:rec-old"])
    rec_keep = _make_record("rec-keep", "unicode body: café ☃")
    rec_arch = _make_record("rec-arch", "archived stays", lifecycle="archived")
    manifests = [
        _make_manifest("demo-bundle-a", [rec_keep], [tomb]),
        _make_manifest("demo-bundle-b", [rec_arch]),
    ]
    store = {"records": [rec_keep, rec_arch], "tombstones": [tomb]}
    receipt = _make_receipt(
        tomb,
        [{"id": "rec-old", "digest": rv.canonical_sha256("old body")}],
        ["demo-bundle-a", "demo-bundle-b"],
    )
    pack = _make_pack("root-alpha", [tomb])
    ack = _make_ack(pack)
    return {"manifests": manifests, "store": store, "receipt": receipt, "pack": pack, "ack": ack}


def _run_cli(args):
    return subprocess.run(
        [sys.executable, str(VERIFIER_PATH), *args],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=60,
    )


def _verify_obj(obj, tmp_path, name="artifact.json", extra_args=None):
    path = tmp_path / name
    path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
    proc = _run_cli([str(path), "--json", *(extra_args or [])])
    report = json.loads(proc.stdout) if proc.stdout.strip() else None
    return proc, report


def _check(report, check_id):
    return next(c for c in report["checks"] if c["id"] == check_id)


def _cases():
    return json.loads(CASES_PATH.read_text(encoding="utf-8"))["cases"]


# ------------------------------------------------------------- unit gates


def test_rv_01_self_test_cli_passes():
    proc = _run_cli(["--self-test"])
    assert proc.returncode == 0, proc.stderr
    assert "SELF-TEST OK" in proc.stdout


def test_rv_02_canonical_form_sorts_keys_raw_utf8_and_rejects_nonfinite():
    value = {"z": 1, "a": {"y": "é☃", "b": "2026-01-01T00:00:00.123400+08:00"}}
    raw = rv.canonical_bytes(value)
    assert raw == '{"a":{"b":"2026-01-01T00:00:00.123400+08:00","y":"é☃"},"z":1}'.encode("utf-8")
    assert b" " not in raw and b"\\u" not in raw
    assert json.loads(raw.decode("utf-8")) == value
    for bad in (float("nan"), float("inf"), {"x": float("-inf")}):
        try:
            rv.canonical_bytes(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"non-finite value {bad} accepted")


def test_rv_03_ed25519_rfc8032_kat_and_malleability_rejected():
    assert _rfc8032_sign(RFC8032_TEST1_SEED, b"") == (RFC8032_TEST1_PK, RFC8032_TEST1_SIG)
    rv.verify_ed25519(RFC8032_TEST1_PK, b"", RFC8032_TEST1_SIG)
    # Identity / all-zero pubkey rejected (SPEC 1.2.6 keypoint gate).
    for bad_pk in ("00" * 32, "01" + "00" * 31, "ff" * 32):
        try:
            rv.verify_ed25519(bad_pk, b"", RFC8032_TEST1_SIG)
        except ValueError:
            pass
        else:
            raise AssertionError(f"invalid pubkey {bad_pk[:8]} accepted")
    # Malleated scalar S + L must be rejected (RFC 8032 section 5.1.7).
    sig_bytes = bytes.fromhex(RFC8032_TEST1_SIG)
    s_val = int.from_bytes(sig_bytes[32:], "little")
    malleated = sig_bytes[:32] + (s_val + rv._L).to_bytes(32, "little")
    try:
        rv.verify_ed25519(RFC8032_TEST1_PK, b"", malleated.hex())
    except ValueError as err:
        assert "S >= L" in str(err)
    else:
        raise AssertionError("malleated S + L signature accepted")


def test_rv_04_clean_signed_sample_all_derived_pass():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        out_path = tmp_path / "report.json"
        sample_path = tmp_path / "sample.json"
        sample_path.write_text(json.dumps(_clean_sample(), ensure_ascii=False), encoding="utf-8")
        proc = _run_cli([str(sample_path), "--json-out", str(out_path)])
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "roll-up: pass=" in proc.stdout and "verdict: PASS" in proc.stdout
        report = json.loads(out_path.read_text(encoding="utf-8"))
        s = report["summary"]
        assert s["fail"] == 0 and s["ok"] is True
        # R3-c: 10 former SKIP legs DERIVED per A-34/35/40/46/47/48/49
        # rulings — 36 DERIVED pass; 6 NOT DERIVED remain (X-01..04, L-01,
        # P-06) plus B-01/B-02/B-03 skip for want of load-path bundles.
        assert s["pass"] == 33, s
        assert s["skip"] == 9
        assert s["pass"] + s["fail"] + s["skip"] == s["total"] == 42
        # A-49/A-47/A-48 preimage + mirror legs now enforce on the sample.
        for cid in ("R-02", "P-02", "R-08", "L-03", "P-05", "ACK-02"):
            assert _check(report, cid)["status"] == "pass", _check(report, cid)
        assert _check(report, "R-05")["status"] == "pass"
        skipped = {c["id"] for c in report["checks"] if c["status"] == "skip"}
        assert skipped == {"X-01", "X-02", "X-03", "X-04", "L-01", "P-06", "B-01", "B-02", "B-03"}, skipped
        for check in report["checks"]:
            assert check["clauses"], check


def test_rv_05_k2_demo_state_only_l02_placeholder_fails():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        proc = subprocess.run(
            [sys.executable, str(REFSTORE_PATH)], cwd=REPO_ROOT,
            capture_output=True, text=True, check=True, timeout=60,
        )
        raw_json = proc.stdout.split("\n}\n", 1)[0] + "\n}\n"
        state = json.loads(raw_json)
        vproc, report = _verify_obj(state, tmp_path, "k2_demo.json")
        assert vproc.returncode == 1
        failed = [c["id"] for c in report["checks"] if c["status"] == "fail"]
        assert failed == ["L-02"], report["checks"]
        assert "small-order or identity" in _check(report, "L-02")["reason"]
        # R3-c A-47 convergence: the demo emits the inner-body envelope
        # digest and the raw-pubkey key_id, so R-08/L-03 now pass; only
        # the all-zero L4 placeholder signature still fails (f16).
        assert _check(report, "R-08")["status"] == "pass"
        assert _check(report, "L-03")["status"] == "pass"
        s = report["summary"]
        assert (s["pass"], s["fail"], s["skip"]) == (25, 1, 16), s


# ------------------------------------------------- K2 x K3 13-case interface


def test_rv_06_k2_negative_fixtures_interface_consistency():
    cases = {c["id"]: c for c in _cases()}
    assert len(cases) == 13
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        # 1-2: tampered record digests -> C-03 fails and names the bad copy id.
        for cid in ("NEG-DIGEST-01", "NEG-DIGEST-02"):
            case = cases[cid]
            proc, report = _verify_obj(case["input"], tmp_path, f"{cid}.json")
            assert proc.returncode == 1, cid
            c03 = _check(report, "C-03")
            assert c03["status"] == "fail", cid
            bad_id = case["expect"]["dropped_ids"][0]
            assert bad_id in c03["reason"], (cid, c03["reason"])

        # 3: receipt.reason tamper -> signed receipt fails L-02 AND R-08
        # (A-47 PINNED: envelope digest over the inner receipt body, so a
        # body tamper breaks integrity.digest even before the signature).
        case = cases["NEG-DIGEST-03"]
        sample = _clean_sample()
        tampered = copy.deepcopy(sample["receipt"])
        reason = tampered["receipt"]["reason"]
        tampered["receipt"]["reason"] = ("!" if not reason.endswith("!") else "?") + reason[1:]
        proc, report = _verify_obj({"receipt": tampered}, tmp_path, "NEG-DIGEST-03.json")
        assert proc.returncode == 1
        assert _check(report, "L-02")["status"] == "fail"
        assert _check(report, "R-08")["status"] == "fail"
        assert "A-47" in _check(report, "R-08")["reason"]
        # Unsigned K2 demo receipt (wrapper-digest era fixture): A-47
        # convergence is R3-c demo scope; until then the demo envelope
        # fails R-08 as well as L-02 (honest placeholder, f16/f17).
        rs = _load_module("k2_refstore_for_neg03", REFSTORE_PATH)
        demo_env = copy.deepcopy(rs.demo_state()["receipt"])
        demo_env["receipt"]["reason"] = "tampered reason"
        _, unsigned_report = _verify_obj({"receipt": demo_env}, tmp_path, "NEG-DIGEST-03-unsigned.json")
        assert _check(unsigned_report, "R-08")["status"] == "fail"
        assert _check(unsigned_report, "L-02")["status"] == "fail"

        # 4: store-tombstoned id resurrection (case-variant, fresh digest) -> W-01.
        case = cases["NEG-TOMB-01"]
        proc, report = _verify_obj(case["input"], tmp_path, "NEG-TOMB-01.json")
        assert proc.returncode == 1
        w01 = _check(report, "W-01")
        assert w01["status"] == "fail" and case["expect"]["names_id"] in w01["reason"]

        # 5: empty tombstone target_id -> T-01 structural rejection.
        case = cases["NEG-TOMB-02"]
        proc, report = _verify_obj(case["input"], tmp_path, "NEG-TOMB-02.json")
        assert proc.returncode == 1
        assert _check(report, "T-01")["status"] == "fail"
        assert "target_id" in _check(report, "T-01")["reason"]

        # 6-7: runner-scoped expected-failures baseline cases. K1's
        # run_selfcheck.py pins kit_version=0.1.0 (f15), so exercise the same
        # K1 baseline engine on a temp kit copy without the versioned manifest.
        kit_copy = tmp_path / "kit-no-manifest"
        shutil.copytree(REPO_ROOT / "starter_kit", kit_copy)
        (kit_copy / "KIT_MANIFEST.json").unlink()
        for cid in ("NEG-BASELINE-01", "NEG-BASELINE-02"):
            case = cases[cid]
            baseline = tmp_path / f"{cid}-baseline.json"
            baseline.write_text(json.dumps({
                "implementation": "k3-interface",
                "expected_failures": [
                    {"scenario": sid, "reason": "deliberately unknown id", "date": "2026-12-13"}
                    for sid in case["input"]["baseline_ids"]
                ],
            }), encoding="utf-8")
            bproc = subprocess.run(
                [sys.executable, str(kit_copy / "run_selfcheck.py"),
                 "--adapter", str(REFSTORE_PATH), "--expected-failures", str(baseline)],
                cwd=REPO_ROOT, capture_output=True, text=True, timeout=60,
            )
            assert bproc.returncode == case["expect"]["returncode"], bproc.stdout + bproc.stderr
            for needle in case["expect"]["stdout_contains"]:
                assert needle in bproc.stdout, (cid, needle, bproc.stdout)

        # 8: unknown scenario op -> runner contract error exit 2.
        case = cases["NEG-OP-01"]
        scen_dir = tmp_path / "neg-op"
        scen_dir.mkdir()
        (scen_dir / "neg-op.yaml").write_text(json.dumps(case["input"]["scenario"]), encoding="utf-8")
        oproc = subprocess.run(
            [sys.executable, str(RUNNER_PATH), "--tier", "core", "--adapter", str(STUB_PATH),
             "--scenarios-dir", str(scen_dir)],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=60,
        )
        assert oproc.returncode == case["expect"]["returncode"], oproc.stdout + oproc.stderr
        for needle in case["expect"]["stderr_contains"]:
            assert needle in oproc.stderr

        # 9-11: missing required fields -> W-04 structural rejection.
        for cid in ("NEG-SCHEMA-01", "NEG-SCHEMA-02", "NEG-SCHEMA-03"):
            case = cases[cid]
            proc, report = _verify_obj(case["input"], tmp_path, f"{cid}.json")
            assert proc.returncode == 1, cid
            assert _check(report, "W-04")["status"] == "fail", cid
            assert "missing required key" in _check(report, "W-04")["reason"]

        # 12: secret + exportable=true -> W-05 consent invariant.
        case = cases["NEG-CONSENT-01"]
        inp = case["input"]
        rec = _make_record(inp["record_id"], inp["body"], sensitivity=inp["sensitivity"], exportable=inp["exportable"])
        proc, report = _verify_obj(_make_manifest("neg-consent-01", [rec]), tmp_path, "NEG-CONSENT-01.json")
        assert proc.returncode == 1
        assert [c["id"] for c in report["checks"] if c["status"] == "fail"] == ["W-05"]
        assert "secret" in _check(report, "W-05")["reason"] and "exportable=true" in _check(report, "W-05")["reason"]

        # 13: SPEC 1.2.7 fail-closed intake auth — harness pin + live P-06 check.
        case = cases["NEG-AUTH-01"]
        scenario = json.loads((REPO_ROOT / case["input"]["scenario_path"]).read_text(encoding="utf-8"))
        assert scenario["level"] == "harness"
        assert scenario["expect"]["error"] == case["expect"]["error"] == "AuthorizationRejectedError"
        pack = _make_pack("root-alpha", [_make_tombstone("rec-old")])
        allowlist = tmp_path / "allowlist.json"
        allowlist.write_text("[]", encoding="utf-8")
        proc, report = _verify_obj({"pack": pack}, tmp_path, "NEG-AUTH-01.json",
                                   extra_args=["--accept-list", str(allowlist)])
        assert proc.returncode == 1
        assert _check(report, "P-06")["status"] == "fail"
        assert "not in supplied accept-list" in _check(report, "P-06")["reason"]
        # Without --accept-list the verifier honestly skips rather than passing.
        _, no_cfg = _verify_obj({"pack": pack}, tmp_path, "NEG-AUTH-01-nocfg.json")
        assert _check(no_cfg, "P-06")["status"] == "skip"


# ------------------------------------------------- SPEC 1.2.x edge behavior


def test_rv_07_tombstone_dedupe_instant_tiebreak_and_union():
    older = _make_tombstone("rec-a", "2026-06-01T00:00:00+08:00", "older", ["z:1"])
    same_instant_later_z = _make_tombstone("rec-a", "2026-05-31T16:00:00Z", "tie", ["a:2"])
    newer = _make_tombstone("REC-A", "2026-06-01T00:00:00Z", "newest", ["m:3"])
    merged = rv.dedupe_tombstones([newer, same_instant_later_z, older])
    assert len(merged) == 1
    assert merged[0]["deleted_at"] == "2026-06-01T00:00:00Z"
    assert merged[0]["reason"] == "newest"
    assert merged[0]["derived_artifacts"] == ["a:2", "m:3", "z:1"]
    # Equal instants resolve by greatest full-dict canonical SHA-256 (A-36).
    tied = rv.dedupe_tombstones([older, same_instant_later_z])
    expected_winner = max([older, same_instant_later_z], key=rv.canonical_sha256)
    assert tied[0]["reason"] == expected_winner["reason"]
    with tempfile.TemporaryDirectory() as tmp:
        bad = _make_manifest("dedupe-bad", tombstones=[_make_tombstone("rec-x", "not-a-date")])
        _, report = _verify_obj({"bundles": [bad]}, Path(tmp))
        assert _check(report, "T-02")["status"] == "fail"


def test_rv_08_write_boundary_casefold_and_store_survivor_rejected():
    tomb = _make_tombstone("rec-x")
    store = {"records": [], "tombstones": [tomb]}
    incoming = _make_manifest("b-in", [_make_record("REC-X", "fresh", lifecycle="deleted")])
    with tempfile.TemporaryDirectory() as tmp:
        _, report = _verify_obj({"store": store, "bundle": incoming}, Path(tmp))
        assert _check(report, "W-01")["status"] == "fail"
        # A store that still holds a record targeted by its own journal fails T-05/W-03.
        bad_store = {"records": [_make_record("rec-x", "resurrected")], "tombstones": [tomb]}
        _, bad_report = _verify_obj(bad_store, Path(tmp), "bad_store.json")
        assert _check(bad_report, "T-05")["status"] == "fail"


def test_rv_09_receipt_tombstone_and_inventory_digest_gates():
    sample = _clean_sample()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        # Wrong tombstone_digest preimage now FAILS R-02 (A-49 PINNED),
        # and the signed envelope is also caught by L-02.
        bad_ts = copy.deepcopy(sample)
        bad_ts["receipt"]["receipt"]["tombstone_digest"] = "0" * 64
        _, r1 = _verify_obj(bad_ts, tmp_path, "bad_ts.json")
        assert _check(r1, "R-02")["status"] == "fail"
        assert "A-49" in _check(r1, "R-02")["reason"]
        assert _check(r1, "L-02")["status"] == "fail"

        # Mirror break: top-level target_id diverging from the embedded
        # tombstone is field-level forgery under A-49 (named, not a
        # silent journal lookup miss).
        bad_mirror = copy.deepcopy(sample)
        bad_mirror["receipt"]["receipt"]["target_id"] = "rec-rewritten"
        _, r1m = _verify_obj(bad_mirror, tmp_path, "bad_mirror.json")
        assert _check(r1m, "R-02")["status"] == "fail"
        assert "mirror" in _check(r1m, "R-02")["reason"]

        # Envelope digest reverted to the {"receipt": ...} wrapper: R-08
        # fails (A-47), and the signature no longer verifies either.
        bad_env = copy.deepcopy(sample)
        body = bad_env["receipt"]["receipt"]
        bad_env["receipt"]["integrity"]["digest"] = rv.canonical_sha256({"receipt": body})
        _, r1w = _verify_obj(bad_env, tmp_path, "bad_wrapper.json")
        assert _check(r1w, "R-08")["status"] == "fail"
        assert "A-47" in _check(r1w, "R-08")["reason"]
        assert _check(r1w, "L-02")["status"] == "fail"

        # key_id over the hex TEXT instead of the raw key bytes: L-03.
        bad_kid = copy.deepcopy(sample)
        pub = bad_kid["receipt"]["receipt"]["attestation_pubkey"]
        bad_kid["receipt"]["receipt"]["key_id"] = hashlib.sha256(pub.encode("ascii")).hexdigest()[:16]
        _, r1k = _verify_obj(bad_kid, tmp_path, "bad_keyid.json")
        assert _check(r1k, "L-03")["status"] == "fail"
        assert "A-47" in _check(r1k, "L-03")["reason"]

        # Schema-pinned hex64 pattern on tombstone_digest is still DERIVED
        # and fires NAMED (prove_red 'verifier-receipt-tombstone-digest-
        # pattern-unchecked' pins this check independently of the A-49
        # preimage leg, which would otherwise subsume the fixture).
        bad_fmt = copy.deepcopy(sample)
        bad_fmt["receipt"]["receipt"]["tombstone_digest"] = "not-hex64"
        _, r1b = _verify_obj(bad_fmt, tmp_path, "bad_ts_fmt.json")
        assert _check(r1b, "R-02")["status"] == "fail"
        assert "64 lowercase hex chars" in _check(r1b, "R-02")["reason"]

        # Without co-supplied manifests, R-05 skips rather than passing.
        _, r1c = _verify_obj({"receipt": sample["receipt"]}, tmp_path, "receipt_only.json")
        assert _check(r1c, "R-05")["status"] == "skip"
        assert "no co-supplied manifests" in _check(r1c, "R-05")["reason"]

        bad_inv = copy.deepcopy(sample)
        bad_inv["receipt"]["receipt"]["inventory"]["bundle_set"] = ["demo-bundle-a"]
        _, r2 = _verify_obj(bad_inv, tmp_path, "bad_inv.json")
        assert _check(r2, "R-04")["status"] == "fail"
        assert _check(r2, "R-05")["status"] == "fail"


def test_rv_10_receipt_supersession_chain_and_under_report():
    tomb = _make_tombstone("rec-old")
    r1 = _make_receipt(tomb, [{"id": "rec-old", "digest": "a" * 64}], ["b1"])
    r2 = _make_receipt(tomb, [{"id": "rec-old", "digest": "a" * 64}, {"id": "rec-old", "digest": "b" * 64}],
                       ["b1"], issued_at="2026-12-13T04:00:00Z", supersedes=r1["integrity"]["digest"])
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        _, ok = _verify_obj({"receipts": [r1, r2]}, tmp_path, "chain_ok.json")
        assert _check(ok, "R-06")["status"] == "pass" and _check(ok, "R-07")["status"] == "pass"
        # Broken predecessor -> R-06 fails closed.
        _, broken = _verify_obj({"receipt": r2}, tmp_path, "chain_broken.json")
        assert _check(broken, "R-06")["status"] == "fail"
        # Superseding receipt shrinking removal accounting -> R-07 fails.
        shrunk = _make_receipt(tomb, [{"id": "rec-old", "digest": "b" * 64}], ["b1"],
                               issued_at="2026-12-13T05:00:00Z", supersedes=r1["integrity"]["digest"])
        _, bad = _verify_obj({"receipts": [r1, shrunk]}, tmp_path, "chain_shrunk.json")
        assert _check(bad, "R-07")["status"] == "fail"
        # Cross-target supersedes link -> recorded defensive guard (beyond
        # SPEC 1.2.2 text) fails R-06 closed.
        other = _make_receipt(_make_tombstone("rec-other"),
                              [{"id": "rec-other", "digest": "c" * 64}], ["b1"],
                              issued_at="2026-12-13T06:00:00Z", supersedes=r1["integrity"]["digest"])
        _, cross = _verify_obj({"receipts": [r1, other]}, tmp_path, "chain_cross_target.json")
        assert _check(cross, "R-06")["status"] == "fail"
        assert "defensive guard beyond SPEC 1.2.2 text" in _check(cross, "R-06")["reason"]


def test_rv_11_propagation_pack_binds_source_root_and_ack():
    tomb = _make_tombstone("rec-old", arts=["emb:1"])
    pack_a = _make_pack("root-a", [tomb])
    pack_b = _make_pack("root-b", [tomb])
    assert pack_a["pack"]["pack_digest"] != pack_b["pack"]["pack_digest"]
    ack = _make_ack(pack_a)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        _, ok = _verify_obj({"pack": pack_a, "ack": ack}, tmp_path, "pack_ack_ok.json")
        assert _check(ok, "P-03")["status"] == "pass" and _check(ok, "ACK-01")["status"] == "pass"
        # A-49/A-47/A-48 legs pass on the well-formed fixture.
        assert _check(ok, "P-02")["status"] == "pass"
        assert _check(ok, "P-05")["status"] == "pass"
        assert _check(ok, "ACK-02")["status"] == "pass"
        bad_pack = copy.deepcopy(pack_a)
        bad_pack["pack"]["pack_digest"] = pack_b["pack"]["pack_digest"]
        _, bad = _verify_obj({"pack": bad_pack, "ack": ack}, tmp_path, "pack_bad.json")
        assert _check(bad, "P-03")["status"] == "fail"
        # Schema-pinned hex64 item pattern on tombstone_digests stays DERIVED.
        bad_digests = copy.deepcopy(pack_a)
        bad_digests["pack"]["tombstone_digests"] = ["not-hex64"]
        _, bad_p02 = _verify_obj({"pack": bad_digests}, tmp_path, "pack_bad_digests.json")
        assert _check(bad_p02, "P-02")["status"] == "fail"
        assert "hex64" in _check(bad_p02, "P-02")["reason"]
        # A-49: an UNSORTED digest list must not be silently repaired by
        # the verifier (mbcp gate-order precedent, R3-b3). Needs two
        # tombstones so the reversal actually changes the order.
        tomb_2 = _make_tombstone("rec-older", arts=["emb:2"])
        pack_two = _make_pack("root-two", [tomb, tomb_2])
        assert len(pack_two["pack"]["tombstone_digests"]) == 2
        unsorted = copy.deepcopy(pack_two)
        unsorted["pack"]["tombstone_digests"] = list(reversed(unsorted["pack"]["tombstone_digests"]))
        _, bad_sorted = _verify_obj({"pack": unsorted}, tmp_path, "pack_unsorted.json")
        assert _check(bad_sorted, "P-02")["status"] == "fail"
        assert "pre-sorted" in _check(bad_sorted, "P-02")["reason"]
        # Same two-tombstone pack, honestly built, passes P-02/P-05.
        _, two_ok = _verify_obj({"pack": pack_two}, tmp_path, "pack_two_ok.json")
        assert _check(two_ok, "P-02")["status"] == "pass"
        # A-47: wrapper envelope digest on the pack fails P-05.
        bad_wrapper = copy.deepcopy(pack_a)
        bad_wrapper["integrity"]["digest"] = rv.canonical_sha256({"pack": bad_wrapper["pack"]})
        _, bad_wrap = _verify_obj({"pack": bad_wrapper}, tmp_path, "pack_wrapper.json")
        assert _check(bad_wrap, "P-05")["status"] == "fail"
        assert "A-47" in _check(bad_wrap, "P-05")["reason"]
        # A-48: wrapper envelope digest on the ack fails ACK-02.
        bad_ack = _make_ack(pack_a)
        bad_ack["integrity"]["digest"] = rv.canonical_sha256({"ack": bad_ack["ack"]})
        _, bad_ack_r = _verify_obj({"pack": pack_a, "ack": bad_ack}, tmp_path, "ack_wrapper.json")
        assert _check(bad_ack_r, "ACK-02")["status"] == "fail"
        assert "A-48" in _check(bad_ack_r, "ACK-02")["reason"]


def test_rv_12_usage_errors_exit_2():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        assert _run_cli([str(tmp_path / "missing.json")]).returncode == 2
        assert _run_cli([]).returncode == 2
        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{not json", encoding="utf-8")
        assert _run_cli([str(bad_json)]).returncode == 2
        nan_json = tmp_path / "nan.json"
        nan_json.write_text('{"records": [], "tombstones": [], "x": NaN}', encoding="utf-8")
        assert _run_cli([str(nan_json)]).returncode == 2
        unknown = tmp_path / "unknown.json"
        unknown.write_text('{"hello": "world"}', encoding="utf-8")
        proc = _run_cli([str(unknown)])
        assert proc.returncode == 2 and "unrecognized" in proc.stderr


def test_rv_13_bundle_directory_input():
    sample = _clean_sample()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        (tmp_path / "manifest-a.json").write_text(json.dumps(sample["manifests"][0]), encoding="utf-8")
        (tmp_path / "manifest-b.json").write_text(json.dumps(sample["manifests"][1]), encoding="utf-8")
        (tmp_path / "tombstones.jsonl").write_text(json.dumps(sample["store"]["tombstones"][0]) + "\n", encoding="utf-8")
        (tmp_path / "receipt.json").write_text(json.dumps(sample["receipt"]), encoding="utf-8")
        proc = _run_cli([str(tmp_path)])
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "T-04" in proc.stdout and "L-02" in proc.stdout


def test_rv_14_manifest_artifact_pins_recomputed():
    manifest = json.loads((REPO_ROOT / "starter_kit" / "KIT_MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["kit_version"] == "0.3.0"
    out = subprocess.run(
        ["git", "log", "-1", "--format=%H", "--", "SPEC.md"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=True,
    )
    assert manifest["spec_commit"] == out.stdout.strip()
    artifacts = manifest["artifacts"]
    for rel in ("reference_verifier.py", "verifier_checks_catalog.md", "README.md"):
        digest = hashlib.sha256((REPO_ROOT / "starter_kit" / rel).read_bytes()).hexdigest()
        assert artifacts["files"][rel] == digest, rel


# ------------------------------------------- R3-c DERIVED conversion pins


def _load_ok_bundle_set():
    """One consistent bundles+load_result pair for the B-01/02/03 pass leg."""
    rec = _make_record("rec-a", "hello", priority="standard", max_chars=4096)
    manifest = _make_manifest("b1", [rec])
    load_result = {"records": [rec], "dropped_ids": []}
    return {"bundles": [manifest], "load_result": load_result}


def test_rv_15_a34_a35_a40_w06_derived_checks_fire():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        # Pass leg: consistent bundles + load_result -> B-01/B-02/B-03 pass.
        _, ok = _verify_obj(_load_ok_bundle_set(), tmp_path, "b_ok.json")
        assert _check(ok, "B-01")["status"] == "pass", _check(ok, "B-01")
        assert _check(ok, "B-02")["status"] == "pass", _check(ok, "B-02")
        assert _check(ok, "B-03")["status"] == "pass", _check(ok, "B-03")

        # A-40 red leg: load-path manifest without bundle.id is rejected
        # (the empty-string sort key is not tolerated).
        no_bid = _make_manifest("b1", [_make_record("rec-a", "hello")])
        del no_bid["bundle"]["id"]
        _, bad_b03 = _verify_obj({"bundles": [no_bid]}, tmp_path, "b03.json")
        assert _check(bad_b03, "B-03")["status"] == "fail"
        assert "A-40" in _check(bad_b03, "B-03")["reason"]

        # A-34 red leg: class budget computed from PRE-MERGE copies gives
        # min(5, 4096)=5 and would admit 10 chars; the winner-only budget
        # is min(4096)=4096... build the discriminating shape instead:
        # winners rec-a (max_chars 5) and rec-b (max_chars 50) -> pool 5;
        # a load_result claiming 10 loaded chars in that class is a lie
        # under the winner-only reading.
        rec_a = _make_record("rec-a", "12345", priority="standard", max_chars=5)
        rec_b = _make_record("rec-b", "67890", priority="standard", max_chars=50)
        manifest = _make_manifest("b1", [rec_a, rec_b])
        fake_loaded = copy.deepcopy(rec_b)
        fake_loaded["body"] = "6789012345"  # 10 chars, digest still valid
        fake_loaded["integrity"]["digest"] = rv.canonical_sha256("6789012345")
        _, bad_b01 = _verify_obj(
            {"bundles": [manifest], "load_result": {"records": [rec_a, fake_loaded], "dropped_ids": []}},
            tmp_path, "b01.json",
        )
        assert _check(bad_b01, "B-01")["status"] == "fail"
        assert "A-34" in _check(bad_b01, "B-01")["reason"]

        # A-35 red leg: two manifests sharing bundle.id both carry a copy
        # of rec-x; a load_result containing the LOSER copy means one
        # duplicate manifest was eliminated pre-merge.
        copy_m1 = _make_record("rec-x", "from m1")
        copy_m2 = _make_record("rec-x", "from m2")
        m1 = _make_manifest("dup-b", [copy_m1])
        m2 = _make_manifest("dup-b", [copy_m2])
        winners = rv.recompute_merge_winners([m1, m2])
        winner_copy = winners[rv.normalize_id("rec-x")]
        loser = copy.deepcopy(copy_m1 if winner_copy is copy_m2 else copy_m2)
        _, bad_b02 = _verify_obj(
            {"bundles": [m1, m2], "load_result": {"records": [loser], "dropped_ids": []}},
            tmp_path, "b02.json",
        )
        assert _check(bad_b02, "B-02")["status"] == "fail"
        assert "A-35" in _check(bad_b02, "B-02")["reason"]
        # Sanity: loading the actual winner passes B-02.
        _, good_b02 = _verify_obj(
            {"bundles": [m1, m2], "load_result": {"records": [winner_copy], "dropped_ids": []}},
            tmp_path, "b02_ok.json",
        )
        assert _check(good_b02, "B-02")["status"] == "pass"

        # A-34 discriminating pass leg: a duplicate-id LOSER copy declaring
        # max_chars=1 must NOT shrink the class budget. The winner carries
        # max_chars=4096 and a 10-char body; under the PINNED winner-only
        # reading the pool is 4096 and the load is admissible; under the
        # rejected pre-merge reading the pool would be 1 and it would not.
        # The merge winner is the greatest whole-record digest (A-33), so
        # the loser body is picked from a fixed candidate list as the first
        # value that loses to the big copy (deterministic, no wall clock).
        big = None
        for loser_body in ("tiny loser copy", "x", "loser copy a", "abc", "b"):
            big = _make_record("rec-x", "0123456789", priority="standard", max_chars=4096)
            small = _make_record("rec-x", loser_body, priority="standard", max_chars=1)
            mb = _make_manifest("b-big", [big])
            ms = _make_manifest("b-small", [small])
            winner_x = rv.recompute_merge_winners([mb, ms])[rv.normalize_id("rec-x")]
            if winner_x is big:
                break
        else:
            raise AssertionError("no fixed loser body lost the merge — fixture list exhausted")
        _, disc_b01 = _verify_obj(
            {"bundles": [mb, ms], "load_result": {"records": [big], "dropped_ids": []}},
            tmp_path, "b01_discriminating.json",
        )
        assert _check(disc_b01, "B-01")["status"] == "pass", _check(disc_b01, "B-01")

        # W-06 red leg: a manifest-level retention_window violating
        # schemas/manifest.v0.json (missing disposition) fails W-06.
        rec = _make_record("rec-a", "hello")
        bad_rw = _make_manifest("b1", [rec])
        bad_rw["retention_window"] = {
            "trigger": {"type": "record_created"},
            "duration": {"number": 30, "unit": "days", "none": False},
            "deadline_type": "relative_offset",
        }
        _, bad_w06 = _verify_obj(bad_rw, tmp_path, "w06.json")
        assert _check(bad_w06, "W-06")["status"] == "fail"
        assert "disposition" in _check(bad_w06, "W-06")["reason"]

        # W-06 pass leg: a schema-valid retention_window evaluates clean
        # (manifest.v0.json also widened W-04's allowed manifest keys).
        good_rw = _make_manifest("b1", [rec])
        good_rw["retention_window"] = {
            "trigger": {"type": "record_created"},
            "duration": {"number": 30, "unit": "days", "none": False},
            "deadline_type": "relative_offset",
            "disposition": "erase",
        }
        _, good_w06 = _verify_obj(good_rw, tmp_path, "w06_ok.json")
        assert _check(good_w06, "W-06")["status"] == "pass"
        assert _check(good_w06, "W-04")["status"] == "pass"
