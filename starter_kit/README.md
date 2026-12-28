# MBCP Second-Implementation Starter Kit (v0.3.0, K1–K3 + R3-c rounds)

> **Honesty first (RFC R1 Q6):** a starter kit self-check is a
> **self-declaration tool, not a conformance proof**. Recognized
> status requires a full suite run record plus a registry Evidence
> Pack. The kit and the MBCP main implementation are same-project
> artifacts — a green self-check here is not independence evidence.

The kit lets an external implementation run the core-tier conformance
scenarios against its own SPEC §3a callables on day one, without
reading the MBCP implementation source (G1 discipline: the kit tree
has zero implementation-package imports, pinned in CI).

## Quickstart

```sh
# self-check your adapter (dotted module name or .py path)
python3 starter_kit/run_selfcheck.py --adapter path/to/your_adapter.py

# declare known failures (both-direction checked; stale declarations fail)
python3 starter_kit/run_selfcheck.py --adapter path/to/your_adapter.py \
    --expected-failures path/to/EXPECTED_FAILURES.json \
    --report report.json
```

With no `--adapter` the bundled **shape-demo** adapter runs — it is not
a reference implementation, and most scenarios fail against it; that is
expected and honest.

## Contents

- `PROTOCOL.md` — the kit consumer authority: authority chain, tier
  import surfaces, entry contract forms (i) Python adapter and (ii)
  subprocess JSON protocol, normative schema pins, pinned ambiguity
  readings, baseline mechanism, versioning.
- `scenarios/` — hash-pinned snapshot of the core-tier scenarios.
- `run_selfcheck.py` — the single-command self-check runner.
- `adapter_demo.py` — shape demo of the adapter contract (not a
  reference implementation; the blind-written reference store is K2).
- `reference_store.py` — K2 in-memory shape demo of the store and
  L1 receipt shapes (unsigned placeholder attestation, not a reference
  implementation).
- `reference_verifier.py` — K3 static artifact verifier: an **artifact
  inspection mirror, not a second implementation** (it does not compete
  for the G1 independent-implementation role). Checks bundle manifests,
  store states, tombstone journals, deletion receipts, propagation packs
  and acks against SPEC §1.2.x-traceable checks, with three-state
  `pass`/`fail`/`skip` roll-up (`skip` = NOT DERIVED open ambiguity or
  runtime-only clause, never counted as a pass).
- `verifier_checks_catalog.md` — K3 blind-derived check catalog (42
  checks mapped to SPEC clause ids before implementation).
- `EXPECTED_FAILURES.json` — empty baseline template (SPEC §3 R1).
- `KIT_MANIFEST.json` — version pins: SPEC commit anchor, snapshot
  digests, protocol version (regenerate with `build_manifest.py`).
- `FRICTION_LOG.md` — places where SPEC/scenarios/brief did not
  determine an answer, and what was done instead.

## Tiers

Core tier (this kit): the SPEC §3a four callables only. Harness tier
(L1–L4 reference surface): optional, validated by the full suite in
the main repo; not part of the external entry contract in K1. A P2
(badge-level) claim requires the full-suite P2 subset with zero
declared known-failures — the kit's core subset alone cannot confer it.
