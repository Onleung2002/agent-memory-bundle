"""Fixture for the prove_red arity guard pin (not collected by the suite:
lives outside tests/test_*.py; a parameterized spec must be refused by
prove_red --run as a harness error, never counted RED)."""


def probe_needs_arg(a):
    return a
