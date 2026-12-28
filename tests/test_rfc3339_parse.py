"""Cross-version RFC3339 fractional-second pins for parse_rfc3339.

Python 3.10's ``datetime.fromisoformat`` only accepts 3 or 6 fractional
digits, whereas ``_DATE_TIME_RE`` accepts any length. All expectations
below are fixed ``datetime`` values (never derived via ``fromisoformat``
on the fraction), so the matrix runs identically on 3.10 and 3.11+.
Zero-argument plain functions only (stdlib runner / prove_red compatible).
"""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mbcp import _schema
from mbcp._schema import ValidationError, parse_rfc3339


def _expect_microsecond(frac):
    # Fixed table — microsecond field for each fractional spelling.
    table = {
        "2": 200000,
        "25": 250000,
        "125": 125000,
        "1234": 123400,
        "12345": 123450,
        "1234567": 123456,
    }
    return table[frac]


def test_fraction_matrix_1_2_3_4_5_7_digits_x_offsets():
    offsets = [
        ("Z", timezone.utc),
        ("+00:00", timezone.utc),
        ("+08:00", timezone(timedelta(hours=8))),
        ("-05:30", timezone(-timedelta(hours=5, minutes=30))),
    ]
    for frac in ("2", "25", "125", "1234", "12345", "1234567"):
        for suffix, tz in offsets:
            value = f"2026-01-02T03:04:05.{frac}{suffix}"
            got = parse_rfc3339(value)
            expected = datetime(
                2026, 1, 2, 3, 4, 5, _expect_microsecond(frac), tzinfo=tz
            )
            assert got == expected, (value, got, expected)
            assert got.utcoffset() == expected.utcoffset()


def test_six_digit_fraction_value_unchanged():
    for frac in ("000000", "250000", "123456", "999999"):
        got = parse_rfc3339(f"2026-06-01T12:00:00.{frac}+00:00")
        assert got == datetime(
            2026, 6, 1, 12, 0, 0, int(frac), tzinfo=timezone.utc
        )
        assert got.microsecond == int(frac)


def test_whole_second_and_schema_validator():
    assert parse_rfc3339("2026-06-01T00:00:00Z") == datetime(
        2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc
    )
    # schema validator accepts short fractions and typed-rejects invalid
    dt_schema = {"type": "string", "format": "date-time"}
    _schema.validate("2026-06-01T00:00:00.2Z", dt_schema)
    _schema.validate("2026-06-01T00:00:00.12345+08:00", dt_schema)


def test_invalid_inputs_typed_rejected():
    bad_strings = [
        "2026-06-01T00:00:00",            # no timezone
        "2026-06-01T00:00:00.25",         # no timezone with fraction
        "2026-06-01 00:00:00Z",           # space separator, not T
        "2026-02-30T00:00:00Z",           # impossible calendar date
        "2026-06-01T00:00:00+25:00",      # invalid offset hour
        "not-a-timestamp",
        "",
    ]
    dt_schema = {"type": "string", "format": "date-time"}
    for value in bad_strings:
        try:
            parse_rfc3339(value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {value!r}")
        try:
            _schema.validate(value, dt_schema)
        except ValidationError:
            pass
        else:
            raise AssertionError(f"expected ValidationError for {value!r}")
    # Non-string input rejected typed (ValueError, never untyped AttributeError)
    for bad in (None, 123, b"2026-06-01T00:00:00Z"):
        try:
            parse_rfc3339(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {bad!r}")


def test_pad_removed_mutation_goes_red_kat():
    """KAT pinned to fixed fixture '...00.2Z' AND to the 6-digit padded
    argument handed to fromisoformat.

    Asserting only the datetime would stay green on 3.11+ (where
    fromisoformat itself accepts 1-digit fractions), while on 3.10 the
    unpadded mutation raises ValueError. Pinning the padded fromisoformat
    input makes the prove_red mutation deterministically RED on every
    Python version — version behavior is never relied upon.
    """
    expected = datetime(2026, 6, 1, 0, 0, 0, 200000, tzinfo=timezone.utc)
    real_datetime = _schema.datetime

    class _SpyDatetime:
        def __init__(self):
            self.args = []

        def fromisoformat(self, text):
            self.args.append(text)
            return real_datetime.fromisoformat(text)

    spy = _SpyDatetime()
    _schema.datetime = spy
    try:
        got = parse_rfc3339("2026-06-01T00:00:00.2Z")
    finally:
        _schema.datetime = real_datetime
    assert got == expected, (got, expected)
    assert spy.args == ["2026-06-01T00:00:00.200000+00:00"], spy.args
