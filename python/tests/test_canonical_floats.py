"""Vectors load integral floats as ints, so the float paths need their own tests."""

import pytest

from api_kit.canonical import dumps


@pytest.mark.parametrize(
    "value,expected",
    [
        (7300.0, "7300"),
        (-0.0, "0"),
        (1e-05, "0.00001"),
        (1e-06, "0.000001"),
        (1e-07, "1e-7"),
        (1.5e-07, "1.5e-7"),
        (1e21, "1e+21"),
        (1e20, "100000000000000000000"),
        (1.5e300, "1.5e+300"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (5e-324, "5e-324"),
        (0.1 + 0.2, "0.30000000000000004"),
        (123456.789, "123456.789"),
        (-0.5, "-0.5"),
        (1234.5e10, "12345000000000"),
        (2**53 + 2, "9007199254740994"),
        (2**70, "1.1805916207174113e+21"),
        (7012.35, "7012.35"),
    ],
)
def test_numbers(value, expected):
    assert dumps(value) == expected


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_non_finite(bad):
    with pytest.raises(ValueError):
        dumps(bad)


def test_bool_is_not_a_number():
    assert dumps([True, False, 1, 0]) == "[true,false,1,0]"


def test_utf16_key_order():
    # U+1F600 is two UTF-16 units starting 0xD83D, so it sorts before U+FF21.
    assert dumps({"Ａ": 1, "\U0001f600": 2}) == '{"\U0001f600":2,"Ａ":1}'


def test_control_chars_and_lone_surrogate():
    assert dumps("\x08\x0c\x1f\x7f") == '"\\b\\f\\u001f\x7f"'
    assert dumps("\ud800") == '"\\ud800"'
