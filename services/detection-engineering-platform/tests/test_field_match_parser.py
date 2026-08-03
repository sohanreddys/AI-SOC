from __future__ import annotations

import pytest

from detection_engineering_platform.field_match_parser import FieldMatchParseError, parse_field_key, parse_field_map


def test_bare_field_defaults_to_eq():
    m = parse_field_key("process.name", "nc")
    assert m.field == "process.name"
    assert m.modifier == "eq"
    assert m.values == ("nc",)
    assert m.match_all is False


def test_list_value_becomes_tuple():
    m = parse_field_key("process.name", ["nc", "ncat"])
    assert m.values == ("nc", "ncat")


def test_contains_modifier():
    m = parse_field_key("process.cmdline|contains", "-e")
    assert m.modifier == "contains"


def test_all_modifier_sets_match_all_flag():
    m = parse_field_key("process.cmdline|contains|all", ["a", "b"])
    assert m.modifier == "contains"
    assert m.match_all is True


def test_exists_modifier_ignores_value():
    m = parse_field_key("process.name|exists", None)
    assert m.modifier == "exists"
    assert m.values == ()


def test_unsupported_modifier_rejected():
    with pytest.raises(FieldMatchParseError):
        parse_field_key("field|base64", "x")


def test_unknown_modifier_rejected():
    with pytest.raises(FieldMatchParseError):
        parse_field_key("field|bogus", "x")


def test_multiple_comparison_modifiers_rejected():
    with pytest.raises(FieldMatchParseError):
        parse_field_key("field|contains|startswith", "x")


def test_parse_field_map_parses_every_key():
    matches = parse_field_map({"a": 1, "b|contains": "x"})
    assert len(matches) == 2
    fields = {m.field for m in matches}
    assert fields == {"a", "b"}
