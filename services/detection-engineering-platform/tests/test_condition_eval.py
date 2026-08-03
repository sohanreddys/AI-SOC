from __future__ import annotations

import pytest

from detection_engineering_platform.condition_eval import evaluate_condition, evaluate_selection, match_field
from detection_engineering_platform.models import And, FieldMatch, Not, OfPattern, Or, Selection, SelectionRef


def test_match_field_eq_case_insensitive():
    assert match_field({"host": "H1"}, FieldMatch("host", "eq", ("h1",)))


def test_match_field_wildcard_shorthand():
    assert match_field({"path": "/tmp/evil.plist"}, FieldMatch("path", "eq", ("*.plist",)))
    assert not match_field({"path": "/tmp/evil.txt"}, FieldMatch("path", "eq", ("*.plist",)))


def test_match_field_contains():
    assert match_field({"cmd": "curl http://evil.com"}, FieldMatch("cmd", "contains", ("evil",)))


def test_match_field_startswith_endswith():
    assert match_field({"path": "/tmp/x"}, FieldMatch("path", "startswith", ("/tmp",)))
    assert match_field({"path": "/tmp/x.sh"}, FieldMatch("path", "endswith", (".sh",)))


def test_match_field_regex():
    assert match_field({"path": "/tmp/abc123"}, FieldMatch("path", "re", (r"\d+$",)))


def test_match_field_numeric_comparisons():
    assert match_field({"port": 4444}, FieldMatch("port", "gt", (1000,)))
    assert match_field({"port": 4444}, FieldMatch("port", "gte", (4444,)))
    assert not match_field({"port": 4444}, FieldMatch("port", "lt", (1000,)))


def test_match_field_numeric_comparison_non_numeric_is_false_not_error():
    assert not match_field({"port": "not-a-number"}, FieldMatch("port", "gt", (100,)))


def test_match_field_exists():
    assert match_field({"user": "bob"}, FieldMatch("user", "exists", ()))
    assert not match_field({}, FieldMatch("user", "exists", ()))


def test_match_field_values_or_by_default():
    m = FieldMatch("name", "eq", ("nc", "ncat"))
    assert match_field({"name": "ncat"}, m)
    assert not match_field({"name": "bash"}, m)


def test_match_field_match_all_requires_every_value():
    m = FieldMatch("cmd", "contains", ("a", "b"), match_all=True)
    assert match_field({"cmd": "ab"}, m)
    assert not match_field({"cmd": "a"}, m)


def test_match_field_cmdline_list_is_joined_to_string():
    m = FieldMatch("process.cmdline", "contains", ("-e",))
    assert match_field({"process": {"cmdline": ["nc", "-e", "/bin/sh"]}}, m)


def test_evaluate_selection_ands_all_matches():
    sel = Selection("s", (FieldMatch("a", "eq", ("1",)), FieldMatch("b", "eq", ("2",))))
    assert evaluate_selection({"a": "1", "b": "2"}, sel)
    assert not evaluate_selection({"a": "1", "b": "9"}, sel)


def test_evaluate_condition_and_or_not():
    selections = {
        "sel1": Selection("sel1", (FieldMatch("a", "eq", ("1",)),)),
        "sel2": Selection("sel2", (FieldMatch("b", "eq", ("2",)),)),
    }
    tree = And((SelectionRef("sel1"), Not(SelectionRef("sel2"))))
    assert evaluate_condition({"a": "1", "b": "9"}, tree, selections)
    assert not evaluate_condition({"a": "1", "b": "2"}, tree, selections)

    or_tree = Or((SelectionRef("sel1"), SelectionRef("sel2")))
    assert evaluate_condition({"a": "1", "b": "9"}, or_tree, selections)
    assert evaluate_condition({"a": "9", "b": "2"}, or_tree, selections)
    assert not evaluate_condition({"a": "9", "b": "9"}, or_tree, selections)


def test_evaluate_condition_of_pattern_them():
    selections = {
        "a": Selection("a", (FieldMatch("x", "eq", ("1",)),)),
        "b": Selection("b", (FieldMatch("y", "eq", ("2",)),)),
    }
    at_least_one = OfPattern("1", "them")
    assert evaluate_condition({"x": "1", "y": "9"}, at_least_one, selections)
    assert not evaluate_condition({"x": "9", "y": "9"}, at_least_one, selections)

    every = OfPattern("all", "them")
    assert evaluate_condition({"x": "1", "y": "2"}, every, selections)
    assert not evaluate_condition({"x": "1", "y": "9"}, every, selections)


def test_evaluate_condition_undefined_selection_raises():
    with pytest.raises(KeyError):
        evaluate_condition({}, SelectionRef("nope"), {})
