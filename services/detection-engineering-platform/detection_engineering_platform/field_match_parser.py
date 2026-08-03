"""Parses one `field|modifier: value` YAML entry into a `FieldMatch` --
shared by `sigma_parser.py` (Sigma selection blocks) and `custom_parser.py`
(this platform's own flat condition blocks), since both use the exact same
`field|modifier` key syntax and modifier vocabulary. Kept in one place so
the two parsers can't quietly drift on what a modifier means.
"""

from __future__ import annotations

from typing import Any

from .models import FieldMatch

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "gt", "gte", "lt", "lte", "exists"}
UNSUPPORTED_MODIFIERS = {"base64", "base64offset", "utf16", "wide", "windash", "cidr", "fieldref", "expand"}


class FieldMatchParseError(ValueError):
    pass


def parse_field_key(raw_key: str, value: Any) -> FieldMatch:
    parts = raw_key.split("|")
    field_name = parts[0]
    modifiers = parts[1:]

    unsupported = [m for m in modifiers if m in UNSUPPORTED_MODIFIERS]
    if unsupported:
        raise FieldMatchParseError(f"field {raw_key!r}: unsupported modifier(s) {unsupported}")
    unknown = [m for m in modifiers if m not in SUPPORTED_MODIFIERS]
    if unknown:
        raise FieldMatchParseError(f"field {raw_key!r}: unknown modifier(s) {unknown}")

    match_all = "all" in modifiers
    comparison_modifiers = [m for m in modifiers if m != "all"]
    if len(comparison_modifiers) > 1:
        raise FieldMatchParseError(f"field {raw_key!r}: at most one comparison modifier is supported, got {comparison_modifiers}")
    modifier = comparison_modifiers[0] if comparison_modifiers else "eq"

    if modifier == "exists":
        values: tuple[Any, ...] = ()
    elif isinstance(value, list):
        values = tuple(value)
    else:
        values = (value,)

    return FieldMatch(field=field_name, modifier=modifier, values=values, match_all=match_all)


def parse_field_map(block: dict[str, Any]) -> tuple[FieldMatch, ...]:
    return tuple(parse_field_key(key, value) for key, value in block.items())
