"""The single wiring point every feature-group extractor registers
into, and the one place a caller resolves "what does `auth.failed_
login_count` actually mean" -- same "registry module is the one place
new entries get added" convention `endpoint-telemetry-framework/etf/
plugins/registry.py` and `log-normalization-engine/normalizer/parsers/
__init__.py`'s `REGISTRY` already established in this project.
"""

from __future__ import annotations

from .models import EntityType, FeatureDefinition

_REGISTRY: dict[tuple[str, int], FeatureDefinition] = {}
_LATEST_VERSION: dict[str, int] = {}


class UnknownFeatureError(KeyError):
    pass


def register(definition: FeatureDefinition) -> FeatureDefinition:
    """Adds a feature definition to the registry. Registering the same
    (name, version) twice is a programming error (a copy-paste mistake,
    or accidentally re-registering an old version as if it were new) --
    raises rather than silently overwriting, since a silently-replaced
    definition could change what a historical offline row *means*
    without anyone noticing.
    """
    key = definition.key
    if key in _REGISTRY:
        raise ValueError(f"feature {definition.name} v{definition.version} is already registered")
    _REGISTRY[key] = definition
    current_latest = _LATEST_VERSION.get(definition.name, 0)
    if definition.version > current_latest:
        _LATEST_VERSION[definition.name] = definition.version
    return definition


def get_definition(name: str, version: int | None = None) -> FeatureDefinition:
    """Returns the latest registered version of `name` if `version` is
    omitted -- the common case for online serving and for new feature
    computation, where "latest" is almost always what's wanted. Historical
    offline lookups that need a *specific* version (reproducing what a
    model saw at training time) pass it explicitly."""
    resolved_version = version if version is not None else _LATEST_VERSION.get(name)
    if resolved_version is None:
        raise UnknownFeatureError(f"no feature named {name!r} is registered")
    key = (name, resolved_version)
    if key not in _REGISTRY:
        raise UnknownFeatureError(f"feature {name!r} has no version {resolved_version}")
    return _REGISTRY[key]


def list_definitions(entity_type: EntityType | None = None, group: str | None = None) -> list[FeatureDefinition]:
    """Every *latest-version* definition, optionally filtered -- what
    the automatic computation pipeline iterates to decide which
    features a given incoming event could possibly update, and what a
    catalog/discovery UI would list."""
    latest_only = [_REGISTRY[(name, v)] for name, v in _LATEST_VERSION.items()]
    return [
        d for d in latest_only
        if (entity_type is None or d.entity_type == entity_type)
        and (group is None or d.group == group)
    ]


def all_versions(name: str) -> list[FeatureDefinition]:
    return sorted((d for (n, _v), d in _REGISTRY.items() if n == name), key=lambda d: d.version)


def _reset_for_tests() -> None:
    """Test-only escape hatch -- extractor modules register at import
    time (module-level side effect, same pattern as every other
    registry in this project), which makes registry state leak across
    test files that re-import the same extractor under a fresh
    definition unless a test explicitly clears it first."""
    _REGISTRY.clear()
    _LATEST_VERSION.clear()
