"""The action contract every one of the nine response actions
implements, plus the registry the engine dispatches through.

Design decision — `execute()` takes `simulate` as a required keyword,
not an optional flag defaulting to `False`: every call site has to
decide explicitly, so "did I forget to pass simulate=True" can't
happen by omission. The engine's own default (see `engine.py`) is
`simulate=True` unless a playbook run is explicitly started with
`simulate=False` -- the structural-default safety posture this
service's module docstring (`models.py`) commits to.

Design decision — the registry is a plain module-level dict built by
explicit construction in `actions/__init__.py`, not decorator-based
auto-registration via import side effects: this project's own prior
services (`detection-engineering-platform`'s rule-type dispatch,
`threat-intel-engine`'s provider list) both build their registries
explicitly in one place rather than relying on import order, and
explicit construction means `python -c "from soar_engine.actions import
ACTIONS"` can never silently register zero actions because a module
happened not to get imported yet.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from ..models import ActionResult, RollbackResult


class BaseAction(ABC):
    name: str

    @abstractmethod
    def execute(self, params: dict[str, Any], *, simulate: bool) -> ActionResult:
        """Performs the action (or, when `simulate` is True, computes
        and returns what *would* happen without any real side effect).
        Must never raise for an expected failure mode (missing config,
        insufficient privilege, unreachable target) -- those are a
        `ActionResult(success=False, ...)`, not an exception. Only a
        genuine programming error should raise."""

    @abstractmethod
    def rollback(self, params: dict[str, Any], rollback_token: dict[str, Any] | None) -> RollbackResult:
        """Reverses a previously-executed (non-simulated) action using
        the `rollback_token` that execution's `ActionResult` returned.
        For an `IRREVERSIBLE` action this still exists and still runs,
        but honestly returns `success=False` with an explanation --
        see `models.py`'s `Reversibility` docstring."""
