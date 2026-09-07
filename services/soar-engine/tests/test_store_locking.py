"""File 18: mechanically enforces the locking invariant Files 13/16/17
established by hand -- "every direct operation on the shared
sqlite3.Connection (self._conn) must execute while self._decision_lock
is held, unless it runs during __init__ before the store is exposed to
other threads, or is close() after the documented worker.stop()-joins-
threads-before-close() shutdown ordering."

This is a pure stdlib `ast` static analyzer, not a runtime check and not
a naive textual search -- Part D's own example shows why a naive
"does the method's source contain both 'self._conn' and 'with self.
_decision_lock'" substring check is unsound in both directions (it
would pass a method that merely happens to contain both strings without
one actually protecting the other, and it would fail a private helper
whose EVERY caller already holds the lock). The design instead:

1. Parses the class body of SOARStore (or, for the synthetic fixtures
   below, any small class shaped the same way) into function nodes.
2. For each method, walks its body (not descending into nested defs)
   tracking a "currently inside a `with self._decision_lock:` block"
   depth counter, and records every direct `self._conn.<op>(...)` call
   or bare `with self._conn:` block found, tagged with whether it was
   inside that counter's protected region at that point.
3. Separately records every `self.<other_method>(...)` call site found
   in each method's body, along with the SAME "currently locked" flag --
   this is the call graph the nested-helper proof (Part E) needs.
4. Classifies `__init__` as initialization-safe, and (via a fixed point
   over the call graph, not a hardcoded name list) any private method
   whose only call sites are `__init__` or another already-init-safe
   method -- this is how `_migrate`/`_migrate_redact_legacy_rollback_
   credentials`/`_migrate_add_run_dedup_index` are discovered
   automatically rather than allowlisted by name.
5. Classifies `close` as shutdown-safe by name -- this one exception IS
   a hardcoded name, because the property it relies on (worker.stop()
   joins both background threads before store.close() runs -- see
   service.py's lifespan) spans a different file entirely and is not
   something an AST walk over store.py alone could ever verify. Part H's
   regression run is what actually re-confirms that ordering still holds.
6. Every remaining method's direct accesses must each individually be
   lock-protected in place, UNLESS the method is private (a leading
   underscore, not __init__) AND every call site targeting it anywhere
   in the class is itself either lock-protected or occurs inside another
   method already proven safe by this same process -- computed by
   iterating to a fixed point. A private method with direct violations
   and *zero* call sites is never given the benefit of the doubt (Part
   B: a method must not be treated as safe merely for having no callers
   today). A public method (no leading underscore) with any unlocked
   direct access always fails outright: external callers (engine.py,
   service.py, tests) cannot be verified from this file alone, so a
   public method must be self-contained-safe.
"""

from __future__ import annotations

import ast
import textwrap
from dataclasses import dataclass, field
from pathlib import Path

STORE_PATH = Path(__file__).resolve().parent.parent / "soar_engine" / "store.py"

_CONN_OPS = ("execute", "executescript", "executemany", "cursor", "commit", "rollback", "close")


@dataclass
class DirectAccess:
    method: str
    lineno: int
    op: str  # e.g. "execute", "with-block"
    locked: bool


@dataclass
class CallSite:
    caller: str
    callee: str
    lineno: int
    locked: bool


@dataclass
class LockingReport:
    class_name: str
    all_methods: list[str] = field(default_factory=list)
    direct_accesses: list[DirectAccess] = field(default_factory=list)
    call_sites: list[CallSite] = field(default_factory=list)
    init_safe: set[str] = field(default_factory=set)
    shutdown_safe: set[str] = field(default_factory=set)
    proven_safe_by_caller: set[str] = field(default_factory=set)
    violations: list[DirectAccess] = field(default_factory=list)
    operations_detected: set[str] = field(default_factory=set)


def _is_self_attr(node: ast.AST, attr: str) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == attr and isinstance(node.value, ast.Name) and node.value.id == "self"


def _is_self_method_call(node: ast.AST) -> str | None:
    """Returns the method name if `node` is `self.<name>(...)`, else None."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "self":
        return node.func.attr
    return None


class _MethodVisitor(ast.NodeVisitor):
    """Walks a single method body. Does NOT descend into nested
    FunctionDef/AsyncFunctionDef/Lambda -- a def nested inside a method
    is treated as its own separate unit (matching Part D's "def
    helper(): ..." example), not as inheriting the enclosing scope's
    lock state, since Python's own scoping doesn't make that safe to
    assume statically either."""

    def __init__(self, method_name: str, lock_attr: str, conn_attr: str):
        self.method_name = method_name
        self.lock_attr = lock_attr
        self.conn_attr = conn_attr
        self.lock_depth = 0
        self.direct_accesses: list[DirectAccess] = []
        self.call_sites: list[CallSite] = []

    def _with_has_lock(self, node: ast.With) -> bool:
        for item in node.items:
            ctx = item.context_expr
            if isinstance(ctx, ast.Attribute) and ctx.attr == self.lock_attr and isinstance(ctx.value, ast.Name) and ctx.value.id == "self":
                return True
        return False

    def _with_has_conn(self, node: ast.With) -> bool:
        for item in node.items:
            ctx = item.context_expr
            if isinstance(ctx, ast.Attribute) and ctx.attr == self.conn_attr and isinstance(ctx.value, ast.Name) and ctx.value.id == "self":
                return True
        return False

    def visit_With(self, node: ast.With) -> None:
        gained_lock = self._with_has_lock(node)
        if gained_lock:
            self.lock_depth += 1
        if self._with_has_conn(node):
            self.direct_accesses.append(DirectAccess(self.method_name, node.lineno, "with-block", locked=self.lock_depth > 0))
        for stmt in node.body:
            self.visit(stmt)
        if gained_lock:
            self.lock_depth -= 1

    visit_AsyncWith = visit_With  # not used in this file, but keep the analyzer honest

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Attribute):
            inner = node.func.value
            if isinstance(inner.value, ast.Name) and inner.value.id == "self" and inner.attr == self.conn_attr:
                self.direct_accesses.append(DirectAccess(self.method_name, node.lineno, node.func.attr, locked=self.lock_depth > 0))
        callee = _is_self_method_call(node)
        if callee is not None:
            self.call_sites.append(CallSite(self.method_name, callee, node.lineno, locked=self.lock_depth > 0))
        for arg in list(node.args) + [kw.value for kw in node.keywords]:
            self.visit(arg)
        self.visit(node.func)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        pass  # do not descend into nested defs -- see class docstring

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef


def analyze_source(source: str, *, class_name: str = "SOARStore", conn_attr: str = "_conn", lock_attr: str = "_decision_lock") -> LockingReport:
    tree = ast.parse(source)
    class_node = next((n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == class_name), None)
    if class_node is None:
        raise ValueError(f"no class named {class_name!r} found")

    report = LockingReport(class_name=class_name)
    methods = [n for n in class_node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    report.all_methods = [m.name for m in methods]

    for m in methods:
        visitor = _MethodVisitor(m.name, lock_attr, conn_attr)
        for stmt in m.body:
            visitor.visit(stmt)
        report.direct_accesses.extend(visitor.direct_accesses)
        report.call_sites.extend(visitor.call_sites)

    report.operations_detected = {da.op for da in report.direct_accesses}

    # -- init-safe: __init__ plus a fixed point of "everything that is
    # only ever called from something already init-safe" ------------------
    init_safe = {"__init__"}
    changed = True
    while changed:
        changed = False
        for name in report.all_methods:
            if name in init_safe:
                continue
            sites = [cs for cs in report.call_sites if cs.callee == name]
            if sites and all(cs.caller in init_safe for cs in sites):
                init_safe.add(name)
                changed = True
    report.init_safe = init_safe

    report.shutdown_safe = {"close"} & set(report.all_methods)

    # -- always_under_lock: a PRIVATE method M (never a public one -- see
    # class docstring) is guaranteed to execute only while
    # self._decision_lock is held iff EVERY call site targeting it is
    # either lock-protected in place, or occurs inside a caller that is
    # itself always_under_lock (recursively) -- this is what actually
    # makes the nested-helper case (_insert_audit_row <- _insert_audit
    # <- save_playbook's own `with self._decision_lock:`) sound: Python
    # never releases an outer `with` block's lock while a nested call is
    # still on the stack, so a chain of unlocked-looking calls is still
    # executing under the lock as long as SOMETHING up the chain holds
    # it and never lets go before the chain returns.
    #
    # Deliberately NOT seeded from "methods with zero direct accesses"
    # -- a method that merely calls other things without touching
    # self._conn itself is not thereby a *safe caller context* for what
    # it calls; only a call site that is itself lock-protected, or a
    # caller already proven always_under_lock, counts. A public method
    # is never added regardless of its own body, because external
    # callers (engine.py, service.py, tests) cannot be verified from
    # this file alone -- Part B/D's exact concern. A private method with
    # zero call sites never qualifies either (`sites and all(...)`
    # requires a non-empty list) -- Part B: no exemption merely for
    # currently having no callers. ------------------------------------
    always_under_lock: set[str] = set()
    changed = True
    while changed:
        changed = False
        for name in report.all_methods:
            if name in always_under_lock or name == "__init__" or not name.startswith("_"):
                continue  # public methods and __init__ are handled by other exemption paths, never this one
            sites = [cs for cs in report.call_sites if cs.callee == name]
            if sites and all(cs.locked or cs.caller in always_under_lock for cs in sites):
                always_under_lock.add(name)
                changed = True
    report.proven_safe_by_caller = always_under_lock

    violations = []
    for da in report.direct_accesses:
        if da.locked:
            continue
        if da.method in report.init_safe or da.method in report.shutdown_safe:
            continue
        if da.method in always_under_lock:
            continue
        violations.append(da)
    report.violations = violations
    return report


# ---------------------------------------------------------------------------
# Real-file test
# ---------------------------------------------------------------------------


def test_current_store_py_passes_the_locking_guard():
    source = STORE_PATH.read_text()
    report = analyze_source(source)

    assert report.operations_detected == {"execute", "executescript", "close", "with-block"}, (
        f"unexpected connection-level operations found: {report.operations_detected} -- "
        "if a new operation type was intentionally added, update this assertion after "
        "confirming every call site is lock-protected (or a proven init/shutdown exception)"
    )

    if report.violations:
        detail = "\n".join(f"  {v.method}() line {v.lineno}: unlocked self._conn.{v.op}" for v in report.violations)
        raise AssertionError(f"{len(report.violations)} unlocked SQLite access(es) found in store.py:\n{detail}")


def test_current_store_py_init_exemptions_are_exactly_the_migration_helpers():
    source = STORE_PATH.read_text()
    report = analyze_source(source)
    assert report.init_safe == {"__init__", "_migrate", "_migrate_redact_legacy_rollback_credentials", "_migrate_add_run_dedup_index"}


def test_current_store_py_shutdown_exemption_is_exactly_close():
    source = STORE_PATH.read_text()
    report = analyze_source(source)
    assert report.shutdown_safe == {"close"}


def test_current_store_py_nested_helpers_proven_safe_by_caller():
    """_insert_audit and _insert_audit_row have no lock of their own --
    they're only ever called from within a caller that already holds
    self._decision_lock (save_playbook/set_playbook_status/rollback_
    playbook/append_audit). This is exactly Part E's nested-helper case:
    the guard must accept it without demanding a redundant lock inside
    the helper itself."""
    source = STORE_PATH.read_text()
    report = analyze_source(source)
    assert "_insert_audit" in report.proven_safe_by_caller
    assert "_insert_audit_row" in report.proven_safe_by_caller


# ---------------------------------------------------------------------------
# Synthetic fixtures -- Part F/I: prove the guard distinguishes safe from
# unsafe patterns, not just that the real file happens to pass today.
# ---------------------------------------------------------------------------


def _synthetic(body: str) -> str:
    return "class SOARStore:\n" + textwrap.indent(textwrap.dedent(body), "    ")


def test_synthetic_safe_direct_lock_passes():
    src = _synthetic('''
        def __init__(self):
            self._conn = None
            self._decision_lock = None

        def read_thing(self):
            with self._decision_lock:
                return self._conn.execute("SELECT 1")
    ''')
    report = analyze_source(src)
    assert report.violations == []


def test_synthetic_safe_nested_lock_via_protected_caller_passes():
    src = _synthetic('''
        def __init__(self):
            self._conn = None
            self._decision_lock = None

        def _helper(self):
            self._conn.execute("SELECT 1")

        def public_method(self):
            with self._decision_lock:
                self._helper()
    ''')
    report = analyze_source(src)
    assert report.violations == []
    assert "_helper" in report.proven_safe_by_caller


def test_synthetic_unsafe_direct_public_method_fails():
    src = _synthetic('''
        def __init__(self):
            self._conn = None
            self._decision_lock = None

        def read_thing(self):
            return self._conn.execute("SELECT 1")
    ''')
    report = analyze_source(src)
    assert len(report.violations) == 1
    assert report.violations[0].method == "read_thing"


def test_synthetic_unsafe_indirect_helper_with_no_safe_caller_fails():
    """The Part D/F case: a private helper that touches self._conn with
    no lock, called from a public method that ALSO never takes the
    lock -- no call site is protected, so the guard must not excuse it."""
    src = _synthetic('''
        def __init__(self):
            self._conn = None
            self._decision_lock = None

        def _helper(self):
            self._conn.execute("SELECT 1")

        def public_method(self):
            self._helper()
    ''')
    report = analyze_source(src)
    assert len(report.violations) == 1
    assert report.violations[0].method == "_helper"
    assert "_helper" not in report.proven_safe_by_caller


def test_synthetic_unsafe_private_helper_with_zero_callers_still_fails():
    """Part B: a method must not be treated as safe merely for
    currently having no callers -- it must not become a landmine the
    moment something starts calling it."""
    src = _synthetic('''
        def __init__(self):
            self._conn = None
            self._decision_lock = None

        def _unused_helper(self):
            self._conn.execute("SELECT 1")
    ''')
    report = analyze_source(src)
    assert len(report.violations) == 1
    assert report.violations[0].method == "_unused_helper"


def test_synthetic_initialization_only_access_is_exempt():
    src = _synthetic('''
        def __init__(self):
            self._conn = None
            self._decision_lock = None
            self._conn.execute("CREATE TABLE x (y)")
            self._migrate()

        def _migrate(self):
            self._conn.execute("PRAGMA table_info(x)")
    ''')
    report = analyze_source(src)
    assert report.violations == []
    assert report.init_safe == {"__init__", "_migrate"}


def test_synthetic_shutdown_close_is_exempt():
    src = _synthetic('''
        def __init__(self):
            self._conn = None
            self._decision_lock = None

        def close(self):
            self._conn.close()
    ''')
    report = analyze_source(src)
    assert report.violations == []
    assert report.shutdown_safe == {"close"}


def test_synthetic_migrate_helper_called_from_elsewhere_loses_init_exemption():
    """If a "migration" helper is EVER called from a non-init-safe
    method, it must no longer be treated as initialization-safe -- the
    exemption is earned structurally (only ever called from __init__ or
    another init-safe method), not granted by name."""
    src = _synthetic('''
        def __init__(self):
            self._conn = None
            self._decision_lock = None
            self._migrate()

        def _migrate(self):
            self._conn.execute("PRAGMA table_info(x)")

        def public_method(self):
            self._migrate()
    ''')
    report = analyze_source(src)
    assert "_migrate" not in report.init_safe
    assert len(report.violations) == 1
    assert report.violations[0].method == "_migrate"


def test_synthetic_compound_with_lock_and_conn_together_is_safe():
    src = _synthetic('''
        def __init__(self):
            self._conn = None
            self._decision_lock = None

        def write_thing(self):
            with self._decision_lock, self._conn:
                self._conn.execute("INSERT INTO x VALUES (1)")
    ''')
    report = analyze_source(src)
    assert report.violations == []
