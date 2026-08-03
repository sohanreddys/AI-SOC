from __future__ import annotations

import pytest

from detection_engineering_platform.expr_eval import (
    ExpressionError,
    compile_bool_expr,
    eval_bool_expr,
    referenced_names,
)


def test_simple_comparison():
    tree = compile_bool_expr("a >= 1")
    assert eval_bool_expr(tree, {"a": 1.0})
    assert not eval_bool_expr(tree, {"a": 0.0})


def test_and_or_not():
    tree = compile_bool_expr("a >= 1 and (b >= 2 or not c)")
    assert eval_bool_expr(tree, {"a": 1.0, "b": 0.0, "c": 0.0})
    assert eval_bool_expr(tree, {"a": 1.0, "b": 2.0, "c": 1.0})
    assert not eval_bool_expr(tree, {"a": 1.0, "b": 0.0, "c": 1.0})
    assert not eval_bool_expr(tree, {"a": 0.0, "b": 2.0, "c": 0.0})


def test_referenced_names():
    tree = compile_bool_expr("a >= 1 and b < 2")
    assert referenced_names(tree) == {"a", "b"}


def test_eval_undefined_name_raises():
    tree = compile_bool_expr("a >= 1")
    with pytest.raises(ExpressionError):
        eval_bool_expr(tree, {})


@pytest.mark.parametrize(
    "expr",
    [
        "__import__('os').system('echo hi')",
        "a.b",
        "a[0]",
        "f(a)",
        "a if b else c",
        "lambda: 1",
        "a >= 1 >= 0",  # chained comparison, deliberately unsupported
    ],
)
def test_disallowed_syntax_rejected(expr):
    with pytest.raises(ExpressionError):
        compile_bool_expr(expr)


def test_invalid_syntax_rejected():
    with pytest.raises(ExpressionError):
        compile_bool_expr("a >=")
