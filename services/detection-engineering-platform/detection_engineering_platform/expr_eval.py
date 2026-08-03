"""A restricted boolean-expression compiler/evaluator for BEHAVIORAL
rules' `rule:` field (e.g. `"persistence_writes >= 1 and network_connections
>= 5"`) — real Python-expression syntax, walked and evaluated by hand
rather than `eval()`'d, so a rule author's YAML (which could come from an
untrusted source, same reasoning as `sigma_parser.py`'s condition-string
parser) can never reach arbitrary code execution: only comparisons,
boolean and/or/not, names, and numeric/boolean constants are accepted --
no function calls, attribute access, subscripts, or anything else Python's
`ast` module would otherwise allow through a bare `eval`.
"""

from __future__ import annotations

import ast

_ALLOWED_COMPARE_OPS = (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE)


class ExpressionError(ValueError):
    pass


def compile_bool_expr(source: str) -> ast.Expression:
    try:
        tree = ast.parse(source, mode="eval")
    except SyntaxError as exc:
        raise ExpressionError(f"invalid expression syntax: {exc}") from exc
    _validate_node(tree.body, source)
    return tree


def _validate_node(node: ast.AST, source: str) -> None:
    if isinstance(node, ast.BoolOp):
        if not isinstance(node.op, (ast.And, ast.Or)):
            raise ExpressionError(f"unsupported boolean operator in {source!r}")
        for value in node.values:
            _validate_node(value, source)
        return
    if isinstance(node, ast.UnaryOp):
        if not isinstance(node.op, ast.Not):
            raise ExpressionError(f"unsupported unary operator in {source!r} -- only 'not' is allowed")
        _validate_node(node.operand, source)
        return
    if isinstance(node, ast.Compare):
        if len(node.ops) != 1 or len(node.comparators) != 1:
            raise ExpressionError(f"chained comparisons are not supported in {source!r}")
        if not isinstance(node.ops[0], _ALLOWED_COMPARE_OPS):
            raise ExpressionError(f"unsupported comparison operator in {source!r}")
        _validate_node(node.left, source)
        _validate_node(node.comparators[0], source)
        return
    if isinstance(node, ast.Name):
        return
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, bool)):
        return

    raise ExpressionError(f"disallowed syntax {type(node).__name__!r} in expression {source!r}")


def referenced_names(tree: ast.Expression) -> set[str]:
    return {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}


def eval_bool_expr(tree: ast.Expression, env: dict[str, float]) -> bool:
    return bool(_eval_node(tree.body, env))


def _eval_node(node: ast.AST, env: dict[str, float]):
    if isinstance(node, ast.BoolOp):
        values = [_eval_node(v, env) for v in node.values]
        return all(values) if isinstance(node.op, ast.And) else any(values)
    if isinstance(node, ast.UnaryOp):
        return not _eval_node(node.operand, env)
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, env)
        right = _eval_node(node.comparators[0], env)
        op = node.ops[0]
        if isinstance(op, ast.Eq):
            return left == right
        if isinstance(op, ast.NotEq):
            return left != right
        if isinstance(op, ast.Lt):
            return left < right
        if isinstance(op, ast.LtE):
            return left <= right
        if isinstance(op, ast.Gt):
            return left > right
        if isinstance(op, ast.GtE):
            return left >= right
        raise ExpressionError(f"unsupported comparison operator: {op!r}")
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise ExpressionError(f"expression references undefined metric {node.id!r}")
        return env[node.id]
    if isinstance(node, ast.Constant):
        return node.value
    raise ExpressionError(f"cannot evaluate node type {type(node).__name__!r}")
