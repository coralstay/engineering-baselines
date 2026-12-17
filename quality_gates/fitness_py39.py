# ---
# title: quality-gates-fitness-py39
# description: FF-07 Python 3.9 런타임/구문 호환성 검사기(PEP 604 런타임 유니온 · typing 3.10+ · zip strict · sys.version_info 가드)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 FF-07은 isinstance(x, int | str)·런타임 타입 별칭(Alias = int | str)·typing.Self·zip(..., strict=True)·
#   ast.TypeAlias(Py3.12+) 같은 실제 Python 3.9 크래시를 놓치고, `if sys.version_info >= (3, 11): import tomllib`를
#   오탐했다. 컴파일 구문과 버전/예외 가드를 정밀 구분하는 전담 모듈로 분리한다.
#   참고 도서: Building Evolutionary Architectures 2nd Ed.(Neal Ford 외), 리팩터링 2판(Extract Module).
#   참고 표준: PEP 604, PEP 673, Python 3.10~3.12 What's New, ISO/IEC/IEEE 29119-4:2021, dev-toolchain decision-26.
# [동작] 입력: ParsedModule 및 목표 Python 버전 튜플 →
#   처리: 컴파일 구문(Match/TryStar/TypeAlias) 전수 검사, try/except 및 sys.version_info/TYPE_CHECKING 가드 인식,
#   Py3.10+ 모듈·심볼·dataclass/zip 키워드·런타임 isinstance/issubclass/별칭 PEP 604 유니온 검사 →
#   출력: FF-07 FitnessViolation 목록
# [확인] tests/test_quality_gates_fitness.py(typing.Self · isinstance 유니온 · Alias 유니온 · zip strict ·
#   version_info >=/>/</<= 가드 및 Python 3.9.6 경계 회귀), `arch-fitness.py --strict`, `ruff check`,
#   `source-header lint --strict` 통과.
# [한계] 동적 getattr()나 별칭으로 재바인딩된 typing 모듈 참조는 정적 AST 범위 밖이다.

from __future__ import annotations

import ast

from quality_gates.fitness_models import FitnessViolation, ParsedModule, make_violation

_PY310_PLUS_MODULES = frozenset({"tomllib", "annotationlib"})
_PY310_PLUS_SYMBOLS: dict[str, frozenset[str]] = {
    "itertools": frozenset({"pairwise", "batched"}),
    "enum": frozenset({"StrEnum", "ReprEnum", "FlagBoundary"}),
    "datetime": frozenset({"UTC"}),
    "types": frozenset({"UnionType", "NoneType", "EllipsisType", "NotImplementedType"}),
    "typing": frozenset(
        {
            "Self",
            "TypeAlias",
            "ParamSpec",
            "Concatenate",
            "TypeGuard",
            "Never",
            "NotRequired",
            "Required",
            "LiteralString",
            "TypeVarTuple",
            "Unpack",
            "assert_never",
            "assert_type",
            "reveal_type",
            "dataclass_transform",
            "override",
            "TypeIs",
            "ReadOnly",
        }
    ),
}
_PY310_DATACLASS_KWARGS = frozenset({"slots", "kw_only", "match_args"})
_GUARD_EXCEPTION_NAMES = frozenset({"ImportError", "ModuleNotFoundError", "AttributeError", "Exception"})
_RUNTIME_TYPE_NAMES = frozenset(
    {
        "int",
        "str",
        "float",
        "bool",
        "bytes",
        "bytearray",
        "complex",
        "object",
        "type",
        "list",
        "dict",
        "set",
        "frozenset",
        "tuple",
        "Any",
        "Sequence",
        "Mapping",
        "Callable",
        "Iterable",
        "Iterator",
        "Path",
    }
)


def _try_guards_compat_fallback(try_node: ast.Try) -> bool:
    for handler in try_node.handlers:
        if handler.type is None:
            return True
        if isinstance(handler.type, ast.Name) and handler.type.id in _GUARD_EXCEPTION_NAMES:
            return True
        if isinstance(handler.type, ast.Tuple) and any(
            isinstance(item, ast.Name) and item.id in _GUARD_EXCEPTION_NAMES for item in handler.type.elts
        ):
            return True
    return False


def _is_sys_version_info(expr: ast.expr) -> bool:
    return (
        isinstance(expr, ast.Attribute)
        and isinstance(expr.value, ast.Name)
        and expr.value.id == "sys"
        and expr.attr == "version_info"
    )


def _extract_version_tuple(expr: ast.expr) -> tuple[int, int] | None:
    if not isinstance(expr, ast.Tuple) or len(expr.elts) < 2:
        return None
    first, second = expr.elts[0], expr.elts[1]
    if (
        isinstance(first, ast.Constant)
        and isinstance(second, ast.Constant)
        and isinstance(first.value, int)
        and not isinstance(first.value, bool)
        and isinstance(second.value, int)
        and not isinstance(second.value, bool)
    ):
        return first.value, second.value
    return None


def _is_type_checking_expr(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Name) and expr.id == "TYPE_CHECKING":
        return True
    return isinstance(expr, ast.Attribute) and expr.attr == "TYPE_CHECKING"


def _guarded_side_for_compare_op(  # ---- 1
    operator: ast.cmpop,
    compared: tuple[int, int],
    target_version: tuple[int, int],
) -> str | None:
    if compared <= target_version:
        return None
    if isinstance(operator, (ast.GtE, ast.Gt)):
        return "body"
    if isinstance(operator, (ast.Lt, ast.LtE)):
        return "orelse"
    return None


def _version_guard_branch(if_node: ast.If, target_version: tuple[int, int]) -> str | None:  # ---- 2
    """Return 'body' or 'orelse' when an `if sys.version_info ...` branch targets newer Python."""
    test = if_node.test
    if _is_type_checking_expr(test):
        return "body"
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return None
    if not _is_sys_version_info(test.left):
        return None
    compared = _extract_version_tuple(test.comparators[0])
    if compared is None:
        return None
    return _guarded_side_for_compare_op(test.ops[0], compared, target_version)


def _check_py39_compile_time_syntax(relative_path: str, node: ast.AST, violations: list[FitnessViolation]) -> None:
    node_type = type(node).__name__
    lineno = getattr(node, "lineno", 1)
    if node_type == "Match":
        violations.append(make_violation("FF-07", "MUST", relative_path, "match", lineno, (1, 0), "Py3.10+ match/case syntax"))
    elif node_type == "TryStar":
        violations.append(make_violation("FF-07", "MUST", relative_path, "try-star", lineno, (1, 0), "Py3.11+ except* syntax"))
    elif node_type == "TypeAlias":
        violations.append(make_violation("FF-07", "MUST", relative_path, "type-alias", lineno, (1, 0), "Py3.12+ `type` alias syntax"))


def _check_py39_import(relative_path: str, node: ast.Import | ast.ImportFrom, violations: list[FitnessViolation]) -> None:
    if isinstance(node, ast.Import):
        for alias in node.names:
            if alias.name in _PY310_PLUS_MODULES:
                violations.append(
                    make_violation("FF-07", "MUST", relative_path, f"import:{alias.name}", node.lineno, (1, 0), f"Unguarded Py3.10+ module '{alias.name}'")
                )
    elif node.module:
        bad_symbols = _PY310_PLUS_SYMBOLS.get(node.module, frozenset())
        for alias in node.names:
            if node.module in _PY310_PLUS_MODULES or alias.name in bad_symbols:
                violations.append(
                    make_violation("FF-07", "MUST", relative_path, f"from:{node.module}.{alias.name}", node.lineno, (1, 0), f"Unguarded Py3.10+ API '{node.module}.{alias.name}'")
                )


def _has_bitor_operator(expr: ast.expr | None) -> bool:
    if expr is None:
        return False
    return any(isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.BitOr) for sub in ast.walk(expr))


def _flatten_bitor_operands(expr: ast.expr) -> list[ast.expr]:
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
        return [*_flatten_bitor_operands(expr.left), *_flatten_bitor_operands(expr.right)]
    return [expr]


def _is_type_operand(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Constant) and expr.value is None:
        return True
    if isinstance(expr, ast.Name) and expr.id in _RUNTIME_TYPE_NAMES:
        return True
    return isinstance(expr, ast.Subscript) and isinstance(expr.value, ast.Name) and expr.value.id in _RUNTIME_TYPE_NAMES


def _looks_like_runtime_type_union(expr: ast.expr | None) -> bool:
    if not isinstance(expr, ast.BinOp) or not isinstance(expr.op, ast.BitOr):
        return False
    operands = _flatten_bitor_operands(expr)
    return len(operands) >= 2 and all(_is_type_operand(item) for item in operands)


def _check_dataclass_kwargs(relative_path: str, call_node: ast.Call, violations: list[FitnessViolation]) -> None:
    for keyword in call_node.keywords:
        if keyword.arg in _PY310_DATACLASS_KWARGS:
            violations.append(
                make_violation(
                    "FF-07",
                    "MUST",
                    relative_path,
                    f"dataclass({keyword.arg})",
                    call_node.lineno,
                    (1, 0),
                    f"Py3.10+ dataclass keyword '{keyword.arg}'",
                )
            )


def _check_py39_call(relative_path: str, call_node: ast.Call, violations: list[FitnessViolation]) -> None:
    func = call_node.func
    if (isinstance(func, ast.Name) and func.id == "dataclass") or (
        isinstance(func, ast.Attribute) and func.attr == "dataclass"
    ):
        _check_dataclass_kwargs(relative_path, call_node, violations)
        return
    if not isinstance(func, ast.Name):
        return
    if func.id == "zip" and any(keyword.arg == "strict" for keyword in call_node.keywords):
        violations.append(
            make_violation("FF-07", "MUST", relative_path, "zip(strict)", call_node.lineno, (1, 0), "Unguarded Py3.10+ zip(..., strict=...)")
        )
    elif func.id in ("isinstance", "issubclass") and len(call_node.args) >= 2 and _has_bitor_operator(call_node.args[1]):
        violations.append(
            make_violation(
                "FF-07",
                "MUST",
                relative_path,
                f"{func.id}(PEP604-union)",
                call_node.lineno,
                (1, 0),
                f"Py3.10+ runtime PEP 604 union in {func.id}() crashes on Python 3.9",
            )
        )


def _check_annotation_union(module: ParsedModule, node: ast.AST, violations: list[FitnessViolation]) -> None:
    if module.has_future_annotations:
        return
    annotation: ast.expr | None = None
    if isinstance(node, (ast.arg, ast.AnnAssign)):
        annotation = node.annotation
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        annotation = node.returns
    if _has_bitor_operator(annotation):
        violations.append(
            make_violation(
                "FF-07",
                "MUST",
                module.relative_path,
                "PEP604-union",
                getattr(node, "lineno", 1),
                (1, 0),
                "PEP 604 `X | Y` annotation without `from __future__ import annotations`",
            )
        )


def _check_py39_node(
    module: ParsedModule,
    node: ast.AST,
    violations: list[FitnessViolation],
) -> None:
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        _check_py39_import(module.relative_path, node, violations)
        return
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        bad_symbols = _PY310_PLUS_SYMBOLS.get(node.value.id, frozenset())
        if node.attr in bad_symbols:
            violations.append(
                make_violation("FF-07", "MUST", module.relative_path, f"{node.value.id}.{node.attr}", node.lineno, (1, 0), f"Unguarded Py3.10+ API '{node.value.id}.{node.attr}'")
            )
        return
    if isinstance(node, ast.Call):
        _check_py39_call(module.relative_path, node, violations)
        return
    if isinstance(node, (ast.Assign, ast.AnnAssign)) and _looks_like_runtime_type_union(node.value):
        violations.append(
            make_violation("FF-07", "MUST", module.relative_path, "PEP604-runtime-alias", node.lineno, (1, 0), "Runtime PEP 604 `X | Y` type alias crashes on Python 3.9")
        )
    _check_annotation_union(module, node, violations)


def _visit_py39_try(
    module: ParsedModule,
    node: ast.Try,
    target_version: tuple[int, int],
    guarded: bool,
    violations: list[FitnessViolation],
) -> None:
    inner_guard = guarded or _try_guards_compat_fallback(node)
    for child in node.body:
        _visit_py39_node(module, child, target_version, inner_guard, violations)
    for handler in node.handlers:
        for child in handler.body:
            _visit_py39_node(module, child, target_version, guarded, violations)
    for child in [*node.orelse, *node.finalbody]:
        _visit_py39_node(module, child, target_version, guarded, violations)


def _visit_py39_if(
    module: ParsedModule,
    node: ast.If,
    target_version: tuple[int, int],
    guarded: bool,
    violations: list[FitnessViolation],
) -> None:
    guard_side = _version_guard_branch(node, target_version)
    _visit_py39_node(module, node.test, target_version, guarded, violations)
    for child in node.body:
        _visit_py39_node(module, child, target_version, guarded or guard_side == "body", violations)
    for child in node.orelse:
        _visit_py39_node(module, child, target_version, guarded or guard_side == "orelse", violations)


def _visit_py39_node(
    module: ParsedModule,
    node: ast.AST,
    target_version: tuple[int, int],
    guarded: bool,
    violations: list[FitnessViolation],
) -> None:
    _check_py39_compile_time_syntax(module.relative_path, node, violations)
    if isinstance(node, ast.Try):
        _visit_py39_try(module, node, target_version, guarded, violations)
        return
    if isinstance(node, ast.If):
        _visit_py39_if(module, node, target_version, guarded, violations)
        return
    if not guarded:
        _check_py39_node(module, node, violations)
    for child in ast.iter_child_nodes(node):
        _visit_py39_node(module, child, target_version, guarded, violations)


def evaluate_py39_compat(
    module: ParsedModule,
    target_version: tuple[int, int] = (3, 9),
) -> list[FitnessViolation]:
    """Detect unguarded Python 3.10+ stdlib/syntax/runtime-union usages respecting compat guards (AE-F03)."""
    violations: list[FitnessViolation] = []
    _visit_py39_node(module, module.tree, target_version, False, violations)
    return violations


# ======== 노트 ========
# 1 sys.version_info 5-튜플 비교 경계 방어
#   설명: Python 3.9.6에서 sys.version_info는 5-튜플 (3, 9, 6, 'final', 0)이므로 > (3, 9)가 True,
#   <= (3, 9)가 False로 평가된다. 모든 비교 연산자에서 compared > target_version을 강제해 위음성을 차단한다.
#   관련: Python sys.version_info Docs (https://docs.python.org/3/library/sys.html), Code Complete 2 Ch.8, dev-toolchain decision-26
#   개념: 방어적 경계 조건 · 튜플 사전식 비교
# 2 버전/예외 기반 호환성 가드 인식
#   설명: try/except (ImportError, AttributeError)와 `if sys.version_info >= (3, 10):` 가드를 인식해 오탐을 방지한다.
#   관련: quality_gates/fitness_py39.py, Building Evolutionary Architectures 2nd Ed., PEP 604
#   개념: 정적 호환성 피트니스 함수
