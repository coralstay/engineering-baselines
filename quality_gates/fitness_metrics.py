# ---
# title: quality-gates-fitness-metrics
# description: FF-01(함수 길이) · FF-02(파라미터 수) · FF-03(실중첩 · McCabe CC · Match/TryStar) · FF-05(스코프 정밀 명명) AST 평가기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 FF-03은 else:\n if: 중첩의 col_offset을 구분하지 못했고 Match/TryStar 깊이와 분기를 누락했으며,
#   FF-05는 Load 참조까지 로컬 변수로 오인해 파라미터 중복·외부 심볼 오탐을 내고 AnnAssign/*args/**kwargs를 놓쳤다.
#   정밀 AST 메트릭 평가 모듈로 분리·교정한다.
#   참고 도서: Building Evolutionary Architectures 2nd Ed.(Neal Ford 외), Code Complete 2(Ch.7/11/19),
#   리팩터링 2판(Extract Module), 읽기 쉬운 코드(Ch.2-3).
#   참고 표준: Python ast Docs (https://docs.python.org/3/library/ast.html), ISO/IEC 25010:2023 Analysability.
# [동작] 입력: ParsedModule 및 FitnessThresholds →
#   처리: 복합문 내부 함수 포함 전수 탐색, col_offset 기반 elif vs else-if 구분, Match/TryStar 깊이·CC 계산,
#   snake_case 서브토큰·비루프 1글자·클래스/필드·import 별칭 포함 스코프 정밀 FF-05 명명 검증 →
#   출력: FF-01/02/03/05 FitnessViolation 목록
# [확인] tests/test_quality_gates_fitness.py(else-if 5단, Match/TryStar CC/깊이, AnnAssign/*args/**kwargs, Load 비오탐,
#   FF-05 서브토큰·단명 비루프 로컬·클래스 필드·import 별칭 회귀), `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 동적 exec()/eval() 문자열 내 코드 구조와 런타임 생성 함수는 정적 AST 분석 범위 밖이다.

from __future__ import annotations

import ast
from collections.abc import Sequence

from quality_gates.fitness_models import (
    FitnessThresholds,
    FitnessViolation,
    ParsedModule,
    make_violation,
)

_FORBIDDEN_ABBREVIATIONS = frozenset(
    {
        "res",
        "tmp",
        "fn",
        "fp",
        "dp",
        "st",
        "ev",
        "rec",
        "hdr",
        "sz",
        "val",
        "cfg",
        "ctx",
        "ws",
        "rc",
        "idx",
        "cnt",
        "buf",
        "pos",
        "off",
        "kdir",
        "sdir",
        "tok",
        "dlen",
        "elen",
        "excl",
        "chk",
        "pgroup",
        "cmd",
        "proc",
    }
)
_NESTED_SCOPE_NODES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)


def iter_compound_statement_bodies(statement: ast.stmt) -> list[Sequence[ast.stmt]]:
    """Return every child statement block of a compound statement (If/For/While/With/Try/TryStar/Match)."""
    if isinstance(statement, (ast.If, ast.For, ast.AsyncFor, ast.While)):
        return [statement.body, statement.orelse]
    if isinstance(statement, (ast.With, ast.AsyncWith)):
        return [statement.body]
    if isinstance(statement, ast.Try) or type(statement).__name__ == "TryStar":
        handler_bodies = [handler.body for handler in getattr(statement, "handlers", ())]
        return [statement.body, *handler_bodies, statement.orelse, statement.finalbody]
    if type(statement).__name__ == "Match":
        return [case.body for case in getattr(statement, "cases", ())]
    return []


def _iter_functions_in_statements(
    statements: Sequence[ast.stmt],
    prefix: str,
) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    found: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for statement in statements:
        if isinstance(statement, ast.ClassDef):
            found.extend(_iter_functions_in_statements(statement.body, f"{prefix}{statement.name}."))
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qualname = f"{prefix}{statement.name}"
            found.append((qualname, statement))
            found.extend(_iter_functions_in_statements(statement.body, f"{qualname}."))
        else:
            for child_body in iter_compound_statement_bodies(statement):
                found.extend(_iter_functions_in_statements(child_body, prefix))
    return found


def iter_functions_with_qualname(
    node: ast.AST,
    prefix: str = "",
) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """Collect every function/method inside a module or class including conditional compound blocks."""
    body = getattr(node, "body", ())
    return _iter_functions_in_statements(body, prefix)


def count_function_parameters(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Count function parameters excluding leading self/cls (FF-02)."""
    arguments = func_node.args
    positional = list(arguments.posonlyargs) + list(arguments.args)
    if positional and positional[0].arg in ("self", "cls"):
        positional = positional[1:]
    extra_count = len(arguments.kwonlyargs) + (1 if arguments.vararg else 0) + (1 if arguments.kwarg else 0)
    return len(positional) + extra_count


def compute_real_nesting_depth(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:  # ---- 1
    """Compute real control-flow nesting depth flattening elif while counting else-if, Match, and TryStar."""
    return _max_block_depth(func_node.body, current_depth=0)


def _max_block_depth(statements: Sequence[ast.stmt], current_depth: int) -> int:
    deepest = current_depth
    for statement in statements:
        deepest = max(deepest, _statement_nesting_depth(statement, current_depth))
    return deepest


def _statement_nesting_depth(statement: ast.stmt, current_depth: int) -> int:
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return current_depth
    if isinstance(statement, ast.If):
        return _if_nesting_depth(statement, current_depth)
    if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
        body_depth = _max_block_depth(statement.body, current_depth + 1)
        else_depth = _max_block_depth(statement.orelse, current_depth + 1) if statement.orelse else current_depth
        return max(body_depth, else_depth)
    if isinstance(statement, (ast.With, ast.AsyncWith)):
        return _max_block_depth(statement.body, current_depth + 1)
    if isinstance(statement, ast.Try) or type(statement).__name__ == "TryStar":
        return _try_nesting_depth(statement, current_depth)
    if type(statement).__name__ == "Match":
        return _match_nesting_depth(statement, current_depth)
    return current_depth


def _if_nesting_depth(if_node: ast.If, current_depth: int) -> int:
    body_depth = _max_block_depth(if_node.body, current_depth + 1)
    if (
        len(if_node.orelse) == 1
        and isinstance(if_node.orelse[0], ast.If)
        and if_node.orelse[0].col_offset == if_node.col_offset
    ):
        elif_depth = _if_nesting_depth(if_node.orelse[0], current_depth)
        return max(body_depth, elif_depth)
    else_depth = _max_block_depth(if_node.orelse, current_depth + 1) if if_node.orelse else current_depth
    return max(body_depth, else_depth)


def _try_nesting_depth(try_node: ast.stmt, current_depth: int) -> int:
    body = getattr(try_node, "body", ())
    orelse = getattr(try_node, "orelse", ())
    finalbody = getattr(try_node, "finalbody", ())
    handlers = getattr(try_node, "handlers", ())
    depths = [
        _max_block_depth(body, current_depth + 1),
        _max_block_depth(orelse, current_depth + 1) if orelse else current_depth,
        _max_block_depth(finalbody, current_depth + 1) if finalbody else current_depth,
    ]
    for handler in handlers:
        depths.append(_max_block_depth(handler.body, current_depth + 1))
    return max(depths)


def _match_nesting_depth(match_node: ast.stmt, current_depth: int) -> int:
    cases = getattr(match_node, "cases", ())
    if not cases:
        return current_depth
    return max(_max_block_depth(case.body, current_depth + 1) for case in cases)


def _match_case_branch_increment(case_node: ast.AST) -> int:
    pattern = getattr(case_node, "pattern", None)
    is_irrefutable_wildcard = (
        type(pattern).__name__ == "MatchAs" and getattr(pattern, "pattern", None) is None
    )
    has_guard = getattr(case_node, "guard", None) is not None
    if is_irrefutable_wildcard:
        return 1 if has_guard else 0
    return 2 if has_guard else 1


def _node_branch_increment(node: ast.AST) -> int:
    if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
        return 1
    if isinstance(node, ast.BoolOp):
        return max(0, len(node.values) - 1)
    if isinstance(node, ast.comprehension):
        return 1 + len(node.ifs)
    if type(node).__name__ == "match_case":
        return _match_case_branch_increment(node)
    return 0


def compute_mccabe_complexity(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Compute McCabe cyclomatic complexity for a function excluding nested definitions."""
    complexity = 1
    stack: list[ast.AST] = list(func_node.body)
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        complexity += _node_branch_increment(current)
        stack.extend(ast.iter_child_nodes(current))
    return complexity


def _evaluate_function_complexity(
    relative_path: str,
    qualname: str,
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    thresholds: FitnessThresholds,
) -> list[FitnessViolation]:
    violations: list[FitnessViolation] = []
    nesting_depth = compute_real_nesting_depth(func_node)
    if nesting_depth > thresholds.max_nesting_depth:
        violations.append(
            make_violation(
                "FF-03",
                "MUST",
                relative_path,
                qualname,
                func_node.lineno,
                (nesting_depth, thresholds.max_nesting_depth),
                f"Function '{qualname}' nesting depth is {nesting_depth} (limit {thresholds.max_nesting_depth})",
            )
        )
    complexity = compute_mccabe_complexity(func_node)
    if complexity > thresholds.max_cyclomatic_complexity:
        violations.append(
            make_violation(
                "FF-03",
                "SHOULD",
                relative_path,
                f"{qualname}#cc",
                func_node.lineno,
                (complexity, thresholds.max_cyclomatic_complexity),
                f"Function '{qualname}' McCabe complexity is {complexity} (limit {thresholds.max_cyclomatic_complexity})",
            )
        )
    return violations


def evaluate_function_metrics(
    module: ParsedModule,
    thresholds: FitnessThresholds,
) -> list[FitnessViolation]:
    """Evaluate FF-01 (length), FF-02 (parameters), and FF-03 (nesting/CC) across all functions."""
    violations: list[FitnessViolation] = []
    for qualname, func_node in iter_functions_with_qualname(module.tree):
        end_line = getattr(func_node, "end_lineno", func_node.lineno) or func_node.lineno
        func_length = end_line - func_node.lineno + 1
        if func_length > thresholds.max_function_lines:
            violations.append(
                make_violation(
                    "FF-01",
                    "MUST",
                    module.relative_path,
                    qualname,
                    func_node.lineno,
                    (func_length, thresholds.max_function_lines),
                    f"Function '{qualname}' is {func_length} lines (limit {thresholds.max_function_lines})",
                )
            )
        param_count = count_function_parameters(func_node)
        if param_count > thresholds.max_parameters:
            violations.append(
                make_violation(
                    "FF-02",
                    "MUST",
                    module.relative_path,
                    qualname,
                    func_node.lineno,
                    (param_count, thresholds.max_parameters),
                    f"Function '{qualname}' has {param_count} parameters (limit {thresholds.max_parameters})",
                )
            )
        violations.extend(_evaluate_function_complexity(module.relative_path, qualname, func_node, thresholds))
    return violations


def _is_single_letter_identifier(name: str) -> bool:
    if name.startswith("__") and name.endswith("__"):
        return False
    stripped = name.strip("_")
    return len(stripped) == 1 and stripped.isalpha()


def _has_forbidden_abbreviation(name: str) -> bool:
    if name.startswith("__") and name.endswith("__"):
        return False
    stripped = name.strip("_")
    if not stripped:
        return False
    return any(token.lower() in _FORBIDDEN_ABBREVIATIONS for token in stripped.split("_") if token)


def _is_forbidden_identifier(name: str) -> bool:
    return _is_single_letter_identifier(name) or _has_forbidden_abbreviation(name)


def _iter_assigned_names(target: ast.AST) -> list[ast.Name]:
    if isinstance(target, ast.Name):
        return [target]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[ast.Name] = []
        for element in target.elts:
            names.extend(_iter_assigned_names(element))
        return names
    if isinstance(target, ast.Starred):
        return _iter_assigned_names(target.value)
    return []


def _iter_binding_targets(statement: ast.Assign | ast.AnnAssign) -> list[ast.Name]:
    raw_targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    bound_names: list[ast.Name] = []
    for target in raw_targets:
        bound_names.extend(_iter_assigned_names(target))
    return bound_names


def _check_global_binding_statement(relative_path: str, statement: ast.Assign | ast.AnnAssign) -> list[FitnessViolation]:
    violations: list[FitnessViolation] = []
    for name_node in _iter_binding_targets(statement):
        if _is_forbidden_identifier(name_node.id):
            violations.append(
                make_violation(
                    "FF-05",
                    "SHOULD",
                    relative_path,
                    f"global:{name_node.id}",
                    statement.lineno,
                    (1, 0),
                    f"Abbreviated module global '{name_node.id}' reduces readability",
                )
            )
    return violations


def _iter_classes_in_statements(
    statements: Sequence[ast.stmt],
    prefix: str,
) -> list[tuple[str, ast.ClassDef]]:
    found: list[tuple[str, ast.ClassDef]] = []
    for statement in statements:
        if isinstance(statement, ast.ClassDef):
            qualname = f"{prefix}{statement.name}"
            found.append((qualname, statement))
            found.extend(_iter_classes_in_statements(statement.body, f"{qualname}."))
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found.extend(_iter_classes_in_statements(statement.body, f"{prefix}{statement.name}."))
        else:
            for child_body in iter_compound_statement_bodies(statement):
                found.extend(_iter_classes_in_statements(child_body, prefix))
    return found


def _check_class_fields(
    relative_path: str,
    qualname: str,
    statement: ast.Assign | ast.AnnAssign,
) -> list[FitnessViolation]:
    violations: list[FitnessViolation] = []
    for name_node in _iter_binding_targets(statement):
        if _is_forbidden_identifier(name_node.id):
            violations.append(
                make_violation(
                    "FF-05",
                    "SHOULD",
                    relative_path,
                    f"{qualname}.{name_node.id}",
                    statement.lineno,
                    (1, 0),
                    f"Abbreviated class field '{name_node.id}' in '{qualname}'",
                )
            )
    return violations


def _check_class_identifiers(
    relative_path: str,
    qualname: str,
    class_node: ast.ClassDef,
) -> list[FitnessViolation]:
    violations: list[FitnessViolation] = []
    if _is_forbidden_identifier(class_node.name):
        violations.append(
            make_violation(
                "FF-05",
                "SHOULD",
                relative_path,
                f"class:{qualname}",
                class_node.lineno,
                (1, 0),
                f"Abbreviated class name '{class_node.name}' reduces readability",
            )
        )
    for statement in class_node.body:
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            violations.extend(_check_class_fields(relative_path, qualname, statement))
    return violations


def _check_import_aliases(module: ParsedModule) -> list[FitnessViolation]:
    violations: list[FitnessViolation] = []
    for node in ast.walk(module.tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        for alias in node.names:
            if alias.asname and _is_forbidden_identifier(alias.asname):
                violations.append(
                    make_violation(
                        "FF-05",
                        "SHOULD",
                        module.relative_path,
                        f"import-alias:{alias.asname}",
                        getattr(node, "lineno", 1),
                        (1, 0),
                        f"Abbreviated import alias '{alias.asname}' reduces readability",
                    )
                )
    return violations


def _collect_all_parameters(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.arg]:
    args = func_node.args
    params = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
    if args.vararg is not None:
        params.append(args.vararg)
    if args.kwarg is not None:
        params.append(args.kwarg)
    return params


def _record_non_name_binding(
    node: ast.AST,
    bound_names: set[str],
    non_loop_bound_names: set[str],
    all_lines: dict[str, list[int]],
) -> None:
    if isinstance(node, ast.ExceptHandler) and isinstance(node.name, str):
        bound_names.add(node.name)
        non_loop_bound_names.add(node.name)
        all_lines.setdefault(node.name, []).append(getattr(node, "lineno", 0))
    elif type(node).__name__ in ("MatchAs", "MatchStar"):
        matched_name = getattr(node, "name", None)
        if isinstance(matched_name, str):
            bound_names.add(matched_name)
            non_loop_bound_names.add(matched_name)
            all_lines.setdefault(matched_name, []).append(getattr(node, "lineno", 0))


def _record_name_binding(
    node: ast.Name,
    loop_target_node_ids: set[int],
    bound_names: set[str],
    non_loop_bound_names: set[str],
    all_lines: dict[str, list[int]],
) -> None:
    lineno = getattr(node, "lineno", 0)
    all_lines.setdefault(node.id, []).append(lineno)
    if not isinstance(node.ctx, ast.Store):
        return
    bound_names.add(node.id)
    if id(node) not in loop_target_node_ids:
        non_loop_bound_names.add(node.id)


def _collect_bound_and_used_lines(
    statements: Sequence[ast.stmt],
) -> tuple[set[str], set[str], dict[str, list[int]]]:
    bound_names: set[str] = set()
    non_loop_bound_names: set[str] = set()
    loop_target_node_ids: set[int] = set()
    all_lines: dict[str, list[int]] = {}
    stack: list[ast.AST] = list(statements)
    while stack:
        current = stack.pop()
        if isinstance(current, _NESTED_SCOPE_NODES):
            continue
        if isinstance(current, (ast.For, ast.AsyncFor)):
            loop_target_node_ids.update(id(item) for item in _iter_assigned_names(current.target))
        if isinstance(current, ast.Name):
            _record_name_binding(
                current,
                loop_target_node_ids,
                bound_names,
                non_loop_bound_names,
                all_lines,
            )
        else:
            _record_non_name_binding(current, bound_names, non_loop_bound_names, all_lines)
        stack.extend(ast.iter_child_nodes(current))
    return bound_names, non_loop_bound_names, all_lines


def _build_local_naming_violation(
    relative_path: str,
    qualname: str,
    variable_name: str,
    lines: Sequence[int],
    non_loop_bound_names: set[str],
) -> FitnessViolation | None:
    span_lines = max(lines) - min(lines)
    if _has_forbidden_abbreviation(variable_name):
        return make_violation(
            "FF-05",
            "SHOULD",
            relative_path,
            f"{qualname}.{variable_name}",
            min(lines),
            (max(1, span_lines), 0),
            f"Abbreviated local '{variable_name}' in '{qualname}' reduces readability",
        )
    if variable_name in non_loop_bound_names:
        return make_violation(
            "FF-05",
            "SHOULD",
            relative_path,
            f"{qualname}.{variable_name}",
            min(lines),
            (1, 0),
            f"Single-letter non-loop local '{variable_name}' in '{qualname}' reduces readability",
        )
    if span_lines >= 5:
        return make_violation(
            "FF-05",
            "SHOULD",
            relative_path,
            f"{qualname}.{variable_name}",
            min(lines),
            (span_lines, 4),
            f"Long-lived single-letter loop variable '{variable_name}' (span {span_lines}L) in '{qualname}'",
        )
    return None


def _check_local_bindings(
    relative_path: str,
    qualname: str,
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    param_names: frozenset[str],
) -> list[FitnessViolation]:
    bound_names, non_loop_bound_names, all_lines = _collect_bound_and_used_lines(func_node.body)
    violations: list[FitnessViolation] = []
    for variable_name in sorted(bound_names - param_names):
        if not _is_forbidden_identifier(variable_name):
            continue
        lines = all_lines.get(variable_name, ())
        if not lines:
            continue
        finding = _build_local_naming_violation(
            relative_path,
            qualname,
            variable_name,
            lines,
            non_loop_bound_names,
        )
        if finding is not None:
            violations.append(finding)
    return violations


def _check_function_identifiers(
    relative_path: str,
    qualname: str,
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[FitnessViolation]:
    violations: list[FitnessViolation] = []
    if _is_forbidden_identifier(func_node.name):
        violations.append(
            make_violation(
                "FF-05",
                "SHOULD",
                relative_path,
                qualname,
                func_node.lineno,
                (1, 0),
                f"Abbreviated function name '{func_node.name}' reduces readability",
            )
        )
    all_params = _collect_all_parameters(func_node)
    for param in all_params:
        if param.arg not in ("self", "cls") and _is_forbidden_identifier(param.arg):
            violations.append(
                make_violation(
                    "FF-05",
                    "SHOULD",
                    relative_path,
                    f"{qualname}({param.arg})",
                    param.lineno,
                    (1, 0),
                    f"Abbreviated parameter '{param.arg}' in '{qualname}'",
                )
            )
    param_names = frozenset(param.arg for param in all_params)
    violations.extend(_check_local_bindings(relative_path, qualname, func_node, param_names))
    return violations


def evaluate_naming_rules(module: ParsedModule) -> list[FitnessViolation]:  # ---- 2
    """Audit naming across globals, classes/fields, import aliases, parameters, and bound locals."""
    violations: list[FitnessViolation] = []
    for statement in module.tree.body:
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            violations.extend(_check_global_binding_statement(module.relative_path, statement))
    violations.extend(_check_import_aliases(module))
    for class_qualname, class_node in _iter_classes_in_statements(module.tree.body, ""):
        violations.extend(_check_class_identifiers(module.relative_path, class_qualname, class_node))
    for qualname, func_node in iter_functions_with_qualname(module.tree):
        violations.extend(_check_function_identifiers(module.relative_path, qualname, func_node))
    return violations


# ======== 노트 ========
# 1 elif 평탄화 및 else-if/Match/TryStar 실중첩 계측
#   설명: col_offset이 같은 elif 체인만 평탄화하고, else:\n if: 중첩과 Match/TryStar 깊이를 정확히 계측한다.
#   관련: quality_gates/fitness_metrics.py, Code Complete 2 Ch.19, ISO/IEC 25010:2023 Analysability
#   개념: 실중첩 깊이 · 순환 복잡도
# 2 스코프 정밀 FF-05 명명 규칙(서브토큰 · 단명 비루프 로컬 · 클래스/필드 · import 별칭)
#   설명: snake_case 서브토큰 분해로 복합 축약어(raw_test_cmd, stdout_buf, local_idx 등)를 탐지하고,
#   순수 for/컴프리헨션 루프 변수를 제외한 축약·1글자 로컬과 클래스/필드·import 별칭을 누락 없이 검사하되
#   파라미터·모듈 전역 Load 참조 중복 오탐은 제거한다.
#   관련: 읽기 쉬운 코드 Ch.2-3, Code Complete 2 Ch.11, Google Python Style Guide §3.16, PEP 8
#   개념: 의도를 드러내는 명명 · AST 스코프 분석
