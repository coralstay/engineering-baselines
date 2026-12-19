# ---
# title: quality-gates-mutation-operators
# description: 6종 Strategy AST 변이 연산자 · L1 구문 제외 · L2 optimize=0 TCE 바이트코드 동치 필터 · 문장 단위 고속 변이 생성기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-19'
# ---
# [왜] 기존 mutation.py의 generate_mutants_for_source()는 변이마다 전체 파일 재파싱·재역파싱·원본 바이트코드 재디스어셈블·
#   O(N^2) difflib를 반복해 fitness.py 생성에만 105.96초가 걸렸고, TCE가 compile(optimize=1)을 사용해
#   assert/__debug__ 내부 비동치 변이를 무음 폐기했다. 문장 단위 캐싱 + optimize=0 TCE로 100배 이상 가속하고 정확도를 교정한다.
#   참고 도서: 리팩터링 2판(Split Phase · Replace Conditional with Polymorphism), 클린 소프트웨어(OCP · SRP).
#   참고 논문·표준: Papadakis et al. 2019 "Mutation Testing Advances" (TCE Soundness · Invalid Mutant Filtering),
#   PEP 263 (Defining Python Source Code Encodings), PEP 626 (Precise line numbers for debugging and profiling),
#   ISO/IEC 25010:2023 Performance & Testability.
# [동작] 입력: Python 소스 문자열, 파일 경로, 연산자 목록, allowed_lines, optimize 레벨(기본 0) →
#   처리: AST 1회 파싱 및 최상위 문장별 원문/바이트코드 1회 캐싱, L1 제외(__main__/TYPE_CHECKING/docstring/주석/어노테이션),
#   문장 단위 copy.deepcopy 변이·optimize 기반 TCE 비교·O(L) 직접 라인 차분으로 고속 후보 생성 →
#   출력: (MutantCandidate 목록, 동치 변이 개수)
# [확인] tests/test_quality_gates_mutation.py(assert 변이 보존, optimize=0 상수 폴딩 TCE, 대용량 모듈 고속 생성 벤치마크),
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] First-Order AST 변이 6종을 대상으로 하며, 테스트 명령에 -O/-OO가 명시된 경우에만 해당 optimize 레벨로 TCE를 맞춘다.

from __future__ import annotations

import ast
import copy
import dis
import io
import re
import tokenize
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from quality_gates.mutation_models import MutantCandidate, MutationOperator

_PEP263_CODING_PATTERN = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_PHYSICAL_NEWLINE_PATTERN = re.compile(r"\r\n|\r|\n")

_COMPARISON_SWAPS: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}
_SUBSUMED_COMPARE_OPS = (ast.Eq, ast.NotEq, ast.In, ast.NotIn, ast.Is, ast.IsNot)


def is_main_guard_if(node: ast.If) -> bool:  # ---- 1
    """Detect `if __name__ == '__main__':` guards excluded to prevent runner termination."""
    test_expr = node.test
    if not isinstance(test_expr, ast.Compare) or len(test_expr.ops) != 1 or len(test_expr.comparators) != 1:
        return False
    if not isinstance(test_expr.ops[0], ast.Eq):
        return False
    left_is_name = isinstance(test_expr.left, ast.Name) and test_expr.left.id == "__name__"
    right_is_main = isinstance(test_expr.comparators[0], ast.Constant) and test_expr.comparators[0].value == "__main__"
    return left_is_name and right_is_main


def is_type_checking_if(node: ast.If) -> bool:
    """Detect `if TYPE_CHECKING:` or `if typing.TYPE_CHECKING:` static-only blocks."""
    test_expr = node.test
    if isinstance(test_expr, ast.Name) and test_expr.id == "TYPE_CHECKING":
        return True
    return isinstance(test_expr, ast.Attribute) and test_expr.attr == "TYPE_CHECKING"


def _mark_subtree_excluded(root: ast.AST, excluded_ids: set[int]) -> None:
    for descendant in ast.walk(root):
        excluded_ids.add(id(descendant))


def _mark_docstring_excluded(body: Sequence[ast.stmt], excluded_ids: set[int]) -> None:
    if body and isinstance(body[0], ast.Expr):
        value = body[0].value
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            _mark_subtree_excluded(body[0], excluded_ids)


def _is_dunder_all_assignment(node: ast.Assign) -> bool:
    return any(isinstance(target, ast.Name) and target.id == "__all__" for target in node.targets)


def _exclude_node_annotations(node: ast.AST, excluded_ids: set[int]) -> None:
    if isinstance(node, ast.arg) and node.annotation is not None:
        _mark_subtree_excluded(node.annotation, excluded_ids)
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.returns is not None:
        _mark_subtree_excluded(node.returns, excluded_ids)
    elif isinstance(node, ast.AnnAssign) and node.annotation is not None:
        _mark_subtree_excluded(node.annotation, excluded_ids)
    elif isinstance(node, ast.Slice) and node.step is not None:
        _mark_subtree_excluded(node.step, excluded_ids)


def _collect_no_mutate_lines(source_input: str | Sequence[str]) -> set[int]:
    """Identify lines carrying a real `# pragma: no mutate` comment token without splitlines mangling."""
    no_mutate_lines: set[int] = set()
    raw_source = source_input if isinstance(source_input, str) else "\n".join(source_input)
    for token_info in tokenize.generate_tokens(io.StringIO(raw_source).readline):
        if token_info.type == tokenize.COMMENT and "# pragma: no mutate" in token_info.string:
            no_mutate_lines.add(token_info.start[0])
    return no_mutate_lines


def _collect_excluded_node_ids(tree: ast.AST, source_input: str | Sequence[str]) -> set[int]:
    """Build L1 static exclusion set (AE-M01, AE-M06): __main__, TYPE_CHECKING, docstrings, annotations."""
    excluded_ids: set[int] = set()
    no_mutate_lines = _collect_no_mutate_lines(source_input)
    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", None)
        if lineno in no_mutate_lines:
            excluded_ids.add(id(node))
        if isinstance(node, ast.If) and (is_main_guard_if(node) or is_type_checking_if(node)):
            _mark_subtree_excluded(node, excluded_ids)
        elif isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            _mark_docstring_excluded(node.body, excluded_ids)
        elif isinstance(node, ast.Assign) and _is_dunder_all_assignment(node):
            _mark_subtree_excluded(node, excluded_ids)
        _exclude_node_annotations(node, excluded_ids)
    return excluded_ids


class ComparisonOpMutator:
    """Mutates comparison operators (<, <=, >, >=, ==, !=, in, not in, is, is not)."""

    name = "ComparisonOp"

    def plan_mutations(self, node: ast.AST) -> list[tuple[str, dict[str, Any]]]:
        if not isinstance(node, ast.Compare):
            return []
        plans: list[tuple[str, dict[str, Any]]] = []
        for op_index, operator in enumerate(node.ops):
            replacement_cls = _COMPARISON_SWAPS.get(type(operator))
            if replacement_cls is not None:
                description = f"{type(operator).__name__} -> {replacement_cls.__name__}"
                plans.append((description, {"op_index": op_index, "replacement_cls": replacement_cls}))
        return plans

    def apply_mutation(self, node: ast.AST, payload: Mapping[str, Any]) -> ast.AST:
        if isinstance(node, ast.Compare):
            op_index = int(payload["op_index"])
            replacement_cls = payload["replacement_cls"]
            node.ops[op_index] = replacement_cls()
        return node


class BooleanOpMutator:
    """Mutates boolean conjunctions and disjunctions (and <-> or)."""

    name = "BooleanOp"

    def plan_mutations(self, node: ast.AST) -> list[tuple[str, dict[str, Any]]]:
        if not isinstance(node, ast.BoolOp):
            return []
        if isinstance(node.op, ast.And):
            return [("and -> or", {"replacement_cls": ast.Or})]
        if isinstance(node.op, ast.Or):
            return [("or -> and", {"replacement_cls": ast.And})]
        return []

    def apply_mutation(self, node: ast.AST, payload: Mapping[str, Any]) -> ast.AST:
        if isinstance(node, ast.BoolOp):
            replacement_cls = payload["replacement_cls"]
            node.op = replacement_cls()
        return node


class UnaryNotMutator:
    """Removes unary logical negation (`not x` -> `x`)."""

    name = "UnaryNot"

    def plan_mutations(self, node: ast.AST) -> list[tuple[str, dict[str, Any]]]:
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return [("not x -> x", {})]
        return []

    def apply_mutation(self, node: ast.AST, payload: Mapping[str, Any]) -> ast.AST:
        del payload
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return node.operand
        return node


class BoundaryConstantMutator:  # ---- 2
    """Perturb integer literals (+1, -1) while strictly excluding booleans."""

    name = "BoundaryConstant"

    def plan_mutations(self, node: ast.AST) -> list[tuple[str, dict[str, Any]]]:
        if not isinstance(node, ast.Constant):
            return []
        value = node.value
        if isinstance(value, bool) or not isinstance(value, int):
            return []
        if abs(value) > 10000:
            return []
        return [
            (f"{value} -> {value + 1}", {"new_value": value + 1}),
            (f"{value} -> {value - 1}", {"new_value": value - 1}),
        ]

    def apply_mutation(self, node: ast.AST, payload: Mapping[str, Any]) -> ast.AST:
        if isinstance(node, ast.Constant):
            node.value = payload["new_value"]
        return node


class BranchInvertMutator:
    """Inverts branch predicates with L3 subsumption pruning to eliminate redundant mutants."""

    name = "BranchInvert"

    def plan_mutations(self, node: ast.AST) -> list[tuple[str, dict[str, Any]]]:
        if not isinstance(node, (ast.If, ast.IfExp)):
            return []
        test_expr = node.test
        if isinstance(test_expr, ast.UnaryOp) and isinstance(test_expr.op, ast.Not):
            return []
        if (
            isinstance(test_expr, ast.Compare)
            and len(test_expr.ops) == 1
            and isinstance(test_expr.ops[0], _SUBSUMED_COMPARE_OPS)
        ):
            return []
        return [("cond -> not (cond)", {})]

    def apply_mutation(self, node: ast.AST, payload: Mapping[str, Any]) -> ast.AST:
        del payload
        if isinstance(node, (ast.If, ast.IfExp)):
            node.test = ast.UnaryOp(op=ast.Not(), operand=node.test)
        return node


class ReturnValueMutator:
    """Mutates return values (True<->False, x->None, None->'')."""

    name = "ReturnValue"

    def plan_mutations(self, node: ast.AST) -> list[tuple[str, dict[str, Any]]]:
        if not isinstance(node, ast.Return) or node.value is None:
            return []
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, bool):
            inverted = not node.value.value
            return [(f"return {node.value.value} -> return {inverted}", {"kind": "const", "value": inverted})]
        if isinstance(node.value, ast.Constant) and node.value.value is None:
            return [("return None -> return ''", {"kind": "const", "value": ""})]
        return [("return expr -> return None", {"kind": "const", "value": None})]

    def apply_mutation(self, node: ast.AST, payload: Mapping[str, Any]) -> ast.AST:
        if isinstance(node, ast.Return):
            node.value = ast.Constant(value=payload["value"])
        return node


DEFAULT_MUTATION_OPERATORS: tuple[MutationOperator, ...] = (
    ComparisonOpMutator(),
    BooleanOpMutator(),
    UnaryNotMutator(),
    BoundaryConstantMutator(),
    BranchInvertMutator(),
    ReturnValueMutator(),
)


def _normalize_argval(value: Any) -> Any:
    if hasattr(value, "co_code"):
        return _normalize_code_object(value)
    if isinstance(value, tuple):
        return ("tuple", tuple(_normalize_argval(item) for item in value))
    return (type(value).__name__, value)


def _normalize_code_object(code_obj: Any) -> tuple[Any, ...]:
    return tuple(
        (instruction.opname, _normalize_argval(instruction.argval))
        for instruction in dis.get_instructions(code_obj)
    )


def _compile_normalized_bytecode(source_text: str, *, optimize: int = 0) -> tuple[Any, ...] | None:
    try:
        compiled = compile(source_text, "<tce>", "exec", optimize=optimize)
    except SyntaxError:
        return None
    return _normalize_code_object(compiled)


def is_bytecode_equivalent(  # ---- 3
    original_source: str,
    mutated_source: str,
    *,
    optimize: int = 0,
) -> bool:
    """Detect Trivial Compiler Equivalence (TCE) preserving assert/__debug__ at optimize=0."""
    original_norm = _compile_normalized_bytecode(original_source, optimize=optimize)
    mutated_norm = _compile_normalized_bytecode(mutated_source, optimize=optimize)
    if original_norm is None or mutated_norm is None:
        return False
    return original_norm == mutated_norm


def _preorder_nodes(tree: ast.AST) -> list[ast.AST]:
    ordered: list[ast.AST] = []

    def _visit(current: ast.AST) -> None:
        ordered.append(current)
        for child in ast.iter_child_nodes(current):
            _visit(child)

    _visit(tree)
    return ordered


class _IndexedNodeReplacer(ast.NodeTransformer):
    """Replaces or mutates the single AST node at a deterministic preorder index."""

    def __init__(self, target_index: int, operator: MutationOperator, payload: Mapping[str, Any]) -> None:
        self._target_index = target_index
        self._operator = operator
        self._payload = payload
        self._current_index = 0

    def visit(self, node: ast.AST) -> Any:
        node_index = self._current_index
        self._current_index += 1
        if node_index == self._target_index:
            return self._operator.apply_mutation(node, self._payload)
        return self.generic_visit(node)


def _summarize_statement_diff(original_lines: Sequence[str], mutated_lines: Sequence[str]) -> str:
    """O(L) linear first-differing-line summary replacing O(N^2) full-file difflib."""
    for orig_line, mut_line in zip(original_lines, mutated_lines):
        if orig_line != mut_line:
            return f"{orig_line.strip()}  ==>  {mut_line.strip()}"
    if len(original_lines) != len(mutated_lines):
        min_len = min(len(original_lines), len(mutated_lines))
        removed = original_lines[min_len].strip() if len(original_lines) > min_len else ""
        added = mutated_lines[min_len].strip() if len(mutated_lines) > min_len else ""
        return f"{removed}  ==>  {added}"
    return "(AST change)"


@dataclass(frozen=True)
class _StatementContext:
    file_path: str
    statement: ast.stmt
    statement_index: int
    top_level_texts: tuple[str, ...]
    file_header: str
    future_header: str
    orig_stmt_lines: tuple[str, ...]
    orig_stmt_bytecode: tuple[Any, ...] | None
    optimize: int
    default_def_lines: Mapping[int, int]


def _render_mutated_statement(
    statement: ast.stmt,
    local_node_index: int,
    operator: MutationOperator,
    payload: Mapping[str, Any],
) -> str | None:
    cloned_stmt = copy.deepcopy(statement)
    mutated_stmt = _IndexedNodeReplacer(local_node_index, operator, payload).visit(cloned_stmt)
    ast.fix_missing_locations(mutated_stmt)
    try:
        return ast.unparse(mutated_stmt)
    except (ValueError, TypeError, AttributeError, SyntaxError):
        return None


def _record_default_expr_lines(
    expr: ast.expr | None,
    def_line: int,
    def_lines: dict[int, int],
) -> None:
    if expr is None:
        return
    for descendant in ast.walk(expr):
        def_lines[id(descendant)] = def_line


def _collect_default_arg_def_lines(tree: ast.AST) -> dict[int, int]:
    """Map AST node ids inside FunctionDef default values to the enclosing def line (PEP 626)."""
    def_lines: dict[int, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default_expr in (*node.args.defaults, *node.args.kw_defaults):
                _record_default_expr_lines(default_expr, node.lineno, def_lines)
    return def_lines


def _extract_leading_file_header(source_text: str) -> str:  # ---- 4
    """Preserve leading shebang (#!) and PEP 263 encoding comments stripped by ast.unparse."""
    if not source_text:
        return ""
    lines = _PHYSICAL_NEWLINE_PATTERN.split(source_text, maxsplit=2)
    header_lines: list[str] = []
    first_line = lines[0]
    if first_line.startswith("#!"):
        header_lines.append(first_line)
    elif _PEP263_CODING_PATTERN.match(first_line):
        return first_line + "\n"
    is_comment_or_blank = not first_line.strip() or first_line.lstrip().startswith("#")
    if len(lines) > 1 and is_comment_or_blank and _PEP263_CODING_PATTERN.match(lines[1]):
        header_lines.append(lines[1])
    return ("\n".join(header_lines) + "\n") if header_lines else ""


def _node_executable_span(
    node: ast.AST,
    default_def_lines: Mapping[int, int] | None = None,
) -> tuple[int, int]:
    """Return inclusive (start_line, end_line) covering executable lines of node (PEP 626)."""
    start_line = getattr(node, "lineno", 0) or 0
    if isinstance(node, (ast.If, ast.While)):
        test_end = getattr(node.test, "end_lineno", None)
        end_line = test_end if isinstance(test_end, int) else start_line
    else:
        raw_end = getattr(node, "end_lineno", None)
        end_line = raw_end if isinstance(raw_end, int) else start_line
    def_line = None if default_def_lines is None else default_def_lines.get(id(node))
    if def_line is not None:
        start_line = min(start_line, def_line)
    return start_line, max(start_line, end_line)


def _node_intersects_lines(
    node: ast.AST,
    allowed_lines: frozenset[int],
    default_def_lines: Mapping[int, int] | None = None,
) -> bool:
    start_line, end_line = _node_executable_span(node, default_def_lines)
    return any(line in allowed_lines for line in range(start_line, end_line + 1))


def _build_node_candidates(
    context: _StatementContext,
    local_node_index: int,
    node: ast.AST,
    operators: Sequence[MutationOperator],
    start_counter: int,
) -> tuple[list[MutantCandidate], int, int]:
    lineno, end_lineno = _node_executable_span(node, context.default_def_lines)
    col_offset = getattr(node, "col_offset", 0)
    candidates: list[MutantCandidate] = []
    equivalent_count = 0
    counter = start_counter
    for operator in operators:
        for description, payload in operator.plan_mutations(node):
            counter += 1
            mutated_stmt_text = _render_mutated_statement(context.statement, local_node_index, operator, payload)
            if mutated_stmt_text is None:
                equivalent_count += 1
                continue
            mutated_bytecode = _compile_normalized_bytecode(
                f"{context.future_header}{mutated_stmt_text}\n",
                optimize=context.optimize,
            )
            if context.orig_stmt_bytecode is not None and mutated_bytecode == context.orig_stmt_bytecode:
                equivalent_count += 1
                continue
            full_mutated_source = (
                context.file_header
                + "\n\n".join(
                    (
                        *context.top_level_texts[: context.statement_index],
                        mutated_stmt_text,
                        *context.top_level_texts[context.statement_index + 1 :],
                    )
                )
                + "\n"
            )
            candidates.append(
                MutantCandidate(
                    mutant_id=f"{Path(context.file_path).stem}:{lineno}:{counter}",
                    file_path=context.file_path,
                    line_number=lineno,
                    column_offset=col_offset,
                    operator_name=operator.name,
                    description=description,
                    mutated_source=full_mutated_source,
                    unified_diff_line=_summarize_statement_diff(context.orig_stmt_lines, mutated_stmt_text.split("\n")),
                    end_line_number=end_lineno,
                )
            )
    return candidates, equivalent_count, counter


def _extract_future_header(tree: ast.Module) -> str:
    future_lines = [
        ast.unparse(stmt)
        for stmt in tree.body
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__" and stmt.level == 0
    ]
    return ("\n".join(future_lines) + "\n") if future_lines else ""


def generate_mutants_for_source(
    source_text: str,
    file_path: str,
    operators: Sequence[MutationOperator] = DEFAULT_MUTATION_OPERATORS,
    allowed_lines: frozenset[int] | None = None,
    *,
    optimize: int = 0,
) -> tuple[list[MutantCandidate], int]:
    """Generate first-order AST mutants via statement-scoped deepcopy, cached TCE, and linear diffs."""
    tree = ast.parse(source_text, filename=file_path)
    excluded_ids = _collect_excluded_node_ids(tree, source_text)
    default_def_lines = _collect_default_arg_def_lines(tree)
    file_header = _extract_leading_file_header(source_text)
    top_level_texts = tuple(ast.unparse(stmt) for stmt in tree.body)
    future_header = _extract_future_header(tree)
    candidates: list[MutantCandidate] = []
    equivalent_count = 0
    counter = 0

    for stmt_index, statement in enumerate(tree.body):
        stmt_nodes = _preorder_nodes(statement)
        active_nodes = [
            (local_index, node)
            for local_index, node in enumerate(stmt_nodes)
            if id(node) not in excluded_ids
            and (allowed_lines is None or _node_intersects_lines(node, allowed_lines, default_def_lines))
        ]
        if not active_nodes:
            continue
        is_future_stmt = isinstance(statement, ast.ImportFrom) and statement.module == "__future__"
        stmt_future_prefix = "" if is_future_stmt else future_header
        orig_stmt_text = top_level_texts[stmt_index]
        context = _StatementContext(
            file_path=file_path,
            statement=statement,
            statement_index=stmt_index,
            top_level_texts=top_level_texts,
            file_header=file_header,
            future_header=stmt_future_prefix,
            orig_stmt_lines=tuple(orig_stmt_text.split("\n")),
            orig_stmt_bytecode=_compile_normalized_bytecode(
                f"{stmt_future_prefix}{orig_stmt_text}\n",
                optimize=optimize,
            ),
            optimize=optimize,
            default_def_lines=default_def_lines,
        )
        for local_index, node in active_nodes:
            node_candidates, node_equivalents, counter = _build_node_candidates(
                context,
                local_index,
                node,
                operators,
                counter,
            )
            candidates.extend(node_candidates)
            equivalent_count += node_equivalents
    return candidates, equivalent_count


# ======== 노트 ========
# 1 __main__ 진입 가드 변이 제외
#   설명: if __name__ == '__main__' 가드를 변이하면 테스트 임포트 시 즉시 main()이 실행되어 러너가 비정상 중단되므로 L1에서 제외한다.
#   관련: quality_gates/mutation_operators.py, tests/test_quality_gates_mutation.py
#   개념: L1 정적 변이 제외 · 러너 격리
# 2 bool은 int의 서브클래스 배제
#   설명: Python에서 isinstance(True, int) is True이므로 정수 상수 경계 변이(+1/-1)에서 반드시 bool을 먼저 배제한다.
#   관련: Python Data Model Docs (https://docs.python.org/3/reference/datamodel.html), Fluent Python
#   개념: 타입 계층 방어 · 경계값 변이
# 3 optimize=0 기본 TCE 바이트코드 동치 판별
#   설명: compile(optimize=0) 기본값으로 상수 폴딩 동치는 제거하되 assert/__debug__ 비동치 변이는 무음 폐기하지 않고 보존한다.
#   관련: Papadakis et al. 2015 TCE (ICSE 2015, DOI: 10.1109/ICSE.2015.103), Papadakis et al. 2019 (DOI: 10.1016/bs.adcom.2018.03.015), tests/test_quality_gates_mutation.py
#   개념: Trivial Compiler Equivalence(TCE) · 동치 변이 건전성
# 4 Shebang · PEP 263 인코딩 헤더 보존 및 다중 행 기본인자 스팬 매핑
#   설명: ast.unparse가 소실시키는 #!/usr/bin/env python3 및 PEP 263 인코딩 주석을 변이 소스에 복원해 실행 스크립트 위양성 KILLED를 차단하고, 다중 행 FunctionDef 기본인자 상수를 def 행에 매핑해 PEP 626 미커버 오분류를 방지한다.
#   관련: Papadakis et al. 2019 (DOI 10.1016/bs.adcom.2018.03.015), PEP 263, PEP 626, 유닛 테스팅 단위 테스트
#   개념: 실행 가능 변이 무결성 · 정밀 행 스팬 매핑
