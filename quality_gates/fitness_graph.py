# ---
# title: quality-gates-fitness-graph
# description: FF-04(Tarjan 3계층 순환 임포트 · 암묵적 부모 __init__.py · 복합문 전체) 및 FF-06(고유 임포트 결합도 Ce/Ca/I) 평가기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 FF-04 그래프는 pkg.sub 임포트 시 암묵 실행되는 부모 pkg/__init__.py 간선과 for/while-else·Match·TryStar 내부
#   임포트를 놓쳤고, 합법적 형제 상대 임포트(`from . import sub`)에서 부모 패키지 거짓 순환을 오탐했다.
#   또한 FF-06은 `import a, b, c` 쉼표 임포트를 1건으로 세는 우회 결함이 있었다. Python §5.2.1 시맨틱에 맞춰 교정한다.
#   참고 도서: Building Evolutionary Architectures 2nd Ed.(Neal Ford 외), 클린 소프트웨어(ADP · SDP),
#   소프트웨어 아키텍처 The Hard Parts(Ch.3 결합도 지표 Ce/Ca/I).
#   참고 표준: Python Language Reference §5.2.1 Regular Packages, ISO/IEC 25010:2023 Modularity.
# [동작] 입력: ParsedModule 목록 및 FitnessThresholds →
#   처리: 복합문 통합 순회(iter_compound_statement_bodies), 비조상 부모 __init__.py 암묵 간선 방출,
#   형제 서브모듈 vs 패키지 속성 구별, 고유 임포트 모듈 집계(__future__ 제외), Tarjan SCC 3계층 순환 탐지 →
#   출력: FF-04/FF-06 FitnessViolation 목록 및 ModuleCoupling 지표
# [확인] tests/test_quality_gates_fitness.py(부모 __init__.py 순환, for/while-else/Match/TryStar, 형제 파사드 무오탐,
#   쉼표 20모듈 우회 차단, Tarjan vs 실제 import 차분), `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 동적 importlib.import_module 문자열 임포트나 런타임 sys.modules 조작은 정적 AST 그래프로 추적하지 않는다.

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence

from quality_gates.fitness_metrics import iter_compound_statement_bodies
from quality_gates.fitness_models import (
    FitnessThresholds,
    FitnessViolation,
    ImportLayer,
    ModuleCoupling,
    ParsedModule,
    make_violation,
)


def _is_type_checking_guard(node: ast.If) -> bool:
    test_expr = node.test
    if isinstance(test_expr, ast.Name) and test_expr.id == "TYPE_CHECKING":
        return True
    return isinstance(test_expr, ast.Attribute) and test_expr.attr == "TYPE_CHECKING"


def _compute_import_candidate(
    module_name: str,
    imported_module: str | None,
    level: int,
    *,
    is_package: bool,
) -> str | None:
    if level <= 0:
        return imported_module or ""
    strip_count = level - 1 if is_package else level
    name_parts = module_name.split(".")
    if strip_count > len(name_parts):
        return None
    package_parts = name_parts[: len(name_parts) - strip_count] if strip_count > 0 else name_parts
    base = ".".join(package_parts)
    if base and imported_module:
        return f"{base}.{imported_module}"
    return imported_module or base


def _resolve_deepest_known(candidate: str | None, known_modules: frozenset[str]) -> str | None:
    if not candidate:
        return None
    if candidate in known_modules:
        return candidate
    parts = candidate.split(".")
    while len(parts) > 1:
        parts.pop()
        parent_name = ".".join(parts)
        if parent_name in known_modules:
            return parent_name
    return None


def _emit_target_and_ancestors(  # ---- 1
    importer_module: str,
    resolved_target: str | None,
    known_modules: frozenset[str],
    target_set: set[str],
) -> None:
    """Emit target edge plus implicit parent __init__.py edges for non-ancestor packages."""
    if not resolved_target:
        return
    if resolved_target != importer_module:
        target_set.add(resolved_target)
    parts = resolved_target.split(".")
    for prefix_len in range(1, len(parts)):
        ancestor = ".".join(parts[:prefix_len])
        if (
            ancestor in known_modules
            and ancestor != importer_module
            and not importer_module.startswith(f"{ancestor}.")
        ):
            target_set.add(ancestor)


def _record_import_aliases(
    module_name: str,
    statement: ast.Import,
    known_modules: frozenset[str],
    target_set: set[str],
) -> None:
    for alias in statement.names:
        resolved = _resolve_deepest_known(alias.name, known_modules)
        _emit_target_and_ancestors(module_name, resolved, known_modules, target_set)


def _record_import_from(
    module_name: str,
    statement: ast.ImportFrom,
    known_modules: frozenset[str],
    target_set: set[str],
    *,
    is_package: bool = False,
) -> None:
    base_candidate = _compute_import_candidate(
        module_name,
        statement.module,
        statement.level,
        is_package=is_package,
    )
    if base_candidate is None:
        return
    resolved_base = _resolve_deepest_known(base_candidate, known_modules)
    for alias in statement.names:
        if alias.name == "*":
            _emit_target_and_ancestors(module_name, resolved_base, known_modules, target_set)
            continue
        nested_candidate = f"{base_candidate}.{alias.name}" if base_candidate else alias.name
        if nested_candidate in known_modules:
            _emit_target_and_ancestors(module_name, nested_candidate, known_modules, target_set)
        else:
            _emit_target_and_ancestors(module_name, resolved_base, known_modules, target_set)


def _record_unique_imported_modules(
    statement: ast.Import | ast.ImportFrom,
    unique_modules: set[str],
) -> None:
    if isinstance(statement, ast.Import):
        for alias in statement.names:
            unique_modules.add(alias.name)
        return
    if statement.level == 0 and statement.module == "__future__":
        return
    prefix = "." * statement.level
    if statement.module:
        unique_modules.add(f"{prefix}{statement.module}")
    else:
        for alias in statement.names:
            unique_modules.add(f"{prefix}{alias.name}")


def _collect_module_imports(
    module: ParsedModule,
    known_modules: frozenset[str],
) -> tuple[dict[ImportLayer, set[str]], int]:
    edges: dict[ImportLayer, set[str]] = {
        ImportLayer.RUNTIME_TOPLEVEL: set(),
        ImportLayer.LAZY_FUNCTION: set(),
        ImportLayer.TYPE_CHECKING: set(),
    }
    unique_runtime_imports: set[str] = set()

    def _walk(statements: Sequence[ast.stmt], layer: ImportLayer) -> None:
        for statement in statements:
            if isinstance(statement, ast.Import):
                if layer != ImportLayer.TYPE_CHECKING:
                    _record_unique_imported_modules(statement, unique_runtime_imports)
                _record_import_aliases(module.module_name, statement, known_modules, edges[layer])
            elif isinstance(statement, ast.ImportFrom):
                if layer != ImportLayer.TYPE_CHECKING:
                    _record_unique_imported_modules(statement, unique_runtime_imports)
                _record_import_from(module.module_name, statement, known_modules, edges[layer], is_package=module.is_package)
            elif isinstance(statement, ast.If):
                body_layer = ImportLayer.TYPE_CHECKING if _is_type_checking_guard(statement) else layer
                _walk(statement.body, body_layer)
                _walk(statement.orelse, layer)
            elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function_layer = layer if layer == ImportLayer.TYPE_CHECKING else ImportLayer.LAZY_FUNCTION
                _walk(statement.body, function_layer)
            elif isinstance(statement, ast.ClassDef):
                _walk(statement.body, layer)
            else:
                for child_body in iter_compound_statement_bodies(statement):
                    _walk(child_body, layer)

    _walk(module.tree.body, ImportLayer.RUNTIME_TOPLEVEL)
    return edges, len(unique_runtime_imports)


def find_tarjan_cycles(graph: Mapping[str, set[str]]) -> list[tuple[str, ...]]:  # ---- 2
    """Find strongly connected components forming import cycles using Tarjan's algorithm (FF-04)."""
    index_counter = [0]
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[tuple[str, ...]] = []

    def _strongconnect(node: str) -> None:
        indices[node] = index_counter[0]
        lowlink[node] = index_counter[0]
        index_counter[0] += 1
        stack.append(node)
        on_stack.add(node)
        for neighbor in sorted(graph.get(node, ())):
            if neighbor not in indices:
                _strongconnect(neighbor)
                lowlink[node] = min(lowlink[node], lowlink[neighbor])
            elif neighbor in on_stack:
                lowlink[node] = min(lowlink[node], indices[neighbor])
        if lowlink[node] == indices[node]:
            component: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                component.append(member)
                if member == node:
                    break
            if len(component) > 1 or node in graph.get(node, ()):
                cycles.append(tuple(sorted(component)))

    for module_name in sorted(graph):
        if module_name not in indices:
            _strongconnect(module_name)
    return sorted(cycles)


def _build_cycle_violations(
    runtime_graph: Mapping[str, set[str]],
    lazy_graph: Mapping[str, set[str]],
    type_graph: Mapping[str, set[str]],
) -> list[FitnessViolation]:
    violations: list[FitnessViolation] = []
    runtime_cycles = set(find_tarjan_cycles(runtime_graph))
    for cycle in sorted(runtime_cycles):
        label = " -> ".join(cycle)
        violations.append(
            make_violation("FF-04", "MUST", "<graph>", f"runtime:{label}", 1, (len(cycle), 0), f"Runtime circular import: {label}")
        )
    for cycle in find_tarjan_cycles(lazy_graph):
        if cycle not in runtime_cycles:
            label = " -> ".join(cycle)
            violations.append(
                make_violation("FF-04", "SHOULD", "<graph>", f"lazy:{label}", 1, (len(cycle), 0), f"Lazy function circular import: {label}")
            )
    for cycle in find_tarjan_cycles(type_graph):
        if cycle not in runtime_cycles:
            label = " -> ".join(cycle)
            violations.append(
                make_violation("FF-04", "SHOULD", "<graph>", f"type_checking:{label}", 1, (len(cycle), 0), f"TYPE_CHECKING circular import: {label}")
            )
    return violations


def _check_fan_out(
    module: ParsedModule,
    efferent: int,
    total_imports: int,
    thresholds: FitnessThresholds,
) -> list[FitnessViolation]:
    violations: list[FitnessViolation] = []
    if efferent > thresholds.max_internal_fan_out:
        violations.append(
            make_violation(
                "FF-06",
                "MUST",
                module.relative_path,
                f"{module.module_name}#ce",
                1,
                (efferent, thresholds.max_internal_fan_out),
                f"Module '{module.module_name}' internal fan-out Ce={efferent} (limit {thresholds.max_internal_fan_out})",
            )
        )
    if total_imports > thresholds.max_total_imports:
        violations.append(
            make_violation(
                "FF-06",
                "MUST",
                module.relative_path,
                f"{module.module_name}#imports",
                1,
                (total_imports, thresholds.max_total_imports),
                f"Module '{module.module_name}' total imports={total_imports} (limit {thresholds.max_total_imports})",
            )
        )
    return violations


def evaluate_import_graph(
    modules: Sequence[ParsedModule],
    thresholds: FitnessThresholds,
) -> tuple[list[FitnessViolation], list[ModuleCoupling]]:
    """Build 3-layer import graphs, detect Tarjan SCC cycles (FF-04), and compute Ce/Ca/I (FF-06)."""
    known_modules = frozenset(module.module_name for module in modules)
    runtime_graph: dict[str, set[str]] = {}
    lazy_graph: dict[str, set[str]] = {}
    type_graph: dict[str, set[str]] = {}
    total_imports_by_module: dict[str, int] = {}
    afferent_counts: dict[str, int] = dict.fromkeys(known_modules, 0)

    for module in modules:
        layered_edges, unique_import_count = _collect_module_imports(module, known_modules)
        runtime_edges = layered_edges[ImportLayer.RUNTIME_TOPLEVEL]
        runtime_graph[module.module_name] = set(runtime_edges)
        lazy_graph[module.module_name] = set(runtime_edges | layered_edges[ImportLayer.LAZY_FUNCTION])
        type_graph[module.module_name] = set(runtime_edges | layered_edges[ImportLayer.TYPE_CHECKING])
        total_imports_by_module[module.module_name] = unique_import_count
        for target_module in runtime_edges:
            afferent_counts[target_module] = afferent_counts.get(target_module, 0) + 1

    violations = _build_cycle_violations(runtime_graph, lazy_graph, type_graph)
    coupling_metrics: list[ModuleCoupling] = []
    for module in modules:
        efferent = len(runtime_graph[module.module_name])
        afferent = afferent_counts.get(module.module_name, 0)
        total_imports = total_imports_by_module[module.module_name]
        instability = round(efferent / (afferent + efferent), 3) if (afferent + efferent) > 0 else 0.0
        coupling_metrics.append(ModuleCoupling(module.module_name, module.relative_path, efferent, afferent, total_imports, instability))
        violations.extend(_check_fan_out(module, efferent, total_imports, thresholds))
    return violations, coupling_metrics


# ======== 노트 ========
# 1 암묵적 부모 __init__.py 간선 방출 규칙
#   설명: 외부 모듈이 pkg.sub를 임포트하면 pkg/__init__.py가 암묵 실행되므로 조상 간선을 방출하되,
#   패키지 내부 형제 서브모듈(pkg.a -> pkg.b)은 속성 접근이 아닐 때 부모 파사드 간선을 방출하지 않아 거짓 순환을 방지한다.
#   관련: Python Language Reference §5.2.1 Regular Packages, tests/test_quality_gates_fitness.py
#   개념: 패키지 초기화 시맨틱 · 정적 임포트 그래프
# 2 3계층 Tarjan 강연결요소(SCC) 순환 탐지
#   설명: Tarjan SCC 알고리즘을 RUNTIME_TOPLEVEL/LAZY_FUNCTION/TYPE_CHECKING 3계층 그래프로 분리 적용해 심각도를 정밀 진단한다.
#   관련: 클린 소프트웨어(ADP · SDP), Building Evolutionary Architectures 2nd Ed., quality_gates/fitness_models.py
#   개념: 강연결요소(SCC) · 비순환 의존성 원칙(ADP)
