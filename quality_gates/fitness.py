# ---
# title: quality-gates-fitness
# description: Neal Ford Architectural Fitness Functions(FF-01~FF-08) 오케스트레이터 및 하위 7모듈 통합 파사드
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-17'
# ---
# [왜] 기존 1,107줄 단일 God 모듈을 6개 응집 서브모듈(fitness_models, fitness_metrics, fitness_graph,
#   fitness_py39, fitness_ratchet, fitness_render)로 분해하되 기존 호출부의 `from quality_gates.fitness import ...`
#   계약을 100% 보존한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts(Ch.3/7), Building Evolutionary Architectures 2nd Ed.(Neal Ford 외),
#   클린 소프트웨어(SRP · ADP · SDP), 리팩터링 2판(Extract Module · Facade).
#   참고 표준: ISO/IEC 25010:2023 Modularity & Analysability, Python ast Docs, dev-toolchain decision-26.
# [동작] 입력: 검사할 Python 파일·디렉터리 목록, FitnessThresholds, exclude_globs, 선택적 래칫 베이스라인 경로 →
#   처리: AST 파싱 후 fitness_metrics(FF-01/02/03/05)·fitness_py39(FF-07)·fitness_graph(FF-04/06)·
#   fitness_ratchet(멀티셋 베이스라인) 파이프라인 실행 →
#   출력: FitnessReport 불변 값 객체 및 하위 공개 심볼 재노출
# [확인] tests/test_quality_gates_fitness.py, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 동적 importlib.import_module 문자열 임포트나 exec() 내부 코드는 정적 AST 그래프로 추적하지 않는다.

from __future__ import annotations

import ast
from collections.abc import Sequence
from pathlib import Path

from quality_gates.fitness_graph import evaluate_import_graph, find_tarjan_cycles
from quality_gates.fitness_metrics import (
    compute_mccabe_complexity,
    compute_real_nesting_depth,
    count_function_parameters,
    evaluate_function_metrics,
    evaluate_naming_rules,
)
from quality_gates.fitness_models import (
    FitnessReport,
    FitnessThresholds,
    FitnessViolation,
    ImportLayer,
    ModuleCoupling,
    ParsedModule,
    discover_python_files,
    file_to_module_name,
    has_future_annotations,
    make_violation,
    parse_target_python_version,
    relative_display_path,
)
from quality_gates.fitness_pipe_isolation import (
    FORBIDDEN_NON_PIPE_IPC_MODULES,
    KNOWN_CLI_INTERNAL_PACKAGES,
    evaluate_pipe_isolation,
)
from quality_gates.fitness_py39 import evaluate_py39_compat
from quality_gates.fitness_ratchet import (
    apply_ratchet_baseline,
    load_ratchet_baseline,
    save_ratchet_baseline,
)
from quality_gates.fitness_render import (
    fitness_report_to_dict,
    render_fitness_report_text,
)
from quality_gates.shared import QUALITY_GATES_VERSION, SCHEMA_VERSION


def _compute_fitness_verdict(violations: Sequence[FitnessViolation], strict: bool) -> str:
    if any(item.severity == "MUST" for item in violations):
        return "FAIL"
    if violations:
        return "FAIL" if strict else "WARN"
    return "PASS"


def _parse_discovered_modules(
    python_files: Sequence[Path],
    resolved_root: Path,
) -> tuple[list[ParsedModule], list[FitnessViolation]]:
    parsed_modules: list[ParsedModule] = []
    parse_violations: list[FitnessViolation] = []
    for file_path in python_files:
        rel_path = relative_display_path(file_path, resolved_root)
        try:
            source_text = file_path.read_text(encoding="utf-8")
            tree = ast.parse(source_text, filename=rel_path)
        except (OSError, UnicodeDecodeError, SyntaxError) as parse_error:
            parse_violations.append(
                make_violation("FF-00", "MUST", rel_path, "<parse>", 1, (1, 0), f"Parse error: {parse_error}")
            )
            continue
        parsed_modules.append(
            ParsedModule(
                module_name=file_to_module_name(file_path, resolved_root),
                relative_path=rel_path,
                tree=tree,
                has_future_annotations=has_future_annotations(tree),
                is_package=file_path.name == "__init__.py",
            )
        )
    return parsed_modules, parse_violations


def evaluate_architecture_fitness(
    repo_root: Path,
    target_paths: Sequence[Path],
    *,
    thresholds: FitnessThresholds | None = None,
    strict: bool = False,
    baseline_path: Path | None = None,
    exclude_globs: Sequence[str] = (),
) -> FitnessReport:
    """Run Neal Ford FF-01~FF-07 fitness checks across discovered Python files."""
    active_thresholds = thresholds or FitnessThresholds()
    target_py_version = parse_target_python_version(active_thresholds.target_python)
    resolved_root = repo_root.resolve()
    python_files = discover_python_files(target_paths, resolved_root, exclude_globs=exclude_globs)
    parsed_modules, all_violations = _parse_discovered_modules(python_files, resolved_root)

    for module in parsed_modules:
        all_violations.extend(evaluate_function_metrics(module, active_thresholds))
        if active_thresholds.check_naming:
            all_violations.extend(evaluate_naming_rules(module))
        if target_py_version < (3, 10):
            all_violations.extend(evaluate_py39_compat(module, target_version=target_py_version))

    graph_violations, coupling_metrics = evaluate_import_graph(parsed_modules, active_thresholds)
    all_violations.extend(graph_violations)
    all_violations.extend(evaluate_pipe_isolation(parsed_modules, resolved_root, active_thresholds))
    all_violations.sort(key=lambda item: (item.file_path, item.line_number, item.rule_id, item.symbol_name))

    baseline_map = (
        load_ratchet_baseline(baseline_path, repo_root=resolved_root)
        if baseline_path is not None
        else {}
    )
    active_violations, baselined_count = apply_ratchet_baseline(all_violations, baseline_map)
    verdict = _compute_fitness_verdict(active_violations, strict=strict)
    return FitnessReport(
        schema_version=SCHEMA_VERSION,
        tool="arch-fitness",
        version=QUALITY_GATES_VERSION,
        verdict=verdict,
        target_files=tuple(relative_display_path(file_path, resolved_root) for file_path in python_files),
        violations=tuple(active_violations),
        baselined_count=baselined_count,
        new_violation_count=len(active_violations),
        coupling_metrics=tuple(coupling_metrics),
    )


__all__ = [
    "FORBIDDEN_NON_PIPE_IPC_MODULES",
    "FitnessReport",
    "FitnessThresholds",
    "FitnessViolation",
    "ImportLayer",
    "KNOWN_CLI_INTERNAL_PACKAGES",
    "ModuleCoupling",
    "apply_ratchet_baseline",
    "compute_mccabe_complexity",
    "compute_real_nesting_depth",
    "count_function_parameters",
    "discover_python_files",
    "evaluate_architecture_fitness",
    "evaluate_pipe_isolation",
    "find_tarjan_cycles",
    "fitness_report_to_dict",
    "load_ratchet_baseline",
    "parse_target_python_version",
    "render_fitness_report_text",
    "save_ratchet_baseline",
]
